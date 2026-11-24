//! Channel-backed request body: `Send + 'static`, so it can outlive any borrow of the connection.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use tokio::sync::mpsc;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Frames buffered between the socket reader and the upstream writer.
const CAPACITY: usize = 4;

enum Item {
    Data(Bytes),
    End,
    Error(BoxError),
}

/// The receiver is gone: nobody will read the body.
#[derive(Debug)]
pub struct BodyClosed;

pub struct BodySender {
    tx: mpsc::Sender<Item>,
}

impl BodySender {
    pub async fn send_data(&self, data: Bytes) -> Result<(), BodyClosed> {
        self.tx.send(Item::Data(data)).await.map_err(|_| BodyClosed)
    }

    pub async fn send_error(&self, error: BoxError) {
        let _ = self.tx.send(Item::Error(error)).await;
    }

    /// Queues an error frame without waiting. Returns false when the channel is full or
    /// closed; dropping the sender then still fails the body.
    pub fn try_send_error(&self, error: BoxError) -> bool {
        self.tx.try_send(Item::Error(error)).is_ok()
    }

    /// Marks a clean end without giving up the sender.
    pub async fn send_end(&self) {
        let _ = self.tx.send(Item::End).await;
    }

    /// Marks a clean end. Dropping the sender without this makes the body fail instead,
    /// so a cancelled pump can never look like a complete body.
    pub async fn finish(self) {
        let _ = self.tx.send(Item::End).await;
    }

    /// Resolves when the receiver has been dropped.
    pub async fn closed(&self) {
        self.tx.closed().await;
    }
}

pub struct RequestBody {
    rx: mpsc::Receiver<Item>,
    remaining: Option<u64>,
    done: bool,
}

pub fn body_channel() -> (BodySender, RequestBody) {
    let (tx, rx) = mpsc::channel(CAPACITY);
    (
        BodySender { tx },
        RequestBody {
            rx,
            remaining: None,
            done: false,
        },
    )
}

impl RequestBody {
    /// Declares the body length, so `size_hint` is exact (a `Content-Length` request).
    #[must_use]
    pub fn with_exact_len(mut self, len: u64) -> Self {
        self.remaining = Some(len);
        self
    }
}

impl Body for RequestBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        match this.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Item::Data(data))) => {
                if let Some(r) = this.remaining.as_mut() {
                    *r = r.saturating_sub(data.len() as u64);
                }
                Poll::Ready(Some(Ok(Frame::data(data))))
            }
            Poll::Ready(Some(Item::End)) => {
                this.done = true;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Item::Error(e))) => {
                this.done = true;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                this.done = true;
                Poll::Ready(Some(Err("request body truncated".into())))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done || self.remaining == Some(0)
    }

    fn size_hint(&self) -> SizeHint {
        match self.remaining {
            Some(n) => SizeHint::with_exact(n),
            None => SizeHint::default(),
        }
    }
}
