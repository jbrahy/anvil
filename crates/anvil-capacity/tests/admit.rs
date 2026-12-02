use std::io;
use std::sync::{Arc, Mutex};

use anvil_capacity::{
    Capacity, MemoryReading, MemorySource, Refusal, admit, fd_reserve, memory_floor, room_for,
};

#[test]
fn reserve_is_a_tenth_with_a_floor_of_64() {
    assert_eq!(fd_reserve(100), 64);
    assert_eq!(fd_reserve(1024), 102);
    assert_eq!(fd_reserve(524288), 52428);
}

#[test]
fn memory_floor_is_five_percent_with_a_floor_of_64_mib() {
    assert_eq!(memory_floor(1 << 30), 64 << 20);
    assert_eq!(memory_floor(64 << 30), (64u64 << 30) / 20);
}

#[test]
fn descriptor_rule() {
    assert_eq!(room_for(256), 96);
    assert_eq!(admit(190, Some(256), None), Ok(()));
    assert_eq!(admit(191, Some(256), None), Err(Refusal::Descriptors));
    assert_eq!(admit(1_000_000, None, None), Ok(()));
}

#[test]
fn memory_rule() {
    let limit = 8u64 << 30;
    let at = MemoryReading {
        limit,
        available: memory_floor(limit),
    };
    let under = MemoryReading {
        limit,
        available: memory_floor(limit) - 1,
    };
    assert_eq!(admit(0, None, Some(at)), Ok(()));
    assert_eq!(admit(0, None, Some(under)), Err(Refusal::Memory));
}

#[test]
fn descriptors_are_checked_before_memory() {
    let short = MemoryReading {
        limit: 8 << 30,
        available: 0,
    };
    assert_eq!(
        admit(191, Some(256), Some(short)),
        Err(Refusal::Descriptors)
    );
}

#[test]
fn refusal_names() {
    assert_eq!(Refusal::Ceiling.as_str(), "ceiling");
    assert_eq!(Refusal::Descriptors.as_str(), "descriptors");
    assert_eq!(Refusal::Memory.as_str(), "memory");
}

#[test]
fn ceiling_warning_text() {
    let cap = Capacity::new(Some(1024), MemorySource::none());
    assert_eq!(
        cap.ceiling_warning(8000),
        Some(
            "max_connections 8000 cannot be reached: the open-file limit 1024 leaves room for about 461 connections"
                .into()
        )
    );
    assert_eq!(cap.ceiling_warning(461), None);
    assert_eq!(Capacity::unchecked().ceiling_warning(8000), None);
}

#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl io::Write for Sink {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
    type Writer = Sink;
    fn make_writer(&'a self) -> Sink {
        self.clone()
    }
}

#[test]
fn refused_logs_at_most_once_per_second() {
    let sink = Sink::default();
    let sub = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_ansi(false)
        .finish();
    let cap = Capacity::unchecked();
    tracing::subscriber::with_default(sub, || {
        for _ in 0..10_000 {
            cap.refused(Refusal::Memory);
        }
    });
    let text = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(
        text.contains("connections refused: 1 since the last report (memory)"),
        "{text}"
    );
    let r = cap.report();
    assert_eq!(r.refused_memory, 10_000);
    assert_eq!(r.refused_ceiling, 0);
}

#[test]
fn fixed_memory_is_read_through_the_cache() {
    let limit = 8u64 << 30;
    let (src, fixed) = MemorySource::fixed(limit, memory_floor(limit));
    let cap = Capacity::new(None, src);
    assert_eq!(cap.check(), Ok(()));
    // Within 100 ms the cached sample is reused, so a change is not seen yet.
    fixed.set_available(0);
    assert_eq!(cap.check(), Ok(()));
    assert_eq!(cap.report().memory_samples, 1);
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert_eq!(cap.check(), Err(Refusal::Memory));
    let r = cap.report();
    assert_eq!(r.memory_samples, 2);
    assert_eq!(r.memory_source, "fixed");
    assert_eq!(r.memory_limit, Some(limit));
    assert_eq!(r.memory_available, Some(0));
    assert!(r.memory_sample_age_ms.is_some());
}

#[test]
fn no_memory_source_reports_none() {
    let r = Capacity::unchecked().report();
    assert_eq!(r.memory_source, "none");
    assert_eq!(r.memory_limit, None);
    assert_eq!(r.memory_sample_age_ms, None);
    assert_eq!(r.memory_samples, 0);
}
