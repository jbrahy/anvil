//! A small deterministic discrete-event model for the scenario tests.
//!
//! One upstream with `workers` parallel workers, an exponential service time
//! and a FIFO backlog (past `backlog` waiting requests it answers 503 at once).
//! Poisson arrivals at a rate that may change with time, a client address per
//! arrival, the client share check (`default_client_share()`, the live limit
//! / 8) before admission, and a connection pool that dials (calling
//! `note_dial` at the start and at the end) when no idle connection is left.
//! A request that waits past `timeout` is an overload signal; the upstream
//! still does its work, as real servers do.
//!
//! The model drives only the public `Limiter` API. Event times are integer
//! microseconds; the limiter gets them rounded down to milliseconds, so its
//! clock never goes backwards. The random numbers come from a seeded
//! splitmix64, so every run of a scenario is the same.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};
use std::sync::Arc;

use anvil_limiter::{Limiter, Outcome, Settings, Ticket};

/// Time to dial a new upstream connection, and for a fast failure (a 503
/// past the backlog, a refused connect) to come back.
const FAST_US: u64 = 1_000;
/// How often the limit is traced.
const TRACE_EVERY_US: u64 = 250_000;

/// splitmix64.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in [0, 1).
    pub fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Uniform in [0, n).
    pub fn below(&mut self, n: usize) -> usize {
        (self.unit() * n as f64) as usize
    }

    /// Exponential with this mean.
    pub fn exp(&mut self, mean: f64) -> f64 {
        -(1.0 - self.unit()).ln() * mean
    }
}

/// A change to the upstream at a given time.
#[derive(Clone, Copy)]
pub enum Change {
    /// Service times are multiplied by this from now on (at service start).
    Slowdown(f64),
    /// The upstream refuses connections (true) or accepts them again.
    Down(bool),
}

/// Requests per second at time `t` (seconds).
pub type RateFn = Box<dyn Fn(f64) -> f64>;
/// The client address and mean service time (seconds) of an arrival at `t`.
pub type RequestFn = Box<dyn Fn(&mut Rng, f64) -> (usize, f64)>;

pub struct Scenario {
    pub workers: usize,
    pub backlog: usize,
    pub timeout_s: f64,
    pub duration_s: f64,
    pub rate: RateFn,
    pub request: RequestFn,
    pub changes: Vec<(f64, Change)>,
    pub seed: u64,
    pub dials: Dials,
}

/// How a dial keeps a request from giving a sample.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dials {
    /// The limiter's rule: `note_dial` at the start and end of every dial,
    /// so every request in flight across a dial gives no sample.
    Global,
    /// Only the request that dialed gives no sample (emulated: it finishes
    /// with `Outcome::Neither`; `note_dial` is not called).
    PerTicket,
    /// Dials exclude nothing (an upper bound, for comparison).
    Off,
}

/// The default upstream: 50 workers, 20 ms mean service (about 2,500
/// requests/s), a deep backlog, a 60 s timeout, 2,000 client addresses.
pub const WORKERS: usize = 50;
pub const SVC_S: f64 = 0.020;
pub const CAPACITY: f64 = WORKERS as f64 / SVC_S;
pub const CLIENTS: usize = 2_000;

pub fn normal_clients() -> RequestFn {
    Box::new(|rng, _| (rng.below(CLIENTS), SVC_S))
}

impl Scenario {
    /// The default upstream with a deep backlog at a rate.
    pub fn deep(duration_s: f64, rate: RateFn) -> Scenario {
        Scenario {
            workers: WORKERS,
            backlog: 100_000,
            timeout_s: 60.0,
            duration_s,
            rate,
            request: normal_clients(),
            changes: Vec::new(),
            seed: 7,
            dials: Dials::Global,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Event {
    Arrive,
    DialDone(usize),
    Done(usize),
    Expire(usize),
    FastFail(usize, Fail),
    Change(usize),
    Trace,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fail {
    /// The backlog is full: a 503, an overload signal.
    Busy,
}

struct Req {
    ticket: Option<Ticket>,
    client: usize,
    svc_s: f64,
    admit_us: u64,
    ready_us: u64,
    /// The connection generation it holds; `None` before it has one.
    conn: Option<u64>,
    dialed: bool,
    done: bool,
    /// Its Expire event has fired.
    expired: bool,
    /// Queued or in service on the upstream: an event or the queue still
    /// refers to it.
    on_upstream: bool,
}

/// One trace point, every 250 ms.
pub struct Point {
    pub t: f64,
    pub limit: usize,
    /// `report().samples` and the answers so far.
    pub samples: u64,
    pub answers: u64,
}

/// What a run produced.
/// A change of the live limit seen at a finish.
pub struct LimitChange {
    pub t: f64,
    pub before: usize,
    pub after: usize,
    /// `report().overload_signals` right after the change (a request that
    /// dialed gives no signal, so this can be below the 503s sent).
    pub signals: u64,
}

pub struct Run {
    /// Arrival times, seconds.
    pub arrivals: Vec<f64>,
    /// Refused for the live limit: (time, client).
    pub refused_overload: Vec<(f64, usize)>,
    /// Refused for the client share: (time, client).
    pub refused_client: Vec<(f64, usize)>,
    /// Answers: (admitted at, latency from admission to head), seconds.
    pub answers: Vec<(f64, f64)>,
    pub trace: Vec<Point>,
    pub overloads: u64,
    pub final_limit: usize,
    pub probes: u64,
    /// Live-limit changes made by a finish (window closes and drops).
    pub limit_changes: Vec<LimitChange>,
}

fn us(s: f64) -> u64 {
    (s * 1e6).round() as u64
}

fn secs(us: u64) -> f64 {
    us as f64 / 1e6
}

struct Sim {
    sc: Scenario,
    rng: Rng,
    limiter: Arc<Limiter>,
    now: u64,
    seq: u64,
    events: BinaryHeap<Reverse<(u64, u64, Event)>>,
    reqs: Vec<Req>,
    free: Vec<usize>,
    per_client: Vec<usize>,
    busy: usize,
    queue: VecDeque<usize>,
    slowdown: f64,
    down: bool,
    idle_conns: usize,
    conn_gen: u64,
    run: Run,
    answers: u64,
}

impl Sim {
    fn at(&mut self, t: u64, e: Event) {
        self.seq += 1;
        self.events.push(Reverse((t, self.seq, e)));
    }

    fn ms(&self) -> u64 {
        self.now / 1_000
    }

    /// Schedule the next arrival. The gap is drawn at the rate in force at
    /// the previous arrival, so the first arrival after a rate change (the
    /// start of a burst) still comes at the old rate.
    fn next_arrival(&mut self) {
        let mut t = secs(self.now);
        loop {
            let r = (self.sc.rate)(t);
            if r <= 0.0 {
                t += 0.05;
                if t >= self.sc.duration_s {
                    return;
                }
                continue;
            }
            t += self.rng.exp(1.0 / r);
            break;
        }
        if t < self.sc.duration_s {
            self.at(us(t), Event::Arrive);
        }
    }

    fn arrive(&mut self) {
        let t = secs(self.now);
        let (client, svc_s) = (self.sc.request)(&mut self.rng, t);
        self.next_arrival();
        self.run.arrivals.push(t);
        if client >= self.per_client.len() {
            self.per_client.resize(client + 1, 0);
        }
        if self.per_client[client] >= self.limiter.default_client_share() {
            self.run.refused_client.push((t, client));
            return;
        }
        let ticket = match self.limiter.admit(self.ms()) {
            Ok(ticket) => ticket,
            Err(_) => {
                self.run.refused_overload.push((t, client));
                return;
            }
        };
        self.per_client[client] += 1;
        let req = Req {
            ticket: Some(ticket),
            client,
            svc_s,
            admit_us: self.now,
            ready_us: self.now,
            conn: None,
            dialed: false,
            done: false,
            expired: false,
            on_upstream: false,
        };
        let id = match self.free.pop() {
            Some(id) => {
                self.reqs[id] = req;
                id
            }
            None => {
                self.reqs.push(req);
                self.reqs.len() - 1
            }
        };
        self.at(self.now + us(self.sc.timeout_s), Event::Expire(id));
        if self.idle_conns > 0 {
            self.idle_conns -= 1;
            self.reqs[id].conn = Some(self.conn_gen);
            self.submit(id);
        } else {
            if self.sc.dials == Dials::Global {
                self.limiter.note_dial();
            }
            self.at(self.now + FAST_US, Event::DialDone(id));
        }
    }

    fn dial_done(&mut self, id: usize) {
        if self.sc.dials == Dials::Global {
            self.limiter.note_dial();
        }
        self.reqs[id].dialed = true;
        if self.reqs[id].done {
            return;
        }
        if self.down {
            // A refused connect: health's job, neither a sample nor a signal.
            self.finish(id, Outcome::Neither, false);
            return;
        }
        self.reqs[id].conn = Some(self.conn_gen);
        self.reqs[id].ready_us = self.now;
        self.submit(id);
    }

    fn submit(&mut self, id: usize) {
        self.reqs[id].on_upstream = true;
        if self.busy < self.sc.workers {
            self.start(id);
        } else if self.queue.len() < self.sc.backlog {
            self.queue.push_back(id);
        } else {
            self.reqs[id].on_upstream = false;
            self.at(self.now + FAST_US, Event::FastFail(id, Fail::Busy));
        }
    }

    fn start(&mut self, id: usize) {
        self.busy += 1;
        let st = self.rng.exp(self.reqs[id].svc_s * self.slowdown);
        self.at(self.now + us(st).max(1), Event::Done(id));
    }

    fn done(&mut self, id: usize) {
        self.busy -= 1;
        let req = &self.reqs[id];
        if !req.done {
            self.answers += 1;
            self.run
                .answers
                .push((secs(req.admit_us), secs(self.now - req.admit_us)));
        }
        let outcome = if self.sc.dials == Dials::PerTicket && req.dialed {
            Outcome::Neither
        } else {
            Outcome::Answered {
                ready_ms: req.ready_us / 1_000,
            }
        };
        self.finish(id, outcome, true);
        self.off_upstream(id);
        while self.busy < self.sc.workers {
            let Some(next) = self.queue.pop_front() else {
                break;
            };
            if self.reqs[next].done {
                // Gone while queued (timed out): skip it.
                self.off_upstream(next);
            } else {
                self.start(next);
            }
        }
    }

    /// End a request. `keep_conn`: its connection goes back to the pool (an
    /// answer or a 503); a timed-out one is closed.
    fn finish(&mut self, id: usize, outcome: Outcome, keep_conn: bool) {
        let req = &mut self.reqs[id];
        if req.done {
            return;
        }
        req.done = true;
        let ticket = req.ticket.take().expect("an open request has a ticket");
        let (client, conn) = (req.client, req.conn);
        self.per_client[client] -= 1;
        // A connection from before an outage is dead.
        if keep_conn && conn == Some(self.conn_gen) {
            self.idle_conns += 1;
        }
        let before = self.limiter.limit();
        ticket.finish(self.ms(), outcome);
        let after = self.limiter.limit();
        if after != before {
            self.run.limit_changes.push(LimitChange {
                t: secs(self.now),
                before,
                after,
                signals: self.limiter.report().overload_signals,
            });
        }
    }

    /// The upstream is done with a request. Its slot is reused once both its
    /// Expire has fired and the upstream is done with it, so no pending event
    /// or queue entry ever names a reused id.
    fn off_upstream(&mut self, id: usize) {
        self.reqs[id].on_upstream = false;
        if self.reqs[id].expired {
            self.free.push(id);
        }
    }

    fn handle(&mut self, e: Event) {
        match e {
            Event::Arrive => self.arrive(),
            Event::DialDone(id) => self.dial_done(id),
            Event::Done(id) => self.done(id),
            Event::Expire(id) => {
                self.reqs[id].expired = true;
                if !self.reqs[id].done {
                    self.finish(id, Outcome::Overload, false);
                }
                if !self.reqs[id].on_upstream {
                    self.free.push(id);
                }
            }
            Event::FastFail(id, Fail::Busy) => self.finish(id, Outcome::Overload, true),
            Event::Change(i) => match self.sc.changes[i].1 {
                Change::Slowdown(f) => self.slowdown = f,
                Change::Down(d) => {
                    self.down = d;
                    if d {
                        self.idle_conns = 0;
                        self.conn_gen += 1;
                    }
                }
            },
            Event::Trace => {
                let r = self.limiter.report();
                self.run.trace.push(Point {
                    t: secs(self.now),
                    limit: r.limit,
                    samples: r.samples,
                    answers: self.answers,
                });
            }
        }
    }
}

/// Run a scenario on a fresh adaptive limiter with no ceiling.
pub fn run(sc: Scenario) -> Run {
    let seed = sc.seed;
    let duration = us(sc.duration_s);
    let mut sim = Sim {
        sc,
        rng: Rng::new(seed),
        limiter: Arc::new(Limiter::new(Settings {
            adaptive: true,
            ceiling: None,
        })),
        now: 0,
        seq: 0,
        events: BinaryHeap::new(),
        reqs: Vec::new(),
        free: Vec::new(),
        per_client: Vec::new(),
        busy: 0,
        queue: VecDeque::new(),
        slowdown: 1.0,
        down: false,
        idle_conns: 0,
        conn_gen: 0,
        run: Run {
            arrivals: Vec::new(),
            refused_overload: Vec::new(),
            refused_client: Vec::new(),
            answers: Vec::new(),
            trace: Vec::new(),
            overloads: 0,
            final_limit: 0,
            probes: 0,
            limit_changes: Vec::new(),
        },
        answers: 0,
    };
    for i in 0..sim.sc.changes.len() {
        let t = us(sim.sc.changes[i].0);
        sim.at(t, Event::Change(i));
    }
    let mut t = 0;
    while t < duration {
        sim.at(t, Event::Trace);
        t += TRACE_EVERY_US;
    }
    sim.next_arrival();
    while let Some(Reverse((t, _, e))) = sim.events.pop() {
        if t > duration {
            break;
        }
        sim.now = t;
        sim.handle(e);
    }
    let r = sim.limiter.report();
    assert_eq!(
        r.refused_overload,
        sim.run.refused_overload.len() as u64,
        "the limiter and the model agree on refusals"
    );
    sim.run.overloads = r.overload_signals;
    sim.run.final_limit = r.limit;
    sim.run.probes = r.probes;
    sim.run
}

fn in_range(t: f64, a: f64, b: f64) -> bool {
    a <= t && t < b
}

/// The median of a list, `NaN` for none.
pub fn median(mut v: Vec<f64>) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    v[v.len() / 2]
}

impl Run {
    pub fn arrivals_in(&self, a: f64, b: f64) -> usize {
        self.arrivals.iter().filter(|&&t| in_range(t, a, b)).count()
    }

    /// Refusals of both kinds for arrivals in `[a, b)`.
    pub fn refused_in(&self, a: f64, b: f64) -> usize {
        self.refused_overload
            .iter()
            .chain(&self.refused_client)
            .filter(|&&(t, _)| in_range(t, a, b))
            .count()
    }

    pub fn refused(&self) -> usize {
        self.refused_overload.len() + self.refused_client.len()
    }

    /// Refused over arrivals, whole run.
    pub fn refused_share(&self) -> f64 {
        self.refused() as f64 / self.arrivals.len().max(1) as f64
    }

    /// Time of the last refusal of either kind.
    pub fn last_refusal(&self) -> Option<f64> {
        self.refused_overload
            .iter()
            .chain(&self.refused_client)
            .map(|&(t, _)| t)
            .max_by(|a, b| a.total_cmp(b))
    }

    /// p50 latency (ms, admission to head) of answers admitted in `[a, b)`.
    pub fn p50_ms(&self, a: f64, b: f64) -> f64 {
        median(
            self.answers
                .iter()
                .filter(|&&(t, _)| in_range(t, a, b))
                .map(|&(_, l)| l * 1e3)
                .collect(),
        )
    }

    /// Mean and coefficient of variation of the traced limit in `[a, b)`.
    pub fn limit_mean_cv(&self, a: f64, b: f64) -> (f64, f64) {
        let v: Vec<f64> = self
            .trace
            .iter()
            .filter(|p| in_range(p.t, a, b))
            .map(|p| p.limit as f64)
            .collect();
        let n = v.len().max(1) as f64;
        let mean = v.iter().sum::<f64>() / n;
        let var = v.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
        (mean, var.sqrt() / mean)
    }

    /// Samples over answers between the trace points nearest `a` and `b`.
    pub fn sample_yield(&self, a: f64, b: f64) -> f64 {
        let at = |t: f64| {
            self.trace
                .iter()
                .rev()
                .find(|p| p.t <= t)
                .map_or((0, 0), |p| (p.samples, p.answers))
        };
        let (s0, a0) = at(a);
        let (s1, a1) = at(b);
        (s1 - s0) as f64 / (a1 - a0).max(1) as f64
    }
}
