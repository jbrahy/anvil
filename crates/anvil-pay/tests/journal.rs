//! The journal. Integration tests, for `CARGO_TARGET_TMPDIR`: nothing is written to the
//! system's temporary directory. The failing disk is tested inside the crate.

use anvil_pay::eth::{Address, Authorization, Hash};
use anvil_pay::journal::{self, Entry, Event, Journal, Outcome, State};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tempfile::TempDir;

/// 2026-12-28 00:00 UTC.
const NOW: u64 = 1_798_416_000;
/// 2027-01-01 00:00 UTC.
const NEXT_MONTH: u64 = 1_798_761_600;
const DAY: u64 = 86_400;
const DECEMBER: &str = "payments-2026-12.jsonl";
const JANUARY: &str = "payments-2027-01.jsonl";
const WALLET: Address = Address([0x11; 20]);
const CHAIN: u64 = 84532;

fn dir() -> TempDir {
    let dir = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    mode(dir.path(), 0o700);
    dir
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn open(dir: &Path, now: u64) -> (Journal, State) {
    Journal::open(dir, WALLET, CHAIN, now).unwrap()
}

fn refused(dir: &Path) -> String {
    Journal::open(dir, WALLET, CHAIN, NOW)
        .err()
        .expect("the start was not refused")
}

fn payer(number: u64) -> Address {
    Address([number as u8 + 1; 20])
}

fn nonce(number: u64) -> Hash {
    [number as u8 + 0x40; 32]
}

fn signed(number: u64, valid_before: u64, reserved: u128) -> Event {
    Event::Signed(Entry {
        number,
        auth: Authorization {
            from: payer(number),
            to: Address([0x22; 20]),
            value: u128::MAX - 1,
            valid_after: 7,
            valid_before,
            nonce: nonce(number),
        },
        instance: [0x33; 32],
        raw: vec![2, number as u8, 0xff],
        hash: [number as u8 + 0x80; 32],
        reserved,
        time: NOW,
    })
}

fn ended(number: u64, how: Outcome, cost: u128) -> Event {
    Event::Ended {
        number,
        hash: [number as u8 + 0x80; 32],
        how,
        cost,
    }
}

fn checked(number: u64) -> Event {
    Event::Final {
        number,
        there: true,
    }
}

/// What `status` sees, which must be of this wallet and chain.
fn read(dir: &Path, now: u64) -> State {
    let (wallet, chain, state) = journal::read(dir, now).unwrap().expect("no journal");
    assert_eq!((wallet, chain), (WALLET, CHAIN));
    state
}

fn has(state: &State, number: u64) -> bool {
    state.find(payer(number), &nonce(number)).is_some()
}

/// Regression caught: a field that a restart loses or changes.
#[test]
fn what_is_written_is_read_back() {
    let dir = dir();
    let (mut journal, state) = open(dir.path(), NOW);
    assert_eq!(state.next_number(), None);
    journal.write(&signed(5, NOW + 60, 100), NOW).unwrap();
    journal.write(&signed(6, NOW + 60, 100), NOW).unwrap();
    let replaced = Event::Replaced {
        number: 5,
        raw: vec![9],
        hash: [9; 32],
        reserved: u128::MAX,
    };
    journal.write(&replaced, NOW + 30).unwrap();
    let cancelled = Event::Cancelled {
        number: 5,
        raw: vec![8],
        hash: [8; 32],
        reserved: 1,
    };
    journal.write(&cancelled, NOW + 60).unwrap();
    journal
        .write(&ended(6, Outcome::Paid, 40), NOW + 61)
        .unwrap();
    journal
        .write(
            &Event::Final {
                number: 6,
                there: false,
            },
            NOW + 62,
        )
        .unwrap();
    drop(journal);

    let file = dir.path().join(DECEMBER);
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    for state in [read(dir.path(), NOW + 63), open(dir.path(), NOW + 63).1] {
        assert_eq!(state.next_number(), Some(7));
        let open: Vec<_> = state.open().collect();
        assert_eq!(open.len(), 1);
        let p = open[0];
        assert_eq!((p.number, p.time, p.instance), (5, NOW, [0x33; 32]));
        assert_eq!(p.auth.value, u128::MAX - 1);
        assert_eq!(p.auth.to, Address([0x22; 20]));
        assert_eq!((p.auth.valid_after, p.auth.valid_before), (7, NOW + 60));
        assert_eq!((p.auth.from, p.auth.nonce), (payer(5), nonce(5)));
        let sent: Vec<_> = p
            .sent
            .iter()
            .map(|s| (s.raw.clone(), s.hash, s.reserved, s.cancel, s.time))
            .collect();
        assert_eq!(
            sent,
            [
                (vec![2, 5, 0xff], [0x85; 32], 100, false, NOW),
                (vec![9], [9; 32], u128::MAX, false, NOW + 30),
                (vec![8], [8; 32], 1, true, NOW + 60),
            ]
        );
        assert_eq!(p.reserved(), u128::MAX);
        let p = state.find(payer(6), &nonce(6)).unwrap();
        let end = p.end.unwrap();
        assert_eq!(
            (end.hash, end.how, end.cost, end.time),
            ([0x86; 32], Outcome::Paid, 40, NOW + 61)
        );
        assert_eq!(p.there, Some(false));
        assert!(state.find(payer(6), &nonce(5)).is_none());
    }
}

/// Regression caught: a crash in the middle of a write that stops the next start, or takes
/// an earlier line with it.
#[test]
fn a_torn_last_line_is_dropped() {
    let dir = dir();
    let file = dir.path().join(DECEMBER);
    let (mut journal, _) = open(dir.path(), NOW);
    let header = fs::read(&file).unwrap().len();
    journal.write(&signed(1, NOW + 60, 100), NOW).unwrap();
    let one = fs::read(&file).unwrap().len();
    journal.write(&signed(2, NOW + 60, 100), NOW).unwrap();
    drop(journal);
    let whole = fs::read(&file).unwrap();

    for cut in 0..whole.len() {
        fs::write(&file, &whole[..cut]).unwrap();
        // A line that lacks only its end is whole: it is kept, never forgotten.
        let second = cut == whole.len() - 1;
        let first = cut >= one - 1;
        // Before the header is whole there is no journal yet.
        let state = journal::read(dir.path(), NOW).unwrap();
        assert_eq!(state.is_none(), cut < header - 1, "{cut}");
        let state = state.map_or_else(State::default, |(_, _, state)| state);
        assert_eq!((has(&state, 1), has(&state, 2)), (first, second), "{cut}");
        assert_eq!(fs::read(&file).unwrap(), whole[..cut], "read changed it");

        let (mut journal, state) = open(dir.path(), NOW);
        assert_eq!((has(&state, 1), has(&state, 2)), (first, second), "{cut}");
        journal.write(&signed(3, NOW + 60, 100), NOW).unwrap();
        drop(journal);
        let state = open(dir.path(), NOW).1;
        assert_eq!(
            (has(&state, 1), has(&state, 2), has(&state, 3)),
            (first, second, true),
            "after a write following a cut at {cut} (header ends at {header})"
        );
    }
}

/// Regression caught: a refused start that leaves the owner to delete the file, and with it
/// the open payments, the day's spending and the blocked payers.
fn says_what_to_do(why: &str) {
    for words in [
        "do not delete or move",
        "keep a copy",
        "wallet's transactions",
        "docs/anvil-pay.md, \"A damaged journal\"",
    ] {
        assert!(why.contains(words), "no {words:?} in: {why}");
    }
}

/// Regression caught: a damaged file read as far as it goes, forgetting a payment that was
/// sent.
#[test]
fn damage_before_the_last_line_stops_the_start() {
    let dir = dir();
    let file = dir.path().join(DECEMBER);
    let (mut journal, _) = open(dir.path(), NOW);
    let header = fs::read(&file).unwrap().len();
    journal.write(&signed(1, NOW + 60, 100), NOW).unwrap();
    let one = fs::read(&file).unwrap().len();
    journal.write(&signed(2, NOW + 60, 100), NOW).unwrap();
    drop(journal);
    let whole = fs::read(&file).unwrap();

    let changed = |at: usize, to: u8| {
        let mut bytes = whole.clone();
        bytes[at] = to;
        bytes
    };
    let cases = [
        ("the header", changed(20, b'!')),
        ("a middle line", changed(header + 20, b'!')),
        ("the whole last line", changed(one + 20, b'!')),
        ("a lost newline", changed(one - 1, b' ')),
        ("the last newline", changed(whole.len() - 1, 0)),
        ("a wrong last line without its newline", {
            let mut bytes = changed(one + 20, b'!');
            bytes.pop();
            bytes
        }),
        ("an empty line", [whole.as_slice(), b"\n"].concat()),
        ("junk", [whole.as_slice(), b"junk\n"].concat()),
        ("a line twice", [whole.as_slice(), &whole[one..]].concat()),
        ("no header", whole[header..].to_vec()),
        ("an end by no transaction of the number", {
            let body = format!(
                r#"{{"t":{NOW},"e":"ended","number":1,"hash":"0x{}","how":"paid","cost":"1"}}"#,
                "77".repeat(32)
            );
            [whole.as_slice(), &journal::frame(body.as_bytes())].concat()
        }),
    ];
    for (name, bytes) in cases {
        fs::write(&file, &bytes).unwrap();
        let why = refused(dir.path());
        assert!(why.contains(DECEMBER), "{name}: {why}");
        assert!(!why.contains("0x"), "{name}: the line is shown: {why}");
        says_what_to_do(&why);
        assert!(journal::read(dir.path(), NOW).is_err(), "{name}");
        assert_eq!(fs::read(&file).unwrap(), bytes, "{name}: changed");
    }
}

/// Regression caught: a new month that starts empty, or a crash or a clock step at its turn
/// that loses payments.
#[test]
fn the_month_turns_with_payments_open() {
    let dir = dir();
    let (old, new) = (dir.path().join(DECEMBER), dir.path().join(JANUARY));
    let (mut journal, _) = open(dir.path(), NOW);
    journal.write(&signed(1, NOW + 60, 100), NOW).unwrap();
    journal.write(&signed(2, NOW + 60, 100), NOW).unwrap();
    journal
        .write(&ended(2, Outcome::Paid, 40), NOW + 1)
        .unwrap();
    journal
        .write(&signed(3, NEXT_MONTH + 60, 100), NEXT_MONTH)
        .unwrap();
    drop(journal);
    let december = fs::read(&old).unwrap();
    let january = fs::read(&new).unwrap();
    let header = january.iter().position(|&b| b == b'\n').unwrap() + 1;

    // The newest file alone is enough.
    fs::remove_file(&old).unwrap();
    let state = open(dir.path(), NEXT_MONTH).1;
    assert!(has(&state, 1) && has(&state, 2) && has(&state, 3));
    assert_eq!(state.next_number(), Some(4));

    // The clock goes back: still the newest file, and no second December.
    let (mut journal, _) = open(dir.path(), NOW + 2);
    journal
        .write(&ended(1, Outcome::Paid, 10), NOW + 2)
        .unwrap();
    drop(journal);
    assert!(!old.exists());
    let state = open(dir.path(), NEXT_MONTH).1;
    assert!(state.open().map(|p| p.number).eq([3]));

    // A crash before the new file's first line was whole. `read` at every byte; a start,
    // which syncs, at every 37th and at the last.
    for cut in 0..header - 1 {
        fs::write(&old, &december).unwrap();
        mode(&old, 0o600);
        fs::write(&new, &january[..cut]).unwrap();
        let state = read(dir.path(), NEXT_MONTH);
        assert!(has(&state, 1) && has(&state, 2), "{cut}");
        if cut % 37 != 0 && cut != header - 2 {
            continue;
        }
        let (mut journal, state) = open(dir.path(), NEXT_MONTH);
        assert!(has(&state, 1) && has(&state, 2), "{cut}");
        assert_eq!(state.next_number(), Some(3), "{cut}");
        journal
            .write(&signed(3, NEXT_MONTH + 60, 100), NEXT_MONTH)
            .unwrap();
        drop(journal);
        let state = open(dir.path(), NEXT_MONTH).1;
        assert!(has(&state, 1) && has(&state, 3), "{cut}");
    }

    // Neither file has a whole first line.
    fs::write(&old, &december[..10]).unwrap();
    fs::write(&new, &january[..10]).unwrap();
    says_what_to_do(&refused(dir.path()));
    fs::write(&old, &december).unwrap();

    // A whole first line that is wrong is damage, not a crash: no going back.
    let mut bytes = january;
    bytes[20] = b'!';
    fs::write(&new, bytes).unwrap();
    assert!(refused(dir.path()).contains(JANUARY));
}

/// Regression caught: the journal of one wallet or chain used to number another's
/// transactions.
#[test]
fn another_wallet_or_chain_is_refused() {
    let dir = dir();
    drop(open(dir.path(), NOW));
    let file = dir.path().join(DECEMBER);
    let mut bytes = fs::read(&file).unwrap();
    bytes.extend_from_slice(b"torn");
    fs::write(&file, &bytes).unwrap();
    for (wallet, chain, word) in [
        (Address([0x12; 20]), CHAIN, "wallet"),
        (WALLET, 8453, "chain"),
    ] {
        let why = Journal::open(dir.path(), wallet, chain, NOW).err().unwrap();
        assert!(why.contains(word), "{why}");
        assert_eq!(fs::read(&file).unwrap(), bytes, "changed");
    }
}

/// Regression caught: two helpers taking the same transaction numbers.
#[test]
fn two_helpers_cannot_share_a_directory() {
    let dir = dir();
    let first = open(dir.path(), NOW);
    assert!(refused(dir.path()).contains("another"));
    // `status` asks while the helper runs.
    read(dir.path(), NOW);
    drop(first);
    open(dir.path(), NOW);
}

/// Regression caught: a payment record that other users of the host can read or replace.
#[test]
fn a_directory_or_file_others_can_read_is_refused() {
    let dir = dir();
    for bits in [0o750, 0o705, 0o770] {
        mode(dir.path(), bits);
        assert!(refused(dir.path()).contains("chmod 700"));
    }
    mode(dir.path(), 0o700);
    drop(open(dir.path(), NOW));
    mode(&dir.path().join(DECEMBER), 0o640);
    assert!(refused(dir.path()).contains("chmod 600"));
}

/// Regression caught: a restart that resets the day's budget, forgets a blocked payer, or
/// lets one provider's absurd receipt use the day up.
#[test]
fn the_day_budget_survives_a_restart() {
    let dir = dir();
    let (mut journal, _) = open(dir.path(), NOW);
    for number in 1..=4 {
        journal.write(&signed(number, NOW + 60, 100), NOW).unwrap();
    }
    let state = open_after(journal, dir.path(), NOW);
    assert_eq!(state.spent_today(NOW), 400);
    // Still open the next day: it will be paid for then.
    assert_eq!(state.spent_today(NOW + DAY), 400);

    let (mut journal, _) = open(dir.path(), NOW);
    let replaced = Event::Replaced {
        number: 1,
        raw: vec![1],
        hash: [1; 32],
        reserved: 150,
    };
    journal.write(&replaced, NOW).unwrap();
    for (number, how, cost) in [
        (1, Outcome::Paid, u128::MAX),
        (2, Outcome::Failed, 30),
        (3, Outcome::UsedElsewhere, 20),
    ] {
        journal.write(&ended(number, how, cost), NOW + 10).unwrap();
        journal.write(&checked(number), NOW + 11).unwrap();
    }
    // Written twice: counted once.
    assert!(
        journal
            .write(&ended(2, Outcome::Failed, 30), NOW + 12)
            .is_err()
    );
    let state = open_after(journal, dir.path(), NOW + 700);
    // Forgotten, and still counted and blocked.
    assert!(!has(&state, 2));
    assert_eq!(state.spent_today(NOW + 700), 100 + 30 + 20 + 100);
    assert_eq!(state.spent_today(NOW + DAY), 100);
    assert!(state.blocked(payer(2), NOW + 700));
    assert!(state.blocked(payer(2), NOW + 10 + 3599));
    assert!(!state.blocked(payer(2), NOW + 10 + 3600));
    assert!(!state.blocked(payer(1), NOW + 700));
    assert!(!state.blocked(payer(3), NOW + 700));

    // And through the turn of a month.
    let (mut journal, _) = open(dir.path(), NOW + 700);
    let last = NEXT_MONTH - 10;
    journal.write(&signed(5, last + 60, 7), last).unwrap();
    journal.write(&ended(5, Outcome::Failed, 6), last).unwrap();
    journal
        .write(&ended(4, Outcome::Paid, 5), NEXT_MONTH)
        .unwrap();
    fs::remove_file(dir.path().join(DECEMBER)).unwrap();
    let state = open_after(journal, dir.path(), NEXT_MONTH);
    assert_eq!(state.spent_today(NEXT_MONTH), 5);
    assert_eq!(state.spent_today(last), 6);
    assert!(state.blocked(payer(5), NEXT_MONTH));
}

fn open_after(journal: Journal, dir: &Path, now: u64) -> State {
    drop(journal);
    open(dir, now).1
}

/// Regression caught: a payment forgotten while anvil may still ask about it, so it could be
/// sent twice, or while it is open or not yet checked.
#[test]
fn entries_go_after_keep_and_not_before() {
    let dir = dir();
    let (mut journal, _) = open(dir.path(), NOW);
    for number in 1..=3 {
        journal.write(&signed(number, NOW + 60, 1), NOW).unwrap();
    }
    for number in [1, 2] {
        journal
            .write(&ended(number, Outcome::Paid, 1), NOW + 1)
            .unwrap();
    }
    journal.write(&checked(1), NOW + 2).unwrap();
    drop(journal);

    let gone = NOW + 60 + journal::KEEP;
    let state = read(dir.path(), gone);
    assert!(has(&state, 1) && has(&state, 2) && has(&state, 3));
    let state = read(dir.path(), gone + 1);
    assert!(!has(&state, 1));
    assert!(has(&state, 2), "not yet checked");
    assert!(state.unchecked().map(|p| p.number).eq([2]));
    let state = read(dir.path(), u64::MAX);
    assert!(has(&state, 3), "still open");
    // Its number is not given out again.
    assert_eq!(state.next_number(), Some(4));
}

/// Regression caught: a line written that the next start refuses, so that one mistake in a
/// caller stops the helper for good.
#[test]
fn an_event_that_does_not_fit_is_not_written() {
    let dir = dir();
    let file = dir.path().join(DECEMBER);
    let (mut journal, _) = open(dir.path(), NOW);
    journal.write(&signed(5, NOW + 60, 1), NOW).unwrap();
    let before = fs::read(&file).unwrap();
    for event in [
        signed(5, NOW + 60, 1),
        signed(4, NOW + 60, 1),
        ended(9, Outcome::Paid, 1),
        // A transaction this number never had.
        Event::Ended {
            number: 5,
            hash: [1; 32],
            how: Outcome::Paid,
            cost: 1,
        },
        checked(5),
    ] {
        let error = journal.write(&event, NOW).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
    assert_eq!(fs::read(&file).unwrap(), before);
    journal.write(&signed(6, NOW + 60, 1), NOW).unwrap();
}

/// Regression caught: a clock that goes back, with a week of later days held, so that the
/// day it now is drops out of the tally as the oldest and the day has no cap.
#[test]
fn a_clock_that_goes_back_keeps_counting_the_day() {
    let dir = dir();
    let (mut journal, mut state) = open(dir.path(), NEXT_MONTH);
    let mut pay = |number: u64, cost: u128, now: u64| {
        for event in [
            signed(number, now + 60, 100),
            ended(number, Outcome::Paid, cost),
        ] {
            journal.write(&event, now).unwrap();
            state.apply(&event, now);
        }
        state.spent_today(now)
    };
    for day in 0..7 {
        assert_eq!(pay(day + 1, 1, NEXT_MONTH + day * DAY), 1);
    }
    assert_eq!(pay(8, 5, NOW), 5);
    assert_eq!(pay(9, 5, NOW), 10);
    drop(journal);
    assert_eq!(open(dir.path(), NOW).1.spent_today(NOW), 10);
}

/// Regression caught: a receipt of the first transaction charged up to what its dearer
/// replacement reserved.
#[test]
fn each_transaction_is_charged_at_its_own_reservation() {
    let dir = dir();
    let (mut journal, _) = open(dir.path(), NOW);
    for number in [1, 2] {
        journal.write(&signed(number, NOW + 60, 100), NOW).unwrap();
        let replaced = Event::Replaced {
            number,
            raw: vec![1],
            hash: [number as u8; 32],
            reserved: 150,
        };
        journal.write(&replaced, NOW).unwrap();
    }
    journal
        .write(&ended(1, Outcome::Paid, u128::MAX), NOW)
        .unwrap();
    assert_eq!(read(dir.path(), NOW).spent_today(NOW), 100 + 150);
    let by_the_replacement = Event::Ended {
        number: 2,
        hash: [2; 32],
        how: Outcome::Paid,
        cost: u128::MAX,
    };
    journal.write(&by_the_replacement, NOW).unwrap();
    drop(journal);
    assert_eq!(read(dir.path(), NOW).spent_today(NOW), 100 + 150);
}

/// Regression caught: `status` showing an empty directory as a journal.
#[test]
fn a_directory_with_no_journal_reads_as_none() {
    let dir = dir();
    assert!(journal::read(dir.path(), NOW).unwrap().is_none());
}
