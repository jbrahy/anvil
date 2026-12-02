use std::fs;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use anvil_capacity::{
    Capacity, MemorySource, Refusal, parse_inactive_file, parse_meminfo, tightest_cgroup,
};

const MEMINFO: &str = "MemTotal:       16314916 kB
MemFree:         1203412 kB
MemAvailable:    9876544 kB
Buffers:          312004 kB
Cached:          8123456 kB
";

const SERVICE: &str = "0::/system.slice/anvil.service\n";

fn meminfo(total_kb: u64, available_kb: u64) -> String {
    format!("MemTotal:       {total_kb} kB\nMemFree:  1 kB\nMemAvailable:   {available_kb} kB\n")
}

fn stat(inactive_file: u64) -> String {
    format!("anon 1000\nfile 50000\nactive_file 20000\ninactive_file {inactive_file}\nslab 300\n")
}

/// A fake cgroup v2 tree: `system.slice` and `system.slice/anvil.service`.
fn tree(root: &Path, slice_max: &str, service_max: &str) {
    let service = root.join("system.slice/anvil.service");
    fs::create_dir_all(&service).unwrap();
    fs::write(root.join("system.slice/memory.max"), slice_max).unwrap();
    fs::write(service.join("memory.max"), service_max).unwrap();
}

fn files(dir: &Path, current: u64, inactive_file: u64) {
    fs::write(dir.join("memory.current"), format!("{current}\n")).unwrap();
    fs::write(dir.join("memory.stat"), stat(inactive_file)).unwrap();
}

#[test]
fn parse_meminfo_returns_bytes() {
    assert_eq!(
        parse_meminfo(MEMINFO),
        Some((16314916 * 1024, 9876544 * 1024))
    );
    assert_eq!(
        parse_meminfo("MemTotal:       16314916 kB\nMemFree: 1 kB\n"),
        None
    );
}

#[test]
fn parse_inactive_file_finds_the_line() {
    let text = "anon 1\nactive_file 2\ninactive_file 4096\ninactive_anon 9\n";
    assert_eq!(parse_inactive_file(text), Some(4096));
    assert_eq!(parse_inactive_file("anon 1\n"), None);
}

#[test]
fn tightest_cgroup_walks_to_the_root() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    tree(root, "2147483648\n", "max\n");
    assert_eq!(
        tightest_cgroup(SERVICE, root),
        Some((root.join("system.slice"), 2147483648))
    );
}

#[test]
fn tightest_cgroup_picks_the_smaller_limit() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    tree(root, "2147483648\n", "1073741824\n");
    assert_eq!(
        tightest_cgroup(SERVICE, root),
        Some((root.join("system.slice/anvil.service"), 1073741824))
    );
    tree(root, "536870912\n", "1073741824\n");
    assert_eq!(
        tightest_cgroup(SERVICE, root),
        Some((root.join("system.slice"), 536870912))
    );
}

#[test]
fn tightest_cgroup_without_a_limit_is_none() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    tree(root, "max\n", "max\n");
    assert_eq!(tightest_cgroup(SERVICE, root), None);
    assert_eq!(tightest_cgroup("1:cpu:/x\n", root), None);
}

#[test]
fn detect_at_prefers_the_cgroup() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let max = 2u64 << 30;
    tree(root, &max.to_string(), "max");
    files(&root.join("system.slice"), 1 << 30, 256 << 20);
    let meminfo_path = root.join("meminfo");
    fs::write(&meminfo_path, MEMINFO).unwrap();

    let (src, warning) = MemorySource::detect_at(SERVICE, root, &meminfo_path);
    assert_eq!(warning, None);
    let cap = Capacity::new(None, src);
    let r = cap.report();
    assert_eq!(r.memory_source, "cgroup");
    assert_eq!(r.memory_limit, Some(max));
    assert_eq!(
        r.memory_available,
        Some(max - ((1u64 << 30) - (256u64 << 20)))
    );
    assert_eq!(r.memory_samples, 1, "first sample taken at construction");
    assert_eq!(cap.check(), Ok(()));
}

#[test]
fn a_changed_memory_max_is_seen() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let slice = root.join("system.slice");
    let service = slice.join("anvil.service");
    tree(root, &(2u64 << 30).to_string(), &(4u64 << 30).to_string());
    files(&slice, 1 << 30, 0);
    files(&service, 1 << 30, 0);
    let (src, warning) = MemorySource::detect_at(SERVICE, root, &root.join("meminfo"));
    assert_eq!(warning, None);
    let cap = Capacity::new(None, src);
    assert_eq!(cap.report().memory_limit, Some(2 << 30));

    // Lowered at runtime, rewritten in place: seen after 100 ms.
    fs::write(slice.join("memory.max"), (3u64 << 29).to_string()).unwrap();
    thread::sleep(Duration::from_millis(150));
    let _ = cap.check();
    let r = cap.report();
    assert_eq!(r.memory_limit, Some(3 << 29));
    assert_eq!(r.memory_available, Some((3u64 << 29) - (1 << 30)));

    // `max` read later: that level no longer limits, the service does.
    fs::write(slice.join("memory.max"), "max\n").unwrap();
    thread::sleep(Duration::from_millis(150));
    let _ = cap.check();
    let r = cap.report();
    assert_eq!(r.memory_limit, Some(4 << 30));
    assert_eq!(r.memory_available, Some(3 << 30));
}

#[test]
fn the_level_with_the_least_headroom_wins() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let slice = root.join("system.slice");
    let service = slice.join("anvil.service");
    // The child has the smaller max but plenty of room; the parent is nearly full.
    tree(root, &(4u64 << 30).to_string(), &(2u64 << 30).to_string());
    files(&slice, (7u64 << 29) + (64 << 20), 64 << 20);
    files(&service, 1 << 29, 0);
    let (src, warning) = MemorySource::detect_at(SERVICE, root, &root.join("meminfo"));
    assert_eq!(warning, None);
    let r = Capacity::new(None, src).report();
    assert_eq!(r.memory_source, "cgroup");
    assert_eq!(r.memory_limit, Some(4 << 30));
    assert_eq!(r.memory_available, Some(1 << 29));
}

#[test]
fn detect_at_falls_back_to_the_host() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    tree(root, "max", "max");
    let meminfo_path = root.join("meminfo");
    fs::write(&meminfo_path, MEMINFO).unwrap();

    let (src, warning) = MemorySource::detect_at(SERVICE, root, &meminfo_path);
    assert_eq!(warning, None);
    let r = Capacity::new(None, src).report();
    assert_eq!(r.memory_source, "host");
    assert_eq!(r.memory_limit, Some(16314916 * 1024));
    assert_eq!(r.memory_available, Some(9876544 * 1024));
}

#[test]
fn detect_at_without_any_source_turns_the_check_off() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (src, warning) = MemorySource::detect_at("", root, &root.join("no-meminfo"));
    let warning = warning.expect("a warning");
    assert!(warning.starts_with("memory check off:"), "{warning}");
    let cap = Capacity::new(None, src);
    assert_eq!(cap.report().memory_source, "none");
    for _ in 0..1000 {
        assert_ne!(cap.check(), Err(Refusal::Memory));
    }
}

#[test]
fn refresh_is_single_flight() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let meminfo_path = root.join("meminfo");
    // 8 GiB total, plenty available.
    fs::write(&meminfo_path, meminfo(8 << 20, 4 << 20)).unwrap();
    let (src, _) = MemorySource::detect_at("", root, &meminfo_path);
    let cap = Arc::new(Capacity::new(None, src));
    assert_eq!(cap.check(), Ok(()));

    // Rewritten in place: the held descriptor sees the new content.
    fs::write(&meminfo_path, meminfo(8 << 20, 1024)).unwrap();
    thread::sleep(Duration::from_millis(150));
    assert_eq!(cap.check(), Err(Refusal::Memory));

    // 64 threads on a stale sample: exactly one reads. Repeated so a late
    // thread that wins the lock after a refresh would be caught.
    for _ in 0..20 {
        thread::sleep(Duration::from_millis(150));
        let before = cap.report().memory_samples;
        let barrier = Arc::new(Barrier::new(64));
        let handles: Vec<_> = (0..64)
            .map(|_| {
                let cap = cap.clone();
                let barrier = barrier.clone();
                thread::spawn(move || {
                    barrier.wait();
                    let _ = cap.check();
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(cap.report().memory_samples, before + 1);
    }
}

#[test]
fn a_broken_source_is_read_at_most_once_per_interval() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let meminfo_path = root.join("meminfo");
    fs::write(&meminfo_path, meminfo(8 << 20, 1024)).unwrap();
    let (src, _) = MemorySource::detect_at("", root, &meminfo_path);
    let cap = Capacity::new(None, src);
    assert_eq!(cap.check(), Err(Refusal::Memory));

    // The file stops parsing: the read fails and is recorded as no reading.
    fs::write(&meminfo_path, "garbage\n").unwrap();
    thread::sleep(Duration::from_millis(150));
    let before = cap.report().memory_samples;
    for _ in 0..10_000 {
        assert_eq!(cap.check(), Ok(()), "no reading admits");
    }
    let r = cap.report();
    assert!(r.memory_samples <= before + 2, "{r:?}");
    assert!(r.memory_samples > before, "{r:?}");
    assert_eq!(r.memory_limit, None);
    assert_eq!(r.memory_available, None);
    assert!(
        r.memory_sample_age_ms.is_some(),
        "failed read still stamped"
    );

    // And it recovers once the file reads again.
    fs::write(&meminfo_path, meminfo(8 << 20, 4 << 20)).unwrap();
    thread::sleep(Duration::from_millis(150));
    assert_eq!(cap.check(), Ok(()));
    assert_eq!(cap.report().memory_available, Some(4u64 << 30));
}

#[test]
fn readers_never_see_a_torn_pair() {
    // limit and available always move together: available == limit / 2.
    let (src, fixed) = MemorySource::fixed(2 << 30, 1 << 30);
    let cap = Arc::new(Capacity::new(None, src));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let cap = cap.clone();
            let stop = stop.clone();
            thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let r = cap.report();
                    if let (Some(l), Some(a)) = (r.memory_limit, r.memory_available) {
                        assert_eq!(a * 2, l, "torn pair");
                    }
                }
            })
        })
        .collect();
    for i in 1..=30u64 {
        fixed.set(i << 30, (i << 30) / 2);
        thread::sleep(Duration::from_millis(105));
        let _ = cap.check();
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for r in readers {
        r.join().unwrap();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn detect_reads_this_host() {
    let (src, warning) = MemorySource::detect();
    let r = Capacity::new(None, src).report();
    assert!(
        r.memory_source == "cgroup" || r.memory_source == "host",
        "{r:?} {warning:?}"
    );
    assert!(r.memory_limit.unwrap() > 0);
}

#[cfg(not(target_os = "linux"))]
#[test]
fn detect_is_off_elsewhere() {
    let (src, warning) = MemorySource::detect();
    assert_eq!(warning, None);
    assert_eq!(Capacity::new(None, src).report().memory_source, "none");
}
