//! How the admin socket appears on disk, watched from another thread while it is created.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Security. Regression that fails it: the socket is bound at its final path and chmodded
/// afterwards, so it is briefly reachable with the umask's mode.
#[test]
fn admin_socket_never_visible_with_looser_mode() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("admin.sock");
    let config = dir.path().join("anvil.toml");
    std::fs::write(
        &config,
        "[[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\n",
    )
    .unwrap();
    let loose = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let watch = {
        let (path, loose, seen, stop) = (socket.clone(), loose.clone(), seen.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if let Ok(m) = std::fs::symlink_metadata(&path) {
                    seen.fetch_add(1, Ordering::Relaxed);
                    if m.permissions().mode() & 0o7777 != 0o600 {
                        loose.store(true, Ordering::Relaxed);
                    }
                }
            }
        })
    };
    // The directory the socket is made in is the owner's alone from the moment it exists.
    let private = Arc::new(AtomicUsize::new(0));
    let open = Arc::new(AtomicBool::new(false));
    let watch_private = {
        let (parent, private, open, stop) = (
            dir.path().to_path_buf(),
            private.clone(),
            open.clone(),
            stop.clone(),
        );
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                for e in std::fs::read_dir(&parent).unwrap().flatten() {
                    if e.file_name().as_encoded_bytes().starts_with(b".a")
                        && let Ok(m) = std::fs::symlink_metadata(e.path())
                    {
                        private.fetch_add(1, Ordering::Relaxed);
                        if m.permissions().mode() & 0o077 != 0 {
                            open.store(true, Ordering::Relaxed);
                        }
                    }
                }
            }
        })
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let loaded = anvil_config::load(&config).unwrap();
        let policy = anvil_policy::Policy::compile(&loaded).unwrap();
        let reload = anvil::ReloadHandle::new(&loaded, policy, None).unwrap();
        let log = anvil::AccessLog::new(Box::new(std::io::sink()));
        for _ in 0..500 {
            let server = anvil::admin_listen(&socket, None, reload.clone(), log.clone())
                .await
                .unwrap();
            drop(server);
            std::fs::remove_file(&socket).unwrap();
        }
    });
    stop.store(true, Ordering::Relaxed);
    watch.join().unwrap();
    assert!(
        seen.load(Ordering::Relaxed) > 0,
        "the socket was never seen"
    );
    assert!(!loose.load(Ordering::Relaxed), "a looser mode was visible");
    watch_private.join().unwrap();
    assert!(
        private.load(Ordering::Relaxed) > 0,
        "the private directory was never seen"
    );
    assert!(
        !open.load(Ordering::Relaxed),
        "the private directory was open to others"
    );
}
