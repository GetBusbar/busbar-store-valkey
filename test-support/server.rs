// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A disposable Valkey server of a test's own, shared by the logic and plugin test binaries.
//! `BUSBAR_V4_TEST_TMP` names the disposable task directory each server lives under (`std::env::temp_dir()` when unset);
//! `BUSBAR_VALKEY_SERVER` names the server binary (`valkey-server` on `PATH` otherwise).
//! `start()` remains ephemeral. `persistent()` opts into AOF with appendfsync always for
//! process-crash recovery tests; this is not a power-loss or storage-device durability claim.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub struct Server {
    pub child: Child,
    pub path: PathBuf,
    pub socket: PathBuf,
    _socket_directory: std::fs::File,
    pub conn: redis::Connection,
    pub port: u16,
}

pub fn server_socket_path(directory: &std::path::Path) -> (PathBuf, std::fs::File) {
    // Keep the socket in the assigned fixture directory while avoiding Linux's
    // 108-byte sockaddr_un limit under long CI roots. The parent retains this
    // close-on-exec directory fd across server restarts; children do not inherit it.
    let handle = std::fs::File::open(directory).unwrap();
    #[cfg(target_os = "linux")]
    let socket = {
        use std::os::fd::AsRawFd;
        std::path::Path::new("/proc")
            .join(std::process::id().to_string())
            .join("fd")
            .join(handle.as_raw_fd().to_string())
            .join("v.sock")
    };
    #[cfg(not(target_os = "linux"))]
    let socket = directory.join("v.sock");
    (socket, handle)
}

/// A directory name no other server of this or any concurrent test process uses.
fn unique() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        "{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

impl Server {
    pub fn start() -> Self {
        Self::configured(false)
    }

    #[allow(dead_code)] // Shared fixture: only logic tests exercise crash recovery.
    pub fn persistent() -> Self {
        Self::configured(true)
    }

    fn configured(persistent: bool) -> Self {
        let root = std::env::var_os("BUSBAR_V4_TEST_TMP")
            .unwrap_or_else(|| std::env::temp_dir().into_os_string());
        let path = std::path::Path::new(&root).join(format!("server-{}", unique()));
        std::fs::create_dir_all(&path).unwrap();
        let configuration = path.join("valkey.conf");
        std::fs::write(
            &configuration,
            if persistent {
                "enable-debug-command yes\nappendfsync always\n"
            } else {
                "enable-debug-command yes\n"
            },
        )
        .unwrap();
        let (socket, socket_directory) = server_socket_path(&path);
        let binary =
            std::env::var_os("BUSBAR_VALKEY_SERVER").unwrap_or_else(|| "valkey-server".into());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut child = Command::new(binary)
            .arg(&configuration)
            .args([
                "--port",
                &port.to_string(),
                "--save",
                "",
                "--appendonly",
                if persistent { "yes" } else { "no" },
                "--unixsocket",
            ])
            .arg(&socket)
            .arg("--dir")
            .arg(&path)
            .stdout(Stdio::from(
                std::fs::File::create(path.join("server.log")).unwrap(),
            ))
            .stderr(Stdio::from(
                std::fs::File::options()
                    .append(true)
                    .open(path.join("server.log"))
                    .unwrap(),
            ))
            .spawn()
            .expect("disposable Valkey server");
        let client = redis::Client::open(format!("redis+unix://{}", socket.display())).unwrap();
        // About five seconds of 10 ms retries, counted rather than clocked.
        let mut retries = 0u32;
        let conn = loop {
            match client.get_connection() {
                Ok(c) => break c,
                Err(_) if retries < 500 => {
                    retries += 1;
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = std::fs::remove_dir_all(&path);
                    panic!("disposable server: {e}");
                }
            }
        };
        Self {
            child,
            path,
            socket,
            _socket_directory: socket_directory,
            conn,
            port,
        }
    }
    /// Kill without a graceful save, then reopen the exact AOF directory and socket.
    #[allow(dead_code)] // Shared fixture: only logic tests exercise crash recovery.
    pub fn crash_restart(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        let binary =
            std::env::var_os("BUSBAR_VALKEY_SERVER").unwrap_or_else(|| "valkey-server".into());
        self.child = Command::new(binary)
            .arg(self.path.join("valkey.conf"))
            .args([
                "--port",
                &self.port.to_string(),
                "--save",
                "",
                "--appendonly",
                "yes",
                "--unixsocket",
            ])
            .arg(&self.socket)
            .arg("--dir")
            .arg(&self.path)
            .stdout(Stdio::from(
                std::fs::File::options()
                    .append(true)
                    .open(self.path.join("server.log"))
                    .unwrap(),
            ))
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let client =
            redis::Client::open(format!("redis+unix://{}", self.socket.display())).unwrap();
        for _ in 0..500 {
            if let Ok(mut conn) = client.get_connection() {
                if redis::cmd("PING").query::<String>(&mut conn).is_ok() {
                    self.conn = conn;
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("persistent Valkey did not restart: {}", self.path.display());
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!(
                "failed native server evidence retained: {}",
                self.path.display()
            );
        } else {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}
