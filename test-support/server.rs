// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A disposable Valkey server of a test's own, shared by the logic and plugin test binaries.
//! `BUSBAR_V4_TEST_TMP` names the disposable task directory each server lives under (`std::env::temp_dir()` when unset);
//! `BUSBAR_VALKEY_SERVER` names the server binary (`valkey-server` on `PATH` otherwise).
//! Ephemeral servers persist nothing, so their datasets are gone with them. Durable servers run with
//! `--appendonly yes --appendfsync always --save ""` (DES-R-39 P1), the configuration `durability: local`
//! requires. Native client access and crash-restart support live in `native_server.rs`.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub struct Server {
    pub(super) child: Child,
    pub(super) path: PathBuf,
    _socket_directory: std::fs::File,
    pub port: u16,
}

fn server_socket_path(directory: &std::path::Path) -> (PathBuf, std::fs::File) {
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

/// The server process on `path`'s configuration, port, socket and data directory.
pub(super) fn spawn(
    path: &std::path::Path,
    port: u16,
    socket: &std::path::Path,
    durable: bool,
) -> std::io::Result<Child> {
    let binary = std::env::var_os("BUSBAR_VALKEY_SERVER").unwrap_or_else(|| "valkey-server".into());
    let log = || {
        std::fs::File::options()
            .create(true)
            .append(true)
            .open(path.join("server.log"))
    };
    Command::new(binary)
        .arg(path.join("valkey.conf"))
        .args(["--port", &port.to_string(), "--save", ""])
        .args(if durable {
            &["--appendonly", "yes", "--appendfsync", "always"][..]
        } else {
            &["--appendonly", "no"][..]
        })
        .arg("--unixsocket")
        .arg(socket)
        .arg("--dir")
        .arg(path)
        .stdout(Stdio::from(log()?))
        .stderr(Stdio::from(log()?))
        .spawn()
}

/// A connection over the Unix socket once the server answers `PING` (a restarted server answers
/// `LOADING` until its AOF is replayed): about five seconds of 10 ms retries, counted rather than clocked.
pub(super) fn ready(socket: &std::path::Path) -> Result<redis::Connection, redis::RedisError> {
    let client = redis::Client::open(format!("redis+unix://{}", socket.display()))?;
    let mut retries = 0u32;
    loop {
        let attempt = client
            .get_connection()
            .and_then(|mut conn| redis::cmd("PING").query::<String>(&mut conn).map(|_| conn));
        match attempt {
            Ok(conn) => return Ok(conn),
            Err(_) if retries < 500 => {
                retries += 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
}

impl Server {
    /// Start a server and return its ready client and socket address to the caller.
    pub(super) fn configured(durable: bool) -> (Self, redis::Connection, PathBuf) {
        Self::configured_with_port(durable, None)
    }

    fn configured_with_port(
        durable: bool,
        initial_port: Option<u16>,
    ) -> (Self, redis::Connection, PathBuf) {
        let root = std::env::var_os("BUSBAR_V4_TEST_TMP")
            .unwrap_or_else(|| std::env::temp_dir().into_os_string());
        let path = std::path::Path::new(&root).join(format!("server-{}", unique()));
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("valkey.conf"), b"enable-debug-command yes\n").unwrap();
        let (socket, socket_directory) = server_socket_path(&path);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = initial_port.unwrap_or(listener.local_addr().unwrap().port());
        drop(listener);
        let mut child = spawn(&path, port, &socket, durable).expect("disposable Valkey server");
        let conn = match ready(&socket) {
            Ok(conn) => conn,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = std::fs::remove_dir_all(&path);
                panic!("disposable server: {e}");
            }
        };
        (
            Self {
                child,
                path,
                _socket_directory: socket_directory,
                port,
            },
            conn,
            socket,
        )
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

#[test]
fn an_occupied_tcp_port_is_retried_on_loopback() {
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = occupied.local_addr().unwrap().port();
    let (server, mut conn, socket) = Server::configured_with_port(false, Some(port));
    drop(ready(&socket).expect("restart readiness helper still works"));
    assert_ne!(server.port, port);
    assert_eq!(
        redis::cmd("PING").query::<String>(&mut conn).unwrap(),
        "PONG"
    );
    let bind: Vec<String> = redis::cmd("CONFIG")
        .arg(["GET", "bind"])
        .query(&mut conn)
        .unwrap();
    assert_eq!(bind, ["bind", "127.0.0.1"]);
    let client = redis::Client::open(format!("redis://127.0.0.1:{}", server.port)).unwrap();
    let mut tcp = client.get_connection().unwrap();
    assert_eq!(
        redis::cmd("PING").query::<String>(&mut tcp).unwrap(),
        "PONG"
    );
}
