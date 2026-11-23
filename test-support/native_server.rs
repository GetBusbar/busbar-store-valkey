// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Native store fixture: a disposable process plus direct client and crash recovery.

#[path = "server.rs"]
mod process;

pub struct Server {
    process: process::Server,
    socket: std::path::PathBuf,
    durable: bool,
    pub conn: redis::Connection,
}

impl std::ops::Deref for Server {
    type Target = process::Server;

    fn deref(&self) -> &Self::Target {
        &self.process
    }
}

impl Server {
    /// An ephemeral server: no RDB, no AOF.
    pub fn start() -> Self {
        Self::configured(false)
    }

    /// A durable server: AOF on, `appendfsync always`, RDB off.
    pub fn durable() -> Self {
        Self::configured(true)
    }

    fn configured(durable: bool) -> Self {
        let (process, conn, socket) = process::Server::configured(durable);
        Self {
            process,
            socket,
            durable,
            conn,
        }
    }

    /// SIGKILL without saving, then restart on the same AOF directory and await replay.
    pub fn crash_restart(&mut self) {
        assert!(
            self.durable,
            "crash_restart proves recovery only on a durable() server"
        );
        self.process.child.kill().unwrap();
        self.process.child.wait().unwrap();
        self.process.child = process::spawn(
            &self.process.path,
            self.process.port,
            &self.socket,
            self.durable,
        )
        .expect("restarted Valkey server");
        self.conn = process::ready(&self.socket).unwrap_or_else(|e| {
            panic!(
                "durable Valkey did not restart on {}: {e}",
                self.process.path.display()
            )
        });
    }
}
