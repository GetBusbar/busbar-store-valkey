// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The store's tests drive its argument builders and answer readers with request bytes and a reply, as core and the
//! legacy entries did: these decode the request as the SDK's store adapter does (the budget first, then the views)
//! and copy each answer into the test's reply, record for record.

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::kinds::store::plumbing::{try_decode_commit, CommitErr, PrepareErr};
use busbar_plugin_sdk::records::{Records, Reply, Writer};
use busbar_plugin_sdk::store as wire;
use busbar_plugin_sdk::typed::store::{Read, Rows, Scan, Values};

use super::ValkeyStore;
use crate::resp::Args;

fn copy(bytes: &[u8], out: &mut Reply) -> Result<(), Fail> {
    for rec in Records::new(bytes) {
        let rec = rec?;
        out.put(rec.tag, rec.body)?;
    }
    Ok(())
}

impl ValkeyStore {
    pub(super) fn read_args_bytes(&self, req: &[u8]) -> Result<(Args, usize), Fail> {
        self.within(req.len())?;
        self.read_args(&Read::parse(req)?)
    }

    pub(super) fn scan_args_bytes(&self, req: &[u8]) -> Result<Args, Fail> {
        self.within(req.len())?;
        self.scan_args(&Scan::parse(req)?)
    }

    pub(super) fn commit_args_bytes(&self, req: &[u8], fp: &[u8; 32]) -> Result<Args, Fail> {
        self.within(req.len())?;
        let c = try_decode_commit(Records::new(req)).map_err(|e| match e {
            PrepareErr::Commit(CommitErr::Fault(_)) => Fail::refused(refused::R_INVALID),
            PrepareErr::Allocation => Fail::failed(failed::F_LIMIT),
            PrepareErr::Commit(CommitErr::Refused) => Fail::refused_because(
                refused::R_INVALID,
                "a commit names a slot below 65,536 with a sequence of 1 or more, or the self-fenced slot with 0",
            ),
        })?;
        self.commit_args(&c, req.len(), fp)
    }

    pub(super) fn clock_args_bytes(&self, dataset: &[u8]) -> Result<Args, Fail> {
        let dataset = <[u8; 16]>::try_from(dataset)
            .map_err(|_| Fail::refused_because(refused::R_INVALID, "a dataset is 16 bytes"))?;
        self.clock_args(dataset)
    }

    pub(super) fn read_answer_bytes(
        &self,
        rows: &[&[u8]],
        count: usize,
        out: &mut Reply,
    ) -> Result<(), Fail> {
        let mut values = Values::new();
        self.read_answer(rows, count, &mut values)?;
        copy(values.bytes(), out)
    }

    pub(super) fn scan_answer_bytes(&self, rows: &[&[u8]], out: &mut Reply) -> Result<(), Fail> {
        let mut page = Rows::new();
        self.scan_answer(rows, &mut page)?;
        copy(page.bytes(), out)
    }

    pub(super) fn commit_answer_bytes(&self, rows: &[&[u8]], out: &mut Reply) -> Result<(), Fail> {
        out.put_pod(wire::tag::COMMITTED, &self.commit_answer(rows)?)?;
        Ok(())
    }

    pub(super) fn clock_answer_bytes(&self, rows: &[&[u8]], out: &mut Reply) -> Result<(), Fail> {
        out.put_pod(wire::tag::CLOCK, &self.clock_answer(rows)?)?;
        Ok(())
    }
}
