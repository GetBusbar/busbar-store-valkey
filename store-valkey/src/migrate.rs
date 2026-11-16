// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STORE'S OWN UPGRADE (MIGRATE-ON-BOOT r41 §A9 item 6): its red tests come first; the module
//! itself lands in the next commit.

#[cfg(test)]
#[path = "tests/migrate_tests.rs"]
mod tests;
