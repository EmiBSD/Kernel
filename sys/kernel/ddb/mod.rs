/* <LICENSES> */
/*
 * Copyright (c) 2026 Emilio Navarrete Lineros <enavarre@outlook.com>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
/* </LICENSES> */

/* <CODE> */
//! ddb(4), the kernel debugger: `sys/ddb/`, and each machine's half of it.
//!
//! [`var::Ddb`] holds what the debugger keeps, [`machine`] is how a CPU enters and leaves it,
//! [`cpus`] whose turn it is, [`trap`] what a trap does, [`command`] the commands. `hal` calls [`machine::KernDebugger`]
//! from its trap code; nothing else of the kernel is called from there.

#[cfg(target_arch = "x86_64")]
pub mod amd64;
#[cfg(target_arch = "aarch64")]
pub mod arm64;
pub mod command;
#[cfg_attr(
    target_arch = "x86_64",
    expect(
        dead_code,
        reason = "amd64 gap N10.4.3: its trap into ddb is the caller"
    )
)]
pub mod cpus;
pub mod expr;
pub mod input;
pub mod lex;
pub mod output;
pub mod peek;
pub mod run;
pub mod trap;
pub mod usrreq;
pub mod var;
pub mod variables;

#[cfg(target_arch = "x86_64")]
pub use self::amd64 as machine;
#[cfg(target_arch = "aarch64")]
pub use self::arm64 as machine;
/* </CODE> */
