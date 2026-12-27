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
//! Kernel services every subsystem uses: tasks, SMR, extents, index queues, the log, sysctl, reboot and the console printf (the kernel's groups, 2026-11-26).

// The machine: `machdep.c` and boot(9) (N7.boot9), arm64's, compiled on the arm64 target and,
// for its tests, on an aarch64 host; amd64's go beside them at N10, with the same names.
#[cfg(target_arch = "aarch64")]
pub mod arm64;
#[cfg(target_arch = "aarch64")]
pub mod boot;
pub mod dma_alloc;
pub mod extent;
pub mod idxq;
pub mod init;
pub mod log;
pub mod malloc;
pub mod panic;
pub mod param;
pub mod pool;
pub mod prf;
pub mod reboot;
pub mod smr;
pub mod sysctl;
pub mod sysctl_file;
pub mod task;
pub mod vers;

/// The machine that is built, by function: what the shared code calls a machine's module by.
#[cfg(target_arch = "aarch64")]
pub use self::arm64 as machine;
/* </CODE> */
