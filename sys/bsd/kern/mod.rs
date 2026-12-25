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
//! Machine-independent kernel core: OpenBSD `sys/kern/*.c`.
//!
//! Scheduler, processes, synchronisation, VFS glue, syscalls, `printf(9)`/`panic(9)`.
//! `unported` is the project's visible-stub helper (`[[extra]]`); the boot-time checks under
//! feature `qemu` are `kernel::selftest`'s.

#[forbid(unsafe_code)]
pub mod hal_bridges;
pub mod init_main;
#[forbid(unsafe_code)]
pub mod kern_lock;
pub mod kern_rwlock;
#[forbid(unsafe_code)]
pub mod kern_synch;
pub mod kern_sysctl;
/// The kernel's glue of its processes and files, under the path and the name `hal_bridges` has
/// for it (docs/SCAFFOLDING.md; it goes with that file, N9.14).
pub mod proc_glue {
    pub use kernel::Kern as BsdProcGlue;
}
pub mod subr_tree;
#[forbid(unsafe_code)]
pub mod unported;
/* </CODE> */
