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
//! Group `proc` of `sysdefs`: processes: ids, exec, wait, pledge, futexes, reboot, the system call numbers, sysctl and the machine's sysctl names.

#[forbid(unsafe_code)]
pub mod acct;
#[forbid(unsafe_code)]
pub mod amd64;
#[forbid(unsafe_code)]
pub mod exec;
#[forbid(unsafe_code)]
pub mod exec_elf;
#[forbid(unsafe_code)]
pub mod futex;
#[forbid(unsafe_code)]
pub mod machdep;
#[forbid(unsafe_code)]
pub mod pledge;
#[forbid(unsafe_code)]
pub mod proc_;
#[forbid(unsafe_code)]
pub mod reboot;
#[forbid(unsafe_code)]
pub mod resource;
#[forbid(unsafe_code)]
pub mod sched;
#[forbid(unsafe_code)]
pub mod syscall;
#[forbid(unsafe_code)]
pub mod sysctl;
#[forbid(unsafe_code)]
pub mod unistd;
#[forbid(unsafe_code)]
pub mod wait;
/* </CODE> */
