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
//! `kernel::api`: the kernel's one door for the ABI (decision 52, the user, 2026-11-26): one
//! plain function per system call, which `abi`'s translations call directly, and nothing of
//! the kernel else is named by `abi` (`cargo xtask abi-check`, R6). The chain is userland ->
//! `abi` -> `kernel` -> `hal`; this crate never names `abi`.
//!
//! The functions are grouped as the kernel's modules are, and as `abi`'s files are:
//! [`proc`] (the processes and the scheduler's calls), [`sig`], [`vm`], [`file`] (pipe(2) and
//! the descriptors), [`event`], [`time`], [`base`] (sysctl(2), sendsyslog(2), reboot(2),
//! getentropy(2)), [`fs`] (the VFS and nfssvc(2)) and [`net`] (the sockets), plus [`nosys`],
//! a number no system call has, and [`syscall_return`], the
//! end of every system call (`mi_syscall_return`), which the ABI calls once it wrote the
//! trapping thread's return registers (decision 53: the per-arch convention is the ABI's).
//!
//! Upstream: sys/sys/syscallargs.h @ 3ce1f3f79392
//! LZ: sys/sys/syscallargs.rs@e8249449d905
//!
//! Every system call has one prologue, [`run`]: the call's own number checked, then
//! `mi_syscall` (the credentials, the `MAP_STACK` check, the pinned system calls, `pledge(2)`,
//! the kernel lock unless the call is `SY_NOLOCK`) on the running thread, around the kernel's
//! function for the call. A function here is that function's name and the arguments, typed as
//! `syscalls.master` declares them and named as it names them, in its order (`cargo xtask
//! gen-syscalls --check`); it decides nothing. A number that no system call has is [`nosys`]'s,
//! through the same prologue, as the C's `sys_nosys` entry.
//!
//! ## Redesign
//! - Decision 22 (N2.4) made this module the kernel's side of `hal::api::KernelApi`: a table
//!   of function pointers the image's boot glue filled with `bsd`'s glue and handed to the
//!   loadable ABI module, so that `abi` named no `kernel`. Decision 47 linked `abi` into the
//!   image; decision 52 drops the table: `abi` depends on `kernel` in Cargo and calls these
//!   functions, so a system call is a direct call where it was an indirect one through the
//!   table, and `hal`'s dispatch point calls `abi`'s handler directly (the trampoline that
//!   looked the table up, `abi_syscall`, is gone).
//! - The 189 typed entries of `KernelApi` (`VmEntries`, `FdEntries`, ..., pipe2 serving two
//!   numbers) were `bsd`'s glue (`native_*` and the `*_ENTRIES` tables of
//!   `sys/kern/pipe_glue.rs`, `vm_bsd.rs`, `kern_descrip.rs`, `kern_event.rs`,
//!   `sys_generic.rs`, `subr_log.rs`, `sys_futex.rs`, `proc_glue.rs`, `kern_sysctl.rs`,
//!   `kern_time.rs`, `kern_sig.rs`, `vfs_syscalls.rs`, `socket_glue.rs`, `kern_xxx.rs`);
//!   they move here as they were, named after their `KernelApi` member (`native_read` is
//!   [`file::read`]), with `bsd`'s `kern_descrip::native` and `vm_bsd`'s `native` as
//!   `native` and `native_rval` over the bridge. Same arguments, same number check, same
//!   return registers (the vm calls and pipe(2) still run the row over registers of their
//!   own), same errno.
//! - N9.9: the functions ran their call's row of `sysent[]`, which `bsd` held, through the
//!   `LegacySyscalls` bridge: the arguments were packed into registers again, and unpacked by
//!   the row's `struct sys_*_args`. The row's few lines are the body here, over typed
//!   arguments, and the table is gone; [`run`] is `mi_syscall` over the kernel's own threads
//!   (`kernel::kern::Kern`) with the flags of `kernel::syscall::flags`.
//! - `<sys/syscallargs.h>`'s `struct sys_*_args`, a register-wide union per argument over the
//!   block of registers, are these functions' parameters: `abi::scarg` reads each argument
//!   from its register by its C type, and `gen-syscalls --check` compares the names and the
//!   order with `syscalls.master`.
//!
//! ## Deviations
//! - `swapctl(2)` is not ported: its number is [`nosys`]'s.

pub mod base;
pub mod event;
pub mod file;
pub mod fs;
pub mod net;
pub mod proc;
pub mod sig;
pub mod time;
pub mod vm;

use core::pin::Pin;

use hal::syscall::{ENOSYS, Register, Rval, SysResult};
use sysdefs::base::errno::Errno;
use sysdefs::proc::syscall::SYS_MAXSYSCALL;

use crate::kern::Kern;
use crate::proc::Thread;
use crate::syscall::flags::FLAGS;
use crate::syscall::{mi_syscall, syscall_lock};

/// `mi_syscall_return`, which the ABI's per-arch handler calls after it wrote the return
/// registers (decision 53), through the kernel's own trap table (`kernel::trap`, decision 56).
pub use crate::trap::syscall_return;

/// System call `want`, entered with number `nr`: `ENOSYS` before anything else when the number
/// is another call's (the ABI's table would have a wrong entry), else `mi_syscall` for the
/// running thread around `body`, the kernel's function for the call over its return registers.
#[inline]
fn run(
    nr: Register,
    want: i32,
    rval: &mut Rval,
    body: impl FnOnce(Pin<&Thread<Kern>>, &mut Rval) -> Result<(), Errno>,
) -> SysResult {
    if nr != want as Register {
        return Err(ENOSYS);
    }
    let lock = syscall_lock(FLAGS[want as usize], nr);
    hal::cpu::thread::with_current::<Thread<Kern>, _>(|p| {
        mi_syscall(p, nr, lock, rval, |rv| body(p, rv))
    })
    .map_err(Errno::as_i32)
}

/// A number that no system call has: `ENOSYS` for one outside the table, which the C's traps
/// refuse before `mi_syscall`, else the prologue and `sys_nosys`, which signals the thread
/// (`SIGSYS`) under the kernel lock and answers `ENOSYS`.
pub fn nosys(nr: Register, rval: &mut Rval) -> SysResult {
    if nr <= 0 || nr >= SYS_MAXSYSCALL as Register {
        return Err(ENOSYS);
    }
    hal::cpu::thread::with_current::<Thread<Kern>, _>(|p| {
        mi_syscall(p, nr, true, rval, |_| Err(crate::sig::nosys(p)))
    })
    .map_err(Errno::as_i32)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    reason = "the test rows fold the number and the arguments into one i32"
)]
mod tests {
    use super::*;
    use sysdefs::proc::syscall::{
        SYS_close, SYS_dup, SYS_getdtablecount, SYS_read, SYS_reboot, SYS_socket,
    };

    /// A function reached with another call's number answers `ENOSYS` before the prologue (no
    /// thread runs here: the prologue would `panic(9)`), and leaves the return registers alone.
    #[test]
    fn a_call_refuses_another_number() {
        let enosys = Err(ENOSYS);
        let mut rval: Rval = [-7, -7];
        let nr = SYS_dup as Register;
        assert_eq!(file::close(nr, 3, &mut rval), enosys);
        assert_eq!(file::read(nr, 3, 0, 0, &mut rval), enosys);
        assert_eq!(file::pwritev(nr, 3, 0, 0, 0, &mut rval), enosys);
        assert_eq!(file::getdtablecount(nr, &mut rval), enosys);
        assert_eq!(file::dup(SYS_close as Register, 3, &mut rval), enosys);
        assert_eq!(
            net::socket(SYS_getdtablecount as Register, 1, 1, 0, &mut rval),
            enosys
        );
        assert_eq!(
            net::recvfrom(SYS_socket as Register, 3, 0, 0, 0, 0, 0, &mut rval),
            enosys
        );
        assert_eq!(net::ypconnect(SYS_socket as Register, 1, &mut rval), enosys);
        assert_eq!(rval, [-7, -7]);
        assert_eq!(base::reboot(SYS_read as Register, 0, &mut rval), enosys);
        assert_eq!(
            base::getentropy(SYS_reboot as Register, 0, 0, &mut rval),
            enosys
        );
        assert_eq!(rval, [-7, -7]);
        assert_eq!(file::pipe2(SYS_read as Register, 0, 0), enosys);
        assert_eq!(vm::munlockall(SYS_read as Register), enosys);
    }

    /// A number outside the table is `ENOSYS` with no prologue, as the C's traps have it: 0,
    /// a negative one and `SYS_MAXSYSCALL`.
    #[test]
    fn a_number_outside_the_table_is_enosys_at_once() {
        let mut rval: Rval = [-7, -7];
        for nr in [0, -1, Register::MIN, SYS_MAXSYSCALL as Register, 100_000] {
            assert_eq!(nosys(nr, &mut rval), Err(ENOSYS), "{nr}");
        }
        assert_eq!(rval, [-7, -7]);
    }
}
/* </TESTS> */
