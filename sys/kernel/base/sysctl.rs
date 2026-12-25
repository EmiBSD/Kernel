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

/*-
 * Copyright (c) 1982, 1986, 1989, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * Mike Karels at Berkeley Software Design, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)kern_sysctl.c	8.4 (Berkeley) 4/14/94
 */
/* </LICENSES> */

/* <CODE> */
//! The sysctl tree's shape (`kern/kern_sysctl.c`): the [`SysctlNode`] a subsystem's
//! `*_sysctl` function is (the C's hand-written dispatch by `name[0]`), the request it
//! answers ([`SysctlReq`]) and the helpers every node is written with (`sysctl_int`,
//! `sysctl_rdint`, `sysctl_string`, `sysctl_rdstruct`, `sysctl_bounded_arr`, ...); the
//! `sysctl(2)` system call ([`sys_sysctl`]) with `sysctl_vslock`, and the `kern` and `hw`
//! trees: the nodes whose state is the kernel's (`kern.proc`, `kern.proc_args`,
//! `kern.proc_cwd`, `kern.securelevel`, `kern.hostname`, `kern.forkstat`, `hw.disknames`,
//! `hw.diskstats`, `hw.cpuspeed`, `hw.battery`, `hw.vendor`, ...) are served here, `kern.file`
//! by [`sysctl_file`](super::sysctl_file), those of the kernel's other modules by theirs, and
//! the few of `bsd` by the [`SysctlNode`]s it registers.
//!
//! Upstream: sys/kern/kern_sysctl.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_sysctl.rs@3c62ede68802
//!
//! ## Redesign
//! - Decision 46 (BRIEF-N4.7-AMEND-46, decision C): each `*_sysctl` the C dispatches by hand
//!   is a `SysctlNode` (`sysctl_tty` is `kernel::tty::TtyNode`), whose `sysctl` takes the
//!   name below the node and the request. The C's `oldp`/`oldlenp`/`newp`/`newlen` are a
//!   [`SysctlReq`] (moved here from `kernel::vm::meter`, which re-exports it): `*oldlenp` is
//!   in and out (a size query passes `oldp` 0 and gets the length back). No node of `kern`
//!   takes the process.
//! - The copy-out is `hal::user::UserPtr`'s (the `UserCopy` bridge), not `bsd`'s `copyout`.
//! - N4.6b, N9.6: the dispatch of `sys_sysctl`, `kern_sysctl` and `hw_sysctl` is the C's
//!   `switch`es, which name the functions and variables of the kernel's modules, as the C
//!   does. A subsystem still in `bsd` registers a [`SysctlNode`] for each of its ids:
//!   `net`, `machdep` and `ddb` ([`register_top`]), `kern.malloc` ([`register_kern`]), and
//!   the variable of `kern.splassert` ([`register_kern_vars`]); one `bridges.toml` row (`SysctlNode`, paid when the last
//!   subsystem moves in). An id nobody registered answers as the C does for a case its
//!   configuration compiled out (`EOPNOTSUPP` at the top and for a leaf, `ENOTDIR` for a
//!   `kern` directory), never a panic.
//! - N9.6: the variables of `conf/param.c` are where they are used: `maxprocess` and
//!   `maxthread` in `kernel::proc`, `utc_offset` in `kernel::time`, `physmem` in
//!   `kernel::vm::page`; `ncpus` is here, with `ncpusfound`, and cpu(4) counts it. The
//!   version strings and the machine's name are [`vers`]'s, which the image hands over once.
//! - The vslock rule is the dispatcher's data, not a node's property: which top-level trees
//!   are vslocked (`vm`, `vfs`, `machdep`, `ddb`; not `kern`, `hw`, `net`), which `kern`
//!   leaves and directories are served without the lock and which inside it (`kern_sysctl`
//!   and `kern_sysctl_dirs` versus `kern_sysctl_locked` and `kern_sysctl_dirs_locked`), which
//!   `hw` leaves take it. The error order is the C's: an unknown top-level id is `EOPNOTSUPP`
//!   before `oldlenp` is read; a `kern` directory outside the unlocked set is vslocked before
//!   it answers `ENOTDIR`.
//! - `sysctl_vslock`/`sysctl_vsunlock` are one value, [`VsLock`]: `sysctl_lock` taken for
//!   writing (its witness), the kernel lock and the wired buffer; its drop is
//!   `sysctl_vsunlock` with the length saved at lock time, on every path (the C's error paths
//!   call it by hand).
//! - `hostname` and `domainname` are `Rwlocked` buffers (the C's `sysctl_lock` alone guards
//!   them; a reader outside `sysctl(2)`, `gethostname`'s NFS and ISO 9660 users, takes the
//!   read side); `disknames` and `diskstats` are `MArray`s owned by the `Rwlocked` state of
//!   `sysctl_disklock` (LZ: two `AtomicPtr`s and their lengths, dereferenced in `unsafe`
//!   blocks), filled from the kernel's disk list (`dev::disk`, N7.1d; the `DiskExport`
//!   bridge to `bsd`'s list is paid).
//! - `hw_vendor`, `hw_prod`, `hw_uuid`, `hw_serial`, `hw_ver` are [`HwString`]s (a `ReadMostly`, the last write wins as the C's assignment) the machine
//!   sets once at attach (LZ: `StaticCell`s read in `unsafe`); `cpu_cpuspeed` is
//!   [`register_cpuspeed`]'s; `cpu_model` is [`set_cpu_model`]'s, which the machine's CPU
//!   driver calls when the boot CPU identifies (N7.2c c2, U31.4: LZ reported `hw.model`
//!   unported, so `sysctl hw.model` failed where OpenBSD answers `ARM Cortex-A72 r0p3`); the
//!   three battery setters are one [`BatteryCharge`] trait over
//!   the knob (decision 46: the C's three entries one driver fills).
//! - `fill_kproc` reads the kernel's process, thread, group, session and credentials; what
//!   `bsd` still owns comes through the glue: its vnode and a CPU's unit
//!   number. The terminal of a session is the kernel's (`s_ttyp`, `kernel::tty`, N4.7b),
//!   read through [`ProcGlue::session_tty`](crate::proc::ProcGlue::session_tty)'s default
//!   (a test glue stands in for a terminal it does not make). `ps_mainproc` is the
//!   process's main-thread slot.
//! - `kern.ttycount` is the kernel's (`kernel::tty::tty_count`, N4.7b) and `kern.tty` is
//!   `kernel::tty::TtyNode`.
//! - `kern.cp_time`, `kern.cp_time2`, `kern.cpustats`, `kern.clockrate`, `hw.smt` and
//!   `hw.blockcpu` are the kernel's own since N9.5 (`bsd`'s registered nodes until then): each
//!   CPU's times are its `kernel::sched::SchedCpu`'s, found by its number, which is its unit.
//! - `kern.file` is [`sysctl_file`](super::sysctl_file)'s since N9.6, which the dispatcher
//!   names.
//! - `kern.timecounter` is `kernel::time::tc::TcNode` and `kern.clockintr`
//!   `kernel::time::clockintr::ClockintrNode` (N4.8a); N4.8a's helpers
//!   (`rdint`, `int_bounded`, `string`, `rdstring`) are this module's.
//! - `fill_kproc` runs under the caller's `ps_mtx` (a `MutexedGuard` it borrows), so the
//!   vmspace reference it takes comes back as a [`KprocVm`] the caller drops after the
//!   guard: the `uvmspace_free` that may tear the space down runs with no mutex held.
//! - `p_tsess` (`PTRTOINT64(tp->t_session)`) is written only when `show_pointers` (the
//!   caller is root), as the C: LZ wrote it for every caller, a kernel address `ps(1)` gave
//!   any user (N4.7 decision 8, the user's).
//! - `sysctl_proc_args` reads the victim through `uvm_io` into an `M_TEMP` `MArray` (LZ: a
//!   raw `malloc` and a slice over it in `unsafe`), the uio a [`UioMove`](crate::file::uio::UioMove)
//!   over that buffer; `sysctl_proc_cwd` builds the path with the kernel's
//!   `vfs_getcwd_common` (`kernel::fs::getcwd`, N5.3; the descriptor glue's `getcwd` until
//!   then).
//!
//! ## Deviations
//! - Every node whose subsystem is not ported reports itself with `unported!` and fails with
//!   `ENOSYS`: `kern.proc_vmmap` after its checks (`fill_vmmap`),
//!   `hw.setperf`/`hw.perfpolicy` (`sched_bsd.c`). `kern.proc_cwd` of a process without a
//!   current directory (none has one before a root file system is mounted) is `ENOENT`.
//! - Options this kernel does not configure are compiled out as in C: `DEBUG_SYSCTL`
//!   (`CTL_DEBUG` is `EOPNOTSUPP`), `SYSVMSG`/`SYSVSEM`/`SYSVSHM` (0), `NDT` (`kern.allowdt`),
//!   `GPROF`, `WITNESS`, `PTRACE` (`kern.global_ptrace`), `KTRACE` (the trace members of
//!   `kinfo_proc` stay zero). `SMALL_KERNEL` is not set.
//! - N4.2 (`kernel::proc`): `sysctl_doproc` reads a process's threads one at a time, by
//!   position, each under the process's `ps_mtx` (dropped for the copyout), where the C
//!   walks `ps_threads` under the kernel lock alone; a thread that joins or leaves between
//!   two reads shifts the positions, as one that exits during the C's copyout sleep would.
//! - `disknames`/`diskstats` are read holding `sysctl_disklock` for reading (the C reads them
//!   after `sysctl_diskinit` let go of it, under the kernel lock); `hw.diskstats` copies at
//!   most the bytes allocated; `sysctl_diskinit` fills at most as many entries as it
//!   allocated (the C trusts `disk_count` to match the list).
//! - `KERN_CPTIME` with no CPU online (which only a host double can produce) leaves the sums
//!   at zero instead of dividing by zero; an empty name (never from
//!   `sys_sysctl`, which wants two components) is `EINVAL`.
//! - N7.12b: `lid_action` ([`LID_ACTION`], arm64's `machdep.c` variable, LZ's static of
//!   `bsd`'s arm64 `machdep.rs`, which re-exports it for its `machdep.lidaction` row) is
//!   here beside `allowpowerdown`: its reader, gpiokeys(4), is the kernel's.

use crate::time::clock::TimespecExt;
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};
use hal::user::AbiBytes;

use hal::bridges::AlreadyRegistered;
use hal::mem::malloc::{M_WAITOK, MArray};
use hal::sync::klock::{self, KernelReader};
use hal::sync::mutex::MutexedGuard;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::{RW_INTR, RawRwlock, Rwlocked, WriteWitness};
use hal::sync::slot::ReadMostly;
use hal::user::{UserPtr, bytes_of};
use hal::vm::param::atop;
use hal::vm::uvmexp::UVMEXP;
use sysdefs::base::errno::Errno;
use sysdefs::base::limits::SHRT_MAX;
use sysdefs::base::param::OpenBSD;
use sysdefs::base::syslimits::{ARG_MAX, NGROUPS_MAX, PATH_MAX};
use sysdefs::base::types::{Dev, Pid};
use sysdefs::dev::disklabel::{MAXPARTITIONS, RAW_PART};
use sysdefs::proc::pledge::PLEDGE_UNVEIL;
use sysdefs::proc::sched::{CPUSTATES, CPUSTATS_ONLINE, Cpustats};
use sysdefs::proc::sysctl::{
    CTL_DDB, CTL_HW, CTL_KERN, CTL_MACHDEP, CTL_MAXID, CTL_MAXNAME, CTL_NET, CTL_VFS, CTL_VM,
    EPROC_CTTY, EPROC_LKUNVEIL, EPROC_UNVEIL, HW_ALLOWPOWERDOWN, HW_BATTERY, HW_BATTERY_CHARGEMODE,
    HW_BATTERY_CHARGESTART, HW_BATTERY_CHARGESTOP, HW_BLOCKCPU, HW_BYTEORDER, HW_CPUSPEED,
    HW_DISKCOUNT, HW_DISKNAMES, HW_DISKSTATS, HW_MACHINE, HW_MODEL, HW_NCPU, HW_NCPUFOUND,
    HW_NCPUONLINE, HW_PAGESIZE, HW_PERFPOLICY, HW_PHYSMEM, HW_PHYSMEM64, HW_POWER, HW_PRODUCT,
    HW_SENSORS, HW_SERIALNO, HW_SETPERF, HW_SMT, HW_UCOMNAMES, HW_USERMEM, HW_USERMEM64, HW_UUID,
    HW_VENDOR, HW_VERSION, KERN_ALLOWKMEM, KERN_ARGMAX, KERN_AUDIO, KERN_AUTOCONF_SERIAL,
    KERN_BOOTTIME, KERN_CACHEPCT, KERN_CCPU, KERN_CLOCKINTR, KERN_CLOCKRATE, KERN_CONSBUF,
    KERN_CONSBUFSIZE, KERN_CONSDEV, KERN_CPTIME, KERN_CPTIME2, KERN_CPUSTATS, KERN_DOMAINNAME,
    KERN_EVCOUNT, KERN_FILE, KERN_FORKSTAT, KERN_FSCALE, KERN_FSYNC, KERN_GLOBAL_PTRACE,
    KERN_HOSTID, KERN_HOSTNAME, KERN_INTRCNT, KERN_JOB_CONTROL, KERN_MALLOCSTATS, KERN_MAXCLUSTERS,
    KERN_MAXFILES, KERN_MAXID, KERN_MAXLOCKSPERUID, KERN_MAXPARTITIONS, KERN_MAXPROC,
    KERN_MAXTHREAD, KERN_MAXVNODES, KERN_MBSTAT, KERN_MSGBUF, KERN_MSGBUFSIZE, KERN_NCHSTATS,
    KERN_NETLIVELOCKS, KERN_NFILES, KERN_NGROUPS, KERN_NOSUIDCOREDUMP, KERN_NPROCS, KERN_NTHREADS,
    KERN_NUMVNODES, KERN_OSRELEASE, KERN_OSREV, KERN_OSTYPE, KERN_OSVERSION, KERN_PFSTATUS,
    KERN_POOL, KERN_POOL_DEBUG, KERN_POSIX1, KERN_PROC, KERN_PROC_ALL, KERN_PROC_ARGS,
    KERN_PROC_ARGV, KERN_PROC_CWD, KERN_PROC_ENV, KERN_PROC_KTHREAD, KERN_PROC_NARGV,
    KERN_PROC_NENV, KERN_PROC_NOBROADCASTKILL, KERN_PROC_PGRP, KERN_PROC_PID, KERN_PROC_RUID,
    KERN_PROC_SESSION, KERN_PROC_SHOW_THREADS, KERN_PROC_TTY, KERN_PROC_UID, KERN_PROC_VMMAP,
    KERN_RAWPARTITION, KERN_SAVED_IDS, KERN_SECURELVL, KERN_SOMAXCONN, KERN_SOMINCONN,
    KERN_STACKGAPRANDOM, KERN_SYSVMSG, KERN_SYSVSEM, KERN_SYSVSHM, KERN_TIMECOUNTER,
    KERN_TIMEOUT_STATS, KERN_TTY, KERN_TTYCOUNT, KERN_UTC_OFFSET, KERN_VERSION, KERN_WATCHDOG,
    KERN_WXABORT, KI_NOCPU, KinfoProc, KinfoVmentry, SYSCTL_INT_READONLY, SysctlBoundedArgs,
};
use sysdefs::proc::unistd::_POSIX_VERSION;
use sysdefs::vm::mman::{PROT_READ, PROT_WRITE};

use crate::assert::kpanic;
use crate::base::vers;
use crate::file::uio::UioMove;
use crate::proc::pledge::pledge_sysctl;
use crate::proc::resource::{RLIMIT_RSS, TU_ITICKS, TU_STICKS, TU_UTICKS, Tusage};
use crate::proc::{
    PS_CONTROLT, PS_EMBRYO, PS_EXITING, PS_INEXEC, PS_NOBROADCASTKILL, PS_PLEDGE, PS_SYSTEM,
    PS_ZOMBIE, ProcGlue, Process, PsMtx, SDEAD, SIDL, SONPROC, SRUN, SSLEEP, SSTOP,
    THREAD_PID_OFFSET, Thread, prfind, suser,
};
use crate::sched::SchedCpu;
use crate::time::{UTC_OFFSET, resettodr};
use crate::vm::map::{VmMap, VmspaceRef};

/// The user side of a sysctl request (`oldp`, `oldlenp`, `newp`, `newlen`).
pub struct SysctlReq<'a> {
    /// `oldp`: where the old value goes (0: nowhere).
    pub oldp: usize,
    /// `*oldlenp`: its room, then the value's length.
    pub oldlenp: &'a mut usize,
    /// `newp`: the new value (0: none).
    pub newp: usize,
    /// `newlen`.
    pub newlen: usize,
}

/// A node of the sysctl tree that answers for the names below it (a `*_sysctl` function of
/// the C: `sysctl_tty`, `sysctl_pty`, ...).
pub trait SysctlNode: Sync {
    /// The request `req` for the name `name` (the part below this node).
    fn sysctl(&self, name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno>;
}

/// `sysctl_rdquad(oldp, oldlenp, newp, val)`: a read-only 64-bit value.
pub fn rdquad(req: &mut SysctlReq<'_>, val: i64) -> Result<(), Errno> {
    rdstruct(req, &val.to_ne_bytes())
}

/// `sysctl_rdstruct(oldp, oldlenp, newp, sp, len)`: a read-only structure's bytes: `ENOMEM`
/// when the room is short, `EPERM` for a new value, the length always given back.
pub fn rdstruct(req: &mut SysctlReq<'_>, sp: &[u8]) -> Result<(), Errno> {
    let len = sp.len();
    if req.oldp != 0 && *req.oldlenp < len {
        return Err(Errno::ENOMEM);
    }
    if req.newp != 0 {
        return Err(Errno::EPERM);
    }
    *req.oldlenp = len;
    if req.oldp != 0 {
        UserPtr::<u8>::new(req.oldp).copyout_slice(sp)?;
    }
    Ok(())
}

/// `sizeof(int)`: the size of every integer leaf.
const INT: usize = size_of::<i32>();

/// The `int` at the user address `newp` (`copyin(newp, &v, sizeof(int))`).
fn copyin_int(newp: usize) -> Result<i32, Errno> {
    UserPtr::<i32>::new(newp).copyin()
}

/// `copyout(&v, oldp, sizeof(int))`.
fn copyout_int(v: i32, oldp: usize) -> Result<(), Errno> {
    UserPtr::<i32>::new(oldp).copyout(&v)
}

/// `sysctl_int_lower`: reads, or writes that lower the value (the C's unsigned comparison:
/// a negative value is the largest).
pub fn int_lower(req: &mut SysctlReq<'_>, valp: &AtomicI32) -> Result<(), Errno> {
    if req.oldp != 0 && *req.oldlenp < INT {
        return Err(Errno::ENOMEM);
    }
    if req.newp != 0 && req.newlen != INT {
        return Err(Errno::EINVAL);
    }
    *req.oldlenp = INT;

    if req.newp != 0 {
        let newval = copyin_int(req.newp)?;
        let mut oldval = valp.load(Ordering::Relaxed);
        loop {
            if (oldval as u32) < (newval as u32) {
                return Err(Errno::EPERM); // do not allow raising
            }
            match valp.compare_exchange(oldval, newval, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(current) => oldval = current,
            }
        }

        if req.oldp != 0 {
            // new value has been set although user gets error
            copyout_int(oldval, req.oldp)?;
        }
    } else if req.oldp != 0 {
        copyout_int(valp.load(Ordering::Relaxed), req.oldp)?;
    }

    Ok(())
}

/// `sysctl_int`: validates parameters and gets the old / sets the new value of an
/// integer-valued sysctl.
pub fn int(req: &mut SysctlReq<'_>, valp: &AtomicI32) -> Result<(), Errno> {
    int_bounded(req, valp, i32::MIN, i32::MAX)
}

/// `sysctl_rdint`: as [`int`], but read-only.
pub fn rdint(req: &mut SysctlReq<'_>, val: i32) -> Result<(), Errno> {
    if req.oldp != 0 && *req.oldlenp < INT {
        return Err(Errno::ENOMEM);
    }
    if req.newp != 0 {
        return Err(Errno::EPERM);
    }
    *req.oldlenp = INT;
    if req.oldp != 0 {
        copyout_int(val, req.oldp)?;
    }
    Ok(())
}

/// `sysctl_securelevel`: `kern.securelevel`, which only init (pid 1, `pid` the caller's
/// process) may lower once raised.
pub fn sysctl_securelevel(req: &mut SysctlReq<'_>, pid: Pid) -> Result<(), Errno> {
    if req.oldp != 0 && *req.oldlenp < INT {
        return Err(Errno::ENOMEM);
    }
    if req.newp != 0 && req.newlen != INT {
        return Err(Errno::EINVAL);
    }
    *req.oldlenp = INT;

    if req.newp != 0 {
        let newval = copyin_int(req.newp)?;
        let mut oldval = SECURELEVEL.load(Ordering::Relaxed);
        loop {
            if (oldval > 0 || newval < -1) && newval < oldval && pid != 1 {
                return Err(Errno::EPERM);
            }
            match SECURELEVEL.compare_exchange(oldval, newval, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => break,
                Err(current) => oldval = current,
            }
        }

        if req.oldp != 0 {
            // new value has been set although user gets error
            copyout_int(oldval, req.oldp)?;
        }
    } else if req.oldp != 0 {
        copyout_int(SECURELEVEL.load(Ordering::Relaxed), req.oldp)?;
    }

    Ok(())
}

/// `sysctl_securelevel_int`: [`rdint`] or [`int`] according to `securelevel`.
pub fn securelevel_int(req: &mut SysctlReq<'_>, valp: &AtomicI32) -> Result<(), Errno> {
    if SECURELEVEL.load(Ordering::Relaxed) > 0 {
        return rdint(req, valp.load(Ordering::Relaxed));
    }
    int(req, valp)
}

/// `sysctl_int_bounded`: read-only or bounded integer values. `minimum > maximum` makes the
/// value read-only; both bounds are inclusive.
pub fn int_bounded(
    req: &mut SysctlReq<'_>,
    valp: &AtomicI32,
    minimum: i32,
    maximum: i32,
) -> Result<(), Errno> {
    // read only
    if req.newp != 0 && minimum > maximum {
        return Err(Errno::EPERM);
    }

    if req.oldp != 0 && *req.oldlenp < INT {
        return Err(Errno::ENOMEM);
    }
    if req.newp != 0 && req.newlen != INT {
        return Err(Errno::EINVAL);
    }
    *req.oldlenp = INT;

    // copyin() may sleep, call it first
    let mut newval = 0;
    if req.newp != 0 {
        newval = copyin_int(req.newp)?;
        // outside limits
        if newval < minimum || maximum < newval {
            return Err(Errno::EINVAL);
        }
    }
    if req.oldp != 0 {
        let oldval = if req.newp != 0 {
            valp.swap(newval, Ordering::Relaxed)
        } else {
            valp.load(Ordering::Relaxed)
        };
        // new value has been set although user gets error
        copyout_int(oldval, req.oldp)?;
    } else if req.newp != 0 {
        valp.store(newval, Ordering::Relaxed);
    }

    Ok(())
}

/// `sysctl_bounded_arr`: an array of read-only or bounded integer values, looked up by the
/// one remaining name component.
pub fn bounded_arr(
    valpp: &[SysctlBoundedArgs],
    name: &[i32],
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    let [mib] = name else {
        return Err(Errno::ENOTDIR);
    };
    match valpp.iter().find(|v| v.mib == *mib) {
        Some(v) => int_bounded(req, v.var, v.minimum, v.maximum),
        None => Err(Errno::EOPNOTSUPP),
    }
}

/// `sysctl_string`: validates parameters and gets the old / sets the new value of a
/// string-valued sysctl. `s` is the variable's whole buffer (`maxlen` in C).
pub fn string(req: &mut SysctlReq<'_>, s: &mut [u8]) -> Result<(), Errno> {
    string_(req, s, false)
}

/// `sysctl_tstring`: as [`string`], but a short `old` buffer gets a truncated,
/// NUL-terminated copy instead of `ENOMEM`.
pub fn tstring(req: &mut SysctlReq<'_>, s: &mut [u8]) -> Result<(), Errno> {
    string_(req, s, true)
}

/// `strlen(s)` of a buffer: up to its first NUL, or all of it.
fn cstrlen(s: &[u8]) -> usize {
    s.iter().position(|&c| c == 0).unwrap_or(s.len())
}

/// `sysctl__string`: the body of [`string`] and [`tstring`].
pub fn string_(req: &mut SysctlReq<'_>, s: &mut [u8], trunc: bool) -> Result<(), Errno> {
    let maxlen = s.len();
    let slen = cstrlen(s);
    let mut len = slen + 1;
    if req.oldp != 0 && *req.oldlenp < len && (!trunc || *req.oldlenp == 0) {
        return Err(Errno::ENOMEM);
    }
    if req.newp != 0 && req.newlen >= maxlen {
        return Err(Errno::EINVAL);
    }
    let mut error = Ok(());
    if req.oldp != 0 {
        if trunc && *req.oldlenp < len {
            len = *req.oldlenp;
            error = UserPtr::<u8>::new(req.oldp).copyout_slice(&s[..len - 1]);
            if error.is_ok() {
                error = UserPtr::<u8>::new(req.oldp + len - 1).copyout_slice(&[0]);
            }
        } else {
            error = copyout_cstr(&s[..slen], req.oldp);
        }
    }
    *req.oldlenp = len;
    if error.is_ok() && req.newp != 0 {
        error = UserPtr::<u8>::new(req.newp).copyin_slice(&mut s[..req.newlen]);
        s[req.newlen] = 0;
    }
    error
}

/// `copyout(str, oldp, strlen(str) + 1)`: the bytes, then the NUL.
fn copyout_cstr(s: &[u8], uaddr: usize) -> Result<(), Errno> {
    UserPtr::<u8>::new(uaddr).copyout_slice(s)?;
    UserPtr::<u8>::new(uaddr + s.len()).copyout_slice(&[0])
}

/// `sysctl_rdstring`: as [`string`], but read-only. `s` ends at its first NUL or at its end.
pub fn rdstring(req: &mut SysctlReq<'_>, s: &[u8]) -> Result<(), Errno> {
    let slen = cstrlen(s);
    let len = slen + 1;
    if req.oldp != 0 && *req.oldlenp < len {
        return Err(Errno::ENOMEM);
    }
    if req.newp != 0 {
        return Err(Errno::EPERM);
    }
    *req.oldlenp = len;
    if req.oldp != 0 {
        copyout_cstr(&s[..slen], req.oldp)?;
    }
    Ok(())
}

/// `sysctl_struct`: validates parameters and gets the old / sets the new value of a
/// structure-valued sysctl. `sp` is the structure's bytes; a new value is copied in whole
/// (`len` bytes, as the C).
pub fn structure(req: &mut SysctlReq<'_>, sp: &mut [u8]) -> Result<(), Errno> {
    let len = sp.len();

    if req.oldp != 0 && *req.oldlenp < len {
        return Err(Errno::ENOMEM);
    }
    if req.newp != 0 && req.newlen > len {
        return Err(Errno::EINVAL);
    }
    let mut error = Ok(());
    if req.oldp != 0 {
        *req.oldlenp = len;
        error = UserPtr::<u8>::new(req.oldp).copyout_slice(sp);
    }
    if error.is_ok() && req.newp != 0 {
        error = UserPtr::<u8>::new(req.newp).copyin_slice(sp);
    }
    error
}

/// `PTRTOINT64(x)` (`<sys/sysctl.h>`): an address as `kinfo_proc` reports it.
fn ptrtoint64<T: ?Sized>(x: &T) -> u64 {
    ptr::from_ref(x).cast::<u8>().addr() as u64
}

/// `MAXHOSTNAMELEN` (`<sys/param.h>`): the size of `hostname` and `domainname`, the NUL
/// included.
pub const MAXHOSTNAMELEN: usize = 256;
/// `KERN_PROCSLOP`: try over estimating by 5 procs.
const KERN_PROCSLOP: usize = 5;
/// `MAXPHYS` (`<sys/param.h>`): the largest raw I/O transfer.
const MAXPHYS: usize = 64 * 1024;
/// `VMMAP_MAXLEN`: arbitrary but reasonable limit for one iteration.
const VMMAP_MAXLEN: usize = MAXPHYS;
/// `MAXPATHLEN` (`<sys/param.h>`).
const MAXPATHLEN: usize = PATH_MAX;
/// `NODEV` (`<sys/param.h>`): a non-existent device.
const NODEV: Dev = -1;
/// `M_TEMP` (`<sys/malloc.h>`): misc temporary data buffers.
pub(crate) const M_TEMP: i32 = 127;
/// `M_SYSCTL` (`<sys/malloc.h>`): sysctl buffers (persistent storage).
pub(crate) const M_SYSCTL: i32 = 11;
/// `sizeof(struct diskstats)` (`<sys/disk.h>`): the bytes of one `hw.diskstats` entry.
pub const DISKSTATS_SIZE: usize = 112;
/// `BYTE_ORDER` (`<machine/endian.h>`): `LITTLE_ENDIAN` (1234) or `BIG_ENDIAN` (4321).
const BYTE_ORDER_C: i32 = if cfg!(target_endian = "little") {
    1234
} else {
    4321
};

/// `sysctl_lock`: avoids too many processes vslocking a large amount of memory at the same
/// time (and serialises every vslocked node: `kern.hostname`, `kern.maxclusters`'s update,
/// the network's `MPSYSCTL`-less protocols).
pub static SYSCTL_LOCK: RawRwlock = RawRwlock::new("sysctllk");

/// `sysctl_disklock` and what it guards: `disknames` and `diskstats` (`M_SYSCTL`), rebuilt
/// by [`sysctl_diskinit`]; `None` until the first call.
static SYSCTL_DISKLOCK: Rwlocked<DiskExports> = Rwlocked::new(
    "sysctldlk",
    DiskExports {
        names: None,
        stats: None,
    },
);

/// The `hw.disknames` string and the `hw.diskstats` array of `sysctl_diskinit`.
struct DiskExports {
    /// `disknames` (`disknameslen` its length).
    names: Option<MArray<u8>>,
    /// `diskstats` (`diskstatslen` its length), [`DISKSTATS_SIZE`] bytes an entry.
    stats: Option<MArray<u8>>,
}

/// `hostname`. Protected by: its lock (and `sysctl_lock` for `kern.hostname`).
pub static HOSTNAME: Rwlocked<[u8; MAXHOSTNAMELEN]> =
    Rwlocked::new("hostname", [0; MAXHOSTNAMELEN]);
/// `hostnamelen`.
pub static HOSTNAMELEN: AtomicI32 = AtomicI32::new(0);
/// `domainname`. Protected by: its lock (and `sysctl_lock` for `kern.domainname`).
pub static DOMAINNAME: Rwlocked<[u8; MAXHOSTNAMELEN]> =
    Rwlocked::new("domainname", [0; MAXHOSTNAMELEN]);
/// `domainnamelen`.
pub static DOMAINNAMELEN: AtomicI32 = AtomicI32::new(0);
/// `hostid`.
pub static HOSTID: AtomicI32 = AtomicI32::new(0);
/// `securelevel`: the system security level (`<sys/systm.h>` explains the levels).
pub static SECURELEVEL: AtomicI32 = AtomicI32::new(0);
/// \[a\] `allowkmem`.
pub static ALLOWKMEM: AtomicI32 = AtomicI32::new(0);
/// `allowpowerdown`: allow the power button to shut the machine down.
pub static ALLOWPOWERDOWN: AtomicI32 = AtomicI32::new(1);
/// `lid_action` (arm64's `machdep.c`, `machdep.lidaction`): what closing the lid does, read
/// by gpiokeys(4): 0 blanks the frame buffer, 1 suspends, 2 hibernates; 1 at boot.
pub static LID_ACTION: AtomicI32 = AtomicI32::new(1);
/// `hw_power`: the machine has wall power.
#[allow(non_upper_case_globals)] // the C's name; `HW_POWER` is the sysctl id
pub static hw_power: AtomicI32 = AtomicI32::new(1);

/// One of the machine's identity strings (`char *hw_vendor`, ...): set at attach, read by
/// `hw.vendor` and its siblings and by the drivers that quirk on them. `write` is the C's
/// assignment, the last one wins (arm64's `mainbus` sets `hw_prod` and `hw_serial` from the
/// FDT, then `smbios` sets them again from the SMBIOS tables; amd64's `bios` then a board
/// quirk), `NULL` included; `read` is the C's read of the pointer. The slot is a
/// [`ReadMostly`]: a reader copies the `&'static` out under a counted borrow, a writer
/// replaces it once no reader is inside.
pub struct HwString(ReadMostly<Option<&'static [u8]>>);

impl HwString {
    /// Unset (`NULL`).
    pub const fn new() -> Self {
        Self(ReadMostly::new(None))
    }

    /// `hw_x = s`.
    pub fn write(&self, s: Option<&'static [u8]>) {
        self.0.replace(s);
    }

    /// `hw_x`: the string, `None` for `NULL`.
    pub fn read(&self) -> Option<&'static [u8]> {
        *self.0.read()
    }
}

impl Default for HwString {
    fn default() -> Self {
        Self::new()
    }
}

/// `hw_vendor`: set by the machine when the firmware names it.
#[allow(non_upper_case_globals)] // the C's name; `HW_VENDOR` is the sysctl id
pub static hw_vendor: HwString = HwString::new();
/// `hw_prod`.
#[allow(non_upper_case_globals)] // the C's name, kept beside `hw_vendor`
pub static hw_prod: HwString = HwString::new();
/// `hw_uuid`.
#[allow(non_upper_case_globals)] // the C's name; `HW_UUID` is the sysctl id
pub static hw_uuid: HwString = HwString::new();
/// `hw_serial`.
#[allow(non_upper_case_globals)] // the C's name, kept beside `hw_vendor`
pub static hw_serial: HwString = HwString::new();
/// `hw_ver`.
#[allow(non_upper_case_globals)] // the C's name, kept beside `hw_vendor`
pub static hw_ver: HwString = HwString::new();

/// `cpu_model`: the machine's CPU model (`hw.model`), a C string of at most 63 bytes
/// (arm64's `char cpu_model[64]`; amd64's is 48 bytes, so its driver passes 47 at most); the
/// empty string until the machine's CPU driver sets it. The last write wins, as the C's
/// `snprintf` into the buffer.
static CPU_MODEL: ReadMostly<[u8; CPU_MODEL_LEN]> = ReadMostly::new([0; CPU_MODEL_LEN]);

/// The size of [`CPU_MODEL`]'s buffer, its terminating NUL included (arm64's).
const CPU_MODEL_LEN: usize = 64;

/// `snprintf(cpu_model, sizeof(cpu_model), ...)` of the machine's CPU driver: `model` (a
/// string without its NUL; cut at its first NUL if it has one) becomes `hw.model`, cut to
/// 63 bytes as the C's `snprintf` cuts it.
pub fn set_cpu_model(model: &[u8]) {
    let len = model
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(model.len())
        .min(CPU_MODEL_LEN - 1);
    let mut buf = [0u8; CPU_MODEL_LEN];
    buf[..len].copy_from_slice(&model[..len]);
    CPU_MODEL.replace(buf);
}

/// `ncpus`: number of CPUs running the kernel (`hw.ncpu`): 1 for the boot CPU, one more for
/// each application processor that cpu(4) attaches.
pub static NCPUS: AtomicI32 = AtomicI32::new(1);

/// `ncpusfound`: number of CPUs we find (`hw.ncpufound`), counted by the machine's root bus
/// as it walks its CPUs (arm64's `mainbus_attach_cpus`, amd64's `bsd` mainbus); 1 until then.
pub static NCPUSFOUND: AtomicI32 = AtomicI32::new(1);

/// `hw_battery_chargemode`.
#[allow(non_upper_case_globals)] // the C's name; `HW_BATTERY_CHARGEMODE` is the sysctl id
pub static hw_battery_chargemode: AtomicI32 = AtomicI32::new(0);
/// `hw_battery_chargestart`.
#[allow(non_upper_case_globals)] // the C's name; `HW_BATTERY_CHARGESTART` is the sysctl id
pub static hw_battery_chargestart: AtomicI32 = AtomicI32::new(0);
/// `hw_battery_chargestop`.
#[allow(non_upper_case_globals)] // the C's name; `HW_BATTERY_CHARGESTOP` is the sysctl id
pub static hw_battery_chargestop: AtomicI32 = AtomicI32::new(0);

/// `int_zero`: morally const, reported by `sysctl_bounded_arr`.
static INT_ZERO: AtomicI32 = AtomicI32::new(0);
/// `int_one`.
static INT_ONE: AtomicI32 = AtomicI32::new(1);
/// `arg_max`.
static ARG_MAX_VAR: AtomicI32 = AtomicI32::new(ARG_MAX as i32);
/// `posix_version`.
static POSIX_VERSION: AtomicI32 = AtomicI32::new(_POSIX_VERSION as i32);
/// `ngroups_max`.
static NGROUPS_MAX_VAR: AtomicI32 = AtomicI32::new(NGROUPS_MAX as i32);
/// `ccpu`, read-only: the scheduler's constant.
static CCPU: AtomicI32 = AtomicI32::new(crate::sched::CCPU as i32);
/// `byte_order`.
static BYTE_ORDER: AtomicI32 = AtomicI32::new(BYTE_ORDER_C);

/// `openbsd`: morally const, as the four below.
static OPENBSD: AtomicI32 = AtomicI32::new(OpenBSD as i32);
/// `maxpartitions`.
static MAXPARTITIONS_VAR: AtomicI32 = AtomicI32::new(MAXPARTITIONS as i32);
/// `raw_part`: the 'c' partition.
static RAW_PART_VAR: AtomicI32 = AtomicI32::new(RAW_PART as i32);
/// `fscale`, read-only: the scheduler's constant.
static FSCALE: AtomicI32 = AtomicI32::new(crate::sched::FSCALE as i32);

/// `kern_vars[]`: the `kern` integers `sysctl_bounded_arr` serves. Two of the C's entries are
/// arms of the dispatcher, whose variables each glue has its own (`maxvnodes`, `tty_count`),
/// and `splassert_ctl` is a subsystem's ([`register_kern_vars`]), searched after this table.
static KERN_VARS: [SysctlBoundedArgs; 27] = [
    SysctlBoundedArgs::readonly(KERN_OSREV, &OPENBSD),
    SysctlBoundedArgs::new(KERN_MAXPROC, &crate::proc::MAXPROCESS, 0, i32::MAX),
    SysctlBoundedArgs::new(KERN_MAXFILES, &crate::file::MAXFILES, 0, i32::MAX),
    SysctlBoundedArgs::readonly(KERN_NFILES, &crate::file::NUMFILES),
    SysctlBoundedArgs::readonly(KERN_ARGMAX, &ARG_MAX_VAR),
    SysctlBoundedArgs::readonly(KERN_POSIX1, &POSIX_VERSION),
    SysctlBoundedArgs::readonly(KERN_NGROUPS, &NGROUPS_MAX_VAR),
    SysctlBoundedArgs::readonly(KERN_JOB_CONTROL, &INT_ONE),
    SysctlBoundedArgs::readonly(KERN_SAVED_IDS, &INT_ONE),
    SysctlBoundedArgs::readonly(KERN_MAXPARTITIONS, &MAXPARTITIONS_VAR),
    SysctlBoundedArgs::readonly(KERN_RAWPARTITION, &RAW_PART_VAR),
    SysctlBoundedArgs::new(KERN_MAXTHREAD, &crate::proc::MAXTHREAD, 0, i32::MAX),
    SysctlBoundedArgs::readonly(KERN_NTHREADS, &crate::proc::fork::NTHREADS),
    SysctlBoundedArgs::new(
        KERN_SOMAXCONN,
        &crate::net::socket::SOMAXCONN_VAR,
        0,
        SHRT_MAX as i32,
    ),
    SysctlBoundedArgs::new(
        KERN_SOMINCONN,
        &crate::net::socket::SOMINCONN_VAR,
        0,
        SHRT_MAX as i32,
    ),
    SysctlBoundedArgs::new(
        KERN_NOSUIDCOREDUMP,
        &crate::proc::coredump::NOSUIDCOREDUMP,
        0,
        3,
    ),
    SysctlBoundedArgs::readonly(KERN_FSYNC, &INT_ONE),
    // SYSVMSG, SYSVSEM, SYSVSHM: not configured.
    SysctlBoundedArgs::readonly(KERN_SYSVMSG, &INT_ZERO),
    SysctlBoundedArgs::readonly(KERN_SYSVSEM, &INT_ZERO),
    SysctlBoundedArgs::readonly(KERN_SYSVSHM, &INT_ZERO),
    SysctlBoundedArgs::readonly(KERN_FSCALE, &FSCALE),
    SysctlBoundedArgs::readonly(KERN_CCPU, &CCPU),
    SysctlBoundedArgs::readonly(KERN_NPROCS, &crate::proc::fork::NPROCESSES),
    SysctlBoundedArgs::new(
        KERN_MAXLOCKSPERUID,
        &crate::fs::lockf::MAXLOCKSPERUID,
        0,
        i32::MAX,
    ),
    SysctlBoundedArgs::new(KERN_WXABORT, &crate::vm::mmap::UVM_WXABORT, 0, 1),
    SysctlBoundedArgs::readonly(KERN_NETLIVELOCKS, &INT_ZERO),
    // KERN_GLOBAL_PTRACE: PTRACE is not configured.
    SysctlBoundedArgs::readonly(KERN_AUTOCONF_SERIAL, &crate::dev::autoconf::AUTOCONF_SERIAL),
];

/// `hw_vars[]`.
static HW_VARS: [SysctlBoundedArgs; 6] = [
    SysctlBoundedArgs::readonly(HW_NCPU, &NCPUS),
    SysctlBoundedArgs::readonly(HW_NCPUFOUND, &NCPUSFOUND),
    SysctlBoundedArgs::readonly(HW_BYTEORDER, &BYTE_ORDER),
    SysctlBoundedArgs::readonly(HW_PAGESIZE, &UVMEXP.pagesize),
    SysctlBoundedArgs::readonly(HW_DISKCOUNT, &crate::dev::disk::DISK_COUNT),
    SysctlBoundedArgs::readonly(HW_POWER, &hw_power),
];

/// A registered node's slot.
type NodeSlot = OnceStatic<&'static dyn SysctlNode>;

/// The top-level nodes of the subsystems still in `bsd` (`net_sysctl`, `cpu_sysctl`,
/// `ddb_sysctl`), by `CTL_*` id.
static TOP: [NodeSlot; CTL_MAXID] = [const { OnceStatic::new() }; CTL_MAXID];
/// The `kern` node of the subsystem still in `bsd` ([`KERN_REGISTERED`]), by `KERN_*` id.
static KERN: [NodeSlot; KERN_MAXID] = [const { OnceStatic::new() }; KERN_MAXID];
/// The `kern_vars[]` entry of `bsd`'s variable, `splassert_ctl`.
static KERN_VARS_EXT: OnceStatic<&'static [SysctlBoundedArgs]> = OnceStatic::new();
/// `cpu_cpuspeed`: the machine's CPU frequency reader, if it has one.
static CPU_CPUSPEED: OnceStatic<CpuSpeedFn> = OnceStatic::new();
/// `int (*)(int *)`: the type of `cpu_cpuspeed`, which stores the CPU's frequency in MHz.
pub type CpuSpeedFn = fn(&mut i32) -> Result<(), Errno>;
/// The battery driver's setters (`hw_battery_set*`).
static BATTERY: OnceStatic<&'static dyn BatteryCharge> = OnceStatic::new();

/// The slot of `id` in `table`, `None` for an id outside it (negative or too large).
fn slot(table: &'static [NodeSlot], id: i32) -> Option<&'static NodeSlot> {
    usize::try_from(id).ok().and_then(|i| table.get(i))
}

/// The node registered for `id` in `table`.
fn node(table: &'static [NodeSlot], id: i32) -> Option<&'static dyn SysctlNode> {
    slot(table, id).and_then(|s| s.get().copied())
}

/// Registers in `table` the node of `id`, once.
fn register(
    table: &'static [NodeSlot],
    id: i32,
    n: &'static dyn SysctlNode,
    what: &'static str,
) -> Result<(), AlreadyRegistered> {
    match slot(table, id) {
        Some(s) => s.set(n).map_err(|_| AlreadyRegistered(what)),
        None => Err(AlreadyRegistered(what)),
    }
}

/// Registers the top-level node `ctl` (`CTL_NET`, `CTL_MACHDEP`, `CTL_DDB`), once; a second
/// registration of an id, or an id the dispatcher serves itself (`CTL_KERN`, `CTL_HW`,
/// `CTL_VM`, `CTL_VFS`) or never consults, is refused.
pub fn register_top(ctl: i32, n: &'static dyn SysctlNode) -> Result<(), AlreadyRegistered> {
    if !matches!(ctl, CTL_NET | CTL_MACHDEP | CTL_DDB) {
        return Err(AlreadyRegistered("SysctlNode (top: not a registered tree)"));
    }
    register(&TOP, ctl, n, "SysctlNode (top)")
}

/// Registers the `kern` node `id` (one of [`KERN_REGISTERED`]), once.
pub fn register_kern(id: i32, n: &'static dyn SysctlNode) -> Result<(), AlreadyRegistered> {
    if !KERN_REGISTERED.contains(&id) {
        return Err(AlreadyRegistered(
            "SysctlNode (kern: not a registered node)",
        ));
    }
    register(&KERN, id, n, "SysctlNode (kern)")
}

/// Registers the `kern_vars[]` entries whose variables are `bsd`'s, once.
pub fn register_kern_vars(t: &'static [SysctlBoundedArgs]) -> Result<(), AlreadyRegistered> {
    KERN_VARS_EXT
        .set(t)
        .map_err(|_| AlreadyRegistered("SysctlNode (kern_vars)"))
}

/// `cpu_cpuspeed = f`: the machine's CPU frequency reader, once.
pub fn register_cpuspeed(f: CpuSpeedFn) -> Result<(), AlreadyRegistered> {
    CPU_CPUSPEED
        .set(f)
        .map_err(|_| AlreadyRegistered("cpu_cpuspeed"))
}

/// One of the three battery knobs of `hw.battery`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatteryKnob {
    /// `chargemode` (-1 inhibit, 0 off, 1 auto).
    ChargeMode,
    /// `chargestart` (percent).
    ChargeStart,
    /// `chargestop` (percent).
    ChargeStop,
}

/// A battery driver's setters (`hw_battery_setchargemode`, `hw_battery_setchargestart`,
/// `hw_battery_setchargestop`): the C's three entries one driver fills, each optional
/// (`qcpas` sets start and stop only).
pub trait BatteryCharge: Sync {
    /// Whether the driver set `knob`'s setter (`hw_battery_set* != NULL`).
    fn has(&self, knob: BatteryKnob) -> bool;
    /// `hw_battery_set*(value)`.
    fn set(&self, knob: BatteryKnob, value: i32) -> Result<(), Errno>;
}

/// Registers the battery driver's setters, once.
pub fn register_battery(b: &'static dyn BatteryCharge) -> Result<(), AlreadyRegistered> {
    BATTERY
        .set(b)
        .map_err(|_| AlreadyRegistered("BatteryCharge"))
}

/// The host tests' reset (`testing.md`'s rule: a global holding kernel memory): the disk
/// exports are forgotten, not freed, since they may be an earlier test's memory, which
/// `setup_real_memory` replaced.
#[cfg(any(test, feature = "doubles"))]
pub fn sysctl_test_reset() {
    let mut d = SYSCTL_DISKLOCK.write();
    core::mem::forget(d.names.take());
    core::mem::forget(d.stats.take());
}

/// `f(hostname)`: the host's name (up to `hostnamelen` bytes are meaningful), under its lock.
pub fn with_hostname<R>(f: impl FnOnce(&[u8]) -> R) -> R {
    f(&*HOSTNAME.read())
}

/// `f(domainname)`, under its lock.
pub fn with_domainname<R>(f: impl FnOnce(&[u8]) -> R) -> R {
    f(&*DOMAINNAME.read())
}

/// `f(&mut hostname)` (`nfs_boot`'s answer from the server), under its lock.
pub fn with_hostname_mut<R>(f: impl FnOnce(&mut [u8; MAXHOSTNAMELEN]) -> R) -> R {
    f(&mut HOSTNAME.write())
}

/// `f(&mut domainname)`, under its lock.
pub fn with_domainname_mut<R>(f: impl FnOnce(&mut [u8; MAXHOSTNAMELEN]) -> R) -> R {
    f(&mut DOMAINNAME.write())
}

/// `sysctl_vslock`'s hold, `sysctl_vsunlock` its drop: `sysctl_lock` taken for writing, the
/// kernel lock, and the user buffer `[addr, addr + len)` wired (when `addr` is not NULL) so
/// that the copies under the lock do not sleep on a fault.
pub struct VsLock {
    /// The wired buffer: the address space, `addr`, the length saved at lock time.
    wired: Option<(VmspaceRef, usize, usize)>,
    /// `sysctl_lock`, released last (`rw_exit_write` after `KERNEL_UNLOCK`).
    _w: WriteWitness<'static>,
}

impl Drop for VsLock {
    /// `sysctl_vsunlock(addr, savelen)`.
    fn drop(&mut self) {
        klock::kernel_assert_locked();
        // The handle is curproc's address space as the C names it (`p->p_vmspace`), not a
        // reference: nothing is given back but the handle.
        if let Some((vm, addr, len)) = self.wired.take() {
            crate::vm::glue::uvm_vsunlock(&vm.vm_map, addr, len);
        }
        klock::kernel_unlock();
    }
}

/// `sysctl_vslock(addr, len)` for the thread `p` (`curproc`): `sysctl_lock` (interruptible),
/// the kernel lock, then the buffer wired unless it would pass `uvmexp.wiredmax` (`ENOMEM`)
/// or `uvm_vslock` fails; on an error nothing is held.
pub fn sysctl_vslock<G: ProcGlue>(p: &Thread<G>, addr: usize, len: usize) -> Result<VsLock, Errno> {
    let w = SYSCTL_LOCK.write_flags(RW_INTR)?;
    klock::kernel_lock();

    let mut wired = None;
    if addr != 0 {
        let held = i64::from(UVMEXP.wired.load(Ordering::Relaxed));
        let max = i64::from(UVMEXP.wiredmax.load(Ordering::Relaxed));
        let res = if atop(len) as i64 > max - held {
            Err(Errno::ENOMEM)
        } else {
            // The process's handle, not a loan of the thread's: the lock keeps it until the
            // buffer is let go.
            match p.process().vmspace_share() {
                Some(vm) => crate::vm::glue::uvm_vslock(
                    &vm.vm_map,
                    addr,
                    len,
                    PROT_READ | PROT_WRITE,
                    Some(&p.p_ru),
                )
                .map(|()| vm),
                // A thread without an address space (a kernel thread) has no user buffer.
                None => Err(Errno::EFAULT),
            }
        };
        match res {
            Ok(vm) => wired = Some((vm, addr, len)),
            Err(e) => {
                klock::kernel_unlock();
                drop(w);
                return Err(e);
            }
        }
    }

    Ok(VsLock { wired, _w: w })
}

/// The top-level trees `sys_sysctl` dispatches (`switch (name[0])`) and whether it vslocks
/// the buffer around them (`dolock`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Top {
    /// `kern_sysctl`, unlocked (its leaves and directories lock themselves).
    Kern,
    /// `hw_sysctl`, unlocked.
    Hw,
    /// `net_sysctl`, unlocked (its protocols lock themselves).
    Net,
    /// `uvm_sysctl`, locked.
    Vm,
    /// `vfs_sysctl`, locked.
    Vfs,
    /// `cpu_sysctl`, locked.
    Machdep,
    /// `ddb_sysctl`, locked.
    Ddb,
}

impl Top {
    /// The tree of `ctl`; `None` for an id the C's `switch` has no case for (`CTL_DEBUG`
    /// without `DEBUG_SYSCTL`, the gaps), or whose subsystem registered no node (a tree
    /// compiled out).
    fn of(ctl: i32) -> Option<Self> {
        let t = match ctl {
            CTL_KERN => return Some(Self::Kern),
            CTL_HW => return Some(Self::Hw),
            CTL_VM => return Some(Self::Vm),
            CTL_VFS => return Some(Self::Vfs),
            CTL_NET => Self::Net,
            CTL_MACHDEP => Self::Machdep,
            CTL_DDB => Self::Ddb,
            _ => return None,
        };
        node(&TOP, ctl).map(|_| t)
    }

    /// `dolock`: the trees served under `sysctl_vslock` (all but `kern`, `hw` and `net`).
    fn dolock(self) -> bool {
        !matches!(self, Self::Kern | Self::Hw | Self::Net)
    }
}

/// `sysctl(2)`: reads and writes the variable `name` (`namelen` components at that user
/// address) names; `old` (with `*oldlenp` bytes of room) receives the old value, `new`
/// (`newlen` bytes) is the value to set. `p` is the calling thread.
pub fn sys_sysctl<G: ProcGlue>(
    p: &Thread<G>,
    name: UserPtr<i32>,
    namelen: u32,
    old: usize,
    oldlenp: UserPtr<usize>,
    new: usize,
    newlen: usize,
) -> Result<(), Errno> {
    if new != 0 {
        suser(p)?;
    }
    // all top-level sysctl names are non-terminal
    let namelen = namelen as usize;
    if !(2..=CTL_MAXNAME).contains(&namelen) {
        return Err(Errno::EINVAL);
    }
    let mut buf = [0i32; CTL_MAXNAME];
    name.copyin_slice(&mut buf[..namelen])?;
    let mib = &buf[..namelen];

    pledge_sysctl(p, mib, new)?;

    let Some(top) = Top::of(mib[0]) else {
        return Err(Errno::EOPNOTSUPP);
    };

    let mut oldlen: usize = 0;
    if !oldlenp.is_null() {
        oldlen = oldlenp.copyin()?;
    }

    let error = {
        let _vs = if top.dolock() {
            Some(sysctl_vslock(p, old, oldlen)?)
        } else {
            None
        };
        let mut req = SysctlReq {
            oldp: old,
            oldlenp: &mut oldlen,
            newp: new,
            newlen,
        };
        top_sysctl(p, top, mib[0], &mib[1..], &mut req)
        // `_vs` drops here: sysctl_vsunlock(old, savelen), on the error path too.
    };

    error?;
    if !oldlenp.is_null() {
        oldlenp.copyout(&oldlen)?;
    }
    Ok(())
}

/// The `(*fn)(&name[1], namelen - 1, ...)` call of `sys_sysctl`: the tree `top` (id `ctl`)
/// for the rest of the name.
fn top_sysctl<G: ProcGlue>(
    p: &Thread<G>,
    top: Top,
    ctl: i32,
    name: &[i32],
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    match top {
        Top::Kern => kern_sysctl(p, name, req),
        Top::Hw => hw_sysctl(p, name, req),
        Top::Vm => crate::vm::meter::uvm_sysctl(p, name, req),
        Top::Vfs => crate::fs::subr::VfsSysctl::<G>::NODE.sysctl(name, req),
        Top::Net | Top::Machdep | Top::Ddb => match node(&TOP, ctl) {
            Some(n) => n.sysctl(name, req),
            None => Err(Errno::EOPNOTSUPP),
        },
    }
}

/// The `kern` node of the subsystem still in `bsd`, served without the vslock: the directory
/// `kern.malloc`.
const KERN_REGISTERED: [i32; 1] = [KERN_MALLOCSTATS];

/// The `kern` integers of `kern_vars[]` that `kern_sysctl` serves without the vslock (the
/// rest of the table, `maxvnodes`, `splassert`, `maxlocksperuid`, is served inside it, by
/// `kern_sysctl_locked`'s `default`).
const KERN_VARS_UNLOCKED: [i32; 28] = [
    KERN_MAXPROC,
    KERN_MAXFILES,
    KERN_NFILES,
    KERN_TTYCOUNT,
    KERN_ARGMAX,
    KERN_POSIX1,
    KERN_NGROUPS,
    KERN_JOB_CONTROL,
    KERN_SAVED_IDS,
    KERN_FSYNC,
    KERN_SYSVMSG,
    KERN_SYSVSEM,
    KERN_SYSVSHM,
    KERN_SOMAXCONN,
    KERN_SOMINCONN,
    KERN_NOSUIDCOREDUMP,
    KERN_WXABORT,
    KERN_NETLIVELOCKS,
    KERN_GLOBAL_PTRACE,
    KERN_AUTOCONF_SERIAL,
    KERN_OSREV,
    KERN_MAXPARTITIONS,
    KERN_RAWPARTITION,
    KERN_MAXTHREAD,
    KERN_NTHREADS,
    KERN_FSCALE,
    KERN_CCPU,
    KERN_NPROCS,
];

/// `sysctl_bounded_arr(kern_vars, nitems(kern_vars), ...)`: the C's one array, a subsystem's
/// registered entry after the kernel's own.
fn kern_vars(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let [mib] = name else {
        return Err(Errno::ENOTDIR);
    };
    let ext: &[SysctlBoundedArgs] = KERN_VARS_EXT.get().copied().unwrap_or(&[]);
    match KERN_VARS.iter().chain(ext).find(|v| v.mib == *mib) {
        Some(v) => int_bounded(req, v.var, v.minimum, v.maximum),
        None => Err(Errno::EOPNOTSUPP),
    }
}

/// `kern_sysctl`: kernel related system variables. The non-terminal nodes first
/// ([`kern_sysctl_dirs`]); then the leaves served without the vslock; then, vslocked, the
/// others ([`kern_sysctl_locked`]).
pub fn kern_sysctl<G: ProcGlue>(
    p: &Thread<G>,
    name: &[i32],
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    let [top, rest @ ..] = name else {
        return Err(Errno::EINVAL);
    };

    // dispatch the non-terminal nodes first
    if !rest.is_empty() {
        return kern_sysctl_dirs(p, *top, rest, req);
    }

    if let Some(r) = kern_leaf_unlocked(p, *top, name, req) {
        return r;
    }

    let _vs = sysctl_vslock(p, req.oldp, *req.oldlenp)?;
    kern_sysctl_locked(p, name, req)
}

/// The first `switch` of `kern_sysctl`: the leaf `id` served without the vslock, or `None`
/// for the ones `kern_sysctl_locked` serves (and for a registered leaf nobody registered:
/// the C's case compiled out, which falls through to the vslocked `default`).
fn kern_leaf_unlocked<G: ProcGlue>(
    p: &Thread<G>,
    id: i32,
    name: &[i32],
    req: &mut SysctlReq<'_>,
) -> Option<Result<(), Errno>> {
    Some(match id {
        KERN_CONSBUF | KERN_MSGBUF => {
            if id == KERN_CONSBUF
                && let Err(e) = suser(p)
            {
                return Some(Err(e));
            }
            let which = if id == KERN_MSGBUF {
                crate::base::log::Buf::Msgbuf
            } else {
                crate::base::log::Buf::Consbuf
            };
            crate::base::log::sysctl_msgbuf(which, req.oldp, req.oldlenp, req.newp)
        }
        KERN_CONSBUFSIZE | KERN_MSGBUFSIZE => {
            let which = if id == KERN_MSGBUFSIZE {
                crate::base::log::Buf::Msgbuf
            } else {
                crate::base::log::Buf::Consbuf
            };
            // deal with cases where the message buffer has become corrupted (ENXIO).
            match crate::base::log::msgbuf_size(which) {
                Ok(bufs) => rdint(req, bufs as i32),
                Err(e) => Err(e),
            }
        }
        // KERN_ALLOWDT: NDT is 0.
        KERN_OSTYPE => rdstring(req, vers::get().ostype.as_bytes()),
        KERN_OSRELEASE => rdstring(req, vers::get().osrelease.as_bytes()),
        KERN_OSVERSION => rdstring(req, vers::get().osversion.as_bytes()),
        KERN_VERSION => rdstring(req, vers::get().version.as_bytes()),
        KERN_NUMVNODES => crate::fs::subr::NumvnodesNode::<G>::NODE.sysctl(&[], req),
        KERN_BOOTTIME => rdstruct(req, crate::time::tc::microboottime().as_bytes()),
        KERN_HOSTID => int(req, &HOSTID),
        KERN_ALLOWKMEM => securelevel_int(req, &ALLOWKMEM),
        KERN_TIMEOUT_STATS => timeout_stats(req),
        KERN_CLOCKRATE => crate::time::clock::sysctl_clockrate(req),
        KERN_CPTIME => cptime::<G>(req),
        KERN_MAXCLUSTERS => maxclusters(req),
        KERN_MBSTAT => mbstat(req),
        KERN_TTYCOUNT => {
            // `kern_vars[]`'s read-only `tty_count`, the kernel's terminals' count
            // (`kernel::tty`, N4.7b): the entry served over a copy of it.
            let count = AtomicI32::new(crate::tty::tty_count::<G>());
            int_bounded(req, &count, SYSCTL_INT_READONLY.0, SYSCTL_INT_READONLY.1)
        }
        _ if KERN_VARS_UNLOCKED.contains(&id) => kern_vars(name, req),
        KERN_POOL_DEBUG => super::pool::sysctl_pool_debug(req),
        _ => return None,
    })
}

/// `timeout_sysctl`: `kern.timeout_stats`, `struct timeoutstat` (twelve `uint64_t` in the
/// C's order) copied under the wheel's lock.
fn timeout_stats(req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let mut status = [[0u8; 8]; 12];
    for (b, v) in status.iter_mut().zip(crate::time::timeout::stats()) {
        *b = v.to_ne_bytes();
    }
    rdstruct(req, status.as_flattened())
}

/// `kern.cp_time`: the online CPUs' `spc_cp_time`, averaged.
fn cptime<G: ProcGlue>(req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let mut cp_time = [0i64; CPUSTATES];
    let mut n = 0;

    for (cpu, spc) in G::sched().cpus() {
        if !crate::sched::cpu_is_online::<G>(cpu) {
            continue;
        }

        n += 1;
        for (sum, t) in cp_time.iter_mut().zip(spc.cp_time()) {
            *sum += t as i64;
        }
    }

    if n > 0 {
        for t in &mut cp_time {
            *t /= n;
        }
    }

    rdstruct(req, bytes_of(&cp_time))
}

/// The CPU a `kern.cp_time2` or `kern.cpustats` name asks for, by its unit number: `ENOTDIR`
/// for a longer name, `ENOENT` for no such CPU.
fn cpu_named<G: ProcGlue>(name: &[i32]) -> Result<(usize, &'static SchedCpu<G>), Errno> {
    let [unit] = *name else {
        return Err(Errno::ENOTDIR);
    };
    usize::try_from(unit)
        .ok()
        .and_then(|n| Some((n, G::sched().cpu(n)?)))
        .ok_or(Errno::ENOENT)
}

/// `sysctl_cptime2`: `kern.cp_time2.<cpu>`.
fn sysctl_cptime2<G: ProcGlue>(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let (_, spc) = cpu_named::<G>(name)?;
    rdstruct(req, bytes_of(&spc.cp_time()))
}

/// `sysctl_cpustats`: `kern.cpustats.<cpu>`, a `struct cpustats`.
fn sysctl_cpustats<G: ProcGlue>(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let (n, spc) = cpu_named::<G>(name)?;
    let cs = Cpustats {
        cs_time: spc.cp_time(),
        cs_flags: if crate::sched::cpu_is_online::<G>(n) {
            CPUSTATS_ONLINE
        } else {
            0
        },
    };
    rdstruct(req, bytes_of(core::slice::from_ref(&cs)))
}

/// `kern.maxclusters`: `nmbclust`, the mbuf clusters' limit; a change is `nmbclust_update`'s,
/// under `sysctl_lock` (`kernel::net::mbuf`, N6.2b).
fn maxclusters(req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let oldval = crate::net::mbuf::nmbclust() as i32;
    let newval = AtomicI32::new(oldval);
    let error = int(req, &newval);
    let newval = newval.into_inner();

    if error.is_ok() && oldval != newval {
        let _w = SYSCTL_LOCK.write();
        return crate::net::mbuf::nmbclust_update(i64::from(newval));
    }

    error
}

/// `kern.mbstat`: `struct mbstat`, the mbuf counters summed over the CPUs
/// (`counters_read(mbstat)`, `kernel::net::mbuf`, N6.2b).
fn mbstat(req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let mbs = crate::net::mbuf::mbstat_read();
    rdstruct(req, bytes_of(core::slice::from_ref(&mbs)))
}

/// `sysctl_utc_offset`: `kern.utc_offset`, in minutes; a change steps the real-time clock by
/// the difference and writes the new time to the chip. The caller holds the vslock, whose
/// kernel lock is `resettodr`'s.
fn sysctl_utc_offset(req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let old_offset_minutes = UTC_OFFSET.load(Ordering::Relaxed) / 60; // seconds -> minutes
    let new_offset_minutes = AtomicI32::new(old_offset_minutes);
    securelevel_int(req, &new_offset_minutes)?;
    let new_offset_minutes = new_offset_minutes.into_inner();
    if !(-24 * 60..=24 * 60).contains(&new_offset_minutes) {
        return Err(Errno::EINVAL);
    }
    if new_offset_minutes == old_offset_minutes {
        return Ok(());
    }

    UTC_OFFSET.store(new_offset_minutes * 60, Ordering::Relaxed); // minutes -> seconds
    let adjustment_seconds = (new_offset_minutes - old_offset_minutes) * 60;

    let mut adjusted = crate::time::tc::nanotime();
    adjusted.tv_sec -= i64::from(adjustment_seconds);
    crate::time::tc::tc_setrealtimeclock(&adjusted);
    resettodr();

    Ok(())
}

/// `kern_sysctl_locked`: the `kern` leaves served under `sysctl_lock`.
fn kern_sysctl_locked<G: ProcGlue>(
    p: &Thread<G>,
    name: &[i32],
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    match name[0] {
        KERN_SECURELVL => sysctl_securelevel(req, p.process().ps_pid),
        KERN_HOSTNAME => {
            let error = tstring(req, &mut *HOSTNAME.write());
            if req.newp != 0 && error.is_ok() {
                HOSTNAMELEN.store(req.newlen as i32, Ordering::Relaxed);
            }
            error
        }
        KERN_DOMAINNAME => {
            let error = if SECURELEVEL.load(Ordering::Relaxed) >= 1
                && DOMAINNAMELEN.load(Ordering::Relaxed) != 0
                && req.newp != 0
            {
                Err(Errno::EPERM)
            } else {
                tstring(req, &mut *DOMAINNAME.write())
            };
            if req.newp != 0 && error.is_ok() {
                DOMAINNAMELEN.store(req.newlen as i32, Ordering::Relaxed);
            }
            error
        }
        KERN_FORKSTAT => rdstruct(req, &forkstat_bytes()),
        KERN_NCHSTATS => crate::fs::cache::NchstatsNode::<G>::NODE.sysctl(&[], req),
        KERN_STACKGAPRANDOM => {
            // Safety harness: the value goes through a copy, which exec checks before it
            // keeps it.
            let stackgap = AtomicI32::new(crate::proc::exec::stackgap_random());
            int(req, &stackgap)?;
            crate::proc::exec::set_stackgap_random(stackgap.into_inner())
        }
        KERN_CACHEPCT => crate::fs::bio::BufcachepercentNode.sysctl(&[], req),
        KERN_PFSTATUS => crate::net::pf::pf_ioctl::pf_sysctl(req),
        KERN_CONSDEV => crate::dev::cons::ConsdevNode.sysctl(&[], req),
        KERN_UTC_OFFSET => sysctl_utc_offset(req),
        // `kern_vars[]`'s `maxvnodes`, the glue's tables' own.
        KERN_MAXVNODES => int_bounded(req, &crate::fs::subr::vfs::<G>().maxvnodes, 0, i32::MAX),
        _ => kern_vars(name, req),
    }
}

/// `struct forkstat` as the C lays it out: four `int`s, then four `uint64_t`.
fn forkstat_bytes() -> [u8; 48] {
    let f = &crate::proc::fork::FORKSTAT;
    let cnt = [
        f.cntfork.load(Ordering::Relaxed),
        f.cntvfork.load(Ordering::Relaxed),
        f.cnttfork.load(Ordering::Relaxed),
        f.cntkthread.load(Ordering::Relaxed),
    ];
    let siz = [
        f.sizfork.load(Ordering::Relaxed),
        f.sizvfork.load(Ordering::Relaxed),
        f.siztfork.load(Ordering::Relaxed),
        f.sizkthread.load(Ordering::Relaxed),
    ];
    let mut fs = [0u8; 48];
    fs[..16].copy_from_slice(bytes_of(&cnt));
    fs[16..].copy_from_slice(bytes_of(&siz));
    fs
}

/// `kern_sysctl_dirs`: the non-terminal `kern` nodes that need no lock, then the others under
/// `sysctl_lock` (a directory id nobody serves is vslocked before it answers `ENOTDIR`).
fn kern_sysctl_dirs<G: ProcGlue>(
    p: &Thread<G>,
    top_name: i32,
    name: &[i32],
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    match top_name {
        KERN_FILE => return super::sysctl_file::sysctl_file(p, name, req),
        KERN_CPTIME2 => return sysctl_cptime2::<G>(name, req),
        KERN_CPUSTATS => return sysctl_cpustats::<G>(name, req),
        KERN_AUDIO => return crate::dev::audio::AudioNode.sysctl(name, req),
        KERN_POOL => return super::pool::sysctl_dopool(name, req),
        KERN_MALLOCSTATS => {
            if let Some(n) = node(&KERN, top_name) {
                return n.sysctl(name, req);
            }
        }
        _ => {}
    }

    let _vs = sysctl_vslock(p, req.oldp, *req.oldlenp)?;
    kern_sysctl_dirs_locked(p, top_name, name, req)
}

/// `kern_sysctl_dirs_locked`.
fn kern_sysctl_dirs_locked<G: ProcGlue>(
    p: &Thread<G>,
    top_name: i32,
    name: &[i32],
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    match top_name {
        KERN_PROC => sysctl_doproc(p, name, req),
        KERN_PROC_ARGS => sysctl_proc_args(p, name, req),
        KERN_PROC_CWD => sysctl_proc_cwd(p, name, req),
        KERN_PROC_NOBROADCASTKILL => sysctl_proc_nobroadcastkill(p, name, req),
        KERN_PROC_VMMAP => sysctl_proc_vmmap(p, name, req),
        // KERN_PROF: GPROF and DDBPROF are not configured. KERN_WITNESSWATCH, KERN_WITNESS:
        // WITNESS is not configured.
        KERN_INTRCNT => crate::dev::evcount::IntrcntNode.sysctl(name, req),
        KERN_WATCHDOG => crate::dev::watchdog::WatchdogNode.sysctl(name, req),
        KERN_EVCOUNT => crate::dev::evcount::EvcountNode.sysctl(name, req),
        KERN_CLOCKINTR => crate::time::clockintr::ClockintrNode.sysctl(name, req),
        KERN_TTY => crate::tty::TtyNode::<G>::NODE.sysctl(name, req),
        KERN_TIMECOUNTER => crate::time::tc::TcNode.sysctl(name, req),
        _ => Err(Errno::ENOTDIR), // overloaded
    }
}

/// `physmem`, in pages (0 before the machine counted it).
pub(crate) fn physmem() -> i64 {
    crate::vm::page::PHYSMEM.load(Ordering::Relaxed) as i64
}

/// `hw_sysctl`: hardware related system variables.
pub fn hw_sysctl<G: ProcGlue>(
    p: &Thread<G>,
    name: &[i32],
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    let Some(&top) = name.first() else {
        return Err(Errno::EINVAL);
    };

    // all sysctl names at this level except sensors and battery are terminal
    if top != HW_SENSORS && top != HW_BATTERY && name.len() != 1 {
        return Err(Errno::ENOTDIR); // overloaded
    }

    let page = hal::arch::current::param::PAGE_SIZE as i64;
    let wired = i64::from(UVMEXP.wired.load(Ordering::Relaxed));

    match top {
        HW_MACHINE => rdstring(req, vers::get().machine.as_bytes()),
        HW_SENSORS => crate::dev::sensors::SensorsNode.sysctl(&name[1..], req),
        HW_MODEL => {
            let model = *CPU_MODEL.read();
            rdstring(req, &model)
        }
        HW_NCPUONLINE => rdint(req, crate::sched::ncpuonline::<G>() as i32),
        // ptoa(physmem): the C's int.
        HW_PHYSMEM => rdint(req, (physmem() * page) as i32),
        HW_USERMEM => rdint(req, ((physmem() - wired) * page) as i32),
        HW_DISKNAMES | HW_DISKSTATS | HW_CPUSPEED | HW_SETPERF | HW_PERFPOLICY | HW_BATTERY
        | HW_ALLOWPOWERDOWN | HW_UCOMNAMES | HW_SMT | HW_BLOCKCPU => {
            let _vs = sysctl_vslock(p, req.oldp, *req.oldlenp)?;
            hw_sysctl_locked::<G>(name, req)
        }
        HW_VENDOR => hw_string(&hw_vendor, req),
        HW_PRODUCT => hw_string(&hw_prod, req),
        HW_VERSION => hw_string(&hw_ver, req),
        HW_SERIALNO => hw_string(&hw_serial, req),
        HW_UUID => hw_string(&hw_uuid, req),
        HW_PHYSMEM64 => rdquad(req, physmem() * page),
        HW_USERMEM64 => rdquad(req, (physmem() - wired) * page),
        _ => bounded_arr(&HW_VARS, name, req),
    }
}

/// The `HW_VENDOR`.. `HW_UUID` cases of `hw_sysctl`: the string, or `EOPNOTSUPP` when the
/// machine recorded none.
fn hw_string(var: &HwString, req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    match var.read() {
        Some(s) => rdstring(req, s),
        None => Err(Errno::EOPNOTSUPP),
    }
}

/// `hw_sysctl_locked`: the `hw` nodes served under `sysctl_lock`.
fn hw_sysctl_locked<G: ProcGlue>(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    match name[0] {
        HW_DISKNAMES => {
            sysctl_diskinit(false)?;
            let d = SYSCTL_DISKLOCK.read();
            rdstring(req, d.names.as_deref().unwrap_or(&[]))
        }
        HW_DISKSTATS => {
            sysctl_diskinit(true)?;
            let d = SYSCTL_DISKLOCK.read();
            let stats = d.stats.as_deref().unwrap_or(&[]);
            let count = crate::dev::disk::disk_count();
            let len = (count * DISKSTATS_SIZE).min(stats.len());
            rdstruct(req, &stats[..len])
        }
        HW_CPUSPEED => {
            let Some(cpu_cpuspeed) = CPU_CPUSPEED.get() else {
                return Err(Errno::EOPNOTSUPP);
            };
            let mut cpuspeed = 0;
            cpu_cpuspeed(&mut cpuspeed)?;
            rdint(req, cpuspeed)
        }
        HW_SETPERF => Err(crate::base::prf::unported!(
            "hw.setperf: sysctl_hwsetperf (sched_bsd.c)"
        )),
        HW_PERFPOLICY => Err(crate::base::prf::unported!(
            "hw.perfpolicy: sysctl_hwperfpolicy (sched_bsd.c)"
        )),
        HW_ALLOWPOWERDOWN => securelevel_int(req, &ALLOWPOWERDOWN),
        HW_UCOMNAMES => rdstring(req, &crate::dev::usb::ucom::sysctl_ucominit::<G>()),
        HW_SMT => crate::sched::sysctl_hwsmt::<G>(req),
        HW_BLOCKCPU => crate::sched::sysctl_hwblockcpu::<G>(req),
        HW_BATTERY => sysctl_hwbattery(&name[1..], req),
        _ => Err(Errno::EOPNOTSUPP),
    }
}

/// The common body of `sysctl_hwchargemode`, `sysctl_hwchargestart` and
/// `sysctl_hwchargestop`: `EOPNOTSUPP` before anything is copied when the driver has no
/// setter for `knob`.
fn sysctl_hwcharge(
    knob: BatteryKnob,
    var: &AtomicI32,
    minimum: i32,
    maximum: i32,
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    let Some(b) = BATTERY.get().copied().filter(|b| b.has(knob)) else {
        return Err(Errno::EOPNOTSUPP);
    };
    let value = AtomicI32::new(var.load(Ordering::Relaxed));

    int_bounded(req, &value, minimum, maximum)?;

    if req.newp != 0 {
        b.set(knob, value.into_inner())?;
    }
    Ok(())
}

/// `sysctl_hwchargemode`.
pub fn sysctl_hwchargemode(req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    sysctl_hwcharge(BatteryKnob::ChargeMode, &hw_battery_chargemode, -1, 1, req)
}

/// `sysctl_hwchargestart`.
pub fn sysctl_hwchargestart(req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    sysctl_hwcharge(
        BatteryKnob::ChargeStart,
        &hw_battery_chargestart,
        0,
        100,
        req,
    )
}

/// `sysctl_hwchargestop`.
pub fn sysctl_hwchargestop(req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    sysctl_hwcharge(BatteryKnob::ChargeStop, &hw_battery_chargestop, 0, 100, req)
}

/// `sysctl_hwbattery`: the `hw.battery` node.
pub fn sysctl_hwbattery(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let [mib] = name else {
        return Err(Errno::ENOTDIR);
    };

    match *mib {
        HW_BATTERY_CHARGEMODE => sysctl_hwchargemode(req),
        HW_BATTERY_CHARGESTART => sysctl_hwchargestart(req),
        HW_BATTERY_CHARGESTOP => sysctl_hwchargestop(req),
        _ => Err(Errno::EOPNOTSUPP),
    }
}

/// One `snprintf(disknames + l, disknameslen - l, "%s:%s,", name, duid)` of
/// `sysctl_diskinit`, then `l += strlen(disknames + l)`: appends at `l` what fits of the
/// entry, NUL-terminated, and returns the new `l`.
fn diskname_append(buf: &mut [u8], l: usize, name: &[u8], duid: &[u8]) -> usize {
    let Some(avail) = buf.len().checked_sub(l).filter(|&a| a > 0) else {
        return l;
    };
    let mut n = 0;
    for &c in name.iter().chain(b":").chain(duid).chain(b",") {
        if n + 1 >= avail {
            break;
        }
        buf[l + n] = c;
        n += 1;
    }
    buf[l + n] = 0;
    l + n
}

/// `TAILQ_FOREACH(dk, &disklist, dk_link)`: `f` on each attached disk, one list step at a
/// time (`dev::disk::disk_next`).
fn each_disk(mut f: impl FnMut(&crate::dev::disk::Disk)) {
    use crate::dev::disk::disk_next;

    let mut d = disk_next(None);
    while let Some(dk) = d {
        f(&dk);
        d = disk_next(Some(&dk));
    }
}

/// `sysctl_diskinit`: initialises `disknames`/`diskstats` for export by sysctl. If `update`
/// is set, then we simply update the disk statistics information. Under the kernel lock (the
/// caller's vslock).
pub fn sysctl_diskinit(update: bool) -> Result<(), Errno> {
    use crate::dev::disk::{disk_change_take, disk_count, disk_stats, duid_format, duid_iszero};

    klock::kernel_assert_locked();

    let mut d = SYSCTL_DISKLOCK.write_flags(RW_INTR)?;

    let mut changed = false;

    // Run in a loop, disks may change while malloc sleeps.
    while disk_change_take() {
        let mut tlen = 0;
        each_disk(|dk| {
            tlen += dk.name().len();
            tlen += 18; // label uid + separators
        });
        tlen += 1;
        // disk_count may change when malloc sleeps
        let count = disk_count();

        // The sysctl_disklock ensures that no other process can allocate disknames and
        // diskstats while our malloc sleeps.
        d.names = None;
        d.stats = None;
        d.stats = MArray::new(M_SYSCTL, M_WAITOK, count * DISKSTATS_SIZE, |_| 0);
        // disknames[0] = '\0': zeroed.
        d.names = MArray::new(M_SYSCTL, M_WAITOK, tlen, |_| 0);
        changed = true;
    }

    let DiskExports { names, stats } = &mut *d;
    let stats: &mut [u8] = stats.as_deref_mut().unwrap_or(&mut []);
    let mut sdk = stats.as_chunks_mut::<DISKSTATS_SIZE>().0.iter_mut();
    let mut copy_stats = |dk: &crate::dev::disk::Disk| {
        if let Some(dst) = sdk.next() {
            dst.copy_from_slice(disk_stats(dk).as_bytes());
        }
    };
    if changed {
        let names: &mut [u8] = names.as_deref_mut().unwrap_or(&mut []);
        let mut l = 0;
        each_disk(|dk| {
            let uid = dk.uid();
            let duid = (!duid_iszero(&uid)).then(|| duid_format(&uid));
            l = diskname_append(names, l, dk.name(), duid.as_ref().map_or(&[], |d| &d[..]));
            copy_stats(dk);
        });

        // Eliminate trailing comma
        if l != 0 {
            names[l - 1] = 0;
        }
    } else if update {
        // Just update, number of drives hasn't changed
        each_disk(copy_stats);
    }
    Ok(())
}

/// `sysctl_doproc`: the `kern.proc` node, an array of `kinfo_proc` (`name` is op, arg,
/// element size, element count), for the calling thread `p`; under the vslock (the kernel
/// lock: the process lists are read with its reader).
pub fn sysctl_doproc<G: ProcGlue>(
    p: &Thread<G>,
    name: &[i32],
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    let where_ = req.oldp;
    let mut dp = where_;
    let mut buflen = if where_ != 0 { *req.oldlenp } else { 0 };
    let mut needed: usize = 0;

    let [op, arg, elem_size, elem_count] = *name else {
        return Err(Errno::EINVAL);
    };
    if elem_size <= 0 || elem_count < 0 || elem_size as usize > size_of::<KinfoProc>() {
        return Err(Errno::EINVAL);
    }
    let elem_size = elem_size as usize;
    let mut elem_count = elem_count;

    let dothreads = op & KERN_PROC_SHOW_THREADS != 0;
    let op = op & !KERN_PROC_SHOW_THREADS;

    let show_pointers = suser(p).is_ok();

    let mut kproc = hal::user::zeroed::<KinfoProc>();
    // One element's bytes copied out at `dp`.
    let copy = |kproc: &KinfoProc, dp: usize| {
        UserPtr::<u8>::new(dp).copyout_slice(&bytes_of(core::slice::from_ref(kproc))[..elem_size])
    };

    // The lists under the kernel lock's reader (`sysctl_vslock` took the lock and wired the
    // user buffer, so the copyouts do not sleep); a process's threads under its `ps_mtx`, one
    // at a time, its entry filled under the mutex and copied out after it.
    let r = klock::reader();
    let t = G::tables();
    for list in [&t.allprocess, &t.zombprocess] {
        for pr in list.iter(&r) {
            // XXX skip processes in the middle of being created or zapped
            if pr.pgrp(&r).is_none() {
                continue;
            }

            // Skip embryonic processes.
            if pr.ps_flags.load(Ordering::Relaxed) & PS_EMBRYO != 0 {
                continue;
            }

            if !doproc_matches(&r, pr, op, arg)? {
                continue;
            }

            if buflen >= elem_size && elem_count > 0 {
                let vm = {
                    let g = pr.ps_mtx.lock();
                    fill_kproc(&r, pr, &mut kproc, None, show_pointers, &g)
                };
                // uvmspace_free, ps_mtx let go.
                drop(vm);
                copy(&kproc, dp)?;
                dp += elem_size;
                buflen -= elem_size;
                elem_count -= 1;
            }
            needed += elem_size;

            // Skip per-thread entries if not required by op
            if !dothreads {
                continue;
            }

            let mut i = 0;
            loop {
                let (more, vm) = {
                    let g = pr.ps_mtx.lock();
                    match pr.ps_threads.iter(&g).nth(i) {
                        None => (false, None),
                        Some(t) => {
                            let vm = (buflen >= elem_size && elem_count > 0).then(|| {
                                fill_kproc(&r, pr, &mut kproc, Some(t), show_pointers, &g)
                            });
                            (true, vm)
                        }
                    }
                };
                // uvmspace_free, ps_mtx let go.
                drop(vm);
                if !more {
                    break;
                }
                if buflen >= elem_size && elem_count > 0 {
                    copy(&kproc, dp)?;
                    dp += elem_size;
                    buflen -= elem_size;
                    elem_count -= 1;
                }
                needed += elem_size;
                i += 1;
            }
        }
    }

    if where_ != 0 {
        *req.oldlenp = dp - where_;
        if needed > *req.oldlenp {
            return Err(Errno::ENOMEM);
        }
    } else {
        needed += KERN_PROCSLOP * elem_size;
        *req.oldlenp = needed;
    }
    Ok(())
}

/// The `switch (op)` of `sysctl_doproc`: whether `pr` is selected; `EINVAL` for an unknown
/// op.
fn doproc_matches<G: ProcGlue>(
    r: &KernelReader,
    pr: &Process<G>,
    op: i32,
    arg: i32,
) -> Result<bool, Errno> {
    // A process in a list has its pgrp and session until process_zap, and the caller
    // skipped the ones without a pgrp.
    let sess = pr.session(r);
    let flags = pr.ps_flags.load(Ordering::Relaxed);
    Ok(match op {
        // could do this with just a lookup
        KERN_PROC_PID => pr.ps_pid == arg,
        // could do this by traversing pgrp
        KERN_PROC_PGRP => pr.pgid(r) == arg,
        KERN_PROC_SESSION => sess.and_then(crate::proc::Session::leader_pid) == Some(arg),
        KERN_PROC_TTY => {
            flags & PS_CONTROLT != 0
                && sess
                    .and_then(G::session_tty)
                    .is_some_and(|tty| tty.dev == arg as Dev)
        }
        KERN_PROC_UID => pr.ucred().cr_uid.get() == arg as u32,
        KERN_PROC_RUID => pr.ucred().cr_ruid.get() == arg as u32,
        KERN_PROC_ALL => flags & PS_SYSTEM == 0,
        // no filtering
        KERN_PROC_KTHREAD => true,
        _ => return Err(Errno::EINVAL),
    })
}

/// `_getcompatprio` (`<sys/sysctl.h>`): the priority `ps(1)` shows.
fn getcompatprio<G: ProcGlue>(p: &Thread<G>) -> u8 {
    match p.stat() {
        SRUN => p.p_runpri.get(),
        SSLEEP => p.p_slppri.get(),
        _ => p.p_usrpri.get(),
    }
}

/// `W_EXITCODE` (`<sys/wait.h>`).
const fn w_exitcode(ret: u32, sig: i32) -> u32 {
    (ret << 8) | sig as u32
}

/// The vmspace reference [`fill_kproc`] took (`uvmspace_addref`), given back
/// (`uvmspace_free`) when it is dropped. The caller drops it once `ps_mtx` is let go: the
/// last reference's free tears the address space down, which a mutex holder must not do
/// (the C frees after the process's lock is released).
#[must_use = "the vmspace reference is given back when this drops: drop it after ps_mtx"]
pub struct KprocVm(Option<VmspaceRef>);

impl Drop for KprocVm {
    fn drop(&mut self) {
        if let Some(vm) = self.0.take() {
            crate::vm::map::uvmspace_free(vm);
        }
    }
}

/// `fill_kproc`: fills in a `kinfo_proc` for process `pr`, or for its thread `p`, under the
/// kernel lock's reader (`r`) and the process's `ps_mtx` (`g`, the C's `PR_LOCK` taken for
/// the whole fill: the thread list is the mutex's). The kernel addresses (`p_paddr`,
/// `p_fd`, ..., `p_tsess`) only when `show_pointers` (the caller is root). The vmspace
/// reference the fill took comes back as a [`KprocVm`], for the caller to drop after `g`.
pub fn fill_kproc<G: ProcGlue>(
    r: &KernelReader,
    pr: &Process<G>,
    ki: &mut KinfoProc,
    p: Option<&Thread<G>>,
    show_pointers: bool,
    g: &MutexedGuard<'_, PsMtx<G>>,
) -> KprocVm {
    let flags = pr.ps_flags.load(Ordering::Relaxed);
    // The callers skip processes without a pgrp; a group has a session.
    let pg = pr.pgrp(r);
    let s = pg.and_then(|pg| pg.session(r));

    // exiting/zombie process might no longer have VM space.
    let mut vm: Option<VmspaceRef> = None;
    if flags & PS_EXITING == 0 {
        // vm = pr->ps_vmspace; uvmspace_addref(vm): a process that is not exiting holds
        // its vmspace, and the reference keeps it while it is read. The handle is the C's
        // pointer, not a reference: the returned `KprocVm` gives back the one taken here.
        vm.clone_from(&g.vmspace);
        if let Some(vm) = &vm {
            crate::vm::map::uvmspace_addref(vm);
        }
    }

    let tu = Tusage::new();
    let isthread = p.is_some();
    let p: &Thread<G> = if let Some(p) = p {
        crate::proc::resource::tuagg_get_proc(&tu, p);
        p
    } else {
        // p = pr->ps_mainproc: the process's main thread, its slot's, under the
        // caller's ps_mtx (a process keeps it until process_zap).
        let Some(mainp) = pr.main_thread(g) else {
            kpanic(format_args!("fill_kproc: process without a main thread"));
        };
        // tuagg_get_process(&tu, pr), under the caller's ps_mtx.
        tu.clear();
        crate::proc::resource::tuagg_sumup(&tu, &pr.ps_tu);
        for t in pr.ps_threads.iter(g) {
            crate::proc::resource::tuagg_sumup(&tu, &t.p_tu);
        }
        mainp.get_ref()
    };
    let uc = g.ucred();

    // FILL_KPROC(ki, strlcpy, p, pr, pr->ps_ucred, pr->ps_pgrp, p, pr, s, vm,
    //     pr->ps_limit, pr->ps_sigacts, &tu, isthread, show_pointers)
    *ki = hal::user::zeroed::<KinfoProc>();

    if show_pointers {
        ki.p_paddr = ptrtoint64(p);
        ki.p_fd = pr.fd_opt().map_or(0, |fdp| fdp.addr() as u64);
        ki.p_limit = pr.limit_word() as u64;
        ki.p_vmspace = pr.vmspace_word() as u64;
        ki.p_sigacts = pr.sigacts_opt().map_or(0, ptrtoint64);
        ki.p_sess = s.map_or(0, ptrtoint64);
        ki.p_ru = pr
            .ps_ru
            .get(r)
            .as_ref()
            .map_or(0, |ru| ptrtoint64::<crate::proc::resource::Rusage>(ru));
    }
    ki.p_stats = 0;
    ki.p_exitsig = 0;
    ki.p_flag = p.p_flag.load(Ordering::Relaxed);
    ki.p_pid = pr.ps_pid;
    ki.p_psflags = flags;

    ki.p__pgid = pg.map_or(0, |pg| pg.pg_id.get());

    ki.p_uid = uc.cr_uid.get();
    ki.p_ruid = uc.cr_ruid.get();
    ki.p_gid = uc.cr_gid.get();
    ki.p_rgid = uc.cr_rgid.get();
    ki.p_svuid = uc.cr_svuid.get();
    ki.p_svgid = uc.cr_svgid.get();

    for (dst, gid) in ki.p_groups.iter_mut().zip(&uc.cr_groups) {
        *dst = gid.get();
    }
    ki.p_ngroups = uc.cr_ngroups.get();

    ki.p_jobc = pg.map_or(0, |pg| pg.pg_jobc.get()) as i16;

    ki.p_estcpu = p.p_estcpu.get();
    if isthread {
        ki.p_tid = p.p_tid.get() + THREAD_PID_OFFSET;
        libkern::string::strlcpy::strlcpy(&mut ki.p_name, &p.name());
    } else {
        ki.p_tid = -1;
    }
    let runtime = tu.tu_runtime.get();
    ki.p_rtime_sec = runtime.tv_sec as u32;
    ki.p_rtime_usec = (runtime.tv_nsec / 1000) as u32;
    ki.p_uticks = tu.tu_ticks[TU_UTICKS].get();
    ki.p_sticks = tu.tu_ticks[TU_STICKS].get();
    ki.p_iticks = tu.tu_ticks[TU_ITICKS].get();
    ki.p_cpticks = p.p_cpticks.get() as i32;

    // p_tracep, p_traceflag: KTRACE is not configured.

    ki.p_siglist =
        (p.p_siglist.load(Ordering::Relaxed) | pr.ps_siglist.load(Ordering::Relaxed)) as i32;
    ki.p_sigmask = p.p_sigmask.get();

    // PR_LOCK(pr): the caller's.
    ki.p_ppid = pr.ps_ppid.get();
    if let Some(sa) = pr.sigacts_opt() {
        let m = sa.get(g);
        ki.p_sigignore = m.ps_sigignore;
        ki.p_sigcatch = m.ps_sigcatch;
    }

    // A process holds a reference to its limits; ps_mtx keeps them from changing.
    if let Some(lim) = g.limit.as_ref() {
        ki.p_rlim_rss_cur = lim.pl_rlimit[RLIMIT_RSS].rlim_cur;
    }
    // PR_UNLOCK(pr): the caller's.

    ki.p_stat = p.stat() as i8;
    ki.p_nice = pr.ps_nice.get();

    ki.p_xstat = w_exitcode(pr.ps_xexit.get(), pr.ps_xsig.get()) as u16;
    ki.p_acflag = pr.ps_acflag.get();
    ki.p_pledge = pr.ps_pledge.load(Ordering::Relaxed);

    libkern::string::strlcpy::strlcpy(&mut ki.p_emul, b"native");
    libkern::string::strlcpy::strlcpy(&mut ki.p_comm, &pr.comm());
    if let Some(s) = s {
        libkern::string::strlcpy::strlcpy(&mut ki.p_login, s.s_login.get(r));

        if !s.ttyvp.is_none() {
            ki.p_eflag |= EPROC_CTTY;
        }
    }
    if pr.ps_uvactive.get() {
        ki.p_eflag |= EPROC_UNVEIL;
    }
    if pr.ps_uvdone.get()
        || (flags & PS_PLEDGE != 0 && pr.ps_pledge.load(Ordering::Relaxed) & PLEDGE_UNVEIL == 0)
    {
        ki.p_eflag |= EPROC_LKUNVEIL;
    }

    if flags & (PS_EMBRYO | PS_ZOMBIE) == 0 {
        if let Some(vm) = vm.as_deref() {
            ki.p_vm_rssize = vm.vm_rssize.load(Ordering::Relaxed);
            ki.p_vm_tsize = vm.vm_tsize.load(Ordering::Relaxed);
            ki.p_vm_dsize = vm.vm_dused.load(Ordering::Relaxed) as i32;
            ki.p_vm_ssize = vm.vm_ssize.load(Ordering::Relaxed);
        }
        ki.p_stat = p.stat() as i8;
        ki.p_slptime = p.p_slptime.get();
        ki.p_holdcnt = 1;
        ki.p_priority = getcompatprio(p);
        ki.p_usrpri = p.p_usrpri.get();
        if p.p_wchan.get() != 0
            && let Some(wmesg) = p.p_wmesg.get()
        {
            libkern::string::strlcpy::strlcpy(&mut ki.p_wmesg, wmesg.as_bytes());
        }
        if show_pointers {
            ki.p_wchan = p.p_wchan.get() as u64;
            ki.p_addr = p.addr_word() as u64;
        }
    }

    if flags & PS_ZOMBIE == 0 {
        ki.p_uvalid = 1;

        let ru = &p.p_ru;
        ki.p_uru_maxrss = ru.ru_maxrss.get() as u64;
        ki.p_uru_ixrss = ru.ru_ixrss.get() as u64;
        ki.p_uru_idrss = ru.ru_idrss.get() as u64;
        ki.p_uru_isrss = ru.ru_isrss.get() as u64;
        ki.p_uru_minflt = ru.ru_minflt.get() as u64;
        ki.p_uru_majflt = ru.ru_majflt.get() as u64;
        ki.p_uru_nswap = ru.ru_nswap.get() as u64;
        ki.p_uru_inblock = ru.ru_inblock.get() as u64;
        ki.p_uru_oublock = ru.ru_oublock.get() as u64;
        ki.p_uru_msgsnd = ru.ru_msgsnd.get() as u64;
        ki.p_uru_msgrcv = ru.ru_msgrcv.get() as u64;
        ki.p_uru_nsignals = ru.ru_nsignals.get() as u64;
        ki.p_uru_nvcsw = ru.ru_nvcsw.get() as u64;
        ki.p_uru_nivcsw = ru.ru_nivcsw.get() as u64;

        let tv = pr.ps_cru.ru_utime.get().add(pr.ps_cru.ru_stime.get());
        ki.p_uctime_sec = tv.tv_sec as u32;
        ki.p_uctime_usec = tv.tv_usec as u32;
    }

    ki.p_cpuid = KI_NOCPU;
    ki.p_rtableid = pr.ps_rtableid.load(Ordering::Relaxed);
    // end of FILL_KPROC

    // stuff that's too painful to generalize into the macros
    if let Some(leader) = s.and_then(crate::proc::Session::leader_pid) {
        ki.p_sid = leader;
    }

    match s.and_then(G::session_tty) {
        Some(tty) if flags & PS_CONTROLT != 0 => {
            ki.p_tdev = tty.dev as u32;
            ki.p_tpgid = tty.pgid.unwrap_or(-1);
            // A kernel address: root's only, as every other pointer here (the C's
            // `if (show_pointers)`; LZ wrote it for every caller).
            if show_pointers {
                ki.p_tsess = tty.session_addr as u64;
            }
        }
        _ => {
            ki.p_tdev = NODEV as u32;
            ki.p_tpgid = -1;
        }
    }

    // fixups that can only be done in the kernel
    if flags & PS_EXITING == 0 {
        if flags & PS_EMBRYO == 0
            && let Some(vm) = vm.as_deref()
        {
            ki.p_vm_rssize = vm.vm_map.pmap().resident_count() as i32;
        }
        let (ut, st, _) = crate::proc::resource::calctsru(&tu, crate::time::clock::stathz());
        ki.p_uutime_sec = ut.tv_sec as u32;
        ki.p_uutime_usec = (ut.tv_nsec / 1000) as u32;
        ki.p_ustime_sec = st.tv_sec as u32;
        ki.p_ustime_usec = (st.tv_nsec / 1000) as u32;

        // Convert starting uptime to a starting UTC time.
        let utc = crate::time::clock::nanoboottime().add(pr.ps_start.get());
        ki.p_ustart_sec = utc.tv_sec as u64;
        ki.p_ustart_usec = (utc.tv_nsec / 1000) as u32;

        // if (p->p_cpu != NULL) ki->p_cpuid = CPU_INFO_UNIT(p->p_cpu), its device's unit:
        // the CPU's number (`cpu_attach`)
        if let Some(n) = crate::sched::thread_cpu(p) {
            ki.p_cpuid = n as u64;
        }
    }

    // uvmspace_free(vm): the caller's, once ps_mtx is let go (the returned KprocVm).
    let vm = KprocVm(vm);

    // get %cpu and schedule state: just one thread or sum of all?
    if isthread {
        ki.p_pctcpu = p.p_pctcpu.load(Ordering::Relaxed);
        ki.p_stat = p.stat() as i8;
    } else {
        ki.p_pctcpu = 0;
        let mut stat = if flags & PS_EXITING != 0 { SDEAD } else { SIDL };
        for t in pr.ps_threads.iter(g) {
            ki.p_pctcpu += t.p_pctcpu.load(Ordering::Relaxed);
            // find best state: ONPROC > RUN > STOP > SLEEP > ..
            let ts = t.stat();
            if ts == SONPROC || stat == SONPROC {
                stat = SONPROC;
            } else if ts == SRUN || stat == SRUN {
                stat = SRUN;
            } else if ts == SSTOP || stat == SSTOP {
                stat = SSTOP;
            } else if ts == SSLEEP {
                stat = SSLEEP;
            }
        }
        ki.p_stat = stat as i8;
    }
    vm
}

/// `pr`, counted, found by `pid` under the kernel lock's reader (`prfind` with the
/// reference the C's callers keep across their sleeps).
fn prfind_ref<G: ProcGlue>(pid: Pid) -> Option<crate::proc::ProcessRef<G>> {
    let r = klock::reader();
    prfind::<G, _>(&r, pid).map(G::process_ref)
}

/// `sizeof(struct ps_strings)`: `ps_argvstr`, `ps_nargvstr`, `ps_envstr`, `ps_nenvstr`, each
/// in a pointer-sized slot.
const PS_STRINGS_SIZE: usize = 4 * size_of::<usize>();

/// `sysctl_proc_args`: `kern.procargs.<pid>.<op>`: the victim's argument or environment
/// strings (or their count), read from its address space with `uvm_io`, for the calling
/// thread `cp`.
pub fn sysctl_proc_args<G: ProcGlue>(
    cp: &Thread<G>,
    name: &[i32],
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    if name.len() > 2 {
        return Err(Errno::ENOTDIR);
    }
    let [pid, op] = *name else {
        return Err(Errno::EINVAL);
    };

    match op {
        KERN_PROC_ARGV | KERN_PROC_NARGV | KERN_PROC_ENV | KERN_PROC_NENV => {}
        _ => return Err(Errno::EOPNOTSUPP),
    }

    let Some(vpr) = prfind_ref::<G>(pid) else {
        return Err(Errno::ESRCH);
    };

    if req.oldp == 0 {
        *req.oldlenp = if op == KERN_PROC_NARGV || op == KERN_PROC_NENV {
            size_of::<i32>()
        } else {
            ARG_MAX // XXX XXX XXX
        };
        return Ok(());
    }

    let flags = vpr.ps_flags.load(Ordering::Relaxed);
    // Either system process or exiting/zombie
    if flags & (PS_SYSTEM | PS_EXITING) != 0 {
        return Err(Errno::EINVAL);
    }

    // Execing - danger.
    if flags & PS_INEXEC != 0 {
        return Err(Errno::EBUSY);
    }

    // Only owner or root can get env
    if (op == KERN_PROC_NENV || op == KERN_PROC_ENV)
        && vpr.ucred().cr_uid.get() != cp.ucred().cr_uid.get()
    {
        suser(cp)?;
    }

    let ps_strings = vpr.ps_strings.get();
    // vm = vpr->ps_vmspace; uvmspace_addref(vm) (gone already: exiting since the check);
    // the handle is the C's pointer, the reference the `uvmspace_free`s below give back.
    let Some(vm) = vpr.vmspace_share() else {
        return Err(Errno::EINVAL);
    };
    crate::vm::map::uvmspace_addref(&vm);
    drop(vpr);

    let Some(mut buf) = MArray::new(M_TEMP, M_WAITOK, PAGE_SIZE, |_| 0u8) else {
        crate::vm::map::uvmspace_free(vm);
        return Err(Errno::ENOMEM);
    };

    let mut victim = |va: usize, dst: &mut [u8]| victim_read(&vm.vm_map, va, dst);
    let error = proc_args_copy(&mut victim, ps_strings, op, req, &mut buf);

    crate::vm::map::uvmspace_free(vm);
    drop(buf);
    error
}

/// `PAGE_SIZE` of the machine.
const PAGE_SIZE: usize = hal::arch::current::param::PAGE_SIZE;
/// `PAGE_MASK` of the machine.
const PAGE_MASK: usize = hal::arch::current::param::PAGE_MASK;

/// `uvm_io`'s uio for a read of another address space into a kernel buffer (the C's
/// `UIO_SYSSPACE`, `UIO_READ` uio over one iovec): `uiomove` fills the buffer in order.
struct BufRead<'a> {
    /// The buffer.
    buf: &'a mut [u8],
    /// The bytes moved so far.
    done: usize,
}

impl UioMove for BufRead<'_> {
    fn resid(&self) -> usize {
        self.buf.len() - self.done
    }

    fn uiomove(&mut self, src: &mut [u8]) -> Result<(), Errno> {
        let n = src.len().min(self.resid());
        self.buf[self.done..self.done + n].copy_from_slice(&src[..n]);
        self.done += n;
        Ok(())
    }

    fn nonblock(&self) -> bool {
        false
    }

    fn is_write(&self) -> bool {
        false
    }

    fn set_resid(&mut self, resid: usize) {
        // `uio_resid = resid`: the bytes still to fill are the buffer's last `resid`.
        self.done = self.buf.len().saturating_sub(resid);
    }
}

/// `dst.len()` bytes of the victim's address space `map` at `va` (`uvm_io` of a read).
fn victim_read(map: &VmMap, va: usize, dst: &mut [u8]) -> Result<(), Errno> {
    crate::vm::io::uvm_io(map, &mut BufRead { buf: dst, done: 0 }, va, 0)
}

/// The body of `sysctl_proc_args` past its checks (its `goto out` paths are the `?`s; the
/// caller drops the vmspace reference and the buffer): reads the victim's `ps_strings`, then
/// lays out an `argv`-style array of `cnt` pointers, a NULL and the strings in the reader's
/// buffer at `oldp`.
fn proc_args_copy(
    victim: &mut impl FnMut(usize, &mut [u8]) -> Result<(), Errno>,
    ps_strings: usize,
    op: i32,
    req: &mut SysctlReq<'_>,
    buf: &mut [u8],
) -> Result<(), Errno> {
    const PTR: usize = size_of::<usize>();
    let out = |b: &[u8], uaddr: usize| UserPtr::<u8>::new(uaddr).copyout_slice(b);

    let mut pss = [0u8; PS_STRINGS_SIZE];
    victim(ps_strings, &mut pss)?;
    let word = |b: &[u8]| {
        let mut w = [0u8; PTR];
        w.copy_from_slice(&b[..PTR]);
        usize::from_ne_bytes(w)
    };
    let int = |b: &[u8]| {
        let mut w = [0u8; 4];
        w.copy_from_slice(&b[..4]);
        i32::from_ne_bytes(w)
    };
    // struct ps_strings: ps_argvstr, ps_nargvstr, ps_envstr, ps_nenvstr.
    let (argvstr, nargvstr) = (word(&pss[0..]), int(&pss[PTR..]));
    let (envstr, nenvstr) = (word(&pss[2 * PTR..]), int(&pss[3 * PTR..]));

    // sysctl_rdint(oldp, oldlenp, NULL, n): the count, whatever new value came.
    if op == KERN_PROC_NARGV || op == KERN_PROC_NENV {
        let n = if op == KERN_PROC_NARGV {
            nargvstr
        } else {
            nenvstr
        };
        let mut count = SysctlReq {
            oldp: req.oldp,
            oldlenp: &mut *req.oldlenp,
            newp: 0,
            newlen: 0,
        };
        return rdint(&mut count, n);
    }

    let (cnt, mut vargv) = if op == KERN_PROC_ARGV {
        (nargvstr, argvstr)
    } else {
        (nenvstr, envstr)
    };

    // Clamp to avoid overflow, using ARG_MAX is only an approximation. It is not possible
    // to execve() with this many elements, so this only happens if a process has changed
    // its strings. A hard cap, so not ENOMEM: the caller cannot retry.
    if i64::from(cnt) > ARG_MAX as i64 {
        return Err(Errno::EINVAL);
    }
    // The count is the C's `int` (`ps_nargvstr`, `ps_nenvstr`): a process that wrote a
    // negative one gets the C's answer, below: no string is read, and the room for
    // `cnt + 1` pointers, the C's `int` made a `size_t`, wraps (0 for -1, the terminating
    // NULL alone; past `limit`, so `ENOMEM`, for less).
    let mut cnt = cnt;

    let oldlenp = &mut *req.oldlenp;
    // -1 to have space for a terminating NUL
    let limit = oldlenp.wrapping_sub(1);
    *oldlenp = 0;

    // *oldlenp: bytes copied out into the reader's buffer; limit: the most allowed there;
    // rarg: where the next string goes in the reader's buffer; rargv: where the next rarg
    // pointer goes; vargv: where the next argument pointer is read in the victim.
    let mut rargv = req.oldp;
    // space for cnt pointers and a NULL
    let room = (i64::from(cnt) + 1).cast_unsigned() as usize;
    let room = room.wrapping_mul(PTR);
    let mut rarg = rargv.wrapping_add(room);
    *oldlenp = oldlenp.wrapping_add(room);

    while cnt > 0 && *oldlenp < limit {
        // Write to the reader's argv.
        out(&rarg.to_ne_bytes(), rargv)?;

        // Read the victim's argv.
        let mut vargb = [0u8; PTR];
        victim(vargv, &mut vargb)?;
        let mut varg = usize::from_ne_bytes(vargb);
        if varg == 0 {
            break;
        }

        // Read the victim's string a page at a time, so as not to cross a page boundary
        // too much and return an error.
        loop {
            let len = PAGE_SIZE - (varg & PAGE_MASK);
            victim(varg, &mut buf[..len])?;
            let vstrlen = buf[..len].iter().position(|&c| c == 0).unwrap_or(len);

            // Don't overflow the reader's buffer.
            if *oldlenp + vstrlen + 1 >= limit {
                return Err(Errno::ENOMEM);
            }
            out(&buf[..vstrlen], rarg)?;
            *oldlenp += vstrlen;
            rarg += vstrlen;

            // The string didn't end in this page?
            if vstrlen == len {
                varg += vstrlen;
                continue;
            }
            break;
        }

        // End of string. Terminate it with a NUL.
        out(&[0], rarg)?;
        *oldlenp += 1;
        rarg += 1;

        vargv += PTR;
        rargv += PTR;
        cnt -= 1;
    }

    if *oldlenp >= limit {
        return Err(Errno::ENOMEM);
    }

    // Write the terminating null.
    out(&0usize.to_ne_bytes(), rargv)
}

/// `sysctl_proc_cwd`: `kern.proc_cwd.<pid>`, the process's current directory, for the
/// calling thread `cp`.
pub fn sysctl_proc_cwd<G: ProcGlue>(
    cp: &Thread<G>,
    name: &[i32],
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    if name.len() > 1 {
        return Err(Errno::ENOTDIR);
    }
    let [pid] = *name else {
        return Err(Errno::EINVAL);
    };

    let Some(findpr) = prfind_ref::<G>(pid) else {
        return Err(Errno::ESRCH);
    };

    if req.oldp == 0 {
        *req.oldlenp = MAXPATHLEN * 4;
        return Ok(());
    }

    // Either system process or exiting/zombie
    if findpr.ps_flags.load(Ordering::Relaxed) & (PS_SYSTEM | PS_EXITING) != 0 {
        return Err(Errno::EINVAL);
    }

    // Only owner or root can get cwd
    if findpr.ucred().cr_uid.get() != cp.ucred().cr_uid.get() {
        suser(cp)?;
    }

    let mut len = *req.oldlenp;
    if len > MAXPATHLEN * 4 {
        len = MAXPATHLEN * 4;
    } else if len < 2 {
        return Err(Errno::ERANGE);
    }
    *req.oldlenp = 0;

    // snag a reference to the vnode before we can sleep
    let Some(vp) = findpr
        .fd_opt()
        .and_then(crate::file::descrip::Filedesc::cdir)
    else {
        // No current directory before a root file system is mounted.
        return Err(Errno::ENOENT);
    };
    crate::fs::subr::vref(vp);
    drop(findpr);

    let Some(mut path) = MArray::new(M_TEMP, M_WAITOK, len, |_| 0u8) else {
        crate::fs::subr::vrele(vp);
        return Err(Errno::ENOMEM);
    };

    let mut bp = len - 1;
    path[bp] = 0;

    // Same as sys__getcwd
    let mut error = crate::fs::getcwd::vfs_getcwd_common(
        vp,
        None,
        Some((&mut path[..], &mut bp)),
        (len / 2) as i32,
        crate::fs::vnode::GETCWD_CHECK_ACCESS,
        cp,
    );
    if error.is_ok() {
        let lenused = len - bp;
        *req.oldlenp = lenused;
        error = UserPtr::<u8>::new(req.oldp).copyout_slice(&path[bp..]);
    }

    crate::fs::subr::vrele(vp);
    drop(path);

    error
}

/// `sysctl_proc_nobroadcastkill`: `kern.proc_nobroadcastkill.<pid>`, the process's
/// `PS_NOBROADCASTKILL` flag, for the calling thread `cp`.
pub fn sysctl_proc_nobroadcastkill<G: ProcGlue>(
    cp: &Thread<G>,
    name: &[i32],
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    if name.len() > 1 {
        return Err(Errno::ENOTDIR);
    }
    let [pid] = *name else {
        return Err(Errno::EINVAL);
    };

    let Some(findpr) = prfind_ref::<G>(pid) else {
        return Err(Errno::ESRCH);
    };

    // Either system process or exiting/zombie
    if findpr.ps_flags.load(Ordering::Relaxed) & (PS_SYSTEM | PS_EXITING) != 0 {
        return Err(Errno::EINVAL);
    }

    // Only root can change PS_NOBROADCASTKILL
    if req.newp != 0 {
        suser(cp)?;
    }

    // get the PS_NOBROADCASTKILL flag
    let flag = AtomicI32::new(i32::from(
        findpr.ps_flags.load(Ordering::Relaxed) & PS_NOBROADCASTKILL != 0,
    ));

    let error = int(req, &flag);
    if error.is_ok() && req.newp != 0 {
        if flag.into_inner() != 0 {
            findpr
                .ps_flags
                .fetch_or(PS_NOBROADCASTKILL, Ordering::Relaxed);
        } else {
            findpr
                .ps_flags
                .fetch_and(!PS_NOBROADCASTKILL, Ordering::Relaxed);
        }
    }

    error
}

/// `sysctl_proc_vmmap`: `kern.proc_vmmap.<pid>`, the address space as `kinfo_vmentry`s,
/// for the calling thread `cp`. The checks are the C's; `fill_vmmap` is reported.
pub fn sysctl_proc_vmmap<G: ProcGlue>(
    cp: &Thread<G>,
    name: &[i32],
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    if name.len() > 1 {
        return Err(Errno::ENOTDIR);
    }
    let [pid] = *name else {
        return Err(Errno::EINVAL);
    };

    // Provide max buffer length as hint (oldlenp is never NULL here).
    if req.oldp == 0 {
        *req.oldlenp = VMMAP_MAXLEN;
        return Ok(());
    }

    if pid == cp.process().ps_pid {
        // Self process mapping.
    } else if pid > 0 {
        let Some(findpr) = prfind_ref::<G>(pid) else {
            return Err(Errno::ESRCH);
        };

        // Either system process or exiting/zombie
        if findpr.ps_flags.load(Ordering::Relaxed) & (PS_SYSTEM | PS_EXITING) != 0 {
            return Err(Errno::EINVAL);
        }

        // XXX Allow only root for now
        suser(cp)?;
    } else {
        // Only root can get kernel_map
        suser(cp)?;
    }

    // Check the given size.
    let oldlen = *req.oldlenp;
    if oldlen == 0 || !oldlen.is_multiple_of(size_of::<KinfoVmentry>()) {
        return Err(Errno::EINVAL);
    }

    // Deny huge allocation.
    if oldlen > VMMAP_MAXLEN {
        return Err(Errno::EINVAL);
    }

    // Iterate from the given address passed as the first element's kve_start via oldp.
    let _start: u64 = UserPtr::<u64>::new(req.oldp).copyin()?;

    Err(crate::base::prf::unported!(
        "kern.proc_vmmap: fill_vmmap (uvm_glue.c)"
    ))
}

/// The host tests that write `hostname` or `domainname` (and their lengths) take this, so no
/// two of them interleave their writes and reads (`kern.hostname`'s round trip here, the
/// diskless boot's WHOAMI tests).
#[cfg(test)]
pub(crate) static NAMES_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// [`NAMES_TEST_LOCK`] taken, a panicking holder's poison ignored.
#[cfg(test)]
pub(crate) fn names_test_lock() -> std::sync::MutexGuard<'static, ()> {
    NAMES_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::sync::atomic::AtomicI64;
    use std::sync::{Mutex as StdMutex, Once};
    use std::vec::Vec;

    use crate::time::clock::Timeval;
    use hal::mem::pool::PoolBox;
    use sysdefs::base::pool::KERN_POOL_NPOOLS;
    use sysdefs::base::types::Uid;
    use sysdefs::proc::sysctl::{
        CTL_DEBUG, KERN_PROC_SHOW_THREADS, KERN_SPLASSERT, KinfoFile, SYSCTL_INT_READONLY,
    };

    use super::*;
    use crate::proc::cred::{CredRef, Ucred};
    use crate::proc::{ProcessRef, SessionTty};
    use crate::testutil;
    use crate::time::Todr;
    use hal::user::AbiBytes;

    /// A user buffer of the double's memory (its own range).
    const UBUF: usize = testutil::USER_BASE + 0x9000;

    /// This module's range of the user-copy double: 0x5000..0x7000.
    const U: usize = testutil::USER_BASE + 0x5000;

    #[test]
    fn rdquad_and_rdstruct_answer_as_the_c() {
        testutil::install();
        // A size query: no buffer, the length comes back.
        let mut len = 0;
        let mut req = SysctlReq {
            oldp: 0,
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        assert_eq!(rdquad(&mut req, 7), Ok(()));
        assert_eq!(len, 8);
        // Too little room.
        let mut len = 4;
        let mut req = SysctlReq {
            oldp: UBUF,
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        assert_eq!(rdquad(&mut req, 7), Err(Errno::ENOMEM));
        // A new value for a read-only leaf.
        let mut len = 8;
        let mut req = SysctlReq {
            oldp: UBUF,
            oldlenp: &mut len,
            newp: UBUF,
            newlen: 8,
        };
        assert_eq!(rdquad(&mut req, 7), Err(Errno::EPERM));
        // The value copied out.
        let mut len = 16;
        let mut req = SysctlReq {
            oldp: UBUF,
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        assert_eq!(rdstruct(&mut req, b"abc"), Ok(()));
        assert_eq!(len, 3);
        assert_eq!(testutil::user_bytes(UBUF, 3).unwrap(), b"abc");
    }

    /// A request: `old` (0 for none) with room `len`, `new` (0 for none) of `newlen` bytes.
    fn req(old: usize, len: &mut usize, new: usize, newlen: usize) -> SysctlReq<'_> {
        SysctlReq {
            oldp: old,
            oldlenp: len,
            newp: new,
            newlen,
        }
    }

    /// `bytes` put at the user address `at`.
    fn put(at: usize, bytes: &[u8]) {
        testutil::install();
        UserPtr::<u8>::new(at).copyout_slice(bytes).unwrap();
    }

    /// `n` bytes at the user address `at`.
    fn get(at: usize, n: usize) -> Vec<u8> {
        testutil::user_bytes(at, n).unwrap()
    }

    /// The `int` at the user address `at`.
    fn get_int(at: usize) -> i32 {
        UserPtr::<i32>::new(at).copyin().unwrap()
    }

    #[test]
    fn rdint_sizes_reads_and_refuses_writes() {
        let out = U;
        put(out, &[0; 4]);
        let mut len = 0;
        assert_eq!(rdint(&mut req(0, &mut len, 0, 0), 42), Ok(()));
        assert_eq!(len, 4);

        let mut len = 3;
        assert_eq!(rdint(&mut req(out, &mut len, 0, 0), 42), Err(Errno::ENOMEM));
        assert_eq!(len, 3);

        let mut len = 4;
        assert_eq!(rdint(&mut req(out, &mut len, 0, 0), 42), Ok(()));
        assert_eq!(get_int(out), 42);

        put(out + 8, &7i32.to_ne_bytes());
        assert_eq!(
            rdint(&mut req(0, &mut len, out + 8, 4), 42),
            Err(Errno::EPERM)
        );
    }

    #[test]
    fn int_swaps_the_old_value_out() {
        let (out, new) = (U + 0x40, U + 0x48);
        let var = AtomicI32::new(5);
        put(new, &(-9i32).to_ne_bytes());
        let mut len = 4;
        assert_eq!(int(&mut req(out, &mut len, new, 4), &var), Ok(()));
        assert_eq!((get_int(out), var.load(Ordering::Relaxed), len), (5, -9, 4));

        // A new value of the wrong size is EINVAL, and nothing changes.
        assert_eq!(int(&mut req(0, &mut len, new, 2), &var), Err(Errno::EINVAL));
        // No old buffer: the value is just stored.
        put(new, &11i32.to_ne_bytes());
        assert_eq!(int(&mut req(0, &mut len, new, 4), &var), Ok(()));
        assert_eq!(var.load(Ordering::Relaxed), 11);
    }

    #[test]
    fn int_bounded_checks_both_bounds_and_read_only() {
        let (too_big, too_small, fine, out) = (U + 0x80, U + 0x84, U + 0x88, U + 0x8c);
        put(too_big, &101i32.to_ne_bytes());
        put(too_small, &(-1i32).to_ne_bytes());
        put(fine, &100i32.to_ne_bytes());
        let var = AtomicI32::new(50);
        let mut len = 4;
        assert_eq!(
            int_bounded(&mut req(0, &mut len, too_big, 4), &var, 0, 100),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            int_bounded(&mut req(0, &mut len, too_small, 4), &var, 0, 100),
            Err(Errno::EINVAL)
        );
        assert_eq!(var.load(Ordering::Relaxed), 50);
        assert_eq!(
            int_bounded(&mut req(0, &mut len, fine, 4), &var, 0, 100),
            Ok(())
        );
        assert_eq!(var.load(Ordering::Relaxed), 100);

        // minimum > maximum: read-only, refused before anything is looked at.
        let (min, max) = SYSCTL_INT_READONLY;
        let mut len = 0;
        assert_eq!(
            int_bounded(&mut req(0, &mut len, fine, 4), &var, min, max),
            Err(Errno::EPERM)
        );
        assert_eq!(len, 0);
        let mut len = 4;
        assert_eq!(
            int_bounded(&mut req(out, &mut len, 0, 0), &var, min, max),
            Ok(())
        );
        assert_eq!(get_int(out), 100);
    }

    #[test]
    fn int_lower_never_raises() {
        let (higher, lower, out) = (U + 0xc0, U + 0xc4, U + 0xc8);
        put(higher, &4i32.to_ne_bytes());
        put(lower, &1i32.to_ne_bytes());
        let var = AtomicI32::new(3);
        let mut len = 4;
        assert_eq!(
            int_lower(&mut req(0, &mut len, higher, 4), &var),
            Err(Errno::EPERM)
        );
        assert_eq!(int_lower(&mut req(out, &mut len, lower, 4), &var), Ok(()));
        assert_eq!((get_int(out), var.load(Ordering::Relaxed)), (3, 1));
        // The C's unsigned comparison: -1 is the largest value, so nothing may raise to it,
        // and anything lowers from it.
        put(higher, &(-1i32).to_ne_bytes());
        assert_eq!(
            int_lower(&mut req(0, &mut len, higher, 4), &var),
            Err(Errno::EPERM)
        );
        let neg = AtomicI32::new(-1);
        assert_eq!(int_lower(&mut req(0, &mut len, lower, 4), &neg), Ok(()));
        assert_eq!(neg.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn rdquad_is_eight_bytes() {
        let out = U + 0x100;
        let mut len = 7;
        assert_eq!(
            rdquad(&mut req(out, &mut len, 0, 0), 1 << 40),
            Err(Errno::ENOMEM)
        );
        let mut len = 8;
        assert_eq!(rdquad(&mut req(out, &mut len, 0, 0), 1 << 40), Ok(()));
        assert_eq!(get(out, 8), (1i64 << 40).to_ne_bytes());
    }

    #[test]
    fn strings_count_the_nul_and_refuse_short_buffers() {
        let (out, new) = (U + 0x140, U + 0x160);
        put(out, &[0xff; 16]);
        put(new, b"x\0");
        let mut len = 0;
        assert_eq!(rdstring(&mut req(0, &mut len, 0, 0), b"EmiBSD"), Ok(()));
        assert_eq!(len, 7);

        let mut len = 6;
        assert_eq!(
            rdstring(&mut req(out, &mut len, 0, 0), b"EmiBSD"),
            Err(Errno::ENOMEM)
        );
        let mut len = 16;
        assert_eq!(
            rdstring(&mut req(out, &mut len, 0, 0), b"EmiBSD\0junk"),
            Ok(())
        );
        assert_eq!((len, get(out, 8)), (7, b"EmiBSD\0\xff".to_vec()));

        assert_eq!(
            rdstring(&mut req(0, &mut len, new, 2), b"EmiBSD"),
            Err(Errno::EPERM)
        );
    }

    #[test]
    fn string_reads_then_writes_and_terminates() {
        let (out, new) = (U + 0x180, U + 0x1a0);
        put(out, &[0xff; 8]);
        put(new, b"newname");
        let mut var = [0u8; 8];
        var[..3].copy_from_slice(b"old");
        let mut len = 8;
        assert_eq!(string(&mut req(out, &mut len, new, 4), &mut var), Ok(()));
        assert_eq!((len, get(out, 4)), (4, b"old\0".to_vec()));
        assert_eq!(&var[..5], b"newn\0");

        // newlen must leave room for the NUL.
        assert_eq!(
            string(&mut req(0, &mut len, new, 8), &mut var),
            Err(Errno::EINVAL)
        );
        // A short old buffer is ENOMEM for sysctl_string...
        let mut len = 2;
        assert_eq!(
            string(&mut req(out, &mut len, 0, 0), &mut var),
            Err(Errno::ENOMEM)
        );
    }

    #[test]
    fn tstring_truncates_with_a_nul() {
        let out = U + 0x1c0;
        put(out, &[0xff; 8]);
        let mut var = [0u8; 16];
        var[..8].copy_from_slice(b"hostname");
        let mut len = 5;
        assert_eq!(tstring(&mut req(out, &mut len, 0, 0), &mut var), Ok(()));
        assert_eq!((len, get(out, 6)), (5, b"host\0\xff".to_vec()));

        let mut len = 0;
        assert_eq!(
            tstring(&mut req(out, &mut len, 0, 0), &mut var),
            Err(Errno::ENOMEM)
        );
    }

    #[test]
    fn structs_copy_whole_and_rdstruct_is_read_only() {
        let (out, new) = (U + 0x200, U + 0x220);
        let tv: [u8; 16] = core::array::from_fn(|i| i as u8);
        let mut len = 15;
        assert_eq!(
            rdstruct(&mut req(out, &mut len, 0, 0), &tv),
            Err(Errno::ENOMEM)
        );
        let mut len = 16;
        assert_eq!(rdstruct(&mut req(out, &mut len, 0, 0), &tv), Ok(()));
        assert_eq!(get(out, 16), tv.to_vec());
        assert_eq!(
            rdstruct(&mut req(0, &mut len, out, 16), &tv),
            Err(Errno::EPERM)
        );

        // sysctl_struct: a new value larger than the structure is EINVAL; one that fits is
        // copied in whole (`len` bytes, as the C).
        let mut var = [0u8; 16];
        let newv: [u8; 16] = core::array::from_fn(|i| 100 + i as u8);
        put(new, &newv);
        let mut len = 0;
        assert_eq!(
            structure(&mut req(0, &mut len, new, 17), &mut var),
            Err(Errno::EINVAL)
        );
        assert_eq!(structure(&mut req(0, &mut len, new, 16), &mut var), Ok(()));
        assert_eq!(var, newv);
    }

    #[test]
    fn bounded_arr_finds_the_mib() {
        static A: AtomicI32 = AtomicI32::new(7);
        let out = U + 0x240;
        put(out, &[0; 4]);
        let table = [SysctlBoundedArgs::readonly(3, &A)];
        let mut len = 4;
        assert_eq!(
            bounded_arr(&table, &[3, 1], &mut req(0, &mut len, 0, 0)),
            Err(Errno::ENOTDIR)
        );
        assert_eq!(
            bounded_arr(&table, &[4], &mut req(0, &mut len, 0, 0)),
            Err(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            bounded_arr(&table, &[3], &mut req(out, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(get_int(out), 7);
    }

    #[test]
    fn diskname_append_is_snprintf() {
        let mut buf = [0xffu8; 12];
        let l = diskname_append(&mut buf, 0, b"sd0", b"0123");
        assert_eq!((l, &buf[..l + 1]), (9, &b"sd0:0123,\0"[..]));
        // What does not fit is cut, NUL-terminated.
        let l = diskname_append(&mut buf, l, b"cd0", b"");
        assert_eq!((l, &buf[..]), (11, &b"sd0:0123,cd\0"[..]));
        // A full buffer takes nothing.
        assert_eq!(diskname_append(&mut buf, 12, b"wd0", b""), 12);
    }

    #[test]
    fn the_abi_structs_keep_their_sizes_and_offsets() {
        assert_eq!(size_of::<KinfoProc>(), 648);
        assert_eq!(size_of::<KinfoFile>(), 632);
        assert_eq!(size_of::<KinfoVmentry>(), 80);
        assert_eq!(core::mem::offset_of!(KinfoProc, p_tsess), 80);
        assert_eq!(core::mem::offset_of!(KinfoProc, p_tdev), 212);
        assert_eq!(DISKSTATS_SIZE, 112);
        // struct forkstat: four ints, four uint64_t.
        assert_eq!(forkstat_bytes().len(), 48);
        assert_eq!(PS_STRINGS_SIZE, 32);
    }

    // The processes: a test glue whose sessions have a terminal, so that `p_tsess` and
    // `KERN_PROC_TTY` are exercised.
    crate::test_file_glue!(Files, Procs);
    crate::test_proc_glue!(Procs, Files, {
        fn session_tty(sess: &crate::proc::Session<Self>) -> Option<SessionTty> {
            Some(SessionTty {
                dev: 0x0c01,
                pgid: Some(4242),
                session_addr: core::ptr::from_ref(sess).addr(),
            })
        }
    });

    /// The test thread's tables, once, with the kernel lock held (the double counts it), as
    /// a system call under `sysctl_vslock` holds it.
    fn setup() {
        std::thread_local! {
            static MADE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
        }
        testutil::install();
        if !MADE.with(|m| m.replace(true)) {
            hal::sync::klock::kernel_lock();
            crate::proc::procinit::<Procs>(64, 64);
        }
    }

    /// A caller of `sysctl(2)`: a thread of a process `pid` of user `uid` (not on the lists).
    fn caller(pid: Pid, uid: Uid) -> (ProcessRef<Procs>, PoolBox<Thread<Procs>>) {
        setup();
        let pr = crate::proc::process_alloc::<Procs>(pid);
        let mut ids = Ucred::new();
        ids.cr_uid.set(uid);
        ids.cr_ruid.set(uid);
        drop(pr.set_ucred(CredRef::new(ids)));
        let t = crate::proc::thread_alloc::<Procs>(&pr, ());
        drop(t.set_cred(pr.ucred()));
        (pr, t)
    }

    /// A process `pid` of user `uid` on `allprocess` and its pid chain, in a session of its
    /// own, with a main thread: what `fork1` leaves. Leaked (the lists keep it).
    fn listed(pid: Pid, uid: Uid) -> &'static Process<Procs> {
        let (pr, t) = caller(pid, uid);
        crate::proc::enternewpgrp(
            &pr,
            crate::proc::pgrp_alloc::<Procs>(()),
            Some(crate::proc::session_alloc::<Procs>()),
        );
        pr.set_comm(b"test");
        {
            let tb = Procs::tables();
            let mut w = klock::witness();
            tb.allprocess.insert_head(&mut w, pr.as_pin());
            tb.pidhash(pid).insert_head(&mut w, pr.as_pin());
        }
        {
            let mut g = pr.ps_mtx.lock();
            pr.join_locked(&mut g, t.as_pin());
            pr.set_main_locked(&mut g, t);
        }
        let pr: &'static ProcessRef<Procs> = std::boxed::Box::leak(std::boxed::Box::new(pr));
        pr
    }

    /// `fill_kproc` of `pr` (or its main thread when `thread`), as `sysctl_doproc` calls it.
    fn kproc(pr: &Process<Procs>, thread: bool, show_pointers: bool) -> KinfoProc {
        let mut ki = hal::user::zeroed::<KinfoProc>();
        let r = klock::reader();
        let g = pr.ps_mtx.lock();
        let main = pr.main_thread(&g).map(|p| p.get_ref());
        let p = if thread { main } else { None };
        let vm = fill_kproc(&r, pr, &mut ki, p, show_pointers, &g);
        drop(g);
        drop(vm);
        ki
    }

    #[test]
    fn fill_kproc_reports_a_process_a_thread_and_a_zombie() {
        let pr = listed(4242, 1000);
        let ki = kproc(pr, false, false);
        assert_eq!(
            (ki.p_pid, ki.p__pgid, ki.p_sid, ki.p_tid),
            (4242, 4242, 4242, -1)
        );
        assert_eq!((ki.p_uid, ki.p_ruid), (1000, 1000));
        assert_eq!(&ki.p_comm[..5], b"test\0");
        assert_eq!(&ki.p_emul[..7], b"native\0");
        // No PS_CONTROLT: no terminal, whatever the session has.
        assert_eq!((ki.p_tdev, ki.p_tpgid, ki.p_tsess), (NODEV as u32, -1, 0));
        assert_eq!((ki.p_cpuid, ki.p_uvalid, ki.p_paddr), (KI_NOCPU, 1, 0));
        assert_eq!(ki.p_stat, SIDL as i8);
        assert_eq!(ki.p_eflag & EPROC_UNVEIL, 0);

        // As a thread: its tid and name.
        {
            let g = pr.ps_mtx.lock();
            let p = pr.main_thread(&g).unwrap();
            p.p_tid.set(7);
            p.set_name(b"worker");
        }
        let ki = kproc(pr, true, true);
        assert_eq!(ki.p_tid, 7 + THREAD_PID_OFFSET);
        assert_eq!(&ki.p_name[..7], b"worker\0");
        let addr = {
            let g = pr.ps_mtx.lock();
            ptr::from_ref(pr.main_thread(&g).unwrap().get_ref()).addr() as u64
        };
        assert_eq!(ki.p_paddr, addr);

        // A zombie: no resource usage, no VM fields, no start time.
        pr.ps_flags
            .fetch_or(PS_ZOMBIE | PS_EXITING, Ordering::Relaxed);
        let ki = kproc(pr, false, false);
        assert_eq!((ki.p_uvalid, ki.p_ustart_sec, ki.p_holdcnt), (0, 0, 0));
        assert_eq!(ki.p_stat, SDEAD as i8);
        pr.ps_flags
            .fetch_and(!(PS_ZOMBIE | PS_EXITING), Ordering::Relaxed);

        // The unveil state: whether it has unveiled, and whether it is done.
        let pr = listed(4343, 1000);
        let eflag = |pr| kproc(pr, false, false).p_eflag & (EPROC_UNVEIL | EPROC_LKUNVEIL);
        assert_eq!(eflag(pr), 0);
        pr.ps_uvactive.set(true);
        assert_eq!(eflag(pr), EPROC_UNVEIL);
        pr.ps_uvdone.set(true);
        assert_eq!(eflag(pr), EPROC_UNVEIL | EPROC_LKUNVEIL);
        pr.ps_uvactive.set(false);
        assert_eq!(eflag(pr), EPROC_LKUNVEIL);
    }

    /// N4.7 decision 8 (the user's): `p_tsess` is a kernel address, given to root only, as
    /// every other pointer of `kinfo_proc` (kern_sysctl.c:2108-2109, `FILL_KPROC`'s
    /// `show_addresses`); the terminal's device and foreground group are everybody's.
    #[test]
    fn p_tsess_only_for_root() {
        /// Every member of `kinfo_proc` that holds a kernel address.
        fn pointers(ki: &KinfoProc) -> [(&'static str, u64); 14] {
            [
                ("p_forw", ki.p_forw),
                ("p_back", ki.p_back),
                ("p_paddr", ki.p_paddr),
                ("p_addr", ki.p_addr),
                ("p_fd", ki.p_fd),
                ("p_stats", ki.p_stats),
                ("p_limit", ki.p_limit),
                ("p_vmspace", ki.p_vmspace),
                ("p_sigacts", ki.p_sigacts),
                ("p_sess", ki.p_sess),
                ("p_tsess", ki.p_tsess),
                ("p_ru", ki.p_ru),
                ("p_tracep", ki.p_tracep),
                ("p_wchan", ki.p_wchan),
            ]
        }

        let pr = listed(4444, 1000);
        pr.ps_flags.fetch_or(PS_CONTROLT, Ordering::Relaxed);
        // A user: no kernel address, for the process and for its thread.
        for thread in [false, true] {
            let user = kproc(pr, thread, false);
            assert_eq!((user.p_tdev, user.p_tpgid), (0x0c01, 4242));
            for (name, v) in pointers(&user) {
                assert_eq!(
                    v, 0,
                    "a user sees no kernel address: {name} (thread {thread})"
                );
            }
        }
        // Root: the addresses, the terminal's session among them.
        let root = kproc(pr, false, true);
        assert_eq!((root.p_tdev, root.p_tpgid), (0x0c01, 4242));
        let (sess, main) = {
            let r = klock::reader();
            let g = pr.ps_mtx.lock();
            let main = pr.main_thread(&g).map(|p| ptrtoint64(p.get_ref()));
            (ptr::from_ref(pr.session(&r).unwrap()).addr() as u64, main)
        };
        assert_eq!(root.p_tsess, sess);
        assert_eq!(root.p_sess, sess);
        assert_eq!(Some(root.p_paddr), main);
        assert_ne!(root.p_paddr, 0);
        // Never filled, whoever asks: p_forw, p_back, p_stats, p_tracep (no KTRACE).
        assert_eq!(
            (root.p_forw, root.p_back, root.p_stats, root.p_tracep),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn doproc_sizes_the_answer_and_checks_its_arguments() {
        let (_pr, p) = caller(4500, 1000);
        let size = size_of::<KinfoProc>() as i32;

        let mut len = 0;
        assert_eq!(
            sysctl_doproc(&p, &[KERN_PROC_ALL, 0, size], &mut req(0, &mut len, 0, 0)),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sysctl_doproc(
                &p,
                &[KERN_PROC_ALL, 0, size + 1, 1],
                &mut req(0, &mut len, 0, 0)
            ),
            Err(Errno::EINVAL)
        );

        // No process has this pid: only the slop is asked for.
        assert_eq!(
            sysctl_doproc(
                &p,
                &[KERN_PROC_PID, 999_999, size, 10],
                &mut req(0, &mut len, 0, 0)
            ),
            Ok(())
        );
        assert_eq!(len, KERN_PROCSLOP * size as usize);

        // One process: its entry, and with KERN_PROC_SHOW_THREADS its thread's too.
        let pr = listed(4501, 1000);
        let mut len = 0;
        assert_eq!(
            sysctl_doproc(&p, &[99, 0, size, 1], &mut req(0, &mut len, 0, 0)),
            Err(Errno::EINVAL),
            "an unknown op, once a process is looked at"
        );
        let name = [KERN_PROC_PID, 4501, size, 10];
        assert_eq!(
            sysctl_doproc(&p, &name, &mut req(0, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(len, (1 + KERN_PROCSLOP) * size as usize);
        let name = [KERN_PROC_PID | KERN_PROC_SHOW_THREADS, 4501, size, 10];
        assert_eq!(
            sysctl_doproc(&p, &name, &mut req(0, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(len, (2 + KERN_PROCSLOP) * size as usize);

        // Copied out: the process, then its thread (a short element size cuts each one).
        // Not 0x6000: getcwd's tests (`kernel::fs::getcwd`) write their paths there.
        let out = testutil::USER_BASE + 0x6100;
        let mut len = 2 * 128;
        let name = [KERN_PROC_PID | KERN_PROC_SHOW_THREADS, 4501, 128, 10];
        assert_eq!(
            sysctl_doproc(&p, &name, &mut req(out, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(len, 256);
        let pid = |at: usize| get_int(at + core::mem::offset_of!(KinfoProc, p_pid));
        assert_eq!((pid(out), pid(out + 128)), (4501, 4501));
        // Too small a buffer: what fits, then ENOMEM.
        let mut len = 128;
        assert_eq!(
            sysctl_doproc(&p, &name, &mut req(out, &mut len, 0, 0)),
            Err(Errno::ENOMEM)
        );
        assert_eq!(len, 128);

        // KERN_PROC_TTY matches the session's terminal under PS_CONTROLT only.
        let name = [KERN_PROC_TTY, 0x0c01, size, 10];
        assert_eq!(
            sysctl_doproc(&p, &name, &mut req(0, &mut len, 0, 0)),
            Ok(())
        );
        let before = len;
        pr.ps_flags.fetch_or(PS_CONTROLT, Ordering::Relaxed);
        assert_eq!(
            sysctl_doproc(&p, &name, &mut req(0, &mut len, 0, 0)),
            Ok(())
        );
        assert!(len > before);
    }

    #[test]
    fn kern_proc_args_sizes_and_refuses_an_exiting_process() {
        let (_cpr, cp) = caller(4600, 1000);
        let pr = listed(4601, 1000);
        let mut len = 0;
        // Too long a name, too short a name, an unknown op, no such process.
        assert_eq!(
            sysctl_proc_args(&cp, &[4601, KERN_PROC_ARGV, 1], &mut req(0, &mut len, 0, 0)),
            Err(Errno::ENOTDIR)
        );
        assert_eq!(
            sysctl_proc_args(&cp, &[4601], &mut req(0, &mut len, 0, 0)),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sysctl_proc_args(&cp, &[4601, 99], &mut req(0, &mut len, 0, 0)),
            Err(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            sysctl_proc_args(&cp, &[999_999, KERN_PROC_ARGV], &mut req(0, &mut len, 0, 0)),
            Err(Errno::ESRCH)
        );
        // A size query: an int for the counts, ARG_MAX for the strings.
        assert_eq!(
            sysctl_proc_args(&cp, &[4601, KERN_PROC_NARGV], &mut req(0, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(len, 4);
        assert_eq!(
            sysctl_proc_args(&cp, &[4601, KERN_PROC_ENV], &mut req(0, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(len, ARG_MAX);
        // An exiting process, a system one: EINVAL; one in exec: EBUSY.
        let out = testutil::USER_BASE + 0x6800;
        let mut len = 64;
        for (flag, error) in [
            (PS_EXITING, Errno::EINVAL),
            (PS_SYSTEM, Errno::EINVAL),
            (PS_INEXEC, Errno::EBUSY),
        ] {
            pr.ps_flags.fetch_or(flag, Ordering::Relaxed);
            assert_eq!(
                sysctl_proc_args(&cp, &[4601, KERN_PROC_ARGV], &mut req(out, &mut len, 0, 0)),
                Err(error)
            );
            pr.ps_flags.fetch_and(!flag, Ordering::Relaxed);
        }
        // Another user's environment needs root; the arguments do not (and a process
        // without an address space has none to read: EINVAL).
        let other = listed(4602, 2000);
        assert_eq!(
            sysctl_proc_args(&cp, &[4602, KERN_PROC_ENV], &mut req(out, &mut len, 0, 0)),
            Err(Errno::EPERM)
        );
        assert_eq!(
            sysctl_proc_args(&cp, &[4602, KERN_PROC_ARGV], &mut req(out, &mut len, 0, 0)),
            Err(Errno::EINVAL)
        );
        let _ = other;
    }

    #[test]
    fn proc_cwd_nobroadcastkill_and_vmmap_check_as_the_c() {
        let (_cpr, cp) = caller(4700, 1000);
        let pr = listed(4701, 1000);
        let out = testutil::USER_BASE + 0x6c00;
        let mut len = 0;
        // kern.proc_cwd: the size hint, then ERANGE for a room under 2, ENOENT without a
        // current directory (no root mounted).
        assert_eq!(
            sysctl_proc_cwd(&cp, &[4701], &mut req(0, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(len, MAXPATHLEN * 4);
        let mut len = 1;
        assert_eq!(
            sysctl_proc_cwd(&cp, &[4701], &mut req(out, &mut len, 0, 0)),
            Err(Errno::ERANGE)
        );
        let mut len = 64;
        assert_eq!(
            sysctl_proc_cwd(&cp, &[4701], &mut req(out, &mut len, 0, 0)),
            Err(Errno::ENOENT)
        );
        assert_eq!(
            sysctl_proc_cwd(&cp, &[4701, 1], &mut req(out, &mut len, 0, 0)),
            Err(Errno::ENOTDIR)
        );

        // kern.proc_nobroadcastkill: read by anyone, set by root only.
        let mut len = 4;
        assert_eq!(
            sysctl_proc_nobroadcastkill(&cp, &[4701], &mut req(out, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(get_int(out), 0);
        put(out + 8, &1i32.to_ne_bytes());
        assert_eq!(
            sysctl_proc_nobroadcastkill(&cp, &[4701], &mut req(0, &mut len, out + 8, 4)),
            Err(Errno::EPERM)
        );
        let (_rpr, root) = caller(4702, 0);
        assert_eq!(
            sysctl_proc_nobroadcastkill(&root, &[4701], &mut req(0, &mut len, out + 8, 4)),
            Ok(())
        );
        assert_ne!(pr.ps_flags.load(Ordering::Relaxed) & PS_NOBROADCASTKILL, 0);

        // kern.proc_vmmap: the size hint, the size checks, then the unported fill.
        let mut len = 0;
        assert_eq!(
            sysctl_proc_vmmap(&cp, &[4700], &mut req(0, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(len, VMMAP_MAXLEN);
        let mut len = 81;
        assert_eq!(
            sysctl_proc_vmmap(&cp, &[4700], &mut req(out, &mut len, 0, 0)),
            Err(Errno::EINVAL)
        );
        let mut len = 80;
        assert_eq!(
            sysctl_proc_vmmap(&cp, &[4701], &mut req(out, &mut len, 0, 0)),
            Err(Errno::EPERM),
            "another process's map is root's"
        );
        assert_eq!(
            sysctl_proc_vmmap(&cp, &[4700], &mut req(out, &mut len, 0, 0)),
            Err(Errno::ENOSYS)
        );
    }

    /// A top-level node that records whether `sysctl_vslock`'s locks are held when it runs.
    struct LockProbe {
        /// `(sysctl_lock held, kernel lock held)` at the last call.
        seen: StdMutex<Option<(bool, bool)>>,
    }

    impl SysctlNode for LockProbe {
        fn sysctl(&self, _name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
            let held = (SYSCTL_LOCK.status() != 0, klock::kernel_lock_held());
            *self.seen.lock().unwrap() = Some(held);
            rdint(req, 1)
        }
    }

    static MACHDEP: LockProbe = LockProbe {
        seen: StdMutex::new(None),
    };
    static NET: LockProbe = LockProbe {
        seen: StdMutex::new(None),
    };
    /// A node that the registry refuses.
    static REFUSED: LockProbe = LockProbe {
        seen: StdMutex::new(None),
    };

    /// The registrations of these tests, once per process.
    fn registered() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            register_top(CTL_MACHDEP, &MACHDEP).unwrap();
            register_top(CTL_NET, &NET).unwrap();
            // vers's own test may have said it already, the same one.
            let _ = vers::set(&vers::tests::TEST);
        });
    }

    /// `sysctl(2)` with the name `mib` (put at `at`), the old buffer `old` (room `len`, put
    /// at `at + 0x80`) and the new value `new`: the error and the length given back.
    fn sysctl(
        p: &Thread<Procs>,
        at: usize,
        mib: &[i32],
        old: usize,
        len: Option<usize>,
        new: usize,
        newlen: usize,
    ) -> (Result<(), Errno>, Option<usize>) {
        UserPtr::<i32>::new(at).copyout_slice(mib).unwrap();
        let lenp = at + 0x80;
        if let Some(len) = len {
            UserPtr::<usize>::new(lenp).copyout(&len).unwrap();
        }
        let oldlenp = if len.is_some() { lenp } else { 0 };
        let r = sys_sysctl(
            p,
            UserPtr::new(at),
            mib.len() as u32,
            old,
            UserPtr::new(oldlenp),
            new,
            newlen,
        );
        let back = len.map(|_| UserPtr::<usize>::new(lenp).copyin().unwrap());
        (r, back)
    }

    #[test]
    fn the_socket_and_mbuf_leaves_are_the_kernels() {
        // The page system's guard, as the registry's test: its range of the user memory.
        let _mem = testutil::pages_reset();
        registered();
        let (_pr, p) = caller(4802, 0);
        let at = testutil::USER_BASE + 0x5800;
        let old = at + 0x100;

        // kern.somaxconn and kern.sominconn: the socket layer's variables, kern_vars[]'s
        // entries served without the vslock.
        for (id, var) in [
            (KERN_SOMAXCONN, &crate::net::socket::SOMAXCONN_VAR),
            (KERN_SOMINCONN, &crate::net::socket::SOMINCONN_VAR),
        ] {
            let (r, len) = sysctl(&p, at, &[CTL_KERN, id], old, Some(4), 0, 0);
            assert_eq!((r, len), (Ok(()), Some(4)), "kern {id}");
            assert_eq!(get_int(old), var.load(Ordering::Relaxed), "kern {id}");
        }
        // kern.mbstat: struct mbstat; kern.maxclusters: nmbclust, both the mbuf's.
        assert_eq!(
            sysctl(&p, at, &[CTL_KERN, KERN_MBSTAT], 0, Some(0), 0, 0),
            (Ok(()), Some(size_of::<sysdefs::net::mbuf::Mbstat>()))
        );
        let (r, len) = sysctl(&p, at, &[CTL_KERN, KERN_MAXCLUSTERS], old, Some(4), 0, 0);
        assert_eq!((r, len), (Ok(()), Some(4)));
        assert_eq!(get_int(old), crate::net::mbuf::nmbclust() as i32);
        // No subsystem registers them any more.
        assert!(register_kern(KERN_MBSTAT, &REFUSED).is_err());
        assert!(register_kern(KERN_MAXCLUSTERS, &REFUSED).is_err());
    }

    #[test]
    fn the_registry_answers_eopnotsupp_and_enotdir_in_the_c_s_order() {
        // The page system's guard, held for the whole test, with its counters reset:
        // sysctl_vslock reads uvmexp.wired against wiredmax (0 in the host tests, where
        // uvmpd_tune never runs), so a concurrent test's wired pages made its EFAULT below an
        // ENOMEM.
        let _mem = testutil::pages_reset();
        registered();
        let (_pr, p) = caller(4800, 0);
        let at = testutil::USER_BASE + 0x5800;
        let old = at + 0x100;

        // namelen 1 or past CTL_MAXNAME: EINVAL before the name is read.
        assert_eq!(
            sysctl(&p, at, &[CTL_KERN], 0, Some(0), 0, 0).0,
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sysctl(&p, at, &[1; 13], 0, Some(0), 0, 0).0,
            Err(Errno::EINVAL)
        );
        // An unknown top-level id (CTL_DEBUG without DEBUG_SYSCTL, a gap) is EOPNOTSUPP
        // before oldlenp is read: an unmapped oldlenp is not EFAULT here.
        UserPtr::<i32>::new(at)
            .copyout_slice(&[CTL_DEBUG, 1])
            .unwrap();
        assert_eq!(
            sys_sysctl(&p, UserPtr::new(at), 2, 0, UserPtr::new(8), 0, 0),
            Err(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            sysctl(&p, at, &[3, 1], 0, Some(0), 0, 0).0,
            Err(Errno::EOPNOTSUPP)
        );
        // A registered tree no subsystem registered (ddb in these tests) is the C's case
        // compiled out.
        assert_eq!(
            sysctl(&p, at, &[CTL_DDB, 1], 0, Some(0), 0, 0).0,
            Err(Errno::EOPNOTSUPP)
        );
        // A kern directory nobody serves: ENOTDIR, after the vslock (which fails first,
        // EFAULT, for a buffer this thread without an address space cannot wire).
        assert_eq!(
            sysctl(&p, at, &[CTL_KERN, 99_999, 1], 0, Some(0), 0, 0).0,
            Err(Errno::ENOTDIR)
        );
        assert_eq!(
            sysctl(&p, at, &[CTL_KERN, 99_999, 1], old, Some(4), 0, 0).0,
            Err(Errno::EFAULT)
        );
        // An unregistered unlocked directory (kern.malloc in these tests) is served locked:
        // ENOTDIR.
        assert_eq!(
            sysctl(&p, at, &[CTL_KERN, KERN_MALLOCSTATS, 1], 0, Some(0), 0, 0).0,
            Err(Errno::ENOTDIR)
        );
        // kern.file is the kernel's, served without the vslock: the length of its own name.
        assert_eq!(
            sysctl(&p, at, &[CTL_KERN, KERN_FILE, 1], old, Some(4), 0, 0),
            (Err(Errno::EINVAL), Some(4))
        );
        // An unknown kern or hw leaf: EOPNOTSUPP (bounded_arr's).
        assert_eq!(
            sysctl(&p, at, &[CTL_KERN, 99_999], 0, Some(0), 0, 0).0,
            Err(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            sysctl(&p, at, &[CTL_HW, 99_999], 0, Some(0), 0, 0).0,
            Err(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            sysctl(&p, at, &[CTL_HW, HW_NCPU, 1], 0, Some(0), 0, 0).0,
            Err(Errno::ENOTDIR)
        );
        // It is the default's table that says so, vslocked: a buffer that cannot be wired is
        // the first answer.
        assert_eq!(
            sysctl(&p, at, &[CTL_KERN, 99_999], old, Some(4), 0, 0).0,
            Err(Errno::EFAULT)
        );
        // kern.pool_debug and kern.pool are the kernel's, served without the vslock.
        assert_eq!(
            sysctl(&p, at, &[CTL_KERN, KERN_POOL_DEBUG], 0, Some(0), 0, 0),
            (Ok(()), Some(4))
        );
        assert_eq!(
            sysctl(&p, at, &[CTL_KERN, KERN_POOL_DEBUG], old, Some(4), 0, 0),
            (Ok(()), Some(4))
        );
        assert_eq!(
            get_int(old),
            hal::mem::pool::POOL_DEBUG.load(Ordering::Relaxed)
        );
        assert_eq!(
            sysctl(
                &p,
                at,
                &[CTL_KERN, KERN_POOL, KERN_POOL_NPOOLS],
                old,
                Some(4),
                0,
                0
            ),
            (Ok(()), Some(4))
        );
        assert_eq!(
            sysctl(&p, at, &[CTL_KERN, KERN_POOL, 99], old, Some(4), 0, 0).0,
            Err(Errno::EOPNOTSUPP)
        );
        // A leaf read through sysctl(2): kern.ostype.
        let (r, len) = sysctl(&p, at, &[CTL_KERN, KERN_OSTYPE], old, Some(32), 0, 0);
        assert_eq!((r, len), (Ok(()), Some(7)));
        assert_eq!(get(old, 7), b"EmiBSD\0".to_vec());
        // A size query of a kernel leaf, no oldlenp at all for another.
        assert_eq!(
            sysctl(&p, at, &[CTL_KERN, KERN_ARGMAX], 0, Some(0), 0, 0),
            (Ok(()), Some(4))
        );
        assert_eq!(
            sysctl(&p, at, &[CTL_KERN, KERN_ARGMAX], 0, None, 0, 0).0,
            Ok(())
        );

        // A new value from a user other than root: EPERM, first.
        let (_upr, user) = caller(4801, 1000);
        assert_eq!(
            sysctl(&user, at, &[CTL_KERN, KERN_HOSTNAME], 0, Some(0), old, 4).0,
            Err(Errno::EPERM)
        );
        assert_eq!(
            sysctl(&user, at, &[1], 0, Some(0), old, 4).0,
            Err(Errno::EPERM),
            "suser before the name's length"
        );
    }

    #[test]
    fn machdep_and_ddb_are_locked() {
        registered();
        let (_pr, p) = caller(4900, 0);
        let at = testutil::USER_BASE + 0x5c00;
        // machdep: vslocked (the C's dolock; LZ passed it unlocked).
        assert_eq!(
            sysctl(&p, at, &[CTL_MACHDEP, 1], 0, Some(0), 0, 0),
            (Ok(()), Some(4))
        );
        assert_eq!(*MACHDEP.seen.lock().unwrap(), Some((true, true)));
        assert_eq!(SYSCTL_LOCK.status(), 0, "released after");
        // net: not vslocked by the dispatcher (the protocols lock themselves).
        assert_eq!(
            sysctl(&p, at, &[CTL_NET, 1], 0, Some(0), 0, 0),
            (Ok(()), Some(4))
        );
        assert_eq!(MACHDEP.seen.lock().unwrap().map(|s| s.0), Some(true));
        assert_eq!(NET.seen.lock().unwrap().map(|s| s.0), Some(false));
        assert!(Top::Ddb.dolock() && Top::Vm.dolock() && Top::Vfs.dolock());
        assert!(!Top::Kern.dolock() && !Top::Hw.dolock() && !Top::Net.dolock());
    }

    /// `vfs.*` is the kernel's own tree since N5.4 (`vfs_sysctl`, `kernel::fs::subr`'s
    /// `VfsSysctl`), served with no registration: `vfs.generic.maxtypenum` an `int`, a name
    /// too short `ENOTDIR`, an unknown type `EOPNOTSUPP` (vfs_subr.c's answers).
    #[test]
    fn vfs_is_the_kernel_s_own_tree() {
        use sysdefs::fs::mount::{VFS_GENERIC, VFS_MAXTYPENUM};
        let (_pr, p) = caller(4950, 0);
        let at = testutil::USER_BASE + 0x5d00;
        assert_eq!(
            sysctl(
                &p,
                at,
                &[CTL_VFS, VFS_GENERIC, VFS_MAXTYPENUM],
                0,
                Some(0),
                0,
                0
            ),
            (Ok(()), Some(4))
        );
        assert_eq!(
            sysctl(&p, at, &[CTL_VFS, VFS_GENERIC], 0, Some(0), 0, 0).0,
            Err(Errno::ENOTDIR)
        );
        assert_eq!(
            sysctl(&p, at, &[CTL_VFS, 99, 1], 0, Some(0), 0, 0).0,
            Err(Errno::EOPNOTSUPP)
        );
    }

    #[test]
    fn the_registry_refuses_ids_the_dispatcher_does_not_consult() {
        // The kernel's own leaves and trees are not registrable.
        for id in [
            KERN_PROC,
            KERN_HOSTNAME,
            KERN_OSTYPE,
            KERN_TTY,
            KERN_AUDIO,
            KERN_POOL,
            KERN_POOL_DEBUG,
            -1,
            KERN_MAXID as i32,
        ] {
            assert!(register_kern(id, &REFUSED).is_err(), "kern {id}");
        }
        for ctl in [CTL_KERN, CTL_HW, CTL_VM, CTL_VFS, 99] {
            assert!(register_top(ctl, &REFUSED).is_err(), "top {ctl}");
        }
        // A registered id is registered once.
        registered();
        assert!(register_top(CTL_MACHDEP, &REFUSED).is_err());
    }

    #[test]
    fn hostname_round_trips_under_the_lock() {
        let _names = names_test_lock();
        let (_pr, p) = caller(5000, 0);
        let buf = testutil::USER_BASE + 0x6400;
        put(buf, b"emibsd.local");
        let mut len = 0;
        assert_eq!(
            kern_sysctl_locked(&p, &[KERN_HOSTNAME], &mut req(0, &mut len, buf, 6)),
            Ok(())
        );
        assert_eq!(HOSTNAMELEN.load(Ordering::Relaxed), 6);
        assert_eq!(with_hostname(|h| h[..7].to_vec()), b"emibsd\0".to_vec());
        // Read back, truncated with a NUL into a short buffer (sysctl_tstring).
        let out = buf + 0x40;
        let mut len = 4;
        assert_eq!(
            kern_sysctl_locked(&p, &[KERN_HOSTNAME], &mut req(out, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!((len, get(out, 4)), (4, b"emi\0".to_vec()));
        // A name as long as the buffer leaves no room for the NUL: EINVAL.
        assert_eq!(
            kern_sysctl_locked(
                &p,
                &[KERN_HOSTNAME],
                &mut req(0, &mut len, buf, MAXHOSTNAMELEN)
            ),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn hw_disk_nodes_follow_the_disk_list() {
        use crate::dev::disk::{
            Disk, disk_attach, disk_busy, disk_detach, disk_stats, disk_unbusy,
        };
        use sysdefs::dev::disklabel::Disklabel;

        let _g = testutil::bufcache_install(1 << 20, 64);
        crate::dev::disk::disk_test_reset();
        registered();
        setup();
        let out = testutil::USER_BASE + 0x5e00;
        let sd0 = Disk::new(b"sd0", 0);
        let mut lp = Disklabel::zeroed();
        lp.d_uid = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let cd0 = Disk::new(b"cd0", 0);
        disk_attach::<Procs>(None, &sd0);
        disk_attach::<Procs>(None, &cd0);
        // After the attach, which zeroes the label.
        sd0.label_store(&lp);
        disk_busy(&sd0);
        disk_unbusy(&sd0, 4096, 8, true);

        // The names: the DUID of a disk whose label has one, none for the other.
        let mut len = 64;
        assert_eq!(
            hw_sysctl_locked::<Procs>(&[HW_DISKNAMES], &mut req(out, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(get(out, len), b"sd0:0123456789abcdef,cd0:\0".to_vec());

        // The statistics: both entries, byte for byte, refreshed on every read (the update
        // path).
        let mut len = 2 * DISKSTATS_SIZE;
        assert_eq!(
            hw_sysctl_locked::<Procs>(&[HW_DISKSTATS], &mut req(out, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(len, 2 * DISKSTATS_SIZE);
        let stats = get(out, len);
        assert_eq!(&stats[..DISKSTATS_SIZE], disk_stats(&sd0).as_bytes());
        assert_eq!(&stats[DISKSTATS_SIZE..], disk_stats(&cd0).as_bytes());
        assert_eq!(&stats[..4], b"sd0\0");
        disk_busy(&cd0);
        disk_unbusy(&cd0, 512, 0, false);
        assert_eq!(
            hw_sysctl_locked::<Procs>(&[HW_DISKSTATS], &mut req(out, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(
            &get(out, len)[DISKSTATS_SIZE..],
            disk_stats(&cd0).as_bytes()
        );

        // A disk gone: the names are rebuilt.
        disk_detach(&cd0);
        let mut len = 64;
        assert_eq!(
            hw_sysctl_locked::<Procs>(&[HW_DISKNAMES], &mut req(out, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(get(out, len), b"sd0:0123456789abcdef\0".to_vec());
        disk_detach(&sd0);
    }

    /// The CPUs' times: `kern.cp_time` averages the online CPUs, rounded down;
    /// `kern.cp_time2` and `kern.cpustats` answer the CPU of a number, online or not, `ENOENT`
    /// for a number that is no CPU's and `ENOTDIR` for a longer name. All are read-only.
    #[test]
    fn the_cpus_times_are_asked_by_number() {
        const CPUS: [(usize, [u64; CPUSTATES], bool); 3] = [
            (3, [10, 1, 20, 2, 30, 3], true),
            (4, [5, 0, 9, 1, 8, 4], true),
            (7, [1000, 1000, 1000, 1000, 1000, 1000], false),
        ];
        let (_pr, p) = caller(5102, 0);
        let out = testutil::USER_BASE + 0x5e80;
        let tables = Procs::sched();
        for (n, times, online) in CPUS {
            crate::sched::sched_cpu_join::<Procs>(n);
            for (state, t) in times.into_iter().enumerate() {
                tables.cpu(n).unwrap().charge_state(state, t);
            }
            if online {
                tables.all_cpus.add(n);
            }
        }
        // The answer to `name` in a buffer of 64 bytes, as `uint64_t`s.
        let ask = |name: &[i32]| -> Result<Vec<u64>, Errno> {
            let mut len = 64;
            kern_sysctl(&p, name, &mut req(out, &mut len, 0, 0))?;
            let words = get(out, len);
            let (words, rest) = words.as_chunks::<8>();
            assert!(rest.is_empty());
            Ok(words.iter().map(|b| u64::from_ne_bytes(*b)).collect())
        };

        assert_eq!(ask(&[KERN_CPTIME]), Ok([7, 0, 14, 1, 19, 3].to_vec()));
        for (n, times, online) in CPUS {
            assert_eq!(ask(&[KERN_CPTIME2, n as i32]), Ok(times.to_vec()));
            let mut stats = times.to_vec();
            stats.push(u64::from(online)); // CPUSTATS_ONLINE
            assert_eq!(ask(&[KERN_CPUSTATS, n as i32]), Ok(stats));
        }
        for id in [KERN_CPTIME2, KERN_CPUSTATS] {
            for unit in [0, 5, 8, -1, i32::MAX] {
                assert_eq!(ask(&[id, unit]), Err(Errno::ENOENT), "{id}.{unit}");
            }
            assert_eq!(ask(&[id, 3, 0]), Err(Errno::ENOTDIR), "{id}");
        }

        put(out, &[0; 8]);
        for name in [&[KERN_CPTIME][..], &[KERN_CPTIME2, 3], &[KERN_CPUSTATS, 3]] {
            let mut len = 0;
            assert_eq!(
                kern_sysctl(&p, name, &mut req(0, &mut len, out, 8)),
                Err(Errno::EPERM)
            );
            let mut len = 47;
            assert_eq!(
                kern_sysctl(&p, name, &mut req(out, &mut len, 0, 0)),
                Err(Errno::ENOMEM)
            );
        }
        tables.all_cpus.del(3);
        tables.all_cpus.del(4);
    }

    /// `hw.smt` and `hw.blockcpu` are two views of `sched_blockcpu`: the first its `S`, told
    /// the other way round; a letter that is no type's changes nothing.
    #[test]
    fn hw_smt_and_hw_blockcpu_are_one_setting() {
        setup();
        let (out, new) = (testutil::USER_BASE + 0x5fc0, testutil::USER_BASE + 0x5fd0);
        let read = || {
            let mut len = 4;
            let smt = hw_sysctl_locked::<Procs>(&[HW_SMT], &mut req(out, &mut len, 0, 0));
            assert_eq!((smt, len), (Ok(()), 4));
            let smt = get_int(out);
            let mut len = 8;
            let blocked = hw_sysctl_locked::<Procs>(&[HW_BLOCKCPU], &mut req(out, &mut len, 0, 0));
            assert_eq!(blocked, Ok(()));
            (smt, get(out, len))
        };
        let set = |id: i32, value: &[u8]| {
            put(new, value);
            let mut len = 0;
            hw_sysctl_locked::<Procs>(&[id], &mut req(0, &mut len, new, value.len()))
        };

        assert_eq!(read(), (1, b"\0".to_vec()));
        assert_eq!(set(HW_BLOCKCPU, b"EP"), Ok(()));
        assert_eq!(read(), (1, b"PE\0".to_vec()));
        assert_eq!(set(HW_SMT, &0i32.to_ne_bytes()), Ok(()));
        assert_eq!(read(), (0, b"SPE\0".to_vec()));
        assert_eq!(set(HW_SMT, &2i32.to_ne_bytes()), Err(Errno::EINVAL));
        assert_eq!(set(HW_BLOCKCPU, b"LX"), Err(Errno::EINVAL));
        assert_eq!(read(), (0, b"SPE\0".to_vec()));
        assert_eq!(set(HW_SMT, &1i32.to_ne_bytes()), Ok(()));
        assert_eq!(read(), (1, b"PE\0".to_vec()));
        assert_eq!(set(HW_BLOCKCPU, b"\0"), Ok(()));
        assert_eq!(read(), (1, b"\0".to_vec()));
    }

    #[test]
    fn hw_nodes_without_hardware() {
        registered();
        let (_pr, p) = caller(5100, 0);
        let out = testutil::USER_BASE + 0x5f00;
        let mut len = 4;
        assert_eq!(
            hw_sysctl(&p, &[HW_BYTEORDER], &mut req(out, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(get_int(out), 1234);
        let mut len = 4;
        assert_eq!(
            hw_sysctl(&p, &[HW_PAGESIZE], &mut req(out, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(get_int(out), UVMEXP.pagesize.load(Ordering::Relaxed));
        // The machine's name; no vendor recorded; no cpuspeed.
        let mut len = 16;
        assert_eq!(
            hw_sysctl(&p, &[HW_MACHINE], &mut req(out, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(get(out, len), b"host\0".to_vec());
        assert_eq!(
            hw_sysctl(&p, &[HW_VENDOR], &mut req(out, &mut len, 0, 0)),
            Err(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            hw_sysctl_locked::<Procs>(&[HW_CPUSPEED], &mut req(out, &mut len, 0, 0)),
            Err(Errno::EOPNOTSUPP)
        );
        // No battery driver: every knob EOPNOTSUPP, before the room is looked at.
        let mut len = 0;
        assert_eq!(
            sysctl_hwbattery(&[HW_BATTERY_CHARGEMODE], &mut req(out, &mut len, 0, 0)),
            Err(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            sysctl_hwbattery(&[HW_BATTERY_CHARGEMODE, 1], &mut req(out, &mut len, 0, 0)),
            Err(Errno::ENOTDIR)
        );
        // ucomnames without a ucom: the empty string.
        let mut len = 4;
        assert_eq!(
            hw_sysctl_locked::<Procs>(&[HW_UCOMNAMES], &mut req(out, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(len, 1);
    }

    /// This half of the module's range of the user-copy double: 0x6500..0x6700.
    const V: usize = testutil::USER_BASE + 0x6500;

    /// The identity: EmiBSD 8.0, whose revision is the `OpenBSD` date that programs test.
    #[test]
    fn the_system_reports_emibsd_8_0() {
        registered();
        let (_pr, p) = caller(5200, 1000);
        let ask = |name: &[i32], room: usize| {
            let mut len = room;
            kern_sysctl(&p, name, &mut req(V, &mut len, 0, 0)).map(|()| get(V, len))
        };
        assert_eq!(ask(&[KERN_OSTYPE], 32), Ok(b"EmiBSD\0".to_vec()));
        assert_eq!(ask(&[KERN_OSRELEASE], 32), Ok(b"8.0\0".to_vec()));
        assert_eq!(ask(&[KERN_OSVERSION], 32), Ok(b"GENERIC#0\0".to_vec()));
        assert_eq!(ask(&[KERN_OSREV], 4), Ok(202_610i32.to_ne_bytes().to_vec()));
        // PTRACE is not configured: kern.global_ptrace is nobody's.
        assert_eq!(ask(&[KERN_GLOBAL_PTRACE], 4), Err(Errno::EOPNOTSUPP));
        // A size query counts the NUL; a new value is refused.
        let mut len = 0;
        assert_eq!(
            kern_sysctl(&p, &[KERN_VERSION], &mut req(0, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(len, vers::tests::TEST.version.len() + 1);
        put(V, b"x\0");
        for id in [KERN_OSTYPE, KERN_OSRELEASE, KERN_OSVERSION, KERN_VERSION] {
            assert_eq!(
                kern_sysctl(&p, &[id], &mut req(0, &mut len, V, 2)),
                Err(Errno::EPERM),
                "kern {id}"
            );
        }
        let mut len = 4;
        assert_eq!(
            hw_sysctl(&p, &[HW_NCPU], &mut req(V, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(get_int(V), NCPUS.load(Ordering::Relaxed));
    }

    /// `kern_vars[]` and `hw_vars[]` against the C's rows, written again: each variable's
    /// value where it is a constant of the configuration, and its bounds, `None` for a
    /// read-only one. A value outside them is refused. `kern.splassert`'s variable is not the
    /// kernel's yet.
    #[test]
    fn the_variables_keep_the_c_s_bounds() {
        const MAX: i32 = i32::MAX;
        const KERN_ROWS: [(i32, Option<i32>, Option<(i32, i32)>); 29] = [
            (KERN_OSREV, Some(202_610), None),
            (KERN_MAXVNODES, None, Some((0, MAX))),
            (KERN_MAXPROC, Some(1310), Some((0, MAX))),
            (KERN_MAXFILES, Some(7030), Some((0, MAX))),
            (KERN_NFILES, None, None),
            (KERN_TTYCOUNT, None, None),
            (KERN_ARGMAX, Some(512 * 1024), None),
            (KERN_POSIX1, Some(200_809), None),
            (KERN_NGROUPS, Some(16), None),
            (KERN_JOB_CONTROL, Some(1), None),
            (KERN_SAVED_IDS, Some(1), None),
            (KERN_MAXPARTITIONS, Some(16), None),
            (KERN_RAWPARTITION, Some(2), None),
            (KERN_MAXTHREAD, Some(2620), Some((0, MAX))),
            (KERN_NTHREADS, None, None),
            (KERN_SOMAXCONN, None, Some((0, 32767))),
            (KERN_SOMINCONN, None, Some((0, 32767))),
            (KERN_NOSUIDCOREDUMP, None, Some((0, 3))),
            (KERN_FSYNC, Some(1), None),
            (KERN_SYSVMSG, Some(0), None),
            (KERN_SYSVSEM, Some(0), None),
            (KERN_SYSVSHM, Some(0), None),
            (KERN_FSCALE, Some(2048), None),
            (KERN_CCPU, Some(1948), None),
            (KERN_NPROCS, None, None),
            (KERN_MAXLOCKSPERUID, Some(1024), Some((0, MAX))),
            (KERN_WXABORT, None, Some((0, 1))),
            (KERN_NETLIVELOCKS, Some(0), None),
            (KERN_AUTOCONF_SERIAL, None, None),
        ];
        const HW_ROWS: [i32; 6] = [
            HW_NCPU,
            HW_NCPUFOUND,
            HW_BYTEORDER,
            HW_PAGESIZE,
            HW_DISKCOUNT,
            HW_POWER,
        ];
        let _mem = testutil::pages_reset();
        let (_pr, p) = caller(5201, 0);
        // `sysctl(name)` with the new value `new`, and what it answers with no old buffer.
        let set = |id: i32, new: i32| {
            put(V + 0x20, &new.to_ne_bytes());
            let mut len = 0;
            kern_sysctl(&p, &[id], &mut req(0, &mut len, V + 0x20, 4))
        };

        for (id, value, bounds) in KERN_ROWS {
            let entry = KERN_VARS.iter().find(|v| v.mib == id);
            assert_eq!(
                entry.is_none(),
                matches!(id, KERN_MAXVNODES | KERN_TTYCOUNT),
                "kern {id}"
            );
            if let (Some(want), Some(v)) = (value, entry) {
                assert_eq!(v.var.load(Ordering::Relaxed), want, "kern {id}");
            }
            match bounds {
                None => assert_eq!(set(id, 1), Err(Errno::EPERM), "kern {id}"),
                Some((min, max)) => {
                    if let Some(v) = entry {
                        assert_eq!((v.minimum, v.maximum), (min, max), "kern {id}");
                    }
                    assert_eq!(set(id, min - 1), Err(Errno::EINVAL), "kern {id}");
                    if max < MAX {
                        assert_eq!(set(id, max + 1), Err(Errno::EINVAL), "kern {id}");
                    }
                }
            }
        }
        for id in HW_ROWS {
            put(V + 0x20, &1i32.to_ne_bytes());
            let mut len = 0;
            assert_eq!(
                hw_sysctl(&p, &[id], &mut req(0, &mut len, V + 0x20, 4)),
                Err(Errno::EPERM),
                "hw {id}"
            );
        }
        // kern.maxvnodes is the glue's tables': both bounds, inclusive.
        let maxvnodes = &crate::fs::subr::vfs::<Procs>().maxvnodes;
        assert_eq!(set(KERN_MAXVNODES, MAX), Ok(()));
        assert_eq!(maxvnodes.load(Ordering::Relaxed), MAX);
        assert_eq!(set(KERN_MAXVNODES, 0), Ok(()));
        assert_eq!(maxvnodes.load(Ordering::Relaxed), 0);
        // A new value that is not an int's size.
        let mut len = 0;
        assert_eq!(
            kern_sysctl(&p, &[KERN_MAXPROC], &mut req(0, &mut len, V + 0x20, 8)),
            Err(Errno::EINVAL)
        );
    }

    /// Which names are answered with the user's buffer wired and `sysctl_lock` held, and which
    /// are not: `EFAULT` tells the first from a thread that has no memory to wire.
    #[test]
    fn each_node_is_served_under_the_c_s_lock() {
        const LEAVES: [i32; 7] = [
            KERN_OSTYPE,
            KERN_OSRELEASE,
            KERN_OSVERSION,
            KERN_VERSION,
            KERN_NUMVNODES,
            KERN_BOOTTIME,
            KERN_MAXPROC,
        ];
        const LEAVES_LOCKED: [i32; 9] = [
            KERN_NCHSTATS,
            KERN_STACKGAPRANDOM,
            KERN_CACHEPCT,
            KERN_PFSTATUS,
            KERN_CONSDEV,
            KERN_UTC_OFFSET,
            KERN_MAXVNODES,
            KERN_SPLASSERT,
            KERN_MAXLOCKSPERUID,
        ];
        const DIRS_LOCKED: [i32; 6] = [
            KERN_INTRCNT,
            KERN_WATCHDOG,
            KERN_EVCOUNT,
            KERN_CLOCKINTR,
            KERN_TTY,
            KERN_TIMECOUNTER,
        ];
        let _mem = testutil::pages_reset();
        registered();
        let (_pr, p) = caller(5202, 0);
        // One byte of room: too little for every value.
        let kern = |name: &[i32]| kern_sysctl(&p, name, &mut req(V + 0x40, &mut 1, 0, 0));
        let hw = |name: &[i32]| hw_sysctl(&p, name, &mut req(V + 0x40, &mut 1, 0, 0));

        for id in LEAVES {
            assert_eq!(kern(&[id]), Err(Errno::ENOMEM), "kern {id}");
        }
        for id in LEAVES_LOCKED {
            assert_eq!(kern(&[id]), Err(Errno::EFAULT), "kern {id}");
        }
        for id in DIRS_LOCKED {
            assert_eq!(kern(&[id, 1]), Err(Errno::EFAULT), "kern {id}.1");
        }
        // Without it: whatever audio(4) answers for a name of its own.
        assert_ne!(kern(&[KERN_AUDIO, 1]), Err(Errno::EFAULT));
        assert_eq!(hw(&[HW_MACHINE]), Err(Errno::ENOMEM));
        assert_ne!(hw(&[HW_SENSORS, 0]), Err(Errno::EFAULT));
        assert_eq!(hw(&[HW_UCOMNAMES]), Err(Errno::EFAULT));
    }

    /// A time-of-day chip that counts what is written to it.
    struct CountingChip {
        secs: AtomicI64,
        writes: AtomicI32,
    }

    impl Todr for CountingChip {
        fn quality(&self) -> i32 {
            0
        }
        fn gettime(&self) -> Result<Timeval, Errno> {
            Ok(Timeval::new(self.secs.load(Ordering::Relaxed), 0))
        }
        fn settime(&self, tv: &Timeval) -> Result<(), Errno> {
            self.secs.store(tv.tv_sec, Ordering::Relaxed);
            self.writes.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    /// `kern.utc_offset`: minutes, within a day of UTC; a change moves the clock by the
    /// difference and writes the chip once, after the step; what is refused or changes nothing
    /// writes nothing; and none is allowed above securelevel 0.
    #[test]
    fn kern_utc_offset_is_bounded_and_steps_the_clock() {
        static CHIP: CountingChip = CountingChip {
            secs: AtomicI64::new(0),
            writes: AtomicI32::new(0),
        };
        // The chip, the clock, the wheel, then the memory, under which other tests raise
        // securelevel.
        let _t = crate::time::tests::LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _c = crate::time::tc::tests::LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _w = crate::time::timeout::tests::LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _mem = testutil::memory();
        let (_pr, p) = caller(5203, 0);
        let (old, new) = (V + 0x60, V + 0x64);
        let set = |minutes: i32| {
            put(new, &minutes.to_ne_bytes());
            let mut len = 4;
            let r = kern_sysctl_locked(&p, &[KERN_UTC_OFFSET], &mut req(old, &mut len, new, 4));
            (r, get_int(old))
        };
        let offset = || UTC_OFFSET.load(Ordering::Relaxed);
        let boot = || crate::time::tc::microboottime().tv_sec;
        // The writes to the chip since the last look, and how far its time is from the clock's.
        let chip = || {
            let now = crate::time::tc::nanotime().tv_sec;
            let off = (CHIP.secs.load(Ordering::Relaxed) - now).abs();
            (CHIP.writes.swap(0, Ordering::Relaxed), off <= 1)
        };

        assert_eq!(offset(), 0);
        // A chip that agrees with the clock, read once at the root's mount.
        let now = crate::time::tc::nanotime().tv_sec.max(1_800_000_000);
        CHIP.secs.store(now, Ordering::Relaxed);
        crate::time::todr_test_reset();
        crate::time::todr_attach(&CHIP);
        crate::time::inittodr(now);
        assert_eq!(chip(), (0, true));
        let start = boot();
        for minutes in [-1441, 1441, i32::MIN, i32::MAX] {
            assert_eq!(set(minutes), (Err(Errno::EINVAL), 0), "{minutes}");
        }
        assert_eq!((offset(), boot()), (0, start));
        assert_eq!(chip().0, 0, "a refused value writes no chip");
        // Both ends are inside; a step is the difference with the last one.
        assert_eq!(set(1440), (Ok(()), 0));
        assert_eq!(offset(), 86400);
        assert!((boot() - (start - 86400)).abs() <= 1);
        assert_eq!(chip(), (1, true), "one write, of the time after the step");
        assert_eq!(set(-1440), (Ok(()), 1440));
        assert_eq!(offset(), -86400);
        assert!((boot() - (start + 86400)).abs() <= 1);
        assert_eq!(chip(), (1, true));
        // The same value again changes nothing.
        let here = boot();
        assert_eq!(set(-1440), (Ok(()), -1440));
        assert_eq!(boot(), here);
        assert_eq!(chip().0, 0, "nor does the same one");
        assert_eq!(set(0), (Ok(()), -1440));
        assert!((boot() - start).abs() <= 1);
        assert_eq!(chip(), (1, true));

        // Read-only at securelevel 1.
        let level = SECURELEVEL.swap(1, Ordering::Relaxed);
        let refused = set(60).0;
        let mut len = 4;
        let read = kern_sysctl_locked(&p, &[KERN_UTC_OFFSET], &mut req(old, &mut len, 0, 0));
        SECURELEVEL.store(level, Ordering::Relaxed);
        assert_eq!((refused, read), (Err(Errno::EPERM), Ok(())));
        assert_eq!((offset(), get_int(old)), (0, 0));
        assert_eq!(chip().0, 0, "nor a read, nor a refusal by securelevel");
        crate::time::todr_test_reset();
    }

    /// `kern.stackgap_random` gives the old value back and keeps a new one that exec takes;
    /// `kern.boottime` is a `struct timeval`; `hw.physmem` and `hw.usermem` count bytes.
    #[test]
    fn the_leaves_of_other_modules_answer_through_the_dispatcher() {
        let _mem = testutil::pages_reset();
        let (_pr, p) = caller(5204, 0);
        let (old, new) = (V + 0x80, V + 0xa0);
        let was = crate::proc::exec::stackgap_random();
        put(new, &(was + 1).to_ne_bytes());
        let mut len = 4;
        assert_eq!(
            kern_sysctl_locked(&p, &[KERN_STACKGAPRANDOM], &mut req(old, &mut len, new, 4)),
            Err(Errno::EINVAL)
        );
        assert_eq!(get_int(old), was);
        assert_eq!(crate::proc::exec::stackgap_random(), was);
        put(new, &was.to_ne_bytes());
        assert_eq!(
            kern_sysctl_locked(&p, &[KERN_STACKGAPRANDOM], &mut req(old, &mut len, new, 4)),
            Ok(())
        );

        let mut len = 64;
        assert_eq!(
            kern_sysctl(&p, &[KERN_BOOTTIME], &mut req(old, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(len, 16);

        let pages = crate::vm::page::PHYSMEM.swap(3 << 20, Ordering::Relaxed);
        let wired = i64::from(UVMEXP.wired.load(Ordering::Relaxed));
        let ask = |id: i32, room: usize| {
            let mut len = room;
            let r = hw_sysctl(&p, &[id], &mut req(old, &mut len, 0, 0));
            (r, get(old, room))
        };
        let answers = [HW_PHYSMEM64, HW_USERMEM64].map(|id| ask(id, 8));
        let int = ask(HW_PHYSMEM, 4);
        crate::vm::page::PHYSMEM.store(pages, Ordering::Relaxed);
        let page = hal::arch::current::param::PAGE_SIZE as i64;
        let all = (3i64 << 20) * page;
        assert_eq!(answers[0], (Ok(()), all.to_ne_bytes().to_vec()));
        assert_eq!(
            answers[1],
            (Ok(()), (all - wired * page).to_ne_bytes().to_vec())
        );
        // The C's int: the low half of twelve gigabytes.
        assert_eq!(int, (Ok(()), (all as i32).to_ne_bytes().to_vec()));
    }

    /// `fill_kproc` and `sysctl_proc_args` read a live process's address space under a
    /// reference of their own, which they give back whatever they answer, and only that one:
    /// the count is the same after the read and the map keeps its entries.
    #[test]
    fn kern_proc_readers_give_back_only_the_reference_they_took() {
        use crate::vm::map::{uvm_map_init, uvm_mapanon, uvmspace_alloc};
        use crate::vm::types::{UVM_FLAG_COPYONW, UVM_FLAG_FIXED, uvm_mapflag};
        use hal::arch::current::param::PAGE_SIZE;
        use sysdefs::vm::mman::{MADV_NORMAL, MAP_INHERIT_COPY};

        let _mem = testutil::pages_install(1024 * 4096);
        testutil::init_shared_once();
        let _ = crate::vm::anon::uvm_anon_init(0);
        let _ = crate::vm::amap::amap_init(0);
        let _ = crate::vm::aobj::uao_init();
        hal::vm::pmap::init();
        uvm_map_init();
        crate::vm::fault::uvmfault_init();

        let pr = listed(5205, 0);
        let vm = uvmspace_alloc(0x1000, 0x4000_0000, true, false);
        let rw = PROT_READ | PROT_WRITE;
        let flags = uvm_mapflag(
            rw,
            rw,
            MAP_INHERIT_COPY,
            MADV_NORMAL,
            UVM_FLAG_FIXED | UVM_FLAG_COPYONW,
        );
        let mut at = 0x10_0000;
        assert_eq!(
            uvm_mapanon(&vm.vm_map, &mut at, PAGE_SIZE, 0, flags),
            Ok(())
        );
        assert!(pr.set_vmspace(Some(vm.clone())).is_none());
        let refs = || vm.vm_refcnt.load(Ordering::Relaxed);
        assert_eq!(refs(), 1);

        let mut ki = hal::user::zeroed::<KinfoProc>();
        for _ in 0..2 {
            let r = klock::reader();
            let g = pr.ps_mtx.lock();
            let held = fill_kproc(&r, pr, &mut ki, None, false, &g);
            drop((g, r));
            // The fill's reference outlives ps_mtx: the caller gives it back after it.
            assert_eq!(refs(), 2);
            drop(held);
        }
        assert_eq!(refs(), 1);

        // kern.procargs.<pid>.nargv: the victim's ps_strings (0, never mapped) read through
        // its map; the answer is an error, the reference is given back all the same.
        let (_pr, p) = caller(5206, 0);
        let mut len = size_of::<i32>();
        let mut nargv = req(V + 0xc0, &mut len, 0, 0);
        assert!(sysctl_proc_args(&p, &[pr.ps_pid, KERN_PROC_NARGV], &mut nargv).is_err());
        assert_eq!(refs(), 1);

        // The map still describes the page mapped above.
        let g = vm.vm_map.lock_read();
        let e = g.lookup(at);
        assert!(e.is_some_and(|e| e.start() == at && e.end() == at + PAGE_SIZE));
        drop(g);
        drop(pr.set_vmspace(None));
    }

    #[test]
    fn hw_model_answers_cpu_model() {
        // `sysctl_rdstring(.., cpu_model)`: the string the CPU driver set, its NUL counted;
        // cut to 63 bytes; the last write wins.
        registered();
        let (_pr, p) = caller(5101, 0);
        // Not 0x5f00: hw_nodes_without_hardware runs beside this and writes there.
        let out = testutil::USER_BASE + 0x5f40;
        let mut len = 64;
        set_cpu_model(b"ARM Cortex-A72 r0p3");
        assert_eq!(
            hw_sysctl(&p, &[HW_MODEL], &mut req(out, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(len, 20);
        assert_eq!(get(out, 20), b"ARM Cortex-A72 r0p3\0".to_vec());
        set_cpu_model(&[b'x'; 80]);
        let mut len = 64;
        assert_eq!(
            hw_sysctl(&p, &[HW_MODEL], &mut req(out, &mut len, 0, 0)),
            Ok(())
        );
        assert_eq!(len, 64);
        // Too small a buffer: ENOMEM, as sysctl_rdstring.
        let mut len = 10;
        assert_eq!(
            hw_sysctl(&p, &[HW_MODEL], &mut req(out, &mut len, 0, 0)),
            Err(Errno::ENOMEM)
        );
        set_cpu_model(b"ARM Cortex-A72 r0p3");
    }

    #[test]
    fn hw_strings_keep_the_last_write_as_the_c() {
        // arm64's mainbus sets hw_prod from the FDT, smbios sets it again: the C's
        // assignment keeps the last value, NULL included.
        let s = HwString::new();
        assert_eq!(s.read(), None);
        s.write(Some(b"QEMU KVM Virtual Machine"));
        assert_eq!(s.read(), Some(&b"QEMU KVM Virtual Machine"[..]));
        s.write(Some(b"Standard PC (Q35 + ICH9, 2009)"));
        assert_eq!(s.read(), Some(&b"Standard PC (Q35 + ICH9, 2009)"[..]));
        s.write(None);
        assert_eq!(s.read(), None);
    }

    /// A victim's address space for `proc_args_copy`: `mem` mapped at `base`, `EFAULT`
    /// outside it (`uvm_io`'s answer for an unmapped address).
    fn victim_mem(base: usize, mem: &[u8]) -> impl FnMut(usize, &mut [u8]) -> Result<(), Errno> {
        move |va: usize, dst: &mut [u8]| {
            let off = va.checked_sub(base).ok_or(Errno::EFAULT)?;
            let src = mem.get(off..off + dst.len()).ok_or(Errno::EFAULT)?;
            dst.copy_from_slice(src);
            Ok(())
        }
    }

    #[test]
    fn kern_proc_argv_lays_out_the_strings_and_takes_the_c_s_counts() {
        // kern.proc_args.<pid>.argv of a victim whose struct ps_strings says nargvstr
        // (the C's int): the reader's buffer gets the pointers, a NULL and the strings; a
        // count past ARG_MAX is EINVAL; a negative one is the C's arithmetic (kern_sysctl.c,
        // sysctl_proc_args: the room for cnt + 1 pointers made a size_t): -1 is the
        // terminating NULL alone (0 bytes reported), below -1 ENOMEM.
        const P: usize = size_of::<usize>();
        testutil::install();
        let base = 0x1_0000;
        let mut mem = std::vec![0u8; 0x8_0000];
        // argv at 0x2000: "ab", "c", NULL; the strings at 0x3000.
        let put = |mem: &mut [u8], va: usize, b: &[u8]| {
            mem[va - base..va - base + b.len()].copy_from_slice(b);
        };
        put(&mut mem, base + 0x2000, &(base + 0x3000).to_ne_bytes());
        put(&mut mem, base + 0x2000 + P, &(base + 0x3003).to_ne_bytes());
        put(&mut mem, base + 0x3000, b"ab\0c\0");
        let run = |mem: &mut [u8], nargv: i32, oldp: usize, oldlen: usize| {
            // struct ps_strings at base: ps_argvstr, ps_nargvstr, ps_envstr, ps_nenvstr.
            put(mem, base, &(base + 0x2000).to_ne_bytes());
            put(mem, base + P, &nargv.to_ne_bytes());
            UserPtr::<u8>::new(oldp).copyout_slice(&[0xff; 64]).unwrap();
            let mut len = oldlen;
            let mut req = SysctlReq {
                oldp,
                oldlenp: &mut len,
                newp: 0,
                newlen: 0,
            };
            let mut buf = std::vec![0u8; PAGE_SIZE];
            let mut victim = victim_mem(base, mem);
            let r = proc_args_copy(&mut victim, base, KERN_PROC_ARGV, &mut req, &mut buf);
            (r, len)
        };

        // Two strings.
        let out = U + 0x400;
        assert_eq!(run(&mut mem, 2, out, 256), (Ok(()), 3 * P + 5));
        let got = testutil::user_bytes(out, 3 * P + 5).unwrap();
        assert_eq!(got[..P], (out + 3 * P).to_ne_bytes());
        assert_eq!(got[P..2 * P], (out + 3 * P + 3).to_ne_bytes());
        assert_eq!(got[2 * P..3 * P], [0; P]);
        assert_eq!(&got[3 * P..], b"ab\0c\0");

        // -1: no pointer room, the NULL written at oldp, 0 bytes reported.
        let out = U + 0x480;
        assert_eq!(run(&mut mem, -1, out, 256), (Ok(()), 0));
        assert_eq!(testutil::user_bytes(out, P).unwrap(), [0; P]);
        // ... and ENOMEM when the reader's room is 1 (limit 0).
        assert_eq!(run(&mut mem, -1, out, 1).0, Err(Errno::ENOMEM));

        // Below -1: the wrapped room is past limit.
        assert_eq!(run(&mut mem, -5, out, 256).0, Err(Errno::ENOMEM));
        assert_eq!(run(&mut mem, i32::MIN, out, 256).0, Err(Errno::ENOMEM));

        // The hard cap, and ARG_MAX itself (room past the reader's: ENOMEM).
        assert_eq!(
            run(&mut mem, ARG_MAX as i32 + 1, out, 256).0,
            Err(Errno::EINVAL)
        );
        assert_eq!(
            run(&mut mem, ARG_MAX as i32, out, 256).0,
            Err(Errno::ENOMEM)
        );

        // The victim's ps_strings unmapped.
        let mut len = 256;
        let mut req = SysctlReq {
            oldp: out,
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        let mut buf = std::vec![0u8; PAGE_SIZE];
        let mut victim = victim_mem(base, &mem);
        assert_eq!(
            proc_args_copy(&mut victim, 0x10, KERN_PROC_ARGV, &mut req, &mut buf),
            Err(Errno::EFAULT)
        );
    }

    /// N4.8a's range of the user-copy double: 0xC800..0xC900.
    const U8A: usize = testutil::USER_BASE + 0xC800;

    fn req8a(oldp: usize, oldlen: &mut usize, newp: usize, newlen: usize) -> SysctlReq<'_> {
        SysctlReq {
            oldp,
            oldlenp: oldlen,
            newp,
            newlen,
        }
    }

    #[test]
    fn rdint_checks_the_room_and_refuses_a_write() {
        testutil::install();
        let mut len = 2;
        assert_eq!(
            rdint(&mut req8a(U8A, &mut len, 0, 0), 7),
            Err(Errno::ENOMEM)
        );
        let mut len = 4;
        assert_eq!(
            rdint(&mut req8a(U8A, &mut len, U8A + 8, 4), 7),
            Err(Errno::EPERM)
        );
        let mut len = 0;
        assert_eq!(rdint(&mut req8a(0, &mut len, 0, 0), 7), Ok(()));
        assert_eq!(len, 4, "a size query writes *oldlenp");
        let mut len = 4;
        assert_eq!(rdint(&mut req8a(U8A, &mut len, 0, 0), 7), Ok(()));
        assert_eq!(UserPtr::<i32>::new(U8A).copyin(), Ok(7));
    }

    #[test]
    fn int_bounded_refuses_out_of_range_and_returns_the_old_value() {
        testutil::install();
        static V: AtomicI32 = AtomicI32::new(0);
        assert_eq!(UserPtr::<i32>::new(U8A + 16).copyout(&2), Ok(()));
        let mut len = 4;
        assert_eq!(
            int_bounded(&mut req8a(U8A + 32, &mut len, U8A + 16, 4), &V, 0, 1),
            Err(Errno::EINVAL)
        );
        assert_eq!(UserPtr::<i32>::new(U8A + 16).copyout(&1), Ok(()));
        assert_eq!(
            int_bounded(&mut req8a(U8A + 32, &mut len, U8A + 16, 4), &V, 0, 1),
            Ok(())
        );
        assert_eq!(V.load(Ordering::Relaxed), 1);
        assert_eq!(
            UserPtr::<i32>::new(U8A + 32).copyin(),
            Ok(0),
            "the old value"
        );
        assert_eq!(
            int_bounded(&mut req8a(0, &mut len, U8A + 16, 4), &V, 1, 0),
            Err(Errno::EPERM),
            "read-only"
        );
        assert_eq!(
            int_bounded(&mut req8a(0, &mut len, U8A + 16, 3), &V, 0, 1),
            Err(Errno::EINVAL),
            "newlen"
        );
    }

    #[test]
    fn strings_are_copied_with_their_nul() {
        testutil::install();
        let mut len = 16;
        assert_eq!(
            rdstring(&mut req8a(U8A + 64, &mut len, 0, 0), b"agtimer\0junk"),
            Ok(())
        );
        assert_eq!(len, 8);
        assert_eq!(
            testutil::user_bytes(U8A + 64, 8).as_deref(),
            Some(&b"agtimer\0"[..])
        );
        let mut len = 7;
        assert_eq!(
            rdstring(&mut req8a(U8A + 64, &mut len, 0, 0), b"agtimer"),
            Err(Errno::ENOMEM)
        );
        // A new value lands NUL-terminated in the buffer; one as long as it is refused.
        assert_eq!(UserPtr::<u8>::new(U8A + 96).copyout_slice(b"dummy"), Ok(()));
        let mut buf = [0u8; 8];
        buf[..3].copy_from_slice(b"old");
        let mut len = 8;
        assert_eq!(
            string(&mut req8a(U8A + 64, &mut len, U8A + 96, 5), &mut buf),
            Ok(())
        );
        assert_eq!(&buf[..6], b"dummy\0");
        assert_eq!(
            testutil::user_bytes(U8A + 64, 4).as_deref(),
            Some(&b"old\0"[..])
        );
        assert_eq!(
            string(&mut req8a(0, &mut len, U8A + 96, 8), &mut buf),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn rdstruct_copies_the_bytes() {
        testutil::install();
        let mut len = 3;
        assert_eq!(
            rdstruct(&mut req8a(U8A, &mut len, 0, 0), &[1, 2, 3, 4]),
            Err(Errno::ENOMEM)
        );
        let mut len = 0;
        assert_eq!(
            rdstruct(&mut req8a(0, &mut len, 0, 0), &[1, 2, 3, 4]),
            Ok(())
        );
        assert_eq!(len, 4);
    }
}
/* </TESTS> */
