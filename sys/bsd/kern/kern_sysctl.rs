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
//! The `sysctl(2)` system call's `bsd` half: `kern/kern_sysctl.c` minus what moved into the
//! kernel crate (`kernel::base::sysctl`: the dispatcher of `sys_sysctl`, `kern_sysctl` and
//! `hw_sysctl`, the vslock, the nodes whose state is the kernel's, `kern.proc` and its
//! siblings, the disk exports, the hostname; `kernel::base::sysctl_file`: `kern.file`). What
//! stays here is what reaches subsystems still in `bsd`: the helpers every `bsd` node is
//! written with (`sysctl_int`,
//! `sysctl_rdint`, `sysctl_string`, `sysctl_rdstruct`, `sysctl_bounded_arr`, ...), and the
//! registration of `bsd`'s nodes with the kernel's dispatcher
//! ([`sysctl_register_legacy`]): the `net`, `vfs`, `machdep` and `ddb` trees, the `kern` and
//! `hw` leaves and directories whose state is `bsd`'s (`kern.ostype`, `kern.clockrate`,
//! `kern.cp_time`, `kern.tty`, `kern.timecounter`,
//! `hw.machine`, ...), their bounded integers, the disk list's export and `physmem`.
//!
//! Upstream: sys/kern/kern_sysctl.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_sysctl.rs@3c62ede68802
//!
//! The system identifies itself as EmiBSD 8.0 (`kern.ostype`, `kern.osrelease`,
//! `kern.version`, `kern.osversion` come from `conf/vers.rs`); `kern.osrevision` stays the
//! `OpenBSD` API date of `<sys/param.h>`, which is what programs test.
//!
//! ## Deviations
//! - Names are slices (`&[i32]`), `oldp`/`newp` user addresses as `usize` (0 is NULL),
//!   `oldlenp` a `&mut usize`, and errors `Result<(), Errno>`. A string is `&[u8]` up to its
//!   first NUL, a writable string `&mut [u8]` whose length is the C's `maxlen`; a structure is
//!   its bytes ([`SysctlPlain`]). `int *valp` is `&AtomicI32`, the C's atomic operations on it
//!   are the atomic's; a C local passed by address is an `AtomicI32` read back with
//!   `into_inner`.
//! - The helpers here copy through `bsd`'s `copyin`/`copyout` for the nodes still in `bsd`;
//!   `kernel::base::sysctl` has the same helpers over `hal::user::UserPtr` for its own nodes (the
//!   same machine routines through the `UserCopy` bridge). Each `bsd` node moves to the
//!   kernel's with its subsystem.
//! - `resettodr` after a new `kern.utc_offset` is reported and skipped. (`kern.clockintr`,
//!   LZ's `unported!`, is the kernel's `kernel::time::clockintr::ClockintrNode` since N4.8a, and
//!   `kern.timecounter` is `kernel::time::tc::TcNode`: both registered from [`KERN_NODES`].)
//! - The morally-const values `sysctl_bounded_arr` reports (`openbsd`, `maxpartitions`,
//!   `raw_part`) are `AtomicI32` statics like the C's `static int`s.
//!
//! ## Redesign
//! - N4.6b: the dispatch (`sys_sysctl`, `kern_sysctl`, `hw_sysctl`), `sysctl_vslock`, the
//!   nodes whose state is the kernel's and `kern.proc` with `fill_kproc` moved into
//!   `kernel::base::sysctl` (its `## Redesign` has the shape). What stays here registers `bsd`'s
//!   nodes with that dispatcher ([`sysctl_register_legacy`], called from the bridges'
//!   registration): the `CTL_*` trees, the `kern` and `hw` leaves and directories as
//!   `SysctlNode`s (`Node`, a function over a name and a `SysctlReq`; `ProcNode`, one that
//!   wants the calling thread), the `kern_vars[]`/`hw_vars[]` entries whose variables are
//!   `bsd`'s, `hw.machine` and `physmem`.
//! - N7.1d: `BsdDiskExport`, the `DiskExport` bridge, is paid: the disk list and
//!   `sysctl_diskinit` are the kernel's (`kernel::dev::disk`, `kernel::base::sysctl`).
//! - N9.6: `kern.file` (`fill_file`, `sysctl_file` and its walks) is the kernel's
//!   (`kernel::base::sysctl_file`), named by its dispatcher.
//! - `sysctl(2)`'s `Native` entry (`native_sysctl` in the `KernelApi` table until decision
//!   52) is `kernel::api::base::sysctl`, which runs [`sys_sysctl`]'s row.
//! - `sysctl_vslock` returns the kernel's `VsLock` guard (its drop is `sysctl_vsunlock`);
//!   `sysctl_lock` is the kernel's `SYSCTL_LOCK`, the one lock of both halves.
use core::sync::atomic::{AtomicI32, Ordering};

use libkern::string::strnlen::strnlen;

use crate::conf::param::{FSCALE, MAXFILES, MAXPROCESS, MAXTHREAD, UTC_OFFSET};
use crate::conf::vers::{OSRELEASE, OSTYPE, OSVERSION, VERSION};
use crate::dev::cfdrivers::sysctl_ucominit;
use crate::kern::init_main::{NCPUS, NCPUSFOUND};
use crate::kern::kern_malloc::sysctl_malloc;
use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::subr_autoconf::AUTOCONF_SERIAL;
use crate::kern::subr_pool::{POOL_DEBUG, pool_reclaim_all, sysctl_dopool};
use crate::kern::subr_prf::{SPLASSERT_CTL, panic};
use crate::machine::Machine;
use crate::machine::copy::{copyin, copyout};
use crate::machine::cpu::curproc;
use crate::machine::param::MachineInfo;
use crate::sys::errno::Errno;
use crate::sys::param::OpenBSD;
use crate::sys::proc::Proc;
use crate::sys::syscallargs::SysSysctlArgs;
use crate::sys::sysctl::*;
use crate::sys::systm::{SysArgs, sysargs};
use crate::sys::types::Register;
use crate::unported;
use hal::user::UserPtr;
use kernel::base::sysctl::{RdString, SysctlNode, SysctlReq};
use kernel::file::NUMFILES;
use kernel::fs::lockf::MAXLOCKSPERUID;
use kernel::time::tc::{microboottime, nanotime, tc_setrealtimeclock};

/// `MAXPARTITIONS` (`<machine/disklabel.h>`, 16 on amd64 and arm64): number of partitions.
/// The disklabel headers are not ported.
const MAXPARTITIONS_C: i32 = 16;
/// `RAW_PART` (`<sys/disklabel.h>`): the 'c' partition.
const RAW_PART_C: i32 = 2;

pub use kernel::base::sysctl::{
    ALLOWKMEM, ALLOWPOWERDOWN, HOSTID, SECURELEVEL, SYSCTL_LOCK, hw_battery_chargemode,
    hw_battery_chargestart, hw_battery_chargestop, hw_power, hw_prod, hw_serial, hw_uuid,
    hw_vendor, hw_ver,
};

/// `openbsd`: morally const, reported by `sysctl_bounded_arr`.
static OPENBSD: AtomicI32 = AtomicI32::new(OpenBSD as i32);
/// `maxpartitions`.
static MAXPARTITIONS: AtomicI32 = AtomicI32::new(MAXPARTITIONS_C);
/// `raw_part`.
static RAW_PART: AtomicI32 = AtomicI32::new(RAW_PART_C);

/// `kern_vars[]`, the entries whose variables are `bsd`'s (the kernel has the others):
/// registered with the kernel's dispatcher, which searches its own entries first.
static KERN_VARS: [SysctlBoundedArgs; 12] = [
    SysctlBoundedArgs::readonly(KERN_OSREV, &OPENBSD),
    SysctlBoundedArgs::new(
        KERN_MAXVNODES,
        &crate::kern::kern_descrip::VFS_TABLES.maxvnodes,
        0,
        i32::MAX,
    ),
    SysctlBoundedArgs::new(KERN_MAXPROC, &MAXPROCESS, 0, i32::MAX),
    SysctlBoundedArgs::new(KERN_MAXFILES, &MAXFILES, 0, i32::MAX),
    SysctlBoundedArgs::readonly(KERN_NFILES, &NUMFILES),
    SysctlBoundedArgs::readonly(KERN_MAXPARTITIONS, &MAXPARTITIONS),
    SysctlBoundedArgs::readonly(KERN_RAWPARTITION, &RAW_PART),
    SysctlBoundedArgs::new(KERN_MAXTHREAD, &MAXTHREAD, 0, i32::MAX),
    SysctlBoundedArgs::readonly(KERN_FSCALE, &FSCALE),
    SysctlBoundedArgs::new(KERN_SPLASSERT, &SPLASSERT_CTL, 0, 3),
    SysctlBoundedArgs::new(KERN_MAXLOCKSPERUID, &MAXLOCKSPERUID, 0, i32::MAX),
    SysctlBoundedArgs::readonly(KERN_AUTOCONF_SERIAL, &AUTOCONF_SERIAL),
];

/// `hw_vars[]`, the entries whose variables are `bsd`'s.
static HW_VARS: [SysctlBoundedArgs; 3] = [
    SysctlBoundedArgs::readonly(HW_NCPU, &NCPUS),
    SysctlBoundedArgs::readonly(HW_NCPUFOUND, &NCPUSFOUND),
    SysctlBoundedArgs::readonly(HW_DISKCOUNT, &kernel::dev::disk::DISK_COUNT),
];

/// `sysctl_vslock(addr, len)` for `curproc` (the network's protocol handlers that are not
/// `PR_MPSYSCTL`): the kernel's [`kernel::base::sysctl::VsLock`], whose drop is `sysctl_vsunlock`.
pub fn sysctl_vslock(addr: usize, len: usize) -> Result<kernel::base::sysctl::VsLock, Errno> {
    let Some(p) = curproc() else {
        panic(format_args!("sysctl_vslock: no curproc"));
    };
    kernel::base::sysctl::sysctl_vslock(p, addr, len)
}

/// `sysctl(2)`'s `sysent[]` row: the kernel's [`kernel::base::sysctl::sys_sysctl`] with the
/// system call's arguments.
pub fn sys_sysctl(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSysctlArgs = sysargs(v);
    kernel::base::sysctl::sys_sysctl::<BsdProcGlue>(
        p,
        UserPtr::new(uap.name.get() as usize),
        uap.namelen.get(),
        uap.old.get() as usize,
        UserPtr::new(uap.oldlenp.get() as usize),
        uap.new.get() as usize,
        uap.newlen.get(),
    )
}

/// `sysctl_int_lower`: reads, or writes that lower the value.
pub fn sysctl_int_lower(
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    newlen: usize,
    valp: &AtomicI32,
) -> Result<(), Errno> {
    if oldp != 0 && *oldlenp < size_of::<i32>() {
        return Err(Errno::ENOMEM);
    }
    if newp != 0 && newlen != size_of::<i32>() {
        return Err(Errno::EINVAL);
    }
    *oldlenp = size_of::<i32>();

    if newp != 0 {
        let mut b = [0u8; 4];
        copyin(newp, &mut b)?;
        let newval = i32::from_ne_bytes(b);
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

        if oldp != 0 {
            // new value has been set although user gets error
            copyout(&oldval.to_ne_bytes(), oldp)?;
        }
    } else if oldp != 0 {
        let oldval = valp.load(Ordering::Relaxed);

        copyout(&oldval.to_ne_bytes(), oldp)?;
    }

    Ok(())
}

/// `sysctl_int`: validates parameters and gets the old / sets the new value of an
/// integer-valued sysctl.
pub fn sysctl_int(
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    newlen: usize,
    valp: &AtomicI32,
) -> Result<(), Errno> {
    sysctl_int_bounded(oldp, oldlenp, newp, newlen, valp, i32::MIN, i32::MAX)
}

/// `sysctl_rdint`: as [`sysctl_int`], but read-only.
pub fn sysctl_rdint(oldp: usize, oldlenp: &mut usize, newp: usize, val: i32) -> Result<(), Errno> {
    if oldp != 0 && *oldlenp < size_of::<i32>() {
        return Err(Errno::ENOMEM);
    }
    if newp != 0 {
        return Err(Errno::EPERM);
    }
    *oldlenp = size_of::<i32>();
    if oldp != 0 {
        copyout(&val.to_ne_bytes(), oldp)?;
    }
    Ok(())
}

/// `sysctl_securelevel_int`: [`sysctl_rdint`] or [`sysctl_int`] according to
/// `securelevel`.
pub fn sysctl_securelevel_int(
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    newlen: usize,
    valp: &AtomicI32,
) -> Result<(), Errno> {
    if SECURELEVEL.load(Ordering::Relaxed) > 0 {
        return sysctl_rdint(oldp, oldlenp, newp, valp.load(Ordering::Relaxed));
    }
    sysctl_int(oldp, oldlenp, newp, newlen, valp)
}

/// `sysctl_int_bounded`: read-only or bounded integer values. `minimum > maximum` makes the
/// value read-only; both bounds are inclusive.
pub fn sysctl_int_bounded(
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    newlen: usize,
    valp: &AtomicI32,
    minimum: i32,
    maximum: i32,
) -> Result<(), Errno> {
    // read only
    if newp != 0 && minimum > maximum {
        return Err(Errno::EPERM);
    }

    if oldp != 0 && *oldlenp < size_of::<i32>() {
        return Err(Errno::ENOMEM);
    }
    if newp != 0 && newlen != size_of::<i32>() {
        return Err(Errno::EINVAL);
    }
    *oldlenp = size_of::<i32>();

    // copyin() may sleep, call it first
    let mut newval = 0;
    if newp != 0 {
        let mut b = [0u8; 4];
        copyin(newp, &mut b)?;
        newval = i32::from_ne_bytes(b);
        // outside limits
        if newval < minimum || maximum < newval {
            return Err(Errno::EINVAL);
        }
    }
    if oldp != 0 {
        let oldval = if newp != 0 {
            valp.swap(newval, Ordering::Relaxed)
        } else {
            valp.load(Ordering::Relaxed)
        };
        // new value has been set although user gets error
        copyout(&oldval.to_ne_bytes(), oldp)?;
    } else if newp != 0 {
        valp.store(newval, Ordering::Relaxed);
    }

    Ok(())
}

/// `sysctl_bounded_arr`: an array of read-only or bounded integer values, looked up by the
/// one remaining name component.
pub fn sysctl_bounded_arr(
    valpp: &[SysctlBoundedArgs],
    name: &[i32],
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    newlen: usize,
) -> Result<(), Errno> {
    let [mib] = name else {
        return Err(Errno::ENOTDIR);
    };
    match valpp.iter().find(|v| v.mib == *mib) {
        Some(v) => sysctl_int_bounded(oldp, oldlenp, newp, newlen, v.var, v.minimum, v.maximum),
        None => Err(Errno::EOPNOTSUPP),
    }
}

/// `sysctl_rdquad`: validates parameters and gets the old value of a 64-bit sysctl.
pub fn sysctl_rdquad(oldp: usize, oldlenp: &mut usize, newp: usize, val: i64) -> Result<(), Errno> {
    if oldp != 0 && *oldlenp < size_of::<i64>() {
        return Err(Errno::ENOMEM);
    }
    if newp != 0 {
        return Err(Errno::EPERM);
    }
    *oldlenp = size_of::<i64>();
    if oldp != 0 {
        copyout(&val.to_ne_bytes(), oldp)?;
    }
    Ok(())
}

/// `sysctl_string`: validates parameters and gets the old / sets the new value of a
/// string-valued sysctl. `str` is the variable's whole buffer (`maxlen` in C).
pub fn sysctl_string(
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    newlen: usize,
    str: &mut [u8],
) -> Result<(), Errno> {
    sysctl__string(oldp, oldlenp, newp, newlen, str, false)
}

/// `sysctl__string`: the body of [`sysctl_string`] (the C's `sysctl_tstring` is the kernel's).
#[allow(non_snake_case)] // the C's name, with its double underscore
pub fn sysctl__string(
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    newlen: usize,
    str: &mut [u8],
    trunc: bool,
) -> Result<(), Errno> {
    let maxlen = str.len();
    let slen = strnlen(str, maxlen);
    let mut len = slen + 1;
    if oldp != 0 && *oldlenp < len && (!trunc || *oldlenp == 0) {
        return Err(Errno::ENOMEM);
    }
    if newp != 0 && newlen >= maxlen {
        return Err(Errno::EINVAL);
    }
    let mut error = Ok(());
    if oldp != 0 {
        if trunc && *oldlenp < len {
            len = *oldlenp;
            error = copyout(&str[..len - 1], oldp);
            if error.is_ok() {
                error = copyout(&[0], oldp + len - 1);
            }
        } else {
            error = copyout_cstr(&str[..slen], oldp);
        }
    }
    *oldlenp = len;
    if error.is_ok() && newp != 0 {
        error = copyin(newp, &mut str[..newlen]);
        str[newlen] = 0;
    }
    error
}

/// `copyout(str, oldp, strlen(str) + 1)`: the bytes, then the NUL.
fn copyout_cstr(s: &[u8], uaddr: usize) -> Result<(), Errno> {
    copyout(s, uaddr)?;
    copyout(&[0], uaddr + s.len())
}

/// `sysctl_rdstring`: as [`sysctl_string`], but read-only. `str` ends at its first NUL or
/// at its end.
pub fn sysctl_rdstring(
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    str: &[u8],
) -> Result<(), Errno> {
    let slen = strnlen(str, str.len());
    let len = slen + 1;
    if oldp != 0 && *oldlenp < len {
        return Err(Errno::ENOMEM);
    }
    if newp != 0 {
        return Err(Errno::EPERM);
    }
    *oldlenp = len;
    if oldp != 0 {
        copyout_cstr(&str[..slen], oldp)?;
    }
    Ok(())
}

/// `sysctl_rdstruct`: validates parameters and gets the old value of a structure-valued
/// sysctl.
pub fn sysctl_rdstruct(
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    sp: &[u8],
) -> Result<(), Errno> {
    let len = sp.len();

    if oldp != 0 && *oldlenp < len {
        return Err(Errno::ENOMEM);
    }
    if newp != 0 {
        return Err(Errno::EPERM);
    }
    *oldlenp = len;
    if oldp != 0 {
        copyout(sp, oldp)?;
    }
    Ok(())
}

/// A node of a subsystem still in `bsd` (`kernel::base::sysctl::SysctlNode`): its function over
/// the name below it and the request.
struct Node(fn(&[i32], &mut SysctlReq<'_>) -> Result<(), Errno>);

impl SysctlNode for Node {
    fn sysctl(&self, name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
        (self.0)(name, req)
    }
}

/// A `sysctlfn` of a subsystem still in `bsd` that takes the calling thread (`net_sysctl`,
/// `cpu_sysctl`, `ddb_sysctl`): `curproc`.
struct ProcNode(Sysctlfn);

impl SysctlNode for ProcNode {
    fn sysctl(&self, name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
        let Some(p) = curproc() else {
            panic(format_args!("sysctl: no curproc"));
        };
        (self.0)(name, req.oldp, req.oldlenp, req.newp, req.newlen, p)
    }
}

/// `kern.boottime`.
fn kern_boottime(_name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let bt = microboottime();
    sysctl_rdstruct(req.oldp, req.oldlenp, req.newp, bt.as_bytes())
}

/// `kern.pool_debug`: a change reclaims every pool.
fn kern_pool_debug(_name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let oldval = POOL_DEBUG.load(Ordering::Relaxed);
    let newval = AtomicI32::new(oldval);

    let error = sysctl_int(req.oldp, req.oldlenp, req.newp, req.newlen, &newval);
    let newval = newval.into_inner();
    if error.is_ok()
        && oldval != newval
        && POOL_DEBUG
            .compare_exchange(oldval, newval, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        pool_reclaim_all();
    }

    error
}

/// `kern.stackgap_random`: the value read or written through a copy, which
/// `kernel::proc::exec` checks before it keeps it.
fn kern_stackgaprandom(_name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let stackgap = AtomicI32::new(kernel::proc::exec::stackgap_random());
    sysctl_int(req.oldp, req.oldlenp, req.newp, req.newlen, &stackgap)?;
    // Safety harness.
    kernel::proc::exec::set_stackgap_random(stackgap.into_inner())
}

/// `kern.pfstatus` (`NPF`).
fn kern_pfstatus(_name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    kernel::net::pf::pf_ioctl::pf_sysctl(req)
}

/// `kern.utc_offset`.
fn kern_utc_offset(_name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    sysctl_utc_offset(req.oldp, req.oldlenp, req.newp, req.newlen)
}

/// `kern.malloc`.
fn kern_malloc(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    sysctl_malloc(name, req.oldp, req.oldlenp, req.newp, req.newlen)
}

/// `kern.pool`.
fn kern_pool(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    sysctl_dopool(name, req.oldp, req.oldlenp)
}

/// `hw.ucomnames` (`NUCOM > 0`).
fn hw_ucomnames(_name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let names = sysctl_ucominit();
    sysctl_rdstring(req.oldp, req.oldlenp, req.newp, &names)
}

static OSTYPE_NODE: RdString = RdString(OSTYPE.as_bytes());
static OSRELEASE_NODE: RdString = RdString(OSRELEASE.as_bytes());
static OSVERSION_NODE: RdString = RdString(OSVERSION.as_bytes());
static VERSION_NODE: RdString = RdString(VERSION.as_bytes());
static MACHINE_NODE: RdString = RdString(<Machine as MachineInfo>::MACHINE.as_bytes());

/// The `kern` nodes of `bsd`'s subsystems, by id.
static KERN_NODES: [(i32, &dyn SysctlNode); 22] = [
    (KERN_OSTYPE, &OSTYPE_NODE),
    (KERN_OSRELEASE, &OSRELEASE_NODE),
    (KERN_OSVERSION, &OSVERSION_NODE),
    (KERN_VERSION, &VERSION_NODE),
    // `kern.numvnodes` and `kern.bufcachepercent`: the kernel's nodes (N5.4), over this
    // glue's vnode table and the buffer cache.
    (
        KERN_NUMVNODES,
        &kernel::fs::subr::NumvnodesNode::<BsdProcGlue>::NODE,
    ),
    (KERN_BOOTTIME, &Node(kern_boottime)),
    (KERN_POOL_DEBUG, &Node(kern_pool_debug)),
    // `kern.nchstats`: the kernel's node (N5.3), over this glue's name cache.
    (
        KERN_NCHSTATS,
        &kernel::fs::cache::NchstatsNode::<BsdProcGlue>::NODE,
    ),
    (KERN_STACKGAPRANDOM, &Node(kern_stackgaprandom)),
    (KERN_CACHEPCT, &kernel::fs::bio::BufcachepercentNode),
    (KERN_PFSTATUS, &Node(kern_pfstatus)),
    // `kern.consdev`: the kernel's node (N7.9b1).
    (KERN_CONSDEV, &kernel::dev::cons::ConsdevNode),
    (KERN_UTC_OFFSET, &Node(kern_utc_offset)),
    (KERN_MALLOCSTATS, &Node(kern_malloc)),
    (KERN_POOL, &Node(kern_pool)),
    (KERN_AUDIO, &kernel::dev::audio::AudioNode),
    // `kern.intrcnt`, `kern.watchdog` and `kern.evcount`: the kernel's nodes (N7.1b).
    (KERN_INTRCNT, &kernel::dev::evcount::IntrcntNode),
    (KERN_WATCHDOG, &kernel::dev::watchdog::WatchdogNode),
    (KERN_EVCOUNT, &kernel::dev::evcount::EvcountNode),
    // `kern.clockintr` and `kern.timecounter`: the kernel's nodes (N4.8a).
    (KERN_CLOCKINTR, &kernel::time::clockintr::ClockintrNode),
    // `kern.tty`: the kernel's node (N4.7b), over this glue's terminals.
    (KERN_TTY, &kernel::tty::TtyNode::<BsdProcGlue>::NODE),
    (KERN_TIMECOUNTER, &kernel::time::tc::TcNode),
];

/// `sysctl_utc_offset`: `kern.utc_offset`, in minutes; a change steps the real-time clock
/// by the difference.
pub fn sysctl_utc_offset(
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    newlen: usize,
) -> Result<(), Errno> {
    let old_offset_minutes = UTC_OFFSET.load(Ordering::Relaxed) / 60; // seconds -> minutes
    let new_offset_minutes = AtomicI32::new(old_offset_minutes);
    sysctl_securelevel_int(oldp, oldlenp, newp, newlen, &new_offset_minutes)?;
    let new_offset_minutes = new_offset_minutes.into_inner();
    if !(-24 * 60..=24 * 60).contains(&new_offset_minutes) {
        return Err(Errno::EINVAL);
    }
    if new_offset_minutes == old_offset_minutes {
        return Ok(());
    }

    UTC_OFFSET.store(new_offset_minutes * 60, Ordering::Relaxed); // minutes -> seconds
    let adjustment_seconds = (new_offset_minutes - old_offset_minutes) * 60;

    let now = nanotime();
    let mut adjusted = now;
    adjusted.tv_sec -= i64::from(adjustment_seconds);
    tc_setrealtimeclock(&adjusted);
    let _ = unported!("kern.utc_offset: resettodr (kern_time.c)");

    Ok(())
}

/// The `hw` nodes of `bsd`'s subsystems, by id.
static HW_NODES: [(i32, &dyn SysctlNode); 3] = [
    (HW_MACHINE, &MACHINE_NODE),
    // `hw.sensors`: the kernel's node (N7.1b).
    (HW_SENSORS, &kernel::dev::sensors::SensorsNode),
    (HW_UCOMNAMES, &Node(hw_ucomnames)),
];

/// The top-level trees of `bsd`'s subsystems, by id (`ddb_sysctl` with `DDB`); `CTL_VFS` is
/// the kernel's (`kernel::fs::subr::VfsSysctl`, N5.4).
static TOP_NODES: [(i32, &dyn SysctlNode); 3] = [
    (CTL_NET, &ProcNode(crate::kern::uipc_domain::net_sysctl)),
    (CTL_MACHDEP, &ProcNode(crate::machine::cpu::cpu_sysctl)),
    (CTL_DDB, &ProcNode(crate::ddb::db_usrreq::ddb_sysctl)),
];

/// Registers `bsd`'s sysctl nodes, bounded variables, disk list and `physmem` with the
/// kernel's dispatcher (`kernel::base::sysctl`), once, before the first `sysctl(2)` (`main`, with
/// the other bridges); a second call changes nothing.
pub fn sysctl_register_legacy() {
    for &(ctl, n) in &TOP_NODES {
        let _ = kernel::base::sysctl::register_top(ctl, n);
    }
    for &(id, n) in &KERN_NODES {
        let _ = kernel::base::sysctl::register_kern(id, n);
    }
    for &(id, n) in &HW_NODES {
        let _ = kernel::base::sysctl::register_hw(id, n);
    }
    let _ = kernel::base::sysctl::register_kern_vars(&KERN_VARS);
    let _ = kernel::base::sysctl::register_hw_vars(&HW_VARS);
    let _ = kernel::base::sysctl::register_physmem(&crate::sys::systm::PHYSMEM);
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for `kern_sysctl.rs`: the helpers' C semantics on old and new buffers (sizes,
    // `ENOMEM`/`EPERM`/`EINVAL`, truncation, bounds), the bounded tables, the identity nodes,
    // `hw` nodes that need no hardware, `kern.proc` sizing and `fill_kproc` over a process built
    // by hand, the `hw.disk*` nodes over a disk put on the list by hand, and `sysctl(2)`
    // itself through its argument registers.

    use std::assert_eq;
    use std::sync::MutexGuard;

    use super::*;
    use crate::kern::proc_glue::{procinit, test_process, test_setsid, test_thread};
    use crate::kern::subr_pool::tests::setup_real_memory;
    use kernel::proc::cred::CredRef;
    use kernel::proc::cred::Ucred;

    use crate::sys::systm::{kernel_lock, kernel_unlock};

    /// A user address for a buffer of the test.
    fn ua<T>(b: &mut T) -> usize {
        b as *mut T as usize
    }

    /// A user address of a read-only value.
    fn ra<T>(b: &T) -> usize {
        b as *const T as usize
    }

    #[test]
    fn rdint_sizes_reads_and_refuses_writes() {
        let mut len = 0;
        assert_eq!(sysctl_rdint(0, &mut len, 0, 42), Ok(()));
        assert_eq!(len, 4);

        let mut out = 0i32;
        let mut len = 3;
        assert_eq!(
            sysctl_rdint(ua(&mut out), &mut len, 0, 42),
            Err(Errno::ENOMEM)
        );
        assert_eq!(len, 3);

        let mut len = 4;
        assert_eq!(sysctl_rdint(ua(&mut out), &mut len, 0, 42), Ok(()));
        assert_eq!(out, 42);

        let new = 7i32;
        assert_eq!(sysctl_rdint(0, &mut len, ra(&new), 42), Err(Errno::EPERM));
    }

    #[test]
    fn int_swaps_the_old_value_out() {
        let var = AtomicI32::new(5);
        let mut out = 0i32;
        let mut len = 4;
        let new = -9i32;
        assert_eq!(
            sysctl_int(ua(&mut out), &mut len, ra(&new), 4, &var),
            Ok(())
        );
        assert_eq!((out, var.load(Ordering::Relaxed), len), (5, -9, 4));

        // A new value of the wrong size is EINVAL, and nothing changes.
        assert_eq!(
            sysctl_int(0, &mut len, ra(&new), 2, &var),
            Err(Errno::EINVAL)
        );
        // No old buffer: the value is just stored.
        let new = 11i32;
        assert_eq!(sysctl_int(0, &mut len, ra(&new), 4, &var), Ok(()));
        assert_eq!(var.load(Ordering::Relaxed), 11);
    }

    #[test]
    fn int_bounded_checks_both_bounds_and_read_only() {
        let var = AtomicI32::new(50);
        let mut len = 4;
        let too_big = 101i32;
        let too_small = -1i32;
        let fine = 100i32;
        assert_eq!(
            sysctl_int_bounded(0, &mut len, ra(&too_big), 4, &var, 0, 100),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sysctl_int_bounded(0, &mut len, ra(&too_small), 4, &var, 0, 100),
            Err(Errno::EINVAL)
        );
        assert_eq!(var.load(Ordering::Relaxed), 50);
        assert_eq!(
            sysctl_int_bounded(0, &mut len, ra(&fine), 4, &var, 0, 100),
            Ok(())
        );
        assert_eq!(var.load(Ordering::Relaxed), 100);

        // minimum > maximum: read-only, refused before anything is looked at.
        let (min, max) = SYSCTL_INT_READONLY;
        let mut len = 0;
        assert_eq!(
            sysctl_int_bounded(0, &mut len, ra(&fine), 4, &var, min, max),
            Err(Errno::EPERM)
        );
        let mut out = 0i32;
        let mut len = 4;
        assert_eq!(
            sysctl_int_bounded(ua(&mut out), &mut len, 0, 0, &var, min, max),
            Ok(())
        );
        assert_eq!(out, 100);
    }

    #[test]
    fn int_lower_never_raises() {
        let var = AtomicI32::new(3);
        let mut len = 4;
        let higher = 4i32;
        assert_eq!(
            sysctl_int_lower(0, &mut len, ra(&higher), 4, &var),
            Err(Errno::EPERM)
        );
        let lower = 1i32;
        let mut out = 0i32;
        assert_eq!(
            sysctl_int_lower(ua(&mut out), &mut len, ra(&lower), 4, &var),
            Ok(())
        );
        assert_eq!((out, var.load(Ordering::Relaxed)), (3, 1));
    }

    #[test]
    fn rdquad_is_eight_bytes() {
        let mut out = 0i64;
        let mut len = 7;
        assert_eq!(
            sysctl_rdquad(ua(&mut out), &mut len, 0, 1 << 40),
            Err(Errno::ENOMEM)
        );
        let mut len = 8;
        assert_eq!(sysctl_rdquad(ua(&mut out), &mut len, 0, 1 << 40), Ok(()));
        assert_eq!(out, 1 << 40);
    }

    #[test]
    fn strings_count_the_nul_and_refuse_short_buffers() {
        let mut out = [0xffu8; 16];
        let mut len = 0;
        assert_eq!(sysctl_rdstring(0, &mut len, 0, b"EmiBSD"), Ok(()));
        assert_eq!(len, 7);

        let mut len = 6;
        assert_eq!(
            sysctl_rdstring(ua(&mut out), &mut len, 0, b"EmiBSD"),
            Err(Errno::ENOMEM)
        );
        let mut len = out.len();
        assert_eq!(
            sysctl_rdstring(ua(&mut out), &mut len, 0, b"EmiBSD\0junk"),
            Ok(())
        );
        assert_eq!((len, &out[..8]), (7, &b"EmiBSD\0\xff"[..]));

        let new = *b"x\0";
        assert_eq!(
            sysctl_rdstring(0, &mut len, ra(&new), b"EmiBSD"),
            Err(Errno::EPERM)
        );
    }

    #[test]
    fn string_reads_then_writes_and_terminates() {
        let mut var = [0u8; 8];
        var[..3].copy_from_slice(b"old");
        let new = *b"newname";
        let mut out = [0xffu8; 8];
        let mut len = out.len();
        assert_eq!(
            sysctl_string(ua(&mut out), &mut len, ra(&new), 4, &mut var),
            Ok(())
        );
        assert_eq!((len, &out[..4]), (4, &b"old\0"[..]));
        assert_eq!(&var[..5], b"newn\0");

        // newlen must leave room for the NUL.
        assert_eq!(
            sysctl_string(0, &mut len, ra(&new), 8, &mut var),
            Err(Errno::EINVAL)
        );
        // A short old buffer is ENOMEM for sysctl_string...
        let mut len = 2;
        assert_eq!(
            sysctl_string(ua(&mut out), &mut len, 0, 0, &mut var),
            Err(Errno::ENOMEM)
        );
    }

    #[test]
    fn bounded_arr_finds_the_mib() {
        static A: AtomicI32 = AtomicI32::new(7);
        let table = [SysctlBoundedArgs::readonly(3, &A)];
        let mut out = 0i32;
        let mut len = 4;
        assert_eq!(
            sysctl_bounded_arr(&table, &[3, 1], 0, &mut len, 0, 0),
            Err(Errno::ENOTDIR)
        );
        assert_eq!(
            sysctl_bounded_arr(&table, &[4], 0, &mut len, 0, 0),
            Err(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            sysctl_bounded_arr(&table, &[3], ua(&mut out), &mut len, 0, 0),
            Ok(())
        );
        assert_eq!(out, 7);
    }

    /// A thread of a fresh process with credentials `uid`, in its own session and process
    /// group, as `fork1` would leave it.
    fn thread(uid: u32) -> &'static Proc {
        let mut v = Ucred::new();
        v.cr_uid.set(uid);
        v.cr_ruid.set(uid);
        let cr = CredRef::new(v);
        let pr = test_process(42);
        let p = test_thread(pr);
        drop(p.set_cred(cr.clone()));
        drop(pr.set_ucred(cr));
        pr.set_main_static(hal::ds::pin::pin_static(p));
        // The group (pgid 42) and the session it leads: the test's references are leaked
        // with the process.
        core::mem::forget(test_setsid(pr));
        pr.set_comm(b"test");
        p
    }

    fn setup() -> MutexGuard<'static, ()> {
        let guard = setup_real_memory();
        crate::machine::cons::consinit();
        procinit();
        guard
    }

    /// This module's range of the kernel's user-copy double (the kernel dispatcher's copies).
    const UB: usize = kernel::testutil::USER_BASE + 0x4000;

    /// `n` bytes at the double's user address `at`.
    fn user(at: usize, n: usize) -> std::vec::Vec<u8> {
        kernel::testutil::user_bytes(at, n).unwrap()
    }

    /// The identity nodes `bsd` registers with the kernel's dispatcher: EmiBSD 8.0, and the
    /// bounded integers of `bsd`'s table after the kernel's own.
    #[test]
    fn the_registered_nodes_report_emibsd_8_0() {
        let _g = setup();
        sysctl_register_legacy();
        let p = thread(1000);
        let out = UB;

        let mut len = 32;
        let mut req = SysctlReq {
            oldp: out,
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        assert_eq!(
            kernel::base::sysctl::kern_sysctl(p, &[KERN_OSTYPE], &mut req),
            Ok(())
        );
        assert_eq!(user(out, len), b"EmiBSD\0".to_vec());

        let mut len = 32;
        let mut req = SysctlReq {
            oldp: out,
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        assert_eq!(
            kernel::base::sysctl::kern_sysctl(p, &[KERN_OSRELEASE], &mut req),
            Ok(())
        );
        assert_eq!(user(out, len), b"8.0\0".to_vec());

        let mut len = 0;
        let mut req = SysctlReq {
            oldp: 0,
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        assert_eq!(
            kernel::base::sysctl::kern_sysctl(p, &[KERN_VERSION], &mut req),
            Ok(())
        );
        assert_eq!(len, VERSION.len() + 1);

        // A read-only node refuses a new value; kern.osrevision is bsd's table's.
        let mut len = 4;
        let mut req = SysctlReq {
            oldp: 0,
            oldlenp: &mut len,
            newp: out,
            newlen: 8,
        };
        assert_eq!(
            kernel::base::sysctl::kern_sysctl(p, &[KERN_OSTYPE], &mut req),
            Err(Errno::EPERM)
        );
        let mut len = 4;
        let mut req = SysctlReq {
            oldp: out,
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        assert_eq!(
            kernel::base::sysctl::kern_sysctl(p, &[KERN_OSREV], &mut req),
            Ok(())
        );
        assert_eq!(user(out, 4), (OpenBSD as i32).to_ne_bytes().to_vec());
        // PTRACE is not configured: kern.global_ptrace is nobody's.
        assert_eq!(
            kernel::base::sysctl::kern_sysctl(p, &[KERN_GLOBAL_PTRACE], &mut req),
            Err(Errno::EOPNOTSUPP)
        );
        // hw.machine and hw.ncpu are bsd's.
        let mut len = 16;
        let mut req = SysctlReq {
            oldp: out,
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        assert_eq!(
            kernel::base::sysctl::hw_sysctl(p, &[HW_MACHINE], &mut req),
            Ok(())
        );
        assert_eq!(user(out, len), b"host\0".to_vec());
        let mut len = 4;
        let mut req = SysctlReq {
            oldp: out,
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        assert_eq!(
            kernel::base::sysctl::hw_sysctl(p, &[HW_NCPU], &mut req),
            Ok(())
        );
        assert_eq!(
            user(out, 4),
            NCPUS.load(Ordering::Relaxed).to_ne_bytes().to_vec()
        );
    }

    /// `sysctl(2)` through its `sysent[]` row, the kernel's dispatcher behind it.
    #[test]
    fn sysctl_2_reads_kern_ostype() {
        let _g = setup();
        sysctl_register_legacy();
        let p = thread(1000);

        let name = UB + 0x100;
        let out = UB + 0x140;
        let oldlenp = UB + 0x180;
        let put = |at: usize, b: &[u8]| UserPtr::<u8>::new(at).copyout_slice(b).unwrap();
        let mut ids = [0u8; 8];
        ids[..4].copy_from_slice(&CTL_KERN.to_ne_bytes());
        ids[4..].copy_from_slice(&KERN_OSTYPE.to_ne_bytes());
        put(name, &ids);
        put(oldlenp, &16usize.to_ne_bytes());
        let mut retval = [0; 2];
        let args = [
            name as Register,
            2,
            out as Register,
            oldlenp as Register,
            0,
            0,
        ];
        assert_eq!(sys_sysctl(p, &args, &mut retval), Ok(()));
        assert_eq!(user(oldlenp, 8), 7usize.to_ne_bytes().to_vec());
        assert_eq!(user(out, 7), b"EmiBSD\0".to_vec());

        // One component is not enough; a new value needs root.
        let args = [name as Register, 1, 0, 0, 0, 0];
        assert_eq!(sys_sysctl(p, &args, &mut retval), Err(Errno::EINVAL));
        let args = [name as Register, 2, 0, 0, out as Register, 4];
        assert_eq!(sys_sysctl(p, &args, &mut retval), Err(Errno::EPERM));
        let mut ids = [0u8; 8];
        ids[..4].copy_from_slice(&CTL_DEBUG.to_ne_bytes());
        put(name, &ids);
        let args = [name as Register, 2, 0, 0, 0, 0];
        assert_eq!(sys_sysctl(p, &args, &mut retval), Err(Errno::EOPNOTSUPP));
    }

    #[test]
    fn kern_proc_readers_give_back_only_the_reference_they_took() {
        // kernel::base::sysctl's fill_kproc and sysctl_proc_args read a live process's vmspace
        // under a reference of their own (the C's uvmspace_addref ... uvmspace_free,
        // kern_sysctl.c:2073-2074 and 2124, 2208-2209 and 2362): the process's vm_refcnt is
        // the same after the read, and its map keeps its entries. Without the addref the free
        // dropped the process's own reference, and `ps` purged every address space it
        // listed, its own first (smoke-diag's `uvm_map_pageable: ... has no entry`; main's
        // 2536a3e6 fixed bsd's copies, this is the kernel's).
        use crate::sys::param::PAGE_SIZE;
        use kernel::base::sysctl::{SysctlReq, fill_kproc, sysctl_proc_args};

        let _g = setup();
        // The map pools (the pmap's are up: setup_real_memory's pmap_bootstrap_lazy).
        kernel::vm::map::uvm_map_init();
        // A pooled process (what prfind counts), in its own group and session.
        let p = crate::kern::proc_glue::test_proc(43, CredRef::new(Ucred::new()));
        let pr = p.process();
        core::mem::forget(test_setsid(pr));
        let vm = kernel::vm::map::uvmspace_alloc(0x1000, 0x4000_0000, true, false);
        let rw = crate::sys::mman::PROT_READ | crate::sys::mman::PROT_WRITE;
        let flags = kernel::vm::types::uvm_mapflag(
            rw,
            rw,
            sysdefs::vm::mman::MAP_INHERIT_COPY,
            sysdefs::vm::mman::MADV_NORMAL,
            kernel::vm::types::UVM_FLAG_FIXED | kernel::vm::types::UVM_FLAG_COPYONW,
        );
        let mut at = 0x10_0000;
        assert_eq!(
            kernel::vm::map::uvm_mapanon(&vm.vm_map, &mut at, PAGE_SIZE, 0, flags),
            Ok(())
        );
        assert!(pr.set_vmspace(Some(vm.clone())).is_none());
        assert_eq!(vm.vm_refcnt.load(Ordering::Relaxed), 1);

        let mut ki = hal::user::zeroed::<KinfoProc>();
        for _ in 0..2 {
            kernel_lock();
            let r = hal::sync::klock::reader();
            let g = pr.ps_mtx.lock();
            let held = fill_kproc(&r, pr, &mut ki, None, false, &g);
            drop((g, r));
            // The fill's reference outlives ps_mtx: the caller gives it back after it.
            assert_eq!(vm.vm_refcnt.load(Ordering::Relaxed), 2);
            drop(held);
            kernel_unlock();
        }
        assert_eq!(vm.vm_refcnt.load(Ordering::Relaxed), 1);

        // kern.procargs.<pid>.nargv: the victim found on the pid hash, its ps_strings (0,
        // never mapped) read through its map; the answer is an error, the reference is
        // given back all the same.
        kernel_lock();
        {
            let mut w = hal::sync::klock::witness();
            let t = crate::kern::proc_glue::proc_tables();
            t.pidhash(pr.ps_pid)
                .insert_head(&mut w, core::pin::Pin::static_ref(pr));
        }
        let mut len = size_of::<i32>();
        let mut req = SysctlReq {
            oldp: UB + 0x200,
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        assert!(sysctl_proc_args(p, &[pr.ps_pid, KERN_PROC_NARGV], &mut req).is_err());
        {
            let mut w = hal::sync::klock::witness();
            let t = crate::kern::proc_glue::proc_tables();
            t.pidhash(pr.ps_pid).remove(&mut w, pr);
        }
        kernel_unlock();
        assert_eq!(vm.vm_refcnt.load(Ordering::Relaxed), 1);

        // The map still describes the page mapped above.
        let g = vm.vm_map.lock_read();
        let e = g.lookup(at);
        assert!(e.is_some_and(|e| e.start() == at && e.end() == at + PAGE_SIZE));
        drop(g);
        drop(pr.set_vmspace(None));
    }
}
/* </TESTS> */
