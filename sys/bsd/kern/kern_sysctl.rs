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
//! The `sysctl(2)` system call's `bsd` half: `kern/kern_sysctl.c` is the kernel crate's
//! (`kernel::base::sysctl`: the dispatcher, the helpers, the vslock, `kern` and `hw`;
//! `kernel::base::sysctl_file`: `kern.file`). What is left here reaches a subsystem still in
//! `bsd`, and goes with it:
//! - `kern.pool`, `kern.pool_debug` (`kern_pool`, `kern_pool_debug`): N9.2;
//! - `kern.malloc` (`kern_malloc`): N9.3;
//! - the `net` tree: N9.1;
//! - the `machdep` tree: N9.12;
//! - the `ddb` tree and the variable of `kern.splassert` (`SPLASSERT_VAR`): N9.11;
//! - `sysctl(2)`'s `sysent[]` row ([`sys_sysctl`]): N9.9;
//! - the image's identity (`VERS`), handed to `kernel::base::vers`: N9.14.
//!
//! `Node`, `ProcNode` and [`sysctl_register_legacy`] go with the last of the nodes.
//!
//! Upstream: sys/kern/kern_sysctl.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_sysctl.rs@3c62ede68802
//!
//! ## Redesign
//! - N4.6b: the dispatch is `kernel::base::sysctl`'s. The nodes here are registered with it
//!   ([`sysctl_register_legacy`], called from the bridges' registration) as `SysctlNode`s:
//!   `Node`, a function over a name and a `SysctlReq`; `ProcNode`, one that wants the calling
//!   thread.
//! - N9.6: the nodes are written with the kernel's helpers (`kernel::base::sysctl::rdint`,
//!   `rdstruct`, `bounded_arr`, ...) over a `SysctlReq`; their copies over `bsd`'s `copyin`
//!   and `copyout` are gone, and so is the wrapper of `sysctl_vslock`, which `net_sysctl`
//!   calls in the kernel.
use core::sync::atomic::{AtomicI32, Ordering};

use crate::conf::vers::{OSRELEASE, OSTYPE, OSVERSION, VERSION};
use crate::kern::kern_malloc::sysctl_malloc;
use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::subr_pool::{POOL_DEBUG, pool_reclaim_all, sysctl_dopool};
use crate::kern::subr_prf::{SPLASSERT_CTL, panic};
use crate::machine::Machine;
use crate::machine::cpu::curproc;
use crate::machine::param::MachineInfo;
use crate::sys::errno::Errno;
use crate::sys::proc::Proc;
use crate::sys::syscallargs::SysSysctlArgs;
use crate::sys::sysctl::*;
use crate::sys::systm::{SysArgs, sysargs};
use crate::sys::types::Register;
use hal::user::UserPtr;
use kernel::base::sysctl::{SysctlNode, SysctlReq};
use kernel::base::vers::Vers;

/// The entry of `kern_vars[]` whose variable is `bsd`'s, `kern.splassert`: registered with
/// the kernel's dispatcher, which searches its own entries first.
static SPLASSERT_VAR: [SysctlBoundedArgs; 1] =
    [SysctlBoundedArgs::new(KERN_SPLASSERT, &SPLASSERT_CTL, 0, 3)];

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

/// `kern.pool_debug`: a change reclaims every pool.
fn kern_pool_debug(_name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let oldval = POOL_DEBUG.load(Ordering::Relaxed);
    let newval = AtomicI32::new(oldval);

    let error = kernel::base::sysctl::int(req, &newval);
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

/// `kern.malloc`.
fn kern_malloc(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    sysctl_malloc(name, req.oldp, req.oldlenp, req.newp, req.newlen)
}

/// `kern.pool`.
fn kern_pool(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    sysctl_dopool(name, req.oldp, req.oldlenp)
}

/// The `kern` nodes of `bsd`'s subsystems, by id.
static KERN_NODES: [(i32, &dyn SysctlNode); 3] = [
    (KERN_POOL_DEBUG, &Node(kern_pool_debug)),
    (KERN_MALLOCSTATS, &Node(kern_malloc)),
    (KERN_POOL, &Node(kern_pool)),
];

/// The system's identity, for the kernel's sysctl nodes: the strings the build wrote into
/// `conf/vers.rs`, and the machine's name.
static VERS: Vers = Vers {
    ostype: OSTYPE,
    osrelease: OSRELEASE,
    osversion: OSVERSION,
    version: VERSION,
    machine: <Machine as MachineInfo>::MACHINE,
};

/// The top-level trees of `bsd`'s subsystems, by id (`ddb_sysctl` with `DDB`); `CTL_VFS` is
/// the kernel's (`kernel::fs::subr::VfsSysctl`, N5.4).
static TOP_NODES: [(i32, &dyn SysctlNode); 3] = [
    (CTL_NET, &ProcNode(crate::kern::uipc_domain::net_sysctl)),
    (CTL_MACHDEP, &ProcNode(crate::machine::cpu::cpu_sysctl)),
    (CTL_DDB, &ProcNode(crate::ddb::db_usrreq::ddb_sysctl)),
];

/// Registers `bsd`'s sysctl nodes and its bounded variable with the kernel's dispatcher
/// (`kernel::base::sysctl`) and tells the kernel the system's identity, once, before the first
/// `sysctl(2)` (`main`, with the other bridges); a second call changes nothing.
pub fn sysctl_register_legacy() {
    for &(ctl, n) in &TOP_NODES {
        let _ = kernel::base::sysctl::register_top(ctl, n);
    }
    for &(id, n) in &KERN_NODES {
        let _ = kernel::base::sysctl::register_kern(id, n);
    }
    let _ = kernel::base::sysctl::register_kern_vars(&SPLASSERT_VAR);
    let _ = kernel::base::vers::set(&VERS);
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for `kern_sysctl.rs`: the image's identity, and `sysctl(2)` itself through its
    // argument registers. The helpers' tests are `kernel::base::sysctl`'s.

    use std::assert_eq;
    use std::sync::MutexGuard;

    use super::*;
    use crate::kern::proc_glue::{procinit, test_process, test_setsid, test_thread};
    use crate::kern::subr_pool::tests::setup_real_memory;
    use kernel::proc::cred::CredRef;
    use kernel::proc::cred::Ucred;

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

    /// The kernel's identity is the image's: the strings the build wrote and the machine.
    #[test]
    fn the_kernel_has_the_image_s_identity() {
        sysctl_register_legacy();
        let v = kernel::base::vers::get();
        assert_eq!((v.ostype, v.osrelease), ("EmiBSD", "8.0"));
        assert_eq!((v.osversion, v.version), (OSVERSION, VERSION));
        assert_eq!(v.machine, "host");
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
}
/* </TESTS> */
