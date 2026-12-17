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

/*
 * Copyright (c) 2002 Niklas Hallqvist.  All rights reserved.
 * Copyright (c) 2012 Joel Sing <jsing@openbsd.org>.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! bio(4)'s glue over the kernel's (`kernel::dev::bio`): the pseudo-device's entry points of
//! `cdevsw[79]` and the registration of the controllers still in `bsd` (mpi(4), softraid(4); nvme(4) is the
//! kernel's since N7.7a).
//!
//! Upstream: sys/dev/bio.c @ 3ce1f3f79392
//! LZ: sys/dev/bio.rs@e8249449d905
//!
//! `pseudo-device bio 1` is configured ([`NBIO`]); the `bioattach` pseudo-device attach
//! function is in `pdevinit[]` and `bioopen`/`bioclose`/`bioioctl` are `cdevsw[79]`
//! (`cdev_bio_init`), which call the kernel's [`kernel::dev::bio::bioioctl`]. A legacy
//! controller registers with its `&'static Device` and a [`BioIoctl`] over it: the kernel's
//! registry holds its node (`node_of`) and calls [`legacy_bioctl`], which finds the
//! controller's function in [`LEGACY`] by the node and hands it the node's legacy header
//! (the same `&Device`: a registered controller is in its driver's unit table).
//!
//! ## Deviations
//! - `bm_ioctl` of a legacy controller is a [`BioIoctl`] (`fn(&Device, u64, &mut [u8]) ->
//!   Result<(), Errno>`), and `bio_register` returns `Result<(), Errno>` (`ENOMEM` for a
//!   failed `M_NOWAIT` allocation).
//!
//! ## Redesign
//! - N7.7f (U201): bio(4) is the kernel's (`kernel::dev::bio`: the registry, `bioioctl`,
//!   `bio_status`); this file keeps the device switch's entry points and the legacy
//!   registration, scaffolding until mpi (N7.7c) and softraid (N7.7f part D)
//!   register their nodes themselves and `cdevsw` is the kernel's (N8): docs/SCAFFOLDING.md.
//!   A legacy controller's ioctl takes the kernel registry's lock and then [`LEGACY`]'s, one
//!   leaf mutex more than a kernel controller's, on bioctl(8)'s path only.

use alloc::vec::Vec;

use hal::cpu::intr::IPL_NONE;
use hal::mem::malloc::MArc;
use hal::sync::mutex::Mutexed;
use kernel::dev::device::DevRef;

pub use kernel::dev::bio::{bio_error, bio_info, bio_status, bio_warn};

use crate::dev::biovar::BioStatus;
use crate::kern::subr_autoconf::{legacy_device, node_of};
use crate::sys::device::Device;
use crate::sys::errno::Errno::{self, ENOENT, ENOMEM};
use crate::sys::proc::Proc;
use crate::sys::types::Dev;

/// `NBIO`: the count `config(8)` writes into `bio.h` for `pseudo-device bio 1`.
pub const NBIO: i32 = 1;

/// The ioctl function a legacy controller registers: its device, the command and the kernel
/// copy of the argument (`int (*bm_ioctl)(struct device *, u_long, caddr_t)`).
pub type BioIoctl = fn(&Device, u64, &mut [u8]) -> Result<(), Errno>;

/// A legacy controller's registration.
struct Legacy {
    /// The controller's legacy header, by address (what `bio_unregister` names).
    dev: usize,
    /// Its node, as the kernel's registry holds it.
    node: DevRef,
    /// Its function.
    ioctl: BioIoctl,
}

/// The legacy controllers' functions, by node.
static LEGACY: Mutexed<Vec<Legacy>> = Mutexed::new(IPL_NONE, Vec::new());

/// `bioattach`: the pseudo-device's attach function; nothing to do.
pub fn bioattach(_nunits: i32) {}

/// `bioopen`.
pub fn bioopen(_dev: Dev, _flags: i32, _mode: i32, _p: &Proc) -> Result<(), Errno> {
    Ok(())
}

/// `bioclose`.
pub fn bioclose(_dev: Dev, _flags: i32, _mode: i32, _p: Option<&Proc>) -> Result<(), Errno> {
    Ok(())
}

/// `bioioctl`: the kernel's.
pub fn bioioctl(_dev: Dev, cmd: u64, addr: &mut [u8], _flag: i32, _p: &Proc) -> Result<(), Errno> {
    kernel::dev::bio::bioioctl(cmd, addr)
}

/// `bio_register` of a legacy controller: its node registered with the kernel's bio(4),
/// its function kept here.
pub fn bio_register(dev: &'static Device, ioctl: BioIoctl) -> Result<(), Errno> {
    let node = node_of(dev);
    {
        let mut legacy = LEGACY.lock();
        legacy.try_reserve(1).map_err(|_| ENOMEM)?;
        legacy.push(Legacy {
            dev: core::ptr::from_ref(dev).addr(),
            node: node.clone(),
            ioctl,
        });
    }
    let r = kernel::dev::bio::bio_register(&node, legacy_bioctl);
    if r.is_err() {
        // Only the entry pushed above goes (the last of this node's): an earlier successful
        // registration of the same device keeps its own.
        let mut legacy = LEGACY.lock();
        if let Some(at) = legacy.iter().rposition(|l| MArc::ptr_eq(&l.node, &node)) {
            let gone = legacy.remove(at);
            drop(legacy);
            drop(gone);
        }
    }
    r
}

/// `bio_unregister` of a legacy controller.
pub fn bio_unregister(dev: &Device) {
    let addr = core::ptr::from_ref(dev).addr();
    let node = {
        let mut legacy = LEGACY.lock();
        let node = legacy
            .iter()
            .find(|l| l.dev == addr)
            .map(|l| l.node.clone());
        legacy.retain(|l| l.dev != addr);
        node
    };
    if let Some(node) = node {
        kernel::dev::bio::bio_unregister(&node);
    }
}

/// The kernel's call of a legacy controller: its function, found by its node, on its
/// legacy header.
fn legacy_bioctl(node: &DevRef, cmd: u64, addr: &mut [u8]) -> Result<(), Errno> {
    let ioctl = LEGACY
        .lock()
        .iter()
        .find(|l| MArc::ptr_eq(&l.node, node))
        .map(|l| l.ioctl)
        .ok_or(ENOENT)?;
    ioctl(legacy_device(node), cmd, addr)
}

/// `bio_status_init`: an empty status of the legacy controller `dv` (the kernel's, on its
/// node).
pub fn bio_status_init(bs: &mut BioStatus, dv: &Device) {
    kernel::dev::bio::bio_status_init(bs, &node_of(dv));
}

/// Host tests: the legacy controllers and the kernel's registry forgotten, their handles
/// not dropped (nodes of an earlier test's memory), from `setup_real_memory`.
#[cfg(test)]
pub(crate) fn bio_test_reset() {
    for l in core::mem::take(&mut *LEGACY.lock()) {
        core::mem::forget(l);
    }
    kernel::dev::bio::bio_test_reset();
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the glue: the pseudo-device's count and entry points, and a legacy
    // controller's registration through the kernel's registry (BIOCLOCATE by name, an ioctl
    // by cookie reaching the legacy function, unregistration). The registry's own cases and
    // the status messages are the kernel's tests (kernel::dev::bio).

    use core::ffi::c_void;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::boxed::Box;

    use hal::mem::pod;
    use hal::user::{UserPtr, zeroed};
    use kernel::testutil::USER_BASE;
    use sysdefs::dev::biovar::{BIOCINQ, BIOCLOCATE, BioLocate, BiocInq};

    use super::*;
    use crate::kern::subr_autoconf::device_hold;
    use crate::kern::subr_pool::tests::setup_real_memory;
    use crate::sys::device::{Cfattach, Cfdata, Cfdriver, DV_DULL};
    use crate::sys::types::makedev;

    /// The calls of [`legacy_ioctl`], this test's own counter.
    static LEGACY_CALLS: AtomicUsize = AtomicUsize::new(0);

    /// The legacy controller's header the test registered, by address.
    static LEGACY_DEV: AtomicUsize = AtomicUsize::new(0);

    /// A legacy controller's ioctl: checks it got its own header, counts the call and
    /// answers `BIOCINQ` with `bi_novol` 7.
    fn legacy_ioctl(dev: &Device, cmd: u64, addr: &mut [u8]) -> Result<(), Errno> {
        assert_eq!(
            core::ptr::from_ref(dev).addr(),
            LEGACY_DEV.load(Ordering::Relaxed)
        );
        assert_eq!(cmd, BIOCINQ);
        LEGACY_CALLS.fetch_add(1, Ordering::Relaxed);
        let mut inq = pod::at::<BiocInq>(addr, 0).ok_or(Errno::EINVAL)?;
        inq.bi_novol = 7;
        assert!(pod::put(addr, 0, &inq));
        Ok(())
    }

    fn noop_attach(_parent: Option<&Device>, _self: &Device, _aux: *mut c_void) {}

    /// `BIOCLOCATE` of `name` through a user address of this test: the cookie.
    fn locate(name: &[u8]) -> Result<usize, Errno> {
        let uaddr = USER_BASE + 0x3_e800;
        UserPtr::<u8>::new(uaddr).copyoutstr(name)?;
        let mut loc: BioLocate = zeroed();
        loc.bl_name = uaddr;
        let mut arg = [0u8; size_of::<BioLocate>()];
        assert!(pod::put(&mut arg, 0, &loc));
        kernel::dev::bio::bioioctl(BIOCLOCATE, &mut arg)?;
        Ok(pod::at::<BioLocate>(&arg, 0)
            .expect("written")
            .bl_bio
            .bio_cookie)
    }

    /// `BIOCINQ` with `cookie`: the `bi_novol` the controller wrote.
    fn inquire(cookie: usize) -> Result<i32, Errno> {
        let mut inq: BiocInq = zeroed();
        inq.bi_bio.bio_cookie = cookie;
        let mut arg = [0u8; size_of::<BiocInq>()];
        assert!(pod::put(&mut arg, 0, &inq));
        kernel::dev::bio::bioioctl(BIOCINQ, &mut arg)?;
        Ok(pod::at::<BiocInq>(&arg, 0).expect("written").bi_novol)
    }

    #[test]
    fn bioattach_and_the_pseudo_device_count() {
        bioattach(NBIO);
        assert_eq!(NBIO, 1);
    }

    #[test]
    fn the_device_switch_reaches_the_kernel() {
        let _g = setup_real_memory();
        let p = crate::kern::proc_glue::test_thread(crate::kern::proc_glue::test_process(1));
        let dev = makedev(79, 0);
        bioopen(dev, 0, 0, p).expect("open");
        assert_eq!(
            bioioctl(dev, 0x2000_7401, &mut [0u8; 64], 0, p),
            Err(Errno::ENOTTY)
        );
        bioclose(dev, 0, 0, Some(p)).expect("close");
    }

    /// A legacy controller (softraid's, mpi's or nvme's shape: a `&'static Device` header)
    /// registered here is found by name through the kernel's registry, its ioctl reaches the
    /// legacy function on its own header, and after its unregister both are `ENOENT`.
    #[test]
    fn a_legacy_controller_is_reached_through_the_kernel_then_forgotten() {
        let _g = setup_real_memory();
        let ca: &'static Cfattach = Box::leak(Box::new(Cfattach {
            ca_devsize: size_of::<Device>(),
            ca_match: None,
            ca_attach: noop_attach,
            ca_detach: None,
            ca_activate: None,
        }));
        let cd: &'static Cfdriver = Box::leak(Box::new(Cfdriver::new(b"tlbio", DV_DULL, 0)));
        let row: &'static Cfdata =
            Box::leak(Box::new(Cfdata::new(ca, cd, 0, 0, &[], 0, &[], 0, 0)));
        // A kernel node over the legacy row, and its legacy header, held for the test.
        let node = kernel::dev::pv::virtio::test_node(row, "tlbio0");
        let dev = device_hold(&node);
        LEGACY_DEV.store(core::ptr::from_ref(dev).addr(), Ordering::Relaxed);

        bio_register(dev, legacy_ioctl).expect("room");
        let cookie = locate(b"tlbio0\0").expect("tlbio0 is registered");
        let calls = LEGACY_CALLS.load(Ordering::Relaxed);
        assert_eq!(inquire(cookie), Ok(7));
        assert_eq!(LEGACY_CALLS.load(Ordering::Relaxed), calls + 1);

        bio_unregister(dev);
        assert_eq!(locate(b"tlbio0\0"), Err(ENOENT));
        assert_eq!(inquire(cookie), Err(ENOENT));
        let addr = core::ptr::from_ref(dev).addr();
        assert!(LEGACY.lock().iter().all(|l| l.dev != addr));
        assert_eq!(LEGACY_CALLS.load(Ordering::Relaxed), calls + 1);
    }
}
/* </TESTS> */
