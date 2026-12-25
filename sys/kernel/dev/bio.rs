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
//! bio(4): a device controller ioctl tunnelling device.
//!
//! Upstream: sys/dev/bio.c @ 3ce1f3f79392
//! LZ: sys/dev/bio.rs@e8249449d905
//!
//! RAID controllers and volume managers (softraid(4), the scsibus, mpi(4), nvme(4)) register
//! themselves with [`bio_register`] and get their `BIOC*` ioctls through `/dev/bio`. A
//! program first asks for the cookie of a controller by name (`BIOCLOCATE`: `bioctl(8)`
//! passes `"softraid0"`), then puts that cookie in the `struct bio` that heads every other bio
//! ioctl; [`bioioctl`] finds the registered device by its cookie and hands the ioctl to the
//! function it registered. The cookies are random, so a program cannot guess another
//! device's. The character device's entry points (`cdevsw[79]`) are still `bsd`'s, which
//! call [`bioioctl`].
//!
//! ## Deviations
//! - `bm_ioctl` is a [`BioIoctlFn`] (`fn(&DevRef, u64, &mut [u8]) -> Result<(), Errno>`, the
//!   C's `int (*)(struct device *, u_long, caddr_t)`), and `bio_register` returns
//!   `Result<(), Errno>` (`ENOMEM` for a failed `M_NOWAIT` allocation).
//! - The ioctl argument is a byte slice, the kernel copy `sys_ioctl` made; `struct
//!   bio_locate` and `struct bio` are read from it as `sysdefs`' `AbiPod` images. An argument
//!   too short for them is `EINVAL` (`sys_ioctl` sizes it from the command, so it never is).
//! - `bio_info`, `bio_warn`, `bio_error` and `bio_status` take `core::fmt::Arguments` where
//!   the C takes a format and a `va_list`; `print` is a `bool`.
//!
//! ## Redesign
//! - N7.7f (U201, U215): LZ's `bios` was `bsd`'s `RbtHead` of `malloc(9)`ed `BioMapping`s,
//!   intrusive and with no lock of its own (the kernel lock), behind an `unsafe impl Sync` and
//!   three `unsafe` blocks (the allocation's write, the insert and the remove), the device a
//!   `&'static Device`, and the scsibus reached it through the `Bio` bridge. Here the registry
//!   is [`BIOS`], a `Mutexed<Vec<Mapping>>` that owns its mappings, each holding a counted
//!   handle of its device (`DevRef`: the device lives while it is registered, as the C's caller
//!   guarantees by unregistering at detach), kept sorted by cookie, descending: the C's RBT
//!   order, so `bio_lookup`'s walk finds the same controller first and `bio_validate` is a
//!   binary search, O(log n) as the C's `RBT_FIND`. A registration is an insert into the sorted
//!   vector, O(n) where the C's is O(log n): n is the number of controllers (a handful, at
//!   autoconfiguration), so the vector's locality is the cheaper shape. The registry's mutex is
//!   a leaf (`IPL_NONE`) the kernel crate takes where the C relies on the kernel lock: one
//!   acquire per bio ioctl and per registration, none held across the controller's function,
//!   which [`bioioctl`] calls with a handle cloned out of the lock (a controller's ioctl
//!   sleeps). The scsibus calls [`bio_register`] directly: the bridge is gone.
//! - N8.8b: [`BioDev`] is `/dev/bio`'s row of the device switch: `bioopen` and `bioclose`
//!   do nothing, its ioctl is [`bioioctl`].

use alloc::vec::Vec;
use core::fmt::Arguments;
use core::marker::PhantomData;
use core::mem::offset_of;

use hal::cpu::intr::IPL_NONE;
use hal::mem::malloc::MArc;
use hal::mem::pod;
use hal::random::arc4random;
use hal::sync::mutex::Mutexed;
use hal::user::{UserPtr, zeroed};
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno::{self, EINVAL, ENOENT, ENOMEM, ENOTTY};
use sysdefs::base::types::Dev;
use sysdefs::dev::biovar::{
    BIO_MSG_COUNT, BIO_MSG_ERROR, BIO_MSG_INFO, BIO_MSG_WARN, BIO_STATUS_UNKNOWN, BIOCALARM,
    BIOCBLINK, BIOCCREATERAID, BIOCDELETERAID, BIOCDISCIPLINE, BIOCDISK, BIOCINQ, BIOCINSTALLBOOT,
    BIOCLOCATE, BIOCPATROL, BIOCSETSTATE, BIOCVOL, Bio, BioLocate, BioStatus,
};

use crate::base::prf::{Str, printf, snprintf};
use crate::dev::conf::CharDevice;
use crate::dev::device::{DevRef, Device};
use crate::file::event::Knote;
use crate::proc::{ProcGlue, Thread};

/// The ioctl function a controller registers: its device, the command and the kernel copy of
/// the argument (`int (*bm_ioctl)(struct device *, u_long, caddr_t)`).
pub type BioIoctlFn = fn(dev: &DevRef, cmd: u64, addr: &mut [u8]) -> Result<(), Errno>;

/// `struct bio_mapping`: a registered controller.
struct Mapping {
    /// `bm_cookie`: the random number `BIOCLOCATE` gives out for this controller.
    cookie: usize,
    /// `bm_dev`: the controller, held while it is registered.
    dev: DevRef,
    /// `bm_ioctl`: its ioctl function.
    ioctl: BioIoctlFn,
}

/// bio(4)'s row of the device switch, `cdev_bio_init(NBIO,bio)`: the ioctl tunnel.
pub struct BioDev<G>(PhantomData<fn() -> G>);

impl<G> BioDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `bios`: the registered controllers, by cookie, descending (`bio_cookie_cmp`'s order).
static BIOS: Mutexed<Vec<Mapping>> = Mutexed::new(IPL_NONE, Vec::new());

/// Where `cookie` is or would go in `bios`: the C's order, larger cookies first.
fn bio_search(bios: &[Mapping], cookie: usize) -> Result<usize, usize> {
    bios.binary_search_by(|m| cookie.cmp(&m.cookie))
}

/// `bioattach`: the pseudo-device's attach function; nothing to do.
pub fn bioattach(_nunits: i32) {}

/// `bioioctl`: `BIOCLOCATE` names a controller's cookie; every other bio ioctl goes to the
/// controller whose cookie its `struct bio` carries.
pub fn bioioctl(cmd: u64, addr: &mut [u8]) -> Result<(), Errno> {
    match cmd {
        BIOCLOCATE => {
            let mut locate = pod::at::<BioLocate>(addr, 0).ok_or(EINVAL)?;
            let mut name = [0u8; 16];
            UserPtr::<u8>::new(locate.bl_name).copyinstr(&mut name)?;
            locate.bl_bio.bio_cookie = bio_lookup(&name).ok_or(ENOENT)?;
            if !pod::put(addr, 0, &locate) {
                return Err(EINVAL);
            }
            Ok(())
        }
        BIOCINQ | BIOCDISK | BIOCVOL | BIOCALARM | BIOCBLINK | BIOCSETSTATE | BIOCCREATERAID
        | BIOCDELETERAID | BIOCDISCIPLINE | BIOCINSTALLBOOT | BIOCPATROL => {
            let cookie = pod::at::<usize>(addr, offset_of!(Bio, bio_cookie)).ok_or(EINVAL)?;
            let (dev, ioctl) = bio_validate(cookie).ok_or(ENOENT)?;
            // bio_delegate_ioctl
            ioctl(&dev, cmd, addr)
        }
        _ => Err(ENOTTY),
    }
}

impl<G: ProcGlue> CharDevice<G> for BioDev<G> {
    fn open(&self, _dev: Dev, _oflags: i32, _devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        Ok(())
    }

    fn close(
        &self,
        _dev: Dev,
        _fflag: i32,
        _devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        Ok(())
    }

    fn ioctl(
        &self,
        _dev: Dev,
        cmd: u64,
        data: &mut [u8],
        _fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        bioioctl(cmd, data)
    }

    /// NULL in the C's row: what `spec_kqfilter` answers for it.
    fn kqfilter(&self, _dev: Dev, _kn: &Knote<G>) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
}

/// `bio_register`: makes `dev` reachable through bio(4) under a new random cookie; its
/// ioctls go to `ioctl`. `ENOMEM` when the registry cannot grow (the C's `M_NOWAIT`).
///
/// The cookie is drawn before the registry's lock is taken (`arc4random` takes the random
/// pool's own mutex), so [`BIOS`] stays a leaf; a cookie already used is drawn again.
pub fn bio_register(dev: &DevRef, ioctl: BioIoctlFn) -> Result<(), Errno> {
    loop {
        let cookie = arc4random() as usize;
        let mut bios = BIOS.lock();
        bios.try_reserve(1).map_err(|_| ENOMEM)?;
        // Lets hope we don't have 4 billion bio_registers.
        if let Err(at) = bio_search(&bios, cookie) {
            bios.insert(
                at,
                Mapping {
                    cookie,
                    dev: dev.clone(),
                    ioctl,
                },
            );
            return Ok(());
        }
    }
}

/// `bio_unregister`: forgets every mapping of `dev`. The caller holds a handle of `dev`, so
/// the registry's are never the last and dropping them under the lock frees nothing.
pub fn bio_unregister(dev: &DevRef) {
    BIOS.lock().retain(|m| !MArc::ptr_eq(&m.dev, dev));
}

/// `bio_lookup`: the cookie of the controller called `name` (NUL-terminated), the first in
/// `bios`'s order.
fn bio_lookup(name: &[u8]) -> Option<usize> {
    let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
    BIOS.lock()
        .iter()
        .find(|m| m.dev.xname().as_bytes() == name)
        .map(|m| m.cookie)
}

/// `bio_validate`: the controller with this cookie and its function, its handle cloned out
/// of the registry's lock.
fn bio_validate(cookie: usize) -> Option<(DevRef, BioIoctlFn)> {
    let bios = BIOS.lock();
    let at = bio_search(&bios, cookie).ok()?;
    bios.get(at).map(|m| (m.dev.clone(), m.ioctl))
}

/// `bio_info`: adds an informational message to `bs`.
pub fn bio_info(bs: &mut BioStatus, print: bool, args: Arguments<'_>) {
    bio_status(bs, print, BIO_MSG_INFO, args);
}

/// `bio_warn`: adds a warning to `bs`.
pub fn bio_warn(bs: &mut BioStatus, print: bool, args: Arguments<'_>) {
    bio_status(bs, print, BIO_MSG_WARN, args);
}

/// `bio_error`: adds an error message to `bs`.
pub fn bio_error(bs: &mut BioStatus, print: bool, args: Arguments<'_>) {
    bio_status(bs, print, BIO_MSG_ERROR, args);
}

/// `bio_status_init`: an empty status of the controller `dv`.
pub fn bio_status_init(bs: &mut BioStatus, dv: &Device) {
    *bs = zeroed();
    bs.bs_status = BIO_STATUS_UNKNOWN;
    strlcpy(&mut bs.bs_controller, dv.xname().as_bytes());
}

/// `bio_status`: adds a message of `msg_type` to `bs` (and prints it when `print`); a full
/// `bs` only says so.
pub fn bio_status(bs: &mut BioStatus, print: bool, msg_type: i32, args: Arguments<'_>) {
    let idx = match usize::try_from(bs.bs_msg_count) {
        Ok(i) if i < BIO_MSG_COUNT => i,
        // `bs_msg_count >= BIO_MSG_COUNT` (a negative count, which no caller makes, too).
        _ => {
            printf(format_args!(
                "{}: insufficient message buffers\n",
                Str(&bs.bs_controller)
            ));
            return;
        }
    };
    bs.bs_msg_count += 1;

    let msg = &mut bs.bs_msgs[idx];
    msg.bm_type = msg_type;
    // vsnprintf: the bytes that fit before the last, then the NUL.
    snprintf(&mut msg.bm_msg, args);

    if print {
        printf(format_args!(
            "{}: {}\n",
            Str(&bs.bs_controller),
            Str(&bs.bs_msgs[idx].bm_msg)
        ));
    }
}

/// Host tests: is `dev` registered?
#[cfg(test)]
pub(crate) fn bio_registered(dev: &DevRef) -> bool {
    BIOS.lock().iter().any(|m| MArc::ptr_eq(&m.dev, dev))
}

/// Host tests: forgets every registration without dropping its handle (a device of an
/// earlier test's memory), as `setup_real_memory`'s other resets.
#[cfg(any(test, feature = "doubles"))]
pub fn bio_test_reset() {
    for m in core::mem::take(&mut *BIOS.lock()) {
        core::mem::forget(m);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of bio(4): registration, BIOCLOCATE through the host's user memory, the
    // ioctls by cookie, unregistration and the status messages. The registry is the
    // process's and the tests run in parallel (the scsibus tests register `scsibus0`), so
    // these name their controllers `tbio*`, look only for their own cookies and count their
    // own calls.

    use core::sync::atomic::{AtomicUsize, Ordering};

    use sysdefs::dev::biovar::{BIO_MSG_LEN, BiocInq};

    use super::*;
    use crate::dev::device::{ConfigRow, DriverOps};
    use crate::dev::pv::virtio::test_node;
    use crate::testutil::{self, USER_BASE, printf_count};

    /// A `tbio*` row (its driver is never called).
    struct Row;

    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &crate::dev::scsi::scsiconf::SCSIBUS
        }
        fn parents(&self) -> &'static [i16] {
            &[]
        }
        fn starunit1(&self) -> i16 {
            0
        }
        fn unit(&self) -> i16 {
            0
        }
        fn set_unit(&self, _unit: i16) {}
        fn fstate(&self) -> i16 {
            0
        }
        fn set_fstate(&self, _fstate: i16) {}
    }

    static ROW: Row = Row;

    /// The calls of [`tbio_ioctl`], this module's own counter.
    static CALLS: AtomicUsize = AtomicUsize::new(0);

    /// A controller's ioctl: counts the call and writes the device's unit name's last byte
    /// into `bi_novol`.
    fn tbio_ioctl(dev: &DevRef, cmd: u64, addr: &mut [u8]) -> Result<(), Errno> {
        CALLS.fetch_add(1, Ordering::Relaxed);
        assert_eq!(cmd, BIOCINQ);
        let mut inq = pod::at::<BiocInq>(addr, 0).ok_or(EINVAL)?;
        inq.bi_novol = i32::from(*dev.xname().as_bytes().last().unwrap_or(&0));
        assert!(pod::put(addr, 0, &inq));
        Ok(())
    }

    /// `BIOCLOCATE` of `name`, written at a user address of these tests: the cookie.
    fn locate(name: &[u8]) -> Result<usize, Errno> {
        let uaddr = USER_BASE + 0x3_f800;
        UserPtr::<u8>::new(uaddr).copyoutstr(name)?;
        let mut loc: BioLocate = zeroed();
        loc.bl_name = uaddr;
        let mut arg = [0u8; size_of::<BioLocate>()];
        assert!(pod::put(&mut arg, 0, &loc));
        bioioctl(BIOCLOCATE, &mut arg)?;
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
        bioioctl(BIOCINQ, &mut arg)?;
        Ok(pod::at::<BiocInq>(&arg, 0).expect("written").bi_novol)
    }

    #[test]
    fn a_registered_controller_is_reached_by_name_then_by_cookie() {
        testutil::install();
        let a = test_node(&ROW, "tbio1");
        let b = test_node(&ROW, "tbio2");
        bio_register(&a, tbio_ioctl).expect("room");
        bio_register(&b, tbio_ioctl).expect("room");

        let ca = locate(b"tbio1\0").expect("tbio1 is registered");
        let cb = locate(b"tbio2\0").expect("tbio2 is registered");
        assert_ne!(ca, cb);
        let calls = CALLS.load(Ordering::Relaxed);
        assert_eq!(inquire(ca), Ok(i32::from(b'1')));
        assert_eq!(inquire(cb), Ok(i32::from(b'2')));
        assert!(CALLS.load(Ordering::Relaxed) >= calls + 2);

        // The C's errors: no such name, a name too long for its 16 bytes, an unknown
        // command, an argument too short to hold its header.
        assert_eq!(locate(b"tbio9\0"), Err(ENOENT));
        assert_eq!(locate(b"tbio0123456789abcdef\0"), Err(Errno::ENAMETOOLONG));
        assert_eq!(bioioctl(0, &mut [0u8; 64]), Err(ENOTTY));
        assert_eq!(bioioctl(BIOCINQ, &mut [0u8; 4]), Err(EINVAL));
        assert_eq!(bioioctl(BIOCLOCATE, &mut [0u8; 4]), Err(EINVAL));

        bio_unregister(&a);
        assert_eq!(locate(b"tbio1\0"), Err(ENOENT));
        assert_eq!(inquire(ca), Err(ENOENT));
        assert_eq!(inquire(cb), Ok(i32::from(b'2')));
        bio_unregister(&b);
        assert_eq!(inquire(cb), Err(ENOENT));
    }

    #[test]
    fn the_registry_keeps_the_c_order() {
        testutil::install();
        let d = test_node(&ROW, "tbio3");
        for _ in 0..8 {
            bio_register(&d, tbio_ioctl).expect("room");
        }
        {
            let bios = BIOS.lock();
            assert!(bios.windows(2).all(|w| w[0].cookie > w[1].cookie));
            assert_eq!(bios.iter().filter(|m| MArc::ptr_eq(&m.dev, &d)).count(), 8);
        }
        // bio_unregister forgets every mapping of the device.
        bio_unregister(&d);
        assert!(!BIOS.lock().iter().any(|m| MArc::ptr_eq(&m.dev, &d)));
    }

    #[test]
    fn status_messages_fill_then_say_so() {
        testutil::install();
        let d = test_node(&ROW, "tbio4");
        let mut bs: BioStatus = zeroed();
        bs.bs_msg_count = 3;
        bio_status_init(&mut bs, &d);
        assert_eq!(&bs.bs_controller[..6], b"tbio4\0");
        assert_eq!((bs.bs_status, bs.bs_msg_count), (BIO_STATUS_UNKNOWN, 0));

        let printed = "tbio4: chunk 0 is online\n";
        let p0 = printf_count(printed);
        bio_info(&mut bs, true, format_args!("chunk {} is online", 0));
        assert_eq!(printf_count(printed), p0 + 1);
        bio_warn(&mut bs, false, format_args!("{}", "x".repeat(300)));
        bio_error(&mut bs, false, format_args!("bad"));
        assert_eq!(bs.bs_msg_count, 3);
        assert_eq!(bs.bs_msgs[0].bm_type, BIO_MSG_INFO);
        assert_eq!(
            &bs.bs_msgs[0].bm_msg[..23],
            b"chunk 0 is online\0\0\0\0\0\0"
        );
        // vsnprintf: truncated to the buffer, NUL-terminated.
        assert_eq!(bs.bs_msgs[1].bm_type, BIO_MSG_WARN);
        assert!(
            bs.bs_msgs[1].bm_msg[..BIO_MSG_LEN - 1]
                .iter()
                .all(|&c| c == b'x')
        );
        assert_eq!(bs.bs_msgs[1].bm_msg[BIO_MSG_LEN - 1], 0);
        assert_eq!(bs.bs_msgs[2].bm_type, BIO_MSG_ERROR);

        bio_info(&mut bs, false, format_args!("four"));
        bio_info(&mut bs, false, format_args!("five"));
        let full = "tbio4: insufficient message buffers\n";
        let f0 = printf_count(full);
        bio_info(&mut bs, true, format_args!("six"));
        assert_eq!(printf_count(full), f0 + 1);
        assert_eq!(bs.bs_msg_count as usize, BIO_MSG_COUNT);
    }
}
/* </TESTS> */
