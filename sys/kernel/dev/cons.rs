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
 * Copyright (c) 1988 University of Utah.
 * Copyright (c) 1990, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * the Systems Programming Group of the University of Utah Computer
 * Science Department.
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
 * from: Utah $Hdr: cons.h 1.6 92/01/21$
 * from: Utah $Hdr: cons.c 1.7 92/01/21$
 *
 *	@(#)cons.h	8.1 (Berkeley) 6/10/93
 *	@(#)cons.c	8.2 (Berkeley) 1/12/94
 */
/* </LICENSES> */

/* <CODE> */
//! The console table in the kernel: `<dev/cons.h>` (the `struct consdev` contract and the
//! `CN_*` priorities) and `dev/cons.c` (`/dev/console`'s entry points over the real console
//! device, and the polled `cngetc`, `cnputc`, `cnpollc`, `cnbell` on top of `cn_tab`).
//!
//! Upstream: sys/dev/cons.h @ 3ce1f3f79392
//! Upstream: sys/dev/cons.c @ 3ce1f3f79392
//! LZ: sys/dev/cons.rs@e8249449d905
//!
//! A console driver implements [`ConsDev`] (the C's six functions of `struct consdev`),
//! registers it once ([`cn_register`]: an entry of the table with its `cn_dev` and `cn_pri`)
//! and makes it the console ([`cn_select`]: `cn_tab = cp`). Everything the kernel prints, and
//! everything `ddb(4)` prints, goes through [`cnputc`]. `/dev/console` (character major
//! [`CONSMAJOR`], [`cnopen`] .. [`cnkqfilter`]) is the real console device's tty seen through
//! `cn_tab->cn_dev`, or the terminal a `TIOCCONS` redirected it to (`constty`, the kernel
//! tty's, `kernel::tty::constty`).
//!
//! Locking, as the C's: the table is read with no lock and no `spl` (the polled routines run
//! after a panic, in ddb, at any IPL and on any CPU): one load of the current entry's number
//! and a read of a set-once slot. `cn_dev` and `cn_pri` are relaxed atomic words a driver's
//! attach writes, as the C's unlocked members. `cn_devvp` is the glue's ([`ConsTables`]),
//! taken by `cnopen` and `cnclose` under the kernel lock as the C's, behind a leaf mutex
//! only so the handle is never torn; no sleep and no call is made with it held.
//!
//! ## Deviations
//! - `cninit` (`dev/cninit.c`, the `constab[]` probe loop) is not ported: no arm64 kernel
//!   calls it (arm64's `consinit` attaches its console directly, `arm64/machdep.c:198`);
//!   [`ConsDev`] carries `probe` and `init`, and the entry its `cn_pri`, for amd64's loop
//!   (N10).
//! - `cnpollc` takes a `bool`; its `int on` is only ever 0 or 1.
//! - Fixed (C and LZ): `cnopen` tests `cn_devvp == NULL`, then `cdevvp` may sleep
//!   (`getnewvnode`), then stores (`cons.c:75-78`): two opens that race through the sleep
//!   both store, and the first one's vnode reference is never released. Here the reference
//!   is stored only if the slot is still empty when `cdevvp` returns; otherwise it is
//!   released at once.
//!
//! ## Redesign
//! - `struct consdev` (LZ: a struct of function pointers and two `Cell`s with `unsafe impl
//!   Sync`) -> the trait [`ConsDev`] (the six functions; `cn_pollc` defaults to
//!   `nullcnpollc`, a NULL `cn_bell` to nothing) and the table's [`ConsEntry`] (the driver's
//!   object, `cn_dev`, `cn_pri`).
//! - `cn_tab` (LZ: an `AtomicPtr<Consdev>` dereferenced under `unsafe`) -> `constab[]` with
//!   `cn_tab` an index (`CONSTAB`, `CN_TAB`): [`NCONS`] set-once slots, [`cn_register`]
//!   fills one per driver object (the same object gets the same entry back), and `cn_tab` is
//!   the selected slot's number plus one. Reading the console is one load and one slot
//!   read, no lock, as the C's pointer load; no `unsafe` (U60).
//! - `cn_devvp` (LZ: an `AtomicPtr<Vnode>` read back under `unsafe`) -> [`ConsTables`], the
//!   glue's vnode handle in a mutex, with a flag for [`console_tty`]'s unlocked test.
//! - `/dev/console`'s entry points are generic over the glue and reach the real device
//!   through the device switch's bridge (`kernel::fs::spec::Devsw`, until N8), where LZ
//!   indexed `cdevsw[]`; `bsd`'s row 0 names them through its shim (`sys/dev/cons.rs`).
//! - The console as `hal::cons` sees it ([`CONSOLE`], `hal::cons::Console`) is this module's;
//!   `bsd` registers it where its `BsdCons` was (until N9, `docs/SCAFFOLDING.md`), so the
//!   `Console` bridge is paid. `kern.consdev` is [`ConsdevNode`].
//! - `TtyDevsw`'s `console_tty`, `console_write` and `console_dev` (N7.3c) are this module's
//!   [`console_tty`], [`cnwrite`] and [`cn_tab`]: the kernel's terminal and log call them
//!   directly (U61).

use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

use hal::cpu::intr::IPL_NONE;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Dev;

use crate::assert::kpanic;
use crate::base::sysctl::{SysctlNode, SysctlReq, rdstruct};
use crate::file::event::Knote;
use crate::file::uio::Uio;
use crate::fs::bio::NODEV;
use crate::fs::spec::devsw;
use crate::fs::subr::{cdevvp, vcount, vfinddev, vrele};
use crate::fs::vnode::{VCHR, Vnode};
use crate::net::if_var::AtomicCell;
use crate::proc::{ProcGlue, Thread, suser};
use crate::tty::termios::TIOCCONS;
use crate::tty::{Tty, constty, set_constty};

/// Values for `cn_pri`: policy for console selection.
///
/// `CN_DEAD`: device does not exist.
pub const CN_DEAD: u32 = 0;
/// Device exists and is low priority.
pub const CN_LOWPRI: u32 = 1;
/// Device exists and is medium priority.
pub const CN_MIDPRI: u32 = 2;
/// Device exists and is high priority.
pub const CN_HIGHPRI: u32 = 3;
/// Use this device.
pub const CN_FORCED: u32 = 4;

/// `CONSMAJOR`: the major number of `/dev/console` (XXX in C too).
pub const CONSMAJOR: u32 = 0;

/// The entries of the table: one per console driver object (pluart, wsdisplay, com, the host
/// double), more than any kernel registers.
pub const NCONS: usize = 8;

/// An entry of the console table (`struct consdev`'s data): the driver's routines, the device
/// they answer for and the entry's priority.
pub struct ConsEntry {
    /// The driver's routines.
    ops: &'static dyn ConsDev,
    /// `cn_dev`: major/minor of device.
    pub cn_dev: AtomicCell<Dev>,
    /// `cn_pri`: picking order; the higher the better.
    pub cn_pri: AtomicCell<u32>,
}

impl ConsEntry {
    /// The driver's routines.
    pub fn ops(&self) -> &'static dyn ConsDev {
        self.ops
    }

    /// Whether this entry is `ops`'s (`cn_tab == &wsdisplay_cons`).
    pub fn is(&self, ops: &dyn ConsDev) -> bool {
        ptr::addr_eq(self.ops, ops)
    }
}

/// An entry of the table, as [`cn_register`] hands it out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsId(usize);

/// What `/dev/console` keeps of the glue's vnodes: `cn_devvp`.
pub struct ConsTables<G: ProcGlue> {
    /// `cn_devvp`: vnode for underlying device, `None` when none (a held reference).
    cn_devvp: Mutexed<Option<&'static Vnode<G>>>,
    /// `cn_devvp != NULL`, written under `cn_devvp`'s lock, read without it.
    cn_devvp_set: AtomicBool,
}

impl<G: ProcGlue> ConsTables<G> {
    /// No vnode held.
    pub const fn new() -> Self {
        Self {
            cn_devvp: Mutexed::new(IPL_NONE, None),
            cn_devvp_set: AtomicBool::new(false),
        }
    }
}

impl<G: ProcGlue> Default for ConsTables<G> {
    fn default() -> Self {
        Self::new()
    }
}

/// The kernel's console as `hal::cons` reaches it (`cnputc`, `cngetc`, `cnpollc` of this
/// module).
pub struct KernelCons;

/// `constab[]`: the registered entries.
static CONSTAB: [OnceStatic<ConsEntry>; NCONS] = [const { OnceStatic::new() }; NCONS];

/// `cn_tab`: the selected entry's number plus one, 0 while there is no console.
static CN_TAB: AtomicUsize = AtomicUsize::new(0);

/// `cnpollc`'s `static int refcount`.
static CNPOLLC_REFCOUNT: AtomicI32 = AtomicI32::new(0);

/// The console as `bsd` registers it for `hal::cons` (`hal::bridges::register_console`).
pub static CONSOLE: KernelCons = KernelCons;

/// `struct consdev`'s routines: a console device's polled interface.
pub trait ConsDev: Sync {
    /// `cn_probe`: probe hardware and fill in consdev info (`cninit`'s loop; none on arm64).
    fn probe(&self, _cp: &ConsEntry) {}
    /// `cn_init`: turn on as console (`cninit`'s; none on arm64).
    fn init(&self, _cp: &ConsEntry) {}
    /// `cn_getc`: kernel getchar interface.
    fn getc(&self, dev: Dev) -> i32;
    /// `cn_putc`: kernel putchar interface.
    fn putc(&self, dev: Dev, c: i32);
    /// `cn_pollc`: turn on and off polling (`nullcnpollc` by default).
    fn pollc(&self, _dev: Dev, _on: bool) {}
    /// `cn_bell`: ring bell (nothing by default: a NULL `cn_bell`).
    fn bell(&self, _dev: Dev, _pitch: u32, _period: u32, _volume: u32) {}
}

/// Registers `ops` as an entry of the console table with priority `pri` and device `NODEV`,
/// or finds the entry it already has (the C's `struct consdev` is the driver's static, so a
/// driver's entry is always the same one). `panic(9)` past [`NCONS`] drivers.
pub fn cn_register(ops: &'static dyn ConsDev, pri: u32) -> ConsId {
    for (i, slot) in CONSTAB.iter().enumerate() {
        loop {
            if let Some(e) = slot.get() {
                if e.is(ops) {
                    return ConsId(i);
                }
                break;
            }
            let e = ConsEntry {
                ops,
                cn_dev: AtomicCell::new(),
                cn_pri: AtomicCell::new(),
            };
            e.cn_dev.set(NODEV);
            e.cn_pri.set(pri);
            if slot.set(e).is_ok() {
                return ConsId(i);
            }
            // Another registration filled the slot first: look at what it put there.
        }
    }
    kpanic(format_args!("cn_register: console table full"))
}

/// The entry `id` names.
pub fn cn_entry(id: ConsId) -> &'static ConsEntry {
    match CONSTAB[id.0].get() {
        Some(e) => e,
        None => kpanic(format_args!("cn_entry: no entry {}", id.0)),
    }
}

/// Makes entry `id` the console device (`cn_tab = cp`).
pub fn cn_select(id: ConsId) {
    let _ = cn_entry(id);
    CN_TAB.store(id.0 + 1, Ordering::Release);
}

/// The console device, if any (`cn_tab`).
#[inline]
pub fn cn_tab() -> Option<&'static ConsEntry> {
    match CN_TAB.load(Ordering::Acquire) {
        0 => None,
        n => CONSTAB.get(n - 1).and_then(OnceStatic::get),
    }
}

/// `constty || cn_devvp`: the console is a terminal `cnwrite` reaches (a `TIOCCONS`
/// redirection, or `/dev/console` opened): `dosendsyslog`'s test (`kernel::base::log`).
pub fn console_tty<G: ProcGlue>() -> bool {
    constty::<G>().is_some() || G::tables().cons.cn_devvp_set.load(Ordering::Relaxed)
}

/// `cnopen`: always open the 'real' console device, so we don't get nailed later. This
/// follows normal device semantics; they always get open() calls.
pub fn cnopen<G: ProcGlue>(dev: Dev, flag: i32, mode: i32, p: &Thread<G>) -> Result<(), Errno> {
    let Some(cp) = cn_tab() else {
        return Ok(());
    };

    let cndev = cp.cn_dev.get();
    if cndev == NODEV {
        return Err(Errno::ENXIO);
    }
    #[cfg(feature = "diagnostic")]
    if cndev == dev {
        kpanic(format_args!("cnopen: recursive"));
    }
    let _ = dev;
    let t = &G::tables().cons;
    if t.cn_devvp.lock().is_none() {
        // try to get a reference on its vnode, but fail silently
        if let Ok(Some(vp)) = cdevvp::<G>(cndev) {
            let lost = {
                let mut held = t.cn_devvp.lock();
                if held.is_none() {
                    *held = Some(vp);
                    t.cn_devvp_set.store(true, Ordering::Relaxed);
                    None
                } else {
                    // Another open stored one while `cdevvp` slept (the deviations).
                    Some(vp)
                }
            };
            if let Some(vp) = lost {
                vrele(vp);
            }
        }
    }
    devsw::<G>().cdev_open(cndev, flag, mode, p)
}

/// `cnclose`: if the real console isn't otherwise open, close it. If it's otherwise open,
/// don't close it, because that'll screw up others who have it open.
pub fn cnclose<G: ProcGlue>(
    _dev: Dev,
    flag: i32,
    mode: i32,
    p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    let Some(cp) = cn_tab() else {
        return Ok(());
    };

    let dev = cp.cn_dev.get();
    let t = &G::tables().cons;
    let vp = {
        let mut held = t.cn_devvp.lock();
        t.cn_devvp_set.store(false, Ordering::Relaxed);
        held.take()
    };
    if let Some(vp) = vp {
        // release our reference to real dev's vnode
        vrele(vp);
    }
    if vfinddev::<G>(dev, VCHR).is_some_and(|vp| vcount(vp) != 0) {
        return Ok(());
    }
    devsw::<G>().cdev_close(dev, flag, mode, p)
}

/// `cnread`: if we would redirect input, punt. This will keep strange things from happening
/// to people who are using the real console. Nothing should be using /dev/console for input
/// (except a shell in single-user mode, but then, one wouldn't TIOCCONS then).
pub fn cnread<G: ProcGlue>(_dev: Dev, uio: &mut Uio<'_, G>, flag: i32) -> Result<(), Errno> {
    if constty::<G>().is_some() {
        return Ok(());
    }
    let Some(cp) = cn_tab() else {
        return Err(Errno::ENXIO);
    };

    let dev = cp.cn_dev.get();
    devsw::<G>().cdev_read(dev, uio, flag)
}

/// The device `/dev/console`'s output and ioctls go to: `constty`'s, else the console's;
/// `ENXIO` without either (`cnwrite`'s, `cnioctl`'s and `cnkqfilter`'s same three lines).
fn redirect<G: ProcGlue>() -> Result<Dev, Errno> {
    if let Some(tp) = constty::<G>() {
        Ok(tp.t_dev.get())
    } else if let Some(cp) = cn_tab() {
        Ok(cp.cn_dev.get())
    } else {
        Err(Errno::ENXIO)
    }
}

/// `cnwrite`: redirect output, if that's appropriate. If there's no real console, return
/// `ENXIO`.
pub fn cnwrite<G: ProcGlue>(_dev: Dev, uio: &mut Uio<'_, G>, flag: i32) -> Result<(), Errno> {
    let dev = redirect::<G>()?;
    devsw::<G>().cdev_write(dev, uio, flag)
}

/// `cnstop`.
pub fn cnstop<G: ProcGlue>(_tp: &Tty<G>, _flag: i32) -> Result<(), Errno> {
    Ok(())
}

/// `cnioctl`.
pub fn cnioctl<G: ProcGlue>(
    _dev: Dev,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    // Superuser can always use this to wrest control of console output from the "virtual"
    // console.
    if cmd == TIOCCONS && constty::<G>().is_some() {
        suser(p)?;
        set_constty::<G>(None);
        return Ok(());
    }

    // Redirect the ioctl, if that's appropriate. Note that strange things can happen, if a
    // program does ioctls on /dev/console, then the console is redirected out from under
    // it.
    let dev = redirect::<G>()?;
    devsw::<G>().cdev_ioctl(dev, cmd, data, flag, p)
}

/// `cnkqfilter`: redirect output, if that's appropriate. If there's no real console,
/// return `ENXIO`.
pub fn cnkqfilter<G: ProcGlue>(_dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
    let dev = redirect::<G>()?;
    devsw::<G>()
        .cdev_kqfilter(dev, kn)
        .unwrap_or(Err(Errno::EOPNOTSUPP))
}

/// `cngetc`: reads one character from the console, blocking; 0 when there is no console.
pub fn cngetc() -> i32 {
    match cn_tab() {
        None => 0,
        Some(cp) => cp.ops.getc(cp.cn_dev.get()),
    }
}

/// `cnputc`: writes one character to the console, a `'\n'` followed by `'\r'`. A NUL and the
/// absence of a console are ignored.
pub fn cnputc(c: i32) {
    let Some(cp) = cn_tab() else {
        return;
    };
    if c != 0 {
        cp.ops.putc(cp.cn_dev.get(), c);
        if c == i32::from(b'\n') {
            cp.ops.putc(cp.cn_dev.get(), i32::from(b'\r'));
        }
    }
}

/// `cnpollc`: turns polling on or off, reference-counted so nested users agree.
pub fn cnpollc(on: bool) {
    let Some(cp) = cn_tab() else {
        return;
    };
    if !on {
        CNPOLLC_REFCOUNT.fetch_sub(1, Ordering::Relaxed);
    }
    if CNPOLLC_REFCOUNT.load(Ordering::Relaxed) == 0 {
        cp.ops.pollc(cp.cn_dev.get(), on);
    }
    if on {
        CNPOLLC_REFCOUNT.fetch_add(1, Ordering::Relaxed);
    }
}

/// `cnbell`: rings the console bell, if the device has one.
pub fn cnbell(pitch: u32, period: u32, volume: u32) {
    if let Some(cp) = cn_tab() {
        cp.ops.bell(cp.cn_dev.get(), pitch, period, volume);
    }
}

impl hal::cons::Console for KernelCons {
    fn cnputc(&self, c: u8) {
        cnputc(i32::from(c));
    }

    fn cngetc(&self) -> i32 {
        cngetc()
    }

    fn cnpollc(&self, on: bool) {
        cnpollc(on);
    }
}

/// `kern.consdev` (`KERN_CONSDEV`): the console's device number, `NODEV` without one.
pub struct ConsdevNode;

impl SysctlNode for ConsdevNode {
    fn sysctl(&self, _name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
        let dev = cn_tab().map_or(NODEV, |cn| cn.cn_dev.get());
        rdstruct(req, &dev.to_ne_bytes())
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The table: one entry per driver object, selection, the polled routines' rules (the NUL,
    // the carriage return, the counted polling), the bell, kern.consdev. The table is global,
    // so the tests that select hold `TABLE`; output is recorded per thread, since a test of
    // another module may print through whatever is selected.

    use core::cell::RefCell;
    use std::sync::{Mutex, MutexGuard};
    use std::thread_local;
    use std::vec::Vec;

    use hal::user::UserPtr;
    use sysdefs::base::types::makedev;

    use super::*;
    use crate::testutil;

    static TABLE: Mutex<()> = Mutex::new(());

    fn table() -> MutexGuard<'static, ()> {
        TABLE.lock().unwrap_or_else(|e| e.into_inner())
    }

    thread_local! {
        static OUT: RefCell<Vec<(u8, Dev, i32)>> = const { RefCell::new(Vec::new()) };
        static POLL: RefCell<Vec<bool>> = const { RefCell::new(Vec::new()) };
        static BELL: RefCell<Vec<(Dev, u32, u32, u32)>> = const { RefCell::new(Vec::new()) };
    }

    /// A console device that records what it is given, tagged by its id.
    struct Rec(u8);

    impl ConsDev for Rec {
        fn getc(&self, _dev: Dev) -> i32 {
            i32::from(b'x')
        }
        fn putc(&self, dev: Dev, c: i32) {
            OUT.with(|o| o.borrow_mut().push((self.0, dev, c)));
        }
        fn pollc(&self, _dev: Dev, on: bool) {
            POLL.with(|p| p.borrow_mut().push(on));
        }
        fn bell(&self, dev: Dev, pitch: u32, period: u32, volume: u32) {
            BELL.with(|b| b.borrow_mut().push((dev, pitch, period, volume)));
        }
    }

    /// A device with every default: no polling, no bell.
    struct Bare;

    impl ConsDev for Bare {
        fn getc(&self, _dev: Dev) -> i32 {
            0
        }
        fn putc(&self, _dev: Dev, _c: i32) {}
    }

    static A: Rec = Rec(1);
    static B: Rec = Rec(2);
    static BARE: Bare = Bare;

    fn out() -> Vec<(u8, Dev, i32)> {
        OUT.with(|o| core::mem::take(&mut *o.borrow_mut()))
    }

    #[test]
    fn one_entry_per_driver_object_and_selection_moves_cn_tab() {
        let _t = table();
        let a = cn_register(&A, CN_MIDPRI);
        let b = cn_register(&B, CN_LOWPRI);
        assert_ne!(a, b);
        // The same object gets its entry back; the priority given first stays.
        assert_eq!(cn_register(&A, CN_HIGHPRI), a);
        let ea = cn_entry(a);
        assert!(ea.is(&A) && !ea.is(&B));
        assert_eq!(ea.cn_pri.get(), CN_MIDPRI);
        assert_eq!(ea.cn_dev.get(), NODEV);

        cn_select(a);
        assert!(cn_tab().is_some_and(|cn| cn.is(&A)));
        ea.cn_dev.set(makedev(8, 0));
        out();
        cnputc(i32::from(b'a'));
        cn_select(b);
        cn_entry(b).cn_dev.set(makedev(12, 0));
        cnputc(i32::from(b'b'));
        assert_eq!(
            out(),
            [
                (1, makedev(8, 0), i32::from(b'a')),
                (2, makedev(12, 0), i32::from(b'b'))
            ]
        );
    }

    #[test]
    fn newline_gets_a_carriage_return_nul_is_dropped_and_polling_is_counted() {
        let _t = table();
        cn_select(cn_register(&A, CN_MIDPRI));
        out();
        cnputc(0);
        cnputc(i32::from(b'a'));
        cnputc(i32::from(b'\n'));
        let chars: Vec<i32> = out().into_iter().map(|(_, _, c)| c).collect();
        assert_eq!(chars, [i32::from(b'a'), 10, 13]);
        assert_eq!(cngetc(), i32::from(b'x'));

        POLL.with(|p| p.borrow_mut().clear());
        cnpollc(true);
        cnpollc(true);
        cnpollc(false);
        cnpollc(false);
        POLL.with(|p| assert_eq!(*p.borrow(), [true, false]));

        let dev = cn_tab().map(|cn| cn.cn_dev.get());
        cnbell(1, 2, 3);
        BELL.with(|b| assert_eq!(b.borrow().last().map(|b| (b.1, b.2, b.3)), Some((1, 2, 3))));
        assert_eq!(BELL.with(|b| b.borrow().last().map(|b| b.0)), dev);

        // `nullcnpollc` and a NULL `cn_bell`: nothing happens.
        cn_select(cn_register(&BARE, CN_LOWPRI));
        cnpollc(true);
        cnpollc(false);
        cnbell(1, 2, 3);
        assert_eq!(cngetc(), 0);
    }

    #[test]
    fn kern_consdev_is_the_console_s_device() {
        let _t = table();
        testutil::install();
        let id = cn_register(&B, CN_LOWPRI);
        cn_select(id);
        cn_entry(id).cn_dev.set(makedev(12, 0));
        let u = testutil::USER_BASE + 0x3_f800;
        let mut len = 4;
        let mut q = SysctlReq {
            oldp: u,
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        assert_eq!(ConsdevNode.sysctl(&[], &mut q), Ok(()));
        assert_eq!(len, 4);
        assert_eq!(UserPtr::<i32>::new(u).copyin(), Ok(makedev(12, 0)));
        // Read-only.
        let mut q = SysctlReq {
            oldp: 0,
            oldlenp: &mut len,
            newp: u,
            newlen: 4,
        };
        assert_eq!(ConsdevNode.sysctl(&[], &mut q), Err(Errno::EPERM));
    }
}
/* </TESTS> */
