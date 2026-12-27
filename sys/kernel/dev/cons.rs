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
//! Upstream: sys/dev/cninit.c @ 3ce1f3f79392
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
//! - `constab[]`, the consoles [`cninit`] probes, is its argument: the machine's list
//!   (`amd64/conf.c`), of entries registered as any other. arm64 has none and does not call it:
//!   its `consinit` attaches its console directly (`arm64/machdep.c:198`).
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
//!   fills one per driver and records it in the driver's [`ConsReg`] (the same driver gets
//!   the same entry back), and `cn_tab` is the selected slot's number plus one. A driver's
//!   entry is named by that record, never by its routines' address: the routines are
//!   zero-sized objects, which Rust does not give distinct addresses, so the C's
//!   `cn_tab == &wsdisplay_cons` is [`cn_is`]. Reading the console is one load and one slot
//!   read, no lock, as the C's pointer load; no `unsafe` (U60).
//! - `cn_devvp` (LZ: an `AtomicPtr<Vnode>` read back under `unsafe`) -> [`ConsTables`], the
//!   glue's vnode handle in a mutex, with a flag for [`console_tty`]'s unlocked test.
//! - `/dev/console`'s entry points are generic over the glue and reach the real device
//!   through the device switch (`kernel::fs::spec::DevSwitch`), where LZ indexed its own
//!   `cdevsw[]`; their row, `cdevsw[0]`, is [`CnDev`] since N8.8b.
//! - The console as `hal::cons` sees it ([`CONSOLE`], `hal::cons::Console`) is this module's;
//!   the boot registers it (`kernel::base::init::register_early`), so the
//!   `Console` bridge is paid. `kern.consdev` is [`ConsdevNode`].
//! - `console_tty`, `console_write` and `console_dev`, a bridge's until N7.9b1, are this module's
//!   [`console_tty`], [`cnwrite`] and [`cn_tab`]: the kernel's terminal and log call them
//!   directly (U61).

use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

use hal::cpu::intr::IPL_NONE;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::NODEV;
use sysdefs::base::types::Dev;
use sysdefs::dev::termios::TIOCCONS;

use crate::assert::kpanic;
use crate::base::sysctl::{SysctlNode, SysctlReq, rdstruct};
use crate::dev::conf::{CharDevice, DevKind};
use crate::file::event::Knote;
use crate::file::uio::Uio;
use crate::fs::spec::devsw;
use crate::fs::subr::{cdevvp, vcount, vfinddev, vrele};
use crate::fs::vnode::{VCHR, Vnode};
use crate::net::if_var::AtomicCell;
use crate::proc::{ProcGlue, Thread, suser};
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
/// double), more than any kernel registers. The host's process holds every test's.
pub const NCONS: usize = if cfg!(target_os = "none") { 8 } else { 32 };

/// `/dev/console`'s row of the device switch, `cdev_cn_init(1,cn)`: a terminal whose entries
/// are this module's `cnopen` .. `cnkqfilter`.
pub struct CnDev<G>(PhantomData<fn() -> G>);

impl<G> CnDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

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
}

/// An entry of the table, as [`cn_register`] hands it out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsId(usize);

/// A driver's registration in the table: the [`ConsId`] its first [`cn_register`] got, kept
/// beside the driver's routines (the C's `struct consdev` is the driver's static, so its
/// address is the entry; a Rust driver's routines are a zero-sized object, whose address
/// names nothing, so the entry is named by this record instead).
pub struct ConsReg(OnceStatic<ConsId>);

impl ConsReg {
    /// Not registered yet.
    pub const fn new() -> Self {
        Self(OnceStatic::new())
    }

    /// The entry this registration got, if [`cn_register`] has run for it.
    pub fn id(&self) -> Option<ConsId> {
        self.0.get().copied()
    }
}

impl Default for ConsReg {
    fn default() -> Self {
        Self::new()
    }
}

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

/// The console as the boot registers it for `hal::cons` (`hal::bridges::register_console`).
pub static CONSOLE: KernelCons = KernelCons;

/// `struct consdev`'s routines: a console device's polled interface.
pub trait ConsDev: Sync {
    /// `cn_probe`: probe hardware and fill in consdev info ([`cninit`]'s loop; none on arm64).
    fn probe(&self, _cp: &ConsEntry) {}
    /// `cn_init`: turn on as console ([`cninit`]'s; none on arm64).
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
/// recorded in `reg`, or returns the entry `reg` already names (the C's `struct consdev` is
/// the driver's static, so a driver's entry is always the same one). `panic(9)` past
/// [`NCONS`] registrations.
///
/// A registration runs on the boot CPU before the others start (a driver's `cnattach`, or
/// its attach when it is the console); two racing for the same `reg` would both fill a slot,
/// and the loser's stays unselected and unnamed, never a second console.
pub fn cn_register(reg: &'static ConsReg, ops: &'static dyn ConsDev, pri: u32) -> ConsId {
    if let Some(id) = reg.id() {
        return id;
    }
    for (i, slot) in CONSTAB.iter().enumerate() {
        if slot.is_set() {
            continue;
        }
        let e = ConsEntry {
            ops,
            cn_dev: AtomicCell::new(),
            cn_pri: AtomicCell::new(),
        };
        e.cn_dev.set(NODEV);
        e.cn_pri.set(pri);
        if slot.set(e).is_err() {
            // Another registration filled the slot first: try the next one.
            continue;
        }
        return match reg.0.set(ConsId(i)) {
            Ok(()) => ConsId(i),
            // A racing registration of the same driver recorded its own slot first.
            Err(_) => reg.id().unwrap_or(ConsId(i)),
        };
    }
    kpanic(format_args!("cn_register: console table full"))
}

/// Whether `reg`'s entry is the console device (`cn_tab == &wsdisplay_cons`).
#[inline]
pub fn cn_is(reg: &ConsReg) -> bool {
    match (CN_TAB.load(Ordering::Relaxed), reg.id()) {
        (0, _) | (_, None) => false,
        (n, Some(id)) => n - 1 == id.0,
    }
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

/// `cninit()`: probes the consoles of `constab`, in its order, and turns on the one with the
/// highest priority, the first of two that are equal. No console is no error: the machine runs
/// without one.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub fn cninit(constab: &[ConsId]) {
    // Collect information about all possible consoles and find the one with highest priority.
    let mut best = CN_DEAD;
    for &id in constab {
        let cp = cn_entry(id);
        cp.ops().probe(cp);
        let pri = cp.cn_pri.get();
        if pri > best {
            best = pri;
            cn_select(id);
        }
    }
    // Turn on console.
    if best != CN_DEAD
        && let Some(cp) = cn_tab()
    {
        cp.ops().init(cp);
    }
}

/// The console device, if any (`cn_tab`).
#[inline]
pub fn cn_tab() -> Option<&'static ConsEntry> {
    // Relaxed: the slot's own `OnceStatic::get` acquires what its `set` published.
    match CN_TAB.load(Ordering::Relaxed) {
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
        cn_devvp_take(t, cndev);
    }
    devsw::<G>().cdev_open(cndev, flag, mode, p)
}

/// `cnopen`'s reference on the real console's vnode: try to get one, but fail silently.
/// `cdevvp` may sleep, so the reference is kept only if the slot is still empty when it
/// returns, and released at once otherwise (the deviations' fix of `cons.c:75-78`).
fn cn_devvp_take<G: ProcGlue>(t: &ConsTables<G>, cndev: Dev) {
    let Ok(Some(vp)) = cdevvp::<G>(cndev) else {
        return;
    };
    let lost = {
        let mut held = t.cn_devvp.lock();
        if held.is_none() {
            *held = Some(vp);
            t.cn_devvp_set.store(true, Ordering::Relaxed);
            None
        } else {
            // Another open stored one while `cdevvp` slept.
            Some(vp)
        }
    };
    if let Some(vp) = lost {
        vrele(vp);
    }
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
    devsw::<G>().cdev_kqfilter(dev, kn)
}

impl<G: ProcGlue> CharDevice<G> for CnDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        cnopen(dev, oflags, devtype, p)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        cnclose(dev, fflag, devtype, p)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        cnread::<G>(dev, uio, ioflag)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        cnwrite::<G>(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        cnioctl(dev, cmd, data, fflag, p)
    }

    fn stop(&self, tp: &Tty<G>, rw: i32) -> Result<(), Errno> {
        cnstop(tp, rw)
    }

    fn kind(&self) -> DevKind {
        DevKind::Tty
    }

    fn kqfilter(&self, dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        cnkqfilter(dev, kn)
    }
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

/// The host tests that select a console, or attach a driver as the console (which writes
/// the selected entry's `cn_dev`), hold this: the table and `cn_tab` are the process's.
/// Dropping it leaves no console selected, so no other test's terminal is taken for the
/// console (`ttwrite`'s `cn_tab->cn_dev` test).
#[cfg(test)]
pub(crate) struct ConsTestLock {
    _held: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl Drop for ConsTestLock {
    fn drop(&mut self) {
        CN_TAB.store(0, Ordering::Release);
    }
}

/// Takes [`ConsTestLock`].
#[cfg(test)]
pub(crate) fn cons_test_lock() -> ConsTestLock {
    static TABLE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    ConsTestLock {
        _held: TABLE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // The table: one entry per registration, selection, the polled routines' rules (the NUL,
    // the carriage return, the counted polling), the bell, kern.consdev; /dev/console's
    // vnode reference and TIOCCONS. The table is global, so every test holds
    // `cons_test_lock` (which deselects when dropped) and its devices are major 200, which
    // no other test uses; output is recorded per thread, since a test of another module may
    // print through whatever is selected.

    use core::cell::RefCell;
    use std::boxed::Box;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::thread_local;
    use std::vec::Vec;

    use hal::user::UserPtr;
    use sysdefs::base::types::makedev;

    use super::*;
    use crate::file::event::tests::{Kg, setup};
    use crate::fs::spec::{DevSwitch, register_devsw};
    use crate::proc::cred::{CredRef, Ucred};
    use crate::testutil;

    thread_local! {
        static OUT: RefCell<Vec<(u8, Dev, i32)>> = const { RefCell::new(Vec::new()) };
        static KEYS: RefCell<VecDeque<u8>> = const { RefCell::new(VecDeque::new()) };
        static POLL: RefCell<Vec<bool>> = const { RefCell::new(Vec::new()) };
        static BELL: RefCell<Vec<(Dev, u32, u32, u32)>> = const { RefCell::new(Vec::new()) };
    }

    /// A console device that records what it is given, tagged by its id.
    struct Rec(u8);

    impl ConsDev for Rec {
        fn getc(&self, _dev: Dev) -> i32 {
            i32::from(KEYS.with(|k| k.borrow_mut().pop_front()).unwrap_or(b'x'))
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

    /// A device with every default: no polling, no bell. Zero-sized, as every driver's.
    struct Bare;

    impl ConsDev for Bare {
        fn getc(&self, _dev: Dev) -> i32 {
            0
        }
        fn putc(&self, _dev: Dev, _c: i32) {}
    }

    /// A second zero-sized device, of another type.
    struct Bare2;

    impl ConsDev for Bare2 {
        fn getc(&self, _dev: Dev) -> i32 {
            2
        }
        fn putc(&self, _dev: Dev, _c: i32) {}
    }

    static A: Rec = Rec(1);
    static A_CN: ConsReg = ConsReg::new();
    static B: Rec = Rec(2);
    static B_CN: ConsReg = ConsReg::new();
    static BARE: Bare = Bare;
    static BARE_CN: ConsReg = ConsReg::new();
    static Z1: Bare = Bare;
    static Z1_CN: ConsReg = ConsReg::new();
    static Z2: Bare2 = Bare2;
    static Z2_CN: ConsReg = ConsReg::new();

    /// The devices of these tests: major 200, which no other test's device has.
    const fn cdev(minor: u32) -> Dev {
        makedev(200, minor)
    }

    fn out() -> Vec<(u8, Dev, i32)> {
        OUT.with(|o| core::mem::take(&mut *o.borrow_mut()))
    }

    /// A recording device selected as the console, for a test of what `printf(9)` prints: hold the
    /// lock while [`printed`] is asked.
    pub(crate) fn recording_console() -> ConsTestLock {
        let lock = cons_test_lock();
        cn_select(cn_register(&A_CN, &A, CN_MIDPRI));
        out();
        lock
    }

    /// What this thread's next [`cngetc`]s on [`recording_console`]'s device answer; with nothing
    /// left the device answers `x`.
    pub(crate) fn type_keys(keys: &[u8]) {
        KEYS.with(|k| k.borrow_mut().extend(keys));
    }

    /// The bytes this thread put on [`recording_console`]'s device since the last call.
    pub(crate) fn printed() -> Vec<u8> {
        out().into_iter().map(|(_, _, c)| c as u8).collect()
    }

    /// A console that answers `cn_probe` with a priority, and records its `cn_init`.
    struct Probed(u32);

    impl ConsDev for Probed {
        fn probe(&self, cp: &ConsEntry) {
            cp.cn_pri.set(self.0);
            cp.cn_dev.set(cdev(self.0));
        }
        fn init(&self, cp: &ConsEntry) {
            OUT.with(|o| o.borrow_mut().push((0, cp.cn_dev.get(), 0)));
        }
        fn getc(&self, _dev: Dev) -> i32 {
            0
        }
        fn putc(&self, _dev: Dev, _c: i32) {}
    }

    #[test]
    fn cninit_turns_on_the_console_with_the_highest_priority() {
        let _t = cons_test_lock();
        static CN: [ConsReg; 3] = [const { ConsReg::new() }; 3];
        static OPS: [Probed; 3] = [Probed(CN_DEAD), Probed(CN_LOWPRI), Probed(CN_HIGHPRI)];
        let id: Vec<ConsId> = CN
            .iter()
            .zip(&OPS)
            .map(|(r, o)| cn_register(r, o, CN_DEAD))
            .collect();
        out();
        // None is there: no console, and nothing is turned on.
        cninit(&[]);
        cninit(&id[..1]);
        assert!(cn_tab().is_none());
        assert_eq!(out(), []);
        // The best one, wherever it is in the table; the others are not turned on.
        for order in [[0, 1, 2], [2, 1, 0]] {
            cninit(&order.map(|i| id[i]));
            assert!(cn_is(&CN[2]));
            assert_eq!(out(), [(0, cdev(CN_HIGHPRI), 0)]);
        }
    }

    #[test]
    fn one_entry_per_registration_and_selection_moves_cn_tab() {
        let _t = cons_test_lock();
        let a = cn_register(&A_CN, &A, CN_MIDPRI);
        let b = cn_register(&B_CN, &B, CN_LOWPRI);
        assert_ne!(a, b);
        // The same registration gets its entry back; the priority given first stays.
        assert_eq!(cn_register(&A_CN, &A, CN_HIGHPRI), a);
        assert_eq!(A_CN.id(), Some(a));
        let ea = cn_entry(a);
        assert_eq!(ea.cn_pri.get(), CN_MIDPRI);
        assert_eq!(ea.cn_dev.get(), NODEV);

        cn_select(a);
        assert!(cn_is(&A_CN) && !cn_is(&B_CN));
        ea.cn_dev.set(cdev(1));
        out();
        cnputc(i32::from(b'a'));
        cn_select(b);
        assert!(cn_is(&B_CN) && !cn_is(&A_CN));
        cn_entry(b).cn_dev.set(cdev(2));
        cnputc(i32::from(b'b'));
        assert_eq!(
            out(),
            [(1, cdev(1), i32::from(b'a')), (2, cdev(2), i32::from(b'b'))]
        );
    }

    /// Two zero-sized drivers (whose statics Rust may put at one address) are two entries,
    /// and selecting one is not selecting the other.
    #[test]
    fn two_zero_sized_drivers_get_two_entries() {
        let _t = cons_test_lock();
        assert_eq!(core::mem::size_of::<Bare>(), 0);
        assert_eq!(core::mem::size_of::<Bare2>(), 0);
        let z1 = cn_register(&Z1_CN, &Z1, CN_LOWPRI);
        let z2 = cn_register(&Z2_CN, &Z2, CN_LOWPRI);
        assert_ne!(z1, z2);
        assert_eq!(cn_register(&Z2_CN, &Z2, CN_LOWPRI), z2);
        cn_select(z1);
        assert!(cn_is(&Z1_CN) && !cn_is(&Z2_CN));
        assert_eq!(cngetc(), 0);
        cn_select(z2);
        assert!(cn_is(&Z2_CN) && !cn_is(&Z1_CN));
        assert_eq!(cngetc(), 2);
        // An unregistered driver is never the console.
        static NONE_CN: ConsReg = ConsReg::new();
        assert!(!cn_is(&NONE_CN));
    }

    #[test]
    fn newline_gets_a_carriage_return_nul_is_dropped_and_polling_is_counted() {
        let _t = cons_test_lock();
        cn_select(cn_register(&A_CN, &A, CN_MIDPRI));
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
        cn_select(cn_register(&BARE_CN, &BARE, CN_LOWPRI));
        cnpollc(true);
        cnpollc(false);
        cnbell(1, 2, 3);
        assert_eq!(cngetc(), 0);
    }

    #[test]
    fn kern_consdev_is_the_console_s_device() {
        let _t = cons_test_lock();
        testutil::install();
        let id = cn_register(&B_CN, &B, CN_LOWPRI);
        cn_select(id);
        cn_entry(id).cn_dev.set(cdev(3));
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
        assert_eq!(UserPtr::<i32>::new(u).copyin(), Ok(cdev(3)));
        // Read-only.
        let mut q = SysctlReq {
            oldp: 0,
            oldlenp: &mut len,
            newp: u,
            newlen: 4,
        };
        assert_eq!(ConsdevNode.sysctl(&[], &mut q), Err(Errno::EPERM));
    }

    /// The device switch double: the opens, closes and ioctls the real console's driver saw.
    struct Calls {
        seen: Mutex<Vec<(&'static str, Dev)>>,
    }

    impl Calls {
        fn take(&self) -> Vec<(&'static str, Dev)> {
            core::mem::take(&mut *self.seen.lock().unwrap())
        }
    }

    /// The real console's row: every character entry the console passes on lands here.
    impl crate::dev::conf::CharDevice<Kg> for Calls {
        fn open(&self, dev: Dev, _: i32, _: i32, _: &Thread<Kg>) -> Result<(), Errno> {
            self.seen.lock().unwrap().push(("open", dev));
            Ok(())
        }
        fn close(&self, dev: Dev, _: i32, _: i32, _: Option<&Thread<Kg>>) -> Result<(), Errno> {
            self.seen.lock().unwrap().push(("close", dev));
            Ok(())
        }
        fn read(&self, _: Dev, _: &mut Uio<'_, Kg>, _: i32) -> Result<(), Errno> {
            Err(Errno::ENXIO)
        }
        fn write(&self, _: Dev, _: &mut Uio<'_, Kg>, _: i32) -> Result<(), Errno> {
            Err(Errno::ENXIO)
        }
        fn ioctl(
            &self,
            dev: Dev,
            _: u64,
            _: &mut [u8],
            _: i32,
            _: &Thread<Kg>,
        ) -> Result<(), Errno> {
            self.seen.lock().unwrap().push(("ioctl", dev));
            Ok(())
        }
        fn kqfilter(&self, _: Dev, _: &Knote<Kg>) -> Result<(), Errno> {
            Err(Errno::EOPNOTSUPP)
        }
    }

    /// This thread's world: a process `pid`, the vnode tables (no root file system) and the
    /// device switch double; the console entry `B` selected on `dev`.
    fn world(pid: i32, dev: Dev) -> (&'static Thread<Kg>, &'static Calls) {
        let p = setup(pid);
        crate::fs::init::vfsinit::<Kg>(&[], 64);
        let calls: &'static Calls = Box::leak(Box::new(Calls {
            seen: Mutex::new(Vec::new()),
        }));
        assert!(register_devsw::<Kg>(DevSwitch::of_rows(
            256,
            &[],
            calls,
            0,
            &[],
            &crate::dev::conf::NotDef
        )));
        let id = cn_register(&B_CN, &B, CN_LOWPRI);
        cn_select(id);
        cn_entry(id).cn_dev.set(dev);
        (p, calls)
    }

    /// `cnopen` takes one reference on the real console's vnode and opens the device every
    /// time; `cnclose` releases it and closes the device once no vnode of it is in use.
    #[test]
    fn cnopen_holds_one_vnode_reference_and_cnclose_releases_it() {
        let _t = cons_test_lock();
        let dev = cdev(4);
        let (p, calls) = world(7401, dev);
        let t = &<Kg as ProcGlue>::tables().cons;
        assert!(!console_tty::<Kg>());
        assert_eq!(cnopen::<Kg>(makedev(CONSMAJOR, 0), 0, 0, p), Ok(()));
        let vp = (*t.cn_devvp.lock()).expect("cnopen holds the console's vnode");
        assert_eq!(vp.rdev(), dev);
        assert!(console_tty::<Kg>());
        let held = vp.usecount();
        // A second open opens the device again and takes no second reference.
        assert_eq!(cnopen::<Kg>(makedev(CONSMAJOR, 0), 0, 0, p), Ok(()));
        assert_eq!(vp.usecount(), held);
        assert_eq!(calls.take(), [("open", dev), ("open", dev)]);
        // The same open through /dev/console's row of the switch.
        let row: &dyn CharDevice<Kg> = &CnDev::<Kg>::NEW;
        assert_eq!(row.open(makedev(CONSMAJOR, 0), 0, 0, p), Ok(()));
        assert_eq!(calls.take(), [("open", dev)]);
        assert_eq!(row.stop(&crate::tty::ttymalloc::<Kg>(0), 0), Ok(()));
        assert!(row.kind() == DevKind::Tty && row.tty(makedev(CONSMAJOR, 0)).is_none());
        // The close lets the reference go and, the vnode no longer in use, closes the device.
        assert_eq!(cnclose::<Kg>(makedev(CONSMAJOR, 0), 0, 0, Some(p)), Ok(()));
        assert!(t.cn_devvp.lock().is_none());
        assert!(!console_tty::<Kg>());
        assert_eq!(vp.usecount(), held - 1);
        assert_eq!(calls.take(), [("close", dev)]);
    }

    /// The opener that loses the race through `cdevvp`'s sleep (`cons.c:75-78`): it finds a
    /// reference stored when it wakes, and releases its own instead of leaking it.
    #[test]
    fn the_racing_opener_releases_its_own_reference() {
        let _t = cons_test_lock();
        let dev = cdev(5);
        let (p, _calls) = world(7402, dev);
        let t = &<Kg as ProcGlue>::tables().cons;
        assert_eq!(cnopen::<Kg>(makedev(CONSMAJOR, 0), 0, 0, p), Ok(()));
        let vp = (*t.cn_devvp.lock()).expect("cnopen holds the console's vnode");
        // The device's references over all its vnodes (a second `cdevvp` makes an alias).
        let held = vcount(vp);
        assert_eq!(held, 1);
        // The second opener's path after its `cdevvp`: the slot is no longer empty.
        cn_devvp_take(t, dev);
        assert!(t.cn_devvp.lock().is_some_and(|v| ptr_eq(v, vp)));
        assert_eq!(vcount(vp), held, "the loser's reference is released");
        assert_eq!(cnclose::<Kg>(makedev(CONSMAJOR, 0), 0, 0, Some(p)), Ok(()));
        assert_eq!(vcount(vp), 0);
    }

    fn ptr_eq(a: &Vnode<Kg>, b: &Vnode<Kg>) -> bool {
        core::ptr::eq(a, b)
    }

    /// `TIOCCONS` on /dev/console while `constty` is set: only the superuser takes the
    /// console back (`cons.c:158-164`); anyone else gets `EPERM` and `constty` stays. Without
    /// `constty` the ioctl goes to the real console's device.
    #[test]
    fn tioccons_on_dev_console_is_root_s_alone() {
        let _t = cons_test_lock();
        let dev = cdev(6);
        let (p, calls) = world(7403, dev);
        let tp = crate::tty::ttymalloc::<Kg>(0);
        tp.t_dev.set(cdev(7));
        set_constty::<Kg>(Some(tp));
        let mut data = [0u8; 4];
        // Not root: EPERM, and the redirection stays.
        let mut ids = Ucred::new();
        ids.cr_uid.set(1000);
        let root = p.set_cred(CredRef::new(ids));
        assert_eq!(
            cnioctl::<Kg>(makedev(CONSMAJOR, 0), TIOCCONS, &mut data, 0, p),
            Err(Errno::EPERM)
        );
        assert!(constty::<Kg>().is_some_and(|c| c.t_dev.get() == cdev(7)));
        // Root: the redirection goes, and no device is called.
        drop(p.set_cred(root.unwrap_or_else(|| CredRef::new(Ucred::new()))));
        assert_eq!(
            cnioctl::<Kg>(makedev(CONSMAJOR, 0), TIOCCONS, &mut data, 0, p),
            Ok(())
        );
        assert!(constty::<Kg>().is_none());
        assert!(calls.take().is_empty());
        // Without a redirection the ioctl is the real console's.
        assert_eq!(
            cnioctl::<Kg>(makedev(CONSMAJOR, 0), TIOCCONS, &mut data, 0, p),
            Ok(())
        );
        assert_eq!(calls.take(), [("ioctl", dev)]);
    }
}
/* </TESTS> */
