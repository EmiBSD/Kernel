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
 * Copyright (c) 1998, 2005 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * Author: Lennart Augustsson <augustss@carlstedt.se>
 *         Carlstedt Research & Technology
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
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * Author: Lennart Augustsson <augustss@carlstedt.se>
 *         Carlstedt Research & Technology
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
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! wscons mux device: a collection of real mice and keyboards that acts as a merge point
//! for all the events from the different real devices, and `<dev/wscons/wsmuxvar.h>`'s
//! event source, the methods a mux calls on its sources and the mux itself.
//!
//! Upstream: sys/dev/wscons/wsmux.c @ 3ce1f3f79392
//! Upstream: sys/dev/wscons/wsmuxvar.h @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wsmux.rs@e8249449d905
//! LZ: sys/dev/wscons/wsmuxvar.rs@e8249449d905
//!
//! The wsmux pseudo device is used to multiplex events from several wsmouse, wskbd, and/or
//! wsmux devices together. The devices connected together form a tree with muxes in the
//! interior and real devices (mouse and kbd) at the leaves. The special case of a tree with
//! one node (mux or other) is supported as well. Only the device at the root of the tree can
//! be opened (if a non-root device is opened the subtree rooted at that point is severed from
//! the containing tree). When the root is opened it allocates a wseventvar struct which all
//! the nodes in the tree will send their events too. An ioctl() performed on the root is
//! propagated to all the nodes. There are also ioctl() operations to add and remove nodes
//! from a tree.
//!
//! A mux is also the input of a display: `wsdisplay(4)` attaches to the mux its `mux`
//! locator names ([`wsmux_getmux`]), or to a `dmux` of its own ([`wsmux_create`]), and
//! volunteers as its display ([`wsmux_set_display`]); a keyboard that joins that mux is then
//! connected to the display and types into its screens. `/dev/wsmouse` and `/dev/wskbd` are
//! muxes 0 and 1 (character major 69).
//!
//! Uncalled until the image flips to the kernel's wscons (N7.9b5): `bsd`'s copy is the one
//! that runs until then (U59).
//!
//! ## Deviations
//! - The kernel configuration is GENERIC's (`pseudo-device wsmux 2`, `NWSDISPLAY > 0`,
//!   `NWSKBD > 0`, `NWSMOUSE > 0`, option `WSDISPLAY_COMPAT_RAWKBD` as the cargo feature
//!   `wsdisplay_compat_rawkbd`), so `me_dispdv` and `me_parent` are always members.
//! - The table of muxes is [`WSMUX_MAXDEV`] slots from the start, where the C grows
//!   `wsmuxdevs` to the highest mux asked for: `wsmux_getmux` refuses the same numbers, and
//!   the C's `wsmux_getmux: no memory for mux` (the table's `malloc` failing) has no
//!   allocation left to fail.
//! - The entry points answer `ENXIO` for a minor without a mux (LZ's), where the C indexes
//!   `wsmuxdevs[minor(dev)]` unchecked (its open made it).
//! - `wsmux_attach_sc`'s check that the source has no parent yet is always on (LZ's; the C
//!   compiles it under `DIAGNOSTIC`): linking a source that is in another mux's list would
//!   put it in two. Its message, and the other `DIAGNOSTIC` checks of a child's parent, are
//!   behind the `diagnostic` feature.
//! - A mux's children are a growable array ([`WsmuxSoftc::sc_cld`]): `wsmux_attach_sc`
//!   answers `ENOMEM` when the kernel has no memory to grow it, where the C's `TAILQ` link
//!   cannot fail.
//! - `WSMUX_DEBUG`'s `DPRINTF`s are not carried.
//!
//! ## Redesign
//! - N8.8b: [`WsmuxDev`] is its row of the device switch, its entries the functions
//!   below.
//! - `struct wssrcops` and the C's casts between `struct device *`, `struct wsevsrc *` and
//!   the softcs -> [`WsevsrcRef`], a child as a value: a mux ([`WsevsrcRef::Mux`], a
//!   `&'static` [`WsmuxSoftc`]: the C never frees one, and [`wsmux_create`] leaks its
//!   `malloc(9)` block), whose methods are this file's functions called directly, or a
//!   device's source ([`WsevsrcRef::Dev`], wskbd's and wsmouse's softcs from N7.9b4): its
//!   softc's counted handle with its type erased and the [`WsSource`] trait's view of it,
//!   monomorphised ([`WsevsrcRef::of`]; the virtio child's shape, `docs/IDIOMS.md`). No
//!   layout rule, no cast; a mux needs no `&'static self` from a trait. `ddispioctl` and
//!   `dsetdisplay`, which the C tests for NULL, are [`WsSource`]'s defaulted methods with
//!   their presence tests; `ddispioctl` answers `Ok(false)` for the C's -1.
//! - [`Wsevsrc`] is the member every source holds: its name and unit, its own queue
//!   (`me_evar`, a counted [`Wseventvar`] since the root's is shared by the tree) and its
//!   links (`me_evp`, `me_dispdv`, `me_parent`) in a `Mutexed` at `IPL_TTY`, taken for a read
//!   or a write of a link and never held across a source's method: the C reads `me_evp` from
//!   the keyboard's interrupt under the kernel lock alone. `me_dispdv` is the display's node
//!   ([`DevRef`]), as the C's `struct device *`. `me_next` is the children array's slot.
//! - `sc_cld` and `sc_lock` -> one `Rwlocked<Vec<WsevsrcRef>>` ("wsmuxlk"), taken in the
//!   C's places and modes; `wsmux_tree_lock` -> a static `Rwlocked<()>` ("wsmuxtreelk"),
//!   before a mux's, as the C. The walks are the C's in order and cost (an index a step); a
//!   removal shifts the array's tail (`Vec::remove`, O(n) where `TAILQ_REMOVE` is O(1)) and
//!   `wsmux_detach_sc` finds the source's slot first (O(n) where the C has the link): n is
//!   the handful of keyboards and mice a mux holds, on attach and detach only, never on an
//!   event's path; N12's deferred list takes it if a measure ever shows it.
//! - `nwsmux`/`wsmuxdevs` -> [`WSMUXDEVS`], a `Mutexed` array of the muxes with their glue
//!   type erased (`&'static dyn Any`), named back by type ([`wsmux_lookup`]): a static cannot
//!   be generic over the glue. [`wsmux_getmux`] makes a missing mux outside the lock and
//!   installs it under it (a racing second one is freed, never installed).
//! - `sc_p` (open proc), which the C never reads, is not carried.
//! - Every entry point is generic over the glue ([`ProcGlue`]), as `pluart`'s (scaffolding,
//!   N8, `docs/SCAFFOLDING.md`).
//! - `WSMUXIO_ADD_DEVICE` of a keyboard or a mouse calls wskbd's [`wskbd_add_mux`]
//!   (N7.9b4a) or wsmouse's [`wsmouse_add_mux`] (N7.9b4b).
//! - `WSMUXIO_INJECTEVENT` puts its event through the queue's guard ([`Wseventvar::lock`],
//!   `WsRing::push`), where the C writes `ws_q[ws_put]` under `ws_mtx` by hand.
//! - Cost against the C: an open, a close, a read and an ioctl take the links' mutex once
//!   or twice more than the C, which reads the pointers unlocked under the kernel lock (one
//!   spl pair each, on paths that are not per event); the table lookup is a mutex pair and
//!   a `TypeId` compare where the C indexes an array.

use alloc::vec::Vec;
use core::any::Any;
use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

#[cfg(feature = "wsdisplay_compat_rawkbd")]
use core::sync::atomic::AtomicI32;

use hal::cpu::intr::{IPL_NONE, IPL_TTY};
use hal::mem::malloc::{M_NOWAIT, MArc, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::rwlock::{Rwlocked, WriteGuard};
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::{Dev, minor};
use sysdefs::dev::termios::{TIOCGPGRP, TIOCSPGRP};
#[cfg(feature = "wsdisplay_compat_rawkbd")]
use sysdefs::dev::wscons::io::WSKBDIO_SETMODE;
use sysdefs::dev::wscons::io::{
    WSMUX_KBD, WSMUX_MAXDEV, WSMUX_MOUSE, WSMUX_MUX, WSMUXIO_ADD_DEVICE, WSMUXIO_INJECTEVENT,
    WSMUXIO_LIST_DEVICES, WSMUXIO_REMOVE_DEVICE, WsconsEvent, WsmuxDevice, WsmuxDeviceList,
};
use sysdefs::dev::wscons::ksym::{KB_DEFAULT, KB_NOENCODING, KB_NONE};
use sysdefs::file::fcntl::{FREAD, FWRITE};
use sysdefs::file::filio::{FIOASYNC, FIOGETOWN, FIOSETOWN};

use crate::assert::kpanic;
use crate::dev::conf::CharDevice;
use crate::dev::device::{DevRef, M_DEVBUF};
use crate::dev::wscons::wsevent::{Wseventvar, wsevent_kqfilter};
use crate::dev::wscons::wskbd::wskbd_add_mux;
use crate::dev::wscons::wsmouse::wsmouse_add_mux;
use crate::file::event::Knote;
use crate::file::uio::{Uio, UioMove};
use crate::proc::{ProcGlue, Thread};
use crate::sig::sigio::{sigio_getown, sigio_setown};
use crate::time::tc::nanotime;

/// `WSMUX_MAXDEPTH`: the most muxes stacked on each other.
const WSMUX_MAXDEPTH: i32 = 8;

/// `WSMOUSEDEVCF_MUX`: the index of `wsmousedev`'s `mux` locator.
pub const WSMOUSEDEVCF_MUX: usize = 0;

/// `me_evp`, `me_dispdv` and `me_parent`: a source's links, under its links' mutex.
struct Links<G: ProcGlue> {
    /// `me_evp`: our wseventvar when open (our own `me_evar`, or our root mux's).
    evp: Option<MArc<Wseventvar<G>>>,
    /// `me_dispdv`: our display if part of one (the softcs' `sc_displaydv`).
    dispdv: Option<DevRef>,
    /// `me_parent`: parent mux device.
    parent: Option<&'static WsmuxSoftc<G>>,
}

/// `struct wsevsrc`: a ws event source, i.e., wskbd, wsmouse, or wsmux: the member every
/// source holds.
pub struct Wsevsrc<G: ProcGlue> {
    /// `me_dv.dv_unit`.
    unit: i32,
    /// `me_dv.dv_xname`, NUL-terminated.
    xname: [u8; 16],
    /// `me_evar`: wseventvar opened directly.
    me_evar: MArc<Wseventvar<G>>,
    /// The links, at `IPL_TTY` (the keyboard's interrupt reads `me_evp`).
    links: Mutexed<Links<G>>,
}

impl<G: ProcGlue> Wsevsrc<G> {
    /// A source named `xname` (`dv_xname`) of unit `unit`, closed and unlinked, its own queue
    /// allocated with `flags` (`malloc(9)`'s); `None` when the memory is not there.
    pub fn new(xname: [u8; 16], unit: i32, flags: i32) -> Option<Self> {
        Some(Self {
            unit,
            xname,
            me_evar: MArc::new(M_DEVBUF, flags, Wseventvar::new())?,
            links: Mutexed::new(
                IPL_TTY,
                Links {
                    evp: None,
                    dispdv: None,
                    parent: None,
                },
            ),
        })
    }

    /// `me_dv.dv_unit`.
    pub fn unit(&self) -> i32 {
        self.unit
    }

    /// `me_dv.dv_xname`.
    pub fn xname(&self) -> &str {
        let n = self
            .xname
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.xname.len());
        core::str::from_utf8(&self.xname[..n]).unwrap_or("?")
    }

    /// `me_evar`: the queue the source uses when opened directly.
    pub fn me_evar(&self) -> &MArc<Wseventvar<G>> {
        &self.me_evar
    }

    /// `me_evp`: the queue this source delivers to, while open (a counted handle).
    pub fn evp(&self) -> Option<MArc<Wseventvar<G>>> {
        self.links.lock().evp.clone()
    }

    /// `me_evp != NULL`.
    pub fn is_open(&self) -> bool {
        self.links.lock().evp.is_some()
    }

    /// `me_evp = evp`: the old handle, for the caller to drop.
    pub fn set_evp(&self, evp: Option<MArc<Wseventvar<G>>>) -> Option<MArc<Wseventvar<G>>> {
        core::mem::replace(&mut self.links.lock().evp, evp)
    }

    /// `me_evp = evp` if it is NULL (a test and a set the C makes under the kernel lock):
    /// `EBUSY` when the source is open already.
    pub fn open_evp(&self, evp: &MArc<Wseventvar<G>>) -> Result<(), Errno> {
        let mut l = self.links.lock();
        if l.evp.is_some() {
            return Err(Errno::EBUSY);
        }
        l.evp = Some(evp.clone());
        Ok(())
    }

    /// `me_dispdv`: the display this source is the input of.
    pub fn dispdv(&self) -> Option<DevRef> {
        self.links.lock().dispdv.clone()
    }

    /// `me_dispdv != NULL`.
    pub fn has_dispdv(&self) -> bool {
        self.links.lock().dispdv.is_some()
    }

    /// `me_dispdv = d`: the old node, for the caller to drop.
    pub fn set_dispdv(&self, d: Option<DevRef>) -> Option<DevRef> {
        core::mem::replace(&mut self.links.lock().dispdv, d)
    }

    /// `me_parent`: the mux this source is a child of.
    pub fn parent(&self) -> Option<&'static WsmuxSoftc<G>> {
        self.links.lock().parent
    }

    /// `me_parent = sc`.
    fn set_parent(&self, sc: Option<&'static WsmuxSoftc<G>>) {
        self.links.lock().parent = sc;
    }

    /// `me->me_parent == sc`.
    fn is_child_of(&self, sc: &WsmuxSoftc<G>) -> bool {
        self.parent().is_some_and(|p| ptr::eq(p, sc))
    }
}

/// A mux's child: `struct wsevsrc *` with its `me_ops`.
pub enum WsevsrcRef<G: ProcGlue> {
    /// A mux (`wsmux_srcops`): never freed.
    Mux(&'static WsmuxSoftc<G>),
    /// A device's source (wskbd's, wsmouse's): its softc's counted handle, and the view
    /// naming it back as a [`WsSource`].
    Dev(AnyArc, fn(&AnyArc) -> &dyn WsSource<G>),
}

impl<G: ProcGlue> WsevsrcRef<G> {
    /// The child a device's softc `sc` makes: a counted handle to it, with its type erased.
    pub fn of<S: WsSource<G>>(sc: &MArc<S>) -> Self {
        WsevsrcRef::Dev(MArc::erase(sc.clone()), view_of::<G, S>)
    }

    /// `me`: the source's member.
    pub fn evsrc(&self) -> &Wsevsrc<G> {
        match self {
            WsevsrcRef::Mux(sc) => &sc.sc_base,
            WsevsrcRef::Dev(a, view) => view(a).evsrc(),
        }
    }

    /// `me_ops->type`: `WSMUX_{MOUSE,KBD,MUX}`.
    pub fn src_type(&self) -> i32 {
        match self {
            WsevsrcRef::Mux(_) => WSMUX_MUX,
            WsevsrcRef::Dev(a, view) => view(a).src_type(),
        }
    }

    /// `wsevsrc_open(me, evp)`.
    pub fn dopen(&self, evp: &MArc<Wseventvar<G>>) -> Result<(), Errno> {
        match self {
            WsevsrcRef::Mux(sc) => wsmux_mux_open(sc, evp),
            WsevsrcRef::Dev(a, view) => view(a).dopen(evp),
        }
    }

    /// `wsevsrc_close(me)`.
    pub fn dclose(&self) -> Result<(), Errno> {
        match self {
            WsevsrcRef::Mux(sc) => wsmux_mux_close(sc),
            WsevsrcRef::Dev(a, view) => view(a).dclose(),
        }
    }

    /// `wsevsrc_ioctl(me, cmd, data, flag, p)`.
    pub fn dioctl(
        &self,
        cmd: u64,
        data: &mut [u8],
        flag: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        match self {
            WsevsrcRef::Mux(sc) => wsmux_do_ioctl(sc, cmd, data, flag, p),
            WsevsrcRef::Dev(a, view) => view(a).dioctl(cmd, data, flag, p),
        }
    }

    /// `me_ops->ddispioctl != NULL`.
    pub fn has_ddispioctl(&self) -> bool {
        match self {
            WsevsrcRef::Mux(_) => true,
            WsevsrcRef::Dev(a, view) => view(a).has_ddispioctl(),
        }
    }

    /// `wsevsrc_display_ioctl(me, cmd, data, flag, p)`: `Ok(false)` for the C's -1.
    pub fn ddispioctl(
        &self,
        cmd: u64,
        data: &mut [u8],
        flag: i32,
        p: Option<&Thread<G>>,
    ) -> Result<bool, Errno> {
        match self {
            WsevsrcRef::Mux(sc) => wsmux_do_displayioctl(sc, cmd, data, flag, p),
            WsevsrcRef::Dev(a, view) => view(a).ddispioctl(cmd, data, flag, p),
        }
    }

    /// `me_ops->dsetdisplay != NULL`.
    pub fn has_dsetdisplay(&self) -> bool {
        match self {
            WsevsrcRef::Mux(_) => true,
            WsevsrcRef::Dev(a, view) => view(a).has_dsetdisplay(),
        }
    }

    /// `wsevsrc_set_display(me, arg)`.
    pub fn dsetdisplay(&self, displaydv: Option<&DevRef>) -> Result<(), Errno> {
        match self {
            WsevsrcRef::Mux(sc) => wsmux_evsrc_set_display(sc, displaydv),
            WsevsrcRef::Dev(a, view) => view(a).dsetdisplay(displaydv),
        }
    }
}

impl<G: ProcGlue> Clone for WsevsrcRef<G> {
    /// Another handle on the same child (a device's softc counted once more).
    fn clone(&self) -> Self {
        match self {
            WsevsrcRef::Mux(sc) => WsevsrcRef::Mux(sc),
            WsevsrcRef::Dev(a, view) => WsevsrcRef::Dev(a.clone(), *view),
        }
    }
}

/// wsmux(4)'s row of the device switch, `cdev_mouse_init(NWSMUX,wsmux)`.
pub struct WsmuxDev<G>(PhantomData<fn() -> G>);

impl<G> WsmuxDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `struct wsmux_softc`.
pub struct WsmuxSoftc<G: ProcGlue> {
    /// `sc_base`.
    pub sc_base: Wsevsrc<G>,
    /// `sc_cld` under `sc_lock`: list of children, lock for it.
    sc_cld: Rwlocked<Vec<WsevsrcRef<G>>>,
    /// `sc_kbd_layout`: current layout of keyboard.
    sc_kbd_layout: AtomicU32,
    /// `sc_rawkbd` (`WSDISPLAY_COMPAT_RAWKBD`): a hack to remember the kbd mode.
    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    sc_rawkbd: AtomicI32,
}

impl<G: ProcGlue> WsmuxSoftc<G> {
    /// `sc_displaydv`: `sc_base.me_dispdv`.
    pub fn displaydv(&self) -> Option<DevRef> {
        self.sc_base.dispdv()
    }

    /// The children's `(me_ops->type, me_dv.dv_unit)`, in the list's order
    /// (`WSMUXIO_LIST_DEVICES`'s walk).
    pub fn children(&self) -> Vec<(i32, i32)> {
        let cld = self.sc_cld.read();
        cld.iter()
            .map(|me| (me.src_type(), me.evsrc().unit()))
            .collect()
    }
}

/// The muxes made so far, `wsmuxdevs[n]` for mux `n`, with the glue's type erased; NULL for
/// one not made yet.
type MuxSlot = Option<&'static (dyn Any + Send + Sync)>;

/// `nwsmux` and `wsmuxdevs`: keep track of all muxes that have been allocated. The C
/// changes them under the kernel lock alone.
static WSMUXDEVS: Mutexed<[MuxSlot; WSMUX_MAXDEV]> = Mutexed::new(IPL_NONE, [None; WSMUX_MAXDEV]);

/// `wsmux_tree_lock`: lock used by `wsmux_add_mux()` to grant exclusive access to the tree
/// of stacked wsmux devices.
static WSMUX_TREE_LOCK: Rwlocked<()> = Rwlocked::new("wsmuxtreelk", ());

/// A device's source: the methods a mux performs on it (`struct wssrcops`). Implemented
/// by wskbd's and wsmouse's softcs (N7.9b4); a mux's are this file's functions
/// ([`WsevsrcRef::Mux`]).
pub trait WsSource<G: ProcGlue>: Send + Sync + 'static {
    /// `type`: device type: `WSMUX_{MOUSE,KBD}`.
    fn src_type(&self) -> i32;

    /// The source's member (`(struct wsevsrc *)sc`).
    fn evsrc(&self) -> &Wsevsrc<G>;

    /// `dopen`: deliver to `evp` from now on.
    fn dopen(&self, evp: &MArc<Wseventvar<G>>) -> Result<(), Errno>;

    /// `dclose`.
    fn dclose(&self) -> Result<(), Errno>;

    /// `dioctl`: the kernel copy of the argument as bytes; `None` for the mux's NULL proc.
    fn dioctl(
        &self,
        cmd: u64,
        data: &mut [u8],
        flag: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno>;

    /// `ddispioctl != NULL`.
    fn has_ddispioctl(&self) -> bool {
        false
    }

    /// `ddispioctl`: `Ok(true)` for the C's 0, `Ok(false)` for its -1 (not mine).
    fn ddispioctl(
        &self,
        _cmd: u64,
        _data: &mut [u8],
        _flag: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<bool, Errno> {
        Ok(false)
    }

    /// `dsetdisplay != NULL`.
    fn has_dsetdisplay(&self) -> bool {
        false
    }

    /// `dsetdisplay`: connect the source to a display, or disconnect it for `None`.
    fn dsetdisplay(&self, _displaydv: Option<&DevRef>) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }
}

/// [`WsevsrcRef::Dev`]'s view: the erased softc named back as the `S` that made it.
fn view_of<G: ProcGlue, S: WsSource<G>>(a: &AnyArc) -> &dyn WsSource<G> {
    match a.downcast_ref::<S>() {
        Some(s) => s,
        None => kpanic(format_args!("wsmux: a source that is not its type")),
    }
}

/// The ioctl's argument, of type `T` (`*(T *)data`): `EINVAL` for a request too short.
fn arg<T: AbiPod>(data: &[u8]) -> Result<T, Errno> {
    hal::mem::pod::at(data, 0).ok_or(Errno::EINVAL)
}

/// The ioctl's answer (`*(T *)data = v`): `EINVAL` for a request too short.
fn ret<T: AbiPod>(data: &mut [u8], v: &T) -> Result<(), Errno> {
    if hal::mem::pod::put(data, 0, v) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// `"%s%d"` of `name` and `unit` into a `dv_xname`, cut to fit as `snprintf`'s.
fn xname_of(name: &[u8], unit: i32) -> [u8; 16] {
    let mut buf = [0u8; 16];
    let mut n = 0;
    let mut put = |b: u8| {
        if n < buf.len() - 1 {
            buf[n] = b;
            n += 1;
        }
    };
    name.iter().take_while(|&&b| b != 0).for_each(|&b| put(b));
    if unit < 0 {
        put(b'-');
    }
    let mut digits = [0u8; 10];
    let mut v = unit.unsigned_abs();
    let mut k = 0;
    loop {
        digits[k] = b'0' + (v % 10) as u8;
        k += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    digits[..k].iter().rev().for_each(|&b| put(b));
    buf
}

/// `wsmuxattach`: from upper level (the pseudo-device's attach: the muxes are made on
/// demand).
pub fn wsmuxattach(_n: i32) {}

/// `wsmuxdevs[n]`, `None` for a mux not made yet (or made over another glue).
pub fn wsmux_lookup<G: ProcGlue>(n: i32) -> Option<&'static WsmuxSoftc<G>> {
    let i = usize::try_from(n).ok()?;
    let slot = *WSMUXDEVS.lock().get(i)?;
    slot?.downcast_ref::<WsmuxSoftc<G>>()
}

/// `wsmux_getmux`: return mux `n`, create if necessary.
pub fn wsmux_getmux<G: ProcGlue>(n: i32) -> Option<&'static WsmuxSoftc<G>> {
    let i = usize::try_from(n).ok().filter(|&i| i < WSMUX_MAXDEV)?;

    if let Some(sc) = wsmux_lookup::<G>(n) {
        return Some(sc);
    }

    let Some(made) = wsmux_make::<G>(b"wsmux", n) else {
        hal::prf::printf(format_args!("wsmux: attach out of memory\n"));
        return None;
    };
    let mut t = WSMUXDEVS.lock();
    if let Some(sc) = t[i] {
        // Another open made it while this one allocated: its mux stays, this one goes.
        drop(t);
        drop(made);
        return sc.downcast_ref::<WsmuxSoftc<G>>();
    }
    let sc: &'static WsmuxSoftc<G> = MBox::leak(made);
    t[i] = Some(sc);
    Some(sc)
}

/// `wsmuxopen`: open() of the pseudo device from device table.
pub fn wsmuxopen<G: ProcGlue>(
    dev: Dev,
    flags: i32,
    _mode: i32,
    _p: &Thread<G>,
) -> Result<(), Errno> {
    let sc = wsmux_getmux::<G>(minor(dev) as i32).ok_or(Errno::ENXIO)?;
    wsmux_open_sc(sc, flags)
}

/// `wsmuxopen` past the lookup of its mux.
fn wsmux_open_sc<G: ProcGlue>(sc: &'static WsmuxSoftc<G>, flags: i32) -> Result<(), Errno> {
    if flags & (FREAD | FWRITE) == FWRITE {
        // Not opening for read, only ioctl is available.
        return Ok(());
    }

    if sc.sc_base.parent().is_some() {
        // Grab the mux out of the greedy hands of the parent mux.
        wsmux_detach_sc(&WsevsrcRef::Mux(sc));
    }

    if sc.sc_base.is_open() {
        // Already open.
        return Err(Errno::EBUSY);
    }

    let evar = sc.sc_base.me_evar();
    if evar.wsevent_init().is_err() {
        return Err(Errno::EBUSY);
    }
    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    sc.sc_rawkbd.store(0, Ordering::Relaxed);

    let error = wsmux_do_open(sc, evar);
    if error.is_err() {
        evar.wsevent_fini();
    }
    error
}

/// `wsmux_mux_open`: open of a mux via the parent mux.
pub fn wsmux_mux_open<G: ProcGlue>(
    sc: &'static WsmuxSoftc<G>,
    evar: &MArc<Wseventvar<G>>,
) -> Result<(), Errno> {
    #[cfg(feature = "diagnostic")]
    if sc.sc_base.parent().is_none() {
        hal::prf::printf(format_args!("wsmux_mux_open: no parent\n"));
        return Err(Errno::EINVAL);
    }

    wsmux_do_open(sc, evar)
}

/// The `DIAGNOSTIC` check of the walks over a mux's children: `me` names `sc` as its
/// parent; printed with `what` and skipped when it does not. Always true without
/// `diagnostic`.
fn child_ok<G: ProcGlue>(me: &WsevsrcRef<G>, sc: &WsmuxSoftc<G>, what: &str) -> bool {
    if !cfg!(feature = "diagnostic") || me.evsrc().is_child_of(sc) {
        return true;
    }
    hal::prf::printf(format_args!("{}{:p}\n", what, ptr::from_ref(me.evsrc())));
    false
}

/// `wsmux_do_open`: common part of opening a mux.
pub fn wsmux_do_open<G: ProcGlue>(
    sc: &'static WsmuxSoftc<G>,
    evar: &MArc<Wseventvar<G>>,
) -> Result<(), Errno> {
    // The device could already be attached to a mux; remember event variable, mark as
    // open.
    sc.sc_base.open_evp(evar)?;

    // Open all children.
    let cld = sc.sc_cld.read();
    for me in cld.iter() {
        if cfg!(feature = "diagnostic") && me.evsrc().is_open() {
            hal::prf::printf(format_args!("wsmuxopen: dev already in use\n"));
            continue;
        }
        if !child_ok(me, sc, "wsmux_do_open: bad child=") {
            continue;
        }
        // ignore errors, failing children will not be marked open
        let _ = me.dopen(evar);
    }

    Ok(())
}

/// `wsmuxclose`: close() of the pseudo device from device table.
pub fn wsmuxclose<G: ProcGlue>(
    dev: Dev,
    flags: i32,
    _mode: i32,
    _p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    let sc = wsmux_lookup::<G>(minor(dev) as i32).ok_or(Errno::ENXIO)?;
    wsmux_close_sc(sc, flags);
    Ok(())
}

/// `wsmuxclose` past the lookup of its mux.
fn wsmux_close_sc<G: ProcGlue>(sc: &'static WsmuxSoftc<G>, flags: i32) {
    if flags & (FREAD | FWRITE) == FWRITE {
        // Not open for read
        return;
    }

    wsmux_do_close(sc);
    if let Some(evar) = sc.sc_base.set_evp(None) {
        evar.wsevent_fini();
    }
}

/// `wsmux_mux_close`: close of a mux via the parent mux.
pub fn wsmux_mux_close<G: ProcGlue>(sc: &'static WsmuxSoftc<G>) -> Result<(), Errno> {
    wsmux_do_close(sc);
    drop(sc.sc_base.set_evp(None));
    Ok(())
}

/// `wsmux_do_close`: common part of closing a mux.
pub fn wsmux_do_close<G: ProcGlue>(sc: &WsmuxSoftc<G>) {
    // Close all the children.
    let cld = sc.sc_cld.read();
    for me in cld.iter() {
        if !child_ok(me, sc, "wsmuxclose: bad child=") {
            continue;
        }
        let _ = me.dclose();
    }
}

/// `wsmuxread`: read() of the pseudo device from device table.
pub fn wsmuxread<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, flags: i32) -> Result<(), Errno> {
    let sc = wsmux_lookup::<G>(minor(dev) as i32).ok_or(Errno::ENXIO)?;

    let Some(evar) = sc.sc_base.evp() else {
        // XXX can we get here?
        #[cfg(feature = "diagnostic")]
        hal::prf::printf(format_args!("wsmuxread: not open\n"));
        return Err(Errno::EINVAL);
    };

    evar.wsevent_read(uio, flags)
}

/// `wsmuxioctl`: ioctl of the pseudo device from device table.
pub fn wsmuxioctl<G: ProcGlue>(
    dev: Dev,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let sc = wsmux_lookup::<G>(minor(dev) as i32).ok_or(Errno::ENXIO)?;
    wsmux_do_ioctl(sc, cmd, data, flag, Some(p))
}

/// `wsmux_do_ioctl`: ioctl of a mux via the parent mux, continuation of `wsmuxioctl()`.
pub fn wsmux_do_ioctl<G: ProcGlue>(
    sc: &'static WsmuxSoftc<G>,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    let needs_write = matches!(
        cmd,
        WSMUXIO_INJECTEVENT | WSMUXIO_ADD_DEVICE | WSMUXIO_REMOVE_DEVICE
    );
    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    let needs_write = needs_write || cmd == WSKBDIO_SETMODE;
    if needs_write && flag & FWRITE == 0 {
        return Err(Errno::EACCES);
    }

    match cmd {
        WSMUXIO_INJECTEVENT => {
            // Inject an event, e.g., from moused.
            let Some(evar) = sc.sc_base.evp() else {
                // No event sink, so ignore it.
                return Ok(());
            };
            let mut ev: WsconsEvent = arg(data)?;
            ev.time = nanotime();
            if !evar.lock().push(ev) {
                return Err(Errno::ENOSPC);
            }
            evar.wsevent_wakeup();
            return Ok(());
        }
        WSMUXIO_ADD_DEVICE => {
            let d: WsmuxDevice = arg(data)?;
            if d.idx < 0 {
                return Err(Errno::ENXIO);
            }
            return match d.type_ {
                WSMUX_MOUSE => wsmouse_add_mux(d.idx, sc),
                WSMUX_KBD => wskbd_add_mux(d.idx, sc),
                WSMUX_MUX => wsmux_add_mux(d.idx, sc),
                _ => Err(Errno::EINVAL),
            };
        }
        WSMUXIO_REMOVE_DEVICE => {
            let d: WsmuxDevice = arg(data)?;
            // Locate the device
            let mut cld = sc.sc_cld.write();
            let at = cld
                .iter()
                .position(|me| me.src_type() == d.type_ && me.evsrc().unit() == d.idx);
            return match at {
                Some(i) => {
                    wsmux_detach_sc_locked(sc, &mut cld, i);
                    Ok(())
                }
                None => Err(Errno::EINVAL),
            };
        }
        WSMUXIO_LIST_DEVICES => {
            let mut l: WsmuxDeviceList = arg(data)?;
            let mut n = 0;
            {
                let cld = sc.sc_cld.read();
                for (slot, me) in l.devices.iter_mut().zip(cld.iter()) {
                    slot.type_ = me.src_type();
                    slot.idx = me.evsrc().unit();
                    n += 1;
                }
            }
            l.ndevices = n;
            return ret(data, &l);
        }
        #[cfg(feature = "wsdisplay_compat_rawkbd")]
        WSKBDIO_SETMODE => {
            sc.sc_rawkbd.store(arg::<i32>(data)?, Ordering::Relaxed);
        }
        FIOASYNC => {
            let evar = sc.sc_base.evp().ok_or(Errno::EINVAL)?;
            let on = arg::<i32>(data)? != 0;
            evar.lock().set_async(on);
            return Ok(());
        }
        FIOGETOWN | TIOCGPGRP => {
            let evar = sc.sc_base.evp().ok_or(Errno::EINVAL)?;
            return ret(data, &sigio_getown(&evar.ws_sigio, cmd));
        }
        FIOSETOWN | TIOCSPGRP => {
            let evar = sc.sc_base.evp().ok_or(Errno::EINVAL)?;
            return sigio_setown::<G>(&evar.ws_sigio, cmd, arg::<i32>(data)?);
        }
        _ => {}
    }

    if !sc.sc_base.is_open() && !sc.sc_base.has_dispdv() {
        return Err(Errno::EACCES);
    }

    // If children are attached: return 0 if any of the ioctl() succeeds, otherwise the last
    // error.
    let mut error = Err(Errno::ENOTTY);
    let mut ok = false;
    {
        let cld = sc.sc_cld.read();
        for me in cld.iter() {
            // XXX check evp?
            if !child_ok(me, sc, "wsmux_do_ioctl: bad child ") {
                continue;
            }
            error = me.dioctl(cmd, data, flag, p);
            if error.is_ok() {
                ok = true;
            }
        }
    }
    if ok {
        error = Ok(());
    }

    error
}

/// `wsmuxkqfilter`.
pub fn wsmuxkqfilter<G: ProcGlue>(dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
    let sc = wsmux_lookup::<G>(minor(dev) as i32).ok_or(Errno::ENXIO)?;

    let evar = sc.sc_base.evp().ok_or(Errno::ENXIO)?;
    wsevent_kqfilter(&evar, kn)
}

/// `wsmux_add_mux`: add mux `unit` as a child to `muxsc`.
pub fn wsmux_add_mux<G: ProcGlue>(unit: i32, muxsc: &'static WsmuxSoftc<G>) -> Result<(), Errno> {
    let sc = wsmux_getmux::<G>(unit).ok_or(Errno::ENXIO)?;

    let _tree = WSMUX_TREE_LOCK.write();

    if sc.sc_base.parent().is_some() || sc.sc_base.is_open() {
        return Err(Errno::EBUSY);
    }

    // The mux we are adding must not be an ancestor of itself.
    let mut depth = 0;
    let mut m = Some(muxsc);
    while let Some(mm) = m {
        if ptr::eq(mm, sc) {
            return Err(Errno::EINVAL);
        }
        depth += 1;
        m = mm.sc_base.parent();
    }

    // Limit the number of stacked wsmux devices to avoid exhausting the kernel stack
    // during wsmux_do_open().
    if depth + wsmux_depth(sc) > WSMUX_MAXDEPTH {
        return Err(Errno::EBUSY);
    }

    wsmux_attach_sc(Some(muxsc), WsevsrcRef::Mux(sc))
}

/// `wsmux_create` without the leak: a new mux softc, `<name><unit>`, in its own block.
fn wsmux_make<G: ProcGlue>(name: &[u8], unit: i32) -> Option<MBox<WsmuxSoftc<G>>> {
    let sc = WsmuxSoftc {
        sc_base: Wsevsrc::new(xname_of(name, unit), unit, M_NOWAIT)?,
        sc_cld: Rwlocked::new("wsmuxlk", Vec::new()),
        sc_kbd_layout: AtomicU32::new(KB_NONE),
        #[cfg(feature = "wsdisplay_compat_rawkbd")]
        sc_rawkbd: AtomicI32::new(0),
    };
    MBox::new(M_DEVBUF, M_NOWAIT, sc)
}

/// `wsmux_create`: create a new mux softc, `<name><unit>`; never freed, as the C's.
pub fn wsmux_create<G: ProcGlue>(name: &[u8], unit: i32) -> Option<&'static WsmuxSoftc<G>> {
    wsmux_make(name, unit).map(MBox::leak)
}

/// `wsmux_attach_sc`: attach `me` as a child to `sc`.
pub fn wsmux_attach_sc<G: ProcGlue>(
    sc: Option<&'static WsmuxSoftc<G>>,
    me: WsevsrcRef<G>,
) -> Result<(), Errno> {
    let sc = sc.ok_or(Errno::EINVAL)?;

    let mut cld = sc.sc_cld.write();

    if me.evsrc().parent().is_some() {
        drop(cld);
        #[cfg(feature = "diagnostic")]
        hal::prf::printf(format_args!("wsmux_attach_sc: busy\n"));
        return Err(Errno::EBUSY);
    }
    if cld.try_reserve(1).is_err() {
        return Err(Errno::ENOMEM);
    }
    me.evsrc().set_parent(Some(sc));
    cld.push(me);
    let at = cld.len() - 1;
    let me = &cld[at];

    let mut error = Ok(());
    if let Some(displaydv) = sc.displaydv() {
        // This is a display mux, so attach the new device to it.
        if me.has_dsetdisplay() {
            error = me.dsetdisplay(Some(&displaydv));
            // Ignore that the console already has a display.
            if error == Err(Errno::EBUSY) {
                error = Ok(());
            }
            #[cfg(feature = "wsdisplay_compat_rawkbd")]
            if error.is_ok() {
                let mut raw = sc.sc_rawkbd.load(Ordering::Relaxed).to_ne_bytes();
                let _ = me.dioctl(WSKBDIO_SETMODE, &mut raw, FWRITE, None);
            }
        }
    }
    if let Some(evp) = sc.sc_base.evp() {
        // Mux is open, try to open the subdevice.
        error = me.dopen(&evp);
    } else {
        // Mux is closed, ensure that the subdevice is also closed.
        if me.evsrc().is_open() {
            error = Err(Errno::EBUSY);
        }
    }

    if error.is_err() {
        me.evsrc().set_parent(None);
        drop(cld.remove(at));
    }

    error
}

/// `wsmux_detach_sc`: remove `me` from the parent.
pub fn wsmux_detach_sc<G: ProcGlue>(me: &WsevsrcRef<G>) {
    let Some(sc) = me.evsrc().parent() else {
        hal::prf::printf(format_args!(
            "wsmux_detach_sc: {} has no parent\n",
            me.evsrc().xname()
        ));
        return;
    };

    let mut cld = sc.sc_cld.write();
    let at = cld.iter().position(|c| ptr::eq(c.evsrc(), me.evsrc()));
    if let Some(i) = at {
        wsmux_detach_sc_locked(sc, &mut cld, i);
    }
}

/// `wsmux_detach_sc_locked`: remove the child at `at` of `sc`, whose list `cld` is held for
/// writing.
fn wsmux_detach_sc_locked<G: ProcGlue>(
    sc: &WsmuxSoftc<G>,
    cld: &mut WriteGuard<'_, Vec<WsevsrcRef<G>>>,
    at: usize,
) {
    let me = &cld[at];
    if !me.evsrc().is_child_of(sc) {
        // Device detached or attached to another mux while sleeping.
        return;
    }

    if sc.sc_base.has_dispdv() {
        if me.has_dsetdisplay() {
            // ignore error, there's nothing we can do
            let _ = me.dsetdisplay(None);
        }
    } else if me.evsrc().is_open() {
        // mux device is open, so close multiplexee
        let _ = me.dclose();
    }

    let me = cld.remove(at);
    me.evsrc().set_parent(None);
}

/// `wsmux_do_displayioctl`: display ioctl() of a mux via the parent mux. `Ok(true)` if any
/// of the ioctl() succeeds, otherwise the last error; `Ok(false)` (the C's -1) if no mux
/// component accepts the ioctl.
pub fn wsmux_do_displayioctl<G: ProcGlue>(
    sc: &'static WsmuxSoftc<G>,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: Option<&Thread<G>>,
) -> Result<bool, Errno> {
    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    if cmd == WSKBDIO_SETMODE {
        sc.sc_rawkbd.store(arg::<i32>(data)?, Ordering::Relaxed);
    }

    // Return 0 if any of the ioctl() succeeds, otherwise the last error. Return -1 if no mux
    // component accepts the ioctl.
    let mut error = Ok(false);
    let mut ok = false;
    {
        let cld = sc.sc_cld.read();
        for me in cld.iter() {
            if !child_ok(me, sc, "wsmux_displayioctl: bad child ") {
                continue;
            }
            if me.has_ddispioctl() {
                error = me.ddispioctl(cmd, data, flag, p);
                if error == Ok(true) {
                    ok = true;
                }
            }
        }
    }
    if ok {
        error = Ok(true);
    }

    error
}

/// `wsmux_evsrc_set_display`: set display of a mux via the parent mux.
pub fn wsmux_evsrc_set_display<G: ProcGlue>(
    sc: &'static WsmuxSoftc<G>,
    displaydv: Option<&DevRef>,
) -> Result<(), Errno> {
    if displaydv.is_some() {
        if sc.sc_base.has_dispdv() {
            return Err(Errno::EBUSY);
        }
    } else if !sc.sc_base.has_dispdv() {
        return Err(Errno::ENXIO);
    }

    wsmux_set_display(sc, displaydv)
}

/// `wsmux_set_display`: make `displaydv` (or none) the display of `sc` and of its children.
pub fn wsmux_set_display<G: ProcGlue>(
    sc: &WsmuxSoftc<G>,
    displaydv: Option<&DevRef>,
) -> Result<(), Errno> {
    let cld = sc.sc_cld.read();

    // The old node goes when the list is left.
    let _odisplaydv = sc.sc_base.set_dispdv(displaydv.cloned());

    let mut ok = false;
    let mut error = Ok(());
    for me in cld.iter() {
        if !child_ok(me, sc, "wsmux_set_display: bad child parent ") {
            continue;
        }
        if me.has_dsetdisplay() {
            error = me.dsetdisplay(displaydv);
            if error.is_ok() {
                ok = true;
                #[cfg(feature = "wsdisplay_compat_rawkbd")]
                {
                    let mut raw = sc.sc_rawkbd.load(Ordering::Relaxed).to_ne_bytes();
                    let _ = me.dioctl(WSKBDIO_SETMODE, &mut raw, FWRITE, None);
                }
            }
        }
    }
    if ok {
        error = Ok(());
    }

    error
}

/// `wsmux_get_layout`.
pub fn wsmux_get_layout<G: ProcGlue>(sc: &WsmuxSoftc<G>) -> u32 {
    sc.sc_kbd_layout.load(Ordering::Relaxed)
}

/// `wsmux_set_layout`: a layout the driver does not merely default to becomes the mux's.
pub fn wsmux_set_layout<G: ProcGlue>(sc: &WsmuxSoftc<G>, layout: u32) {
    if layout & (KB_DEFAULT | KB_NOENCODING) == 0 {
        sc.sc_kbd_layout.store(layout, Ordering::Relaxed);
    }
}

/// `wsmux_depth`: returns the depth of the longest chain of nested wsmux devices starting
/// from `sc`. The caller holds `wsmux_tree_lock`.
pub fn wsmux_depth<G: ProcGlue>(sc: &WsmuxSoftc<G>) -> i32 {
    let mut maxdepth = 0;

    crate::assert::kassert!(WSMUX_TREE_LOCK.status() != 0);

    let cld = sc.sc_cld.read();
    for me in cld.iter() {
        let WsevsrcRef::Mux(child) = me else {
            continue;
        };
        maxdepth = maxdepth.max(wsmux_depth(child));
    }

    maxdepth + 1
}

impl<G: ProcGlue> CharDevice<G> for WsmuxDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        wsmuxopen::<G>(dev, oflags, devtype, p)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        wsmuxclose::<G>(dev, fflag, devtype, p)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        wsmuxread::<G>(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        wsmuxioctl::<G>(dev, cmd, data, fflag, p)
    }

    fn kqfilter(&self, dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        wsmuxkqfilter::<G>(dev, kn)
    }
}

/// Host tests: the mux table back to empty, as the muxes in it are an earlier test's
/// memory when a test of `bsd`'s gives each test fresh kernel memory (its
/// `setup_real_memory`); the muxes are forgotten, never freed, as in the kernel. The
/// kernel's own tests share the table and number their muxes apart instead.
#[cfg(any(test, feature = "doubles"))]
pub fn wsmux_test_reset() {
    *WSMUXDEVS.lock() = [None; WSMUX_MAXDEV];
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the mux: making muxes, stacking them, the device list ioctls, opening a
    // tree and injecting an event, handing a display down to the children, and a device's
    // source (a fake keyboard) joining and leaving muxes open, closed and of a display.
    //
    // The table is the process's and the tests run in parallel, so each test uses mux
    // numbers of its own (2 to 29 here; 0 and 1 are `/dev/wsmouse`'s and `/dev/wskbd`'s,
    // 30 is never made, 31 is wskbd's tests' (N7.9b4a)).

    use std::sync::Mutex;

    use super::*;
    use crate::dev::pv::virtio::test_node;
    use crate::file::event::tests::Kg;
    use crate::file::uio::UioMove;
    use crate::fs::vnode::IO_NDELAY;
    use crate::testutil;
    use sysdefs::dev::wscons::ksym::{KB_DE, KB_US};
    use sysdefs::time::_time::Timespec;

    type Mux = WsmuxSoftc<Kg>;

    /// The muxes of numbers `n`, made (the doubles installed).
    fn muxes<const N: usize>(n: [i32; N]) -> [&'static Mux; N] {
        testutil::install();
        n.map(|i| wsmux_getmux::<Kg>(i).unwrap())
    }

    /// `WSMUXIO_LIST_DEVICES` on `sc`: the (type, unit) pairs.
    fn list(sc: &'static Mux) -> Vec<(i32, i32)> {
        let mut data = [0u8; size_of::<WsmuxDeviceList>()];
        wsmux_do_ioctl(sc, WSMUXIO_LIST_DEVICES, &mut data, FREAD, None).unwrap();
        let l: WsmuxDeviceList = arg(&data).unwrap();
        l.devices[..l.ndevices as usize]
            .iter()
            .map(|d| (d.type_, d.idx))
            .collect()
    }

    /// A `WSMUXIO_ADD_DEVICE`/`WSMUXIO_REMOVE_DEVICE` on `sc`.
    fn dev_ioctl(sc: &'static Mux, cmd: u64, type_: i32, idx: i32, flag: i32) -> Result<(), Errno> {
        let mut data = [0u8; size_of::<WsmuxDevice>()];
        ret(&mut data, &WsmuxDevice { type_, idx }).unwrap();
        wsmux_do_ioctl(sc, cmd, &mut data, flag, None)
    }

    /// What a fake source was asked.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Call {
        Open,
        Close,
        Ioctl(u64, i32),
        DispIoctl(u64),
        SetDisplay(bool),
    }

    /// A keyboard's source: records its calls, answers `ioctl` with `ioctl_ret`, its
    /// display ioctl with `disp_ret`.
    struct FakeKbd {
        base: Wsevsrc<Kg>,
        calls: Mutex<Vec<Call>>,
        ioctl_ret: Result<(), Errno>,
        disp_ret: Result<bool, Errno>,
        set_display_ret: Result<(), Errno>,
    }

    impl FakeKbd {
        fn new(unit: i32) -> MArc<FakeKbd> {
            testutil::install();
            MArc::new(
                M_DEVBUF,
                M_NOWAIT,
                FakeKbd {
                    base: Wsevsrc::new(xname_of(b"wskbd", unit), unit, M_NOWAIT).unwrap(),
                    calls: Mutex::new(Vec::new()),
                    ioctl_ret: Err(Errno::ENOTTY),
                    disp_ret: Ok(false),
                    set_display_ret: Ok(()),
                },
            )
            .unwrap()
        }

        fn calls(&self) -> Vec<Call> {
            core::mem::take(&mut *self.calls.lock().unwrap())
        }

        fn log(&self, c: Call) {
            self.calls.lock().unwrap().push(c);
        }
    }

    impl WsSource<Kg> for FakeKbd {
        fn src_type(&self) -> i32 {
            WSMUX_KBD
        }
        fn evsrc(&self) -> &Wsevsrc<Kg> {
            &self.base
        }
        fn dopen(&self, evp: &MArc<Wseventvar<Kg>>) -> Result<(), Errno> {
            self.log(Call::Open);
            self.base.open_evp(evp)
        }
        fn dclose(&self) -> Result<(), Errno> {
            self.log(Call::Close);
            drop(self.base.set_evp(None));
            Ok(())
        }
        fn dioctl(
            &self,
            cmd: u64,
            data: &mut [u8],
            flag: i32,
            _p: Option<&Thread<Kg>>,
        ) -> Result<(), Errno> {
            let _ = data;
            self.log(Call::Ioctl(cmd, flag));
            self.ioctl_ret
        }
        fn has_ddispioctl(&self) -> bool {
            true
        }
        fn ddispioctl(
            &self,
            cmd: u64,
            _data: &mut [u8],
            _flag: i32,
            _p: Option<&Thread<Kg>>,
        ) -> Result<bool, Errno> {
            self.log(Call::DispIoctl(cmd));
            self.disp_ret
        }
        fn has_dsetdisplay(&self) -> bool {
            true
        }
        fn dsetdisplay(&self, displaydv: Option<&DevRef>) -> Result<(), Errno> {
            self.log(Call::SetDisplay(displaydv.is_some()));
            if self.set_display_ret.is_ok() {
                drop(self.base.set_dispdv(displaydv.cloned()));
            }
            self.set_display_ret
        }
    }

    /// A display's node.
    fn display_node() -> DevRef {
        /// A row of nothing: the node is never attached.
        struct NoRow;
        impl crate::dev::device::ConfigRow for NoRow {
            fn driver(&'static self) -> &'static dyn crate::dev::device::DriverOps {
                panic!("never attached")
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
        static ROW: NoRow = NoRow;
        test_node(&ROW, "wsdisplay0")
    }

    /// A reader of `room` bytes.
    struct Reader {
        room: usize,
        got: Vec<u8>,
    }

    impl UioMove for Reader {
        fn resid(&self) -> usize {
            self.room - self.got.len()
        }
        fn uiomove(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
            let n = buf.len().min(self.resid());
            self.got.extend_from_slice(&buf[..n]);
            Ok(())
        }
        fn nonblock(&self) -> bool {
            false
        }
        fn is_write(&self) -> bool {
            false
        }
        fn set_resid(&mut self, resid: usize) {
            self.room = self.got.len() + resid;
        }
    }

    /// A `WSMUXIO_INJECTEVENT` of value `v` on `sc` with `flag`.
    fn inject(sc: &'static Mux, v: i32, flag: i32) -> Result<(), Errno> {
        let mut data = [0u8; size_of::<WsconsEvent>()];
        let e = WsconsEvent {
            type_: 2,
            value: v,
            time: Timespec::default(),
        };
        ret(&mut data, &e).unwrap();
        wsmux_do_ioctl(sc, WSMUXIO_INJECTEVENT, &mut data, flag, None)
    }

    #[test]
    fn getmux_creates_each_mux_once() {
        let [a] = muxes([10]);
        assert!(wsmux_getmux::<Kg>(-1).is_none());
        assert!(wsmux_getmux::<Kg>(WSMUX_MAXDEV as i32).is_none());
        assert!(ptr::eq(a, wsmux_getmux::<Kg>(10).unwrap()));
        assert_eq!(a.sc_base.xname(), "wsmux10");
        assert_eq!(a.sc_base.unit(), 10);
        assert_eq!(wsmux_get_layout(a), KB_NONE);
        assert!(wsmux_lookup::<Kg>(10).is_some_and(|b| ptr::eq(a, b)));
        assert!(wsmux_lookup::<Kg>(29).is_none(), "never asked for");

        // A driver's default layout or one without an encoding never becomes the mux's.
        wsmux_set_layout(a, KB_DE | KB_DEFAULT);
        assert_eq!(wsmux_get_layout(a), KB_NONE);
        wsmux_set_layout(a, KB_US | KB_NOENCODING);
        assert_eq!(wsmux_get_layout(a), KB_NONE);
        wsmux_set_layout(a, KB_DE);
        assert_eq!(wsmux_get_layout(a), KB_DE);
    }

    #[test]
    fn a_created_mux_is_named_and_unlisted() {
        testutil::install();
        let d = wsmux_create::<Kg>(b"dmux", 3).unwrap();
        assert_eq!(d.sc_base.xname(), "dmux3");
        assert!(wsmux_lookup::<Kg>(3).is_none_or(|m| !ptr::eq(m, d)));
        assert_eq!(&xname_of(b"wsmux", -7)[..8], b"wsmux-7\0");
        assert_eq!(&xname_of(b"abcdefghijklmn", 123), b"abcdefghijklmn1\0");
    }

    #[test]
    fn muxes_stack_without_loops() {
        let [m11, m12, m13] = muxes([11, 12, 13]);

        assert_eq!(
            dev_ioctl(m11, WSMUXIO_ADD_DEVICE, WSMUX_MUX, 12, FWRITE),
            Ok(())
        );
        assert!(m12.sc_base.parent().is_some_and(|p| ptr::eq(p, m11)));
        assert_eq!(list(m11), [(WSMUX_MUX, 12)]);
        {
            let _t = WSMUX_TREE_LOCK.read();
            assert_eq!(wsmux_depth(m11), 2);
        }

        // 11 is above 12: adding it below 12 would make a loop.
        assert_eq!(wsmux_add_mux(11, m12), Err(Errno::EINVAL));
        // 12 has a parent already.
        assert_eq!(wsmux_add_mux(12, m13), Err(Errno::EBUSY));

        assert_eq!(
            dev_ioctl(m11, WSMUXIO_REMOVE_DEVICE, WSMUX_MUX, 12, FREAD),
            Err(Errno::EACCES)
        );
        assert_eq!(
            dev_ioctl(m11, WSMUXIO_REMOVE_DEVICE, WSMUX_MUX, 12, FWRITE),
            Ok(())
        );
        assert!(list(m11).is_empty());
        assert!(m12.sc_base.parent().is_none());
        assert_eq!(
            dev_ioctl(m11, WSMUXIO_REMOVE_DEVICE, WSMUX_MUX, 12, FWRITE),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn stacks_stop_at_eight_muxes() {
        let ms = muxes([20, 21, 22, 23, 24, 25, 26, 27, 28]);
        for w in ms.windows(2).take(7) {
            wsmux_add_mux(w[1].sc_base.unit(), w[0]).unwrap();
        }
        {
            let _t = WSMUX_TREE_LOCK.read();
            assert_eq!(wsmux_depth(ms[0]), 8);
        }
        // A ninth level is refused, at the top of the stack as at its bottom.
        assert_eq!(wsmux_add_mux(28, ms[7]), Err(Errno::EBUSY));
        assert!(ms[8].sc_base.parent().is_none());
    }

    #[test]
    fn add_device_by_type() {
        let [m] = muxes([14]);
        let add = |type_, idx| dev_ioctl(m, WSMUXIO_ADD_DEVICE, type_, idx, FWRITE);
        assert_eq!(add(WSMUX_KBD, -1), Err(Errno::ENXIO));
        assert_eq!(add(WSMUX_KBD, 7), Err(Errno::ENXIO), "no such keyboard");
        assert_eq!(add(WSMUX_MOUSE, 31), Err(Errno::ENXIO), "no such mouse");
        assert_eq!(add(WSMUX_MUX, 32), Err(Errno::ENXIO), "no such mux");
        assert_eq!(add(9, 0), Err(Errno::EINVAL));
        assert_eq!(
            dev_ioctl(m, WSMUXIO_ADD_DEVICE, WSMUX_MUX, 15, FREAD),
            Err(Errno::EACCES)
        );
        // Neither open nor a display's input: other ioctls are refused.
        let mut data = [0u8; 4];
        assert_eq!(
            wsmux_do_ioctl(m, 0x1234_5678, &mut data, FWRITE, None),
            Err(Errno::EACCES)
        );
        // A short argument is refused, not read past.
        let mut short = [0u8; 4];
        assert_eq!(
            wsmux_do_ioctl(m, WSMUXIO_ADD_DEVICE, &mut short, FWRITE, None),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn an_open_tree_shares_the_root_queue() {
        let [root, child] = muxes([16, 17]);
        wsmux_add_mux(17, root).unwrap();
        let kbd = FakeKbd::new(5);
        wsmux_attach_sc(Some(child), WsevsrcRef::of(&kbd)).unwrap();
        assert!(kbd.calls().is_empty(), "a closed mux opens nothing");

        // Opening a non-root severs it from its tree.
        assert_eq!(wsmux_open_sc(child, FREAD), Ok(()));
        assert!(child.sc_base.parent().is_none());
        assert!(list(root).is_empty());
        assert_eq!(kbd.calls(), [Call::Open]);
        assert_eq!(wsmux_open_sc(child, FREAD), Err(Errno::EBUSY));
        wsmux_close_sc(child, FREAD);
        assert_eq!(kbd.calls(), [Call::Close]);
        assert!(!child.sc_base.is_open());
        wsmux_add_mux(17, root).unwrap();

        wsmux_open_sc(root, FREAD | FWRITE).unwrap();
        let evar = root.sc_base.evp().unwrap();
        assert!(MArc::ptr_eq(&evar, root.sc_base.me_evar()));
        assert!(child.sc_base.evp().is_some_and(|e| MArc::ptr_eq(&e, &evar)));
        assert!(kbd.base.evp().is_some_and(|e| MArc::ptr_eq(&e, &evar)));
        assert_eq!(kbd.calls(), [Call::Open]);
        assert_eq!(wsmux_do_open(root, &evar), Err(Errno::EBUSY));
        // An open mux cannot be stacked.
        let [other] = muxes([18]);
        assert_eq!(wsmux_add_mux(16, other), Err(Errno::EBUSY));

        // FIOASYNC, then an injected event reaches the root's queue with a fresh time stamp.
        let mut on = 1i32.to_ne_bytes();
        wsmux_do_ioctl(root, FIOASYNC, &mut on, FREAD, None).unwrap();
        let mut off = 0i32.to_ne_bytes();
        wsmux_do_ioctl(root, FIOASYNC, &mut off, FREAD, None).unwrap();
        assert_eq!(inject(root, 42, FREAD), Err(Errno::EACCES));
        inject(root, 42, FWRITE).unwrap();
        assert_eq!(evar.lock().len(), 1);

        let mut r = Reader {
            room: size_of::<WsconsEvent>(),
            got: Vec::new(),
        };
        evar.wsevent_read(&mut r, IO_NDELAY).unwrap();
        let got: WsconsEvent = arg(&r.got).unwrap();
        assert_eq!((got.type_, got.value), (2, 42));

        // The ring keeps one slot empty: the 256th put is refused.
        for v in 0..255 {
            inject(root, v, FWRITE).unwrap();
        }
        assert_eq!(inject(root, 255, FWRITE), Err(Errno::ENOSPC));

        wsmux_close_sc(root, FREAD);
        assert!(!root.sc_base.is_open());
        assert!(child.sc_base.evp().is_none());
        assert_eq!(kbd.calls(), [Call::Close]);
        assert!(!evar.lock().is_open(), "the root's queue torn down");
        // A closed mux ignores an injection (no event sink).
        assert_eq!(inject(root, 1, FWRITE), Ok(()));
    }

    #[test]
    fn a_write_only_open_and_close_touch_nothing() {
        let [m] = muxes([19]);
        assert_eq!(wsmux_open_sc(m, FWRITE), Ok(()));
        assert!(!m.sc_base.is_open());
        wsmux_close_sc(m, FWRITE);
        let dev = sysdefs::base::types::makedev(69, 19);
        let mut r = Reader {
            room: 24,
            got: Vec::new(),
        };
        assert_eq!(wsmuxread::<Kg>(dev, &mut r, 0), Err(Errno::EINVAL));
        let none = sysdefs::base::types::makedev(69, 30);
        assert_eq!(wsmuxread::<Kg>(none, &mut r, 0), Err(Errno::ENXIO));
        assert_eq!(wsmuxclose::<Kg>(none, FREAD, 0, None), Err(Errno::ENXIO));
    }

    #[test]
    fn a_display_reaches_the_children() {
        let [root, child] = muxes([8, 9]);
        wsmux_add_mux(9, root).unwrap();
        let disp = display_node();

        wsmux_set_display(root, Some(&disp)).unwrap();
        assert!(root.displaydv().is_some_and(|d| MArc::ptr_eq(&d, &disp)));
        assert!(child.displaydv().is_some_and(|d| MArc::ptr_eq(&d, &disp)));
        assert_eq!(
            wsmux_evsrc_set_display(root, Some(&disp)),
            Err(Errno::EBUSY)
        );

        // A display's input answers ioctls (here none of its children takes this one).
        let mut data = [0u8; 4];
        assert_eq!(
            wsmux_do_displayioctl(root, 0x1234_5678, &mut data, FWRITE, None),
            Ok(false)
        );
        assert_eq!(
            wsmux_do_ioctl(root, 0x1234_5678, &mut data, FWRITE, None),
            Err(Errno::ENOTTY),
            "a display's input forwards, and no child takes it"
        );

        wsmux_set_display(root, None).unwrap();
        assert!(root.displaydv().is_none());
        assert!(child.displaydv().is_none());
        assert_eq!(wsmux_evsrc_set_display(root, None), Err(Errno::ENXIO));
    }

    #[test]
    fn a_keyboard_joins_and_leaves_a_display_mux() {
        let [m] = muxes([7]);
        let disp = display_node();
        wsmux_set_display(m, Some(&disp)).unwrap();

        let kbd = FakeKbd::new(2);
        wsmux_attach_sc(Some(m), WsevsrcRef::of(&kbd)).unwrap();
        assert!(kbd.base.parent().is_some_and(|p| ptr::eq(p, m)));
        let raw = Call::Ioctl(sysdefs::dev::wscons::io::WSKBDIO_SETMODE, FWRITE);
        let want: Vec<Call> = [Call::SetDisplay(true)]
            .into_iter()
            .chain(cfg!(feature = "wsdisplay_compat_rawkbd").then_some(raw))
            .collect();
        assert_eq!(kbd.calls(), want);
        assert_eq!(list(m), [(WSMUX_KBD, 2)]);

        // A second attach of the same source is refused: it has a parent.
        assert_eq!(
            wsmux_attach_sc(Some(m), WsevsrcRef::of(&kbd)),
            Err(Errno::EBUSY)
        );
        assert_eq!(list(m).len(), 1);
        assert_eq!(
            wsmux_attach_sc(None, WsevsrcRef::of(&kbd)),
            Err(Errno::EINVAL)
        );

        // Display ioctls go to the children that take them; the answer is any success, else
        // the last error, else "not mine".
        let mut data = [0u8; 4];
        assert_eq!(
            wsmux_do_displayioctl(m, 0x1234, &mut data, FREAD, None),
            Ok(false)
        );
        assert_eq!(kbd.calls(), [Call::DispIoctl(0x1234)]);

        // Removing it from a display's mux disconnects it; it is not closed.
        assert_eq!(
            dev_ioctl(m, WSMUXIO_REMOVE_DEVICE, WSMUX_KBD, 2, FWRITE),
            Ok(())
        );
        assert_eq!(kbd.calls(), [Call::SetDisplay(false)]);
        assert!(kbd.base.parent().is_none());
        assert!(list(m).is_empty());
        assert_eq!(MArc::count(&kbd), 1, "the mux's handle went with the slot");
    }

    #[test]
    fn a_keyboard_follows_its_mux_open_and_closed() {
        let [m] = muxes([6]);
        let kbd = FakeKbd::new(3);

        // An open source cannot join a closed mux.
        let q = kbd.base.me_evar().clone();
        kbd.base.open_evp(&q).unwrap();
        assert_eq!(
            wsmux_attach_sc(Some(m), WsevsrcRef::of(&kbd)),
            Err(Errno::EBUSY)
        );
        assert!(kbd.base.parent().is_none());
        assert!(list(m).is_empty());
        drop(kbd.base.set_evp(None));

        wsmux_open_sc(m, FREAD).unwrap();
        wsmux_attach_sc(Some(m), WsevsrcRef::of(&kbd)).unwrap();
        assert_eq!(kbd.calls(), [Call::Open], "joining an open mux opens it");

        // Plain ioctls reach every child: any success wins, else the last error.
        let mut data = [0u8; 4];
        assert_eq!(
            wsmux_do_ioctl(m, 0x4321, &mut data, FREAD, None),
            Err(Errno::ENOTTY)
        );
        assert_eq!(kbd.calls(), [Call::Ioctl(0x4321, FREAD)]);

        // Detaching from an open mux (not a display's) closes it.
        wsmux_detach_sc(&WsevsrcRef::of(&kbd));
        assert_eq!(kbd.calls(), [Call::Close]);
        assert!(kbd.base.parent().is_none());
        assert!(!kbd.base.is_open());
        wsmux_close_sc(m, FREAD);
        // A source without a parent is only reported.
        wsmux_detach_sc(&WsevsrcRef::of(&kbd));
        assert!(kbd.calls().is_empty());
    }

    #[test]
    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    fn the_raw_mode_is_remembered_for_new_children() {
        let [m] = muxes([5]);
        let mut raw = 1i32.to_ne_bytes();
        assert_eq!(
            wsmux_do_ioctl(m, WSKBDIO_SETMODE, &mut raw, FREAD, None),
            Err(Errno::EACCES)
        );
        let disp = display_node();
        wsmux_set_display(m, Some(&disp)).unwrap();
        assert_eq!(
            wsmux_do_ioctl(m, WSKBDIO_SETMODE, &mut raw, FWRITE, None),
            Err(Errno::ENOTTY)
        );
        assert_eq!(m.sc_rawkbd.load(Ordering::Relaxed), 1);
        assert_eq!(
            wsmux_do_displayioctl(m, WSKBDIO_SETMODE, &mut 0i32.to_ne_bytes(), FWRITE, None),
            Ok(false)
        );
        assert_eq!(m.sc_rawkbd.load(Ordering::Relaxed), 0);
    }
}
/* </TESTS> */
