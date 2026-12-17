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
 * Copyright (c) 1998, 1999, 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Jason R. Thorpe of the Numerical Aerospace Simulation Facility,
 * NASA Ames Research Center.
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
//! `<dev/mii/miivar.h>`: Media Independent Interface autoconfiguration definitions, the
//! interface between a network interface driver and the MII layer (`struct mii_data`), a PHY
//! driver's state (`struct mii_softc`), the attach arguments and the PHY tables. It attempts
//! to be compatible with the BSD/OS 3.0 interface.
//!
//! Upstream: sys/dev/mii/miivar.h @ 3ce1f3f79392
//! LZ: sys/dev/mii/miivar.rs@e8249449d905
//!
//! ## Deviations
//! - `pf_service` returns `Result<(), Errno>` (`EJUSTRETURN` is an `Errno`).
//! - A PHY table (`struct mii_phydesc[]`) is a slice without the C's `{ 0, 0, NULL }`
//!   terminator; `mpd_name` is a `&str`.
//! - `MII_OUI`, `MII_MODEL` and `MII_REV` are `const fn`s with lower-case names, and
//!   `mii_phy_probe` a function.
//! - `mii->mii_media.ifm_cur` is dereferenced by the C with no check: here a missing selection
//!   is `panic(9)` ([`MiiData::cur_media`]), as LZ's.
//! - A PHY detached while its service sleeps (`MIIF_AUTOTSLEEP`, set only by USB network
//!   drivers, none of them in the kernel) ends its service and the walk that called it: the C
//!   goes on reading the freed softc and its list link (docs/OPENBSD_BUGS.md row 1209). A
//!   service that reads the PHY's state after such a sleep anyway is `panic(9)`
//!   ([`MiiCtx::sc`]).
//!
//! ## Redesign
//! - LZ's `struct mii_data` and `struct mii_softc` of `Cell`s behind `unsafe impl Sync`, the
//!   PHYs an intrusive `queue.rs` list of softcs cast from their devices, and the three
//!   callbacks `Option<fn(&Device, ..)>` -> one lock per instance: [`MiiData`] keeps the media
//!   (`mii_media`, the driver's [`Ifmedia`]), the interface and the driver's [`MiiBus`] (set
//!   once, [`MiiData::set_parent`]: the C's stores of `mii_ifp`, `mii_readreg`,
//!   `mii_writereg` and `mii_statchg`) and a `Mutexed<MiiState>` at `IPL_NET` holding
//!   everything the C changes under the kernel lock at `splnet`: the flags, the instance
//!   count, the two media words ([`MiiWords`]), the FDT node, and every PHY's `struct
//!   mii_softc` ([`MiiPhyEntry`]) in a table indexed by PHY address (one PHY per address,
//!   mii.c:92-99). Every entry point (`mii_tick`, `mii_mediachg`, `mii_pollstat`, `mii_down`,
//!   the autonegotiation timeout) runs under the kernel lock in the C, so the lock is never
//!   contended: one uncontended pair where the C takes one `splnet` pair, and its level keeps
//!   an interrupt's `mii_mediachg` (re(4)'s `re_init` from `re_intr`) out of a running tick
//!   as the C's `splnet` does.
//! - `LIST_HEAD(mii_listhead, mii_softc) mii_phys` -> the C's list threaded through the table:
//!   `head` and each entry's `next` (an address), insertion at the head as the C's
//!   `LIST_INSERT_HEAD`. A walk step is a field read, O(1) as the C's pointer walk; the
//!   "already configured" test of `mii_attach` an index, O(1) (the C walks the list); taking
//!   an entry off finds its predecessor, O(n) with n <= 32, at detach only (the C's
//!   `LIST_REMOVE` is O(1)). No `hal` collection: at most 32 small entries, each in a block of
//!   its own ([`PhyBlock`]).
//! - The PHY node's softc ([`MiiSoftc`], the C's `struct mii_softc *` cast from its `struct
//!   device`) is a handle: its instance and its address, and the autonegotiation timeout
//!   (`mii_phy_timo`, pinned in the counted softc as the C's in its softc).
//! - `struct mii_phy_funcs` -> the trait [`MiiPhy`] (decision 46), one unit type per PHY
//!   driver; `pf_service`, `pf_status` and `pf_reset` get a [`MiiCtx`], the instance's guard
//!   and the PHY's address: `PHY_READ`, `PHY_WRITE`, `PHY_SERVICE`, `PHY_STATUS` and
//!   `PHY_RESET` are its methods ([`MiiCtx::phy_read`], ...), `sc->` is [`MiiCtx::sc`] and
//!   `mii->mii_media_*` [`MiiCtx::words`]. Holding the guard itself (not a borrowed entry) is
//!   what lets `mii_phy_auto` sleep through it under `MIIF_AUTOTSLEEP`, as the C's
//!   `tsleep_nsec` does in the middle of a service.
//! - `mii_readreg_t`, `mii_writereg_t` and `mii_statchg_t` -> the trait [`MiiBus`],
//!   implemented by the network driver's core (`'static`); `statchg` is handed the two words
//!   the C's callback reads back from `mii_data`, since it runs under the instance's lock (an
//!   implementation calls nothing of mii(4)).
//! - `struct mii_attach_args` is the bus's typed arguments ([`Mii`], `Aux::Typed`);
//!   `mii_data` a `&'static MiiData` (the driver's core is leaked whole).

use core::ptr;

use hal::cpu::intr::IPL_NET;
use hal::mem::malloc::{MArc, MArray};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::dev::device::{Bus, DevRef};
use crate::dev::mii::mii::{IDR2_MODEL, IDR2_REV, MII_NPHY, mii_attach};
use crate::net::if_media::Ifmedia;
use crate::net::if_var::Ifnet;
use crate::time::timeout::Timeout;

// Requests that can be made to the downcall.

/// `MII_TICK`: once-per-second tick.
pub const MII_TICK: i32 = 1;
/// `MII_MEDIACHG`: user changed media; perform the switch.
pub const MII_MEDIACHG: i32 = 2;
/// `MII_POLLSTAT`: user requested media status; fill it in.
pub const MII_POLLSTAT: i32 = 3;
/// `MII_DOWN`: interface is down.
pub const MII_DOWN: i32 = 4;

// Default mii_anegticks values.

/// `MII_ANEGTICKS`.
pub const MII_ANEGTICKS: i32 = 5;
/// `MII_ANEGTICKS_GIGE`.
pub const MII_ANEGTICKS_GIGE: i32 = 10;

// mii_flags

/// `MIIF_INITDONE`: has been initialized (mii_data).
pub const MIIF_INITDONE: i32 = 0x0001;
/// `MIIF_NOISOLATE`: do not isolate the PHY.
pub const MIIF_NOISOLATE: i32 = 0x0002;
/// `MIIF_NOLOOP`: no loopback capability.
pub const MIIF_NOLOOP: i32 = 0x0004;
/// `MIIF_DOINGAUTO`: doing autonegotiation (mii_softc).
pub const MIIF_DOINGAUTO: i32 = 0x0008;
/// `MIIF_AUTOTSLEEP`: use tsleep(), not timeout().
pub const MIIF_AUTOTSLEEP: i32 = 0x0010;
/// `MIIF_HAVEFIBER`: from parent: has fiber interface.
pub const MIIF_HAVEFIBER: i32 = 0x0020;
/// `MIIF_HAVE_GTCR`: has 100base-T2/1000base-T CR.
pub const MIIF_HAVE_GTCR: i32 = 0x0040;
/// `MIIF_IS_1000X`: is a 1000BASE-X device.
pub const MIIF_IS_1000X: i32 = 0x0080;
/// `MIIF_DOPAUSE`: advertise PAUSE capability.
pub const MIIF_DOPAUSE: i32 = 0x0100;
/// `MIIF_IS_HPNA`: is a HomePNA device.
pub const MIIF_IS_HPNA: i32 = 0x0200;
/// `MIIF_FORCEANEG`: force autonegotiation.
pub const MIIF_FORCEANEG: i32 = 0x0400;
/// `MIIF_SETDELAY`: set internal delay.
pub const MIIF_SETDELAY: i32 = 0x0800;
/// `MIIF_RXID`: add Rx delay.
pub const MIIF_RXID: i32 = 0x1000;
/// `MIIF_TXID`: add Tx delay.
pub const MIIF_TXID: i32 = 0x2000;
/// `MIIF_SGMII`: MAC to PHY interface is SGMII.
pub const MIIF_SGMII: i32 = 0x4000;

/// `MIIF_INHERIT_MASK`.
pub const MIIF_INHERIT_MASK: i32 = MIIF_NOISOLATE | MIIF_NOLOOP | MIIF_AUTOTSLEEP;

// Special `locators' passed to mii_attach(). If one of these is not an `any' value, we look
// for *that* PHY and configure it. If both are not `any', that is an error, and mii_attach()
// will panic.

/// `MII_OFFSET_ANY`.
pub const MII_OFFSET_ANY: i32 = -1;
/// `MII_PHY_ANY`.
pub const MII_PHY_ANY: i32 = -1;

/// `MII_MEDIA_NONE`.
pub const MII_MEDIA_NONE: u32 = 0;
/// `MII_MEDIA_10_T`.
pub const MII_MEDIA_10_T: u32 = 1;
/// `MII_MEDIA_10_T_FDX`.
pub const MII_MEDIA_10_T_FDX: u32 = 2;
/// `MII_MEDIA_100_T4`.
pub const MII_MEDIA_100_T4: u32 = 3;
/// `MII_MEDIA_100_TX`.
pub const MII_MEDIA_100_TX: u32 = 4;
/// `MII_MEDIA_100_TX_FDX`.
pub const MII_MEDIA_100_TX_FDX: u32 = 5;
/// `MII_MEDIA_1000_X`.
pub const MII_MEDIA_1000_X: u32 = 6;
/// `MII_MEDIA_1000_X_FDX`.
pub const MII_MEDIA_1000_X_FDX: u32 = 7;
/// `MII_MEDIA_1000_T`.
pub const MII_MEDIA_1000_T: u32 = 8;
/// `MII_MEDIA_1000_T_FDX`.
pub const MII_MEDIA_1000_T_FDX: u32 = 9;
/// `MII_NMEDIA`.
pub const MII_NMEDIA: u32 = 10;

/// The PHY addresses of one management interface, as a table size.
const NPHY: usize = MII_NPHY as usize;

/// `mii->mii_media_status` and `mii->mii_media_active`: the active media status a PHY driver
/// fills in, what the parent reads after `mii_pollstat` and is handed by `statchg`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MiiWords {
    /// `mii_media_status`.
    pub mii_media_status: u64,
    /// `mii_media_active`.
    pub mii_media_active: u64,
}

/// \[the instance's mutex\] What the C's `struct mii_data` and its PHYs' `struct mii_softc`
/// change under the kernel lock at `splnet`.
pub struct MiiState {
    /// `mii_flags`: misc. flags (`MIIF_INITDONE` and the parent's inherited ones).
    pub(crate) mii_flags: i32,
    /// `mii_node`: FDT node.
    mii_node: i32,
    /// `mii_instance`: the PHYs attached so far (each PHY's `mii_inst`).
    pub(crate) mii_instance: u64,
    /// `mii_media_status`, `mii_media_active`.
    pub(crate) words: MiiWords,
    /// `LIST_FIRST(&mii->mii_phys)`: the address of the PHY linked last.
    head: Option<u8>,
    /// Every attached PHY's state, by address.
    phys: [Option<PhyBlock>; NPHY],
}

/// One PHY's state in a block of its own (the C's `malloc`ed softc): a one-element
/// `MArray`, `Some` from the attach to the detach. Its counted handles make the state
/// `!Unpin`, and an `MBox` lends `&mut` only to an `Unpin` value; an array's elements are
/// never pinned (`docs/IDIOMS.md`, xhci's `XhciPipeBox`).
pub(crate) type PhyBlock = MArray<Option<MiiPhyEntry>>;

impl MiiState {
    /// The PHY at `phy`, `None` when no PHY is attached there.
    pub(crate) fn entry(&self, phy: u8) -> Option<&MiiPhyEntry> {
        self.phys
            .get(usize::from(phy))
            .and_then(Option::as_ref)
            .and_then(|b| b.first())
            .and_then(Option::as_ref)
    }

    /// The PHY at `phy`, mutably.
    fn entry_mut(&mut self, phy: u8) -> Option<&mut MiiPhyEntry> {
        self.phys
            .get_mut(usize::from(phy))
            .and_then(Option::as_mut)
            .and_then(|b| b.first_mut())
            .and_then(Option::as_mut)
    }

    /// The PHY linked after `phy`; `None` at the tail, and when `phy` left the list while
    /// its service slept (`MIIF_AUTOTSLEEP`): the walk then stops, where the C would follow
    /// the freed softc's link.
    fn next_of(&self, phy: u8) -> Option<u8> {
        self.entry(phy).filter(|e| e.linked).and_then(|e| e.next)
    }

    /// `LIST_INSERT_HEAD(&mii->mii_phys, child, mii_list)`.
    fn link_head(&mut self, phy: u8) {
        let head = self.head;
        let Some(e) = self.entry_mut(phy) else {
            kpanic(format_args!("mii: no PHY at {phy} to link"));
        };
        e.next = head;
        e.linked = true;
        self.head = Some(phy);
    }

    /// `LIST_REMOVE(child, mii_list)` of the PHY at `phy`: its predecessor found from the
    /// head (at most `MII_NPHY` steps).
    fn unlink(&mut self, phy: u8) {
        let next = match self.entry_mut(phy) {
            Some(e) if e.linked => {
                e.linked = false;
                e.next.take()
            }
            _ => return,
        };
        if self.head == Some(phy) {
            self.head = next;
            return;
        }
        let mut cur = self.head;
        while let Some(c) = cur {
            let Some(e) = self.entry_mut(c) else {
                break;
            };
            if e.next == Some(phy) {
                e.next = next;
                return;
            }
            cur = e.next;
        }
        kpanic(format_args!("mii: PHY {phy} linked but not on the list"));
    }
}

/// `struct mii_data`: a network interface driver has one of these structures in its core.
/// It is the interface from the network interface driver to the MII layer.
pub struct MiiData {
    /// `mii_media`: media information (the driver's `ifmedia_init` builds it).
    pub mii_media: Ifmedia,
    /// `mii_ifp`: pointer back to network interface.
    ifp: OnceStatic<&'static Ifnet>,
    /// `mii_readreg`, `mii_writereg`, `mii_statchg`: calls from MII layer into network
    /// interface driver.
    bus: OnceStatic<&'static dyn MiiBus>,
    /// The flags, the words and the PHYs, at `IPL_NET`.
    st: Mutexed<MiiState>,
}

impl MiiData {
    /// An empty `struct mii_data`, what a zeroed softc holds.
    pub const fn new() -> Self {
        Self {
            mii_media: Ifmedia::new(),
            ifp: OnceStatic::new(),
            bus: OnceStatic::new(),
            st: Mutexed::new(
                IPL_NET,
                MiiState {
                    mii_flags: 0,
                    mii_node: 0,
                    mii_instance: 0,
                    words: MiiWords {
                        mii_media_status: 0,
                        mii_media_active: 0,
                    },
                    head: None,
                    phys: [const { None }; NPHY],
                },
            ),
        }
    }

    /// `mii->mii_ifp = ifp; mii->mii_readreg = ..; mii->mii_writereg = ..; mii->mii_statchg =
    /// ..;`: what the driver stores before `mii_attach`, once (a second time is `panic(9)`).
    pub fn set_parent(&self, ifp: &'static Ifnet, bus: &'static dyn MiiBus) {
        if self.ifp.set(ifp).is_err() || self.bus.set(bus).is_err() {
            kpanic(format_args!("mii: parent set twice"));
        }
    }

    /// `mii->mii_flags |= flags`: what the parent asks of every PHY it attaches
    /// (`MIIF_INHERIT_MASK`'s bits), before `mii_attach`.
    pub fn set_flags(&self, flags: i32) {
        self.st.lock().mii_flags |= flags;
    }

    /// `mii->mii_flags`.
    pub fn flags(&self) -> i32 {
        self.st.lock().mii_flags
    }

    /// `mii->mii_node = node`: the FDT node of the management interface.
    pub fn set_node(&self, node: i32) {
        self.st.lock().mii_node = node;
    }

    /// `mii->mii_node`.
    pub fn node(&self) -> i32 {
        self.st.lock().mii_node
    }

    /// `mii->mii_ifp`, which the driver sets before it attaches the PHYs.
    pub fn ifp(&self) -> &'static Ifnet {
        match self.ifp.get() {
            Some(ifp) => ifp,
            None => kpanic(format_args!("mii: no mii_ifp")),
        }
    }

    /// The driver's `mii_readreg`, `mii_writereg` and `mii_statchg`.
    pub(crate) fn bus(&self) -> &'static dyn MiiBus {
        match self.bus.get() {
            Some(bus) => *bus,
            None => kpanic(format_args!("mii: no mii_readreg")),
        }
    }

    /// `mii->mii_media.ifm_cur->ifm_media`: the selected media word, which the driver's
    /// `ifmedia_set` chose before the PHYs are serviced (the C dereferences the pointer).
    pub fn cur_media(&self) -> u64 {
        match self.mii_media.ifm_cur() {
            Some(ife) => ife.ifm_media,
            None => kpanic(format_args!("mii: no current media")),
        }
    }

    /// `mii->mii_media.ifm_cur->ifm_data`.
    pub fn cur_data(&self) -> u32 {
        match self.mii_media.ifm_cur() {
            Some(ife) => ife.ifm_data,
            None => kpanic(format_args!("mii: no current media")),
        }
    }

    /// `mii->mii_media_status` and `mii->mii_media_active`, as the C's parent reads them.
    pub fn words(&self) -> MiiWords {
        self.st.lock().words
    }

    /// `LIST_FIRST(&mii->mii_phys) != NULL`: a PHY is attached.
    pub fn has_phys(&self) -> bool {
        self.st.lock().head.is_some()
    }

    /// The instance's lock, for mii(4)'s own functions.
    pub(crate) fn lock(&self) -> MutexedGuard<'_, MiiState> {
        self.st.lock()
    }
}

impl Default for MiiData {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct mii_softc` without what is the node's (`mii_dev`), the list's (`mii_list`, here
/// `next`) and the instance's (`mii_pdata`): one PHY's state, in its instance's table.
pub struct MiiPhyEntry {
    /// `mii_dev`: the PHY's node (its flags, its parent's name, its detach).
    pub dev: DevRef,
    /// The node's softc: the timeout and its argument.
    sc: MArc<MiiSoftc>,
    /// `LIST_NEXT(sc, mii_list)`: the address of the PHY linked before this one.
    next: Option<u8>,
    /// On the instance's list (from `mii_attach`'s link to `mii_detach`'s removal).
    linked: bool,
    /// `cd_name` of the parent's driver, which rlphy(4) and rgephy(4) compare
    /// (`sc->mii_dev.dv_parent->dv_cfdata->cf_driver->cd_name`).
    pub parent_name: &'static [u8],
    /// `mii_phy`: our MII address.
    pub mii_phy: i32,
    /// `mii_oui`: `MII_OUI(ma->mii_id1, ma->mii_id2)`.
    pub mii_oui: i32,
    /// `mii_model`: `MII_MODEL(ma->mii_id2)`.
    pub mii_model: i32,
    /// `mii_rev`: `MII_REV(ma->mii_id2)`.
    pub mii_rev: i32,
    /// `mii_offset`: first PHY, second PHY, etc.
    pub mii_offset: i32,
    /// `mii_inst`: instance for ifmedia.
    pub mii_inst: u64,
    /// `mii_funcs`: our PHY functions.
    pub mii_funcs: &'static dyn MiiPhy,
    /// `mii_flags`: misc. flags; see below.
    pub mii_flags: i32,
    /// `mii_capabilities`: capabilities from BMSR.
    pub mii_capabilities: i32,
    /// `mii_extcapabilities`: extended capabilities.
    pub mii_extcapabilities: i32,
    /// `mii_ticks`: MII_TICK counter.
    pub mii_ticks: i32,
    /// `mii_anegticks`: ticks before retrying aneg.
    pub mii_anegticks: i32,
    /// `mii_media_active`: last active media.
    pub mii_media_active: u64,
    /// `mii_media_status`: last active status.
    pub mii_media_status: u64,
}

impl MiiPhyEntry {
    /// The softc of the PHY's node, with its timeout.
    pub fn softc(&self) -> &MArc<MiiSoftc> {
        &self.sc
    }
}

/// The softc of a PHY's node (every driver at `mii` has it): which instance and which
/// address it is, and `mii_phy_timo`. The PHY's state is its instance's ([`MiiPhyEntry`]).
pub struct MiiSoftc {
    /// The instance and the PHY's address, set by the attach.
    at: OnceStatic<(&'static MiiData, u8)>,
    /// `mii_phy_timo`: timeout handle.
    pub mii_phy_timo: Timeout,
}

impl MiiSoftc {
    /// A PHY node's softc before its attach.
    pub const fn new() -> Self {
        Self {
            at: OnceStatic::new(),
            mii_phy_timo: Timeout::unset(),
        }
    }

    /// The instance and the address the attach recorded; `None` before it.
    pub fn at(&self) -> Option<(&'static MiiData, u8)> {
        self.at.get().copied()
    }

    /// Records the instance and the address, once (`panic(9)` a second time).
    pub(crate) fn set_at(&self, mii: &'static MiiData, phy: u8) {
        if self.at.set((mii, phy)).is_err() {
            kpanic(format_args!("mii: PHY attached twice"));
        }
    }
}

impl Default for MiiSoftc {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct mii_attach_args`: used to attach a PHY to a parent, the [`Mii`] bus's arguments.
pub struct MiiAttachArgs {
    /// `mii_data`: pointer to parent data.
    pub mii_data: &'static MiiData,
    /// `mii_phyno`: MII address.
    pub mii_phyno: i32,
    /// `mii_id1`: PHY ID register 1.
    pub mii_id1: i32,
    /// `mii_id2`: PHY ID register 2.
    pub mii_id2: i32,
    /// `mii_capmask`: capability mask from BMSR.
    pub mii_capmask: i32,
    /// `mii_flags`: flags from parent.
    pub mii_flags: i32,
}

/// config(8)'s interface attribute `mii` (`define mii {[phy = -1]}`, `rlphy* at mii?`): the
/// PHYs `mii_attach` finds, offered as [`MiiAttachArgs`].
pub struct Mii;

impl Bus for Mii {
    type Args = MiiAttachArgs;
    const MISS: &'static str = "mii_attach_args expected";
}

/// `struct mii_phydesc`: used to match a PHY.
pub struct MiiPhydesc {
    /// `mpd_oui`: the PHY's OUI.
    pub mpd_oui: u32,
    /// `mpd_model`: the PHY's model.
    pub mpd_model: u32,
    /// `mpd_name`: the PHY's name.
    pub mpd_name: &'static str,
}

/// `struct mii_media`: an array of these structures map MII media types to BMCR/ANAR
/// settings.
pub struct MiiMedia {
    /// `mm_bmcr`: BMCR settings for this media.
    pub mm_bmcr: i32,
    /// `mm_anar`: ANAR settings for this media.
    pub mm_anar: i32,
    /// `mm_gtcr`: 100base-T2 or 1000base-T CR.
    pub mm_gtcr: i32,
}

/// One PHY being served: the instance's guard and the PHY's address, what the C's PHY
/// functions reach through `sc` and `sc->mii_pdata`.
pub struct MiiCtx<'a> {
    /// The instance's guard.
    st: &'a mut MutexedGuard<'static, MiiState>,
    /// The instance.
    mii: &'static MiiData,
    /// The PHY's address.
    phy: u8,
    /// The PHY left its instance while its service slept (`MIIF_AUTOTSLEEP`).
    gone: bool,
}

impl<'a> MiiCtx<'a> {
    /// The PHY at `phy` of `mii`, under the guard `st` of `mii`'s lock.
    pub(crate) fn new(
        st: &'a mut MutexedGuard<'static, MiiState>,
        mii: &'static MiiData,
        phy: u8,
    ) -> Self {
        Self {
            st,
            mii,
            phy,
            gone: false,
        }
    }

    /// `sc->mii_pdata`.
    pub fn mii(&self) -> &'static MiiData {
        self.mii
    }

    /// The PHY's address.
    pub fn phy(&self) -> u8 {
        self.phy
    }

    /// `sc`: the PHY's state. A PHY is in its instance's table from its attach to its
    /// detach; one gone while its service slept is `panic(9)` (the module's deviations: the
    /// services test [`MiiCtx::present`] after a call that may sleep).
    pub fn sc(&mut self) -> &mut MiiPhyEntry {
        let phy = self.phy;
        match self.st.entry_mut(phy).filter(|_| !self.gone) {
            Some(e) => e,
            None => kpanic(format_args!("mii: no PHY at {phy}")),
        }
    }

    /// Whether the PHY is still the one being served: `false` once it left its instance
    /// while its service slept.
    pub fn present(&self) -> bool {
        !self.gone && self.st.entry(self.phy).is_some()
    }

    /// `mii->mii_media_status`, `mii->mii_media_active`.
    pub fn words(&mut self) -> &mut MiiWords {
        &mut self.st.words
    }

    /// `sc` and `mii`'s words together.
    pub fn parts(&mut self) -> (&mut MiiPhyEntry, &mut MiiWords) {
        let phy = self.phy;
        let gone = self.gone;
        let st: &mut MiiState = &mut **self.st;
        let MiiState { phys, words, .. } = st;
        let e = phys
            .get_mut(usize::from(phy))
            .and_then(Option::as_mut)
            .and_then(|b| b.first_mut())
            .and_then(Option::as_mut)
            .filter(|_| !gone);
        let Some(e) = e else {
            kpanic(format_args!("mii: no PHY at {phy}"));
        };
        (e, words)
    }

    /// `mii->mii_instance`.
    pub fn instance(&self) -> u64 {
        self.st.mii_instance
    }

    /// `PHY_READ(p, r)`.
    pub fn phy_read(&self, r: i32) -> i32 {
        self.mii.bus().readreg(i32::from(self.phy), r)
    }

    /// `PHY_WRITE(p, r, v)`.
    pub fn phy_write(&self, r: i32, v: i32) {
        self.mii.bus().writereg(i32::from(self.phy), r, v);
    }

    /// `PHY_SERVICE(p, d, o)`.
    pub fn phy_service(&mut self, o: i32) -> Result<(), Errno> {
        let f = self.sc().mii_funcs;
        f.service(self, o)
    }

    /// `PHY_STATUS(p)`.
    pub fn phy_status(&mut self) {
        let f = self.sc().mii_funcs;
        f.status(self);
    }

    /// `PHY_RESET(p)`.
    pub fn phy_reset(&mut self) {
        let f = self.sc().mii_funcs;
        f.reset(self);
    }

    /// `tsleep_nsec(&sc->mii_flags, prio, wmesg, nsecs)` through the instance's lock (left
    /// while asleep, entered again after), on the PHY node's softc as the channel; whether
    /// the PHY is still the one that slept (a detach may have run meanwhile, and another
    /// attach filed a PHY at its address).
    pub(crate) fn sleep_nsec(&mut self, prio: i32, wmesg: &'static str, nsecs: u64) -> bool {
        let chan = ptr::from_ref::<MiiSoftc>(self.sc().softc());
        let _ = self.st.sleep_nsec(chan, prio, wmesg, nsecs);
        let here = self
            .st
            .entry(self.phy)
            .is_some_and(|e| ptr::eq(ptr::from_ref::<MiiSoftc>(&e.sc), chan));
        self.gone = !here;
        here
    }

    /// The instance's state, for mii(4)'s own functions.
    pub(crate) fn state(&mut self) -> &mut MiiState {
        &mut **self.st
    }
}

/// `mii_readreg_t`, `mii_writereg_t` and `mii_statchg_t` (`struct mii_data`'s three
/// callbacks): what the network interface driver gives mii(4), implemented by its core. Every
/// method runs under the instance's lock at `IPL_NET`: none may sleep or call into mii(4).
pub trait MiiBus: Sync + 'static {
    /// `(*mii->mii_readreg)(dev, phy, reg)`: register `reg` of the PHY at `phy`.
    fn readreg(&self, phy: i32, reg: i32) -> i32;
    /// `(*mii->mii_writereg)(dev, phy, reg, val)`.
    fn writereg(&self, phy: i32, reg: i32, val: i32);
    /// `(*mii->mii_statchg)(dev)`: the media status changed; `words` are the instance's
    /// `mii_media_status` and `mii_media_active` the C's callback reads back.
    fn statchg(&self, words: MiiWords);
}

/// `struct mii_phy_funcs`: a PHY driver's functions.
pub trait MiiPhy: Sync + 'static {
    /// `pf_service`: `MII_TICK`, `MII_MEDIACHG`, `MII_POLLSTAT` or `MII_DOWN`.
    fn service(&self, ctx: &mut MiiCtx<'_>, cmd: i32) -> Result<(), Errno>;
    /// `pf_status`: the media status into the instance's words.
    fn status(&self, ctx: &mut MiiCtx<'_>);
    /// `pf_reset`.
    fn reset(&self, ctx: &mut MiiCtx<'_>);
}

/// `mii_phy_probe(x, y, z)`: `mii_attach` at any PHY address and offset, without flags.
pub fn mii_phy_probe(x: &DevRef, y: &'static MiiData, z: i32) {
    mii_attach(x, y, z, MII_PHY_ANY, MII_OFFSET_ANY, 0);
}

/// `MII_OUI(id1, id2)`.
pub const fn mii_oui(id1: i32, id2: i32) -> i32 {
    (id1 << 6) | (id2 >> 10)
}

/// `MII_MODEL(id2)`.
pub const fn mii_model(id2: i32) -> i32 {
    (id2 & IDR2_MODEL) >> 4
}

/// `MII_REV(id2)`.
pub const fn mii_rev(id2: i32) -> i32 {
    id2 & IDR2_REV
}

/// The entry a PHY's attach makes, its fields the C's zeroed softc with the attach's common
/// stores (`mii_phy`, `mii_flags`, `mii_funcs`), linked to nothing yet.
pub(crate) fn mii_entry(
    dev: &DevRef,
    sc: MArc<MiiSoftc>,
    ma: &MiiAttachArgs,
    funcs: &'static dyn MiiPhy,
) -> MiiPhyEntry {
    MiiPhyEntry {
        dev: dev.clone(),
        sc,
        next: None,
        linked: false,
        parent_name: dev.parent().map_or(&b""[..], |p| p.driver().name()),
        mii_phy: ma.mii_phyno,
        mii_oui: 0,
        mii_model: 0,
        mii_rev: 0,
        mii_offset: 0,
        mii_inst: 0,
        mii_funcs: funcs,
        mii_flags: ma.mii_flags,
        mii_capabilities: 0,
        mii_extcapabilities: 0,
        mii_ticks: 0,
        mii_anegticks: 0,
        mii_media_active: 0,
        mii_media_status: 0,
    }
}

/// `mii_attach`'s and the PHY attach's work on the table: `entry` filed at its address with
/// `mii_inst` the instance count (the C's `sc->mii_inst = mii->mii_instance`), not linked.
pub(crate) fn mii_entry_file(st: &mut MiiState, phy: u8, mut block: PhyBlock) {
    let inst = st.mii_instance;
    if let Some(Some(e)) = block.first_mut() {
        e.mii_inst = inst;
    }
    match st.phys.get_mut(usize::from(phy)) {
        Some(slot @ None) => *slot = Some(block),
        _ => kpanic(format_args!("mii: PHY {phy} attached twice")),
    }
}

/// `mii_attach`'s link of a PHY its child attach filed: at the head, its offset, the
/// instance count up; `false` when no PHY of `child` is at `phy` (a driver at `mii` that is
/// not a PHY).
pub(crate) fn mii_entry_link(st: &mut MiiState, phy: u8, child: &DevRef, offset: i32) -> bool {
    match st.entry_mut(phy) {
        Some(e) if MArc::ptr_eq(&e.dev, child) => e.mii_offset = offset,
        _ => return false,
    }
    st.link_head(phy);
    st.mii_instance += 1;
    true
}

/// The PHYs on `st`'s list from the head: the C's `LIST_FOREACH`, `f` given each in turn
/// with the guard; the first error stops the walk and is returned.
pub(crate) fn mii_walk(
    g: &mut MutexedGuard<'static, MiiState>,
    mii: &'static MiiData,
    mut f: impl FnMut(&mut MiiCtx<'_>) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let mut cur = g.head;
    while let Some(phy) = cur {
        let mut ctx = MiiCtx::new(&mut *g, mii, phy);
        f(&mut ctx)?;
        // A PHY that left while its service slept ends the walk (the C reads the freed
        // softc's link; docs/OPENBSD_BUGS.md row 1209).
        cur = if ctx.gone { None } else { g.next_of(phy) };
    }
    Ok(())
}

/// `mii_detach`'s walk: every linked PHY `keep` refuses is taken off the list (the C's
/// `LIST_REMOVE`), its node handed to `out` in the list's order; O(1) a step (the
/// predecessor is the walk's).
pub(crate) fn mii_unlink_matching(
    st: &mut MiiState,
    mut keep: impl FnMut(&MiiPhyEntry) -> bool,
    mut out: impl FnMut(DevRef),
) {
    let mut prev: Option<u8> = None;
    let mut cur = st.head;
    while let Some(phy) = cur {
        let Some(e) = st.entry_mut(phy) else {
            kpanic(format_args!("mii: PHY {phy} linked but not attached"));
        };
        let next = e.next;
        if keep(e) {
            prev = Some(phy);
        } else {
            e.linked = false;
            e.next = None;
            out(e.dev.clone());
            match prev {
                None => st.head = next,
                Some(p) => {
                    if let Some(pe) = st.entry_mut(p) {
                        pe.next = next;
                    }
                }
            }
        }
        cur = next;
    }
}

/// A PHY's detach on the table: its entry taken out (off the list first when `mii_detach`
/// did not take it off), `None` when the PHY at `phy` is not `dev`'s.
pub(crate) fn mii_entry_take(st: &mut MiiState, phy: u8, dev: &DevRef) -> Option<PhyBlock> {
    match st.entry(phy) {
        Some(e) if MArc::ptr_eq(&e.dev, dev) => {}
        _ => return None,
    }
    st.unlink(phy);
    st.phys.get_mut(usize::from(phy)).and_then(Option::take)
}

/// Whether a PHY is attached at `phy` (linked, or detaching).
pub(crate) fn mii_phy_present(st: &MiiState, phy: u8) -> bool {
    st.entry(phy).is_some()
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/mii/miivar.h");
        crate::reftest::assert_defines!(defs; MII_TICK, MII_MEDIACHG, MII_POLLSTAT, MII_DOWN,
            MII_ANEGTICKS, MII_ANEGTICKS_GIGE, MIIF_INITDONE, MIIF_NOISOLATE, MIIF_NOLOOP,
            MIIF_DOINGAUTO, MIIF_AUTOTSLEEP, MIIF_HAVEFIBER, MIIF_HAVE_GTCR, MIIF_IS_1000X,
            MIIF_DOPAUSE, MIIF_IS_HPNA, MIIF_FORCEANEG, MIIF_SETDELAY, MIIF_RXID, MIIF_TXID,
            MIIF_SGMII, MIIF_INHERIT_MASK, MII_OFFSET_ANY, MII_PHY_ANY, MII_MEDIA_NONE,
            MII_MEDIA_10_T, MII_MEDIA_10_T_FDX, MII_MEDIA_100_T4, MII_MEDIA_100_TX,
            MII_MEDIA_100_TX_FDX, MII_MEDIA_1000_X, MII_MEDIA_1000_X_FDX, MII_MEDIA_1000_T,
            MII_MEDIA_1000_T_FDX, MII_NMEDIA);
    }

    #[test]
    fn id_registers_split() {
        // QEMU's 8139C+ reads 0 from both ID registers; a Realtek RTL8201L reads 0x0000/0x8201.
        assert_eq!((mii_oui(0, 0), mii_model(0), mii_rev(0)), (0, 0, 0));
        assert_eq!(mii_oui(0x0000, 0x8201), 0x20);
        assert_eq!(mii_model(0x8201), 0x20);
        assert_eq!(mii_rev(0x8201), 1);
    }

    /// A `struct mii_data` fresh from its softc: no flags, no PHY, both words zero, the node
    /// and the flags kept as set.
    #[test]
    fn a_fresh_instance_has_no_phys_and_keeps_its_flags() {
        let mii = MiiData::new();
        assert!(!mii.has_phys());
        assert_eq!(mii.words(), MiiWords::default());
        assert_eq!(mii.flags(), 0);
        mii.set_flags(MIIF_NOISOLATE);
        mii.set_flags(MIIF_DOPAUSE);
        assert_eq!(mii.flags(), MIIF_NOISOLATE | MIIF_DOPAUSE);
        mii.set_node(7);
        assert_eq!(mii.node(), 7);
        assert!(MiiSoftc::new().at().is_none());
    }
}
/* </TESTS> */
