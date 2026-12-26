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
//! `dev/mii/mii_physubr.c`: subroutines common to all PHYs (media setting,
//! autonegotiation, the tick, reset, status reporting and the generic media list).
//!
//! Upstream: sys/dev/mii/mii_physubr.c @ 3ce1f3f79392
//! LZ: sys/dev/mii/mii_physubr.rs@e8249449d905
//!
//! ## Deviations
//! - Functions returning 0 or an errno return `Result<(), Errno>` (`mii_phy_auto`,
//!   `mii_phy_tick`, `mii_phy_detach`); `mii_phy_auto`'s `waitfor` and
//!   `mii_phy_statusmsg`'s result are `bool`s.
//! - `mii_phy_setmedia`'s `DIAGNOSTIC` check of the table index is made in every kernel (the
//!   C without `DIAGNOSTIC` reads past the table): `panic(9)`, as LZ's; its "MASTER on wrong
//!   media" panic is the C's.
//! - `mii_phy_match` takes a slice (no `{ 0, 0, NULL }` terminator) and returns
//!   `Option<&MiiPhydesc>`.
//! - `mii_phy_auto` under `MIIF_AUTOTSLEEP` runs the timeout's work after its sleep only when
//!   the PHY is still attached (docs/OPENBSD_BUGS.md row 354).
//!
//! ## Redesign
//! - Every function takes the PHY being served ([`MiiCtx`]: the instance's guard and the
//!   PHY's address) where LZ's took `&'static MiiSoftc` of `Cell`s: `sc->` is `ctx.sc()`,
//!   `mii->mii_media_*` `ctx.words()`, `PHY_READ`/`PHY_WRITE` `ctx.phy_read`/`ctx.phy_write`.
//!   No function takes a lock or raises the spl: the walk's guard is the C's `splnet`, so
//!   `mii_phy_update`'s `splnet` pair around `if_link_state_change` and
//!   `mii_phy_auto_timeout`'s are the guard already held (one lock pair a timeout, where the
//!   C raises the spl once).
//! - `mii_phy_auto_timeout` is the timeout's counted callback (`Timeout::set_shared`, the
//!   node's softc as its argument): it finds the instance and the address in the softc, takes
//!   the lock and goes on only while that address still holds this PHY (a detach between the
//!   firing and the lock ends it, where the C's `timeout_del` is enough under the kernel
//!   lock). The softc's handle the timeout holds is a cycle (`MiiSoftc` holds the timeout)
//!   `mii_phy_detach` breaks (`Timeout::clear`), as the C's frees the softc after
//!   `timeout_del`.
//! - [`mii_phy_attach`] is the stores every PHY attach makes (`sc->mii_inst`, `mii_phy`,
//!   `mii_funcs`, `mii_pdata`, `mii_flags`) with the filing of the PHY's state at its
//!   address, then the driver's own attach work under the lock.
//! - `mii_phy_detach` also takes the PHY's state out of its instance (the C's softc is freed
//!   by `config_detach` with the node).

use core::ptr;

use hal::ds::pin::project;
use hal::mem::malloc::{M_NOWAIT, MArc, MArray};
use hal::mem::pool::AnyArc;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PZERO;
use sysdefs::net::if_::{
    IFF_UP, LINK_STATE_DOWN, LINK_STATE_FULL_DUPLEX, LINK_STATE_HALF_DUPLEX, LINK_STATE_UNKNOWN,
};
use sysdefs::net::if_media::{
    IFM_10_T, IFM_100_T4, IFM_100_TX, IFM_1000_SX, IFM_1000_T, IFM_ACTIVE, IFM_AUTO, IFM_AVALID,
    IFM_ETH_MASTER, IFM_ETH_RXPAUSE, IFM_ETH_TXPAUSE, IFM_ETHER, IFM_FDX, IFM_FLOW, IFM_LOOP,
    IFM_NMASK, IFM_NONE, IFM_TMASK, ifm_makeword, ifm_subtype,
};

use crate::assert::kpanic;
use crate::dev::device::{DVF_ACTIVE, DevRef, M_DEVBUF};
use crate::dev::mii::mii::{
    ANAR_10, ANAR_10_FD, ANAR_CSMA, ANAR_FC, ANAR_PAUSE_ASYM, ANAR_PAUSE_SYM, ANAR_PAUSE_TOWARDS,
    ANAR_T4, ANAR_TX, ANAR_TX_FD, ANAR_X_FD, ANAR_X_HD, ANAR_X_PAUSE_TOWARDS, ANLPAR_PAUSE_ASYM,
    ANLPAR_PAUSE_NONE, ANLPAR_PAUSE_SYM, ANLPAR_PAUSE_TOWARDS, BMCR_AUTOEN, BMCR_FDX, BMCR_ISO,
    BMCR_LOOP, BMCR_RESET, BMCR_S10, BMCR_S100, BMCR_S1000, BMCR_STARTNEG, BMSR_10TFDX,
    BMSR_10THDX, BMSR_100T4, BMSR_100TXFDX, BMSR_100TXHDX, BMSR_ACOMP, BMSR_ANEG, BMSR_LINK,
    EXTSR_1000TFDX, EXTSR_1000THDX, EXTSR_1000XFDX, EXTSR_1000XHDX, EXTSR_MEDIAMASK,
    GTCR_ADV_1000TFDX, GTCR_ADV_1000THDX, GTCR_ADV_MS, GTCR_MAN_MS, MII_100T2CR, MII_ANAR,
    MII_ANLPAR, MII_BMCR, MII_BMSR, bmsr_media_to_anar,
};
use crate::dev::mii::miivar::{
    MII_ANEGTICKS, MII_ANEGTICKS_GIGE, MII_MEDIA_10_T, MII_MEDIA_10_T_FDX, MII_MEDIA_100_T4,
    MII_MEDIA_100_TX, MII_MEDIA_100_TX_FDX, MII_MEDIA_1000_T, MII_MEDIA_1000_T_FDX,
    MII_MEDIA_1000_X, MII_MEDIA_1000_X_FDX, MII_MEDIA_NONE, MII_MEDIACHG, MII_NMEDIA, MII_POLLSTAT,
    MIIF_AUTOTSLEEP, MIIF_DOINGAUTO, MIIF_DOPAUSE, MIIF_FORCEANEG, MIIF_HAVE_GTCR, MIIF_IS_1000X,
    MIIF_NOISOLATE, MiiAttachArgs, MiiCtx, MiiMedia, MiiPhy, MiiPhydesc, MiiSoftc, mii_entry,
    mii_entry_file, mii_entry_take, mii_model, mii_oui,
};
use crate::net::if_::if_link_state_change;
use crate::net::if_media::{ifmedia_add, ifmedia_baudrate, ifmedia_delete_instance};
use crate::time::clock::delay;
use crate::time::timeout::KCLOCK_NONE;

/// `MSEC_TO_NSEC(500)`: how long `mii_phy_auto` sleeps under `MIIF_AUTOTSLEEP`.
const MIIAUT_NSEC: u64 = 500 * 1_000_000;

/// `mii_media_table[]`: media to register setting conversion table. Order matters.
/// XXX 802.3 doesn't specify ANAR or ANLPAR bits for 1000base.
pub static MII_MEDIA_TABLE: [MiiMedia; MII_NMEDIA as usize] = [
    // None
    MiiMedia {
        mm_bmcr: BMCR_ISO,
        mm_anar: ANAR_CSMA,
        mm_gtcr: 0,
    },
    // 10baseT
    MiiMedia {
        mm_bmcr: BMCR_S10,
        mm_anar: ANAR_CSMA | ANAR_10,
        mm_gtcr: 0,
    },
    // 10baseT-FDX
    MiiMedia {
        mm_bmcr: BMCR_S10 | BMCR_FDX,
        mm_anar: ANAR_CSMA | ANAR_10_FD,
        mm_gtcr: 0,
    },
    // 100baseT4
    MiiMedia {
        mm_bmcr: BMCR_S100,
        mm_anar: ANAR_CSMA | ANAR_T4,
        mm_gtcr: 0,
    },
    // 100baseTX
    MiiMedia {
        mm_bmcr: BMCR_S100,
        mm_anar: ANAR_CSMA | ANAR_TX,
        mm_gtcr: 0,
    },
    // 100baseTX-FDX
    MiiMedia {
        mm_bmcr: BMCR_S100 | BMCR_FDX,
        mm_anar: ANAR_CSMA | ANAR_TX_FD,
        mm_gtcr: 0,
    },
    // 1000baseX
    MiiMedia {
        mm_bmcr: BMCR_S1000,
        mm_anar: ANAR_CSMA,
        mm_gtcr: 0,
    },
    // 1000baseX-FDX
    MiiMedia {
        mm_bmcr: BMCR_S1000 | BMCR_FDX,
        mm_anar: ANAR_CSMA,
        mm_gtcr: 0,
    },
    // 1000baseT
    MiiMedia {
        mm_bmcr: BMCR_S1000,
        mm_anar: ANAR_CSMA,
        mm_gtcr: GTCR_ADV_1000THDX,
    },
    // 1000baseT-FDX
    MiiMedia {
        mm_bmcr: BMCR_S1000 | BMCR_FDX,
        mm_anar: ANAR_CSMA,
        mm_gtcr: GTCR_ADV_1000TFDX,
    },
];

/// `mii_phy_setmedia`: programs the PHY for the selected media (autonegotiation, or the
/// table entry whose index the media entry holds).
pub fn mii_phy_setmedia(ctx: &mut MiiCtx<'_>) {
    let mii = ctx.mii();
    let ife_media = mii.cur_media();
    let ife_data = mii.cur_data();

    if ifm_subtype(ife_media) == IFM_AUTO {
        if (ctx.phy_read(MII_BMCR) & BMCR_AUTOEN) == 0 || (ctx.sc().mii_flags & MIIF_FORCEANEG) != 0
        {
            let _ = mii_phy_auto(ctx, true);
        }
        return;
    }

    // Table index is stored in the media entry.
    let Some(mm) = MII_MEDIA_TABLE.get(ife_data as usize) else {
        kpanic(format_args!("mii_phy_setmedia"));
    };

    let anar = mm.mm_anar;
    let bmcr = mm.mm_bmcr;
    let mut gtcr = mm.mm_gtcr;

    if mii.mii_media.ifm_media.get() & IFM_ETH_MASTER != 0 {
        match ifm_subtype(ife_media) {
            IFM_1000_T => gtcr |= GTCR_MAN_MS | GTCR_ADV_MS,
            _ => kpanic(format_args!("mii_phy_setmedia: MASTER on wrong media")),
        }
    }

    let bmcr = if ife_media & IFM_LOOP != 0 {
        bmcr | BMCR_LOOP
    } else {
        bmcr
    };

    ctx.phy_write(MII_ANAR, anar);
    ctx.phy_write(MII_BMCR, bmcr);
    if ctx.sc().mii_flags & MIIF_HAVE_GTCR != 0 {
        ctx.phy_write(MII_100T2CR, gtcr);
    }
}

/// `mii_phy_auto`: starts autonegotiation; with `waitfor`, waits up to 500ms for it (`EIO`
/// when it did not complete), otherwise lets it finish asynchronously (`EJUSTRETURN`).
pub fn mii_phy_auto(ctx: &mut MiiCtx<'_>, waitfor: bool) -> Result<(), Errno> {
    let sc = ctx.sc();
    let (flags, caps, ext) = (sc.mii_flags, sc.mii_capabilities, sc.mii_extcapabilities);

    if flags & MIIF_DOINGAUTO == 0 {
        // Check for 1000BASE-X. Autonegotiation is a bit different on such devices.
        if flags & MIIF_IS_1000X != 0 {
            let mut anar = 0;

            if ext & EXTSR_1000XFDX != 0 {
                anar |= ANAR_X_FD;
            }
            if ext & EXTSR_1000XHDX != 0 {
                anar |= ANAR_X_HD;
            }

            if flags & MIIF_DOPAUSE != 0 && ext & EXTSR_1000XFDX != 0 {
                anar |= ANAR_X_PAUSE_TOWARDS;
            }

            ctx.phy_write(MII_ANAR, anar);
        } else {
            let mut anar = bmsr_media_to_anar(caps) | ANAR_CSMA;
            // Most 100baseTX PHY's only support symmetric PAUSE, so we don't advertise
            // asymmetric PAUSE unless we also have 1000baseT capability.
            if flags & MIIF_DOPAUSE != 0 {
                if caps & BMSR_100TXFDX != 0 {
                    anar |= ANAR_FC;
                }
                if ext & EXTSR_1000TFDX != 0 {
                    anar |= ANAR_PAUSE_TOWARDS;
                }
            }
            // The C's `uint16_t anar`.
            ctx.phy_write(MII_ANAR, anar & 0xffff);
            if flags & MIIF_HAVE_GTCR != 0 {
                let mut gtcr = 0;

                if ext & EXTSR_1000TFDX != 0 {
                    gtcr |= GTCR_ADV_1000TFDX;
                }
                if ext & EXTSR_1000THDX != 0 {
                    gtcr |= GTCR_ADV_1000THDX;
                }

                ctx.phy_write(MII_100T2CR, gtcr);
            }
        }
        ctx.phy_write(MII_BMCR, BMCR_AUTOEN | BMCR_STARTNEG);
    }

    if waitfor {
        // Wait 500ms for it to complete.
        for _ in 0..500 {
            if ctx.phy_read(MII_BMSR) & BMSR_ACOMP != 0 {
                return Ok(());
            }
            delay(1000);
        }

        // Don't need to worry about clearing MIIF_DOINGAUTO. If that's set, a timeout is
        // pending, and it will clear the flag.
        return Err(Errno::EIO);
    }

    // Just let it finish asynchronously. This is for the benefit of the tick handler driving
    // autonegotiation. Don't want 500ms delays all the time while the system is running!
    let sc = ctx.sc();
    if sc.mii_flags & MIIF_AUTOTSLEEP != 0 {
        sc.mii_flags |= MIIF_DOINGAUTO;
        if ctx.sleep_nsec(PZERO, "miiaut", MIIAUT_NSEC) {
            mii_phy_auto_timeout_locked(ctx);
        }
    } else if sc.mii_flags & MIIF_DOINGAUTO == 0 {
        sc.mii_flags |= MIIF_DOINGAUTO;
        let node = sc.softc().clone();
        node.mii_phy_timo.set_shared(
            mii_phy_auto_timeout,
            MArc::erase(node.clone()),
            KCLOCK_NONE,
            0,
        );
        let _ = project(node.as_pin(), |s| &s.mii_phy_timo).add_msec(500);
    }
    Err(Errno::EJUSTRETURN)
}

/// `mii_phy_auto_timeout`: autonegotiation had its time; update the media status. The
/// timeout's argument is the PHY node's softc.
pub fn mii_phy_auto_timeout(arg: &AnyArc) {
    let Some(node) = arg.downcast_ref::<MiiSoftc>() else {
        return;
    };
    let Some((mii, phy)) = node.at() else {
        return;
    };

    let mut g = mii.lock();
    let mut ctx = MiiCtx::new(&mut g, mii, phy);
    // A detach between the firing and the lock took the PHY out.
    if !ctx.present()
        || !ptr::eq(
            ptr::from_ref::<MiiSoftc>(ctx.sc().softc()),
            ptr::from_ref(node),
        )
    {
        return;
    }
    mii_phy_auto_timeout_locked(&mut ctx);
}

/// `mii_phy_auto_timeout`'s work, under the instance's lock.
fn mii_phy_auto_timeout_locked(ctx: &mut MiiCtx<'_>) {
    let sc = ctx.sc();
    if sc.dev.flags() & DVF_ACTIVE == 0 {
        return;
    }

    sc.mii_flags &= !MIIF_DOINGAUTO;
    let _bmsr = ctx.phy_read(MII_BMSR);

    // Update the media status.
    let _ = ctx.phy_service(MII_POLLSTAT);
}

/// `mii_phy_tick`: the once-per-second work of an autonegotiating PHY; `EJUSTRETURN` when
/// the caller should not update the status.
pub fn mii_phy_tick(ctx: &mut MiiCtx<'_>) -> Result<(), Errno> {
    let mii = ctx.mii();
    let ife_media = mii.cur_media();

    // Just bail now if the interface is down.
    if mii.ifp().if_flags.get() & IFF_UP == 0 {
        return Err(Errno::EJUSTRETURN);
    }

    // If we're not doing autonegotiation, we don't need to do any extra work here. However,
    // we need to check the link status so we can generate an announcement if the status
    // changes.
    if ifm_subtype(ife_media) != IFM_AUTO {
        return Ok(());
    }

    // Read the status register twice; BMSR_LINK is latch-low.
    let reg = ctx.phy_read(MII_BMSR) | ctx.phy_read(MII_BMSR);
    if reg & BMSR_LINK != 0 {
        // See above.
        return Ok(());
    }

    // Only retry autonegotiation every mii_anegticks seconds.
    let sc = ctx.sc();
    if sc.mii_anegticks == 0 {
        sc.mii_anegticks = MII_ANEGTICKS;
    }

    sc.mii_ticks += 1;
    if sc.mii_ticks <= sc.mii_anegticks {
        return Err(Errno::EJUSTRETURN);
    }

    sc.mii_ticks = 0;
    ctx.phy_reset();

    if mii_phy_auto(ctx, false) == Err(Errno::EJUSTRETURN) {
        return Err(Errno::EJUSTRETURN);
    }

    // Might need to generate a status message if autonegotiation failed.
    Ok(())
}

/// `mii_phy_reset`: resets the PHY and waits for it, isolating it unless it is instance 0
/// or may not be isolated.
pub fn mii_phy_reset(ctx: &mut MiiCtx<'_>) {
    let noisolate = ctx.sc().mii_flags & MIIF_NOISOLATE != 0;
    let mut reg = if noisolate {
        BMCR_RESET
    } else {
        BMCR_RESET | BMCR_ISO
    };
    ctx.phy_write(MII_BMCR, reg);

    // It is best to allow a little time for the reset to settle in before we start polling
    // the BMCR again. Notably, the DP83840A manual states that there should be a 500us delay
    // between asserting software reset and attempting MII serial operations. Also, a DP83815
    // can get into a bad state on cable removal and reinsertion if we do not delay here.
    delay(500);

    // Wait another 100ms for it to complete.
    for _ in 0..100 {
        reg = ctx.phy_read(MII_BMCR);
        if reg & BMCR_RESET == 0 {
            break;
        }
        delay(1000);
    }

    if ctx.sc().mii_inst != 0 && !noisolate {
        ctx.phy_write(MII_BMCR, reg | BMCR_ISO);
    }
}

/// `mii_phy_down`: the interface went down; stop a pending autonegotiation timeout.
pub fn mii_phy_down(ctx: &mut MiiCtx<'_>) {
    let sc = ctx.sc();
    if sc.mii_flags & MIIF_DOINGAUTO != 0 {
        sc.mii_flags &= !MIIF_DOINGAUTO;
        sc.softc().mii_phy_timo.del();
    }
}

/// `mii_phy_status`: `PHY_STATUS(sc)`.
pub fn mii_phy_status(ctx: &mut MiiCtx<'_>) {
    ctx.phy_status();
}

/// `mii_phy_update`: tells the driver and the stack when the media or its status changed.
pub fn mii_phy_update(ctx: &mut MiiCtx<'_>, cmd: i32) {
    let mii = ctx.mii();
    let ifp = mii.ifp();

    let (sc, words) = ctx.parts();
    if sc.mii_media_active != words.mii_media_active
        || sc.mii_media_status != words.mii_media_status
        || cmd == MII_MEDIACHG
    {
        let words = *words;
        let announce = mii_phy_statusmsg(ctx);
        mii.bus().statchg(words);
        let sc = ctx.sc();
        sc.mii_media_active = words.mii_media_active;
        sc.mii_media_status = words.mii_media_status;

        if announce {
            if_link_state_change(ifp);
        }
    }
}

/// `mii_phy_statusmsg`: updates the interface's link state and baudrate from the media;
/// whether either changed.
pub fn mii_phy_statusmsg(ctx: &mut MiiCtx<'_>) -> bool {
    let ifp = ctx.mii().ifp();
    let words = *ctx.words();
    let mut announce = false;
    let status = words.mii_media_status;

    let link_state = if status & IFM_AVALID != 0 {
        if status & IFM_ACTIVE != 0 {
            if words.mii_media_active & IFM_FDX != 0 {
                LINK_STATE_FULL_DUPLEX
            } else {
                LINK_STATE_HALF_DUPLEX
            }
        } else {
            LINK_STATE_DOWN
        }
    } else {
        LINK_STATE_UNKNOWN
    };

    let baudrate = ifmedia_baudrate(words.mii_media_active);

    if link_state != ifp.if_link_state.get() {
        ifp.if_link_state.set(link_state);
        // XXX Right here we'd like to notify protocols
        // XXX that the link status has changed, so that
        // XXX e.g. Duplicate Address Detection can restart.
        announce = true;
    }

    if baudrate != ifp.if_baudrate.get() {
        ifp.if_baudrate.set(baudrate);
        announce = true;
    }

    announce
}

/// `mii_phy_add_media`: initialize generic PHY media based on BMSR, called when a PHY is
/// attached.
pub fn mii_phy_add_media(ctx: &mut MiiCtx<'_>) {
    let mii = ctx.mii();
    let sc = ctx.sc();
    let inst = sc.mii_inst;
    let caps = sc.mii_capabilities;
    let ext = sc.mii_extcapabilities;
    let add = |m: u64, c: u32| ifmedia_add(&mii.mii_media, m, c as i32, 0);

    if sc.mii_flags & MIIF_NOISOLATE == 0 {
        add(ifm_makeword(IFM_ETHER, IFM_NONE, 0, inst), MII_MEDIA_NONE);
    }

    if caps & BMSR_10THDX != 0 {
        add(ifm_makeword(IFM_ETHER, IFM_10_T, 0, inst), MII_MEDIA_10_T);
    }
    if caps & BMSR_10TFDX != 0 {
        add(
            ifm_makeword(IFM_ETHER, IFM_10_T, IFM_FDX, inst),
            MII_MEDIA_10_T_FDX,
        );
    }
    if caps & BMSR_100TXHDX != 0 {
        add(
            ifm_makeword(IFM_ETHER, IFM_100_TX, 0, inst),
            MII_MEDIA_100_TX,
        );
    }
    if caps & BMSR_100TXFDX != 0 {
        add(
            ifm_makeword(IFM_ETHER, IFM_100_TX, IFM_FDX, inst),
            MII_MEDIA_100_TX_FDX,
        );
    }
    if caps & BMSR_100T4 != 0 {
        add(
            ifm_makeword(IFM_ETHER, IFM_100_T4, 0, inst),
            MII_MEDIA_100_T4,
        );
    }
    if ext & EXTSR_MEDIAMASK != 0 {
        // XXX Right now only handle 1000SX and 1000TX. Need
        // XXX to handle 1000LX and 1000CX some how.
        if ext & EXTSR_1000XHDX != 0 {
            sc.mii_anegticks = MII_ANEGTICKS_GIGE;
            sc.mii_flags |= MIIF_IS_1000X;
            add(
                ifm_makeword(IFM_ETHER, IFM_1000_SX, 0, inst),
                MII_MEDIA_1000_X,
            );
        }
        if ext & EXTSR_1000XFDX != 0 {
            sc.mii_anegticks = MII_ANEGTICKS_GIGE;
            sc.mii_flags |= MIIF_IS_1000X;
            add(
                ifm_makeword(IFM_ETHER, IFM_1000_SX, IFM_FDX, inst),
                MII_MEDIA_1000_X_FDX,
            );
        }

        // 1000baseT media needs to be able to manipulate master/slave mode. We set
        // IFM_ETH_MASTER in the "don't care mask" and filter it out when the media is set.
        //
        // All 1000baseT PHYs have a 1000baseT control register.
        if ext & EXTSR_1000THDX != 0 {
            sc.mii_anegticks = MII_ANEGTICKS_GIGE;
            sc.mii_flags |= MIIF_HAVE_GTCR;
            let m = &mii.mii_media.ifm_mask;
            m.set(m.get() | IFM_ETH_MASTER);
            add(
                ifm_makeword(IFM_ETHER, IFM_1000_T, 0, inst),
                MII_MEDIA_1000_T,
            );
        }
        if ext & EXTSR_1000TFDX != 0 {
            sc.mii_anegticks = MII_ANEGTICKS_GIGE;
            sc.mii_flags |= MIIF_HAVE_GTCR;
            let m = &mii.mii_media.ifm_mask;
            m.set(m.get() | IFM_ETH_MASTER);
            add(
                ifm_makeword(IFM_ETHER, IFM_1000_T, IFM_FDX, inst),
                MII_MEDIA_1000_T_FDX,
            );
        }
    }

    if caps & BMSR_ANEG != 0 {
        // intentionally invalid index
        add(ifm_makeword(IFM_ETHER, IFM_AUTO, 0, inst), MII_NMEDIA);
    }
}

/// `mii_phy_delete_media`: removes this PHY instance's media from its parent's list.
pub fn mii_phy_delete_media(ctx: &mut MiiCtx<'_>) {
    let mii = ctx.mii();
    let inst = ctx.sc().mii_inst;

    ifmedia_delete_instance(&mii.mii_media, inst);
}

/// The common part of every PHY attach (the C repeats it in each driver): the node's softc
/// handed its instance and address, the PHY's state (`sc->mii_inst = mii->mii_instance`,
/// `mii_phy`, `mii_funcs`, `mii_pdata`, `mii_flags`) filed at its address, then `body`, the
/// driver's own work (reset, capabilities, media), under the instance's lock.
pub fn mii_phy_attach(
    dev: &DevRef,
    ma: &MiiAttachArgs,
    funcs: &'static dyn MiiPhy,
    body: impl FnOnce(&mut MiiCtx<'_>),
) {
    let mii = ma.mii_data;
    let Some(node) = dev.softc().clone().downcast_arc::<MiiSoftc>() else {
        kpanic(format_args!("{}: softc is not a mii_softc", dev.xname()));
    };
    let Some(phy) = u8::try_from(ma.mii_phyno).ok() else {
        kpanic(format_args!("{}: phy {}", dev.xname(), ma.mii_phyno));
    };
    let mut entry = Some(mii_entry(dev, node.clone(), ma, funcs));
    let Some(block) = MArray::new(M_DEVBUF, M_NOWAIT, 1, |_| entry.take()) else {
        kpanic(format_args!(
            "config_make_softc: allocation for device softc failed"
        ));
    };
    node.set_at(mii, phy);

    let mut g = mii.lock();
    mii_entry_file(&mut g, phy, block);
    body(&mut MiiCtx::new(&mut g, mii, phy));
}

/// `mii_phy_detach`: the `ca_detach` of the PHY drivers.
pub fn mii_phy_detach(dev: &DevRef, node: &MiiSoftc, _flags: i32) -> Result<(), Errno> {
    let entry = node.at().and_then(|(mii, phy)| {
        let mut g = mii.lock();
        let mut ctx = MiiCtx::new(&mut g, mii, phy);
        if !ctx.present() || !MArc::ptr_eq(&ctx.sc().dev, dev) {
            return None;
        }

        if ctx.sc().mii_flags & MIIF_DOINGAUTO != 0 {
            node.mii_phy_timo.del();
        }

        mii_phy_delete_media(&mut ctx);

        mii_entry_take(ctx.state(), phy, dev)
    });
    // The timeout's handle on the softc, after the lock (it may be the last).
    node.mii_phy_timo.clear();
    drop(entry);

    Ok(())
}

/// `mii_phy_match`: the entry of `mpd` that names this PHY's OUI and model.
pub fn mii_phy_match<'a>(ma: &MiiAttachArgs, mpd: &'a [MiiPhydesc]) -> Option<&'a MiiPhydesc> {
    mpd.iter().find(|d| {
        mii_oui(ma.mii_id1, ma.mii_id2) as u32 == d.mpd_oui
            && mii_model(ma.mii_id2) as u32 == d.mpd_model
    })
}

/// `mii_phy_flowstatus`: return the flow control status flag from MII_ANAR & MII_ANLPAR.
pub fn mii_phy_flowstatus(ctx: &mut MiiCtx<'_>) -> u64 {
    let flags = ctx.sc().mii_flags;
    if flags & MIIF_DOPAUSE == 0 {
        return 0;
    }

    let mut anar = ctx.phy_read(MII_ANAR);
    let mut anlpar = ctx.phy_read(MII_ANLPAR);

    // For 1000baseX, the bits are in a different location.
    if flags & MIIF_IS_1000X != 0 {
        anar <<= 3;
        anlpar <<= 3;
    }

    if (anar & ANAR_PAUSE_SYM) & (anlpar & ANLPAR_PAUSE_SYM) != 0 {
        return IFM_FLOW | IFM_ETH_TXPAUSE | IFM_ETH_RXPAUSE;
    }

    if anar & ANAR_PAUSE_SYM == 0 {
        if anar & ANAR_PAUSE_ASYM != 0 && (anlpar & ANLPAR_PAUSE_TOWARDS) == ANLPAR_PAUSE_TOWARDS {
            return IFM_FLOW | IFM_ETH_TXPAUSE;
        }
        return 0;
    }

    if anar & ANAR_PAUSE_ASYM == 0 {
        if anlpar & ANLPAR_PAUSE_SYM != 0 {
            return IFM_FLOW | IFM_ETH_TXPAUSE | IFM_ETH_RXPAUSE;
        }
        return 0;
    }

    match anlpar & ANLPAR_PAUSE_TOWARDS {
        ANLPAR_PAUSE_NONE => 0,
        ANLPAR_PAUSE_ASYM => IFM_FLOW | IFM_ETH_RXPAUSE,
        _ => IFM_FLOW | IFM_ETH_RXPAUSE | IFM_ETH_TXPAUSE,
    }
}

/// `mii_anar`: given an ifmedia word, return the corresponding ANAR value.
pub fn mii_anar(media: u64) -> i32 {
    const E: u64 = IFM_ETHER;
    match media & (IFM_TMASK | IFM_NMASK | IFM_FDX) {
        m if m == E | IFM_10_T => ANAR_10 | ANAR_CSMA,
        m if m == E | IFM_10_T | IFM_FDX => ANAR_10_FD | ANAR_CSMA,
        m if m == E | IFM_100_TX => ANAR_TX | ANAR_CSMA,
        m if m == E | IFM_100_TX | IFM_FDX => ANAR_TX_FD | ANAR_CSMA,
        m if m == E | IFM_100_T4 => ANAR_T4 | ANAR_CSMA,
        _ => 0,
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;

    use super::*;
    use crate::dev::mii::mii::tests::{BMSR_10_100, NIC_OTHER, ids, machine, phy};
    use crate::dev::mii::miivar::{MIIF_DOPAUSE, MiiData};

    #[test]
    fn anar_of_media_words() {
        assert_eq!(
            mii_anar(IFM_ETHER | IFM_100_TX | IFM_FDX),
            ANAR_TX_FD | ANAR_CSMA
        );
        assert_eq!(mii_anar(IFM_ETHER | IFM_10_T), ANAR_10 | ANAR_CSMA);
        assert_eq!(mii_anar(IFM_ETHER | IFM_100_T4), ANAR_T4 | ANAR_CSMA);
        assert_eq!(mii_anar(IFM_ETHER | IFM_AUTO), 0);
        assert_eq!(mii_anar(IFM_ETHER | IFM_1000_T | IFM_FDX), 0);
    }

    #[test]
    fn table_rows_follow_the_media_indices() {
        let t = &MII_MEDIA_TABLE;
        assert_eq!(t[MII_MEDIA_NONE as usize].mm_bmcr, BMCR_ISO);
        assert_eq!(
            t[MII_MEDIA_100_TX_FDX as usize].mm_bmcr,
            BMCR_S100 | BMCR_FDX
        );
        assert_eq!(t[MII_MEDIA_1000_T_FDX as usize].mm_gtcr, GTCR_ADV_1000TFDX);
    }

    #[test]
    fn phy_match_compares_oui_and_model() {
        static T: [MiiPhydesc; 1] = [MiiPhydesc {
            mpd_oui: 0x20,
            mpd_model: 0x20,
            mpd_name: "RTL8201L",
        }];
        let mii: &'static MiiData = Box::leak(Box::new(MiiData::new()));
        let mut ma = MiiAttachArgs {
            mii_data: mii,
            mii_phyno: 0,
            mii_id1: 0,
            mii_id2: 0x8201,
            mii_capmask: -1,
            mii_flags: 0,
        };
        assert_eq!(mii_phy_match(&ma, &T).map(|d| d.mpd_name), Some("RTL8201L"));
        ma.mii_id2 = 0;
        assert!(mii_phy_match(&ma, &T).is_none());
    }

    /// `mii_phy_flowstatus`'s table (IEEE 802.3 annex 28B): our ANAR and the partner's
    /// ANLPAR to the pause words, nothing without `MIIF_DOPAUSE`.
    #[test]
    fn flowstatus_resolves_pause_as_the_c_table() {
        let m = machine(&NIC_OTHER);
        phy(m.bus, 3, ids(0x123456, 0x2a, 1), BMSR_10_100);
        crate::dev::mii::mii::mii_attach(&m.nic, m.mii, -1, 3, -1, MIIF_DOPAUSE);
        let (sym, asym) = (ANAR_PAUSE_SYM, ANAR_PAUSE_ASYM);
        let rows = [
            (
                sym,
                ANLPAR_PAUSE_SYM,
                IFM_FLOW | IFM_ETH_TXPAUSE | IFM_ETH_RXPAUSE,
            ),
            (asym, ANLPAR_PAUSE_TOWARDS, IFM_FLOW | IFM_ETH_TXPAUSE),
            (asym, ANLPAR_PAUSE_ASYM, 0),
            (sym, 0, 0),
            (sym | asym, ANLPAR_PAUSE_ASYM, IFM_FLOW | IFM_ETH_RXPAUSE),
            (sym | asym, ANLPAR_PAUSE_NONE, 0),
            (0, ANLPAR_PAUSE_SYM, 0),
        ];
        for (anar, anlpar, want) in rows {
            m.bus.set(3, MII_ANAR, anar);
            m.bus.set(3, MII_ANLPAR, anlpar);
            let mut g = m.mii.lock();
            let got = mii_phy_flowstatus(&mut MiiCtx::new(&mut g, m.mii, 3));
            assert_eq!(got, want, "anar {anar:#x} anlpar {anlpar:#x}");
        }

        let mut g = m.mii.lock();
        let mut ctx = MiiCtx::new(&mut g, m.mii, 3);
        ctx.sc().mii_flags &= !MIIF_DOPAUSE;
        assert_eq!(mii_phy_flowstatus(&mut ctx), 0);
    }
}
/* </TESTS> */
