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
 * Copyright (c) 1994 Charles M. Hannum.
 * Copyright (c) 1992, 1993 Erik Forsberg.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *
 * THIS SOFTWARE IS PROVIDED BY ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.  IN
 * NO EVENT SHALL I BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! pms(4)'s Synaptics touchpads: the knock, the queries that tell what the pad is, its absolute mode
//! and the decoding of its packets ([`pms`](crate::dev::pckbc::pms) has the driver).
//!
//! Upstream: sys/dev/pckbc/pms.c @ 3ce1f3f79392
//! LZ: sys/dev/pckbc/pms.rs@e8249449d905
//!
//! ## Deviations
//! See [`pms`](crate::dev::pckbc::pms).
//!
//! ## Redesign
//! What the pad is, is asked for into a value that the device keeps once the pad is accepted; the
//! commands are methods with the device, the decoder's know nothing but the pad and the packet.

use sysdefs::base::errno::Errno;
use sysdefs::dev::wscons::io::{
    WSMOUSE_TYPE_SYNAP_SBTN, WSMOUSE_TYPE_SYNAPTICS, WSMOUSECFG_PRESSURE_HI,
    WSMOUSECFG_PRESSURE_LO, WsmouseParam,
};

use core::sync::atomic::Ordering;

use crate::base::prf::printf;
use crate::dev::acpi::acpi::MOUSE_HAS_SOFTBTN;
use crate::dev::pckbc::pms::{Open, Packet, Pms, Report, Who, button, ps2_motion, wanted};
#[allow(
    clippy::wildcard_imports,
    reason = "pmsreg.h's commands, bits and limits of these pads, named as the C names them"
)]
use crate::dev::pckbc::pmsreg::*;
use crate::dev::wscons::wsmouse::{WSMOUSEHW_CLICKPAD, WSMOUSEHW_TOUCHPAD, Wsmousehw};
use crate::proc::ProcGlue;
use crate::time::clock::delay;

/// `SYNAPTICS_MASK_NEWABS_STRICT`: the bits of a packet's first and fourth byte that are known.
const SYNAPTICS_MASK_NEWABS_STRICT: u8 = 0xc8;
/// `SYNAPTICS_MASK_NEWABS_RELAXED`.
const SYNAPTICS_MASK_NEWABS_RELAXED: u8 = 0xc0;
/// `SYNAPTICS_VALID_NEWABS_FIRST`: what they are in the first.
const SYNAPTICS_VALID_NEWABS_FIRST: u8 = 0x80;
/// `SYNAPTICS_VALID_NEWABS_NEXT`: and in the fourth.
const SYNAPTICS_VALID_NEWABS_NEXT: u8 = 0xc0;

/// `SYNAPTICS_PRESSURE_HI`.
const SYNAPTICS_PRESSURE_HI: i32 = 30;
/// `SYNAPTICS_PRESSURE_LO`.
const SYNAPTICS_PRESSURE_LO: i32 = 25;
/// `SYNAPTICS_PRESSURE`: that of a pad that tells none.
pub(super) const SYNAPTICS_PRESSURE: i32 = SYNAPTICS_PRESSURE_HI;
/// `SYNAPTICS_MAX_FINGERS`.
const SYNAPTICS_MAX_FINGERS: i32 = 3;

/// `synaptics_params`.
const SYNAPTICS_PARAMS: [WsmouseParam; 2] = [
    WsmouseParam {
        key: WSMOUSECFG_PRESSURE_LO,
        value: SYNAPTICS_PRESSURE_LO,
    },
    WsmouseParam {
        key: WSMOUSECFG_PRESSURE_HI,
        value: SYNAPTICS_PRESSURE_HI,
    },
];

/// `struct synaptics_softc`: what the pad answered, and its trackpoint's buttons.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Synaptics {
    /// `identify`.
    identify: i32,
    /// `capabilities`.
    capabilities: i32,
    /// `ext_capabilities`.
    ext_capabilities: i32,
    /// `ext2_capabilities`.
    ext2_capabilities: i32,
    /// `model`.
    model: i32,
    /// `ext_model`.
    ext_model: i32,
    /// `modes`.
    modes: i32,
    /// `mask`: the bits of the first and the fourth byte that are checked.
    mask: u8,
    /// `sec_buttons`: the trackpoint's buttons that are wired to the pad.
    sec_buttons: u32,
}

/// `synaptics_query`: the pad's three bytes on `query`.
pub(super) fn synaptics_query(sc: &Pms, query: i32) -> Result<i32, Errno> {
    sc.spec_cmd(query)?;
    let [a, b, c] = sc.get_status()?;
    Ok(i32::from_be_bytes([0, a, b, c]))
}

/// `synaptics_knock`.
fn synaptics_knock(sc: &Pms) -> Result<(), Errno> {
    for _ in 0..4 {
        sc.set_resolution(0)?;
    }
    wanted(sc.get_status()?[1] == SYNAPTICS_ID_MAGIC)
}

/// `synaptics_set_mode`: `mode` with the command `rate`.
fn synaptics_set_mode(sc: &Pms, mode: i32, rate: u8) -> Result<(), Errno> {
    sc.spec_cmd(mode)?;
    sc.set_rate(rate)?;

    // Make sure that the set mode command has finished. Otherwise enabling the device before that
    // will make it fail.
    delay(10_000);
    Ok(())
}

/// The commands.
impl Synaptics {
    /// `pms_enable_synaptics`: the pad in absolute mode, once it is known.
    pub(super) fn enable<G: ProcGlue>(sc: &Pms) -> Result<(), Errno> {
        let known = sc.pads(|syn, _, _| *syn);
        if let Err(e) = synaptics_knock(sc) {
            if known.is_none() {
                return Err(e);
            }
            resume(sc)?;
        }
        let syn = match known {
            Some(syn) => syn,
            None => Self::first::<G>(sc)?,
        };

        // Enable absolute mode, plain W-mode and "advanced gesture mode" (AGM), if possible. AGM,
        // which seems to be a prerequisite for the extended W-mode, might not always be necessary
        // here, but at least some older Synaptics models do not report finger counts without it.
        let mut mode = SYNAPTICS_ABSOLUTE_MODE | SYNAPTICS_HIGH_RATE;
        if syn.can(SYNAPTICS_CAP_EXTENDED) {
            mode |= SYNAPTICS_W_MODE;
        } else if synaptics_id_major(syn.identify) >= 4 {
            mode |= SYNAPTICS_DISABLE_GESTURE;
        }
        synaptics_set_mode(sc, mode, SYNAPTICS_CMD_SET_MODE)?;

        if synaptics_supports_agm(syn.ext_capabilities) != 0 {
            synaptics_set_mode(sc, SYNAPTICS_QUE_MODEL, SYNAPTICS_CMD_SET_ADV_GESTURE_MODE)?;
        }
        Ok(())
    }

    /// The pad that answered for the first time: what it is, its wsmouses and its line.
    fn first<G: ProcGlue>(sc: &Pms) -> Result<Self, Errno> {
        let (syn, hw) = Self::get_hwinfo(sc)?;
        sc.pads(|known, _, _| *known = Some(syn));

        // Enable pass-through PS/2 port if supported.
        if syn.can(SYNAPTICS_CAP_PASSTHROUGH) {
            sc.attach_trackpoint::<G>();
        }

        sc.configure::<G>(hw, Some(&SYNAPTICS_PARAMS))?;

        printf(format_args!(
            "{}: Synaptics {}, firmware {}.{}, {:#x} {:#x} {:#x} {:#x} {:#x}\n",
            sc.name(),
            if syn.ext_can(SYNAPTICS_EXT_CAP_CLICKPAD) {
                "clickpad"
            } else {
                "touchpad"
            },
            synaptics_id_major(syn.identify),
            synaptics_id_minor(syn.identify),
            syn.model,
            syn.ext_model,
            syn.modes,
            syn.capabilities,
            syn.ext_capabilities
        ));
        Ok(syn)
    }

    /// `synaptics_get_hwinfo`: what the pad is, and its surface.
    fn get_hwinfo(sc: &Pms) -> Result<(Self, Wsmousehw), Errno> {
        let ask = |query| synaptics_query(sc, query);
        let ask_if = |yes: bool, query| if yes { ask(query) } else { Ok(0) };

        let identify = ask(SYNAPTICS_QUE_IDENTIFY)?;
        let capabilities = ask(SYNAPTICS_QUE_CAPABILITIES)?;
        let model = ask(SYNAPTICS_QUE_MODEL)?;
        let queries = synaptics_cap_extended_queries(capabilities);
        let full = synaptics_id_full(identify);
        let mut ext_model = ask_if(queries >= 1, SYNAPTICS_QUE_EXT_MODEL)?;
        let ext_capabilities = ask_if(queries >= 4, SYNAPTICS_QUE_EXT_CAPABILITIES)?;
        let resolution = ask_if(synaptics_id_major(identify) >= 4, SYNAPTICS_QUE_RESOLUTION)?;
        let max_coords = ask_if(
            queries >= 5 && ext_capabilities & SYNAPTICS_EXT_CAP_MAX_COORDS != 0,
            SYNAPTICS_QUE_EXT_MAX_COORDS,
        )?;
        let min_coords = ask_if(
            (queries >= 7 || full == 0x801) && ext_capabilities & SYNAPTICS_EXT_CAP_MIN_COORDS != 0,
            SYNAPTICS_QUE_EXT_MIN_COORDS,
        )?;
        let modes = ask_if(full >= 0x705, SYNAPTICS_QUE_MODES)?;
        let ext2_capabilities = ask_if(
            modes & SYNAPTICS_EXT2_CAP != 0,
            SYNAPTICS_QUE_EXT2_CAPABILITIES,
        )?;

        if synaptics_ext_model_buttons(ext_model) > 8 {
            ext_model &= !0xf000;
        }
        if model & SYNAPTICS_MODEL_NEWABS == 0 {
            printf(format_args!(
                "{}: don't support Synaptics OLDABS\n",
                sc.name()
            ));
            return Err(Errno::ENXIO);
        }
        let relaxed = synaptics_id_major(identify) == 5 && synaptics_id_minor(identify) == 9;
        let syn = Self {
            identify,
            capabilities,
            ext_capabilities,
            ext2_capabilities,
            model,
            ext_model,
            modes,
            mask: if relaxed {
                SYNAPTICS_MASK_NEWABS_RELAXED
            } else {
                SYNAPTICS_MASK_NEWABS_STRICT
            },
            sec_buttons: 0,
        };

        let clickpad = syn.ext_can(SYNAPTICS_EXT_CAP_CLICKPAD);
        let softbtn = clickpad
            && ext2_capabilities & SYNAPTICS_EXT2_CAP_BUTTONS_STICK == 0
            && MOUSE_HAS_SOFTBTN.load(Ordering::Relaxed) != 0;
        let fingers =
            syn.can(SYNAPTICS_CAP_MULTIFINGER) || synaptics_supports_agm(ext_capabilities) != 0;
        // The corner that the pad tells, or a typical bezel's.
        let corner = |coords, x, y| match coords {
            0 => (x, y),
            c => (synaptics_x_limit(c), synaptics_y_limit(c)),
        };
        let (x_min, y_min) = corner(min_coords, SYNAPTICS_XMIN_BEZEL, SYNAPTICS_YMIN_BEZEL);
        let (x_max, y_max) = corner(max_coords, SYNAPTICS_XMAX_BEZEL, SYNAPTICS_YMAX_BEZEL);
        let (h_res, v_res) = if resolution & SYNAPTICS_RESOLUTION_VALID != 0 {
            (
                synaptics_resolution_x(resolution),
                synaptics_resolution_y(resolution),
            )
        } else {
            (0, 0)
        };
        let hw = Wsmousehw {
            type_: if softbtn {
                WSMOUSE_TYPE_SYNAP_SBTN as i32
            } else {
                WSMOUSE_TYPE_SYNAPTICS as i32
            },
            hw_type: if clickpad {
                WSMOUSEHW_CLICKPAD
            } else {
                WSMOUSEHW_TOUCHPAD
            },
            x_min,
            x_max,
            y_min,
            y_max,
            h_res,
            v_res,
            contacts_max: if fingers { SYNAPTICS_MAX_FINGERS } else { 1 },
            ..Wsmousehw::default()
        };
        Ok((syn, hw))
    }

    /// `pms_disable_synaptics`.
    pub(super) fn disable(sc: &Pms) {
        if sc.pads(|syn, _, _| syn.is_some_and(|syn| syn.can(SYNAPTICS_CAP_SLEEP))) {
            let _ = synaptics_set_mode(
                sc,
                SYNAPTICS_SLEEP_MODE | SYNAPTICS_DISABLE_GESTURE,
                SYNAPTICS_CMD_SET_MODE,
            );
        }
    }
}

/// A known pad that does not answer: some Synaptics touchpads don't resume quickly. Retry a few times.
fn resume(sc: &Pms) -> Result<(), Errno> {
    for _ in 0..10 {
        printf(format_args!(
            "{}: device not resuming, retrying\n",
            sc.name()
        ));
        let _ = sc.reset();
        if synaptics_knock(sc).is_ok() {
            return Ok(());
        }
        delay(100_000);
    }
    printf(format_args!("{}: lost device\n", sc.name()));
    Err(Errno::ENXIO)
}

/// The decoder.
impl Synaptics {
    /// `capabilities & cap`.
    fn can(&self, cap: i32) -> bool {
        self.capabilities & cap != 0
    }

    /// `ext_capabilities & cap`.
    fn ext_can(&self, cap: i32) -> bool {
        self.ext_capabilities & cap != 0
    }

    /// `pms_sync_synaptics`.
    pub(super) fn sync(&self, at: usize, data: u8) -> bool {
        match at {
            0 => data & self.mask == SYNAPTICS_VALID_NEWABS_FIRST,
            3 => data & self.mask == SYNAPTICS_VALID_NEWABS_NEXT,
            _ => true,
        }
    }

    /// `pms_proc_synaptics`.
    pub(super) fn decode(&mut self, p: Packet, open: Open) -> Option<Report> {
        let mut w = i32::from((p[0] & 0x30) >> 2 | (p[0] & 0x04) >> 1 | (p[3] & 0x04) >> 2);
        let mut z = i32::from(p[2]);

        if !self.can(SYNAPTICS_CAP_EXTENDED) {
            // Emulate W mode for models that don't provide it. Bit 3 of the w-input signals a touch
            // ("finger"), Bit 2 and the "gesture" bits 1-0 can be ignored.
            if w & 8 != 0 {
                w = 4;
            } else {
                (z, w) = (0, 0);
            }
        }

        match w {
            3 => return self.sec_decode(p, open),
            // EW-mode packets are not expected here.
            2 => return None,
            _ if !open.has(Who::Primary) => return None,
            _ => {}
        }

        let [_, p1, _, p3, p4, p5] = p.map(i32::from);
        let mut x = (p3 & 0x10) << 8 | (p1 & 0x0f) << 8 | p4;
        let mut y = (p3 & 0x20) << 7 | (p1 & 0xf0) << 4 | p5;

        // The buttons of the pad are the same in both bytes; the others are where they differ.
        let (both, diff) = (p[0] & p[3], p[0] ^ p[3]);
        let on = |bits: u8, bit: u8, x: u32| if bits & bit != 0 { button(x) } else { 0 };
        let mut buttons = on(both, 0x01, 1) | on(both, 0x02, 3);
        if self.ext_can(SYNAPTICS_EXT_CAP_CLICKPAD) {
            buttons |= on(diff, 0x01, 1);
        } else if self.can(SYNAPTICS_CAP_MIDDLE_BUTTON) {
            buttons |= on(diff, 0x01, 2);
        }

        if self.can(SYNAPTICS_CAP_FOUR_BUTTON) {
            buttons |= on(diff, 0x01, 4) | on(diff, 0x02, 5);
        } else if synaptics_ext_model_buttons(self.ext_model) != 0 && diff & 0x02 != 0 {
            if self.ext2_capabilities & SYNAPTICS_EXT2_CAP_BUTTONS_STICK != 0 {
                // Trackstick buttons on this machine are wired to the trackpad as extra buttons, so
                // route the event through the trackstick interface as normal buttons.
                self.sec_buttons = on(p[4], 0x01, 1) | on(p[5], 0x01, 3) | on(p[4], 0x02, 2);
                return Some(Report::Buttons(self.sec_buttons));
            }
            // Buttons 6 to 13, X's and Y's bits by turns.
            for i in 0..4 {
                buttons |= on(p[4], 1 << i, 6 + 2 * i) | on(p[5], 1 << i, 7 + 2 * i);
            }
            x &= !0x0f;
            y &= !0x0f;
        }

        let (width, contacts) = match (z, w) {
            (0, _) => (0, 0),
            (_, 0 | 1) => (4, w + 2),
            _ => (w.max(4), 1),
        };
        Some(Report::Touch {
            buttons,
            at: [x, y, z],
            contacts,
            width: Some(width),
        })
    }

    /// `synaptics_sec_proc`: a packet of the PS/2 device behind the pad.
    fn sec_decode(&self, p: Packet, open: Open) -> Option<Report> {
        if !self.can(SYNAPTICS_CAP_PASSTHROUGH) || !open.has(Who::Secondary) {
            return None;
        }
        let (buttons, dx, dy) = ps2_motion(p[1], p[4], p[5]);
        Some(Report::Motion {
            who: Who::Secondary,
            buttons: buttons | self.sec_buttons,
            d: [dx, dy, 0],
        })
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The bytes that fit and the packets, as tables of the C's cases, and two pads from the knock to
    // the close.

    use std::vec::Vec;
    use std::{assert_eq, vec};

    use sysdefs::dev::wscons::io::{
        WSMOUSE_NATIVE, WSMOUSE_TYPE_PS2, WSMOUSEIO_GCALIBCOORDS, WSMOUSEIO_GTYPE,
        WSMOUSEIO_SETMODE, WsmouseCalibcoords,
    };

    use super::*;
    use crate::dev::pckbc::pms::Protocol;
    use crate::dev::pckbc::pms::tests::{Ask, Mice, device, events, feed, noise};
    use crate::testutil::printf_count_here;

    /// A pad that is known.
    fn pad(capabilities: i32) -> Synaptics {
        Synaptics {
            capabilities,
            mask: SYNAPTICS_MASK_NEWABS_STRICT,
            ..Synaptics::default()
        }
    }

    const EXT: i32 = SYNAPTICS_CAP_EXTENDED;

    fn touch(buttons: u32, at: [i32; 3], contacts: i32, width: i32) -> Option<Report> {
        Some(Report::Touch {
            buttons,
            at,
            contacts,
            width: Some(width),
        })
    }

    #[test]
    fn the_bytes_that_fit() {
        let strict = pad(0);
        let relaxed = Synaptics {
            mask: SYNAPTICS_MASK_NEWABS_RELAXED,
            ..strict
        };
        for data in 0..=0xff {
            assert_eq!(strict.sync(0, data), data & 0xc8 == 0x80, "{data:#x}");
            assert_eq!(strict.sync(3, data), data & 0xc8 == 0xc0, "{data:#x}");
            assert_eq!(relaxed.sync(0, data), data & 0xc0 == 0x80, "{data:#x}");
            assert_eq!(relaxed.sync(3, data), data & 0xc0 == 0xc0, "{data:#x}");
            assert!([1, 2, 4, 5].iter().all(|&at| strict.sync(at, data)));
        }
    }

    #[test]
    fn fingers() {
        for (cap, p, want) in [
            // W is 5: one finger of that width.
            (
                EXT,
                [0x90, 0x34, 0x40, 0xf4, 0x56, 0x78],
                touch(0, [0x1456, 0x1378, 0x40], 1, 5),
            ),
            // W 0 and 1: two and three fingers.
            (EXT, [0x80, 0, 1, 0xc0, 2, 3], touch(0, [2, 3, 1], 2, 4)),
            (EXT, [0x80, 0, 1, 0xc4, 2, 3], touch(0, [2, 3, 1], 3, 4)),
            // W 15, and no pressure.
            (EXT, [0xb4, 0, 9, 0xc4, 2, 3], touch(0, [2, 3, 9], 1, 15)),
            (EXT, [0xb4, 0, 0, 0xc4, 2, 3], touch(0, [2, 3, 0], 0, 0)),
            // W 2 is of the extended mode.
            (EXT, [0x84, 0, 9, 0xc0, 2, 3], None),
            // Without W mode its bit 3 is a finger.
            (0, [0xa4, 0, 9, 0xc0, 2, 3], touch(0, [2, 3, 9], 1, 4)),
            (0, [0x94, 0, 9, 0xc4, 2, 3], touch(0, [2, 3, 0], 0, 0)),
        ] {
            assert_eq!(pad(cap).decode(p, Open::BOTH), want, "{cap:#x} {p:x?}");
        }
        let p = [0x90, 0, 9, 0xc4, 0, 0];
        let sec = Open::only(Who::Secondary);
        assert_eq!(pad(EXT).decode(p, sec), None, "the pad is closed");
    }

    #[test]
    fn buttons() {
        const EM: i32 = 0x8000; // eight more buttons
        for (cap, ext, ext_model, p, want, at) in [
            (EXT, 0, 0, [0x91, 0, 1, 0xc1, 0, 0], 0b1, 0),
            (EXT, 0, 0, [0x92, 0, 1, 0xc2, 0, 0], 0b100, 0),
            // One that differs is of no button of a plain pad.
            (EXT, 0, 0, [0x91, 0, 1, 0xc2, 0, 0], 0, 0),
            (
                EXT,
                SYNAPTICS_EXT_CAP_CLICKPAD,
                0,
                [0x90, 0, 1, 0xc1, 0, 0],
                0b1,
                0,
            ),
            (
                EXT | SYNAPTICS_CAP_MIDDLE_BUTTON,
                0,
                0,
                [0x90, 0, 1, 0xc1, 0, 0],
                0b10,
                0,
            ),
            (
                EXT | SYNAPTICS_CAP_FOUR_BUTTON,
                0,
                0,
                [0x90, 0, 1, 0xc3, 0, 0],
                0b1_1000,
                0,
            ),
            // Buttons 6 to 13 take the low bits of X and Y.
            (EXT, 0, EM, [0x90, 0, 1, 0xc2, 0x1f, 0x1f], 0x1fe0, 0x10),
            (
                EXT,
                0,
                EM,
                [0x90, 0, 1, 0xc2, 0x11, 0x12],
                1 << 5 | 1 << 8,
                0x10,
            ),
            (EXT, 0, EM, [0x90, 0, 1, 0xc0, 0x1f, 0x1f], 0, 0x1f),
        ] {
            let mut pad = Synaptics {
                ext_capabilities: ext,
                ext_model,
                ..pad(cap)
            };
            assert_eq!(
                pad.decode(p, Open::BOTH),
                touch(want, [at, at, 1], 1, 4),
                "{cap:#x} {ext:#x} {ext_model:#x} {p:x?}"
            );
        }
    }

    #[test]
    fn a_trackpoint_behind_the_pad() {
        // W 3: a mouse's packet in bytes 1, 4 and 5.
        let p = [0x84, 0x29, 0, 0xc4, 0x05, 0xfb];
        let want = |buttons| {
            Some(Report::Motion {
                who: Who::Secondary,
                buttons,
                d: [5, -5, 0],
            })
        };
        let mut syn = pad(EXT | SYNAPTICS_CAP_PASSTHROUGH);
        assert_eq!(syn.decode(p, Open::BOTH), want(1));
        assert_eq!(syn.decode(p, Open::only(Who::Primary)), None);
        assert_eq!(pad(EXT).decode(p, Open::BOTH), None);

        // Its buttons, wired to the pad, go with its motion.
        syn.ext_model = 0x2000;
        syn.ext2_capabilities = SYNAPTICS_EXT2_CAP_BUTTONS_STICK;
        let press = [0x90, 0, 1, 0xc2, 0x02, 0x01];
        assert_eq!(syn.decode(press, Open::BOTH), Some(Report::Buttons(0b110)));
        assert_eq!(syn.decode(p, Open::BOTH), want(0b111));
        assert_eq!(
            syn.decode([0x90, 0, 1, 0xc2, 0, 0], Open::BOTH),
            Some(Report::Buttons(0))
        );
        assert_eq!(syn.decode(p, Open::BOTH), want(1));
    }

    #[test]
    fn noise_is_only_noise() {
        for cap in [0, EXT, EXT | SYNAPTICS_CAP_PASSTHROUGH, !0] {
            let known = Synaptics {
                ext_model: 0xf000,
                ext_capabilities: cap,
                ..pad(cap)
            };
            for r in feed(Protocol::Synaptics, (Some(known), None, None), noise(3)) {
                if let Some(Report::Touch { at, contacts, .. }) = r {
                    assert!((0..0x2000).contains(&at[0]) && (0..0x2000).contains(&at[1]));
                    assert!((0..=3).contains(&contacts));
                }
            }
        }
    }

    /// A clickpad with a trackpoint, that has the corners of its surface.
    fn clickpad(q: Ask) -> [u8; 3] {
        match q {
            Ask::Query(0) => [0x01, 0x47, 0x18],
            Ask::Query(2) => [0xf0, 0x47, 0x92],
            Ask::Query(3) => [0x01, 0x2c, 0xb1],
            Ask::Query(8) => [0x2a, 0x80, 0x30],
            Ask::Query(0x0c) => [0x1a, 0x20, 0x00],
            Ask::Query(0x0d) => [0xab, 0xcd, 0xef],
            Ask::Query(0x0f) => [0x28, 0x11, 0x26],
            _ => [0; 3],
        }
    }

    #[test]
    fn a_clickpad_from_the_attach_to_the_close() {
        let p = Mice::new(device(0, clickpad));
        assert_eq!(p.protocol(), Protocol::Synaptics);
        assert_eq!(
            printf_count_here(
                "pms0: Synaptics clickpad, firmware 8.1, 0x12cb1 0x0 0x0 0xf04792 0x1a2000\n"
            ),
            1
        );
        let hw = p.hw();
        assert_eq!(
            hw,
            Wsmousehw {
                type_: WSMOUSE_TYPE_SYNAPTICS as i32,
                hw_type: WSMOUSEHW_CLICKPAD,
                x_min: 1282,
                x_max: 5498,
                y_min: 1218,
                y_max: 7672,
                h_res: 0x2a,
                v_res: 0x30,
                contacts_max: 3,
                ..Wsmousehw::default()
            }
        );
        // Asleep: it is off, and then told the mode that it has.
        let heard = p.heard();
        assert_eq!(
            heard[heard.len() - 12..],
            [0xf5, 0xe6, 0xe8, 0, 0xe8, 0, 0xe8, 3, 0xe8, 0, 0xf3, 0x14]
        );

        let pad = p.open(Who::Primary);
        let stick = p.open(Who::Secondary);
        // Reset, the knock, absolute mode with W and high rate, the gestures' mode, and on.
        let heard = p.heard();
        assert_eq!(
            heard[..10],
            [0xff, 0xe8, 0, 0xe8, 0, 0xe8, 0, 0xe8, 0, 0xe9]
        );
        assert_eq!(
            heard[10..],
            [
                0xe6, 0xe8, 3, 0xe8, 0, 0xe8, 0, 0xe8, 1, 0xf3, 0x14, // 0xc1
                0xe6, 0xe8, 0, 0xe8, 0, 0xe8, 0, 0xe8, 3, 0xf3, 0xc8, 0xf4
            ]
        );
        p.say(&[0x84, 0x29, 0, 0xc4, 0x05, 0xfb]);
        assert_eq!(events(&stick).len(), 3, "a button and two deltas");
        assert_eq!(events(&pad), []);
        let set = |mode: i32| p.ioctl(WSMOUSEIO_SETMODE, &mut mode.to_ne_bytes());
        assert_eq!(set(WSMOUSE_NATIVE), Ok(true));
        assert_eq!(set(7), Err(Errno::EINVAL));
        // A click, which a touch comes with.
        p.say(&[0x90, 0x88, 0x40, 0xd5, 0x56, 0x78]);
        assert!(!events(&pad).is_empty());
        assert_eq!(events(&stick), []);

        let mut arg = [0; 4];
        assert_eq!(p.ioctl(WSMOUSEIO_GTYPE, &mut arg), Ok(true));
        assert_eq!(u32::from_ne_bytes(arg), WSMOUSE_TYPE_SYNAPTICS);
        assert_ne!(u32::from_ne_bytes(arg), WSMOUSE_TYPE_PS2);
        let mut c = [0; size_of::<WsmouseCalibcoords>()];
        assert_eq!(p.ioctl(WSMOUSEIO_GCALIBCOORDS, &mut c), Ok(true));
        let words: Vec<i32> = c[..32]
            .chunks(4)
            .map(|w| i32::from_ne_bytes(w.try_into().unwrap()))
            .collect();
        assert_eq!(words, [1282, 1218, 5498, 7672, 0, 0x2a, 0x30, 0]);
        assert_eq!(p.ioctl(0, &mut arg), Ok(false));
    }

    #[test]
    fn a_pad_that_is_not_taken_leaves_the_wsmouse_alone() {
        // One of the old absolute mode.
        let old = |q| match q {
            Ask::Query(3) => [0, 0, 0x31],
            q => clickpad(q),
        };
        let p = Mice::new(device(PMS_INTELLI_ID, old));
        assert_eq!(p.protocol(), Protocol::Intelli);
        assert_eq!(
            printf_count_here("pms0: don't support Synaptics OLDABS\n"),
            1
        );
        assert_eq!(p.hw(), Wsmousehw::default());
        assert!(p.sc.pads(|syn, _, _| syn.is_none()));
    }

    #[test]
    fn a_plain_pad_has_a_typical_bezel() {
        // Firmware 5.9 with no extended queries; the plain mouse's wheel knock is never tried.
        let p = Mice::new(device(0, |q| match q {
            Ask::Query(0) => [9, 0x47, 5],
            Ask::Query(3) => [0, 0, 0x80],
            _ => [0; 3],
        }));
        assert_eq!(p.protocol(), Protocol::Synaptics);
        let hw = p.hw();
        assert_eq!((hw.x_min, hw.x_max), (1472, 5472));
        assert_eq!((hw.y_min, hw.y_max), (1408, 4448));
        assert_eq!((hw.contacts_max, hw.h_res), (1, 0));
        let syn = p.sc.pads(|syn, _, _| *syn).expect("known");
        assert_eq!(syn.mask, SYNAPTICS_MASK_NEWABS_RELAXED);
        assert_eq!(p.heard().last(), Some(&PMS_DEV_DISABLE), "it has no sleep");
    }

    #[test]
    fn a_known_pad_is_waited_for() {
        let p = Mice::new(device(PMS_INTELLI_ID, clickpad));
        // Twice it does not know itself.
        let mut deaf = 2;
        p.m.kbc().answer = device(0, move |q| {
            if q == Ask::Query(0) && deaf > 0 {
                deaf -= 1;
                return [0; 3];
            }
            clickpad(q)
        });
        let _ws = p.open(Who::Primary);
        assert_eq!(p.protocol(), Protocol::Synaptics);
        let retry = "pms0: device not resuming, retrying\n";
        assert_eq!(printf_count_here(retry), 2);
        assert_eq!(vec![printf_count_here("pms0: lost device\n")], [0]);
    }
}
/* </TESTS> */
