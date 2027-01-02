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
//! pms(4)'s ALPS touchpads: the knock, the models, their absolute mode and the decoding of their
//! packets, and of their trackpoint's ([`pms`](crate::dev::pckbc::pms) has the driver).
//!
//! Upstream: sys/dev/pckbc/pms.c @ 3ce1f3f79392
//! LZ: sys/dev/pckbc/pms.rs@e8249449d905
//!
//! ## Deviations
//! See [`pms`](crate::dev::pckbc::pms).
//!
//! ## Redesign
//! As the Synaptics': the commands with the device, a pure decoder. A tap, which the C reports as up to
//! three touches in a row, is one [`Report::Tap`].

use sysdefs::base::errno::Errno;
use sysdefs::dev::wscons::io::{WSMOUSE_TYPE_ALPS, WSMOUSECFG_SMOOTHING, WsmouseParam};

use crate::base::prf::printf;
use crate::dev::pckbc::pms::{Open, Packet, Pms, Report, Who, butmap, button, ps2_motion, wanted};
#[allow(
    clippy::wildcard_imports,
    reason = "pmsreg.h's commands, bits and limits of these pads, named as the C names them"
)]
use crate::dev::pckbc::pmsreg::*;
use crate::dev::wscons::wsmouse::{WSMOUSEHW_TOUCHPAD, Wsmousehw};
use crate::proc::ProcGlue;

/// `ALPS_GLIDEPOINT`: a pad alone.
const ALPS_GLIDEPOINT: u8 = 1 << 1;
/// `ALPS_DUALPOINT`: a pad and a trackpoint.
const ALPS_DUALPOINT: u8 = 1 << 2;
/// `ALPS_PASSTHROUGH`: the trackpoint is a PS/2 device behind the pad.
const ALPS_PASSTHROUGH: u8 = 1 << 3;
/// `ALPS_INTERLEAVED`: its packets come in the middle of the pad's.
const ALPS_INTERLEAVED: u8 = 1 << 4;

/// `ALPS_PRESSURE`: a tap's.
const ALPS_PRESSURE: i32 = 40;

/// `alps_models`: version, the bits that are set in a packet's first byte, and what it has.
///
/// 0x633b is not here: its clickpad sends almost compatible PS2 packets but not compatible enough to
/// be used with the ALPS protocol. Nor are 0x7326, of an unknown v3 protocol, and 0x7331.
const ALPS_MODELS: [(i32, u8, u8); 19] = [
    (0x2021, 0xf8, ALPS_DUALPOINT | ALPS_PASSTHROUGH),
    (0x2221, 0xf8, ALPS_DUALPOINT | ALPS_PASSTHROUGH),
    (0x2222, 0xff, ALPS_DUALPOINT | ALPS_PASSTHROUGH),
    (0x3222, 0xf8, ALPS_DUALPOINT | ALPS_PASSTHROUGH),
    (
        0x5212,
        0xff,
        ALPS_DUALPOINT | ALPS_PASSTHROUGH | ALPS_INTERLEAVED,
    ),
    (0x5321, 0xf8, ALPS_GLIDEPOINT),
    (0x5322, 0xf8, ALPS_GLIDEPOINT),
    (0x603b, 0xf8, ALPS_GLIDEPOINT),
    (
        0x6222,
        0xcf,
        ALPS_DUALPOINT | ALPS_PASSTHROUGH | ALPS_INTERLEAVED,
    ),
    (0x6321, 0xf8, ALPS_GLIDEPOINT),
    (0x6322, 0xf8, ALPS_GLIDEPOINT),
    (0x6323, 0xf8, ALPS_GLIDEPOINT),
    (0x6324, 0x8f, ALPS_GLIDEPOINT),
    (0x6325, 0xef, ALPS_GLIDEPOINT),
    (0x6326, 0xf8, ALPS_GLIDEPOINT),
    (0x7301, 0xf8, ALPS_DUALPOINT),
    (0x7321, 0xf8, ALPS_GLIDEPOINT),
    (0x7322, 0xf8, ALPS_GLIDEPOINT),
    (0x7325, 0xcf, ALPS_GLIDEPOINT),
];

/// `alps_params`.
const ALPS_PARAMS: [WsmouseParam; 1] = [WsmouseParam {
    key: WSMOUSECFG_SMOOTHING,
    value: 3,
}];

/// `struct alps_softc`: the model, and what its packets left to remember.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Alps {
    /// `model`.
    model: u8,
    /// `mask`: the bits that are set in a packet's first byte.
    mask: u8,
    /// `version`.
    version: i32,
    /// `gesture`.
    gesture: u32,
    /// `sec_buttons`: trackpoint.
    sec_buttons: u32,
    /// `old_x` and `old_y`.
    old: [i32; 2],
}

/// `cmd`, `n` times.
fn times(n: usize, cmd: impl Fn() -> Result<(), Errno>) -> Result<(), Errno> {
    (0..n).try_for_each(|_| cmd())
}

/// The commands.
impl Alps {
    /// `pms_enable_alps`: the pad in absolute mode, once it is known.
    pub(super) fn enable<G: ProcGlue>(sc: &Pms) -> Result<(), Errno> {
        sc.set_resolution(0)?;
        times(3, || sc.set_scaling(1))?;
        let resp = sc.get_status()?;
        wanted(
            resp[..2] == [PMS_ALPS_MAGIC1, PMS_ALPS_MAGIC2]
                && [PMS_ALPS_MAGIC3_1, PMS_ALPS_MAGIC3_2, PMS_ALPS_MAGIC3_3].contains(&resp[2]),
        )?;

        let alps = match sc.pads(|_, alps, _| *alps) {
            Some(alps) => alps,
            None => Self::first::<G>(sc)?,
        };

        let passthrough = alps.has(ALPS_PASSTHROUGH);
        if passthrough {
            times(3, || sc.set_scaling(2))?;
            sc.dev_disable()?;
        }

        // No tapping by the pad itself.
        times(2, || sc.dev_disable())?;
        sc.set_rate(0x0a)?;

        // Absolute mode.
        times(4, || sc.dev_disable())?;
        sc.dev_enable()?;

        if passthrough {
            times(3, || sc.set_scaling(1))?;
            sc.dev_disable()?;
        }

        sc.pads(|_, alps, _| {
            if let Some(alps) = alps {
                alps.sec_buttons = 0;
            }
        });
        Ok(())
    }

    /// The pad that answered for the first time: its model, its line and its wsmouses.
    fn first<G: ProcGlue>(sc: &Pms) -> Result<Self, Errno> {
        let alps = Self::get_hwinfo(sc)?;
        let hw = Wsmousehw {
            type_: WSMOUSE_TYPE_ALPS as i32,
            hw_type: WSMOUSEHW_TOUCHPAD,
            x_min: ALPS_XMIN_BEZEL,
            x_max: ALPS_XMAX_BEZEL,
            y_min: ALPS_YMIN_BEZEL,
            y_max: ALPS_YMAX_BEZEL,
            contacts_max: 1,
            ..Wsmousehw::default()
        };
        sc.configure::<G>(hw, Some(&ALPS_PARAMS))
            .inspect_err(|_| printf(format_args!("{}: setup failed\n", sc.name())))?;
        sc.pads(|_, known, _| *known = Some(alps));

        let dualpoint = alps.has(ALPS_DUALPOINT);
        printf(format_args!(
            "{}: ALPS {}, version {:#06x}\n",
            sc.name(),
            if dualpoint { "Dualpoint" } else { "Glidepoint" },
            alps.version
        ));
        if dualpoint {
            sc.attach_trackpoint::<G>();
        }
        Ok(alps)
    }

    /// `alps_get_hwinfo`: the model, if it is one of the known.
    fn get_hwinfo(sc: &Pms) -> Result<Self, Errno> {
        sc.set_resolution(0)?;
        times(3, || sc.set_scaling(2))?;
        let [a, b, c] = sc.get_status()?.map(i32::from);
        let version = a << 8 | b << 4 | (c / 20 + 1);
        ALPS_MODELS
            .iter()
            .find(|m| m.0 == version)
            .map(|&(version, mask, model)| Self {
                model,
                mask,
                version,
                ..Self::default()
            })
            .ok_or(Errno::ENXIO)
    }
}

/// The decoder.
impl Alps {
    /// `model & what`.
    fn has(&self, what: u8) -> bool {
        self.model & what != 0
    }

    /// `pms_sync_alps`. A trackpoint's packet of three bytes ends there: `at` goes to its end.
    pub(super) fn sync(&self, at: &mut usize, p: Packet, data: u8) -> bool {
        if self.has(ALPS_DUALPOINT) && p[0] & PMS_ALPS_PS2_MASK == PMS_ALPS_PS2_VALID {
            if *at == 2 {
                *at += 3;
            }
            return true;
        }
        match *at {
            0 => data & self.mask == self.mask,
            4 | 5 if self.has(ALPS_INTERLEAVED) => true,
            1..=5 => data & PMS_ALPS_MASK == PMS_ALPS_VALID,
            _ => true,
        }
    }

    /// `pms_proc_alps`. After an interleaved packet the pad's goes on: `at` is where.
    pub(super) fn decode(&mut self, p: Packet, open: Open, at: &mut usize) -> Option<Report> {
        if self.has(ALPS_DUALPOINT)
            && let Some(sec) = self.sec_packet(p, at)
        {
            let (_, dx, dy) = ps2_motion(sec[0], sec[1], sec[2]);
            return open.has(Who::Secondary).then_some(Report::Motion {
                who: Who::Secondary,
                buttons: self.sec_buttons,
                d: [dx, dy, 0],
            });
        }

        let [_, p1, p2, p3, p4, z] = p.map(i32::from);
        let x = p1 | (p2 & 0x78) << 4;
        let y = p4 | (p3 & 0x70) << 3;
        let on = |bit: u8, x: u32| if p[3] & bit != 0 { button(x) } else { 0 };
        let buttons = on(1, 1) | on(2, 3) | on(4, 2);

        if open.has(Who::Secondary) && z == ALPS_Z_MAGIC {
            let delta = |v: i32, bezel: i32| if v > bezel / 2 { v - bezel } else { v };
            return Some(Report::Motion {
                who: Who::Secondary,
                buttons,
                d: [delta(x, ALPS_XSEC_BEZEL), delta(y, ALPS_YSEC_BEZEL), 0],
            });
        }

        if !open.has(Who::Primary) {
            return None;
        }

        // XXX The Y-axis is in the opposite direction compared to Synaptics touchpads and PS/2 mouses.
        // It's why we need to translate the y value here for both NATIVE and COMPAT modes.
        let y = ALPS_YMAX_BEZEL - y + ALPS_YMIN_BEZEL;

        let gesture = u32::from(p[2] & 0x03);
        let touch = (gesture != ALPS_TAP).then_some([x, y, z]);
        let report = if self.gesture == ALPS_TAP {
            // Report a touch with the tap coordinates. The hardware doesn't send a null pressure event
            // when dragging starts.
            Some(Report::Tap {
                buttons,
                at: [self.old[0], self.old[1], ALPS_PRESSURE],
                up: z > 0,
                then: touch,
            })
        } else {
            touch.map(|at| Report::Touch {
                buttons,
                at,
                contacts: 0,
                width: None,
            })
        };

        if self.gesture != ALPS_DRAG || gesture != ALPS_TAP {
            self.gesture = gesture;
        }
        self.old = [x, y];
        report
    }

    /// The three bytes of `alps_sec_proc`: the trackpoint's, if the packet has them.
    fn sec_packet(&mut self, p: Packet, at: &mut usize) -> Option<[u8; 3]> {
        if p[0] & PMS_ALPS_PS2_MASK == PMS_ALPS_PS2_VALID {
            // We need to keep buttons states because interleaved packets only signalize x/y movements.
            self.sec_buttons = butmap(p[0] & PMS_PS2_BUTTONSMASK);
            Some([p[0], p[1], p[2]])
        } else if p[3] & PMS_ALPS_INTERLEAVED_MASK == PMS_ALPS_INTERLEAVED_VALID {
            *at = 3;
            Some([p[3], p[4], p[5]])
        } else {
            None
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The bytes that fit and the packets, as tables of the C's cases, the models against the C's table,
    // and two pads from the knock to the first packets.

    use std::assert_eq;
    use std::vec::Vec;

    use sysdefs::dev::wscons::io::{WSMOUSE_NATIVE, WSMOUSEIO_SETMODE};

    use super::*;
    use crate::dev::pckbc::pms::Protocol;
    use crate::dev::pckbc::pms::tests::{Ask, Mice, device, events, feed, noise};
    use crate::testutil::printf_count_here;

    fn pad(model: u8, mask: u8) -> Alps {
        Alps {
            model,
            mask,
            ..Alps::default()
        }
    }

    fn sync(a: &Alps, at: usize, first: u8, data: u8) -> (bool, usize) {
        let mut at = at;
        let ok = a.sync(&mut at, [first, 0, 0, 0, 0, 0], data);
        (ok, at)
    }

    #[test]
    fn the_bytes_that_fit() {
        let glide = pad(ALPS_GLIDEPOINT, 0xf8);
        assert_eq!(sync(&glide, 0, 0xff, 0xff), (true, 0));
        assert_eq!(sync(&glide, 0, 0x7f, 0x7f), (false, 0));
        // A pad alone has no mouse's packets.
        assert_eq!(sync(&glide, 0, 0x08, 0x08), (false, 0));
        for at in 1..=5 {
            assert_eq!(sync(&glide, at, 0xff, 0x7f), (true, at));
            assert_eq!(sync(&glide, at, 0xff, 0x80), (false, at));
        }
        // Where a trackpoint's packet can come in between.
        let dual = pad(ALPS_DUALPOINT | ALPS_INTERLEAVED, 0xcf);
        for (at, ok) in [(1, false), (2, false), (3, false), (4, true), (5, true)] {
            assert_eq!(sync(&dual, at, 0xff, 0x80), (ok, at));
        }
        // A trackpoint's own has three bytes: the last is as if it were the sixth.
        for (at, to) in [(0, 0), (1, 1), (2, 5)] {
            assert_eq!(sync(&dual, at, 0x0f, 0xff), (true, to));
        }
    }

    fn touch(buttons: u32, at: [i32; 3]) -> Option<Report> {
        Some(Report::Touch {
            buttons,
            at,
            contacts: 0,
            width: None,
        })
    }

    #[test]
    fn touches_taps_and_drags() {
        // (finger and gesture bits, pressure) at X 0x7ff, Y 0x3f5, which is upside down.
        let mut a = pad(ALPS_GLIDEPOINT, 0xf8);
        let mut say = |p2: u8, p3: u8, z: u8| {
            a.decode(
                [0xf8, 0x7f, p2, p3, 0x75, z],
                Open::only(Who::Primary),
                &mut 0,
            )
        };
        const X: i32 = 0x7ff;
        const Y: i32 = 767 - 0x3f5;
        let tap = |up, then| {
            Some(Report::Tap {
                buttons: 0,
                at: [X, Y, ALPS_PRESSURE],
                up,
                then,
            })
        };
        assert_eq!(say(0x7a, 0x70, 50), touch(0, [X, Y, 50]));
        assert_eq!(say(0x7a, 0x77, 0), touch(0b111, [X, Y, 0]));
        // A tap is told once it is over.
        assert_eq!(say(0x79, 0x70, 0), None);
        assert_eq!(say(0x78, 0x70, 0), tap(false, Some([X, Y, 0])));
        // One that becomes a drag.
        assert_eq!(say(0x79, 0x70, 0), None);
        assert_eq!(say(0x7b, 0x70, 60), tap(true, Some([X, Y, 60])));
        assert_eq!(say(0x7b, 0x70, 61), touch(0, [X, Y, 61]));
        // A tap at the end of a drag is the drag's.
        assert_eq!(say(0x79, 0x70, 0), None);
        assert_eq!(say(0x78, 0x70, 0), touch(0, [X, Y, 0]));
        // Two in a row.
        assert_eq!(say(0x79, 0x70, 0), None);
        assert_eq!(say(0x79, 0x70, 0), tap(false, None));
    }

    #[test]
    fn the_trackpoint() {
        let motion = |buttons, d| {
            Some(Report::Motion {
                who: Who::Secondary,
                buttons,
                d,
            })
        };
        let mut a = pad(ALPS_DUALPOINT | ALPS_INTERLEAVED, 0xcf);
        let mut at = 0;
        // Its own packet, whose button an interleaved one keeps; the pad's goes on after that.
        let own = [0x19, 0x05, 0x02, 0, 0, 0];
        assert_eq!(a.decode(own, Open::BOTH, &mut at), motion(1, [-251, 2, 0]));
        assert_eq!(at, 0);
        let within = [0xff, 0, 0, 0x2f, 0x01, 0xff];
        assert_eq!(a.decode(within, Open::BOTH, &mut at), motion(1, [1, -1, 0]));
        assert_eq!(at, 3);
        at = 0;
        let pad_only = Open::only(Who::Primary);
        assert_eq!(a.decode(within, pad_only, &mut at), None);
        assert_eq!(at, 3, "whoever listens");

        // One that is told as a touch of a magic pressure.
        let mut a = pad(ALPS_DUALPOINT, 0xf8);
        for (p, want) in [
            ([0xf8, 0x05, 0, 0x01, 0x07, 127], motion(1, [5, 7, 0])),
            ([0xf8, 0x7f, 0x28, 0x34, 0x7f, 127], motion(2, [-1, -1, 0])),
        ] {
            assert_eq!(a.decode(p, Open::BOTH, &mut 0), want, "{p:x?}");
            assert!(matches!(
                a.decode(p, pad_only, &mut 0),
                Some(Report::Touch { .. })
            ));
        }
        let sec = Open::only(Who::Secondary);
        assert_eq!(a.decode([0xf8, 5, 0, 0, 7, 40], sec, &mut 0), None);
    }

    #[test]
    fn noise_is_only_noise() {
        for (_, mask, model) in ALPS_MODELS {
            let known = pad(model, mask);
            for r in feed(Protocol::Alps, (None, Some(known), None), noise(5)) {
                if let Some(Report::Touch { at: [x, y, _], .. }) = r {
                    assert!((0..0x800).contains(&x) && (-256..768).contains(&y), "{r:?}");
                }
            }
        }
    }

    /// A pad of the model that the status `model` tells.
    fn alps(model: [u8; 3]) -> impl FnMut(Ask) -> [u8; 3] {
        move |q| match q {
            Ask::Scale11 => [0, 0, 100],
            Ask::Scale21 => model,
            _ => [0; 3],
        }
    }

    #[test]
    fn a_dualpoint_from_the_attach_to_a_packet() {
        // 0x6222: the last byte is a rate, 20 a step.
        let p = Mice::new(device(0, alps([0x62, 0x02, 0x20])));
        assert_eq!(p.protocol(), Protocol::Alps);
        assert_eq!(
            printf_count_here("pms0: ALPS Dualpoint, version 0x6222\n"),
            1
        );
        let hw = p.hw();
        assert_eq!(
            (hw.type_, hw.hw_type),
            (WSMOUSE_TYPE_ALPS as i32, WSMOUSEHW_TOUCHPAD)
        );
        assert_eq!((hw.x_max, hw.y_max, hw.contacts_max), (1023, 767, 1));

        p.heard();
        let pad = p.open(Who::Primary);
        let stick = p.open(Who::Secondary);
        assert_eq!(
            p.heard(),
            [
                0xff, 0xe8, 0, 0xe6, 0xe6, 0xe6, 0xe9, // the knock
                0xe7, 0xe7, 0xe7, 0xf5, // to the trackpoint
                0xf5, 0xf5, 0xf3, 0x0a, // no taps
                0xf5, 0xf5, 0xf5, 0xf5, 0xf4, // absolute mode
                0xe6, 0xe6, 0xe6, 0xf5, // to the pad
                0xf4
            ]
        );
        let mut native = WSMOUSE_NATIVE.to_ne_bytes();
        assert_eq!(p.ioctl(WSMOUSEIO_SETMODE, &mut native), Ok(true));
        // The trackpoint alone; then in the middle of the pad's.
        p.say(&[0x09, 1, 2]);
        assert_eq!(events(&stick).len(), 3);
        p.say(&[0xcf, 0x20, 0x12, 0x0f, 3, 4, 0x10, 0x30, 50]);
        assert_eq!(events(&stick).len(), 2);
        assert!(!events(&pad).is_empty());
    }

    #[test]
    fn a_model_that_is_not_known_is_a_mouse() {
        let p = Mice::new(device(PMS_INTELLI_ID, alps([0x73, 0x03, 0x0a])));
        assert_eq!(p.protocol(), Protocol::Intelli);
        assert_eq!(p.hw(), Wsmousehw::default());
    }

    /// `alps_models` against the C, entry by entry (the `#if 0` ones left out).
    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn alps_models_match_the_c() {
        let path = crate::reftest::openbsd_src().join("sys/dev/pckbc/pms.c");
        let text = std::fs::read_to_string(path).unwrap();
        let body = &text[text.find("alps_models[] = {").unwrap()..];
        let body = &body[..body.find("#if 0").unwrap()];
        let model = |s: &str| {
            s.split('|')
                .map(|t| match t.trim() {
                    "ALPS_DUALPOINT" => ALPS_DUALPOINT,
                    "ALPS_PASSTHROUGH" => ALPS_PASSTHROUGH,
                    "ALPS_INTERLEAVED" => ALPS_INTERLEAVED,
                    "ALPS_GLIDEPOINT" => ALPS_GLIDEPOINT,
                    t => panic!("{t}"),
                })
                .fold(0, |a, b| a | b)
        };
        let c: Vec<(i32, u8, u8)> = body
            .lines()
            .filter_map(|l| l.trim().strip_prefix("{ 0x"))
            .map(|l| {
                let f: Vec<&str> = l[..l.find('}').unwrap()]
                    .split(',')
                    .map(str::trim)
                    .collect();
                (
                    i32::from_str_radix(f[0], 16).unwrap(),
                    u8::from_str_radix(f[1].trim_start_matches("0x"), 16).unwrap(),
                    model(f[2]),
                )
            })
            .collect();
        assert_eq!(ALPS_MODELS[..], c[..]);
    }
}
/* </TESTS> */
