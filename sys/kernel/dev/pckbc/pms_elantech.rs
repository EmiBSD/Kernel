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
//! pms(4)'s Elantech touchpads, hardware versions 1 to 4: the knock, the queries that tell what the
//! pad is, its absolute mode and the decoding of its packets ([`pms`](crate::dev::pckbc::pms) has the
//! driver).
//!
//! Upstream: sys/dev/pckbc/pms.c @ 3ce1f3f79392
//! LZ: sys/dev/pckbc/pms.rs@e8249449d905
//!
//! ## Deviations
//! See [`pms`](crate::dev::pckbc::pms).
//!
//! ## Redesign
//! As the Synaptics': the commands with the device, a pure decoder. The four versions are one `enum`,
//! kept with the pad, so the four functions that enable them are one, and the parity of a version 1 is
//! counted and not looked up.

use sysdefs::base::errno::Errno;
use sysdefs::dev::wscons::io::WSMOUSE_TYPE_ELANTECH;

use crate::base::prf::printf;
use crate::dev::pckbc::pms::{Fingers, Open, Packet, Pms, Report, Who, butmap, button, wanted};
use crate::dev::pckbc::pms_synaptics::{SYNAPTICS_PRESSURE, synaptics_query};
#[allow(
    clippy::wildcard_imports,
    reason = "pmsreg.h's commands, bits and limits of these pads, named as the C names them"
)]
use crate::dev::pckbc::pmsreg::*;
use crate::dev::wscons::wsmouse::{WSMOUSEHW_CLICKPAD, WSMOUSEHW_TOUCHPAD, Wsmousehw};
use crate::proc::ProcGlue;
use crate::time::clock::delay;

/// The hardware version of an Elantech touchpad.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Version {
    /// 1: four bytes, with parity.
    #[default]
    V1 = 1,
    /// 2: one, two or three fingers.
    V2 = 2,
    /// 3: with pressure; two fingers are two packets.
    V3 = 3,
    /// 4: five fingers, each with its slot.
    V4 = 4,
}

/// `ELANTECH_F_REPORTS_PRESSURE`.
const ELANTECH_F_REPORTS_PRESSURE: u8 = 0x01;
/// `ELANTECH_F_HAS_ROCKER`.
const ELANTECH_F_HAS_ROCKER: u8 = 0x02;
/// `ELANTECH_F_2FINGER_PACKET`: the packet on its way is of two fingers.
const ELANTECH_F_2FINGER_PACKET: u8 = 0x04;
/// `ELANTECH_F_HW_V1_OLD`.
const ELANTECH_F_HW_V1_OLD: u8 = 0x08;
/// `ELANTECH_F_CRC_ENABLED`.
const ELANTECH_F_CRC_ENABLED: u8 = 0x10;
/// `ELANTECH_F_TRACKPOINT`.
const ELANTECH_F_TRACKPOINT: u8 = 0x20;

/// What the hardware of version 2 sends in debounce state. The packet should be ignored.
const DEBOUNCE_V2: Packet = [0x84, 0xff, 0xff, 0x02, 0xff, 0xff];
/// The same of version 3.
const DEBOUNCE_V3: Packet = [0xc4, 0xff, 0xff, 0x02, 0xff, 0xff];

/// `struct elantech_softc`: what the pad is, and what its packets left to remember.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Elantech {
    version: Version,
    /// `flags`.
    flags: u8,
    /// `fw_version`.
    fw_version: i32,
    /// `mt_slots`: the slots with a finger.
    mt_slots: u8,
    /// `p1`, `p2` and `p3`: the parity of the bytes after the first.
    parity: [u8; 3],
    /// `max_x` and `max_y`.
    max: [i32; 2],
    /// `old_x` and `old_y`.
    old: [i32; 2],
    /// `initial_pkt`.
    initial_pkt: u8,
}

/// `elantech_ps2_cmd`, for each of `args`, each after the byte that announces it.
fn custom(sc: &Pms, args: &[u8]) -> Result<(), Errno> {
    args.iter().try_for_each(|&arg| {
        sc.cmd(&[ELANTECH_PS2_CUSTOM_COMMAND], &mut [])?;
        sc.cmd(&[arg], &mut [])
    })
}

/// The same as version 1 hears it.
fn special(sc: &Pms, args: &[u8]) -> Result<(), Errno> {
    args.iter().try_for_each(|&arg| sc.spec_cmd(i32::from(arg)))
}

/// Read back reg 0x10 to ensure hardware is ready: `read` asks for it.
fn read_back(sc: &Pms, read: impl Fn() -> Result<(), Errno>) -> Result<[u8; 3], Errno> {
    for _ in 0..5 {
        if let Ok(resp) = read().and_then(|()| sc.get_status()) {
            return Ok(resp);
        }
        delay(2000);
    }
    Err(Errno::ENXIO)
}

/// `elantech_knock`.
fn elantech_knock(sc: &Pms) -> Result<(), Errno> {
    sc.dev_disable()?;
    for _ in 0..3 {
        sc.set_scaling(1)?;
    }
    let resp = sc.get_status()?;
    wanted(
        resp[..2] == [PMS_ELANTECH_MAGIC1, PMS_ELANTECH_MAGIC2]
            && [PMS_ELANTECH_MAGIC3_1, PMS_ELANTECH_MAGIC3_2].contains(&resp[2]),
    )
}

/// The commands.
impl Elantech {
    /// `pms_enable_elantech_v1` to `v4`: the pad in absolute mode, if it is of the version `v`.
    pub(super) fn enable<G: ProcGlue>(sc: &Pms, v: Version) -> Result<(), Errno> {
        elantech_knock(sc)?;
        match sc.pads(|_, _, known| *known) {
            Some(known) => {
                wanted(known.version == v)?;
                known.set_absolute_mode(sc)
            }
            None => Self::first::<G>(sc, v),
        }
    }

    /// The pad that answered for the first time: what it is, its line and its wsmouses.
    fn first<G: ProcGlue>(sc: &Pms, v: Version) -> Result<(), Errno> {
        let (pad, hw) = match v {
            Version::V1 => Self::get_hwinfo_v1(sc),
            Version::V2 => Self::get_hwinfo_v2(sc),
            Version::V3 => Self::get_hwinfo_v3(sc),
            Version::V4 => Self::get_hwinfo_v4(sc),
        }?;
        let hw = Wsmousehw {
            type_: WSMOUSE_TYPE_ELANTECH as i32,
            ..hw
        };
        sc.configure::<G>(hw, None)
            .inspect_err(|_| printf(format_args!("{}: elantech: setup failed\n", sc.name())))?;
        sc.pads(|_, _, known| *known = Some(pad));

        printf(format_args!(
            "{}: Elantech {}, version {}, firmware {:#x}\n",
            sc.name(),
            if v == Version::V4 && pad.is_clickpad() {
                "Clickpad"
            } else {
                "Touchpad"
            },
            v as i32,
            pad.fw_version
        ));

        if pad.has(ELANTECH_F_TRACKPOINT) {
            sc.attach_trackpoint::<G>();
        }
        Ok(())
    }

    /// `elantech_set_absolute_mode_v1` to `v4`. Magic numbers from Linux driver.
    fn set_absolute_mode(&self, sc: &Pms) -> Result<(), Errno> {
        const READ: u8 = ELANTECH_CMD_READ_REG;
        const WRITE: u8 = ELANTECH_CMD_WRITE_REG;
        const READ_WRITE: u8 = ELANTECH_CMD_READ_WRITE_REG;
        match self.version {
            Version::V1 => {
                special(sc, &[WRITE, 0x10, 0x16])?;
                sc.set_scaling(1)?;
                special(sc, &[WRITE, 0x11, 0x8f])?;
                sc.set_scaling(1)?;
                let resp = read_back(sc, || special(sc, &[READ, 0x10]))?;
                wanted(resp[0] & ELANTECH_ABSOLUTE_MODE != 0)
            }
            Version::V2 => {
                let reg10 = if self.fw_version == 0x20030 {
                    0x54
                } else {
                    0xc4
                };
                custom(sc, &[WRITE, 0x10, reg10])?;
                sc.set_scaling(1)?;
                custom(sc, &[WRITE, 0x11, 0x88])?;
                sc.set_scaling(1)?;
                read_back(sc, || custom(sc, &[READ, 0x10])).map(|_| ())
            }
            Version::V3 => {
                custom(sc, &[READ_WRITE, 0x10, 0x0b])?;
                sc.set_scaling(1)?;
                read_back(sc, || custom(sc, &[READ_WRITE, 0x10])).map(|_| ())
            }
            // v4 has no register 0x10 to read response from.
            Version::V4 => {
                custom(sc, &[READ_WRITE, 0x07, READ_WRITE, 0x01])?;
                sc.set_scaling(1)
            }
        }
    }

    /// The pad's three bytes on `query`.
    fn ask(sc: &Pms, query: i32) -> Result<[u8; 3], Errno> {
        sc.spec_cmd(query)?;
        sc.get_status()
    }

    /// `elantech_get_hwinfo_v1`: what the pad is, and its surface.
    fn get_hwinfo_v1(sc: &Pms) -> Result<(Self, Wsmousehw), Errno> {
        let fw_version = synaptics_query(sc, ELANTECH_QUE_FW_VER)?;
        wanted(fw_version < 0x20030 || fw_version == 0x20600)?;
        let mut flags = 0;
        if fw_version < 0x20000 {
            flags |= ELANTECH_F_HW_V1_OLD;
        }
        if Self::ask(sc, ELANTECH_QUE_CAPABILITIES)?[0] & ELANTECH_CAP_HAS_ROCKER != 0 {
            flags |= ELANTECH_F_HAS_ROCKER;
        }
        let pad = Self {
            version: Version::V1,
            flags,
            fw_version,
            ..Self::default()
        };
        pad.set_absolute_mode(sc)?;
        let hw = Wsmousehw {
            hw_type: WSMOUSEHW_TOUCHPAD,
            x_min: ELANTECH_V1_X_MIN,
            x_max: ELANTECH_V1_X_MAX,
            y_min: ELANTECH_V1_Y_MIN,
            y_max: ELANTECH_V1_Y_MAX,
            ..Wsmousehw::default()
        };
        Ok((pad, hw))
    }

    /// `elantech_get_hwinfo_v2`.
    fn get_hwinfo_v2(sc: &Pms) -> Result<(Self, Wsmousehw), Errno> {
        let fw_version = synaptics_query(sc, ELANTECH_QUE_FW_VER)?;
        wanted(matches!(fw_version >> 16 & 0x0f, 2 | 4))?;
        let pad = Self {
            version: Version::V2,
            flags: if fw_version >= 0x20800 {
                ELANTECH_F_REPORTS_PRESSURE
            } else {
                0
            },
            fw_version,
            ..Self::default()
        };
        let [_, cx, cy] = Self::ask(sc, ELANTECH_QUE_CAPABILITIES)?.map(i32::from);
        pad.set_absolute_mode(sc)?;

        let (x_max, y_max) = if matches!(fw_version, 0x20800 | 0x20b00 | 0x20030) {
            (ELANTECH_V2_X_MAX, ELANTECH_V2_Y_MAX)
        } else {
            let fixed_dpi = Self::ask(sc, ELANTECH_QUE_FW_ID)?[1] & 0x10 != 0;
            let i = if fw_version > 0x20800 && fw_version < 0x20900 {
                1
            } else {
                2
            };
            match fw_version {
                _ if fw_version >> 16 == 0x14 && fixed_dpi => {
                    let [_, sx, sy] = Self::ask(sc, ELANTECH_QUE_SAMPLE)?.map(i32::from);
                    ((cx - i) * sx / 2, (cy - i) * sy / 2)
                }
                0x04_0216 => (819, 405),
                0x04_0219 | 0x04_0215 => (900, 500),
                _ => ((cx - i) * 64, (cy - i) * 64),
            }
        };
        let hw = Wsmousehw {
            hw_type: WSMOUSEHW_TOUCHPAD,
            x_max,
            y_max,
            ..Wsmousehw::default()
        };
        Ok((pad, hw))
    }

    /// The flags of a version 3 or 4 of firmware `fw_version`.
    fn flags_v3(fw_version: i32) -> u8 {
        if fw_version & 0x4000 != 0 {
            ELANTECH_F_REPORTS_PRESSURE | ELANTECH_F_CRC_ENABLED
        } else {
            ELANTECH_F_REPORTS_PRESSURE
        }
    }

    /// The far corner that a version 3 or 4 tells.
    fn corner(sc: &Pms) -> Result<[i32; 2], Errno> {
        let [hi, x, y] = Self::ask(sc, ELANTECH_QUE_FW_ID)?.map(i32::from);
        Ok([(hi & 0x0f) << 8 | x, (hi & 0xf0) << 4 | y])
    }

    /// `elantech_get_hwinfo_v3`.
    fn get_hwinfo_v3(sc: &Pms) -> Result<(Self, Wsmousehw), Errno> {
        let fw_version = synaptics_query(sc, ELANTECH_QUE_FW_VER)?;
        wanted(fw_version >> 16 & 0x0f == 5)?;
        let mut pad = Self {
            version: Version::V3,
            flags: Self::flags_v3(fw_version),
            fw_version,
            ..Self::default()
        };
        pad.set_absolute_mode(sc)?;
        pad.max = Self::corner(sc)?;
        let hw = Wsmousehw {
            hw_type: WSMOUSEHW_TOUCHPAD,
            x_max: pad.max[0],
            y_max: pad.max[1],
            ..Wsmousehw::default()
        };
        Ok((pad, hw))
    }

    /// `elantech_get_hwinfo_v4`.
    fn get_hwinfo_v4(sc: &Pms) -> Result<(Self, Wsmousehw), Errno> {
        let fw_version = synaptics_query(sc, ELANTECH_QUE_FW_VER)?;
        wanted(fw_version >> 16 & 0x0f >= 6)?;
        let mut pad = Self {
            version: Version::V4,
            flags: Self::flags_v3(fw_version),
            fw_version,
            ..Self::default()
        };
        pad.set_absolute_mode(sc)?;
        let [cap, traces, _] = Self::ask(sc, ELANTECH_QUE_CAPABILITIES)?;
        let [x_max, y_max] = Self::corner(sc)?;
        wanted(traces >= 2 && i32::from(traces) <= x_max)?;
        if cap & ELANTECH_CAP_TRACKPOINT != 0 {
            pad.flags |= ELANTECH_F_TRACKPOINT;
        }
        let hw = Wsmousehw {
            hw_type: if pad.is_clickpad() {
                WSMOUSEHW_CLICKPAD
            } else {
                WSMOUSEHW_TOUCHPAD
            },
            x_max,
            y_max,
            mt_slots: ELANTECH_MAX_FINGERS,
            ..Wsmousehw::default()
        };
        Ok((pad, hw))
    }
}

/// The decoder.
impl Elantech {
    /// `flags & flag`.
    fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// `ELANTECH_IS_CLICKPAD`.
    fn is_clickpad(&self) -> bool {
        self.fw_version & 0x1000 != 0
    }

    /// `sync`: whether `data` can be byte `at` of the packet `p`.
    pub(super) fn sync(&mut self, at: usize, p: Packet, data: u8) -> bool {
        match self.version {
            Version::V1 => self.sync_v1(at, data),
            Version::V2 => self.sync_v2(at, data),
            Version::V3 => self.sync_v3(at, data),
            Version::V4 => self.sync_v4(at, p, data),
        }
    }

    /// `proc`.
    pub(super) fn decode(&mut self, p: Packet, open: Open) -> Option<Report> {
        match self.version {
            Version::V1 => self.decode_v1(p),
            Version::V2 => self.decode_v2(p),
            Version::V3 => self.decode_v3(p),
            Version::V4 => self.decode_v4(p, open),
        }
    }

    /// `pms_sync_elantech_v1`: the first byte has the parity of the other three.
    fn sync_v1(&mut self, at: usize, data: u8) -> bool {
        if at == 0 {
            let (a, b) = ((data & 0x10) >> 4, (data & 0x20) >> 5);
            let (p1, p2) = if self.has(ELANTECH_F_HW_V1_OLD) {
                (b, a)
            } else {
                (a, b)
            };
            self.parity = [p1, p2, (data & 0x04) >> 2];
            return true;
        }
        let Some(&want) = self.parity.get(at - 1) else {
            return false;
        };
        // FW 0x20022 sends inverted parity bits on cold boot, returning to normal after suspend &
        // resume, so the parity check is disabled for this one.
        self.fw_version == 0x20022 || (data.count_ones() & 1 ^ 1) as u8 == want
    }

    /// `pms_sync_elantech_v2`.
    fn sync_v2(&mut self, at: usize, data: u8) -> bool {
        // Variants reporting pressure always have the same constant bits.
        if self.has(ELANTECH_F_REPORTS_PRESSURE) {
            return match at {
                0 => data & 0x0c == 0x04,
                3 => data & 0x0f == 0x02,
                _ => true,
            };
        }

        // For variants not reporting pressure, 1 and 3 finger touch packets have different constant bits
        // than 2 finger touch packets.
        let two = self.has(ELANTECH_F_2FINGER_PACKET);
        match (at, two) {
            (0, _) if data & 0xc0 == 0x80 => {
                let ok = data & 0x0c == 0x0c;
                if ok {
                    self.flags |= ELANTECH_F_2FINGER_PACKET;
                }
                ok
            }
            (0, _) => {
                let ok = data & 0x3c == 0x3c;
                if ok {
                    self.flags &= !ELANTECH_F_2FINGER_PACKET;
                }
                ok
            }
            (1 | 4, false) => data & 0xf0 == 0x00,
            (3, true) => data & 0x0e == 0x08,
            (3, false) => data & 0x3e == 0x38,
            _ => true,
        }
    }

    /// `pms_sync_elantech_v3`.
    fn sync_v3(&self, at: usize, data: u8) -> bool {
        match (at, self.has(ELANTECH_F_CRC_ENABLED)) {
            (0, false) => matches!(data & 0x0c, 0x04 | 0x0c),
            (3, true) => matches!(data & 0x09, 0x08 | 0x09),
            (3, false) => data & 0xcf == 0x02 || data & 0xce == 0x0c,
            _ => true,
        }
    }

    /// `elantech_packet_type`: extract the type bits from the fourth byte.
    fn packet_type(&self, b: u8) -> i32 {
        // This looks dubious, but in the "crc-enabled" format bit 2 may be set even in MOTION packets.
        if self.has(ELANTECH_F_TRACKPOINT) && b & 0x0f == 0x06 {
            ELANTECH_PKT_TRACKPOINT
        } else {
            i32::from(b & 0x03)
        }
    }

    /// `pms_sync_elantech_v4`.
    fn sync_v4(&self, at: usize, p: Packet, data: u8) -> bool {
        match at {
            0 => data & 0x08 == 0,
            3 => match self.packet_type(data) {
                ELANTECH_V4_PKT_STATUS | ELANTECH_V4_PKT_HEAD | ELANTECH_V4_PKT_MOTION => {
                    if self.has(ELANTECH_F_CRC_ENABLED) {
                        data & 0x08 == 0
                    } else {
                        data & 0x1c == 0x10
                    }
                }
                ELANTECH_PKT_TRACKPOINT => {
                    p[0] & 0xc8 == 0
                        && p[1] == (data & 0x10) << 3
                        && p[2] == (data & 0x20) << 2
                        && data ^ (p[0] & 0x30) == 0x36
                }
                _ => false,
            },
            _ => true,
        }
    }

    /// `pms_proc_elantech_v1`.
    fn decode_v1(&mut self, p: Packet) -> Option<Report> {
        let mut buttons = butmap(p[0] & 3);
        if self.has(ELANTECH_F_HAS_ROCKER) {
            if p[0] & 0x40 != 0 {
                buttons |= button(4); // up
            }
            if p[0] & 0x80 != 0 {
                buttons |= button(5); // down
            }
        }

        let w = if self.has(ELANTECH_F_HW_V1_OLD) {
            (p[1] >> 7) + (p[1] >> 4 & 3)
        } else {
            p[0] >> 6
        };

        // Firmwares 0x20022 and 0x20600 have a bug, position data in the first two reports for
        // single-touch contacts may be corrupt.
        if matches!(self.fw_version, 0x20022 | 0x20600) {
            if w != 1 {
                self.initial_pkt = 0;
            } else if self.initial_pkt < 2 {
                self.initial_pkt += 1;
                return None;
            }
        }

        // Hardware version 1 doesn't report pressure.
        let [_, p1, p2, p3, ..] = p.map(i32::from);
        let at = if w == 0 {
            [0; 3]
        } else {
            [
                (p1 & 0x0c) << 6 | p2,
                (p1 & 0x03) << 8 | p3,
                SYNAPTICS_PRESSURE,
            ]
        };
        Some(touch(buttons, at, w))
    }

    /// `pms_proc_elantech_v2`.
    fn decode_v2(&self, p: Packet) -> Option<Report> {
        if p == DEBOUNCE_V2 {
            return None;
        }
        let w = p[0] >> 6;
        let [p0, p1, p2, _, _, _] = p.map(i32::from);
        let at = match w {
            0 => [0; 3],
            2 => [
                ((p0 & 0x10) << 4 | p1) << 2,
                ((p0 & 0x20) << 3 | p2) << 2,
                SYNAPTICS_PRESSURE,
            ],
            _ => {
                let [x, y, z] = position(p);
                let pressure = self.has(ELANTECH_F_REPORTS_PRESSURE);
                [x, y, if pressure { z } else { SYNAPTICS_PRESSURE }]
            }
        };
        Some(touch(butmap(p[0] & 3), at, w))
    }

    /// `pms_proc_elantech_v3`.
    fn decode_v3(&mut self, p: Packet) -> Option<Report> {
        let w = p[0] >> 6;
        if w == 2 {
            // Two-finger touch causes two packets -- a head packet and a tail packet. We report a single
            // event and ignore the tail packet.
            let head = if self.has(ELANTECH_F_CRC_ENABLED) {
                p[3] & 0x09 == 0x08
            } else {
                p != DEBOUNCE_V3 && (p[0] & 0x0c == 0x04 || p[3] & 0xcf == 0x02)
            };
            if !head {
                return None;
            }
        }

        let [x, y, z] = position(p);
        // Prevent jumping cursor if pad isn't touched or reports garbage.
        let garbage =
            (x == 0 || y == 0 || x == self.max[0] || y == self.max[1]) && [x, y] != self.old;
        if w != 0 && !garbage {
            self.old = [x, y];
        }
        let [x, y] = self.old;
        Some(touch(butmap(p[0] & 3), [x, y, z], w))
    }

    /// `pms_proc_elantech_v4`.
    fn decode_v4(&mut self, p: Packet, open: Open) -> Option<Report> {
        // The slot in a byte's three high bits, if it is one.
        let slot = |b: u8| {
            let id = i32::from(b >> 5) - 1;
            (0..ELANTECH_MAX_FINGERS).contains(&id).then_some(id)
        };
        let signed = |b: u8| i32::from(b.cast_signed());
        let mut f = Fingers {
            buttons: butmap(p[0] & 3),
            ..Fingers::default()
        };

        match self.packet_type(p[3]) {
            ELANTECH_V4_PKT_STATUS => {
                let slots = p[1] & 0x1f;
                f.gone = u32::from(self.mt_slots & !slots);
                self.mt_slots = slots;
            }
            ELANTECH_V4_PKT_HEAD => f.contact = slot(p[3]).map(|id| (id, position(p))),
            ELANTECH_V4_PKT_MOTION => {
                let weight = if p[0] & 0x10 != 0 {
                    ELANTECH_V4_WEIGHT_VALUE
                } else {
                    1
                };
                f.moved = [[p[0], p[1], p[2]], [p[3], p[4], p[5]]].map(|[id, x, y]| {
                    slot(id).map(|id| (id, [weight * signed(x), weight * signed(y)]))
                });
            }
            ELANTECH_PKT_TRACKPOINT => {
                // This firmware misreport coordinates for trackpoint occasionally. Discard packets
                // outside of [-127, 127] range to prevent cursor jumps.
                if !open.has(Who::Secondary)
                    || p[4] == 0x80
                    || p[5] == 0x80
                    || p[1] >> 7 == p[4] >> 7
                    || p[2] >> 7 == p[5] >> 7
                {
                    return None;
                }
                let delta = |v: u8, sign: u8| i32::from(v) - 0x100 + (i32::from(sign) << 1);
                return Some(Report::Motion {
                    who: Who::Secondary,
                    buttons: butmap(p[0] & 7),
                    d: [delta(p[4], p[1]), delta(p[5], p[2]), 0],
                });
            }
            _ => return Some(Report::Unknown(p[3] & 0x1f)),
        }
        Some(Report::Fingers(f))
    }
}

/// X, Y and the pressure of a packet that has them in full.
fn position(p: Packet) -> [i32; 3] {
    let [_, p1, p2, _, p4, p5] = p.map(i32::from);
    [
        (p1 & 0x0f) << 8 | p2,
        (p4 & 0x0f) << 8 | p5,
        p1 & 0xf0 | (p4 & 0xf0) >> 4,
    ]
}

/// `WSMOUSE_TOUCH` of `w` fingers.
fn touch(buttons: u32, at: [i32; 3], w: u8) -> Report {
    Report::Touch {
        buttons,
        at,
        contacts: i32::from(w),
        width: None,
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The bytes that fit and the packets of the four versions, as tables of the C's cases, and pads of
    // each from the knock to the first packet.

    use std::vec::Vec;
    use std::{assert_eq, assert_ne, vec};

    use sysdefs::dev::wscons::io::{WSMOUSE_NATIVE, WSMOUSEIO_SETMODE};

    use super::*;
    use crate::dev::pckbc::pms::Protocol;
    use crate::dev::pckbc::pms::tests::{Ask, Mice, device, events, feed, noise};
    use crate::testutil::printf_count_here;

    fn pad(version: Version, flags: u8, fw_version: i32) -> Elantech {
        Elantech {
            version,
            flags,
            fw_version,
            ..Elantech::default()
        }
    }

    const NONE: Packet = [0; 6];

    fn some(buttons: u32, at: [i32; 3], w: u8) -> Option<Report> {
        Some(touch(buttons, at, w))
    }

    #[test]
    fn the_parity_of_version_1() {
        // The first byte has the parity bits of the others: an even number of bits has a 1.
        let mut e = pad(Version::V1, 0, 0x20000);
        assert!(e.sync(0, NONE, 0x14));
        assert_eq!(e.parity, [1, 0, 1]);
        for data in 0..=0xff_u8 {
            let even = data.count_ones() % 2 == 0;
            assert_eq!(e.sync(1, NONE, data), even, "{data:#x}");
            assert_eq!(e.sync(2, NONE, data), !even, "{data:#x}");
            assert_eq!(e.sync(3, NONE, data), even, "{data:#x}");
        }
        assert!(!e.sync(4, NONE, 0));
        // The older hardware has the first two the other way round.
        let mut old = pad(Version::V1, ELANTECH_F_HW_V1_OLD, 0x10000);
        assert!(old.sync(0, NONE, 0x10));
        assert_eq!(old.parity, [0, 1, 0]);
        // One firmware's are not looked at.
        let mut e = pad(Version::V1, 0, 0x20022);
        assert!(e.sync(0, NONE, 0));
        assert!((0..=0xff).all(|data| e.sync(1, NONE, data)));
    }

    #[test]
    fn version_1() {
        let known = pad(Version::V1, ELANTECH_F_HAS_ROCKER, 0x20000);
        let v1 = Protocol::Elantech(Version::V1);
        // Through the check of the bytes: 0D and 34 have three bits, 56 four. One that is wrong starts
        // again with the byte after it.
        let good = [0x45, 0x0d, 0x34, 0x56];
        let bytes = [0x45, 0x0c].into_iter().chain(good);
        assert_eq!(
            feed(v1, (None, None, Some(known)), bytes),
            [some(0b1001, [0x334, 0x156, SYNAPTICS_PRESSURE], 1)]
        );
        for (flags, p, want) in [
            (0, [0x82, 0, 0x34, 0x56], some(0b100, [0x34, 0x56, 30], 2)),
            (0, [0x02, 0x0f, 0x34, 0x56], some(0b100, [0; 3], 0)),
            (
                ELANTECH_F_HAS_ROCKER,
                [0x80, 0, 1, 1],
                some(0b1_0000, [1, 1, 30], 2),
            ),
            (
                ELANTECH_F_HW_V1_OLD,
                [0xc0, 0xa1, 1, 1],
                some(0, [1, 0x101, 30], 3),
            ),
        ] {
            let p = [p[0], p[1], p[2], p[3], 0xff, 0xff];
            let mut e = pad(Version::V1, flags, 0x20000);
            assert_eq!(e.decode(p, Open::BOTH), want, "{flags:#x} {p:x?}");
        }
        // Two firmwares get the first two reports of a finger wrong.
        for fw in [0x20022, 0x20600] {
            let mut e = pad(Version::V1, 0, fw);
            let mut say = |w: u8| e.decode([w << 6, 0, 1, 1, 0, 0], Open::BOTH).is_some();
            assert_eq!([1, 1, 1, 1].map(&mut say), [false, false, true, true]);
            assert_eq!([0, 1, 1, 1].map(&mut say), [true, false, false, true]);
        }
    }

    #[test]
    fn the_bytes_of_version_2() {
        let mut e = pad(Version::V2, ELANTECH_F_REPORTS_PRESSURE, 0);
        for data in 0..=0xff {
            assert_eq!(e.sync(0, NONE, data), data & 0x0c == 0x04, "{data:#x}");
            assert_eq!(e.sync(3, NONE, data), data & 0x0f == 0x02, "{data:#x}");
            assert!([1, 2, 4, 5].iter().all(|&at| e.sync(at, NONE, data)));
        }
        // Without pressure the first byte says how many fingers, and with it what fits after it.
        let mut e = pad(Version::V2, 0, 0);
        for (first, ok) in [(0x8c, [0xf0, 0x08]), (0x3c, [0x0f, 0x38])] {
            assert!(e.sync(0, NONE, first));
            assert_eq!(e.has(ELANTECH_F_2FINGER_PACKET), first == 0x8c);
            assert!(e.sync(1, NONE, ok[0]) && e.sync(4, NONE, ok[0]));
            assert!(e.sync(3, NONE, ok[1]) && e.sync(2, NONE, 0xff));
        }
        assert!(!e.sync(1, NONE, 0xf0) && !e.sync(4, NONE, 0x10));
        assert!(!e.sync(3, NONE, 0x08));
        // One that does not fit changes nothing.
        assert!(!e.sync(0, NONE, 0x80) && !e.sync(0, NONE, 0x0c));
        assert!(!e.has(ELANTECH_F_2FINGER_PACKET));
    }

    #[test]
    fn version_2() {
        let press = ELANTECH_F_REPORTS_PRESSURE;
        for (flags, p, want) in [
            (press, DEBOUNCE_V2, None),
            (
                press,
                [0x45, 0x51, 0x23, 0x02, 0x64, 0x56],
                some(1, [0x123, 0x456, 0x56], 1),
            ),
            (
                0,
                [0xfe, 0x01, 0x23, 0x38, 0x04, 0x56],
                some(0b100, [0x123, 0x456, 30], 3),
            ),
            // Two fingers have their own, coarser, coordinates.
            (
                press,
                [0xb4, 0xff, 0x81, 0x02, 0, 0],
                some(0, [0x7fc, 0x604, 30], 2),
            ),
            (
                press,
                [0x04, 0xff, 0xff, 0x02, 0xff, 0xff],
                some(0, [0; 3], 0),
            ),
        ] {
            let mut e = pad(Version::V2, flags, 0);
            assert_eq!(e.decode(p, Open::BOTH), want, "{p:x?}");
        }
    }

    #[test]
    fn the_bytes_of_version_3() {
        let mut e = pad(Version::V3, 0, 0);
        let mut crc = pad(Version::V3, ELANTECH_F_CRC_ENABLED, 0);
        for data in 0..=0xff {
            let ok = [0x04, 0x0c].contains(&(data & 0x0c));
            assert_eq!(e.sync(0, NONE, data), ok, "{data:#x}");
            let ok = data & 0xcf == 0x02 || data & 0xce == 0x0c;
            assert_eq!(e.sync(3, NONE, data), ok, "{data:#x}");
            assert!(crc.sync(0, NONE, data) && crc.sync(1, NONE, data));
            assert_eq!(crc.sync(3, NONE, data), data & 0x08 != 0, "{data:#x}");
        }
    }

    #[test]
    fn version_3() {
        let press = ELANTECH_F_REPORTS_PRESSURE;
        let mut e = Elantech {
            max: [0x400, 0x500],
            ..pad(Version::V3, press, 0)
        };
        let mut say = |p: Packet| e.decode(p, Open::BOTH);
        let one = [0x45, 0x51, 0x23, 0x02, 0x64, 0x56];
        assert_eq!(say(one), some(1, [0x123, 0x456, 0x56], 1));
        // Lifted, or at an edge that it was not at: where it was.
        let up = [0x04, 0, 0, 0x02, 0, 0];
        assert_eq!(say(up), some(0, [0x123, 0x456, 0], 0));
        let edge = [0x44, 0x54, 0x00, 0x02, 0x61, 0x11];
        assert_eq!(say(edge), some(0, [0x123, 0x456, 0x56], 1));
        // Two fingers: the head is told, the tail is not.
        let head = [0x84, 0x51, 0x24, 0x02, 0x64, 0x57];
        assert_eq!(say(head), some(0, [0x124, 0x457, 0x56], 2));
        assert_eq!(say([0x8c, 0x51, 0x25, 0x0c, 0x64, 0x58]), None);
        // Fingers 3, whose packet is not debounce's.
        assert_eq!(say(DEBOUNCE_V3), some(0, [0xfff, 0xfff, 0xff], 3));

        let crc = press | ELANTECH_F_CRC_ENABLED;
        let mut e = pad(Version::V3, crc, 0);
        for (b, head) in [(0x08, true), (0x09, false)] {
            let p = [0x80, 0x51, 0x24, b, 0x64, 0x57];
            assert_eq!(e.decode(p, Open::BOTH).is_some(), head, "{b:#x}");
        }
    }

    #[test]
    fn the_bytes_of_version_4() {
        let mut e = pad(Version::V4, 0, 0);
        let mut crc = pad(Version::V4, ELANTECH_F_CRC_ENABLED, 0);
        let mut stick = pad(Version::V4, ELANTECH_F_TRACKPOINT, 0);
        for data in 0..=0xff {
            assert_eq!(e.sync(0, NONE, data), data & 0x08 == 0, "{data:#x}");
            let known = data & 3 != 3;
            assert_eq!(
                e.sync(3, NONE, data),
                known && data & 0x1c == 0x10,
                "{data:#x}"
            );
            assert_eq!(
                crc.sync(3, NONE, data),
                known && data & 0x08 == 0,
                "{data:#x}"
            );
            assert!([1, 2, 4, 5].iter().all(|&at| e.sync(at, NONE, data)));
            let known = known && data & 0x0f != 6;
            assert_eq!(
                stick.sync(3, NONE, data),
                known && data & 0x1c == 0x10,
                "{data:#x}"
            );
        }
        // The trackpoint's has the signs of the two bytes before it, which the first byte has too, the
        // other way round.
        for data in [0x06, 0x16, 0x26, 0x36_u8] {
            let p = [
                data & 0x30 ^ 0x30,
                (data & 0x10) << 3,
                (data & 0x20) << 2,
                0,
                0,
                0,
            ];
            assert!(stick.sync(3, p, data) && !e.sync(3, p, data), "{data:#x}");
            for (at, wrong) in [
                (0, 0x08),
                (0, 0x10),
                (0, 0x20),
                (0, 0x40),
                (0, 0x80),
                (1, 0x80),
                (1, 0x01),
                (2, 0x80),
                (2, 0x01),
            ] {
                let mut p = p;
                p[at] ^= wrong;
                assert!(!stick.sync(3, p, data), "{data:#x} {p:x?}");
            }
        }
    }

    #[test]
    fn version_4() {
        let mut e = pad(Version::V4, ELANTECH_F_REPORTS_PRESSURE, 0);
        let mut say = |p: Packet| match e.decode(p, Open::BOTH) {
            Some(Report::Fingers(f)) => f,
            r => panic!("{r:?}"),
        };
        let nothing = Fingers::default();
        // Status: slots 0, 1 and 4 have a finger; then 1 alone; bits past the fifth are none.
        assert_eq!(say([0, 0x13, 0, 0x10, 0, 0]), nothing);
        assert_eq!(
            say([1, 0xe2, 0, 0x10, 0, 0]),
            Fingers {
                buttons: 1,
                gone: 0b1_0001,
                ..nothing
            }
        );
        // Head: byte 3 has the slot, from 1.
        for (b, slot) in [
            (0x11, None),
            (0x31, Some(0)),
            (0xb1, Some(4)),
            (0xd1, None),
            (0xf1, None),
        ] {
            assert_eq!(
                say([2, 0x51, 0x23, b, 0x64, 0x56]),
                Fingers {
                    buttons: 0b100,
                    contact: slot.map(|id| (id, [0x123, 0x456, 0x56])),
                    ..nothing
                },
                "{b:#x}"
            );
        }
        // Motion: two of them, five times as far with a bit.
        assert_eq!(
            say([0x20, 0x01, 0xff, 0x52, 0x80, 0x7f]).moved,
            [Some((0, [1, -1])), Some((1, [-128, 127]))]
        );
        assert_eq!(
            say([0x30, 0x80, 0x02, 0xf2, 1, 1]).moved,
            [Some((0, [-640, 10])), None]
        );
        // The one type that is none.
        assert_eq!(
            e.decode([0, 0, 0, 0x73, 0, 0], Open::BOTH),
            Some(Report::Unknown(0x13))
        );
    }

    #[test]
    fn the_trackpoint_of_version_4() {
        let mut e = pad(Version::V4, ELANTECH_F_TRACKPOINT, 0);
        let motion = |buttons, x, y| {
            Some(Report::Motion {
                who: Who::Secondary,
                buttons,
                d: [x, y, 0],
            })
        };
        for (p, want) in [
            // The sign is the other way round in its own byte.
            ([0x01, 0x80, 0x00, 0x26, 0x05, 0xfb], motion(1, 5, -5)),
            ([0x06, 0x80, 0x80, 0x36, 0x7f, 0x00], motion(6, 127, 0)),
            ([0x00, 0x00, 0x00, 0x06, 0x81, 0xff], motion(0, -127, -1)),
            // Out of its range.
            ([0x00, 0x00, 0x00, 0x06, 0x80, 0xff], None),
            ([0x00, 0x00, 0x00, 0x06, 0xff, 0x80], None),
            ([0x00, 0x80, 0x00, 0x26, 0x85, 0xfb], None),
            ([0x00, 0x80, 0x00, 0x26, 0x05, 0x7b], None),
        ] {
            assert_eq!(e.decode(p, Open::BOTH), want, "{p:x?}");
            assert_eq!(e.decode(p, Open::only(Who::Primary)), None);
        }
    }

    #[test]
    fn noise_is_only_noise() {
        for version in [Version::V1, Version::V2, Version::V3, Version::V4] {
            for flags in 0..0x40 {
                let known = pad(version, flags, 0x20022);
                let bytes = noise(u32::from(flags) + 1).take(4_000);
                for r in feed(
                    Protocol::Elantech(version),
                    (None, None, Some(known)),
                    bytes,
                ) {
                    match r {
                        Some(Report::Fingers(f)) => {
                            let ids = f.moved.into_iter().flatten().map(|m| m.0);
                            assert!(f.gone < 1 << 5);
                            assert!(
                                ids.chain(f.contact.map(|c| c.0))
                                    .all(|id| (0..5).contains(&id))
                            );
                        }
                        Some(Report::Touch { at: [x, y, z], .. }) => {
                            assert!([x, y].iter().all(|v| (0..0x1000).contains(v)));
                            assert!((0..0x100).contains(&z));
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    /// A pad of firmware `fw` that answers `caps`, `id` and `sample`.
    fn elantech(
        fw: [u8; 3],
        caps: [u8; 3],
        id: [u8; 3],
        sample: [u8; 3],
    ) -> impl FnMut(Ask) -> [u8; 3] {
        move |q| match q {
            Ask::Scale11 => [0x3c, 0x03, 0xc8],
            Ask::Query(0) => id,
            Ask::Query(1) => fw,
            Ask::Query(2) => caps,
            Ask::Query(3) => sample,
            Ask::Query(0x10) => [0x04, 0, 0],
            _ => [0; 3],
        }
    }

    #[test]
    fn the_surface_of_each_firmware() {
        use Version::{V1, V2, V3, V4};
        const CAPS: [u8; 3] = [0, 20, 12];
        const ID: [u8; 3] = [0x21, 0x23, 0x45];
        const DPI: [u8; 3] = [0, 0x10, 0];
        for (fw, id, version, max, name) in [
            (
                [2, 0, 0],
                ID,
                V1,
                (544, 352),
                "Touchpad, version 1, firmware 0x20000",
            ),
            (
                [2, 0, 0x30],
                ID,
                V2,
                (1152, 768),
                "Touchpad, version 2, firmware 0x20030",
            ),
            (
                [2, 8, 0x50],
                ID,
                V2,
                (1216, 704),
                "Touchpad, version 2, firmware 0x20850",
            ),
            (
                [4, 2, 0x16],
                ID,
                V2,
                (819, 405),
                "Touchpad, version 2, firmware 0x40216",
            ),
            (
                [4, 2, 0x19],
                ID,
                V2,
                (900, 500),
                "Touchpad, version 2, firmware 0x40219",
            ),
            (
                [4, 3, 0],
                ID,
                V2,
                (1152, 640),
                "Touchpad, version 2, firmware 0x40300",
            ),
            (
                [0x14, 0, 0],
                DPI,
                V2,
                (360, 150),
                "Touchpad, version 2, firmware 0x140000",
            ),
            (
                [0x45, 0, 0],
                ID,
                V3,
                (0x123, 0x245),
                "Touchpad, version 3, firmware 0x450000",
            ),
            (
                [0x46, 0x10, 0],
                ID,
                V4,
                (0x123, 0x245),
                "Clickpad, version 4, firmware 0x461000",
            ),
        ] {
            let p = Mice::new(device(0, elantech(fw, CAPS, id, [0, 40, 30])));
            assert_eq!(p.protocol(), Protocol::Elantech(version), "{name}");
            let hw = p.hw();
            assert_eq!((hw.x_max, hw.y_max), max, "{name}");
            assert_eq!(hw.type_, WSMOUSE_TYPE_ELANTECH as i32);
            assert_eq!(hw.mt_slots, if version == V4 { 5 } else { 0 });
            let line = std::format!("pms0: Elantech {name}\n");
            assert_eq!(printf_count_here(&line), 1, "{line}");
        }
    }

    #[test]
    fn a_clickpad_with_a_trackpoint() {
        let caps = [ELANTECH_CAP_TRACKPOINT, 20, 12];
        let answer = elantech([0x46, 0x10, 0], caps, [0x21, 0x23, 0x45], [0; 3]);
        let p = Mice::new(device(0, answer));
        assert_eq!(p.hw().hw_type, WSMOUSEHW_CLICKPAD);
        p.heard();
        let pad = p.open(Who::Primary);
        let stick = p.open(Who::Secondary);
        assert_eq!(
            p.heard(),
            [
                0xff, 0xf5, 0xe6, 0xe6, 0xe6, 0xe9, // the knock
                0xf8, 0, 0xf8, 7, 0xf8, 0, 0xf8, 1, 0xe6, // absolute mode
                0xf4
            ]
        );
        assert_eq!(
            p.ioctl(WSMOUSEIO_SETMODE, &mut WSMOUSE_NATIVE.to_ne_bytes()),
            Ok(true)
        );
        p.say(&[0x21, 0x80, 0x00, 0x16, 0x05, 0xfb]);
        assert_eq!(events(&stick).len(), 3, "a button and two deltas");
        assert_eq!(events(&pad), []);
        p.say(&[
            0x00, 0x01, 0, 0x10, 0, 0, 0x00, 0x51, 0x23, 0x31, 0x61, 0x56,
        ]);
        assert!(!events(&pad).is_empty());
    }

    /// `answer`, but the byte `cmd` is asked for again `n` times, where `when` says so of what came
    /// before it.
    fn refuses(
        mut answer: crate::dev::ic::pckbc::testkbc::Answer,
        cmd: u8,
        mut n: usize,
        when: &'static [u8],
    ) -> crate::dev::ic::pckbc::testkbc::Answer {
        let mut said = Vec::new();
        std::boxed::Box::new(move |slot, b| {
            if b == cmd && n > 0 && said.ends_with(when) {
                n -= 1;
                return vec![0xfe];
            }
            said.push(b);
            answer(slot, b)
        })
    }

    /// Register 10 as a special command asks for it.
    const REG10: &[u8] = &[0xe8, 0, 0xe8, 1, 0xe8, 0, 0xe8, 0];

    #[test]
    fn a_register_that_is_read_back_late() {
        let answer = || device(0, elantech([2, 0, 0], [0, 20, 12], [0; 3], [0; 3]));
        let v1 = Protocol::Elantech(Version::V1);
        let p = Mice::new(refuses(answer(), PMS_SEND_DEV_STATUS, 7, REG10));
        assert_eq!(p.protocol(), v1);
        drop(p);
        let p = Mice::new(refuses(answer(), PMS_SEND_DEV_STATUS, 1_000, REG10));
        assert_ne!(p.protocol(), v1);
    }

    #[test]
    fn a_pad_of_one_version_is_not_another() {
        let of4 = || elantech([0x46, 0x10, 0], [0, 20, 12], [0x21, 0x23, 0x45], [0; 3]);
        let p = Mice::new(device(PMS_INTELLI_ID, of4()));
        assert_eq!(p.protocol(), Protocol::Elantech(Version::V4));
        // It answers the knock, and takes none of its commands.
        p.m.kbc().answer = refuses(
            device(PMS_INTELLI_ID, of4()),
            ELANTECH_PS2_CUSTOM_COMMAND,
            usize::MAX,
            &[],
        );
        p.heard();
        let _ws = p.open(Who::Primary);
        assert_eq!(p.protocol(), Protocol::Intelli);
        let heard = p.heard();
        let write = [0xe8, 0, 0xe8, 1, 0xe8, 0, 0xe8, 1];
        assert!(!heard.windows(8).any(|w| w == write), "no register written");
    }
}
/* </TESTS> */
