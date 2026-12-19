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
 * Copyright (c) 2005 Jordan Hargrave
 * All rights reserved.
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHORS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHORS OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! ipmi(4)'s definitions: `dev/ipmivar.h`. The interface types (KCS, SMIC, BT and SSIF), the
//! interface layer ([`IpmiIf`]), a command ([`IpmiCmd`]) and the bytes one exchange works in
//! ([`IpmiXfer`]), the watchdog bits, the BMC's network functions and commands, and the two
//! sensor data record layouts the driver reads, as bounded views over a record's bytes.
//!
//! Upstream: sys/dev/ipmivar.h @ 3ce1f3f79392
//! LZ: sys/dev/ipmivar.rs@e8249449d905
//!
//! ## Deviations
//! - `struct sdrtype1`/`sdrtype2` are views over a record's bytes ([`Sdrtype1`],
//!   [`Sdrtype2`]) whose members read 0 past a short record, where the C reads past the
//!   buffer it allocated (`docs/OPENBSD_BUGS.md` 1703's family) (LZ's, as a zero-filled
//!   copy).
//! - `struct ipmi_iowait`'s `v` member, never used by the C, is left out (LZ's).
//!
//! ## Redesign
//! - `struct ipmi_if`, LZ's table of function pointers generic over its `IpmiBmc` softc, is
//!   the trait [`IpmiIf`] (decision 46: three implementers here, KCS, SMIC and BT, and SSIF's
//!   `ipmi_i2c.c` outside), whose methods take the registers ([`super::ipmi::Regs`]) and the
//!   exchange's bytes ([`IpmiXfer`]) instead of the softc: the interface layer reaches
//!   nothing else of the device. `ipmi_get_if` answers `&'static dyn IpmiIf`.
//! - `struct ipmi_cmd` is [`IpmiCmd`], plain data by value: no `c_sc` (the core is the
//!   caller's argument) and no `c_data` (the data is a slice beside it, which
//!   `ipmi_cmd_wait` copies into the waiter it hands the task queue); the lengths are
//!   `usize`; `c_ccode` stays an `i32` set to -1 for "no answer".
//! - `struct ipmi_softc`, `struct ipmi_thread` and `sc_ioctl` are the kernel's `IpmiCore`
//!   (`super::ipmi`): a counted block the fronts' softcs hold, with its locks owning what they
//!   guard; LZ's zeroed `#[repr(C)]` softc and its `unsafe impl Softc` go.
//! - `struct ipmi_attach_args` is `super::ipmi::IpmiAttach`, with the fields an arm64 front
//!   fills (the x86 half's `iaa_iot`/`iaa_memt` tags are N10's).
//! - `struct sdrhdr`, `sdrtype1` and `sdrtype2`: LZ's `#[repr(C, packed)]` copies read with an
//!   `unsafe` unaligned load become views whose members read one byte, or two little-endian,
//!   at the C's offsets (checked against `offsetof` in the tests).

use super::ipmi::Regs;
use sysdefs::base::errno::Errno;
use sysdefs::dev::ipmi::IPMI_MAX_RX;

/// `IPMI_IF_KCS`: Keyboard Controller Style.
pub const IPMI_IF_KCS: i32 = 1;
/// `IPMI_IF_SMIC`: Server Management Interface Chip.
pub const IPMI_IF_SMIC: i32 = 2;
/// `IPMI_IF_BT`: Block Transfer.
pub const IPMI_IF_BT: i32 = 3;
/// `IPMI_IF_SSIF`: SMBus System Interface.
pub const IPMI_IF_SSIF: i32 = 4;

/// `IPMI_IF_KCS_NREGS`.
pub const IPMI_IF_KCS_NREGS: usize = 2;
/// `IPMI_IF_SMIC_NREGS`.
pub const IPMI_IF_SMIC_NREGS: usize = 3;
/// `IPMI_IF_BT_NREGS`.
pub const IPMI_IF_BT_NREGS: usize = 3;

/// `IPMI_WDOG_DONTSTOP`: don't stop the timer when setting it.
pub const IPMI_WDOG_DONTSTOP: u8 = 0x40;

/// `IPMI_WDOG_MASK`: the timeout action bits.
pub const IPMI_WDOG_MASK: u8 = 0x03;
/// `IPMI_WDOG_DISABLED`.
pub const IPMI_WDOG_DISABLED: u8 = 0x00;
/// `IPMI_WDOG_REBOOT`.
pub const IPMI_WDOG_REBOOT: u8 = 0x01;
/// `IPMI_WDOG_PWROFF`.
pub const IPMI_WDOG_PWROFF: u8 = 0x02;
/// `IPMI_WDOG_PWRCYCLE`.
pub const IPMI_WDOG_PWRCYCLE: u8 = 0x03;

/// `IPMI_WDOG_PRE_DISABLED`.
pub const IPMI_WDOG_PRE_DISABLED: u8 = 0x00;
/// `IPMI_WDOG_PRE_SMI`.
pub const IPMI_WDOG_PRE_SMI: u8 = 0x01;
/// `IPMI_WDOG_PRE_NMI`.
pub const IPMI_WDOG_PRE_NMI: u8 = 0x02;
/// `IPMI_WDOG_PRE_INTERRUPT`.
pub const IPMI_WDOG_PRE_INTERRUPT: u8 = 0x03;

/// `IPMI_SET_WDOG_TIMER`: byte of Set Watchdog Timer: timer use.
pub const IPMI_SET_WDOG_TIMER: usize = 0;
/// `IPMI_SET_WDOG_ACTION`: timer actions.
pub const IPMI_SET_WDOG_ACTION: usize = 1;
/// `IPMI_SET_WDOG_PRETIMO`: pre-timeout interval.
pub const IPMI_SET_WDOG_PRETIMO: usize = 2;
/// `IPMI_SET_WDOG_FLAGS`: timer use expiration flags clear.
pub const IPMI_SET_WDOG_FLAGS: usize = 3;
/// `IPMI_SET_WDOG_TIMOL`: initial countdown, low byte.
pub const IPMI_SET_WDOG_TIMOL: usize = 4;
/// `IPMI_SET_WDOG_TIMOM`: initial countdown, high byte.
pub const IPMI_SET_WDOG_TIMOM: usize = 5;
/// `IPMI_SET_WDOG_MAX`: the request's length.
pub const IPMI_SET_WDOG_MAX: usize = 6;

/// `IPMI_GET_WDOG_TIMER`.
pub const IPMI_GET_WDOG_TIMER: usize = IPMI_SET_WDOG_TIMER;
/// `IPMI_GET_WDOG_ACTION`.
pub const IPMI_GET_WDOG_ACTION: usize = IPMI_SET_WDOG_ACTION;
/// `IPMI_GET_WDOG_PRETIMO`.
pub const IPMI_GET_WDOG_PRETIMO: usize = IPMI_SET_WDOG_PRETIMO;
/// `IPMI_GET_WDOG_FLAGS`.
pub const IPMI_GET_WDOG_FLAGS: usize = IPMI_SET_WDOG_FLAGS;
/// `IPMI_GET_WDOG_TIMOL`.
pub const IPMI_GET_WDOG_TIMOL: usize = IPMI_SET_WDOG_TIMOL;
/// `IPMI_GET_WDOG_TIMOM`.
pub const IPMI_GET_WDOG_TIMOM: usize = IPMI_SET_WDOG_TIMOM;
/// `IPMI_GET_WDOG_PRECDL`: present countdown, low byte.
pub const IPMI_GET_WDOG_PRECDL: usize = 6;
/// `IPMI_GET_WDOG_PRECDM`: present countdown, high byte.
pub const IPMI_GET_WDOG_PRECDM: usize = 7;
/// `IPMI_GET_WDOG_MAX`: the response's length.
pub const IPMI_GET_WDOG_MAX: usize = 8;

/// `IPMI_MSG_NFLN`: KCS/SMIC message byte: network function and LUN.
pub const IPMI_MSG_NFLN: usize = 0;
/// `IPMI_MSG_CMD`: the command.
pub const IPMI_MSG_CMD: usize = 1;
/// `IPMI_MSG_CCODE`: a response's completion code.
pub const IPMI_MSG_CCODE: usize = 2;
/// `IPMI_MSG_DATASND`: where a request's data starts.
pub const IPMI_MSG_DATASND: usize = 2;
/// `IPMI_MSG_DATARCV`: where a response's data starts.
pub const IPMI_MSG_DATARCV: usize = 3;

/// `APP_NETFN`: application requests.
pub const APP_NETFN: i32 = 0x06;
/// `APP_GET_DEVICE_ID`.
pub const APP_GET_DEVICE_ID: i32 = 0x01;
/// `APP_RESET_WATCHDOG`.
pub const APP_RESET_WATCHDOG: i32 = 0x22;
/// `APP_SET_WATCHDOG_TIMER`.
pub const APP_SET_WATCHDOG_TIMER: i32 = 0x24;
/// `APP_GET_WATCHDOG_TIMER`.
pub const APP_GET_WATCHDOG_TIMER: i32 = 0x25;
/// `APP_GET_SYSTEM_INTERFACE_CAPS`.
pub const APP_GET_SYSTEM_INTERFACE_CAPS: i32 = 0x57;

/// `TRANSPORT_NETFN`.
pub const TRANSPORT_NETFN: i32 = 0xC;
/// `BRIDGE_NETFN`.
pub const BRIDGE_NETFN: i32 = 0x2;

/// `STORAGE_NETFN`: storage requests.
pub const STORAGE_NETFN: i32 = 0x0A;
/// `STORAGE_GET_FRU_INV_AREA`.
pub const STORAGE_GET_FRU_INV_AREA: i32 = 0x10;
/// `STORAGE_READ_FRU_DATA`.
pub const STORAGE_READ_FRU_DATA: i32 = 0x11;
/// `STORAGE_RESERVE_SDR`.
pub const STORAGE_RESERVE_SDR: i32 = 0x22;
/// `STORAGE_GET_SDR`.
pub const STORAGE_GET_SDR: i32 = 0x23;
/// `STORAGE_ADD_SDR`.
pub const STORAGE_ADD_SDR: i32 = 0x24;
/// `STORAGE_ADD_PARTIAL_SDR`.
pub const STORAGE_ADD_PARTIAL_SDR: i32 = 0x25;
/// `STORAGE_DELETE_SDR`.
pub const STORAGE_DELETE_SDR: i32 = 0x26;
/// `STORAGE_RESERVE_SEL`.
pub const STORAGE_RESERVE_SEL: i32 = 0x42;
/// `STORAGE_GET_SEL`.
pub const STORAGE_GET_SEL: i32 = 0x43;
/// `STORAGE_ADD_SEL`.
pub const STORAGE_ADD_SEL: i32 = 0x44;
/// `STORAGE_ADD_PARTIAL_SEL`.
pub const STORAGE_ADD_PARTIAL_SEL: i32 = 0x45;
/// `STORAGE_DELETE_SEL`.
pub const STORAGE_DELETE_SEL: i32 = 0x46;

/// `SE_NETFN`: sensor/event requests.
pub const SE_NETFN: i32 = 0x04;
/// `SE_GET_SDR_INFO`.
pub const SE_GET_SDR_INFO: i32 = 0x20;
/// `SE_GET_SDR`.
pub const SE_GET_SDR: i32 = 0x21;
/// `SE_RESERVE_SDR`.
pub const SE_RESERVE_SDR: i32 = 0x22;
/// `SE_GET_SENSOR_FACTOR`.
pub const SE_GET_SENSOR_FACTOR: i32 = 0x23;
/// `SE_SET_SENSOR_HYSTERESIS`.
pub const SE_SET_SENSOR_HYSTERESIS: i32 = 0x24;
/// `SE_GET_SENSOR_HYSTERESIS`.
pub const SE_GET_SENSOR_HYSTERESIS: i32 = 0x25;
/// `SE_SET_SENSOR_THRESHOLD`.
pub const SE_SET_SENSOR_THRESHOLD: i32 = 0x26;
/// `SE_GET_SENSOR_THRESHOLD`.
pub const SE_GET_SENSOR_THRESHOLD: i32 = 0x27;
/// `SE_SET_SENSOR_EVENT_ENABLE`.
pub const SE_SET_SENSOR_EVENT_ENABLE: i32 = 0x28;
/// `SE_GET_SENSOR_EVENT_ENABLE`.
pub const SE_GET_SENSOR_EVENT_ENABLE: i32 = 0x29;
/// `SE_REARM_SENSOR_EVENTS`.
pub const SE_REARM_SENSOR_EVENTS: i32 = 0x2A;
/// `SE_GET_SENSOR_EVENT_STATUS`.
pub const SE_GET_SENSOR_EVENT_STATUS: i32 = 0x2B;
/// `SE_GET_SENSOR_READING`.
pub const SE_GET_SENSOR_READING: i32 = 0x2D;
/// `SE_SET_SENSOR_TYPE`.
pub const SE_SET_SENSOR_TYPE: i32 = 0x2E;
/// `SE_GET_SENSOR_TYPE`.
pub const SE_GET_SENSOR_TYPE: i32 = 0x2F;

/// `offsetof(struct sdrtype1, name)`: where a full sensor record's name starts.
pub const SDRTYPE1_NAME: usize = 48;
/// `offsetof(struct sdrtype2, name)`: where a compact sensor record's name starts.
pub const SDRTYPE2_NAME: usize = 32;

/// `struct ipmi_iowait`: a register to poll until the bits of `mask` read `value`.
#[derive(Clone, Copy)]
pub struct IpmiIowait {
    /// `offset`: the register.
    pub offset: usize,
    /// `mask`.
    pub mask: u8,
    /// `value`.
    pub value: u8,
    /// `lbl`: the wait's name (the C's debug prints).
    pub lbl: &'static str,
}

/// `sc_btseq` and `sc_buf`: the bytes of one exchange with the BMC, a message built into
/// `sc_buf` and its response read back into it.
pub struct IpmiXfer {
    /// `sc_btseq`: the BT interface's next sequence number.
    pub sc_btseq: u8,
    /// `sc_buf[IPMI_MAX_RX + 16]`.
    pub sc_buf: [u8; IPMI_MAX_RX + 16],
}

impl IpmiXfer {
    /// A zeroed exchange.
    pub const fn new() -> Self {
        Self {
            sc_btseq: 0,
            sc_buf: [0; IPMI_MAX_RX + 16],
        }
    }
}

impl Default for IpmiXfer {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct ipmi_if`: an interface's register protocol. `-1` of the C is `Err(EIO)`.
pub trait IpmiIf: Sync {
    /// `name`.
    fn name(&self) -> &'static str;
    /// `nregs`: the registers the interface maps, `iospacing` apart.
    fn nregs(&self) -> usize;
    /// `datasnd`: where a request's data starts in the message.
    fn datasnd(&self) -> usize;
    /// `datarcv`: where a response's data starts in the message.
    fn datarcv(&self) -> usize;
    /// `buildmsg(c)`: the message's header and the `c_txlen` bytes of `data` into
    /// `x.sc_buf`; `data` holds them (`ipmi_sendcmd` checks it).
    fn buildmsg(&self, x: &mut IpmiXfer, c: &IpmiCmd, data: &[u8]);
    /// `sendmsg(c)`: sends the `len` bytes of `x.sc_buf`.
    fn sendmsg(&self, r: &Regs, x: &mut IpmiXfer, len: usize) -> Result<(), Errno>;
    /// `recvmsg(c)`: receives a response of at most `maxlen` bytes into `x.sc_buf`; its
    /// length (`c_rxlen`).
    fn recvmsg(&self, r: &Regs, x: &mut IpmiXfer, maxlen: usize) -> Result<usize, Errno>;
    /// `reset(sc)`.
    fn reset(&self, r: &Regs) -> Result<(), Errno>;
    /// `probe(sc)`: 0, or the interface's error (KCS: 1 in its error state).
    fn probe(&self, r: &Regs) -> i32;
}

/// `struct ipmi_cmd` without its softc and its data (see the module's redesign): the
/// responder, the network function, the command and the lengths.
#[derive(Clone, Copy, Debug, Default)]
pub struct IpmiCmd {
    /// `c_rssa`: the responder's slave address.
    pub c_rssa: i32,
    /// `c_rslun`: the responder's LUN.
    pub c_rslun: i32,
    /// `c_netfn`.
    pub c_netfn: i32,
    /// `c_cmd`.
    pub c_cmd: i32,
    /// `c_txlen`: the request's data bytes.
    pub c_txlen: usize,
    /// `c_maxrxlen`: the most response data bytes the caller takes.
    pub c_maxrxlen: usize,
    /// `c_rxlen`: the response data bytes received.
    pub c_rxlen: usize,
    /// `c_ccode`: the completion code, -1 for none.
    pub c_ccode: i32,
}

/// `struct sdrhdr` of a record's bytes.
#[derive(Clone, Copy)]
pub struct Sdrhdr<'a>(pub &'a [u8]);

impl Sdrhdr<'_> {
    /// `record_id`.
    pub fn record_id(&self) -> u16 {
        u16::from_le_bytes([sdr_byte(self.0, 0), sdr_byte(self.0, 1)])
    }
    /// `sdr_version`.
    pub fn sdr_version(&self) -> u8 {
        sdr_byte(self.0, 2)
    }
    /// `record_type`.
    pub fn record_type(&self) -> u8 {
        sdr_byte(self.0, 3)
    }
    /// `record_length`: the bytes after the header.
    pub fn record_length(&self) -> u8 {
        sdr_byte(self.0, 4)
    }
}

/// `sizeof(struct sdrhdr)`.
pub const SDRHDR_SIZE: usize = 5;

/// The byte at `off` of a record, 0 past its end.
fn sdr_byte(sdr: &[u8], off: usize) -> u8 {
    sdr.get(off).copied().unwrap_or(0)
}

/// Defines a view's one-byte members, each at its `offsetof`.
macro_rules! sdr_members {
    ($view:ident { $($(#[$doc:meta])* $name:ident: $off:expr,)* }) => {
        impl $view<'_> {
            /// The record's header.
            pub fn sdrhdr(&self) -> Sdrhdr<'_> {
                Sdrhdr(self.0)
            }
            $(
                $(#[$doc])*
                pub fn $name(&self) -> u8 {
                    sdr_byte(self.0, $off)
                }
            )*
        }
    };
}

/// `struct sdrtype1`: a full sensor record (threshold sensors with conversion factors).
#[derive(Clone, Copy)]
pub struct Sdrtype1<'a>(pub &'a [u8]);

sdr_members!(Sdrtype1 {
    /// `owner_id`.
    owner_id: 5,
    /// `owner_lun`.
    owner_lun: 6,
    /// `sensor_num`.
    sensor_num: 7,
    /// `entity_id`.
    entity_id: 8,
    /// `entity_instance`.
    entity_instance: 9,
    /// `sensor_type`.
    sensor_type: 12,
    /// `event_code`.
    event_code: 13,
    /// `units1`.
    units1: 20,
    /// `units2`.
    units2: 21,
    /// `linear`.
    linear: 23,
    /// `m`.
    m: 24,
    /// `m_tolerance`.
    m_tolerance: 25,
    /// `b`.
    b: 26,
    /// `b_accuracy`.
    b_accuracy: 27,
    /// `rbexp`.
    rbexp: 29,
    /// `typelen`.
    typelen: 47,
});

/// `struct sdrtype2`: a compact sensor record (a group of discrete sensors sharing one
/// record).
#[derive(Clone, Copy)]
pub struct Sdrtype2<'a>(pub &'a [u8]);

sdr_members!(Sdrtype2 {
    /// `owner_id`.
    owner_id: 5,
    /// `owner_lun`.
    owner_lun: 6,
    /// `sensor_num`.
    sensor_num: 7,
    /// `entity_id`.
    entity_id: 8,
    /// `entity_instance`.
    entity_instance: 9,
    /// `sensor_type`.
    sensor_type: 12,
    /// `event_code`.
    event_code: 13,
    /// `units1`.
    units1: 20,
    /// `units2`.
    units2: 21,
    /// `share1`: the sensors the record describes in its low four bits.
    share1: 23,
    /// `share2`: the first instance number in its low seven bits.
    share2: 24,
    /// `typelen`.
    typelen: 31,
});
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The views' offsets against the C's layouts (written out as packed structs here, as
    // ipmivar.h declares them), and the zero past a short record.

    use super::*;

    #[repr(C, packed)]
    struct CSdrhdr {
        record_id: u16,
        sdr_version: u8,
        record_type: u8,
        record_length: u8,
    }

    #[repr(C, packed)]
    struct CSdrtype1 {
        sdrhdr: CSdrhdr,
        owner_id: u8,
        owner_lun: u8,
        sensor_num: u8,
        entity_id: u8,
        entity_instance: u8,
        sensor_init: u8,
        sensor_caps: u8,
        sensor_type: u8,
        event_code: u8,
        trigger_mask: u16,
        reading_mask: u16,
        settable_mask: u16,
        units1: u8,
        units2: u8,
        units3: u8,
        linear: u8,
        m: u8,
        m_tolerance: u8,
        b: u8,
        b_accuracy: u8,
        accuracyexp: u8,
        rbexp: u8,
        analogchars: u8,
        nominalreading: u8,
        normalmax: u8,
        normalmin: u8,
        sensormax: u8,
        sensormin: u8,
        uppernr: u8,
        upperc: u8,
        uppernc: u8,
        lowernr: u8,
        lowerc: u8,
        lowernc: u8,
        physt: u8,
        nhyst: u8,
        resvd: [u8; 2],
        oem: u8,
        typelen: u8,
        name: [u8; 1],
    }

    #[repr(C, packed)]
    struct CSdrtype2 {
        sdrhdr: CSdrhdr,
        owner_id: u8,
        owner_lun: u8,
        sensor_num: u8,
        entity_id: u8,
        entity_instance: u8,
        sensor_init: u8,
        sensor_caps: u8,
        sensor_type: u8,
        event_code: u8,
        trigger_mask: u16,
        reading_mask: u16,
        set_mask: u16,
        units1: u8,
        units2: u8,
        units3: u8,
        share1: u8,
        share2: u8,
        physt: u8,
        nhyst: u8,
        resvd: [u8; 3],
        oem: u8,
        typelen: u8,
        name: [u8; 1],
    }

    #[test]
    fn views_read_at_the_c_offsets() {
        use core::mem::offset_of;
        // Each byte its own offset, so a member reads where it sits.
        let rec: [u8; 64] = core::array::from_fn(|i| i as u8);
        let t1 = Sdrtype1(&rec);
        let o1 = [
            (t1.owner_id(), offset_of!(CSdrtype1, owner_id)),
            (t1.owner_lun(), offset_of!(CSdrtype1, owner_lun)),
            (t1.sensor_num(), offset_of!(CSdrtype1, sensor_num)),
            (t1.entity_id(), offset_of!(CSdrtype1, entity_id)),
            (t1.entity_instance(), offset_of!(CSdrtype1, entity_instance)),
            (t1.sensor_type(), offset_of!(CSdrtype1, sensor_type)),
            (t1.event_code(), offset_of!(CSdrtype1, event_code)),
            (t1.units1(), offset_of!(CSdrtype1, units1)),
            (t1.units2(), offset_of!(CSdrtype1, units2)),
            (t1.linear(), offset_of!(CSdrtype1, linear)),
            (t1.m(), offset_of!(CSdrtype1, m)),
            (t1.m_tolerance(), offset_of!(CSdrtype1, m_tolerance)),
            (t1.b(), offset_of!(CSdrtype1, b)),
            (t1.b_accuracy(), offset_of!(CSdrtype1, b_accuracy)),
            (t1.rbexp(), offset_of!(CSdrtype1, rbexp)),
            (t1.typelen(), offset_of!(CSdrtype1, typelen)),
        ];
        for (got, off) in o1 {
            assert_eq!(usize::from(got), off);
        }
        assert_eq!(offset_of!(CSdrtype1, name), SDRTYPE1_NAME);

        let t2 = Sdrtype2(&rec);
        let o2 = [
            (t2.owner_id(), offset_of!(CSdrtype2, owner_id)),
            (t2.sensor_num(), offset_of!(CSdrtype2, sensor_num)),
            (t2.entity_id(), offset_of!(CSdrtype2, entity_id)),
            (t2.sensor_type(), offset_of!(CSdrtype2, sensor_type)),
            (t2.event_code(), offset_of!(CSdrtype2, event_code)),
            (t2.units1(), offset_of!(CSdrtype2, units1)),
            (t2.units2(), offset_of!(CSdrtype2, units2)),
            (t2.share1(), offset_of!(CSdrtype2, share1)),
            (t2.share2(), offset_of!(CSdrtype2, share2)),
            (t2.typelen(), offset_of!(CSdrtype2, typelen)),
        ];
        for (got, off) in o2 {
            assert_eq!(usize::from(got), off);
        }
        assert_eq!(offset_of!(CSdrtype2, name), SDRTYPE2_NAME);

        let h = Sdrhdr(&rec);
        assert_eq!(h.record_id(), 0x0100);
        assert_eq!(
            usize::from(h.record_type()),
            offset_of!(CSdrhdr, record_type)
        );
        assert_eq!(
            usize::from(h.record_length()),
            offset_of!(CSdrhdr, record_length)
        );
        assert_eq!(
            usize::from(h.sdr_version()),
            offset_of!(CSdrhdr, sdr_version)
        );
        assert_eq!(core::mem::size_of::<CSdrhdr>(), SDRHDR_SIZE);
    }

    #[test]
    fn a_short_record_reads_zero() {
        let rec = [1u8, 2, 3, 4, 5, 6];
        let t1 = Sdrtype1(&rec);
        assert_eq!(t1.owner_id(), 6);
        assert_eq!(t1.owner_lun(), 0);
        assert_eq!(t1.typelen(), 0);
        assert_eq!(Sdrhdr(&[7]).record_id(), 7);
        assert_eq!(IpmiCmd::default().c_ccode, 0);
    }
}
/* </TESTS> */
