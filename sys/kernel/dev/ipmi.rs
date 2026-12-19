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
 * Copyright (c) 2015 Masao Uebayashi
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
 */
/*-
 * Copyright (c) 2006 IronPort Systems Inc. <ambrisko@ironport.com>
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 * $FreeBSD$
 */
/* </LICENSES> */

/* <CODE> */
//! ipmi(4): `dev/ipmi.c` with its user interface `dev/ipmi.h`. The Intelligent Platform
//! Management Interface driver talks to the machine's baseboard management controller
//! (BMC) over one of three system interfaces, polled: KCS (two byte-wide registers with a
//! handshake per byte), SMIC (three registers, a control-code protocol) and BT (a block
//! transfer with a sequence number).
//!
//! Upstream: sys/dev/ipmi.c @ 3ce1f3f79392, sys/dev/ipmi.h @ 3ce1f3f79392
//! LZ: sys/dev/ipmi.rs@e8249449d905
//!
//! BT keeps the C's offsets: `bt_recvmsg` drops the length and sequence bytes from the
//! buffer, but `IPMI_BTMSG_DATARCV` (5) still counts them, so `ipmi_recvcmd` hands back a BT
//! response's data from its third byte on (a host test pins this down).
//!
//! ## Deviations
//! - Every copy is bounded by both ends (`docs/OPENBSD_BUGS.md` 1701): `kcs_recvmsg`,
//!   `bt_recvmsg` and `smic_recvmsg` stop at the end of `sc_buf` (the C's SMIC and BT loops
//!   have no bound), `ipmi_recvcmd` copies at most its caller's buffer and reports the bytes
//!   it copied, and a request longer than its data, or than `sc_buf`, fails to send (LZ's).
//! - `IPMI_DEBUG` is not configured, so `dbg_printf` and `dbg_dump` compile to nothing as in
//!   C. The `ipmi_request`, `ipmi_response`, `ipmi_bmc_request` and `ipmi_bmc_response`
//!   structures and the `#if 0` IPMB code of `ipmi_sendcmd` are not used by the C and are
//!   left out (LZ's).
//! - A register read or write that the mapping cannot hold, or a 32-bit one not aligned
//!   (`iosize` 4 with a spacing that is not a multiple of 4), is `panic(9)` (`Mmio`'s
//!   check), where the C's access would fault on arm64's device memory.
//!
//! ## Redesign
//! - `struct ipmi_if`'s three tables are the unit types [`Kcs`], [`Smic`] and [`Bt`],
//!   implementers of [`IpmiIf`] (`ipmivar.rs`), whose functions take the registers
//!   ([`Regs`]) and the exchange's bytes ([`IpmiXfer`]) instead of LZ's generic softc
//!   (`IpmiBmc`); `ipmi_get_if` answers `&'static dyn IpmiIf`. `-1` is `Err(EIO)` inside the
//!   driver (no caller shows it: a failed command's completion code is -1, as the C's).
//! - `bmc_read`/`bmc_write` are [`Regs`]': the registers a front mapped (`Mmio<Untyped>`, a
//!   byte or a 32-bit word every `iospacing` bytes), or a test double (a simulated BMC) in
//!   the host tests. The device's name the KCS error message prints is the registers'.
//! - The KCS state codes and the SMIC status codes are `u8` (`Result<u8, Errno>` where the C
//!   returns the code or -1).

use sysdefs::base::errno::Errno;

use super::ipmivar::*;
use crate::base::prf::{Str, printf};
use crate::time::clock::delay;
use hal::dev::mmio::{Mmio, Untyped};

/// `SENSOR_REFRESH_RATE`: seconds between two sensor reads.
const SENSOR_REFRESH_RATE: u64 = 5;

/// `IPMI_BTMSG_LEN`: BT message byte: the length.
const IPMI_BTMSG_LEN: usize = 0;
/// `IPMI_BTMSG_NFLN`.
const IPMI_BTMSG_NFLN: usize = 1;
/// `IPMI_BTMSG_SEQ`.
const IPMI_BTMSG_SEQ: usize = 2;
/// `IPMI_BTMSG_CMD`.
const IPMI_BTMSG_CMD: usize = 3;
/// `IPMI_BTMSG_CCODE`.
pub const IPMI_BTMSG_CCODE: usize = 4;
/// `IPMI_BTMSG_DATASND`.
const IPMI_BTMSG_DATASND: usize = 4;
/// `IPMI_BTMSG_DATARCV`.
const IPMI_BTMSG_DATARCV: usize = 5;

/// `IPMI_SENSOR_TYPE_TEMP`: IPMI 2.0, table 42-3, sensor type codes (event type << 8 | type).
const IPMI_SENSOR_TYPE_TEMP: i32 = 0x0101;
/// `IPMI_SENSOR_TYPE_VOLT`.
const IPMI_SENSOR_TYPE_VOLT: i32 = 0x0102;
/// `IPMI_SENSOR_TYPE_CURRENT`.
const IPMI_SENSOR_TYPE_CURRENT: i32 = 0x0103;
/// `IPMI_SENSOR_TYPE_FAN`.
const IPMI_SENSOR_TYPE_FAN: i32 = 0x0104;
/// `IPMI_SENSOR_TYPE_INTRUSION`.
const IPMI_SENSOR_TYPE_INTRUSION: i32 = 0x6F05;
/// `IPMI_SENSOR_TYPE_PWRSUPPLY`.
const IPMI_SENSOR_TYPE_PWRSUPPLY: i32 = 0x6F08;

/// `IPMI_UNIT_TYPE_DEGREE_C`: IPMI 2.0, table 43-15, sensor unit type codes.
pub const IPMI_UNIT_TYPE_DEGREE_C: i32 = 1;
/// `IPMI_UNIT_TYPE_DEGREE_F`.
pub const IPMI_UNIT_TYPE_DEGREE_F: i32 = 2;
/// `IPMI_UNIT_TYPE_DEGREE_K`.
pub const IPMI_UNIT_TYPE_DEGREE_K: i32 = 3;
/// `IPMI_UNIT_TYPE_VOLTS`.
const IPMI_UNIT_TYPE_VOLTS: i32 = 4;
/// `IPMI_UNIT_TYPE_AMPS`.
const IPMI_UNIT_TYPE_AMPS: i32 = 5;
/// `IPMI_UNIT_TYPE_WATTS`.
const IPMI_UNIT_TYPE_WATTS: i32 = 6;
/// `IPMI_UNIT_TYPE_RPM`.
const IPMI_UNIT_TYPE_RPM: i32 = 18;

/// `IPMI_NAME_UNICODE`: SDR name encodings (`typelen` bits 7-6).
const IPMI_NAME_UNICODE: u8 = 0x00;
/// `IPMI_NAME_BCDPLUS`.
const IPMI_NAME_BCDPLUS: u8 = 0x01;
/// `IPMI_NAME_ASCII6BIT`.
const IPMI_NAME_ASCII6BIT: u8 = 0x02;
/// `IPMI_NAME_ASCII8BIT`.
const IPMI_NAME_ASCII8BIT: u8 = 0x03;

/// `IPMI_ENTITY_PWRSUPPLY`.
const IPMI_ENTITY_PWRSUPPLY: i32 = 0x0A;

/// `IPMI_INVALID_SENSOR`: Get Sensor Reading byte 2: reading unavailable.
const IPMI_INVALID_SENSOR: u8 = 1 << 5;
/// `IPMI_DISABLED_SENSOR`: Get Sensor Reading byte 2: scanning enabled.
const IPMI_DISABLED_SENSOR: u8 = 1 << 6;

/// `IPMI_SDR_TYPEFULL`.
const IPMI_SDR_TYPEFULL: u8 = 1;
/// `IPMI_SDR_TYPECOMPACT`.
const IPMI_SDR_TYPECOMPACT: u8 = 2;

/// `RSSA_MASK`.
const RSSA_MASK: i32 = 0xff;
/// `LUN_MASK`.
const LUN_MASK: i32 = 0x3;

// BT interface registers.
/// `_BT_CTRL_REG`.
const _BT_CTRL_REG: usize = 0;
/// `BT_CLR_WR_PTR`.
const BT_CLR_WR_PTR: u8 = 1 << 0;
/// `BT_CLR_RD_PTR`.
const BT_CLR_RD_PTR: u8 = 1 << 1;
/// `BT_HOST2BMC_ATN`.
const BT_HOST2BMC_ATN: u8 = 1 << 2;
/// `BT_BMC2HOST_ATN`.
const BT_BMC2HOST_ATN: u8 = 1 << 3;
/// `BT_EVT_ATN`.
pub const BT_EVT_ATN: u8 = 1 << 4;
/// `BT_HOST_BUSY`.
const BT_HOST_BUSY: u8 = 1 << 6;
/// `BT_BMC_BUSY`.
const BT_BMC_BUSY: u8 = 1 << 7;
/// `BT_READY`.
pub const BT_READY: u8 = BT_HOST_BUSY | BT_HOST2BMC_ATN | BT_BMC2HOST_ATN;
/// `_BT_DATAIN_REG`.
const _BT_DATAIN_REG: usize = 1;
/// `_BT_DATAOUT_REG`.
const _BT_DATAOUT_REG: usize = 1;
/// `_BT_INTMASK_REG`.
const _BT_INTMASK_REG: usize = 2;
/// `BT_IM_HIRQ_PEND`.
const BT_IM_HIRQ_PEND: u8 = 1 << 1;
/// `BT_IM_SCI_EN`.
const BT_IM_SCI_EN: u8 = 1 << 2;
/// `BT_IM_SMI_EN`.
const BT_IM_SMI_EN: u8 = 1 << 3;
/// `BT_IM_NMI2SMI`.
const BT_IM_NMI2SMI: u8 = 1 << 4;

// SMIC interface registers.
/// `_SMIC_DATAIN_REG`.
const _SMIC_DATAIN_REG: usize = 0;
/// `_SMIC_DATAOUT_REG`.
const _SMIC_DATAOUT_REG: usize = 0;
/// `_SMIC_CTRL_REG`.
const _SMIC_CTRL_REG: usize = 1;
/// `SMS_CC_GET_STATUS`.
pub const SMS_CC_GET_STATUS: u8 = 0x40;
/// `SMS_CC_START_TRANSFER`.
const SMS_CC_START_TRANSFER: u8 = 0x41;
/// `SMS_CC_NEXT_TRANSFER`.
const SMS_CC_NEXT_TRANSFER: u8 = 0x42;
/// `SMS_CC_END_TRANSFER`.
const SMS_CC_END_TRANSFER: u8 = 0x43;
/// `SMS_CC_START_RECEIVE`.
const SMS_CC_START_RECEIVE: u8 = 0x44;
/// `SMS_CC_NEXT_RECEIVE`.
const SMS_CC_NEXT_RECEIVE: u8 = 0x45;
/// `SMS_CC_END_RECEIVE`.
const SMS_CC_END_RECEIVE: u8 = 0x46;
/// `SMS_CC_TRANSFER_ABORT`.
pub const SMS_CC_TRANSFER_ABORT: u8 = 0x47;
/// `SMS_SC_READY`.
const SMS_SC_READY: u8 = 0xc0;
/// `SMS_SC_WRITE_START`.
const SMS_SC_WRITE_START: u8 = 0xc1;
/// `SMS_SC_WRITE_NEXT`.
const SMS_SC_WRITE_NEXT: u8 = 0xc2;
/// `SMS_SC_WRITE_END`.
const SMS_SC_WRITE_END: u8 = 0xc3;
/// `SMS_SC_READ_START`.
const SMS_SC_READ_START: u8 = 0xc4;
/// `SMS_SC_READ_NEXT`.
const SMS_SC_READ_NEXT: u8 = 0xc5;
/// `SMS_SC_READ_END`.
const SMS_SC_READ_END: u8 = 0xc6;
/// `_SMIC_FLAG_REG`.
const _SMIC_FLAG_REG: usize = 2;
/// `SMIC_BUSY`.
const SMIC_BUSY: u8 = 1 << 0;
/// `SMIC_SMS_ATN`.
pub const SMIC_SMS_ATN: u8 = 1 << 2;
/// `SMIC_EVT_ATN`.
pub const SMIC_EVT_ATN: u8 = 1 << 3;
/// `SMIC_SMI`.
pub const SMIC_SMI: u8 = 1 << 4;
/// `SMIC_TX_DATA_RDY`.
const SMIC_TX_DATA_RDY: u8 = 1 << 6;
/// `SMIC_RX_DATA_RDY`.
const SMIC_RX_DATA_RDY: u8 = 1 << 7;

// KCS interface registers.
/// `_KCS_DATAIN_REGISTER`.
const _KCS_DATAIN_REGISTER: usize = 0;
/// `_KCS_DATAOUT_REGISTER`.
const _KCS_DATAOUT_REGISTER: usize = 0;
/// `KCS_READ_NEXT`.
const KCS_READ_NEXT: u8 = 0x68;
/// `_KCS_COMMAND_REGISTER`.
const _KCS_COMMAND_REGISTER: usize = 1;
/// `KCS_GET_STATUS`.
const KCS_GET_STATUS: u8 = 0x60;
/// `KCS_WRITE_START`.
const KCS_WRITE_START: u8 = 0x61;
/// `KCS_WRITE_END`.
const KCS_WRITE_END: u8 = 0x62;
/// `_KCS_STATUS_REGISTER`.
const _KCS_STATUS_REGISTER: usize = 1;
/// `KCS_OBF`: output buffer full.
const KCS_OBF: u8 = 1 << 0;
/// `KCS_IBF`: input buffer full.
const KCS_IBF: u8 = 1 << 1;
/// `KCS_SMS_ATN`.
pub const KCS_SMS_ATN: u8 = 1 << 2;
/// `KCS_CD`.
pub const KCS_CD: u8 = 1 << 3;
/// `KCS_OEM1`.
pub const KCS_OEM1: u8 = 1 << 4;
/// `KCS_OEM2`.
pub const KCS_OEM2: u8 = 1 << 5;
/// `KCS_STATE_MASK`.
const KCS_STATE_MASK: u8 = 0xc0;
/// `KCS_IDLE_STATE`.
const KCS_IDLE_STATE: u8 = 0x00;
/// `KCS_READ_STATE`.
const KCS_READ_STATE: u8 = 0x40;
/// `KCS_WRITE_STATE`.
const KCS_WRITE_STATE: u8 = 0x80;
/// `KCS_ERROR_STATE`.
const KCS_ERROR_STATE: u8 = 0xC0;

/// `READ_SMS_BUFFER`.
pub const READ_SMS_BUFFER: i32 = 0x37;
/// `WRITE_I2C`.
pub const WRITE_I2C: i32 = 0x50;
/// `GET_MESSAGE_CMD`.
pub const GET_MESSAGE_CMD: i32 = 0x33;
/// `SEND_MESSAGE_CMD`.
pub const SEND_MESSAGE_CMD: i32 = 0x34;
/// `IPMB_CHANNEL_NUMBER`.
pub const IPMB_CHANNEL_NUMBER: i32 = 0;
/// `PUBLIC_BUS`.
pub const PUBLIC_BUS: i32 = 0;
/// `MIN_I2C_PACKET_SIZE`.
pub const MIN_I2C_PACKET_SIZE: i32 = 3;
/// `MIN_IMB_PACKET_SIZE`: one byte for the checksum.
pub const MIN_IMB_PACKET_SIZE: i32 = 7;
/// `MIN_BTBMC_REQ_SIZE`.
pub const MIN_BTBMC_REQ_SIZE: i32 = 4;
/// `MIN_BTBMC_RSP_SIZE`.
pub const MIN_BTBMC_RSP_SIZE: i32 = 5;
/// `MIN_BMC_REQ_SIZE`.
pub const MIN_BMC_REQ_SIZE: i32 = 2;
/// `MIN_BMC_RSP_SIZE`.
pub const MIN_BMC_RSP_SIZE: i32 = 3;
/// `BMC_SA`: BMC/ESM3.
const BMC_SA: i32 = 0x20;
/// `FPC_SA`: front panel.
pub const FPC_SA: i32 = 0x22;
/// `BP_SA`: primary backplane.
pub const BP_SA: i32 = 0xC0;
/// `BP2_SA`: secondary backplane.
pub const BP2_SA: i32 = 0xC2;
/// `PBP_SA`: peripheral backplane.
pub const PBP_SA: i32 = 0xC4;
/// `DRAC_SA`: DRAC-III.
pub const DRAC_SA: i32 = 0x28;
/// `DRAC3_SA`: DRAC-III.
pub const DRAC3_SA: i32 = 0x30;
/// `BMC_LUN`.
const BMC_LUN: i32 = 0;
/// `SMS_LUN`.
pub const SMS_LUN: i32 = 2;

/// `MIN_PERIOD`: the shortest watchdog period the driver sets, in seconds.
const MIN_PERIOD: i32 = 10;

/// `bmc_read`/`bmc_write`'s registers: where they are and how wide.
enum RegIo {
    /// Memory-mapped registers.
    Mem(Mmio<Untyped>),
    /// A test double: a simulated BMC (host tests).
    #[cfg(test)]
    Double(&'static dyn BmcDouble),
}

/// An interface's registers: `sc_iot`/`sc_ioh` with `sc_if_iosize` and `sc_if_iospacing`,
/// and the device's name for the interface's messages.
pub struct Regs {
    /// The registers.
    io: RegIo,
    /// `sc_if_iospacing`: the bytes between two registers.
    spacing: usize,
    /// `sc_if_iosize == 4`: a register is read and written as a 32-bit word.
    wide: bool,
    /// The device's name (`DEVNAME(sc)`), NUL-padded.
    xname: [u8; 16],
}

impl Regs {
    /// Registers mapped at `regs`, `spacing` bytes apart, each `iosize` bytes wide (4, or a
    /// byte).
    pub fn mem(regs: Mmio<Untyped>, spacing: usize, iosize: usize, xname: &[u8; 16]) -> Self {
        Self {
            io: RegIo::Mem(regs),
            spacing,
            wide: iosize == 4,
            xname: *xname,
        }
    }

    /// Registers that are a test double, one byte each.
    #[cfg(test)]
    pub(crate) fn double(d: &'static dyn BmcDouble) -> Self {
        let mut xname = [0u8; 16];
        xname[..5].copy_from_slice(b"ipmi0");
        Self {
            io: RegIo::Double(d),
            spacing: 1,
            wide: false,
            xname,
        }
    }

    /// `DEVNAME(sc)`, for printing.
    pub fn name(&self) -> Str<'_> {
        Str(&self.xname)
    }

    /// `bmc_read(sc, offset)`.
    fn bmc_read(&self, offset: usize) -> u8 {
        match &self.io {
            RegIo::Mem(m) => {
                let off = offset * self.spacing;
                if self.wide {
                    m.read_at::<u32>(off) as u8
                } else {
                    m.read_at::<u8>(off)
                }
            }
            #[cfg(test)]
            RegIo::Double(d) => d.read(offset),
        }
    }

    /// `bmc_write(sc, offset, val)`.
    fn bmc_write(&self, offset: usize, val: u8) {
        match &self.io {
            RegIo::Mem(m) => {
                let off = offset * self.spacing;
                if self.wide {
                    m.write_at::<u32>(off, u32::from(val));
                } else {
                    m.write_at::<u8>(off, val);
                }
            }
            #[cfg(test)]
            RegIo::Double(d) => d.write(offset, val),
        }
    }

    /// `delay(1)` between two polls of [`bmc_io_wait`] (none for a test double).
    fn bmc_delay(&self) {
        match &self.io {
            RegIo::Mem(_) => delay(1),
            #[cfg(test)]
            RegIo::Double(_) => {}
        }
    }
}

/// `kcs_if`: the KCS interface.
pub struct Kcs;
/// `smic_if`: the SMIC interface.
pub struct Smic;
/// `bt_if`: the BT interface.
pub struct Bt;

/// `kcs_if`.
pub static KCS_IF: Kcs = Kcs;
/// `smic_if`.
pub static SMIC_IF: Smic = Smic;
/// `bt_if`.
pub static BT_IF: Bt = Bt;

/// A simulated BMC behind [`Regs::double`] (host tests).
#[cfg(test)]
pub(crate) trait BmcDouble: Sync {
    /// A register read.
    fn read(&self, reg: usize) -> u8;
    /// A register write.
    fn write(&self, reg: usize, val: u8);
}

impl IpmiIf for Kcs {
    fn name(&self) -> &'static str {
        "KCS"
    }
    fn nregs(&self) -> usize {
        IPMI_IF_KCS_NREGS
    }
    fn datasnd(&self) -> usize {
        IPMI_MSG_DATASND
    }
    fn datarcv(&self) -> usize {
        IPMI_MSG_DATARCV
    }
    fn buildmsg(&self, x: &mut IpmiXfer, c: &IpmiCmd, data: &[u8]) {
        cmn_buildmsg(x, c, data);
    }
    fn sendmsg(&self, r: &Regs, x: &mut IpmiXfer, len: usize) -> Result<(), Errno> {
        kcs_sendmsg(r, x, len)
    }
    fn recvmsg(&self, r: &Regs, x: &mut IpmiXfer, maxlen: usize) -> Result<usize, Errno> {
        kcs_recvmsg(r, x, maxlen)
    }
    fn reset(&self, _r: &Regs) -> Result<(), Errno> {
        // kcs_reset: not supported.
        Err(Errno::EIO)
    }
    fn probe(&self, r: &Regs) -> i32 {
        kcs_probe(r)
    }
}

impl IpmiIf for Smic {
    fn name(&self) -> &'static str {
        "SMIC"
    }
    fn nregs(&self) -> usize {
        IPMI_IF_SMIC_NREGS
    }
    fn datasnd(&self) -> usize {
        IPMI_MSG_DATASND
    }
    fn datarcv(&self) -> usize {
        IPMI_MSG_DATARCV
    }
    fn buildmsg(&self, x: &mut IpmiXfer, c: &IpmiCmd, data: &[u8]) {
        cmn_buildmsg(x, c, data);
    }
    fn sendmsg(&self, r: &Regs, x: &mut IpmiXfer, len: usize) -> Result<(), Errno> {
        smic_sendmsg(r, x, len)
    }
    fn recvmsg(&self, r: &Regs, x: &mut IpmiXfer, _maxlen: usize) -> Result<usize, Errno> {
        smic_recvmsg(r, x)
    }
    fn reset(&self, _r: &Regs) -> Result<(), Errno> {
        // smic_reset: not supported.
        Err(Errno::EIO)
    }
    fn probe(&self, r: &Regs) -> i32 {
        smic_probe(r)
    }
}

impl IpmiIf for Bt {
    fn name(&self) -> &'static str {
        "BT"
    }
    fn nregs(&self) -> usize {
        IPMI_IF_BT_NREGS
    }
    fn datasnd(&self) -> usize {
        IPMI_BTMSG_DATASND
    }
    fn datarcv(&self) -> usize {
        IPMI_BTMSG_DATARCV
    }
    fn buildmsg(&self, x: &mut IpmiXfer, c: &IpmiCmd, data: &[u8]) {
        bt_buildmsg(x, c, data);
    }
    fn sendmsg(&self, r: &Regs, x: &mut IpmiXfer, len: usize) -> Result<(), Errno> {
        bt_sendmsg(r, x, len)
    }
    fn recvmsg(&self, r: &Regs, x: &mut IpmiXfer, _maxlen: usize) -> Result<usize, Errno> {
        bt_recvmsg(r, x)
    }
    fn reset(&self, _r: &Regs) -> Result<(), Errno> {
        // bt_reset: not supported.
        Err(Errno::EIO)
    }
    fn probe(&self, r: &Regs) -> i32 {
        bt_probe(r)
    }
}

/// `ipmi_get_if(iftype)`: the interface layer of `iftype`, `None` for SSIF and unknown
/// types.
pub fn ipmi_get_if(iftype: i32) -> Option<&'static dyn IpmiIf> {
    match iftype {
        IPMI_IF_KCS => Some(&KCS_IF),
        IPMI_IF_SMIC => Some(&SMIC_IF),
        IPMI_IF_BT => Some(&BT_IF),
        _ => None,
    }
}

/// `bmc_io_wait(sc, a)`: polls register `a.offset` until the bits of `a.mask` read
/// `a.value`, for up to five seconds; the register.
pub fn bmc_io_wait(r: &Regs, a: &IpmiIowait) -> Result<u8, Errno> {
    // == 5s XXX can be shorter
    for _ in 0..5_000_000 {
        let v = r.bmc_read(a.offset);
        if v & a.mask == a.value {
            return Ok(v);
        }
        r.bmc_delay();
    }

    // dbg_printf(1, "bmc_io_wait fails ..."): IPMI_DEBUG is not configured.
    Err(Errno::EIO)
}

/// `NETFN_LUN(nf, ln)`.
const fn netfn_lun(nf: i32, ln: i32) -> u8 {
    ((nf << 2) | (ln & LUN_MASK)) as u8
}

/// `bt_read(sc, reg)`.
fn bt_read(r: &Regs, reg: usize) -> u8 {
    r.bmc_read(reg)
}

/// `bt_write(sc, reg, data)`: writes once the BMC is not busy.
fn bt_write(r: &Regs, reg: usize, data: u8) -> Result<(), Errno> {
    let a = IpmiIowait {
        offset: _BT_CTRL_REG,
        mask: BT_BMC_BUSY,
        value: 0,
        lbl: "bt_write",
    };
    bmc_io_wait(r, &a)?;
    r.bmc_write(reg, data);
    Ok(())
}

/// `bt_sendmsg(c)`: writes the message into the BMC's buffer and signals it. (A busy BMC
/// for one byte does not stop the C's loop; only the final handshake counts.)
fn bt_sendmsg(r: &Regs, x: &mut IpmiXfer, len: usize) -> Result<(), Errno> {
    let _ = bt_write(r, _BT_CTRL_REG, BT_CLR_WR_PTR);
    for &b in &x.sc_buf[..len.min(x.sc_buf.len())] {
        let _ = bt_write(r, _BT_DATAOUT_REG, b);
    }

    let _ = bt_write(r, _BT_CTRL_REG, BT_HOST2BMC_ATN);
    let a = IpmiIowait {
        offset: _BT_CTRL_REG,
        mask: BT_HOST2BMC_ATN | BT_BMC_BUSY,
        value: 0,
        lbl: "bt_sendwait",
    };
    bmc_io_wait(r, &a).map(|_| ())
}

/// `bt_recvmsg(c)`: waits for the BMC's response and reads it, leaving out the sequence
/// number; the length byte less one (`c_rxlen`).
fn bt_recvmsg(r: &Regs, x: &mut IpmiXfer) -> Result<usize, Errno> {
    let a = IpmiIowait {
        offset: _BT_CTRL_REG,
        mask: BT_BMC2HOST_ATN,
        value: BT_BMC2HOST_ATN,
        lbl: "bt_recvwait",
    };
    bmc_io_wait(r, &a)?;

    let _ = bt_write(r, _BT_CTRL_REG, BT_HOST_BUSY);
    let _ = bt_write(r, _BT_CTRL_REG, BT_BMC2HOST_ATN);
    let _ = bt_write(r, _BT_CTRL_REG, BT_CLR_RD_PTR);
    let len = bt_read(r, _BT_DATAIN_REG);
    let mut j = 0;
    for i in IPMI_BTMSG_NFLN..=usize::from(len) {
        let v = bt_read(r, _BT_DATAIN_REG);
        if i != IPMI_BTMSG_SEQ
            && let Some(slot) = x.sc_buf.get_mut(j)
        {
            *slot = v;
            j += 1;
        }
    }
    let _ = bt_write(r, _BT_CTRL_REG, BT_HOST_BUSY);

    Ok(usize::from(len).saturating_sub(1))
}

/// `bt_probe(sc)`: clears the pointers and attention bits and masks the BMC's interrupt.
fn bt_probe(r: &Regs) -> i32 {
    let mut rv = r.bmc_read(_BT_CTRL_REG);
    rv &= BT_HOST_BUSY;
    rv |= BT_CLR_WR_PTR | BT_CLR_RD_PTR | BT_BMC2HOST_ATN | BT_HOST2BMC_ATN;
    r.bmc_write(_BT_CTRL_REG, rv);

    let mut rv = r.bmc_read(_BT_INTMASK_REG);
    rv &= BT_IM_SCI_EN | BT_IM_SMI_EN | BT_IM_NMI2SMI;
    rv |= BT_IM_HIRQ_PEND;
    r.bmc_write(_BT_INTMASK_REG, rv);

    // #if 0: the register dump.
    0
}

/// `smic_wait(sc, mask, val, lbl)`: waits for the flag bits, then returns the control
/// (status) register.
fn smic_wait(r: &Regs, mask: u8, val: u8) -> Result<u8, Errno> {
    // Wait for expected flag bits
    let a = IpmiIowait {
        offset: _SMIC_FLAG_REG,
        mask,
        value: val,
        lbl: "smicwait",
    };
    bmc_io_wait(r, &a)?;

    // Return current status
    Ok(r.bmc_read(_SMIC_CTRL_REG))
}

/// `smic_write_cmd_data(sc, cmd, data)`: writes a control code and a data byte, toggles
/// BUSY and returns the status once the BMC took them.
fn smic_write_cmd_data(r: &Regs, cmd: u8, data: Option<u8>) -> Result<u8, Errno> {
    smic_wait(r, SMIC_TX_DATA_RDY | SMIC_BUSY, SMIC_TX_DATA_RDY)?;

    r.bmc_write(_SMIC_CTRL_REG, cmd);
    if let Some(data) = data {
        r.bmc_write(_SMIC_DATAOUT_REG, data);
    }

    // Toggle BUSY bit, then wait for busy bit to clear
    let v = r.bmc_read(_SMIC_FLAG_REG);
    r.bmc_write(_SMIC_FLAG_REG, v | SMIC_BUSY);

    smic_wait(r, SMIC_BUSY, 0)
}

/// `smic_read_data(sc, data)`: reads a data byte once the BMC has one; the status.
fn smic_read_data(r: &Regs, data: &mut u8) -> Result<u8, Errno> {
    let sts = smic_wait(r, SMIC_RX_DATA_RDY | SMIC_BUSY, SMIC_RX_DATA_RDY)?;
    *data = r.bmc_read(_SMIC_DATAIN_REG);
    Ok(sts)
}

/// `ErrStat(a, b)`: prints `b` when `a`.
fn err_stat(a: bool, b: &str) {
    if a {
        printf(format_args!("{b}"));
    }
}

/// `smic_sendmsg(c)`: START, NEXT for each middle byte, END.
fn smic_sendmsg(r: &Regs, x: &mut IpmiXfer, len: usize) -> Result<(), Errno> {
    let byte = |i: usize| x.sc_buf.get(i).copied().unwrap_or(0);

    let sts = smic_write_cmd_data(r, SMS_CC_START_TRANSFER, Some(byte(0)));
    err_stat(sts != Ok(SMS_SC_WRITE_START), "wstart");
    let mut idx = 1;
    while idx + 1 < len {
        let sts = smic_write_cmd_data(r, SMS_CC_NEXT_TRANSFER, Some(byte(idx)));
        err_stat(sts != Ok(SMS_SC_WRITE_NEXT), "write");
        idx += 1;
    }
    let sts = smic_write_cmd_data(r, SMS_CC_END_TRANSFER, Some(byte(idx)));
    if sts != Ok(SMS_SC_WRITE_END) {
        return Err(Errno::EIO);
    }

    Ok(())
}

/// `smic_recvmsg(c)`: START, then a byte and NEXT until the BMC says END (or `sc_buf` is
/// full), then END; the bytes read.
fn smic_recvmsg(r: &Regs, x: &mut IpmiXfer) -> Result<usize, Errno> {
    smic_wait(r, SMIC_RX_DATA_RDY, SMIC_RX_DATA_RDY)?;

    let sts = smic_write_cmd_data(r, SMS_CC_START_RECEIVE, None);
    err_stat(sts != Ok(SMS_SC_READ_START), "rstart");
    let mut idx = 0;
    let sts = loop {
        let mut b = 0;
        let sts = smic_read_data(r, &mut b);
        if let Some(slot) = x.sc_buf.get_mut(idx) {
            *slot = b;
        }
        idx += 1;
        if (sts != Ok(SMS_SC_READ_START) && sts != Ok(SMS_SC_READ_NEXT)) || idx >= x.sc_buf.len() {
            break sts;
        }
        let _ = smic_write_cmd_data(r, SMS_CC_NEXT_RECEIVE, None);
    };
    err_stat(sts != Ok(SMS_SC_READ_END), "rend");

    let sts = smic_write_cmd_data(r, SMS_CC_END_RECEIVE, None);
    if sts != Ok(SMS_SC_READY) {
        return Err(Errno::EIO);
    }

    Ok(idx)
}

/// `smic_probe(sc)`: the flag register should not be 0xFF on a good system.
fn smic_probe(r: &Regs) -> i32 {
    if r.bmc_read(_SMIC_FLAG_REG) == 0xFF {
        return -1;
    }

    0
}

/// `kcs_wait(sc, mask, value, lbl)`: waits for the status bits, drops a stale output byte
/// in the write state, reports an error state; the state (`KCS_*_STATE`).
fn kcs_wait(r: &Regs, mask: u8, value: u8, lbl: &'static str) -> Result<u8, Errno> {
    let a = IpmiIowait {
        offset: _KCS_STATUS_REGISTER,
        mask,
        value,
        lbl,
    };
    let v = bmc_io_wait(r, &a)?;

    // Check if output buffer full, read dummy byte
    if v & (KCS_OBF | KCS_STATE_MASK) == KCS_OBF | KCS_WRITE_STATE {
        r.bmc_read(_KCS_DATAIN_REGISTER);
    }

    // Check for error state
    if v & KCS_STATE_MASK == KCS_ERROR_STATE {
        r.bmc_write(_KCS_COMMAND_REGISTER, KCS_GET_STATUS);
        while r.bmc_read(_KCS_STATUS_REGISTER) & KCS_IBF != 0 {
            core::hint::spin_loop();
        }
        printf(format_args!(
            "{}: error code: {:x}\n",
            r.name(),
            r.bmc_read(_KCS_DATAIN_REGISTER)
        ));
    }

    Ok(v & KCS_STATE_MASK)
}

/// `kcs_write_cmd(sc, cmd)`: writes a control code; the state once the BMC took it.
fn kcs_write_cmd(r: &Regs, cmd: u8) -> Result<u8, Errno> {
    // ASSERT: IBF and OBF are clear
    r.bmc_write(_KCS_COMMAND_REGISTER, cmd);

    kcs_wait(r, KCS_IBF, 0, "write_cmd")
}

/// `kcs_write_data(sc, data)`: writes a data byte; the state once the BMC took it.
fn kcs_write_data(r: &Regs, data: u8) -> Result<u8, Errno> {
    // ASSERT: IBF and OBF are clear
    r.bmc_write(_KCS_DATAOUT_REGISTER, data);

    kcs_wait(r, KCS_IBF, 0, "write_data")
}

/// `kcs_read_data(sc, data)`: in the read state, reads a byte and asks for the next.
fn kcs_read_data(r: &Regs, data: &mut u8) -> Result<u8, Errno> {
    let sts = kcs_wait(r, KCS_IBF | KCS_OBF, KCS_OBF, "read_data")?;
    if sts != KCS_READ_STATE {
        return Ok(sts);
    }

    // ASSERT: OBF is set read data, request next byte
    *data = r.bmc_read(_KCS_DATAIN_REGISTER);
    r.bmc_write(_KCS_DATAOUT_REGISTER, KCS_READ_NEXT);

    Ok(sts)
}

/// `kcs_sendmsg(c)`: WRITE_START, the bytes, WRITE_END before the last; the BMC must end in
/// the read state.
fn kcs_sendmsg(r: &Regs, x: &mut IpmiXfer, len: usize) -> Result<(), Errno> {
    // ASSERT: IBF is clear
    let mut sts = kcs_write_cmd(r, KCS_WRITE_START);
    for idx in 0..len {
        if idx == len - 1 {
            sts = kcs_write_cmd(r, KCS_WRITE_END);
        }

        if sts != Ok(KCS_WRITE_STATE) {
            break;
        }

        sts = kcs_write_data(r, x.sc_buf.get(idx).copied().unwrap_or(0));
    }
    if sts != Ok(KCS_READ_STATE) {
        return Err(Errno::EIO);
    }

    Ok(())
}

/// `kcs_recvmsg(c)`: reads bytes while the BMC is in the read state, up to `maxlen` (and
/// `sc_buf`'s end); it must end idle. The bytes read.
fn kcs_recvmsg(r: &Regs, x: &mut IpmiXfer, maxlen: usize) -> Result<usize, Errno> {
    let max = maxlen.min(x.sc_buf.len());
    let mut idx = 0;
    while idx < max {
        if kcs_read_data(r, &mut x.sc_buf[idx]) != Ok(KCS_READ_STATE) {
            break;
        }
        idx += 1;
    }
    if kcs_wait(r, KCS_IBF, 0, "recv") != Ok(KCS_IDLE_STATE) {
        return Err(Errno::EIO);
    }

    Ok(idx)
}

/// `kcs_probe(sc)`: 1 if the interface is in its error state.
fn kcs_probe(r: &Regs) -> i32 {
    let v = r.bmc_read(_KCS_STATUS_REGISTER);
    if v & KCS_STATE_MASK == KCS_ERROR_STATE {
        return 1;
    }
    // #if 0: the status dump.
    0
}

/// `bt_buildmsg(c)`: a BT message from the netfn/LUN, the command and the data.
fn bt_buildmsg(x: &mut IpmiXfer, c: &IpmiCmd, data: &[u8]) {
    x.sc_buf[IPMI_BTMSG_LEN] = (c.c_txlen + (IPMI_BTMSG_DATASND - 1)) as u8;
    x.sc_buf[IPMI_BTMSG_NFLN] = netfn_lun(c.c_netfn, c.c_rslun);
    x.sc_buf[IPMI_BTMSG_SEQ] = x.sc_btseq;
    x.sc_btseq = x.sc_btseq.wrapping_add(1);
    x.sc_buf[IPMI_BTMSG_CMD] = c.c_cmd as u8;
    copy_data(x, IPMI_BTMSG_DATASND, c, data);
}

/// `cmn_buildmsg(c)`: a message from the netfn/LUN, the command and the data. Used by both
/// the SMIC and KCS protocols.
fn cmn_buildmsg(x: &mut IpmiXfer, c: &IpmiCmd, data: &[u8]) {
    x.sc_buf[IPMI_MSG_NFLN] = netfn_lun(c.c_netfn, c.c_rslun);
    x.sc_buf[IPMI_MSG_CMD] = c.c_cmd as u8;
    copy_data(x, IPMI_MSG_DATASND, c, data);
}

/// `memcpy(sc_buf + off, c->c_data, c->c_txlen)` when there is data (bounded by both).
fn copy_data(x: &mut IpmiXfer, off: usize, c: &IpmiCmd, data: &[u8]) {
    let n = c.c_txlen.min(data.len()).min(x.sc_buf.len() - off);
    x.sc_buf[off..off + n].copy_from_slice(&data[..n]);
}

/// `ipmi_sendcmd(c)`: builds and sends an IPMI command (an error for any responder but the
/// BMC: the IPMB path is `#if 0` in the C, and for a request longer than its data or the
/// buffer).
pub fn ipmi_sendcmd(
    ifp: &dyn IpmiIf,
    r: &Regs,
    x: &mut IpmiXfer,
    c: &IpmiCmd,
    data: &[u8],
) -> Result<(), Errno> {
    if c.c_rssa != BMC_SA {
        // #if 0: an IPMB request through the BMC.
        return Err(Errno::EIO);
    }
    let len = c.c_txlen + ifp.datasnd();
    if c.c_txlen > data.len() || len > x.sc_buf.len() {
        return Err(Errno::EIO);
    }
    ifp.buildmsg(x, c, data);

    ifp.sendmsg(r, x, len)
}

/// `ipmi_recvcmd(c)`: receives the response and copies its data out into `data`, setting
/// `c_rxlen` to the bytes copied; the completion code, or -1.
pub fn ipmi_recvcmd(
    ifp: &dyn IpmiIf,
    r: &Regs,
    x: &mut IpmiXfer,
    c: &mut IpmiCmd,
    data: &mut [u8],
) -> i32 {
    // Receive message from interface, copy out result data
    let maxlen = c.c_maxrxlen + ifp.datarcv();
    let rxlen = match ifp.recvmsg(r, x, maxlen) {
        Ok(n) if n >= ifp.datarcv() => n,
        _ => return -1,
    };

    let off = ifp.datarcv();
    let n = (rxlen - off).min(data.len()).min(x.sc_buf.len() - off);
    data[..n].copy_from_slice(&x.sc_buf[off..off + n]);
    c.c_rxlen = n;

    // IPMI_DEBUG: the completion code and the response dump.
    i32::from(x.sc_buf[IPMI_MSG_CCODE])
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The three interfaces' state machines against a simulated BMC (LZ's tests, over the
    // registers' double), the refusals before anything is sent, and the bounded copies of a
    // response longer than its buffers (docs/OPENBSD_BUGS.md 1701).

    use super::*;
    use core::sync::atomic::{AtomicU32, Ordering};
    use std::boxed::Box;
    use std::sync::Mutex;
    use std::vec;
    use std::vec::Vec;
    use sysdefs::dev::ipmi::IPMI_MAX_RX;

    /// A BMC's command processor: Get Device ID, the SDR repository, sensor readings and the
    /// watchdog commands. Requests and responses are `[netfn << 2 | lun, cmd, ...]`.
    #[derive(Default)]
    struct Bmc {
        sdrs: Vec<Vec<u8>>,
        readings: Vec<(u8, [u8; 3])>,
        /// A Get Device ID response this many data bytes long instead of the usual one.
        long_id: Option<usize>,
        log: Mutex<Vec<Vec<u8>>>,
        wdog: Mutex<Vec<u8>>,
    }

    impl Bmc {
        fn log(&self) -> Vec<Vec<u8>> {
            self.log.lock().unwrap().clone()
        }

        fn respond(&self, req: &[u8]) -> Vec<u8> {
            self.log.lock().unwrap().push(req.to_vec());
            let netfn = i32::from(req[0] >> 2);
            let cmd = i32::from(req[1]);
            let data = &req[2..];
            let mut rsp = vec![(((netfn | 1) << 2) as u8) | (req[0] & 3), req[1]];
            match (netfn, cmd) {
                (APP_NETFN, APP_GET_DEVICE_ID) => match self.long_id {
                    Some(n) => {
                        rsp.push(0);
                        rsp.extend((0..n).map(|i| i as u8));
                    }
                    None => rsp.extend_from_slice(&[0, 0x20, 0x01, 0x02, 0x00, 0x02, 0x3f]),
                },
                (STORAGE_NETFN, STORAGE_RESERVE_SDR) => rsp.extend_from_slice(&[0, 0x01, 0x00]),
                (STORAGE_NETFN, STORAGE_GET_SDR) => {
                    assert_eq!(data.len(), 6, "Get SDR takes six bytes");
                    assert_eq!(u16::from_le_bytes([data[0], data[1]]), 1, "the reservation");
                    let id = usize::from(u16::from_le_bytes([data[2], data[3]]));
                    let idx = id.saturating_sub(1);
                    let rec = &self.sdrs[idx];
                    let next: u16 = if idx + 1 < self.sdrs.len() {
                        (idx + 2) as u16
                    } else {
                        0xFFFF
                    };
                    let (off, len) = (usize::from(data[4]), usize::from(data[5]));
                    rsp.push(0);
                    rsp.extend_from_slice(&next.to_le_bytes());
                    rsp.extend_from_slice(&rec[off.min(rec.len())..(off + len).min(rec.len())]);
                }
                (SE_NETFN, SE_GET_SENSOR_READING) => {
                    match self.readings.iter().find(|r| r.0 == data[0]) {
                        Some((_, r)) => {
                            rsp.push(0);
                            rsp.extend_from_slice(r);
                        }
                        None => rsp.push(0xcb),
                    }
                }
                (APP_NETFN, APP_GET_WATCHDOG_TIMER) => {
                    rsp.extend_from_slice(&[0, 0x44, 0, 0, 0, 0x2c, 0x01, 0, 0])
                }
                (APP_NETFN, APP_SET_WATCHDOG_TIMER) => {
                    *self.wdog.lock().unwrap() = data.to_vec();
                    rsp.push(0);
                }
                (APP_NETFN, APP_RESET_WATCHDOG) => rsp.push(0),
                _ => rsp.push(0xc1),
            }
            rsp
        }
    }

    /// The system interface a fake speaks, with its registers' state.
    enum Wire {
        Kcs {
            state: u8,
            obf: bool,
            out: u8,
            end: bool,
            req: Vec<u8>,
            rsp: Vec<u8>,
            pos: usize,
        },
        Smic {
            ctrl: u8,
            din: u8,
            status: u8,
            out: u8,
            rx: bool,
            req: Vec<u8>,
            rsp: Vec<u8>,
            pos: usize,
        },
        Bt {
            b2h: bool,
            hbusy: bool,
            mask: u8,
            wbuf: Vec<u8>,
            rbuf: Vec<u8>,
            pos: usize,
        },
    }

    /// Registers that are a simulated BMC.
    struct FakeBmc {
        bmc: Bmc,
        wire: Mutex<Wire>,
        polls: AtomicU32,
    }

    impl FakeBmc {
        fn new(iftype: i32, bmc: Bmc) -> &'static FakeBmc {
            let wire = match iftype {
                IPMI_IF_KCS => Wire::Kcs {
                    state: 0,
                    obf: false,
                    out: 0,
                    end: false,
                    req: Vec::new(),
                    rsp: Vec::new(),
                    pos: 0,
                },
                IPMI_IF_SMIC => Wire::Smic {
                    ctrl: 0,
                    din: 0,
                    status: 0,
                    out: 0,
                    rx: false,
                    req: Vec::new(),
                    rsp: Vec::new(),
                    pos: 0,
                },
                _ => Wire::Bt {
                    b2h: false,
                    hbusy: false,
                    mask: 0,
                    wbuf: Vec::new(),
                    rbuf: Vec::new(),
                    pos: 0,
                },
            };
            Box::leak(Box::new(FakeBmc {
                bmc,
                wire: Mutex::new(wire),
                polls: AtomicU32::new(0),
            }))
        }

        /// Puts a KCS BMC in its error state.
        fn kcs_error(&self) {
            if let Wire::Kcs { state, .. } = &mut *self.wire.lock().unwrap() {
                *state = KCS_ERROR_STATE;
            }
        }
    }

    impl BmcDouble for FakeBmc {
        fn read(&self, offset: usize) -> u8 {
            self.polls.fetch_add(1, Ordering::Relaxed);
            match &mut *self.wire.lock().unwrap() {
                Wire::Kcs {
                    state, obf, out, ..
                } => match offset {
                    0 => {
                        *obf = false;
                        *out
                    }
                    _ => *state | if *obf { KCS_OBF } else { 0 },
                },
                Wire::Smic {
                    status, out, rx, ..
                } => match offset {
                    0 => *out,
                    1 => *status,
                    _ => SMIC_TX_DATA_RDY | if *rx { SMIC_RX_DATA_RDY } else { 0 },
                },
                Wire::Bt {
                    b2h,
                    hbusy,
                    mask,
                    rbuf,
                    pos,
                    ..
                } => match offset {
                    0 => {
                        (if *b2h { BT_BMC2HOST_ATN } else { 0 })
                            | (if *hbusy { BT_HOST_BUSY } else { 0 })
                    }
                    1 => {
                        let v = rbuf.get(*pos).copied().unwrap_or(0);
                        *pos += 1;
                        v
                    }
                    _ => *mask,
                },
            }
        }

        fn write(&self, offset: usize, val: u8) {
            match &mut *self.wire.lock().unwrap() {
                Wire::Kcs {
                    state,
                    obf,
                    out,
                    end,
                    req,
                    rsp,
                    pos,
                } => match (offset, val) {
                    (1, KCS_WRITE_START) => {
                        req.clear();
                        *state = KCS_WRITE_STATE;
                        *end = false;
                    }
                    (1, KCS_WRITE_END) => *end = true,
                    (1, _) => panic!("unexpected KCS control code {val:#x}"),
                    (_, v) if *state == KCS_WRITE_STATE => {
                        req.push(v);
                        if *end {
                            *rsp = self.bmc.respond(req);
                            *pos = 0;
                            *state = KCS_READ_STATE;
                            *out = rsp[0];
                            *obf = true;
                        }
                    }
                    (_, KCS_READ_NEXT) if *state == KCS_READ_STATE => {
                        *pos += 1;
                        if *pos < rsp.len() {
                            *out = rsp[*pos];
                        } else {
                            *state = KCS_IDLE_STATE;
                            *out = 0;
                        }
                        *obf = true;
                    }
                    _ => panic!("unexpected KCS data write {val:#x}"),
                },
                Wire::Smic {
                    ctrl,
                    din,
                    status,
                    out,
                    rx,
                    req,
                    rsp,
                    pos,
                } => match offset {
                    0 => *din = val,
                    1 => *ctrl = val,
                    _ if val & SMIC_BUSY != 0 => {
                        let last = |p: usize, n: usize| p + 1 >= n;
                        *status = match *ctrl {
                            SMS_CC_START_TRANSFER => {
                                *req = vec![*din];
                                SMS_SC_WRITE_START
                            }
                            SMS_CC_NEXT_TRANSFER => {
                                req.push(*din);
                                SMS_SC_WRITE_NEXT
                            }
                            SMS_CC_END_TRANSFER => {
                                req.push(*din);
                                *rsp = self.bmc.respond(req);
                                *rx = true;
                                SMS_SC_WRITE_END
                            }
                            SMS_CC_START_RECEIVE => {
                                *pos = 0;
                                *out = rsp[0];
                                if last(0, rsp.len()) {
                                    SMS_SC_READ_END
                                } else {
                                    SMS_SC_READ_START
                                }
                            }
                            SMS_CC_NEXT_RECEIVE => {
                                *pos += 1;
                                *out = rsp[*pos];
                                if last(*pos, rsp.len()) {
                                    SMS_SC_READ_END
                                } else {
                                    SMS_SC_READ_NEXT
                                }
                            }
                            SMS_CC_END_RECEIVE => {
                                *rx = false;
                                SMS_SC_READY
                            }
                            c => panic!("unexpected SMIC control code {c:#x}"),
                        };
                    }
                    _ => {}
                },
                Wire::Bt {
                    b2h,
                    hbusy,
                    mask,
                    wbuf,
                    rbuf,
                    pos,
                } => match offset {
                    0 => {
                        if val & BT_CLR_WR_PTR != 0 {
                            wbuf.clear();
                        }
                        if val & BT_CLR_RD_PTR != 0 {
                            *pos = 0;
                        }
                        if val & BT_HOST_BUSY != 0 {
                            *hbusy = !*hbusy;
                        }
                        if val & BT_BMC2HOST_ATN != 0 {
                            *b2h = false;
                        }
                        if val & BT_HOST2BMC_ATN != 0 && !wbuf.is_empty() {
                            // [len, nfln, seq, cmd, data..] -> [len, nfln, seq, cmd, cc, ..]
                            assert_eq!(usize::from(wbuf[0]), wbuf.len() - 1, "the length");
                            let mut inner = vec![wbuf[1], wbuf[3]];
                            inner.extend_from_slice(&wbuf[4..]);
                            let r = self.bmc.respond(&inner);
                            let mut out = vec![0, r[0], wbuf[2]];
                            out.extend_from_slice(&r[1..]);
                            out[0] = (out.len() - 1) as u8;
                            *rbuf = out;
                            *b2h = true;
                        }
                    }
                    1 => wbuf.push(val),
                    _ => *mask = val,
                },
            }
        }
    }

    /// The interface of `iftype` over a fresh simulated BMC.
    fn fake(iftype: i32, bmc: Bmc) -> (&'static dyn IpmiIf, &'static FakeBmc, Regs) {
        let f = FakeBmc::new(iftype, bmc);
        (ipmi_get_if(iftype).unwrap(), f, Regs::double(f))
    }

    /// `ipmi_cmd_poll`'s exchange: send, then receive into `data`; the completion code.
    fn exchange(
        ifp: &dyn IpmiIf,
        r: &Regs,
        x: &mut IpmiXfer,
        c: &mut IpmiCmd,
        data: &mut [u8],
    ) -> i32 {
        if ipmi_sendcmd(ifp, r, x, c, data).is_err() {
            return -1;
        }
        ipmi_recvcmd(ifp, r, x, c, data)
    }

    fn get_device_id(ifp: &dyn IpmiIf, r: &Regs, x: &mut IpmiXfer) -> (i32, Vec<u8>) {
        let mut buf = [0u8; 32];
        let mut c = IpmiCmd {
            c_rssa: BMC_SA,
            c_rslun: BMC_LUN,
            c_netfn: APP_NETFN,
            c_cmd: APP_GET_DEVICE_ID,
            c_maxrxlen: buf.len(),
            ..IpmiCmd::default()
        };
        let cc = exchange(ifp, r, x, &mut c, &mut buf);
        (cc, buf[..c.c_rxlen].to_vec())
    }

    #[test]
    fn kcs_sends_and_receives_through_the_state_machine() {
        let (ifp, f, r) = fake(IPMI_IF_KCS, Bmc::default());
        let mut x = IpmiXfer::new();
        assert_eq!(ifp.name(), "KCS");
        assert_eq!(ifp.probe(&r), 0);
        for _ in 0..2 {
            let (cc, data) = get_device_id(ifp, &r, &mut x);
            assert_eq!(cc, 0);
            assert_eq!(data, [0x20, 0x01, 0x02, 0x00, 0x02, 0x3f]);
        }
        assert_eq!(f.bmc.log(), [vec![0x18, 0x01], vec![0x18, 0x01]]);

        // An unknown command: the completion code comes back, no data.
        let mut c = IpmiCmd {
            c_rssa: BMC_SA,
            c_netfn: APP_NETFN,
            c_cmd: 0x7f,
            ..IpmiCmd::default()
        };
        assert_eq!(exchange(ifp, &r, &mut x, &mut c, &mut []), 0xc1);
        assert_eq!(c.c_rxlen, 0);
        assert_eq!(ifp.reset(&r), Err(Errno::EIO));
    }

    #[test]
    fn kcs_error_state_and_refused_requests() {
        let (ifp, f, r) = fake(IPMI_IF_KCS, Bmc::default());
        f.kcs_error();
        assert_eq!(ifp.probe(&r), 1);

        // A responder other than the BMC is the C's #if 0 IPMB path: a send error.
        let (ifp, f, r) = fake(IPMI_IF_KCS, Bmc::default());
        let mut x = IpmiXfer::new();
        let mut c = IpmiCmd {
            c_rssa: 0x22,
            ..IpmiCmd::default()
        };
        assert_eq!(exchange(ifp, &r, &mut x, &mut c, &mut []), -1);
        // So is a request longer than its data, or than the buffer.
        let mut short = [0u8; 1];
        let mut c = IpmiCmd {
            c_rssa: BMC_SA,
            c_txlen: 4,
            ..IpmiCmd::default()
        };
        assert_eq!(exchange(ifp, &r, &mut x, &mut c, &mut short), -1);
        let mut big = vec![0u8; IPMI_MAX_RX + 16];
        c.c_txlen = big.len() - 1;
        assert_eq!(exchange(ifp, &r, &mut x, &mut c, &mut big), -1);
        assert!(f.bmc.log().is_empty());
        assert_eq!(f.polls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn smic_sends_and_receives_with_control_codes() {
        let (ifp, f, r) = fake(IPMI_IF_SMIC, Bmc::default());
        let mut x = IpmiXfer::new();
        assert_eq!(ifp.probe(&r), 0);
        let (cc, data) = get_device_id(ifp, &r, &mut x);
        assert_eq!(cc, 0);
        assert_eq!(data, [0x20, 0x01, 0x02, 0x00, 0x02, 0x3f]);

        // A request with data goes START, NEXT.., END.
        let mut d = [7u8, 8, 9];
        let mut c = IpmiCmd {
            c_rssa: BMC_SA,
            c_netfn: APP_NETFN,
            c_cmd: APP_SET_WATCHDOG_TIMER,
            c_txlen: 3,
            ..IpmiCmd::default()
        };
        assert_eq!(exchange(ifp, &r, &mut x, &mut c, &mut d), 0);
        assert_eq!(c.c_rxlen, 0);
        assert_eq!(*f.bmc.wdog.lock().unwrap(), [7, 8, 9]);
    }

    #[test]
    fn bt_numbers_its_messages_and_keeps_the_c_data_offset() {
        let (ifp, f, r) = fake(IPMI_IF_BT, Bmc::default());
        let mut x = IpmiXfer::new();
        assert_eq!(ifp.probe(&r), 0);
        let (cc, data) = get_device_id(ifp, &r, &mut x);
        assert_eq!(cc, 0);
        // bt_recvmsg drops the length and the sequence number but IPMI_BTMSG_DATARCV counts
        // them, so the data comes out two bytes late and two bytes short, as in C.
        assert_eq!(data, [0x02, 0x00, 0x02, 0x3f]);
        let _ = get_device_id(ifp, &r, &mut x);
        assert_eq!(x.sc_btseq, 2);
        assert_eq!(f.bmc.log(), [vec![0x18, 0x01], vec![0x18, 0x01]]);
    }

    #[test]
    fn a_long_reply_is_bounded_by_both_buffers() {
        // 1701: a response longer than the caller's buffer stops at its end, and c_rxlen
        // says what was copied (KCS stops reading at c_maxrxlen and fails, as the C: the BMC
        // is not idle after it).
        let (ifp, _f, r) = fake(
            IPMI_IF_KCS,
            Bmc {
                long_id: Some(100),
                ..Bmc::default()
            },
        );
        assert_eq!(get_device_id(ifp, &r, &mut IpmiXfer::new()).0, -1);
        for iftype in [IPMI_IF_SMIC, IPMI_IF_BT] {
            let bmc = Bmc {
                long_id: Some(100),
                ..Bmc::default()
            };
            let (ifp, _f, r) = fake(iftype, bmc);
            let mut x = IpmiXfer::new();
            let (cc, data) = get_device_id(ifp, &r, &mut x);
            assert_eq!(cc, 0, "{}", ifp.name());
            assert_eq!(data.len(), 32, "{}", ifp.name());
        }
        // A reply longer than sc_buf: SMIC's and BT's loops stop at its end (the C's have
        // no bound), KCS at c_maxrxlen.
        for iftype in [IPMI_IF_KCS, IPMI_IF_SMIC, IPMI_IF_BT] {
            let bmc = Bmc {
                long_id: Some(IPMI_MAX_RX + 64),
                ..Bmc::default()
            };
            let (ifp, _f, r) = fake(iftype, bmc);
            let mut x = IpmiXfer::new();
            let mut buf = vec![0u8; IPMI_MAX_RX + 64];
            let mut c = IpmiCmd {
                c_rssa: BMC_SA,
                c_netfn: APP_NETFN,
                c_cmd: APP_GET_DEVICE_ID,
                c_maxrxlen: IPMI_MAX_RX,
                ..IpmiCmd::default()
            };
            let _ = exchange(ifp, &r, &mut x, &mut c, &mut buf);
            assert!(c.c_rxlen <= x.sc_buf.len(), "{}", ifp.name());
        }
    }

    #[test]
    fn interfaces_by_type() {
        assert_eq!(ipmi_get_if(IPMI_IF_KCS).map(|i| i.nregs()), Some(2));
        assert_eq!(ipmi_get_if(IPMI_IF_SMIC).map(|i| i.nregs()), Some(3));
        assert_eq!(
            ipmi_get_if(IPMI_IF_BT).map(|i| (i.datasnd(), i.datarcv())),
            Some((4, 5))
        );
        assert!(ipmi_get_if(IPMI_IF_SSIF).is_none());
        assert!(ipmi_get_if(0).is_none());
    }
}
/* </TESTS> */
