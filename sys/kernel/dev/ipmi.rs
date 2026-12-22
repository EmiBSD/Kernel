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
//! transfer with a sequence number). On attach it starts a thread that reads the BMC's
//! sensor data records (SDRs), turns the temperature, voltage, current, fan, power supply
//! and intrusion sensors into `sensors(9)` (`hw.sensors.ipmiN`) and rereads one of them every
//! `SENSOR_REFRESH_RATE` seconds. It registers the BMC's watchdog timer with
//! `kern_watchdog.c` (`kern.watchdog.period`), and serves `/dev/ipmi` (character major 96):
//! one request at a time, sent synchronously by `IPMICTL_SEND_COMMAND` and fetched by
//! `IPMICTL_RECEIVE_MSG`. Once the system is up, commands run on a task queue of their own,
//! one at a time; cold, they are polled where they are issued.
//!
//! Upstream: sys/dev/ipmi.c @ 3ce1f3f79392, sys/dev/ipmi.h @ 3ce1f3f79392
//! LZ: sys/dev/ipmi.rs@e8249449d905
//!
//! BT keeps the C's offsets: `bt_recvmsg` drops the length and sequence bytes from the
//! buffer, but `IPMI_BTMSG_DATARCV` (5) still counts them, so `ipmi_recvcmd` hands back a BT
//! response's data from its third byte on (a host test pins this down).
//!
//! ## Deviations
//! - Every copy is bounded by both ends (`docs/OPENBSD_BUGS.md` 402): `kcs_recvmsg`,
//!   `bt_recvmsg` and `smic_recvmsg` stop at the end of `sc_buf` (the C's SMIC and BT loops
//!   have no bound), `ipmi_recvcmd` copies at most its caller's buffer and reports the bytes
//!   it copied, and a request longer than its data, or than `sc_buf`, fails to send (LZ's).
//!   `bt_recvmsg` reads the bytes its length byte names and stops: the C's `u_int8_t`
//!   counter never passes a length of 0xFF, so its loop never ends there (402).
//! - `IPMI_DEBUG` is not configured, so `dbg_printf` and `dbg_dump` compile to nothing as in
//!   C. The `ipmi_request`, `ipmi_response`, `ipmi_bmc_request` and `ipmi_bmc_response`
//!   structures and the `#if 0` IPMB code of `ipmi_sendcmd` are not used by the C and are
//!   left out (LZ's).
//! - `ipmi_cmd_wait` sleeps on a flag the task sets under the flag's mutex, the issuer
//!   sleeping under the same mutex (`docs/OPENBSD_BUGS.md` 401: the C sleeps with
//!   `tsleep_nsec` after queueing the task, so a command done first never wakes it).
//!   Without a command task queue (`taskq_create` failed, where the C dereferences NULL,
//!   408) or without the memory for the queued command's block, the command is polled.
//! - `getbits` reads bits past a record's end as 0 (403: the 6-bit ASCII decoder can ask
//!   for one byte more than the name has), and `get_sdr_partial` copies at most its caller's
//!   buffer. SDR request and response fields are encoded little-endian explicitly (the wire
//!   order; the C stores them in host order through `u_int16_t *` casts, the same bytes on
//!   arm64 and amd64).
//! - `ipmi_attach_common` prints and stops when the interface type is unknown or the
//!   registers cannot be mapped (405: the C goes on and dereferences the NULL interface;
//!   LZ's message). `ipmi_map_regs`'s failure message prints the base and size, not the tag
//!   and the handle's address (LZ's). The registers are mapped by the front's map
//!   ([`IpmiAttach::map`], its tags), which reads the whole last register (the C maps
//!   `nregs * spacing` bytes and reads a word at the last register when `iosize` is 4); the
//!   message prints the C's size (its `int` product). A span the address space cannot hold
//!   is a refused map, the front never asked, where the multiplication would have
//!   overflowed. A sensor's reading wraps where the C's `long` arithmetic does (a BMC's
//!   factors can overflow it), the same values as the C's on LP64.
//! - A failed SDR scan keeps the registers mapped (406: the C's thread unmaps them while
//!   the watchdog and `/dev/ipmi` still use them) and the sensors it attached on the core.
//! - The sensor list is the core's (407: the C's `ipmi_sensor_list` is one global for every
//!   unit, so a second BMC's thread walked the first's sensors too).
//! - `ipmilookup`'s reference is a counted handle dropped when the request ends (404: the
//!   C's `device_lookup` reference is never given back).
//! - The ioctl lock's name is `ipmiioctl` (a lock's name is a `&'static str` here; the C's
//!   is the device's name).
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
//! - `struct ipmi_softc`, `struct ipmi_thread` and `sc_ioctl` are one [`IpmiCore`] (a
//!   counted block, never freed: ipmi(4) does not detach), shared by the front's softc (its
//!   `IpmiAttach::cell`), the sensor thread (`Start::Shared`), the watchdog's registration
//!   (`wdog_register`'s owner), the tickle task and the units table `/dev/ipmi` reaches by
//!   minor (LZ's `device_lookup` cast to the softc). Each lock owns what it guards: the
//!   exchange's bytes ([`IpmiXfer`]) in a mutex, the ioctl state in the rwlock. LZ's generic
//!   `IpmiBmc` and its `RefCell` buffer are gone: the host tests drive the core itself
//!   through a registers' double.
//! - A command no longer carries its data pointer: `ipmi_cmd` and its callers take the
//!   command ([`IpmiCmd`]) and a slice. A queued command copies both into a block of its own
//!   (`CmdWait`, made whole before it is shared), which the task holds a count of while it
//!   is queued or running; the task runs the command and sets the block's flag under the
//!   block's one mutex, and the issuer, sleeping under it, copies the answer back before
//!   letting go, then clears the task's count after `task_del` (the C's command lives on
//!   the issuer's stack). Its cost against the C: one allocation and two lock pairs per
//!   queued command.
//! - A sensor (`IpmiSensor`) copies the first `SDRTYPE1_NAME` bytes of its record (all a
//!   sensor reads lies before the name) instead of pointing into the record's allocation;
//!   the SDR itself is read into the stack (at most 260 bytes, where the C mallocs).
//!   The sensors are chained head-first by a link set once (`SLIST_INSERT_HEAD`, nothing is
//!   ever removed); the refresh walks it by reference, O(1) a step as the C's
//!   `SLIST_NEXT`.
//! - The watchdog's callback is typed over its owner (`watchdog.rs`, N7.12b's B.1); the
//!   tickle task is a block of its own so that the callback, which borrows the core, queues
//!   it pinned without a clone. A tickle costs the C's `task_del` and `task_add` and no
//!   lock of the driver's (the period is an atomic).
//! - `ipmi_attach_common` takes the unit, the name, the attach arguments and the front's
//!   map ([`IpmiAttach`]) instead of the softc and `struct ipmi_attach_args`'s tags, and
//!   answers the core: each front keeps it in its softc (`ipmi_fdt`, and `ipmi_acpi` since
//!   N7.11a), for `ipmi_activate`; `/dev/ipmiN` finds it by unit (`ipmi_core`).
//! - `/dev/ipmi`'s ioctl takes the request's argument bytes (`ipmiioctl(dev, cmd, data)`,
//!   decoded with `pod_from_bytes` and written back with `pod_to_bytes`) and returns
//!   `Result<(), Errno>`; the C's `goto reset` is the switch's second result.
//! - N8.8b: [`IpmiDev`] is `/dev/ipmi`'s row of the device switch, its entries the functions
//!   below.

use alloc::vec::Vec;
use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

use hal::cpu::intr::{IPL_MPFLOOR, IPL_NONE};
use hal::dev::mmio::{Mmio, Untyped};
use hal::ds::pin::project;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::Rwlocked;
use hal::sync::sleep::{PWAIT, chan, cold, tsleep_nsec, wakeup};
use hal::user::{UserPtr, pod_from_bytes, pod_to_bytes, zeroed};
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Dev, minor};
use sysdefs::dev::ipmi::{
    IPMI_MAX_RX, IPMI_RESPONSE_RECV_TYPE, IPMICTL_GET_MY_ADDRESS_CMD, IPMICTL_GET_MY_LUN_CMD,
    IPMICTL_RECEIVE_MSG, IPMICTL_RECEIVE_MSG_TRUNC, IPMICTL_SEND_COMMAND,
    IPMICTL_SET_MY_ADDRESS_CMD, IPMICTL_SET_MY_LUN_CMD, IpmiRecv, IpmiReq,
};

use super::ipmivar::{
    APP_GET_WATCHDOG_TIMER, APP_NETFN, APP_RESET_WATCHDOG, APP_SET_WATCHDOG_TIMER,
    IPMI_GET_WDOG_MAX, IPMI_IF_BT, IPMI_IF_BT_NREGS, IPMI_IF_KCS, IPMI_IF_KCS_NREGS, IPMI_IF_SMIC,
    IPMI_IF_SMIC_NREGS, IPMI_MSG_CCODE, IPMI_MSG_CMD, IPMI_MSG_DATARCV, IPMI_MSG_DATASND,
    IPMI_MSG_NFLN, IPMI_SET_WDOG_ACTION, IPMI_SET_WDOG_MAX, IPMI_SET_WDOG_TIMER,
    IPMI_SET_WDOG_TIMOL, IPMI_WDOG_DISABLED, IPMI_WDOG_DONTSTOP, IPMI_WDOG_MASK, IPMI_WDOG_REBOOT,
    IpmiCmd, IpmiIf, IpmiIowait, IpmiXfer, SDRHDR_SIZE, SDRTYPE1_NAME, SDRTYPE2_NAME,
    SE_GET_SENSOR_READING, SE_NETFN, STORAGE_GET_SDR, STORAGE_NETFN, STORAGE_RESERVE_SDR, Sdrhdr,
    Sdrtype1, Sdrtype2,
};
use crate::assert::kassert;
use crate::base::log::snprintf;
use crate::base::prf::{Str, printf};
use crate::base::task::{SYSTQ, TASKQ_MPSAFE, Task, TaskqRef, task_add, task_del, taskq_create};
use crate::dev::conf::CharDevice;
use crate::dev::device::{DVACT_POWERDOWN, M_DEVBUF, UnitTable};
use crate::dev::sensors::{
    Ksensor, Ksensordev, SENSOR_AMPS, SENSOR_FANRPM, SENSOR_FINVALID, SENSOR_INDICATOR,
    SENSOR_S_CRIT, SENSOR_S_OK, SENSOR_S_WARN, SENSOR_TEMP, SENSOR_VOLTS_AC, SENSOR_VOLTS_DC,
    SENSOR_WATTS, SensorStatus, SensorType, sensor_attach_pin, sensordev_install_pin,
};
use crate::dev::watchdog::{wdog_register, wdog_shutdown};
use crate::proc::thread::{self, Start};
use crate::proc::{ProcGlue, Thread};
use crate::time::clock::{delay, sec_to_nsec};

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

/// ipmi(4)'s row of the device switch, `cdev_ipmi_init(NIPMI,ipmi)`.
pub struct IpmiDev<G>(PhantomData<fn() -> G>);

impl<G> IpmiDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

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

/// `ipmi_enabled`: an IPMI controller attached (`i2c_scan.c` then leaves alone the
/// addresses a BMC's sensors answer at).
pub static IPMI_ENABLED: AtomicI32 = AtomicI32::new(0);

/// `maxsdrlen`: the bytes of a record one Get SDR asks for.
pub static MAXSDRLEN: AtomicUsize = AtomicUsize::new(0x10);

/// `ipmi_cd`'s `cd_devs`: the units of both attachments, the device tree's
/// ([`crate::dev::fdt::ipmi_fdt::IPMI_FDT`]) and ACPI's
/// ([`crate::dev::acpi::ipmi_acpi::IPMI_ACPI`], N7.11a).
pub static IPMI_CD_UNITS: UnitTable = UnitTable::new();

/// The units `/dev/ipmiN` reaches (`ipmilookup`): a core by its device's unit, whichever front
/// attached it (their softcs differ).
static IPMI_UNITS: Mutexed<Vec<Option<MArc<IpmiCore>>>> = Mutexed::new(IPL_NONE, Vec::new());

/// `sc_ioctl`'s request, command and buffer: what `IPMICTL_SEND_COMMAND` leaves for
/// `IPMICTL_RECEIVE_MSG`.
struct IoctlState {
    /// `req`: the request sent; `msgid` -1 when there is none.
    req: IpmiReq,
    /// `cmd`: the command, its responder and its completion code (-1: no answer).
    cmd: IpmiCmd,
    /// `buf`: its data, then the response's.
    buf: [u8; IPMI_MAX_RX],
}

/// `struct ipmi_sensor`: a BMC sensor exported to `sensors(9)`. The chain of a core's
/// sensors is head-inserted by its thread's SDR scan and walked by its refresh: `list`, set
/// once when the sensor is made, is `SLIST_NEXT`.
pub struct IpmiSensor {
    /// `i_sdr`: the first bytes of its record (every member a sensor reads lies before the
    /// name; 0 past a short record).
    i_sdr: [u8; SDRTYPE1_NAME],
    /// `i_num`: the sensor number.
    i_num: i32,
    /// `stype`: the sensor type.
    stype: i32,
    /// `etype`: the event/reading type.
    etype: i32,
    /// `i_sensor`, linked on the core's sensor device.
    i_sensor: Ksensor,
    /// `list`: the next sensor, the one inserted before this one.
    list: OnceStatic<MArc<IpmiSensor>>,
}

/// `struct ipmi_attach_args` as an arm64 front fills it: the interface, its revision and
/// interrupt, and where its registers are.
#[derive(Clone, Copy, Debug)]
pub struct IpmiAttachArgs {
    /// `iaa_if_type`: `IPMI_IF_*`.
    pub iaa_if_type: i32,
    /// `iaa_if_rev`: the BCD interface revision.
    pub iaa_if_rev: i32,
    /// `iaa_if_irq`: the interrupt, -1 for none.
    pub iaa_if_irq: i32,
    /// `iaa_if_iosize`: a register's width in bytes (4, or 1).
    pub iaa_if_iosize: usize,
    /// `iaa_if_iospacing`: the bytes between two registers.
    pub iaa_if_iospacing: usize,
    /// `iaa_if_iobase`: the first register's address.
    pub iaa_if_iobase: u64,
    /// `iaa_if_iotype`: `'i'` (I/O space) or `'m'` (memory).
    pub iaa_if_iotype: u8,
}

/// `bus_space_map(t, addr, size, 0, &ioh)` of a front's tag for the space `iotype` names
/// (`'i'`: `iaa_iot`, `'m'`: `iaa_memt`): the registers, or `None` when the front has no such
/// space or the map fails.
pub type IpmiMapFn<'a> = &'a dyn Fn(u8, u64, usize) -> Option<Mmio<Untyped>>;

/// `ipmi_attach_common`'s arguments: the device that attaches (`sc->sc_dev`), the attach
/// arguments and the front's bus tags (`iaa_iot`, `iaa_memt`), as a map.
pub struct IpmiAttach<'a> {
    /// `sc_dev.dv_unit`.
    pub unit: i32,
    /// `sc_dev.dv_xname`, NUL-padded.
    pub xname: [u8; 16],
    /// The attach arguments.
    pub ia: IpmiAttachArgs,
    /// The front's `bus_space_map`.
    pub map: IpmiMapFn<'a>,
}

/// `struct ipmi_softc`, `struct ipmi_thread` and `sc_ioctl`: one BMC, shared by its front's
/// softc, its thread, its watchdog registration and the units table; never freed (ipmi(4)
/// does not detach).
pub struct IpmiCore {
    /// `sc_dev.dv_xname`, NUL-padded.
    xname: [u8; 16],
    /// `sc_if`.
    ifp: &'static dyn IpmiIf,
    /// `sc_iot`, `sc_ioh`, `sc_if_iosize`, `sc_if_iospacing`.
    regs: Regs,
    /// `sc_buf` and `sc_btseq`: one exchange at a time (the command queue's one thread, or the
    /// polled caller while cold).
    xfer: Mutexed<IpmiXfer>,
    /// `sc_ioctl`: its lock owns its state.
    ioctl: Rwlocked<IoctlState>,
    /// `sc_cmd_taskq`: unset when `taskq_create` failed (commands are polled then).
    cmd_taskq: OnceStatic<TaskqRef>,
    /// `sc_wdog_period`: the watchdog's period in seconds, 0 when off.
    wdog_period: AtomicI32,
    /// `sc_wdog_tickle_task`, in a block of its own so that the watchdog's callback, which
    /// borrows the core, can queue it pinned; it holds the core (a cycle: never detached).
    wdog_tickle_task: MArc<Task>,
    /// The sensors the thread found, the newest first (`ipmi_sensor_list`, the core's own).
    sensors: OnceStatic<MArc<IpmiSensor>>,
    /// `sc_sensordev`.
    sensordev: Ksensordev,
    /// `sc_thread->running`.
    running: AtomicBool,
}

impl IpmiCore {
    /// `DEVNAME(sc)`, for printing.
    pub fn xname(&self) -> Str<'_> {
        Str(&self.xname)
    }

    /// The name's bytes, without the padding.
    fn name_bytes(&self) -> &[u8] {
        let n = self
            .xname
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.xname.len());
        &self.xname[..n]
    }
}

/// The command and its data an `ipmi_cmd_wait` hands the command queue, and the flag that
/// says it is done. One block per command: the task holds a count of it while it is queued
/// or running (`Task::set_shared`), the issuer one until it has copied the answer out.
struct CmdWait {
    /// The task the command queue runs.
    task: Task,
    /// The core the command goes to.
    core: MArc<IpmiCore>,
    /// The command and its data, and whether the task is done with them: the task runs the
    /// command and sets the flag under this one lock, the issuer sleeps under it until the
    /// flag is set and copies the answer out before it lets go.
    st: Mutexed<(CmdWork, bool)>,
}

/// A queued command's copy of the issuer's command and data.
struct CmdWork {
    /// The command.
    c: IpmiCmd,
    /// The issuer's data length (at most `IPMI_MAX_RX`).
    len: usize,
    /// The data, then the response's.
    data: [u8; IPMI_MAX_RX],
}

/// `ipmi_cmd(c)`: runs a command; polled while cold or panicking, else on the command task
/// queue.
pub fn ipmi_cmd(core: &MArc<IpmiCore>, c: &mut IpmiCmd, data: &mut [u8]) {
    if cold() {
        ipmi_cmd_poll(core, c, data);
    } else {
        ipmi_cmd_wait(core, c, data);
    }
}

/// `ipmi_cmd_poll(c)`: sends the command and receives its response here.
pub fn ipmi_cmd_poll(core: &IpmiCore, c: &mut IpmiCmd, data: &mut [u8]) {
    let mut x = core.xfer.lock();
    if ipmi_sendcmd(core.ifp, &core.regs, &mut x, c, data).is_err() {
        drop(x);
        c.c_ccode = -1;
        printf(format_args!("{}: sendcmd fails\n", core.xname()));
    } else {
        c.c_ccode = ipmi_recvcmd(core.ifp, &core.regs, &mut x, c, data);
    }
}

/// `ipmi_cmd_wait(c)`: runs the command on the core's command task queue and sleeps until it
/// is done. The command and its data are copied into a block the task holds a count of; the
/// task runs the command and sets the block's flag under its one mutex and wakes the issuer,
/// which sleeps under the same mutex, so a command done before the issuer sleeps is not
/// missed (`docs/OPENBSD_BUGS.md` 401). One lock and unlock on each side: two per command
/// where the C's `tsleep_nsec` and `wakeup` take none, the price of 401's fix.
/// Without a queue (`taskq_create` failed, 408), or without the memory for the block, the
/// command is polled.
pub fn ipmi_cmd_wait(core: &MArc<IpmiCore>, c: &mut IpmiCmd, data: &mut [u8]) {
    let len = data.len().min(IPMI_MAX_RX);
    let Some(tq) = core.cmd_taskq.get() else {
        ipmi_cmd_poll(core, c, data);
        return;
    };
    // The block is made whole, the issuer's data in it, before it is shared.
    let mut work = CmdWork {
        c: *c,
        len,
        data: [0; IPMI_MAX_RX],
    };
    work.data[..len].copy_from_slice(&data[..len]);
    let w = CmdWait {
        task: Task::unset(),
        core: core.clone(),
        st: Mutexed::new(IPL_NONE, (work, false)),
    };
    let Some(w) = MArc::new(M_DEVBUF, M_WAITOK, w) else {
        ipmi_cmd_poll(core, c, data);
        return;
    };
    w.task.set_shared(ipmi_cmd_wait_cb, MArc::erase(w.clone()));

    let res = task_add(tq, project(w.as_pin(), |w| &w.task));
    kassert!(res);
    {
        let mut st = w.st.lock();
        while !st.1 {
            let _ = st.sleep(chan(ptr::from_ref(&w.st)), PWAIT, "ipmicmd");
        }
        *c = st.0.c;
        data[..len].copy_from_slice(&st.0.data[..len]);
    }
    let res = task_del(tq, &w.task);
    kassert!(!res);
    // The task's count of the block goes: it ran and is off the queue.
    w.task.clear();
}

/// `ipmi_cmd_wait_cb(arg)`: the command task: polls the command, then wakes its issuer, both
/// under the block's lock.
fn ipmi_cmd_wait_cb(arg: &AnyArc) {
    let Some(w) = arg.downcast_ref::<CmdWait>() else {
        return;
    };
    let mut st = w.st.lock();
    let (CmdWork { c, len, data }, done) = &mut *st;
    ipmi_cmd_poll(&w.core, c, &mut data[..*len]);
    *done = true;
    wakeup(chan(ptr::from_ref(&w.st)));
}

/// `get_sdr_partial(sc, recordId, reserveId, offset, length, buffer, nxtRecordId)`: reads
/// `length` bytes of record `record_id` from `offset` into `buffer` (at most its length);
/// the next record's id, or `Err` when no byte came back.
fn get_sdr_partial(
    core: &MArc<IpmiCore>,
    record_id: u16,
    reserve_id: u16,
    offset: u8,
    length: u8,
    buffer: &mut [u8],
) -> Result<u16, Errno> {
    // 8 + max of length
    let mut cmd = [0u8; IPMI_GET_WDOG_MAX + 255];

    cmd[0..2].copy_from_slice(&reserve_id.to_le_bytes());
    cmd[2..4].copy_from_slice(&record_id.to_le_bytes());
    cmd[4] = offset;
    cmd[5] = length;

    let mut c = IpmiCmd {
        c_rssa: BMC_SA,
        c_rslun: BMC_LUN,
        c_netfn: STORAGE_NETFN,
        c_cmd: STORAGE_GET_SDR,
        c_txlen: IPMI_SET_WDOG_MAX,
        c_rxlen: 0,
        c_maxrxlen: 8 + usize::from(length),
        c_ccode: 0,
    };
    ipmi_cmd(core, &mut c, &mut cmd);
    let len = c.c_rxlen;

    let nxt = u16::from_le_bytes([cmd[0], cmd[1]]);
    if len <= 2 {
        return Err(Errno::EIO);
    }
    let n = (len - 2).min(buffer.len());
    buffer[..n].copy_from_slice(&cmd[2..2 + n]);

    Ok(nxt)
}

/// `get_sdr(sc, recid, nxtrec)`: reads a whole SDR and offers it to `add_sdr_sensor`, the
/// sensors it keeps head-inserted on `head`; the next record's id, or `Err` when it could
/// not be read.
fn get_sdr(
    core: &MArc<IpmiCore>,
    recid: u16,
    head: &mut Option<MArc<IpmiSensor>>,
) -> Result<u16, Errno> {
    // Reserve SDR
    let mut resid = [0u8; 2];
    let mut c = IpmiCmd {
        c_rssa: BMC_SA,
        c_rslun: BMC_LUN,
        c_netfn: STORAGE_NETFN,
        c_cmd: STORAGE_RESERVE_SDR,
        c_txlen: 0,
        c_maxrxlen: 2,
        c_rxlen: 0,
        c_ccode: 0,
    };
    ipmi_cmd(core, &mut c, &mut resid);
    let resid = u16::from_le_bytes(resid);

    // Get SDR Header
    let mut shdr = [0u8; SDRHDR_SIZE];
    let Ok(nxtrec) = get_sdr_partial(core, recid, resid, 0, SDRHDR_SIZE as u8, &mut shdr) else {
        printf(format_args!("{}: get header fails\n", core.xname()));
        return Err(Errno::EIO);
    };
    // Allocate space for entire SDR. Length of SDR in header does not include header length.
    // (At most 5 + 255 bytes: on the stack, where the C mallocs.)
    let sdrlen = SDRHDR_SIZE + usize::from(Sdrhdr(&shdr).record_length());
    let mut sdr = [0u8; SDRHDR_SIZE + 255];
    let psdr = &mut sdr[..sdrlen];
    psdr[..SDRHDR_SIZE].copy_from_slice(&shdr);

    // Read SDR Data maxsdrlen bytes at a time
    let maxsdrlen = MAXSDRLEN.load(Ordering::Relaxed).clamp(1, 255);
    let mut offset = SDRHDR_SIZE;
    while offset < sdrlen {
        let len = (sdrlen - offset).min(maxsdrlen);
        let piece = &mut psdr[offset..offset + len];
        if get_sdr_partial(core, recid, resid, offset as u8, len as u8, piece).is_err() {
            printf(format_args!(
                "{}: get chunk: {},{} fails\n",
                core.xname(),
                offset,
                len
            ));
            return Err(Errno::EIO);
        }
        offset += maxsdrlen;
    }

    // Add SDR to sensor list (the sensors copy what they read of it)
    add_sdr_sensor(core, psdr, head);

    Ok(nxtrec)
}

/// `getbits(bytes, bitpos, bitlen)`: `bitlen` bits from bit `bitpos` on, the highest
/// first; bits past the end read 0 (`docs/OPENBSD_BUGS.md` 403).
pub fn getbits(bytes: &[u8], bitpos: usize, bitlen: usize) -> u32 {
    let mut v = 0;
    for bit in (bitpos..bitpos + bitlen).rev() {
        v <<= 1;
        if bytes
            .get(bit >> 3)
            .is_some_and(|&b| b & (1 << (bit & 7)) != 0)
        {
            v |= 1;
        }
    }

    v
}

/// `ipmi_sensor_name(name, len, typelen, bits, bitslen)`: decodes an SDR's name (`bits`,
/// the record's bytes after its fixed part) into `name` (its length is the C's `len`),
/// NUL-terminated; `false` when the record is too short.
pub fn ipmi_sensor_name(name: &mut [u8], typelen: u8, bits: &[u8]) -> bool {
    const BCDPLUS: &[u8; 16] = b"0123456789 -.:,_";
    let len = name.len();
    let bitslen = bits.len();
    let mut out = 0usize;
    let mut put = |name: &mut [u8], ch: u8| {
        if let Some(slot) = name.get_mut(out) {
            *slot = ch;
        }
        out += 1;
    };

    let mut slen = usize::from(typelen & 0x1F);
    match typelen >> 6 {
        IPMI_NAME_BCDPLUS => {
            // Characters are encoded in 4-bit BCDPLUS
            if len < slen * 2 + 1 {
                slen = (len >> 1).saturating_sub(1);
            }
            if slen > bitslen {
                return false;
            }
            for &b in &bits[..slen] {
                put(name, BCDPLUS[usize::from(b >> 4)]);
                put(name, BCDPLUS[usize::from(b & 0xF)]);
            }
        }

        IPMI_NAME_ASCII6BIT => {
            // Characters are encoded in 6-bit ASCII: 0x00 - 0x3F maps to 0x20 - 0x5F.
            // XXX: need to calculate max len: slen = 3/4 * len
            if len < slen + 1 {
                slen = len.saturating_sub(1);
            }
            if slen * 6 / 8 > bitslen {
                return false;
            }
            for i in (0..slen * 8).step_by(6) {
                put(name, getbits(bits, i, 6) as u8 + b' ');
            }
        }

        IPMI_NAME_ASCII8BIT => {
            // Characters are 8-bit ascii
            if len < slen + 1 {
                slen = len.saturating_sub(1);
            }
            if slen > bitslen {
                return false;
            }
            for &b in &bits[..slen] {
                put(name, b);
            }
        }

        // unicode (the rest cannot be: the encoding is two bits)
        IPMI_NAME_UNICODE | 4..=u8::MAX => {}
    }
    put(name, 0);

    true
}

/// `ipow(val, exp)`: `val * 10^exp`, integer division for negative exponents.
pub fn ipow(mut val: i64, mut exp: i32) -> i64 {
    while exp > 0 {
        val = val.wrapping_mul(10);
        exp -= 1;
    }

    while exp < 0 {
        val /= 10;
        exp += 1;
    }

    val
}

/// `signextend(val, bits)`: sign-extends the `bits`-bit value `val`.
pub fn signextend(val: u64, bits: u32) -> i64 {
    let msk = (1i64 << (bits - 1)) - 1;

    ((val & !(msk as u64)) as i64).wrapping_neg() | val as i64
}

/// `ipmi_convert(v, s1, adj)`: a raw reading through the record's linear factors,
/// `y = (M * v + B * 10^K1) * 10^(K2 + adj)` (the linearization function is not applied).
pub fn ipmi_convert(v: u8, s1: &Sdrtype1<'_>, adj: i32) -> i64 {
    // Calculate linear reading variables
    let m = signextend(
        (u64::from(s1.m_tolerance() & 0xC0) << 2) + u64::from(s1.m()),
        10,
    ) as i16;
    let b = signextend(
        (u64::from(s1.b_accuracy() & 0xC0) << 2) + u64::from(s1.b()),
        10,
    ) as i16;
    let k1 = signextend(u64::from(s1.rbexp() & 0xF), 4) as i8;
    let k2 = signextend(u64::from(s1.rbexp() >> 4), 4) as i8;

    // Calculate sensor reading:
    //  y = L((M * v + (B * 10^K1)) * 10^(K2+adj)
    //
    // This commutes out to:
    //  y = L(M*v * 10^(K2+adj) + B * 10^(K1+K2+adj));
    // Linearization function: y = f(x) 0 : y = x 1 : y = ln(x) 2 : y = log10(x) 3 : y =
    // log2(x) 4 : y = e^x 5 : y = 10^x 6 : y = 2^x 7 : y = 1/x 8 : y = x^2 9 : y = x^3 10 :
    // y = square root(x) 11 : y = cube root(x)
    // The C's long arithmetic, which a BMC's factors can overflow: wrapping, as LP64's
    // two's complement does.
    ipow(i64::from(m) * i64::from(v), i32::from(k2) + adj)
        .wrapping_add(ipow(i64::from(b), i32::from(k1) + i32::from(k2) + adj))
}

/// `ipmi_sensor_status(sc, psensor, reading)`: converts the reading into the sensor's value
/// and returns its status.
fn ipmi_sensor_status(psensor: &IpmiSensor, reading: [u8; 8]) -> SensorStatus {
    let s1 = Sdrtype1(&psensor.i_sdr);
    let sensor = &psensor.i_sensor;

    // Get reading of sensor
    match sensor.r#type.get() {
        SENSOR_TEMP => sensor
            .value
            .set(ipmi_convert(reading[0], &s1, 6).wrapping_add(273_150_000)),

        SENSOR_VOLTS_DC | SENSOR_VOLTS_AC | SENSOR_AMPS | SENSOR_WATTS => {
            sensor.value.set(ipmi_convert(reading[0], &s1, 6));
        }

        SENSOR_FANRPM => {
            sensor.value.set(ipmi_convert(reading[0], &s1, 0));
            if (s1.units1() >> 3) & 0x7 == 0x3 {
                // RPS -> RPM
                sensor.value.set(sensor.value.get().wrapping_mul(60));
            }
        }
        _ => {}
    }

    // Return Sensor Status
    match (psensor.etype << 8) + psensor.stype {
        IPMI_SENSOR_TYPE_TEMP
        | IPMI_SENSOR_TYPE_VOLT
        | IPMI_SENSOR_TYPE_CURRENT
        | IPMI_SENSOR_TYPE_FAN => {
            // non-recoverable threshold
            if reading[2] & ((1 << 5) | (1 << 2)) != 0 {
                return SENSOR_S_CRIT;
            // critical threshold
            } else if reading[2] & ((1 << 4) | (1 << 1)) != 0 {
                return SENSOR_S_CRIT;
            // non-critical threshold
            } else if reading[2] & ((1 << 3) | (1 << 0)) != 0 {
                return SENSOR_S_WARN;
            }
        }

        IPMI_SENSOR_TYPE_INTRUSION => {
            sensor.value.set(i64::from(reading[2] & 1));
            if reading[2] & 0x1 != 0 {
                return SENSOR_S_CRIT;
            }
        }

        IPMI_SENSOR_TYPE_PWRSUPPLY => {
            // Reading: 1 = present+powered, 0 = otherwise
            sensor.value.set(i64::from(reading[2] & 1));
            if reading[2] & 0x10 != 0 {
                // XXX: Need sysctl type for Power Supply types
                //   ok: power supply installed && powered
                // warn: power supply installed && !powered
                // crit: power supply !installed
                return SENSOR_S_CRIT;
            }
            if reading[2] & 0x08 != 0 {
                // Power supply AC lost
                return SENSOR_S_WARN;
            }
        }
        _ => {}
    }

    SENSOR_S_OK
}

/// `read_sensor(sc, psensor)`: reads the sensor from its owner.
fn read_sensor(core: &MArc<IpmiCore>, psensor: &IpmiSensor) -> Result<(), Errno> {
    let s1 = Sdrtype1(&psensor.i_sdr);
    let mut data = [0u8; 8];

    data[0] = psensor.i_num as u8;

    let mut c = IpmiCmd {
        c_rssa: i32::from(s1.owner_id()),
        c_rslun: i32::from(s1.owner_lun()),
        c_netfn: SE_NETFN,
        c_cmd: SE_GET_SENSOR_READING,
        c_txlen: 1,
        c_maxrxlen: data.len(),
        c_rxlen: 0,
        c_ccode: 0,
    };
    ipmi_cmd(core, &mut c, &mut data);

    if c.c_ccode != 0 {
        return Err(Errno::EIO);
    }
    let sensor = &psensor.i_sensor;
    sensor.flags.set(sensor.flags.get() & !SENSOR_FINVALID);
    if data[1] & IPMI_INVALID_SENSOR != 0 || (data[1] & IPMI_DISABLED_SENSOR == 0 && data[0] == 0) {
        sensor.flags.set(sensor.flags.get() | SENSOR_FINVALID);
    }
    sensor.status.set(ipmi_sensor_status(psensor, data));
    Ok(())
}

/// `ipmi_sensor_type(type, ext_type, units2, entity)`: the `sensors(9)` type of an IPMI
/// sensor, `None` for one the driver does not export.
pub fn ipmi_sensor_type(
    r#type: i32,
    ext_type: i32,
    units2: i32,
    entity: i32,
) -> Option<SensorType> {
    match units2 {
        IPMI_UNIT_TYPE_AMPS => return Some(SENSOR_AMPS),

        IPMI_UNIT_TYPE_RPM => return Some(SENSOR_FANRPM),

        // XXX sensors framework distinguishes AC/DC but ipmi does not
        IPMI_UNIT_TYPE_VOLTS => return Some(SENSOR_VOLTS_DC),

        IPMI_UNIT_TYPE_WATTS => return Some(SENSOR_WATTS),
        _ => {}
    }

    match (ext_type << 8) | r#type {
        IPMI_SENSOR_TYPE_TEMP => return Some(SENSOR_TEMP),

        IPMI_SENSOR_TYPE_PWRSUPPLY => {
            if entity == IPMI_ENTITY_PWRSUPPLY {
                return Some(SENSOR_INDICATOR);
            }
        }

        IPMI_SENSOR_TYPE_INTRUSION => return Some(SENSOR_INDICATOR),
        _ => {}
    }

    None
}

/// `add_sdr_sensor(sc, psdr, sdrlen)`: exports the sensors of a full or compact record;
/// whether any was kept.
fn add_sdr_sensor(core: &MArc<IpmiCore>, psdr: &[u8], head: &mut Option<MArc<IpmiSensor>>) -> bool {
    let mut name = [0u8; 64];

    match Sdrhdr(psdr).record_type() {
        IPMI_SDR_TYPEFULL => {
            let s1 = Sdrtype1(psdr);
            let bits = psdr.get(SDRTYPE1_NAME..).unwrap_or(&[]);
            if !ipmi_sensor_name(&mut name, s1.typelen(), bits) {
                return false;
            }
            let child = Child {
                count: 1,
                sensor_num: i32::from(s1.sensor_num()),
                sensor_type: i32::from(s1.sensor_type()),
                ext_type: i32::from(s1.event_code()),
                sensor_base: 0,
                entity: i32::from(s1.entity_id()),
            };
            add_child_sensors(core, psdr, &child, &name, head)
        }

        IPMI_SDR_TYPECOMPACT => {
            let s2 = Sdrtype2(psdr);
            let bits = psdr.get(SDRTYPE2_NAME..).unwrap_or(&[]);
            if !ipmi_sensor_name(&mut name, s2.typelen(), bits) {
                return false;
            }
            let child = Child {
                count: i32::from(s2.share1() & 0xF),
                sensor_num: i32::from(s2.sensor_num()),
                sensor_type: i32::from(s2.sensor_type()),
                ext_type: i32::from(s2.event_code()),
                sensor_base: i32::from(s2.share2() & 0x7F),
                entity: i32::from(s2.entity_id()),
            };
            add_child_sensors(core, psdr, &child, &name, head)
        }

        _ => false,
    }
}

/// `add_child_sensors`' description of a record's sensors: how many, the first's number,
/// their types, the first instance number and the entity.
struct Child {
    /// `count`.
    count: i32,
    /// `sensor_num`.
    sensor_num: i32,
    /// `sensor_type`.
    sensor_type: i32,
    /// `ext_type`: the event/reading type.
    ext_type: i32,
    /// `sensor_base`.
    sensor_base: i32,
    /// `entity`.
    entity: i32,
}

/// `add_child_sensors(sc, psdr, count, sensor_num, sensor_type, ext_type, sensor_base,
/// entity, name)`: one `sensors(9)` sensor per sensor of the record that answers a reading,
/// attached to the core's sensor device and head-inserted on `head`; whether any was.
fn add_child_sensors(
    core: &MArc<IpmiCore>,
    psdr: &[u8],
    ch: &Child,
    name: &[u8],
    head: &mut Option<MArc<IpmiSensor>>,
) -> bool {
    let s1 = Sdrtype1(psdr);
    let mut rc = false;

    let Some(typ) = ipmi_sensor_type(
        ch.sensor_type,
        ch.ext_type,
        i32::from(s1.units2()),
        ch.entity,
    ) else {
        // dbg_printf(5, "Unknown sensor type ..."): IPMI_DEBUG is not configured.
        return false;
    };
    let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
    let mut i_sdr = [0u8; SDRTYPE1_NAME];
    let n = psdr.len().min(SDRTYPE1_NAME);
    i_sdr[..n].copy_from_slice(&psdr[..n]);
    for idx in 0..ch.count {
        let s = IpmiSensor {
            i_sdr,
            i_num: ch.sensor_num + idx,
            stype: ch.sensor_type,
            etype: ch.ext_type,
            i_sensor: Ksensor::new(),
            list: OnceStatic::new(),
        };
        let Some(psensor) = MArc::new(M_DEVBUF, M_NOWAIT, s) else {
            break;
        };

        // Initialize BSD Sensor info
        psensor.i_sensor.r#type.set(typ);
        let mut desc = [0u8; 32];
        if ch.count > 1 {
            snprintf(
                &mut desc,
                format_args!("{} - {}", Str(name), ch.sensor_base + idx),
            );
        } else {
            strlcpy(&mut desc, name);
        }
        psensor.i_sensor.desc.set(desc);

        if read_sensor(core, &psensor).is_ok() {
            if let Some(next) = head.take() {
                let _ = psensor.list.set(next);
            }
            sensor_attach_pin(&core.sensordev, project(psensor.as_pin(), |s| &s.i_sensor));
            *head = Some(psensor);
            rc = true;
        }
    }

    rc
}

/// `ipmi_refresh_sensors(sc)`: rereads the sensor after `current` (the first after the
/// last), which becomes current.
fn ipmi_refresh_sensors<'a>(
    core: &MArc<IpmiCore>,
    first: &'a IpmiSensor,
    current: &mut &'a IpmiSensor,
) {
    *current = current.list.get().map_or(first, |n| &**n);

    if read_sensor(core, current).is_err() {
        // dbg_printf(1, "error reading ..."): IPMI_DEBUG is not configured.
    }
}

/// `ipmi_map_regs(sc, ia)`: picks the interface and maps its registers; `None` (with the
/// C's message for a failed map) when the type is unknown or the map fails.
fn ipmi_map_regs(
    ia: &IpmiAttachArgs,
    xname: &[u8; 16],
    map: IpmiMapFn<'_>,
) -> Option<(&'static dyn IpmiIf, Regs)> {
    let ifp = ipmi_get_if(ia.iaa_if_type)?;
    let spacing = ia.iaa_if_iospacing;
    // The mapping covers the last register's whole word (the C maps nregs * spacing bytes
    // and reads 4 at the last register when iosize is 4). A node's spacing or width too
    // large for the address space fails as a refused map, as the C's `bus_space_map` of
    // its wrapped `int` size does.
    let size = ifp.nregs().checked_mul(spacing);
    let span = ifp
        .nregs()
        .saturating_sub(1)
        .checked_mul(spacing)
        .and_then(|last| last.checked_add(ia.iaa_if_iosize));
    let regs = match (size, span) {
        (Some(size), Some(span)) => map(ia.iaa_if_iotype, ia.iaa_if_iobase, span.max(size)),
        _ => None,
    };
    let Some(regs) = regs else {
        // The C prints its `int` product.
        printf(format_args!(
            "{}: bus_space_map({:x} {:x} 0) failed\n",
            Str(xname),
            ia.iaa_if_iobase,
            (ifp.nregs() as u32).wrapping_mul(spacing as u32)
        ));
        return None;
    };
    Some((
        ifp,
        Regs::mem(regs, ia.iaa_if_iospacing, ia.iaa_if_iosize, xname),
    ))
}

/// `ipmi_poll_thread(arg)`: reads the SDRs and adds the sensors, then rereads one every
/// `SENSOR_REFRESH_RATE` seconds while running. A failed scan keeps the registers mapped
/// for the watchdog and `/dev/ipmi` (`docs/OPENBSD_BUGS.md` 406) and the sensors it
/// attached on the core.
fn ipmi_poll_thread(arg: AnyArc) {
    let Some(core) = arg.downcast_arc::<IpmiCore>() else {
        return;
    };

    // Scan SDRs, add sensors
    let mut head = None;
    let mut rec: u16 = 0;
    while rec != 0xFFFF {
        let Ok(next) = get_sdr(&core, rec, &mut head) else {
            if let Some(h) = head {
                let _ = core.sensors.set(h);
            }
            printf(format_args!("{}: no SDRs IPMI disabled\n", core.xname()));
            return;
        };
        rec = next;
        let _ = tsleep_nsec(
            chan(ptr::from_ref(&*core)),
            PWAIT,
            "ipmirun",
            MSEC_TO_NSEC_1,
        );
    }

    // initialize sensor list for thread
    let Some(h) = head else {
        return;
    };
    let _ = core.sensors.set(h);
    let Some(first) = core.sensors.get() else {
        return;
    };
    let mut current: &IpmiSensor = first;

    core.sensordev.xname.set(core.xname);
    sensordev_install_pin(project(core.as_pin(), |c| &c.sensordev));

    while core.running.load(Ordering::Relaxed) {
        ipmi_refresh_sensors(&core, first, &mut current);
        let _ = tsleep_nsec(
            chan(ptr::from_ref(&core.running)),
            PWAIT,
            "ipmi_poll",
            sec_to_nsec(SENSOR_REFRESH_RATE),
        );
    }
}

/// `msec_to_nsec(1)`: the scan's pause between two records.
const MSEC_TO_NSEC_1: u64 = 1_000_000;

/// `ipmi_create_thread(arg)`: starts the sensor thread, named as the device.
fn ipmi_create_thread(arg: AnyArc) {
    let Some(core) = arg.downcast_ref::<IpmiCore>() else {
        return;
    };
    let mut name = [0u8; 16];
    let n = core.name_bytes().len();
    name[..n].copy_from_slice(core.name_bytes());

    if thread::create(&name[..n], Start::Shared(ipmi_poll_thread, arg)).is_err() {
        printf(format_args!(
            "{}: unable to create run thread, ipmi disabled\n",
            Str(&name)
        ));
    }
}

/// `ipmi_attach_common(sc, ia)`: maps the registers, starts the sensor thread, prints the
/// interface, registers the watchdog and readies `/dev/ipmi` and the command task queue.
/// The core is the units table's under the device's unit, and the front's (its softc's, for
/// `ipmi_activate`). An unknown interface type or a failed map prints and stops
/// (`docs/OPENBSD_BUGS.md` 405): `None`.
pub fn ipmi_attach_common(a: &IpmiAttach<'_>) -> Option<MArc<IpmiCore>> {
    // Map registers
    let Some((ifp, regs)) = ipmi_map_regs(&a.ia, &a.xname, a.map) else {
        printf(format_args!(
            ": unable to map interface type {}\n",
            a.ia.iaa_if_type
        ));
        return None;
    };
    ipmi_attach_core(a.unit, &a.xname, &a.ia, ifp, regs)
}

/// `ipmi_attach_common` once the registers are mapped: the core made and registered; `None`
/// when its memory is not there (the C's thread allocation).
fn ipmi_attach_core(
    unit: i32,
    xname: &[u8; 16],
    ia: &IpmiAttachArgs,
    ifp: &'static dyn IpmiIf,
    regs: Regs,
) -> Option<MArc<IpmiCore>> {
    let Some(core) = ipmi_core_new(xname, ifp, regs) else {
        printf(format_args!(": unable to allocate thread\n"));
        return None;
    };

    // Setup threads
    thread::create_deferred(Start::Shared(ipmi_create_thread, MArc::erase(core.clone())));

    ipmi_print_attach(ia, ifp);

    // setup flag to exclude iic
    IPMI_ENABLED.store(1, Ordering::Relaxed);

    // Setup Watchdog timer
    core.wdog_tickle_task
        .set_shared(ipmi_watchdog_tickle, MArc::erase(core.clone()));
    wdog_register(MArc::erase(core.clone()), ipmi_watchdog);

    // (rw_init, msgid and c_ccode: the core's ioctl state was made so.)

    // Commands polled without a queue (the C dereferences NULL, 408).
    if let Some(tq) = taskq_create(b"ipmicmd", 1, IPL_MPFLOOR, TASKQ_MPSAFE) {
        let _ = core.cmd_taskq.set(tq);
    }

    ipmi_units_set(unit, &core);
    Some(core)
}

/// `ipmi_attach_common`'s attach line: the revision, the interface, its registers' base,
/// size and spacing when it has registers, and the interrupt when there is one.
fn ipmi_print_attach(ia: &IpmiAttachArgs, ifp: &dyn IpmiIf) {
    printf(format_args!(
        ": version {}.{} interface {}",
        ia.iaa_if_rev >> 4,
        ia.iaa_if_rev & 0xF,
        ifp.name()
    ));
    if ifp.nregs() > 0 {
        printf(format_args!(
            " {}base 0x{:x}/{:x} spacing {}",
            if ia.iaa_if_iotype == b'i' {
                "io"
            } else {
                "mem"
            },
            ia.iaa_if_iobase,
            ia.iaa_if_iospacing * ifp.nregs(),
            ia.iaa_if_iospacing
        ));
    }
    if ia.iaa_if_irq != -1 {
        printf(format_args!(" irq {}", ia.iaa_if_irq));
    }
    printf(format_args!("\n"));
}

/// The core of a BMC whose registers are `regs`: nothing started, nothing registered (the
/// softc's fields as `ipmi_attach_common` sets them before it starts anything); `None`
/// without the memory.
fn ipmi_core_new(xname: &[u8; 16], ifp: &'static dyn IpmiIf, regs: Regs) -> Option<MArc<IpmiCore>> {
    let wdog_tickle_task = MArc::new(M_DEVBUF, M_NOWAIT, Task::unset())?;
    MArc::new(
        M_DEVBUF,
        M_NOWAIT,
        IpmiCore {
            xname: *xname,
            ifp,
            regs,
            xfer: Mutexed::new(IPL_NONE, IpmiXfer::new()),
            ioctl: Rwlocked::new(
                "ipmiioctl",
                IoctlState {
                    req: IpmiReq {
                        msgid: -1,
                        ..zeroed()
                    },
                    cmd: IpmiCmd {
                        c_ccode: -1,
                        ..IpmiCmd::default()
                    },
                    buf: [0; IPMI_MAX_RX],
                },
            ),
            cmd_taskq: OnceStatic::new(),
            wdog_period: AtomicI32::new(0),
            wdog_tickle_task,
            sensors: OnceStatic::new(),
            sensordev: Ksensordev::new(),
            running: AtomicBool::new(true),
        },
    )
}

/// Records `core` as `/dev/ipmi<unit>`.
fn ipmi_units_set(unit: i32, core: &MArc<IpmiCore>) {
    let Ok(u) = usize::try_from(unit) else {
        return;
    };
    let mut units = IPMI_UNITS.lock();
    let have = units.len();
    if have <= u {
        if units.try_reserve(u + 1 - have).is_err() {
            return;
        }
        units.resize_with(u + 1, || None);
    }
    units[u] = Some(core.clone());
}

/// `ipmi_activate(self, act)`: disarms the watchdog at powerdown.
pub fn ipmi_activate(core: &MArc<IpmiCore>, act: i32) -> Result<(), Errno> {
    if act == DVACT_POWERDOWN {
        wdog_shutdown(&MArc::erase(core.clone()));
    }

    Ok(())
}

/// The core attached as unit `unit` (`device_lookup(&ipmi_cd, unit)`'s softc), for
/// `/dev/ipmiN`.
fn ipmi_core(unit: i32) -> Option<MArc<IpmiCore>> {
    let unit = usize::try_from(unit).ok()?;
    IPMI_UNITS.lock().get(unit)?.clone()
}

/// `ipmilookup(dev)`: the core of `/dev/ipmiN`, counted (the C's `device_lookup` reference,
/// which it never gives back: here the handle's drop, `docs/OPENBSD_BUGS.md` 404).
fn ipmilookup(dev: Dev) -> Option<MArc<IpmiCore>> {
    ipmi_core(i32::try_from(minor(dev)).ok()?)
}

/// `ipmiopen(dev, flags, mode, p)`.
pub fn ipmiopen(dev: Dev, _flags: i32, _mode: i32) -> Result<(), Errno> {
    ipmilookup(dev).map(drop).ok_or(Errno::ENXIO)
}

/// `ipmiclose(dev, flags, mode, p)`.
pub fn ipmiclose(dev: Dev, _flags: i32, _mode: i32) -> Result<(), Errno> {
    ipmilookup(dev).map(drop).ok_or(Errno::ENXIO)
}

/// `ipmiioctl(dev, cmd, data, flag, proc)`: `/dev/ipmi`'s requests, one at a time under the
/// ioctl lock; `data` is the request's argument bytes.
pub fn ipmiioctl(dev: Dev, cmd: u64, data: &mut [u8], _flag: i32) -> Result<(), Errno> {
    let Some(core) = ipmilookup(dev) else {
        return Err(Errno::ENXIO);
    };

    let mut st = core.ioctl.write();
    let (rc, reset) = ipmiioctl_locked(&core, &mut st, cmd, data);
    if reset {
        // reset:
        st.req.msgid = -1;
        st.cmd.c_ccode = -1;
    }
    // done:
    rc
}

/// `ipmiioctl`'s switch under the lock: the result, and whether to reset the request (the
/// C's `goto reset`).
fn ipmiioctl_locked(
    core: &MArc<IpmiCore>,
    st: &mut IoctlState,
    cmd: u64,
    data: &mut [u8],
) -> (Result<(), Errno>, bool) {
    st.cmd.c_maxrxlen = st.buf.len();

    match cmd {
        IPMICTL_SEND_COMMAND => {
            let Some(req) = pod_from_bytes::<IpmiReq>(data) else {
                return (Err(Errno::EINVAL), true);
            };
            if req.msgid == -1 {
                return (Err(Errno::EINVAL), true);
            }
            if st.req.msgid != -1 {
                return (Err(Errno::EBUSY), true);
            }
            let len = usize::from(req.msg.data_len);
            if len > st.cmd.c_maxrxlen {
                return (Err(Errno::E2BIG), true);
            }
            st.req = req;
            st.cmd.c_ccode = -1;
            if let Err(e) = UserPtr::<u8>::new(req.msg.data).copyin_slice(&mut st.buf[..len]) {
                return (Err(e), true);
            }
            kassert!(st.cmd.c_ccode == -1);

            // Execute a command synchronously.
            st.cmd.c_netfn = i32::from(req.msg.netfn);
            st.cmd.c_cmd = i32::from(req.msg.cmd);
            st.cmd.c_txlen = len;
            st.cmd.c_rxlen = 0;
            ipmi_cmd(core, &mut st.cmd, &mut st.buf);
            (Ok(()), false)
        }
        IPMICTL_RECEIVE_MSG_TRUNC | IPMICTL_RECEIVE_MSG => {
            let Some(mut recv) = pod_from_bytes::<IpmiRecv>(data) else {
                return (Err(Errno::EINVAL), true);
            };
            if st.req.msgid == -1 {
                return (Err(Errno::EINVAL), true);
            }
            if st.cmd.c_ccode == -1 {
                return (Err(Errno::EAGAIN), true);
            }
            let ccode = (st.cmd.c_ccode & 0xff) as u8;
            if let Err(e) = UserPtr::<u8>::new(recv.msg.data).copyout(&ccode) {
                return (Err(e), true);
            }

            // Return a command result.
            recv.recv_type = IPMI_RESPONSE_RECV_TYPE;
            recv.msgid = st.req.msgid;
            recv.msg.netfn = st.req.msg.netfn;
            recv.msg.cmd = st.req.msg.cmd;
            recv.msg.data_len = (st.cmd.c_rxlen + 1) as u16;
            pod_to_bytes(&recv, data);

            let n = st.cmd.c_rxlen.min(st.buf.len());
            let rc = match UserPtr::<u8>::new(recv.msg.data).checked_add(1) {
                Some(p) => p.copyout_slice(&st.buf[..n]),
                None => Err(Errno::EFAULT),
            };
            // Always reset state after command completion.
            (rc, true)
        }
        IPMICTL_SET_MY_ADDRESS_CMD => match pod_from_bytes::<i32>(data) {
            Some(iv) if (0..=RSSA_MASK).contains(&iv) => {
                st.cmd.c_rssa = iv;
                (Ok(()), false)
            }
            _ => (Err(Errno::EINVAL), true),
        },
        IPMICTL_GET_MY_ADDRESS_CMD => (put_int(data, st.cmd.c_rssa), false),
        IPMICTL_SET_MY_LUN_CMD => match pod_from_bytes::<i32>(data) {
            Some(iv) if (0..=LUN_MASK).contains(&iv) => {
                st.cmd.c_rslun = iv;
                (Ok(()), false)
            }
            _ => (Err(Errno::EINVAL), true),
        },
        IPMICTL_GET_MY_LUN_CMD => (put_int(data, st.cmd.c_rslun), false),
        // IPMICTL_SET_GETS_EVENTS_CMD, IPMICTL_REGISTER_FOR_CMD,
        // IPMICTL_UNREGISTER_FOR_CMD and the rest: nothing to do.
        _ => (Ok(()), false),
    }
}

/// `*(int *)data = v`.
fn put_int(data: &mut [u8], v: i32) -> Result<(), Errno> {
    if pod_to_bytes(&v, data) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// `ipmi_watchdog(arg, period)`: `kern_watchdog.c`'s callback, over the core it registered:
/// sets the period (at least `MIN_PERIOD` seconds, 0 disarms) or, unchanged, tickles the
/// BMC's timer from `systq`.
fn ipmi_watchdog(owner: &AnyArc, period: i32) -> i32 {
    let Some(core) = owner.downcast_ref::<IpmiCore>() else {
        return period;
    };
    let mut period = period;

    if core.wdog_period.load(Ordering::Relaxed) == period {
        if period != 0 {
            let _ = task_del(&SYSTQ, &core.wdog_tickle_task);
            let res = task_add(&SYSTQ, core.wdog_tickle_task.as_pin());
            kassert!(res);
        }
        return period;
    }

    if period < MIN_PERIOD && period > 0 {
        period = MIN_PERIOD;
    }
    core.wdog_period.store(period, Ordering::Relaxed);
    if let Some(core) = owner.clone().downcast_arc::<IpmiCore>() {
        ipmi_watchdog_set(&core);
    }
    printf(format_args!(
        "{}: watchdog {}abled\n",
        core.xname(),
        if period == 0 { "dis" } else { "en" }
    ));
    period
}

/// `ipmi_watchdog_tickle(arg)`: Reset Watchdog Timer.
fn ipmi_watchdog_tickle(arg: &AnyArc) {
    let Some(core) = arg.clone().downcast_arc::<IpmiCore>() else {
        return;
    };

    let mut c = IpmiCmd {
        c_rssa: BMC_SA,
        c_rslun: BMC_LUN,
        c_netfn: APP_NETFN,
        c_cmd: APP_RESET_WATCHDOG,
        c_txlen: 0,
        c_maxrxlen: 0,
        c_rxlen: 0,
        c_ccode: 0,
    };
    ipmi_cmd(&core, &mut c, &mut []);
}

/// `ipmi_watchdog_set(arg)`: Get Watchdog Timer, then Set Watchdog Timer with the core's
/// period, "don't stop" and the reboot action (both cleared for 0).
fn ipmi_watchdog_set(core: &MArc<IpmiCore>) {
    let mut wdog = [0u8; IPMI_GET_WDOG_MAX];

    let mut c = IpmiCmd {
        c_rssa: BMC_SA,
        c_rslun: BMC_LUN,
        c_netfn: APP_NETFN,
        c_cmd: APP_GET_WATCHDOG_TIMER,
        c_txlen: 0,
        c_maxrxlen: IPMI_GET_WDOG_MAX,
        c_rxlen: 0,
        c_ccode: 0,
    };
    ipmi_cmd(core, &mut c, &mut wdog);

    // Period is 10ths/sec
    let period = core.wdog_period.load(Ordering::Relaxed);
    let timo = (period.wrapping_mul(10) as u16).to_le_bytes();

    wdog[IPMI_SET_WDOG_TIMOL..IPMI_SET_WDOG_TIMOL + 2].copy_from_slice(&timo);
    wdog[IPMI_SET_WDOG_TIMER] &= !IPMI_WDOG_DONTSTOP;
    wdog[IPMI_SET_WDOG_TIMER] |= if period == 0 { 0 } else { IPMI_WDOG_DONTSTOP };
    wdog[IPMI_SET_WDOG_ACTION] &= !IPMI_WDOG_MASK;
    wdog[IPMI_SET_WDOG_ACTION] |= if period == 0 {
        IPMI_WDOG_DISABLED
    } else {
        IPMI_WDOG_REBOOT
    };

    let mut c = IpmiCmd {
        c_rssa: BMC_SA,
        c_rslun: BMC_LUN,
        c_netfn: APP_NETFN,
        c_cmd: APP_SET_WATCHDOG_TIMER,
        c_txlen: IPMI_SET_WDOG_MAX,
        c_maxrxlen: 0,
        c_rxlen: 0,
        c_ccode: 0,
    };
    ipmi_cmd(core, &mut c, &mut wdog);
}

/// Forgets the units table, for the host tests (`testing.md`): its cores' handles are
/// forgotten, never dropped (they may be an earlier test's memory).
#[cfg(any(test, feature = "doubles"))]
pub fn ipmi_test_reset() {
    let old = core::mem::take(&mut *IPMI_UNITS.lock());
    core::mem::forget(old);
    IPMI_ENABLED.store(0, Ordering::Relaxed);
}

impl<G: ProcGlue> CharDevice<G> for IpmiDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        ipmiopen(dev, oflags, devtype)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        ipmiclose(dev, fflag, devtype)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        ipmiioctl(dev, cmd, data, fflag)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The three interfaces' state machines against a simulated BMC (LZ's tests, over the
    // registers' double), the refusals before anything is sent, and the bounded copies of a
    // response longer than its buffers (docs/OPENBSD_BUGS.md 402).

    use super::*;
    use crate::dev::ipmivar::{APP_GET_DEVICE_ID, IPMI_IF_SSIF};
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
                (STORAGE_NETFN, STORAGE_GET_SDR) if self.sdrs.is_empty() => rsp.push(0xcb),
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
        // 402: a response longer than the caller's buffer stops at its end, and c_rxlen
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
    fn bt_reads_a_length_of_0xff_once() {
        // The C's `u_int8_t i <= len` never ends for a length byte of 0xFF (402): here the
        // loop reads the 255 bytes the length names and stops, the copy bounded by sc_buf.
        let bmc = Bmc {
            long_id: Some(251),
            ..Bmc::default()
        };
        let (ifp, f, r) = fake(IPMI_IF_BT, bmc);
        let mut x = IpmiXfer::new();
        let (cc, data) = get_device_id(ifp, &r, &mut x);
        assert_eq!(cc, 0);
        assert_eq!(data.len(), 32);
        match &*f.wire.lock().unwrap() {
            Wire::Bt { rbuf, pos, .. } => {
                assert_eq!(rbuf[0], 0xff);
                assert_eq!(*pos, 256, "the length byte and the 255 it names");
            }
            _ => unreachable!(),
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

    /// The tests share the units table and the polled/queued switch.
    fn setup() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        let g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::testutil::install();
        g
    }

    const XNAME: [u8; 16] = *b"ipmi0\0\0\0\0\0\0\0\0\0\0\0";

    /// A core over a simulated BMC of `iftype`, nothing started.
    fn core_over(iftype: i32, bmc: Bmc) -> (MArc<IpmiCore>, &'static FakeBmc) {
        let (ifp, f, r) = fake(iftype, bmc);
        (ipmi_core_new(&XNAME, ifp, r).unwrap(), f)
    }

    /// A full record (type 1): a threshold temperature sensor in degrees C, `y = v`.
    fn full_temp(num: u8, name: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; SDRTYPE1_NAME];
        r[2] = 0x51;
        r[3] = IPMI_SDR_TYPEFULL;
        r[5] = BMC_SA as u8; // owner_id
        r[7] = num; // sensor_num
        r[12] = 0x01; // sensor_type: temperature
        r[13] = 0x01; // event_code: threshold
        r[21] = 1; // units2: degrees C
        r[24] = 1; // m
        r[47] = 0xc0 | name.len() as u8; // typelen: 8-bit ASCII
        r.extend_from_slice(name);
        r[4] = (r.len() - 5) as u8;
        r
    }

    /// A compact record (type 2): `count` sensors of type `stype` from `num`, instances
    /// from 1.
    fn compact(num: u8, count: u8, stype: u8, event: u8, name: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; SDRTYPE2_NAME];
        r[3] = IPMI_SDR_TYPECOMPACT;
        r[5] = BMC_SA as u8;
        r[7] = num;
        r[12] = stype;
        r[13] = event;
        r[23] = count; // share1
        r[24] = 1; // share2: instance base
        r[31] = 0xc0 | name.len() as u8;
        r.extend_from_slice(name);
        r[4] = (r.len() - 5) as u8;
        r
    }

    fn desc(s: &IpmiSensor) -> Vec<u8> {
        let d = s.i_sensor.desc.get();
        let l = d.iter().position(|&b| b == 0).unwrap_or(d.len());
        d[..l].to_vec()
    }

    #[test]
    fn the_sdr_repository_becomes_sensors() {
        let _g = setup();
        crate::testutil::set_cold(true);
        let bmc = Bmc {
            sdrs: vec![
                full_temp(1, b"CPU Temp"),
                // QEMU's default record: a watchdog sensor, which ipmi(4) does not export.
                compact(2, 1, 0x23, 0x6f, b"Watchdog"),
                compact(3, 2, 0x05, 0x6f, b"Lid"),
                // A sensor that does not answer its reading is not attached.
                full_temp(9, b"Gone"),
            ],
            readings: vec![(1, [25, 0x40, 0]), (3, [0, 0x40, 1]), (4, [0, 0x40, 0])],
            ..Bmc::default()
        };
        let (core, f) = core_over(IPMI_IF_KCS, bmc);

        let mut head = None;
        let mut rec = 0u16;
        let mut n = 0;
        while rec != 0xFFFF {
            rec = get_sdr(&core, rec, &mut head).unwrap();
            n += 1;
        }
        assert_eq!(n, 4);

        // SLIST_INSERT_HEAD: the newest first, each linked to the one before it.
        let first = head.unwrap();
        let mut sensors: Vec<&IpmiSensor> = vec![&first];
        while let Some(next) = sensors.last().unwrap().list.get() {
            sensors.push(next);
        }
        assert_eq!(
            sensors.iter().map(|s| desc(s)).collect::<Vec<_>>(),
            [
                b"Lid - 2".to_vec(),
                b"Lid - 1".to_vec(),
                b"CPU Temp".to_vec()
            ]
        );
        let temp = sensors[2];
        assert_eq!(temp.i_sensor.r#type.get(), SENSOR_TEMP);
        assert_eq!(temp.i_sensor.value.get(), 25_000_000 + 273_150_000);
        assert_eq!(temp.i_sensor.status.get(), SENSOR_S_OK);
        assert_eq!(temp.i_sensor.flags.get() & SENSOR_FINVALID, 0);
        assert_eq!(sensors[1].i_sensor.r#type.get(), SENSOR_INDICATOR);
        assert_eq!(sensors[1].i_sensor.value.get(), 1);
        assert_eq!(sensors[1].i_sensor.status.get(), SENSOR_S_CRIT);
        assert_eq!(sensors[0].i_sensor.value.get(), 0);
        assert_eq!(sensors[0].i_sensor.status.get(), SENSOR_S_OK);
        assert_eq!(core.sensordev.sensors_count.get(), 3);

        // The first record: its header, then MAXSDRLEN pieces.
        let gets = f
            .bmc
            .log()
            .iter()
            .filter(|r| r[1] == STORAGE_GET_SDR as u8)
            .map(|r| (r[6], r[7]))
            .take(4)
            .collect::<Vec<_>>();
        assert_eq!(gets, [(0, 5), (5, 16), (21, 16), (37, 16)]);

        // The refresh walks the chain from the second, wrapping at its end; each step reads
        // its sensor again.
        let reads = || {
            f.bmc
                .log()
                .iter()
                .filter(|r| r[1] == SE_GET_SENSOR_READING as u8)
                .count()
        };
        let before = reads();
        let mut cur: &IpmiSensor = &first;
        let mut seen = Vec::new();
        for _ in 0..4 {
            ipmi_refresh_sensors(&core, &first, &mut cur);
            seen.push(desc(cur));
        }
        assert_eq!(
            seen,
            [
                b"Lid - 1".to_vec(),
                b"CPU Temp".to_vec(),
                b"Lid - 2".to_vec(),
                b"Lid - 1".to_vec()
            ]
        );
        assert_eq!(reads(), before + 4);
        // The sensors stay linked on the core's device, which lives for ever, as the
        // thread leaves them.
        assert!(core.sensors.set(first).is_ok());
        core::mem::forget(core);
        crate::testutil::set_cold(false);
    }

    #[test]
    fn sign_extension_and_powers_of_ten() {
        assert_eq!(signextend(0x1ff, 10), 0x1ff);
        assert_eq!(signextend(0x200, 10), -512);
        assert_eq!(signextend(0x3ff, 10), -1);
        assert_eq!(signextend(0x7, 4), 7);
        assert_eq!(signextend(0x8, 4), -8);
        assert_eq!(signextend(0xf, 4), -1);
        assert_eq!(ipow(25, 0), 25);
        assert_eq!(ipow(25, 3), 25_000);
        assert_eq!(ipow(12_345, -2), 123);
        assert_eq!(ipow(-12_345, -2), -123);
    }

    #[test]
    fn readings_convert_through_the_linear_factors() {
        let rec = |m: u16, b: u16, k1: u8, k2: u8| {
            let mut r = [0u8; SDRTYPE1_NAME];
            r[24] = m as u8;
            r[25] = ((m >> 2) & 0xc0) as u8;
            r[26] = b as u8;
            r[27] = ((b >> 2) & 0xc0) as u8;
            r[29] = (k2 << 4) | k1;
            r
        };
        // y = v
        assert_eq!(ipmi_convert(40, &Sdrtype1(&rec(1, 0, 0, 0)), 6), 40_000_000);
        // A 12 V rail: M = 6, K2 = -2 (0.06 V per count), B = 0.
        assert_eq!(
            ipmi_convert(200, &Sdrtype1(&rec(6, 0, 0, 0xe)), 6),
            12_000_000
        );
        // M = -1 (10 bits), B = 100 with K1 = 1: y = -v + 1000.
        assert_eq!(ipmi_convert(10, &Sdrtype1(&rec(0x3ff, 100, 1, 0)), 0), 990);
        // A fan in units of 30 RPM.
        assert_eq!(ipmi_convert(100, &Sdrtype1(&rec(30, 0, 0, 0)), 0), 3000);
    }

    #[test]
    fn a_bmcs_factors_wrap_as_the_cs_long() {
        // M = 511, B = 13, K1 = K2 = 7: B * 10^20 overflows a long; the C's LP64 arithmetic
        // wraps, and so does the reading here (a dev kernel's overflow check panicked).
        let mut r = [0u8; SDRTYPE1_NAME];
        r[24] = 0xff; // m
        r[25] = 0x40; // m_tolerance: M's bits 9-8 = 01
        r[26] = 13; // b
        r[29] = 0x77; // rbexp
        let wrap10 = |v: i64, n: u32| (0..n).fold(v, |v, _| v.wrapping_mul(10));
        // adj 6 (degrees, volts, amps, watts in millionths): 10^13 and 10^20.
        let y6 = wrap10(511 * 255, 13).wrapping_add(wrap10(13, 20));
        assert_eq!(ipmi_convert(255, &Sdrtype1(&r), 6), y6);
        assert_eq!(ipmi_convert(255, &Sdrtype1(&r), 0), 1_301_303_050_000_000);

        // The temperature's offset wraps with it; the RPS fan's factor is the C's too.
        let sensor = |typ, units1| {
            let mut sdr = r;
            sdr[20] = units1;
            let s = IpmiSensor {
                i_sdr: sdr,
                i_num: 0,
                stype: 1,
                etype: 1,
                i_sensor: Ksensor::new(),
                list: OnceStatic::new(),
            };
            s.i_sensor.r#type.set(typ);
            s
        };
        let t = sensor(SENSOR_TEMP, 0);
        let _ = ipmi_sensor_status(&t, [255, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(t.i_sensor.value.get(), y6.wrapping_add(273_150_000));
        let f = sensor(SENSOR_FANRPM, 0x3 << 3);
        let _ = ipmi_sensor_status(&f, [255, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(f.i_sensor.value.get(), 1_301_303_050_000_000 * 60);
    }

    #[test]
    fn names_decode_from_every_encoding() {
        let mut name = [0xffu8; 64];
        let cstr = |n: &[u8]| n[..n.iter().position(|&b| b == 0).unwrap()].to_vec();

        assert!(ipmi_sensor_name(&mut name, 0xc3, b"Fan"));
        assert_eq!(cstr(&name), b"Fan");
        // BCD plus: two characters a byte.
        assert!(ipmi_sensor_name(&mut name, 0x42, &[0x12, 0xa3]));
        assert_eq!(cstr(&name), b"12 3");
        // 6-bit ASCII: "IPMI" packed little-endian in three bytes.
        assert!(ipmi_sensor_name(&mut name, 0x83, &[0x29, 0xdc, 0xa6]));
        assert_eq!(cstr(&name), b"IPMI");
        // Unicode is not decoded: an empty name.
        assert!(ipmi_sensor_name(&mut name, 0x05, b"abcde"));
        assert_eq!(cstr(&name), b"");
        // Too short a record.
        assert!(!ipmi_sensor_name(&mut name, 0xc8, b"Short"));
        // A small buffer truncates.
        let mut small = [0u8; 4];
        assert!(ipmi_sensor_name(&mut small, 0xc8, b"LongName"));
        assert_eq!(cstr(&small), b"Lon");
        // 403: the bits past the record read 0, never the bytes after it.
        assert_eq!(getbits(&[0b1010_0000], 5, 3), 0b101);
        assert_eq!(getbits(&[0xff], 6, 6), 0b11, "bits past the end read 0");
    }

    #[test]
    fn sensor_types_and_statuses() {
        assert_eq!(ipmi_sensor_type(0x01, 0x01, 1, 0), Some(SENSOR_TEMP));
        assert_eq!(ipmi_sensor_type(0x02, 0x01, 4, 0), Some(SENSOR_VOLTS_DC));
        assert_eq!(ipmi_sensor_type(0x04, 0x01, 18, 0), Some(SENSOR_FANRPM));
        assert_eq!(ipmi_sensor_type(0x03, 0x01, 5, 0), Some(SENSOR_AMPS));
        assert_eq!(ipmi_sensor_type(0x08, 0x01, 6, 0), Some(SENSOR_WATTS));
        assert_eq!(ipmi_sensor_type(0x05, 0x6f, 0, 0), Some(SENSOR_INDICATOR));
        assert_eq!(
            ipmi_sensor_type(0x08, 0x6f, 0, 0x0a),
            Some(SENSOR_INDICATOR)
        );
        assert_eq!(ipmi_sensor_type(0x08, 0x6f, 0, 0x03), None);
        assert_eq!(ipmi_sensor_type(0x23, 0x6f, 0, 0), None);

        let s = |stype: i32, etype: i32, typ| {
            let s = IpmiSensor {
                i_sdr: [0; SDRTYPE1_NAME],
                i_num: 0,
                stype,
                etype,
                i_sensor: Ksensor::new(),
                list: OnceStatic::new(),
            };
            s.i_sensor.r#type.set(typ);
            s
        };
        let st = |s: &IpmiSensor, b2: u8| ipmi_sensor_status(s, [0, 0, b2, 0, 0, 0, 0, 0]);
        let t = s(1, 1, SENSOR_TEMP);
        assert_eq!(st(&t, 0), SENSOR_S_OK);
        assert_eq!(st(&t, 1 << 0), SENSOR_S_WARN);
        assert_eq!(st(&t, 1 << 1), SENSOR_S_CRIT);
        assert_eq!(st(&t, 1 << 5), SENSOR_S_CRIT);
        assert_eq!(t.i_sensor.value.get(), 273_150_000);
        let p = s(8, 0x6f, SENSOR_INDICATOR);
        assert_eq!(st(&p, 0x01), SENSOR_S_OK);
        assert_eq!(p.i_sensor.value.get(), 1);
        assert_eq!(st(&p, 0x09), SENSOR_S_WARN);
        assert_eq!(st(&p, 0x10), SENSOR_S_CRIT);
        assert_eq!(p.i_sensor.value.get(), 0);
    }

    #[test]
    fn a_register_span_too_wide_is_a_refused_map() {
        use crate::testutil::printf_count_here;
        use core::cell::Cell;
        let _g = setup();
        ipmi_test_reset();
        let calls = Cell::new(Vec::new());
        let map = |t: u8, base: u64, size: usize| {
            let mut v = calls.take();
            v.push((t, base, size));
            calls.set(v);
            None
        };
        let a = |ia| IpmiAttach {
            unit: 4,
            xname: *b"ipmi4\0\0\0\0\0\0\0\0\0\0\0",
            ia,
            map: &map,
        };
        let mem = IpmiAttachArgs {
            iaa_if_type: IPMI_IF_KCS,
            iaa_if_rev: 0x20,
            iaa_if_irq: -1,
            iaa_if_iosize: 4,
            iaa_if_iospacing: 4,
            iaa_if_iobase: 0x1e78_9000,
            iaa_if_iotype: b'm',
        };
        // `reg-spacing = <0xffffffff>`: the front is asked for the span (the C's int product
        // is -2, a size its bus_space_map refuses); refused, the C's line with that product.
        let wide = IpmiAttachArgs {
            iaa_if_iospacing: 0xffff_ffff,
            iaa_if_iobase: 0x2000,
            ..mem
        };
        assert!(ipmi_attach_common(&a(wide)).is_none());
        assert_eq!(calls.take(), [(b'm', 0x2000, 0x1_ffff_fffe)]);
        // A spacing whose span the address space cannot hold fails the same way, the front
        // never asked, where the multiplication would have panicked.
        let huge = IpmiAttachArgs {
            iaa_if_iospacing: usize::MAX,
            ..wide
        };
        assert!(ipmi_attach_common(&a(huge)).is_none());
        assert!(calls.take().is_empty());
        assert_eq!(
            printf_count_here("ipmi4: bus_space_map(2000 fffffffe 0) failed\n"),
            2
        );
        assert_eq!(printf_count_here(": unable to map interface type 1\n"), 2);

        assert!(ipmi_core(4).is_none());
    }

    #[test]
    fn the_attach_line_and_the_attaches_that_stop() {
        use crate::testutil::printf_count_here;
        use core::cell::Cell;
        let _g = setup();
        ipmi_test_reset();

        // The line: the C's revision, interface, base, size and spacing, the irq when set.
        let kcs = ipmi_get_if(IPMI_IF_KCS).unwrap();
        let mut ia = IpmiAttachArgs {
            iaa_if_type: IPMI_IF_KCS,
            iaa_if_rev: 0x20,
            iaa_if_irq: -1,
            iaa_if_iosize: 1,
            iaa_if_iospacing: 1,
            iaa_if_iobase: 0xca2,
            iaa_if_iotype: b'i',
        };
        ipmi_print_attach(&ia, kcs);
        assert_eq!(
            printf_count_here(": version 2.0 interface KCS iobase 0xca2/2 spacing 1\n"),
            1
        );
        let mem = IpmiAttachArgs {
            iaa_if_rev: 0x15,
            iaa_if_irq: 5,
            iaa_if_iospacing: 4,
            iaa_if_iosize: 4,
            iaa_if_iobase: 0x1e78_9000,
            iaa_if_iotype: b'm',
            ..ia
        };
        ipmi_print_attach(&mem, kcs);
        assert_eq!(
            printf_count_here(": version 1.5 interface KCS membase 0x1e789000/8 spacing 4 irq 5\n"),
            1
        );

        // 405: an unknown interface stops before any map.
        let calls = Cell::new(Vec::new());
        let map = |t: u8, base: u64, size: usize| {
            let mut v = calls.take();
            v.push((t, base, size));
            calls.set(v);
            None
        };
        ia.iaa_if_type = 0;
        let a = |ia| IpmiAttach {
            unit: 3,
            xname: *b"ipmi3\0\0\0\0\0\0\0\0\0\0\0",
            ia,
            map: &map,
        };
        assert!(ipmi_attach_common(&a(ia)).is_none());
        assert_eq!(printf_count_here(": unable to map interface type 0\n"), 1);
        assert!(calls.take().is_empty());

        // A refused map: the C's failure line, then the stop; the front was asked for the
        // last register's whole word.
        assert!(ipmi_attach_common(&a(mem)).is_none());
        assert_eq!(
            printf_count_here("ipmi3: bus_space_map(1e789000 8 0) failed\n"),
            1
        );
        assert_eq!(calls.take(), [(b'm', 0x1e78_9000, 8)]);

        // Nothing was registered.
        assert!(ipmi_core(3).is_none());
        assert_eq!(IPMI_ENABLED.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_failed_scan_keeps_the_registers_for_the_watchdog() {
        // 406: no SDR repository; the thread says so and ends, and the BMC still answers
        // the watchdog's commands through the same registers.
        let _g = setup();
        crate::testutil::set_cold(true);
        let (core, f) = core_over(IPMI_IF_KCS, Bmc::default());
        let line = "ipmi0: no SDRs IPMI disabled\n";
        let before = crate::testutil::printf_count(line);
        ipmi_poll_thread(MArc::erase(core.clone()));
        assert_eq!(crate::testutil::printf_count(line), before + 1);
        assert!(core.sensors.get().is_none());

        // A short period is raised to MIN_PERIOD; the timer is set in tenths of a second,
        // "don't stop" and the reboot action.
        let owner = MArc::erase(core.clone());
        assert_eq!(ipmi_watchdog(&owner, 5), MIN_PERIOD);
        assert_eq!(*f.bmc.wdog.lock().unwrap(), [0x44, 0x01, 0, 0, 100, 0]);
        assert_eq!(ipmi_watchdog(&owner, 30), 30);
        assert_eq!(*f.bmc.wdog.lock().unwrap(), [0x44, 0x01, 0, 0, 0x2c, 0x01]);
        // Off: "don't stop" and the action cleared.
        assert_eq!(ipmi_watchdog(&owner, 0), 0);
        assert_eq!(*f.bmc.wdog.lock().unwrap(), [0x04, 0x00, 0, 0, 0, 0]);
        // The same period again is a tickle, which a period of 0 does not queue.
        let sets = f.bmc.log().len();
        assert_eq!(ipmi_watchdog(&owner, 0), 0);
        assert_eq!(f.bmc.log().len(), sets);
        crate::testutil::set_cold(false);
    }

    #[test]
    fn commands_wait_for_the_command_queue() {
        // 401: the issuer sleeps under the mutex the task sets `done` under, so a command
        // done before the issuer sleeps is not missed; 408: without a queue, polled.
        let _g = setup();
        let (core, f) = core_over(IPMI_IF_KCS, Bmc::default());
        let get_id = |core: &MArc<IpmiCore>| {
            let mut buf = [0u8; 32];
            let mut c = IpmiCmd {
                c_rssa: BMC_SA,
                c_rslun: BMC_LUN,
                c_netfn: APP_NETFN,
                c_cmd: APP_GET_DEVICE_ID,
                c_maxrxlen: buf.len(),
                ..IpmiCmd::default()
            };
            ipmi_cmd(core, &mut c, &mut buf);
            (c.c_ccode, buf[..c.c_rxlen].to_vec())
        };
        let id = vec![0x20, 0x01, 0x02, 0x00, 0x02, 0x3f];
        assert_eq!(get_id(&core), (0, id.clone()), "no queue: polled");

        let tq = taskq_create(b"ipmicmd", 1, IPL_MPFLOOR, TASKQ_MPSAFE).unwrap();
        assert!(core.cmd_taskq.set(tq).is_ok());
        for _ in 0..16 {
            assert_eq!(get_id(&core), (0, id.clone()), "queued");
        }
        assert_eq!(f.bmc.log().len(), 17);
    }

    #[test]
    fn dev_ipmi_sends_and_receives_one_command_at_a_time() {
        let _g = setup();
        crate::testutil::set_cold(true);
        ipmi_test_reset();
        let (core, _f) = core_over(IPMI_IF_KCS, Bmc::default());
        ipmi_units_set(0, &core);
        assert_eq!(ipmiopen(0, 0, 0), Ok(()));
        assert_eq!(ipmiclose(0, 0, 0), Ok(()));
        assert_eq!(ipmiopen(1, 0, 0), Err(Errno::ENXIO));
        assert_eq!(
            ipmiioctl(1, IPMICTL_GET_MY_LUN_CMD, &mut [0; 4], 0),
            Err(Errno::ENXIO)
        );

        let int = |v: i32| v.to_ne_bytes();
        let get = |cmd| {
            let mut b = [0u8; 4];
            ipmiioctl(0, cmd, &mut b, 0).unwrap();
            i32::from_ne_bytes(b)
        };
        // The responder: 0 until set (the C's zeroed softc), then the BMC's.
        assert_eq!(get(IPMICTL_GET_MY_ADDRESS_CMD), 0);
        assert_eq!(
            ipmiioctl(0, IPMICTL_SET_MY_ADDRESS_CMD, &mut int(0x100), 0),
            Err(Errno::EINVAL)
        );
        ipmiioctl(0, IPMICTL_SET_MY_ADDRESS_CMD, &mut int(BMC_SA), 0).unwrap();
        assert_eq!(get(IPMICTL_GET_MY_ADDRESS_CMD), BMC_SA);
        assert_eq!(
            ipmiioctl(0, IPMICTL_SET_MY_LUN_CMD, &mut int(4), 0),
            Err(Errno::EINVAL)
        );
        ipmiioctl(0, IPMICTL_SET_MY_LUN_CMD, &mut int(0), 0).unwrap();
        assert_eq!(get(IPMICTL_GET_MY_LUN_CMD), 0);
        // The rest are accepted and do nothing.
        assert_eq!(
            ipmiioctl(
                0,
                sysdefs::dev::ipmi::IPMICTL_REGISTER_FOR_CMD,
                &mut [0; 8],
                0
            ),
            Ok(())
        );

        let data = crate::testutil::USER_BASE + 0x3000;
        let req = |msgid: i64| IpmiReq {
            msgid,
            msg: sysdefs::dev::ipmi::IpmiMsg {
                netfn: APP_NETFN as u8,
                cmd: APP_GET_DEVICE_ID as u8,
                data_len: 0,
                data,
                ..zeroed()
            },
            ..zeroed()
        };
        let send = |r: IpmiReq| {
            let mut b = vec![0u8; core::mem::size_of::<IpmiReq>()];
            assert!(pod_to_bytes(&r, &mut b));
            ipmiioctl(0, IPMICTL_SEND_COMMAND, &mut b, 0)
        };
        let recv = || {
            let mut r: IpmiRecv = zeroed();
            r.msg.data = data;
            let mut b = vec![0u8; core::mem::size_of::<IpmiRecv>()];
            assert!(pod_to_bytes(&r, &mut b));
            let rc = ipmiioctl(0, IPMICTL_RECEIVE_MSG, &mut b, 0);
            (rc, pod_from_bytes::<IpmiRecv>(&b).unwrap())
        };

        // Nothing sent: nothing to receive.
        assert_eq!(recv().0, Err(Errno::EINVAL));
        assert_eq!(send(req(-1)), Err(Errno::EINVAL));
        assert_eq!(send(req(7)), Ok(()));
        let (rc, r) = recv();
        assert_eq!(rc, Ok(()));
        assert_eq!(r.recv_type, IPMI_RESPONSE_RECV_TYPE);
        assert_eq!(r.msgid, 7);
        assert_eq!(
            (r.msg.netfn, r.msg.cmd),
            (APP_NETFN as u8, APP_GET_DEVICE_ID as u8)
        );
        // The completion code, then the data.
        assert_eq!(r.msg.data_len, 7);
        assert_eq!(
            crate::testutil::user_bytes(data, 7).unwrap(),
            [0, 0x20, 0x01, 0x02, 0x00, 0x02, 0x3f]
        );
        // Received once: the request is gone.
        assert_eq!(recv().0, Err(Errno::EINVAL));

        // A second request before the first's answer is read: EBUSY, and the first goes too
        // (the C's goto reset).
        assert_eq!(send(req(8)), Ok(()));
        assert_eq!(send(req(9)), Err(Errno::EBUSY));
        assert_eq!(recv().0, Err(Errno::EINVAL));

        // A request the interface refuses: no answer yet, EAGAIN, then reset.
        ipmiioctl(0, IPMICTL_SET_MY_ADDRESS_CMD, &mut int(0x22), 0).unwrap();
        assert_eq!(send(req(10)), Ok(()));
        assert_eq!(recv().0, Err(Errno::EAGAIN));
        assert_eq!(recv().0, Err(Errno::EINVAL));

        // Too long a request.
        let mut big = req(11);
        big.msg.data_len = (IPMI_MAX_RX + 1) as u16;
        assert_eq!(send(big), Err(Errno::E2BIG));
        ipmi_test_reset();
        crate::testutil::set_cold(false);
    }
}
/* </TESTS> */
