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
//! ipmi(4)'s rest in `bsd`: `dev/ipmi.c`'s `ipmi_cd` and `/dev/ipmi`'s character device
//! (major 96), and the C's `#if defined(__amd64__)` part. The driver is the kernel's
//! (`kernel::dev::ipmi`, N7.12b): its interfaces, commands, sensors, watchdog and
//! `/dev/ipmi`'s requests; its FDT attachment is `kernel::dev::fdt::ipmi_fdt` (arm64's
//! `cfdata[]` row, `Cfdata::native`) and its ACPI one `bsd`'s `dev/acpi/ipmi_acpi.rs`.
//!
//! Upstream: sys/dev/ipmi.c @ 3ce1f3f79392, sys/dev/ipmi.h @ 3ce1f3f79392
//!
//! `ipmi.h`'s structures and numbers are `sysdefs::dev::ipmi`'s, re-exported here under
//! LZ's names. `ipmi.h` has no `$OpenBSD$` line; its licence block is the second one above.
//!
//! ## Deviations
//! - `ipmiopen`, `ipmiclose` and `ipmiioctl` are thunks over the kernel's, for `cdevsw[96]`
//!   (arm64's and amd64's `conf.rs` keep their imports): the switch is `bsd`'s until N8.
//! - amd64's mainbus attachment (`ipmi_ca`, `ipmi_match`, `ipmi_attach`, `ipmi_probe`,
//!   `scan_sig`, `ipmi_smbios_probe`, SMBIOS's `struct smbios_ipmi`) is LZ's text, frozen
//!   under cfg `machine_x86` (decision 44): it still names LZ's core (`IpmiSoftc`,
//!   `IpmiAttachArgs` with its bus tags, `ipmi_map_regs`, `ipmi_cmd`, `ipmi_unmap_regs`,
//!   `ipmi_attach_common`, `ipmi_activate`), which N7.12b moved into the kernel; N10 points
//!   it at the kernel's core when amd64 builds again.

#[cfg(machine_x86)]
use crate::kern::kern_malloc::{free, malloc};
#[cfg(machine_x86)]
use crate::kprintf;
#[cfg(machine_x86)]
use crate::machine::bus::{BusAddr, BusSpaceTag, bus_space_map, bus_space_read_1, bus_space_unmap};
#[cfg(machine_x86)]
use crate::machine::isa_machdep::{IST_EDGE, IST_LEVEL};
#[cfg(machine_x86)]
use crate::machine::x86::{Smbtable, smbios_find_table};
#[cfg(machine_x86)]
use crate::sys::device::{CfMatch, Cfattach, Device};
use crate::sys::device::{Cfdriver, DV_DULL};
use crate::sys::errno::Errno;
#[cfg(machine_x86)]
use crate::sys::malloc::{M_TEMP, M_WAITOK, M_ZERO};
use crate::sys::proc::Proc;
use crate::sys::types::Dev;
#[cfg(machine_x86)]
use core::ffi::c_void;
#[cfg(machine_x86)]
use core::mem::offset_of;
#[cfg(machine_x86)]
use core::ptr;

// The header is `sysdefs::dev::ipmi`'s (N7.12b): re-exported under LZ's names.
pub use sysdefs::dev::ipmi::{
    IPMI_APP_REQUEST, IPMI_ASYNC_EVENT_RECV_TYPE, IPMI_BMC_CHANNEL, IPMI_BMC_SLAVE_ADDR,
    IPMI_BMC_SMS_LUN, IPMI_CLEAR_FLAGS, IPMI_CMD_RECV_TYPE, IPMI_GET_CHANNEL_INFO,
    IPMI_GET_DEVICE_ID, IPMI_GET_MSG, IPMI_GET_MSG_FLAGS, IPMI_GET_WDOG, IPMI_IOC_MAGIC,
    IPMI_IPMB_ADDR_TYPE, IPMI_IPMB_BROADCAST_ADDR_TYPE, IPMI_MAX_ADDR_SIZE, IPMI_MAX_RX,
    IPMI_MSG_AVAILABLE, IPMI_MSG_BUFFER_FULL, IPMI_RESET_WDOG, IPMI_RESPONSE_RECV_TYPE,
    IPMI_SEND_MSG, IPMI_SET_WD_ACTION_RESET, IPMI_SET_WD_TIMER_DONT_STOP, IPMI_SET_WD_TIMER_SMS_OS,
    IPMI_SET_WDOG, IPMI_SYSTEM_INTERFACE_ADDR_TYPE, IPMI_WDT_PRE_TIMEOUT,
    IPMICTL_GET_MY_ADDRESS_CMD, IPMICTL_GET_MY_LUN_CMD, IPMICTL_RECEIVE_MSG,
    IPMICTL_RECEIVE_MSG_TRUNC, IPMICTL_REGISTER_FOR_CMD, IPMICTL_SEND_COMMAND,
    IPMICTL_SET_GETS_EVENTS_CMD, IPMICTL_SET_MY_ADDRESS_CMD, IPMICTL_SET_MY_LUN_CMD,
    IPMICTL_UNREGISTER_FOR_CMD, IpmiAddr, IpmiCmdspec, IpmiIpmbAddr, IpmiMsg, IpmiRecv, IpmiReq,
    IpmiSystemInterfaceAddr,
};

// ---- ipmi.c ----

/// `SMIPMI_FLAG_IRQLVL`: SMBIOS IPMI flags: level-triggered interrupt.
#[cfg(machine_x86)]
const SMIPMI_FLAG_IRQLVL: u8 = 1 << 0;
/// `SMIPMI_FLAG_IRQEN`: the interrupt is specified.
#[cfg(machine_x86)]
const SMIPMI_FLAG_IRQEN: u8 = 1 << 3;
/// `SMIPMI_FLAG_ODDOFFSET`: the address's low bit.
#[cfg(machine_x86)]
const SMIPMI_FLAG_ODDOFFSET: u8 = 1 << 4;
/// `IPMI_IOSPACING_BYTE`.
#[cfg(machine_x86)]
const IPMI_IOSPACING_BYTE: u8 = 0;
/// `IPMI_IOSPACING_WORD`.
#[cfg(machine_x86)]
const IPMI_IOSPACING_WORD: u8 = 2;
/// `IPMI_IOSPACING_DWORD`.
#[cfg(machine_x86)]
const IPMI_IOSPACING_DWORD: u8 = 1;

/// `SMBIOS_TYPE_IPMIDEV` (`<machine/smbiosvar.h>`).
#[cfg(machine_x86)]
pub const SMBIOS_TYPE_IPMIDEV: u8 = 38;

/// `struct dmd_ipmi`: the BIOS area's IPMI signature block.
#[cfg(machine_x86)]
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct DmdIpmi {
    /// `dmd_sig`: "IPMI".
    pub dmd_sig: [u8; 4],
    /// `dmd_i2c_address`: the BMC's address.
    pub dmd_i2c_address: u8,
    /// `dmd_nvram_address`: the NVRAM's address.
    pub dmd_nvram_address: u8,
    /// `dmd_if_type`: the interface type.
    pub dmd_if_type: u8,
    /// `dmd_if_rev`: the interface revision.
    pub dmd_if_rev: u8,
}

/// `struct smbios_ipmi` (`<machine/smbiosvar.h>`, DMTF DSP0134 section 3.3.39): SMBIOS type
/// 38, the IPMI device information.
#[cfg(machine_x86)]
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct SmbiosIpmi {
    /// `smipmi_if_type`: the interface type.
    pub smipmi_if_type: u8,
    /// `smipmi_if_rev`: the BCD IPMI revision.
    pub smipmi_if_rev: u8,
    /// `smipmi_i2c_address`: the BMC's I2C address.
    pub smipmi_i2c_address: u8,
    /// `smipmi_nvram_address`: the NVRAM's I2C address.
    pub smipmi_nvram_address: u8,
    /// `smipmi_base_address`: the BMC's base address (BAR format).
    pub smipmi_base_address: u64,
    /// `smipmi_base_flags`: register spacing (bits 7-6), low address bit (4), IRQ valid
    /// (3), interrupt polarity (1) and trigger (0).
    pub smipmi_base_flags: u8,
    /// `smipmi_irq`: the interrupt, if any.
    pub smipmi_irq: u8,
}

/// `NIPMI`: `config(8)`'s count of ipmi devices (`ipmi0` on amd64, `ipmi*` on arm64).
pub const NIPMI: i32 = 1;

/// `ipmi_cd`: the name `cfdata[]`'s `ipmi*` rows print (UKC), and the unit table of the
/// ACPI row's legacy attachment (the FDT row's kernel driver numbers from the kernel's
/// `IPMI_CD_UNITS`; the two never attach on one boot). Scaffolding (docs/SCAFFOLDING.md)
/// until ipmi_acpi is the kernel's (N7.11a) and the machine's table too (N9.1).
pub static IPMI_CD: Cfdriver = Cfdriver::new(b"ipmi", DV_DULL, 0);

/// `ipmiopen(dev, flags, mode, p)`: the kernel's.
pub fn ipmiopen(dev: Dev, flags: i32, mode: i32, _p: &Proc) -> Result<(), Errno> {
    kernel::dev::ipmi::ipmiopen(dev, flags, mode)
}

/// `ipmiclose(dev, flags, mode, p)`: the kernel's.
pub fn ipmiclose(dev: Dev, flags: i32, mode: i32, _p: Option<&Proc>) -> Result<(), Errno> {
    kernel::dev::ipmi::ipmiclose(dev, flags, mode)
}

/// `ipmiioctl(dev, cmd, data, flag, proc)`: the kernel's, over the request's argument
/// bytes.
pub fn ipmiioctl(
    dev: Dev,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    _proc: &Proc,
) -> Result<(), Errno> {
    kernel::dev::ipmi::ipmiioctl(dev, cmd, data, flag)
}

/// `ipmi_ca`: ipmi at mainbus (amd64).
#[cfg(machine_x86)]
pub static IPMI_CA: Cfattach = Cfattach {
    ca_devsize: size_of::<IpmiSoftc>(),
    ca_match: Some(ipmi_match),
    ca_attach: ipmi_attach,
    ca_detach: None,
    ca_activate: Some(ipmi_activate),
};

/// `ipmi_match(parent, match, aux)` (amd64's mainbus): the BMC answers Get Device ID through
/// the interface the probe found.
#[cfg(machine_x86)]
pub fn ipmi_match(_parent: Option<&Device>, match_: &CfMatch, aux: *mut c_void) -> i32 {
    // SAFETY: mainbus hands ipmi its `IpmiAttachArgs` (`mba_iaa`).
    let ia = unsafe { &*aux.cast_const().cast::<IpmiAttachArgs>() };
    let cf = match_.cfdata();
    let mut cmd = [0u8; 32];
    let mut rv = 0;

    if ia.iaa_name != cf.cf_driver.cd_name {
        return 0;
    }

    // XXX local softc is wrong wrong wrong
    let Some(mem) = malloc(size_of::<IpmiSoftc>(), M_TEMP, M_WAITOK | M_ZERO) else {
        return 0;
    };
    // SAFETY: a zeroed allocation of an `IpmiSoftc`, a valid value (`Softc`'s contract).
    let sc = unsafe { mem.cast::<IpmiSoftc>().as_ref() };
    let mut xname = [0u8; 16];
    libkern::string::strlcpy::strlcpy(&mut xname, b"ipmi0");
    sc.sc_dev.dv_xname.set(xname);

    // Map registers
    if ipmi_map_regs(sc, ia) == 0 {
        if let Some(ifp) = sc.sc_if.get() {
            (ifp.probe)(sc);
        }

        // Identify BMC device early to detect lying bios
        let mut c = IpmiCmd {
            c_rssa: BMC_SA,
            c_rslun: BMC_LUN,
            c_netfn: APP_NETFN,
            c_cmd: APP_GET_DEVICE_ID,
            c_txlen: 0,
            c_maxrxlen: cmd.len() as i32,
            c_rxlen: 0,
            c_data: Some(&mut cmd),
            c_ccode: 0,
        };
        ipmi_cmd(sc, &mut c);

        // dbg_dump(1, "bmc data", ...): IPMI_DEBUG is not configured.
        rv = 1; // GETID worked, we got IPMI
        ipmi_unmap_regs(sc);
    }

    free(mem, M_TEMP, size_of::<IpmiSoftc>());

    rv
}

/// `ipmi_attach(parent, self, aux)`.
#[cfg(machine_x86)]
pub fn ipmi_attach(_parent: Option<&Device>, self_: &Device, aux: *mut c_void) {
    // SAFETY: `ipmi_ca` makes `IpmiSoftc`s, never detached.
    let sc: &'static IpmiSoftc = unsafe { &*ptr::from_ref(self_.softc::<IpmiSoftc>()) };
    // SAFETY: as in `ipmi_match`.
    let ia = unsafe { &*aux.cast_const().cast::<IpmiAttachArgs>() };
    ipmi_attach_common(sc, ia);
}

/// `scan_sig(start, end, skip, len, data)`: the physical address of the first `data` at a
/// multiple of `skip` from `start` below `end` in memory space `memt`, if any (see the
/// module's deviations).
#[cfg(machine_x86)]
pub fn scan_sig(
    memt: BusSpaceTag,
    start: BusAddr,
    end: BusAddr,
    skip: usize,
    data: &[u8],
) -> Option<BusAddr> {
    if end <= start {
        return None;
    }
    let size = end - start + data.len();
    // SAFETY: the BIOS area (ROM and reserved memory), read only.
    let h = unsafe { bus_space_map(memt, start, size, 0) }.ok()?;

    let mut found = None;
    let mut off = 0;
    while start + off < end {
        if (0..data.len()).all(|i| bus_space_read_1(memt, h, off + i) == data[i]) {
            found = Some(start + off);
            break;
        }

        off += skip;
    }

    bus_space_unmap(memt, h, size);
    found
}

/// `ipmi_smbios_probe(pipmi, ia)`: the attach arguments from SMBIOS's IPMI record.
#[cfg(machine_x86)]
pub fn ipmi_smbios_probe(pipmi: &SmbiosIpmi, ia: &mut IpmiAttachArgs) {
    let flags = pipmi.smipmi_base_flags;
    let base = pipmi.smipmi_base_address;

    ia.iaa_if_type = i32::from(pipmi.smipmi_if_type);
    ia.iaa_if_rev = i32::from(pipmi.smipmi_if_rev);
    ia.iaa_if_irq = if flags & SMIPMI_FLAG_IRQEN != 0 {
        i32::from(pipmi.smipmi_irq)
    } else {
        -1
    };
    ia.iaa_if_irqlvl = if flags & SMIPMI_FLAG_IRQLVL != 0 {
        IST_LEVEL
    } else {
        IST_EDGE
    };
    ia.iaa_if_iosize = 1;

    // SMIPMI_FLAG_IFSPACING
    match (flags >> 6) & 0x3 {
        IPMI_IOSPACING_BYTE => ia.iaa_if_iospacing = 1,

        IPMI_IOSPACING_DWORD => ia.iaa_if_iospacing = 4,

        IPMI_IOSPACING_WORD => ia.iaa_if_iospacing = 2,

        _ => {
            ia.iaa_if_iospacing = 1;
            kprintf!("ipmi: unknown register spacing\n");
        }
    }

    // Calculate base address (PCI BAR format)
    if base & 0x1 != 0 {
        ia.iaa_if_iotype = b'i';
        ia.iaa_if_iobase = (base & !0x1) as BusAddr;
    } else {
        ia.iaa_if_iotype = b'm';
        ia.iaa_if_iobase = (base & !0xF) as BusAddr;
    }
    if flags & SMIPMI_FLAG_ODDOFFSET != 0 {
        ia.iaa_if_iobase += 1;
    }

    if flags == 0x7f {
        // IBM 325 eServer workaround
        ia.iaa_if_iospacing = 1;
        ia.iaa_if_iobase = base as BusAddr;
        ia.iaa_if_iotype = b'i';
    }
}

/// `ipmi_probe(aux)` (amd64's mainbus): 1 when SMBIOS or a BIOS signature describes a BMC,
/// with the attach arguments filled in.
#[cfg(machine_x86)]
pub fn ipmi_probe(ia: &mut IpmiAttachArgs) -> i32 {
    let mut tbl = Smbtable::default();
    if smbios_find_table(SMBIOS_TYPE_IPMIDEV, &mut tbl) != 0 {
        // SAFETY: `smbios_find_table` points `tblhdr` at the formatted area of a type 38
        // structure in the table bios0 mapped read-only for good; it is read as the C reads
        // it (a record shorter than `struct smbios_ipmi` reads on into its strings).
        let pipmi = unsafe { tbl.tblhdr.cast::<SmbiosIpmi>().read_unaligned() };
        ipmi_smbios_probe(&pipmi, ia);
    } else {
        let Some(memt) = ia.iaa_memt else {
            return 0;
        };
        // XXX hack to find Dell PowerEdge 8450
        let Some(pa) = scan_sig(memt, 0xC0000, 0xFFFFF, 16, b"IPMI") else {
            // no IPMI found
            return 0;
        };

        // we have an IPMI signature, fill in attach arg structure
        // SAFETY: as in `scan_sig`: the BIOS area, read only.
        let Ok(h) = (unsafe { bus_space_map(memt, pa, size_of::<DmdIpmi>(), 0) }) else {
            return 0;
        };
        ia.iaa_if_type = i32::from(bus_space_read_1(memt, h, offset_of!(DmdIpmi, dmd_if_type)));
        ia.iaa_if_rev = i32::from(bus_space_read_1(memt, h, offset_of!(DmdIpmi, dmd_if_rev)));
        bus_space_unmap(memt, h, size_of::<DmdIpmi>());
    }

    1
}

const _: () = {
    assert!(size_of::<IpmiReq>() == 40);
    assert!(size_of::<IpmiRecv>() == 48);
};

#[cfg(machine_x86)]
const _: () = {
    assert!(size_of::<SmbiosIpmi>() == 14);
    assert!(size_of::<DmdIpmi>() == 8);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(machine_x86)]
    use crate::dev::ipmivar::IpmiAttachArgs;

    #[cfg(machine_x86)]
    #[test]
    fn smbios_records_become_attach_arguments() {
        let mut ia = IpmiAttachArgs::zeroed();
        // QEMU's isa-ipmi-kcs: KCS 2.0 at I/O 0xca2, byte spacing, no interrupt.
        let kcs = SmbiosIpmi {
            smipmi_if_type: 1,
            smipmi_if_rev: 0x20,
            smipmi_i2c_address: 0x20,
            smipmi_nvram_address: 0,
            smipmi_base_address: 0xca2 | 1,
            smipmi_base_flags: 0,
            smipmi_irq: 0,
        };
        ipmi_smbios_probe(&kcs, &mut ia);
        assert_eq!(
            (
                ia.iaa_if_type,
                ia.iaa_if_rev,
                ia.iaa_if_iotype,
                ia.iaa_if_iobase
            ),
            (1, 0x20, b'i', 0xca2)
        );
        assert_eq!(
            (ia.iaa_if_iospacing, ia.iaa_if_irq, ia.iaa_if_irqlvl),
            (1, -1, IST_EDGE)
        );

        let bt = SmbiosIpmi {
            smipmi_if_type: 3,
            smipmi_base_address: 0xfed4_0000,
            smipmi_base_flags: 0x40 | SMIPMI_FLAG_IRQEN | SMIPMI_FLAG_ODDOFFSET | 1,
            smipmi_irq: 10,
            ..kcs
        };
        ipmi_smbios_probe(&bt, &mut ia);
        assert_eq!(
            (ia.iaa_if_iotype, ia.iaa_if_iobase, ia.iaa_if_iospacing),
            (b'm', 0xfed4_0001, 4)
        );
        assert_eq!((ia.iaa_if_irq, ia.iaa_if_irqlvl), (10, IST_LEVEL));

        let ibm = SmbiosIpmi {
            smipmi_base_address: 0xe4,
            smipmi_base_flags: 0x7f,
            ..kcs
        };
        ipmi_smbios_probe(&ibm, &mut ia);
        assert_eq!(
            (ia.iaa_if_iotype, ia.iaa_if_iobase, ia.iaa_if_iospacing),
            (b'i', 0xe4, 1)
        );
    }

    #[test]
    fn ioctl_numbers_match_the_c() {
        // _IOWR('i', 12, struct ipmi_recv): 48 bytes on LP64.
        assert_eq!(IPMICTL_RECEIVE_MSG, 0xc030_690c);
        assert_eq!(IPMICTL_SEND_COMMAND, 0x8028_690d);
        assert_eq!(IPMICTL_SET_MY_ADDRESS_CMD, 0x8004_6911);
        assert_eq!(IPMICTL_GET_MY_LUN_CMD, 0x4004_6914);
    }
}
/* </TESTS> */
