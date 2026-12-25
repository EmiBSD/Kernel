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
//! `<dev/ipmi.h>`: the ioctl interface of ipmi(4), the Intelligent Platform Management
//! Interface, as `ipmitool(1)` and the FreeBSD/Linux-compatible tools issue them on
//! `/dev/ipmi0`.
//!
//! Upstream: sys/dev/ipmi.c @ 3ce1f3f79392, sys/dev/ipmi.h @ 3ce1f3f79392
//! LZ: sys/dev/ipmi.rs@e8249449d905
//!
//! ## Deviations
//! - `unsigned char *` members (`ipmi_msg`'s `data`, `ipmi_req`'s and `ipmi_recv`'s `addr`)
//!   are `usize`: user addresses, only handed to `copyin`/`copyout`. `long msgid` is `i64`.
//!
//! ## Redesign
//! - N7.12b: LZ keeps the header at the top of `bsd`'s `dev/ipmi.rs`; it is `sysdefs`' here
//!   (decision 54), for the kernel's ipmi(4) and `bsd`'s front, which re-exports it. The
//!   holes the C compiler leaves (`ipmi_msg` 4 before `data`, `ipmi_req` 4 before `msgid`,
//!   `ipmi_recv` 4 before `addr` and 4 before `msgid`, `ipmi_addr` 2 and
//!   `ipmi_system_interface_addr` 1 at the end) are named `_padN` fields, so each structure
//!   is [`crate::abi_pod!`]: copied to and from the ioctl's bytes whole. Sizes, offsets and
//!   the `IPMICTL_*` numbers are pinned by table tests against the C compiler's (LP64).
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

use crate::base::ioccom::{_ior, _iow, _iowr};

crate::c_abi! {
    after "sys/types.h", "sys/ioccom.h";
    struct ipmi_msg = IpmiMsg;
    struct ipmi_req = IpmiReq;
    struct ipmi_recv = IpmiRecv;
    struct ipmi_cmdspec = IpmiCmdspec;
    struct ipmi_addr = IpmiAddr;
    struct ipmi_system_interface_addr = IpmiSystemInterfaceAddr;
    struct ipmi_ipmb_addr = IpmiIpmbAddr;
}

/// `IPMI_MAX_ADDR_SIZE`.
pub const IPMI_MAX_ADDR_SIZE: usize = 0x20;
/// `IPMI_MAX_RX`: the largest response.
pub const IPMI_MAX_RX: usize = 1024;
/// `IPMI_BMC_SLAVE_ADDR`: Linux default slave address.
pub const IPMI_BMC_SLAVE_ADDR: i32 = 0x20;
/// `IPMI_BMC_CHANNEL`: Linux BMC channel.
pub const IPMI_BMC_CHANNEL: i32 = 0x0f;

/// `IPMI_BMC_SMS_LUN`.
pub const IPMI_BMC_SMS_LUN: i32 = 0x02;

/// `IPMI_SYSTEM_INTERFACE_ADDR_TYPE`.
pub const IPMI_SYSTEM_INTERFACE_ADDR_TYPE: i32 = 0x0c;
/// `IPMI_IPMB_ADDR_TYPE`.
pub const IPMI_IPMB_ADDR_TYPE: i32 = 0x01;
/// `IPMI_IPMB_BROADCAST_ADDR_TYPE`.
pub const IPMI_IPMB_BROADCAST_ADDR_TYPE: i32 = 0x41;

/// `IPMI_IOC_MAGIC`.
pub const IPMI_IOC_MAGIC: u8 = b'i';
/// `IPMICTL_RECEIVE_MSG_TRUNC`.
pub const IPMICTL_RECEIVE_MSG_TRUNC: u64 = _iowr::<IpmiRecv>(IPMI_IOC_MAGIC, 11);
/// `IPMICTL_RECEIVE_MSG`.
pub const IPMICTL_RECEIVE_MSG: u64 = _iowr::<IpmiRecv>(IPMI_IOC_MAGIC, 12);
/// `IPMICTL_SEND_COMMAND`.
pub const IPMICTL_SEND_COMMAND: u64 = _iow::<IpmiReq>(IPMI_IOC_MAGIC, 13);
/// `IPMICTL_REGISTER_FOR_CMD`.
pub const IPMICTL_REGISTER_FOR_CMD: u64 = _iow::<IpmiCmdspec>(IPMI_IOC_MAGIC, 14);
/// `IPMICTL_UNREGISTER_FOR_CMD`.
pub const IPMICTL_UNREGISTER_FOR_CMD: u64 = _iow::<IpmiCmdspec>(IPMI_IOC_MAGIC, 15);
/// `IPMICTL_SET_GETS_EVENTS_CMD`.
pub const IPMICTL_SET_GETS_EVENTS_CMD: u64 = _iow::<i32>(IPMI_IOC_MAGIC, 16);
/// `IPMICTL_SET_MY_ADDRESS_CMD`.
pub const IPMICTL_SET_MY_ADDRESS_CMD: u64 = _iow::<u32>(IPMI_IOC_MAGIC, 17);
/// `IPMICTL_GET_MY_ADDRESS_CMD`.
pub const IPMICTL_GET_MY_ADDRESS_CMD: u64 = _ior::<u32>(IPMI_IOC_MAGIC, 18);
/// `IPMICTL_SET_MY_LUN_CMD`.
pub const IPMICTL_SET_MY_LUN_CMD: u64 = _iow::<u32>(IPMI_IOC_MAGIC, 19);
/// `IPMICTL_GET_MY_LUN_CMD`.
pub const IPMICTL_GET_MY_LUN_CMD: u64 = _ior::<u32>(IPMI_IOC_MAGIC, 20);

/// `IPMI_RESPONSE_RECV_TYPE`.
pub const IPMI_RESPONSE_RECV_TYPE: i32 = 1;
/// `IPMI_ASYNC_EVENT_RECV_TYPE`.
pub const IPMI_ASYNC_EVENT_RECV_TYPE: i32 = 2;
/// `IPMI_CMD_RECV_TYPE`.
pub const IPMI_CMD_RECV_TYPE: i32 = 3;

/// `IPMI_APP_REQUEST`.
pub const IPMI_APP_REQUEST: i32 = 0x06;
/// `IPMI_GET_DEVICE_ID`.
pub const IPMI_GET_DEVICE_ID: i32 = 0x01;
/// `IPMI_CLEAR_FLAGS`.
pub const IPMI_CLEAR_FLAGS: i32 = 0x30;
/// `IPMI_GET_MSG_FLAGS`.
pub const IPMI_GET_MSG_FLAGS: i32 = 0x31;
/// `IPMI_MSG_AVAILABLE`.
pub const IPMI_MSG_AVAILABLE: i32 = 0x01;
/// `IPMI_MSG_BUFFER_FULL`.
pub const IPMI_MSG_BUFFER_FULL: i32 = 0x02;
/// `IPMI_WDT_PRE_TIMEOUT`.
pub const IPMI_WDT_PRE_TIMEOUT: i32 = 0x08;
/// `IPMI_GET_MSG`.
pub const IPMI_GET_MSG: i32 = 0x33;
/// `IPMI_SEND_MSG`.
pub const IPMI_SEND_MSG: i32 = 0x34;
/// `IPMI_GET_CHANNEL_INFO`.
pub const IPMI_GET_CHANNEL_INFO: i32 = 0x42;
/// `IPMI_RESET_WDOG`.
pub const IPMI_RESET_WDOG: i32 = 0x22;
/// `IPMI_SET_WDOG`.
pub const IPMI_SET_WDOG: i32 = 0x24;
/// `IPMI_GET_WDOG`.
pub const IPMI_GET_WDOG: i32 = 0x25;

/// `IPMI_SET_WD_TIMER_SMS_OS`.
pub const IPMI_SET_WD_TIMER_SMS_OS: i32 = 0x04;
/// `IPMI_SET_WD_TIMER_DONT_STOP`.
pub const IPMI_SET_WD_TIMER_DONT_STOP: i32 = 0x40;
/// `IPMI_SET_WD_ACTION_RESET`.
pub const IPMI_SET_WD_ACTION_RESET: i32 = 0x01;

/// `struct ipmi_msg`: a message to or from `/dev/ipmi`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpmiMsg {
    /// `netfn`.
    pub netfn: u8,
    /// `cmd`.
    pub cmd: u8,
    /// `data_len`.
    pub data_len: u16,
    /// The four bytes of padding the C compiler puts before `data`.
    pub _pad0: [u8; 4],
    /// `data`: a user address.
    pub data: usize,
}

crate::abi_pod!(IpmiMsg {
    netfn: u8,
    cmd: u8,
    data_len: u16,
    _pad0: [u8; 4],
    data: usize,
});

/// `struct ipmi_req`: `IPMICTL_SEND_COMMAND`'s argument.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpmiReq {
    /// `addr`: a user address.
    pub addr: usize,
    /// `addr_len`.
    pub addr_len: u32,
    /// The four bytes of padding the C compiler puts before `msgid`.
    pub _pad0: [u8; 4],
    /// `msgid`.
    pub msgid: i64,
    /// `msg`.
    pub msg: IpmiMsg,
}

crate::abi_pod!(IpmiReq {
    addr: usize,
    addr_len: u32,
    _pad0: [u8; 4],
    msgid: i64,
    msg: IpmiMsg,
});

/// `struct ipmi_recv`: `IPMICTL_RECEIVE_MSG`'s argument.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpmiRecv {
    /// `recv_type`.
    pub recv_type: i32,
    /// The four bytes of padding the C compiler puts before `addr`.
    pub _pad0: [u8; 4],
    /// `addr`: a user address.
    pub addr: usize,
    /// `addr_len`.
    pub addr_len: u32,
    /// The four bytes of padding the C compiler puts before `msgid`.
    pub _pad1: [u8; 4],
    /// `msgid`.
    pub msgid: i64,
    /// `msg`.
    pub msg: IpmiMsg,
}

crate::abi_pod!(IpmiRecv {
    recv_type: i32,
    _pad0: [u8; 4],
    addr: usize,
    addr_len: u32,
    _pad1: [u8; 4],
    msgid: i64,
    msg: IpmiMsg,
});

/// `struct ipmi_cmdspec`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpmiCmdspec {
    /// `netfn`.
    pub netfn: u8,
    /// `cmd`.
    pub cmd: u8,
}

crate::abi_pod!(IpmiCmdspec { netfn: u8, cmd: u8 });

/// `struct ipmi_addr`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpmiAddr {
    /// `addr_type`.
    pub addr_type: i32,
    /// `channel`.
    pub channel: i16,
    /// `data`.
    pub data: [u8; IPMI_MAX_ADDR_SIZE],
    /// The two bytes of padding the C compiler puts at the end.
    pub _pad0: [u8; 2],
}

crate::abi_pod!(IpmiAddr {
    addr_type: i32,
    channel: i16,
    data: [u8; IPMI_MAX_ADDR_SIZE],
    _pad0: [u8; 2],
});

/// `struct ipmi_system_interface_addr`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpmiSystemInterfaceAddr {
    /// `addr_type`.
    pub addr_type: i32,
    /// `channel`.
    pub channel: i16,
    /// `lun`.
    pub lun: u8,
    /// The byte of padding the C compiler puts at the end.
    pub _pad0: u8,
}

crate::abi_pod!(IpmiSystemInterfaceAddr {
    addr_type: i32,
    channel: i16,
    lun: u8,
    _pad0: u8,
});

/// `struct ipmi_ipmb_addr`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpmiIpmbAddr {
    /// `addr_type`.
    pub addr_type: i32,
    /// `channel`.
    pub channel: i16,
    /// `slave_addr`.
    pub slave_addr: u8,
    /// `lun`.
    pub lun: u8,
}

crate::abi_pod!(IpmiIpmbAddr {
    addr_type: i32,
    channel: i16,
    slave_addr: u8,
    lun: u8,
});

const _: () = {
    assert!(size_of::<IpmiMsg>() == 16);
    assert!(size_of::<IpmiReq>() == 40);
    assert!(size_of::<IpmiRecv>() == 48);
    assert!(size_of::<IpmiCmdspec>() == 2);
    assert!(size_of::<IpmiAddr>() == 40);
    assert!(size_of::<IpmiSystemInterfaceAddr>() == 8);
    assert!(size_of::<IpmiIpmbAddr>() == 8);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of};

    use super::*;

    #[test]
    fn layouts_match_the_c() {
        // (what, ours, the C compiler's for aarch64-unknown-openbsd, LP64)
        let table: &[(&str, usize, usize)] = &[
            ("size_of IpmiMsg", size_of::<IpmiMsg>(), 16),
            ("align_of IpmiMsg", align_of::<IpmiMsg>(), 8),
            ("msg.cmd", offset_of!(IpmiMsg, cmd), 1),
            ("msg.data_len", offset_of!(IpmiMsg, data_len), 2),
            ("msg.data", offset_of!(IpmiMsg, data), 8),
            ("size_of IpmiReq", size_of::<IpmiReq>(), 40),
            ("req.addr_len", offset_of!(IpmiReq, addr_len), 8),
            ("req.msgid", offset_of!(IpmiReq, msgid), 16),
            ("req.msg", offset_of!(IpmiReq, msg), 24),
            ("size_of IpmiRecv", size_of::<IpmiRecv>(), 48),
            ("recv.addr", offset_of!(IpmiRecv, addr), 8),
            ("recv.addr_len", offset_of!(IpmiRecv, addr_len), 16),
            ("recv.msgid", offset_of!(IpmiRecv, msgid), 24),
            ("recv.msg", offset_of!(IpmiRecv, msg), 32),
            ("size_of IpmiCmdspec", size_of::<IpmiCmdspec>(), 2),
            ("cmdspec.cmd", offset_of!(IpmiCmdspec, cmd), 1),
            ("size_of IpmiAddr", size_of::<IpmiAddr>(), 40),
            ("align_of IpmiAddr", align_of::<IpmiAddr>(), 4),
            ("addr.channel", offset_of!(IpmiAddr, channel), 4),
            ("addr.data", offset_of!(IpmiAddr, data), 6),
            (
                "size_of IpmiSystemInterfaceAddr",
                size_of::<IpmiSystemInterfaceAddr>(),
                8,
            ),
            ("sia.lun", offset_of!(IpmiSystemInterfaceAddr, lun), 6),
            ("size_of IpmiIpmbAddr", size_of::<IpmiIpmbAddr>(), 8),
            ("ipmb.slave_addr", offset_of!(IpmiIpmbAddr, slave_addr), 6),
            ("ipmb.lun", offset_of!(IpmiIpmbAddr, lun), 7),
        ];
        for (what, ours, c) in table {
            assert_eq!(ours, c, "{what}");
        }
    }

    #[test]
    fn ioctl_numbers() {
        // _IOWR('i', 11, 48 bytes), _IOW('i', 13, 40), _IOW('i', 14, 2), _IOW('i', 16, int),
        // _IOR('i', 18, unsigned int): the C macros' arithmetic.
        assert_eq!(IPMICTL_RECEIVE_MSG_TRUNC, 0xc030_690b);
        assert_eq!(IPMICTL_RECEIVE_MSG, 0xc030_690c);
        assert_eq!(IPMICTL_SEND_COMMAND, 0x8028_690d);
        assert_eq!(IPMICTL_REGISTER_FOR_CMD, 0x8002_690e);
        assert_eq!(IPMICTL_UNREGISTER_FOR_CMD, 0x8002_690f);
        assert_eq!(IPMICTL_SET_GETS_EVENTS_CMD, 0x8004_6910);
        assert_eq!(IPMICTL_SET_MY_ADDRESS_CMD, 0x8004_6911);
        assert_eq!(IPMICTL_GET_MY_ADDRESS_CMD, 0x4004_6912);
        assert_eq!(IPMICTL_SET_MY_LUN_CMD, 0x8004_6913);
        assert_eq!(IPMICTL_GET_MY_LUN_CMD, 0x4004_6914);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/ipmi.h");
        let _ = crate::reftest::assert_defines!(defs;
            IPMI_MAX_ADDR_SIZE, IPMI_MAX_RX, IPMI_BMC_SLAVE_ADDR, IPMI_BMC_CHANNEL,
            IPMI_BMC_SMS_LUN, IPMI_SYSTEM_INTERFACE_ADDR_TYPE, IPMI_IPMB_ADDR_TYPE,
            IPMI_IPMB_BROADCAST_ADDR_TYPE, IPMI_RESPONSE_RECV_TYPE,
            IPMI_ASYNC_EVENT_RECV_TYPE, IPMI_CMD_RECV_TYPE, IPMI_APP_REQUEST,
            IPMI_GET_DEVICE_ID, IPMI_CLEAR_FLAGS, IPMI_GET_MSG_FLAGS, IPMI_MSG_AVAILABLE,
            IPMI_MSG_BUFFER_FULL, IPMI_WDT_PRE_TIMEOUT, IPMI_GET_MSG, IPMI_SEND_MSG,
            IPMI_GET_CHANNEL_INFO, IPMI_RESET_WDOG, IPMI_SET_WDOG, IPMI_GET_WDOG,
            IPMI_SET_WD_TIMER_SMS_OS, IPMI_SET_WD_TIMER_DONT_STOP, IPMI_SET_WD_ACTION_RESET,
        );
    }
}
/* </TESTS> */
