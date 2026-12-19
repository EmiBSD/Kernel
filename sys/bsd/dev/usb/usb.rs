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
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Lennart Augustsson (lennart@augustsson.net) at
 * Carlstedt Research & Technology.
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

/*
 * Copyright (c) 1998, 2002 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Lennart Augustsson (lennart@augustsson.net) at
 * Carlstedt Research & Technology.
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
//! `/dev/usb*`'s entries in the device switch: `dev/usb/usb.c`'s `usbopen`, `usbclose` and
//! `usbioctl` over the kernel's usb(4) (`kernel::dev::usb::usb`), and `<dev/usb/usb.h>`'s
//! data (requests, descriptors, class codes, the `usb(4)` ioctls, `sysdefs::dev::usb::usb`'s
//! since N7.10a.d) under its old path.
//!
//! Upstream: sys/dev/usb/usb.h @ 3ce1f3f79392, sys/dev/usb/usb.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/usb.rs@e8249449d905
//!
//! ## Deviations
//! - The function-like macros are lowercase `const fn`s (`docs/C_TO_RUST.md`), as
//!   `sysdefs::dev::usb::usb` has them.
//!
//! ## Redesign
//! - N7.10a flip: `usb.c` is the kernel's (`kernel::dev::usb::usb`: usb(4), the exploration
//!   and task threads, `usb_tap`, the ioctls); what stayed was the header's re-export, the
//!   byte views the class drivers of `bsd` read descriptors with (until N7.10e part Z,
//!   below), and the device switch's shims, which drop the `struct proc *` the kernel's
//!   entries do not take (their C bodies do not read it). Scaffolding (docs/SCAFFOLDING.md):
//!   the shims go when the device switch is the kernel's (N8).
//! - N7.10e part Z: the byte views (LZ's `unsafe trait UsbWire`, its blanket impl over
//!   `sysdefs`'s `UsbPacked`, and `usb_wire_at`) went with the legacy edge, their last user;
//!   the kernel reads the same structures through `hal::mem::pod`'s checked views. So did
//!   the re-export of the edge's `usb_needs_reattach` (the kernel's `usb_needs_reattach` is
//!   `kernel::dev::usb::usb`'s). The file holds no `unsafe` (`forbid`, `dev/usb/mod.rs`).

use kernel::dev::usb::usb as kusb;

use crate::sys::errno::Errno;
use crate::sys::proc::Proc;
use crate::sys::types::Dev;

// The header's data (requests, descriptors, class codes, the ioctl structures and numbers) is
// `sysdefs`'s (N7.10a.d); this module keeps the old path.
pub use sysdefs::dev::usb::usb::*;

/// `NUSB`: the count `config(8)` writes into `usb.h` for `usb*` (nonzero in GENERIC; only
/// whether it is zero matters, to `cdev_usb_init`).
pub const NUSB: i32 = 1;

/// `usbopen`: the kernel's.
pub fn usbopen(dev: Dev, flag: i32, mode: i32, _p: &Proc) -> Result<(), Errno> {
    kusb::usbopen(dev, flag, mode)
}

/// `usbclose`: the kernel's.
pub fn usbclose(dev: Dev, flag: i32, mode: i32, _p: Option<&Proc>) -> Result<(), Errno> {
    kusb::usbclose(dev, flag, mode)
}

/// `usbioctl`: the kernel's.
pub fn usbioctl(devt: Dev, cmd: u64, data: &mut [u8], flag: i32, _p: &Proc) -> Result<(), Errno> {
    kusb::usbioctl(devt, cmd, data, flag)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// The header's structures under this path read through the kernel's checked views
    /// (`hal::mem::pod`), which replaced the byte views `UsbWire` and `usb_wire_at` (N7.10e
    /// part Z): the same bounds and the same values.
    #[test]
    fn the_headers_structures_read_through_the_checked_views() {
        use hal::mem::pod::{view, view_mut};
        let bytes = [9u8, UDESC_CONFIG, 0x20, 0x00, 1, 1, 0, 0x80, 50, 0xff];
        let cd = view::<UsbConfigDescriptor>(&bytes, 0).unwrap();
        assert_eq!(ugetw(cd.wTotalLength), 32);
        assert_eq!(cd.bMaxPower, 50);
        assert!(view::<UsbConfigDescriptor>(&bytes, 2).is_none());
        assert!(view::<UsbDescriptor>(&bytes, usize::MAX).is_none());
        let mut raw = [0u8; core::mem::size_of::<UsbHubDescriptor>()];
        let hd = view_mut::<UsbHubDescriptor>(&mut raw, 0).unwrap();
        hd.DeviceRemovable[1] = 0x04;
        assert_eq!(uhd_not_remov(hd, 10), 1);
        assert_eq!(uhd_not_remov(hd, 9), 0);
    }

    #[test]
    fn a_bus_that_is_not_there_does_not_open() {
        assert_eq!(
            kusb::usbopen(crate::sys::types::makedev(61, 127), 0, 0),
            Err(Errno::ENXIO)
        );
    }
}
/* </TESTS> */
