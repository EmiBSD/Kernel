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
//! The USB stack's wire definitions as `bsd`'s class drivers name them, and `/dev/usb*`'s
//! entries in the device switch: `<dev/usb/usb.h>`'s data (requests, descriptors, class
//! codes, the `usb(4)` ioctls, `sysdefs::dev::usb::usb`'s since N7.10a.d) with the byte views
//! [`UsbWire`] and [`usb_wire_at`], and `dev/usb/usb.c`'s `usbopen`, `usbclose` and
//! `usbioctl` over the kernel's usb(4) (`kernel::dev::usb::usb`).
//!
//! Upstream: sys/dev/usb/usb.h @ 3ce1f3f79392, sys/dev/usb/usb.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/usb.rs@e8249449d905
//!
//! The descriptors and requests are `__packed` structures of bytes and little-endian byte
//! pairs (`uWord`, `uDWord`); here they are `#[repr(C)]` structures of `u8` and `[u8; N]`
//! marked [`UsbWire`] (alignment 1, any bytes a valid value), read and written with
//! [`ugetw`]/[`usetw`] as the C's `UGETW`/`USETW`. A descriptor inside a buffer is reached with
//! [`usb_wire_at`], the bounds-checked form of the C's cast.
//!
//! ## Deviations
//! - The function-like macros are lowercase `const fn`s (`docs/C_TO_RUST.md`), as
//!   `sysdefs::dev::usb::usb` has them.
//!
//! ## Redesign
//! - N7.10a flip: `usb.c` is the kernel's (`kernel::dev::usb::usb`: usb(4), the exploration
//!   and task threads, `usb_tap`, the ioctls); what stays is the header's re-export and byte
//!   views, which the class drivers of `bsd` read descriptors with, and the device switch's
//!   shims, which drop the `struct proc *` the kernel's entries do not take (their C bodies
//!   do not read it). Scaffolding (docs/SCAFFOLDING.md): the shims go when the device switch
//!   is the kernel's (N8), the byte views with the last class driver (N7.10b-e).

use core::mem::size_of;
use core::slice;

use kernel::dev::usb::usb as kusb;

use crate::sys::errno::Errno;
use crate::sys::proc::Proc;
use crate::sys::types::Dev;

pub use crate::dev::usb::usb_native::usb_needs_reattach;
// The header's data (requests, descriptors, class codes, the ioctl structures and numbers) is
// `sysdefs`'s (N7.10a.d); this module keeps the old path.
pub use sysdefs::dev::usb::usb::*;

/// A USB wire structure: a request or a descriptor, `__packed` in C.
///
/// # Safety
///
/// Implement only for `#[repr(C)]` types made of `u8`s and arrays and structures of them:
/// the alignment is 1, there is no padding, and every bit pattern is a valid value.
pub unsafe trait UsbWire: Copy + 'static {
    /// A value of all-zero bytes (`memset(&x, 0, sizeof(x))`).
    fn zeroed() -> Self {
        // SAFETY: every bit pattern, all zeros included, is a valid value (the trait's
        // contract).
        unsafe { core::mem::zeroed() }
    }

    /// The structure's bytes (`(u_char *)&x`).
    fn as_bytes(&self) -> &[u8] {
        // SAFETY: no padding, so all `size_of::<Self>()` bytes are initialised; the slice
        // borrows `self`.
        unsafe { slice::from_raw_parts(core::ptr::from_ref(self).cast::<u8>(), size_of::<Self>()) }
    }

    /// The structure's bytes, writable.
    fn as_bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: as for `as_bytes`, and any bytes written make a valid value.
        unsafe {
            slice::from_raw_parts_mut(core::ptr::from_mut(self).cast::<u8>(), size_of::<Self>())
        }
    }

    /// A copy of the structure at the front of `bytes`; missing trailing bytes read as 0.
    fn read_from(bytes: &[u8]) -> Self {
        let mut v = Self::zeroed();
        let n = bytes.len().min(size_of::<Self>());
        v.as_bytes_mut()[..n].copy_from_slice(&bytes[..n]);
        v
    }
}

/// `(T *)(bytes + off)`: the wire structure at `off` in `bytes`, `None` when it does not fit.
pub fn usb_wire_at<T: UsbWire>(bytes: &[u8], off: usize) -> Option<&T> {
    let end = off.checked_add(size_of::<T>())?;
    let b = bytes.get(off..end)?;
    // SAFETY: `T: UsbWire` has alignment 1 and accepts any bytes; the slice covers the whole
    // `T` and the reference borrows it.
    Some(unsafe { &*b.as_ptr().cast::<T>() })
}

// SAFETY: `UsbPacked` is implemented only by `sysdefs::usb_wire!`, which proves the structure
// `AbiPod` (its fields tile it: no padding, every byte initialised, any pattern valid) and
// of alignment 1: exactly this trait's contract.
unsafe impl<T: sysdefs::dev::usb::usb::UsbPacked> UsbWire for T {}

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

    #[test]
    fn wire_views_are_bounds_checked() {
        let bytes = [9u8, UDESC_CONFIG, 0x20, 0x00, 1, 1, 0, 0x80, 50, 0xff];
        let cd = usb_wire_at::<UsbConfigDescriptor>(&bytes, 0).unwrap();
        assert_eq!(ugetw(cd.wTotalLength), 32);
        assert_eq!(cd.bMaxPower, 50);
        assert!(usb_wire_at::<UsbConfigDescriptor>(&bytes, 2).is_none());
        assert!(usb_wire_at::<UsbDescriptor>(&bytes, usize::MAX).is_none());
        let d = UsbDeviceDescriptor::read_from(&bytes[..3]);
        assert_eq!(d.bLength, 9);
        assert_eq!(d.idVendor, [0, 0]);
        let mut hd = UsbHubDescriptor::zeroed();
        hd.DeviceRemovable[1] = 0x04;
        assert_eq!(uhd_not_remov(&hd, 10), 1);
        assert_eq!(uhd_not_remov(&hd, 9), 0);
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
