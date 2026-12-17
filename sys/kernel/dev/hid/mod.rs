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
/* </LICENSES> */

/* <CODE> */
//! HID class support in the kernel: OpenBSD's `sys/dev/hid/` (N7.10b). `hid` is the report
//! descriptor parser with `<dev/hid/hid.h>`, moved from `bsd` as LZ has it (`bsd`'s
//! `dev::hid` re-exported it until the flip deleted it). `hidkbd` is the keyboard logic `ukbd(4)`
//! wraps, `hidms` the mouse logic of `ums(4)` and `uwacom(4)`.

#[allow(clippy::module_inception)] // OpenBSD's layout: sys/dev/hid/hid.c
pub mod hid;
pub mod hidkbd;
pub mod hidms;
/* </CODE> */
