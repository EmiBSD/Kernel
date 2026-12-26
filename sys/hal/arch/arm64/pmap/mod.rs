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
//! arm64's pmap behind `hal::vm::pmap` (N3.1 commit 5): `backend` (the `PmapBackend`
//! implementation: pmaps, pte descriptors, pv lists, the mapping functions, the bootstrap),
//! `vp` (the vp tables through the direct map: the frame view, the walks, the descriptor links),
//! `asid` (the ASID pairs, generations and rollover), `cpufunc` (the TLB, cache and
//! translation-register instructions) and `layout` (the header's constants and the
//! arithmetic that needs no machine, pure, also compiled for the host tests). N3.1 commit 7's
//! `window`, the ABI module's executable window beside the image, went with the module at the
//! N5 close (decision 47).
//!
//! The kernel reaches all of it through `hal::vm::pmap`. What arm64's other files in `hal` name
//! by path: the cache modes and the vp geometry of [`layout`]; `kernel_pt0pa` (`cpu_init`);
//! `kernel_ttbr1` (the secondary processors' start).

mod asid;
pub(crate) mod backend;
pub(crate) mod cpufunc;
pub mod layout;
mod vp;

pub(crate) use asid::is_curpm;
pub(crate) use backend::{Backend, PmapMd, kernel_pt0pa, pauth_claim, setpauthkeys_current};
// `VMMAP`, the device window's cursor, is the backend's alone since N7.0: only the kernel map's
// token hands its space out (`hal::vm::pmap::KernelMapper::device_va`).
pub(crate) use vp::PvHead;
/* </CODE> */
