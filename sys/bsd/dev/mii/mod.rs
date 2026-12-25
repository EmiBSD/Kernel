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
//! Media-independent interface PHYs: OpenBSD `sys/dev/mii/`.
//!
//! What is left of it in `bsd`: the registers of two of amd64's PHYs (`inphyreg`, `lxtphyreg`).
//! The PHYs (`inphy`, `lxtphy`, `dcphy`) are frozen until N10 in `sys/frozen/dev/mii/`, in no
//! crate (N9.0.4). The mii(4) layer, `rgephy`, `rlphy` and `ukphy` with their tables are the
//! kernel's since N7.8a (`kernel::dev::mii`).

#[forbid(unsafe_code)]
pub mod inphyreg;
#[forbid(unsafe_code)]
pub mod lxtphyreg;
/* </CODE> */
