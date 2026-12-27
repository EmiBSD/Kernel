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
 * Copyright (c) 1996 Christopher G. Demetriou.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed by Christopher G. Demetriou
 *	for the NetBSD Project.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! mainbus(4), the root of amd64's devices.
//!
//! Upstream: sys/arch/amd64/amd64/mainbus.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/mainbus.rs@e8249449d905
//!
//! ## Deviations
//! - N10.4.1 has the driver, whose attach is a `panic(9)` that names its step (N10.4.4).
//!
//! ## Redesign
//! - A [`Driver`] at the tree's [`Root`], as arm64's.

use crate::assert::kpanic;
use crate::dev::device::{
    CD_COCOVM, DV_DULL, DevRef, Devclass, Driver, Ident, Match, Root, Typed, UnitTable,
};

/// `mainbus_ca` with `mainbus_cd`'s constants (mainbus.c:81-87).
pub struct MainbusDriver;

/// The driver `cfdata[]`'s `mainbus0 at root` row names.
pub static MAINBUS: Typed<MainbusDriver> = Typed::NEW;

/// `mainbus_cd`'s `cd_devs`.
static MAINBUS_UNITS: UnitTable = UnitTable::new();

impl Driver for MainbusDriver {
    const NAME: &'static [u8] = b"mainbus";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_COCOVM;
    type Bus = Root;
    type Softc = ();

    fn units() -> &'static UnitTable {
        &MAINBUS_UNITS
    }
    fn softc(_id: &Ident<'_>) {}
    /// `mainbus_match`: always succeeds (mainbus.c:138).
    fn probe(_parent: Option<&DevRef>, _m: &Match, _args: &()) -> i32 {
        1
    }
    fn attach(_parent: Option<&DevRef>, _dev: &DevRef, _sc: &(), _args: &()) {
        kpanic(format_args!("amd64 gap N10.4.4: mainbus_attach"))
    }
}
/* </CODE> */
