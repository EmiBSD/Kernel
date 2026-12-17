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
//! The MII layer in the kernel: OpenBSD's `sys/dev/mii/` (N7.8a). mii(4), the bus that glues
//! an Ethernet driver to the PHYs on its management interface (`mii`, `mii_physubr`,
//! `miivar`), the PHY identifiers (`miidevs`) and the PHYs arm64's kernel configures: rlphy(4),
//! rgephy(4) with its registers, ukphy(4) and its status routine (`ukphy_subr`).

#[allow(clippy::module_inception)] // OpenBSD's sys/dev/mii/mii.c
pub mod mii;
pub mod mii_physubr;
pub mod miidevs;
pub mod miivar;
pub mod rgephy;
pub mod rgephyreg;
pub mod rlphy;
pub mod ukphy;
pub mod ukphy_subr;
/* </CODE> */
