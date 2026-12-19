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
//! The SD/MMC layer in the kernel: OpenBSD's `sys/dev/sdmmc/` (N7.7d). The register and
//! identifier headers come first (`sdhcreg`, `sdmmcreg`, `sdmmc_ioreg`, `sdmmcdevs`); the
//! bus, the cards and the host controller follow with their drivers.

pub mod sdhc;
pub mod sdhcreg;
pub mod sdhcvar;
#[allow(clippy::module_inception)] // OpenBSD's sys/dev/sdmmc/sdmmc.c
pub mod sdmmc;
pub mod sdmmc_cis;
pub mod sdmmc_io;
pub mod sdmmc_ioreg;
pub mod sdmmc_mem;
pub mod sdmmc_scsi;
pub mod sdmmcchip;
pub mod sdmmcdevs;
pub mod sdmmcreg;
pub mod sdmmcvar;
/* </CODE> */
