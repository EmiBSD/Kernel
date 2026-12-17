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

/*-
 * Copyright (c) 2005 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by TAMURA Kent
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
//! azalia(4): the Intel High Definition Audio controller (`azalia* at pci?`) and
//! `<dev/pci/azalia.h>`, its registers, codec verbs and codec types.
//!
//! Upstream: sys/dev/pci/azalia.c @ 3ce1f3f79392
//! Upstream: sys/dev/pci/azalia.h @ 3ce1f3f79392
//! LZ: sys/dev/pci/azalia.rs@e8249449d905
//!
//! High Definition Audio Specification:
//! <http://www.intel.com/content/dam/www/public/us/en/documents/product-specifications/high-definition-audio-specification.pdf>
//!
//! A codec on the HD Audio link is a tree of nodes: the root, its function groups, and the
//! audio function's widgets (converters, mixers, selectors, pins, a volume knob, ...). The
//! controller sends a codec one verb at a time and reads its answer ([`HdaLink::comresp`]).
//! At attach every codec is walked ([`azalia_codec_init`]): its widgets and their connection
//! lists, the pins by priority, the DAC and ADC groups, the formats they can play and
//! record, the volume groups and the mixer (`azalia_codec.c`, [`super::azalia_codec`]).
//! [`azalia_codec_connect_stream`] and [`azalia_codec_disconnect_stream`] put the current
//! converter group on a stream and take it off.
//!
//! The controller (its registers, the CORB and RIRB rings, the interrupt, the streams and
//! audio(4)'s members) is written over these types at N7.12c part B; until then `bsd`'s
//! azalia drives the device and this half is reached by the host tests only.
//!
//! TO DO (the C's): multiple codecs (needed?), multiple streams (needed?).
//!
//! ## Deviations
//! - AZALIA_DEBUG is not configured: the `DPRINTF`/`DPRINTFN` messages are not carried, and
//!   the C's empty non-debug `azalia_codec_print_*` and `azalia_widget_print_*` functions
//!   are not written (`lineage.toml`, dropped).
//! - The C's `T *p; int n;` arrays of `codec_t` (`w`, `formats`, `opins`, `opins_d`,
//!   `ipins`, `ipins_d`, `mixers` with `nmixers`/`maxmixers`) and `widget_t`'s
//!   `connections` are `Vec`s, allocated fallibly (`try_reserve_exact`, the C's `M_NOWAIT`
//!   `ENOMEM` paths kept); the counts are their lengths (`nformats()`, `nopins()`, ...).
//! - The widget functions take the codec and the widget's nid (`azalia_widget_init(az,
//!   codec, nid)`) instead of a widget pointer into the codec plus the codec.
//! - [`azalia_comresp`] returns the response (`Result<u32, Errno>`) instead of storing it
//!   through `uint32_t *result`; where the C goes on with a `result` a failed command did
//!   not write, the previous value is kept (`azalia_codec_init`) or 0 is used
//!   (`azalia_codec_disconnect_stream`, where the C's would be uninitialised).
//! - The C's bare `-1` and `1` failures are `EIO` (a `-1` reaching audio(4) would be
//!   `ERESTART`).
//! - `azalia_codec_find_defdac` and `azalia_codec_find_defadc_sub` keep the C's guard
//!   `selected < sizeof(w->connections)` (the size of a pointer) and skip a `selected`
//!   beyond the connection list, where the C reads past it.
//! - The poll loops and helpers: `azalia_sorted_pins`, `azalia_codec_nbits`,
//!   `azalia_widget_label_conv` and `azalia_selected_conn` are helpers for code the C
//!   repeats.
//! - `azalia_codec_init` refuses an audio function node past the codec's widgets
//!   ("invalid node structure", `EIO`), where the C writes `w[audiofunc]` past the array
//!   (docs/OPENBSD_BUGS.md, provisional row 1000).
//! - A node ID the codec reports (a connection, a selection) that is not one of its widgets
//!   reads as an empty, disabled widget ([`Codec::wi`]), and a write to it is skipped
//!   ([`Codec::wi_mut`]); the C indexes `w[]` with it, past the array (provisional row 1002;
//!   LZ panicked).
//! - [`azalia_codec_delete`] frees the widgets' connection lists with the widgets (the C
//!   leaks them; provisional row 1006).
//! - Kept as the C (provisional rows 1001 and 1011): `azalia_widget_init_connection`'s
//!   second pass tests the range bit of an entry unmasked and asks for list entry `i`, the
//!   count of connections so far, instead of the entry's index, so a codec whose list has a
//!   range entry followed by more entries gets a wrong list (bounded by the count; the user
//!   decides the fix, F1 of N7.12c); `azalia_codec_init_volgroups` chooses the amplifier
//!   of a record slave with `type == AUDIO_INPUT || type != PIN_COMPLEX` (both passes over
//!   `recvols`), so a record-class mixer or selector, taken as a slave for its output
//!   amplifier, is judged by its input amplifier, and a pin is judged by its output
//!   amplifier, or skipped unless it is of the record class; the slaves selected by default
//!   (`recvols.cur`, the `record.slaves` control a program reads) follow from it, so the
//!   test is kept.
//!
//! ## Redesign
//! - LZ's `codec_t::az`, a raw back pointer to the softc used for `azalia_comresp`, the
//!   device's name and `subid`, is gone: every function that talks to the codec takes the
//!   controller as `az: &dyn HdaLink` first, a trait of three methods ([`HdaLink`]). The
//!   controller lends it for the walk; the host tests implement it over a table
//!   (`FakeLink`), which replaces LZ's thread-local `fake_comresp` hook. `dyn` costs one
//!   indirect call beside a poll of at least 10 us. Functions that send no verb and print
//!   nothing do not take it.
//! - LZ's `WidgetD` union (with `unsafe` accessors) is a struct of its three members
//!   (`audio`, `pin`, `volume`): each widget writes the one its type selects
//!   (`azalia_widget_init`) and every read is of that member (checked site by site: the
//!   readers test the widget's type first, or take a pin, a converter or the volume knob the
//!   walk found by type); only the quirks of `azalia_codec_widget_quirks` write a pin's
//!   configuration by node ID, as the C does, on the node the quirky codec has as a pin.
//!   LZ's `MixerItemSaved` (`mixer_item_t`'s `union saved`, never read or written by the C)
//!   is dropped.
//! - [`Codec::wi`] is total and [`Codec::wi_mut`] returns an `Option` (above).
//! - `azalia_codec_connect_stream` and `_disconnect_stream` take the codec and the stream's
//!   direction, number and format instead of `stream_t` (whose `az` reached the codec): the
//!   stream belongs to the controller (part B).
//! - `AudioFormat` loses `driver_data`, a pointer the C never sets for azalia.
//! - A node's name is written with [`snprintf_name`], which terminates after what fit as
//!   `snprintf(9)` does (the kernel's `snprintf` leaves the terminator to its caller).
//! - Cost against the C: every walk is an index loop over a `Vec` (widgets, connections,
//!   pins, formats), O(1) a step as the C's array walk; the path finders recurse as the C,
//!   under its depth bound of ten.

use alloc::vec::Vec;

use sysdefs::base::errno::Errno;
use sysdefs::dev::audioio::{MAX_AUDIO_DEV_LEN, MixerDevinfo};

/// `HDA_GCAP`.
pub const HDA_GCAP: usize = 0x000;
/// `HDA_GCAP_NSDO_MASK`.
pub const HDA_GCAP_NSDO_MASK: u16 = 0x0006;
/// `HDA_GCAP_NSDO_1`.
pub const HDA_GCAP_NSDO_1: u16 = 0x0000;
/// `HDA_GCAP_NSDO_2`.
pub const HDA_GCAP_NSDO_2: u16 = 0x0002;
/// `HDA_GCAP_NSDO_4`.
pub const HDA_GCAP_NSDO_4: u16 = 0x0004;
/// `HDA_GCAP_NSDO_RESERVED`.
pub const HDA_GCAP_NSDO_RESERVED: u16 = 0x0006;
/// `HDA_GCAP_64OK`.
pub const HDA_GCAP_64OK: u16 = 0x0001;
/// `HDA_VMIN`.
pub const HDA_VMIN: usize = 0x002;
/// `HDA_VMAJ`.
pub const HDA_VMAJ: usize = 0x003;
/// `HDA_OUTPAY`.
pub const HDA_OUTPAY: usize = 0x004;
/// `HDA_INPAY`.
pub const HDA_INPAY: usize = 0x006;
/// `HDA_GCTL`.
pub const HDA_GCTL: usize = 0x008;
/// `HDA_GCTL_UNSOL`.
pub const HDA_GCTL_UNSOL: u32 = 0x00000100;
/// `HDA_GCTL_FCNTRL`.
pub const HDA_GCTL_FCNTRL: u32 = 0x00000002;
/// `HDA_GCTL_CRST`.
pub const HDA_GCTL_CRST: u32 = 0x00000001;
/// `HDA_WAKEEN`.
pub const HDA_WAKEEN: usize = 0x00c;
/// `HDA_WAKEEN_SDIWEN`.
pub const HDA_WAKEEN_SDIWEN: u16 = 0x7fff;
/// `HDA_STATESTS`.
pub const HDA_STATESTS: usize = 0x00e;
/// `HDA_STATESTS_SDIWAKE`.
pub const HDA_STATESTS_SDIWAKE: u16 = 0x7fff;
/// `HDA_GSTS`.
pub const HDA_GSTS: usize = 0x010;
/// `HDA_GSTS_FSTS`.
pub const HDA_GSTS_FSTS: u16 = 0x0002;
/// `HDA_OUTSTRMPAY`.
pub const HDA_OUTSTRMPAY: usize = 0x018;
/// `HDA_INSTRMPAY`.
pub const HDA_INSTRMPAY: usize = 0x01a;
/// `HDA_INTCTL`.
pub const HDA_INTCTL: usize = 0x020;
/// `HDA_INTCTL_GIE`.
pub const HDA_INTCTL_GIE: u32 = 0x80000000;
/// `HDA_INTCTL_CIE`.
pub const HDA_INTCTL_CIE: u32 = 0x40000000;
/// `HDA_INTCTL_SIE`.
pub const HDA_INTCTL_SIE: u32 = 0x3fffffff;
/// `HDA_INTSTS`.
pub const HDA_INTSTS: usize = 0x024;
/// `HDA_INTSTS_GIS`.
pub const HDA_INTSTS_GIS: u32 = 0x80000000;
/// `HDA_INTSTS_CIS`.
pub const HDA_INTSTS_CIS: u32 = 0x40000000;
/// `HDA_INTSTS_SIS`.
pub const HDA_INTSTS_SIS: u32 = 0x3fffffff;
/// `HDA_WALCLK`.
pub const HDA_WALCLK: usize = 0x030;
/// `HDA_SSYNC`.
pub const HDA_SSYNC: usize = 0x034;
/// `HDA_SSYNC_SSYNC`.
pub const HDA_SSYNC_SSYNC: u32 = 0x3fffffff;
/// `HDA_CORBLBASE`.
pub const HDA_CORBLBASE: usize = 0x040;
/// `HDA_CORBUBASE`.
pub const HDA_CORBUBASE: usize = 0x044;
/// `HDA_CORBWP`.
pub const HDA_CORBWP: usize = 0x048;
/// `HDA_CORBWP_CORBWP`.
pub const HDA_CORBWP_CORBWP: u16 = 0x00ff;
/// `HDA_CORBRP`.
pub const HDA_CORBRP: usize = 0x04a;
/// `HDA_CORBRP_CORBRPRST`.
pub const HDA_CORBRP_CORBRPRST: u16 = 0x8000;
/// `HDA_CORBRP_CORBRP`.
pub const HDA_CORBRP_CORBRP: u16 = 0x00ff;
/// `HDA_CORBCTL`.
pub const HDA_CORBCTL: usize = 0x04c;
/// `HDA_CORBCTL_CORBRUN`.
pub const HDA_CORBCTL_CORBRUN: u8 = 0x02;
/// `HDA_CORBCTL_CMEIE`.
pub const HDA_CORBCTL_CMEIE: u8 = 0x01;
/// `HDA_CORBSTS`.
pub const HDA_CORBSTS: usize = 0x04d;
/// `HDA_CORBSTS_CMEI`.
pub const HDA_CORBSTS_CMEI: u8 = 0x01;
/// `HDA_CORBSIZE`.
pub const HDA_CORBSIZE: usize = 0x04e;
/// `HDA_CORBSIZE_CORBSZCAP_MASK`.
pub const HDA_CORBSIZE_CORBSZCAP_MASK: u8 = 0xf0;
/// `HDA_CORBSIZE_CORBSZCAP_2`.
pub const HDA_CORBSIZE_CORBSZCAP_2: u8 = 0x10;
/// `HDA_CORBSIZE_CORBSZCAP_16`.
pub const HDA_CORBSIZE_CORBSZCAP_16: u8 = 0x20;
/// `HDA_CORBSIZE_CORBSZCAP_256`.
pub const HDA_CORBSIZE_CORBSZCAP_256: u8 = 0x40;
/// `HDA_CORBSIZE_CORBSIZE_MASK`.
pub const HDA_CORBSIZE_CORBSIZE_MASK: u8 = 0x03;
/// `HDA_CORBSIZE_CORBSIZE_2`.
pub const HDA_CORBSIZE_CORBSIZE_2: u8 = 0x00;
/// `HDA_CORBSIZE_CORBSIZE_16`.
pub const HDA_CORBSIZE_CORBSIZE_16: u8 = 0x01;
/// `HDA_CORBSIZE_CORBSIZE_256`.
pub const HDA_CORBSIZE_CORBSIZE_256: u8 = 0x02;
/// `HDA_RIRBLBASE`.
pub const HDA_RIRBLBASE: usize = 0x050;
/// `HDA_RIRBUBASE`.
pub const HDA_RIRBUBASE: usize = 0x054;
/// `HDA_RIRBWP`.
pub const HDA_RIRBWP: usize = 0x058;
/// `HDA_RIRBWP_RIRBWPRST`.
pub const HDA_RIRBWP_RIRBWPRST: u16 = 0x8000;
/// `HDA_RIRBWP_RIRBWP`.
pub const HDA_RIRBWP_RIRBWP: u16 = 0x00ff;
/// `HDA_RINTCNT`.
pub const HDA_RINTCNT: usize = 0x05a;
/// `HDA_RINTCNT_RINTCNT`.
pub const HDA_RINTCNT_RINTCNT: u16 = 0x00ff;
/// `HDA_RIRBCTL`.
pub const HDA_RIRBCTL: usize = 0x05c;
/// `HDA_RIRBCTL_RIRBOIC`.
pub const HDA_RIRBCTL_RIRBOIC: u8 = 0x04;
/// `HDA_RIRBCTL_RIRBDMAEN`.
pub const HDA_RIRBCTL_RIRBDMAEN: u8 = 0x02;
/// `HDA_RIRBCTL_RINTCTL`.
pub const HDA_RIRBCTL_RINTCTL: u8 = 0x01;
/// `HDA_RIRBSTS`.
pub const HDA_RIRBSTS: usize = 0x05d;
/// `HDA_RIRBSTS_RIRBOIS`.
pub const HDA_RIRBSTS_RIRBOIS: u8 = 0x04;
/// `HDA_RIRBSTS_RINTFL`.
pub const HDA_RIRBSTS_RINTFL: u8 = 0x01;
/// `HDA_RIRBSIZE`.
pub const HDA_RIRBSIZE: usize = 0x05e;
/// `HDA_RIRBSIZE_RIRBSZCAP_MASK`.
pub const HDA_RIRBSIZE_RIRBSZCAP_MASK: u8 = 0xf0;
/// `HDA_RIRBSIZE_RIRBSZCAP_2`.
pub const HDA_RIRBSIZE_RIRBSZCAP_2: u8 = 0x10;
/// `HDA_RIRBSIZE_RIRBSZCAP_16`.
pub const HDA_RIRBSIZE_RIRBSZCAP_16: u8 = 0x20;
/// `HDA_RIRBSIZE_RIRBSZCAP_256`.
pub const HDA_RIRBSIZE_RIRBSZCAP_256: u8 = 0x40;
/// `HDA_RIRBSIZE_RIRBSIZE_MASK`.
pub const HDA_RIRBSIZE_RIRBSIZE_MASK: u8 = 0x03;
/// `HDA_RIRBSIZE_RIRBSIZE_2`.
pub const HDA_RIRBSIZE_RIRBSIZE_2: u8 = 0x00;
/// `HDA_RIRBSIZE_RIRBSIZE_16`.
pub const HDA_RIRBSIZE_RIRBSIZE_16: u8 = 0x01;
/// `HDA_RIRBSIZE_RIRBSIZE_256`.
pub const HDA_RIRBSIZE_RIRBSIZE_256: u8 = 0x02;
/// `HDA_IC`.
pub const HDA_IC: usize = 0x060;
/// `HDA_IR`.
pub const HDA_IR: usize = 0x064;
/// `HDA_IRS`.
pub const HDA_IRS: usize = 0x068;
/// `HDA_IRS_IRRADD`.
pub const HDA_IRS_IRRADD: u16 = 0x00f0;
/// `HDA_IRS_IRRUNSOL`.
pub const HDA_IRS_IRRUNSOL: u16 = 0x0008;
/// `HDA_IRS_IRV`.
pub const HDA_IRS_IRV: u16 = 0x0002;
/// `HDA_IRS_ICB`.
pub const HDA_IRS_ICB: u16 = 0x0001;
/// `HDA_DPLBASE`.
pub const HDA_DPLBASE: usize = 0x070;
/// `HDA_DPLBASE_DPLBASE`.
pub const HDA_DPLBASE_DPLBASE: u32 = 0xffffff80;
/// `HDA_DPLBASE_ENABLE`.
pub const HDA_DPLBASE_ENABLE: u32 = 0x00000001;
/// `HDA_DPUBASE`.
pub const HDA_DPUBASE: usize = 0x074;
/// `HDA_SD_BASE`.
pub const HDA_SD_BASE: usize = 0x080;
/// `HDA_SD_CTL`.
pub const HDA_SD_CTL: usize = 0x00;
/// `HDA_SD_CTL_DEIE`.
pub const HDA_SD_CTL_DEIE: u16 = 0x0010;
/// `HDA_SD_CTL_FEIE`.
pub const HDA_SD_CTL_FEIE: u16 = 0x0008;
/// `HDA_SD_CTL_IOCE`.
pub const HDA_SD_CTL_IOCE: u16 = 0x0004;
/// `HDA_SD_CTL_RUN`.
pub const HDA_SD_CTL_RUN: u16 = 0x0002;
/// `HDA_SD_CTL_SRST`.
pub const HDA_SD_CTL_SRST: u16 = 0x0001;
/// `HDA_SD_CTL2`.
pub const HDA_SD_CTL2: usize = 0x02;
/// `HDA_SD_CTL2_STRM`.
pub const HDA_SD_CTL2_STRM: u8 = 0xf0;
/// `HDA_SD_CTL2_STRM_SHIFT`.
pub const HDA_SD_CTL2_STRM_SHIFT: u8 = 4;
/// `HDA_SD_CTL2_DIR`.
pub const HDA_SD_CTL2_DIR: u8 = 0x08;
/// `HDA_SD_CTL2_TP`.
pub const HDA_SD_CTL2_TP: u8 = 0x04;
/// `HDA_SD_CTL2_STRIPE`.
pub const HDA_SD_CTL2_STRIPE: u8 = 0x03;
/// `HDA_SD_STS`.
pub const HDA_SD_STS: usize = 0x03;
/// `HDA_SD_STS_FIFORDY`.
pub const HDA_SD_STS_FIFORDY: u8 = 0x20;
/// `HDA_SD_STS_DESE`.
pub const HDA_SD_STS_DESE: u8 = 0x10;
/// `HDA_SD_STS_FIFOE`.
pub const HDA_SD_STS_FIFOE: u8 = 0x08;
/// `HDA_SD_STS_BCIS`.
pub const HDA_SD_STS_BCIS: u8 = 0x04;
/// `HDA_SD_LPIB`.
pub const HDA_SD_LPIB: usize = 0x04;
/// `HDA_SD_CBL`.
pub const HDA_SD_CBL: usize = 0x08;
/// `HDA_SD_LVI`.
pub const HDA_SD_LVI: usize = 0x0c;
/// `HDA_SD_LVI_LVI`.
pub const HDA_SD_LVI_LVI: u16 = 0x00ff;
/// `HDA_SD_FIFOW`.
pub const HDA_SD_FIFOW: usize = 0x0e;
/// `HDA_SD_FIFOS`.
pub const HDA_SD_FIFOS: usize = 0x10;
/// `HDA_SD_FMT`.
pub const HDA_SD_FMT: usize = 0x12;
/// `HDA_SD_FMT_BASE`.
pub const HDA_SD_FMT_BASE: u16 = 0x4000;
/// `HDA_SD_FMT_BASE_48`.
pub const HDA_SD_FMT_BASE_48: u16 = 0x0000;
/// `HDA_SD_FMT_BASE_44`.
pub const HDA_SD_FMT_BASE_44: u16 = 0x4000;
/// `HDA_SD_FMT_MULT`.
pub const HDA_SD_FMT_MULT: u16 = 0x3800;
/// `HDA_SD_FMT_MULT_X1`.
pub const HDA_SD_FMT_MULT_X1: u16 = 0x0000;
/// `HDA_SD_FMT_MULT_X2`.
pub const HDA_SD_FMT_MULT_X2: u16 = 0x0800;
/// `HDA_SD_FMT_MULT_X3`.
pub const HDA_SD_FMT_MULT_X3: u16 = 0x1000;
/// `HDA_SD_FMT_MULT_X4`.
pub const HDA_SD_FMT_MULT_X4: u16 = 0x1800;
/// `HDA_SD_FMT_DIV`.
pub const HDA_SD_FMT_DIV: u16 = 0x0700;
/// `HDA_SD_FMT_DIV_BY1`.
pub const HDA_SD_FMT_DIV_BY1: u16 = 0x0000;
/// `HDA_SD_FMT_DIV_BY2`.
pub const HDA_SD_FMT_DIV_BY2: u16 = 0x0100;
/// `HDA_SD_FMT_DIV_BY3`.
pub const HDA_SD_FMT_DIV_BY3: u16 = 0x0200;
/// `HDA_SD_FMT_DIV_BY4`.
pub const HDA_SD_FMT_DIV_BY4: u16 = 0x0300;
/// `HDA_SD_FMT_DIV_BY5`.
pub const HDA_SD_FMT_DIV_BY5: u16 = 0x0400;
/// `HDA_SD_FMT_DIV_BY6`.
pub const HDA_SD_FMT_DIV_BY6: u16 = 0x0500;
/// `HDA_SD_FMT_DIV_BY7`.
pub const HDA_SD_FMT_DIV_BY7: u16 = 0x0600;
/// `HDA_SD_FMT_DIV_BY8`.
pub const HDA_SD_FMT_DIV_BY8: u16 = 0x0700;
/// `HDA_SD_FMT_BITS`.
pub const HDA_SD_FMT_BITS: u16 = 0x0070;
/// `HDA_SD_FMT_BITS_8_16`.
pub const HDA_SD_FMT_BITS_8_16: u16 = 0x0000;
/// `HDA_SD_FMT_BITS_16_16`.
pub const HDA_SD_FMT_BITS_16_16: u16 = 0x0010;
/// `HDA_SD_FMT_BITS_20_32`.
pub const HDA_SD_FMT_BITS_20_32: u16 = 0x0020;
/// `HDA_SD_FMT_BITS_24_32`.
pub const HDA_SD_FMT_BITS_24_32: u16 = 0x0030;
/// `HDA_SD_FMT_BITS_32_32`.
pub const HDA_SD_FMT_BITS_32_32: u16 = 0x0040;
/// `HDA_SD_FMT_CHAN`.
pub const HDA_SD_FMT_CHAN: u16 = 0x000f;
/// `HDA_SD_BDPL`.
pub const HDA_SD_BDPL: usize = 0x18;
/// `HDA_SD_BDPU`.
pub const HDA_SD_BDPU: usize = 0x1c;
/// `HDA_SD_SIZE`.
pub const HDA_SD_SIZE: usize = 0x20;
/// `CORB_GET_PARAMETER`.
pub const CORB_GET_PARAMETER: u32 = 0xf00;
/// `COP_VENDOR_ID`.
pub const COP_VENDOR_ID: u32 = 0x00;
/// `COP_REVISION_ID`.
pub const COP_REVISION_ID: u32 = 0x02;
/// `COP_SUBORDINATE_NODE_COUNT`.
pub const COP_SUBORDINATE_NODE_COUNT: u32 = 0x04;
/// `COP_FUNCTION_GROUP_TYPE`.
pub const COP_FUNCTION_GROUP_TYPE: u32 = 0x05;
/// `COP_FTYPE_RESERVED`.
pub const COP_FTYPE_RESERVED: u32 = 0x01;
/// `COP_FTYPE_AUDIO`.
pub const COP_FTYPE_AUDIO: u32 = 0x01;
/// `COP_FTYPE_MODEM`.
pub const COP_FTYPE_MODEM: u32 = 0x02;
/// `COP_AUDIO_FUNCTION_GROUP_CAPABILITY`.
pub const COP_AUDIO_FUNCTION_GROUP_CAPABILITY: u32 = 0x08;
/// `COP_AUDIO_WIDGET_CAP`.
pub const COP_AUDIO_WIDGET_CAP: u32 = 0x09;
/// `COP_AWTYPE_AUDIO_OUTPUT`.
pub const COP_AWTYPE_AUDIO_OUTPUT: u32 = 0x0;
/// `COP_AWTYPE_AUDIO_INPUT`.
pub const COP_AWTYPE_AUDIO_INPUT: u32 = 0x1;
/// `COP_AWTYPE_AUDIO_MIXER`.
pub const COP_AWTYPE_AUDIO_MIXER: u32 = 0x2;
/// `COP_AWTYPE_AUDIO_SELECTOR`.
pub const COP_AWTYPE_AUDIO_SELECTOR: u32 = 0x3;
/// `COP_AWTYPE_PIN_COMPLEX`.
pub const COP_AWTYPE_PIN_COMPLEX: u32 = 0x4;
/// `COP_AWTYPE_POWER`.
pub const COP_AWTYPE_POWER: u32 = 0x5;
/// `COP_AWTYPE_VOLUME_KNOB`.
pub const COP_AWTYPE_VOLUME_KNOB: u32 = 0x6;
/// `COP_AWTYPE_BEEP_GENERATOR`.
pub const COP_AWTYPE_BEEP_GENERATOR: u32 = 0x7;
/// `COP_AWTYPE_VENDOR_DEFINED`.
pub const COP_AWTYPE_VENDOR_DEFINED: u32 = 0xf;
/// `COP_AWCAP_STEREO`.
pub const COP_AWCAP_STEREO: u32 = 0x001;
/// `COP_AWCAP_INAMP`.
pub const COP_AWCAP_INAMP: u32 = 0x002;
/// `COP_AWCAP_OUTAMP`.
pub const COP_AWCAP_OUTAMP: u32 = 0x004;
/// `COP_AWCAP_AMPOV`.
pub const COP_AWCAP_AMPOV: u32 = 0x008;
/// `COP_AWCAP_FORMATOV`.
pub const COP_AWCAP_FORMATOV: u32 = 0x010;
/// `COP_AWCAP_STRIPE`.
pub const COP_AWCAP_STRIPE: u32 = 0x020;
/// `COP_AWCAP_PROC`.
pub const COP_AWCAP_PROC: u32 = 0x040;
/// `COP_AWCAP_UNSOL`.
pub const COP_AWCAP_UNSOL: u32 = 0x080;
/// `COP_AWCAP_CONNLIST`.
pub const COP_AWCAP_CONNLIST: u32 = 0x100;
/// `COP_AWCAP_DIGITAL`.
pub const COP_AWCAP_DIGITAL: u32 = 0x200;
/// `COP_AWCAP_POWER`.
pub const COP_AWCAP_POWER: u32 = 0x400;
/// `COP_AWCAP_LRSWAP`.
pub const COP_AWCAP_LRSWAP: u32 = 0x800;
/// `COP_PCM`.
pub const COP_PCM: u32 = 0x0a;
/// `COP_PCM_B32`.
pub const COP_PCM_B32: u32 = 0x00100000;
/// `COP_PCM_B24`.
pub const COP_PCM_B24: u32 = 0x00080000;
/// `COP_PCM_B20`.
pub const COP_PCM_B20: u32 = 0x00040000;
/// `COP_PCM_B16`.
pub const COP_PCM_B16: u32 = 0x00020000;
/// `COP_PCM_B8`.
pub const COP_PCM_B8: u32 = 0x00010000;
/// `COP_PCM_R3840`.
pub const COP_PCM_R3840: u32 = 0x00000800;
/// `COP_PCM_R1920`.
pub const COP_PCM_R1920: u32 = 0x00000400;
/// `COP_PCM_R1764`.
pub const COP_PCM_R1764: u32 = 0x00000200;
/// `COP_PCM_R960`.
pub const COP_PCM_R960: u32 = 0x00000100;
/// `COP_PCM_R882`.
pub const COP_PCM_R882: u32 = 0x00000080;
/// `COP_PCM_R480`.
pub const COP_PCM_R480: u32 = 0x00000040;
/// `COP_PCM_R441`.
pub const COP_PCM_R441: u32 = 0x00000020;
/// `COP_PCM_R320`.
pub const COP_PCM_R320: u32 = 0x00000010;
/// `COP_PCM_R220`.
pub const COP_PCM_R220: u32 = 0x00000008;
/// `COP_PCM_R160`.
pub const COP_PCM_R160: u32 = 0x00000004;
/// `COP_PCM_R110`.
pub const COP_PCM_R110: u32 = 0x00000002;
/// `COP_PCM_R80`.
pub const COP_PCM_R80: u32 = 0x00000001;
/// `COP_STREAM_FORMATS`.
pub const COP_STREAM_FORMATS: u32 = 0x0b;
/// `COP_STREAM_FORMAT_PCM`.
pub const COP_STREAM_FORMAT_PCM: u32 = 0x00000001;
/// `COP_STREAM_FORMAT_FLOAT32`.
pub const COP_STREAM_FORMAT_FLOAT32: u32 = 0x00000002;
/// `COP_STREAM_FORMAT_AC3`.
pub const COP_STREAM_FORMAT_AC3: u32 = 0x00000003;
/// `COP_PINCAP`.
pub const COP_PINCAP: u32 = 0x0c;
/// `COP_PINCAP_IMPEDANCE`.
pub const COP_PINCAP_IMPEDANCE: u32 = 0x00000001;
/// `COP_PINCAP_TRIGGER`.
pub const COP_PINCAP_TRIGGER: u32 = 0x00000002;
/// `COP_PINCAP_PRESENCE`.
pub const COP_PINCAP_PRESENCE: u32 = 0x00000004;
/// `COP_PINCAP_HEADPHONE`.
pub const COP_PINCAP_HEADPHONE: u32 = 0x00000008;
/// `COP_PINCAP_OUTPUT`.
pub const COP_PINCAP_OUTPUT: u32 = 0x00000010;
/// `COP_PINCAP_INPUT`.
pub const COP_PINCAP_INPUT: u32 = 0x00000020;
/// `COP_PINCAP_BALANCE`.
pub const COP_PINCAP_BALANCE: u32 = 0x00000040;
/// `COP_PINCAP_HDMI`.
pub const COP_PINCAP_HDMI: u32 = 0x00000080;
/// `COP_PINCAP_EAPD`.
pub const COP_PINCAP_EAPD: u32 = 0x00010000;
/// `COP_INPUT_AMPCAP`.
pub const COP_INPUT_AMPCAP: u32 = 0x0d;
/// `COP_AMPCAP_MUTE`.
pub const COP_AMPCAP_MUTE: u32 = 0x80000000;
/// `COP_CONNECTION_LIST_LENGTH`.
pub const COP_CONNECTION_LIST_LENGTH: u32 = 0x0e;
/// `COP_CLL_LONG`.
pub const COP_CLL_LONG: u32 = 0x00000080;
/// `COP_SUPPORTED_POWER_STATES`.
pub const COP_SUPPORTED_POWER_STATES: u32 = 0x0f;
/// `COP_PROCESSING_CAPABILITIES`.
pub const COP_PROCESSING_CAPABILITIES: u32 = 0x10;
/// `COP_GPIO_COUNT`.
pub const COP_GPIO_COUNT: u32 = 0x11;
/// `COP_GPIO_UNSOL`.
pub const COP_GPIO_UNSOL: u32 = 0x40000000;
/// `COP_GPIO_WAKE`.
pub const COP_GPIO_WAKE: u32 = 0x80000000;
/// `COP_OUTPUT_AMPCAP`.
pub const COP_OUTPUT_AMPCAP: u32 = 0x12;
/// `COP_VOLUME_KNOB_CAPABILITIES`.
pub const COP_VOLUME_KNOB_CAPABILITIES: u32 = 0x13;
/// `COP_VKCAP_DELTA`.
pub const COP_VKCAP_DELTA: u32 = 0x00000080;
/// `CORB_GET_CONNECTION_SELECT_CONTROL`.
pub const CORB_GET_CONNECTION_SELECT_CONTROL: u32 = 0xf01;
/// `CORB_SET_CONNECTION_SELECT_CONTROL`.
pub const CORB_SET_CONNECTION_SELECT_CONTROL: u32 = 0x701;
/// `CORB_GET_CONNECTION_LIST_ENTRY`.
pub const CORB_GET_CONNECTION_LIST_ENTRY: u32 = 0xf02;
/// `CORB_GET_PROCESSING_STATE`.
pub const CORB_GET_PROCESSING_STATE: u32 = 0xf03;
/// `CORB_SET_PROCESSING_STATE`.
pub const CORB_SET_PROCESSING_STATE: u32 = 0x703;
/// `CORB_GET_COEFFICIENT_INDEX`.
pub const CORB_GET_COEFFICIENT_INDEX: u32 = 0xd00;
/// `CORB_SET_COEFFICIENT_INDEX`.
pub const CORB_SET_COEFFICIENT_INDEX: u32 = 0x500;
/// `CORB_GET_PROCESSING_COEFFICIENT`.
pub const CORB_GET_PROCESSING_COEFFICIENT: u32 = 0xc00;
/// `CORB_SET_PROCESSING_COEFFICIENT`.
pub const CORB_SET_PROCESSING_COEFFICIENT: u32 = 0x400;
/// `CORB_GET_AMPLIFIER_GAIN_MUTE`.
pub const CORB_GET_AMPLIFIER_GAIN_MUTE: u32 = 0xb00;
/// `CORB_GAGM_INPUT`.
pub const CORB_GAGM_INPUT: u32 = 0x0000;
/// `CORB_GAGM_OUTPUT`.
pub const CORB_GAGM_OUTPUT: u32 = 0x8000;
/// `CORB_GAGM_RIGHT`.
pub const CORB_GAGM_RIGHT: u32 = 0x0000;
/// `CORB_GAGM_LEFT`.
pub const CORB_GAGM_LEFT: u32 = 0x2000;
/// `CORB_GAGM_MUTE`.
pub const CORB_GAGM_MUTE: u32 = 0x00000080;
/// `CORB_SET_AMPLIFIER_GAIN_MUTE`.
pub const CORB_SET_AMPLIFIER_GAIN_MUTE: u32 = 0x300;
/// `CORB_AGM_GAIN_MASK`.
pub const CORB_AGM_GAIN_MASK: u32 = 0x007f;
/// `CORB_AGM_MUTE`.
pub const CORB_AGM_MUTE: u32 = 0x0080;
/// `CORB_AGM_INDEX_SHIFT`.
pub const CORB_AGM_INDEX_SHIFT: u32 = 8;
/// `CORB_AGM_RIGHT`.
pub const CORB_AGM_RIGHT: u32 = 0x1000;
/// `CORB_AGM_LEFT`.
pub const CORB_AGM_LEFT: u32 = 0x2000;
/// `CORB_AGM_INPUT`.
pub const CORB_AGM_INPUT: u32 = 0x4000;
/// `CORB_AGM_OUTPUT`.
pub const CORB_AGM_OUTPUT: u32 = 0x8000;
/// `CORB_GET_CONVERTER_FORMAT`.
pub const CORB_GET_CONVERTER_FORMAT: u32 = 0xa00;
/// `CORB_SET_CONVERTER_FORMAT`.
pub const CORB_SET_CONVERTER_FORMAT: u32 = 0x200;
/// `CORB_GET_DIGITAL_CONTROL`.
pub const CORB_GET_DIGITAL_CONTROL: u32 = 0xf0d;
/// `CORB_SET_DIGITAL_CONTROL_L`.
pub const CORB_SET_DIGITAL_CONTROL_L: u32 = 0x70d;
/// `CORB_SET_DIGITAL_CONTROL_H`.
pub const CORB_SET_DIGITAL_CONTROL_H: u32 = 0x70e;
/// `CORB_DCC_DIGEN`.
pub const CORB_DCC_DIGEN: u32 = 0x01;
/// `CORB_DCC_V`.
pub const CORB_DCC_V: u32 = 0x02;
/// `CORB_DCC_VCFG`.
pub const CORB_DCC_VCFG: u32 = 0x04;
/// `CORB_DCC_PRE`.
pub const CORB_DCC_PRE: u32 = 0x08;
/// `CORB_DCC_COPY`.
pub const CORB_DCC_COPY: u32 = 0x10;
/// `CORB_DCC_NAUDIO`.
pub const CORB_DCC_NAUDIO: u32 = 0x20;
/// `CORB_DCC_PRO`.
pub const CORB_DCC_PRO: u32 = 0x40;
/// `CORB_DCC_L`.
pub const CORB_DCC_L: u32 = 0x80;
/// `CORB_GET_POWER_STATE`.
pub const CORB_GET_POWER_STATE: u32 = 0xf05;
/// `CORB_SET_POWER_STATE`.
pub const CORB_SET_POWER_STATE: u32 = 0x705;
/// `CORB_PS_D0`.
pub const CORB_PS_D0: u32 = 0x0;
/// `CORB_PS_D1`.
pub const CORB_PS_D1: u32 = 0x1;
/// `CORB_PS_D2`.
pub const CORB_PS_D2: u32 = 0x2;
/// `CORB_PS_D3`.
pub const CORB_PS_D3: u32 = 0x3;
/// `CORB_GET_CONVERTER_STREAM_CHANNEL`.
pub const CORB_GET_CONVERTER_STREAM_CHANNEL: u32 = 0xf06;
/// `CORB_SET_CONVERTER_STREAM_CHANNEL`.
pub const CORB_SET_CONVERTER_STREAM_CHANNEL: u32 = 0x706;
/// `CORB_GET_INPUT_CONVERTER_SDI_SELECT`.
pub const CORB_GET_INPUT_CONVERTER_SDI_SELECT: u32 = 0xf04;
/// `CORB_SET_INPUT_CONVERTER_SDI_SELECT`.
pub const CORB_SET_INPUT_CONVERTER_SDI_SELECT: u32 = 0x704;
/// `CORB_GET_PIN_WIDGET_CONTROL`.
pub const CORB_GET_PIN_WIDGET_CONTROL: u32 = 0xf07;
/// `CORB_SET_PIN_WIDGET_CONTROL`.
pub const CORB_SET_PIN_WIDGET_CONTROL: u32 = 0x707;
/// `CORB_PWC_HEADPHONE`.
pub const CORB_PWC_HEADPHONE: u32 = 0x80;
/// `CORB_PWC_OUTPUT`.
pub const CORB_PWC_OUTPUT: u32 = 0x40;
/// `CORB_PWC_INPUT`.
pub const CORB_PWC_INPUT: u32 = 0x20;
/// `CORB_PWC_VREF_MASK`.
pub const CORB_PWC_VREF_MASK: u32 = 0x07;
/// `CORB_PWC_VREF_HIZ`.
pub const CORB_PWC_VREF_HIZ: u32 = 0x00;
/// `CORB_PWC_VREF_50`.
pub const CORB_PWC_VREF_50: u32 = 0x01;
/// `CORB_PWC_VREF_GND`.
pub const CORB_PWC_VREF_GND: u32 = 0x02;
/// `CORB_PWC_VREF_80`.
pub const CORB_PWC_VREF_80: u32 = 0x04;
/// `CORB_PWC_VREF_100`.
pub const CORB_PWC_VREF_100: u32 = 0x05;
/// `CORB_GET_UNSOLICITED_RESPONSE`.
pub const CORB_GET_UNSOLICITED_RESPONSE: u32 = 0xf08;
/// `CORB_SET_UNSOLICITED_RESPONSE`.
pub const CORB_SET_UNSOLICITED_RESPONSE: u32 = 0x708;
/// `CORB_UNSOL_ENABLE`.
pub const CORB_UNSOL_ENABLE: u32 = 0x80;
/// `CORB_GET_PIN_SENSE`.
pub const CORB_GET_PIN_SENSE: u32 = 0xf09;
/// `CORB_PS_PRESENCE`.
pub const CORB_PS_PRESENCE: u32 = 0x80000000;
/// `CORB_EXECUTE_PIN_SENSE`.
pub const CORB_EXECUTE_PIN_SENSE: u32 = 0x709;
/// `CORB_PS_RIGHT`.
pub const CORB_PS_RIGHT: u32 = 0x1;
/// `CORB_GET_EAPD_BTL_ENABLE`.
pub const CORB_GET_EAPD_BTL_ENABLE: u32 = 0xf0c;
/// `CORB_SET_EAPD_BTL_ENABLE`.
pub const CORB_SET_EAPD_BTL_ENABLE: u32 = 0x70c;
/// `CORB_EAPD_BTL`.
pub const CORB_EAPD_BTL: u32 = 0x01;
/// `CORB_EAPD_EAPD`.
pub const CORB_EAPD_EAPD: u32 = 0x02;
/// `CORB_EAPD_LRSWAP`.
pub const CORB_EAPD_LRSWAP: u32 = 0x04;
/// `CORB_GET_GPI_DATA`.
pub const CORB_GET_GPI_DATA: u32 = 0xf10;
/// `CORB_SET_GPI_DATA`.
pub const CORB_SET_GPI_DATA: u32 = 0x710;
/// `CORB_GET_GPI_WAKE_ENABLE_MASK`.
pub const CORB_GET_GPI_WAKE_ENABLE_MASK: u32 = 0xf11;
/// `CORB_SET_GPI_WAKE_ENABLE_MASK`.
pub const CORB_SET_GPI_WAKE_ENABLE_MASK: u32 = 0x711;
/// `CORB_GET_GPI_UNSOLICITED_ENABLE_MASK`.
pub const CORB_GET_GPI_UNSOLICITED_ENABLE_MASK: u32 = 0xf12;
/// `CORB_SET_GPI_UNSOLICITED_ENABLE_MASK`.
pub const CORB_SET_GPI_UNSOLICITED_ENABLE_MASK: u32 = 0x712;
/// `CORB_GET_GPI_STICKY_MASK`.
pub const CORB_GET_GPI_STICKY_MASK: u32 = 0xf13;
/// `CORB_SET_GPI_STICKY_MASK`.
pub const CORB_SET_GPI_STICKY_MASK: u32 = 0x713;
/// `CORB_GET_GPO_DATA`.
pub const CORB_GET_GPO_DATA: u32 = 0xf14;
/// `CORB_SET_GPO_DATA`.
pub const CORB_SET_GPO_DATA: u32 = 0x714;
/// `CORB_GET_GPIO_DATA`.
pub const CORB_GET_GPIO_DATA: u32 = 0xf15;
/// `CORB_SET_GPIO_DATA`.
pub const CORB_SET_GPIO_DATA: u32 = 0x715;
/// `CORB_GET_GPIO_ENABLE_MASK`.
pub const CORB_GET_GPIO_ENABLE_MASK: u32 = 0xf16;
/// `CORB_SET_GPIO_ENABLE_MASK`.
pub const CORB_SET_GPIO_ENABLE_MASK: u32 = 0x716;
/// `CORB_GET_GPIO_DIRECTION`.
pub const CORB_GET_GPIO_DIRECTION: u32 = 0xf17;
/// `CORB_SET_GPIO_DIRECTION`.
pub const CORB_SET_GPIO_DIRECTION: u32 = 0x717;
/// `CORB_GET_GPIO_WAKE_ENABLE_MASK`.
pub const CORB_GET_GPIO_WAKE_ENABLE_MASK: u32 = 0xf18;
/// `CORB_SET_GPIO_WAKE_ENABLE_MASK`.
pub const CORB_SET_GPIO_WAKE_ENABLE_MASK: u32 = 0x718;
/// `CORB_GET_GPIO_UNSOLICITED_ENABLE_MASK`.
pub const CORB_GET_GPIO_UNSOLICITED_ENABLE_MASK: u32 = 0xf19;
/// `CORB_SET_GPIO_UNSOLICITED_ENABLE_MASK`.
pub const CORB_SET_GPIO_UNSOLICITED_ENABLE_MASK: u32 = 0x719;
/// `CORB_GET_GPIO_STICKY_MASK`.
pub const CORB_GET_GPIO_STICKY_MASK: u32 = 0xf1a;
/// `CORB_SET_GPIO_STICKY_MASK`.
pub const CORB_SET_GPIO_STICKY_MASK: u32 = 0x71a;
/// `CORB_GET_GPIO_POLARITY`.
pub const CORB_GET_GPIO_POLARITY: u32 = 0xfe7;
/// `CORB_SET_GPIO_POLARITY`.
pub const CORB_SET_GPIO_POLARITY: u32 = 0x7e7;
/// `CORB_GET_BEEP_GENERATION`.
pub const CORB_GET_BEEP_GENERATION: u32 = 0xf0a;
/// `CORB_SET_BEEP_GENERATION`.
pub const CORB_SET_BEEP_GENERATION: u32 = 0x70a;
/// `CORB_GET_VOLUME_KNOB`.
pub const CORB_GET_VOLUME_KNOB: u32 = 0xf0f;
/// `CORB_SET_VOLUME_KNOB`.
pub const CORB_SET_VOLUME_KNOB: u32 = 0x70f;
/// `CORB_VKNOB_DIRECT`.
pub const CORB_VKNOB_DIRECT: u32 = 0x80;
/// `CORB_GET_SUBSYSTEM_ID`.
pub const CORB_GET_SUBSYSTEM_ID: u32 = 0xf20;
/// `CORB_SET_SUBSYSTEM_ID_1`.
pub const CORB_SET_SUBSYSTEM_ID_1: u32 = 0x720;
/// `CORB_SET_SUBSYSTEM_ID_2`.
pub const CORB_SET_SUBSYSTEM_ID_2: u32 = 0x721;
/// `CORB_SET_SUBSYSTEM_ID_3`.
pub const CORB_SET_SUBSYSTEM_ID_3: u32 = 0x722;
/// `CORB_SET_SUBSYSTEM_ID_4`.
pub const CORB_SET_SUBSYSTEM_ID_4: u32 = 0x723;
/// `CORB_GET_CONFIGURATION_DEFAULT`.
pub const CORB_GET_CONFIGURATION_DEFAULT: u32 = 0xf1c;
/// `CORB_SET_CONFIGURATION_DEFAULT_1`.
pub const CORB_SET_CONFIGURATION_DEFAULT_1: u32 = 0x71c;
/// `CORB_SET_CONFIGURATION_DEFAULT_2`.
pub const CORB_SET_CONFIGURATION_DEFAULT_2: u32 = 0x71d;
/// `CORB_SET_CONFIGURATION_DEFAULT_3`.
pub const CORB_SET_CONFIGURATION_DEFAULT_3: u32 = 0x71e;
/// `CORB_SET_CONFIGURATION_DEFAULT_4`.
pub const CORB_SET_CONFIGURATION_DEFAULT_4: u32 = 0x71f;
/// `CORB_CD_SEQUENCE_MAX`.
pub const CORB_CD_SEQUENCE_MAX: u32 = 0x0f;
/// `CORB_CD_ASSOCIATION_MAX`.
pub const CORB_CD_ASSOCIATION_MAX: u32 = 0x0f;
/// `CORB_CD_MISC_MASK`.
pub const CORB_CD_MISC_MASK: u32 = 0x00000f00;
/// `CORB_CD_PRESENCEOV`.
pub const CORB_CD_PRESENCEOV: u32 = 0x1;
/// `CORB_CD_COLOR_UNKNOWN`.
pub const CORB_CD_COLOR_UNKNOWN: u32 = 0x0;
/// `CORB_CD_BLACK`.
pub const CORB_CD_BLACK: u32 = 0x1;
/// `CORB_CD_GRAY`.
pub const CORB_CD_GRAY: u32 = 0x2;
/// `CORB_CD_BLUE`.
pub const CORB_CD_BLUE: u32 = 0x3;
/// `CORB_CD_GREEN`.
pub const CORB_CD_GREEN: u32 = 0x4;
/// `CORB_CD_RED`.
pub const CORB_CD_RED: u32 = 0x5;
/// `CORB_CD_ORANGE`.
pub const CORB_CD_ORANGE: u32 = 0x6;
/// `CORB_CD_YELLOW`.
pub const CORB_CD_YELLOW: u32 = 0x7;
/// `CORB_CD_PURPLE`.
pub const CORB_CD_PURPLE: u32 = 0x8;
/// `CORB_CD_PINK`.
pub const CORB_CD_PINK: u32 = 0x9;
/// `CORB_CD_WHITE`.
pub const CORB_CD_WHITE: u32 = 0xe;
/// `CORB_CD_COLOR_OTHER`.
pub const CORB_CD_COLOR_OTHER: u32 = 0xf;
/// `CORB_CD_CONNECTION_OFFSET`.
pub const CORB_CD_CONNECTION_OFFSET: u32 = 16;
/// `CORB_CD_CONNECTION_BITS`.
pub const CORB_CD_CONNECTION_BITS: u32 = 0xf;
/// `CORB_CD_CONNECTION_MASK`.
pub const CORB_CD_CONNECTION_MASK: u32 = CORB_CD_CONNECTION_BITS << CORB_CD_CONNECTION_OFFSET;
/// `CORB_CD_CONN_UNKNOWN`.
pub const CORB_CD_CONN_UNKNOWN: u32 = 0x0;
/// `CORB_CD_18`.
pub const CORB_CD_18: u32 = 0x1;
/// `CORB_CD_14`.
pub const CORB_CD_14: u32 = 0x2;
/// `CORB_CD_ATAPI`.
pub const CORB_CD_ATAPI: u32 = 0x3;
/// `CORB_CD_RCA`.
pub const CORB_CD_RCA: u32 = 0x4;
/// `CORB_CD_OPTICAL`.
pub const CORB_CD_OPTICAL: u32 = 0x5;
/// `CORB_CD_OTHER_DIG`.
pub const CORB_CD_OTHER_DIG: u32 = 0x6;
/// `CORB_CD_OTHER_ANALOG`.
pub const CORB_CD_OTHER_ANALOG: u32 = 0x7;
/// `CORB_CD_DIN`.
pub const CORB_CD_DIN: u32 = 0x8;
/// `CORB_CD_XLF`.
pub const CORB_CD_XLF: u32 = 0x9;
/// `CORB_CD_RJ11`.
pub const CORB_CD_RJ11: u32 = 0xa;
/// `CORB_CD_CONN_COMB`.
pub const CORB_CD_CONN_COMB: u32 = 0xb;
/// `CORB_CD_CONN_OTHER`.
pub const CORB_CD_CONN_OTHER: u32 = 0xf;
/// `CORB_CD_DEVICE_OFFSET`.
pub const CORB_CD_DEVICE_OFFSET: u32 = 20;
/// `CORB_CD_DEVICE_BITS`.
pub const CORB_CD_DEVICE_BITS: u32 = 0xf;
/// `CORB_CD_DEVICE_MASK`.
pub const CORB_CD_DEVICE_MASK: u32 = CORB_CD_DEVICE_BITS << CORB_CD_DEVICE_OFFSET;
/// `CORB_CD_LINEOUT`.
pub const CORB_CD_LINEOUT: u32 = 0x0;
/// `CORB_CD_SPEAKER`.
pub const CORB_CD_SPEAKER: u32 = 0x1;
/// `CORB_CD_HEADPHONE`.
pub const CORB_CD_HEADPHONE: u32 = 0x2;
/// `CORB_CD_CD`.
pub const CORB_CD_CD: u32 = 0x3;
/// `CORB_CD_SPDIFOUT`.
pub const CORB_CD_SPDIFOUT: u32 = 0x4;
/// `CORB_CD_DIGITALOUT`.
pub const CORB_CD_DIGITALOUT: u32 = 0x5;
/// `CORB_CD_MODEMLINE`.
pub const CORB_CD_MODEMLINE: u32 = 0x6;
/// `CORB_CD_MODEMHANDSET`.
pub const CORB_CD_MODEMHANDSET: u32 = 0x7;
/// `CORB_CD_LINEIN`.
pub const CORB_CD_LINEIN: u32 = 0x8;
/// `CORB_CD_AUX`.
pub const CORB_CD_AUX: u32 = 0x9;
/// `CORB_CD_MICIN`.
pub const CORB_CD_MICIN: u32 = 0xa;
/// `CORB_CD_TELEPHONY`.
pub const CORB_CD_TELEPHONY: u32 = 0xb;
/// `CORB_CD_SPDIFIN`.
pub const CORB_CD_SPDIFIN: u32 = 0xc;
/// `CORB_CD_DIGITALIN`.
pub const CORB_CD_DIGITALIN: u32 = 0xd;
/// `CORB_CD_BEEP`.
pub const CORB_CD_BEEP: u32 = 0xe;
/// `CORB_CD_DEVICE_OTHER`.
pub const CORB_CD_DEVICE_OTHER: u32 = 0xf;
/// `CORB_CD_LOCATION_MASK`.
pub const CORB_CD_LOCATION_MASK: u32 = 0x3f000000;
/// `CORB_CD_LOC_GEO_NA`.
pub const CORB_CD_LOC_GEO_NA: u32 = 0x0;
/// `CORB_CD_REAR`.
pub const CORB_CD_REAR: u32 = 0x1;
/// `CORB_CD_FRONT`.
pub const CORB_CD_FRONT: u32 = 0x2;
/// `CORB_CD_LEFT`.
pub const CORB_CD_LEFT: u32 = 0x3;
/// `CORB_CD_RIGHT`.
pub const CORB_CD_RIGHT: u32 = 0x4;
/// `CORB_CD_TOP`.
pub const CORB_CD_TOP: u32 = 0x5;
/// `CORB_CD_BOTTOM`.
pub const CORB_CD_BOTTOM: u32 = 0x6;
/// `CORB_CD_LOC_SPEC0`.
pub const CORB_CD_LOC_SPEC0: u32 = 0x7;
/// `CORB_CD_LOC_SPEC1`.
pub const CORB_CD_LOC_SPEC1: u32 = 0x8;
/// `CORB_CD_LOC_SPEC2`.
pub const CORB_CD_LOC_SPEC2: u32 = 0x9;
/// `CORB_CD_EXTERNAL`.
pub const CORB_CD_EXTERNAL: u32 = 0x0;
/// `CORB_CD_INTERNAL`.
pub const CORB_CD_INTERNAL: u32 = 0x1;
/// `CORB_CD_SEPARATE`.
pub const CORB_CD_SEPARATE: u32 = 0x2;
/// `CORB_CD_LOC_OTHER`.
pub const CORB_CD_LOC_OTHER: u32 = 0x3;
/// `CORB_CD_PORT_OFFSET`.
pub const CORB_CD_PORT_OFFSET: u32 = 30;
/// `CORB_CD_PORT_BITS`.
pub const CORB_CD_PORT_BITS: u32 = 0x3;
/// `CORB_CD_PORT_MASK`.
pub const CORB_CD_PORT_MASK: u32 = CORB_CD_PORT_BITS << CORB_CD_PORT_OFFSET;
/// `CORB_CD_JACK`.
pub const CORB_CD_JACK: u32 = 0x0;
/// `CORB_CD_NONE`.
pub const CORB_CD_NONE: u32 = 0x1;
/// `CORB_CD_FIXED`.
pub const CORB_CD_FIXED: u32 = 0x2;
/// `CORB_CD_BOTH`.
pub const CORB_CD_BOTH: u32 = 0x3;
/// `CORB_GET_STRIPE_CONTROL`.
pub const CORB_GET_STRIPE_CONTROL: u32 = 0xf24;
/// `CORB_SET_STRIPE_CONTROL`: XXX typo in the spec?.
pub const CORB_SET_STRIPE_CONTROL: u32 = 0x720;
/// `CORB_EXECUTE_FUNCTION_RESET`.
pub const CORB_EXECUTE_FUNCTION_RESET: u32 = 0x7ff;
/// `CORB_NID_ROOT`.
pub const CORB_NID_ROOT: NidT = 0;
/// `HDA_MAX_CHANNELS`.
pub const HDA_MAX_CHANNELS: usize = 16;
/// `HDA_MAX_SENSE_PINS`.
pub const HDA_MAX_SENSE_PINS: usize = 16;
/// `HDA_MAX_CODECS`.
pub const HDA_MAX_CODECS: usize = 15;
/// `AZ_MAX_VOL_SLAVES`.
pub const AZ_MAX_VOL_SLAVES: usize = 16;
/// `AZ_TAG_SPKR`.
pub const AZ_TAG_SPKR: i32 = 0x01;
/// `AZ_TAG_PLAYVOL`.
pub const AZ_TAG_PLAYVOL: i32 = 0x02;
/// `AZ_CLASS_INPUT`.
pub const AZ_CLASS_INPUT: i32 = 0;
/// `AZ_CLASS_OUTPUT`.
pub const AZ_CLASS_OUTPUT: i32 = 1;
/// `AZ_CLASS_RECORD`.
pub const AZ_CLASS_RECORD: i32 = 2;
/// `AZ_QRK_NONE`.
pub const AZ_QRK_NONE: i32 = 0x00000000;
/// `AZ_QRK_GPIO_MASK`.
pub const AZ_QRK_GPIO_MASK: i32 = 0x00000fff;
/// `AZ_QRK_GPIO_UNMUTE_0`.
pub const AZ_QRK_GPIO_UNMUTE_0: i32 = 0x00000001;
/// `AZ_QRK_GPIO_UNMUTE_1`.
pub const AZ_QRK_GPIO_UNMUTE_1: i32 = 0x00000002;
/// `AZ_QRK_GPIO_UNMUTE_2`.
pub const AZ_QRK_GPIO_UNMUTE_2: i32 = 0x00000004;
/// `AZ_QRK_GPIO_UNMUTE_3`.
pub const AZ_QRK_GPIO_UNMUTE_3: i32 = 0x00000008;
/// `AZ_QRK_GPIO_UNMUTE_4`.
pub const AZ_QRK_GPIO_UNMUTE_4: i32 = 0x00000010;
/// `AZ_QRK_GPIO_UNMUTE_5`.
pub const AZ_QRK_GPIO_UNMUTE_5: i32 = 0x00000020;
/// `AZ_QRK_GPIO_UNMUTE_6`.
pub const AZ_QRK_GPIO_UNMUTE_6: i32 = 0x00000040;
/// `AZ_QRK_GPIO_UNMUTE_7`.
pub const AZ_QRK_GPIO_UNMUTE_7: i32 = 0x00000080;
/// `AZ_QRK_GPIO_POL_0`.
pub const AZ_QRK_GPIO_POL_0: i32 = 0x00000100;
/// `AZ_QRK_WID_MASK`.
pub const AZ_QRK_WID_MASK: i32 = 0x00fff000;
/// `AZ_QRK_WID_CDIN_1C`.
pub const AZ_QRK_WID_CDIN_1C: i32 = 0x00001000;
/// `AZ_QRK_WID_BEEP_1D`.
pub const AZ_QRK_WID_BEEP_1D: i32 = 0x00002000;
/// `AZ_QRK_WID_OVREF50`.
pub const AZ_QRK_WID_OVREF50: i32 = 0x00004000;
/// `AZ_QRK_WID_AD1981_OAMP`.
pub const AZ_QRK_WID_AD1981_OAMP: i32 = 0x00008000;
/// `AZ_QRK_WID_TPDOCK1`.
pub const AZ_QRK_WID_TPDOCK1: i32 = 0x00010000;
/// `AZ_QRK_WID_TPDOCK2`.
pub const AZ_QRK_WID_TPDOCK2: i32 = 0x00020000;
/// `AZ_QRK_WID_TPDOCK3`.
pub const AZ_QRK_WID_TPDOCK3: i32 = 0x00040000;
/// `AZ_QRK_WID_CLOSE_PCBEEP`.
pub const AZ_QRK_WID_CLOSE_PCBEEP: i32 = 0x00080000;
/// `AZ_QRK_ROUTE_SPKR2_DAC`.
pub const AZ_QRK_ROUTE_SPKR2_DAC: i32 = 0x01000000;
/// `AZ_QRK_DOLBY_ATMOS`.
pub const AZ_QRK_DOLBY_ATMOS: i32 = 0x02000000;
/// `BDLIST_ENTRY_IOC`.
pub const BDLIST_ENTRY_IOC: u32 = 0x00000001;
/// `HDA_BDL_MAX`.
pub const HDA_BDL_MAX: usize = 256;
/// `RIRB_RESP_UNSOL`.
pub const RIRB_RESP_UNSOL: u32 = 1 << 4;
/// `MI_TARGET_OUTAMP`.
pub const MI_TARGET_OUTAMP: i32 = 0x100;
/// `MI_TARGET_CONNLIST`.
pub const MI_TARGET_CONNLIST: i32 = 0x101;
/// `MI_TARGET_PINDIR`: for bidirectional pin.
pub const MI_TARGET_PINDIR: i32 = 0x102;
/// `MI_TARGET_PINBOOST`: for headphone pin.
pub const MI_TARGET_PINBOOST: i32 = 0x103;
/// `MI_TARGET_DAC`.
pub const MI_TARGET_DAC: i32 = 0x104;
/// `MI_TARGET_ADC`.
pub const MI_TARGET_ADC: i32 = 0x105;
/// `MI_TARGET_VOLUME`.
pub const MI_TARGET_VOLUME: i32 = 0x106;
/// `MI_TARGET_SPDIF`.
pub const MI_TARGET_SPDIF: i32 = 0x107;
/// `MI_TARGET_SPDIF_CC`.
pub const MI_TARGET_SPDIF_CC: i32 = 0x108;
/// `MI_TARGET_EAPD`.
pub const MI_TARGET_EAPD: i32 = 0x109;
/// `MI_TARGET_MUTESET`.
pub const MI_TARGET_MUTESET: i32 = 0x10a;
/// `MI_TARGET_PINSENSE`.
pub const MI_TARGET_PINSENSE: i32 = 0x10b;
/// `MI_TARGET_SENSESET`.
pub const MI_TARGET_SENSESET: i32 = 0x10c;
/// `MI_TARGET_PLAYVOL`.
pub const MI_TARGET_PLAYVOL: i32 = 0x10d;
/// `MI_TARGET_RECVOL`.
pub const MI_TARGET_RECVOL: i32 = 0x10e;
/// `MI_TARGET_MIXERSET`.
pub const MI_TARGET_MIXERSET: i32 = 0x10f;
/// `AZ_CODEC_TYPE_ANALOG`.
pub const AZ_CODEC_TYPE_ANALOG: i32 = 0;
/// `AZ_CODEC_TYPE_DIGITAL`.
pub const AZ_CODEC_TYPE_DIGITAL: i32 = 1;
/// `AZ_CODEC_TYPE_HDMI`.
pub const AZ_CODEC_TYPE_HDMI: i32 = 2;
/// `AZ_SPKR_MUTE_NONE`.
pub const AZ_SPKR_MUTE_NONE: i32 = 0;
/// `AZ_SPKR_MUTE_SPKR_MUTE`.
pub const AZ_SPKR_MUTE_SPKR_MUTE: i32 = 1;
/// `AZ_SPKR_MUTE_SPKR_DIR`.
pub const AZ_SPKR_MUTE_SPKR_DIR: i32 = 2;
/// `AZ_SPKR_MUTE_DAC_MUTE`.
pub const AZ_SPKR_MUTE_DAC_MUTE: i32 = 3;

/// `AUFMT_MAX_FREQUENCIES`.
pub const AUFMT_MAX_FREQUENCIES: usize = 16;

// memory-mapped types

/// `bdlist_entry_t`: one entry of a stream's buffer descriptor list.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BdlistEntry {
    /// `low`.
    pub low: u32,
    /// `high`.
    pub high: u32,
    /// `length`.
    pub length: u32,
    /// `flags`.
    pub flags: u32,
}

/// `dmaposition_t`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dmaposition {
    /// `position`.
    pub position: u32,
    /// `reserved`.
    pub reserved: u32,
}

/// `corb_entry_t`.
pub type CorbEntry = u32;

/// `rirb_entry_t`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RirbEntry {
    /// `resp`.
    pub resp: u32,
    /// `resp_ex`.
    pub resp_ex: u32,
}

/// `nid_t`: a codec node ID (-1: none).
pub type NidT = i32;

/// `widget_t`'s `d.audio`: for AUDIO_INPUT/OUTPUT.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WidgetAudio {
    /// `encodings`.
    pub encodings: u32,
    /// `bits_rates`.
    pub bits_rates: u32,
}

/// `widget_t`'s `d.pin`: for PIN.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WidgetPin {
    /// `cap`.
    pub cap: u32,
    /// `config`.
    pub config: u32,
    /// `sequence`.
    pub sequence: u32,
    /// `association`.
    pub association: u32,
    /// `color`.
    pub color: u32,
    /// `device`.
    pub device: u32,
}

/// `widget_t`'s `d.volume`: for VOLUME_KNOB.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WidgetVolume {
    /// `cap`.
    pub cap: u32,
}

/// `widget_t`'s `union { ... } d`, a struct of its three members: a widget writes the one
/// its type selects (`azalia_widget_init`) and only that one is read (`## Redesign`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WidgetD {
    /// `audio`: for AUDIO_INPUT/OUTPUT.
    pub audio: WidgetAudio,
    /// `pin`: for PIN.
    pub pin: WidgetPin,
    /// `volume`: for VOLUME_KNOB.
    pub volume: WidgetVolume,
}

impl WidgetD {
    /// All zeros, as `M_ZERO` memory holds it.
    pub const fn zeroed() -> Self {
        Self {
            audio: WidgetAudio {
                encodings: 0,
                bits_rates: 0,
            },
            pin: WidgetPin {
                cap: 0,
                config: 0,
                sequence: 0,
                association: 0,
                color: 0,
                device: 0,
            },
            volume: WidgetVolume { cap: 0 },
        }
    }
}

/// `widget_t`: one widget (node) of a codec's audio function.
#[derive(Clone)]
pub struct Widget {
    /// `nid`.
    pub nid: NidT,
    /// `enable`.
    pub enable: bool,
    /// `widgetcap`.
    pub widgetcap: u32,
    /// `type`: bits 20-23 of `widgetcap` (`COP_AWTYPE_*`).
    pub type_: u32,
    /// `parent`.
    pub parent: NidT,
    /// `mixer_class`: `AZ_CLASS_*`, -1 for none.
    pub mixer_class: i32,
    /// `connections[nconnections]`.
    pub connections: Vec<NidT>,
    /// `selected`: index into `connections`, -1 for none.
    pub selected: i32,
    /// `inamp_cap`.
    pub inamp_cap: u32,
    /// `outamp_cap`.
    pub outamp_cap: u32,
    /// `name`.
    pub name: [u8; MAX_AUDIO_DEV_LEN],
    /// `d`.
    pub d: WidgetD,
}

impl Widget {
    /// A widget as `M_ZERO` memory holds it.
    pub const fn new() -> Self {
        Self {
            nid: 0,
            enable: false,
            widgetcap: 0,
            type_: 0,
            parent: 0,
            mixer_class: 0,
            connections: Vec::new(),
            selected: 0,
            inamp_cap: 0,
            outamp_cap: 0,
            name: [0; MAX_AUDIO_DEV_LEN],
            d: WidgetD::zeroed(),
        }
    }

    /// `nconnections`.
    pub fn nconnections(&self) -> i32 {
        self.connections.len() as i32
    }
}

impl Default for Widget {
    fn default() -> Self {
        Self::new()
    }
}

/// `mixer_item_t`: one mixer control of the codec.
#[derive(Clone, Copy)]
pub struct MixerItem {
    /// `devinfo`.
    pub devinfo: MixerDevinfo,
    /// `nid`: target NID; 0 is invalid.
    pub nid: NidT,
    /// `target`: 0-15: inamp index, 0x100: outamp, ... (`MI_TARGET_*`).
    pub target: i32,
}

impl MixerItem {
    /// A mixer item as `M_ZERO` memory holds it.
    pub const fn new() -> Self {
        Self {
            devinfo: MixerDevinfo::zeroed(),
            nid: 0,
            target: 0,
        }
    }
}

impl Default for MixerItem {
    fn default() -> Self {
        Self::new()
    }
}

/// `convgroup_t`: converters that play or record one stream together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Convgroup {
    /// `nconv`.
    pub nconv: i32,
    /// `conv`.
    pub conv: [NidT; HDA_MAX_CHANNELS],
}

/// `convgroupset_t`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Convgroupset {
    /// `cur`.
    pub cur: i32,
    /// `ngroups`.
    pub ngroups: i32,
    /// `groups`.
    pub groups: [Convgroup; 2],
}

impl Convgroupset {
    /// `&set->groups[set->cur]`.
    pub fn current(&self) -> &Convgroup {
        &self.groups[self.cur as usize]
    }
}

/// `volgroup_t`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Volgroup {
    /// `master`.
    pub master: i32,
    /// `vol_l`.
    pub vol_l: i32,
    /// `vol_r`.
    pub vol_r: i32,
    /// `mute`.
    pub mute: i32,
    /// `hw_step`.
    pub hw_step: i32,
    /// `hw_nsteps`.
    pub hw_nsteps: i32,
    /// `slaves`.
    pub slaves: [NidT; AZ_MAX_VOL_SLAVES],
    /// `nslaves`.
    pub nslaves: i32,
    /// `mask`.
    pub mask: i32,
    /// `cur`.
    pub cur: i32,
}

/// `struct io_pin`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoPin {
    /// `nid`: NID of pin.
    pub nid: NidT,
    /// `conv`: NID of default converter.
    pub conv: NidT,
    /// `prio`: assoc/seq/dir "priority".
    pub prio: i32,
}

/// `codec_t`: one HD Audio codec on the link.
pub struct Codec {
    /// `vid`: codec vendor/device ID.
    pub vid: u32,
    /// `subid`: PCI subvendor/device ID.
    pub subid: u32,
    /// `name`.
    pub name: Option<&'static str>,
    /// `address`.
    pub address: i32,
    /// `nfunctions`.
    pub nfunctions: i32,
    /// `audiofunc`: NID of an audio function node.
    pub audiofunc: NidT,
    /// `wstart`: start NID of audio widgets.
    pub wstart: NidT,
    /// `wend`: the last NID of audio widgets + 1.
    pub wend: NidT,
    /// `w`: widgets in the audio function. `w[0]` to `w[wstart-1]` are unused.
    pub w: Vec<Widget>,
    /// `codec_type`: `AZ_CODEC_TYPE_*`.
    pub codec_type: i32,
    /// `qrks`: `AZ_QRK_*`.
    pub qrks: i32,
    /// `dacs`.
    pub dacs: Convgroupset,
    /// `adcs`.
    pub adcs: Convgroupset,
    /// `running`.
    pub running: i32,
    /// `mixers[nmixers]`, room for `maxmixers` (the vector's capacity).
    pub mixers: Vec<MixerItem>,
    /// `formats[nformats]`.
    pub formats: Vec<AudioFormat>,
    /// `ipins[nipins]`.
    pub ipins: Vec<IoPin>,
    /// `ipins_d[nipins_d]`.
    pub ipins_d: Vec<IoPin>,
    /// `opins[nopins]`.
    pub opins: Vec<IoPin>,
    /// `opins_d[nopins_d]`.
    pub opins_d: Vec<IoPin>,
    /// `a_dacs`.
    pub a_dacs: [NidT; HDA_MAX_CHANNELS],
    /// `a_dacs_d`.
    pub a_dacs_d: [NidT; HDA_MAX_CHANNELS],
    /// `na_dacs`.
    pub na_dacs: i32,
    /// `na_dacs_d`.
    pub na_dacs_d: i32,
    /// `a_adcs`.
    pub a_adcs: [NidT; HDA_MAX_CHANNELS],
    /// `a_adcs_d`.
    pub a_adcs_d: [NidT; HDA_MAX_CHANNELS],
    /// `na_adcs`.
    pub na_adcs: i32,
    /// `na_adcs_d`.
    pub na_adcs_d: i32,
    /// `mic`: fixed (internal) mic.
    pub mic: NidT,
    /// `mic_adc`.
    pub mic_adc: NidT,
    /// `speaker`: fixed (internal) speaker.
    pub speaker: NidT,
    /// `speaker2`: 2nd fixed (internal) speaker.
    pub speaker2: NidT,
    /// `spkr_dac`: default DAC for speaker and speaker2.
    pub spkr_dac: NidT,
    /// `input_mixer`.
    pub input_mixer: NidT,
    /// `fhp`: front headphone jack.
    pub fhp: NidT,
    /// `fhp_dac`.
    pub fhp_dac: NidT,
    /// `nout_jacks`: number of default output jacks.
    pub nout_jacks: i32,
    /// `spkr_muted`.
    pub spkr_muted: i32,
    /// `spkr_muters`.
    pub spkr_muters: i32,
    /// `spkr_mute_method`: `AZ_SPKR_MUTE_*`.
    pub spkr_mute_method: i32,
    /// `playvols`.
    pub playvols: Volgroup,
    /// `recvols`.
    pub recvols: Volgroup,
    /// `sense_pins`.
    pub sense_pins: [NidT; HDA_MAX_SENSE_PINS],
    /// `nsense_pins`.
    pub nsense_pins: i32,
}

impl Codec {
    /// A codec as the C's `M_ZERO` allocation holds it.
    pub const fn new() -> Self {
        let vg = Volgroup {
            master: 0,
            vol_l: 0,
            vol_r: 0,
            mute: 0,
            hw_step: 0,
            hw_nsteps: 0,
            slaves: [0; AZ_MAX_VOL_SLAVES],
            nslaves: 0,
            mask: 0,
            cur: 0,
        };
        let cg = Convgroup {
            nconv: 0,
            conv: [0; HDA_MAX_CHANNELS],
        };
        let cgs = Convgroupset {
            cur: 0,
            ngroups: 0,
            groups: [cg; 2],
        };
        Self {
            vid: 0,
            subid: 0,
            name: None,
            address: 0,
            nfunctions: 0,
            audiofunc: 0,
            wstart: 0,
            wend: 0,
            w: Vec::new(),
            codec_type: 0,
            qrks: 0,
            dacs: cgs,
            adcs: cgs,
            running: 0,
            mixers: Vec::new(),
            formats: Vec::new(),
            ipins: Vec::new(),
            ipins_d: Vec::new(),
            opins: Vec::new(),
            opins_d: Vec::new(),
            a_dacs: [0; HDA_MAX_CHANNELS],
            a_dacs_d: [0; HDA_MAX_CHANNELS],
            na_dacs: 0,
            na_dacs_d: 0,
            a_adcs: [0; HDA_MAX_CHANNELS],
            a_adcs_d: [0; HDA_MAX_CHANNELS],
            na_adcs: 0,
            na_adcs_d: 0,
            mic: 0,
            mic_adc: 0,
            speaker: 0,
            speaker2: 0,
            spkr_dac: 0,
            input_mixer: 0,
            fhp: 0,
            fhp_dac: 0,
            nout_jacks: 0,
            spkr_muted: 0,
            spkr_muters: 0,
            spkr_mute_method: 0,
            playvols: vg,
            recvols: vg,
            sense_pins: [0; HDA_MAX_SENSE_PINS],
            nsense_pins: 0,
        }
    }

    /// `&this->w[nid]`. Total: a node ID that is not an index of `w` (a connection or a
    /// selection the codec reported, which the C uses unchecked) reads as an empty, disabled
    /// widget with no connection.
    pub fn wi(&self, nid: NidT) -> &Widget {
        usize::try_from(nid)
            .ok()
            .and_then(|i| self.w.get(i))
            .unwrap_or(&EMPTY_WIDGET)
    }

    /// `&this->w[nid]`, to write; `None` for a node ID that is not an index of `w`, whose
    /// write the C makes past the array and which is skipped here.
    pub fn wi_mut(&mut self, nid: NidT) -> Option<&mut Widget> {
        usize::try_from(nid).ok().and_then(|i| self.w.get_mut(i))
    }

    /// `FOR_EACH_WIDGET(this, i)`: `wstart..wend`.
    pub fn widgets(&self) -> core::ops::Range<NidT> {
        self.wstart..self.wend
    }

    /// `nmixers`.
    pub fn nmixers(&self) -> i32 {
        self.mixers.len() as i32
    }

    /// `nformats`.
    pub fn nformats(&self) -> i32 {
        self.formats.len() as i32
    }

    /// `nopins`.
    pub fn nopins(&self) -> i32 {
        self.opins.len() as i32
    }

    /// `nipins`.
    pub fn nipins(&self) -> i32 {
        self.ipins.len() as i32
    }
}

impl Default for Codec {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct audio_format`: one format the codec plays or records.
#[derive(Clone, Copy, Debug)]
pub struct AudioFormat {
    /// `mode`: `AUMODE_PLAY` or `AUMODE_RECORD`.
    pub mode: i32,
    /// `encoding`.
    pub encoding: u32,
    /// `precision`.
    pub precision: u32,
    /// `channels`.
    pub channels: u32,
    /// `frequency_type`: 0: `frequency[0]` is lower limit, and `frequency[1]` is higher
    /// limit; 1-16: `frequency[0]` to `frequency[frequency_type-1]` are valid.
    pub frequency_type: u32,
    /// `frequency`: sampling rates.
    pub frequency: [u32; AUFMT_MAX_FREQUENCIES],
}

impl AudioFormat {
    /// A format as `M_ZERO` memory holds it.
    pub const fn new() -> Self {
        Self {
            mode: 0,
            encoding: 0,
            precision: 0,
            channels: 0,
            frequency_type: 0,
            frequency: [0; AUFMT_MAX_FREQUENCIES],
        }
    }
}

impl Default for AudioFormat {
    fn default() -> Self {
        Self::new()
    }
}

/// What [`Codec::wi`] reads for a node ID that is not one of the codec's widgets.
static EMPTY_WIDGET: Widget = Widget::new();

/// What a codec needs of the controller it sits behind: the C's `codec->az`, of which the
/// codec code uses three things. The controller implements it over its command rings
/// (`azalia_comresp`'s other half, N7.12c part B); the host tests over a table.
pub trait HdaLink {
    /// `azalia_comresp`: send verb `control` with `param` to node `nid` of the codec at
    /// link address `caddr` and wait for its answer (`ETIMEDOUT` when none comes, `EIO`
    /// when the controller cannot send). May spin for up to 50 ms; never sleeps.
    fn comresp(&self, caddr: i32, nid: NidT, control: u32, param: u32) -> Result<u32, Errno>;

    /// The controller's device name (`XNAME(az)`), for the messages the C prints.
    fn xname(&self) -> &str;

    /// `az->subid`: the PCI subsystem ID, which selects a codec's quirks.
    fn subid(&self) -> u32;
}

// The header's function-like macros.

/// `HDA_GCAP_OSS(x)`: output streams supported.
pub const fn hda_gcap_oss(x: u16) -> u16 {
    (x & 0xf000) >> 12
}

/// `HDA_GCAP_ISS(x)`: input streams supported.
pub const fn hda_gcap_iss(x: u16) -> u16 {
    (x & 0x0f00) >> 8
}

/// `HDA_GCAP_BSS(x)`: bidirectional streams supported.
pub const fn hda_gcap_bss(x: u16) -> u16 {
    (x & 0x00f8) >> 3
}

/// `COP_VID_VENDOR(x)`.
pub const fn cop_vid_vendor(x: u32) -> u32 {
    x >> 16
}

/// `COP_VID_DEVICE(x)`.
pub const fn cop_vid_device(x: u32) -> u32 {
    x & 0xffff
}

/// `COP_RID_MAJ(x)`.
pub const fn cop_rid_maj(x: u32) -> u32 {
    (x >> 20) & 0x0f
}

/// `COP_RID_MIN(x)`.
pub const fn cop_rid_min(x: u32) -> u32 {
    (x >> 16) & 0x0f
}

/// `COP_RID_REVISION(x)`.
pub const fn cop_rid_revision(x: u32) -> u32 {
    (x >> 8) & 0xff
}

/// `COP_RID_STEPPING(x)`.
pub const fn cop_rid_stepping(x: u32) -> u32 {
    x & 0xff
}

/// `COP_START_NID(x)`.
pub const fn cop_start_nid(x: u32) -> u32 {
    (x & 0x00ff0000) >> 16
}

/// `COP_NSUBNODES(x)`.
pub const fn cop_nsubnodes(x: u32) -> u32 {
    x & 0x000000ff
}

/// `COP_FTYPE(x)`.
pub const fn cop_ftype(x: u32) -> u32 {
    x & 0x000000ff
}

/// `COP_AWCAP_TYPE(x)`: the widget type, `COP_AWTYPE_*`.
pub const fn cop_awcap_type(x: u32) -> u32 {
    (x >> 20) & 0xf
}

/// `COP_AWCAP_DELAY(x)`.
pub const fn cop_awcap_delay(x: u32) -> u32 {
    (x >> 16) & 0xf
}

/// `COP_PINCAP_VREF(x)`.
pub const fn cop_pincap_vref(x: u32) -> u32 {
    (x >> 8) & 0xff
}

/// `COP_AMPCAP_OFFSET(x)`.
pub const fn cop_ampcap_offset(x: u32) -> u32 {
    x & 0x0000007f
}

/// `COP_AMPCAP_NUMSTEPS(x)`.
pub const fn cop_ampcap_numsteps(x: u32) -> u32 {
    (x >> 8) & 0x7f
}

/// `COP_AMPCAP_STEPSIZE(x)`.
pub const fn cop_ampcap_stepsize(x: u32) -> u32 {
    (x >> 16) & 0x7f
}

/// `COP_AMPCAP_CTLOFF(x)`.
pub const fn cop_ampcap_ctloff(x: u32) -> u32 {
    (x >> 24) & 0x7f
}

/// `COP_CLL_LENGTH(x)`.
pub const fn cop_cll_length(x: u32) -> u32 {
    x & 0x0000007f
}

/// `COP_GPIO_GPIOS(x)`.
pub const fn cop_gpio_gpios(x: u32) -> u32 {
    x & 0xff
}

/// `COP_GPIO_GPOS(x)`.
pub const fn cop_gpio_gpos(x: u32) -> u32 {
    (x >> 8) & 0xff
}

/// `COP_GPIO_GPIS(x)`.
pub const fn cop_gpio_gpis(x: u32) -> u32 {
    (x >> 16) & 0xff
}

/// `COP_VKCAP_NUMSTEPS(x)`.
pub const fn cop_vkcap_numsteps(x: u32) -> u32 {
    x & 0x7f
}

/// `CORB_CSC_INDEX(x)`.
pub const fn corb_csc_index(x: u32) -> u32 {
    x & 0xff
}

/// `CORB_GAGM_GAIN(x)`.
pub const fn corb_gagm_gain(x: u32) -> u32 {
    x & 0x0000007f
}

/// `CORB_DCC_CC(x)`.
pub const fn corb_dcc_cc(x: u32) -> u32 {
    (x >> 8) & 0x7f
}

/// `CORB_UNSOL_TAG(x)`.
pub const fn corb_unsol_tag(x: u32) -> u32 {
    x & 0x3f
}

/// `CORB_PS_IMPEDANCE(x)`.
pub const fn corb_ps_impedance(x: u32) -> u32 {
    x & 0x7fffffff
}

/// `CORB_VKNOB_VOLUME(x)`.
pub const fn corb_vknob_volume(x: u32) -> u32 {
    x & 0x7f
}

/// `CORB_CD_SEQUENCE(x)`.
pub const fn corb_cd_sequence(x: u32) -> u32 {
    x & 0x0000000f
}

/// `CORB_CD_ASSOCIATION(x)`.
pub const fn corb_cd_association(x: u32) -> u32 {
    (x >> 4) & 0xf
}

/// `CORB_CD_MISC(x)`.
pub const fn corb_cd_misc(x: u32) -> u32 {
    (x >> 8) & 0xf
}

/// `CORB_CD_COLOR(x)`.
pub const fn corb_cd_color(x: u32) -> u32 {
    (x >> 12) & 0xf
}

/// `CORB_CD_CONNECTION(x)`.
pub const fn corb_cd_connection(x: u32) -> u32 {
    (x >> CORB_CD_CONNECTION_OFFSET) & CORB_CD_CONNECTION_BITS
}

/// `CORB_CD_DEVICE(x)`.
pub const fn corb_cd_device(x: u32) -> u32 {
    (x >> CORB_CD_DEVICE_OFFSET) & CORB_CD_DEVICE_BITS
}

/// `CORB_CD_LOC_GEO(x)`.
pub const fn corb_cd_loc_geo(x: u32) -> u32 {
    (x >> 24) & 0xf
}

/// `CORB_CD_LOC_CHASS(x)`.
pub const fn corb_cd_loc_chass(x: u32) -> u32 {
    (x >> 28) & 0x3
}

/// `CORB_CD_PORT(x)`.
pub const fn corb_cd_port(x: u32) -> u32 {
    (x >> CORB_CD_PORT_OFFSET) & CORB_CD_PORT_BITS
}

/// `RIRB_UNSOL_TAG(resp)`.
pub const fn rirb_unsol_tag(resp: u32) -> u32 {
    resp >> 26
}

/// `RIRB_RESP_CODEC(ex)`.
pub const fn rirb_resp_codec(ex: u32) -> u32 {
    ex & 0xf
}

/// `PTR_UPPER32(x)`: the upper 32 bits of a 64-bit DMA address.
pub const fn ptr_upper32(x: u64) -> u32 {
    (x >> 32) as u32
}

/// `WIDGET_CHANNELS(w)`.
pub const fn widget_channels(w: &Widget) -> i32 {
    if w.widgetcap & COP_AWCAP_STEREO != 0 {
        2
    } else {
        1
    }
}

/// `IS_MI_TARGET_INAMP(x)`.
pub const fn is_mi_target_inamp(x: i32) -> bool {
    x <= 15
}

/// `MI_TARGET_INAMP(x)`.
pub const fn mi_target_inamp(x: i32) -> i32 {
    x
}

/// `VALID_WIDGET_NID(nid, codec)`.
pub fn valid_widget_nid(nid: NidT, codec: &Codec) -> bool {
    nid == codec.audiofunc || (nid >= codec.wstart && nid < codec.wend)
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::reftest::{assert_complete, assert_defines};

    // --- reference-backed ---------------------------------------------------------------------

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn header_defines_match_the_c() {
        let defs = crate::reftest::defines("sys/dev/pci/azalia.h");
        let names = assert_defines!(defs;
            HDA_GCAP, HDA_GCAP_NSDO_MASK, HDA_GCAP_NSDO_1, HDA_GCAP_NSDO_2, HDA_GCAP_NSDO_4,
            HDA_GCAP_NSDO_RESERVED, HDA_GCAP_64OK, HDA_VMIN, HDA_VMAJ, HDA_OUTPAY, HDA_INPAY, HDA_GCTL,
            HDA_GCTL_UNSOL, HDA_GCTL_FCNTRL, HDA_GCTL_CRST, HDA_WAKEEN, HDA_WAKEEN_SDIWEN,
            HDA_STATESTS, HDA_STATESTS_SDIWAKE, HDA_GSTS, HDA_GSTS_FSTS, HDA_OUTSTRMPAY, HDA_INSTRMPAY,
            HDA_INTCTL, HDA_INTCTL_GIE, HDA_INTCTL_CIE, HDA_INTCTL_SIE, HDA_INTSTS, HDA_INTSTS_GIS,
            HDA_INTSTS_CIS, HDA_INTSTS_SIS, HDA_WALCLK, HDA_SSYNC, HDA_SSYNC_SSYNC, HDA_CORBLBASE,
            HDA_CORBUBASE, HDA_CORBWP, HDA_CORBWP_CORBWP, HDA_CORBRP, HDA_CORBRP_CORBRPRST,
            HDA_CORBRP_CORBRP, HDA_CORBCTL, HDA_CORBCTL_CORBRUN, HDA_CORBCTL_CMEIE, HDA_CORBSTS,
            HDA_CORBSTS_CMEI, HDA_CORBSIZE, HDA_CORBSIZE_CORBSZCAP_MASK, HDA_CORBSIZE_CORBSZCAP_2,
            HDA_CORBSIZE_CORBSZCAP_16, HDA_CORBSIZE_CORBSZCAP_256, HDA_CORBSIZE_CORBSIZE_MASK,
            HDA_CORBSIZE_CORBSIZE_2, HDA_CORBSIZE_CORBSIZE_16, HDA_CORBSIZE_CORBSIZE_256,
            HDA_RIRBLBASE, HDA_RIRBUBASE, HDA_RIRBWP, HDA_RIRBWP_RIRBWPRST, HDA_RIRBWP_RIRBWP,
            HDA_RINTCNT, HDA_RINTCNT_RINTCNT, HDA_RIRBCTL, HDA_RIRBCTL_RIRBOIC, HDA_RIRBCTL_RIRBDMAEN,
            HDA_RIRBCTL_RINTCTL, HDA_RIRBSTS, HDA_RIRBSTS_RIRBOIS, HDA_RIRBSTS_RINTFL, HDA_RIRBSIZE,
            HDA_RIRBSIZE_RIRBSZCAP_MASK, HDA_RIRBSIZE_RIRBSZCAP_2, HDA_RIRBSIZE_RIRBSZCAP_16,
            HDA_RIRBSIZE_RIRBSZCAP_256, HDA_RIRBSIZE_RIRBSIZE_MASK, HDA_RIRBSIZE_RIRBSIZE_2,
            HDA_RIRBSIZE_RIRBSIZE_16, HDA_RIRBSIZE_RIRBSIZE_256, HDA_IC, HDA_IR, HDA_IRS,
            HDA_IRS_IRRADD, HDA_IRS_IRRUNSOL, HDA_IRS_IRV, HDA_IRS_ICB, HDA_DPLBASE,
            HDA_DPLBASE_DPLBASE, HDA_DPLBASE_ENABLE, HDA_DPUBASE, HDA_SD_BASE, HDA_SD_CTL,
            HDA_SD_CTL_DEIE, HDA_SD_CTL_FEIE, HDA_SD_CTL_IOCE, HDA_SD_CTL_RUN, HDA_SD_CTL_SRST,
            HDA_SD_CTL2, HDA_SD_CTL2_STRM, HDA_SD_CTL2_STRM_SHIFT, HDA_SD_CTL2_DIR, HDA_SD_CTL2_TP,
            HDA_SD_CTL2_STRIPE, HDA_SD_STS, HDA_SD_STS_FIFORDY, HDA_SD_STS_DESE, HDA_SD_STS_FIFOE,
            HDA_SD_STS_BCIS, HDA_SD_LPIB, HDA_SD_CBL, HDA_SD_LVI, HDA_SD_LVI_LVI, HDA_SD_FIFOW,
            HDA_SD_FIFOS, HDA_SD_FMT, HDA_SD_FMT_BASE, HDA_SD_FMT_BASE_48, HDA_SD_FMT_BASE_44,
            HDA_SD_FMT_MULT, HDA_SD_FMT_MULT_X1, HDA_SD_FMT_MULT_X2, HDA_SD_FMT_MULT_X3,
            HDA_SD_FMT_MULT_X4, HDA_SD_FMT_DIV, HDA_SD_FMT_DIV_BY1, HDA_SD_FMT_DIV_BY2,
            HDA_SD_FMT_DIV_BY3, HDA_SD_FMT_DIV_BY4, HDA_SD_FMT_DIV_BY5, HDA_SD_FMT_DIV_BY6,
            HDA_SD_FMT_DIV_BY7, HDA_SD_FMT_DIV_BY8, HDA_SD_FMT_BITS, HDA_SD_FMT_BITS_8_16,
            HDA_SD_FMT_BITS_16_16, HDA_SD_FMT_BITS_20_32, HDA_SD_FMT_BITS_24_32, HDA_SD_FMT_BITS_32_32,
            HDA_SD_FMT_CHAN, HDA_SD_BDPL, HDA_SD_BDPU, HDA_SD_SIZE, CORB_GET_PARAMETER, COP_VENDOR_ID,
            COP_REVISION_ID, COP_SUBORDINATE_NODE_COUNT, COP_FUNCTION_GROUP_TYPE, COP_FTYPE_RESERVED,
            COP_FTYPE_AUDIO, COP_FTYPE_MODEM, COP_AUDIO_FUNCTION_GROUP_CAPABILITY,
            COP_AUDIO_WIDGET_CAP, COP_AWTYPE_AUDIO_OUTPUT, COP_AWTYPE_AUDIO_INPUT,
            COP_AWTYPE_AUDIO_MIXER, COP_AWTYPE_AUDIO_SELECTOR, COP_AWTYPE_PIN_COMPLEX,
            COP_AWTYPE_POWER, COP_AWTYPE_VOLUME_KNOB, COP_AWTYPE_BEEP_GENERATOR,
            COP_AWTYPE_VENDOR_DEFINED, COP_AWCAP_STEREO, COP_AWCAP_INAMP, COP_AWCAP_OUTAMP,
            COP_AWCAP_AMPOV, COP_AWCAP_FORMATOV, COP_AWCAP_STRIPE, COP_AWCAP_PROC, COP_AWCAP_UNSOL,
            COP_AWCAP_CONNLIST, COP_AWCAP_DIGITAL, COP_AWCAP_POWER, COP_AWCAP_LRSWAP, COP_PCM,
            COP_PCM_B32, COP_PCM_B24, COP_PCM_B20, COP_PCM_B16, COP_PCM_B8, COP_PCM_R3840,
            COP_PCM_R1920, COP_PCM_R1764, COP_PCM_R960, COP_PCM_R882, COP_PCM_R480, COP_PCM_R441,
            COP_PCM_R320, COP_PCM_R220, COP_PCM_R160, COP_PCM_R110, COP_PCM_R80, COP_STREAM_FORMATS,
            COP_STREAM_FORMAT_PCM, COP_STREAM_FORMAT_FLOAT32, COP_STREAM_FORMAT_AC3, COP_PINCAP,
            COP_PINCAP_IMPEDANCE, COP_PINCAP_TRIGGER, COP_PINCAP_PRESENCE, COP_PINCAP_HEADPHONE,
            COP_PINCAP_OUTPUT, COP_PINCAP_INPUT, COP_PINCAP_BALANCE, COP_PINCAP_HDMI, COP_PINCAP_EAPD,
            COP_INPUT_AMPCAP, COP_AMPCAP_MUTE, COP_CONNECTION_LIST_LENGTH, COP_CLL_LONG,
            COP_SUPPORTED_POWER_STATES, COP_PROCESSING_CAPABILITIES, COP_GPIO_COUNT, COP_GPIO_UNSOL,
            COP_GPIO_WAKE, COP_OUTPUT_AMPCAP, COP_VOLUME_KNOB_CAPABILITIES, COP_VKCAP_DELTA,
            CORB_GET_CONNECTION_SELECT_CONTROL, CORB_SET_CONNECTION_SELECT_CONTROL,
            CORB_GET_CONNECTION_LIST_ENTRY, CORB_GET_PROCESSING_STATE, CORB_SET_PROCESSING_STATE,
            CORB_GET_COEFFICIENT_INDEX, CORB_SET_COEFFICIENT_INDEX, CORB_GET_PROCESSING_COEFFICIENT,
            CORB_SET_PROCESSING_COEFFICIENT, CORB_GET_AMPLIFIER_GAIN_MUTE, CORB_GAGM_INPUT,
            CORB_GAGM_OUTPUT, CORB_GAGM_RIGHT, CORB_GAGM_LEFT, CORB_GAGM_MUTE,
            CORB_SET_AMPLIFIER_GAIN_MUTE, CORB_AGM_GAIN_MASK, CORB_AGM_MUTE, CORB_AGM_INDEX_SHIFT,
            CORB_AGM_RIGHT, CORB_AGM_LEFT, CORB_AGM_INPUT, CORB_AGM_OUTPUT, CORB_GET_CONVERTER_FORMAT,
            CORB_SET_CONVERTER_FORMAT, CORB_GET_DIGITAL_CONTROL, CORB_SET_DIGITAL_CONTROL_L,
            CORB_SET_DIGITAL_CONTROL_H, CORB_DCC_DIGEN, CORB_DCC_V, CORB_DCC_VCFG, CORB_DCC_PRE,
            CORB_DCC_COPY, CORB_DCC_NAUDIO, CORB_DCC_PRO, CORB_DCC_L, CORB_GET_POWER_STATE,
            CORB_SET_POWER_STATE, CORB_PS_D0, CORB_PS_D1, CORB_PS_D2, CORB_PS_D3,
            CORB_GET_CONVERTER_STREAM_CHANNEL, CORB_SET_CONVERTER_STREAM_CHANNEL,
            CORB_GET_INPUT_CONVERTER_SDI_SELECT, CORB_SET_INPUT_CONVERTER_SDI_SELECT,
            CORB_GET_PIN_WIDGET_CONTROL, CORB_SET_PIN_WIDGET_CONTROL, CORB_PWC_HEADPHONE,
            CORB_PWC_OUTPUT, CORB_PWC_INPUT, CORB_PWC_VREF_MASK, CORB_PWC_VREF_HIZ, CORB_PWC_VREF_50,
            CORB_PWC_VREF_GND, CORB_PWC_VREF_80, CORB_PWC_VREF_100, CORB_GET_UNSOLICITED_RESPONSE,
            CORB_SET_UNSOLICITED_RESPONSE, CORB_UNSOL_ENABLE, CORB_GET_PIN_SENSE, CORB_PS_PRESENCE,
            CORB_EXECUTE_PIN_SENSE, CORB_PS_RIGHT, CORB_GET_EAPD_BTL_ENABLE, CORB_SET_EAPD_BTL_ENABLE,
            CORB_EAPD_BTL, CORB_EAPD_EAPD, CORB_EAPD_LRSWAP, CORB_GET_GPI_DATA, CORB_SET_GPI_DATA,
            CORB_GET_GPI_WAKE_ENABLE_MASK, CORB_SET_GPI_WAKE_ENABLE_MASK,
            CORB_GET_GPI_UNSOLICITED_ENABLE_MASK, CORB_SET_GPI_UNSOLICITED_ENABLE_MASK,
            CORB_GET_GPI_STICKY_MASK, CORB_SET_GPI_STICKY_MASK, CORB_GET_GPO_DATA, CORB_SET_GPO_DATA,
            CORB_GET_GPIO_DATA, CORB_SET_GPIO_DATA, CORB_GET_GPIO_ENABLE_MASK,
            CORB_SET_GPIO_ENABLE_MASK, CORB_GET_GPIO_DIRECTION, CORB_SET_GPIO_DIRECTION,
            CORB_GET_GPIO_WAKE_ENABLE_MASK, CORB_SET_GPIO_WAKE_ENABLE_MASK,
            CORB_GET_GPIO_UNSOLICITED_ENABLE_MASK, CORB_SET_GPIO_UNSOLICITED_ENABLE_MASK,
            CORB_GET_GPIO_STICKY_MASK, CORB_SET_GPIO_STICKY_MASK, CORB_GET_GPIO_POLARITY,
            CORB_SET_GPIO_POLARITY, CORB_GET_BEEP_GENERATION, CORB_SET_BEEP_GENERATION,
            CORB_GET_VOLUME_KNOB, CORB_SET_VOLUME_KNOB, CORB_VKNOB_DIRECT, CORB_GET_SUBSYSTEM_ID,
            CORB_SET_SUBSYSTEM_ID_1, CORB_SET_SUBSYSTEM_ID_2, CORB_SET_SUBSYSTEM_ID_3,
            CORB_SET_SUBSYSTEM_ID_4, CORB_GET_CONFIGURATION_DEFAULT, CORB_SET_CONFIGURATION_DEFAULT_1,
            CORB_SET_CONFIGURATION_DEFAULT_2, CORB_SET_CONFIGURATION_DEFAULT_3,
            CORB_SET_CONFIGURATION_DEFAULT_4, CORB_CD_SEQUENCE_MAX, CORB_CD_ASSOCIATION_MAX,
            CORB_CD_MISC_MASK, CORB_CD_PRESENCEOV, CORB_CD_COLOR_UNKNOWN, CORB_CD_BLACK, CORB_CD_GRAY,
            CORB_CD_BLUE, CORB_CD_GREEN, CORB_CD_RED, CORB_CD_ORANGE, CORB_CD_YELLOW, CORB_CD_PURPLE,
            CORB_CD_PINK, CORB_CD_WHITE, CORB_CD_COLOR_OTHER, CORB_CD_CONNECTION_OFFSET,
            CORB_CD_CONNECTION_BITS, CORB_CD_CONNECTION_MASK, CORB_CD_CONN_UNKNOWN, CORB_CD_18,
            CORB_CD_14, CORB_CD_ATAPI, CORB_CD_RCA, CORB_CD_OPTICAL, CORB_CD_OTHER_DIG,
            CORB_CD_OTHER_ANALOG, CORB_CD_DIN, CORB_CD_XLF, CORB_CD_RJ11, CORB_CD_CONN_COMB,
            CORB_CD_CONN_OTHER, CORB_CD_DEVICE_OFFSET, CORB_CD_DEVICE_BITS, CORB_CD_DEVICE_MASK,
            CORB_CD_LINEOUT, CORB_CD_SPEAKER, CORB_CD_HEADPHONE, CORB_CD_CD, CORB_CD_SPDIFOUT,
            CORB_CD_DIGITALOUT, CORB_CD_MODEMLINE, CORB_CD_MODEMHANDSET, CORB_CD_LINEIN, CORB_CD_AUX,
            CORB_CD_MICIN, CORB_CD_TELEPHONY, CORB_CD_SPDIFIN, CORB_CD_DIGITALIN, CORB_CD_BEEP,
            CORB_CD_DEVICE_OTHER, CORB_CD_LOCATION_MASK, CORB_CD_LOC_GEO_NA, CORB_CD_REAR,
            CORB_CD_FRONT, CORB_CD_LEFT, CORB_CD_RIGHT, CORB_CD_TOP, CORB_CD_BOTTOM, CORB_CD_LOC_SPEC0,
            CORB_CD_LOC_SPEC1, CORB_CD_LOC_SPEC2, CORB_CD_EXTERNAL, CORB_CD_INTERNAL, CORB_CD_SEPARATE,
            CORB_CD_LOC_OTHER, CORB_CD_PORT_OFFSET, CORB_CD_PORT_BITS, CORB_CD_PORT_MASK, CORB_CD_JACK,
            CORB_CD_NONE, CORB_CD_FIXED, CORB_CD_BOTH, CORB_GET_STRIPE_CONTROL,
            CORB_SET_STRIPE_CONTROL, CORB_EXECUTE_FUNCTION_RESET, CORB_NID_ROOT, HDA_MAX_CHANNELS,
            HDA_MAX_SENSE_PINS, HDA_MAX_CODECS, AZ_MAX_VOL_SLAVES, AZ_TAG_SPKR, AZ_TAG_PLAYVOL,
            AZ_CLASS_INPUT, AZ_CLASS_OUTPUT, AZ_CLASS_RECORD, AZ_QRK_NONE, AZ_QRK_GPIO_MASK,
            AZ_QRK_GPIO_UNMUTE_0, AZ_QRK_GPIO_UNMUTE_1, AZ_QRK_GPIO_UNMUTE_2, AZ_QRK_GPIO_UNMUTE_3,
            AZ_QRK_GPIO_UNMUTE_4, AZ_QRK_GPIO_UNMUTE_5, AZ_QRK_GPIO_UNMUTE_6, AZ_QRK_GPIO_UNMUTE_7,
            AZ_QRK_GPIO_POL_0, AZ_QRK_WID_MASK, AZ_QRK_WID_CDIN_1C, AZ_QRK_WID_BEEP_1D,
            AZ_QRK_WID_OVREF50, AZ_QRK_WID_AD1981_OAMP, AZ_QRK_WID_TPDOCK1, AZ_QRK_WID_TPDOCK2,
            AZ_QRK_WID_TPDOCK3, AZ_QRK_WID_CLOSE_PCBEEP, AZ_QRK_ROUTE_SPKR2_DAC, AZ_QRK_DOLBY_ATMOS,
            BDLIST_ENTRY_IOC, HDA_BDL_MAX, RIRB_RESP_UNSOL, MI_TARGET_OUTAMP, MI_TARGET_CONNLIST,
            MI_TARGET_PINDIR, MI_TARGET_PINBOOST, MI_TARGET_DAC, MI_TARGET_ADC, MI_TARGET_VOLUME,
            MI_TARGET_SPDIF, MI_TARGET_SPDIF_CC, MI_TARGET_EAPD, MI_TARGET_MUTESET, MI_TARGET_PINSENSE,
            MI_TARGET_SENSESET, MI_TARGET_PLAYVOL, MI_TARGET_RECVOL, MI_TARGET_MIXERSET,
            AZ_CODEC_TYPE_ANALOG, AZ_CODEC_TYPE_DIGITAL, AZ_CODEC_TYPE_HDMI, AZ_SPKR_MUTE_NONE,
            AZ_SPKR_MUTE_SPKR_MUTE, AZ_SPKR_MUTE_SPKR_DIR, AZ_SPKR_MUTE_DAC_MUTE,
        );
        for prefix in [
            "HDA_",
            "COP_",
            "CORB_",
            "AZ_",
            "MI_TARGET_",
            "RIRB_",
            "BDLIST_",
        ] {
            assert_complete(&defs, prefix, &names);
        }
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn driver_defines_match_the_c() {
        let defs = crate::reftest::defines("sys/dev/pci/azalia.c");
        // The rest of the driver's defines (ICH_PCI_*, ATI_*, NVIDIA_*, INTEL_*, UNSOLQ_*)
        // are the controller's, which part B writes.
        let names = assert_defines!(defs; AUFMT_MAX_FREQUENCIES);
        assert_complete(&defs, "AUFMT_", &names);
    }

    // --- host ---------------------------------------------------------------------------------

    #[test]
    fn layouts_are_the_hardwares() {
        assert_eq!(size_of::<BdlistEntry>(), 16);
        assert_eq!(size_of::<RirbEntry>(), 8);
        assert_eq!(size_of::<CorbEntry>(), 4);
        assert_eq!(size_of::<Dmaposition>(), 8);
    }

    #[test]
    fn header_macros() {
        // QEMU's GCAP: 4 output, 4 input streams, 64-bit.
        assert_eq!(hda_gcap_oss(0x4401), 4);
        assert_eq!(hda_gcap_iss(0x4401), 4);
        assert_eq!(hda_gcap_bss(0x4401), 0);
        assert_eq!(cop_start_nid(0x0002_0004), 2);
        assert_eq!(cop_nsubnodes(0x0002_0004), 4);
        assert_eq!(cop_awcap_type(0x0040_0000), COP_AWTYPE_PIN_COMPLEX);
        let config = 0x0101_0010; // jack, line-out, association 1
        assert_eq!(corb_cd_port(config), CORB_CD_JACK);
        assert_eq!(corb_cd_device(config), CORB_CD_LINEOUT);
        assert_eq!(corb_cd_association(config), 1);
        assert_eq!(corb_cd_loc_geo(config), CORB_CD_REAR);
        assert_eq!(rirb_unsol_tag(0x0400_0000), 1);
        assert_eq!(rirb_resp_codec(0x13), 3);
        assert_eq!(ptr_upper32(0x1_2345_6789), 1);
        assert!(is_mi_target_inamp(mi_target_inamp(15)));
        assert!(!is_mi_target_inamp(MI_TARGET_OUTAMP));
    }

    #[test]
    fn a_node_outside_the_widgets_reads_empty() {
        // provisional row 1002: `wi` is total, `wi_mut` refuses a node the codec lacks
        let mut codec = Codec::new();
        codec.w.resize_with(4, Widget::new);
        if let Some(w) = codec.wi_mut(3) {
            w.enable = true;
            w.nid = 3;
        }
        assert!(codec.wi(3).enable);
        for nid in [4, 0x7f, -1] {
            assert!(!codec.wi(nid).enable);
            assert_eq!(codec.wi(nid).nid, 0);
            assert!(codec.wi_mut(nid).is_none());
        }
    }
}
/* </TESTS> */
