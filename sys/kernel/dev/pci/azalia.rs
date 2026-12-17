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
//! The controller ([`AzaliaCore`]) sends the verbs through its command rings: each verb is
//! written into the CORB, and the codec's answer is read from the RIRB under `AUDIO_LOCK`
//! ([`LockedLink`]). Unsolicited responses (a jack plugged in) are queued for a timeout,
//! which hands them to the codec in use under the codec lock ([`Soft`]).
//!
//! The driver ([`AZALIA`], `azalia* at pci?`) maps the controller's registers, makes the
//! core, establishes the interrupt ([`azalia_intr`], `IPL_AUDIO | IPL_MPSAFE`), initialises
//! the controller, its codecs and its two streams, and attaches audio(4) over [`AzaliaHw`];
//! audio(4)'s rings are [`AzaliaRing`]s.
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
//! - `azalia_widget_init_connection` reads a connection list as the HDA specification lays
//!   it out (7.3.3.3): the second pass asks for each entry by its index and expands a range
//!   entry from the last connection to its end with the range bit masked, and both passes
//!   continue a list after a range from that end, a range that ends before it starts
//!   holding nothing. The C's second pass asks for entry `i`, the count of connections so
//!   far, and compares the range bit unmasked, so a codec whose list has a range entry
//!   followed by more entries got a wrong list, and a different mixer (provisional row 1001,
//!   fixed on the user's answer of 2026-12-17; QEMU's codecs have no range entry).
//! - `azalia_codec_init_volgroups` judges a record slave by the amplifier it was chosen for:
//!   an input or a pin by its input amplifier, a record-class mixer or selector by its
//!   output amplifier. The C tests `type == AUDIO_INPUT || type != PIN_COMPLEX` in both
//!   passes over `recvols`, so a mixer or selector was judged by its input amplifier and a
//!   pin by its output amplifier, or skipped unless it was of the record class, and the
//!   slaves `record.slaves` selects by default (`recvols.cur`) were not the ones meant
//!   (provisional row 1011, fixed on the user's answer of 2026-12-17; what mixerctl shows
//!   changes on such a codec).
//! - `azalia_params2fmt` refuses a parameter set with no channel or with a precision the
//!   format register has no code for (`EINVAL`), which the C writes as `0xffff` channels
//!   and as 8 bits (provisional row 1004).
//! - `trigger_*` refuse (`EINVAL`) a block of 0 bytes and a ring that is not a whole number
//!   of blocks, with which `azalia_stream_intr`'s loop never ends (provisional row 1009),
//!   and a ring longer than the one `allocm` made or no ring at all, which the C takes on
//!   trust; audio(4) always asks within them, so nothing it does changes.
//! - A second `allocm` of a direction no longer leaks the first ring, and freeing a ring
//!   that is not the stream's frees it all the same (provisional row 1003): each ring owns
//!   its memory ([`AzaliaRing`]).
//! - The unsolicited queue's indexes and `intctl`, which the C writes from the interrupt
//!   and from the command and member paths with no common lock, are under `AUDIO_LOCK` and
//!   an atomic (provisional row 1005); the unsolicited timeout and audio(4)'s members, which
//!   the C lets run codec code at once on one CPU, take the codec lock (row 1007).
//! - The detach stops the unsolicited timeout after the interrupt is disestablished, and
//!   waits for it (`del_barrier`); the C stops it first, so a RIRB interrupt in between
//!   armed it again on the softc being freed (provisional row 1008). The core is a counted
//!   handle the timeout and the interrupt hold, so neither ever reaches freed memory.
//! - The detach turns the controller's interrupts off and halts the CORB and RIRB engines
//!   (waiting for each, as their halts do) before it frees the rings, on every detach; the
//!   C frees them with both engines running and writes `INTCTL` 0 only on a soft detach,
//!   after the frees, so the controller could write a response into freed memory and a
//!   level interrupt, which the handler no longer acknowledges, fire until the
//!   disestablish (provisional row 1013).
//! - A controller whose `GCAP` counts streams past its mapped registers fails the attach
//!   ("invalid GCAP", `EIO`), where the C reads and writes past the mapping (provisional row
//!   1010).
//! - A `RIRBWP` at or past the ring's entries is no pointer: `azalia_rirb_intr`
//!   acknowledges the status and reads nothing, `azalia_get_response` polls on to
//!   `ETIMEDOUT`; `azalia_stream_intr` folds the stream position into the ring
//!   (`hwpos % bufsize`). The C walks `rirb_rp`, which wraps below the entries, until it
//!   equals the pointer, and subtracts the ring's size from the position once, so a
//!   controller that reports either (`LPIB` 0xffffffff from a device gone) kept the CPU
//!   in the interrupt at `IPL_AUDIO` with `audio_lock` held (provisional row 1012, fixed:
//!   userland sees nothing of it).
//! - Out of memory only: the attach reserves the format list for every converter group of
//!   the codec in use, and a refused reservation fails the whole attach (`ENOMEM`, with
//!   the C's "out of memory in azalia_codec_construct_format"), where the C's allocation
//!   fails one codec at its init (then skipped) or a later mixer write (`ENOMEM`).
//! - The attach refuses a function with no DMA tag (": no DMA tag"), which pci(4) never
//!   passes; the registers stay mapped with the core after a detach (the C unmaps them);
//!   the node's name is copied once into a record the interrupt's name keeps (16 bytes per
//!   attach, never freed).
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
//!   stream belongs to the controller ([`StreamId`], [`StreamCfg`]).
//! - `AudioFormat` loses `driver_data`, a pointer the C never sets for azalia.
//! - A node's name is written with [`snprintf_name`], which terminates after what fit as
//!   `snprintf(9)` does (the kernel's `snprintf` leaves the terminator to its caller).
//! - Cost against the C: every walk is an index loop over a `Vec` (widgets, connections,
//!   pins, formats), O(1) a step as the C's array walk; the path finders recurse as the C,
//!   under its depth bound of ten.
//! - LZ's `AzaliaSoftc` (`azalia_t`, `Cell`s and raw DMA pointers) is split by who touches
//!   what. [`AzaliaCore`], shared by the node, the interrupt handler, the timeout and
//!   audio(4)'s methods as a counted handle (`MArc`), holds what never changes after the
//!   attach (the registers as `Mmio<Hda>`, typed in [`reg`] for the global block and at
//!   checked offsets for the streams; the DMA tag, the PCI chipset and tag, the IDs) and
//!   [`Caps`], set once by `azalia_get_ctrlr_caps`; `intctl` and `detached` are atomics.
//!   [`Soft`] holds the codecs and the streams' members' half under the codec lock (a
//!   `Mutexed` at `IPL_SOFTCLOCK`, raised to `IPL_MPFLOOR`, provisional row 1007); `Rings`
//!   holds the CORB, the RIRB, the unsolicited queue and the streams' positions under
//!   `AUDIO_LOCK` (a `Guarded` keyed to it: the C's `audio_lock` of `azalia_comresp` and
//!   `azalia_intr`, now also over the queue's indexes, row 1005). Lock order: the codec
//!   lock, `AUDIO_LOCK`, the timeout wheel; nothing is allocated, slept on or freed under
//!   either (memory is made with no lock held, given in, and taken out to be freed).
//! - LZ's `AzaliaDma` (a `bus_dmamem` segment, its mapping and map) is `hal`'s `DmaBuf`;
//!   CORB and RIRB entries are read and written as little-endian words (`htole32`), so the
//!   memory-mapped types stay plain `#[repr(C)]` and need no `AbiPod`.
//! - `azalia_comresp`'s controller half is [`LockedLink`], the [`HdaLink`] the codecs get:
//!   `AUDIO_LOCK` per verb, as the C. `azalia_init`, `azalia_init_corb` and
//!   `azalia_init_rirb` take the codec state (`&mut Soft`): the attach's own before it is
//!   the core's, the locked one on resume; the rings' bus addresses are kept there.
//! - The `unsol_to` timeout is set once, with a counted handle to the core, when the core is
//!   made (`AzaliaCore::new`), where the C sets it again at each `azalia_init_corb`; the
//!   handle goes at detach (`del_barrier`, `clear`). The timeout pops one queued response
//!   per hold of `AUDIO_LOCK` and handles it under the codec lock, which replaces the C's
//!   `unsolq_kick` flag. It is armed only while the queue holds a response, and looks at
//!   the queue under `AUDIO_LOCK` before it takes the codec lock: the C arms it on every
//!   RIRB interrupt, and with QEMU's workaround every verb's answer would arm it, so a
//!   member's own verbs would make another CPU's softclock wait on the codec lock for
//!   nothing.
//! - The poll loops are `azalia_poll`, the C's 5000 times `DELAY(10)`.
//! - `azalia_codec_construct_format` refills the format list in place, and the attach
//!   reserves room for every converter group (`azalia_codec_reserve_formats`; a refused
//!   reservation fails the whole attach with `ENOMEM`, where the C fails the codec at its
//!   init or a later mixer write), so a mixer change of group under the codec lock
//!   allocates nothing; the C frees the array and allocates another.
//! - `stream_t` is split three ways: what `azalia_stream_init` fixes is [`StreamId`],
//!   derived from [`Caps`]; the members' half (the BDL, the ring's segment, the format) is
//!   [`StreamCfg`] in [`Soft`]; the interrupt's half (the positions and audio(4)'s
//!   [`BlockIntr`], the C's `intr`/`intr_arg` pair) is `Run` in `Rings`. `trigger_*` store
//!   the call-back last, under `AUDIO_LOCK`, once nothing can fail; `halt_*` take it out
//!   under `AUDIO_LOCK` and drop it with no lock held; `azalia_stream_intr` clones it out
//!   of the run state for each block and calls it with the lock's witness.
//! - `azalia_hw_if` with its `void *` handle is [`AzaliaHw`], the [`AudioHw`] audio(4) gets
//!   (decision 46): the members take the codec lock (`open`, `close`, `set_params`, the
//!   mixer, `trigger_*`, `halt_*`), the shapes none (`round_buffersize`, `set_blksz`,
//!   `set_nblks`). `allocm`/`freem` become [`AzaliaRing`], a [`RingMem`] that owns its
//!   `DmaBuf`; audio(4) copies in and out of it under `AUDIO_LOCK` with no lock of the
//!   driver's, and its `Drop` (the C's `freem`) clears the stream's segment if it is still
//!   its own. The BDL is written as little-endian words.
//! - The driver is a `Driver` of the kernel's autoconf ([`AzaliaDriver`]), with the core in
//!   [`AzaliaSoftc`] and the interrupt's argument the core's counted handle; `audio(4)`'s
//!   methods come from `azalia_hw`, as uaudio's. `azalia_intr`'s loop body is
//!   `azalia_intr_pass`, one pass under the lock's witness; a detached core serves
//!   nothing (`intctl` 0). The detach's controller half is `azalia_detach_core`: the codec
//!   state and the rings are taken out under their locks and freed after them.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

#[cfg(target_arch = "aarch64")]
use hal::cpu::intr::{IPL_AUDIO, IPL_MPSAFE, InIrq};
use hal::cpu::intr::{IPL_NONE, IPL_SOFTCLOCK};
use hal::dev::dma::{DmaBuf, DmaReq, DmaSeg};
use hal::dev::mmio::{Mmio, MmioWord, RegBlock};
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::Guarded;
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::dev::audioio::{
    AUMODE_PLAY, AUMODE_RECORD, AudioNaux, AudioNcd, AudioNheadphone, AudioNline, AudioNmicrophone,
    AudioNspeaker, MAX_AUDIO_DEV_LEN, MixerCtrl, MixerDevinfo,
};
use sysdefs::file::fcntl::{FREAD, FWRITE};

use crate::assert::{kassert, kpanic};
use crate::base::log::snprintf;
use crate::base::prf::{Str, printf};
use crate::dev::audio::{AUDIO_LOCK, audio_attach_mi, audio_blksz_bytes};
use crate::dev::audio_if::{
    AUDIO_ENCODING_SLINEAR_LE, AUDIO_ENCODING_ULINEAR_LE, AudioGuard, AudioHw, AudioParams,
    BlockIntr, HwCaps, RingMem, audio_bps, fill_sil,
};
use crate::dev::autoconf::{config_activate_children, config_detach_children};
use crate::dev::device::{
    CD_SKIPHIBERNATE, DV_DULL, DVACT_POWERDOWN, DVACT_QUIESCE, DVACT_RESUME, DVACT_SUSPEND, DevRef,
    Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UnitTable,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::intr::IntrHandler;
use crate::dev::pci::azalia_codec::{
    azalia_codec_enable_unsol, azalia_codec_fnode, azalia_codec_gpio_quirks,
    azalia_codec_init_dolby_atmos, azalia_codec_init_vtbl, azalia_codec_widget_quirks,
    azalia_init_dacgroup, azalia_mixer_delete, azalia_mixer_get, azalia_mixer_init,
    azalia_mixer_set, azalia_unsol_event, azalia_widget_enabled,
};
use crate::dev::pci::pci::{pci_matchbyid, pci_set_powerstate};
use crate::dev::pci::pci_subr::pci_findvendor;
use crate::dev::pci::pcidevs::{
    PCI_PRODUCT_AMD_15_6X_AUDIO, PCI_PRODUCT_AMD_17_1X_HDA, PCI_PRODUCT_AMD_17_3X_HDA,
    PCI_PRODUCT_AMD_17_HDA, PCI_PRODUCT_AMD_HUDSON2_HDA, PCI_PRODUCT_ATI_SB450_HDA,
    PCI_PRODUCT_ATI_SBX00_HDA, PCI_PRODUCT_INTEL_6SERIES_HDA, PCI_PRODUCT_INTEL_7SERIES_HDA,
    PCI_PRODUCT_INTEL_8SERIES_HDA, PCI_PRODUCT_INTEL_8SERIES_LP_HDA, PCI_PRODUCT_INTEL_9SERIES_HDA,
    PCI_PRODUCT_INTEL_9SERIES_LP_HDA, PCI_PRODUCT_INTEL_100SERIES_H_HDA,
    PCI_PRODUCT_INTEL_100SERIES_HDA, PCI_PRODUCT_INTEL_100SERIES_LP_HDA,
    PCI_PRODUCT_INTEL_200SERIES_HDA, PCI_PRODUCT_INTEL_200SERIES_U_HDA,
    PCI_PRODUCT_INTEL_300SERIES_CAVS, PCI_PRODUCT_INTEL_300SERIES_U_HDA,
    PCI_PRODUCT_INTEL_400SERIES_CAVS, PCI_PRODUCT_INTEL_400SERIES_LP_HDA,
    PCI_PRODUCT_INTEL_495SERIES_LP_HDA, PCI_PRODUCT_INTEL_500SERIES_HDA,
    PCI_PRODUCT_INTEL_500SERIES_HDA_2, PCI_PRODUCT_INTEL_500SERIES_LP_HDA,
    PCI_PRODUCT_INTEL_600SERIES_HDA, PCI_PRODUCT_INTEL_600SERIES_LP_HDA,
    PCI_PRODUCT_INTEL_700SERIES_HDA, PCI_PRODUCT_INTEL_700SERIES_LP_HDA,
    PCI_PRODUCT_INTEL_800SERIES_HDA, PCI_PRODUCT_INTEL_3400_HDA, PCI_PRODUCT_INTEL_6321ESB_HDA,
    PCI_PRODUCT_INTEL_82801FB_HDA, PCI_PRODUCT_INTEL_82801GB_HDA, PCI_PRODUCT_INTEL_82801H_HDA,
    PCI_PRODUCT_INTEL_82801I_HDA, PCI_PRODUCT_INTEL_82801JD_HDA, PCI_PRODUCT_INTEL_82801JI_HDA,
    PCI_PRODUCT_INTEL_ADL_N_HDA, PCI_PRODUCT_INTEL_APOLLOLAKE_HDA, PCI_PRODUCT_INTEL_ARL_U_HDA,
    PCI_PRODUCT_INTEL_BAYTRAIL_HDA, PCI_PRODUCT_INTEL_BSW_HDA, PCI_PRODUCT_INTEL_C600_HDA,
    PCI_PRODUCT_INTEL_C610_HDA_1, PCI_PRODUCT_INTEL_C610_HDA_2, PCI_PRODUCT_INTEL_C620_HDA_1,
    PCI_PRODUCT_INTEL_C620_HDA_2, PCI_PRODUCT_INTEL_EHL_HDA, PCI_PRODUCT_INTEL_GLK_HDA,
    PCI_PRODUCT_INTEL_JSL_HDA, PCI_PRODUCT_INTEL_LNL_HDA, PCI_PRODUCT_INTEL_MTL_HDA,
    PCI_PRODUCT_INTEL_PTL_H_HDA, PCI_PRODUCT_INTEL_PTL_HDA, PCI_PRODUCT_INTEL_QS57_HDA,
    PCI_PRODUCT_NVIDIA_MCP51_HDA, PCI_PRODUCT_NVIDIA_MCP55_HDA, PCI_PRODUCT_NVIDIA_MCP61_HDA_1,
    PCI_PRODUCT_NVIDIA_MCP61_HDA_2, PCI_PRODUCT_NVIDIA_MCP65_HDA_1, PCI_PRODUCT_NVIDIA_MCP65_HDA_2,
    PCI_PRODUCT_NVIDIA_MCP67_HDA_1, PCI_PRODUCT_NVIDIA_MCP67_HDA_2, PCI_PRODUCT_NVIDIA_MCP73_HDA_1,
    PCI_PRODUCT_NVIDIA_MCP73_HDA_2, PCI_PRODUCT_NVIDIA_MCP77_HDA_1, PCI_PRODUCT_NVIDIA_MCP77_HDA_2,
    PCI_PRODUCT_NVIDIA_MCP77_HDA_3, PCI_PRODUCT_NVIDIA_MCP77_HDA_4, PCI_PRODUCT_NVIDIA_MCP79_HDA_1,
    PCI_PRODUCT_NVIDIA_MCP79_HDA_2, PCI_PRODUCT_NVIDIA_MCP79_HDA_3, PCI_PRODUCT_NVIDIA_MCP79_HDA_4,
    PCI_PRODUCT_NVIDIA_MCP89_HDA_1, PCI_PRODUCT_NVIDIA_MCP89_HDA_2, PCI_PRODUCT_NVIDIA_MCP89_HDA_3,
    PCI_PRODUCT_NVIDIA_MCP89_HDA_4, PCI_VENDOR_INTEL,
};
use crate::dev::pci::pcireg::{
    PCI_CLASS_MULTIMEDIA, PCI_COMMAND_BACKTOBACK_ENABLE, PCI_COMMAND_STATUS_REG,
    PCI_MAPREG_MEM_TYPE_MASK, PCI_MAPREG_TYPE_MASK, PCI_PMCSR_STATE_D0,
    PCI_SUBCLASS_MULTIMEDIA_HDAUDIO, PCI_SUBSYS_ID_REG, PciProductId, PciVendorId, pci_class,
    pci_product, pci_subclass, pci_vendor,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::pci::pcivar::PciIntr;
use crate::dev::pci::pcivar::{
    DmaRef, Pci, PciArgs, PciChipset, PciChipsetRef, PciEstablished, PciMatchid, Pcireg, Pcitag,
};
use crate::time::clock::delay;
use crate::time::timeout::{KCLOCK_NONE, Timeout};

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

/// `MAX_PINS` of `azalia_codec_sort_pins`.
const MAX_PINS: usize = 16;

// ICH6/ICH7 constant values: PCI registers

/// `ICH_PCI_HDBARL`.
pub const ICH_PCI_HDBARL: i32 = 0x10;
/// `ICH_PCI_HDBARU`.
pub const ICH_PCI_HDBARU: i32 = 0x14;
/// `ICH_PCI_HDCTL`.
pub const ICH_PCI_HDCTL: i32 = 0x40;
/// `ICH_PCI_HDCTL_CLKDETCLR`.
pub const ICH_PCI_HDCTL_CLKDETCLR: u32 = 0x08;
/// `ICH_PCI_HDCTL_CLKDETEN`.
pub const ICH_PCI_HDCTL_CLKDETEN: u32 = 0x04;
/// `ICH_PCI_HDCTL_CLKDETINV`.
pub const ICH_PCI_HDCTL_CLKDETINV: u32 = 0x02;
/// `ICH_PCI_HDCTL_SIGNALMODE`.
pub const ICH_PCI_HDCTL_SIGNALMODE: u32 = 0x01;
/// `ICH_PCI_HDTCSEL`.
pub const ICH_PCI_HDTCSEL: i32 = 0x44;
/// `ICH_PCI_HDTCSEL_MASK`.
pub const ICH_PCI_HDTCSEL_MASK: u32 = 0x7;
/// `ICH_PCI_MMC`.
pub const ICH_PCI_MMC: i32 = 0x62;
/// `ICH_PCI_MMC_ME`.
pub const ICH_PCI_MMC_ME: u8 = 0x1;

/// `UNSOLQ_SIZE`: entries of the unsolicited response queue.
pub const UNSOLQ_SIZE: usize = 256;

// PCI functions

/// `ATI_PCIE_SNOOP_REG`.
pub const ATI_PCIE_SNOOP_REG: i32 = 0x42;
/// `ATI_PCIE_SNOOP_MASK`.
pub const ATI_PCIE_SNOOP_MASK: u8 = 0xf8;
/// `ATI_PCIE_SNOOP_ENABLE`.
pub const ATI_PCIE_SNOOP_ENABLE: u8 = 0x02;
/// `NVIDIA_PCIE_SNOOP_REG`.
pub const NVIDIA_PCIE_SNOOP_REG: i32 = 0x4e;
/// `NVIDIA_PCIE_SNOOP_MASK`.
pub const NVIDIA_PCIE_SNOOP_MASK: u8 = 0xf0;
/// `NVIDIA_PCIE_SNOOP_ENABLE`.
pub const NVIDIA_PCIE_SNOOP_ENABLE: u8 = 0x0f;
/// `NVIDIA_HDA_ISTR_COH_REG`.
pub const NVIDIA_HDA_ISTR_COH_REG: i32 = 0x4d;
/// `NVIDIA_HDA_OSTR_COH_REG`.
pub const NVIDIA_HDA_OSTR_COH_REG: i32 = 0x4c;
/// `NVIDIA_HDA_STR_COH_ENABLE`.
pub const NVIDIA_HDA_STR_COH_ENABLE: u8 = 0x01;
/// `INTEL_PCIE_NOSNOOP_REG`.
pub const INTEL_PCIE_NOSNOOP_REG: i32 = 0x79;
/// `INTEL_PCIE_NOSNOOP_MASK`.
pub const INTEL_PCIE_NOSNOOP_MASK: u8 = 0xf7;
/// `INTEL_PCIE_NOSNOOP_ENABLE`.
pub const INTEL_PCIE_NOSNOOP_ENABLE: u8 = 0x08;

/// The global registers `AZ_READ_N` and `AZ_WRITE_N` name, typed by their width, in the
/// controller's block ([`Hda`]).
pub mod reg {
    use hal::dev::mmio::Reg;

    use super::{
        HDA_CORBCTL, HDA_CORBLBASE, HDA_CORBRP, HDA_CORBSIZE, HDA_CORBUBASE, HDA_CORBWP,
        HDA_DPLBASE, HDA_DPUBASE, HDA_GCAP, HDA_GCTL, HDA_INTCTL, HDA_INTSTS, HDA_RINTCNT,
        HDA_RIRBCTL, HDA_RIRBLBASE, HDA_RIRBSIZE, HDA_RIRBSTS, HDA_RIRBUBASE, HDA_RIRBWP,
        HDA_STATESTS, HDA_VMAJ, HDA_VMIN, Hda,
    };

    /// `GCAP`: global capabilities.
    pub const GCAP: Reg<Hda, u16> = Reg::new(HDA_GCAP);
    /// `VMIN`: minor version.
    pub const VMIN: Reg<Hda, u8> = Reg::new(HDA_VMIN);
    /// `VMAJ`: major version.
    pub const VMAJ: Reg<Hda, u8> = Reg::new(HDA_VMAJ);
    /// `GCTL`: global control.
    pub const GCTL: Reg<Hda, u32> = Reg::new(HDA_GCTL);
    /// `STATESTS`: the codecs' state change status.
    pub const STATESTS: Reg<Hda, u16> = Reg::new(HDA_STATESTS);
    /// `INTCTL`: interrupt control.
    pub const INTCTL: Reg<Hda, u32> = Reg::new(HDA_INTCTL);
    /// `INTSTS`: interrupt status.
    pub const INTSTS: Reg<Hda, u32> = Reg::new(HDA_INTSTS);
    /// `CORBLBASE`: the CORB's address, low half.
    pub const CORBLBASE: Reg<Hda, u32> = Reg::new(HDA_CORBLBASE);
    /// `CORBUBASE`: the CORB's address, high half.
    pub const CORBUBASE: Reg<Hda, u32> = Reg::new(HDA_CORBUBASE);
    /// `CORBWP`: the CORB's write pointer.
    pub const CORBWP: Reg<Hda, u16> = Reg::new(HDA_CORBWP);
    /// `CORBRP`: the CORB's read pointer.
    pub const CORBRP: Reg<Hda, u16> = Reg::new(HDA_CORBRP);
    /// `CORBCTL`: CORB control.
    pub const CORBCTL: Reg<Hda, u8> = Reg::new(HDA_CORBCTL);
    /// `CORBSIZE`: the CORB's size.
    pub const CORBSIZE: Reg<Hda, u8> = Reg::new(HDA_CORBSIZE);
    /// `RIRBLBASE`: the RIRB's address, low half.
    pub const RIRBLBASE: Reg<Hda, u32> = Reg::new(HDA_RIRBLBASE);
    /// `RIRBUBASE`: the RIRB's address, high half.
    pub const RIRBUBASE: Reg<Hda, u32> = Reg::new(HDA_RIRBUBASE);
    /// `RIRBWP`: the RIRB's write pointer.
    pub const RIRBWP: Reg<Hda, u16> = Reg::new(HDA_RIRBWP);
    /// `RINTCNT`: responses per RIRB interrupt.
    pub const RINTCNT: Reg<Hda, u16> = Reg::new(HDA_RINTCNT);
    /// `RIRBCTL`: RIRB control.
    pub const RIRBCTL: Reg<Hda, u8> = Reg::new(HDA_RIRBCTL);
    /// `RIRBSTS`: RIRB status.
    pub const RIRBSTS: Reg<Hda, u8> = Reg::new(HDA_RIRBSTS);
    /// `RIRBSIZE`: the RIRB's size.
    pub const RIRBSIZE: Reg<Hda, u8> = Reg::new(HDA_RIRBSIZE);
    /// `DPLBASE`: the DMA position buffer's address, low half.
    pub const DPLBASE: Reg<Hda, u32> = Reg::new(HDA_DPLBASE);
    /// `DPUBASE`: the DMA position buffer's address, high half.
    pub const DPUBASE: Reg<Hda, u32> = Reg::new(HDA_DPUBASE);
}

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

// the controller

/// The controller's registers as `pci_mapreg_map` maps the BAR at `ICH_PCI_HDBARL`: the
/// global block (`HDA_GCAP` to `HDA_DPUBASE`), typed in [`reg`], then the stream descriptors,
/// `HDA_SD_SIZE` bytes each from `HDA_SD_BASE`, reached at computed offsets
/// (`Mmio::read_at`); the attach refuses a controller whose streams in use lie past the
/// mapping (`azalia_get_ctrlr_caps`, provisional row 1010).
pub struct Hda;

impl RegBlock for Hda {
    const SIZE: usize = HDA_SD_BASE;
}

/// What `azalia_get_ctrlr_caps` reads once, at attach: the stream counts, 64-bit addressing
/// and the command rings' sizes (`azalia_t`'s `nistreams`, `nostreams`, `nbstreams`, `ok64`,
/// `corb_entries`, `corbsize`, `rirb_entries`, `rirbsize`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caps {
    /// `nistreams`: input streams.
    pub nistreams: u32,
    /// `nostreams`: output streams.
    pub nostreams: u32,
    /// `nbstreams`: bidirectional streams.
    pub nbstreams: u32,
    /// `ok64`: the controller reaches 64-bit bus addresses.
    pub ok64: bool,
    /// `corb_entries`.
    pub corb_entries: u32,
    /// `corbsize`: the `CORBSIZE` value written at each init.
    pub corbsize: u8,
    /// `rirb_entries`.
    pub rirb_entries: u32,
    /// `rirbsize`: the `RIRBSIZE` value written at each init.
    pub rirbsize: u8,
}

impl Caps {
    /// The stream of direction `dir` (`azalia_init_streams`): play is stream 1 on the first
    /// output descriptor (after the input ones), record stream 2 on the first input
    /// descriptor; stream 0 is not used.
    pub const fn stream(&self, dir: i32) -> StreamId {
        if dir == AUMODE_PLAY {
            StreamId::new(self.nistreams, 1, AUMODE_PLAY)
        } else {
            StreamId::new(0, 2, AUMODE_RECORD)
        }
    }
}

/// `stream_t`'s fixed half, which `azalia_stream_init` sets: where its descriptor's registers
/// are, its bit in `INTCTL` and `INTSTS`, its number on the link and its direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamId {
    /// `regbase`: `HDA_SD_BASE + regindex * HDA_SD_SIZE`.
    pub regbase: usize,
    /// `intr_bit`: `1 << regindex`.
    pub intr_bit: u32,
    /// `number`.
    pub number: i32,
    /// `dir`: `AUMODE_PLAY` or `AUMODE_RECORD`.
    pub dir: i32,
}

impl StreamId {
    /// The stream on descriptor `regindex` (at most 15, a `GCAP` field).
    const fn new(regindex: u32, number: i32, dir: i32) -> Self {
        Self {
            regbase: HDA_SD_BASE + regindex as usize * HDA_SD_SIZE,
            intr_bit: 1 << regindex,
            number,
            dir,
        }
    }
}

/// `stream_t`'s half the members keep, under the codec lock ([`Soft`]): the buffer
/// descriptor list, the ring's segment (the ring itself is audio(4)'s [`AzaliaRing`]) and
/// the format.
#[derive(Default)]
pub struct StreamCfg {
    /// `bdlist`: `HDA_BDL_MAX` entries, made by `azalia_init_streams`.
    bdl: Option<DmaBuf>,
    /// `buffer`'s segment: the ring `allocm` made last, while audio(4) holds it; its length
    /// is the bytes asked for (`ring_seg`).
    seg: Option<DmaSeg>,
    /// `fmt`.
    fmt: u16,
}

/// `stream_t`'s half the interrupt handler runs, under `AUDIO_LOCK` ([`Rings`]): the
/// positions and audio(4)'s block call-back.
#[derive(Default)]
struct Run {
    /// `swpos`: the position audio(4) has been told of.
    swpos: u32,
    /// `blk`: the block size.
    blk: u32,
    /// `bufsize`: the ring's bytes in use.
    bufsize: u32,
    /// `intr`, `intr_arg`: from `trigger_*` to `halt_*`.
    intr: Option<BlockIntr>,
}

/// What the interrupt handler and the command path share, under `AUDIO_LOCK` (the C's
/// `audio_lock` in `azalia_comresp` and `azalia_intr`; the unsolicited queue's indexes,
/// which the C writes from both sides unlocked, provisional row 1005): the CORB and the
/// RIRB, the unsolicited response queue and the two streams' positions.
#[derive(Default)]
struct Rings {
    /// `corb_dma`.
    corb: Option<DmaBuf>,
    /// `corb_entries`.
    corb_entries: u32,
    /// `rirb_dma`.
    rirb: Option<DmaBuf>,
    /// `rirb_entries`.
    rirb_entries: u32,
    /// `rirb_rp`: the last RIRB entry read.
    rirb_rp: u32,
    /// `unsolq`: `UNSOLQ_SIZE` entries.
    unsolq: Option<MArray<RirbEntry>>,
    /// `unsolq_wp`.
    unsolq_wp: usize,
    /// `unsolq_rp`.
    unsolq_rp: usize,
    /// `pstream`'s positions.
    play: Run,
    /// `rstream`'s positions.
    rec: Run,
}

impl Rings {
    /// The positions of the stream of direction `dir`.
    fn run(&mut self, dir: i32) -> &mut Run {
        if dir == AUMODE_PLAY {
            &mut self.play
        } else {
            &mut self.rec
        }
    }

    /// RIRB entry `rp`, read from the ring the controller writes; `None` once the detach
    /// took the ring.
    fn rirb_entry(&self, rp: u32) -> Option<RirbEntry> {
        let rirb = self.rirb.as_ref()?;
        let off = rp as usize * size_of::<RirbEntry>();
        Some(RirbEntry {
            resp: u32::from_le(rirb.read::<u32>(off)),
            resp_ex: u32::from_le(rirb.read::<u32>(off + 4)),
        })
    }

    /// `unsolq[unsolq_wp++] = e`, wrapping: a full queue overwrites its oldest entries, as
    /// the C's.
    fn unsol_put(&mut self, e: RirbEntry) {
        if let Some(q) = self.unsolq.as_mut() {
            q[self.unsolq_wp] = e;
            self.unsolq_wp = (self.unsolq_wp + 1) % UNSOLQ_SIZE;
        }
    }

    /// Whether an unsolicited response waits in the queue.
    fn unsol_pending(&self) -> bool {
        self.unsolq_rp != self.unsolq_wp
    }

    /// The next queued unsolicited response, if any.
    fn unsol_pop(&mut self) -> Option<RirbEntry> {
        if self.unsolq_rp == self.unsolq_wp {
            return None;
        }
        let e = self.unsolq.as_ref()?[self.unsolq_rp];
        self.unsolq_rp = (self.unsolq_rp + 1) % UNSOLQ_SIZE;
        Some(e)
    }
}

/// What the members and the unsolicited events change, under the codec lock: the codecs,
/// the one in use and the streams' members' half. The C has no lock here; the timeout that
/// handles unsolicited events and a member on the same CPU both run codec code
/// (provisional row 1007).
pub struct Soft {
    /// `codecs[ncodecs]`.
    codecs: Vec<Codec>,
    /// `codecno`: the codec in use, -1 before `azalia_init_codecs` chose one.
    codecno: i32,
    /// `pstream`'s members' half.
    pstream: StreamCfg,
    /// `rstream`'s members' half.
    rstream: StreamCfg,
    /// The CORB's bus address, which every init writes (the ring is [`Rings`]').
    corb_addr: u64,
    /// The RIRB's bus address.
    rirb_addr: u64,
}

impl Soft {
    /// No codec yet.
    pub const fn new() -> Self {
        Self {
            codecs: Vec::new(),
            codecno: -1,
            pstream: StreamCfg {
                bdl: None,
                seg: None,
                fmt: 0,
            },
            rstream: StreamCfg {
                bdl: None,
                seg: None,
                fmt: 0,
            },
            corb_addr: 0,
            rirb_addr: 0,
        }
    }

    /// `&az->codecs[az->codecno]`, once `azalia_init_codecs` chose it.
    fn cur(&mut self) -> Option<&mut Codec> {
        usize::try_from(self.codecno)
            .ok()
            .and_then(|i| self.codecs.get_mut(i))
    }

    /// The stream of direction `dir`.
    fn stream(&mut self, dir: i32) -> &mut StreamCfg {
        if dir == AUMODE_PLAY {
            &mut self.pstream
        } else {
            &mut self.rstream
        }
    }
}

impl Default for Soft {
    fn default() -> Self {
        Self::new()
    }
}

/// `azalia_t` as the device's node, its interrupt handler, its timeout and audio(4)'s
/// methods share it (a counted handle each). Lock order: `soft`, then `AUDIO_LOCK` (`rings`),
/// then the timeout wheel; nothing is allocated, slept on or freed under either.
pub struct AzaliaCore {
    /// `dev.dv_xname`, kept for good: it names the interrupt too.
    xname: &'static str,
    /// `iot`, `ioh`, `map_size`: the registers.
    regs: Mmio<Hda>,
    /// `dmat`.
    dmat: DmaRef,
    /// `pc`.
    pc: PciChipsetRef,
    /// `tag`.
    tag: Pcitag,
    /// `pciid`.
    pciid: Pcireg,
    /// `subid`: the PCI subsystem ID.
    subid: Pcireg,
    /// The controller's capabilities, once `azalia_get_ctrlr_caps` read them.
    caps: OnceStatic<Caps>,
    /// `intctl`: the `INTCTL` bits the handler serves; written by the members and the
    /// init, read by the handler (row 1005).
    intctl: AtomicU32,
    /// `detached`: 1 if failed to initialize, 2 if `azalia_pci_detach` has run.
    detached: AtomicU32,
    /// `unsol_to`: the unsolicited events' timeout, holding a handle to this core from the
    /// attach to the detach.
    unsol_to: MBox<Timeout>,
    /// The codec lock (`IPL_SOFTCLOCK` by name, raised to `IPL_MPFLOOR`): the codecs and the
    /// members' half of the streams.
    soft: Mutexed<Soft>,
    /// The rings and the streams' positions, under `AUDIO_LOCK`.
    rings: Guarded<Rings>,
}

impl AzaliaCore {
    /// `XNAME(az)`.
    pub fn xname(&self) -> &'static str {
        self.xname
    }

    /// The capabilities; zero before `azalia_get_ctrlr_caps` read them (no stream bit, no
    /// ring).
    fn caps(&self) -> Caps {
        self.caps.get().copied().unwrap_or_default()
    }

    /// `STR_READ_N(stream, off)`: a register of stream descriptor `s`.
    fn str_read<T: MmioWord>(&self, s: &StreamId, off: usize) -> T {
        self.regs.read_at(s.regbase + off)
    }

    /// `STR_WRITE_N(stream, off, v)`.
    fn str_write<T: MmioWord>(&self, s: &StreamId, off: usize, v: T) {
        self.regs.write_at(s.regbase + off, v);
    }
}

/// `struct azalia_softc` as the device's node holds it: the core, once the attach mapped the
/// registers, and the interrupt's cookie.
pub struct AzaliaSoftc {
    /// The core.
    core: OnceStatic<MArc<AzaliaCore>>,
    /// `ih`.
    ih: Mutexed<Option<PciEstablished>>,
}

impl AzaliaSoftc {
    /// The softc before the attach.
    pub const fn new() -> Self {
        Self {
            core: OnceStatic::new(),
            ih: Mutexed::new(IPL_NONE, None),
        }
    }

    /// The core, once the attach made it.
    pub fn core(&self) -> Option<&MArc<AzaliaCore>> {
        self.core.get()
    }
}

impl Default for AzaliaSoftc {
    fn default() -> Self {
        Self::new()
    }
}

/// The controller as its codecs see it ([`HdaLink`]): each verb takes `AUDIO_LOCK` for its
/// command and its answer, as the C's `azalia_comresp` takes `audio_lock`.
pub struct LockedLink<'a>(&'a AzaliaCore);

/// azalia(4)'s `cfattach` (`azalia_ca`) and `cfdriver` (`azalia_cd`).
pub struct AzaliaDriver;

/// `azalia_hw_if` with its `hdl`: audio(4)'s methods over the controller ([`AudioHw`]).
pub struct AzaliaHw(MArc<AzaliaCore>);

/// The ring `azalia_allocm` makes for audio(4): it owns the DMA memory, which audio(4)
/// copies in and out of under `AUDIO_LOCK` with no lock of the driver's (the controller
/// reads and writes it on its own); the stream keeps only its segment. Dropping it is
/// `azalia_freem`.
pub struct AzaliaRing {
    /// `buffer`: the ring's memory.
    buf: DmaBuf,
    /// The controller whose stream records the segment.
    core: MArc<AzaliaCore>,
    /// `AUMODE_PLAY` or `AUMODE_RECORD`.
    dir: i32,
}

/// `pin_devices`.
static PIN_DEVICES: [&[u8]; 16] = [
    AudioNline,
    AudioNspeaker,
    AudioNheadphone,
    AudioNcd,
    b"SPDIF",
    b"digital-out",
    b"modem-line",
    b"modem-handset",
    b"line-in",
    AudioNaux,
    AudioNmicrophone,
    b"telephony",
    b"SPDIF-in",
    b"digital-in",
    b"beep",
    b"other",
];

/// `wtypes`.
static WTYPES: [&str; 16] = [
    "dac", "adc", "mix", "sel", "pin", "pow", "volume", "beep", "wid08", "wid09", "wid0a", "wid0b",
    "wid0c", "wid0d", "wid0e", "vendor",
];

/// `line_colors`.
static LINE_COLORS: [&str; 16] = [
    "unk", "blk", "gry", "blu", "grn", "red", "org", "yel", "pur", "pnk", "0xa", "0xb", "0xc",
    "0xd", "wht", "oth",
];

/// What [`Codec::wi`] reads for a node ID that is not one of the codec's widgets.
static EMPTY_WIDGET: Widget = Widget::new();

/// `azalia_pci_devices`: the Intel controllers that do not say they are HD Audio.
pub static AZALIA_PCI_DEVICES: [PciMatchid; 20] = [
    intel(PCI_PRODUCT_INTEL_200SERIES_U_HDA),
    intel(PCI_PRODUCT_INTEL_300SERIES_CAVS),
    intel(PCI_PRODUCT_INTEL_300SERIES_U_HDA),
    intel(PCI_PRODUCT_INTEL_400SERIES_CAVS),
    intel(PCI_PRODUCT_INTEL_400SERIES_LP_HDA),
    intel(PCI_PRODUCT_INTEL_500SERIES_HDA),
    intel(PCI_PRODUCT_INTEL_500SERIES_LP_HDA),
    intel(PCI_PRODUCT_INTEL_600SERIES_LP_HDA),
    intel(PCI_PRODUCT_INTEL_700SERIES_LP_HDA),
    intel(PCI_PRODUCT_INTEL_800SERIES_HDA),
    intel(PCI_PRODUCT_INTEL_APOLLOLAKE_HDA),
    intel(PCI_PRODUCT_INTEL_GLK_HDA),
    intel(PCI_PRODUCT_INTEL_JSL_HDA),
    intel(PCI_PRODUCT_INTEL_EHL_HDA),
    intel(PCI_PRODUCT_INTEL_ADL_N_HDA),
    intel(PCI_PRODUCT_INTEL_MTL_HDA),
    intel(PCI_PRODUCT_INTEL_LNL_HDA),
    intel(PCI_PRODUCT_INTEL_ARL_U_HDA),
    intel(PCI_PRODUCT_INTEL_PTL_HDA),
    intel(PCI_PRODUCT_INTEL_PTL_H_HDA),
];

/// azalia(4).
pub static AZALIA: Typed<AzaliaDriver> = Typed::NEW;

/// `azalia_cd.cd_devs`.
static AZALIA_UNITS: UnitTable = UnitTable::new();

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

/// `snprintf(9)` into a node's or a control's name: the kernel's [`snprintf`] leaves the
/// terminator to its caller (as uaudio(4)'s `snprintf_name`), and `snprintf(9)` writes it
/// after what fit, so a shorter name never keeps the tail of the one it replaces.
pub(crate) fn snprintf_name(buf: &mut [u8], args: core::fmt::Arguments<'_>) -> usize {
    let n = snprintf(buf, args);
    if let Some(last) = buf.len().checked_sub(1) {
        buf[n.min(last)] = 0;
    }
    n
}

/// `{ PCI_VENDOR_INTEL, product }` of `azalia_pci_devices`.
const fn intel(product: u32) -> PciMatchid {
    PciMatchid {
        pm_vid: PCI_VENDOR_INTEL as PciVendorId,
        pm_pid: product as PciProductId,
    }
}

/// `azalia_pci_read`: one byte of configuration space.
pub fn azalia_pci_read(pc: &dyn PciChipset, tag: Pcitag, reg: i32) -> u8 {
    ((pc.conf_read(tag, reg & !0x03) >> ((reg & 0x03) * 8)) & 0xff) as u8
}

/// `azalia_pci_write`: one byte of configuration space.
pub fn azalia_pci_write(pc: &dyn PciChipset, tag: Pcitag, reg: i32, val: u8) {
    let shift = (reg & 0x03) * 8;
    let mut pcival = pc.conf_read(tag, reg & !0x03);
    pcival &= !(0xff << shift);
    pcival |= u32::from(val) << shift;
    pc.conf_write(tag, reg & !0x03, pcival);
}

/// `azalia_configure_pci`: back-to-back, traffic class 0 and the chipsets' snoop bits.
pub fn azalia_configure_pci(az: &AzaliaCore) {
    let pc = az.pc;
    let tag = az.tag;

    // enable back-to-back
    let v = pc.conf_read(tag, PCI_COMMAND_STATUS_REG);
    pc.conf_write(
        tag,
        PCI_COMMAND_STATUS_REG,
        v | PCI_COMMAND_BACKTOBACK_ENABLE,
    );

    // traffic class select
    let v = pc.conf_read(tag, ICH_PCI_HDTCSEL);
    pc.conf_write(tag, ICH_PCI_HDTCSEL, v & !ICH_PCI_HDTCSEL_MASK);

    // enable PCIe snoop
    match pci_product(az.pciid) {
        PCI_PRODUCT_ATI_SB450_HDA
        | PCI_PRODUCT_ATI_SBX00_HDA
        | PCI_PRODUCT_AMD_15_6X_AUDIO
        | PCI_PRODUCT_AMD_17_HDA
        | PCI_PRODUCT_AMD_17_1X_HDA
        | PCI_PRODUCT_AMD_17_3X_HDA
        | PCI_PRODUCT_AMD_HUDSON2_HDA => {
            let mut reg = azalia_pci_read(pc, tag, ATI_PCIE_SNOOP_REG);
            reg &= ATI_PCIE_SNOOP_MASK;
            reg |= ATI_PCIE_SNOOP_ENABLE;
            azalia_pci_write(pc, tag, ATI_PCIE_SNOOP_REG, reg);
        }
        PCI_PRODUCT_NVIDIA_MCP51_HDA
        | PCI_PRODUCT_NVIDIA_MCP55_HDA
        | PCI_PRODUCT_NVIDIA_MCP61_HDA_1
        | PCI_PRODUCT_NVIDIA_MCP61_HDA_2
        | PCI_PRODUCT_NVIDIA_MCP65_HDA_1
        | PCI_PRODUCT_NVIDIA_MCP65_HDA_2
        | PCI_PRODUCT_NVIDIA_MCP67_HDA_1
        | PCI_PRODUCT_NVIDIA_MCP67_HDA_2
        | PCI_PRODUCT_NVIDIA_MCP73_HDA_1
        | PCI_PRODUCT_NVIDIA_MCP73_HDA_2
        | PCI_PRODUCT_NVIDIA_MCP77_HDA_1
        | PCI_PRODUCT_NVIDIA_MCP77_HDA_2
        | PCI_PRODUCT_NVIDIA_MCP77_HDA_3
        | PCI_PRODUCT_NVIDIA_MCP77_HDA_4
        | PCI_PRODUCT_NVIDIA_MCP79_HDA_1
        | PCI_PRODUCT_NVIDIA_MCP79_HDA_2
        | PCI_PRODUCT_NVIDIA_MCP79_HDA_3
        | PCI_PRODUCT_NVIDIA_MCP79_HDA_4
        | PCI_PRODUCT_NVIDIA_MCP89_HDA_1
        | PCI_PRODUCT_NVIDIA_MCP89_HDA_2
        | PCI_PRODUCT_NVIDIA_MCP89_HDA_3
        | PCI_PRODUCT_NVIDIA_MCP89_HDA_4 => {
            let mut reg = azalia_pci_read(pc, tag, NVIDIA_HDA_OSTR_COH_REG);
            reg |= NVIDIA_HDA_STR_COH_ENABLE;
            azalia_pci_write(pc, tag, NVIDIA_HDA_OSTR_COH_REG, reg);

            let mut reg = azalia_pci_read(pc, tag, NVIDIA_HDA_ISTR_COH_REG);
            reg |= NVIDIA_HDA_STR_COH_ENABLE;
            azalia_pci_write(pc, tag, NVIDIA_HDA_ISTR_COH_REG, reg);

            let mut reg = azalia_pci_read(pc, tag, NVIDIA_PCIE_SNOOP_REG);
            reg &= NVIDIA_PCIE_SNOOP_MASK;
            reg |= NVIDIA_PCIE_SNOOP_ENABLE;
            azalia_pci_write(pc, tag, NVIDIA_PCIE_SNOOP_REG, reg);

            let reg = azalia_pci_read(pc, tag, NVIDIA_PCIE_SNOOP_REG);
            if reg & NVIDIA_PCIE_SNOOP_ENABLE != NVIDIA_PCIE_SNOOP_ENABLE {
                printf(format_args!(": could not enable PCIe cache snooping!\n"));
            }
        }
        PCI_PRODUCT_INTEL_82801FB_HDA
        | PCI_PRODUCT_INTEL_82801GB_HDA
        | PCI_PRODUCT_INTEL_82801H_HDA
        | PCI_PRODUCT_INTEL_82801I_HDA
        | PCI_PRODUCT_INTEL_82801JI_HDA
        | PCI_PRODUCT_INTEL_82801JD_HDA
        | PCI_PRODUCT_INTEL_6321ESB_HDA
        | PCI_PRODUCT_INTEL_3400_HDA
        | PCI_PRODUCT_INTEL_QS57_HDA
        | PCI_PRODUCT_INTEL_6SERIES_HDA
        | PCI_PRODUCT_INTEL_7SERIES_HDA
        | PCI_PRODUCT_INTEL_8SERIES_HDA
        | PCI_PRODUCT_INTEL_8SERIES_LP_HDA
        | PCI_PRODUCT_INTEL_9SERIES_HDA
        | PCI_PRODUCT_INTEL_9SERIES_LP_HDA
        | PCI_PRODUCT_INTEL_100SERIES_HDA
        | PCI_PRODUCT_INTEL_100SERIES_H_HDA
        | PCI_PRODUCT_INTEL_100SERIES_LP_HDA
        | PCI_PRODUCT_INTEL_200SERIES_HDA
        | PCI_PRODUCT_INTEL_200SERIES_U_HDA
        | PCI_PRODUCT_INTEL_300SERIES_CAVS
        | PCI_PRODUCT_INTEL_300SERIES_U_HDA
        | PCI_PRODUCT_INTEL_400SERIES_CAVS
        | PCI_PRODUCT_INTEL_400SERIES_LP_HDA
        | PCI_PRODUCT_INTEL_495SERIES_LP_HDA
        | PCI_PRODUCT_INTEL_500SERIES_HDA
        | PCI_PRODUCT_INTEL_500SERIES_HDA_2
        | PCI_PRODUCT_INTEL_500SERIES_LP_HDA
        | PCI_PRODUCT_INTEL_600SERIES_HDA
        | PCI_PRODUCT_INTEL_600SERIES_LP_HDA
        | PCI_PRODUCT_INTEL_700SERIES_HDA
        | PCI_PRODUCT_INTEL_700SERIES_LP_HDA
        | PCI_PRODUCT_INTEL_800SERIES_HDA
        | PCI_PRODUCT_INTEL_C600_HDA
        | PCI_PRODUCT_INTEL_C610_HDA_1
        | PCI_PRODUCT_INTEL_C610_HDA_2
        | PCI_PRODUCT_INTEL_C620_HDA_1
        | PCI_PRODUCT_INTEL_C620_HDA_2
        | PCI_PRODUCT_INTEL_APOLLOLAKE_HDA
        | PCI_PRODUCT_INTEL_BAYTRAIL_HDA
        | PCI_PRODUCT_INTEL_BSW_HDA
        | PCI_PRODUCT_INTEL_GLK_HDA
        | PCI_PRODUCT_INTEL_JSL_HDA
        | PCI_PRODUCT_INTEL_EHL_HDA
        | PCI_PRODUCT_INTEL_ADL_N_HDA
        | PCI_PRODUCT_INTEL_MTL_HDA
        | PCI_PRODUCT_INTEL_LNL_HDA
        | PCI_PRODUCT_INTEL_ARL_U_HDA
        | PCI_PRODUCT_INTEL_PTL_HDA
        | PCI_PRODUCT_INTEL_PTL_H_HDA => {
            let mut reg = azalia_pci_read(pc, tag, INTEL_PCIE_NOSNOOP_REG);
            reg &= INTEL_PCIE_NOSNOOP_MASK;
            azalia_pci_write(pc, tag, INTEL_PCIE_NOSNOOP_REG, reg);
        }
        _ => {}
    }
}

/// `azalia_pci_match`: every HD Audio function, and the Intel controllers that do not say
/// they are one.
pub fn azalia_pci_match(pa: &PciArgs) -> i32 {
    if pci_class(pa.class) == PCI_CLASS_MULTIMEDIA
        && pci_subclass(pa.class) == PCI_SUBCLASS_MULTIMEDIA_HDAUDIO
    {
        return 1;
    }
    pci_matchbyid(pa, &AZALIA_PCI_DEVICES)
}

/// `XNAME(az)` for the life of the core, which the interrupt's name needs: the node's name
/// copied once into a record that is never freed (16 bytes per attach).
fn azalia_xname(dev: &DevRef) -> Option<&'static str> {
    let b: &'static [u8; 16] = MBox::leak(MBox::new(M_DEVBUF, M_WAITOK, *dev.xname_bytes())?);
    let len = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    core::str::from_utf8(&b[..len]).ok()
}

/// `pci_mapreg_map(pa, ICH_PCI_HDBARL, type, 0, ..)`: the registers, the whole BAR.
#[cfg(target_arch = "aarch64")]
fn azalia_pci_map(pa: &PciArgs, type_: Pcireg) -> Result<Mmio<Hda>, Errno> {
    crate::dev::pci::pci_map::pci_mapreg_map(
        pa,
        ICH_PCI_HDBARL,
        type_,
        hal::dev::mmio::DevCache::Device,
        0,
    )
    .map(|(regs, _)| regs)
}

/// The registers are mapped on arm64 only until N10 (`pci_mapreg_map`).
#[cfg(not(target_arch = "aarch64"))]
fn azalia_pci_map(_pa: &PciArgs, _type_: Pcireg) -> Result<Mmio<Hda>, Errno> {
    Err(Errno::ENXIO)
}

/// `azalia_intr` through the core's counted handle, the interrupt's argument.
#[cfg(target_arch = "aarch64")]
fn azalia_pci_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    arg.downcast_ref::<AzaliaCore>().map_or(0, azalia_intr)
}

/// `pci_intr_establish(pc, ih, IPL_AUDIO | IPL_MPSAFE, azalia_intr, sc, XNAME(sc))`.
#[cfg(target_arch = "aarch64")]
fn azalia_pci_establish(
    core: &MArc<AzaliaCore>,
    pc: PciChipsetRef,
    ih: PciIntr,
) -> Option<PciEstablished> {
    let h = IntrHandler::Shared(azalia_pci_intr, MArc::erase(core.clone()));
    pc.intr_establish(ih, IPL_AUDIO | IPL_MPSAFE, None, h, core.xname())
}

/// `azalia_pci_attach`: the registers mapped, the core made, the PCI quirks applied, the
/// interrupt established, then the controller, its codecs and its streams initialised and
/// audio(4) attached; a failure past the interrupt is the C's soft detach.
pub fn azalia_pci_attach(dev: &DevRef, sc: &AzaliaSoftc, pa: &PciArgs) {
    // pci(4) passes its tag to every function; a function without one is refused.
    let Some(dmat) = pa.dmat else {
        printf(format_args!(": no DMA tag\n"));
        return;
    };
    let pc = pa.pc;

    let _ = pci_set_powerstate(pc, pa.tag, PCI_PMCSR_STATE_D0 as i32);

    let v =
        pc.conf_read(pa.tag, ICH_PCI_HDBARL) & (PCI_MAPREG_TYPE_MASK | PCI_MAPREG_MEM_TYPE_MASK);
    let Ok(regs) = azalia_pci_map(pa, v) else {
        printf(format_args!(": can't map device i/o space\n"));
        return;
    };

    let subid = pc.conf_read(pa.tag, PCI_SUBSYS_ID_REG);
    let core = azalia_xname(dev)
        .and_then(|xname| AzaliaCore::new(xname, regs, dmat, pc, pa.tag, pa.id, subid));
    let Some(core) = core else {
        kpanic(format_args!("{}: malloc(M_WAITOK) failed", dev.xname()));
    };
    if sc.core.set(core.clone()).is_err() {
        kpanic(format_args!("{}: attached twice", dev.xname()));
    }

    azalia_configure_pci(&core);

    // disable MSI, use INTx instead
    if pci_vendor(core.pciid) == PCI_VENDOR_INTEL {
        let reg = azalia_pci_read(pc, pa.tag, ICH_PCI_MMC) & !ICH_PCI_MMC_ME;
        azalia_pci_write(pc, pa.tag, ICH_PCI_MMC, reg);
    }

    // interrupt
    let Some(ih) = pc.intr_map_msi(pa).or_else(|| pc.intr_map(pa)) else {
        printf(format_args!(": can't map interrupt\n"));
        return;
    };
    let intrstr = pc.intr_string(ih);
    #[cfg(target_arch = "aarch64")]
    let cookie = azalia_pci_establish(&core, pc, ih);
    #[cfg(not(target_arch = "aarch64"))]
    let cookie: Option<PciEstablished> = None;
    let Some(cookie) = cookie else {
        printf(format_args!(": can't establish interrupt at {intrstr}\n"));
        return;
    };
    *sc.ih.lock() = Some(cookie);
    printf(format_args!(": {intrstr}\n"));

    let mut s = Soft::new();
    if azalia_init(&core, &mut s, false).is_ok()
        && azalia_init_codecs(&core, s).is_ok()
        && azalia_init_streams(&core).is_ok()
    {
        let _ = audio_attach_mi(dev, azalia_hw, 0);
        return;
    }

    // err_exit:
    core.detached.store(1, Ordering::Relaxed);
    let _ = azalia_pci_detach(dev, sc, 0);
}

/// `AudioArgs::hw`: the methods audio(4) gets for its node `audio`, over its parent's core.
fn azalia_hw(audio: &DevRef) -> Box<dyn AudioHw> {
    let core = audio
        .parent()
        .and_then(|p| p.softc().downcast_ref::<AzaliaSoftc>())
        .and_then(AzaliaSoftc::core);
    match core {
        Some(c) => Box::new(AzaliaHw(c.clone())),
        None => kpanic(format_args!("audio: no azalia core for {}", audio.xname())),
    }
}

/// `azalia_pci_activate`.
pub fn azalia_pci_activate(dev: &DevRef, sc: &AzaliaSoftc, act: i32) -> Result<(), Errno> {
    let Some(az) = sc.core() else {
        return Ok(());
    };
    if az.detached.load(Ordering::Relaxed) != 0 {
        return Ok(());
    }

    match act {
        DVACT_QUIESCE => {
            let rv = config_activate_children(dev, act);
            // stop interrupts and clear status registers
            azalia_quiesce(az);
            let _ = az.regs.read(reg::INTSTS);
            rv
        }
        DVACT_SUSPEND => {
            let rv = config_activate_children(dev, act);
            let _ = azalia_suspend(az);
            rv
        }
        DVACT_RESUME => {
            let _ = azalia_resume(az);
            config_activate_children(dev, act)
        }
        DVACT_POWERDOWN => {
            let rv = config_activate_children(dev, act);
            azalia_shutdown(az);
            rv
        }
        _ => config_activate_children(dev, act),
    }
}

/// `azalia_pci_detach`: audio(4) detached, then the controller torn down
/// (`azalia_detach_core`). Also the cleanup of a failed attach, which set `detached` to
/// 1 first; nothing is done a second time (`detached` 2). A softc whose attach stopped
/// before the core was made has only children to detach (none).
pub fn azalia_pci_detach(dev: &DevRef, sc: &AzaliaSoftc, flags: i32) -> Result<(), Errno> {
    let Some(az) = sc.core() else {
        return config_detach_children(dev, flags);
    };
    // this function is called if the device could not be supported, in which case
    // az->detached == 1. check if this function has already cleaned up.
    if az.detached.load(Ordering::Relaxed) > 1 {
        return Ok(());
    }

    let _ = config_detach_children(dev, flags);

    let cookie = sc.ih.lock().take();
    azalia_detach_core(az, cookie);
    Ok(())
}

/// The controller's half of `azalia_pci_detach`, in the C's register order: unsolicited
/// responses off if soft detaching; the handler's bits cleared (so a late pass serves
/// nothing), interrupts off and the CORB and RIRB engines halted (row 1013); the codecs, the streams' lists and the rings taken out under their locks and
/// freed after them; interrupts off and their status cleared if soft detaching; the
/// interrupt disestablished; and only then the timeout stopped and its handle on the core
/// given back (`del_barrier`, `clear`): the C stops it first, and a RIRB interrupt before
/// the disestablish armed it again on the freed softc (provisional row 1008). The mapping
/// stays with the core.
fn azalia_detach_core(az: &AzaliaCore, cookie: Option<PciEstablished>) {
    let soft = az.detached.load(Ordering::Relaxed) == 1;

    // disable unsolicited responses if soft detaching
    if soft {
        let gctl = az.regs.read(reg::GCTL);
        az.regs.write(reg::GCTL, gctl & !HDA_GCTL_UNSOL);
    }
    az.intctl.store(0, Ordering::Relaxed);
    // The controller stopped before its memory goes, whatever the detach: interrupts off
    // (the handler, seeing `intctl` 0, acknowledges nothing, so a level interrupt would
    // fire until the disestablish) and the CORB and RIRB engines halted, each waited for
    // as `azalia_halt_corb` and `azalia_halt_rirb` do (register writes only, no verb).
    // The C frees the rings with both engines running and turns interrupts off only on a
    // soft detach, after the frees (provisional row 1013).
    az.regs.write(reg::INTCTL, 0);
    let corbctl = az.regs.read(reg::CORBCTL);
    az.regs.write(reg::CORBCTL, corbctl & !HDA_CORBCTL_CORBRUN);
    let rirbctl = az.regs.read(reg::RIRBCTL);
    az.regs
        .write(reg::RIRBCTL, rirbctl & !HDA_RIRBCTL_RIRBDMAEN);
    let _ = azalia_poll(|| {
        az.regs.read(reg::CORBCTL) & HDA_CORBCTL_CORBRUN == 0
            && az.regs.read(reg::RIRBCTL) & HDA_RIRBCTL_RIRBDMAEN == 0
    });

    // delete streams and codecs, then CORB, RIRB and the unsolicited queue
    let mut s = core::mem::take(&mut *az.soft.lock());
    for codec in &mut s.codecs {
        let _ = azalia_codec_delete(codec);
    }
    drop(s);
    let rings = {
        let mut lk = AUDIO_LOCK.lock();
        core::mem::take(az.rings.get_mut(&mut lk))
    };
    drop(rings);

    // disable interrupts if soft detaching
    if soft {
        // and clear them
        azalia_quiesce(az);
    }

    // delete PCI resources
    #[cfg(target_arch = "aarch64")]
    if let Some(e) = cookie {
        az.pc.intr_disestablish(e);
    }
    #[cfg(not(target_arch = "aarch64"))]
    drop(cookie);

    az.unsol_to.del_barrier();
    az.unsol_to.clear();

    az.detached.store(2, Ordering::Relaxed);
}

/// `azalia_intr`: established `IPL_AUDIO | IPL_MPSAFE`; one hold of `AUDIO_LOCK` over
/// passes of `azalia_intr_pass` until none is pending.
pub fn azalia_intr(az: &AzaliaCore) -> i32 {
    let mut ret = 0;
    let mut lk = AUDIO_LOCK.lock();
    while let Some(r) = azalia_intr_pass(az, &mut lk) {
        ret |= r;
    }
    drop(lk);
    ret
}

/// One pass of `azalia_intr`'s loop: `None` when no interrupt the handler serves is
/// pending (or the controller is gone, all ones), else whether this pass served one. A
/// detached core serves none (`intctl` 0).
fn azalia_intr_pass(az: &AzaliaCore, lk: &mut AudioGuard<'_>) -> Option<i32> {
    let intsts = az.regs.read(reg::INTSTS);
    if intsts & az.intctl.load(Ordering::Relaxed) == 0 || intsts == 0xffff_ffff {
        return None;
    }

    let mut ret = 0;
    let caps = az.caps();
    let play = caps.stream(AUMODE_PLAY);
    if intsts & play.intr_bit != 0 {
        azalia_stream_intr(az, &play, lk);
        ret = 1;
    }

    let rec = caps.stream(AUMODE_RECORD);
    if intsts & rec.intr_bit != 0 {
        azalia_stream_intr(az, &rec, lk);
        ret = 1;
    }

    if intsts & HDA_INTSTS_CIS != 0
        && az.regs.read(reg::RIRBCTL) & HDA_RIRBCTL_RINTCTL != 0
        && az.regs.read(reg::RIRBSTS) & HDA_RIRBSTS_RINTFL != 0
    {
        azalia_rirb_intr(az, az.rings.get_mut(lk));
        ret = 1;
    }
    Some(ret)
}

/// `azalia_shutdown`: unsolicited responses off, CORB and RIRB halted.
pub fn azalia_shutdown(az: &AzaliaCore) {
    if az.detached.load(Ordering::Relaxed) != 0 {
        return;
    }

    // disable unsolicited response
    let gctl = az.regs.read(reg::GCTL);
    az.regs.write(reg::GCTL, gctl & !HDA_GCTL_UNSOL);

    az.unsol_to.del();

    // halt CORB/RIRB
    let s = az.soft.lock();
    let _ = azalia_halt_corb(az, &s.codecs);
    drop(s);
    let _ = azalia_halt_rirb(az);
}

impl Driver for AzaliaDriver {
    const NAME: &'static [u8] = b"azalia";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_SKIPHIBERNATE;
    type Bus = Pci;
    type Softc = AzaliaSoftc;
    fn units() -> &'static UnitTable {
        &AZALIA_UNITS
    }
    fn softc(_id: &Ident<'_>) -> AzaliaSoftc {
        AzaliaSoftc::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PciArgs) -> i32 {
        azalia_pci_match(pa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &AzaliaSoftc, pa: &PciArgs) {
        azalia_pci_attach(dev, sc, pa);
    }
    fn detach(dev: &DevRef, sc: &AzaliaSoftc, flags: i32) -> Result<(), Errno> {
        azalia_pci_detach(dev, sc, flags)
    }
    fn activate(dev: &DevRef, sc: &AzaliaSoftc, act: i32) -> Option<Result<(), Errno>> {
        Some(azalia_pci_activate(dev, sc, act))
    }
}

// ================================================================
// HDA controller functions
// ================================================================

impl AzaliaCore {
    /// A core over the registers `regs` of the function at `tag`, before `azalia_init`:
    /// no capability, no ring, no codec, `INTCTL`'s bits 0 (so an interrupt that comes
    /// before the init serves nothing), and the unsolicited events' timeout set with a
    /// handle to the core (the C's `timeout_set` of `azalia_init_corb`, once). `None`
    /// without memory.
    #[allow(
        clippy::too_many_arguments,
        reason = "the azalia_t members the attach fills"
    )]
    pub fn new(
        xname: &'static str,
        regs: Mmio<Hda>,
        dmat: DmaRef,
        pc: PciChipsetRef,
        tag: Pcitag,
        pciid: Pcireg,
        subid: Pcireg,
    ) -> Option<MArc<AzaliaCore>> {
        let unsol_to = MBox::new(M_DEVBUF, M_WAITOK, Timeout::unset())?;
        let core = MArc::new(
            M_DEVBUF,
            M_WAITOK,
            AzaliaCore {
                xname,
                regs,
                dmat,
                pc,
                tag,
                pciid,
                subid,
                caps: OnceStatic::new(),
                intctl: AtomicU32::new(0),
                detached: AtomicU32::new(0),
                unsol_to,
                soft: Mutexed::new(IPL_SOFTCLOCK, Soft::new()),
                rings: Guarded::new_static_mutexed(&AUDIO_LOCK, Rings::default()),
            },
        )?;
        core.unsol_to.set_shared(
            azalia_rirb_kick_unsol_events,
            MArc::erase(core.clone()),
            KCLOCK_NONE,
            0,
        );
        Some(core)
    }
}

/// The C's `for (i = 5000; i > 0; i--) { DELAY(10); if (done) break; }`: whether `done`
/// held before the 5000 polls ran out.
fn azalia_poll(mut done: impl FnMut() -> bool) -> bool {
    for _ in 0..5000 {
        delay(10);
        if done() {
            return true;
        }
    }
    false
}

/// `azalia_print_codec`: the codec's name, or its vendor and device IDs.
fn azalia_print_codec(codec: &Codec) {
    match codec.name {
        Some(name) => printf(format_args!("{name}")),
        None => match pci_findvendor(codec.vid >> 16) {
            Some(vendor) => printf(format_args!("{}/0x{:04x}", Str(vendor), codec.vid & 0xffff)),
            None => printf(format_args!(
                "0x{:04x}/0x{:04x}",
                codec.vid >> 16,
                codec.vid & 0xffff
            )),
        },
    }
}

/// `azalia_reset`: 4.2.2 Starting the High Definition Audio Controller.
pub fn azalia_reset(az: &AzaliaCore) -> Result<(), Errno> {
    let gctl = az.regs.read(reg::GCTL);
    az.regs.write(reg::GCTL, gctl & !HDA_GCTL_CRST);
    if !azalia_poll(|| az.regs.read(reg::GCTL) & HDA_GCTL_CRST == 0) {
        // reset failure
        return Err(Errno::ETIMEDOUT);
    }
    delay(1000);
    let gctl = az.regs.read(reg::GCTL);
    az.regs.write(reg::GCTL, gctl | HDA_GCTL_CRST);
    if !azalia_poll(|| az.regs.read(reg::GCTL) & HDA_GCTL_CRST != 0) {
        // reset-exit failure
        return Err(Errno::ETIMEDOUT);
    }
    delay(1000);
    Ok(())
}

/// `azalia_get_ctrlr_caps`: the streams, the codecs (4.3 Codec discovery: one `Codec` per
/// `STATESTS` bit, its link address set) and the rings' sizes; the streams in use must lie
/// inside the mapping (provisional row 1010: the C would reach past it on a `GCAP` that
/// counts more input streams than the BAR holds).
pub fn azalia_get_ctrlr_caps(az: &AzaliaCore, s: &mut Soft) -> Result<(), Errno> {
    let gcap = az.regs.read(reg::GCAP);
    let mut caps = Caps {
        nistreams: u32::from(hda_gcap_iss(gcap)),
        nostreams: u32::from(hda_gcap_oss(gcap)),
        nbstreams: u32::from(hda_gcap_bss(gcap)),
        ok64: gcap & HDA_GCAP_64OK != 0,
        ..Caps::default()
    };
    let used = caps
        .stream(AUMODE_PLAY)
        .regbase
        .max(caps.stream(AUMODE_RECORD).regbase);
    if used + HDA_SD_SIZE > az.regs.len() {
        printf(format_args!(
            "{}: invalid GCAP: 0x{:04x}\n",
            az.xname(),
            gcap
        ));
        return Err(Errno::EIO);
    }

    // 4.3 Codec discovery
    let statests = az.regs.read(reg::STATESTS);
    let found = |i: &usize| (statests >> i) & 1 != 0;
    let n = (0..HDA_MAX_CODECS).filter(found).count();
    if n < 1 {
        printf(format_args!("{}: no HD-Audio codecs\n", az.xname()));
        return Err(Errno::EIO);
    }
    let mut codecs: Vec<Codec> = Vec::new();
    if codecs.try_reserve_exact(n).is_err() {
        printf(format_args!(
            "{}: can't allocate memory for codecs\n",
            az.xname()
        ));
        return Err(Errno::ENOMEM);
    }
    for i in (0..HDA_MAX_CODECS).filter(found) {
        let mut codec = Codec::new();
        codec.address = i as i32;
        codecs.push(codec);
    }
    s.codecs = codecs;

    // determine CORB size
    let corbsize = az.regs.read(reg::CORBSIZE);
    let cap = corbsize & HDA_CORBSIZE_CORBSZCAP_MASK;
    let corbsize = corbsize & !HDA_CORBSIZE_CORBSIZE_MASK;
    (caps.corb_entries, caps.corbsize) = if cap & HDA_CORBSIZE_CORBSZCAP_256 != 0 {
        (256, corbsize | HDA_CORBSIZE_CORBSIZE_256)
    } else if cap & HDA_CORBSIZE_CORBSZCAP_16 != 0 {
        (16, corbsize | HDA_CORBSIZE_CORBSIZE_16)
    } else if cap & HDA_CORBSIZE_CORBSZCAP_2 != 0 {
        (2, corbsize | HDA_CORBSIZE_CORBSIZE_2)
    } else {
        printf(format_args!(
            "{}: invalid CORBSZCAP: 0x{:2x}\n",
            az.xname(),
            cap
        ));
        return Err(Errno::EIO);
    };

    // determine RIRB size
    let rirbsize = az.regs.read(reg::RIRBSIZE);
    let cap = rirbsize & HDA_RIRBSIZE_RIRBSZCAP_MASK;
    let rirbsize = rirbsize & !HDA_RIRBSIZE_RIRBSIZE_MASK;
    (caps.rirb_entries, caps.rirbsize) = if cap & HDA_RIRBSIZE_RIRBSZCAP_256 != 0 {
        (256, rirbsize | HDA_RIRBSIZE_RIRBSIZE_256)
    } else if cap & HDA_RIRBSIZE_RIRBSZCAP_16 != 0 {
        (16, rirbsize | HDA_RIRBSIZE_RIRBSIZE_16)
    } else if cap & HDA_RIRBSIZE_RIRBSZCAP_2 != 0 {
        (2, rirbsize | HDA_RIRBSIZE_RIRBSIZE_2)
    } else {
        printf(format_args!(
            "{}: invalid RIRBSZCAP: 0x{:2x}\n",
            az.xname(),
            cap
        ));
        return Err(Errno::EIO);
    };

    let _ = az.caps.set(caps);
    Ok(())
}

/// `azalia_init`: reset, the capabilities on the first init, the status cleared, the
/// command rings started and the controller's interrupts enabled. `s` is the codec state:
/// the attach's own, or the one under the codec lock on resume.
pub fn azalia_init(az: &AzaliaCore, s: &mut Soft, resuming: bool) -> Result<(), Errno> {
    azalia_reset(az)?;

    if !resuming {
        azalia_get_ctrlr_caps(az, s)?;
    }

    // clear interrupt status
    az.regs.write(reg::STATESTS, HDA_STATESTS_SDIWAKE);
    az.regs
        .write(reg::RIRBSTS, HDA_RIRBSTS_RINTFL | HDA_RIRBSTS_RIRBOIS);
    az.regs.write(reg::DPLBASE, 0);
    az.regs.write(reg::DPUBASE, 0);

    // 4.4.1 Command Outbound Ring Buffer
    azalia_init_corb(az, s, resuming)?;

    // 4.4.2 Response Inbound Ring Buffer
    azalia_init_rirb(az, s, resuming)?;

    let intctl = HDA_INTCTL_CIE | HDA_INTCTL_GIE;
    az.intctl.store(intctl, Ordering::Relaxed);
    az.regs.write(reg::INTCTL, intctl);

    Ok(())
}

/// `azalia_init_codecs`: every codec walked, the first analog one chosen (else the first
/// digital one, never HDMI), the others powered down, and the controller's unsolicited
/// responses enabled once the codec state is the core's (the C's register order: `codecno`
/// is set before `GCTL.UNSOL`).
pub fn azalia_init_codecs(az: &AzaliaCore, mut s: Soft) -> Result<(), Errno> {
    let link = LockedLink(az);

    let mut c = 0;
    for codec in &mut s.codecs {
        if azalia_codec_init(&link, codec).is_ok() {
            c += 1;
        }
    }
    if c == 0 {
        printf(format_args!("{}: No codecs found\n", az.xname()));
        return Err(Errno::EIO);
    }

    // Use the first codec capable of analog I/O. If there are none, use the first codec
    // capable of digital I/O. Skip HDMI codecs.
    let mut c = -1;
    for (i, codec) in s.codecs.iter().enumerate() {
        if codec.audiofunc < 0 || codec.codec_type == AZ_CODEC_TYPE_HDMI {
            continue;
        }
        if codec.codec_type == AZ_CODEC_TYPE_DIGITAL {
            if c < 0 {
                c = i as i32;
            }
        } else {
            c = i as i32;
            break;
        }
    }
    s.codecno = c;
    if s.codecno < 0 {
        printf(format_args!("{}: no supported codecs\n", az.xname()));
        return Err(Errno::EIO);
    }

    printf(format_args!("{}: codecs: ", az.xname()));
    let ncodecs = s.codecs.len();
    for (i, codec) in s.codecs.iter().enumerate() {
        azalia_print_codec(codec);
        if i + 1 < ncodecs {
            printf(format_args!(", "));
        }
    }
    if ncodecs > 1 {
        printf(format_args!(", using "));
        azalia_print_codec(&s.codecs[s.codecno as usize]);
    }
    printf(format_args!("\n"));

    // All codecs with audio are enabled, but only one will be used.
    for (i, codec) in s.codecs.iter_mut().enumerate() {
        if i as i32 != c && codec.audiofunc >= 0 {
            let _ = azalia_comresp(
                &link,
                codec,
                codec.audiofunc,
                CORB_SET_POWER_STATE,
                CORB_PS_D3,
            );
            delay(100);
            let _ = azalia_codec_delete(codec);
        }
    }
    if let Some(codec) = s.cur() {
        azalia_codec_reserve_formats(az, codec)?;
    }

    // The codec state becomes the core's (the empty one it replaces holds no memory).
    *az.soft.lock() = s;

    // Enable unsolicited responses now that az->codecno is set.
    let gctl = az.regs.read(reg::GCTL);
    az.regs.write(reg::GCTL, gctl | HDA_GCTL_UNSOL);

    Ok(())
}

/// The formats of every converter group `codec` may switch to, reserved once at attach:
/// `azalia_codec_construct_format`, which a mixer change of the group (`MI_TARGET_DAC`,
/// `MI_TARGET_ADC`) runs under the codec lock, then reuses the reservation and allocates
/// nothing there. A reservation that fails fails the attach (`ENOMEM`, with the message the
/// C's `M_NOWAIT` allocation prints there), so no later change allocates under the lock.
fn azalia_codec_reserve_formats(az: &AzaliaCore, codec: &mut Codec) -> Result<(), Errno> {
    let most = |set: &Convgroupset| {
        let mut most = 0;
        for g in &set.groups[..set.ngroups.max(0) as usize] {
            if g.nconv > 0 {
                most = most.max(g.nconv * azalia_codec_nbits(codec.wi(g.conv[0])));
            }
        }
        most
    };
    let variation = (most(&codec.dacs) + most(&codec.adcs)).max(0) as usize;
    let more = variation.saturating_sub(codec.formats.len());
    if codec.formats.try_reserve_exact(more).is_err() {
        printf(format_args!(
            "{}: out of memory in azalia_codec_construct_format\n",
            az.xname()
        ));
        return Err(Errno::ENOMEM);
    }
    Ok(())
}

/// `azalia_init_streams`: stream 1 plays on the first output descriptor, stream 2 records
/// on the first input one (stream 0 is not used); their buffer descriptor lists, made with
/// no lock held and then given to the codec state.
pub fn azalia_init_streams(az: &AzaliaCore) -> Result<(), Errno> {
    let bdl = || {
        azalia_alloc_dmamem(az, size_of::<BdlistEntry>() * HDA_BDL_MAX, 128).inspect_err(|_| {
            printf(format_args!(
                "{}: can't allocate a BDL buffer\n",
                az.xname()
            ));
        })
    };
    let p = bdl()?;
    let r = bdl()?;
    let mut s = az.soft.lock();
    s.pstream.bdl = Some(p);
    s.rstream.bdl = Some(r);
    Ok(())
}

/// `azalia_halt_corb`: when the CORB runs, every codec powered down (D3) and the CORB
/// stopped; `EBUSY` when it does not stop.
pub fn azalia_halt_corb(az: &AzaliaCore, codecs: &[Codec]) -> Result<(), Errno> {
    let corbctl = az.regs.read(reg::CORBCTL);
    if corbctl & HDA_CORBCTL_CORBRUN != 0 {
        // power off all codecs
        let link = LockedLink(az);
        for codec in codecs {
            if codec.audiofunc < 0 {
                continue;
            }
            let _ = azalia_comresp(
                &link,
                codec,
                codec.audiofunc,
                CORB_SET_POWER_STATE,
                CORB_PS_D3,
            );
        }

        az.regs.write(reg::CORBCTL, corbctl & !HDA_CORBCTL_CORBRUN);
        if !azalia_poll(|| az.regs.read(reg::CORBCTL) & HDA_CORBCTL_CORBRUN == 0) {
            // CORB is running
            return Err(Errno::EBUSY);
        }
    }
    Ok(())
}

/// `azalia_init_corb`: the CORB halted, made on the first init (no lock held, then given to
/// the rings), its address and size written, its read pointer reset and its write pointer
/// cleared, and started.
pub fn azalia_init_corb(az: &AzaliaCore, s: &mut Soft, resuming: bool) -> Result<(), Errno> {
    azalia_halt_corb(az, &s.codecs)?;

    if !resuming {
        let caps = az.caps();
        let corb =
            azalia_alloc_dmamem(az, caps.corb_entries as usize * size_of::<CorbEntry>(), 128)
                .inspect_err(|_| {
                    printf(format_args!("{}: can't allocate CORB buffer\n", az.xname()));
                })?;
        s.corb_addr = corb.seg().addr;
        let old = {
            let mut lk = AUDIO_LOCK.lock();
            let r = az.rings.get_mut(&mut lk);
            r.corb_entries = caps.corb_entries;
            r.corb.replace(corb)
        };
        drop(old);
    }

    az.regs.write(reg::CORBLBASE, s.corb_addr as u32);
    az.regs.write(reg::CORBUBASE, ptr_upper32(s.corb_addr));
    az.regs.write(reg::CORBSIZE, az.caps().corbsize);

    // reset CORBRP
    let corbrp = az.regs.read(reg::CORBRP);
    az.regs.write(reg::CORBRP, corbrp | HDA_CORBRP_CORBRPRST);
    az.regs.write(reg::CORBRP, corbrp & !HDA_CORBRP_CORBRPRST);
    if !azalia_poll(|| az.regs.read(reg::CORBRP) & HDA_CORBRP_CORBRPRST == 0) {
        // CORBRP reset failure
        return Err(Errno::EIO);
    }

    // clear CORBWP
    let corbwp = az.regs.read(reg::CORBWP);
    az.regs.write(reg::CORBWP, corbwp & !HDA_CORBWP_CORBWP);

    // Run!
    let corbctl = az.regs.read(reg::CORBCTL);
    az.regs.write(reg::CORBCTL, corbctl | HDA_CORBCTL_CORBRUN);
    Ok(())
}

/// `azalia_halt_rirb`: the RIRB's DMA stopped; `EBUSY` when it does not stop.
pub fn azalia_halt_rirb(az: &AzaliaCore) -> Result<(), Errno> {
    let rirbctl = az.regs.read(reg::RIRBCTL);
    if rirbctl & HDA_RIRBCTL_RIRBDMAEN != 0 {
        az.regs
            .write(reg::RIRBCTL, rirbctl & !HDA_RIRBCTL_RIRBDMAEN);
        if !azalia_poll(|| az.regs.read(reg::RIRBCTL) & HDA_RIRBCTL_RIRBDMAEN == 0) {
            // RIRB is running
            return Err(Errno::EBUSY);
        }
    }
    Ok(())
}

/// `azalia_init_rirb`: the RIRB halted, made with the unsolicited response queue on the
/// first init (no lock held), its address and size written and its write pointer reset;
/// then, under `AUDIO_LOCK` with the new rings, the read pointer taken from the controller
/// and the queue emptied; a response per interrupt, and started.
pub fn azalia_init_rirb(az: &AzaliaCore, s: &mut Soft, resuming: bool) -> Result<(), Errno> {
    azalia_halt_rirb(az)?;

    let caps = az.caps();
    let mut made = None;
    if !resuming {
        let rirb =
            azalia_alloc_dmamem(az, caps.rirb_entries as usize * size_of::<RirbEntry>(), 128)
                .inspect_err(|_| {
                    printf(format_args!("{}: can't allocate RIRB buffer\n", az.xname()));
                })?;

        // setup the unsolicited response queue
        let Some(unsolq) = MArray::new(M_DEVBUF, M_NOWAIT, UNSOLQ_SIZE, |_| RirbEntry::default())
        else {
            // can't allocate unsolicited response queue
            return Err(Errno::ENOMEM);
        };
        s.rirb_addr = rirb.seg().addr;
        made = Some((rirb, unsolq));
    }

    let old = {
        let mut lk = AUDIO_LOCK.lock();
        let r = az.rings.get_mut(&mut lk);
        let old = made.map(|(rirb, unsolq)| {
            r.rirb_entries = caps.rirb_entries;
            (r.rirb.replace(rirb), r.unsolq.replace(unsolq))
        });

        az.regs.write(reg::RIRBLBASE, s.rirb_addr as u32);
        az.regs.write(reg::RIRBUBASE, ptr_upper32(s.rirb_addr));
        az.regs.write(reg::RIRBSIZE, caps.rirbsize);

        // reset the write pointer
        let rirbwp = az.regs.read(reg::RIRBWP);
        az.regs.write(reg::RIRBWP, rirbwp | HDA_RIRBWP_RIRBWPRST);

        // clear the read pointer
        r.rirb_rp = u32::from(az.regs.read(reg::RIRBWP) & HDA_RIRBWP_RIRBWP);
        r.unsolq_rp = 0;
        r.unsolq_wp = 0;
        old
    };
    drop(old);

    az.regs.write(reg::RINTCNT, 1);

    // Run!
    let rirbctl = az.regs.read(reg::RIRBCTL);
    az.regs.write(
        reg::RIRBCTL,
        rirbctl | HDA_RIRBCTL_RIRBDMAEN | HDA_RIRBCTL_RINTCTL,
    );
    if !azalia_poll(|| az.regs.read(reg::RIRBCTL) & HDA_RIRBCTL_RIRBDMAEN != 0) {
        // RIRB is not running
        return Err(Errno::EBUSY);
    }

    Ok(())
}

impl HdaLink for LockedLink<'_> {
    /// `azalia_comresp`, the controller's side: the command and its answer under
    /// `AUDIO_LOCK`.
    fn comresp(&self, caddr: i32, nid: NidT, control: u32, param: u32) -> Result<u32, Errno> {
        let az = self.0;
        let mut lk = AUDIO_LOCK.lock();
        let r = az.rings.get_mut(&mut lk);
        azalia_set_command(az, r, caddr, nid, control, param)?;
        azalia_get_response(az, r)
    }

    fn xname(&self) -> &str {
        self.0.xname
    }

    fn subid(&self) -> u32 {
        self.0.subid
    }
}

/// `azalia_set_command`: verb `control` with `param` for node `nid` of the codec at
/// `caddr`, written into the CORB's next entry.
fn azalia_set_command(
    az: &AzaliaCore,
    r: &mut Rings,
    caddr: i32,
    nid: NidT,
    control: u32,
    param: u32,
) -> Result<(), Errno> {
    if az.regs.read(reg::CORBCTL) & HDA_CORBCTL_CORBRUN == 0 {
        printf(format_args!("{}: CORB is not running.\n", az.xname()));
        return Err(Errno::EIO);
    }
    let verb = ((caddr as u32) << 28) | ((nid as u32) << 20) | (control << 8) | param;
    let corbwp = az.regs.read(reg::CORBWP);
    let mut wp = u32::from(corbwp & HDA_CORBWP_CORBWP) + 1;
    if wp >= r.corb_entries {
        wp = 0;
    }
    let corb = r.corb.as_mut().ok_or(Errno::EIO)?;
    corb.write::<u32>(wp as usize * size_of::<CorbEntry>(), verb.to_le());

    az.regs
        .write(reg::CORBWP, (corbwp & !HDA_CORBWP_CORBWP) | wp as u16);

    Ok(())
}

/// `azalia_get_response`: the next solicited response, the unsolicited ones before it
/// queued; `ETIMEDOUT` after 5000 polls of 10 us.
fn azalia_get_response(az: &AzaliaCore, r: &mut Rings) -> Result<u32, Errno> {
    if az.regs.read(reg::RIRBCTL) & HDA_RIRBCTL_RIRBDMAEN == 0 {
        printf(format_args!("{}: RIRB is not running.\n", az.xname()));
        return Err(Errno::EIO);
    }

    let mut i = 5000;
    loop {
        while i > 0 {
            let wp = u32::from(az.regs.read(reg::RIRBWP) & HDA_RIRBWP_RIRBWP);
            // a pointer at or past the ring's end is no answer: the poll times out (the C
            // takes it and reads the ring past its end or loops; provisional row 1012)
            if r.rirb_rp != wp && wp < r.rirb_entries {
                break;
            }
            delay(10);
            i -= 1;
        }
        if i == 0 {
            // RIRB time out
            return Err(Errno::ETIMEDOUT);
        }
        r.rirb_rp += 1;
        if r.rirb_rp >= r.rirb_entries {
            r.rirb_rp = 0;
        }
        let e = r.rirb_entry(r.rirb_rp).ok_or(Errno::EIO)?;
        if e.resp_ex & RIRB_RESP_UNSOL != 0 {
            r.unsol_put(e);
        } else {
            // QEMU's intel-hda fetches no further command while RINTCNT responses wait for
            // RIRBSTS.RINTFL to be acknowledged, which only the interrupt handler does, and
            // the handler cannot run during autoconf (IPL_HIGH) or while a CPU holds
            // AUDIO_LOCK in here: its RIRB work is done now, as it would next (LZ's
            // deviation, kept).
            if az.regs.read(reg::RIRBCTL) & HDA_RIRBCTL_RINTCTL != 0
                && az.regs.read(reg::RIRBSTS) & HDA_RIRBSTS_RINTFL != 0
            {
                azalia_rirb_intr(az, r);
            }
            return Ok(e.resp);
        }
    }
}

/// `azalia_rirb_kick_unsol_events`: the `unsol_to` timeout. The queued unsolicited
/// responses, popped one per short hold of `AUDIO_LOCK`, each handled under the codec lock
/// when it is the codec in use's (the codec lock replaces the C's `unsolq_kick`).
fn azalia_rirb_kick_unsol_events(arg: &AnyArc) {
    let Some(az) = arg.downcast_ref::<AzaliaCore>() else {
        return;
    };
    // Nothing queued, nothing to do: the codec lock is not taken, so a member's own verbs,
    // whose answers pass through `azalia_rirb_intr`, do not make this timeout wait for that
    // member on another CPU.
    {
        let mut lk = AUDIO_LOCK.lock();
        if !az.rings.get_mut(&mut lk).unsol_pending() {
            return;
        }
    }
    let link = LockedLink(az);
    let mut s = az.soft.lock();
    loop {
        let e = {
            let mut lk = AUDIO_LOCK.lock();
            az.rings.get_mut(&mut lk).unsol_pop()
        };
        let Some(e) = e else {
            break;
        };
        let addr = rirb_resp_codec(e.resp_ex) as i32;
        let tag = rirb_unsol_tag(e.resp) as i32;

        // We only care about events on the using codec.
        if let Some(codec) = s.cur()
            && codec.address == addr
        {
            let _ = azalia_unsol_event(&link, codec, tag);
        }
    }
}

/// `azalia_rirb_intr`: the responses the controller wrote since the last read; the
/// unsolicited ones queued for the timeout, which is armed while the queue holds one, the
/// solicited ones dropped; the status acknowledged.
fn azalia_rirb_intr(az: &AzaliaCore, r: &mut Rings) {
    let rirbsts = az.regs.read(reg::RIRBSTS);

    let wp = u32::from(az.regs.read(reg::RIRBWP) & HDA_RIRBWP_RIRBWP);
    // A pointer at or past the ring's entries is not walked: `rirb_rp` wraps below them and
    // would never reach it, and the C spins here at IPL_AUDIO (provisional row 1012). The
    // rest (the timeout for what already waits, the acknowledgement) is done as for any.
    while wp < r.rirb_entries && r.rirb_rp != wp {
        r.rirb_rp += 1;
        if r.rirb_rp >= r.rirb_entries {
            r.rirb_rp = 0;
        }
        match r.rirb_entry(r.rirb_rp) {
            Some(e) if e.resp_ex & RIRB_RESP_UNSOL != 0 => r.unsol_put(e),
            // dropped solicited response
            Some(_) => {}
            // the rings are gone (detach)
            None => break,
        }
    }
    // Armed only when a response waits (the C arms it on every interrupt, so every verb's
    // answer through the QEMU workaround above armed it too); one queued by
    // `azalia_get_response` waits for the next interrupt, as in the C.
    if r.unsol_pending() {
        let _ = az.unsol_to.as_pin().add_msec(1);
    }

    az.regs.write(
        reg::RIRBSTS,
        rirbsts | HDA_RIRBSTS_RIRBOIS | HDA_RIRBSTS_RINTFL,
    );
}

/// `azalia_alloc_dmamem`: `size` bytes of coherent DMA memory aligned to `align`, one
/// segment, without sleeping; `EIO` (the C's -1) when the controller cannot reach the
/// segment (above 4 GB without `ok64`).
pub fn azalia_alloc_dmamem(az: &AzaliaCore, size: usize, align: usize) -> Result<DmaBuf, Errno> {
    let req = DmaReq {
        size,
        align,
        nowait: true,
        coherent: true,
        ..DmaReq::default()
    };
    let buf = DmaBuf::alloc(az.dmat.memory(), &req)?;
    if !az.caps().ok64 && ptr_upper32(buf.seg().addr) != 0 {
        return Err(Errno::EIO);
    }
    Ok(buf)
}

/// `azalia_suspend`: interrupts off, unsolicited responses off, the CORB and the RIRB
/// halted; if one does not stop, what was stopped started again and unsolicited responses
/// back on.
pub fn azalia_suspend(az: &AzaliaCore) -> Result<(), Errno> {
    if az.detached.load(Ordering::Relaxed) != 0 {
        return Ok(());
    }

    // stop interrupts and clear status registers
    azalia_quiesce(az);
    let _ = az.regs.read(reg::INTSTS);

    // disable unsolicited responses
    let gctl = az.regs.read(reg::GCTL);
    az.regs.write(reg::GCTL, gctl & !HDA_GCTL_UNSOL);

    az.unsol_to.del();

    // azalia_halt_{corb,rirb}() only fail if the {CORB,RIRB} can't be stopped and
    // azalia_init_{corb,rirb}(), which starts the {CORB,RIRB}, first calls
    // azalia_halt_{corb,rirb}(). If halt fails, don't try to restart.
    let mut s = az.soft.lock();
    let err = match azalia_halt_corb(az, &s.codecs) {
        Err(e) => Err(e),
        Ok(()) => azalia_halt_rirb(az).inspect_err(|_| {
            let _ = azalia_init_corb(az, &mut s, true);
        }),
    };
    drop(s);
    if let Err(e) = err {
        let gctl = az.regs.read(reg::GCTL);
        az.regs.write(reg::GCTL, gctl | HDA_GCTL_UNSOL);
        return Err(e);
    }

    // stop interrupts and clear status registers
    azalia_quiesce(az);

    Ok(())
}

/// The interrupts stopped and the status registers cleared (`DVACT_QUIESCE`,
/// `azalia_suspend`, a soft detach).
fn azalia_quiesce(az: &AzaliaCore) {
    az.regs.write(reg::INTCTL, 0);
    az.regs.write(reg::STATESTS, HDA_STATESTS_SDIWAKE);
    az.regs
        .write(reg::RIRBSTS, HDA_RIRBSTS_RINTFL | HDA_RIRBSTS_RIRBOIS);
}

/// `azalia_comresp`, the codec's side: verb `control` with `param` to node `nid` of `codec`,
/// through the controller `az`, and the codec's answer.
pub fn azalia_comresp(
    az: &dyn HdaLink,
    codec: &Codec,
    nid: NidT,
    control: u32,
    param: u32,
) -> Result<u32, Errno> {
    az.comresp(codec.address, nid, control, param)
}

/// `azalia_resume_codec`: power the codec's nodes up again and redo the pin setup and
/// quirks.
pub fn azalia_resume_codec(az: &dyn HdaLink, this: &mut Codec) -> Result<(), Errno> {
    // An error is only reported under AZALIA_DEBUG.
    let _ = azalia_comresp(az, this, this.audiofunc, CORB_SET_POWER_STATE, CORB_PS_D0);
    delay(100);

    if this.qrks & AZ_QRK_DOLBY_ATMOS != 0 {
        azalia_codec_init_dolby_atmos(az, this);
    }

    for i in this.widgets() {
        let (widgetcap, type_, nid) = {
            let w = this.wi(i);
            (w.widgetcap, w.type_, w.nid)
        };
        if widgetcap & COP_AWCAP_POWER != 0 {
            let _ = azalia_comresp(az, this, nid, CORB_SET_POWER_STATE, CORB_PS_D0);
            delay(100);
        }
        if type_ == COP_AWTYPE_PIN_COMPLEX {
            let _ = azalia_widget_init_pin(az, this, i);
        }
        if this.qrks & AZ_QRK_WID_MASK != 0 {
            let _ = azalia_codec_widget_quirks(az, this, nid);
        }
    }

    if this.qrks & AZ_QRK_GPIO_MASK != 0 {
        azalia_codec_gpio_quirks(az, this)?;
    }

    Ok(())
}

/// `azalia_resume`: the PCI setup and the subsystem ID again, the controller initialised,
/// unsolicited responses on, and the codec in use powered up with its unsolicited events,
/// under the codec lock.
pub fn azalia_resume(az: &AzaliaCore) -> Result<(), Errno> {
    if az.detached.load(Ordering::Relaxed) != 0 {
        return Ok(());
    }

    azalia_configure_pci(az);

    // is this necessary?
    az.pc.conf_write(az.tag, PCI_SUBSYS_ID_REG, az.subid);

    let mut s = az.soft.lock();
    azalia_init(az, &mut s, true)?;

    // enable unsolicited responses on the controller
    let gctl = az.regs.read(reg::GCTL);
    az.regs.write(reg::GCTL, gctl | HDA_GCTL_UNSOL);

    let link = LockedLink(az);
    if let Some(codec) = s.cur() {
        azalia_resume_codec(&link, codec)?;
        azalia_codec_enable_unsol(&link, codec)?;
    }

    Ok(())
}

// HDA codec functions
// ================================================================

/// `azalia_codec_init`: identify the codec, walk its audio function's widgets, choose
/// converters and pins, and build the formats, volume groups and mixer.
pub fn azalia_codec_init(az: &dyn HdaLink, this: &mut Codec) -> Result<(), Errno> {
    // codec vendor/device/revision
    let _rev = azalia_comresp(az, this, CORB_NID_ROOT, CORB_GET_PARAMETER, COP_REVISION_ID)?;
    let id = azalia_comresp(az, this, CORB_NID_ROOT, CORB_GET_PARAMETER, COP_VENDOR_ID)?;
    this.vid = id;
    this.subid = az.subid();
    let _ = azalia_codec_init_vtbl(this);

    // identify function nodes
    let result = azalia_comresp(
        az,
        this,
        CORB_NID_ROOT,
        CORB_GET_PARAMETER,
        COP_SUBORDINATE_NODE_COUNT,
    )?;
    this.nfunctions = cop_nsubnodes(result) as i32;
    if cop_nsubnodes(result) == 0 {
        // No function groups
        return Err(Errno::EIO);
    }
    // iterate function nodes and find an audio function
    let n = cop_start_nid(result) as NidT;
    this.audiofunc = -1;
    for i in 0..this.nfunctions {
        let Ok(result) =
            azalia_comresp(az, this, n + i, CORB_GET_PARAMETER, COP_FUNCTION_GROUP_TYPE)
        else {
            continue;
        };
        if cop_ftype(result) == COP_FTYPE_AUDIO {
            this.audiofunc = n + i;
            break; // XXX multiple audio functions?
        }
    }
    if this.audiofunc < 0 {
        // No audio function groups
        return Err(Errno::EIO);
    }
    let af = this.audiofunc;

    // power the audio function
    let _ = azalia_comresp(az, this, af, CORB_SET_POWER_STATE, CORB_PS_D0);
    delay(100);

    // check widgets in the audio function
    let mut result = azalia_comresp(az, this, af, CORB_GET_PARAMETER, COP_SUBORDINATE_NODE_COUNT)?;
    this.wstart = cop_start_nid(result) as NidT;
    this.wend = this.wstart + cop_nsubnodes(result) as NidT;
    // The audio function is a node of `w[]` too (its formats, amplifiers and name): one
    // past the widgets is refused with the C's message for a bad start (provisional row
    // 1000; the C writes past the array).
    if this.wstart < 2 || af >= this.wend {
        printf(format_args!("{}: invalid node structure\n", az.xname()));
        return Err(Errno::EIO);
    }
    let mut w: Vec<Widget> = Vec::new();
    if w.try_reserve_exact(this.wend as usize).is_err() {
        printf(format_args!("{}: out of memory\n", az.xname()));
        return Err(Errno::ENOMEM);
    }
    w.resize_with(this.wend as usize, Widget::new);
    this.w = w;

    if this.qrks & AZ_QRK_DOLBY_ATMOS != 0 {
        azalia_codec_init_dolby_atmos(az, this);
    }

    // query the base parameters; as in C, a failed query leaves `result` as it was
    if let Ok(r) = azalia_comresp(az, this, af, CORB_GET_PARAMETER, COP_STREAM_FORMATS) {
        result = r;
    }
    if let Some(widget) = this.wi_mut(af) {
        widget.d.audio.encodings = result;
    }
    if let Ok(r) = azalia_comresp(az, this, af, CORB_GET_PARAMETER, COP_PCM) {
        result = r;
    }
    if let Some(widget) = this.wi_mut(af) {
        widget.d.audio.bits_rates = result;
    }
    if let Ok(r) = azalia_comresp(az, this, af, CORB_GET_PARAMETER, COP_INPUT_AMPCAP) {
        result = r;
    }
    if let Some(widget) = this.wi_mut(af) {
        widget.inamp_cap = result;
    }
    if let Ok(r) = azalia_comresp(az, this, af, CORB_GET_PARAMETER, COP_OUTPUT_AMPCAP) {
        result = r;
    }
    if let Some(widget) = this.wi_mut(af) {
        widget.outamp_cap = result;
    }

    if let Some(widget) = this.wi_mut(CORB_NID_ROOT) {
        strlcpy(&mut widget.name, b"root");
    }
    if let Some(widget) = this.wi_mut(af) {
        strlcpy(&mut widget.name, b"hdaudio");
        widget.enable = true;
    }

    for i in this.widgets() {
        azalia_widget_init(az, this, i)?;
        azalia_widget_init_connection(az, this, i)?;

        if this.qrks & AZ_QRK_WID_MASK != 0 {
            let _ = azalia_codec_widget_quirks(az, this, i);
        }
    }

    this.na_dacs = 0;
    this.na_dacs_d = 0;
    this.na_adcs = 0;
    this.na_adcs_d = 0;
    this.speaker = -1;
    this.speaker2 = -1;
    this.spkr_dac = -1;
    this.fhp = -1;
    this.fhp_dac = -1;
    this.mic = -1;
    this.mic_adc = -1;
    this.nsense_pins = 0;
    this.nout_jacks = 0;
    let mut nspdif = 0;
    let mut nhdmi = 0;
    for i in this.widgets() {
        let w = this.wi(i);
        if !w.enable {
            continue;
        }

        match w.type_ {
            COP_AWTYPE_AUDIO_MIXER | COP_AWTYPE_AUDIO_SELECTOR => {
                if !azalia_widget_check_conn(this, i, 0)
                    && let Some(widget) = this.wi_mut(i)
                {
                    widget.enable = false;
                }
            }

            COP_AWTYPE_AUDIO_OUTPUT => {
                if w.widgetcap & COP_AWCAP_DIGITAL == 0 {
                    if (this.na_dacs as usize) < HDA_MAX_CHANNELS {
                        this.a_dacs[this.na_dacs as usize] = i;
                        this.na_dacs += 1;
                    }
                } else if (this.na_dacs_d as usize) < HDA_MAX_CHANNELS {
                    this.a_dacs_d[this.na_dacs_d as usize] = i;
                    this.na_dacs_d += 1;
                }
            }

            COP_AWTYPE_AUDIO_INPUT => {
                if w.widgetcap & COP_AWCAP_DIGITAL == 0 {
                    if (this.na_adcs as usize) < HDA_MAX_CHANNELS {
                        this.a_adcs[this.na_adcs as usize] = i;
                        this.na_adcs += 1;
                    }
                } else if (this.na_adcs_d as usize) < HDA_MAX_CHANNELS {
                    this.a_adcs_d[this.na_adcs_d as usize] = i;
                    this.na_adcs_d += 1;
                }
            }

            COP_AWTYPE_PIN_COMPLEX => {
                let pin = w.d.pin;
                match corb_cd_port(pin.config) {
                    CORB_CD_FIXED => match pin.device {
                        CORB_CD_SPEAKER => {
                            if this.speaker == -1 {
                                this.speaker = i;
                            } else {
                                let sp = this.wi(this.speaker).d.pin;
                                if pin.association < sp.association
                                    || (pin.association == sp.association
                                        && pin.sequence < sp.sequence)
                                {
                                    this.speaker2 = this.speaker;
                                    this.speaker = i;
                                } else {
                                    this.speaker2 = i;
                                }
                            }
                            if this.speaker == i {
                                this.spkr_dac = azalia_codec_find_defdac(this, i, 0);
                            }
                        }
                        CORB_CD_MICIN => {
                            this.mic = i;
                            this.mic_adc = azalia_codec_find_defadc(this, i, 0);
                        }
                        _ => {}
                    },
                    CORB_CD_JACK => {
                        if pin.device == CORB_CD_LINEOUT {
                            this.nout_jacks += 1;
                        } else if pin.device == CORB_CD_HEADPHONE
                            && corb_cd_loc_geo(pin.config) == CORB_CD_FRONT
                        {
                            this.fhp = i;
                            this.fhp_dac = azalia_codec_find_defdac(this, i, 0);
                        }
                        if (this.nsense_pins as usize) < HDA_MAX_SENSE_PINS
                            && pin.cap & COP_PINCAP_PRESENCE != 0
                        {
                            // check override bit
                            if let Ok(result) =
                                azalia_comresp(az, this, i, CORB_GET_CONFIGURATION_DEFAULT, 0)
                                && corb_cd_misc(result) & CORB_CD_PRESENCEOV == 0
                            {
                                this.sense_pins[this.nsense_pins as usize] = i;
                                this.nsense_pins += 1;
                            }
                        }
                    }
                    _ => {}
                }
                if pin.device == CORB_CD_DIGITALOUT && pin.cap & COP_PINCAP_HDMI != 0 {
                    nhdmi += 1;
                } else if pin.device == CORB_CD_SPDIFOUT || pin.device == CORB_CD_SPDIFIN {
                    nspdif += 1;
                }
            }
            _ => {}
        }
    }
    this.codec_type = AZ_CODEC_TYPE_ANALOG;
    if this.na_dacs == 0 && this.na_adcs == 0 {
        this.codec_type = AZ_CODEC_TYPE_DIGITAL;
        if nspdif == 0 && nhdmi > 0 {
            this.codec_type = AZ_CODEC_TYPE_HDMI;
        }
    }

    // make sure built-in mic is connected to an adc
    if this.mic != -1 && this.mic_adc == -1 {
        // A failure is only reported under AZALIA_DEBUG.
        let _ = azalia_codec_select_micadc(az, this);
    }

    azalia_codec_sort_pins(this)?;

    azalia_codec_find_inputmixer(this)?;

    // If the codec can do multichannel, select different DACs for the multichannel jack
    // group. Also be sure to keep track of which DAC the front headphone is connected to.
    if this.na_dacs >= 3 && this.nopins() >= 3 {
        azalia_codec_select_dacs(az, this)?;
    }

    azalia_codec_select_spkrdac(az, this)?;

    azalia_init_dacgroup(this)?;

    azalia_widget_label_widgets(this)?;

    azalia_codec_construct_format(az, this, 0, 0)?;

    azalia_codec_init_volgroups(az, this)?;

    if this.qrks & AZ_QRK_GPIO_MASK != 0 {
        azalia_codec_gpio_quirks(az, this)?;
    }

    azalia_mixer_init(az, this)?;

    Ok(())
}

/// `azalia_codec_find_inputmixer`: a mixer that takes an input pin and feeds both an
/// output pin and an ADC.
pub fn azalia_codec_find_inputmixer(this: &mut Codec) -> Result<(), Errno> {
    this.input_mixer = -1;

    for i in this.widgets() {
        let w = this.wi(i);
        if w.type_ != COP_AWTYPE_AUDIO_MIXER {
            continue;
        }

        // can input from a pin
        if !this
            .ipins
            .iter()
            .any(|p| azalia_codec_fnode(this, p.nid, w.nid, 0) != -1)
        {
            continue;
        }

        // can output to a pin
        if !this
            .opins
            .iter()
            .any(|p| azalia_codec_fnode(this, w.nid, p.nid, 0) != -1)
        {
            continue;
        }

        // can output to an ADC
        if !this.a_adcs[..this.na_adcs as usize]
            .iter()
            .any(|&adc| azalia_codec_fnode(this, w.nid, adc, 0) != -1)
        {
            continue;
        }

        this.input_mixer = i;
        break;
    }
    Ok(())
}

/// `azalia_codec_select_micadc`: route the built-in mic to an ADC through the selectors.
pub fn azalia_codec_select_micadc(az: &dyn HdaLink, this: &mut Codec) -> Result<(), Errno> {
    let nadcs = this.na_adcs as usize;
    let Some(conv) = this.a_adcs[..nadcs]
        .iter()
        .copied()
        .find(|&adc| azalia_codec_fnode(this, this.mic, adc, 0) >= 0)
    else {
        return Err(Errno::EIO);
    };

    let mut w = conv;
    for j in 0..10 {
        let nconn = this.wi(w).connections.len();
        let mut i = 0;
        while i < nconn {
            let c = this.wi(w).connections[i];
            if azalia_widget_enabled(this, c) && azalia_codec_fnode(this, this.mic, c, j + 1) >= 0 {
                break;
            }
            i += 1;
        }
        if i >= nconn {
            return Err(Errno::EIO);
        }
        let nid = this.wi(w).nid;
        azalia_comresp(az, this, nid, CORB_SET_CONNECTION_SELECT_CONTROL, i as u32)?;
        if let Some(widget) = this.wi_mut(w) {
            widget.selected = i as i32;
        }
        let c = this.wi(w).connections[i];
        if c == this.mic {
            this.mic_adc = conv;
            return Ok(());
        }
        w = c;
    }
    Err(Errno::EIO)
}

/// The C's insertion of the pins found by `azalia_codec_sort_pins` into a new array,
/// ordered by `prio` (equal priorities keep their order). A port helper.
fn azalia_sorted_pins(pins: &[IoPin]) -> Result<Vec<IoPin>, Errno> {
    let mut sorted: Vec<IoPin> = Vec::new();
    sorted
        .try_reserve_exact(pins.len())
        .map_err(|_| Errno::ENOMEM)?;
    for pin in pins {
        let j = sorted
            .iter()
            .position(|p| p.prio > pin.prio)
            .unwrap_or(sorted.len());
        sorted.insert(j, *pin);
    }
    Ok(sorted)
}

/// `azalia_codec_sort_pins`: the analog and digital output and input pins with their
/// default converters, by priority.
pub fn azalia_codec_sort_pins(this: &mut Codec) -> Result<(), Errno> {
    let mut opins = [IoPin::default(); MAX_PINS];
    let mut opins_d = [IoPin::default(); MAX_PINS];
    let mut ipins = [IoPin::default(); MAX_PINS];
    let mut ipins_d = [IoPin::default(); MAX_PINS];
    let (mut nopins, mut nopins_d, mut nipins, mut nipins_d) = (0, 0, 0, 0);

    for i in this.widgets() {
        let w = this.wi(i);
        if !w.enable || w.type_ != COP_AWTYPE_PIN_COMPLEX {
            continue;
        }
        let pin = w.d.pin;
        let digital = w.widgetcap & COP_AWCAP_DIGITAL != 0;

        let mut loc = 0;
        if this.na_dacs >= 3 && this.nout_jacks < 3 {
            loc = corb_cd_loc_geo(pin.config) as i32;
        }

        let mut prio = ((pin.association << 4) | pin.sequence) as i32;

        // analog out
        if pin.cap & COP_PINCAP_OUTPUT != 0 && !digital {
            let (mut add, mut nd) = (false, 0);
            let conv = azalia_codec_find_defdac(this, w.nid, 0);
            match pin.device {
                // primary - output by default
                CORB_CD_SPEAKER if w.nid == this.speaker || w.nid == this.speaker2 => {}
                CORB_CD_SPEAKER | CORB_CD_HEADPHONE | CORB_CD_LINEOUT => add = true,
                // secondary - input by default
                CORB_CD_MICIN if w.nid == this.mic => {}
                CORB_CD_MICIN | CORB_CD_LINEIN => {
                    add = true;
                    nd = 1;
                }
                _ => {}
            }
            if add && nopins < MAX_PINS {
                prio |= (nd << 8) | (loc << 9);
                opins[nopins] = IoPin {
                    nid: w.nid,
                    conv,
                    prio,
                };
                nopins += 1;
            }
        }
        // digital out
        if pin.cap & COP_PINCAP_OUTPUT != 0 && digital {
            let conv = azalia_codec_find_defdac(this, w.nid, 0);
            if matches!(pin.device, CORB_CD_SPDIFOUT | CORB_CD_DIGITALOUT) && nopins_d < MAX_PINS {
                opins_d[nopins_d] = IoPin {
                    nid: w.nid,
                    conv,
                    prio,
                };
                nopins_d += 1;
            }
        }
        // analog in
        if pin.cap & COP_PINCAP_INPUT != 0 && !digital {
            let (mut add, mut nd) = (false, 0);
            let conv = azalia_codec_find_defadc(this, w.nid, 0);
            match pin.device {
                // primary - input by default
                CORB_CD_MICIN | CORB_CD_LINEIN => add = true,
                // secondary - output by default
                CORB_CD_SPEAKER if w.nid == this.speaker || w.nid == this.speaker2 => {}
                CORB_CD_SPEAKER | CORB_CD_HEADPHONE | CORB_CD_LINEOUT => {
                    add = true;
                    nd = 1;
                }
                _ => {}
            }
            if add && nipins < MAX_PINS {
                ipins[nipins] = IoPin {
                    nid: w.nid,
                    prio: prio | (nd << 8),
                    conv,
                };
                nipins += 1;
            }
        }
        // digital in
        if pin.cap & COP_PINCAP_INPUT != 0 && digital {
            let conv = azalia_codec_find_defadc(this, w.nid, 0);
            if matches!(
                pin.device,
                CORB_CD_SPDIFIN | CORB_CD_DIGITALIN | CORB_CD_MICIN
            ) && nipins_d < MAX_PINS
            {
                ipins_d[nipins_d] = IoPin {
                    nid: w.nid,
                    prio,
                    conv,
                };
                nipins_d += 1;
            }
        }
    }

    this.opins = azalia_sorted_pins(&opins[..nopins])?;
    this.opins_d = azalia_sorted_pins(&opins_d[..nopins_d])?;
    this.ipins = azalia_sorted_pins(&ipins[..nipins])?;
    this.ipins_d = azalia_sorted_pins(&ipins_d[..nipins_d])?;

    Ok(())
}

/// `azalia_codec_select_dacs`: give the output pins of a multichannel codec different
/// DACs where their selectors allow.
pub fn azalia_codec_select_dacs(az: &dyn HdaLink, this: &mut Codec) -> Result<(), Errno> {
    let na_dacs = this.na_dacs as usize;
    let mut convs: Vec<NidT> = Vec::new();
    convs
        .try_reserve_exact(na_dacs)
        .map_err(|_| Errno::ENOMEM)?;

    let mut err = Ok(());
    for i in 0..this.opins.len() {
        let w = this.opins[i].nid;

        let mut conv = this.opins[i].conv;
        if convs.contains(&conv) {
            // find a different dac
            conv = -1;
            let nconn = this.wi(w).connections.len();
            let mut j = 0;
            while j < nconn {
                let c = this.wi(w).connections[j];
                if azalia_widget_enabled(this, c) {
                    conv = azalia_codec_find_defdac(this, c, 1);
                    if conv != -1 && !convs.contains(&conv) {
                        break;
                    }
                }
                j += 1;
            }
            if j < nconn && conv != -1 {
                let nid = this.wi(w).nid;
                if let Err(e) =
                    azalia_comresp(az, this, nid, CORB_SET_CONNECTION_SELECT_CONTROL, j as u32)
                {
                    err = Err(e);
                    break;
                }
                if let Some(widget) = this.wi_mut(w) {
                    widget.selected = j as i32;
                }
                this.opins[i].conv = conv;
                if nid == this.fhp {
                    this.fhp_dac = conv;
                }
                convs.push(conv);
                if convs.len() >= na_dacs {
                    break;
                }
            }
        } else {
            convs.push(conv);
            if this.wi(w).nid == this.fhp {
                this.fhp_dac = conv;
            }
            if convs.len() >= na_dacs {
                break;
            }
        }
    }

    err
}

/// `azalia_codec_select_spkrdac`: connect the speaker to a DAC that no other output pin is
/// connected to by default. If that is not possible, connect to a DAC other than the one
/// the first output pin is connected to.
pub fn azalia_codec_select_spkrdac(az: &dyn HdaLink, this: &mut Codec) -> Result<(), Errno> {
    let mut convs = [0 as NidT; HDA_MAX_CHANNELS];
    let mut nconv = 0;
    let mut fspkr = false;
    for i in 0..this.opins.len() {
        let conv = this.opins[i].conv;
        if !convs[..nconv].contains(&conv) {
            if conv == this.spkr_dac {
                fspkr = true;
            }
            convs[nconv] = conv;
            nconv += 1;
            if nconv as i32 == this.na_dacs {
                break;
            }
        }
    }

    if fspkr {
        let mut conn: i32 = -1;
        let mut conv: NidT = -1;
        let mut w = this.speaker;
        let nconn = this.wi(w).connections.len();
        let mut i = 0;
        while i < nconn {
            conv = azalia_codec_find_defdac(this, this.wi(w).connections[i], 1);
            if !convs[..nconv].contains(&conv) {
                break;
            }
            i += 1;
        }
        if i < nconn {
            conn = i as i32;
        } else {
            // Couldn't get a unique DAC. Try to get a different DAC than the first pin's
            // DAC.
            if this.spkr_dac == this.opins[0].conv {
                // If the speaker connection can't be changed, change the first pin's
                // connection.
                if this.wi(w).connections.len() == 1 {
                    w = this.opins[0].nid;
                }
                for j in 0..this.wi(w).connections.len() {
                    conv = azalia_codec_find_defdac(this, this.wi(w).connections[j], 1);
                    if conv != this.opins[0].conv {
                        conn = j as i32;
                        break;
                    }
                }
            }
        }
        if conn != -1 && conv != -1 {
            let nid = this.wi(w).nid;
            azalia_comresp(
                az,
                this,
                nid,
                CORB_SET_CONNECTION_SELECT_CONTROL,
                conn as u32,
            )?;
            if let Some(widget) = this.wi_mut(w) {
                widget.selected = conn;
            }
            if nid == this.speaker {
                this.spkr_dac = conv;
            } else {
                this.opins[0].conv = conv;
            }
        }
    }

    // If there is a speaker2, try to connect it to spkr_dac.
    if this.speaker2 != -1 {
        let mut conn: i32 = -1;
        let w = this.speaker2;
        for i in 0..this.wi(w).connections.len() {
            let conv = azalia_codec_find_defdac(this, this.wi(w).connections[i], 1);
            if this.qrks & AZ_QRK_ROUTE_SPKR2_DAC != 0 {
                if conv != this.spkr_dac {
                    conn = i as i32;
                    break;
                }
            } else if conv == this.spkr_dac {
                conn = i as i32;
                break;
            }
        }
        if conn != -1 {
            let nid = this.wi(w).nid;
            azalia_comresp(
                az,
                this,
                nid,
                CORB_SET_CONNECTION_SELECT_CONTROL,
                conn as u32,
            )?;
            if let Some(widget) = this.wi_mut(w) {
                widget.selected = conn;
            }
        }
    }

    Ok(())
}

/// The connection a selector or pin uses by default, `w->connections[w->selected]`, under
/// the C's guard `w->selected >= 0 && w->selected < sizeof(w->connections)` (the size of a
/// pointer); an index past the list is `None` here where the C reads past the array. A port
/// helper.
fn azalia_selected_conn(w: &Widget) -> Option<NidT> {
    if w.selected >= 0 && (w.selected as usize) < size_of::<*const NidT>() {
        w.connections.get(w.selected as usize).copied()
    } else {
        None
    }
}

/// `azalia_codec_find_defdac`: the DAC that widget `index` plays from by default, -1 for
/// none.
pub fn azalia_codec_find_defdac(this: &Codec, mut index: i32, mut depth: i32) -> i32 {
    let w = this.wi(index);
    if !w.enable {
        return -1;
    }

    if w.type_ == COP_AWTYPE_AUDIO_OUTPUT {
        return index;
    }

    if depth > 0
        && (w.type_ == COP_AWTYPE_PIN_COMPLEX
            || w.type_ == COP_AWTYPE_BEEP_GENERATOR
            || w.type_ == COP_AWTYPE_AUDIO_INPUT)
    {
        return -1;
    }
    depth += 1;
    if depth >= 10 {
        return -1;
    }

    if !w.connections.is_empty() {
        // by default, all mixer connections are active
        if w.type_ == COP_AWTYPE_AUDIO_MIXER {
            for &c in &w.connections {
                index = c;
                if !azalia_widget_enabled(this, index) {
                    continue;
                }
                let ret = azalia_codec_find_defdac(this, index, depth);
                if ret >= 0 {
                    return ret;
                }
            }
        // 7.3.3.2 Connection Select Control
        // If an attempt is made to Set an index value greater than the number of list
        // entries (index is equal to or greater than the Connection List Length property
        // for the widget) the behavior is not predictable.

        // negative index values are wrong too
        } else if let Some(index) = azalia_selected_conn(w)
            && valid_widget_nid(index, this)
        {
            let ret = azalia_codec_find_defdac(this, index, depth);
            if ret >= 0 {
                return ret;
            }
        }
    }

    -1
}

/// `azalia_codec_find_defadc_sub`: `index` if node `node` reaches it by default, walking
/// back from the ADC side; -1 otherwise.
pub fn azalia_codec_find_defadc_sub(this: &Codec, node: NidT, index: i32, mut depth: i32) -> i32 {
    let w = this.wi(index);
    if w.nid == node {
        return index;
    }
    // back at the beginning or a bad end
    if depth > 0
        && (w.type_ == COP_AWTYPE_PIN_COMPLEX
            || w.type_ == COP_AWTYPE_BEEP_GENERATOR
            || w.type_ == COP_AWTYPE_AUDIO_OUTPUT
            || w.type_ == COP_AWTYPE_AUDIO_INPUT)
    {
        return -1;
    }
    depth += 1;
    if depth >= 10 {
        return -1;
    }

    if !w.connections.is_empty() {
        // by default, all mixer connections are active
        if w.type_ == COP_AWTYPE_AUDIO_MIXER {
            for &c in &w.connections {
                if !azalia_widget_enabled(this, c) {
                    continue;
                }
                let ret = azalia_codec_find_defadc_sub(this, node, c, depth);
                if ret >= 0 {
                    return ret;
                }
            }
        // 7.3.3.2 Connection Select Control (see azalia_codec_find_defdac); negative index
        // values are wrong too
        } else if let Some(index) = azalia_selected_conn(w)
            && valid_widget_nid(index, this)
        {
            let ret = azalia_codec_find_defadc_sub(this, node, index, depth);
            if ret >= 0 {
                return ret;
            }
        }
    }
    -1
}

/// `azalia_codec_find_defadc`: the ADC that records widget `index` by default, -1 for
/// none.
pub fn azalia_codec_find_defadc(this: &Codec, index: i32, _depth: i32) -> i32 {
    this.a_adcs[..this.na_adcs as usize]
        .iter()
        .copied()
        .find(|&adc| azalia_codec_find_defadc_sub(this, index, adc, 0) >= 0)
        .unwrap_or(-1)
}

/// `azalia_codec_init_volgroups`: the amplifiers `outputs.master` and `record.volume`
/// drive, and which of them are on by default.
pub fn azalia_codec_init_volgroups(az: &dyn HdaLink, this: &mut Codec) -> Result<(), Errno> {
    let mut j = 0;
    this.playvols.mask = 0;
    for i in this.widgets() {
        let w = this.wi(i);
        if !w.enable {
            continue;
        }
        if w.mixer_class == AZ_CLASS_RECORD {
            continue;
        }
        if w.widgetcap & COP_AWCAP_OUTAMP == 0 {
            continue;
        }
        if cop_ampcap_numsteps(w.outamp_cap) == 0 && w.outamp_cap & COP_AMPCAP_MUTE == 0 {
            continue;
        }
        let nid = w.nid;
        this.playvols.mask |= 1 << j;
        this.playvols.slaves[j] = nid;
        j += 1;
        if j >= AZ_MAX_VOL_SLAVES {
            break;
        }
    }
    this.playvols.nslaves = j as i32;

    let defdac = this.dacs.current().conv[0];
    this.playvols.cur = 0;
    for i in 0..j {
        let w = this.wi(this.playvols.slaves[i]);
        if w.nid == this.input_mixer || w.parent == this.input_mixer || widget_channels(w) < 2 {
            continue;
        }
        // azalia_codec_find_defdac only goes 10 connections deep. Start the connection
        // depth at 7 so it doesn't go more than 3 connections deep.
        let depth = if w.type_ == COP_AWTYPE_AUDIO_MIXER || w.type_ == COP_AWTYPE_AUDIO_SELECTOR {
            7
        } else {
            0
        };
        let dac = azalia_codec_find_defdac(this, w.nid, depth);
        if dac == -1 {
            continue;
        }
        if dac != defdac && dac != this.spkr_dac && dac != this.fhp_dac {
            continue;
        }
        let cap = w.outamp_cap;
        if cap & COP_AMPCAP_MUTE != 0
            && cop_ampcap_numsteps(cap) != 0
            && w.type_ != COP_AWTYPE_BEEP_GENERATOR
        {
            if w.type_ == COP_AWTYPE_PIN_COMPLEX {
                if let Ok(result) = azalia_comresp(az, this, w.nid, CORB_GET_PIN_WIDGET_CONTROL, 0)
                    && result & CORB_PWC_OUTPUT != 0
                {
                    this.playvols.cur |= 1 << i;
                }
            } else {
                this.playvols.cur |= 1 << i;
            }
        }
    }
    if this.playvols.cur == 0 {
        for i in 0..j {
            let w = this.wi(this.playvols.slaves[i]);
            let depth = if w.type_ == COP_AWTYPE_AUDIO_MIXER || w.type_ == COP_AWTYPE_AUDIO_SELECTOR
            {
                7
            } else {
                0
            };
            let dac = azalia_codec_find_defdac(this, w.nid, depth);
            if dac == -1 {
                continue;
            }
            if dac != defdac && dac != this.spkr_dac && dac != this.fhp_dac {
                continue;
            }
            if w.type_ == COP_AWTYPE_BEEP_GENERATOR {
                continue;
            }
            if w.type_ == COP_AWTYPE_PIN_COMPLEX {
                if let Ok(result) = azalia_comresp(az, this, w.nid, CORB_GET_PIN_WIDGET_CONTROL, 0)
                    && result & CORB_PWC_OUTPUT != 0
                {
                    this.playvols.cur |= 1 << i;
                }
            } else {
                this.playvols.cur |= 1 << i;
            }
        }
    }

    this.playvols.master = this.audiofunc;
    if this.playvols.nslaves > 0 {
        for i in this.widgets() {
            let w = this.wi(i);
            if w.type_ != COP_AWTYPE_VOLUME_KNOB {
                continue;
            }
            if cop_vkcap_numsteps(w.d.volume.cap) == 0 {
                continue;
            }
            this.playvols.master = w.nid;
            break;
        }
    }

    let mut j = 0;
    this.recvols.mask = 0;
    for i in this.widgets() {
        let w = this.wi(i);
        if !w.enable {
            continue;
        }
        if w.type_ == COP_AWTYPE_AUDIO_INPUT || w.type_ == COP_AWTYPE_PIN_COMPLEX {
            if w.widgetcap & COP_AWCAP_INAMP == 0 {
                continue;
            }
            if cop_ampcap_numsteps(w.inamp_cap) == 0 && w.inamp_cap & COP_AMPCAP_MUTE == 0 {
                continue;
            }
        } else if w.type_ == COP_AWTYPE_AUDIO_MIXER || w.type_ == COP_AWTYPE_AUDIO_SELECTOR {
            if w.mixer_class != AZ_CLASS_RECORD {
                continue;
            }
            if w.widgetcap & COP_AWCAP_OUTAMP == 0 {
                continue;
            }
            if cop_ampcap_numsteps(w.outamp_cap) == 0 && w.outamp_cap & COP_AMPCAP_MUTE == 0 {
                continue;
            }
        } else {
            continue;
        }
        let nid = w.nid;
        this.recvols.mask |= 1 << j;
        this.recvols.slaves[j] = nid;
        j += 1;
        if j >= AZ_MAX_VOL_SLAVES {
            break;
        }
    }
    this.recvols.nslaves = j as i32;

    // A slave is judged by the amplifier the loop above chose it for: an input or a pin by
    // its input amplifier, a record-class mixer or selector by its output amplifier. The C
    // tests `type != PIN_COMPLEX` here and below (azalia.c:2565, :2585), the reverse for
    // pins, mixers and selectors (provisional row 1011, fixed on the user's answer of
    // 2026-12-17).
    this.recvols.cur = 0;
    for i in 0..j {
        let w = this.wi(this.recvols.slaves[i]);
        let cap = if w.type_ == COP_AWTYPE_AUDIO_INPUT || w.type_ == COP_AWTYPE_PIN_COMPLEX {
            w.inamp_cap
        } else if w.mixer_class != AZ_CLASS_RECORD {
            continue;
        } else {
            w.outamp_cap
        };
        if cap & COP_AMPCAP_MUTE != 0 && cop_ampcap_numsteps(cap) != 0 {
            if w.type_ == COP_AWTYPE_PIN_COMPLEX {
                if let Ok(result) = azalia_comresp(az, this, w.nid, CORB_GET_PIN_WIDGET_CONTROL, 0)
                    && result & CORB_PWC_OUTPUT == 0
                {
                    this.recvols.cur |= 1 << i;
                }
            } else {
                this.recvols.cur |= 1 << i;
            }
        }
    }
    if this.recvols.cur == 0 {
        for i in 0..j {
            let w = this.wi(this.recvols.slaves[i]);
            // the C computes the amplifier's capabilities here too, and does not use them
            if !(w.type_ == COP_AWTYPE_AUDIO_INPUT || w.type_ == COP_AWTYPE_PIN_COMPLEX)
                && w.mixer_class != AZ_CLASS_RECORD
            {
                continue;
            }
            if w.type_ == COP_AWTYPE_PIN_COMPLEX {
                if let Ok(result) = azalia_comresp(az, this, w.nid, CORB_GET_PIN_WIDGET_CONTROL, 0)
                    && result & CORB_PWC_OUTPUT == 0
                {
                    this.recvols.cur |= 1 << i;
                }
            } else {
                this.recvols.cur |= 1 << i;
            }
        }
    }

    this.recvols.master = this.audiofunc;

    Ok(())
}

/// `azalia_codec_delete`: free what [`azalia_codec_init`] allocated.
pub fn azalia_codec_delete(this: &mut Codec) -> Result<(), Errno> {
    let _ = azalia_mixer_delete(this);

    this.formats = Vec::new();
    this.opins = Vec::new();
    this.opins_d = Vec::new();
    this.ipins = Vec::new();
    this.ipins_d = Vec::new();
    this.w = Vec::new();

    Ok(())
}

/// The number of sample sizes a converter supports, `nbits` of
/// `azalia_codec_construct_format`; 32 bits do not count on a digital converter. A port
/// helper for the C's two identical blocks.
fn azalia_codec_nbits(w: &Widget) -> i32 {
    let bits_rates = w.d.audio.bits_rates;
    let mut nbits = 0;
    for b in [COP_PCM_B8, COP_PCM_B16, COP_PCM_B20, COP_PCM_B24] {
        if bits_rates & b != 0 {
            nbits += 1;
        }
    }
    if bits_rates & COP_PCM_B32 != 0 && w.widgetcap & COP_AWCAP_DIGITAL == 0 {
        nbits += 1;
    }
    nbits
}

/// `azalia_codec_construct_format`: the formats of DAC group `newdac` and ADC group
/// `newadc`.
pub fn azalia_codec_construct_format(
    az: &dyn HdaLink,
    this: &mut Codec,
    newdac: i32,
    newadc: i32,
) -> Result<(), Errno> {
    let mut variation = 0;

    if this.dacs.ngroups > 0 && newdac < this.dacs.ngroups && newdac >= 0 {
        this.dacs.cur = newdac;
        let w = this.wi(this.dacs.current().conv[0]);
        let nbits = azalia_codec_nbits(w);
        if nbits == 0 {
            printf(format_args!(
                "{}: invalid DAC PCM format: 0x{:08x}\n",
                az.xname(),
                w.d.audio.bits_rates
            ));
            return Err(Errno::EIO);
        }
        variation += this.dacs.current().nconv * nbits;
    }

    if this.adcs.ngroups > 0 && newadc < this.adcs.ngroups && newadc >= 0 {
        this.adcs.cur = newadc;
        let w = this.wi(this.adcs.current().conv[0]);
        let nbits = azalia_codec_nbits(w);
        if nbits == 0 {
            printf(format_args!(
                "{}: invalid ADC PCM format: 0x{:08x}\n",
                az.xname(),
                w.d.audio.bits_rates
            ));
            return Err(Errno::EIO);
        }
        variation += this.adcs.current().nconv * nbits;
    }

    if variation == 0 {
        // no converter groups
        return Err(Errno::EIO);
    }

    // The list is emptied and refilled in place: the attach reserved room for every group
    // (`azalia_codec_reserve_formats`), so a mixer change under the codec lock allocates
    // nothing; the C frees the array and allocates another.
    this.formats.clear();
    if this.formats.try_reserve_exact(variation as usize).is_err() {
        printf(format_args!(
            "{}: out of memory in azalia_codec_construct_format\n",
            az.xname()
        ));
        return Err(Errno::ENOMEM);
    }

    // register formats for playback, then for recording
    for (mode, group) in [
        (
            AUMODE_PLAY,
            (this.dacs.ngroups > 0).then(|| *this.dacs.current()),
        ),
        (
            AUMODE_RECORD,
            (this.adcs.ngroups > 0).then(|| *this.adcs.current()),
        ),
    ] {
        let Some(group) = group else {
            continue;
        };
        for c in 0..group.nconv as usize {
            let mut chan = 0;
            let mut bits_rates = !0u32;
            if this.wi(group.conv[0]).widgetcap & COP_AWCAP_DIGITAL != 0 {
                bits_rates &= !COP_PCM_B32;
            }
            for &nid in &group.conv[..=c] {
                chan += widget_channels(this.wi(nid));
                bits_rates &= this.wi(nid).d.audio.bits_rates;
            }
            azalia_codec_add_bits(this, chan, bits_rates, mode);
        }
    }

    Ok(())
}

/// `azalia_codec_add_bits`: one format per sample size in `bits_rates`.
pub fn azalia_codec_add_bits(this: &mut Codec, chan: i32, bits_rates: u32, mode: i32) {
    for (bit, prec) in [
        (COP_PCM_B8, 8),
        (COP_PCM_B16, 16),
        (COP_PCM_B20, 20),
        (COP_PCM_B24, 24),
        (COP_PCM_B32, 32),
    ] {
        if bits_rates & bit != 0 {
            azalia_codec_add_format(this, chan, prec, bits_rates, mode);
        }
    }
}

/// `azalia_codec_add_format`: append a format with the rates in `rates`.
pub fn azalia_codec_add_format(this: &mut Codec, chan: i32, prec: i32, rates: u32, mode: i32) {
    let mut f = AudioFormat::new();
    f.mode = mode;
    f.encoding = AUDIO_ENCODING_SLINEAR_LE;
    if prec == 8 {
        f.encoding = AUDIO_ENCODING_ULINEAR_LE;
    }
    f.precision = prec as u32;
    f.channels = chan as u32;
    f.frequency_type = 0;
    for (bit, rate) in [
        (COP_PCM_R80, 8000),
        (COP_PCM_R110, 11025),
        (COP_PCM_R160, 16000),
        (COP_PCM_R220, 22050),
        (COP_PCM_R320, 32000),
        (COP_PCM_R441, 44100),
        (COP_PCM_R480, 48000),
        (COP_PCM_R882, 88200),
        (COP_PCM_R960, 96000),
        (COP_PCM_R1764, 176400),
        (COP_PCM_R1920, 192000),
        (COP_PCM_R3840, 384000),
    ] {
        if rates & bit != 0 {
            f.frequency[f.frequency_type as usize] = rate;
            f.frequency_type += 1;
        }
    }
    this.formats.push(f);
}

/// `azalia_codec_connect_stream`: program the converters of the current group of
/// direction `dir` (`AUMODE_PLAY` or `AUMODE_RECORD`) with stream `number`'s format `fmt`
/// and channels. The controller passes its stream's three fields; the C reads them from
/// the `stream_t` and the codec through `this->az`.
pub fn azalia_codec_connect_stream(
    az: &dyn HdaLink,
    codec: &Codec,
    dir: i32,
    number: i32,
    fmt: u16,
) -> Result<(), Errno> {
    let mut err = Ok(());
    let nchan = i32::from(fmt & HDA_SD_FMT_CHAN) + 1;

    let group = if dir == AUMODE_RECORD {
        codec.adcs.current()
    } else {
        codec.dacs.current()
    };

    let mut curchan = 0;
    for &conv in &group.conv[..group.nconv as usize] {
        let w = codec.wi(conv);
        let widchan = widget_channels(w);

        let mut stream_chan = (number as u32) << 4;
        if curchan < nchan {
            stream_chan |= curchan as u32;
        } else if w.nid == codec.spkr_dac || w.nid == codec.fhp_dac {
            // first channel(s)
        } else {
            stream_chan = 0; // idle stream
        }

        if let Err(e) = azalia_comresp(az, codec, w.nid, CORB_SET_CONVERTER_FORMAT, u32::from(fmt))
        {
            err = Err(e);
            break;
        }
        if let Err(e) = azalia_comresp(
            az,
            codec,
            w.nid,
            CORB_SET_CONVERTER_STREAM_CHANNEL,
            stream_chan,
        ) {
            err = Err(e);
            break;
        }

        if w.widgetcap & COP_AWCAP_DIGITAL != 0 {
            let digital = match azalia_comresp(az, codec, w.nid, CORB_GET_DIGITAL_CONTROL, 0) {
                Ok(d) => d,
                Err(e) => {
                    err = Err(e);
                    break;
                }
            };
            let digital = (digital & 0xff) | CORB_DCC_DIGEN;
            if let Err(e) = azalia_comresp(az, codec, w.nid, CORB_SET_DIGITAL_CONTROL_L, digital) {
                err = Err(e);
                break;
            }
        }
        curchan += widchan;
    }

    err
}

/// `azalia_codec_disconnect_stream`: put the converters of the current group of
/// direction `dir` on stream #0 and turn S/PDIF off.
pub fn azalia_codec_disconnect_stream(
    az: &dyn HdaLink,
    codec: &Codec,
    dir: i32,
) -> Result<(), Errno> {
    let group = if dir == AUMODE_RECORD {
        codec.adcs.current()
    } else {
        codec.dacs.current()
    };
    for &nid in &group.conv[..group.nconv as usize] {
        let _ = azalia_comresp(az, codec, nid, CORB_SET_CONVERTER_STREAM_CHANNEL, 0); // stream#0
        if codec.wi(nid).widgetcap & COP_AWCAP_DIGITAL != 0 {
            // disable S/PDIF
            let v = azalia_comresp(az, codec, nid, CORB_GET_DIGITAL_CONTROL, 0).unwrap_or(0);
            let v = (v & !CORB_DCC_DIGEN) & 0xff;
            let _ = azalia_comresp(az, codec, nid, CORB_SET_DIGITAL_CONTROL_L, v);
        }
    }
    Ok(())
}

// ================================================================
// HDA widget functions
// ================================================================

/// `azalia_widget_init`: the capabilities, type, power, amplifiers and type-specific
/// parameters of widget `nid`.
pub fn azalia_widget_init(az: &dyn HdaLink, codec: &mut Codec, nid: NidT) -> Result<(), Errno> {
    let result = azalia_comresp(az, codec, nid, CORB_GET_PARAMETER, COP_AUDIO_WIDGET_CAP)?;
    if let Some(this) = codec.wi_mut(nid) {
        this.nid = nid;
        this.widgetcap = result;
        this.type_ = cop_awcap_type(result);
    }
    if result & COP_AWCAP_POWER != 0 {
        let _ = azalia_comresp(az, codec, nid, CORB_SET_POWER_STATE, CORB_PS_D0);
        delay(100);
    }

    let af = codec.audiofunc;
    if let Some(this) = codec.wi_mut(nid) {
        this.enable = true;
        this.mixer_class = -1;
        this.parent = af;
    }

    match codec.wi(nid).type_ {
        COP_AWTYPE_AUDIO_OUTPUT | COP_AWTYPE_AUDIO_INPUT => {
            let _ = azalia_widget_init_audio(az, codec, nid);
        }
        COP_AWTYPE_PIN_COMPLEX => {
            let _ = azalia_widget_init_pin(az, codec, nid);
        }
        COP_AWTYPE_VOLUME_KNOB => {
            let result = azalia_comresp(
                az,
                codec,
                nid,
                CORB_GET_PARAMETER,
                COP_VOLUME_KNOB_CAPABILITIES,
            )?;
            if let Some(widget) = codec.wi_mut(nid) {
                widget.d.volume.cap = result;
            }
        }
        COP_AWTYPE_POWER | COP_AWTYPE_VENDOR_DEFINED => {
            if let Some(widget) = codec.wi_mut(nid) {
                widget.enable = false;
            }
        }
        _ => {}
    }

    // amplifier information
    // XXX (ab)use bits 24-30 to store the "control offset", which is the number of steps,
    // starting at 0, that have no effect. these bits are reserved in HDA 1.0.
    let widgetcap = codec.wi(nid).widgetcap;
    if widgetcap & COP_AWCAP_INAMP != 0 {
        let mut cap = codec.wi(nid).inamp_cap;
        if widgetcap & COP_AWCAP_AMPOV != 0 {
            if let Ok(r) = azalia_comresp(az, codec, nid, CORB_GET_PARAMETER, COP_INPUT_AMPCAP) {
                cap = r;
            }
        } else {
            cap = codec.wi(af).inamp_cap;
        }
        if let Some(widget) = codec.wi_mut(nid) {
            widget.inamp_cap = cap & !(0x7f << 24);
        }
    }
    if widgetcap & COP_AWCAP_OUTAMP != 0 {
        let mut cap = codec.wi(nid).outamp_cap;
        if widgetcap & COP_AWCAP_AMPOV != 0 {
            if let Ok(r) = azalia_comresp(az, codec, nid, CORB_GET_PARAMETER, COP_OUTPUT_AMPCAP) {
                cap = r;
            }
        } else {
            cap = codec.wi(af).outamp_cap;
        }
        if let Some(widget) = codec.wi_mut(nid) {
            widget.outamp_cap = cap & !(0x7f << 24);
        }
    }
    Ok(())
}

/// `azalia_widget_sole_conn`: the converter or pin that is the only user of widget `nid`,
/// -1 if there is none or more than one.
pub fn azalia_widget_sole_conn(this: &Codec, nid: NidT) -> i32 {
    // connected to ADC, then to DAC
    for set in [&this.adcs, &this.dacs] {
        for group in &set.groups[..set.ngroups as usize] {
            for &target in &group.conv[..group.nconv as usize] {
                let w = this.wi(target);
                if w.connections.len() == 1 && w.connections[0] == nid {
                    return target;
                }
            }
        }
    }
    // connected to pin complex
    let mut target = -1;
    for i in this.widgets() {
        let w = this.wi(i);
        if w.type_ != COP_AWTYPE_PIN_COMPLEX {
            continue;
        }
        if w.connections.len() == 1 && w.connections[0] == nid {
            if target != -1 {
                return -1;
            }
            target = i;
        } else {
            let mut nconn = 0;
            let mut has_target = false;
            for &c in &w.connections {
                if !this.wi(c).enable {
                    continue;
                }
                nconn += 1;
                if c == nid {
                    has_target = true;
                }
            }
            if has_target {
                if nconn == 1 {
                    if target != -1 {
                        return -1;
                    }
                    target = i;
                } else {
                    // not sole connection at least once
                    return -1;
                }
            }
        }
    }
    if target != -1 {
        return target;
    }

    -1
}

/// The name of the converter `w` in convgroup `group`: `"<prefix><type>-<first>:<last>"`
/// with its channels in the group, as the C's two loops per converter type write it. A
/// port helper.
fn azalia_widget_label_conv(w: &mut Widget, group: &Convgroup, prefix: &str) {
    let ch = widget_channels(w);
    let mut schan = 0;
    for &conv in &group.conv[..group.nconv as usize] {
        if w.nid == conv {
            snprintf_name(
                &mut w.name,
                format_args!(
                    "{prefix}{}-{}:{}",
                    WTYPES[w.type_ as usize],
                    schan,
                    schan + ch - 1
                ),
            );
        }
        schan += ch;
    }
}

/// `azalia_widget_label_widgets`: the mixer names of the widgets.
pub fn azalia_widget_label_widgets(codec: &mut Codec) -> Result<(), Errno> {
    let mut types = [0i32; 16];
    let mut pins = [0i32; 16];

    // If codec has more than one line-out jack, check if the jacks have unique colors.
    // If so, use the colors in the mixer names.
    let mut use_colors = true;
    let mut colors_used: u32 = 0;
    if codec.nout_jacks < 2 {
        use_colors = false;
    }
    for p in &codec.opins {
        if !use_colors {
            break;
        }
        let pin = codec.wi(p.nid).d.pin;
        if pin.device != CORB_CD_LINEOUT {
            continue;
        }
        if colors_used & (1 << pin.color) != 0 {
            use_colors = false;
        } else {
            colors_used |= 1 << pin.color;
        }
    }

    let dacs = codec.dacs;
    let adcs = codec.adcs;
    for i in codec.widgets() {
        let Some(w) = codec.wi_mut(i) else {
            continue;
        };
        // default for disabled/unused widgets
        let nid = w.nid;
        snprintf_name(&mut w.name, format_args!("u-wid{nid:02x}"));
        if !w.enable {
            continue;
        }
        match w.type_ {
            COP_AWTYPE_PIN_COMPLEX => {
                let pin = w.d.pin;
                let dev = pin.device as usize;
                pins[dev] += 1;
                if use_colors && pin.device == CORB_CD_LINEOUT {
                    snprintf_name(
                        &mut w.name,
                        format_args!(
                            "{}-{}",
                            Str(PIN_DEVICES[dev]),
                            LINE_COLORS[pin.color as usize]
                        ),
                    );
                } else if pins[dev] > 1 {
                    snprintf_name(
                        &mut w.name,
                        format_args!("{}{}", Str(PIN_DEVICES[dev]), pins[dev]),
                    );
                } else {
                    snprintf_name(&mut w.name, format_args!("{}", Str(PIN_DEVICES[dev])));
                }
            }
            COP_AWTYPE_AUDIO_OUTPUT => {
                if dacs.ngroups < 1 {
                    continue;
                }
                azalia_widget_label_conv(w, &dacs.groups[0], "");
                if dacs.ngroups < 2 {
                    continue;
                }
                azalia_widget_label_conv(w, &dacs.groups[1], "dig-");
            }
            COP_AWTYPE_AUDIO_INPUT => {
                w.mixer_class = AZ_CLASS_RECORD;
                if adcs.ngroups < 1 {
                    continue;
                }
                azalia_widget_label_conv(w, &adcs.groups[0], "");
                if adcs.ngroups < 2 {
                    continue;
                }
                azalia_widget_label_conv(w, &adcs.groups[1], "dig-");
            }
            t => {
                let t = t as usize;
                types[t] += 1;
                if types[t] > 1 {
                    snprintf_name(&mut w.name, format_args!("{}{}", WTYPES[t], types[t]));
                } else {
                    snprintf_name(&mut w.name, format_args!("{}", WTYPES[t]));
                }
            }
        }
    }

    // Mixers and selectors that connect to only one other widget are functionally part of
    // the widget they are connected to. Show that relationship in the name.
    for i in codec.widgets() {
        let w = codec.wi(i);
        if w.type_ != COP_AWTYPE_AUDIO_MIXER && w.type_ != COP_AWTYPE_AUDIO_SELECTOR {
            continue;
        }
        if !w.enable {
            continue;
        }
        let mut j = azalia_widget_sole_conn(codec, i);
        if j == -1 {
            // Special case. A selector with outamp capabilities and is connected to a
            // single widget that has either no input or no output capabilities. This
            // widget serves as the input or output amp for the widget it is connected to.
            let w = codec.wi(i);
            if w.type_ == COP_AWTYPE_AUDIO_SELECTOR
                && w.widgetcap & COP_AWCAP_OUTAMP != 0
                && w.connections.len() == 1
            {
                j = w.connections[0];
                if !azalia_widget_enabled(codec, j) {
                    continue;
                }
                let jcap = codec.wi(j).widgetcap;
                if jcap & COP_AWCAP_INAMP == 0 {
                    if let Some(widget) = codec.wi_mut(i) {
                        widget.mixer_class = AZ_CLASS_INPUT;
                    }
                } else if jcap & COP_AWCAP_OUTAMP == 0 {
                    if let Some(widget) = codec.wi_mut(i) {
                        widget.mixer_class = AZ_CLASS_OUTPUT;
                    }
                } else {
                    continue;
                }
            }
        }
        if j >= 0 {
            // As part of a disabled widget, this widget should be disabled as well.
            if !codec.wi(j).enable {
                if let Some(w) = codec.wi_mut(i) {
                    w.enable = false;
                    snprintf_name(&mut w.name, format_args!("u-wid{i:02x}"));
                }
                continue;
            }
            let name = codec.wi(j).name;
            let jclass = codec.wi(j).mixer_class;
            let Some(w) = codec.wi_mut(i) else {
                continue;
            };
            snprintf_name(&mut w.name, format_args!("{}", Str(&name)));
            if jclass == AZ_CLASS_RECORD {
                w.mixer_class = AZ_CLASS_RECORD;
            }
            w.parent = j;
        }
    }

    Ok(())
}

/// `azalia_widget_init_audio`: the stream formats and PCM sizes and rates of converter
/// `nid`, its own or the audio function's.
pub fn azalia_widget_init_audio(
    az: &dyn HdaLink,
    codec: &mut Codec,
    nid: NidT,
) -> Result<(), Errno> {
    let af = codec.wi(codec.audiofunc).d.audio;

    // check audio format
    if codec.wi(nid).widgetcap & COP_AWCAP_FORMATOV != 0 {
        let result = azalia_comresp(az, codec, nid, CORB_GET_PARAMETER, COP_STREAM_FORMATS)?;
        if let Some(widget) = codec.wi_mut(nid) {
            widget.d.audio.encodings = result;
        }
        if result == 0 {
            // quirk for CMI9880. This must not occur usually...
            if let Some(widget) = codec.wi_mut(nid) {
                widget.d.audio = af;
            }
        } else {
            if result & COP_STREAM_FORMAT_PCM == 0 {
                printf(format_args!(
                    "{}: {}: No PCM support: {:x}\n",
                    az.xname(),
                    Str(&codec.wi(nid).name),
                    result
                ));
                return Err(Errno::EIO);
            }
            let result = azalia_comresp(az, codec, nid, CORB_GET_PARAMETER, COP_PCM)?;
            if let Some(widget) = codec.wi_mut(nid) {
                widget.d.audio.bits_rates = result;
            }
        }
    } else if let Some(widget) = codec.wi_mut(nid) {
        widget.d.audio = af;
    }
    Ok(())
}

/// `azalia_widget_init_pin`: the configuration default, capabilities, direction and EAPD of
/// pin `nid`; pins with no connection are disabled.
pub fn azalia_widget_init_pin(az: &dyn HdaLink, codec: &mut Codec, nid: NidT) -> Result<(), Errno> {
    let result = azalia_comresp(az, codec, nid, CORB_GET_CONFIGURATION_DEFAULT, 0)?;
    if let Some(w) = codec.wi_mut(nid) {
        let pin = &mut w.d.pin;
        pin.config = result;
        pin.sequence = corb_cd_sequence(result);
        pin.association = corb_cd_association(result);
        pin.color = corb_cd_color(result);
        pin.device = corb_cd_device(result);
    }

    let result = azalia_comresp(az, codec, nid, CORB_GET_PARAMETER, COP_PINCAP)?;
    if let Some(widget) = codec.wi_mut(nid) {
        widget.d.pin.cap = result;
    }
    let pin = codec.wi(nid).d.pin;

    let mut dir = CORB_PWC_INPUT;
    if matches!(
        pin.device,
        CORB_CD_LINEOUT
            | CORB_CD_SPEAKER
            | CORB_CD_HEADPHONE
            | CORB_CD_SPDIFOUT
            | CORB_CD_DIGITALOUT
    ) {
        dir = CORB_PWC_OUTPUT;
    }

    if dir == CORB_PWC_INPUT && pin.cap & COP_PINCAP_INPUT == 0 {
        dir = CORB_PWC_OUTPUT;
    }
    if dir == CORB_PWC_OUTPUT && pin.cap & COP_PINCAP_OUTPUT == 0 {
        dir = CORB_PWC_INPUT;
    }

    if dir == CORB_PWC_INPUT && pin.device == CORB_CD_MICIN {
        if cop_pincap_vref(pin.cap) & (1 << CORB_PWC_VREF_80) != 0 {
            dir |= CORB_PWC_VREF_80;
        } else if cop_pincap_vref(pin.cap) & (1 << CORB_PWC_VREF_50) != 0 {
            dir |= CORB_PWC_VREF_50;
        }
    }

    if codec.qrks & AZ_QRK_WID_OVREF50 != 0 && dir == CORB_PWC_OUTPUT {
        dir |= CORB_PWC_VREF_50;
    }

    let _ = azalia_comresp(az, codec, nid, CORB_SET_PIN_WIDGET_CONTROL, dir);

    if pin.cap & COP_PINCAP_EAPD != 0 {
        let mut result = azalia_comresp(az, codec, nid, CORB_GET_EAPD_BTL_ENABLE, 0)?;
        result &= 0xff;
        result |= CORB_EAPD_EAPD;
        azalia_comresp(az, codec, nid, CORB_SET_EAPD_BTL_ENABLE, result)?;
    }

    // Disable unconnected pins
    if corb_cd_port(pin.config) == CORB_CD_NONE
        && let Some(widget) = codec.wi_mut(nid)
    {
        widget.enable = false;
    }

    Ok(())
}

/// `azalia_widget_init_connection`: the connection list of widget `nid` and the connection
/// it has selected.
pub fn azalia_widget_init_connection(
    az: &dyn HdaLink,
    codec: &mut Codec,
    nid: NidT,
) -> Result<(), Errno> {
    if let Some(widget) = codec.wi_mut(nid) {
        widget.selected = -1;
    }
    if codec.wi(nid).widgetcap & COP_AWCAP_CONNLIST == 0 {
        return Ok(());
    }

    let result = azalia_comresp(
        az,
        codec,
        nid,
        CORB_GET_PARAMETER,
        COP_CONNECTION_LIST_LENGTH,
    )?;

    let bits: u32 = if result & COP_CLL_LONG != 0 { 16 } else { 8 };
    let hibit: i32 = 1 << (bits - 1);
    let mask: u32 = (1 << bits) - 1;

    let length = cop_cll_length(result) as i32;
    if length == 0 {
        return Ok(());
    }

    // 'length' is the number of entries, not the number of connections. Find the number of
    // connections, 'nconn', so enough space can be allocated for the list of connected
    // nids.
    let mut nconn: i32 = 0;
    let mut last: i32 = 0;
    let mut i = 0;
    while i < length {
        let result = azalia_comresp(az, codec, nid, CORB_GET_CONNECTION_LIST_ENTRY, i as u32)?;
        let mut k = 0;
        while i < length && k < 32 / bits {
            let conn = ((result >> (k * bits)) & mask) as i32;
            // If high bit is set, this is the end of a continuous list that started with
            // the last connection.
            if nconn > 0 && conn & hibit != 0 {
                // a range ending before it starts holds nothing (provisional row 1001)
                let end = conn & !hibit;
                nconn += (end - last).max(0);
                last = end;
            } else {
                nconn += 1;
                last = conn;
            }
            i += 1;
            k += 1;
        }
    }

    let mut connections: Vec<NidT> = Vec::new();
    let reserved = usize::try_from(nconn).is_ok_and(|n| connections.try_reserve_exact(n).is_ok());
    if !reserved {
        printf(format_args!("{}: out of memory\n", az.xname()));
        return Err(Errno::ENOMEM);
    }
    // The entries again, asked by entry index, a range expanded from the last connection to
    // its end with the range bit masked (the HDA specification, 7.3.3.3). The C's second
    // pass asks for entry `i`, the count of connections so far, and compares the range bit
    // unmasked, so a list with a range followed by more entries came out wrong (provisional
    // row 1001, fixed on the user's answer of 2026-12-17).
    let nconn_len = usize::try_from(nconn).unwrap_or(0);
    let mut last: i32 = 0;
    let mut e = 0;
    while e < length && connections.len() < nconn_len {
        let result = azalia_comresp(az, codec, nid, CORB_GET_CONNECTION_LIST_ENTRY, e as u32)?;
        let mut k = 0;
        while e < length && k < 32 / bits {
            let conn = ((result >> (k * bits)) & mask) as i32;
            // If high bit is set, this is the end of a continuous list that started with
            // the last connection.
            if !connections.is_empty() && conn & hibit != 0 {
                let end = conn & !hibit;
                let mut v = last + 1;
                while connections.len() < nconn_len && v <= end {
                    connections.push(v);
                    v += 1;
                }
                last = end;
            } else {
                if connections.len() < nconn_len {
                    connections.push(conn);
                }
                last = conn;
            }
            e += 1;
            k += 1;
        }
    }
    if let Some(widget) = codec.wi_mut(nid) {
        widget.connections = connections;
    }

    if nconn > 0 {
        let result = azalia_comresp(az, codec, nid, CORB_GET_CONNECTION_SELECT_CONTROL, 0)?;
        if let Some(widget) = codec.wi_mut(nid) {
            widget.selected = corb_csc_index(result) as i32;
        }
    }
    Ok(())
}

/// `azalia_widget_check_conn`: whether mixer or selector `index` connects, within ten
/// hops, to an enabled pin or converter.
pub fn azalia_widget_check_conn(codec: &Codec, index: i32, mut depth: i32) -> bool {
    let w = codec.wi(index);

    if w.type_ == COP_AWTYPE_BEEP_GENERATOR {
        return false;
    }

    if depth > 0
        && (w.type_ == COP_AWTYPE_PIN_COMPLEX
            || w.type_ == COP_AWTYPE_AUDIO_OUTPUT
            || w.type_ == COP_AWTYPE_AUDIO_INPUT)
    {
        return w.enable;
    }
    depth += 1;
    if depth >= 10 {
        return false;
    }
    for &c in &w.connections {
        if !azalia_widget_enabled(codec, c) {
            continue;
        }
        if azalia_widget_check_conn(codec, c, depth) {
            return true;
        }
    }
    false
}

// ================================================================
// Stream functions
// ================================================================

/// `azalia_stream_reset`: the stream stopped, put through its reset and its status bits
/// cleared; `EIO` (the C's -1) when the controller does not enter or leave the reset.
pub fn azalia_stream_reset(az: &AzaliaCore, s: &StreamId) -> Result<(), Errno> {
    // Make sure RUN bit is zero before resetting
    let ctl: u16 = az.str_read(s, HDA_SD_CTL);
    az.str_write(s, HDA_SD_CTL, ctl & !HDA_SD_CTL_RUN);
    delay(40);

    // Start reset and wait for chip to enter.
    let ctl: u16 = az.str_read(s, HDA_SD_CTL);
    az.str_write(s, HDA_SD_CTL, ctl | HDA_SD_CTL_SRST);
    let mut ctl = 0u16;
    if !azalia_poll(|| {
        ctl = az.str_read(s, HDA_SD_CTL);
        ctl & HDA_SD_CTL_SRST != 0
    }) {
        // stream reset failure 1
        return Err(Errno::EIO);
    }

    // Clear reset and wait for chip to finish
    az.str_write(s, HDA_SD_CTL, ctl & !HDA_SD_CTL_SRST);
    if !azalia_poll(|| az.str_read::<u16>(s, HDA_SD_CTL) & HDA_SD_CTL_SRST == 0) {
        // stream reset failure 2
        return Err(Errno::EIO);
    }

    let sts: u8 = az.str_read(s, HDA_SD_STS);
    az.str_write(
        s,
        HDA_SD_STS,
        sts | HDA_SD_STS_DESE | HDA_SD_STS_FIFOE | HDA_SD_STS_BCIS,
    );
    Ok(())
}

/// `azalia_stream_start`: the stream reset, its buffer descriptor list filled with the
/// ring's `bufsize / blk` blocks, its descriptor programmed with the format `soft` keeps,
/// the converters connected, then its run state stored under `AUDIO_LOCK` and the stream
/// run. Called under `soft`. On success the block call-back in `intr` is swapped with the
/// one the stream had, which the caller drops once both locks are released; on failure
/// `intr` is left as it was (the C stores it before starting; here nothing of a failed
/// start is kept).
fn azalia_stream_start(
    az: &AzaliaCore,
    s: &mut Soft,
    id: &StreamId,
    bufsize: u32,
    blk: u32,
    intr: &mut Option<BlockIntr>,
) -> Result<(), Errno> {
    azalia_stream_reset(az, id)?;

    az.str_write(id, HDA_SD_BDPL, 0u32);
    az.str_write(id, HDA_SD_BDPU, 0u32);

    // setup BDL: one entry per block, each asking for an interrupt
    let st = s.stream(id.dir);
    let fmt = st.fmt;
    let (Some(seg), Some(bdl)) = (st.seg, st.bdl.as_mut()) else {
        return Err(Errno::EINVAL);
    };
    let mut dmaaddr = seg.addr;
    let dmaend = dmaaddr + u64::from(bufsize);
    let mut index = 0;
    while index < HDA_BDL_MAX {
        let off = index * size_of::<BdlistEntry>();
        bdl.write::<u32>(off, (dmaaddr as u32).to_le());
        bdl.write::<u32>(off + 4, ptr_upper32(dmaaddr).to_le());
        bdl.write::<u32>(off + 8, blk.to_le());
        bdl.write::<u32>(off + 12, BDLIST_ENTRY_IOC.to_le());
        dmaaddr += u64::from(blk);
        index += 1;
        if dmaaddr >= dmaend {
            break;
        }
    }

    let bdladdr = bdl.seg().addr;
    az.str_write(id, HDA_SD_BDPL, bdladdr as u32);
    az.str_write(id, HDA_SD_BDPU, ptr_upper32(bdladdr));
    az.str_write(
        id,
        HDA_SD_LVI,
        (index as u16).wrapping_sub(1) & HDA_SD_LVI_LVI,
    );
    let ctl2: u8 = az.str_read(id, HDA_SD_CTL2);
    az.str_write(
        id,
        HDA_SD_CTL2,
        (ctl2 & !HDA_SD_CTL2_STRM) | ((id.number as u8) << HDA_SD_CTL2_STRM_SHIFT),
    );
    az.str_write(id, HDA_SD_CBL, bufsize);
    az.str_write(id, HDA_SD_FMT, fmt);

    let codec = s.cur().ok_or(Errno::EINVAL)?;
    if azalia_codec_connect_stream(&LockedLink(az), codec, id.dir, id.number, fmt).is_err() {
        return Err(Errno::EINVAL);
    }

    // nothing can fail from here: the interrupt handler gets the run state, then the bit
    let mut lk = AUDIO_LOCK.lock();
    let run = az.rings.get_mut(&mut lk).run(id.dir);
    run.bufsize = bufsize;
    run.blk = blk;
    run.swpos = 0;
    core::mem::swap(&mut run.intr, intr);
    let intctl = az.intctl.fetch_or(id.intr_bit, Ordering::Relaxed) | id.intr_bit;
    az.regs.write(reg::INTCTL, intctl);

    let ctl: u8 = az.str_read(id, HDA_SD_CTL);
    az.str_write(
        id,
        HDA_SD_CTL,
        ctl | (HDA_SD_CTL_DEIE | HDA_SD_CTL_FEIE | HDA_SD_CTL_IOCE | HDA_SD_CTL_RUN) as u8,
    );
    drop(lk);
    Ok(())
}

/// `azalia_stream_halt`: the stream stopped, its interrupt bit cleared and its converters
/// disconnected. Called under `soft`; the block call-back is taken out under `AUDIO_LOCK`
/// (so no call-back runs once this returns) and given back for the caller to drop outside
/// both locks.
fn azalia_stream_halt(az: &AzaliaCore, s: &mut Soft, id: &StreamId) -> Option<BlockIntr> {
    let ctl: u16 = az.str_read(id, HDA_SD_CTL);
    az.str_write(
        id,
        HDA_SD_CTL,
        ctl & !(HDA_SD_CTL_DEIE | HDA_SD_CTL_FEIE | HDA_SD_CTL_IOCE | HDA_SD_CTL_RUN),
    );
    let intctl = az.intctl.fetch_and(!id.intr_bit, Ordering::Relaxed) & !id.intr_bit;
    az.regs.write(reg::INTCTL, intctl);
    let intr = {
        let mut lk = AUDIO_LOCK.lock();
        az.rings.get_mut(&mut lk).run(id.dir).intr.take()
    };
    if let Some(codec) = s.cur() {
        let _ = azalia_codec_disconnect_stream(&LockedLink(az), codec, id.dir);
    }
    intr
}

/// `azalia_stream_intr`: the stream's status acknowledged and, on a buffer completion,
/// one block call-back to audio(4) per block the controller has moved past. Called with
/// `AUDIO_LOCK` held (`lk`); the call-back is cloned out of the run state and called with
/// the lock's witness, and the position advanced after it, in the C's order. A stream
/// never triggered (`blk` 0) is acknowledged only: `trigger_*` refuses a block of 0 bytes
/// (provisional row 1009).
fn azalia_stream_intr(az: &AzaliaCore, id: &StreamId, lk: &mut AudioGuard<'_>) -> i32 {
    let sts: u8 = az.str_read(id, HDA_SD_STS);
    az.str_write(
        id,
        HDA_SD_STS,
        sts | HDA_SD_STS_DESE | HDA_SD_STS_FIFOE | HDA_SD_STS_BCIS,
    );

    if sts & HDA_SD_STS_BCIS != 0 {
        let lpib: u32 = az.str_read(id, HDA_SD_LPIB);
        let mut fifos = u32::from(az.str_read::<u16>(id, HDA_SD_FIFOS));
        if fifos & 1 != 0 {
            fifos += 1;
        }
        let mut hwpos = lpib;
        if id.dir == AUMODE_PLAY {
            hwpos = hwpos.wrapping_add(fifos + 1);
        }
        let run = az.rings.get_mut(lk).run(id.dir);
        let (bufsize, blk) = (run.bufsize, run.blk);
        if blk == 0 || bufsize == 0 {
            return 1;
        }
        // The position folded into the ring: the C subtracts the size once, so a position
        // past twice the ring (LPIB 0xffffffff from a device gone) never ends the block
        // loop below (provisional row 1012).
        hwpos %= bufsize;
        loop {
            let run = az.rings.get_mut(lk).run(id.dir);
            if hwpos.wrapping_sub(run.swpos) < blk {
                break;
            }
            let intr = run.intr.clone();
            if let Some(intr) = &intr {
                intr.block(lk);
            }
            let run = az.rings.get_mut(lk).run(id.dir);
            run.swpos = run.swpos.wrapping_add(blk);
            if run.swpos == bufsize {
                run.swpos = 0;
            }
        }
    }
    1
}

// ================================================================
// MI audio entries
// ================================================================

/// `azalia_match_format`: the index of the codec's format with the mode, encoding,
/// precision and channels of `par`; `nformats` if there is none.
pub fn azalia_match_format(codec: &Codec, mode: i32, par: &AudioParams) -> i32 {
    codec
        .formats
        .iter()
        .position(|f| {
            mode == f.mode
                && par.encoding == f.encoding
                && par.precision == f.precision
                && par.channels == f.channels
        })
        .map_or(codec.nformats(), |i| i as i32)
}

/// `azalia_set_params_sub`: `par` bent to a format and a rate the codec has for `mode`:
/// first as asked, then 16-bit signed little-endian, then stereo, then both; the rate
/// asked or 48 kHz. Nothing to do for a direction the codec has no converter for.
pub fn azalia_set_params_sub(codec: &Codec, mode: i32, par: &mut AudioParams) -> Result<(), Errno> {
    let oenc = par.encoding;
    let opre = par.precision;
    let nformats = codec.nformats();

    if (mode == AUMODE_PLAY && codec.dacs.ngroups == 0)
        || (mode == AUMODE_RECORD && codec.adcs.ngroups == 0)
    {
        return Ok(());
    }

    let mut i = azalia_match_format(codec, mode, par);
    if i == nformats && (par.precision != 16 || par.encoding != AUDIO_ENCODING_SLINEAR_LE) {
        // try with default encoding/precision
        par.encoding = AUDIO_ENCODING_SLINEAR_LE;
        par.precision = 16;
        i = azalia_match_format(codec, mode, par);
    }
    if i == nformats && par.channels != 2 {
        // try with default channels
        par.encoding = oenc;
        par.precision = opre;
        par.channels = 2;
        i = azalia_match_format(codec, mode, par);
    }
    // try with default everything
    if i == nformats {
        par.encoding = AUDIO_ENCODING_SLINEAR_LE;
        par.precision = 16;
        par.channels = 2;
        i = azalia_match_format(codec, mode, par);
        if i == nformats {
            return Err(Errno::EINVAL);
        }
    }
    let f = &codec.formats[i as usize];
    if f.frequency_type == 0 {
        return Err(Errno::EINVAL);
    }

    let rates = &f.frequency[..f.frequency_type as usize];
    if !rates.iter().any(|&r| par.sample_rate == u64::from(r)) {
        // try again with default
        par.sample_rate = 48000;
        if !rates.iter().any(|&r| par.sample_rate == u64::from(r)) {
            return Err(Errno::EINVAL);
        }
    }
    par.bps = audio_bps(par.precision);
    par.msb = 1;

    Ok(())
}

/// `azalia_trigger_output` and `azalia_trigger_input` past their handle: the stream of
/// direction `dir` run over the first `len` bytes of the ring `allocm` made, a call-back
/// per `blk` bytes. Under `soft`; the call-back the stream had before is dropped after it.
fn azalia_trigger(
    az: &AzaliaCore,
    dir: i32,
    len: usize,
    blk: usize,
    intr: BlockIntr,
    param: &AudioParams,
) -> Result<(), Errno> {
    let mut slot = Some(intr);
    let mut s = az.soft.lock();
    let rv = azalia_trigger_locked(az, &mut s, dir, len, blk, param, &mut slot);
    drop(s);
    drop(slot);
    rv
}

/// [`azalia_trigger`] under `soft`: the C's checks, in its order, then two of the ring's
/// shape (provisional row 1009: a block of 0 bytes or a ring that is not a whole number of
/// blocks never ends `azalia_stream_intr`'s loop; and the ring must be the one `allocm`
/// made, which the C takes on trust).
fn azalia_trigger_locked(
    az: &AzaliaCore,
    s: &mut Soft,
    dir: i32,
    len: usize,
    blk: usize,
    param: &AudioParams,
    intr: &mut Option<BlockIntr>,
) -> Result<(), Errno> {
    let codec = s.cur().ok_or(Errno::ENXIO)?;
    let ngroups = if dir == AUMODE_PLAY {
        codec.dacs.ngroups
    } else {
        codec.adcs.ngroups
    };
    if ngroups == 0 {
        // can't play without a DAC, can't record without an ADC
        return Err(Errno::ENXIO);
    }

    let Ok(fmt) = azalia_params2fmt(param) else {
        return Err(Errno::EINVAL);
    };

    let (Ok(bufsize), Ok(blk)) = (u32::try_from(len), u32::try_from(blk)) else {
        return Err(Errno::EINVAL);
    };
    if blk == 0 || bufsize == 0 || bufsize % blk != 0 {
        return Err(Errno::EINVAL);
    }
    let st = s.stream(dir);
    if st.seg.is_none_or(|seg| len > seg.len) {
        return Err(Errno::EINVAL);
    }
    st.fmt = fmt;

    let id = az.caps().stream(dir);
    azalia_stream_start(az, s, &id, bufsize, blk, intr)
}

/// `azalia_halt_output` and `azalia_halt_input` past their handle (the C's return is always 0).
fn azalia_halt(az: &AzaliaCore, dir: i32) {
    let id = az.caps().stream(dir);
    let mut s = az.soft.lock();
    let intr = azalia_stream_halt(az, &mut s, &id);
    drop(s);
    drop(intr);
}

impl AudioHw for AzaliaHw {
    fn caps(&self) -> HwCaps {
        HwCaps::ROUND_BUFFERSIZE
            | HwCaps::ALLOCM
            | HwCaps::TRIGGER_OUTPUT
            | HwCaps::TRIGGER_INPUT
            | HwCaps::SET_BLKSZ
            | HwCaps::SET_NBLKS
    }

    /// `azalia_open`: `ENODEV` for a direction the codec has no converter for.
    fn open(&self, flags: i32) -> Result<(), Errno> {
        let mut s = self.0.soft.lock();
        let codec = s.cur().ok_or(Errno::ENODEV)?;
        if flags & FWRITE != 0 && codec.dacs.ngroups == 0 {
            return Err(Errno::ENODEV);
        }
        if flags & FREAD != 0 && codec.adcs.ngroups == 0 {
            return Err(Errno::ENODEV);
        }
        codec.running += 1;
        Ok(())
    }

    /// `azalia_close`.
    fn close(&self) {
        if let Some(codec) = self.0.soft.lock().cur() {
            codec.running -= 1;
        }
    }

    /// `azalia_set_params`.
    fn set_params(
        &self,
        setmode: i32,
        _usemode: i32,
        play: &mut AudioParams,
        rec: &mut AudioParams,
    ) -> Result<(), Errno> {
        let mut s = self.0.soft.lock();
        let codec = s.cur().ok_or(Errno::EINVAL)?;
        if codec.formats.is_empty() {
            // codec has no formats
            return Err(Errno::EINVAL);
        }
        if setmode & AUMODE_RECORD != 0 {
            azalia_set_params_sub(codec, AUMODE_RECORD, rec)?;
        }
        if setmode & AUMODE_PLAY != 0 {
            azalia_set_params_sub(codec, AUMODE_PLAY, play)?;
        }
        Ok(())
    }

    /// `azalia_halt_output`.
    fn halt_output(&self) -> Result<(), Errno> {
        azalia_halt(&self.0, AUMODE_PLAY);
        Ok(())
    }

    /// `azalia_halt_input`.
    fn halt_input(&self) -> Result<(), Errno> {
        azalia_halt(&self.0, AUMODE_RECORD);
        Ok(())
    }

    /// `azalia_set_port`: under `soft`, its verbs each under `AUDIO_LOCK`.
    fn set_port(&self, mc: &mut MixerCtrl) -> Result<(), Errno> {
        let az = &*self.0;
        let mut s = az.soft.lock();
        let co = s.cur().ok_or(Errno::EINVAL)?;
        if mc.dev < 0 || mc.dev >= co.nmixers() {
            return Err(Errno::EINVAL);
        }
        let m = &co.mixers[mc.dev as usize];
        if mc.type_ != m.devinfo.type_ {
            return Err(Errno::EINVAL);
        }
        let (nid, target) = (m.nid, m.target);
        azalia_mixer_set(&LockedLink(az), co, nid, target, mc)
    }

    /// `azalia_get_port`.
    fn get_port(&self, mc: &mut MixerCtrl) -> Result<(), Errno> {
        let az = &*self.0;
        let mut s = az.soft.lock();
        let co = s.cur().ok_or(Errno::EINVAL)?;
        if mc.dev < 0 || mc.dev >= co.nmixers() {
            return Err(Errno::EINVAL);
        }
        let m = &co.mixers[mc.dev as usize];
        mc.type_ = m.devinfo.type_;
        azalia_mixer_get(&LockedLink(az), co, m.nid, m.target, mc)
    }

    /// `azalia_query_devinfo`.
    fn query_devinfo(&self, mdev: &mut MixerDevinfo) -> Result<(), Errno> {
        let mut s = self.0.soft.lock();
        let co = s.cur().ok_or(Errno::ENXIO)?;
        if mdev.index < 0 || mdev.index >= co.nmixers() {
            return Err(Errno::ENXIO);
        }
        *mdev = co.mixers[mdev.index as usize].devinfo;
        Ok(())
    }

    /// `azalia_allocm`: the ring of direction `dir`, allocated with no lock held; its
    /// segment is recorded under `soft` for `trigger_*` (a second ring replaces the first's
    /// segment, and each ring frees its own memory: provisional row 1003).
    fn allocm(&self, dir: i32, size: usize) -> Option<Box<dyn RingMem>> {
        let az = &*self.0;
        let Ok(buf) = azalia_alloc_dmamem(az, size, 128) else {
            printf(format_args!("{}: allocm failed\n", az.xname()));
            return None;
        };
        let seg = ring_seg(&buf);
        let ring = Box::new(AzaliaRing {
            buf,
            core: self.0.clone(),
            dir,
        });
        az.soft.lock().stream(dir).seg = Some(seg);
        Some(ring)
    }

    /// `azalia_round_buffersize`: must be multiple of 128.
    fn round_buffersize(&self, _dir: i32, size: usize) -> usize {
        let size = size & !0x7f; // must be multiple of 128
        if size == 0 { 128 } else { size }
    }

    /// `azalia_trigger_output`.
    fn trigger_output(
        &self,
        len: usize,
        blksz: usize,
        intr: BlockIntr,
        par: &AudioParams,
    ) -> Result<(), Errno> {
        azalia_trigger(&self.0, AUMODE_PLAY, len, blksz, intr, par)
    }

    /// `azalia_trigger_input`.
    fn trigger_input(
        &self,
        len: usize,
        blksz: usize,
        intr: BlockIntr,
        par: &AudioParams,
    ) -> Result<(), Errno> {
        azalia_trigger(&self.0, AUMODE_RECORD, len, blksz, intr, par)
    }

    /// `azalia_set_blksz`: the block must be a multiple of 128 bytes.
    fn set_blksz(
        &self,
        mode: i32,
        play: &mut AudioParams,
        rec: &mut AudioParams,
        blksz: u32,
    ) -> u32 {
        // must be multiple of 128 bytes
        let mult = audio_blksz_bytes(mode, play, rec, 128) as u32;
        let blksz = blksz - blksz % mult;
        if blksz == 0 { mult } else { blksz }
    }

    /// `azalia_set_nblks`: number of blocks must be <= `HDA_BDL_MAX`.
    fn set_nblks(&self, _mode: i32, _par: &mut AudioParams, _blksz: u32, nblks: u32) -> u32 {
        nblks.min(HDA_BDL_MAX as u32)
    }
}

impl RingMem for AzaliaRing {
    fn len(&self) -> usize {
        self.buf.len()
    }

    fn copy_in(&mut self, off: usize, src: &[u8]) {
        self.buf.copy_in(off, src);
    }

    fn copy_out(&self, off: usize, dst: &mut [u8]) {
        self.buf.copy_out(off, dst);
    }

    /// Whole copies of `pat` over `len` bytes, written from a chunk of the stack filled
    /// once; a last partial sample is left as it is ([`fill_sil`]).
    fn fill(&mut self, off: usize, len: usize, pat: &[u8]) {
        kassert!(
            off.checked_add(len)
                .is_some_and(|end| end <= self.buf.len())
        );
        if pat.is_empty() {
            return;
        }
        let whole = len - len % pat.len();
        let mut chunk = [0u8; 64];
        let n = chunk.len() - chunk.len() % pat.len();
        if n == 0 {
            // a sample wider than the chunk: one copy each
            let mut o = 0;
            while o < whole {
                self.buf.copy_in(off + o, pat);
                o += pat.len();
            }
            return;
        }
        fill_sil(&mut chunk[..n], pat);
        let mut done = 0;
        while done < whole {
            let k = n.min(whole - done);
            self.buf.copy_in(off + done, &chunk[..k]);
            done += k;
        }
    }
}

impl Drop for AzaliaRing {
    /// `azalia_freem`: the stream forgets the segment if it is still this ring's, under
    /// `soft`; the memory is freed after the lock, when the field drops.
    fn drop(&mut self) {
        let seg = ring_seg(&self.buf);
        let mut s = self.core.soft.lock();
        let st = s.stream(self.dir);
        if st.seg == Some(seg) {
            st.seg = None;
        }
    }
}

// --------------------------------
// helpers for MI audio functions
// --------------------------------

/// What the stream records of a ring: its first bus address and the bytes audio(4) asked
/// for (the segment may be longer, whole pages), against which `trigger_*` checks `len`.
fn ring_seg(buf: &DmaBuf) -> DmaSeg {
    DmaSeg {
        len: buf.len(),
        ..buf.seg()
    }
}

/// `azalia_params2fmt`: the stream format register value of `param`; `EINVAL` for more
/// than `HDA_MAX_CHANNELS` channels or a rate the controller does not make, each with the
/// C's message, and (provisional row 1004) for no channel or a precision the format has no
/// code for, which the C writes as `0xffff` channels and as 8 bits.
pub fn azalia_params2fmt(param: &AudioParams) -> Result<u16, Errno> {
    if param.channels > HDA_MAX_CHANNELS as u32 {
        printf(format_args!(
            "azalia_params2fmt: too many channels: {}\n",
            param.channels
        ));
        return Err(Errno::EINVAL);
    }

    let bits = match param.precision {
        8 => Some(HDA_SD_FMT_BITS_8_16),
        16 => Some(HDA_SD_FMT_BITS_16_16),
        20 => Some(HDA_SD_FMT_BITS_20_32),
        24 => Some(HDA_SD_FMT_BITS_24_32),
        32 => Some(HDA_SD_FMT_BITS_32_32),
        _ => None,
    };

    let rate = match param.sample_rate {
        192000 => HDA_SD_FMT_BASE_48 | HDA_SD_FMT_MULT_X4 | HDA_SD_FMT_DIV_BY1,
        176400 => HDA_SD_FMT_BASE_44 | HDA_SD_FMT_MULT_X4 | HDA_SD_FMT_DIV_BY1,
        96000 => HDA_SD_FMT_BASE_48 | HDA_SD_FMT_MULT_X2 | HDA_SD_FMT_DIV_BY1,
        88200 => HDA_SD_FMT_BASE_44 | HDA_SD_FMT_MULT_X2 | HDA_SD_FMT_DIV_BY1,
        48000 => HDA_SD_FMT_BASE_48 | HDA_SD_FMT_MULT_X1 | HDA_SD_FMT_DIV_BY1,
        44100 => HDA_SD_FMT_BASE_44 | HDA_SD_FMT_MULT_X1 | HDA_SD_FMT_DIV_BY1,
        32000 => HDA_SD_FMT_BASE_48 | HDA_SD_FMT_MULT_X2 | HDA_SD_FMT_DIV_BY3,
        22050 => HDA_SD_FMT_BASE_44 | HDA_SD_FMT_MULT_X1 | HDA_SD_FMT_DIV_BY2,
        16000 => HDA_SD_FMT_BASE_48 | HDA_SD_FMT_MULT_X1 | HDA_SD_FMT_DIV_BY3,
        11025 => HDA_SD_FMT_BASE_44 | HDA_SD_FMT_MULT_X1 | HDA_SD_FMT_DIV_BY4,
        8000 => HDA_SD_FMT_BASE_48 | HDA_SD_FMT_MULT_X1 | HDA_SD_FMT_DIV_BY6,
        // default, and 384000
        rate => {
            printf(format_args!(
                "azalia_params2fmt: invalid sample_rate: {rate}\n"
            ));
            return Err(Errno::EINVAL);
        }
    };

    // XXX: can channels be >2 ?
    match (bits, param.channels) {
        (Some(bits), 1..) => Ok((param.channels - 1) as u16 | bits | rate),
        _ => Err(Errno::EINVAL),
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use std::boxed::Box;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::sync::MutexGuard;
    use std::vec;
    use std::vec::Vec;

    use hal::dev::mmio::DevCache;
    use sysdefs::base::types::Paddr;

    use super::*;
    use crate::dev::bus_dma::FakeDmaTag;
    use crate::dev::pci::pcivar::FakeChipset;
    use crate::reftest::{assert_complete, assert_defines};
    use crate::testutil;

    // --- a simulated codec link ---------------------------------------------------------------

    /// The state behind [`FakeLink`]: fixed answers, the registers the mixer writes and reads
    /// back, and a log of the verbs sent.
    #[derive(Default)]
    pub(crate) struct FakeHda {
        /// (node, verb, parameter) -> the codec's answer, looked up first: the parameters,
        /// configuration defaults and connection list entries of a simulated codec.
        pub(crate) table: HashMap<(NidT, u32, u32), u32>,
        /// (node, output?, left?, index) -> mute bit | gain.
        pub(crate) amps: HashMap<(NidT, bool, bool, u32), u32>,
        /// Node -> connection select.
        pub(crate) conn_sel: HashMap<NidT, u32>,
        /// Node -> pin widget control.
        pub(crate) pin_ctl: HashMap<NidT, u32>,
        /// Every verb sent: (node, verb, parameter).
        pub(crate) log: Vec<(NidT, u32, u32)>,
    }

    impl FakeHda {
        fn verb(&mut self, nid: NidT, control: u32, param: u32) -> u32 {
            self.log.push((nid, control, param));
            if let Some(&answer) = self.table.get(&(nid, control, param)) {
                return answer;
            }
            match control {
                CORB_GET_AMPLIFIER_GAIN_MUTE => self.amp(
                    nid,
                    param & CORB_GAGM_OUTPUT != 0,
                    param & CORB_GAGM_LEFT != 0,
                    param & 0xf, // the input's index
                ),
                CORB_SET_AMPLIFIER_GAIN_MUTE => {
                    let key = (
                        nid,
                        param & CORB_AGM_OUTPUT != 0,
                        param & CORB_AGM_LEFT != 0,
                        (param >> CORB_AGM_INDEX_SHIFT) & 0xf,
                    );
                    self.amps.insert(key, param & 0xff);
                    0
                }
                CORB_GET_CONNECTION_SELECT_CONTROL => *self.conn_sel.get(&nid).unwrap_or(&0),
                CORB_SET_CONNECTION_SELECT_CONTROL => {
                    self.conn_sel.insert(nid, param);
                    0
                }
                CORB_GET_PIN_WIDGET_CONTROL => *self.pin_ctl.get(&nid).unwrap_or(&0),
                CORB_SET_PIN_WIDGET_CONTROL => {
                    self.pin_ctl.insert(nid, param);
                    0
                }
                _ => 0,
            }
        }

        /// The amplifier register (node, output?, left?, index).
        pub(crate) fn amp(&self, nid: NidT, output: bool, left: bool, index: u32) -> u32 {
            *self.amps.get(&(nid, output, left, index)).unwrap_or(&0)
        }
    }

    /// A simulated HD Audio link: [`HdaLink`] over a [`FakeHda`], one per test (no global:
    /// the tests run in parallel and each counts its own verbs). It replaces LZ's thread-local
    /// `fake_comresp` hook.
    #[derive(Default)]
    pub(crate) struct FakeLink {
        /// The simulated codec.
        pub(crate) hda: RefCell<FakeHda>,
        /// What [`HdaLink::subid`] answers.
        pub(crate) subid: u32,
    }

    impl FakeLink {
        /// A link whose codec answers 0 to every verb the table does not hold.
        pub(crate) fn new() -> Self {
            Self::default()
        }

        /// Answer `answer` to verb `control` with `param` on node `nid`.
        pub(crate) fn answer(&self, nid: NidT, control: u32, param: u32, answer: u32) {
            self.hda
                .borrow_mut()
                .table
                .insert((nid, control, param), answer);
        }
    }

    impl HdaLink for FakeLink {
        fn comresp(&self, caddr: i32, nid: NidT, control: u32, param: u32) -> Result<u32, Errno> {
            assert_eq!(caddr, 0, "one codec at address 0");
            Ok(self.hda.borrow_mut().verb(nid, control, param))
        }

        fn xname(&self) -> &'static str {
            "azalia0"
        }

        fn subid(&self) -> u32 {
            self.subid
        }
    }

    // --- a synthetic codec --------------------------------------------------------------------

    /// A widget of type `type_` with node ID `nid`, enabled, connected to `connections`, the
    /// first selected.
    fn widget(nid: NidT, type_: u32, widgetcap: u32, connections: &[NidT]) -> Widget {
        let mut w = Widget::new();
        w.nid = nid;
        w.type_ = type_;
        w.widgetcap = widgetcap | (type_ << 20);
        w.enable = true;
        w.mixer_class = -1;
        w.connections = connections.to_vec();
        w.selected = if connections.is_empty() { -1 } else { 0 };
        w
    }

    /// A pin widget whose configuration default says `device`, `port`, `association` and
    /// `sequence`, with capabilities `cap`.
    fn pin(nid: NidT, cap: u32, device: u32, port: u32, conns: &[NidT]) -> Widget {
        let mut w = widget(nid, COP_AWTYPE_PIN_COMPLEX, COP_AWCAP_CONNLIST, conns);
        let p = &mut w.d.pin;
        p.cap = cap;
        p.device = device;
        p.config = (port << CORB_CD_PORT_OFFSET) | (device << CORB_CD_DEVICE_OFFSET);
        w
    }

    /// The audio function of QEMU's `hda-output` shape, plus a mixer: function node 1, a
    /// stereo DAC (2), a mixer (3) fed by the DAC, a fixed speaker pin (4) fed by the mixer and a
    /// line-out jack (5) fed by the DAC. Built by hand, with no link behind it: the functions
    /// that send verbs take a [`FakeLink`].
    pub(crate) fn test_codec() -> Codec {
        let mut codec = Codec::new();
        codec.audiofunc = 1;
        codec.wstart = 2;
        codec.wend = 6;
        codec.w = vec![Widget::new(), Widget::new()];
        codec.w[1].nid = 1;
        codec.w[1].enable = true;
        let mut dac = widget(2, COP_AWTYPE_AUDIO_OUTPUT, COP_AWCAP_STEREO, &[]);
        dac.d.audio = WidgetAudio {
            encodings: COP_STREAM_FORMAT_PCM,
            bits_rates: COP_PCM_B16 | COP_PCM_R441 | COP_PCM_R480,
        };
        codec.w.push(dac);
        codec
            .w
            .push(widget(3, COP_AWTYPE_AUDIO_MIXER, COP_AWCAP_CONNLIST, &[2]));
        codec.w.push(pin(
            4,
            COP_PINCAP_OUTPUT,
            CORB_CD_SPEAKER,
            CORB_CD_FIXED,
            &[3],
        ));
        codec.w.push(pin(
            5,
            COP_PINCAP_OUTPUT,
            CORB_CD_LINEOUT,
            CORB_CD_JACK,
            &[2],
        ));
        codec.speaker = -1;
        codec.speaker2 = -1;
        codec.spkr_dac = -1;
        codec.mic = -1;
        codec.fhp = -1;
        codec
    }

    /// The name of widget `nid`, up to its NUL.
    fn name(codec: &Codec, nid: NidT) -> &str {
        let n = &codec.wi(nid).name;
        let len = n.iter().position(|&b| b == 0).unwrap_or(n.len());
        core::str::from_utf8(&n[..len]).unwrap()
    }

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
        let names = assert_defines!(defs;
            AUFMT_MAX_FREQUENCIES, ICH_PCI_HDBARL, ICH_PCI_HDBARU, ICH_PCI_HDCTL,
            ICH_PCI_HDCTL_CLKDETCLR, ICH_PCI_HDCTL_CLKDETEN, ICH_PCI_HDCTL_CLKDETINV,
            ICH_PCI_HDCTL_SIGNALMODE, ICH_PCI_HDTCSEL, ICH_PCI_HDTCSEL_MASK, ICH_PCI_MMC,
            ICH_PCI_MMC_ME, UNSOLQ_SIZE, ATI_PCIE_SNOOP_REG, ATI_PCIE_SNOOP_MASK,
            ATI_PCIE_SNOOP_ENABLE, NVIDIA_PCIE_SNOOP_REG, NVIDIA_PCIE_SNOOP_MASK,
            NVIDIA_PCIE_SNOOP_ENABLE, NVIDIA_HDA_ISTR_COH_REG, NVIDIA_HDA_OSTR_COH_REG,
            NVIDIA_HDA_STR_COH_ENABLE, INTEL_PCIE_NOSNOOP_REG, INTEL_PCIE_NOSNOOP_MASK,
            INTEL_PCIE_NOSNOOP_ENABLE, MAX_PINS,
        );
        for prefix in ["ICH_PCI_", "ATI_", "NVIDIA_", "INTEL_", "UNSOLQ_", "AUFMT_"] {
            assert_complete(&defs, prefix, &names);
        }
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
    fn paths_through_the_widgets() {
        let codec = test_codec();
        // pin 4 -> mixer 3 -> DAC 2
        assert_eq!(azalia_codec_find_defdac(&codec, 4, 0), 2);
        assert_eq!(azalia_codec_find_defdac(&codec, 5, 0), 2);
        assert!(azalia_widget_check_conn(&codec, 3, 0));
        // the speaker is the only user of the mixer
        assert_eq!(azalia_widget_sole_conn(&codec, 3), 4);
        // no ADC
        assert_eq!(azalia_codec_find_defadc(&codec, 4, 0), -1);

        // The C's guard against `selected` (the size of a pointer), and a selection past the
        // list, which the C would read beyond.
        let mut w = widget(9, COP_AWTYPE_AUDIO_SELECTOR, 0, &[2, 3]);
        assert_eq!(azalia_selected_conn(&w), Some(2));
        w.selected = 1;
        assert_eq!(azalia_selected_conn(&w), Some(3));
        w.selected = 2;
        assert_eq!(azalia_selected_conn(&w), None);
        w.selected = 8;
        assert_eq!(azalia_selected_conn(&w), None);
        w.selected = -1;
        assert_eq!(azalia_selected_conn(&w), None);
    }

    #[test]
    fn pins_sort_by_priority_stably() {
        let p = |nid, prio| IoPin { nid, conv: 2, prio };
        let sorted = azalia_sorted_pins(&[p(4, 0x10), p(5, 0x01), p(6, 0x10), p(7, 0x00)]).unwrap();
        let nids: Vec<NidT> = sorted.iter().map(|p| p.nid).collect();
        assert_eq!(nids, [7, 5, 4, 6]);
    }

    #[test]
    fn groups_labels_and_formats() {
        let link = FakeLink::new();
        let mut codec = test_codec();
        for i in codec.widgets() {
            if codec.wi(i).type_ == COP_AWTYPE_AUDIO_OUTPUT {
                codec.a_dacs[codec.na_dacs as usize] = i;
                codec.na_dacs += 1;
            }
        }
        codec.speaker = 4;
        codec.spkr_dac = azalia_codec_find_defdac(&codec, 4, 0);
        azalia_codec_sort_pins(&mut codec).unwrap();
        // the speaker itself is not an output jack
        assert_eq!(
            codec.opins,
            [IoPin {
                nid: 5,
                conv: 2,
                prio: 0
            }]
        );
        azalia_init_dacgroup(&mut codec).unwrap();
        assert_eq!(codec.dacs.ngroups, 1);
        assert_eq!(codec.dacs.groups[0].nconv, 1);
        assert_eq!(codec.dacs.groups[0].conv[0], 2);
        assert_eq!(codec.adcs.ngroups, 0);

        azalia_widget_label_widgets(&mut codec).unwrap();
        assert_eq!(name(&codec, 2), "dac-0:1");
        assert_eq!(name(&codec, 4), "spkr");
        assert_eq!(name(&codec, 5), "line");
        // the mixer only feeds the speaker: it takes its name
        assert_eq!(name(&codec, 3), "spkr");
        assert_eq!(codec.wi(3).parent, 4);

        azalia_codec_construct_format(&link, &mut codec, 0, 0).unwrap();
        assert_eq!(codec.nformats(), 1);
        let f = codec.formats[0];
        assert_eq!(
            (f.mode, f.encoding, f.precision, f.channels),
            (AUMODE_PLAY, AUDIO_ENCODING_SLINEAR_LE, 16, 2)
        );
        assert_eq!(&f.frequency[..f.frequency_type as usize], &[44100, 48000]);
    }

    #[test]
    fn add_bits_one_format_per_size() {
        let mut codec = test_codec();
        azalia_codec_add_bits(
            &mut codec,
            2,
            COP_PCM_B8 | COP_PCM_B16 | COP_PCM_R80 | COP_PCM_R3840,
            AUMODE_RECORD,
        );
        assert_eq!(codec.nformats(), 2);
        assert_eq!(codec.formats[0].encoding, AUDIO_ENCODING_ULINEAR_LE);
        assert_eq!(codec.formats[0].precision, 8);
        assert_eq!(codec.formats[1].encoding, AUDIO_ENCODING_SLINEAR_LE);
        assert_eq!(codec.formats[1].frequency_type, 2);
        assert_eq!(&codec.formats[1].frequency[..2], &[8000, 384000]);
    }

    // --- the codec walk over a link ----------------------------------------------------------

    /// A codec in the shape of QEMU's `hda-duplex`, answered by a [`FakeLink`]'s table: the
    /// root (0) with one function group, the audio function (1) with widgets 2 to 5: a stereo
    /// DAC (2), a stereo ADC (3) fed by the microphone, a line-out jack (4) fed by the DAC and
    /// a microphone jack (5). `pin4_conns` is the line-out's connection list response, `len`
    /// entries of eight bits.
    fn duplex_link(pin4_conns: u32, len: u32) -> FakeLink {
        let link = FakeLink::new();
        let param = |nid, p, v| link.answer(nid, CORB_GET_PARAMETER, p, v);
        param(CORB_NID_ROOT, COP_VENDOR_ID, 0x1af4_0022);
        param(CORB_NID_ROOT, COP_REVISION_ID, 0x0010_0101);
        param(CORB_NID_ROOT, COP_SUBORDINATE_NODE_COUNT, 0x0001_0001);
        param(1, COP_FUNCTION_GROUP_TYPE, COP_FTYPE_AUDIO);
        param(1, COP_SUBORDINATE_NODE_COUNT, 0x0002_0004);
        param(1, COP_STREAM_FORMATS, COP_STREAM_FORMAT_PCM);
        param(1, COP_PCM, COP_PCM_B16 | COP_PCM_R441 | COP_PCM_R480);
        param(
            2,
            COP_AUDIO_WIDGET_CAP,
            (COP_AWTYPE_AUDIO_OUTPUT << 20) | COP_AWCAP_STEREO,
        );
        param(
            3,
            COP_AUDIO_WIDGET_CAP,
            (COP_AWTYPE_AUDIO_INPUT << 20) | COP_AWCAP_STEREO | COP_AWCAP_CONNLIST,
        );
        param(3, COP_CONNECTION_LIST_LENGTH, 1);
        link.answer(3, CORB_GET_CONNECTION_LIST_ENTRY, 0, 5);
        param(
            4,
            COP_AUDIO_WIDGET_CAP,
            (COP_AWTYPE_PIN_COMPLEX << 20) | COP_AWCAP_STEREO | COP_AWCAP_CONNLIST,
        );
        param(4, COP_PINCAP, COP_PINCAP_OUTPUT);
        param(4, COP_CONNECTION_LIST_LENGTH, len);
        link.answer(4, CORB_GET_CONNECTION_LIST_ENTRY, 0, pin4_conns);
        // jack, rear, 1/8", green, line-out, association 1
        link.answer(4, CORB_GET_CONFIGURATION_DEFAULT, 0, 0x0101_4010);
        param(
            5,
            COP_AUDIO_WIDGET_CAP,
            (COP_AWTYPE_PIN_COMPLEX << 20) | COP_AWCAP_STEREO,
        );
        param(5, COP_PINCAP, COP_PINCAP_INPUT);
        // jack, rear, 1/8", pink, microphone, association 2
        link.answer(5, CORB_GET_CONFIGURATION_DEFAULT, 0, 0x01a1_9020);
        link
    }

    #[test]
    fn codec_init_walks_the_widgets() {
        let link = duplex_link(2, 1);
        let mut codec = Codec::new();
        azalia_codec_init(&link, &mut codec).unwrap();

        assert_eq!(codec.vid, 0x1af4_0022);
        assert_eq!((codec.name, codec.qrks), (None, AZ_QRK_NONE));
        assert_eq!((codec.audiofunc, codec.wstart, codec.wend), (1, 2, 6));
        assert_eq!(codec.w.len(), 6);
        for nid in 2..6 {
            assert!(codec.wi(nid).enable, "widget {nid}");
            assert_eq!(codec.wi(nid).nid, nid);
        }
        assert_eq!(codec.wi(4).connections, [2]);
        assert_eq!(codec.wi(3).connections, [5]);
        assert_eq!(codec.wi(4).d.pin.device, CORB_CD_LINEOUT);
        assert_eq!(codec.wi(5).d.pin.device, CORB_CD_MICIN);
        assert_eq!(name(&codec, 0), "root");
        assert_eq!(name(&codec, 1), "hdaudio");

        // one analog DAC group and one ADC group
        assert_eq!(codec.dacs.ngroups, 1);
        assert_eq!(codec.dacs.groups[0].conv[..1], [2]);
        assert_eq!(codec.adcs.ngroups, 1);
        assert_eq!(codec.adcs.groups[0].conv[..1], [3]);
        // a play and a record format, each 16 bits stereo at 44.1 and 48 kHz
        assert_eq!(codec.nformats(), 2);
        let modes: Vec<i32> = codec.formats.iter().map(|f| f.mode).collect();
        assert_eq!(modes, [AUMODE_PLAY, AUMODE_RECORD]);
        // the three classes come first in the mixer
        assert!(codec.mixers.len() > 3);
        assert_eq!(
            codec.mixers[0].devinfo.type_,
            sysdefs::dev::audioio::AUDIO_MIXER_CLASS
        );
        // the line-out's pin control was set to output
        let hda = link.hda.borrow();
        assert_eq!(
            hda.pin_ctl.get(&4).map(|c| c & CORB_PWC_OUTPUT),
            Some(CORB_PWC_OUTPUT)
        );
        // every verb went to a node of the codec
        assert!(hda.log.iter().all(|&(nid, _, _)| (0..6).contains(&nid)));
    }

    #[test]
    fn codec_init_refuses_an_audio_function_past_the_widgets() {
        // provisional row 1000: the function group is node 5, its widgets 2 and 3
        let link = duplex_link(2, 1);
        link.answer(
            CORB_NID_ROOT,
            CORB_GET_PARAMETER,
            COP_SUBORDINATE_NODE_COUNT,
            0x0005_0001,
        );
        link.answer(
            5,
            CORB_GET_PARAMETER,
            COP_FUNCTION_GROUP_TYPE,
            COP_FTYPE_AUDIO,
        );
        link.answer(
            5,
            CORB_GET_PARAMETER,
            COP_SUBORDINATE_NODE_COUNT,
            0x0002_0002,
        );
        let mut codec = Codec::new();
        assert_eq!(azalia_codec_init(&link, &mut codec), Err(Errno::EIO));
        assert!(codec.w.is_empty());

        // the C's own check: widgets that start below 2
        let link = duplex_link(2, 1);
        link.answer(
            1,
            CORB_GET_PARAMETER,
            COP_SUBORDINATE_NODE_COUNT,
            0x0001_0004,
        );
        let mut codec = Codec::new();
        assert_eq!(azalia_codec_init(&link, &mut codec), Err(Errno::EIO));
    }

    #[test]
    fn a_node_the_codec_does_not_have_reads_empty() {
        // provisional row 1002: the line-out lists node 0x30 besides the DAC
        let link = duplex_link((0x30 << 8) | 2, 2);
        let mut codec = Codec::new();
        azalia_codec_init(&link, &mut codec).unwrap();
        assert_eq!(codec.wi(4).connections, [2, 0x30]);
        assert!(!azalia_widget_enabled(&codec, 0x30));
        assert!(!codec.wi(0x30).enable);
        assert_eq!(codec.wi(0x30).nid, 0);
        assert_eq!(codec.wi(-1).nconnections(), 0);
        assert!(codec.wi_mut(0x30).is_none());
        assert!(codec.wi_mut(-1).is_none());
        // the walk still found the DAC behind the line-out
        assert_eq!(azalia_codec_find_defdac(&codec, 4, 0), 2);
    }

    #[test]
    fn streams_connect_and_disconnect_the_current_group() {
        let link = duplex_link(2, 1);
        let mut codec = Codec::new();
        azalia_codec_init(&link, &mut codec).unwrap();
        link.hda.borrow_mut().log.clear();

        // stream 1, 48 kHz, 16 bits, stereo
        azalia_codec_connect_stream(&link, &codec, AUMODE_PLAY, 1, 0x0011).unwrap();
        assert_eq!(
            link.hda.borrow().log,
            [
                (2, CORB_SET_CONVERTER_FORMAT, 0x0011),
                (2, CORB_SET_CONVERTER_STREAM_CHANNEL, 1 << 4),
            ]
        );
        link.hda.borrow_mut().log.clear();
        azalia_codec_disconnect_stream(&link, &codec, AUMODE_RECORD).unwrap();
        assert_eq!(
            link.hda.borrow().log,
            [(3, CORB_SET_CONVERTER_STREAM_CHANNEL, 0)]
        );
    }

    #[test]
    fn codec_delete_frees_the_widgets_with_their_connections() {
        // provisional row 1006: the connection lists go with the widgets
        let link = duplex_link(2, 1);
        let mut codec = Codec::new();
        azalia_codec_init(&link, &mut codec).unwrap();
        assert!(!codec.mixers.is_empty());
        azalia_codec_delete(&mut codec).unwrap();
        assert!(codec.w.is_empty());
        assert!(codec.mixers.is_empty());
        assert_eq!(codec.nformats(), 0);
        assert!(codec.opins.is_empty() && codec.ipins.is_empty());
        // a widget lookup after the delete reads the empty widget
        assert_eq!(codec.wi(4).nconnections(), 0);
    }

    #[test]
    fn a_connection_list_with_a_range_reads_as_the_specification_lays_it_out() {
        // Mixer 3 of the test codec: five 8-bit entries, 2, a range to 4, 8, 10 and 12,
        // four to an answer; provisional row 1001 (the C read 2, 3, 4, 5, 6, 7).
        let link = FakeLink::new();
        let mut codec = test_codec();
        link.answer(3, CORB_GET_PARAMETER, COP_CONNECTION_LIST_LENGTH, 5);
        link.answer(3, CORB_GET_CONNECTION_LIST_ENTRY, 0, 0x0a08_8402);
        link.answer(3, CORB_GET_CONNECTION_LIST_ENTRY, 4, 0x0000_000c);
        link.answer(3, CORB_GET_CONNECTION_SELECT_CONTROL, 0, 3);
        azalia_widget_init_connection(&link, &mut codec, 3).unwrap();
        assert_eq!(codec.wi(3).connections, [2, 3, 4, 8, 10, 12]);
        assert_eq!(codec.wi(3).selected, 3);
        let asked: Vec<u32> = link
            .hda
            .borrow()
            .log
            .iter()
            .filter(|&&(_, verb, _)| verb == CORB_GET_CONNECTION_LIST_ENTRY)
            .map(|&(_, _, index)| index)
            .collect();
        // each pass asks by entry index
        assert_eq!(asked, [0, 4, 0, 4]);

        // the long form, two to an answer: 2, a range to 5, 9
        let link = FakeLink::new();
        link.answer(
            3,
            CORB_GET_PARAMETER,
            COP_CONNECTION_LIST_LENGTH,
            COP_CLL_LONG | 3,
        );
        link.answer(3, CORB_GET_CONNECTION_LIST_ENTRY, 0, 0x8005_0002);
        link.answer(3, CORB_GET_CONNECTION_LIST_ENTRY, 2, 0x0000_0009);
        azalia_widget_init_connection(&link, &mut codec, 3).unwrap();
        assert_eq!(codec.wi(3).connections, [2, 3, 4, 5, 9]);

        // a range that ends before it starts holds nothing: 6, a range to 4, 7
        let link = FakeLink::new();
        link.answer(3, CORB_GET_PARAMETER, COP_CONNECTION_LIST_LENGTH, 3);
        link.answer(3, CORB_GET_CONNECTION_LIST_ENTRY, 0, 0x0007_8406);
        azalia_widget_init_connection(&link, &mut codec, 3).unwrap();
        assert_eq!(codec.wi(3).connections, [6, 7]);
    }

    #[test]
    fn a_record_slave_is_judged_by_the_amplifier_it_was_chosen_for() {
        // Provisional row 1011: the C judged a record selector by its input amplifier and a
        // pin by its output amplifier (or skipped it unless of the record class).
        const AMP: u32 = 4 << 8;
        fn slaves(sel_out: u32, pin_in: u32) -> Codec {
            let mut codec = test_codec();
            let mut sel = widget(6, COP_AWTYPE_AUDIO_SELECTOR, COP_AWCAP_OUTAMP, &[]);
            sel.mixer_class = AZ_CLASS_RECORD;
            sel.outamp_cap = sel_out;
            codec.w.push(sel);
            let mut adc = widget(7, COP_AWTYPE_AUDIO_INPUT, COP_AWCAP_INAMP, &[]);
            adc.inamp_cap = pin_in;
            codec.w.push(adc);
            // a pin of the input class, set to receive
            let mut mic = widget(8, COP_AWTYPE_PIN_COMPLEX, COP_AWCAP_INAMP, &[]);
            mic.mixer_class = AZ_CLASS_INPUT;
            mic.inamp_cap = pin_in;
            codec.w.push(mic);
            // a pin of the record class, set to send
            let mut out = widget(9, COP_AWTYPE_PIN_COMPLEX, COP_AWCAP_INAMP, &[]);
            out.mixer_class = AZ_CLASS_RECORD;
            out.inamp_cap = pin_in;
            codec.w.push(out);
            codec.wend = 10;
            codec
        }

        // the first pass: every amplifier with a mute and steps
        let link = FakeLink::new();
        link.answer(9, CORB_GET_PIN_WIDGET_CONTROL, 0, CORB_PWC_OUTPUT);
        let mut codec = slaves(COP_AMPCAP_MUTE | AMP, COP_AMPCAP_MUTE | AMP);
        azalia_codec_init_volgroups(&link, &mut codec).unwrap();
        assert_eq!(codec.recvols.slaves[..4], [6, 7, 8, 9]);
        assert_eq!(codec.recvols.nslaves, 4);
        assert_eq!(codec.recvols.mask, 0b1111);
        // the selector by its output amplifier, both pins asked, the sending one left out
        // (the C: 0b0010, the ADC alone)
        assert_eq!(codec.recvols.cur, 0b0111);

        // the second pass, when no amplifier has a mute
        let link = FakeLink::new();
        link.answer(9, CORB_GET_PIN_WIDGET_CONTROL, 0, CORB_PWC_OUTPUT);
        let mut codec = slaves(AMP, AMP);
        azalia_codec_init_volgroups(&link, &mut codec).unwrap();
        assert_eq!(codec.recvols.slaves[..4], [6, 7, 8, 9]);
        // the input-class pin asked too (the C skipped it: 0b0011)
        assert_eq!(codec.recvols.cur, 0b0111);
        let asked: Vec<NidT> = link
            .hda
            .borrow()
            .log
            .iter()
            .filter(|&&(_, verb, _)| verb == CORB_GET_PIN_WIDGET_CONTROL)
            .map(|&(nid, _, _)| nid)
            .collect();
        assert_eq!(asked, [8, 9]);
    }

    // --- the controller over a register double ------------------------------------------------

    // The controller's registers are a page of host memory mapped with `km::map_device`: a
    // register reads back what was last written, so a poll for a bit the driver just wrote
    // succeeds at once, and a test writes the "hardware's" registers (RIRBWP, a stream's
    // LPIB) and the RIRB's entries itself. The DMA memory is `FakeDmaTag`'s, at bus addresses
    // below 4 GB. The whole interrupt loop cannot run on such memory (INTSTS never clears):
    // the tests drive one pass of it.

    /// A frame of host memory for the registers.
    fn device_frame() -> Paddr {
        #[repr(C, align(4096))]
        struct DevPage([u8; 4096]);
        let p = Box::into_raw(Box::new(DevPage([0; 4096])));
        Paddr::new(p.expose_provenance())
    }

    /// A controller core over the double, with what a test checks beside it; the drop
    /// takes the timeout's handle back (the detach's `del_barrier` and `clear`), so the core
    /// goes with the test's memory.
    pub(crate) struct Hw {
        pub(crate) core: MArc<AzaliaCore>,
        pub(crate) dma: &'static FakeDmaTag,
        pub(crate) chip: &'static FakeChipset,
        pub(crate) tag: Pcitag,
        _g: MutexGuard<'static, ()>,
    }

    impl Drop for Hw {
        fn drop(&mut self) {
            self.core.unsol_to.del_barrier();
            self.core.unsol_to.clear();
        }
    }

    impl Hw {
        /// The registers.
        fn regs(&self) -> &Mmio<Hda> {
            &self.core.regs
        }

        /// The rings under `AUDIO_LOCK`, given to `f`.
        fn rings<R>(&self, f: impl FnOnce(&mut Rings) -> R) -> R {
            let mut lk = AUDIO_LOCK.lock();
            f(self.core.rings.get_mut(&mut lk))
        }

        /// RIRB entry `i` written as the controller would.
        fn put_rirb(&self, i: u32, resp: u32, resp_ex: u32) {
            self.rings(|r| {
                let rirb = r.rirb.as_mut().unwrap();
                rirb.write::<u32>(i as usize * 8, resp.to_le());
                rirb.write::<u32>(i as usize * 8 + 4, resp_ex.to_le());
            });
        }

        /// CORB entry `i`.
        fn corb(&self, i: u32) -> u32 {
            self.rings(|r| u32::from_le(r.corb.as_ref().unwrap().read::<u32>(i as usize * 4)))
        }
    }

    /// A controller of `len` bytes of registers whose `GCAP` is `gcap`, with a codec at
    /// address 0 and 256-entry rings on offer; nothing initialised.
    pub(crate) fn hw(len: usize, gcap: u16) -> Hw {
        let g = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let regs: Mmio<Hda> =
            crate::vm::km::map_device(device_frame(), len, DevCache::Device).unwrap();
        regs.write(reg::GCAP, gcap);
        regs.write(reg::STATESTS, 0x0001);
        regs.write(
            reg::CORBSIZE,
            HDA_CORBSIZE_CORBSZCAP_256 | HDA_CORBSIZE_CORBSZCAP_16,
        );
        regs.write(reg::RIRBSIZE, HDA_RIRBSIZE_RIRBSZCAP_256);
        let dma = FakeDmaTag::make();
        let mut chip = FakeChipset::new();
        chip.add(0, 1, 0, 0x2668_8086, 0x0403_0000);
        let chip = chip.leak();
        let tag = chip.make_tag(0, 1, 0);
        let dmat: DmaRef = Box::leak(Box::new(dma));
        let core =
            AzaliaCore::new("azalia0", regs, dmat, chip, tag, 0x2668_8086, 0x1234_5678).unwrap();
        Hw {
            core,
            dma,
            chip,
            tag,
            _g: g,
        }
    }

    /// QEMU's `intel-hda` (4 output, 4 input streams, 64-bit), initialised; its codec state.
    pub(crate) fn initialised() -> (Hw, Soft) {
        let hw = hw(4096, 0x4401);
        let mut s = Soft::new();
        azalia_init(&hw.core, &mut s, false).unwrap();
        (hw, s)
    }

    #[test]
    fn init_reads_the_capabilities_and_starts_the_rings() {
        let (hw, s) = initialised();
        let caps = hw.core.caps();
        assert_eq!((caps.nistreams, caps.nostreams, caps.nbstreams), (4, 4, 0));
        assert!(caps.ok64);
        // 256 entries offered: the largest is taken
        assert_eq!((caps.corb_entries, caps.rirb_entries), (256, 256));
        assert_eq!(
            hw.regs().read(reg::CORBSIZE),
            0x60 | HDA_CORBSIZE_CORBSIZE_256
        );
        assert_eq!(
            hw.regs().read(reg::RIRBSIZE),
            0x40 | HDA_RIRBSIZE_RIRBSIZE_256
        );
        assert_eq!(s.codecs.len(), 1);
        assert_eq!(s.codecs[0].address, 0);

        // the rings' addresses, both halves
        assert_eq!(
            u64::from(hw.regs().read(reg::CORBLBASE)),
            s.corb_addr & 0xffff_ffff
        );
        assert_eq!(hw.regs().read(reg::CORBUBASE), ptr_upper32(s.corb_addr));
        assert_eq!(
            u64::from(hw.regs().read(reg::RIRBLBASE)),
            s.rirb_addr & 0xffff_ffff
        );
        assert_ne!(s.corb_addr, s.rirb_addr);
        hw.rings(|r| {
            assert_eq!(r.corb.as_ref().unwrap().seg().addr, s.corb_addr);
            assert_eq!(r.corb_entries, 256);
            assert_eq!(r.rirb.as_ref().unwrap().len(), 256 * 8);
            assert_eq!(r.unsolq.as_ref().unwrap().len(), UNSOLQ_SIZE);
            assert_eq!((r.rirb_rp, r.unsolq_rp, r.unsolq_wp), (0, 0, 0));
        });

        // running, a response per interrupt, the controller's interrupts on
        assert_ne!(hw.regs().read(reg::CORBCTL) & HDA_CORBCTL_CORBRUN, 0);
        assert_eq!(hw.regs().read(reg::CORBWP) & HDA_CORBWP_CORBWP, 0);
        assert_eq!(
            hw.regs().read(reg::RIRBCTL),
            HDA_RIRBCTL_RIRBDMAEN | HDA_RIRBCTL_RINTCTL
        );
        assert_eq!(hw.regs().read(reg::RINTCNT), 1);
        assert_eq!(hw.regs().read(reg::INTCTL), HDA_INTCTL_CIE | HDA_INTCTL_GIE);
        assert_eq!(
            hw.core.intctl.load(Ordering::Relaxed),
            HDA_INTCTL_CIE | HDA_INTCTL_GIE
        );
        assert_ne!(hw.regs().read(reg::GCTL) & HDA_GCTL_CRST, 0);

        // the streams in use: play on the first output descriptor, record on the first input
        assert_eq!(
            caps.stream(AUMODE_PLAY).regbase,
            HDA_SD_BASE + 4 * HDA_SD_SIZE
        );
        assert_eq!(caps.stream(AUMODE_PLAY).intr_bit, 1 << 4);
        assert_eq!(caps.stream(AUMODE_PLAY).number, 1);
        assert_eq!(caps.stream(AUMODE_RECORD).regbase, HDA_SD_BASE);
        assert_eq!(caps.stream(AUMODE_RECORD).number, 2);
    }

    #[test]
    fn the_capabilities_refuse_what_the_c_refuses() {
        // no codec
        let hw1 = hw(4096, 0x4401);
        hw1.regs().write(reg::STATESTS, 0);
        let mut s = Soft::new();
        assert_eq!(azalia_get_ctrlr_caps(&hw1.core, &mut s), Err(Errno::EIO));
        drop(hw1);

        // no CORB size
        let hw2 = hw(4096, 0x4401);
        hw2.regs().write(reg::CORBSIZE, 0);
        assert_eq!(azalia_get_ctrlr_caps(&hw2.core, &mut s), Err(Errno::EIO));
        drop(hw2);

        // no RIRB size
        let hw3 = hw(4096, 0x4401);
        hw3.regs().write(reg::RIRBSIZE, 0);
        assert_eq!(azalia_get_ctrlr_caps(&hw3.core, &mut s), Err(Errno::EIO));
        assert!(hw3.core.caps.get().is_none());
    }

    #[test]
    fn a_gcap_past_the_mapping_fails_the_attach() {
        // Row 1010: 0x100 bytes hold the global block and four stream descriptors; a GCAP
        // of four input streams puts the play stream on the fifth.
        let h = hw(0x100, 0x4401);
        let mut s = Soft::new();
        assert_eq!(azalia_get_ctrlr_caps(&h.core, &mut s), Err(Errno::EIO));
        assert!(s.codecs.is_empty());
        drop(h);
        // three input streams: the play stream is the fourth, the last that fits
        let h = hw(0x100, 0x4301);
        assert_eq!(azalia_get_ctrlr_caps(&h.core, &mut s), Ok(()));
    }

    #[test]
    fn a_verb_goes_out_and_its_answer_comes_back() {
        let (hw, _s) = initialised();
        // no RIRB interrupt pending: the answer alone
        hw.regs().write(reg::RIRBSTS, 0);
        // an unsolicited response from codec 0, then the answer
        hw.put_rirb(1, 0x0400_0000, RIRB_RESP_UNSOL);
        hw.put_rirb(2, 0x0000_abcd, 0);
        hw.regs().write(reg::RIRBWP, 2);

        let link = LockedLink(&hw.core);
        assert_eq!(
            link.comresp(0, 2, CORB_GET_PARAMETER, COP_VENDOR_ID),
            Ok(0xabcd)
        );
        // the verb in the CORB's next entry, the write pointer moved to it
        assert_eq!(
            hw.corb(1),
            (2 << 20) | (CORB_GET_PARAMETER << 8) | COP_VENDOR_ID
        );
        assert_eq!(hw.regs().read(reg::CORBWP) & HDA_CORBWP_CORBWP, 1);
        hw.rings(|r| {
            assert_eq!(r.rirb_rp, 2);
            // the unsolicited response waits for the timeout
            let e = r.unsol_pop().unwrap();
            assert_eq!((e.resp, e.resp_ex), (0x0400_0000, RIRB_RESP_UNSOL));
            assert!(r.unsol_pop().is_none());
        });
        // no interrupt was flagged: the timeout was not armed
        assert!(!hw.core.unsol_to.pending());

        // the next verb wraps nothing yet; with no answer it times out
        assert_eq!(
            link.comresp(0, 2, CORB_GET_PARAMETER, COP_VENDOR_ID),
            Err(Errno::ETIMEDOUT)
        );
        assert_eq!(hw.regs().read(reg::CORBWP) & HDA_CORBWP_CORBWP, 2);
    }

    #[test]
    fn the_corb_write_pointer_wraps() {
        let (hw, _s) = initialised();
        hw.regs().write(reg::RIRBSTS, 0);
        hw.regs().write(reg::CORBWP, 255);
        hw.put_rirb(1, 7, 0);
        hw.regs().write(reg::RIRBWP, 1);
        assert_eq!(LockedLink(&hw.core).comresp(1, 3, 0x705, 0), Ok(7));
        assert_eq!(hw.corb(0), (1 << 28) | (3 << 20) | (0x705 << 8));
        assert_eq!(hw.regs().read(reg::CORBWP), 0);
    }

    #[test]
    fn a_stopped_ring_sends_nothing() {
        let (hw, _s) = initialised();
        let link = LockedLink(&hw.core);
        hw.regs().write(reg::CORBCTL, 0);
        assert_eq!(link.comresp(0, 1, 0xf00, 0), Err(Errno::EIO));
        assert_eq!(hw.regs().read(reg::CORBWP), 0);
        hw.regs().write(reg::CORBCTL, HDA_CORBCTL_CORBRUN);
        hw.regs().write(reg::RIRBCTL, 0);
        assert_eq!(link.comresp(0, 1, 0xf00, 0), Err(Errno::EIO));
    }

    #[test]
    fn a_verb_alone_arms_no_timeout_and_an_empty_queue_takes_no_codec_lock() {
        // The QEMU workaround drains the RIRB after the answer; nothing unsolicited came,
        // so the timeout stays unarmed (the C arms it on every RIRB interrupt).
        let (hw, _s) = initialised();
        hw.put_rirb(1, 0x55, 0);
        hw.regs().write(reg::RIRBWP, 1);
        hw.regs().write(reg::RIRBSTS, HDA_RIRBSTS_RINTFL);
        assert_eq!(LockedLink(&hw.core).comresp(0, 1, 0xf00, 0), Ok(0x55));
        assert_eq!(
            hw.regs().read(reg::RIRBSTS),
            HDA_RIRBSTS_RINTFL | HDA_RIRBSTS_RIRBOIS
        );
        assert!(!hw.core.unsol_to.pending());
        // the timeout with an empty queue returns before the codec lock: it runs, on a
        // thread of its own, while a member (here the test) holds that lock; a timeout that
        // took the lock would wait, and the test fails after ten seconds instead of hanging
        let held = hw.core.soft.lock();
        let arg = MArc::erase(hw.core.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            azalia_rirb_kick_unsol_events(&arg);
            let _ = tx.send(());
        });
        let returned = rx.recv_timeout(std::time::Duration::from_secs(10)).is_ok();
        drop(held);
        assert!(
            returned,
            "the timeout waited for the codec lock with nothing queued"
        );
    }

    #[test]
    fn a_flagged_rirb_is_drained_after_the_answer() {
        // LZ's QEMU workaround: the answer returned, the RIRB interrupt's work done at once.
        let (hw, _s) = initialised();
        hw.put_rirb(1, 0x55, 0);
        hw.put_rirb(2, 0x0800_0000, RIRB_RESP_UNSOL);
        hw.regs().write(reg::RIRBWP, 2);
        hw.regs().write(reg::RIRBSTS, HDA_RIRBSTS_RINTFL);
        assert_eq!(LockedLink(&hw.core).comresp(0, 1, 0xf00, 0), Ok(0x55));
        hw.rings(|r| {
            assert_eq!(r.rirb_rp, 2);
            assert_eq!(r.unsol_pop().map(|e| e.resp), Some(0x0800_0000));
        });
        // acknowledged, and the unsolicited events' timeout armed
        assert_eq!(
            hw.regs().read(reg::RIRBSTS),
            HDA_RIRBSTS_RINTFL | HDA_RIRBSTS_RIRBOIS
        );
        assert!(hw.core.unsol_to.pending());
    }

    #[test]
    fn the_rirb_interrupt_queues_unsolicited_responses_and_drops_the_rest() {
        let (hw, _s) = initialised();
        hw.put_rirb(1, 0x0c00_0000, RIRB_RESP_UNSOL | 2);
        hw.put_rirb(2, 0x1234, 0);
        hw.put_rirb(3, 0x1000_0000, RIRB_RESP_UNSOL);
        hw.regs().write(reg::RIRBWP, 3);
        hw.regs().write(reg::RIRBSTS, 0);
        hw.rings(|r| azalia_rirb_intr(&hw.core, r));
        hw.rings(|r| {
            assert_eq!(r.rirb_rp, 3);
            let e = r.unsol_pop().unwrap();
            assert_eq!((rirb_resp_codec(e.resp_ex), rirb_unsol_tag(e.resp)), (2, 3));
            assert_eq!(r.unsol_pop().map(|e| rirb_unsol_tag(e.resp)), Some(4));
            assert!(r.unsol_pop().is_none());
        });
        assert_eq!(
            hw.regs().read(reg::RIRBSTS),
            HDA_RIRBSTS_RIRBOIS | HDA_RIRBSTS_RINTFL
        );
        assert!(hw.core.unsol_to.pending());
    }

    #[test]
    fn a_rirb_pointer_past_the_ring_is_no_answer() {
        // Provisional row 1012: a 16-entry RIRB and a controller that reports 0x20.
        let hw = hw(4096, 0x4401);
        hw.regs().write(reg::RIRBSIZE, HDA_RIRBSIZE_RIRBSZCAP_16);
        let mut s = Soft::new();
        azalia_init(&hw.core, &mut s, false).unwrap();
        assert_eq!(hw.core.caps().rirb_entries, 16);
        let rp = hw.rings(|r| r.rirb_rp);
        hw.put_rirb(1, 0x0800_0000, RIRB_RESP_UNSOL);
        hw.regs().write(reg::RIRBWP, 0x20);
        hw.regs().write(reg::RIRBSTS, 0);

        // the interrupt acknowledges and reads nothing (the C spins)
        hw.rings(|r| azalia_rirb_intr(&hw.core, r));
        hw.rings(|r| {
            assert_eq!(r.rirb_rp, rp);
            assert!(r.unsol_pop().is_none());
        });
        assert_eq!(
            hw.regs().read(reg::RIRBSTS),
            HDA_RIRBSTS_RIRBOIS | HDA_RIRBSTS_RINTFL
        );
        assert!(!hw.core.unsol_to.pending());
        // a response a command's poll queued still gets its timeout (the C arms it on
        // every interrupt)
        hw.rings(|r| {
            r.unsol_put(RirbEntry {
                resp: 0x0800_0000,
                resp_ex: RIRB_RESP_UNSOL,
            })
        });
        hw.rings(|r| azalia_rirb_intr(&hw.core, r));
        assert!(hw.core.unsol_to.pending());
        hw.rings(|r| {
            assert_eq!(r.rirb_rp, rp);
            assert!(r.unsol_pop().is_some() && r.unsol_pop().is_none());
        });

        // a command's poll runs out (the C reads a stale entry or loops)
        assert_eq!(
            hw.rings(|r| azalia_get_response(&hw.core, r)),
            Err(Errno::ETIMEDOUT)
        );
        hw.rings(|r| assert_eq!(r.rirb_rp, rp));

        // a pointer inside the ring is read again as before
        hw.put_rirb(1, 0x77, 0);
        hw.regs().write(reg::RIRBWP, 1);
        assert_eq!(hw.rings(|r| azalia_get_response(&hw.core, r)), Ok(0x77));
        drop(s);
    }

    #[test]
    fn the_unsolicited_queue_wraps_and_the_timeout_drains_it() {
        let (hw, s) = initialised();
        *hw.core.soft.lock() = s;
        hw.rings(|r| {
            // a full turn and one more: the oldest entry is overwritten, as the C's
            for i in 0..=UNSOLQ_SIZE as u32 {
                r.unsol_put(RirbEntry {
                    resp: i,
                    resp_ex: RIRB_RESP_UNSOL | 5,
                });
            }
            assert_eq!(r.unsolq_wp, 1);
        });
        // events of another codec than the one in use are skipped; all are popped
        hw.core.soft.lock().codecno = 0;
        azalia_rirb_kick_unsol_events(&MArc::erase(hw.core.clone()));
        hw.rings(|r| assert!(r.unsol_pop().is_none()));
    }

    #[test]
    fn suspend_and_resume_stop_and_restart_the_rings() {
        let (hw, s) = initialised();
        *hw.core.soft.lock() = s;
        hw.regs().write(reg::GCTL, HDA_GCTL_CRST | HDA_GCTL_UNSOL);
        // no codec in use: the CORB halts without a verb
        hw.core.soft.lock().codecs.clear();

        assert_eq!(azalia_suspend(&hw.core), Ok(()));
        assert_eq!(hw.regs().read(reg::INTCTL), 0);
        assert_eq!(hw.regs().read(reg::GCTL) & HDA_GCTL_UNSOL, 0);
        assert_eq!(hw.regs().read(reg::CORBCTL) & HDA_CORBCTL_CORBRUN, 0);
        assert_eq!(hw.regs().read(reg::RIRBCTL) & HDA_RIRBCTL_RIRBDMAEN, 0);
        assert_eq!(hw.regs().read(reg::STATESTS), HDA_STATESTS_SDIWAKE);

        let corb = hw.rings(|r| r.corb.as_ref().unwrap().seg().addr);
        assert_eq!(azalia_resume(&hw.core), Ok(()));
        // the same rings again, running
        assert_eq!(hw.rings(|r| r.corb.as_ref().unwrap().seg().addr), corb);
        assert_eq!(
            u64::from(hw.regs().read(reg::CORBLBASE)),
            corb & 0xffff_ffff
        );
        assert_ne!(hw.regs().read(reg::CORBCTL) & HDA_CORBCTL_CORBRUN, 0);
        assert_ne!(hw.regs().read(reg::RIRBCTL) & HDA_RIRBCTL_RIRBDMAEN, 0);
        assert_eq!(hw.regs().read(reg::INTCTL), HDA_INTCTL_CIE | HDA_INTCTL_GIE);
        assert_ne!(hw.regs().read(reg::GCTL) & HDA_GCTL_UNSOL, 0);
        // the subsystem ID written back, and back-to-back on
        assert_eq!(hw.chip.conf_read(hw.tag, PCI_SUBSYS_ID_REG), 0x1234_5678);
        assert_ne!(
            hw.chip.conf_read(hw.tag, PCI_COMMAND_STATUS_REG) & PCI_COMMAND_BACKTOBACK_ENABLE,
            0
        );

        // a detached controller is left alone
        hw.core.detached.store(2, Ordering::Relaxed);
        hw.regs().write(reg::INTCTL, 7);
        assert_eq!(azalia_suspend(&hw.core), Ok(()));
        assert_eq!(azalia_resume(&hw.core), Ok(()));
        assert_eq!(hw.regs().read(reg::INTCTL), 7);
    }

    #[test]
    fn the_snoop_bits_follow_the_chipset() {
        // An Intel controller: the no-snoop bit of byte 0x79 cleared, the rest kept.
        let hw = hw(4096, 0x4401);
        hw.chip
            .conf_write(hw.tag, INTEL_PCIE_NOSNOOP_REG & !3, 0xffff_ffff);
        hw.chip.conf_write(hw.tag, ICH_PCI_HDTCSEL, 0x0000_00ff);
        azalia_configure_pci(&hw.core);
        assert_eq!(
            azalia_pci_read(hw.chip, hw.tag, INTEL_PCIE_NOSNOOP_REG),
            0xf7
        );
        assert_eq!(hw.chip.conf_read(hw.tag, ICH_PCI_HDTCSEL), 0xf8);
        assert_eq!(azalia_pci_read(hw.chip, hw.tag, 0x7a), 0xff);
        azalia_pci_write(hw.chip, hw.tag, 0x7a, 0x12);
        assert_eq!(hw.chip.conf_read(hw.tag, 0x78), 0xff12_f7ff);
    }

    #[test]
    fn dma_memory_past_4_gb_is_refused_without_ok64() {
        let hw = hw(4096, 0x4400);
        let mut s = Soft::new();
        azalia_get_ctrlr_caps(&hw.core, &mut s).unwrap();
        // FakeDma hands out bus addresses from 1 MiB: reachable
        assert!(azalia_alloc_dmamem(&hw.core, 512, 128).is_ok());
        assert!(!hw.core.caps().ok64);
        let _ = hw.dma;
    }

    // --- the streams and audio(4)'s members ----------------------------------------------

    /// 16-bit signed little-endian stereo at `rate`.
    fn stereo16(rate: u64) -> AudioParams {
        AudioParams {
            sample_rate: rate,
            encoding: AUDIO_ENCODING_SLINEAR_LE,
            precision: 16,
            bps: 2,
            msb: 1,
            channels: 2,
        }
    }

    /// A codec at address 0 with a play and a record group of no converter (so no verb goes
    /// out), and 16-bit stereo at 44.1 and 48 kHz both ways; no mixer.
    fn stream_codec() -> Codec {
        let mut c = Codec::new();
        c.dacs.ngroups = 1;
        c.adcs.ngroups = 1;
        for mode in [AUMODE_PLAY, AUMODE_RECORD] {
            let mut f = AudioFormat {
                mode,
                encoding: AUDIO_ENCODING_SLINEAR_LE,
                precision: 16,
                channels: 2,
                frequency_type: 2,
                ..AudioFormat::default()
            };
            f.frequency[0] = 44100;
            f.frequency[1] = 48000;
            c.formats.push(f);
        }
        c
    }

    /// The controller of [`initialised`] with [`stream_codec`] in use and its buffer
    /// descriptor lists; audio(4)'s methods over it (declared after the controller, so
    /// dropped before it).
    fn streaming() -> (Hw, AzaliaHw) {
        let (hw, mut s) = initialised();
        s.codecs[0] = stream_codec();
        s.codecno = 0;
        *hw.core.soft.lock() = s;
        azalia_init_streams(&hw.core).unwrap();
        let ah = AzaliaHw(hw.core.clone());
        (hw, ah)
    }

    /// The block call-back of these tests: counts into the test's own counter, its
    /// argument (no counter is shared between tests).
    fn count_block(i: &BlockIntr, _lk: &mut AudioGuard<'_>) {
        if let Some(n) = i.arg().downcast_ref::<AtomicU32>() {
            n.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A fresh counter and the call-back that counts into it.
    fn counter() -> (MArc<AtomicU32>, BlockIntr) {
        let n = MArc::new(M_DEVBUF, M_WAITOK, AtomicU32::new(0)).unwrap();
        let intr = BlockIntr::new(count_block, MArc::erase(n.clone()));
        (n, intr)
    }

    /// One `azalia_stream_intr` of the stream of direction `dir`, under `AUDIO_LOCK`.
    fn stream_pass(hw: &Hw, dir: i32) -> i32 {
        let id = hw.core.caps().stream(dir);
        let mut lk = AUDIO_LOCK.lock();
        azalia_stream_intr(&hw.core, &id, &mut lk)
    }

    #[test]
    fn params2fmt() {
        let mut p = stereo16(48000);
        assert_eq!(azalia_params2fmt(&p), Ok(0x0011));
        p.sample_rate = 44100;
        assert_eq!(azalia_params2fmt(&p), Ok(0x4011));
        p.sample_rate = 8000;
        p.precision = 8;
        p.channels = 1;
        assert_eq!(
            azalia_params2fmt(&p),
            Ok(HDA_SD_FMT_BASE_48 | HDA_SD_FMT_MULT_X1 | HDA_SD_FMT_DIV_BY6)
        );
        p.sample_rate = 32000;
        p.precision = 24;
        assert_eq!(
            azalia_params2fmt(&p),
            Ok(HDA_SD_FMT_MULT_X2 | HDA_SD_FMT_DIV_BY3 | HDA_SD_FMT_BITS_24_32)
        );
        p.sample_rate = 384000;
        assert_eq!(azalia_params2fmt(&p), Err(Errno::EINVAL));
        p.sample_rate = 48000;
        p.channels = 17;
        assert_eq!(azalia_params2fmt(&p), Err(Errno::EINVAL));
        p.channels = 16;
        assert_eq!(azalia_params2fmt(&p), Ok(0x000f | HDA_SD_FMT_BITS_24_32));
        // provisional row 1004: no channel, or a precision without a code
        p.channels = 0;
        assert_eq!(azalia_params2fmt(&p), Err(Errno::EINVAL));
        p.channels = 2;
        p.precision = 12;
        assert_eq!(azalia_params2fmt(&p), Err(Errno::EINVAL));
    }

    #[test]
    fn formats_bend_to_what_the_codec_has() {
        let mut codec = stream_codec();
        // audio(4)'s defaults bend to what the codec has: 16 bits, stereo, 48 kHz
        let mut par = AudioParams {
            sample_rate: 22050,
            encoding: AUDIO_ENCODING_ULINEAR_LE,
            precision: 8,
            bps: 1,
            msb: 1,
            channels: 1,
        };
        assert_eq!(
            azalia_match_format(&codec, AUMODE_PLAY, &par),
            codec.nformats()
        );
        azalia_set_params_sub(&codec, AUMODE_PLAY, &mut par).unwrap();
        assert_eq!(
            (
                par.sample_rate,
                par.encoding,
                par.precision,
                par.channels,
                par.bps
            ),
            (48000, AUDIO_ENCODING_SLINEAR_LE, 16, 2, 2)
        );
        assert_eq!(azalia_match_format(&codec, AUMODE_RECORD, &par), 1);
        par.sample_rate = 44100;
        azalia_set_params_sub(&codec, AUMODE_PLAY, &mut par).unwrap();
        assert_eq!(par.sample_rate, 44100);
        // no ADC: recording parameters are left alone
        codec.adcs.ngroups = 0;
        let mut rec = par;
        rec.sample_rate = 12345;
        azalia_set_params_sub(&codec, AUMODE_RECORD, &mut rec).unwrap();
        assert_eq!(rec.sample_rate, 12345);
        // a format the codec has, at a rate it has not and not at 48 kHz either
        codec.formats[0].frequency_type = 1;
        codec.formats[0].frequency[0] = 44100;
        let mut p = stereo16(96000);
        assert_eq!(
            azalia_set_params_sub(&codec, AUMODE_PLAY, &mut p),
            Err(Errno::EINVAL)
        );
        codec.formats[0].frequency_type = 0;
        assert_eq!(
            azalia_set_params_sub(&codec, AUMODE_PLAY, &mut p),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn buffer_shapes() {
        let (_hw, ah) = streaming();
        assert_eq!(ah.round_buffersize(AUMODE_PLAY, 1000), 896);
        assert_eq!(ah.round_buffersize(AUMODE_PLAY, 100), 128);
        let mut p = stereo16(48000);
        let mut r = p;
        let mut p2 = p;
        assert_eq!(ah.set_nblks(AUMODE_PLAY, &mut p2, 960, 300), 256);
        assert_eq!(ah.set_nblks(AUMODE_PLAY, &mut p2, 960, 2), 2);
        // 128 bytes are 32 stereo 16-bit frames
        assert_eq!(ah.set_blksz(AUMODE_PLAY, &mut p, &mut r, 1000), 992);
        assert_eq!(ah.set_blksz(AUMODE_PLAY, &mut p, &mut r, 1), 32);
        assert_eq!(
            ah.caps(),
            HwCaps::ROUND_BUFFERSIZE
                | HwCaps::ALLOCM
                | HwCaps::TRIGGER_OUTPUT
                | HwCaps::TRIGGER_INPUT
                | HwCaps::SET_BLKSZ
                | HwCaps::SET_NBLKS
        );
    }

    #[test]
    fn a_trigger_runs_the_stream_over_the_ring_and_a_halt_stops_it() {
        let (hw, ah) = streaming();
        let ring = ah.allocm(AUMODE_PLAY, 1024).unwrap();
        let seg = hw.core.soft.lock().pstream.seg.unwrap();
        assert_eq!(seg.len, 1024);
        let (n, intr) = counter();
        ah.trigger_output(1024, 256, intr, &stereo16(48000))
            .unwrap();

        // the BDL: four blocks of the ring, each asking for an interrupt
        let id = hw.core.caps().stream(AUMODE_PLAY);
        {
            let s = hw.core.soft.lock();
            assert_eq!(s.pstream.fmt, 0x0011);
            let bdl = s.pstream.bdl.as_ref().unwrap();
            for i in 0..4u64 {
                let e = |w: usize| u32::from_le(bdl.read::<u32>(i as usize * 16 + w * 4));
                let addr = seg.addr + i * 256;
                assert_eq!(
                    (e(0), e(1), e(2), e(3)),
                    (addr as u32, ptr_upper32(addr), 256, BDLIST_ENTRY_IOC)
                );
            }
            assert_eq!(
                hw.core.str_read::<u32>(&id, HDA_SD_BDPL),
                bdl.seg().addr as u32
            );
        }
        assert_eq!(hw.core.str_read::<u16>(&id, HDA_SD_LVI), 3);
        assert_eq!(hw.core.str_read::<u32>(&id, HDA_SD_CBL), 1024);
        assert_eq!(hw.core.str_read::<u16>(&id, HDA_SD_FMT), 0x0011);
        assert_eq!(
            hw.core.str_read::<u8>(&id, HDA_SD_CTL2) & HDA_SD_CTL2_STRM,
            1 << HDA_SD_CTL2_STRM_SHIFT
        );
        let run_bits = (HDA_SD_CTL_DEIE | HDA_SD_CTL_FEIE | HDA_SD_CTL_IOCE | HDA_SD_CTL_RUN) as u8;
        assert_eq!(hw.core.str_read::<u8>(&id, HDA_SD_CTL) & run_bits, run_bits);
        assert_ne!(hw.regs().read(reg::INTCTL) & id.intr_bit, 0);
        assert_ne!(hw.core.intctl.load(Ordering::Relaxed) & id.intr_bit, 0);
        hw.rings(|r| {
            assert_eq!((r.play.bufsize, r.play.blk, r.play.swpos), (1024, 256, 0));
            assert!(r.play.intr.is_some());
            assert!(r.rec.intr.is_none());
        });

        ah.halt_output().unwrap();
        assert_eq!(hw.core.str_read::<u8>(&id, HDA_SD_CTL) & run_bits, 0);
        assert_eq!(hw.regs().read(reg::INTCTL) & id.intr_bit, 0);
        assert_eq!(hw.core.intctl.load(Ordering::Relaxed) & id.intr_bit, 0);
        hw.rings(|r| assert!(r.play.intr.is_none()));
        // a completion after the halt calls nothing
        hw.core.str_write::<u8>(&id, HDA_SD_STS, HDA_SD_STS_BCIS);
        hw.core.str_write::<u32>(&id, HDA_SD_LPIB, 600);
        assert_eq!(stream_pass(&hw, AUMODE_PLAY), 1);
        assert_eq!(n.load(Ordering::Relaxed), 0);
        drop(ring);
    }

    #[test]
    fn the_block_interrupt_calls_back_per_block_and_wraps() {
        let (hw, ah) = streaming();
        let play = ah.allocm(AUMODE_PLAY, 1024).unwrap();
        let rec = ah.allocm(AUMODE_RECORD, 1024).unwrap();
        let (np, ip) = counter();
        let (nr, ir) = counter();
        ah.trigger_output(1024, 256, ip, &stereo16(48000)).unwrap();
        ah.trigger_input(1024, 256, ir, &stereo16(44100)).unwrap();
        let pid = hw.core.caps().stream(AUMODE_PLAY);
        let rid = hw.core.caps().stream(AUMODE_RECORD);

        // no completion: nothing (the double keeps the bits the reset wrote to clear them)
        hw.core.str_write::<u8>(&pid, HDA_SD_STS, 0);
        hw.core.str_write::<u32>(&pid, HDA_SD_LPIB, 512);
        assert_eq!(stream_pass(&hw, AUMODE_PLAY), 1);
        assert_eq!(np.load(Ordering::Relaxed), 0);

        // play: the FIFO's 0x3f bytes rounded up to 0x40, plus one, past the position
        hw.core.str_write::<u8>(&pid, HDA_SD_STS, HDA_SD_STS_BCIS);
        hw.core.str_write::<u16>(&pid, HDA_SD_FIFOS, 0x3f);
        assert_eq!(stream_pass(&hw, AUMODE_PLAY), 1);
        assert_eq!(np.load(Ordering::Relaxed), 2);
        hw.rings(|r| assert_eq!(r.play.swpos, 512));
        // 1000 + 65 is past the end: 41, two more blocks, the position back at 0
        hw.core.str_write::<u32>(&pid, HDA_SD_LPIB, 1000);
        stream_pass(&hw, AUMODE_PLAY);
        assert_eq!(np.load(Ordering::Relaxed), 4);
        hw.rings(|r| assert_eq!(r.play.swpos, 0));

        // record: no FIFO adjustment
        hw.core.str_write::<u8>(&rid, HDA_SD_STS, HDA_SD_STS_BCIS);
        hw.core.str_write::<u16>(&rid, HDA_SD_FIFOS, 0x3f);
        hw.core.str_write::<u32>(&rid, HDA_SD_LPIB, 300);
        stream_pass(&hw, AUMODE_RECORD);
        assert_eq!(nr.load(Ordering::Relaxed), 1);
        hw.rings(|r| assert_eq!(r.rec.swpos, 256));

        // a second trigger replaces the call-back and starts from 0 again
        let (n2, i2) = counter();
        ah.trigger_output(1024, 512, i2, &stereo16(48000)).unwrap();
        hw.rings(|r| assert_eq!((r.play.swpos, r.play.blk), (0, 512)));
        hw.core.str_write::<u32>(&pid, HDA_SD_LPIB, 600);
        stream_pass(&hw, AUMODE_PLAY);
        assert_eq!(
            (np.load(Ordering::Relaxed), n2.load(Ordering::Relaxed)),
            (4, 1)
        );
        ah.halt_output().unwrap();
        ah.halt_input().unwrap();
        drop((play, rec));
    }

    #[test]
    fn a_position_past_the_ring_is_folded_into_it() {
        // Provisional row 1012: LPIB at three times the ring, and 0xffffffff (a device gone)
        let (hw, ah) = streaming();
        let rec = ah.allocm(AUMODE_RECORD, 1024).unwrap();
        let (n, i) = counter();
        ah.trigger_input(1024, 256, i, &stereo16(44100)).unwrap();
        let rid = hw.core.caps().stream(AUMODE_RECORD);
        hw.core.str_write::<u8>(&rid, HDA_SD_STS, HDA_SD_STS_BCIS);
        hw.core.str_write::<u32>(&rid, HDA_SD_LPIB, 3 * 1024 + 300);
        assert_eq!(stream_pass(&hw, AUMODE_RECORD), 1);
        // 300 in the ring: one block
        assert_eq!(n.load(Ordering::Relaxed), 1);
        hw.rings(|r| assert_eq!(r.rec.swpos, 256));
        // 0xffffffff % 1024 = 1023: two blocks more, and the loop ends
        hw.core.str_write::<u32>(&rid, HDA_SD_LPIB, u32::MAX);
        assert_eq!(stream_pass(&hw, AUMODE_RECORD), 1);
        assert_eq!(n.load(Ordering::Relaxed), 3);
        hw.rings(|r| assert_eq!(r.rec.swpos, 768));
        ah.halt_input().unwrap();
        drop(rec);
    }

    #[test]
    fn the_members_refuse_what_the_c_refuses() {
        let (hw, ah) = streaming();
        let pid = hw.core.caps().stream(AUMODE_PLAY);
        let not_started = || hw.regs().read(reg::INTCTL) & pid.intr_bit == 0;

        ah.open(FWRITE | FREAD).unwrap();
        assert_eq!(hw.core.soft.lock().cur().unwrap().running, 1);
        ah.close();
        assert_eq!(hw.core.soft.lock().cur().unwrap().running, 0);

        // no mixer: every control is out of range
        let mut mc = MixerCtrl::default();
        assert_eq!(ah.set_port(&mut mc), Err(Errno::EINVAL));
        assert_eq!(ah.get_port(&mut mc), Err(Errno::EINVAL));
        let mut di = MixerDevinfo::zeroed();
        assert_eq!(ah.query_devinfo(&mut di), Err(Errno::ENXIO));
        di.index = -1;
        assert_eq!(ah.query_devinfo(&mut di), Err(Errno::ENXIO));

        // no ring yet
        let (_n, intr) = counter();
        let p = stereo16(48000);
        assert_eq!(
            ah.trigger_output(1024, 256, intr.clone(), &p),
            Err(Errno::EINVAL)
        );
        let ring = ah.allocm(AUMODE_PLAY, 1024).unwrap();
        // the format (1004 among them)
        for bad in [
            AudioParams { channels: 0, ..p },
            AudioParams { precision: 12, ..p },
            AudioParams {
                sample_rate: 12345,
                ..p
            },
        ] {
            assert_eq!(
                ah.trigger_output(1024, 256, intr.clone(), &bad),
                Err(Errno::EINVAL)
            );
        }
        // provisional row 1009, and a ring longer than allocm's
        for (len, blk) in [(1024, 0), (1000, 256), (0, 256), (2048, 256)] {
            assert_eq!(
                ah.trigger_output(len, blk, intr.clone(), &p),
                Err(Errno::EINVAL)
            );
        }
        assert!(not_started());
        hw.rings(|r| assert!(r.play.intr.is_none()));

        // no ADC
        hw.core.soft.lock().cur().unwrap().adcs.ngroups = 0;
        assert_eq!(ah.open(FREAD), Err(Errno::ENODEV));
        assert_eq!(
            ah.trigger_input(1024, 256, intr.clone(), &p),
            Err(Errno::ENXIO)
        );
        // no format
        hw.core.soft.lock().cur().unwrap().formats.clear();
        let (mut pp, mut rr) = (p, p);
        assert_eq!(
            ah.set_params(AUMODE_PLAY, AUMODE_PLAY, &mut pp, &mut rr),
            Err(Errno::EINVAL)
        );
        drop(ring);
    }

    #[test]
    fn a_ring_copies_fills_and_forgets_only_its_own_segment() {
        let (hw, ah) = streaming();
        let mut a = ah.allocm(AUMODE_PLAY, 256).unwrap();
        assert_eq!(a.len(), 256);
        a.copy_in(10, &[1, 2, 3]);
        let mut out = [0u8; 3];
        a.copy_out(10, &mut out);
        assert_eq!(out, [1, 2, 3]);

        // 100 whole samples of two bytes; the odd byte after them is left as it was
        a.copy_in(200, &[7]);
        a.fill(0, 201, &[0xaa, 0xbb]);
        let mut all = [0u8; 201];
        a.copy_out(0, &mut all);
        assert!(all[..200].chunks(2).all(|c| c == [0xaa, 0xbb]));
        assert_eq!(all[200], 7);
        // three-byte samples across the 63-byte chunks
        a.fill(0, 130, &[1, 2, 3]);
        a.copy_out(0, &mut all[..130]);
        assert!(all[..129].chunks(3).all(|c| c == [1, 2, 3]));
        assert_eq!(all[129], 0xbb);

        let seg = |dir| hw.core.soft.lock().stream(dir).seg;
        let sa = seg(AUMODE_PLAY).unwrap();
        // a second ring takes the stream; the first one's free leaves it (row 1003)
        let b = ah.allocm(AUMODE_PLAY, 512).unwrap();
        let sb = seg(AUMODE_PLAY).unwrap();
        assert_ne!(sa.addr, sb.addr);
        assert_eq!(sb.len, 512);
        drop(a);
        assert_eq!(seg(AUMODE_PLAY), Some(sb));
        // the record stream is apart
        let r = ah.allocm(AUMODE_RECORD, 256).unwrap();
        drop(b);
        assert_eq!(seg(AUMODE_PLAY), None);
        assert!(seg(AUMODE_RECORD).is_some());
        drop(r);
        assert_eq!(seg(AUMODE_RECORD), None);
    }

    // --- the driver: the interrupt and the detach ---------------------------------------------

    /// One `azalia_intr_pass` under `AUDIO_LOCK`.
    fn intr_pass(hw: &Hw) -> Option<i32> {
        let mut lk = AUDIO_LOCK.lock();
        azalia_intr_pass(&hw.core, &mut lk)
    }

    #[test]
    fn an_interrupt_pass_serves_the_streams_and_the_rirb() {
        let (hw, ah) = streaming();
        let ring = ah.allocm(AUMODE_PLAY, 1024).unwrap();
        let (n, intr) = counter();
        ah.trigger_output(1024, 256, intr, &stereo16(48000))
            .unwrap();
        let pid = hw.core.caps().stream(AUMODE_PLAY);

        // nothing the handler serves: the loop ends
        hw.regs().write(reg::INTSTS, 0);
        assert_eq!(intr_pass(&hw), None);
        // the controller gone: all ones
        hw.regs().write(reg::INTSTS, 0xffff_ffff);
        assert_eq!(intr_pass(&hw), None);

        // the play stream's bit: its blocks called back
        hw.core.str_write::<u8>(&pid, HDA_SD_STS, HDA_SD_STS_BCIS);
        hw.core.str_write::<u32>(&pid, HDA_SD_LPIB, 512);
        hw.regs().write(reg::INTSTS, pid.intr_bit | HDA_INTSTS_GIS);
        assert_eq!(intr_pass(&hw), Some(1));
        assert_eq!(n.load(Ordering::Relaxed), 2);

        // a response interrupt: an unsolicited response queued, the status acknowledged
        hw.put_rirb(1, 0x0400_0000, RIRB_RESP_UNSOL);
        hw.regs().write(reg::RIRBWP, 1);
        hw.regs().write(reg::RIRBSTS, HDA_RIRBSTS_RINTFL);
        hw.regs()
            .write(reg::INTSTS, HDA_INTSTS_CIS | HDA_INTSTS_GIS);
        assert_eq!(intr_pass(&hw), Some(1));
        hw.rings(|r| assert_eq!((r.rirb_rp, r.unsolq_wp), (1, 1)));
        // CIS without a response flagged: nothing served this pass
        hw.regs().write(reg::RIRBCTL, HDA_RIRBCTL_RIRBDMAEN);
        assert_eq!(intr_pass(&hw), Some(0));

        ah.halt_output().unwrap();
        drop(ring);
    }

    #[test]
    fn a_detach_leaves_the_controller_stopped() {
        // Provisional row 1013: the hard detach too (detached 0). The double keeps no write
        // order, so that the stops come before the frees is `azalia_detach_core`'s code.
        let (hw, s) = initialised();
        *hw.core.soft.lock() = s;
        hw.regs().write(reg::GCTL, HDA_GCTL_UNSOL | HDA_GCTL_CRST);
        assert_ne!(hw.regs().read(reg::INTCTL), 0);
        assert_ne!(hw.regs().read(reg::CORBCTL) & HDA_CORBCTL_CORBRUN, 0);
        assert_ne!(hw.regs().read(reg::RIRBCTL) & HDA_RIRBCTL_RIRBDMAEN, 0);
        azalia_detach_core(&hw.core, None);
        assert_eq!(hw.regs().read(reg::INTCTL), 0);
        assert_eq!(hw.regs().read(reg::CORBCTL) & HDA_CORBCTL_CORBRUN, 0);
        assert_eq!(hw.regs().read(reg::RIRBCTL) & HDA_RIRBCTL_RIRBDMAEN, 0);
        // unsolicited responses stay as they were on a hard detach (the C's test)
        assert_eq!(hw.regs().read(reg::GCTL), HDA_GCTL_UNSOL | HDA_GCTL_CRST);
        hw.rings(|r| assert!(r.corb.is_none() && r.rirb.is_none()));
    }

    #[test]
    fn a_detach_leaves_nothing_for_a_late_interrupt_or_timeout() {
        let (hw, ah) = streaming();
        let ring = ah.allocm(AUMODE_PLAY, 1024).unwrap();
        let (n, intr) = counter();
        ah.trigger_output(1024, 256, intr, &stereo16(48000))
            .unwrap();
        let pid = hw.core.caps().stream(AUMODE_PLAY);
        // an unsolicited response queued and the timeout armed, as a RIRB interrupt leaves
        hw.put_rirb(1, 0x0400_0000, RIRB_RESP_UNSOL);
        hw.regs().write(reg::RIRBWP, 1);
        hw.rings(|r| azalia_rirb_intr(&hw.core, r));
        assert!(hw.core.unsol_to.pending());

        // the failed attach's soft detach
        hw.core.detached.store(1, Ordering::Relaxed);
        hw.regs().write(reg::GCTL, HDA_GCTL_UNSOL | HDA_GCTL_CRST);
        azalia_detach_core(&hw.core, None);
        assert_eq!(hw.core.detached.load(Ordering::Relaxed), 2);
        assert_eq!(hw.regs().read(reg::GCTL), HDA_GCTL_CRST);
        assert_eq!(hw.regs().read(reg::INTCTL), 0);
        assert_eq!(hw.core.intctl.load(Ordering::Relaxed), 0);
        assert!(!hw.core.unsol_to.pending());
        {
            let mut s = hw.core.soft.lock();
            assert!(s.codecs.is_empty() && s.cur().is_none());
            assert!(s.pstream.bdl.is_none() && s.pstream.seg.is_none());
        }
        hw.rings(|r| {
            assert!(r.corb.is_none() && r.rirb.is_none() && r.unsolq.is_none());
            assert!(r.play.intr.is_none());
        });

        // a late interrupt serves nothing, a late timeout handles nothing, no verb goes out
        hw.core.str_write::<u8>(&pid, HDA_SD_STS, HDA_SD_STS_BCIS);
        hw.regs().write(reg::INTSTS, pid.intr_bit | HDA_INTSTS_CIS);
        assert_eq!(intr_pass(&hw), None);
        assert_eq!(n.load(Ordering::Relaxed), 0);
        azalia_rirb_kick_unsol_events(&MArc::erase(hw.core.clone()));
        assert_eq!(
            LockedLink(&hw.core).comresp(0, 1, CORB_GET_PARAMETER, 0),
            Err(Errno::EIO)
        );
        // audio(4)'s methods find no codec; its ring goes after the controller
        assert_eq!(ah.open(FWRITE), Err(Errno::ENODEV));
        drop(ring);
        // a second detach does nothing; a later activate neither
        azalia_shutdown(&hw.core);
        assert_eq!(hw.core.detached.load(Ordering::Relaxed), 2);
    }
}
/* </TESTS> */
