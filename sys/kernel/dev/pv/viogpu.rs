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
 * Copyright (c) 2021-2023 joshua stein <jcs@openbsd.org>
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
 * Virtio GPU Device
 *
 * Copyright Red Hat, Inc. 2013-2014
 *
 * Authors:
 *     Dave Airlie <airlied@redhat.com>
 *     Gerd Hoffmann <kraxel@redhat.com>
 *
 * This header is BSD licensed so anyone can use the definitions
 * to implement compatible drivers/servers:
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of IBM nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL IBM OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF
 * USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
 * ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT
 * OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! `viogpu(4)` in the kernel: the virtio GPU (`viogpu* at virtio?`) as a `wsdisplay(4)` frame
//! buffer, and `<dev/pv/viogpu.h>`, the virtio GPU device's protocol.
//!
//! Upstream: sys/dev/pv/viogpu.c @ 3ce1f3f79392
//! Upstream: sys/dev/pv/viogpu.h @ 3ce1f3f79392
//! LZ: sys/dev/pv/viogpu.rs@e8249449d905
//!
//! The driver needs a virtio 1.x device (QEMU's `virtio-gpu-pci`; the legacy virtio-mmio GPU
//! is refused). It asks the device for its display size, allocates a frame buffer of that
//! size in DMA memory, makes it resource 1 (`RESOURCE_CREATE_2D`, B8G8R8X8), backs the
//! resource with it (`RESOURCE_ATTACH_BACKING`, one entry) and shows it on scanout 0
//! (`SET_SCANOUT`). rasops draws into the frame buffer, and every 10 ms a timeout copies it to
//! the host and flushes it (`TRANSFER_TO_HOST_2D`, `RESOURCE_FLUSH`). Every command is sent on
//! the control queue from one page of DMA memory and polled to completion. The display always
//! claims the console (`wsdisplay_cnattach`), as the C does.
//!
//! ## Deviations
//! - The command page is one `DmaBuf::alloc` (U13, as viornd's), which stands for the C's
//!   `bus_dmamap_create`, `bus_dmamem_alloc`, `bus_dmamem_map` and `bus_dmamap_load`: a
//!   failure reads `: alloc failed: DMA setup failed` whichever of the four steps the C would
//!   have named (`create`, `map` and `load` fail only when memory runs out, as `alloc` does).
//!   The frame buffer's four steps are one `DmaBuf::alloc` too; the C prints no step message
//!   for them, and neither does this.
//! - `viogpu_send_cmd` loads the command page into its map once, at the attach, where the C
//!   loads it again (`bus_dmamap_load`, the same page and a shorter length) for every
//!   command and panics when that fails: the page and its one segment never change, so the
//!   load and its panic have no work left. The descriptors name `[0, cmd_size)` and
//!   `[cmd_size, cmd_size + ret_size)` of that segment, as the C's do.
//! - `softintr_establish(IPL_TTY, viogpu_rx_soft, vsc)` is not made: nothing ever schedules
//!   the C's soft interrupt (its handle is dropped), so `viogpu_rx_soft` never runs there
//!   either; the control queue is drained by the poll of [`viogpu_send_cmd`] and the
//!   interrupt's `viogpu_vq_done`.
//! - `viogpu_attach_backing`'s `TODO: send all %d segs` cannot print: the frame buffer is one
//!   segment by construction (`DmaBuf`).
//! - The C ignores `rasops_init`'s result and hands `ri_active` to `wsdisplay_cnattach`
//!   whatever it is; when rasops cannot set the display up (no font fits it) there is no
//!   active screen here, and the console is not taken (the `wsdisplay` child still attaches,
//!   as in the C). QEMU's displays always have one.
//! - A display whose `width * height * 4` does not fit the address space (the C's `int`
//!   product overflows) fails as a frame buffer allocation does: `: DMA setup failed`.
//! - A failed `virtio_attach_finish`, or a later step, leaves the child failed with its
//!   memory kept by the state the transport's `ChildRef` holds, where the C `bus_dmamem_free`s
//!   it (as viornd's under a legacy transport: nothing detaches a virtio child).
//! - `DPRINTF` and the `VIRTIO_DEBUG` messages are compiled behind `if VIRTIO_DEBUG > 0`; the
//!   `#if 0` `viogpu_fb_probe` (a drm(4) path) is not ported, as the C does not compile it.
//! - Under feature `qemu` the display's rasops info also goes to the frame buffer self-test
//!   (`kernel::dev::rasops::fbtest`, `selftest=fb` and `selftest=wscons`), as simplefb's.
//!
//! ## Redesign
//! - LZ's `struct viogpu_softc` was the C's (a `#[repr(C)]` softc of `Cell`s behind an
//!   `unsafe impl Softc`, the command page and the frame buffer raw pointers, the parent's
//!   softc cast from its header, `vq_owner` cast back to the child's, the attach's error
//!   labels a `ViogpuUnwind` level and a hand-written unwind of each DMA step). Its members
//!   are now split by who uses them: [`ViogpuCore`], a counted block that the repaint
//!   timeout and the transport's `ChildRef` hold, owns the transport and, in a `Mutexed` at
//!   `IPL_TTY` ([`ViogpuCmd`]), the two queues, the command page, the fence counter and the
//!   display's size; [`ViogpuSc`], made once the display is up and kept for good (as
//!   simplefb's, nothing detaches a display), holds the rasops info, the screen type and the
//!   frame buffer's segment for `mmap`. What the attach made and did not hand over goes with
//!   its drop, so the labels and the unwind are gone.
//! - The lock is the C's `spltty()`: the repaint takes it once (the C's one `spltty`/`splx`
//!   pair, here with the two uncontended atomics of the owner word), and a command sent from
//!   the attach takes it too. The transport's interrupt (`IPL_TTY`, its `claim`) takes it to
//!   run `viogpu_vq_done`, so on another CPU it waits for a polled command to finish and then
//!   finds its answer already taken, as the C's kernel lock makes it.
//! - The wire structures are `#[repr(C)]` and `sysdefs::abi_pod!` (a compile-time proof that
//!   they have no padding, the C's `__packed` layout) instead of LZ's `#[repr(C, packed)]`
//!   with an `unsafe trait GpuWire`; they go to and from the command page through
//!   [`DmaBuf::write`] and [`DmaBuf::read`] (the C's `memcpy`).
//! - `viogpu_send_cmd` is three steps, [`viogpu_cmd_submit`], [`viogpu_vq_done`] polled after
//!   `Virtqueue::check` and [`viogpu_cmd_reply`], so the host tests can answer for the device
//!   between them; the C's order of syncs and descriptors is unchanged.
//! - `viogpu_ca`/`viogpu_cd` -> [`ViogpuDriver`], a [`DriverOps`] generic over the glue the
//!   console's `wsdisplay_cnattach` runs with; `cfdata[]`'s `viogpu* at virtio?` row names a
//!   static of it (`Cfdata::native`). `viogpu_accessops` -> [`ViogpuDisplay`]'s
//!   `WsDisplay`; `viogpu_wsmmap` is arm64's `_dmamem_mmap` of the one segment (its address
//!   plus the offset, no `PMAP_NOCACHE`: `BUS_DMA_WAITOK` asks for none).

use alloc::boxed::Box;
use core::marker::PhantomData;

use hal::cpu::intr::IPL_TTY;
use hal::dev::dma::{DmaBuf, DmaReq, DmaSeg, DmaSync};
use hal::dev::fb::FrameBuf;
use hal::mem::malloc::{M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::pod::AbiPod;
use sysdefs::dev::wscons::io::{
    WSDISPLAY_TYPE_VIOGPU, WSDISPLAYIO_DEPTH_24_32, WSDISPLAYIO_GETPARAM,
    WSDISPLAYIO_GETSUPPORTEDDEPTH, WSDISPLAYIO_GINFO, WSDISPLAYIO_GTYPE, WSDISPLAYIO_GVIDEO,
    WSDISPLAYIO_LINEBYTES, WSDISPLAYIO_SETPARAM, WSDISPLAYIO_SMODE, WSDISPLAYIO_SVIDEO,
    WsdisplayFbinfo, WsdisplayFont, WsdisplayParam,
};

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::autoconf::config_found_sm;
use crate::dev::device::{
    Aux, DV_DULL, DevRef, Devclass, DriverOps, Ident, M_DEVBUF, Match, UnitTable,
};
use crate::dev::pv::virtio::{
    ChildRef, VIRTIO_DEBUG, VirtioArgs, VirtioChild, VirtioFeatureName, VirtioTransport, Virtqueue,
    virtio_attach_finish,
};
use crate::dev::pv::virtioreg::PCI_PRODUCT_VIRTIO_GPU;
use crate::dev::rasops::rasops::{
    RI_CENTER, RI_CLEAR, RI_VCONS, RI_WRONLY, RasopsCfg, RasopsInfo, rasops_alloc_screen,
    rasops_free_screen, rasops_getchar, rasops_init, rasops_list_font, rasops_load_font,
    rasops_scrollback, rasops_show_screen,
};
use crate::dev::wscons::wsdisplay::{
    NewScreen, WsDisplay, WsDisplayArgs, WsParamFn, WsSwitchCb, WsdisplayCharcell, ws_get_param,
    ws_set_param, wsdisplay_cnattach, wsemuldisplaydevprint, wsemuldisplaydevsubmatch,
};
use crate::dev::wscons::wsemul::{WsEmulOps, WsscreenDescr};
use crate::proc::ProcGlue;
use crate::time::timeout::{KCLOCK_NONE, Timeout};

// ---- <dev/pv/viogpu.h> ----

/// `VIRTIO_GPU_F_VIRGL`: `VIRTIO_GPU_CMD_CTX_*`, `VIRTIO_GPU_CMD_*_3D`.
pub const VIRTIO_GPU_F_VIRGL: u64 = 1 << 0;
/// `VIRTIO_GPU_F_EDID`: `VIRTIO_GPU_CMD_GET_EDID`.
pub const VIRTIO_GPU_F_EDID: u64 = 1 << 1;
/// `VIRTIO_GPU_F_RESOURCE_UUID`: `VIRTIO_GPU_CMD_RESOURCE_ASSIGN_UUID`.
pub const VIRTIO_GPU_F_RESOURCE_UUID: u64 = 1 << 2;
/// `VIRTIO_GPU_F_RESOURCE_BLOB`: `VIRTIO_GPU_CMD_RESOURCE_CREATE_BLOB`.
pub const VIRTIO_GPU_F_RESOURCE_BLOB: u64 = 1 << 3;

// enum virtio_gpu_ctrl_type
/// `VIRTIO_GPU_UNDEFINED`.
pub const VIRTIO_GPU_UNDEFINED: u32 = 0;
// 2d commands
/// `VIRTIO_GPU_CMD_GET_DISPLAY_INFO`.
pub const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
/// `VIRTIO_GPU_CMD_RESOURCE_CREATE_2D`.
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
/// `VIRTIO_GPU_CMD_RESOURCE_UNREF`.
pub const VIRTIO_GPU_CMD_RESOURCE_UNREF: u32 = 0x0102;
/// `VIRTIO_GPU_CMD_SET_SCANOUT`.
pub const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
/// `VIRTIO_GPU_CMD_RESOURCE_FLUSH`.
pub const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
/// `VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D`.
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
/// `VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING`.
pub const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
/// `VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING`.
pub const VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;
/// `VIRTIO_GPU_CMD_GET_CAPSET_INFO`.
pub const VIRTIO_GPU_CMD_GET_CAPSET_INFO: u32 = 0x0108;
/// `VIRTIO_GPU_CMD_GET_CAPSET`.
pub const VIRTIO_GPU_CMD_GET_CAPSET: u32 = 0x0109;
/// `VIRTIO_GPU_CMD_GET_EDID`.
pub const VIRTIO_GPU_CMD_GET_EDID: u32 = 0x010a;
/// `VIRTIO_GPU_CMD_RESOURCE_ASSIGN_UUID`.
pub const VIRTIO_GPU_CMD_RESOURCE_ASSIGN_UUID: u32 = 0x010b;
/// `VIRTIO_GPU_CMD_RESOURCE_CREATE_BLOB`.
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_BLOB: u32 = 0x010c;
/// `VIRTIO_GPU_CMD_SET_SCANOUT_BLOB`.
pub const VIRTIO_GPU_CMD_SET_SCANOUT_BLOB: u32 = 0x010d;
// 3d commands
/// `VIRTIO_GPU_CMD_CTX_CREATE`.
pub const VIRTIO_GPU_CMD_CTX_CREATE: u32 = 0x0200;
/// `VIRTIO_GPU_CMD_CTX_DESTROY`.
pub const VIRTIO_GPU_CMD_CTX_DESTROY: u32 = 0x0201;
/// `VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE`.
pub const VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE: u32 = 0x0202;
/// `VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE`.
pub const VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE: u32 = 0x0203;
/// `VIRTIO_GPU_CMD_RESOURCE_CREATE_3D`.
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_3D: u32 = 0x0204;
/// `VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D`.
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D: u32 = 0x0205;
/// `VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D`.
pub const VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D: u32 = 0x0206;
/// `VIRTIO_GPU_CMD_SUBMIT_3D`.
pub const VIRTIO_GPU_CMD_SUBMIT_3D: u32 = 0x0207;
/// `VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB`.
pub const VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB: u32 = 0x0208;
/// `VIRTIO_GPU_CMD_RESOURCE_UNMAP_BLOB`.
pub const VIRTIO_GPU_CMD_RESOURCE_UNMAP_BLOB: u32 = 0x0209;
// cursor commands
/// `VIRTIO_GPU_CMD_UPDATE_CURSOR`.
pub const VIRTIO_GPU_CMD_UPDATE_CURSOR: u32 = 0x0300;
/// `VIRTIO_GPU_CMD_MOVE_CURSOR`.
pub const VIRTIO_GPU_CMD_MOVE_CURSOR: u32 = 0x0301;
// success responses
/// `VIRTIO_GPU_RESP_OK_NODATA`.
pub const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
/// `VIRTIO_GPU_RESP_OK_DISPLAY_INFO`.
pub const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;
/// `VIRTIO_GPU_RESP_OK_CAPSET_INFO`.
pub const VIRTIO_GPU_RESP_OK_CAPSET_INFO: u32 = 0x1102;
/// `VIRTIO_GPU_RESP_OK_CAPSET`.
pub const VIRTIO_GPU_RESP_OK_CAPSET: u32 = 0x1103;
/// `VIRTIO_GPU_RESP_OK_EDID`.
pub const VIRTIO_GPU_RESP_OK_EDID: u32 = 0x1104;
/// `VIRTIO_GPU_RESP_OK_RESOURCE_UUID`.
pub const VIRTIO_GPU_RESP_OK_RESOURCE_UUID: u32 = 0x1105;
/// `VIRTIO_GPU_RESP_OK_MAP_INFO`.
pub const VIRTIO_GPU_RESP_OK_MAP_INFO: u32 = 0x1106;
// error responses
/// `VIRTIO_GPU_RESP_ERR_UNSPEC`.
pub const VIRTIO_GPU_RESP_ERR_UNSPEC: u32 = 0x1200;
/// `VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY`.
pub const VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY: u32 = 0x1201;
/// `VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID`.
pub const VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID: u32 = 0x1202;
/// `VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID`.
pub const VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1203;
/// `VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID`.
pub const VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID: u32 = 0x1204;
/// `VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER`.
pub const VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER: u32 = 0x1205;

// enum virtio_gpu_shm_id
/// `VIRTIO_GPU_SHM_ID_UNDEFINED`.
pub const VIRTIO_GPU_SHM_ID_UNDEFINED: u32 = 0;
/// `VIRTIO_GPU_SHM_ID_HOST_VISIBLE`: `VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB`,
/// `VIRTIO_GPU_CMD_RESOURCE_UNMAP_BLOB`.
pub const VIRTIO_GPU_SHM_ID_HOST_VISIBLE: u32 = 1;

/// `VIRTIO_GPU_FLAG_FENCE`.
pub const VIRTIO_GPU_FLAG_FENCE: u32 = 1 << 0;

/// `VIRTIO_GPU_MAX_SCANOUTS`.
pub const VIRTIO_GPU_MAX_SCANOUTS: usize = 16;

/// `VIRTIO_GPU_RESOURCE_FLAG_Y_0_TOP`.
pub const VIRTIO_GPU_RESOURCE_FLAG_Y_0_TOP: u32 = 1 << 0;

/// `VIRTIO_GPU_CAPSET_VIRGL`.
pub const VIRTIO_GPU_CAPSET_VIRGL: u32 = 1;
/// `VIRTIO_GPU_CAPSET_VIRGL2`.
pub const VIRTIO_GPU_CAPSET_VIRGL2: u32 = 2;

/// `VIRTIO_GPU_EVENT_DISPLAY`.
pub const VIRTIO_GPU_EVENT_DISPLAY: u32 = 1 << 0;

// enum virtio_gpu_formats: simple formats for fbcon/X use
/// `VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM`.
pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: u32 = 1;
/// `VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM`.
pub const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;
/// `VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM`.
pub const VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM: u32 = 3;
/// `VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM`.
pub const VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM: u32 = 4;
/// `VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM`.
pub const VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM: u32 = 67;
/// `VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM`.
pub const VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM: u32 = 68;
/// `VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM`.
pub const VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM: u32 = 121;
/// `VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM`.
pub const VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM: u32 = 134;

/// `VIRTIO_GPU_BLOB_MEM_GUEST`.
pub const VIRTIO_GPU_BLOB_MEM_GUEST: u32 = 0x0001;
/// `VIRTIO_GPU_BLOB_MEM_HOST3D`.
pub const VIRTIO_GPU_BLOB_MEM_HOST3D: u32 = 0x0002;
/// `VIRTIO_GPU_BLOB_MEM_HOST3D_GUEST`.
pub const VIRTIO_GPU_BLOB_MEM_HOST3D_GUEST: u32 = 0x0003;
/// `VIRTIO_GPU_BLOB_FLAG_USE_MAPPABLE`.
pub const VIRTIO_GPU_BLOB_FLAG_USE_MAPPABLE: u32 = 0x0001;
/// `VIRTIO_GPU_BLOB_FLAG_USE_SHAREABLE`.
pub const VIRTIO_GPU_BLOB_FLAG_USE_SHAREABLE: u32 = 0x0002;
/// `VIRTIO_GPU_BLOB_FLAG_USE_CROSS_DEVICE`.
pub const VIRTIO_GPU_BLOB_FLAG_USE_CROSS_DEVICE: u32 = 0x0004;

/// `VIRTIO_GPU_MAP_CACHE_MASK`.
pub const VIRTIO_GPU_MAP_CACHE_MASK: u32 = 0x0f;
/// `VIRTIO_GPU_MAP_CACHE_NONE`.
pub const VIRTIO_GPU_MAP_CACHE_NONE: u32 = 0x00;
/// `VIRTIO_GPU_MAP_CACHE_CACHED`.
pub const VIRTIO_GPU_MAP_CACHE_CACHED: u32 = 0x01;
/// `VIRTIO_GPU_MAP_CACHE_UNCACHED`.
pub const VIRTIO_GPU_MAP_CACHE_UNCACHED: u32 = 0x02;
/// `VIRTIO_GPU_MAP_CACHE_WC`.
pub const VIRTIO_GPU_MAP_CACHE_WC: u32 = 0x03;

/// Declares the protocol's wire structures: `#[repr(C)]`, all zero by default, and
/// `sysdefs::abi_pod!` (which proves at compile time that they have no padding, the C's
/// `__packed` layout), so they go to and from the command page as [`DmaBuf::write`] and
/// [`DmaBuf::read`] copy them.
macro_rules! gpu_wire {
    ($($(#[$m:meta])* pub struct $name:ident { $($(#[$fm:meta])* pub $f:ident: $t:ty,)* })*) => {
        $(
            $(#[$m])*
            #[repr(C)]
            #[derive(Clone, Copy, Debug, Default)]
            pub struct $name { $($(#[$fm])* pub $f: $t,)* }

            sysdefs::abi_pod!($name { $($f: $t),* });
        )*
    };
}

gpu_wire! {
    /// `struct virtio_gpu_ctrl_hdr`.
    pub struct VirtioGpuCtrlHdr {
        /// `type`.
        pub r#type: u32,
        /// `flags`.
        pub flags: u32,
        /// `fence_id`.
        pub fence_id: u64,
        /// `ctx_id`.
        pub ctx_id: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_cursor_pos`: data passed in the cursor vq.
    pub struct VirtioGpuCursorPos {
        /// `scanout_id`.
        pub scanout_id: u32,
        /// `x`.
        pub x: u32,
        /// `y`.
        pub y: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_update_cursor`: `VIRTIO_GPU_CMD_UPDATE_CURSOR`,
    /// `VIRTIO_GPU_CMD_MOVE_CURSOR`.
    pub struct VirtioGpuUpdateCursor {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `pos`: update & move.
        pub pos: VirtioGpuCursorPos,
        /// `resource_id`: update only.
        pub resource_id: u32,
        /// `hot_x`: update only.
        pub hot_x: u32,
        /// `hot_y`: update only.
        pub hot_y: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_rect`: data passed in the control vq, 2d related.
    pub struct VirtioGpuRect {
        /// `x`.
        pub x: u32,
        /// `y`.
        pub y: u32,
        /// `width`.
        pub width: u32,
        /// `height`.
        pub height: u32,
    }

    /// `struct virtio_gpu_resource_unref`: `VIRTIO_GPU_CMD_RESOURCE_UNREF`.
    pub struct VirtioGpuResourceUnref {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `resource_id`.
        pub resource_id: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_resource_create_2d`: `VIRTIO_GPU_CMD_RESOURCE_CREATE_2D`, create a
    /// 2d resource with a format.
    pub struct VirtioGpuResourceCreate2d {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `resource_id`.
        pub resource_id: u32,
        /// `format`.
        pub format: u32,
        /// `width`.
        pub width: u32,
        /// `height`.
        pub height: u32,
    }

    /// `struct virtio_gpu_set_scanout`: `VIRTIO_GPU_CMD_SET_SCANOUT`.
    pub struct VirtioGpuSetScanout {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `r`.
        pub r: VirtioGpuRect,
        /// `scanout_id`.
        pub scanout_id: u32,
        /// `resource_id`.
        pub resource_id: u32,
    }

    /// `struct virtio_gpu_resource_flush`: `VIRTIO_GPU_CMD_RESOURCE_FLUSH`.
    pub struct VirtioGpuResourceFlush {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `r`.
        pub r: VirtioGpuRect,
        /// `resource_id`.
        pub resource_id: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_transfer_to_host_2d`: `VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D`, simple
    /// transfer to_host.
    pub struct VirtioGpuTransferToHost2d {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `r`.
        pub r: VirtioGpuRect,
        /// `offset`.
        pub offset: u64,
        /// `resource_id`.
        pub resource_id: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_mem_entry`.
    pub struct VirtioGpuMemEntry {
        /// `addr`.
        pub addr: u64,
        /// `length`.
        pub length: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_resource_attach_backing`: `VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING`.
    pub struct VirtioGpuResourceAttachBacking {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `resource_id`.
        pub resource_id: u32,
        /// `nr_entries`.
        pub nr_entries: u32,
    }

    /// `struct virtio_gpu_resource_detach_backing`: `VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING`.
    pub struct VirtioGpuResourceDetachBacking {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `resource_id`.
        pub resource_id: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_display_one`.
    pub struct VirtioGpuDisplayOne {
        /// `r`.
        pub r: VirtioGpuRect,
        /// `enabled`.
        pub enabled: u32,
        /// `flags`.
        pub flags: u32,
    }

    /// `struct virtio_gpu_resp_display_info`: `VIRTIO_GPU_RESP_OK_DISPLAY_INFO`.
    pub struct VirtioGpuRespDisplayInfo {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `pmodes`.
        pub pmodes: [VirtioGpuDisplayOne; VIRTIO_GPU_MAX_SCANOUTS],
    }

    /// `struct virtio_gpu_box`: data passed in the control vq, 3d related.
    pub struct VirtioGpuBox {
        /// `x`.
        pub x: u32,
        /// `y`.
        pub y: u32,
        /// `z`.
        pub z: u32,
        /// `w`.
        pub w: u32,
        /// `h`.
        pub h: u32,
        /// `d`.
        pub d: u32,
    }

    /// `struct virtio_gpu_transfer_host_3d`: `VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D`,
    /// `VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D`.
    pub struct VirtioGpuTransferHost3d {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `box`.
        pub r#box: VirtioGpuBox,
        /// `offset`.
        pub offset: u64,
        /// `resource_id`.
        pub resource_id: u32,
        /// `level`.
        pub level: u32,
        /// `stride`.
        pub stride: u32,
        /// `layer_stride`.
        pub layer_stride: u32,
    }

    /// `struct virtio_gpu_resource_create_3d`: `VIRTIO_GPU_CMD_RESOURCE_CREATE_3D`.
    pub struct VirtioGpuResourceCreate3d {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `resource_id`.
        pub resource_id: u32,
        /// `target`.
        pub target: u32,
        /// `format`.
        pub format: u32,
        /// `bind`.
        pub bind: u32,
        /// `width`.
        pub width: u32,
        /// `height`.
        pub height: u32,
        /// `depth`.
        pub depth: u32,
        /// `array_size`.
        pub array_size: u32,
        /// `last_level`.
        pub last_level: u32,
        /// `nr_samples`.
        pub nr_samples: u32,
        /// `flags`.
        pub flags: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_ctx_destroy`: `VIRTIO_GPU_CMD_CTX_DESTROY`.
    pub struct VirtioGpuCtxDestroy {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
    }

    /// `struct virtio_gpu_ctx_resource`: `VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE`,
    /// `VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE`.
    pub struct VirtioGpuCtxResource {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `resource_id`.
        pub resource_id: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_cmd_submit`: `VIRTIO_GPU_CMD_SUBMIT_3D`.
    pub struct VirtioGpuCmdSubmit {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `size`.
        pub size: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_get_capset_info`: `VIRTIO_GPU_CMD_GET_CAPSET_INFO`.
    pub struct VirtioGpuGetCapsetInfo {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `capset_index`.
        pub capset_index: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_resp_capset_info`: `VIRTIO_GPU_RESP_OK_CAPSET_INFO`.
    pub struct VirtioGpuRespCapsetInfo {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `capset_id`.
        pub capset_id: u32,
        /// `capset_max_version`.
        pub capset_max_version: u32,
        /// `capset_max_size`.
        pub capset_max_size: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_get_capset`: `VIRTIO_GPU_CMD_GET_CAPSET`.
    pub struct VirtioGpuGetCapset {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `capset_id`.
        pub capset_id: u32,
        /// `capset_version`.
        pub capset_version: u32,
    }

    /// `struct virtio_gpu_resp_capset`: `VIRTIO_GPU_RESP_OK_CAPSET`; its flexible
    /// `capset_data[]` follows the header.
    pub struct VirtioGpuRespCapset {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
    }

    /// `struct virtio_gpu_cmd_get_edid`: `VIRTIO_GPU_CMD_GET_EDID`.
    pub struct VirtioGpuCmdGetEdid {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `scanout`.
        pub scanout: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_config`.
    pub struct VirtioGpuConfig {
        /// `events_read`.
        pub events_read: u32,
        /// `events_clear`.
        pub events_clear: u32,
        /// `num_scanouts`.
        pub num_scanouts: u32,
        /// `num_capsets`.
        pub num_capsets: u32,
    }

    /// `struct virtio_gpu_resource_assign_uuid`: `VIRTIO_GPU_CMD_RESOURCE_ASSIGN_UUID`.
    pub struct VirtioGpuResourceAssignUuid {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `resource_id`.
        pub resource_id: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_resp_resource_uuid`: `VIRTIO_GPU_RESP_OK_RESOURCE_UUID`.
    pub struct VirtioGpuRespResourceUuid {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `uuid`.
        pub uuid: [u8; 16],
    }

    /// `struct virtio_gpu_resource_create_blob`: `VIRTIO_GPU_CMD_RESOURCE_CREATE_BLOB`;
    /// `nr_entries` `struct virtio_gpu_mem_entry`s follow.
    pub struct VirtioGpuResourceCreateBlob {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `resource_id`.
        pub resource_id: u32,
        /// `blob_mem`: zero is invalid blob mem.
        pub blob_mem: u32,
        /// `blob_flags`.
        pub blob_flags: u32,
        /// `nr_entries`.
        pub nr_entries: u32,
        /// `blob_id`.
        pub blob_id: u64,
        /// `size`.
        pub size: u64,
    }

    /// `struct virtio_gpu_set_scanout_blob`: `VIRTIO_GPU_CMD_SET_SCANOUT_BLOB`.
    pub struct VirtioGpuSetScanoutBlob {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `r`.
        pub r: VirtioGpuRect,
        /// `scanout_id`.
        pub scanout_id: u32,
        /// `resource_id`.
        pub resource_id: u32,
        /// `width`.
        pub width: u32,
        /// `height`.
        pub height: u32,
        /// `format`.
        pub format: u32,
        /// `padding`.
        pub padding: u32,
        /// `strides`.
        pub strides: [u32; 4],
        /// `offsets`.
        pub offsets: [u32; 4],
    }

    /// `struct virtio_gpu_resource_map_blob`: `VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB`.
    pub struct VirtioGpuResourceMapBlob {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `resource_id`.
        pub resource_id: u32,
        /// `padding`.
        pub padding: u32,
        /// `offset`.
        pub offset: u64,
    }

    /// `struct virtio_gpu_resp_map_info`: `VIRTIO_GPU_RESP_OK_MAP_INFO`.
    pub struct VirtioGpuRespMapInfo {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `map_info`.
        pub map_info: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_resource_unmap_blob`: `VIRTIO_GPU_CMD_RESOURCE_UNMAP_BLOB`.
    pub struct VirtioGpuResourceUnmapBlob {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `resource_id`.
        pub resource_id: u32,
        /// `padding`.
        pub padding: u32,
    }

    /// `struct virtio_gpu_resource_attach_backing_entries`: `viogpu_attach_backing`'s
    /// command, the header with its one entry.
    pub struct VirtioGpuResourceAttachBackingEntries {
        /// `hdr`.
        pub hdr: VirtioGpuCtrlHdr,
        /// `resource_id`.
        pub resource_id: u32,
        /// `nr_entries`.
        pub nr_entries: u32,
        /// `entries`.
        pub entries: [VirtioGpuMemEntry; 1],
    }
}

/// `struct virtio_gpu_ctx_create`: `VIRTIO_GPU_CMD_CTX_CREATE`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VirtioGpuCtxCreate {
    /// `hdr`.
    pub hdr: VirtioGpuCtrlHdr,
    /// `nlen`.
    pub nlen: u32,
    /// `padding`.
    pub padding: u32,
    /// `debug_name`.
    pub debug_name: [u8; 64],
}

sysdefs::abi_pod!(VirtioGpuCtxCreate {
    hdr: VirtioGpuCtrlHdr,
    nlen: u32,
    padding: u32,
    debug_name: [u8; 64],
});

/// `struct virtio_gpu_resp_edid`: `VIRTIO_GPU_RESP_OK_EDID`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VirtioGpuRespEdid {
    /// `hdr`.
    pub hdr: VirtioGpuCtrlHdr,
    /// `size`.
    pub size: u32,
    /// `padding`.
    pub padding: u32,
    /// `edid`.
    pub edid: [u8; 1024],
}

sysdefs::abi_pod!(VirtioGpuRespEdid {
    hdr: VirtioGpuCtrlHdr,
    size: u32,
    padding: u32,
    edid: [u8; 1024],
});

// ---- viogpu.c ----

/// `VIOGPU_HEIGHT`: the rows rasops is asked for.
const VIOGPU_HEIGHT: i32 = 160;
/// `VIOGPU_WIDTH`: the columns rasops is asked for.
const VIOGPU_WIDTH: i32 = 160;

/// `VQCTRL`: the control queue.
pub const VQCTRL: usize = 0;
/// `VQCURS`: the cursor queue.
pub const VQCURS: usize = 1;

/// `sc_dma_size`: the command page, `NBPG`.
const VIOGPU_CMD_SIZE: usize = PAGE_SIZE;

/// The device's softc: what its attach built (none when the attach stopped before).
pub struct Viogpu {
    /// The device's state, once the queues and the command page are made.
    core: OnceStatic<MArc<ViogpuCore>>,
    /// The display, once it is up.
    sc: OnceStatic<&'static ViogpuSc>,
}

/// `struct viogpu_softc`'s device half: what the repaint timeout, the transport's interrupt
/// and the node share.
pub struct ViogpuCore {
    /// `sc_virtio`: the transport.
    transport: Box<dyn VirtioTransport>,
    /// `sc_dev.dv_xname`, for the messages.
    xname: [u8; 16],
    /// \[`IPL_TTY`\] the queues and the command page (the C's `spltty()`).
    st: Mutexed<ViogpuCmd>,
    /// `sc_ri`, once rasops draws into the frame buffer: the repaint syncs its memory.
    ri: OnceStatic<&'static RasopsInfo>,
    /// `sc_timo`: the repaint.
    timo: MBox<Timeout>,
}

/// What a command changes: `sc_vqs`, the command page (`sc_cmd` with `sc_dma_seg`,
/// `sc_dma_map`), `sc_fence_id` and the display's size.
pub struct ViogpuCmd {
    /// `sc_vqs`: [`VQCTRL`] and [`VQCURS`].
    vqs: [Virtqueue; 2],
    /// `sc_cmd`: one command and its reply, [`VIOGPU_CMD_SIZE`] bytes.
    cmd: DmaBuf,
    /// `sc_fence_id`: the last command's fence (the C's `int`).
    fence_id: i32,
    /// `sc_fb_width`: scanout 0's width, from `GET_DISPLAY_INFO`.
    fb_width: u32,
    /// `sc_fb_height`.
    fb_height: u32,
}

/// `struct viogpu_softc`'s display half, made once the frame buffer is up and kept for good.
pub struct ViogpuSc {
    /// `sc_ri`.
    ri: &'static RasopsInfo,
    /// `sc_wsd`: the one screen type, "std".
    wsd: WsscreenDescr,
    /// `sc_fb_dma_seg`: the frame buffer's segment.
    fb: DmaSeg,
    /// `sc_fb_dma_size`: its bytes, `width * height * 4`.
    fb_size: usize,
}

/// `viogpu_accessops` over an attached display: what its `wsdisplay` calls.
pub struct ViogpuDisplay(&'static ViogpuSc);

/// `viogpu_ca` with `viogpu_cd`'s constants, for the glue `G` the console's
/// `wsdisplay_cnattach` runs with.
pub struct ViogpuDriver<G>(PhantomData<fn() -> G>);

impl<G> ViogpuDriver<G> {
    /// The driver.
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<G> Default for ViogpuDriver<G> {
    fn default() -> Self {
        Self::new()
    }
}

/// `viogpu_feature_names[]` with `VIRTIO_DEBUG`.
static VIOGPU_FEATURE_NAMES_DEBUG: [VirtioFeatureName; 2] = [
    VirtioFeatureName {
        bit: VIRTIO_GPU_F_VIRGL,
        name: "VirGL",
    },
    VirtioFeatureName {
        bit: VIRTIO_GPU_F_EDID,
        name: "EDID",
    },
];

/// `viogpu_cd`'s `cd_devs`.
static VIOGPU_UNITS: UnitTable = UnitTable::new();

/// A NUL-terminated name as `%s` prints it.
fn cstr(b: &[u8]) -> &str {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    core::str::from_utf8(&b[..n]).unwrap_or("?")
}

/// `*(T *)data`: the ioctl's argument, `EINVAL` for a request too short.
fn ioctl_arg<T: AbiPod>(data: &[u8]) -> Result<T, Errno> {
    hal::mem::pod::at(data, 0).ok_or(Errno::EINVAL)
}

/// `*(T *)data = v`: the ioctl's answer, `EINVAL` for a request too short.
fn ioctl_ret<T: AbiPod>(data: &mut [u8], v: &T) -> Result<(), Errno> {
    if hal::mem::pod::put(data, 0, v) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// `viogpu_feature_names`: the table `virtio_negotiate_features` is given, empty unless
/// `VIRTIO_DEBUG`.
pub fn viogpu_feature_names() -> &'static [VirtioFeatureName] {
    if VIRTIO_DEBUG > 0 {
        &VIOGPU_FEATURE_NAMES_DEBUG
    } else {
        &[]
    }
}

/// `viogpu_match`: the virtio GPU; 0 for any other argument.
pub fn viogpu_match(va: &VirtioArgs) -> i32 {
    i32::from(va.devid == PCI_PRODUCT_VIRTIO_GPU)
}

/// The frame buffer's bytes for a display of `width` by `height` (`sc_fb_dma_size`, 4 bytes
/// a pixel); `None` when a side does not fit the C's `int` or the product the address space.
pub fn viogpu_fb_size(width: u32, height: u32) -> Option<usize> {
    let w = usize::try_from(i32::try_from(width).ok()?).ok()?;
    let h = usize::try_from(i32::try_from(height).ok()?).ok()?;
    w.checked_mul(h)?.checked_mul(4)
}

/// The rasops set-up of `viogpu_attach` for a display of `width` by `height`: 32 bits a
/// pixel, B8G8R8X8, virtual screens, centred, cleared, write-only.
pub fn viogpu_rasops_cfg(width: i32, height: i32) -> RasopsCfg {
    RasopsCfg {
        flg: RI_VCONS | RI_CENTER | RI_CLEAR | RI_WRONLY,
        depth: 32,
        width,
        height,
        stride: width.wrapping_mul(32) / 8,
        // B8G8R8X8
        bpos: 0,
        bnum: 8,
        gpos: 8,
        gnum: 8,
        rpos: 16,
        rnum: 8,
        ..RasopsCfg::default()
    }
}

/// `viogpu_attach`: claim the device, negotiate (virtio 1 only), the control and cursor
/// queues, the command page, `virtio_attach_finish`, the display's size, the frame buffer as
/// resource 1 on scanout 0, rasops over it, the first repaint, the console and the
/// `wsdisplay` child. Each failure after the claim marks the child failed (the transport
/// then prints "virtio configuration failed"), after the C's message.
pub fn viogpu_attach<G: ProcGlue>(parent: &DevRef, dev: &DevRef, va: &VirtioArgs) {
    let t = (va.transport)(parent);
    if !t.claim(dev, IPL_TTY) {
        printf(format_args!(
            ": child already attached for {}\n",
            parent.xname()
        ));
        return;
    }

    // err: the child marked failed; what was made goes with its drop.
    let Ok(f) = t.negotiate_features(0, Some(viogpu_feature_names())) else {
        t.child_failed();
        return;
    };
    if !f.version_1 {
        printf(format_args!(": requires virtio version 1\n"));
        t.child_failed();
        return;
    }

    // allocate command and cursor virtqueues
    let Ok(mut ctrl) = Virtqueue::alloc(&*t, &f, VQCTRL as u16, 1, "control") else {
        printf(format_args!(": alloc_vq failed\n"));
        t.child_failed();
        return;
    };
    let Ok(mut curs) = Virtqueue::alloc(&*t, &f, VQCURS as u16, 1, "cursor") else {
        printf(format_args!(": alloc_vq failed\n"));
        t.child_failed();
        return;
    };

    // setup DMA space for sending commands
    let req = DmaReq {
        size: VIOGPU_CMD_SIZE,
        align: 16,
        nowait: true,
        zero: true,
        ..DmaReq::default()
    };
    let Ok(cmd) = DmaBuf::alloc(t.dma(), &req) else {
        // errdma:
        printf(format_args!(": alloc failed"));
        printf(format_args!(": DMA setup failed\n"));
        t.child_failed();
        return;
    };

    let queues = [ctrl.setup(), curs.setup()];
    let Some(timo) = MBox::new(M_DEVBUF, M_WAITOK, Timeout::unset()) else {
        kpanic(format_args!("viogpu_attach: no memory for the softc"));
    };
    let Some(core) = MArc::new(
        M_DEVBUF,
        M_WAITOK,
        ViogpuCore {
            transport: t,
            xname: *dev.xname_bytes(),
            st: Mutexed::new(
                IPL_TTY,
                ViogpuCmd {
                    vqs: [ctrl, curs],
                    cmd,
                    fence_id: 0,
                    fb_width: 0,
                    fb_height: 0,
                },
            ),
            ri: OnceStatic::new(),
            timo,
        },
    ) else {
        kpanic(format_args!("viogpu_attach: no memory for the softc"));
    };
    if let Some(sc) = dev.softc().downcast_ref::<Viogpu>() {
        let _ = sc.core.set(core.clone());
    }

    if virtio_attach_finish(&*core.transport, va, ChildRef::of(&core, dev), &queues).is_err() {
        viogpu_dma_failed(&core);
        return;
    }

    let (width, height) = {
        let mut g = core.st.lock();
        let st = &mut *g;
        if core.get_display_info(st).is_err() {
            drop(g);
            viogpu_dma_failed(&core);
            return;
        }
        (st.fb_width, st.fb_height)
    };

    // setup DMA space for actual framebuffer
    let Some(fb_size) = viogpu_fb_size(width, height) else {
        viogpu_dma_failed(&core);
        return;
    };
    let req = DmaReq {
        size: fb_size,
        align: 1024,
        nowait: true,
        zero: true,
        ..DmaReq::default()
    };
    let Ok(fb) = DmaBuf::alloc(core.transport.dma(), &req) else {
        viogpu_dma_failed(&core);
        return;
    };
    let seg = fb.seg();

    let up = {
        let mut g = core.st.lock();
        let st = &mut *g;
        core.create_2d(st, 1, width, height).is_ok()
            && core.attach_backing(st, 1, seg, fb_size).is_ok()
            && core.set_scanout(st, 0, 1, width, height).is_ok()
    };
    if !up {
        viogpu_dma_failed(&core);
        return;
    }

    let console = true;

    // viogpu_fb_size kept both sides inside an int.
    let cfg = viogpu_rasops_cfg(width.cast_signed(), height.cast_signed());
    let Some(ri) = MBox::new(M_DEVBUF, M_WAITOK, RasopsInfo::new()) else {
        kpanic(format_args!("viogpu_attach: no memory for the softc"));
    };
    let ri: &'static RasopsInfo = MBox::leak(ri);
    // The C ignores rasops_init's result (the module's deviations).
    let active = rasops_init(
        ri,
        &cfg,
        FrameBuf::from_dma(fb),
        VIOGPU_HEIGHT,
        VIOGPU_WIDTH,
    )
    .ok()
    .flatten();

    let Some(sc) = MBox::new(
        M_DEVBUF,
        M_WAITOK,
        ViogpuSc {
            ri,
            wsd: ri.descr(b"std"),
            fb: seg,
            fb_size,
        },
    ) else {
        kpanic(format_args!("viogpu_attach: no memory for the softc"));
    };
    let sc: &'static ViogpuSc = MBox::leak(sc);
    let Some(scrlist) = MBox::new(M_DEVBUF, M_WAITOK, [&sc.wsd]) else {
        kpanic(format_args!("viogpu_attach: no memory for the softc"));
    };
    let scrlist: &'static [&'static WsscreenDescr] = MBox::leak(scrlist);

    printf(format_args!(
        ": {}x{}, {}bpp\n",
        cfg.width, cfg.height, cfg.depth
    ));

    let _ = core.ri.set(ri);
    core.timo
        .set_shared(viogpu_repaint, MArc::erase(core.clone()), KCLOCK_NONE, 0);
    core.repaint();

    if console && let Some(active) = active {
        let defattr = active.pack_attr(0, 0, 0).unwrap_or(0);
        wsdisplay_cnattach::<G>(&sc.wsd, active, 0, 0, defattr);
    }

    if let Some(s) = dev.softc().downcast_ref::<Viogpu>() {
        let _ = s.sc.set(sc);
    }

    #[cfg(feature = "qemu")]
    crate::dev::rasops::fbtest::fb_attached(dev, ri);

    let args = WsDisplayArgs {
        console,
        primary: false,
        scrdata: scrlist,
        ops: viogpu_display,
        defaultscreens: 0,
    };
    let _ = config_found_sm(
        dev,
        &Aux::Typed(&args),
        Some(&wsemuldisplaydevprint),
        Some(&wsemuldisplaydevsubmatch),
    );
}

/// `errdma:` and `err:`, from the attach's later labels: ": DMA setup failed", the child
/// failed (what was made stays with the state the transport holds: the module's deviations).
fn viogpu_dma_failed(core: &ViogpuCore) {
    printf(format_args!(": DMA setup failed\n"));
    core.transport.child_failed();
}

/// `WsDisplayArgs::ops`: the operations of the display `parent` attached.
fn viogpu_display(parent: &DevRef) -> Box<dyn WsDisplay> {
    match parent
        .softc()
        .downcast_ref::<Viogpu>()
        .and_then(|s| s.sc.get())
    {
        Some(&sc) => Box::new(ViogpuDisplay(sc)),
        None => kpanic(format_args!(
            "viogpu: {}: no display attached",
            parent.xname()
        )),
    }
}

impl ViogpuCore {
    /// `sc_dev.dv_xname`.
    fn xname(&self) -> &str {
        cstr(&self.xname)
    }

    /// `viogpu_repaint`: the frame buffer copied to the host and shown, again in 10 ms.
    fn repaint(&self) {
        let mut g = self.st.lock();
        let st = &mut *g;
        let (w, h) = (st.fb_width, st.fb_height);

        let _ = self.transfer_to_host_2d(st, 1, w, h);
        let _ = self.flush_resource(st, 1, w, h);

        let _ = self.timo.as_pin().add_msec(10);
    }

    /// `viogpu_send_cmd`'s first half: `cmd` and room for a reply of `ret_size` bytes on the
    /// command page, fenced, put on the control queue as two descriptors (the command the
    /// device reads, the reply it writes) and the device kicked. A busy queue is `panic(9)`,
    /// as the C's.
    fn cmd_submit<C: AbiPod>(&self, st: &mut ViogpuCmd, cmd: &C, ret_size: usize) {
        let cmd_size = size_of::<C>();
        st.cmd.write(0, *cmd);
        st.cmd.zero(cmd_size, ret_size);

        if VIRTIO_DEBUG >= 3 {
            printf(format_args!(
                "viogpu_send_cmd: [{cmd_size} -> {ret_size}]: "
            ));
            for i in 0..cmd_size {
                printf(format_args!(" {:02x}", st.cmd.read::<u8>(i)));
            }
            printf(format_args!("\n"));
        }

        let mut hdr: VirtioGpuCtrlHdr = st.cmd.read(0);
        hdr.flags |= VIRTIO_GPU_FLAG_FENCE;
        st.fence_id = st.fence_id.wrapping_add(1);
        hdr.fence_id = i64::from(st.fence_id).cast_unsigned();
        st.cmd.write(0, hdr);

        let vq = &mut st.vqs[VQCTRL];
        let Ok(slot) = vq.enqueue_prep() else {
            kpanic(format_args!("{}: control vq busy", self.xname()));
        };
        // The page's one segment, and the reply's descriptor.
        if vq.enqueue_reserve(slot, 2).is_err() {
            kpanic(format_args!("{}: control vq busy", self.xname()));
        }

        st.cmd.sync(0, cmd_size, DmaSync::PREWRITE);

        let seg = st.cmd.seg();
        vq.enqueue_p(slot, seg, 0, cmd_size as u32, true);
        vq.enqueue_p(slot, seg, cmd_size as u64, ret_size as u32, false);
        vq.enqueue_commit(&*self.transport, Some(slot), true);
    }

    /// `viogpu_send_cmd`'s second half, once the device answered: the reply read back from
    /// after the `cmd_size` bytes of the command, its fence checked against the command's.
    fn cmd_reply<R: AbiPod>(st: &ViogpuCmd, cmd_size: usize) -> R {
        let ret_size = size_of::<R>();
        st.cmd.sync(0, cmd_size, DmaSync::POSTWRITE);
        st.cmd.sync(cmd_size, ret_size, DmaSync::POSTREAD);

        let ret: R = st.cmd.read(cmd_size);
        let ret_hdr: VirtioGpuCtrlHdr = st.cmd.read(cmd_size);

        if ret_hdr.fence_id != i64::from(st.fence_id).cast_unsigned() {
            printf(format_args!(
                "viogpu_send_cmd: return fence id not right (0x{:x} != 0x{:x})\n",
                ret_hdr.fence_id,
                st.fence_id.cast_unsigned()
            ));
        }

        ret
    }

    /// `viogpu_send_cmd`: `cmd` sent on the control queue, fenced, the queue polled until the
    /// device answers (`virtio_check_vq` and `viogpu_vq_done`), and its reply returned.
    fn send_cmd<C: AbiPod, R: AbiPod>(&self, st: &mut ViogpuCmd, cmd: &C) -> R {
        self.cmd_submit(st, cmd, size_of::<R>());
        while !(st.vqs[VQCTRL].check() && viogpu_vq_done(st) != 0) {
            core::hint::spin_loop();
        }
        Self::cmd_reply(st, size_of::<C>())
    }

    /// `viogpu_get_display_info`: the size of scanout 0, into `sc_fb_width`/`sc_fb_height`.
    fn get_display_info(&self, st: &mut ViogpuCmd) -> Result<(), Errno> {
        let hdr = VirtioGpuCtrlHdr {
            r#type: VIRTIO_GPU_CMD_GET_DISPLAY_INFO,
            ..VirtioGpuCtrlHdr::default()
        };

        let info: VirtioGpuRespDisplayInfo = self.send_cmd(st, &hdr);
        viogpu_display_mode(st, &info, self.xname())
    }

    /// `viogpu_create_2d`: resource `resource_id`, `width` by `height`, B8G8R8X8.
    fn create_2d(
        &self,
        st: &mut ViogpuCmd,
        resource_id: u32,
        width: u32,
        height: u32,
    ) -> Result<(), Errno> {
        let res = VirtioGpuResourceCreate2d {
            hdr: VirtioGpuCtrlHdr {
                r#type: VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
                ..VirtioGpuCtrlHdr::default()
            },
            resource_id,
            format: VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
            width,
            height,
        };

        let resp: VirtioGpuCtrlHdr = self.send_cmd(st, &res);
        self.nodata(&resp, "CREATE_2D")
    }

    /// `viogpu_set_scanout`: resource `resource_id` shown on scanout `scanout_id`.
    fn set_scanout(
        &self,
        st: &mut ViogpuCmd,
        scanout_id: u32,
        resource_id: u32,
        width: u32,
        height: u32,
    ) -> Result<(), Errno> {
        let ss = VirtioGpuSetScanout {
            hdr: VirtioGpuCtrlHdr {
                r#type: VIRTIO_GPU_CMD_SET_SCANOUT,
                ..VirtioGpuCtrlHdr::default()
            },
            r: VirtioGpuRect {
                width,
                height,
                ..VirtioGpuRect::default()
            },
            scanout_id,
            resource_id,
        };

        let resp: VirtioGpuCtrlHdr = self.send_cmd(st, &ss);
        self.nodata(&resp, "SET_SCANOUT")
    }

    /// `viogpu_attach_backing`: resource `resource_id` backed by the `len` bytes of `seg`
    /// (the frame buffer's one segment, `dmamap->dm_segs[0]`).
    fn attach_backing(
        &self,
        st: &mut ViogpuCmd,
        resource_id: u32,
        seg: DmaSeg,
        len: usize,
    ) -> Result<(), Errno> {
        let backing = VirtioGpuResourceAttachBackingEntries {
            hdr: VirtioGpuCtrlHdr {
                r#type: VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING,
                ..VirtioGpuCtrlHdr::default()
            },
            resource_id,
            nr_entries: 1,
            entries: [VirtioGpuMemEntry {
                addr: seg.addr,
                length: len as u32,
                padding: 0,
            }],
        };

        if VIRTIO_DEBUG > 0 {
            printf(format_args!(
                "viogpu_attach_backing: backing addr 0x{:x} length {}\n",
                seg.addr, len as u32
            ));
        }

        let resp: VirtioGpuCtrlHdr = self.send_cmd(st, &backing);
        self.nodata(&resp, "ATTACH_BACKING")
    }

    /// `viogpu_transfer_to_host_2d`: the frame buffer copied into resource `resource_id`.
    fn transfer_to_host_2d(
        &self,
        st: &mut ViogpuCmd,
        resource_id: u32,
        width: u32,
        height: u32,
    ) -> Result<(), Errno> {
        let tth = VirtioGpuTransferToHost2d {
            hdr: VirtioGpuCtrlHdr {
                r#type: VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
                ..VirtioGpuCtrlHdr::default()
            },
            r: VirtioGpuRect {
                width,
                height,
                ..VirtioGpuRect::default()
            },
            resource_id,
            ..VirtioGpuTransferToHost2d::default()
        };

        let fb = self.ri.get().and_then(|ri| ri.fb());
        if let Some(fb) = fb {
            fb.dma_sync(0, fb.len(), DmaSync::PREWRITE);
        }

        let resp: VirtioGpuCtrlHdr = self.send_cmd(st, &tth);
        self.nodata(&resp, "TRANSFER_TO_HOST")?;

        if let Some(fb) = fb {
            fb.dma_sync(0, fb.len(), DmaSync::POSTWRITE);
        }

        Ok(())
    }

    /// `viogpu_flush_resource`: resource `resource_id` shown again.
    fn flush_resource(
        &self,
        st: &mut ViogpuCmd,
        resource_id: u32,
        width: u32,
        height: u32,
    ) -> Result<(), Errno> {
        let flush = VirtioGpuResourceFlush {
            hdr: VirtioGpuCtrlHdr {
                r#type: VIRTIO_GPU_CMD_RESOURCE_FLUSH,
                ..VirtioGpuCtrlHdr::default()
            },
            r: VirtioGpuRect {
                width,
                height,
                ..VirtioGpuRect::default()
            },
            resource_id,
            padding: 0,
        };

        let resp: VirtioGpuCtrlHdr = self.send_cmd(st, &flush);
        self.nodata(&resp, "RESOURCE_FLUSH")
    }

    /// A command's `VIRTIO_GPU_RESP_OK_NODATA` check: `failed <what>: <type>` and `EIO` (the
    /// C's 1) for any other answer.
    fn nodata(&self, resp: &VirtioGpuCtrlHdr, what: &str) -> Result<(), Errno> {
        if resp.r#type != VIRTIO_GPU_RESP_OK_NODATA {
            printf(format_args!(
                "{}: failed {what}: {}\n",
                self.xname(),
                resp.r#type.cast_signed()
            ));
            return Err(Errno::EIO);
        }
        Ok(())
    }
}

/// `viogpu_get_display_info`'s checks of the device's answer `info`: the display's size into
/// `st`, or the C's message (with the device's name `xname`) and `EIO`.
fn viogpu_display_mode(
    st: &mut ViogpuCmd,
    info: &VirtioGpuRespDisplayInfo,
    xname: &str,
) -> Result<(), Errno> {
    if info.hdr.r#type != VIRTIO_GPU_RESP_OK_DISPLAY_INFO {
        printf(format_args!("{xname}: failed getting display info\n"));
        return Err(Errno::EIO);
    }

    if info.pmodes[0].enabled == 0 {
        printf(format_args!("{xname}: pmodes[0] is not enabled\n"));
        return Err(Errno::EIO);
    }

    st.fb_width = info.pmodes[0].r.width;
    st.fb_height = info.pmodes[0].r.height;

    Ok(())
}

/// `viogpu_repaint`'s timeout function: the core it holds repaints.
fn viogpu_repaint(arg: &AnyArc) {
    if let Some(core) = arg.downcast_ref::<ViogpuCore>() {
        core.repaint();
    }
}

/// `viogpu_vq_done`: one finished command taken off the control queue, after
/// `Virtqueue::check` saw it; 0 when there was none.
fn viogpu_vq_done(st: &mut ViogpuCmd) -> i32 {
    let Ok((slot, _len)) = st.vqs[VQCTRL].dequeue() else {
        return 0;
    };

    st.cmd.sync(0, VIOGPU_CMD_SIZE, DmaSync::POSTREAD);

    st.vqs[VQCTRL].dequeue_commit(slot);

    1
}

impl VirtioChild for ViogpuCore {
    /// `virtio_check_vq` of queue `index`, then the control queue's `viogpu_vq_done` (the
    /// cursor queue has none: nothing is ever put on it).
    fn vq_intr(&self, index: usize) -> i32 {
        let mut g = self.st.lock();
        let st = &mut *g;
        let Some(vq) = st.vqs.get_mut(index) else {
            return 0;
        };
        if !vq.check() || index != VQCTRL {
            return 0;
        }
        viogpu_vq_done(st)
    }
}

/// `ws_get_param` or `ws_set_param` (`f`) on the request's `struct wsdisplay_param`; not the
/// display's (`Ok(false)`, the C's -1) without a hook.
fn param(f: Option<WsParamFn>, data: &mut [u8]) -> Result<bool, Errno> {
    let Some(f) = f else {
        return Ok(false);
    };
    let mut dp: WsdisplayParam = ioctl_arg(data)?;
    let r = f(&mut dp);
    ioctl_ret(data, &dp)?;
    r.map(|()| true)
}

impl WsDisplay for ViogpuDisplay {
    /// `viogpu_wsioctl`.
    fn ioctl(&self, cmd: u64, data: &mut [u8], _flag: i32) -> Result<bool, Errno> {
        let g = self.0.ri.geometry();
        match cmd {
            WSDISPLAYIO_GETPARAM => return param(ws_get_param(), data),
            WSDISPLAYIO_SETPARAM => return param(ws_set_param(), data),
            WSDISPLAYIO_GTYPE => ioctl_ret(data, &WSDISPLAY_TYPE_VIOGPU)?,
            WSDISPLAYIO_GINFO => {
                let wdf = WsdisplayFbinfo {
                    width: g.width.cast_unsigned(),
                    height: g.height.cast_unsigned(),
                    depth: g.depth.cast_unsigned(),
                    stride: g.stride.cast_unsigned(),
                    cmsize: 0,
                    offset: 0,
                };
                ioctl_ret(data, &wdf)?;
            }
            WSDISPLAYIO_LINEBYTES => ioctl_ret(data, &g.stride.cast_unsigned())?,
            WSDISPLAYIO_SMODE | WSDISPLAYIO_GVIDEO | WSDISPLAYIO_SVIDEO => {}
            WSDISPLAYIO_GETSUPPORTEDDEPTH => ioctl_ret(data, &WSDISPLAYIO_DEPTH_24_32)?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// `viogpu_wsmmap`: the frame buffer's physical page at `off` (`bus_dmamem_mmap` of its
    /// one segment).
    fn mmap(&self, off: i64, _prot: i32) -> Option<u64> {
        let sc = self.0;
        let off = usize::try_from(off).ok()?;
        if off >= sc.fb_size {
            return None;
        }
        Some(sc.fb.addr + off as u64)
    }

    /// `viogpu_alloc_screen`.
    fn alloc_screen(&self, _type: &'static WsscreenDescr) -> Result<NewScreen, Errno> {
        rasops_alloc_screen(self.0.ri)
    }

    fn free_screen(&self, ops: &dyn WsEmulOps) {
        rasops_free_screen(self.0.ri, ops);
    }

    fn show_screen(
        &self,
        ops: &dyn WsEmulOps,
        waitok: bool,
        cb: Option<WsSwitchCb>,
    ) -> Result<(), Errno> {
        rasops_show_screen(self.0.ri, ops, waitok, cb)
    }

    fn has_load_font(&self) -> bool {
        true
    }

    fn load_font(
        &self,
        _ops: Option<&dyn WsEmulOps>,
        font: &mut WsdisplayFont,
        glyphs: Option<MArray<u8>>,
    ) -> Result<(), Errno> {
        rasops_load_font(self.0.ri, font, glyphs)
    }

    fn has_list_font(&self) -> bool {
        true
    }

    fn list_font(&self, font: &mut WsdisplayFont) -> Result<(), Errno> {
        rasops_list_font(self.0.ri, font)
    }

    fn scrollback(&self, ops: &dyn WsEmulOps, lines: i32) {
        rasops_scrollback(self.0.ri, ops, lines);
    }

    fn has_getchar(&self) -> bool {
        true
    }

    fn getchar(&self, row: i32, col: i32) -> Result<WsdisplayCharcell, Errno> {
        rasops_getchar(self.0.ri, row, col)
    }
}

impl<G: ProcGlue> DriverOps for ViogpuDriver<G> {
    fn name(&self) -> &'static [u8] {
        b"viogpu"
    }
    fn class(&self) -> Devclass {
        DV_DULL
    }
    fn mode(&self) -> i32 {
        0
    }
    fn units(&self) -> &'static UnitTable {
        &VIOGPU_UNITS
    }
    fn make_softc(&self, _id: &Ident<'_>) -> AnyArc {
        match MArc::new(
            M_DEVBUF,
            M_WAITOK,
            Viogpu {
                core: OnceStatic::new(),
                sc: OnceStatic::new(),
            },
        ) {
            Some(sc) => MArc::erase(sc),
            None => kpanic(format_args!(
                "config_make_softc: allocation for device softc failed"
            )),
        }
    }
    fn probe(&self, _parent: Option<&DevRef>, _m: &Match, aux: &Aux<'_>) -> i32 {
        VirtioArgs::of_aux(aux).map_or(0, viogpu_match)
    }
    fn attach(&self, parent: Option<&DevRef>, dev: &DevRef, aux: &Aux<'_>) {
        let (Some(parent), Some(va)) = (parent, VirtioArgs::of_aux(aux)) else {
            kpanic(format_args!("{}: not a virtio device", dev.xname()));
        };
        viogpu_attach::<G>(parent, dev, va);
    }
}

// The wire sizes of `viogpu.h`'s packed structures.
const _: () = {
    assert!(size_of::<VirtioGpuCtrlHdr>() == 24);
    assert!(size_of::<VirtioGpuRect>() == 16);
    assert!(size_of::<VirtioGpuUpdateCursor>() == 56);
    assert!(size_of::<VirtioGpuResourceCreate2d>() == 40);
    assert!(size_of::<VirtioGpuSetScanout>() == 48);
    assert!(size_of::<VirtioGpuResourceFlush>() == 48);
    assert!(size_of::<VirtioGpuTransferToHost2d>() == 56);
    assert!(size_of::<VirtioGpuMemEntry>() == 16);
    assert!(size_of::<VirtioGpuResourceAttachBacking>() == 32);
    assert!(size_of::<VirtioGpuRespDisplayInfo>() == 24 + 24 * VIRTIO_GPU_MAX_SCANOUTS);
    assert!(size_of::<VirtioGpuTransferHost3d>() == 72);
    assert!(size_of::<VirtioGpuResourceCreate3d>() == 72);
    assert!(size_of::<VirtioGpuCtxCreate>() == 96);
    assert!(size_of::<VirtioGpuRespEdid>() == 1056);
    assert!(size_of::<VirtioGpuResourceCreateBlob>() == 56);
    assert!(size_of::<VirtioGpuSetScanoutBlob>() == 96);
    assert!(size_of::<VirtioGpuResourceAttachBackingEntries>() == 48);
    // One command and its reply fit the command page.
    assert!(
        size_of::<VirtioGpuCtrlHdr>() + size_of::<VirtioGpuRespDisplayInfo>() <= VIOGPU_CMD_SIZE
    );
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of viogpu(4): the probe, the frame buffer's size and rasops set-up, an
    // attach a legacy device stops, a command's whole cycle over a FakeTransport (the
    // descriptors, the fence, the reply), the display-info checks, the ioctls and mmap's
    // bounds.

    use core::sync::atomic::Ordering;
    use std::{assert, assert_eq};

    use super::*;
    use crate::dev::device::ConfigRow;
    use crate::dev::pv::virtio::{FakeTransport, fake_transport, test_node};
    use crate::dev::pv::virtioreg::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
    use crate::dev::rasops::rasops::tests::{cfg, init, setup};
    use crate::testutil;

    crate::test_file_glue!(Files, Procs);
    crate::test_proc_glue!(Procs, Files);

    static VIOGPU: ViogpuDriver<Procs> = ViogpuDriver::new();

    /// A `viogpu* at virtio?` row.
    struct Row;

    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &VIOGPU
        }
        fn parents(&self) -> &'static [i16] {
            &[]
        }
        fn starunit1(&self) -> i16 {
            0
        }
        fn unit(&self) -> i16 {
            0
        }
        fn set_unit(&self, _unit: i16) {}
        fn fstate(&self) -> i16 {
            0
        }
        fn set_fstate(&self, _fstate: i16) {}
        fn flags(&self) -> i32 {
            0
        }
    }

    static ROW: Row = Row;

    fn args() -> VirtioArgs {
        VirtioArgs {
            devid: PCI_PRODUCT_VIRTIO_GPU,
            nintr: 1,
            transport: fake_transport,
            legacy: 0,
        }
    }

    /// A fresh transport whose two queues have `qsize` entries, and an unattached viogpu
    /// node.
    fn prepare(qsize: u16) -> (&'static FakeTransport, DevRef, DevRef) {
        testutil::install();
        let t = FakeTransport::make(qsize, 0);
        t.qsize[1].store(qsize, Ordering::Relaxed);
        let parent = test_node(&ROW, "virtio2");
        let xname = *b"viogpu0\0\0\0\0\0\0\0\0\0";
        let id = Ident {
            class: DV_DULL,
            unit: 0,
            xname: &xname,
            row: &ROW,
            parent: Some(&parent),
        };
        let dev = crate::dev::device::Device::new(&id, 0, VIOGPU.make_softc(&id));
        (t, parent, dev)
    }

    /// A core over a fresh transport (the attach's, up to its `virtio_attach_finish`).
    fn core() -> (&'static FakeTransport, ViogpuCore) {
        let (t, parent, _dev) = prepare(8);
        let tr = fake_transport(&parent);
        let f = tr.negotiate_features(0, None).expect("features");
        let ctrl = Virtqueue::alloc(&*tr, &f, 0, 1, "control").expect("control");
        let curs = Virtqueue::alloc(&*tr, &f, 1, 1, "cursor").expect("cursor");
        let req = DmaReq {
            size: VIOGPU_CMD_SIZE,
            align: 16,
            nowait: true,
            zero: true,
            ..DmaReq::default()
        };
        let cmd = DmaBuf::alloc(tr.dma(), &req).expect("command page");
        let timo = MBox::new(M_DEVBUF, M_WAITOK, Timeout::unset()).expect("timeout");
        let core = ViogpuCore {
            transport: tr,
            xname: *b"viogpu0\0\0\0\0\0\0\0\0\0",
            st: Mutexed::new(
                IPL_TTY,
                ViogpuCmd {
                    vqs: [ctrl, curs],
                    cmd,
                    fence_id: 0,
                    fb_width: 0,
                    fb_height: 0,
                },
            ),
            ri: OnceStatic::new(),
            timo,
        };
        (t, core)
    }

    #[test]
    fn the_probe_answers_the_gpu_only() {
        testutil::install();
        let m = Match::Row(&ROW);
        let mut va = args();
        assert_eq!(VIOGPU.probe(None, &m, &Aux::Typed(&va)), 1);
        va.devid = 4;
        assert_eq!(VIOGPU.probe(None, &m, &Aux::Typed(&va)), 0);
        assert_eq!(VIOGPU.probe(None, &m, &Aux::Legacy(0x1000)), 0);
        assert_eq!(VIOGPU.name(), b"viogpu");
        assert_eq!(VIOGPU.mode(), 0);
        assert_eq!(VIOGPU.class(), DV_DULL);
    }

    #[test]
    fn the_frame_buffer_is_four_bytes_a_pixel_inside_an_int() {
        assert_eq!(viogpu_fb_size(1280, 800), Some(1280 * 800 * 4));
        assert_eq!(viogpu_fb_size(0, 800), Some(0));
        assert_eq!(viogpu_fb_size(1 << 31, 1), None);
        assert_eq!(viogpu_fb_size(u32::MAX, u32::MAX), None);

        let c = viogpu_rasops_cfg(1280, 800);
        assert_eq!(
            (c.depth, c.width, c.height, c.stride),
            (32, 1280, 800, 5120)
        );
        assert_eq!(c.flg, RI_VCONS | RI_CENTER | RI_CLEAR | RI_WRONLY);
        assert_eq!(
            (c.rpos, c.rnum, c.gpos, c.gnum, c.bpos, c.bnum),
            (16, 8, 8, 8, 0, 8)
        );
    }

    #[test]
    fn a_legacy_device_is_refused_after_the_claim() {
        let (t, parent, dev) = prepare(8);
        VIOGPU.attach(Some(&parent), &dev, &Aux::Typed(&args()));
        let (child, ipl) = t.claimed.lock().unwrap().clone().expect("claimed");
        assert!(MArc::ptr_eq(&child, &dev));
        assert_eq!(ipl, IPL_TTY);
        // FakeTransport's negotiation never sets VIRTIO_F_VERSION_1.
        assert!(t.failed.load(Ordering::Relaxed));
        let sc = dev.softc().downcast_ref::<Viogpu>().expect("viogpu");
        assert!(sc.core.get().is_none());
        assert!(sc.sc.get().is_none());
    }

    #[test]
    fn a_failed_negotiation_fails_the_child() {
        let (t, parent, dev) = prepare(8);
        t.fail_negotiate.store(true, Ordering::Relaxed);
        VIOGPU.attach(Some(&parent), &dev, &Aux::Typed(&args()));
        assert!(t.failed.load(Ordering::Relaxed));
    }

    #[test]
    fn a_command_is_fenced_and_answered_in_place() {
        let (t, core) = core();
        let res = VirtioGpuResourceCreate2d {
            hdr: VirtioGpuCtrlHdr {
                r#type: VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
                ..VirtioGpuCtrlHdr::default()
            },
            resource_id: 1,
            format: VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
            width: 640,
            height: 480,
        };
        let mut g = core.st.lock();
        let st = &mut *g;
        // Stale bytes where the reply goes: the submit clears them.
        st.cmd.write::<u32>(40, 0xdead_beef);
        core.cmd_submit(st, &res, size_of::<VirtioGpuCtrlHdr>());
        assert_eq!(t.kicks.load(Ordering::Relaxed), 1);
        assert_eq!(st.fence_id, 1);

        // The command, fenced; the reply's room zeroed.
        let hdr: VirtioGpuCtrlHdr = st.cmd.read(0);
        assert_eq!(hdr.r#type, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D);
        assert_eq!(hdr.flags, VIRTIO_GPU_FLAG_FENCE);
        assert_eq!(hdr.fence_id, 1);
        let back: VirtioGpuResourceCreate2d = st.cmd.read(0);
        assert_eq!((back.resource_id, back.width, back.height), (1, 640, 480));
        assert_eq!(st.cmd.read::<u32>(40), 0);

        // Two descriptors of the page: 40 bytes the device reads, 24 it writes.
        let page = st.cmd.seg().addr;
        let slot = {
            let d = st.vqs[VQCTRL].device();
            assert_eq!(d.avail_idx(), 1);
            let slot = d.avail_ring(0);
            let (a0, l0, f0, n0) = d.desc(slot);
            assert_eq!((a0, l0), (page, 40));
            assert_eq!(f0 & VRING_DESC_F_WRITE, 0);
            assert_ne!(f0 & VRING_DESC_F_NEXT, 0);
            let (a1, l1, f1, _) = d.desc(n0);
            assert_eq!((a1, l1), (page + 40, 24));
            assert_ne!(f1 & VRING_DESC_F_WRITE, 0);
            slot
        };

        // Nothing used yet: the poll would go on.
        assert!(!st.vqs[VQCTRL].check());

        // The device answers in place, with the fence.
        st.cmd.write(
            40,
            VirtioGpuCtrlHdr {
                r#type: VIRTIO_GPU_RESP_OK_NODATA,
                flags: VIRTIO_GPU_FLAG_FENCE,
                fence_id: 1,
                ..VirtioGpuCtrlHdr::default()
            },
        );
        st.vqs[VQCTRL].device().use_slot(u32::from(slot), 24);
        assert!(st.vqs[VQCTRL].check());
        assert_eq!(viogpu_vq_done(st), 1);
        assert_eq!(viogpu_vq_done(st), 0, "one answer, taken once");
        let resp: VirtioGpuCtrlHdr = ViogpuCore::cmd_reply(st, 40);
        assert_eq!(resp.r#type, VIRTIO_GPU_RESP_OK_NODATA);
        assert_eq!(resp.fence_id, 1);
        assert!(core.nodata(&resp, "CREATE_2D").is_ok());
        assert_eq!(
            core.nodata(&VirtioGpuCtrlHdr::default(), "CREATE_2D"),
            Err(Errno::EIO)
        );
        // The slot is free again: the next command takes it.
        assert_eq!(st.vqs[VQCTRL].nfree(), st.vqs[VQCTRL].num());

        // A reply with another fence is printed about and returned all the same, as the C's.
        st.cmd.write(
            40,
            VirtioGpuCtrlHdr {
                r#type: VIRTIO_GPU_RESP_OK_NODATA,
                fence_id: 9,
                ..VirtioGpuCtrlHdr::default()
            },
        );
        let resp: VirtioGpuCtrlHdr = ViogpuCore::cmd_reply(st, 40);
        assert_eq!((resp.r#type, resp.fence_id), (VIRTIO_GPU_RESP_OK_NODATA, 9));
    }

    #[test]
    fn the_interrupt_takes_a_control_answer_only() {
        let (_t, core) = core();
        let hdr = VirtioGpuCtrlHdr::default();
        let slot = {
            let mut g = core.st.lock();
            let st = &mut *g;
            core.cmd_submit(st, &hdr, size_of::<VirtioGpuCtrlHdr>());
            let d = st.vqs[VQCTRL].device();
            d.avail_ring(0)
        };
        assert_eq!(core.vq_intr(VQCURS), 0);
        assert_eq!(core.vq_intr(VQCTRL), 0, "nothing used yet");
        core.st.lock().vqs[VQCTRL]
            .device()
            .use_slot(u32::from(slot), 24);
        assert_eq!(core.vq_intr(VQCTRL), 1);
        assert_eq!(core.vq_intr(VQCTRL), 0);
        assert_eq!(core.vq_intr(7), 0);
    }

    #[test]
    fn the_display_info_needs_an_enabled_first_mode() {
        let (_t, core) = core();
        let mut g = core.st.lock();
        let st = &mut *g;
        let mut info = VirtioGpuRespDisplayInfo::default();
        assert_eq!(viogpu_display_mode(st, &info, "viogpu0"), Err(Errno::EIO));
        info.hdr.r#type = VIRTIO_GPU_RESP_OK_DISPLAY_INFO;
        assert_eq!(viogpu_display_mode(st, &info, "viogpu0"), Err(Errno::EIO));
        info.pmodes[0].enabled = 1;
        info.pmodes[0].r.width = 1280;
        info.pmodes[0].r.height = 800;
        assert_eq!(viogpu_display_mode(st, &info, "viogpu0"), Ok(()));
        assert_eq!((st.fb_width, st.fb_height), (1280, 800));
    }

    #[test]
    fn an_answer_already_there_is_read_as_the_device_left_it() {
        // The device used the slot the command will take before the poll starts: the poll
        // ends at once and the reply is what the page holds, the zeroes of the submit (not
        // an answer: "failed getting display info").
        let (_t, core) = core();
        let mut g = core.st.lock();
        let st = &mut *g;
        st.vqs[VQCTRL].device().use_slot(0, 24);
        assert_eq!(core.get_display_info(st), Err(Errno::EIO));
        assert_eq!(st.fence_id, 1);
        assert_eq!((st.fb_width, st.fb_height), (0, 0));
    }

    /// A display over a host frame buffer of 320 by 240.
    fn display() -> ViogpuDisplay {
        let c = cfg(32, 320, 240, 0, RI_VCONS);
        let (ri, _) = init(&c, 50, 160);
        let sc = std::boxed::Box::leak(std::boxed::Box::new(ViogpuSc {
            ri,
            wsd: ri.descr(b"std"),
            fb: DmaSeg {
                addr: 0x4000_0000,
                len: 320 * 240 * 4,
            },
            fb_size: 320 * 240 * 4,
        }));
        ViogpuDisplay(sc)
    }

    #[test]
    fn the_ioctls_describe_a_32_bit_viogpu() {
        let _g = setup();
        let d = display();
        let mut data = [0u8; 64];

        assert_eq!(d.ioctl(WSDISPLAYIO_GTYPE, &mut data, 0), Ok(true));
        assert_eq!(
            hal::mem::pod::at::<u32>(&data, 0),
            Some(WSDISPLAY_TYPE_VIOGPU)
        );

        assert_eq!(d.ioctl(WSDISPLAYIO_GINFO, &mut data, 0), Ok(true));
        let wdf: WsdisplayFbinfo = hal::mem::pod::at(&data, 0).expect("fbinfo");
        assert_eq!(
            (wdf.width, wdf.height, wdf.depth, wdf.stride),
            (320, 240, 32, 1280)
        );
        assert_eq!((wdf.offset, wdf.cmsize), (0, 0));

        assert_eq!(d.ioctl(WSDISPLAYIO_LINEBYTES, &mut data, 0), Ok(true));
        assert_eq!(hal::mem::pod::at::<u32>(&data, 0), Some(1280));

        assert_eq!(
            d.ioctl(WSDISPLAYIO_GETSUPPORTEDDEPTH, &mut data, 0),
            Ok(true)
        );
        assert_eq!(
            hal::mem::pod::at::<u32>(&data, 0),
            Some(WSDISPLAYIO_DEPTH_24_32)
        );

        for cmd in [WSDISPLAYIO_SMODE, WSDISPLAYIO_GVIDEO, WSDISPLAYIO_SVIDEO] {
            assert_eq!(d.ioctl(cmd, &mut data, 0), Ok(true));
        }
        assert_eq!(d.ioctl(0x1234, &mut data, 0), Ok(false));
        let mut short = [0u8; 2];
        assert_eq!(
            d.ioctl(WSDISPLAYIO_GINFO, &mut short, 0),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn mmap_stays_inside_the_frame_buffer() {
        let _g = setup();
        let d = display();
        let size = 320 * 240 * 4;
        assert_eq!(d.mmap(0, 0), Some(0x4000_0000));
        assert_eq!(d.mmap(4096, 0), Some(0x4000_1000));
        assert_eq!(d.mmap(size - 1, 0), Some(0x4000_0000 + size as u64 - 1));
        assert_eq!(d.mmap(size, 0), None);
        assert_eq!(d.mmap(-1, 0), None);
        assert_eq!(d.mmap(i64::MIN, 0), None);
    }
}
/* </TESTS> */
