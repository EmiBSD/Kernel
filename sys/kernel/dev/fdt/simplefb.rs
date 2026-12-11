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
 * Copyright (c) 2016 Mark Kettenis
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
//! The firmware's frame buffer on the device tree in the kernel: `dev/fdt/simplefb.c`,
//! `simplefb`.
//!
//! Upstream: sys/dev/fdt/simplefb.c @ 3ce1f3f79392
//! LZ: sys/dev/fdt/simplefb.rs@e8249449d905
//!
//! `simplefb* at fdt?` (`cfdata[]`'s row, `Cfdata::native`) drives a `simple-framebuffer`
//! node: a linear frame buffer the firmware (or arm64's efiboot, from the UEFI GOP) set up,
//! described by its `reg`, `width`, `height`, `stride` and pixel `format`. arm64's mainbus
//! attaches the nodes of `/chosen` once the root is mounted (`mainbus_attach_framebuffer`), so
//! that a real display driver can claim the frame buffer first (`rasops_check_framebuffer`).
//! The frame buffer is drawn by the kernel's rasops ([`rasops_init`] with `RI_VCONS`: six
//! virtual screens), and its `wsdisplay` child attaches with this driver's [`WsDisplay`]
//! operations. As the console ([`simplefb_cnattach`], from arm64's `consinit` when
//! `/chosen`'s `stdout-path` names the node) it is drawn write-only from `pmap_bootstrap` on,
//! into a backing store the attach then hands to the console's first virtual screen.
//!
//! ## Deviations
//! - `simplefb_activate`'s `SUSPEND` path (redraw the active screen after a hibernation,
//!   `sleep_mode`) waits for suspend and resume, which are not ported: a `DVACT_WAKEUP` is
//!   reported with `unported!` (LZ's); the children are activated as in the C.
//! - A failed `rasops_init` prints `<xname>: rasops_init failed` and leaves the device
//!   without its `wsdisplay` (LZ's; the C goes on and reads the font it did not get).
//! - The attach preserves the early console's contents (the C's `ri_bs = simplefb_bs` and
//!   `RI_CLEAR` cleared) only when [`simplefb_cnattach`] drew them. When the console's node
//!   was not drawn early but attaches (no kernel space left to map it, or `rasops_init`
//!   refused it), the attach still takes the console over, as the C does, on a cleared
//!   screen instead of a store nothing wrote. In the C that case cannot arise
//!   (`pmap_bootstrap_bs_map` never fails, and a format or `reg` the early console refuses
//!   the attach refuses too), so it is no slip of the C's.
//! - `ws_get_param`/`ws_set_param` are the kernel's hooks (`kernel::dev::wscons::wsdisplay`,
//!   N7.9b5); a hook's error is the ioctl's, as the C's return of it.
//! - The console is the node [`simplefb_cnattach`] was given, where the C compares machdep's
//!   `stdout_node`, the node `fdt_find_cons` found and handed it (pluart's form).
//!
//! ## Redesign
//! - N7.9a/c: `simplefb_ca` (LZ: a `Cfattach` over a `#[repr(C)]` `SimplefbSoftc` with the
//!   `struct device` first, its `Cell`s, the access cookie and the `ri_hw` back pointer, cast
//!   back in every accessop; 11 `unsafe`) -> the [`DriverOps`] of [`SimplefbDriver`]: the
//!   bus's [`FdtArgs`] read by type, the frame buffer mapped by the bus
//!   ([`FdtBusRef::map`](crate::dev::arm64::fdt::FdtBusRef::map)) and handed to the kernel's
//!   rasops as a [`FrameBuf`]. The softc ([`Simplefb`]) holds a `&'static` [`SimplefbSc`]
//!   (the rasops info, the screen type and the physical range, leaked once at attach: the
//!   driver never detaches, as the C's), and `wsdisplay` gets the [`WsDisplay`] of
//!   [`SimplefbDisplay`] over it: no cookie, no back pointer.
//! - The early console's statics (`simplefb_ri`, `simplefb_wsd`, `simplefb_bs`, LZ's two
//!   `StaticCell`s and an `unsafe impl Sync`) are a `const` [`RasopsInfo`], a
//!   [`OnceStatic`] screen type and an array of `AtomicU64` cells, which rasops's
//!   write-only console writes ([`RasopsCfg::bs`]).
//! - The frame buffer is mapped `BUS_SPACE_MAP_PREFETCHABLE` as the C maps it, Normal
//!   non-cacheable memory (`PMAP_CACHE_CI`, [`DevCache::Uncached`]); LZ's `bus_space`
//!   translated the flag to Device-nGnRE.
//! - The early console maps through the kernel's `km::map_device`, whose space past the
//!   device window is stolen from `virtual_avail` until uvm takes the range (`hal`'s
//!   `device_va`, the C's `pmap_bootstrap_bs_map`): a frame buffer larger than the window's
//!   room (1024x768 at 32 bpp, 3 MiB) is the console from `consinit` on, as in the C
//!   (N7.9ac0's hazard, BRIEF-N7.9ac section 19).
//! - `simplefb_burn_hook` (a function pointer a backlight driver sets; gpiobl is not ported)
//!   is a [`OnceStatic`], read by gpiokeys through [`simplefb_burn`].
//! - `simplefb_init` returns the layout ([`RasopsCfg`]) or the unknown format; the C fills
//!   the `rasops_info` and returns the format string, NULL on success.

use alloc::boxed::Box;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

use hal::dev::fb::FrameBuf;
use hal::dev::mmio::{DevCache, Untyped};
use hal::mem::malloc::{M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_MASK;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::Paddr;
use sysdefs::dev::wscons::io::{
    WSDISPLAY_TYPE_EFIFB, WSDISPLAYIO_DEPTH_15, WSDISPLAYIO_DEPTH_16, WSDISPLAYIO_DEPTH_24_24,
    WSDISPLAYIO_DEPTH_24_32, WSDISPLAYIO_DEPTH_30, WSDISPLAYIO_GETPARAM,
    WSDISPLAYIO_GETSUPPORTEDDEPTH, WSDISPLAYIO_GINFO, WSDISPLAYIO_GTYPE, WSDISPLAYIO_GVIDEO,
    WSDISPLAYIO_LINEBYTES, WSDISPLAYIO_SETPARAM, WSDISPLAYIO_SMODE, WSDISPLAYIO_SVIDEO,
    WsdisplayFbinfo, WsdisplayFont, WsdisplayParam,
};

use crate::assert::kpanic;
use crate::base::prf::{printf, unported};
use crate::dev::arm64::fdt::FdtArgs;
use crate::dev::autoconf::{config_activate_children, config_found_sm};
use crate::dev::device::{
    Aux, DV_DULL, DVACT_WAKEUP, DevRef, Devclass, DriverOps, Ident, M_DEVBUF, Match, UnitTable,
};
use crate::dev::ofw::fdt::{FdtReg, OF_getprop, OF_getpropint, OF_is_compatible};
use crate::dev::rasops::rasops::{
    RI_CENTER, RI_CLEAR, RI_FULLCLEAR, RI_VCONS, RI_WRONLY, RasopsCfg, RasopsInfo,
    rasops_alloc_screen, rasops_check_framebuffer, rasops_free_screen, rasops_getchar, rasops_init,
    rasops_list_font, rasops_load_font, rasops_scrollback, rasops_show_screen,
};
use crate::dev::wscons::wsdisplay::{
    NewScreen, WsDisplay, WsDisplayArgs, WsParamFn, WsSwitchCb, WsdisplayCharcell, ws_get_param,
    ws_set_param, wsdisplay_cnattach, wsemuldisplaydevprint, wsemuldisplaydevsubmatch,
};
use crate::dev::wscons::wsemul::{WsEmulOps, WsscreenDescr};
use crate::proc::ProcGlue;
use crate::vm::km::{PMAP_NOCACHE, map_device};

/// `SIMPLEFB_WIDTH`.
pub const SIMPLEFB_WIDTH: i32 = 160;
/// `SIMPLEFB_HEIGHT`.
pub const SIMPLEFB_HEIGHT: i32 = 50;

/// The cells of the early console's backing store, `SIMPLEFB_WIDTH * SIMPLEFB_HEIGHT`.
const SIMPLEFB_CELLS: usize = (SIMPLEFB_WIDTH * SIMPLEFB_HEIGHT) as usize;

/// `struct simplefb_format`: a pixel format of the binding and its layout.
#[derive(Debug, PartialEq, Eq)]
pub struct SimplefbFormat {
    /// `format`.
    pub format: &'static [u8],
    /// `depth`.
    pub depth: i32,
    /// `rpos`.
    pub rpos: u8,
    /// `rnum`.
    pub rnum: u8,
    /// `gpos`.
    pub gpos: u8,
    /// `gnum`.
    pub gnum: u8,
    /// `bpos`.
    pub bpos: u8,
    /// `bnum`.
    pub bnum: u8,
}

impl SimplefbFormat {
    /// A format whose layout is `[rpos, rnum, gpos, gnum, bpos, bnum]`.
    const fn new(format: &'static [u8], depth: i32, layout: [u8; 6]) -> Self {
        Self {
            format,
            depth,
            rpos: layout[0],
            rnum: layout[1],
            gpos: layout[2],
            gnum: layout[3],
            bpos: layout[4],
            bnum: layout[5],
        }
    }
}

/// The device's softc: the state its attach built (none when the attach stopped before).
pub struct Simplefb {
    /// The attached frame buffer.
    sc: OnceStatic<&'static SimplefbSc>,
}

/// `struct simplefb_softc` but `sc_dev`: what the attach builds, for good.
pub struct SimplefbSc {
    /// `sc_ri`.
    ri: &'static RasopsInfo,
    /// `sc_wsd`: the one screen type, "std".
    wsd: WsscreenDescr,
    /// `sc_paddr`: the frame buffer's address as the node's `reg` gives it (U85: not
    /// translated by the bus, as the C's).
    paddr: u64,
    /// `sc_psize`.
    psize: u64,
}

/// `simplefb_accessops` over an attached frame buffer: what its `wsdisplay` calls.
pub struct SimplefbDisplay(&'static SimplefbSc);

/// `simplefb_ca` with `simplefb_cd`'s constants, for the glue `G` the console's
/// `wsdisplay_cnattach` runs with.
pub struct SimplefbDriver<G>(PhantomData<fn() -> G>);

impl<G> SimplefbDriver<G> {
    /// The driver.
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<G> Default for SimplefbDriver<G> {
    fn default() -> Self {
        Self::new()
    }
}

/// Supported pixel formats. Layout omitted when it matches the rasops defaults.
pub static SIMPLEFB_FORMATS: [SimplefbFormat; 10] = [
    SimplefbFormat::new(b"r5g6b5", 16, [11, 5, 5, 6, 0, 5]),
    SimplefbFormat::new(b"x1r5g5b5", 15, [10, 5, 5, 5, 0, 5]),
    SimplefbFormat::new(b"a1r5g5b5", 15, [10, 5, 5, 5, 0, 5]),
    SimplefbFormat::new(b"r8g8b8", 24, [16, 8, 8, 8, 0, 8]),
    SimplefbFormat::new(b"x8r8g8b8", 32, [16, 8, 8, 8, 0, 8]),
    SimplefbFormat::new(b"a8r8g8b8", 32, [16, 8, 8, 8, 0, 8]),
    SimplefbFormat::new(b"x8b8g8r8", 32, [0; 6]),
    SimplefbFormat::new(b"a8b8g8r8", 32, [0; 6]),
    SimplefbFormat::new(b"x2r10g10b10", 32, [20, 10, 10, 10, 0, 10]),
    SimplefbFormat::new(b"a2r10g10b10", 32, [20, 10, 10, 10, 0, 10]),
];

/// `simplefb_burn_hook`: a board's backlight switch, set by its driver (gpiobl, not ported).
pub static SIMPLEFB_BURN_HOOK: OnceStatic<fn(u32)> = OnceStatic::new();

/// `simplefb_ri`: the early console's rasops info.
static SIMPLEFB_RI: RasopsInfo = RasopsInfo::new();

/// `simplefb_wsd`: the early console's screen type.
static SIMPLEFB_WSD: OnceStatic<WsscreenDescr> = OnceStatic::new();

/// `simplefb_bs`: the early console's backing store, which the attach hands to the console's
/// first virtual screen.
static SIMPLEFB_BS: [AtomicU64; SIMPLEFB_CELLS] = [const { AtomicU64::new(0) }; SIMPLEFB_CELLS];

/// The console's node, as [`simplefb_cnattach`] was given it (machdep's `stdout_node`); 0
/// when the console is not a frame buffer.
static CONS_NODE: AtomicI32 = AtomicI32::new(0);

/// Whether [`simplefb_cnattach`] drew the console (its store holds what it printed).
static CONS_DRAWN: AtomicBool = AtomicBool::new(false);

/// `simplefb_cd`'s `cd_devs`.
static SIMPLEFB_UNITS: UnitTable = UnitTable::new();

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

/// `simplefb_match` on the node `node` with the registers `reg`: a `simple-framebuffer` node
/// with an address that no other driver claimed.
pub fn simplefb_match_node(node: i32, reg: &[FdtReg]) -> i32 {
    // Don't attach if it has no address space.
    let Some(r) = reg.first().filter(|r| r.size != 0) else {
        return 0;
    };

    // Don't attach if another driver already claimed our framebuffer.
    if let Ok(addr) = usize::try_from(r.addr)
        && rasops_check_framebuffer(Paddr::new(addr))
    {
        return 0;
    }

    i32::from(OF_is_compatible(node, b"simple-framebuffer"))
}

/// `simplefb_init`: the geometry and channel layout of node `node`; `Err` holds a format the
/// driver does not know (NUL-terminated, as the C's static buffer).
pub fn simplefb_init(node: i32) -> Result<RasopsCfg, [u8; 16]> {
    let mut format = [0u8; 16];
    OF_getprop(node, b"format", &mut format);
    format[15] = 0;
    let len = format.iter().position(|&c| c == 0).unwrap_or(15);

    let Some(fmt) = SIMPLEFB_FORMATS.iter().find(|f| f.format == &format[..len]) else {
        return Err(format);
    };

    Ok(RasopsCfg {
        width: OF_getpropint(node, b"width", 0).cast_signed(),
        height: OF_getpropint(node, b"height", 0).cast_signed(),
        stride: OF_getpropint(node, b"stride", 0).cast_signed(),
        depth: fmt.depth,
        rpos: fmt.rpos,
        rnum: fmt.rnum,
        gpos: fmt.gpos,
        gnum: fmt.gnum,
        bpos: fmt.bpos,
        bnum: fmt.bnum,
        flg: RI_CENTER | RI_CLEAR | RI_FULLCLEAR | RI_WRONLY,
        ..RasopsCfg::default()
    })
}

/// `simplefb_attach`: map the frame buffer, set rasops up with virtual screens and attach the
/// `wsdisplay` child (the console's when `fa`'s node is the console's).
pub fn simplefb_attach<G: ProcGlue>(dev: &DevRef, fa: &FdtArgs) {
    let mut cfg = match simplefb_init(fa.node) {
        Ok(cfg) => cfg,
        Err(format) => {
            printf(format_args!(": unsupported format \"{}\"\n", cstr(&format)));
            return;
        }
    };

    let console = fa.node != 0 && fa.node == CONS_NODE.load(Ordering::Relaxed);

    // simplefb_match saw the registers.
    let Some(&reg) = fa.reg().first() else {
        return;
    };
    let Ok(m) = fa
        .bus
        .map::<Untyped>(reg.addr, reg.size, DevCache::Uncached)
    else {
        printf(format_args!(": can't map framebuffer\n"));
        return;
    };

    if console && CONS_DRAWN.load(Ordering::Acquire) {
        // Preserve contents.
        cfg.bs = Some(&SIMPLEFB_BS);
        cfg.flg &= !RI_CLEAR;
    }

    printf(format_args!(
        ": {}x{}, {}bpp\n",
        cfg.width, cfg.height, cfg.depth
    ));

    cfg.flg |= RI_VCONS;
    let Some(ri) = MBox::new(M_DEVBUF, M_WAITOK, RasopsInfo::new()) else {
        kpanic(format_args!("simplefb_attach: no memory for the softc"));
    };
    let ri: &'static RasopsInfo = MBox::leak(ri);
    let active = match rasops_init(
        ri,
        &cfg,
        FrameBuf::from_mmio(m),
        SIMPLEFB_HEIGHT,
        SIMPLEFB_WIDTH,
    ) {
        Ok(Some(active)) => active,
        Ok(None) | Err(_) => {
            printf(format_args!("{}: rasops_init failed\n", dev.xname()));
            return;
        }
    };

    let Some(sc) = MBox::new(
        M_DEVBUF,
        M_WAITOK,
        SimplefbSc {
            ri,
            wsd: ri.descr(b"std"),
            paddr: reg.addr,
            psize: reg.size,
        },
    ) else {
        kpanic(format_args!("simplefb_attach: no memory for the softc"));
    };
    let sc: &'static SimplefbSc = MBox::leak(sc);
    let Some(scrlist) = MBox::new(M_DEVBUF, M_WAITOK, [&sc.wsd]) else {
        kpanic(format_args!("simplefb_attach: no memory for the softc"));
    };
    let scrlist: &'static [&'static WsscreenDescr] = MBox::leak(scrlist);

    if console {
        let defattr = active.pack_attr(0, 0, 0).unwrap_or(0);
        let g = SIMPLEFB_RI.geometry();
        wsdisplay_cnattach::<G>(&sc.wsd, active, g.ccol, g.crow, defattr);
    }

    if let Some(s) = dev.softc().downcast_ref::<Simplefb>() {
        let _ = s.sc.set(sc);
    }

    #[cfg(feature = "qemu")]
    crate::dev::rasops::fbtest::fb_attached(dev, ri);

    let args = WsDisplayArgs {
        console,
        primary: false,
        scrdata: scrlist,
        ops: simplefb_display,
        defaultscreens: 0,
    };
    let _ = config_found_sm(
        dev,
        &Aux::Typed(&args),
        Some(&wsemuldisplaydevprint),
        Some(&wsemuldisplaydevsubmatch),
    );
}

/// `WsDisplayArgs::ops`: the operations of the frame buffer `parent` attached.
fn simplefb_display(parent: &DevRef) -> Box<dyn WsDisplay> {
    match parent
        .softc()
        .downcast_ref::<Simplefb>()
        .and_then(|s| s.sc.get())
    {
        Some(&sc) => Box::new(SimplefbDisplay(sc)),
        None => kpanic(format_args!(
            "simplefb: {}: no frame buffer attached",
            parent.xname()
        )),
    }
}

/// `simplefb_activate`.
pub fn simplefb_activate(dev: &DevRef, act: i32) -> Result<(), Errno> {
    // SUSPEND: after a hibernation, redraw the active screen.
    if act == DVACT_WAKEUP {
        let _ = unported!("simplefb_activate: DVACT_WAKEUP (SUSPEND, sleep_mode)");
    }

    config_activate_children(dev, act)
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

impl WsDisplay for SimplefbDisplay {
    /// `simplefb_wsioctl`.
    fn ioctl(&self, cmd: u64, data: &mut [u8], _flag: i32) -> Result<bool, Errno> {
        let sc = self.0;
        let g = sc.ri.geometry();
        match cmd {
            WSDISPLAYIO_GETPARAM => return param(ws_get_param(), data),
            WSDISPLAYIO_SETPARAM => return param(ws_set_param(), data),
            WSDISPLAYIO_GTYPE => ioctl_ret(data, &WSDISPLAY_TYPE_EFIFB)?,
            WSDISPLAYIO_GINFO => {
                let wdf = WsdisplayFbinfo {
                    width: g.width.cast_unsigned(),
                    height: g.height.cast_unsigned(),
                    depth: g.depth.cast_unsigned(),
                    stride: g.stride.cast_unsigned(),
                    offset: u32::try_from(sc.paddr & PAGE_MASK as u64).unwrap_or(0),
                    cmsize: 0, // color map is unavailable
                };
                ioctl_ret(data, &wdf)?;
            }
            WSDISPLAYIO_LINEBYTES => ioctl_ret(data, &g.stride.cast_unsigned())?,
            WSDISPLAYIO_SMODE | WSDISPLAYIO_GVIDEO | WSDISPLAYIO_SVIDEO => {}
            WSDISPLAYIO_GETSUPPORTEDDEPTH => {
                let d = match g.depth {
                    32 if g.num[0] == 10 => WSDISPLAYIO_DEPTH_30,
                    32 => WSDISPLAYIO_DEPTH_24_32,
                    24 => WSDISPLAYIO_DEPTH_24_24,
                    16 => WSDISPLAYIO_DEPTH_16,
                    15 => WSDISPLAYIO_DEPTH_15,
                    _ => return Ok(false),
                };
                ioctl_ret(data, &d)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// `simplefb_wsmmap`: the physical page at `off` of the frame buffer, uncached.
    fn mmap(&self, off: i64, _prot: i32) -> Option<u64> {
        let sc = self.0;
        let mask = PAGE_MASK as u64;
        let off = u64::try_from(off).ok()?;
        if off >= sc.psize.saturating_add(sc.paddr & mask) {
            return None;
        }
        Some(((sc.paddr & !mask).wrapping_add(off)) | PMAP_NOCACHE as u64)
    }

    /// `simplefb_alloc_screen`.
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

    fn has_burn_screen(&self) -> bool {
        true
    }

    /// `simplefb_burn_screen`: the board's backlight hook, if any.
    fn burn_screen(&self, on: bool, _flags: u32) {
        simplefb_burn(u32::from(on));
    }
}

/// `simplefb_burn_hook(on)` when a backlight driver set it (gpiokeys' lid switch calls it).
pub fn simplefb_burn(on: u32) {
    if let Some(hook) = SIMPLEFB_BURN_HOOK.get() {
        hook(on);
    }
}

/// `simplefb_init_cons`'s drawing, the console's `simple-framebuffer` node `node` (the one
/// `fdt_find_cons` found, `stdout_node`) as the console display, from `consinit`: its frame
/// buffer at `reg` (the node's first, `None` when `fdt_get_reg` found none) mapped, rasops
/// set up write-only into [`SIMPLEFB_BS`], and `wsdisplay_cnattach`. `Err` when it is not the
/// console (the node is recorded all the same, for the attach); the caller then skips
/// `ukbd_cnattach`.
pub fn simplefb_cnattach<G: ProcGlue>(node: i32, reg: Option<FdtReg>) -> Result<(), Errno> {
    CONS_NODE.store(node, Ordering::Relaxed);
    let reg = reg.ok_or(Errno::ENXIO)?;

    let pa = usize::try_from(reg.addr).map_err(|_| Errno::EINVAL)?;
    let size = usize::try_from(reg.size).map_err(|_| Errno::EINVAL)?;
    let m = map_device::<Untyped>(Paddr::new(pa), size, DevCache::Uncached)?;

    let Ok(mut cfg) = simplefb_init(node) else {
        return Err(Errno::EINVAL);
    };
    cfg.bs = Some(&SIMPLEFB_BS);
    let ri: &'static RasopsInfo = &SIMPLEFB_RI;
    rasops_init(
        ri,
        &cfg,
        FrameBuf::from_mmio(m),
        SIMPLEFB_HEIGHT,
        SIMPLEFB_WIDTH,
    )?;

    let _ = SIMPLEFB_WSD.set(ri.descr(b"std"));
    let Some(wsd) = SIMPLEFB_WSD.get() else {
        return Err(Errno::EINVAL);
    };
    let defattr = ri.pack_attr(0, 0, 0).unwrap_or(0);
    wsdisplay_cnattach::<G>(wsd, ri, 0, 0, defattr);
    CONS_DRAWN.store(true, Ordering::Release);
    Ok(())
}

impl<G: ProcGlue> DriverOps for SimplefbDriver<G> {
    fn name(&self) -> &'static [u8] {
        b"simplefb"
    }
    fn class(&self) -> Devclass {
        DV_DULL
    }
    fn mode(&self) -> i32 {
        0
    }
    fn units(&self) -> &'static UnitTable {
        &SIMPLEFB_UNITS
    }
    fn make_softc(&self, _id: &Ident<'_>) -> AnyArc {
        match MArc::new(
            M_DEVBUF,
            M_WAITOK,
            Simplefb {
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
        FdtArgs::of_aux(aux).map_or(0, |fa| simplefb_match_node(fa.node, fa.reg()))
    }
    fn attach(&self, _parent: Option<&DevRef>, dev: &DevRef, aux: &Aux<'_>) {
        let Some(fa) = FdtArgs::of_aux(aux) else {
            kpanic(format_args!("{}: not a device-tree node", dev.xname()));
        };
        simplefb_attach::<G>(dev, fa);
    }
    fn activate(&self, dev: &DevRef, act: i32) -> Option<Result<(), Errno>> {
        Some(simplefb_activate(dev, act))
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The match over a device tree, the ten formats and an unknown one, the ioctls over an
    // info laid out on a host frame buffer, and mmap's bounds.

    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, install};
    use crate::dev::rasops::rasops::rasops_claim_framebuffer;
    use crate::dev::rasops::rasops::tests::{init, setup};

    /// A root with one `simple-framebuffer` node per format, `fb-<format>`, and two that are
    /// not: an unknown format and another device.
    fn tree() -> Vec<u8> {
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.prop_cells(b"#address-cells", &[2]);
        b.prop_cells(b"#size-cells", &[2]);
        for f in &SIMPLEFB_FORMATS {
            let mut name = b"fb-".to_vec();
            name.extend_from_slice(f.format);
            b.begin(&name);
            b.prop(b"compatible", b"simple-framebuffer\0");
            let mut fmt = f.format.to_vec();
            fmt.push(0);
            b.prop(b"format", &fmt);
            b.prop_cells(b"width", &[800]);
            b.prop_cells(b"height", &[600]);
            b.prop_cells(b"stride", &[3200]);
            b.end();
        }
        b.begin(b"fb-unknown");
        b.prop(b"compatible", b"simple-framebuffer\0");
        b.prop(b"format", b"y8u8v8\0");
        b.end();
        b.begin(b"other");
        b.prop(b"compatible", b"arm,pl011\0");
        b.end();
        b.end();
        b.finish()
    }

    fn node(name: &[u8]) -> i32 {
        let mut p = b"/".to_vec();
        p.extend_from_slice(name);
        OF_finddevice(&p)
    }

    #[test]
    fn match_wants_a_compatible_node_with_an_unclaimed_address() {
        let _g = setup();
        let _t = install(tree());
        let fb = node(b"fb-x8r8g8b8");
        let reg = |addr, size| [FdtReg { addr, size }];
        assert_eq!(simplefb_match_node(fb, &reg(0x4000_0000, 0x1d_4c00)), 1);
        // No registers, or an empty range.
        assert_eq!(simplefb_match_node(fb, &[]), 0);
        assert_eq!(simplefb_match_node(fb, &reg(0x4000_0000, 0)), 0);
        // Another device.
        assert_eq!(
            simplefb_match_node(node(b"other"), &reg(0x4000_0000, 4096)),
            0
        );
        // A frame buffer another driver claimed.
        rasops_claim_framebuffer(
            Paddr::new(0x4000_0000),
            sysdefs::base::types::Psize::new(0x1000),
        );
        assert_eq!(simplefb_match_node(fb, &reg(0x4000_0000, 4096)), 0);
        assert_eq!(simplefb_match_node(fb, &reg(0x5000_0000, 4096)), 1);
    }

    #[test]
    fn init_reads_each_format_s_layout() {
        let _t = install(tree());
        for f in &SIMPLEFB_FORMATS {
            let mut name = b"fb-".to_vec();
            name.extend_from_slice(f.format);
            let c = simplefb_init(node(&name)).expect("a known format");
            assert_eq!((c.width, c.height, c.stride), (800, 600, 3200));
            assert_eq!(c.depth, f.depth);
            assert_eq!(
                [c.rpos, c.rnum, c.gpos, c.gnum, c.bpos, c.bnum],
                [f.rpos, f.rnum, f.gpos, f.gnum, f.bpos, f.bnum]
            );
            assert_eq!(c.flg, RI_CENTER | RI_CLEAR | RI_FULLCLEAR | RI_WRONLY);
            assert!(c.bs.is_none() && c.font.is_none());
        }
        let Err(fmt) = simplefb_init(node(b"fb-unknown")) else {
            panic!("an unknown format is refused");
        };
        assert_eq!(cstr(&fmt), "y8u8v8");
    }

    /// A display over an info laid out as `c` (32 bits, the given red width) at `paddr`.
    fn display(rnum: u8, paddr: u64, psize: u64) -> SimplefbDisplay {
        let c = RasopsCfg {
            depth: 32,
            width: 320,
            height: 200,
            stride: 1280,
            rnum,
            gnum: rnum,
            bnum: rnum,
            rpos: 2 * rnum,
            gpos: rnum,
            bpos: 0,
            flg: RI_VCONS,
            ..RasopsCfg::default()
        };
        let (ri, _) = init(&c, SIMPLEFB_HEIGHT, SIMPLEFB_WIDTH);
        let sc = Box::leak(Box::new(SimplefbSc {
            ri,
            wsd: ri.descr(b"std"),
            paddr,
            psize,
        }));
        SimplefbDisplay(sc)
    }

    fn u32_of(d: &SimplefbDisplay, cmd: u64) -> (Result<bool, Errno>, u32) {
        let mut data = [0u8; 4];
        let r = d.ioctl(cmd, &mut data, 0);
        (r, u32::from_ne_bytes(data))
    }

    #[test]
    fn ioctls_answer_the_frame_buffer_s_layout() {
        let _g = setup();
        let d = display(8, 0x4000_0123, 0x2000);
        assert_eq!(
            u32_of(&d, WSDISPLAYIO_GTYPE),
            (Ok(true), WSDISPLAY_TYPE_EFIFB)
        );
        assert_eq!(u32_of(&d, WSDISPLAYIO_LINEBYTES), (Ok(true), 1280));
        assert_eq!(
            u32_of(&d, WSDISPLAYIO_GETSUPPORTEDDEPTH),
            (Ok(true), WSDISPLAYIO_DEPTH_24_32)
        );
        let mut data = vec![0u8; size_of::<WsdisplayFbinfo>()];
        assert_eq!(d.ioctl(WSDISPLAYIO_GINFO, &mut data, 0), Ok(true));
        let wdf: WsdisplayFbinfo = hal::mem::pod::at(&data, 0).expect("fbinfo");
        assert_eq!(
            wdf,
            WsdisplayFbinfo {
                width: 320,
                height: 200,
                depth: 32,
                stride: 1280,
                offset: 0x123,
                cmsize: 0,
            }
        );
        for cmd in [WSDISPLAYIO_SMODE, WSDISPLAYIO_GVIDEO, WSDISPLAYIO_SVIDEO] {
            assert_eq!(d.ioctl(cmd, &mut [0u8; 4], 0), Ok(true));
        }
        // Not the display's.
        assert_eq!(d.ioctl(0x1234, &mut [0u8; 4], 0), Ok(false));
        // A request too short for its answer.
        assert_eq!(
            d.ioctl(WSDISPLAYIO_GINFO, &mut [0u8; 4], 0),
            Err(Errno::EINVAL)
        );

        // Ten bits of red: 30-bit depth.
        let d = display(10, 0x4000_0000, 0x2000);
        assert_eq!(
            u32_of(&d, WSDISPLAYIO_GETSUPPORTEDDEPTH),
            (Ok(true), WSDISPLAYIO_DEPTH_30)
        );
    }

    #[test]
    fn mmap_stays_inside_the_frame_buffer_s_pages() {
        let _g = setup();
        let d = display(8, 0x4000_0123, 0x2000);
        let nc = PMAP_NOCACHE as u64;
        assert_eq!(d.mmap(0, 0), Some(0x4000_0000 | nc));
        assert_eq!(d.mmap(0x1000, 0), Some(0x4000_1000 | nc));
        // The last byte is the range's plus the first page's offset.
        assert_eq!(d.mmap(0x2122, 0), Some(0x4000_2122 | nc));
        assert_eq!(d.mmap(0x2123, 0), None);
        assert_eq!(d.mmap(-1, 0), None);
        assert_eq!(d.mmap(i64::MAX, 0), None);
    }
}
/* </TESTS> */
