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
 * Copyright (c) 2015 YASUOKA Masahiko <yasuoka@yasuoka.net>
 * Copyright (c) 2016 joshua stein <jcs@openbsd.org>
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
 * Copyright (c) 2015 YASUOKA Masahiko <yasuoka@yasuoka.net>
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
//! The firmware's screen: `arch/amd64/amd64/efifb.c`, efifb(4), and `<machine/efifbvar.h>`.
//!
//! Upstream: sys/arch/amd64/amd64/efifb.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/efifbvar.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/efifb.rs@e8249449d905
//! LZ: sys/arch/amd64/include/efifbvar.rs@e8249449d905
//!
//! `efifb0 at mainbus0` draws on the linear frame buffer that the EFI firmware's Graphics Output
//! Protocol set up before the kernel started, or the one that coreboot's tables describe: no mode is
//! set, rasops(9) draws on the pixels. [`efifb_find`] keeps which it is, from what boot(8) says or
//! from the tables, while the boot can still read them. As the console ([`efifb_cnattach`], from
//! `wscn_video_init`) it is drawn on from the kernel's first line, into a store that the attach hands
//! to the console's first virtual screen; otherwise [`efifb_attach`] alone maps it. A driver of the
//! display itself takes it over with [`efifb_detach`] and may give it back with [`efifb_reattach`].
//!
//! **One mapping in use at a time.** The console's first mapping is made before there is a pmap and
//! stays (`hal`'s `map_early`). The attach maps the screen a second time, for an info of its own, and
//! hands that to `wsdisplay_cnattach`: what the kernel prints, ddb and a panic all draw through
//! `wsdisplay`'s one console configuration, which is the last one, so nothing is written through the
//! first mapping from then on. No timeout and no task has the first info: only an info with virtual
//! screens queues `rasops`'s. Both mappings ask for write combining ([`DevCache::Uncached`] is
//! amd64's `PMAP_WC`), and get what every such mapping gets until N10.7.2; whoever changes that
//! changes both or neither, since two types of one page are undefined.
//!
//! ## Deviations
//! - `rasops_init` runs twice for the console, where the C runs it three times on one info. The C's
//!   second (`efifb_cnremap`, from mainbus) is there because the address of the pixels changes once
//!   `bus_space_map` works, and the early one is undone: here the early mapping stays, so there is
//!   nothing to do until the attach. Its third turns the virtual screens on, and is the attach's here,
//!   over an info and a mapping of its own.
//! - `efifb_cnremap`'s panic, "can't remap framebuffer", is a line of the attach: the console goes on
//!   with the mapping that it has, without a `wsdisplay0`.
//! - A failed `rasops_init` of the attach says so and leaves the device without its `wsdisplay`
//!   (OPENBSD_BUGS 1951); a failed one of the console leaves the attach to take the console over on a
//!   cleared screen. A screen without room for one character is a failed one ([`efifb_rasops_init`];
//!   OPENBSD_BUGS 1952).
//! - An attach that cannot map the screen says so and ends its line.
//! - coreboot's tables are looked for once, by [`efifb_find`], when EFI names no frame buffer: the C
//!   looks when neither EFI nor vga(4) gave a console. Their walk is bounded: [`CB_FORWARDS`] tables,
//!   [`CB_TABLE_MAX`] bytes of one, and a record shorter than its own header ends it
//!   (OPENBSD_BUGS 1950).
//! - [`efifb_is_console`] and [`efifb_is_primary`] compare a display's BARs with a frame buffer that
//!   there is, and are false without one (OPENBSD_BUGS 1953).
//! - `ws_get_param` and `ws_set_param` are the kernel's hooks (`kernel::dev::wscons::wsdisplay`); a
//!   hook's error is the ioctl's, as the C's return of it.
//!
//! ## Redesign
//! - `struct efifb`, one zeroed global for the console and a `malloc`'d one otherwise, each with its
//!   rasops info and a copy of coreboot's record, is split: [`Efifb`], what the firmware says, a value
//!   kept once whoever said it ([`FIRMWARE`]); whether it is the console ([`IS_CONSOLE`]); and the
//!   infos, the early console's a static and the attached one's made by the attach.
//! - LZ's driver (a `#[repr(C)]` softc cast back in each accessop, `StaticCell`s under two
//!   `unsafe impl Sync`, raw reads of physical memory for coreboot's tables; 29 `unsafe`) is a
//!   [`Driver`](crate::dev::device::Driver) on mainbus over simplefb's shape, and [`cb_find_fb`] reads
//!   through a function that it is given.
//! - Who maps the console is the caller's word ([`ConsoleMap`]): `wscons_machdep` has `hal`'s early
//!   mapping, which no driver names.
//! - `struct efifb_attach_args`, a name, is `MainbusArgs::Efifb`.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use hal::dev::fb::FrameBuf;
use hal::dev::mmio::{DevCache, Mmio, Untyped};
use hal::mem::malloc::{M_WAITOK, MArray, MBox};
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Paddr;
use sysdefs::dev::biosvar::BiosEfiinfo;
use sysdefs::dev::wscons::io::{
    WSDISPLAY_TYPE_EFIFB, WSDISPLAYIO_DEPTH_8, WSDISPLAYIO_DEPTH_15, WSDISPLAYIO_DEPTH_16,
    WSDISPLAYIO_DEPTH_24_24, WSDISPLAYIO_DEPTH_24_32, WSDISPLAYIO_GETPARAM,
    WSDISPLAYIO_GETSUPPORTEDDEPTH, WSDISPLAYIO_GINFO, WSDISPLAYIO_GTYPE, WSDISPLAYIO_LINEBYTES,
    WSDISPLAYIO_SETPARAM, WSDISPLAYIO_SMODE, WsdisplayFbinfo, WsdisplayFont,
};

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::autoconf::config_found_sm;
use crate::dev::device::{Aux, DevRef, M_DEVBUF};
use crate::dev::pci::pci_map::{pci_mapreg_info, pci_mapreg_probe};
use crate::dev::pci::pcireg::{
    PCI_MAPREG_END, PCI_MAPREG_MEM_TYPE_64BIT, PCI_MAPREG_START, PCI_MAPREG_TYPE_IO,
};
use crate::dev::pci::pcivar::PciArgs;
use crate::dev::pio::{iomem_alloc, iomem_free};
use crate::dev::rasops::rasops::{
    RI_CENTER, RI_CLEAR, RI_VCONS, RI_WRONLY, RasopsCfg, RasopsInfo, ScreenHandle,
    rasops_alloc_screen, rasops_free_screen, rasops_getchar, rasops_init, rasops_list_font,
    rasops_load_font, rasops_scrollback, rasops_show_screen,
};
use crate::dev::wscons::wsdisplay::{
    NewScreen, WsDisplay, WsDisplayArgs, WsSwitchCb, WsdisplayCharcell, ioctl_ret, ws_get_param,
    ws_param_ioctl, ws_set_param, wsdisplay_cnattach, wsemuldisplaydevprint,
    wsemuldisplaydevsubmatch,
};
use crate::dev::wscons::wsemul::{WsEmulOps, WsscreenDescr};
use crate::proc::ProcGlue;
use crate::vm::km::{PMAP_WC, map_device};

/// `EFIFB_WIDTH`.
const EFIFB_WIDTH: i32 = 160;
/// `EFIFB_HEIGHT`.
const EFIFB_HEIGHT: i32 = 160;
/// The cells of the console's store, `efifb_bs[]`.
const EFIFB_CELLS: usize = (EFIFB_WIDTH * EFIFB_HEIGHT) as usize;

/// `CB_TAG_FORWARD`: a record that says where the table is.
const CB_TAG_FORWARD: u32 = 0x0011;
/// `CB_TAG_FRAMEBUFFER`.
const CB_TAG_FRAMEBUFFER: u32 = 0x0012;
/// `sizeof(struct cb_header)`.
const CB_HEADER: usize = 24;
/// A record's `tag` and `size`.
const CB_ENTRY: usize = 8;
/// `sizeof(struct cb_framebuffer)`.
const CB_FRAMEBUFFER: usize = 29;
/// How many tables are read, each named by the one before: coreboot's own way is one, from the first
/// page to the table.
const CB_FORWARDS: usize = 8;
/// The bytes of one table that are looked at: coreboot's have a few thousand.
const CB_TABLE_MAX: u64 = 1024 * 1024;

/// What `efifb_early_map` is to the console: the mapping of `len` bytes at `pa`, good until the
/// machine stops and of the memory type of the attach's. A plain function, since the console runs
/// before any allocator and there is one such mapping: `hal`'s, which a driver does not name, so the
/// machine's console hands it over.
pub type ConsoleMap = fn(Paddr, usize) -> Result<Mmio<Untyped>, Errno>;

/// `struct efifb` but its rasops info: the frame buffer as the firmware describes it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Efifb {
    /// `paddr`.
    pub paddr: u64,
    /// `psize`: the bytes of its lines.
    pub psize: u64,
    /// Pixels a line.
    pub width: i32,
    /// Lines.
    pub height: i32,
    /// `depth`: bits a pixel.
    pub depth: i32,
    /// Bytes from a line to the next.
    pub stride: i32,
    /// The bits of red, green and blue.
    pub num: [u8; 3],
    /// The lowest bit of each.
    pub pos: [u8; 3],
    /// Whether coreboot's tables describe it (`cb_table_fb`), and not EFI.
    pub coreboot: bool,
}

/// `fls(x)`: the highest bit set, from 1; 0 for none.
const fn fls(x: u32) -> u32 {
    x.bit_width()
}

/// `bmnum` and `bmpos`: how many bits a channel's `mask` spans, and the lowest.
fn channel(mask: u32) -> (u8, u8) {
    if mask == 0 {
        // The C's macros over no bit at all: a channel that draws nothing.
        return (1, u8::MAX);
    }
    let pos = mask.trailing_zeros();
    ((fls(mask) - pos) as u8, pos as u8)
}

impl Efifb {
    /// `efifb_efiinfo_init`, and `efifb_rasops_init`'s half for EFI: the frame buffer of boot(8)'s
    /// `info`, if it names one.
    pub fn efi(info: &BiosEfiinfo) -> Option<Self> {
        let (paddr, lines, pixpsl) = (info.fb_addr, info.fb_height, info.fb_pixpsl);
        if paddr == 0 {
            return None;
        }
        let masks = [info.fb_red_mask, info.fb_green_mask, info.fb_blue_mask];
        let all = masks.iter().fold(info.fb_reserved_mask, |all, m| all | m);
        let depth = fls(all);
        let stride = pixpsl.wrapping_mul(depth / 8);
        let [r, g, b] = masks.map(channel);
        Some(Self {
            paddr,
            psize: u64::from(lines) * u64::from(stride),
            width: info.fb_width.cast_signed(),
            height: lines.cast_signed(),
            depth: depth.cast_signed(),
            stride: stride.cast_signed(),
            num: [r.0, g.0, b.0],
            pos: [r.1, g.1, b.1],
            coreboot: false,
        })
    }

    /// `efifb_cb_cnattach`'s reading of coreboot's record `cb`; `None` when it has no screen.
    fn coreboot(cb: &[u8; CB_FRAMEBUFFER]) -> Option<Self> {
        let (x, y, stride) = (word(cb, 8), word(cb, 12), word(cb, 16));
        let paddr = u64::from(word(cb, 0)) | u64::from(word(cb, 4)) << 32;
        // bits_per_pixel, then each channel's position and size.
        let [.., bpp, rpos, rnum, gpos, gnum, bpos, bnum, _, _] = *cb;
        (x != 0 && paddr != 0).then_some(Self {
            paddr,
            psize: u64::from(y) * u64::from(stride),
            width: x.cast_signed(),
            height: y.cast_signed(),
            depth: i32::from(bpp),
            stride: stride.cast_signed(),
            num: [rnum, gnum, bnum],
            pos: [rpos, gpos, bpos],
            coreboot: true,
        })
    }

    /// `efifb_rasops_init`'s configuration, with the console's store and the flags `flags`.
    fn cfg(&self, flags: i32) -> RasopsCfg {
        RasopsCfg {
            depth: self.depth,
            width: self.width,
            height: self.height,
            stride: self.stride,
            flg: flags | RI_CENTER | RI_WRONLY,
            rnum: self.num[0],
            gnum: self.num[1],
            bnum: self.num[2],
            rpos: self.pos[0],
            gpos: self.pos[1],
            bpos: self.pos[2],
            bs: Some(&EFIFB_BS),
            ..RasopsCfg::default()
        }
    }

    /// Where it is and how long, for a mapping.
    fn place(&self) -> Result<(Paddr, usize), Errno> {
        let size = usize::try_from(self.psize).map_err(|_| Errno::EINVAL)?;
        let pa = usize::try_from(self.paddr).map_err(|_| Errno::EINVAL)?;
        Ok((Paddr::new(pa), size))
    }

    /// Whether its first byte is in a memory BAR of `pa`.
    fn in_bars(&self, pa: &PciArgs) -> bool {
        let mut reg = PCI_MAPREG_START;
        while reg < PCI_MAPREG_END {
            let at = reg;
            reg += 4;
            let Some(kind) = pci_mapreg_probe(pa.pc, pa.tag, at) else {
                continue;
            };
            if kind == PCI_MAPREG_TYPE_IO {
                continue;
            }
            let Ok((base, size, _)) = pci_mapreg_info(pa.pc, pa.tag, at, kind) else {
                continue;
            };
            if self.paddr >= base && self.paddr - base < size {
                return true;
            }
            if kind & PCI_MAPREG_MEM_TYPE_64BIT != 0 {
                reg += 4;
            }
        }
        false
    }
}

/// `struct efifb_softc`: the frame buffer that its attach set up (none when it stopped before).
pub struct EfifbSoftc {
    /// `sc_fb`.
    sc: OnceStatic<&'static Attached>,
}

/// What the attach builds, for good.
struct Attached {
    /// `rinfo`.
    ri: &'static RasopsInfo,
    /// `efifb_std_descr`: the one screen type.
    wsd: WsscreenDescr,
    /// The frame buffer.
    fb: Efifb,
}

/// `efifb_accessops` over an attached frame buffer: what its `wsdisplay` calls.
struct EfifbDisplay(&'static Attached);

/// The firmware's frame buffer, as [`efifb_find`] found it.
static FIRMWARE: OnceStatic<Efifb> = OnceStatic::new();

/// `efifb_console.paddr != 0`: it is the console.
static IS_CONSOLE: AtomicBool = AtomicBool::new(false);

/// Whether the console has drawn on it: its store holds what was printed.
static DRAWN: AtomicBool = AtomicBool::new(false);

/// `efifb_detached`: a display driver has the frame buffer.
static EFIFB_DETACHED: AtomicBool = AtomicBool::new(false);

/// `efifb_console.rinfo`: the console's info until the attach.
static EFIFB_RI: RasopsInfo = RasopsInfo::new();

/// The early console's `efifb_std_descr`.
static EFIFB_STD_DESCR: OnceStatic<WsscreenDescr> = OnceStatic::new();

/// `efifb_bs`: the console's store, which the attach hands to its first virtual screen.
static EFIFB_BS: [AtomicU64; EFIFB_CELLS] = [const { AtomicU64::new(0) }; EFIFB_CELLS];

/// The frame buffer that is the console.
fn console() -> Option<&'static Efifb> {
    FIRMWARE
        .get()
        .filter(|_| IS_CONSOLE.load(Ordering::Acquire))
}

/// The frame buffer there is to attach: the console's, or EFI's whoever the console is. One that
/// coreboot describes is only ever the console.
fn attachable(
    firmware: Option<&'static Efifb>,
    is_console: bool,
    detached: bool,
) -> Option<&'static Efifb> {
    firmware.filter(|fb| !detached && (is_console || !fb.coreboot))
}

/// The machine's [`attachable`] now.
fn to_attach() -> Option<&'static Efifb> {
    attachable(
        FIRMWARE.get(),
        IS_CONSOLE.load(Ordering::Acquire),
        EFIFB_DETACHED.load(Ordering::Relaxed),
    )
}

/// Keeps the machine's frame buffer: the one that boot(8)'s `info` names, or else coreboot's, whose
/// tables `read` reads (physical memory, which the boot still reaches). The boot calls it once,
/// before the console.
pub fn efifb_find(info: Option<&BiosEfiinfo>, read: &dyn Fn(u64, &mut [u8]) -> bool) {
    if let Some(fb) = info.and_then(Efifb::efi).or_else(|| cb_find_fb(read)) {
        let _ = FIRMWARE.set(fb);
    }
}

/// `efifb_match`: whether there is a frame buffer that no display driver has taken.
pub fn efifb_match() -> i32 {
    i32::from(to_attach().is_some())
}

/// `efifb_attach`: the frame buffer mapped, its virtual screens, and its `wsdisplay`, which is the
/// console's when the frame buffer is.
pub fn efifb_attach<G: ProcGlue>(dev: &DevRef) {
    let Some(&fb) = to_attach() else {
        return;
    };
    let is_console = console().is_some();

    let Ok(m) = efifb_map(&fb, is_console) else {
        printf(format_args!(": can't map framebuffer\n"));
        return;
    };
    printf(format_args!(
        ": {}x{}, {}bpp\n",
        fb.width, fb.height, fb.depth
    ));

    // What the console printed stays; one that could not print starts on a cleared screen.
    let lost = is_console && !DRAWN.load(Ordering::Acquire);
    let cfg = fb.cfg(if lost { RI_VCONS | RI_CLEAR } else { RI_VCONS });
    let Some(ri) = MBox::new(M_DEVBUF, M_WAITOK, RasopsInfo::new()) else {
        kpanic(format_args!("efifb_attach: no memory"));
    };
    let ri: &'static RasopsInfo = MBox::leak(ri);
    let Ok((wsd, Some(active))) = efifb_rasops_init(ri, &cfg, FrameBuf::from_mmio(m)) else {
        printf(format_args!("{}: rasops_init failed\n", dev.xname()));
        return;
    };

    let Some(sc) = MBox::new(M_DEVBUF, M_WAITOK, Attached { ri, wsd, fb }) else {
        kpanic(format_args!("efifb_attach: no memory"));
    };
    let sc: &'static Attached = MBox::leak(sc);
    let Some(scrlist) = MBox::new(M_DEVBUF, M_WAITOK, [&sc.wsd]) else {
        kpanic(format_args!("efifb_attach: no memory"));
    };
    let scrlist: &'static [&'static WsscreenDescr] = MBox::leak(scrlist);

    if is_console {
        let defattr = active.pack_attr(0, 0, 0).unwrap_or(0);
        let g = EFIFB_RI.geometry();
        wsdisplay_cnattach::<G>(&sc.wsd, active, g.ccol, g.crow, defattr);
    }

    if let Some(s) = dev.softc().downcast_ref::<EfifbSoftc>() {
        let _ = s.sc.set(sc);
    }

    #[cfg(feature = "qemu")]
    crate::dev::rasops::fbtest::fb_attached(dev, ri);

    let args = WsDisplayArgs {
        console: is_console,
        primary: false,
        scrdata: scrlist,
        ops: efifb_display,
        defaultscreens: 0,
    };
    let _ = config_found_sm(
        dev,
        &Aux::Typed(&args),
        Some(&wsemuldisplaydevprint),
        Some(&wsemuldisplaydevsubmatch),
    );
}

/// `efifb_rasops_init` but its configuration ([`Efifb::cfg`]): `ri` drawing on `fbuf`, its screen
/// type, and with `RI_VCONS` its first screen. `EINVAL` when not one character fits.
fn efifb_rasops_init(
    ri: &'static RasopsInfo,
    cfg: &RasopsCfg,
    fbuf: FrameBuf,
) -> Result<(WsscreenDescr, Option<&'static ScreenHandle>), Errno> {
    let active = rasops_init(ri, cfg, fbuf, EFIFB_HEIGHT, EFIFB_WIDTH)?;
    let wsd = ri.descr(b"std");
    if wsd.nrows <= 0 || wsd.ncols <= 0 {
        return Err(Errno::EINVAL);
    }
    Ok((wsd, active))
}

/// The attach's mapping of `fb`: `bus_space_map`'s, which takes its addresses from the extent, or for
/// the console `_bus_space_map`'s, which does not.
fn efifb_map(fb: &Efifb, is_console: bool) -> Result<Mmio<Untyped>, Errno> {
    let (pa, size) = fb.place()?;
    if !is_console {
        iomem_alloc(fb.paddr, fb.psize)?;
    }
    map_device::<Untyped>(pa, size, DevCache::Uncached).inspect_err(|_| {
        if !is_console {
            iomem_free(fb.paddr, fb.psize);
        }
    })
}

/// `WsDisplayArgs::ops`: the operations of the frame buffer that `parent` attached.
fn efifb_display(parent: &DevRef) -> Box<dyn WsDisplay> {
    match parent
        .softc()
        .downcast_ref::<EfifbSoftc>()
        .and_then(|s| s.sc.get())
    {
        Some(&sc) => Box::new(EfifbDisplay(sc)),
        None => kpanic(format_args!(
            "efifb: {}: no frame buffer attached",
            parent.xname()
        )),
    }
}

impl WsDisplay for EfifbDisplay {
    /// `efifb_ioctl`.
    fn ioctl(&self, cmd: u64, data: &mut [u8], _flag: i32) -> Result<bool, Errno> {
        let g = self.0.ri.geometry();
        match cmd {
            WSDISPLAYIO_GETPARAM => return ws_param_ioctl(ws_get_param(), data),
            WSDISPLAYIO_SETPARAM => return ws_param_ioctl(ws_set_param(), data),
            WSDISPLAYIO_GTYPE => ioctl_ret(data, &WSDISPLAY_TYPE_EFIFB)?,
            WSDISPLAYIO_GINFO => {
                let wdf = WsdisplayFbinfo {
                    width: g.width.cast_unsigned(),
                    height: g.height.cast_unsigned(),
                    depth: g.depth.cast_unsigned(),
                    stride: g.stride.cast_unsigned(),
                    offset: 0,
                    cmsize: 0, // color map is unavailable
                };
                ioctl_ret(data, &wdf)?;
            }
            WSDISPLAYIO_LINEBYTES => ioctl_ret(data, &g.stride.cast_unsigned())?,
            WSDISPLAYIO_SMODE => {}
            WSDISPLAYIO_GETSUPPORTEDDEPTH => {
                let d = match g.depth {
                    32 => WSDISPLAYIO_DEPTH_24_32,
                    24 => WSDISPLAYIO_DEPTH_24_24,
                    16 => WSDISPLAYIO_DEPTH_16,
                    15 => WSDISPLAYIO_DEPTH_15,
                    8 => WSDISPLAYIO_DEPTH_8,
                    _ => return Ok(false),
                };
                ioctl_ret(data, &d)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// `efifb_mmap`: the physical page at `off` of the frame buffer, write combining.
    fn mmap(&self, off: i64, _prot: i32) -> Option<u64> {
        let fb = &self.0.fb;
        let off = u64::try_from(off).ok().filter(|&off| off < fb.psize)?;
        Some(fb.paddr.checked_add(off)? | PMAP_WC as u64)
    }

    /// `efifb_alloc_screen`.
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

/// `efifb_cnattach`: the frame buffer that EFI names is the console, drawn through `map`'s mapping.
/// `ENXIO` when EFI names none. One that cannot be drawn on yet is the console all the same, and the
/// attach shows it.
pub fn efifb_cnattach<G: ProcGlue>(map: ConsoleMap) -> Result<(), Errno> {
    let fb = FIRMWARE.get().filter(|fb| !fb.coreboot);
    efifb_cnattach_common::<G>(fb.ok_or(Errno::ENXIO)?, map);
    Ok(())
}

/// `efifb_cb_cnattach`: [`efifb_cnattach`] for the one that coreboot's tables describe.
pub fn efifb_cb_cnattach<G: ProcGlue>(map: ConsoleMap) -> Result<(), Errno> {
    let fb = FIRMWARE.get().filter(|fb| fb.coreboot);
    efifb_cnattach_common::<G>(fb.ok_or(Errno::ENXIO)?, map);
    Ok(())
}

/// `efifb_cnattach_common`: `fb` mapped, cleared and given to wsdisplay as the console. No memory is
/// allocated: there is no allocator yet.
fn efifb_cnattach_common<G: ProcGlue>(fb: &Efifb, map: ConsoleMap) {
    IS_CONSOLE.store(true, Ordering::Release);
    let Ok(m) = fb.place().and_then(|(pa, size)| map(pa, size)) else {
        return;
    };
    let ri: &'static RasopsInfo = &EFIFB_RI;
    let Ok((wsd, _)) = efifb_rasops_init(ri, &fb.cfg(RI_CLEAR), FrameBuf::from_mmio(m)) else {
        return;
    };
    let _ = EFIFB_STD_DESCR.set(wsd);
    if let Some(wsd) = EFIFB_STD_DESCR.get() {
        let defattr = ri.pack_attr(0, 0, 0).unwrap_or(0);
        wsdisplay_cnattach::<G>(wsd, ri, 0, 0, defattr);
        DRAWN.store(true, Ordering::Release);
    }
}

/// `efifb_is_console`: whether the console's frame buffer is in a BAR of `pa`: its driver takes the
/// console over.
pub fn efifb_is_console(pa: &PciArgs) -> bool {
    console().is_some_and(|fb| fb.in_bars(pa))
}

/// `efifb_is_primary`: whether EFI's frame buffer, or the console's, is in a BAR of `pa`: it is the
/// machine's first display.
pub fn efifb_is_primary(pa: &PciArgs) -> bool {
    attachable(FIRMWARE.get(), console().is_some(), false).is_some_and(|fb| fb.in_bars(pa))
}

/// `efifb_detach`: a display driver has taken the frame buffer: it does not attach.
pub fn efifb_detach() {
    EFIFB_DETACHED.store(true, Ordering::Relaxed);
}

/// `efifb_reattach`: the display driver gives the frame buffer back, and it attaches.
#[cfg(target_arch = "x86_64")]
pub fn efifb_reattach() {
    EFIFB_DETACHED.store(false, Ordering::Relaxed);
    crate::dev::amd64::mainbus::mainbus_efifb_reattach();
}

/// `efifb_cb_found`: whether the console is the frame buffer that coreboot's tables describe.
pub fn efifb_cb_found() -> bool {
    console().is_some_and(|fb| fb.coreboot)
}

/// `efifb_stolen`: the bytes of memory that the console's frame buffer has, which a display driver
/// leaves alone.
pub fn efifb_stolen() -> u64 {
    console().map_or(0, |fb| fb.psize)
}

/// The little-endian word at `at` of `b`, which has it.
fn word(b: &[u8], at: usize) -> u32 {
    b.iter()
        .skip(at)
        .take(4)
        .rev()
        .fold(0, |w, &x| w << 8 | u32::from(x))
}

/// `cb_checksum`: the Internet checksum of `b`, whose length is even.
fn cb_checksum(b: &[u8]) -> u16 {
    let sum: u32 = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&w| u32::from(u16::from_le_bytes(w)))
        .sum();
    let sum = (sum >> 16) + (sum & 0xffff);
    !((sum + (sum >> 16)) as u16)
}

/// `cb_find_fb(0)`: the frame buffer of coreboot's tables, the first of which starts in the first
/// 4 KB of the physical memory that `read` reads.
fn cb_find_fb(read: &dyn Fn(u64, &mut [u8]) -> bool) -> Option<Efifb> {
    let mut page = 0;
    for _ in 0..CB_FORWARDS {
        match cb_table(read, page)? {
            CbFound::Framebuffer(fb) => return fb,
            CbFound::Forward(to) => page = to,
        }
    }
    None
}

/// The first record of a table that ends the search in it.
enum CbFound {
    /// `CB_TAG_FORWARD`: the table is in the 4 KB at this address.
    Forward(u64),
    /// `CB_TAG_FRAMEBUFFER`, and its screen if it has one.
    Framebuffer(Option<Efifb>),
}

/// The record that [`cb_find_fb`] looks for in the tables whose header is in the 4 KB at `page`.
fn cb_table(read: &dyn Fn(u64, &mut [u8]) -> bool, page: u64) -> Option<CbFound> {
    for i in (0..4096).step_by(16) {
        let at = page.checked_add(i)?;
        let mut h = [0; CB_HEADER];
        if !read(at, &mut h) || !h.starts_with(b"LBIO") {
            continue;
        }
        // header_bytes and table_bytes.
        let (header, len) = (word(&h, 4), word(&h, 12));
        if header == 0 {
            continue;
        }
        if cb_checksum(&h) != 0 {
            return None;
        }
        let table = at.checked_add(header.into())?;
        let end = table.checked_add(u64::from(len).min(CB_TABLE_MAX))?;
        if let Some(found) = cb_record(read, table, end) {
            return Some(found);
        }
    }
    None
}

/// The same in the records from `table` to `end`.
fn cb_record(read: &dyn Fn(u64, &mut [u8]) -> bool, table: u64, end: u64) -> Option<CbFound> {
    let mut at = table;
    while at < end {
        let mut e = [0; CB_ENTRY];
        if !read(at, &mut e) {
            return None;
        }
        let (tag, size) = (word(&e, 0), word(&e, 4));
        let data = at.checked_add(CB_ENTRY as u64)?;
        match tag {
            CB_TAG_FORWARD => {
                let mut to = [0; 8];
                return read(data, &mut to).then(|| CbFound::Forward(u64::from_le_bytes(to)));
            }
            CB_TAG_FRAMEBUFFER => {
                let mut cb = [0; CB_FRAMEBUFFER];
                return read(data, &mut cb).then(|| CbFound::Framebuffer(Efifb::coreboot(&cb)));
            }
            _ if (size as usize) < CB_ENTRY => return None,
            _ => at = at.checked_add(size.into())?,
        }
    }
    None
}

#[cfg(target_arch = "x86_64")]
pub use attach::EfifbDriver;

/// The driver, at the root that only amd64 has.
#[cfg(target_arch = "x86_64")]
mod attach {
    use core::marker::PhantomData;

    use hal::sync::once::OnceStatic;

    use super::{EfifbSoftc, efifb_attach, efifb_match};
    use crate::dev::amd64::mainbus::{MainbusArgs, MainbusBus};
    use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, Match, UnitTable};
    use crate::proc::ProcGlue;

    /// `efifb_ca` with `efifb_cd`'s constants, for the glue `G` that the console's
    /// `wsdisplay_cnattach` runs with.
    pub struct EfifbDriver<G>(PhantomData<fn() -> G>);

    /// `efifb_cd`'s `cd_devs`.
    static EFIFB_UNITS: UnitTable = UnitTable::new();

    impl<G: ProcGlue> Driver for EfifbDriver<G> {
        const NAME: &'static [u8] = b"efifb";
        const CLASS: Devclass = DV_DULL;
        type Bus = MainbusBus;
        type Softc = EfifbSoftc;

        fn units() -> &'static UnitTable {
            &EFIFB_UNITS
        }
        fn softc(_id: &Ident<'_>) -> EfifbSoftc {
            EfifbSoftc {
                sc: OnceStatic::new(),
            }
        }
        fn probe(_parent: Option<&DevRef>, _m: &Match, args: &MainbusArgs) -> i32 {
            match args {
                MainbusArgs::Efifb => efifb_match(),
                _ => 0,
            }
        }
        fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &EfifbSoftc, _args: &MainbusArgs) {
            efifb_attach::<G>(dev);
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // What EFI says read as rasops needs it, coreboot's tables and broken ones, which frame buffer
    // attaches, the BAR that it is in, the ioctls and mmap's bounds.

    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::dev::pci::pcivar::{FakeChipset, PciChipset, fake_bus};
    use crate::dev::rasops::rasops::tests::{fb, info, init, setup};

    /// boot(8)'s record for QEMU's screen: 1280 by 800, blue in the lowest byte.
    fn qemu() -> BiosEfiinfo {
        BiosEfiinfo {
            fb_addr: 0x8000_0000,
            fb_size: 0x3e_8000,
            fb_height: 800,
            fb_width: 1280,
            fb_pixpsl: 1280,
            fb_red_mask: 0x00ff_0000,
            fb_green_mask: 0x0000_ff00,
            fb_blue_mask: 0x0000_00ff,
            fb_reserved_mask: 0xff00_0000,
            ..BiosEfiinfo::default()
        }
    }

    #[test]
    fn efi_s_masks_give_the_depth_and_the_channels() {
        let fb = Efifb::efi(&qemu()).expect("a screen");
        assert_eq!(
            fb,
            Efifb {
                paddr: 0x8000_0000,
                psize: 1280 * 800 * 4,
                width: 1280,
                height: 800,
                depth: 32,
                stride: 5120,
                num: [8; 3],
                pos: [16, 8, 0],
                coreboot: false,
            }
        );
        // (masks: red, green, blue, reserved), then the depth, the bits and the lowest ones.
        let table = [
            (
                [0xff, 0xff00, 0xff_0000, 0xff00_0000],
                32,
                [8; 3],
                [0, 8, 16],
            ),
            ([0xff_0000, 0xff00, 0xff, 0], 24, [8; 3], [16, 8, 0]),
            ([0xf800, 0x07e0, 0x1f, 0], 16, [5, 6, 5], [11, 5, 0]),
            (
                [0x3ff0_0000, 0xf_fc00, 0x3ff, 0xc000_0000],
                32,
                [10; 3],
                [20, 10, 0],
            ),
        ];
        for ([r, g, b, x], depth, num, pos) in table {
            // Lines longer than what they show.
            let fb = Efifb::efi(&BiosEfiinfo {
                fb_red_mask: r,
                fb_green_mask: g,
                fb_blue_mask: b,
                fb_reserved_mask: x,
                fb_pixpsl: 1344,
                ..qemu()
            })
            .expect("a screen");
            assert_eq!((fb.depth, fb.num, fb.pos), (depth, num, pos));
            assert_eq!(fb.stride, 1344 * (depth / 8));
            assert_eq!(fb.psize, 800 * 1344 * depth as u64 / 8);
            let c = fb.cfg(RI_VCONS);
            assert_eq!([c.rnum, c.gnum, c.bnum], num);
            assert_eq!([c.rpos, c.gpos, c.bpos], pos);
            assert_eq!(c.flg, RI_VCONS | RI_CENTER | RI_WRONLY);
        }
        // No frame buffer; and one whose pixels are only the firmware's to draw has no size.
        assert_eq!(
            Efifb::efi(&BiosEfiinfo {
                fb_addr: 0,
                ..qemu()
            }),
            None
        );
        let blt = Efifb::efi(&BiosEfiinfo {
            fb_red_mask: 0,
            fb_green_mask: 0,
            fb_blue_mask: 0,
            fb_reserved_mask: 0,
            ..qemu()
        });
        assert_eq!(blt.map(|fb| (fb.depth, fb.psize)), Some((0, 0)));
    }

    /// Physical memory of `len` bytes, with each of `parts` at its address.
    fn memory(len: usize, parts: &[(usize, Vec<u8>)]) -> Vec<u8> {
        let mut m = vec![0; len];
        for (at, b) in parts {
            m[*at..at + b.len()].copy_from_slice(b);
        }
        m
    }

    /// What the tables in `m` say.
    fn find(m: &[u8]) -> Option<Efifb> {
        cb_find_fb(&|at, dst: &mut [u8]| {
            let at = usize::try_from(at).unwrap_or(usize::MAX);
            match at.checked_add(dst.len()).and_then(|end| m.get(at..end)) {
                Some(src) => {
                    dst.copy_from_slice(src);
                    true
                }
                None => false,
            }
        })
    }

    /// A table of `records`, its header's checksum right.
    fn table(records: &[Vec<u8>]) -> Vec<u8> {
        let body = records.concat();
        let mut h = b"LBIO".to_vec();
        for w in [24, 0, body.len() as u32, 0, records.len() as u32] {
            h.extend_from_slice(&w.to_le_bytes());
        }
        // The sum goes in its first half; the other stays 0.
        let sum = cb_checksum(&h).to_le_bytes();
        h[8..10].copy_from_slice(&sum);
        h.extend_from_slice(&body);
        h
    }

    /// A record.
    fn record(tag: u32, data: &[u8]) -> Vec<u8> {
        let mut r = tag.to_le_bytes().to_vec();
        r.extend_from_slice(&(8 + data.len() as u32).to_le_bytes());
        r.extend_from_slice(data);
        r
    }

    /// coreboot's record for a 1024 by 768 screen at `pa`.
    fn screen(pa: u64) -> Vec<u8> {
        let mut d = pa.to_le_bytes().to_vec();
        for w in [1024u32, 768, 4096] {
            d.extend_from_slice(&w.to_le_bytes());
        }
        d.extend_from_slice(&[32, 16, 8, 8, 8, 0, 8, 24, 8]);
        record(CB_TAG_FRAMEBUFFER, &d)
    }

    #[test]
    fn coreboot_s_tables_are_followed_to_the_frame_buffer() {
        let want = Efifb {
            paddr: 0xe000_0000,
            psize: 768 * 4096,
            width: 1024,
            height: 768,
            depth: 32,
            stride: 4096,
            num: [8; 3],
            pos: [16, 8, 0],
            coreboot: true,
        };
        let real = table(&[record(4, &[1, 0, 0, 0]), screen(0xe000_0000)]);
        // In the first page, at any 16 bytes.
        assert_eq!(find(&memory(8192, &[(0x500, real.clone())])), Some(want));
        // And through a forward, past a table whose header says it has no bytes.
        let fwd = table(&[record(CB_TAG_FORWARD, &0x3000u64.to_le_bytes())]);
        let mut empty = b"LBIO".to_vec();
        empty.resize(24, 0);
        let m = memory(0x4000, &[(0x10, empty), (0x500, fwd), (0x3000, real)]);
        assert_eq!(find(&m), Some(want));
    }

    #[test]
    fn broken_tables_give_nothing_and_end() {
        let one = |t: Vec<u8>| find(&memory(0x2000, &[(0x500, t)]));
        // None at all; a wrong sum; a screen of no width.
        assert_eq!(find(&memory(0x2000, &[])), None);
        let mut bad = table(&[screen(0xe000_0000)]);
        bad[8] ^= 1;
        assert_eq!(one(bad), None);
        let mut off = screen(0xe000_0000);
        off[16..20].fill(0);
        assert_eq!(one(table(&[off])), None);
        // A record of no size, or of less than its header, before the screen.
        for size in [0u32, 7] {
            let mut r = record(4, &[]);
            r[4..8].copy_from_slice(&size.to_le_bytes());
            assert_eq!(one(table(&[r, screen(0xe000_0000)])), None);
        }
        // A forward to its own page, and one to where nothing can be read.
        for to in [0u64, 0x8000, u64::MAX - 7] {
            assert_eq!(
                one(table(&[record(CB_TAG_FORWARD, &to.to_le_bytes())])),
                None
            );
        }
        // A table that says more than there is.
        let mut long = table(&[record(4, &[0; 8])]);
        long[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        long[8..10].fill(0);
        let sum = cb_checksum(&long[..24]).to_le_bytes();
        long[8..10].copy_from_slice(&sum);
        assert_eq!(one(long), None);
    }

    #[test]
    fn a_screen_without_room_for_a_character_is_refused() {
        let _g = setup();
        // (the pixels of a line, the lines), whether rasops can draw a character there.
        for (fb_width, fb_height, yes) in [
            (1280, 800, true),
            (0, 800, false),
            (1280, 10, false),
            (1280, 0, false),
        ] {
            let e = Efifb::efi(&BiosEfiinfo {
                fb_width,
                fb_height,
                ..qemu()
            })
            .expect("a screen");
            for flags in [RI_CLEAR, RI_VCONS, RI_VCONS | RI_CLEAR] {
                // Of no lines the attach still has the page that it starts in.
                let pixels = fb(usize::try_from(e.psize).expect("a size").max(4096));
                let r = efifb_rasops_init(info(), &e.cfg(flags), pixels);
                assert_eq!(r.is_ok(), yes, "{fb_width}x{fb_height} {flags:#x}");
                if let Ok((wsd, active)) = r {
                    assert!(wsd.nrows > 0 && wsd.ncols > 0);
                    assert_eq!(active.is_some(), flags & RI_VCONS != 0);
                }
            }
        }
    }

    #[test]
    fn a_frame_buffer_attaches_unless_a_display_driver_has_it() {
        let efi: &'static Efifb = Box::leak(Box::new(Efifb::efi(&qemu()).expect("a screen")));
        let cb: &'static Efifb = Box::leak(Box::new(Efifb {
            coreboot: true,
            ..*efi
        }));
        // (the frame buffer, the console, taken by a driver), whether it attaches.
        for (fb, console, detached, yes) in [
            (None, false, false, false),
            (Some(efi), false, false, true),
            (Some(efi), true, false, true),
            (Some(efi), true, true, false),
            (Some(efi), false, true, false),
            (Some(cb), true, false, true),
            (Some(cb), false, false, false),
        ] {
            assert_eq!(attachable(fb, console, detached).is_some(), yes);
        }
    }

    #[test]
    fn the_display_s_bar_is_found() {
        let mut fake = FakeChipset::new();
        // A 64-bit BAR over 4 GB, then ports, then a 32-bit one.
        let f = fake.add(0, 2, 0, 0x1111_1234, 0x0300_0000);
        f.bar(0, 0x100_0000, 0xc, 0x8_0000_0000);
        f.bar(2, 0x20, 0x1, 0xc000);
        f.bar(3, 0x1000, 0x0, 0xfebf_0000);
        let fake = fake.leak();
        let pa = PciArgs::new(&fake_bus(fake), 2, 0, fake.make_tag(0, 2, 0));
        let at = |paddr| Efifb {
            paddr,
            ..Efifb::default()
        };
        for (paddr, yes) in [
            (0x8_0000_0000, true),
            (0x8_00ff_ffff, true),
            (0x8_0100_0000, false),
            (0x7_ffff_ffff, false),
            (0xfebf_0000, true),
            (0xfebf_1000, false),
            (0xc000, false),
            (0, false),
        ] {
            assert_eq!(at(paddr).in_bars(&pa), yes, "{paddr:#x}");
        }
    }

    /// A display over an info of `depth` bits a pixel, its frame buffer at `paddr`.
    fn display(depth: i32, paddr: u64, psize: u64) -> EfifbDisplay {
        let c = RasopsCfg {
            depth,
            width: 320,
            height: 200,
            stride: 320 * ((depth + 7) / 8),
            flg: RI_VCONS,
            ..RasopsCfg::default()
        };
        let (ri, _) = init(&c, EFIFB_HEIGHT, EFIFB_WIDTH);
        EfifbDisplay(Box::leak(Box::new(Attached {
            ri,
            wsd: ri.descr(b"std"),
            fb: Efifb {
                paddr,
                psize,
                ..Efifb::default()
            },
        })))
    }

    fn u32_of(d: &EfifbDisplay, cmd: u64) -> (Result<bool, Errno>, u32) {
        let mut data = [0u8; 4];
        let r = d.ioctl(cmd, &mut data, 0);
        (r, u32::from_ne_bytes(data))
    }

    #[test]
    fn ioctls_answer_the_frame_buffer_s_layout() {
        let _g = setup();
        for (depth, want) in [
            (32, WSDISPLAYIO_DEPTH_24_32),
            (24, WSDISPLAYIO_DEPTH_24_24),
            (16, WSDISPLAYIO_DEPTH_16),
            (15, WSDISPLAYIO_DEPTH_15),
            (8, WSDISPLAYIO_DEPTH_8),
        ] {
            let d = display(depth, 0x8000_0000, 0x2000);
            assert_eq!(u32_of(&d, WSDISPLAYIO_GETSUPPORTEDDEPTH), (Ok(true), want));
        }
        let d = display(32, 0x8000_0123, 0x2000);
        assert_eq!(
            u32_of(&d, WSDISPLAYIO_GTYPE),
            (Ok(true), WSDISPLAY_TYPE_EFIFB)
        );
        assert_eq!(u32_of(&d, WSDISPLAYIO_LINEBYTES), (Ok(true), 1280));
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
                offset: 0,
                cmsize: 0,
            }
        );
        assert_eq!(d.ioctl(WSDISPLAYIO_SMODE, &mut [0u8; 4], 0), Ok(true));
        // Not the display's: wsdisplay answers GVIDEO and SVIDEO itself.
        assert_eq!(d.ioctl(0x1234, &mut [0u8; 4], 0), Ok(false));
        assert!(!d.has_burn_screen());
    }

    #[test]
    fn mmap_stays_inside_the_frame_buffer() {
        let _g = setup();
        let d = display(32, 0x8000_0000, 0x1800);
        let wc = PMAP_WC as u64;
        assert_eq!(d.mmap(0, 0), Some(0x8000_0000 | wc));
        assert_eq!(d.mmap(0x1000, 0), Some(0x8000_1000 | wc));
        for off in [0x1800, 0x2000, -1, i64::MAX, i64::MIN] {
            assert_eq!(d.mmap(off, 0), None);
        }
    }
}
/* </TESTS> */
