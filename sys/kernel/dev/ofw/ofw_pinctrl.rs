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
//! The device tree's pin controllers in the kernel: `dev/ofw/ofw_pinctrl.h` and
//! `dev/ofw/ofw_pinctrl.c`.
//!
//! Upstream: sys/dev/ofw/ofw_pinctrl.h @ 3ce1f3f79392
//! Upstream: sys/dev/ofw/ofw_pinctrl.c @ 3ce1f3f79392
//! LZ: sys/dev/ofw/ofw_pinctrl.rs@e8249449d905
//!
//! A pin controller driver registers the configuration nodes below its node
//! ([`pinctrl_register`]); a device selects its `pinctrl-N` (or `pinctrl-names`) states by
//! phandle ([`pinctrl_byid`], [`pinctrl_byname`]). No pin controller is ported (QEMU's `virt`
//! has none), so on QEMU the lookups find nothing and return -1, as the C does on a board
//! whose controller is not configured.
//!
//! ## Deviations
//! - None of its own: registrations are never freed (the C's `malloc(M_DEVBUF)` element
//!   is not either), and `pinctrl_byid`'s phandles are read in place in the device tree,
//!   where the C copies them into an `M_TEMP` block first.
//!
//! ## Redesign
//! - LZ's list was a `queue_adapter!` list in a `static` behind an `unsafe impl Sync`
//!   (`Pinctrls`, "registered while autoconfiguring"), its elements `Box`es leaked and
//!   linked in an `unsafe` block, and the controller's cookie a `*mut c_void` its function
//!   casts back (two `unsafe` and a raw pointer): here the list is a `hal::ds::list::List` of
//!   elements leaked once ([`MBox::leak`], `&'static`, atomic links: the C's unlocked list,
//!   which controllers fill while autoconfiguring under the kernel lock), and the cookie the
//!   controller's counted handle ([`AnyArc`], named back by its type): `struct pinctrl` is one
//!   function and its argument (decision 46, docs/ZERO_UNSAFE.md 0.11), no trait.
//! - `pinctrl_byid` walks the property's cells in place, as the C's pointer walk over its
//!   copy, O(1) a step; `pinctrl_byphandle` walks the list as `LIST_FOREACH`, O(1) a step.

use core::fmt::Write;

use hal::ds::list::{List, ListEntry};
use hal::mem::malloc::{M_WAITOK, MBox};
use hal::mem::pool::AnyArc;

use crate::assert::kpanic;
use crate::dev::device::M_DEVBUF;
use crate::dev::ofw::fdt::{
    OF_child, OF_getindex, OF_getpropint, OF_peer, fdt_node_property, of_fdt_node,
};

/// The `int (*)(uint32_t, void *)` a pin controller registers: apply the configuration node
/// with this phandle; its argument is the controller's counted handle (`pc_cookie`).
pub type PinctrlFn = fn(u32, &AnyArc) -> i32;

/// `struct pinctrl`: one registered configuration node.
pub struct Pinctrl {
    /// `pc_phandle`.
    pub pc_phandle: u32,
    /// `pc_pinctrl`.
    pub pc_pinctrl: PinctrlFn,
    /// `pc_cookie`.
    pub pc_cookie: AnyArc,
    /// `pc_list`.
    pc_list: ListEntry<Pinctrl>,
}

hal::list_adapter!(
    /// `LIST_HEAD(, pinctrl)` through `pc_list`.
    PinctrlList: Pinctrl, pc_list
);

/// `pinctrls`.
static PINCTRLS: List<PinctrlList> = List::new();

/// `pinctrl_register`: every configuration node below `node`.
pub fn pinctrl_register(node: i32, pinctrl: PinctrlFn, cookie: &AnyArc) {
    let mut node = OF_child(node);
    while node != 0 {
        pinctrl_register_child(node, pinctrl, cookie);
        node = OF_peer(node);
    }
}

/// `pinctrl_register_child`: `node` if it has a phandle, then its children; each
/// registration holds its own count of `cookie`.
pub fn pinctrl_register_child(node: i32, pinctrl: PinctrlFn, cookie: &AnyArc) {
    let phandle = OF_getpropint(node, b"phandle", 0);
    if phandle != 0 {
        let Some(pc) = MBox::new(
            M_DEVBUF,
            M_WAITOK,
            Pinctrl {
                pc_phandle: phandle,
                pc_pinctrl: pinctrl,
                pc_cookie: cookie.clone(),
                pc_list: ListEntry::new(),
            },
        ) else {
            kpanic(format_args!("pinctrl_register_child: out of memory"));
        };
        PINCTRLS.insert_head(MBox::leak(pc));
    }

    let mut node = OF_child(node);
    while node != 0 {
        pinctrl_register_child(node, pinctrl, cookie);
        node = OF_peer(node);
    }
}

/// `pinctrl_byphandle`: apply the configuration node `phandle`; -1 if no controller has it.
pub fn pinctrl_byphandle(phandle: u32) -> i32 {
    if phandle == 0 {
        return -1;
    }

    match PINCTRLS.iter().find(|pc| pc.pc_phandle == phandle) {
        Some(pc) => (pc.pc_pinctrl)(pc.pc_phandle, &pc.pc_cookie),
        None => -1,
    }
}

/// A small buffer `snprintf` writes into, truncating as the C does.
struct NameBuf {
    buf: [u8; 32],
    len: usize,
}

impl Write for NameBuf {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &b in s.as_bytes() {
            if self.len < self.buf.len() - 1 {
                self.buf[self.len] = b;
                self.len += 1;
            }
        }
        Ok(())
    }
}

/// `pinctrl_byid`: apply every configuration `pinctrl-<id>` names; -1 when the node has no
/// such property (or an empty one).
pub fn pinctrl_byid(node: i32, id: i32) -> i32 {
    let mut name = NameBuf {
        buf: [0; 32],
        len: 0,
    };
    let _ = write!(name, "pinctrl-{id}");
    let pinctrl = &name.buf[..name.len];

    let Some(cells) = fdt_node_property(of_fdt_node(node), pinctrl).filter(|p| !p.is_empty())
    else {
        return -1;
    };
    for cell in cells.chunks_exact(size_of::<u32>()) {
        pinctrl_byphandle(u32::from_be_bytes([cell[0], cell[1], cell[2], cell[3]]));
    }
    0
}

/// `pinctrl_byname`: apply the state `pinctrl-names` calls `config`.
pub fn pinctrl_byname(node: i32, config: &[u8]) -> i32 {
    let id = OF_getindex(node, Some(config), b"pinctrl-names");
    if id < 0 {
        return -1;
    }

    pinctrl_byid(node, id)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::vec::Vec;

    use hal::mem::malloc::{M_NOWAIT, MArc};

    use super::*;
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, empty, install};
    use crate::testutil;

    /// A controller's softc: the last phandle it was asked to apply.
    struct Controller {
        last: AtomicU32,
        calls: AtomicU32,
    }

    fn apply(phandle: u32, cookie: &AnyArc) -> i32 {
        let Some(c) = cookie.downcast_ref::<Controller>() else {
            return -1;
        };
        c.last.store(phandle, Ordering::Relaxed);
        c.calls.fetch_add(1, Ordering::Relaxed);
        0
    }

    fn controller() -> (MArc<Controller>, AnyArc) {
        testutil::install();
        let c = MArc::new(
            M_DEVBUF,
            M_NOWAIT,
            Controller {
                last: AtomicU32::new(0),
                calls: AtomicU32::new(0),
            },
        )
        .unwrap();
        let cookie = MArc::erase(c.clone());
        (c, cookie)
    }

    /// A pin controller at `/pinctrl` whose configuration nodes are phandles `base`,
    /// `base + 1` (a child of the first) and a node without one; a device at `/dev` with
    /// `pinctrl-names = "default", "sleep"`, `pinctrl-0 = <base base+1>`, `pinctrl-1 = <base>`.
    fn tree(base: u32) -> Vec<u8> {
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.begin(b"pinctrl");
        b.begin(b"uart-pins");
        b.prop_cells(b"phandle", &[base]);
        b.begin(b"rx");
        b.prop_cells(b"phandle", &[base + 1]);
        b.end();
        b.end();
        b.begin(b"spare");
        b.end();
        b.end();
        b.begin(b"dev");
        b.prop(b"pinctrl-names", b"default\0sleep\0");
        b.prop_cells(b"pinctrl-0", &[base, base + 1]);
        b.prop_cells(b"pinctrl-1", &[base]);
        b.end();
        b.begin(b"bare");
        b.end();
        b.end();
        b.finish()
    }

    #[test]
    fn byphandle_dispatches_to_the_registered_controller() {
        let (c, cookie) = controller();
        let _t = install(tree(0x7700));
        pinctrl_register(OF_finddevice(b"/pinctrl"), apply, &cookie);

        assert_eq!(pinctrl_byphandle(0x7700), 0);
        assert_eq!(c.last.load(Ordering::Relaxed), 0x7700);
        // A child's configuration is registered too.
        assert_eq!(pinctrl_byphandle(0x7701), 0);
        assert_eq!(c.last.load(Ordering::Relaxed), 0x7701);
        assert_eq!(pinctrl_byphandle(0), -1);
        assert_eq!(pinctrl_byphandle(0x7702), -1);
    }

    #[test]
    fn a_state_by_name_and_by_id_applies_each_of_its_phandles() {
        let (c, cookie) = controller();
        let _t = install(tree(0x7800));
        pinctrl_register(OF_finddevice(b"/pinctrl"), apply, &cookie);
        let dev = OF_finddevice(b"/dev");

        assert_eq!(pinctrl_byname(dev, b"default"), 0);
        assert_eq!(c.calls.load(Ordering::Relaxed), 2);
        assert_eq!(
            c.last.load(Ordering::Relaxed),
            0x7801,
            "in the property's order"
        );
        assert_eq!(pinctrl_byname(dev, b"sleep"), 0);
        assert_eq!(c.last.load(Ordering::Relaxed), 0x7800);
        assert_eq!(pinctrl_byid(dev, 1), 0);
        assert_eq!(c.calls.load(Ordering::Relaxed), 4);
        // No such state, no such property, no pinctrl-names.
        assert_eq!(pinctrl_byname(dev, b"idle"), -1);
        assert_eq!(pinctrl_byid(dev, 2), -1);
        assert_eq!(pinctrl_byname(OF_finddevice(b"/bare"), b"default"), -1);
    }

    #[test]
    fn no_tree_no_state() {
        let _t = empty();
        assert_eq!(pinctrl_byid(0, 0), -1);
        assert_eq!(pinctrl_byname(0, b"default"), -1);
    }

    #[test]
    fn snprintf_truncates() {
        let mut n = NameBuf {
            buf: [0; 32],
            len: 0,
        };
        let _ = write!(n, "pinctrl-{}", 12);
        assert_eq!(&n.buf[..n.len], b"pinctrl-12");
        let _ = write!(n, "{}", "x".repeat(40));
        assert_eq!(n.len, 31);
    }
}
/* </TESTS> */
