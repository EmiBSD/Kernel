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
//! `<machine/fdt.h>` as a trait: what the device-tree drivers need from the machine.
//!
//! On OpenBSD arm64 `<machine/fdt.h>` declares `fdt_find_cons`, `stdout_node`, `stdout_speed`
//! and `fdt_cons_bs_tag`, which the console drivers' `*_init_cons` use to find the console the
//! bootloader named in `/chosen`. A machine without a device tree answers "no node". The rest of
//! the header is the kernel's: `struct fdt_attach_args` is `kernel::dev::arm64::fdt::FdtArgs`
//! (N7.11b) and the `fdt_intr_*` functions `kernel::dev::arm64::intr`'s (N7.14a); their
//! declarations here, amd64's alone since, left with its tree, frozen in `sys/frozen/` (N9.0.4).

use kernel::dev::ofw::fdt::FdtNode;

use crate::machine::Machine;
use crate::machine::bus::BusSpaceTag;

/// The device-tree side of the machine.
pub trait Fdt {
    /// `fdt_find_cons(name)`: the node of the console `/chosen`'s `stdout-path` (or the
    /// `serial0` alias) names, if it is compatible with `name` (the kernel's node, `None` for
    /// the C's NULL); sets `stdout_node` and `stdout_speed` on the way.
    fn fdt_find_cons(name: &[u8]) -> Option<FdtNode>;

    /// `stdout_node`: the console's node handle, 0 before `fdt_find_cons` found it.
    fn stdout_node() -> i32;

    /// `fdt_cons_bs_tag`: the bus space tag the console is reached through.
    fn fdt_cons_bs_tag() -> BusSpaceTag;

    /// `lid_action` (`extern int lid_action`, `machdep.c`): what closing the lid does
    /// (`machdep.lidaction`). gpiokeys(4), its reader, reads the kernel's
    /// (`kernel::base::sysctl::LID_ACTION`) since N7.12b; the method stays for amd64's
    /// implementation (frozen until N10, decision 44).
    fn lid_action() -> i32;
}

/// `lid_action` on the selected machine.
pub fn lid_action() -> i32 {
    Machine::lid_action()
}

/// `fdt_find_cons` on the selected machine.
pub fn fdt_find_cons(name: &[u8]) -> Option<FdtNode> {
    Machine::fdt_find_cons(name)
}

/// `stdout_node` on the selected machine.
pub fn stdout_node() -> i32 {
    Machine::stdout_node()
}

/// `fdt_cons_bs_tag` on the selected machine.
pub fn fdt_cons_bs_tag() -> BusSpaceTag {
    Machine::fdt_cons_bs_tag()
}

/* </CODE> */
