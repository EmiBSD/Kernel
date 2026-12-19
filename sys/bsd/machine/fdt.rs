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
//! and `fdt_cons_bs_tag`, which the console drivers' `*_init_cons` use to find the console
//! the bootloader named in `/chosen`, `struct fdt_attach_args`, with which a device-tree node's
//! driver is attached, and the `fdt_intr_*` names of the machine's interrupt functions
//! (M12: the `interrupt-map` and MSI ones, `fdt_intr_establish_imap*` and
//! `fdt_intr_establish_msi*`, which PCI host bridges use). A
//! machine without a device tree answers "no node" and establishes no interrupt.
//!
//! `struct fdt_attach_args` (the associated type `FdtAttachArgs`, `NoFdtAttachArgs` and
//! `fdt_attach_args_public_members`) is compiled for `machine_x86` alone since N7.11b part
//! G: arm64's FDT buses are the kernel's (`kernel::dev::arm64::fdt::FdtArgs`) and its last
//! legacy FDT child left at N7.11a part D, so arm64's `struct fdt_attach_args` and its
//! presenter went; the host double had no child either. amd64's implementation names the
//! type (frozen until N10, decision 44), whose homologation removes or keeps it.
//!
//! N7.14a: `bsd`'s adapter over the kernel's tree reader (`dev/ofw/fdt.rs`, a node as a
//! pointer into the blob) is gone; on arm64 and the host `fdt_find_cons` answers the kernel's
//! node (`kernel::dev::ofw::fdt::FdtNode`), and amd64's pointer form is declared under
//! `machine_x86` as its frozen implementation has it. The `fdt_intr_*` methods and their
//! wrappers are amd64's alone since N7.14a too (declared as its frozen implementation has
//! them): arm64's legacy establish half and its handles went, every driver that establishes
//! an interrupt being the kernel's (`kernel::dev::arm64::intr`).

#[cfg(machine_x86)]
use core::ffi::c_void;
#[cfg(machine_x86)]
use core::ptr::NonNull;

#[cfg(not(machine_x86))]
use kernel::dev::ofw::fdt::FdtNode;
#[cfg(machine_x86)]
use kernel::dev::ofw::fdt::FdtReg;

use crate::machine::Machine;
#[cfg(machine_x86)]
use crate::machine::bus::BusDmaTag;
use crate::machine::bus::BusSpaceTag;
#[cfg(machine_x86)]
use crate::machine::cpu::CpuInfo;
#[cfg(machine_x86)]
use crate::machine::intr::IntrFn;

/// `struct fdt_attach_args` of the selected machine (amd64's, frozen until N10).
#[cfg(machine_x86)]
pub type FdtAttachArgs<'a> = <Machine as Fdt>::FdtAttachArgs<'a>;

/// The `struct fdt_attach_args` of a machine without a device tree: the members, so the
/// device-tree drivers compile; nothing ever makes one.
#[cfg(machine_x86)]
pub struct NoFdtAttachArgs<'a> {
    /// `fa_name`.
    pub fa_name: &'a [u8],
    /// `fa_node`.
    pub fa_node: i32,
    /// `fa_iot`.
    pub fa_iot: BusSpaceTag,
    /// `fa_dmat`.
    pub fa_dmat: BusDmaTag,
    /// `fa_reg`.
    pub fa_reg: &'a [FdtReg],
    /// `fa_intr`.
    pub fa_intr: &'a [u32],
    /// `fa_acells`.
    pub fa_acells: i32,
    /// `fa_scells`.
    pub fa_scells: i32,
}

/// The device-tree side of the machine.
pub trait Fdt {
    /// `struct fdt_attach_args`: what a node's driver is attached with (`aux`). Every
    /// machine names the members `fa_name`, `fa_node`, `fa_iot`, `fa_dmat`, `fa_reg`,
    /// `fa_intr`, `fa_acells` and `fa_scells` ([`fdt_attach_args_public_members`]); amd64's
    /// alone (the module docs).
    #[cfg(machine_x86)]
    type FdtAttachArgs<'a>;

    /// `fdt_find_cons(name)`: the node of the console `/chosen`'s `stdout-path` (or the
    /// `serial0` alias) names, if it is compatible with `name`; sets `stdout_node` and
    /// `stdout_speed` on the way. amd64's form (frozen until N10, decision 44): a pointer
    /// into the blob, null for none, as LZ's `bsd` adapter had it.
    #[cfg(machine_x86)]
    fn fdt_find_cons(name: &[u8]) -> *const u32;

    /// `fdt_find_cons(name)`: the node of the console `/chosen`'s `stdout-path` (or the
    /// `serial0` alias) names, if it is compatible with `name` (the kernel's node, `None` for
    /// the C's NULL); sets `stdout_node` and `stdout_speed` on the way.
    #[cfg(not(machine_x86))]
    fn fdt_find_cons(name: &[u8]) -> Option<FdtNode>;

    /// `stdout_node`: the console's node handle, 0 before `fdt_find_cons` found it.
    fn stdout_node() -> i32;

    /// `fdt_cons_bs_tag`: the bus space tag the console is reached through.
    fn fdt_cons_bs_tag() -> BusSpaceTag;

    /// `fdt_intr_establish(node, level, func, arg, name)`: `func(arg)` for the first
    /// interrupt of `node`; the handle `intr_barrier` and `fdt_intr_disestablish` take, `None`
    /// for the C's NULL.
    #[cfg(machine_x86)]
    fn fdt_intr_establish(
        node: i32,
        level: i32,
        func: IntrFn,
        arg: *mut c_void,
        name: &'static str,
    ) -> Option<NonNull<c_void>>;

    /// `fdt_intr_establish_imap_cpu(node, reg, nreg, level, ci, func, arg, name)`: the
    /// interrupt `node`'s `interrupt-map` routes the child unit address and pin `reg` (four
    /// cells) to, on `ci` (any CPU when `None`); a handle as `fdt_intr_establish`'s.
    #[cfg(machine_x86)]
    fn fdt_intr_establish_imap_cpu(
        node: i32,
        reg: &[u32],
        level: i32,
        ci: Option<&'static CpuInfo>,
        func: IntrFn,
        arg: *mut c_void,
        name: &'static str,
    ) -> Option<NonNull<c_void>>;

    /// `fdt_intr_establish_msi_cpu(node, &addr, &data, level, ci, func, arg, name)`: an MSI
    /// through the controller `node`'s `msi-map` or `msi-parent` names; `data` goes in as
    /// the requester ID, and `addr` and `data` come back as the doorbell and the payload.
    #[cfg(machine_x86)]
    #[allow(clippy::too_many_arguments)] // the C's signature
    fn fdt_intr_establish_msi_cpu(
        node: i32,
        addr: &mut u64,
        data: &mut u64,
        level: i32,
        ci: Option<&'static CpuInfo>,
        func: IntrFn,
        arg: *mut c_void,
        name: &'static str,
    ) -> Option<NonNull<c_void>>;

    /// `fdt_intr_disestablish(cookie)`.
    ///
    /// # Safety
    ///
    /// `cookie` came from `fdt_intr_establish*` and is not used afterwards.
    #[cfg(machine_x86)]
    unsafe fn fdt_intr_disestablish(cookie: NonNull<c_void>);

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
#[cfg(machine_x86)]
pub fn fdt_find_cons(name: &[u8]) -> *const u32 {
    Machine::fdt_find_cons(name)
}

/// `fdt_find_cons` on the selected machine.
#[cfg(not(machine_x86))]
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

/// `fdt_intr_establish` on the selected machine.
#[cfg(machine_x86)]
pub fn fdt_intr_establish(
    node: i32,
    level: i32,
    func: IntrFn,
    arg: *mut c_void,
    name: &'static str,
) -> Option<NonNull<c_void>> {
    Machine::fdt_intr_establish(node, level, func, arg, name)
}

/// `fdt_intr_establish_imap` on the selected machine: as `fdt_intr_establish_imap_cpu` on
/// any CPU.
#[cfg(machine_x86)]
pub fn fdt_intr_establish_imap(
    node: i32,
    reg: &[u32],
    level: i32,
    func: IntrFn,
    arg: *mut c_void,
    name: &'static str,
) -> Option<NonNull<c_void>> {
    Machine::fdt_intr_establish_imap_cpu(node, reg, level, None, func, arg, name)
}

/// `fdt_intr_establish_imap_cpu` on the selected machine.
#[cfg(machine_x86)]
pub fn fdt_intr_establish_imap_cpu(
    node: i32,
    reg: &[u32],
    level: i32,
    ci: Option<&'static CpuInfo>,
    func: IntrFn,
    arg: *mut c_void,
    name: &'static str,
) -> Option<NonNull<c_void>> {
    Machine::fdt_intr_establish_imap_cpu(node, reg, level, ci, func, arg, name)
}

/// `fdt_intr_establish_msi` on the selected machine: as `fdt_intr_establish_msi_cpu` on any
/// CPU.
#[cfg(machine_x86)]
pub fn fdt_intr_establish_msi(
    node: i32,
    addr: &mut u64,
    data: &mut u64,
    level: i32,
    func: IntrFn,
    arg: *mut c_void,
    name: &'static str,
) -> Option<NonNull<c_void>> {
    Machine::fdt_intr_establish_msi_cpu(node, addr, data, level, None, func, arg, name)
}

/// `fdt_intr_establish_msi_cpu` on the selected machine.
#[cfg(machine_x86)]
#[allow(clippy::too_many_arguments)] // the C's signature
pub fn fdt_intr_establish_msi_cpu(
    node: i32,
    addr: &mut u64,
    data: &mut u64,
    level: i32,
    ci: Option<&'static CpuInfo>,
    func: IntrFn,
    arg: *mut c_void,
    name: &'static str,
) -> Option<NonNull<c_void>> {
    Machine::fdt_intr_establish_msi_cpu(node, addr, data, level, ci, func, arg, name)
}

/// `fdt_intr_disestablish` on the selected machine.
///
/// # Safety
///
/// As for [`Fdt::fdt_intr_disestablish`].
#[cfg(machine_x86)]
pub unsafe fn fdt_intr_disestablish(cookie: NonNull<c_void>) {
    // SAFETY: forwarded.
    unsafe { Machine::fdt_intr_disestablish(cookie) }
}

/// The members machine-independent drivers read, by the names `<machine/fdt.h>` gives them.
/// Compiling it for every architecture checks that each defines them.
#[cfg(machine_x86)]
pub fn fdt_attach_args_public_members(
    fa: &FdtAttachArgs<'_>,
) -> (usize, i32, BusSpaceTag, BusDmaTag, usize, usize, i32, i32) {
    (
        fa.fa_name.len(),
        fa.fa_node,
        fa.fa_iot,
        fa.fa_dmat,
        fa.fa_reg.len(),
        fa.fa_intr.len(),
        fa.fa_acells,
        fa.fa_scells,
    )
}
/* </CODE> */
