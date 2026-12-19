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
//! The device tree's clocks and resets in the kernel: `dev/ofw/ofw_clock.c` and its
//! interface, `dev/ofw/ofw_clock.h` (the structures and the `_all` inlines), which
//! LandingZone never ported, written here from the C (the user's decision of 2026-11-29, an
//! `[[extra]]` with `upstream`, `lineage.md`).
//!
//! Upstream: sys/dev/ofw/ofw_clock.c @ 3ce1f3f79392
//! Upstream: sys/dev/ofw/ofw_clock.h @ 3ce1f3f79392
//!
//! A clock controller driver registers itself ([`clock_register`]: its node, its counted
//! handle and the functions it implements); a device reads, sets, reparents, enables or
//! disables the clocks its `clocks` property lists, by index or by the name `clock-names`
//! gives ([`clock_get_frequency`], [`clock_set_frequency`], [`clock_enable`],
//! [`clock_disable`], their `_idx` forms, [`clock_enable_all`], [`clock_set_assigned`]).
//! An entry whose phandle no controller registered answers from the tree when it is a
//! `fixed-clock` (its `clock-frequency`) or a `fixed-factor-clock` (its parent's frequency
//! times `clock-mult` over `clock-div`), and is otherwise 0, -1 or nothing, as the C.
//! The reset controllers are the same shape ([`reset_register`], [`reset_assert`],
//! [`reset_deassert`] and their `_idx` and `_all` forms).
//!
//! No clock or reset controller is ported (QEMU's `virt` has none: its clocks are the
//! root's `apb-pclk`, a 24 MHz `fixed-clock`); the readers are pluart(4)'s FDT attachment
//! (`kernel::dev::fdt::pluart_fdt`) and arm64's `cpu_clockspeed` (`hw.cpuspeed`, registered
//! only for a CPU node with `clocks`, as the C: QEMU's CPUs have none, so `hw.cpuspeed` is
//! `EOPNOTSUPP` there on both systems).
//!
//! ## Deviations
//! - Fixed (C): a `fixed-factor-clock` whose `clock-div` is 0 answers 0 where the C divides
//!   by zero (`ofw_clock.c:71`), and a chain of `fixed-factor-clock`s deeper than
//!   [`CLOCK_DEPTH`] (a cycle in a broken tree) answers 0 where the C recurses without end
//!   (N7.3c's, moved here with the reader).
//! - Fixed (C): no walk reads past its property. `clock_set_assigned` steps
//!   `assigned-clock-parents` with `clock_next_clock` once per assigned clock, also when the
//!   parents' cursor is already past their end, and `clock_next_clock` then reads a phandle
//!   beyond the `malloc`'d copy (`ofw_clock.c:323-324`); here a cursor at or past the end has
//!   no next entry. A provider's specifier ([`Cells`]) holds the property's cells that
//!   follow the phandle, no more, where the C's `&cells[1]` lets a provider read on.
//! - Fixed (C): a property whose length is not a multiple of 4 is read as its whole cells,
//!   big-endian. The C's `OF_getpropintarray` copies it and returns -1 before converting
//!   (`fdt.c:1072-1073`), a return no caller here tests (`ofw_clock.c:153`, `:194`, `:234`,
//!   `:300-310`, `:393`), so the C walks the cells in the blob's byte order: wrong phandles
//!   and specifiers on a little-endian machine.
//! - Fixed (C): a `#clock-cells` (or `#reset-cells`) of `0xffffffff` ends the walk. The C
//!   reads it as -1 into an `int`, so `cells + ncells + 1` stays on the same entry
//!   (`ofw_clock.c:137`, `:378`): `clock_set_assigned` (`:313`), `clock_enable_all` and
//!   `clock_disable_all` (`clock_do_enable_idx` with -1, `:237`) and `reset_assert_all` and
//!   `reset_deassert_all` (`:396`) loop for ever, and an index past it names that entry
//!   again. Here the specifier's length is unsigned, so the next entry starts past the
//!   property's end: there is none.
//!
//! ## Redesign
//! - `struct clock_device` and `struct reset_device` (a node, a `void *` cookie, function
//!   pointers and a `LIST_ENTRY`, embedded in the driver's softc) -> [`ClockDevice`] and
//!   [`ResetDevice`], handed to the register functions by value and leaked once into a
//!   `hal::ds::list::List` ([`MBox::leak`], `&'static`, atomic links: the C's unlocked list,
//!   which controllers fill while autoconfiguring under the kernel lock), the cookie the
//!   controller's counted handle ([`AnyArc`], named back by its type), each function an
//!   `Option<fn>` (the C's NULL member): not a trait, as `struct pinctrl` (decision 46,
//!   docs/ZERO_UNSAFE.md 0.11). `LIST_INSERT_HEAD` and `LIST_FOREACH` keep the C's order and
//!   cost (the newest registration of a phandle first, O(1) a step).
//! - The C copies each property into an `M_TEMP` block with `OF_getpropintarray` and walks
//!   it with a `uint32_t *`; here the property's cells are read in place in the device tree
//!   ([`Cells`], big-endian words), and the walk (`clock_next_clock`, `reset_next_reset`) is
//!   a cursor over them, O(1) a step as the C's pointer, with no allocation (so no sleep: the
//!   C's `M_WAITOK`). The cursor steps when the next entry is asked for, not when an entry is
//!   handed out, so a lookup by index stops on its entry as the C's `idx == 0` does: the
//!   phandle lookups (`OF_getnodebyphandle`, a walk of the tree) are the C's, one per entry
//!   passed.
//! - The interface is `ofw_clock.h`'s: the `_cells`, `_next_` and `_do_` functions the C
//!   leaves undeclared are private here.
//! - A provider receives the specifier as [`Cells`] (the C's `&cells[1]`) and `on`/`assert`
//!   as `bool`; the results stay the C's (`0` or `-1`, a frequency in Hz, 0 when unknown).

use hal::ds::list::{List, ListEntry};
use hal::mem::malloc::{M_WAITOK, MBox};
use hal::mem::pool::AnyArc;

use crate::assert::kpanic;
use crate::dev::device::M_DEVBUF;
use crate::dev::ofw::fdt::{
    OF_getindex, OF_getnodebyphandle, OF_getpropint, OF_is_compatible, fdt_node_property,
    of_fdt_node,
};

/// How deep a chain of `fixed-factor-clock`s is followed (the deviations).
pub const CLOCK_DEPTH: u32 = 8;

/// A run of a device-tree property's cells, read in place: big-endian 32-bit words (what the
/// C's `OF_getpropintarray` copies and converts). A clock or reset entry starts with its
/// controller's phandle; the cells after it are the controller's specifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cells<'a>(&'a [[u8; 4]]);

impl<'a> Cells<'a> {
    /// The whole cells of `bytes` (a trailing part of a cell is not one, as the C's
    /// `len / sizeof(uint32_t)`).
    pub fn of(bytes: &'a [u8]) -> Self {
        Self(bytes.as_chunks::<4>().0)
    }

    /// Cell `i`, `None` past the end.
    pub fn get(&self, i: usize) -> Option<u32> {
        self.0.get(i).map(|c| u32::from_be_bytes(*c))
    }

    /// How many cells the run holds.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the run holds no cell.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The cells from `n` on (`cells + n`), `None` past the end.
    pub fn skip(self, n: usize) -> Option<Self> {
        self.0.get(n..).map(Self)
    }

    /// The first `n` cells, `None` when the run holds fewer (a GPIO pin's specifier, its
    /// controller's `#gpio-cells`: `kernel::dev::ofw::ofw_gpio`).
    pub fn first(self, n: usize) -> Option<Self> {
        self.0.get(..n).map(Self)
    }

    /// The specifier: the cells after the phandle (`&cells[1]`).
    fn specifier(self) -> Self {
        self.skip(1).unwrap_or(Self(&[]))
    }
}

/// `cd_get_frequency`: the frequency in Hz of the clock the specifier names, 0 if unknown.
pub type ClockGetFrequencyFn = fn(&AnyArc, Cells<'_>) -> u32;
/// `cd_set_frequency`: set the clock the specifier names to `freq` Hz; 0, or -1 on failure.
pub type ClockSetFrequencyFn = fn(&AnyArc, Cells<'_>, u32) -> i32;
/// `cd_set_parent`: make the clock the parent entry names (its phandle first) the parent of
/// the one the specifier names; 0, or -1 on failure.
pub type ClockSetParentFn = fn(&AnyArc, Cells<'_>, Cells<'_>) -> i32;
/// `cd_enable`: turn the clock the specifier names on or off.
pub type ClockEnableFn = fn(&AnyArc, Cells<'_>, bool);
/// `rd_reset`: assert (`true`) or deassert the reset the specifier names.
pub type ResetFn = fn(&AnyArc, Cells<'_>, bool);

/// `struct clock_device`: a clock controller, as its driver registers it.
pub struct ClockDevice {
    /// `cd_node`: the controller's node.
    pub cd_node: i32,
    /// `cd_cookie`: the controller's counted handle, its functions' first argument.
    pub cd_cookie: AnyArc,
    /// `cd_get_frequency`.
    pub cd_get_frequency: Option<ClockGetFrequencyFn>,
    /// `cd_set_frequency`.
    pub cd_set_frequency: Option<ClockSetFrequencyFn>,
    /// `cd_set_parent`.
    pub cd_set_parent: Option<ClockSetParentFn>,
    /// `cd_enable`.
    pub cd_enable: Option<ClockEnableFn>,
    /// `cd_list`.
    cd_list: ListEntry<ClockDevice>,
    /// `cd_phandle`: the node's `phandle`, written by [`clock_register`].
    pub cd_phandle: u32,
    /// `cd_cells`: the node's `#clock-cells`, written by [`clock_register`].
    pub cd_cells: u32,
}

impl ClockDevice {
    /// A controller at `node` with the handle `cookie` and no function yet (the C's softc
    /// member before the driver fills it).
    pub fn new(node: i32, cookie: AnyArc) -> Self {
        Self {
            cd_node: node,
            cd_cookie: cookie,
            cd_get_frequency: None,
            cd_set_frequency: None,
            cd_set_parent: None,
            cd_enable: None,
            cd_list: ListEntry::new(),
            cd_phandle: 0,
            cd_cells: 0,
        }
    }
}

hal::list_adapter!(
    /// `LIST_HEAD(, clock_device)` through `cd_list`.
    ClockDeviceList: ClockDevice, cd_list
);

/// `struct reset_device`: a reset controller, as its driver registers it.
pub struct ResetDevice {
    /// `rd_node`: the controller's node.
    pub rd_node: i32,
    /// `rd_cookie`: the controller's counted handle, `rd_reset`'s first argument.
    pub rd_cookie: AnyArc,
    /// `rd_reset`.
    pub rd_reset: Option<ResetFn>,
    /// `rd_list`.
    rd_list: ListEntry<ResetDevice>,
    /// `rd_phandle`: the node's `phandle`, written by [`reset_register`].
    pub rd_phandle: u32,
    /// `rd_cells`: the node's `#reset-cells`, written by [`reset_register`].
    pub rd_cells: u32,
}

impl ResetDevice {
    /// A controller at `node` with the handle `cookie` and no function yet.
    pub fn new(node: i32, cookie: AnyArc) -> Self {
        Self {
            rd_node: node,
            rd_cookie: cookie,
            rd_reset: None,
            rd_list: ListEntry::new(),
            rd_phandle: 0,
            rd_cells: 0,
        }
    }
}

hal::list_adapter!(
    /// `LIST_HEAD(, reset_device)` through `rd_list`.
    ResetDeviceList: ResetDevice, rd_list
);

/// The entries of a `clocks`-shaped property, each as the cells from its phandle on; the
/// cursor moves past each entry (`step`: `clock_next_clock` or `reset_next_reset`) when the
/// next entry is asked for, so the entry handed out last costs no lookup (the C's loop stops at
/// `idx == 0` before `clock_next_clock`).
struct Entries {
    /// The entry under the cursor (from its phandle on), `None` once the walk has ended.
    at: Option<Cells<'static>>,
    /// Whether `at` was handed out: the next call steps past it first.
    handed: bool,
    /// The entry after a given one.
    step: fn(Cells<'static>) -> Option<Cells<'static>>,
}

impl Iterator for Entries {
    type Item = Cells<'static>;

    fn next(&mut self) -> Option<Cells<'static>> {
        if self.handed {
            self.at = self.at.and_then(self.step);
        }
        self.handed = true;
        self.at.filter(|c| !c.is_empty())
    }
}

/// `clock_devices`.
static CLOCK_DEVICES: List<ClockDeviceList> = List::new();

/// `reset_devices`.
static RESET_DEVICES: List<ResetDeviceList> = List::new();

/// The node's property `name` as cells, `None` when it has none or an empty one (the C's
/// `OF_getproplen(...) <= 0`).
fn property(node: i32, name: &[u8]) -> Option<Cells<'static>> {
    fdt_node_property(of_fdt_node(node), name)
        .filter(|p| !p.is_empty())
        .map(Cells::of)
}

/// The entries of the node's property `name`, each past the one before by `step`.
fn entries(node: i32, name: &[u8], step: fn(Cells<'static>) -> Option<Cells<'static>>) -> Entries {
    Entries {
        at: property(node, name),
        handed: false,
        step,
    }
}

/// The entry after the one `cells` starts with: its phandle's node says how many specifier
/// cells it has (`cells_prop`); `None` for a phandle of no node or a cursor at the end.
fn next_entry(cells: Cells<'static>, cells_prop: &[u8]) -> Option<Cells<'static>> {
    let node = OF_getnodebyphandle(cells.get(0)?);
    if node == 0 {
        return None;
    }
    let ncells = OF_getpropint(node, cells_prop, 0) as usize;
    Some(cells.skip(ncells.saturating_add(1)).unwrap_or(Cells(&[])))
}

/// `clock_register`: the controller `cd` takes its node's `#clock-cells` and `phandle`, and
/// joins the list unless the node has no phandle (then it is dropped, its count of the
/// cookie with it: the C leaves its softc member unlinked).
pub fn clock_register(mut cd: ClockDevice) {
    cd.cd_cells = OF_getpropint(cd.cd_node, b"#clock-cells", 0);
    cd.cd_phandle = OF_getpropint(cd.cd_node, b"phandle", 0);
    if cd.cd_phandle == 0 {
        return;
    }

    let Some(cd) = MBox::new(M_DEVBUF, M_WAITOK, cd) else {
        kpanic(format_args!("clock_register: out of memory"));
    };
    CLOCK_DEVICES.insert_head(MBox::leak(cd));
}

/// The registered clock controller whose phandle is `phandle` (`LIST_FOREACH`, the newest
/// first).
fn clock_device(phandle: u32) -> Option<&'static ClockDevice> {
    CLOCK_DEVICES.iter().find(|cd| cd.cd_phandle == phandle)
}

/// `clock_get_frequency_cells`: the frequency of the clock entry `cells` (its controller's
/// phandle, then the specifier): the registered controller's answer, else a `fixed-clock`'s
/// `clock-frequency` or a `fixed-factor-clock`'s parent scaled, else 0; `depth` is how deep
/// in a `fixed-factor-clock` chain the entry is (the deviations).
fn clock_get_frequency_cells(cells: Cells<'static>, depth: u32) -> u32 {
    let Some(phandle) = cells.get(0) else {
        return 0;
    };

    if let Some(cd) = clock_device(phandle)
        && let Some(get) = cd.cd_get_frequency
    {
        return get(&cd.cd_cookie, cells.specifier());
    }

    let node = OF_getnodebyphandle(phandle);
    if node == 0 {
        return 0;
    }

    if OF_is_compatible(node, b"fixed-clock") {
        return OF_getpropint(node, b"clock-frequency", 0);
    }

    if OF_is_compatible(node, b"fixed-factor-clock") {
        let mult = OF_getpropint(node, b"clock-mult", 1);
        let div = OF_getpropint(node, b"clock-div", 1);
        if div == 0 || depth >= CLOCK_DEPTH {
            return 0;
        }
        let freq = clock_get_frequency_at(node, None, depth + 1);
        // The C's uint32_t arithmetic.
        return freq.wrapping_mul(mult) / div;
    }

    0
}

/// `clock_set_frequency_cells`: set the clock entry `cells` to `freq` Hz through its
/// registered controller; -1 when none can.
fn clock_set_frequency_cells(cells: Cells<'static>, freq: u32) -> i32 {
    match cells.get(0).and_then(clock_device) {
        Some(ClockDevice {
            cd_set_frequency: Some(set),
            cd_cookie,
            ..
        }) => set(cd_cookie, cells.specifier(), freq),
        _ => -1,
    }
}

/// `clock_set_parent_cells`: make the clock entry `pcells` the parent of the entry `cells`
/// through the latter's registered controller; -1 when none can.
fn clock_set_parent_cells(cells: Cells<'static>, pcells: Cells<'static>) -> i32 {
    match cells.get(0).and_then(clock_device) {
        Some(ClockDevice {
            cd_set_parent: Some(set),
            cd_cookie,
            ..
        }) => set(cd_cookie, cells.specifier(), pcells),
        _ => -1,
    }
}

/// `clock_enable_cells`: turn the clock entry `cells` on or off through its registered
/// controller; nothing when there is none (a fixed clock has nothing to enable).
fn clock_enable_cells(cells: Cells<'static>, on: bool) {
    if let Some(ClockDevice {
        cd_enable: Some(enable),
        cd_cookie,
        ..
    }) = cells.get(0).and_then(clock_device)
    {
        enable(cd_cookie, cells.specifier(), on);
    }
}

/// `clock_next_clock`: the clock entry after the one `cells` starts with (past its
/// controller's `#clock-cells`); `None` for a phandle of no node.
fn clock_next_clock(cells: Cells<'static>) -> Option<Cells<'static>> {
    next_entry(cells, b"#clock-cells")
}

/// The node's clock entries, in the order of its `clocks`.
fn clocks(node: i32) -> Entries {
    entries(node, b"clocks", clock_next_clock)
}

/// The node's clock entry `idx` (none for a negative `idx`, as the C's countdown never
/// reaches 0).
fn clock_idx(node: i32, idx: i32) -> Option<Cells<'static>> {
    clocks(node).nth(usize::try_from(idx).ok()?)
}

/// `clock_get_frequency_idx` at `depth` of a `fixed-factor-clock` chain.
fn clock_get_frequency_idx_at(node: i32, idx: i32, depth: u32) -> u32 {
    clock_idx(node, idx).map_or(0, |c| clock_get_frequency_cells(c, depth))
}

/// `clock_get_frequency_idx`: the frequency of the node's clock `idx`, 0 when it has none.
pub fn clock_get_frequency_idx(node: i32, idx: i32) -> u32 {
    clock_get_frequency_idx_at(node, idx, 0)
}

/// `clock_get_frequency` at `depth` of a `fixed-factor-clock` chain.
fn clock_get_frequency_at(node: i32, name: Option<&[u8]>, depth: u32) -> u32 {
    let idx = OF_getindex(node, name, b"clock-names");
    if idx == -1 {
        return 0;
    }
    clock_get_frequency_idx_at(node, idx, depth)
}

/// `clock_get_frequency`: the frequency of the clock `clock-names` calls `name` (the first
/// clock for `None`), 0 when there is none.
pub fn clock_get_frequency(node: i32, name: Option<&[u8]>) -> u32 {
    clock_get_frequency_at(node, name, 0)
}

/// `clock_set_frequency_idx`: set the node's clock `idx` to `freq` Hz; -1 when it has none
/// or its controller cannot.
pub fn clock_set_frequency_idx(node: i32, idx: i32, freq: u32) -> i32 {
    clock_idx(node, idx).map_or(-1, |c| clock_set_frequency_cells(c, freq))
}

/// `clock_set_frequency`: set the clock `clock-names` calls `name` (the first for `None`).
pub fn clock_set_frequency(node: i32, name: Option<&[u8]>, freq: u32) -> i32 {
    let idx = OF_getindex(node, name, b"clock-names");
    if idx == -1 {
        return -1;
    }
    clock_set_frequency_idx(node, idx, freq)
}

/// `clock_do_enable_idx`: turn the node's clock `idx` on or off, or every clock of the node
/// for a negative `idx`.
fn clock_do_enable_idx(node: i32, idx: i32, on: bool) {
    match usize::try_from(idx) {
        Ok(idx) => {
            if let Some(c) = clocks(node).nth(idx) {
                clock_enable_cells(c, on);
            }
        }
        Err(_) => clocks(node).for_each(|c| clock_enable_cells(c, on)),
    }
}

/// `clock_do_enable`: turn the clock `clock-names` calls `name` on or off.
fn clock_do_enable(node: i32, name: Option<&[u8]>, on: bool) {
    let idx = OF_getindex(node, name, b"clock-names");
    if idx == -1 {
        return;
    }
    clock_do_enable_idx(node, idx, on);
}

/// `clock_enable_idx`.
pub fn clock_enable_idx(node: i32, idx: i32) {
    clock_do_enable_idx(node, idx, true);
}

/// `clock_enable`.
pub fn clock_enable(node: i32, name: Option<&[u8]>) {
    clock_do_enable(node, name, true);
}

/// `clock_disable_idx`.
pub fn clock_disable_idx(node: i32, idx: i32) {
    clock_do_enable_idx(node, idx, false);
}

/// `clock_disable`.
pub fn clock_disable(node: i32, name: Option<&[u8]>) {
    clock_do_enable(node, name, false);
}

/// `clock_enable_all` (`ofw_clock.h`): every clock of the node on.
pub fn clock_enable_all(node: i32) {
    clock_enable_idx(node, -1);
}

/// `clock_disable_all` (`ofw_clock.h`): every clock of the node off.
pub fn clock_disable_all(node: i32) {
    clock_disable_idx(node, -1);
}

/// `clock_set_assigned`: the node's `assigned-clocks`, in order, each reparented to its
/// `assigned-clock-parents` entry (when there is one and its phandle is not 0) and set to its
/// `assigned-clock-rates` cell (when there is one and it is not 0). Nothing without
/// `assigned-clocks`, or without both parents and rates.
pub fn clock_set_assigned(node: i32) {
    let Some(clocks) = property(node, b"assigned-clocks") else {
        return;
    };
    let parents = property(node, b"assigned-clock-parents");
    let rates = property(node, b"assigned-clock-rates");
    if parents.is_none() && rates.is_none() {
        return;
    }

    let mut clock = Some(clocks);
    let mut parent = parents;
    let mut rate = 0usize;
    while let Some(c) = clock.filter(|c| !c.is_empty()) {
        if let Some(p) = parent.filter(|p| p.get(0).is_some_and(|ph| ph != 0)) {
            clock_set_parent_cells(c, p);
        }

        if let Some(r) = rates.and_then(|r| r.get(rate))
            && r != 0
        {
            clock_set_frequency_cells(c, r);
        }

        clock = clock_next_clock(c);
        parent = parent.and_then(clock_next_clock);
        rate += 1;
    }
}

/// `reset_register`: the controller `rd` takes its node's `#reset-cells` and `phandle`, and
/// joins the list unless the node has no phandle.
pub fn reset_register(mut rd: ResetDevice) {
    rd.rd_cells = OF_getpropint(rd.rd_node, b"#reset-cells", 0);
    rd.rd_phandle = OF_getpropint(rd.rd_node, b"phandle", 0);
    if rd.rd_phandle == 0 {
        return;
    }

    let Some(rd) = MBox::new(M_DEVBUF, M_WAITOK, rd) else {
        kpanic(format_args!("reset_register: out of memory"));
    };
    RESET_DEVICES.insert_head(MBox::leak(rd));
}

/// `reset_assert_cells`: assert or deassert the reset entry `cells` through its registered
/// controller; nothing when there is none.
fn reset_assert_cells(cells: Cells<'static>, assert: bool) {
    let Some(phandle) = cells.get(0) else {
        return;
    };
    if let Some(ResetDevice {
        rd_reset: Some(reset),
        rd_cookie,
        ..
    }) = RESET_DEVICES.iter().find(|rd| rd.rd_phandle == phandle)
    {
        reset(rd_cookie, cells.specifier(), assert);
    }
}

/// `reset_next_reset`: the reset entry after the one `cells` starts with (past its
/// controller's `#reset-cells`); `None` for a phandle of no node.
fn reset_next_reset(cells: Cells<'static>) -> Option<Cells<'static>> {
    next_entry(cells, b"#reset-cells")
}

/// `reset_do_assert_idx`: assert or deassert the node's reset `idx`, or every reset of the
/// node for a negative `idx`.
fn reset_do_assert_idx(node: i32, idx: i32, assert: bool) {
    let mut resets = entries(node, b"resets", reset_next_reset);
    match usize::try_from(idx) {
        Ok(idx) => {
            if let Some(r) = resets.nth(idx) {
                reset_assert_cells(r, assert);
            }
        }
        Err(_) => resets.for_each(|r| reset_assert_cells(r, assert)),
    }
}

/// `reset_do_assert`: assert or deassert the reset `reset-names` calls `name`.
fn reset_do_assert(node: i32, name: Option<&[u8]>, assert: bool) {
    let idx = OF_getindex(node, name, b"reset-names");
    if idx == -1 {
        return;
    }
    reset_do_assert_idx(node, idx, assert);
}

/// `reset_assert_idx`.
pub fn reset_assert_idx(node: i32, idx: i32) {
    reset_do_assert_idx(node, idx, true);
}

/// `reset_assert`.
pub fn reset_assert(node: i32, name: Option<&[u8]>) {
    reset_do_assert(node, name, true);
}

/// `reset_deassert_idx`.
pub fn reset_deassert_idx(node: i32, idx: i32) {
    reset_do_assert_idx(node, idx, false);
}

/// `reset_deassert`.
pub fn reset_deassert(node: i32, name: Option<&[u8]>) {
    reset_do_assert(node, name, false);
}

/// `reset_assert_all` (`ofw_clock.h`): every reset of the node asserted.
pub fn reset_assert_all(node: i32) {
    reset_assert_idx(node, -1);
}

/// `reset_deassert_all` (`ofw_clock.h`): every reset of the node deasserted.
pub fn reset_deassert_all(node: i32) {
    reset_deassert_idx(node, -1);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The registry and the readers over a tree with each kind of clock: QEMU `virt`'s 24 MHz
    // `apb-pclk`, a fixed factor of it, a broken factor (a zero divisor, a cycle), and a
    // controller with one specifier cell that a test registers with its own phandle (the
    // registry is the process's, so each test's controller has a phandle of its own).

    use std::sync::Mutex;
    use std::vec;
    use std::vec::Vec;

    use hal::mem::malloc::{M_NOWAIT, MArc};

    use super::*;
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, empty, install};
    use crate::testutil;

    const APB: u32 = 0x9000;
    const FF: u32 = 0x9001;
    const ZERO: u32 = 0x9002;
    const LOOP: u32 = 0x9003;
    const ORPHAN: u32 = 0x9004;
    const HUGE: u32 = 0x9005;

    /// A controller's softc: what it was asked, in order.
    #[derive(Default)]
    struct Controller {
        calls: Mutex<Vec<(&'static str, Vec<u32>, u32)>>,
    }

    impl Controller {
        fn record(&self, what: &'static str, spec: Cells<'_>, arg: u32) {
            let cells = (0..spec.len()).filter_map(|i| spec.get(i)).collect();
            self.calls.lock().unwrap().push((what, cells, arg));
        }
        fn calls(&self) -> Vec<(&'static str, Vec<u32>, u32)> {
            self.calls.lock().unwrap().clone()
        }
    }

    fn ctl(cookie: &AnyArc) -> &Controller {
        cookie.downcast_ref::<Controller>().unwrap()
    }

    /// The controller's clock `n` runs at `n` MHz.
    fn get(cookie: &AnyArc, spec: Cells<'_>) -> u32 {
        ctl(cookie).record("get", spec, 0);
        spec.get(0).map_or(0, |n| n * 1_000_000)
    }
    fn set(cookie: &AnyArc, spec: Cells<'_>, freq: u32) -> i32 {
        ctl(cookie).record("set", spec, freq);
        0
    }
    fn parent(cookie: &AnyArc, spec: Cells<'_>, p: Cells<'_>) -> i32 {
        ctl(cookie).record("parent", spec, p.get(1).unwrap_or(0));
        0
    }
    fn enable(cookie: &AnyArc, spec: Cells<'_>, on: bool) {
        ctl(cookie).record("enable", spec, u32::from(on));
    }
    fn reset(cookie: &AnyArc, spec: Cells<'_>, assert: bool) {
        ctl(cookie).record("reset", spec, u32::from(assert));
    }

    fn controller() -> (MArc<Controller>, AnyArc) {
        testutil::install();
        let c = MArc::new(M_DEVBUF, M_NOWAIT, Controller::default()).unwrap();
        let cookie = MArc::erase(c.clone());
        (c, cookie)
    }

    /// The tree, its controller at `/cru` with phandle `cru` (one clock cell, one reset
    /// cell), and the devices that use it.
    fn tree(cru: u32) -> Vec<u8> {
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.begin(b"apb-pclk");
        b.prop(b"compatible", b"fixed-clock\0");
        b.prop_cells(b"#clock-cells", &[0]);
        b.prop_cells(b"clock-frequency", &[24_000_000]);
        b.prop_cells(b"phandle", &[APB]);
        b.end();
        b.begin(b"ff");
        b.prop(b"compatible", b"fixed-factor-clock\0");
        b.prop_cells(b"#clock-cells", &[0]);
        b.prop_cells(b"clocks", &[APB]);
        b.prop_cells(b"clock-mult", &[2]);
        b.prop_cells(b"clock-div", &[3]);
        b.prop_cells(b"phandle", &[FF]);
        b.end();
        b.begin(b"zero");
        b.prop(b"compatible", b"fixed-factor-clock\0");
        b.prop_cells(b"clocks", &[APB]);
        b.prop_cells(b"clock-div", &[0]);
        b.prop_cells(b"phandle", &[ZERO]);
        b.end();
        b.begin(b"loop");
        b.prop(b"compatible", b"fixed-factor-clock\0");
        b.prop_cells(b"clocks", &[LOOP]);
        b.prop_cells(b"phandle", &[LOOP]);
        b.end();
        b.begin(b"orphan");
        b.prop(b"compatible", b"vendor,unported\0");
        b.prop_cells(b"#clock-cells", &[1]);
        b.prop_cells(b"phandle", &[ORPHAN]);
        b.end();
        b.begin(b"cru");
        b.prop(b"compatible", b"vendor,cru\0");
        b.prop_cells(b"#clock-cells", &[1]);
        b.prop_cells(b"#reset-cells", &[1]);
        b.prop_cells(b"phandle", &[cru]);
        b.end();
        b.begin(b"nophandle");
        b.prop_cells(b"#clock-cells", &[1]);
        b.end();
        // QEMU virt's PL011: `uartclk` and `apb_pclk`, both the fixed clock.
        b.begin(b"pl011");
        b.prop_cells(b"clocks", &[APB, APB]);
        b.prop(b"clock-names", b"uartclk\0apb_pclk\0");
        b.end();
        b.begin(b"nonames");
        b.prop_cells(b"clocks", &[APB]);
        b.end();
        // The controller's clock 7, the orphan's clock 5, then the fixed factor.
        b.begin(b"dev");
        b.prop_cells(b"clocks", &[cru, 7, ORPHAN, 5, FF]);
        b.prop(b"clock-names", b"bus\0orphan\0ref\0");
        b.prop_cells(b"resets", &[cru, 3, cru, 4]);
        b.prop(b"reset-names", b"ahb\0core\0");
        b.prop_cells(b"assigned-clocks", &[cru, 7, cru, 8, cru, 9]);
        b.prop_cells(b"assigned-clock-parents", &[cru, 2, 0]);
        b.prop_cells(b"assigned-clock-rates", &[50_000_000, 0]);
        b.end();
        b.begin(b"broken");
        b.prop_cells(b"clocks", &[ZERO, LOOP]);
        b.end();
        // A phandle of no node ends the walk.
        b.begin(b"dangling");
        b.prop_cells(b"clocks", &[0x9999, APB]);
        b.end();
        // An entry whose specifier runs past the property's end.
        b.begin(b"short");
        b.prop_cells(b"clocks", &[cru]);
        b.end();
        // A controller whose `#clock-cells` reads as -1 in the C, and its users.
        b.begin(b"huge");
        b.prop_cells(b"#clock-cells", &[0xffff_ffff]);
        b.prop_cells(b"#reset-cells", &[0xffff_ffff]);
        b.prop_cells(b"phandle", &[HUGE]);
        b.end();
        b.begin(b"hugeuser");
        b.prop_cells(b"clocks", &[HUGE, APB]);
        b.prop_cells(b"resets", &[HUGE, 1]);
        b.prop_cells(b"assigned-clocks", &[HUGE, 1]);
        b.prop_cells(b"assigned-clock-rates", &[1, 2]);
        b.end();
        // A `clocks` of 6 bytes: one whole cell (the fixed clock), then a part of one.
        b.begin(b"ragged");
        b.prop(b"clocks", &[0, 0, 0x90, 0x00, 0xab, 0xcd]);
        b.end();
        b.begin(b"unassigned");
        b.prop_cells(b"assigned-clocks", &[cru, 7]);
        b.end();
        b.end();
        b.finish()
    }

    /// Registers the controller at `/cru` for clocks and resets.
    fn register(cookie: &AnyArc) {
        let node = OF_finddevice(b"/cru");
        let mut cd = ClockDevice::new(node, cookie.clone());
        cd.cd_get_frequency = Some(get);
        cd.cd_set_frequency = Some(set);
        cd.cd_set_parent = Some(parent);
        cd.cd_enable = Some(enable);
        clock_register(cd);
        let mut rd = ResetDevice::new(node, cookie.clone());
        rd.rd_reset = Some(reset);
        reset_register(rd);
    }

    #[test]
    fn cells_are_big_endian_words_read_in_place() {
        let c = Cells::of(&[0, 0, 0, 1, 0x12, 0x34, 0x56, 0x78, 0xff]);
        assert_eq!(
            (c.len(), c.get(0), c.get(1), c.get(2)),
            (2, Some(1), Some(0x1234_5678), None)
        );
        assert_eq!(c.specifier(), Cells::of(&[0x12, 0x34, 0x56, 0x78]));
        assert!(Cells::of(&[0, 0, 1]).is_empty());
        assert!(Cells::of(&[0, 0, 0, 1]).specifier().is_empty());
        // The first cells of a run, none when it is shorter.
        assert_eq!(c.first(1), Some(Cells::of(&[0, 0, 0, 1])));
        assert_eq!(c.first(2), Some(c));
        assert_eq!(c.first(3), None);
        assert_eq!(c.skip(2).and_then(|r| r.first(0)), Some(Cells::of(&[])));
    }

    #[test]
    fn the_fixed_clocks_answer_from_the_tree() {
        let _t = install(tree(0x9100));
        let uart = OF_finddevice(b"/pl011");
        assert_eq!(clock_get_frequency(uart, Some(b"uartclk")), 24_000_000);
        assert_eq!(clock_get_frequency(uart, Some(b"apb_pclk")), 24_000_000);
        assert_eq!(clock_get_frequency(uart, Some(b"baud")), 0);
        // The first clock for no name (`OF_getindex`'s 0); a negative or absent index, 0.
        assert_eq!(clock_get_frequency(uart, None), 24_000_000);
        assert_eq!(clock_get_frequency_idx(uart, 1), 24_000_000);
        assert_eq!(clock_get_frequency_idx(uart, 2), 0);
        assert_eq!(clock_get_frequency_idx(uart, -1), 0);
        // No clock-names: no clock by name.
        assert_eq!(
            clock_get_frequency(OF_finddevice(b"/nonames"), Some(b"uartclk")),
            0
        );
        // No clocks at all.
        assert_eq!(clock_get_frequency(OF_finddevice(b"/cru"), None), 0);
        // Nothing to set or enable without a controller.
        assert_eq!(clock_set_frequency(uart, Some(b"uartclk"), 1), -1);
        assert_eq!(clock_set_frequency(uart, Some(b"baud"), 1), -1);
        clock_enable_all(uart);
        clock_disable(uart, None);
    }

    #[test]
    fn a_broken_factor_answers_zero_and_a_dangling_phandle_ends_the_walk() {
        let _t = install(tree(0x9200));
        let broken = OF_finddevice(b"/broken");
        assert_eq!(clock_get_frequency_idx(broken, 0), 0, "clock-div 0");
        assert_eq!(clock_get_frequency_idx(broken, 1), 0, "a cycle");
        let dangling = OF_finddevice(b"/dangling");
        assert_eq!(clock_get_frequency_idx(dangling, 0), 0);
        assert_eq!(
            clock_get_frequency_idx(dangling, 1),
            0,
            "past a phandle of no node"
        );
    }

    #[test]
    fn an_unregistered_controller_answers_nothing_and_is_skipped_by_its_cells() {
        let _t = install(tree(0x9300));
        let dev = OF_finddevice(b"/dev");
        // /cru is not registered in this test: the C's provider lookup fails.
        assert_eq!(clock_get_frequency(dev, Some(b"bus")), 0);
        assert_eq!(clock_get_frequency(dev, Some(b"orphan")), 0);
        // Past two one-cell specifiers: the fixed factor's 24 MHz * 2 / 3.
        assert_eq!(clock_get_frequency(dev, Some(b"ref")), 16_000_000);
        assert_eq!(clock_set_frequency_idx(dev, 0, 1), -1);
        clock_enable_all(dev);
        reset_deassert_all(dev);
    }

    #[test]
    fn a_registered_controller_reads_sets_and_enables_its_clocks() {
        let (c, cookie) = controller();
        let _t = install(tree(0x9400));
        register(&cookie);
        let dev = OF_finddevice(b"/dev");

        assert_eq!(clock_get_frequency(dev, Some(b"bus")), 7_000_000);
        assert_eq!(clock_get_frequency(dev, Some(b"orphan")), 0);
        assert_eq!(clock_get_frequency(dev, Some(b"ref")), 16_000_000);
        assert_eq!(clock_set_frequency(dev, Some(b"bus"), 99), 0);
        assert_eq!(clock_set_frequency(dev, Some(b"orphan"), 99), -1);
        clock_enable(dev, Some(b"bus"));
        clock_disable_idx(dev, 0);
        // Every clock: only the registered controller's entry is acted on.
        clock_enable_all(dev);
        assert_eq!(
            c.calls(),
            [
                ("get", vec![7, ORPHAN, 5, FF], 0),
                ("set", vec![7, ORPHAN, 5, FF], 99),
                ("enable", vec![7, ORPHAN, 5, FF], 1),
                ("enable", vec![7, ORPHAN, 5, FF], 0),
                ("enable", vec![7, ORPHAN, 5, FF], 1),
            ]
        );

        // A specifier past the property's end is what is left: none.
        assert_eq!(clock_get_frequency_idx(OF_finddevice(b"/short"), 0), 0);
        // No phandle, no registration.
        clock_register(ClockDevice::new(
            OF_finddevice(b"/nophandle"),
            cookie.clone(),
        ));
        assert!(CLOCK_DEVICES.iter().all(|cd| cd.cd_phandle != 0));
        let cd = clock_device(0x9400).unwrap();
        assert_eq!((cd.cd_cells, cd.cd_node), (1, OF_finddevice(b"/cru")));
    }

    #[test]
    fn the_assigned_clocks_take_their_parents_and_rates_in_order() {
        let (c, cookie) = controller();
        let _t = install(tree(0x9500));
        register(&cookie);
        clock_set_assigned(OF_finddevice(b"/dev"));
        // Clock 7: the parent <cru 2>, then the rate 50 MHz. Clock 8: the parent's phandle 0
        // and the rate 0 are skipped. Clock 9: none left (the C's `clock_next_clock` of the
        // phandle 0 ends the parents).
        assert_eq!(
            c.calls(),
            [
                ("parent", vec![7, 0x9500, 8, 0x9500, 9], 2),
                ("set", vec![7, 0x9500, 8, 0x9500, 9], 50_000_000),
            ]
        );
        // Without parents or rates nothing is done; without the property neither.
        clock_set_assigned(OF_finddevice(b"/unassigned"));
        clock_set_assigned(OF_finddevice(b"/pl011"));
        assert_eq!(c.calls().len(), 2);
    }

    #[test]
    fn a_registered_reset_controller_asserts_by_name_index_or_all() {
        let (c, cookie) = controller();
        let _t = install(tree(0x9600));
        register(&cookie);
        let dev = OF_finddevice(b"/dev");
        reset_assert(dev, Some(b"core"));
        reset_deassert_idx(dev, 0);
        reset_assert(dev, Some(b"none"));
        reset_assert_idx(dev, 2);
        reset_deassert_all(dev);
        reset_assert_all(OF_finddevice(b"/pl011"));
        assert_eq!(
            c.calls(),
            [
                ("reset", vec![4], 1),
                ("reset", vec![3, 0x9600, 4], 0),
                ("reset", vec![3, 0x9600, 4], 0),
                ("reset", vec![4], 0),
            ]
        );
    }

    #[test]
    fn a_malformed_tree_ends_the_walk() {
        let _t = install(tree(0x9700));
        // `#clock-cells = <0xffffffff>`: the next entry starts past the end, so every walk
        // ends (the C's stays on the entry and loops in the `_all` forms and the assigned
        // clocks) and no index past the first names it again.
        let node = OF_finddevice(b"/hugeuser");
        assert_eq!(clock_get_frequency_idx(node, 0), 0);
        assert_eq!(clock_get_frequency_idx(node, 1), 0);
        clock_enable_all(node);
        clock_disable_all(node);
        reset_assert_all(node);
        clock_set_assigned(node);
        // A property of 6 bytes is its one whole cell, read big-endian.
        let ragged = OF_finddevice(b"/ragged");
        assert_eq!(clock_get_frequency(ragged, None), 24_000_000);
        assert_eq!(clock_get_frequency_idx(ragged, 1), 0);
    }

    #[test]
    fn no_tree_no_clock() {
        let _t = empty();
        assert_eq!(clock_get_frequency(0, None), 0);
        assert_eq!(clock_set_frequency(0, None, 1), -1);
        clock_enable_all(0);
        clock_set_assigned(0);
        reset_assert_all(0);
    }
}
/* </TESTS> */
