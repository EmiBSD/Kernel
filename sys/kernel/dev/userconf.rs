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
 * Copyright (c) 1996-2001 Mats O Jansson <moj@stacken.kth.se>
 * All rights reserved.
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS
 * OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! UKC, the User Kernel Config: `boot -c` edits the kernel's device configuration before
//! autoconfiguration runs (`boot_config(8)`).
//!
//! Upstream: sys/kern/subr_userconf.c @ 3ce1f3f79392
//! LZ: sys/kern/subr_userconf.rs@e8249449d905
//!
//! With `RB_CONFIG` in `boothowto`, the machine's `cpu_startup` calls [`user_config`], which
//! prints `User Kernel Config` and reads commands at the `UKC>` prompt until `quit` (or
//! `exit`). The commands walk the tables `config(8)` writes into `ioconf.c`: `list` prints
//! every `cfdata[]` entry, its free slots and the pseudo-devices; `find`, `enable`, `disable`
//! and `change` take a device number, a name (`vio`), a unit (`com0`) or a starred name
//! (`vio*`), and `enable`/`disable` also a locator and value (`disable irq 5`); `change` edits
//! an entry's locators and flags (or a pseudo-device's count); `add` clones an entry into a
//! free slot before a given one; `show` lists the locator names or the entries with one;
//! `base`, `lines` and `verbose` set the number base, the page length and
//! `autoconf_verbose`; `ddb` enters the debugger. A disabled entry is in state
//! `FSTATE_DNOTFOUND`/`FSTATE_DSTAR`, which `config_search` skips, so its device does not
//! attach; a disabled pseudo-device has a negative count, which `main` does not attach.
//! Every change is also recorded in the session's history, as the C's `userconf_history`.
//!
//! The editor is a [`Userconf`] over the tables ([`UkcTables`]) and a console ([`UkcCons`]);
//! the kernel's are a copy of the machine's `ioconf.c` ([`IoconfEdit`]) and the real console,
//! the host tests' a fake and a script.
//!
//! ## Deviations
//! - The C's globals (`userconf_base`, `userconf_maxdev`, the history, ...) are the fields of
//!   [`Userconf`], made by each `user_config` call; the kernel calls it once per boot, so
//!   nothing the C kept across calls is lost; `userconf_history` is not a kernel symbol, so
//!   `config -u` cannot read it through `/dev/kmem` (LZ's).
//! - The session edits a copy of `ioconf.c`, which is the kernel's from then on, where the C
//!   edits the tables in place: it needs the memory for it (the machine's `user_config` says
//!   so when there is none).
//! - `ioconf.c`'s locator and parent vectors are constant: `change` always
//!   edits a copy of the locators (the C does only when another entry shares them), made
//!   before its questions and kept only if something changed, and `add` renumbers the
//!   parents (the C's `pv[]` loop) in copies, one per shared vector, all made before any
//!   entry changes. If that memory cannot be had, `change` prints `out of memory.` before its
//!   questions (as the C's shared case does) and `add` prints it and changes nothing (the
//!   C's `pv[]` edit cannot fail) (LZ's).
//! - A negative device number (`find -1`) is answered `Unknown devno`, where the C indexes
//!   `cfdata[]` before its start; so is one too large for `int` (LZ's).
//! - The locator names come from per-attribute runs in `locnamp[]` (the compression
//!   `mkioconf.c`'s XXX asks for); an entry prints as many locators as both its run and its
//!   `cf_loc` have (LZ's).
//! - `userconf_number` keeps the C's digit check (`cc > base`), so a digit equal to the base
//!   (`08`, `0x` is fine) is taken; and its overflow test, which only a negative number gets
//!   (LZ's).
//! - `ddb` calls the debugger's entry unconditionally (the C's is under `#if defined(DDB)`;
//!   the kernel always has ddb) (LZ's).
//! - `add`'s unit arithmetic is 16-bit: a unit of 32767 (`add vio32767`) overflows
//!   `max_unit + 1`, a panic in a debug kernel where the C's `int` goes on (LZ's).
//! - A pseudo-device's count prints as its magnitude, so a count of `INT_MIN` (which
//!   `change` can set) prints `2147483648` where the C's `abs()` gives `-2147483648` (LZ's).
//!
//! ## Redesign
//! - LZ's `Userconf` over `machine::autoconf::IoconfTables` (`bsd`'s slices of `Cfdata`,
//!   taken by an `unsafe fn` inside `user_config`) -> a `Userconf` over
//!   `&mut dyn UkcTables`, a trait of the tables' members as UKC reads and writes them
//!   (`docs/IDIOMS.md`, "tables an editor changes before anyone reads them"). The kernel's
//!   are an owned copy, [`IoconfEdit`] (N9.1; `bsd`'s `StaticCell`s, handed out once by an
//!   `unsafe fn`, until then), which [`IoconfEdit::freeze`] turns into the `'static` tables
//!   autoconfiguration reads: the C's "before autoconfiguration" is the move. No lock and no
//!   spl, as the C (one CPU, before autoconfiguration).
//! - The table is read member by member through the trait, by index, as the C's
//!   `cfdata[i].cf_x`: the walks of `cfdata[]` and of a `locnamp[]` run are the C's loops,
//!   O(1) a step (an indirect call each), with no `Vec` of the locator names (LZ collected
//!   one per printed entry).
//! - `add`: LZ's clone of the entry and `rotate_right` -> the C's loop, the entries from
//!   `val` up moved one slot ([`UkcTables::slot_copy`]), the clone copied into `val` from
//!   where it now is and given its unit and state; the parents are renumbered first, by the
//!   owner, so a failure changes nothing (the clone then copies the renumbered vector, as the
//!   C's `new` shares the `pv[]` it fixes).
//! - `change`'s working copy is the owner's, as the C's `mallocarray` + `bcopy` made before
//!   the questions ([`UkcTables::loc_copy_begin`]), edited by index and, at the end, kept
//!   as the entry's locators if anything changed or freed ([`UkcTables::loc_copy_end`], the
//!   C's `memcmp`, which cannot fail); the kernel allocates nothing (LZ's working `Vec` was
//!   the editor's, leaked when kept).
//! - The console and the debugger are [`UkcCons`]'s (`cnpollc`, `db_enter`), so `run` no
//!   longer takes `pollc`; the kernel's console is `hal::cons` and `printf(9)`, and ddb's
//!   entry is `kernel::ddb`'s `db_enter`.
//! - `cnpollc`, `printf` and `kassert!` are the kernel's; `pdev_count`'s sign flip wraps (a
//!   count of `INT_MIN`, which `change` can set, flips to itself instead of overflowing).

use alloc::vec::Vec;
use core::fmt;
use core::ptr;
use core::sync::atomic::Ordering;
use sysdefs::base::limits::INT_MAX;
use sysdefs::base::limits::LONG_MAX;

use libkern::string::getsn::GetsnCons;

use libkern::string::getsn::getsn;

use libkern::string::strncasecmp::strncasecmp;

use crate::base::prf::{Str, printf, snprintf};
use crate::ddb::machine::db_enter;
use crate::dev::autoconf::AUTOCONF_VERBOSE;
use crate::dev::device::{
    Cfdata, ConfigRow, DriverOps, FSTATE_DNOTFOUND, FSTATE_DSTAR, FSTATE_FOUND, FSTATE_NOTFOUND,
    FSTATE_STAR, Ioconf, Pdevinit,
};

/// `UC_CHANGE`.
const UC_CHANGE: u8 = b'c';
/// `UC_DISABLE`.
const UC_DISABLE: u8 = b'd';
/// `UC_ENABLE`.
const UC_ENABLE: u8 = b'e';
/// `UC_FIND`.
const UC_FIND: u8 = b'f';
/// `UC_SHOW`.
const UC_SHOW: u8 = b's';

/// `userconf_cmds[]`: each command's name and the letter `userconf_parse` dispatches on.
const USERCONF_CMDS: &[(&[u8], u8)] = &[
    (b"add", b'a'),
    (b"base", b'b'),
    (b"change", b'c'),
    (b"ddb", b'D'),
    (b"disable", b'd'),
    (b"enable", b'e'),
    (b"exit", b'q'),
    (b"find", b'f'),
    (b"help", b'h'),
    (b"list", b'l'),
    (b"lines", b'L'),
    (b"quit", b'q'),
    (b"show", b's'),
    (b"verbose", b'v'),
    (b"?", b'h'),
];

/// `sizeof(userconf_history)`.
const USERCONF_HISTSZ: usize = 1024;

/// `sizeof(userconf_cmdbuf)`, `sizeof(userconf_argbuf)`.
const USERCONF_BUFSZ: usize = 40;

/// `printf(...)` on the editor's console.
macro_rules! uc_printf {
    ($uc:expr, $($arg:tt)*) => {
        $uc.cons.printf(format_args!($($arg)*))
    };
}

/// The state of one UKC session: the C's `userconf_*` globals and the tables they edit.
pub struct Userconf<'a, C: UkcCons> {
    /// The `ioconf.c` tables.
    t: &'a mut dyn UkcTables,
    /// The console.
    cons: C,
    /// `userconf_base`: base for "large" numbers.
    base: i64,
    /// `userconf_maxdev`: the last used device slot.
    maxdev: i64,
    /// `userconf_totdev`: the last device slot.
    totdev: i64,
    /// `userconf_maxlocnames`: the last locator name used.
    maxlocnames: i64,
    /// `userconf_cnt`: line counter for `--- more ---`; -1 when not paging.
    cnt: i32,
    /// `userconf_lines`: number of lines per page.
    lines: i64,
    /// `userconf_histlen`.
    histlen: usize,
    /// `userconf_histcur`.
    histcur: usize,
    /// `userconf_history`: the commands that changed something, as text.
    history: [u8; USERCONF_HISTSZ],
}

/// The kernel's console, for [`user_config`]: `hal::cons` and `printf(9)`, and ddb's entry.
struct Cons;

/// `ioconf.c`'s tables as UKC reads and edits them: `cfdata[]` with its free slots (by
/// index, `dev`), `cfroots[]`, `pdevinit[]` and the names `config(8)` writes beside them.
/// The kernel's are [`IoconfEdit`]'s; every method is an accessor of one member, except [`loc_copy_begin`](Self::loc_copy_begin) and
/// [`parents_shift`](Self::parents_shift), which may need memory, and the copy's others.
pub trait UkcTables {
    /// `cfdata[]`'s length, free slots included.
    fn slots(&self) -> usize;
    /// `cfdata[dev].cf_attach == NULL`: a free slot.
    fn is_free(&self, dev: usize) -> bool;
    /// `cfdata[dev].cf_driver->cd_name`.
    fn name(&self, dev: usize) -> &'static [u8];
    /// `cfdata[dev].cf_unit`.
    fn unit(&self, dev: usize) -> i16;
    /// `cfdata[dev].cf_unit = unit`.
    fn set_unit(&mut self, dev: usize, unit: i16);
    /// `cfdata[dev].cf_fstate`.
    fn fstate(&self, dev: usize) -> i16;
    /// `cfdata[dev].cf_fstate = fstate`: the state `config_search` reads.
    fn set_fstate(&mut self, dev: usize, fstate: i16);
    /// `cfdata[dev].cf_starunit1`.
    fn starunit1(&self, dev: usize) -> i16;
    /// `cfdata[dev].cf_starunit1 = unit`.
    fn set_starunit1(&mut self, dev: usize, unit: i16);
    /// `cfdata[dev].cf_flags`.
    fn flags(&self, dev: usize) -> i32;
    /// `cfdata[dev].cf_flags = flags`.
    fn set_flags(&mut self, dev: usize, flags: i32);
    /// `cfdata[dev].cf_loc`.
    fn loc(&self, dev: usize) -> &[i64];
    /// `change`'s `mallocarray` + `bcopy`: a working copy of `cfdata[dev].cf_loc`, made
    /// before the questions; `false` when it cannot be had, nothing changed.
    fn loc_copy_begin(&mut self, dev: usize) -> bool;
    /// The working copy's locator `k`.
    fn loc_copy_at(&self, k: usize) -> i64;
    /// The working copy's locator `k` = `val`.
    fn set_loc_copy_at(&mut self, k: usize, val: i64);
    /// The end of `change`: the working copy becomes `cfdata[dev].cf_loc` (kept for ever, the
    /// C's block never freed) if it differs from it, and is freed otherwise; cannot fail.
    fn loc_copy_end(&mut self, dev: usize);
    /// `cfdata[dev].cf_parents`, as indices into `cfdata[]`.
    fn parents(&self, dev: usize) -> &[i16];
    /// `cfdata[dev].cf_locnames`: the start of its run in [`locnamp`](Self::locnamp).
    fn locnames_at(&self, dev: usize) -> i32;
    /// `cfdata[to] = cfdata[from]`: every member.
    fn slot_copy(&mut self, to: usize, from: usize);
    /// The C's `pv[]` loop for `add`: every parent index at or above `from`, in the vectors of
    /// `cfdata[0..=last]`, one more (each shared vector once); `false` when the owner cannot
    /// get the memory it needs for that, nothing changed.
    fn parents_shift(&mut self, last: usize, from: i16) -> bool;
    /// `cfroots[]` (no terminating `-1`).
    fn roots(&self) -> &[i16];
    /// `cfroots[i] = dev`.
    fn set_root(&mut self, i: usize, dev: i16);
    /// `pdevinit[]`'s length (no terminating entry).
    fn pdevs(&self) -> usize;
    /// `pdevnames[p]`.
    fn pdev_name(&self, p: usize) -> &'static [u8];
    /// `pdevinit[p].pdev_count`.
    fn pdev_count(&self, p: usize) -> i32;
    /// `pdevinit[p].pdev_count = n`: a negative count is a disabled pseudo-device.
    fn set_pdev_count(&mut self, p: usize, n: i32);
    /// `locnames[i]`, `None` past its end.
    fn locname(&self, i: usize) -> Option<&'static [u8]>;
    /// `locnamp[]`: runs of indices into `locnames[]`, each ended by `-1`.
    fn locnamp(&self) -> &[i16];
}

/// `config(8)`'s free slots at the end of `cfdata[]`, which `add` fills.
const NFREE: usize = 8;

/// The tables [`user_config`] edits: a copy of the machine's `ioconf.c` ([`Ioconf`]) with
/// `config(8)`'s free slots after the last row, and `change`'s working copy of a row's
/// locators. [`Self::freeze`] makes it the tables the kernel boots with. A locator or parent
/// vector stays the machine's own until a change gives the row a copy, kept for ever (the
/// C's `mallocarray`, never freed).
pub struct IoconfEdit {
    /// The tables copied, for what nobody edits: the locators' names and `nam2blk[]`.
    from: &'static Ioconf,
    /// `cfdata[]`, free slots included.
    cfdata: Vec<Cfdata>,
    /// `cfroots[]`.
    roots: Vec<i16>,
    /// `pdevinit[]`.
    pdevinit: Vec<Pdevinit>,
    /// `change`'s `lk`, between [`UkcTables::loc_copy_begin`] and
    /// [`UkcTables::loc_copy_end`].
    lk: Vec<i64>,
}

/// `v` with room for `more` others at its end; `None` without the memory.
fn copied<T: Clone>(v: &[T], more: usize) -> Option<Vec<T>> {
    let mut out = Vec::new();
    out.try_reserve_exact(v.len().checked_add(more)?).ok()?;
    out.extend_from_slice(v);
    Some(out)
}

impl IoconfEdit {
    /// A copy of `from` to edit; `None` without the memory for it.
    pub fn new(from: &'static Ioconf) -> Option<Self> {
        let mut cfdata = copied(from.cfdata, NFREE)?;
        cfdata.extend([const { Cfdata::free() }; NFREE]);
        Some(Self {
            from,
            cfdata,
            roots: copied(from.roots, 0)?,
            pdevinit: copied(from.pdevinit, 0)?,
            lk: Vec::new(),
        })
    }

    /// The tables as edited, for ever, without the slots left free: autoconfiguration's walks
    /// then end with the table, where the C's stop at the first entry without a driver.
    pub fn freeze(mut self) -> Ioconf {
        let used = self.cfdata.iter().position(|cf| cf.driver.is_none());
        self.cfdata.truncate(used.unwrap_or(self.cfdata.len()));
        Ioconf {
            cfdata: self.cfdata.leak(),
            roots: self.roots.leak(),
            pdevinit: self.pdevinit.leak(),
            ..*self.from
        }
    }
}

impl UkcTables for IoconfEdit {
    fn slots(&self) -> usize {
        self.cfdata.len()
    }

    fn is_free(&self, dev: usize) -> bool {
        self.cfdata[dev].driver.is_none()
    }

    /// Empty for a free slot, which has no driver to name.
    fn name(&self, dev: usize) -> &'static [u8] {
        self.cfdata[dev].driver.map_or(&[], DriverOps::name)
    }

    fn unit(&self, dev: usize) -> i16 {
        self.cfdata[dev].unit()
    }

    fn set_unit(&mut self, dev: usize, unit: i16) {
        self.cfdata[dev].set_unit(unit);
    }

    fn fstate(&self, dev: usize) -> i16 {
        self.cfdata[dev].fstate()
    }

    fn set_fstate(&mut self, dev: usize, fstate: i16) {
        self.cfdata[dev].set_fstate(fstate);
    }

    fn starunit1(&self, dev: usize) -> i16 {
        self.cfdata[dev].starunit1
    }

    fn set_starunit1(&mut self, dev: usize, unit: i16) {
        self.cfdata[dev].starunit1 = unit;
    }

    fn flags(&self, dev: usize) -> i32 {
        self.cfdata[dev].flags
    }

    fn set_flags(&mut self, dev: usize, flags: i32) {
        self.cfdata[dev].flags = flags;
    }

    fn loc(&self, dev: usize) -> &[i64] {
        self.cfdata[dev].loc
    }

    fn loc_copy_begin(&mut self, dev: usize) -> bool {
        match copied(self.cfdata[dev].loc, 0) {
            Some(lk) => {
                self.lk = lk;
                true
            }
            None => false,
        }
    }

    fn loc_copy_at(&self, k: usize) -> i64 {
        self.lk[k]
    }

    fn set_loc_copy_at(&mut self, k: usize, val: i64) {
        self.lk[k] = val;
    }

    /// The copy's exact capacity makes `leak` a hand-over that allocates nothing; an
    /// unchanged copy is dropped, the C's `free`.
    fn loc_copy_end(&mut self, dev: usize) {
        let lk = core::mem::take(&mut self.lk);
        if lk[..] != *self.cfdata[dev].loc {
            self.cfdata[dev].loc = lk.leak();
        }
    }

    fn parents(&self, dev: usize) -> &[i16] {
        self.cfdata[dev].parents
    }

    fn locnames_at(&self, dev: usize) -> i32 {
        self.cfdata[dev].locnames
    }

    fn slot_copy(&mut self, to: usize, from: usize) {
        self.cfdata[to] = self.cfdata[from].clone();
    }

    /// The C's one `pv[]` is a constant vector per attribute here: a renumbered copy of each
    /// vector that has an index at or above `from`, one per vector however many rows share
    /// it, all made before any row changes, so running out of memory changes nothing (the
    /// copies made so far are lost). The search for a vector already copied is linear in the
    /// copies made (the C has none to make): `add` is typed at the console.
    fn parents_shift(&mut self, last: usize, from: i16) -> bool {
        let mut fixed: Vec<(&'static [i16], &'static [i16])> = Vec::new();
        for cf in &self.cfdata[..=last] {
            let pv = cf.parents;
            if !pv.iter().any(|&p| p >= from) || fixed.iter().any(|(old, _)| ptr::eq(*old, pv)) {
                continue;
            }
            let (Ok(()), Some(mut copy)) = (fixed.try_reserve(1), copied(pv, 0)) else {
                return false;
            };
            for p in copy.iter_mut().filter(|p| **p >= from) {
                *p += 1;
            }
            fixed.push((pv, copy.leak()));
        }
        for cf in &mut self.cfdata[..=last] {
            if let Some((_, copy)) = fixed.iter().find(|(old, _)| ptr::eq(*old, cf.parents)) {
                cf.parents = copy;
            }
        }
        true
    }

    fn roots(&self) -> &[i16] {
        &self.roots
    }

    fn set_root(&mut self, i: usize, dev: i16) {
        self.roots[i] = dev;
    }

    fn pdevs(&self) -> usize {
        self.pdevinit.len()
    }

    fn pdev_name(&self, p: usize) -> &'static [u8] {
        self.pdevinit[p].name
    }

    fn pdev_count(&self, p: usize) -> i32 {
        self.pdevinit[p].count
    }

    fn set_pdev_count(&mut self, p: usize, n: i32) {
        self.pdevinit[p].count = n;
    }

    fn locname(&self, i: usize) -> Option<&'static [u8]> {
        self.from.locnames.get(i).copied()
    }

    fn locnamp(&self) -> &[i16] {
        self.from.locnamp
    }
}

/// What UKC reads from and prints on, and the debugger it enters.
pub trait UkcCons: GetsnCons {
    /// `printf`.
    fn printf(&mut self, args: fmt::Arguments<'_>);
    /// `cnpollc(on)`: the console polled for the session (on, then off, once each).
    fn cnpollc(&mut self, on: bool);
    /// `db_enter()`: the `ddb` command.
    fn db_enter(&mut self);
}

/// The byte at `i` of a command line, NUL past its end.
fn at(s: &[u8], i: usize) -> u8 {
    s.get(i).copied().unwrap_or(0)
}

/// The rest of `s` from `i`.
fn from(s: &[u8], i: usize) -> &[u8] {
    s.get(i..).unwrap_or(&[])
}

/// Skips blanks (space, tab, newline) from `i`.
fn skip_blanks(s: &[u8], mut i: usize) -> usize {
    while matches!(at(s, i), b' ' | b'\t' | b'\n') {
        i += 1;
    }
    i
}

/// The length of the word at the start of `s` (up to a blank or the end).
fn word_len(s: &[u8]) -> usize {
    let mut i = 0;
    while !matches!(at(s, i), b' ' | b'\t' | b'\n' | 0) {
        i += 1;
    }
    i
}

/// `strlen(a) == len && strncasecmp(a, b, len) == 0` with `a` a name of the tables.
fn name_is(name: &[u8], s: &[u8], len: usize) -> bool {
    name.len() == len && strncasecmp(s, name, len) == 0
}

/// `userconf_number(c, &val, limit)`: a number in C notation (`0x` hex, `0` octal, decimal),
/// optionally negative, ending at a blank or the end; `Err(-1)` for a bad digit, `Err(1)` for
/// a negative number beyond `limit`.
fn userconf_number(c: &[u8], limit: i64) -> Result<i64, i32> {
    let mut i = 0;
    let mut neg = false;
    let mut base: u64 = 10;
    let mut num: u64 = 0;

    if at(c, i) == b'-' {
        neg = true;
        i += 1;
    }
    if at(c, i) == b'0' {
        base = 8;
        i += 1;
        if matches!(at(c, i), b'x' | b'X') {
            base = 16;
            i += 1;
        }
    }
    while !matches!(at(c, i), b'\n' | b'\t' | b' ' | 0) {
        let cc = match at(c, i) {
            d @ b'0'..=b'9' => d - b'0',
            d @ b'a'..=b'f' => d - b'a' + 10,
            d @ b'A'..=b'F' => d - b'A' + 10,
            _ => return Err(-1),
        };
        if u64::from(cc) > base {
            return Err(-1);
        }
        num = num.wrapping_mul(base).wrapping_add(u64::from(cc));
        i += 1;
    }

    if neg && num > limit as u64 {
        return Err(1); // overflow
    }
    Ok(if neg {
        (num as i64).wrapping_neg()
    } else {
        num as i64
    })
}

/// `userconf_device(cmd, &len, &unit, &state)`: a device name with an optional unit or `*`,
/// alone on the line; its name's length, unit and the state it selects (`FSTATE_FOUND` for
/// a bare name, `FSTATE_STAR` for `name*`, `FSTATE_NOTFOUND` for `name0`).
fn userconf_device(cmd: &[u8]) -> Option<(usize, i16, i16)> {
    let mut u: i16 = 0;
    let mut s = FSTATE_FOUND;
    let mut i = 0;

    while at(cmd, i).is_ascii_lowercase() {
        i += 1;
    }
    let l = i;
    if at(cmd, i) == b'*' {
        s = FSTATE_STAR;
        i += 1;
    } else {
        while at(cmd, i).is_ascii_digit() {
            s = FSTATE_NOTFOUND;
            u = u
                .wrapping_mul(10)
                .wrapping_add(i16::from(at(cmd, i) - b'0'));
            i += 1;
        }
    }
    i = skip_blanks(cmd, i);

    (at(cmd, i) == 0).then_some((l, u, s))
}

impl<'a, C: UkcCons> Userconf<'a, C> {
    /// A session over `t`, talking on `cons`, with the C's initial values.
    pub fn new(t: &'a mut dyn UkcTables, cons: C) -> Self {
        Self {
            t,
            cons,
            base: 16,
            maxdev: -1,
            totdev: -1,
            maxlocnames: -1,
            cnt: -1,
            lines: 12,
            histlen: 0,
            histcur: 0,
            history: [0; USERCONF_HISTSZ],
        }
    }

    /// The console, given back.
    pub fn into_cons(self) -> C {
        self.cons
    }

    /// `userconf_history[0..userconf_histlen]`.
    pub fn history(&self) -> &[u8] {
        &self.history[..self.histlen]
    }

    /// `pdevnames_size`.
    fn pdevnames_size(&self) -> i64 {
        self.t.pdevs() as i64
    }

    /// `cfdata[dev]` is configured: not a free slot, and not past the table's end (where the
    /// C's walks would read the terminating free slot).
    fn configured(&self, dev: usize) -> bool {
        dev < self.t.slots() && !self.t.is_free(dev)
    }

    /// `locnames[i]`, `?` for an index outside it.
    fn locname(&self, i: i16) -> &'static [u8] {
        usize::try_from(i)
            .ok()
            .and_then(|i| self.t.locname(i))
            .unwrap_or(b"?")
    }

    /// `locnamp[cfdata[dev].cf_locnames + k]`, the `k`th locator name of `cfdata[dev]` as an
    /// index into `locnames[]`; `-1` at the end of its run (or of `locnamp[]`).
    fn locnamp_at(&self, dev: usize, k: usize) -> i16 {
        usize::try_from(self.t.locnames_at(dev))
            .ok()
            .and_then(|start| self.t.locnamp().get(start + k))
            .copied()
            .unwrap_or(-1)
    }

    /// The number of locators `cfdata[dev]` prints and edits: as many as both its run in
    /// `locnamp[]` and its `cf_loc` have.
    fn nlocs(&self, dev: usize) -> usize {
        let n = self.t.loc(dev).len();
        (0..n).find(|&k| self.locnamp_at(dev, k) == -1).unwrap_or(n)
    }

    /// `userconf_init()`: counts the used and free device slots and the locator names.
    fn userconf_init(&mut self) {
        let mut i = 0usize;
        while self.configured(i) {
            self.maxdev = i as i64;
            self.totdev = i as i64;
            let mut k = 0;
            loop {
                let ln = self.locnamp_at(i, k);
                if ln == -1 {
                    break;
                }
                if i64::from(ln) > self.maxlocnames {
                    self.maxlocnames = i64::from(ln);
                }
                k += 1;
            }
            crate::assert::kassert!(k == self.t.loc(i).len());
            i += 1;
        }

        while i < self.t.slots() && self.t.is_free(i) {
            self.totdev = i as i64;
            i += 1;
        }
        self.totdev -= 1;
    }

    /// `userconf_more()`: every `userconf_lines` lines while paging, waits for a key; true
    /// when it was `q`.
    fn userconf_more(&mut self) -> bool {
        let mut quit = false;
        let mut c = 0;

        if self.cnt != -1 {
            if i64::from(self.cnt) == self.lines {
                uc_printf!(self, "--- more ---");
                c = self.cons.cngetc();
                self.cnt = 0;
                uc_printf!(self, "\r            \r");
            }
            self.cnt += 1;
            if c == i32::from(b'q') || c == i32::from(b'Q') {
                quit = true;
            }
        }
        quit
    }

    /// `userconf_hist_cmd(cmd)`: starts a history record.
    fn userconf_hist_cmd(&mut self, cmd: u8) {
        self.histcur = self.histlen;
        if self.histcur < USERCONF_HISTSZ {
            self.history[self.histcur] = cmd;
            self.histcur += 1;
        }
    }

    /// `userconf_hist_int(val)`: appends ` <val>` to the record, if it fits.
    fn userconf_hist_int(&mut self, val: i64) {
        let mut buf = [0u8; USERCONF_BUFSZ];
        let n = snprintf(&mut buf, format_args!(" {val}"));
        let n = n.min(buf.len() - 1);
        if self.histcur + n < USERCONF_HISTSZ {
            self.history[self.histcur..self.histcur + n].copy_from_slice(&buf[..n]);
            self.histcur += n;
        }
    }

    /// `userconf_hist_eoc()`: ends the record.
    fn userconf_hist_eoc(&mut self) {
        if self.histcur < USERCONF_HISTSZ {
            self.history[self.histcur] = b'\n';
            self.histcur += 1;
            self.histlen = self.histcur;
        }
    }

    /// `userconf_pnum(val)`: small numbers in decimal, the rest in `userconf_base`.
    fn userconf_pnum(&mut self, val: i64) {
        if val > -2 && val < 16 {
            uc_printf!(self, "{val}");
            return;
        }
        match self.base {
            8 => uc_printf!(self, "0{:o}", val as u64),
            10 => uc_printf!(self, "{val}"),
            _ => uc_printf!(self, "0x{:x}", val as u64),
        }
    }

    /// `userconf_pdevnam(dev)`: the entry's name with its unit, `*` or `*FOUND*`.
    fn userconf_pdevnam(&mut self, dev: usize) {
        let (name, fstate, unit) = (self.t.name(dev), self.t.fstate(dev), self.t.unit(dev));
        uc_printf!(self, "{}", Str(name));
        match fstate {
            FSTATE_NOTFOUND | FSTATE_DNOTFOUND => uc_printf!(self, "{unit}"),
            FSTATE_FOUND => uc_printf!(self, "*FOUND*"),
            FSTATE_STAR | FSTATE_DSTAR => uc_printf!(self, "*"),
            _ => uc_printf!(self, "*UNKNOWN*"),
        }
    }

    /// `userconf_pdev(devno)`: one line about a device slot or a pseudo-device.
    fn userconf_pdev(&mut self, devno: i64) {
        if devno > self.maxdev && devno <= self.totdev {
            uc_printf!(self, "{devno:3} free slot (for add)\n");
            return;
        }

        if devno > self.totdev && devno <= self.totdev + self.pdevnames_size() {
            let p = (devno - self.totdev - 1) as usize;
            let (name, count) = (self.t.pdev_name(p), self.t.pdev_count(p));
            uc_printf!(
                self,
                "{devno:3} {} count {}",
                Str(name),
                count.unsigned_abs()
            );
            if count < 1 {
                uc_printf!(self, " disable");
            }
            uc_printf!(self, " (pseudo device)\n");
            return;
        }

        if devno > self.maxdev || devno < 0 {
            uc_printf!(self, "Unknown devno (max is {})\n", self.maxdev);
            return;
        }
        let dev = devno as usize;

        uc_printf!(self, "{devno:3} ");
        self.userconf_pdevnam(dev);
        uc_printf!(self, " at");
        let nparents = self.t.parents(dev).len();
        if nparents == 0 {
            uc_printf!(self, " root");
        }
        let mut c = b' ';
        for k in 0..nparents {
            let p = self.t.parents(dev)[k];
            uc_printf!(self, "{}", char::from(c));
            self.userconf_pdevnam(p as usize);
            c = b'|';
        }
        match self.t.fstate(dev) {
            FSTATE_NOTFOUND | FSTATE_FOUND | FSTATE_STAR => {}
            FSTATE_DNOTFOUND | FSTATE_DSTAR => uc_printf!(self, " disable"),
            _ => uc_printf!(self, " ???"),
        }
        for k in 0..self.nlocs(dev) {
            let name = self.locname(self.locnamp_at(dev, k));
            uc_printf!(self, " {} ", Str(name));
            let l = self.t.loc(dev)[k];
            self.userconf_pnum(l);
        }
        uc_printf!(self, " flags 0x{:x}\n", self.t.flags(dev) as u32);
    }

    /// `userconf_attr(cmd, &val)`: the index of the locator name the line starts with.
    fn userconf_attr(&self, cmd: &[u8]) -> Option<i64> {
        let l = word_len(cmd);
        let mut attr = None;
        for i in 0..=self.maxlocnames {
            if name_is(self.locname(i as i16), cmd, l) {
                attr = Some(i);
            }
        }
        attr
    }

    /// `userconf_modify(item, &val, limit)`: prompts `item [val] ?` until the answer is empty
    /// (keep) or a number.
    fn userconf_modify(&mut self, item: &[u8], val: &mut i64, limit: i64) {
        loop {
            uc_printf!(self, "{} [", Str(item));
            self.userconf_pnum(*val);
            uc_printf!(self, "] ? ");

            let mut argbuf = [0u8; USERCONF_BUFSZ];
            let n = getsn(&mut argbuf, &mut self.cons);
            let arg = &argbuf[..n];
            let c = skip_blanks(arg, 0);

            if at(arg, c) == 0 {
                return;
            }
            match userconf_number(from(arg, c), limit) {
                Ok(a) => {
                    *val = a;
                    return;
                }
                Err(_) => uc_printf!(self, "Unknown argument\n"),
            }
        }
    }

    /// Asks `change (y/n) ?` until the answer is one of them; true for yes.
    fn ask_change(&mut self) -> bool {
        loop {
            uc_printf!(self, "change (y/n) ?");
            let c = self.cons.cngetc();
            uc_printf!(self, "\n");
            match u8::try_from(c) {
                Ok(b'y' | b'Y') => return true,
                Ok(b'n' | b'N') => return false,
                _ => {}
            }
        }
    }

    /// `userconf_change(devno)`: edits a device's locators and flags, or a pseudo-device's
    /// count.
    fn userconf_change(&mut self, devno: i64) {
        if (0..=self.maxdev).contains(&devno) {
            let dev = devno as usize;
            self.userconf_pdev(devno);

            if self.ask_change() {
                // XXX add cmd 'c' <devno>
                self.userconf_hist_cmd(b'c');
                self.userconf_hist_int(devno);

                // The locators are constant: edit the owner's copy, made before the
                // questions and kept if anything changed.
                if !self.t.loc_copy_begin(dev) {
                    uc_printf!(self, "out of memory.\n");
                    return;
                }

                for k in 0..self.nlocs(dev) {
                    let item = self.locname(self.locnamp_at(dev, k));
                    let mut l = self.t.loc_copy_at(k);
                    self.userconf_modify(item, &mut l, LONG_MAX);
                    self.t.set_loc_copy_at(k, l);
                    // XXX add *l
                    self.userconf_hist_int(l);
                }
                let mut tmp = i64::from(self.t.flags(dev));
                self.userconf_modify(b"flags", &mut tmp, i64::from(INT_MAX));
                self.userconf_hist_int(tmp);
                self.t.set_flags(dev, tmp as i32);

                self.t.loc_copy_end(dev);

                uc_printf!(self, "{devno:3} ");
                self.userconf_pdevnam(dev);
                uc_printf!(self, " changed\n");
                self.userconf_pdev(devno);
            }
            return;
        }

        if devno > self.maxdev && devno <= self.totdev {
            uc_printf!(self, "{devno:3} can't change free slot\n");
            return;
        }

        if devno > self.totdev && devno <= self.totdev + self.pdevnames_size() {
            let p = (devno - self.totdev - 1) as usize;
            self.userconf_pdev(devno);
            if self.ask_change() {
                // XXX add cmd 'c' <devno>
                self.userconf_hist_cmd(b'c');
                self.userconf_hist_int(devno);

                let mut tmp = i64::from(self.t.pdev_count(p));
                self.userconf_modify(b"count", &mut tmp, i64::from(INT_MAX));
                self.userconf_hist_int(tmp);
                self.t.set_pdev_count(p, tmp as i32);

                uc_printf!(self, "{devno:3} {} changed\n", Str(self.t.pdev_name(p)));
                self.userconf_pdev(devno);

                // XXX add eoc
                self.userconf_hist_eoc();
            }
            return;
        }

        uc_printf!(
            self,
            "Unknown devno (max is {})\n",
            self.totdev + self.pdevnames_size()
        );
    }

    /// `userconf_disable(devno)`.
    fn userconf_disable(&mut self, devno: i64) {
        if (0..=self.maxdev).contains(&devno) {
            let dev = devno as usize;
            let mut done = false;
            match self.t.fstate(dev) {
                FSTATE_NOTFOUND => self.t.set_fstate(dev, FSTATE_DNOTFOUND),
                FSTATE_STAR => self.t.set_fstate(dev, FSTATE_DSTAR),
                FSTATE_DNOTFOUND | FSTATE_DSTAR => done = true,
                _ => uc_printf!(self, "Error unknown state\n"),
            }

            uc_printf!(self, "{devno:3} ");
            self.userconf_pdevnam(dev);
            if done {
                uc_printf!(self, " already");
            } else {
                // XXX add cmd 'd' <devno> eoc
                self.userconf_hist_cmd(b'd');
                self.userconf_hist_int(devno);
                self.userconf_hist_eoc();
            }
            uc_printf!(self, " disabled\n");
            return;
        }

        if devno > self.maxdev && devno <= self.totdev {
            uc_printf!(self, "{devno:3} can't disable free slot\n");
            return;
        }

        if devno > self.totdev && devno <= self.totdev + self.pdevnames_size() {
            let p = (devno - self.totdev - 1) as usize;
            uc_printf!(self, "{devno:3} {}", Str(self.t.pdev_name(p)));
            let count = self.t.pdev_count(p);
            if count < 1 {
                uc_printf!(self, " already ");
            } else {
                self.t.set_pdev_count(p, count.wrapping_neg());
                // XXX add cmd 'd' <devno> eoc
                self.userconf_hist_cmd(b'd');
                self.userconf_hist_int(devno);
                self.userconf_hist_eoc();
            }
            uc_printf!(self, " disabled\n");
            return;
        }

        uc_printf!(
            self,
            "Unknown devno (max is {})\n",
            self.totdev + self.pdevnames_size()
        );
    }

    /// `userconf_enable(devno)`.
    fn userconf_enable(&mut self, devno: i64) {
        if (0..=self.maxdev).contains(&devno) {
            let dev = devno as usize;
            let mut done = false;
            match self.t.fstate(dev) {
                FSTATE_DNOTFOUND => self.t.set_fstate(dev, FSTATE_NOTFOUND),
                FSTATE_DSTAR => self.t.set_fstate(dev, FSTATE_STAR),
                FSTATE_NOTFOUND | FSTATE_STAR => done = true,
                _ => uc_printf!(self, "Error unknown state\n"),
            }

            uc_printf!(self, "{devno:3} ");
            self.userconf_pdevnam(dev);
            if done {
                uc_printf!(self, " already");
            } else {
                // XXX add cmd 'e' <devno> eoc
                self.userconf_hist_cmd(b'e');
                self.userconf_hist_int(devno);
                self.userconf_hist_eoc();
            }
            uc_printf!(self, " enabled\n");
            return;
        }

        if devno > self.maxdev && devno <= self.totdev {
            uc_printf!(self, "{devno:3} can't enable free slot\n");
            return;
        }

        if devno > self.totdev && devno <= self.totdev + self.pdevnames_size() {
            let p = (devno - self.totdev - 1) as usize;
            uc_printf!(self, "{devno:3} {}", Str(self.t.pdev_name(p)));
            let count = self.t.pdev_count(p);
            if count > 0 {
                uc_printf!(self, " already");
            } else {
                self.t.set_pdev_count(p, count.wrapping_neg());
                // XXX add cmd 'e' <devno> eoc
                self.userconf_hist_cmd(b'e');
                self.userconf_hist_int(devno);
                self.userconf_hist_eoc();
            }
            uc_printf!(self, " enabled\n");
            return;
        }

        uc_printf!(
            self,
            "Unknown devno (max is {})\n",
            self.totdev + self.pdevnames_size()
        );
    }

    /// `userconf_help()`.
    fn userconf_help(&mut self) {
        uc_printf!(self, "command   args                description\n");
        for &(name, cmd) in USERCONF_CMDS {
            uc_printf!(self, "{}", Str(name));
            for _ in name.len()..10 {
                uc_printf!(self, " ");
            }
            let what = match cmd {
                b'L' => "[count]             number of lines before more",
                b'a' => "dev                 add a device",
                b'b' => "8|10|16             base on large numbers",
                b'c' => "devno|dev           change devices",
                b'D' => "                    enter ddb",
                b'd' => "attr val|devno|dev  disable devices",
                b'e' => "attr val|devno|dev  enable devices",
                b'f' => "devno|dev           find devices",
                b'h' => "                    this message",
                b'l' => "                    list configuration",
                b'q' => "                    leave UKC",
                b's' => "[attr [val]]        show attributes (or devices with an attribute)",
                b'v' => "                    toggle verbose booting",
                _ => "                    don't know",
            };
            uc_printf!(self, "{what}\n");
        }
    }

    /// `userconf_list()`: every slot and pseudo-device, a page at a time.
    fn userconf_list(&mut self) {
        self.cnt = 0;
        let mut i = 0;
        while i <= self.totdev + self.pdevnames_size() {
            if self.userconf_more() {
                break;
            }
            self.userconf_pdev(i);
            i += 1;
        }
        self.cnt = -1;
    }

    /// `userconf_show()`: the locator names.
    fn userconf_show(&mut self) {
        self.cnt = 0;
        let mut i = 0;
        while i <= self.maxlocnames {
            if self.userconf_more() {
                break;
            }
            let name = self.locname(i as i16);
            uc_printf!(self, "{}\n", Str(name));
            i += 1;
        }
        self.cnt = -1;
    }

    /// `userconf_common_attr_val(attr, val, routine)`: applies `routine` to every device with
    /// locator `attr` (equal to `val`, or any value when `None`, which shows them).
    fn userconf_common_attr_val(&mut self, attr: i64, val: Option<i64>, routine: u8) {
        self.cnt = 0;
        let mut quit = false;
        let mut i = 0;
        while i <= self.maxdev {
            let dev = i as usize;
            for k in 0..self.nlocs(dev) {
                if i64::from(self.locnamp_at(dev, k)) == attr {
                    match val {
                        None => {
                            quit = self.userconf_more();
                            self.userconf_pdev(i);
                        }
                        Some(v) if v == self.t.loc(dev)[k] => {
                            quit = self.userconf_more();
                            match routine {
                                UC_ENABLE => self.userconf_enable(i),
                                UC_DISABLE => self.userconf_disable(i),
                                UC_SHOW => self.userconf_pdev(i),
                                _ => {
                                    uc_printf!(self, "Unknown routine /{}/\n", char::from(routine));
                                }
                            }
                        }
                        Some(_) => {}
                    }
                }
                if quit {
                    break;
                }
            }
            if quit {
                break;
            }
            i += 1;
        }
        self.cnt = -1;
    }

    /// `userconf_show_attr(cmd)`: `show attr [val]`.
    fn userconf_show_attr(&mut self, cmd: &[u8]) {
        let l = word_len(cmd);
        let c = skip_blanks(cmd, l);
        let Some(attr) = self.userconf_attr(cmd) else {
            uc_printf!(self, "Unknown attribute\n");
            return;
        };

        if at(cmd, c) == 0 {
            self.userconf_common_attr_val(attr, None, UC_SHOW);
        } else {
            match userconf_number(from(cmd, c), i64::from(INT_MAX)) {
                Ok(a) => self.userconf_common_attr_val(attr, Some(a), UC_SHOW),
                Err(_) => uc_printf!(self, "Unknown argument\n"),
            }
        }
    }

    /// `userconf_common_dev(dev, len, unit, state, routine)`: applies `routine` to every
    /// entry named `dev[..len]` (any of them for `FSTATE_FOUND`, the starred ones for
    /// `FSTATE_STAR`, unit `unit` for `FSTATE_NOTFOUND`), then to the pseudo-device of that
    /// name.
    fn userconf_common_dev(&mut self, dev: &[u8], len: usize, unit: i16, state: i16, routine: u8) {
        if routine != UC_CHANGE {
            self.cnt = 0;
        }

        let mut i = 0usize;
        while self.configured(i) {
            let fstate = self.t.fstate(i);
            if name_is(self.t.name(i), dev, len)
                && (state == FSTATE_FOUND
                    || (state == FSTATE_STAR && (fstate == FSTATE_STAR || fstate == FSTATE_DSTAR))
                    || (state == FSTATE_NOTFOUND
                        && self.t.unit(i) == unit
                        && (fstate == FSTATE_NOTFOUND || fstate == FSTATE_DNOTFOUND)))
            {
                if self.userconf_more() {
                    break;
                }
                match routine {
                    UC_CHANGE => self.userconf_change(i as i64),
                    UC_ENABLE => self.userconf_enable(i as i64),
                    UC_DISABLE => self.userconf_disable(i as i64),
                    UC_FIND => self.userconf_pdev(i as i64),
                    _ => uc_printf!(self, "Unknown routine /{}/\n", char::from(routine)),
                }
            }
            i += 1;
        }

        for i in 0..self.t.pdevs() {
            if strncasecmp(dev, self.t.pdev_name(i), len) == 0 && state == FSTATE_FOUND {
                let devno = self.totdev + 1 + i as i64;
                match routine {
                    UC_CHANGE => self.userconf_change(devno),
                    UC_ENABLE => self.userconf_enable(devno),
                    UC_DISABLE => self.userconf_disable(devno),
                    UC_FIND => self.userconf_pdev(devno),
                    _ => uc_printf!(self, "Unknown pseudo routine /{}/\n", char::from(routine)),
                }
            }
        }

        if routine != UC_CHANGE {
            self.cnt = -1;
        }
    }

    /// `userconf_common_attr(cmd, attr, routine)`: `enable`/`disable attr val`.
    fn userconf_common_attr(&mut self, cmd: &[u8], attr: i64, routine: u8) {
        let c = skip_blanks(cmd, word_len(cmd));

        if at(cmd, c) == 0 {
            uc_printf!(self, "Value missing for attribute\n");
            return;
        }

        match userconf_number(from(cmd, c), i64::from(INT_MAX)) {
            Ok(a) => self.userconf_common_attr_val(attr, Some(a), routine),
            Err(_) => uc_printf!(self, "Unknown argument\n"),
        }
    }

    /// `userconf_add_read(prompt, field, dev, len, &val)`: asks for a device number (`?`
    /// lists the candidates, `q` or an empty answer gives up, `None`); for `field` `a` it
    /// must be a `dev`.
    fn userconf_add_read(
        &mut self,
        prompt: &str,
        field: u8,
        dev: &[u8],
        len: usize,
    ) -> Option<i64> {
        loop {
            uc_printf!(self, "{prompt} ? ");

            let mut argbuf = [0u8; USERCONF_BUFSZ];
            let n = getsn(&mut argbuf, &mut self.cons);
            let arg = &argbuf[..n];
            let c = skip_blanks(arg, 0);

            if at(arg, c) == 0 {
                return None;
            }
            if let Ok(a) = userconf_number(from(arg, c), i64::from(INT_MAX)) {
                if a > self.maxdev || a < 0 {
                    uc_printf!(self, "Unknown devno (max is {})\n", self.maxdev);
                } else if strncasecmp(dev, self.t.name(a as usize), len) != 0 && field == b'a' {
                    uc_printf!(self, "Not same device type\n");
                } else {
                    return Some(a);
                }
            } else if at(arg, c) == b'?' {
                self.userconf_common_dev(dev, len, 0, FSTATE_FOUND, UC_FIND);
            } else if matches!(at(arg, c), b'q' | b'Q') {
                return None;
            } else {
                uc_printf!(self, "Unknown argument\n");
            }
        }
    }

    /// `userconf_add(dev, len, unit, state)`: clones an entry of the same driver as unit
    /// `unit` (or starred) into the slot before another entry, renumbering what follows.
    fn userconf_add(&mut self, dev: &[u8], len: usize, unit: i16, state: i16) {
        if self.maxdev == self.totdev {
            uc_printf!(self, "No more space for new devices.\n");
            return;
        }

        if state == FSTATE_FOUND {
            uc_printf!(self, "Device not complete number or * is missing\n");
            return;
        }

        let mut found = false;
        let mut i = 0;
        while self.configured(i) {
            if name_is(self.t.name(i), dev, len) {
                found = true;
            }
            i += 1;
        }
        if !found {
            uc_printf!(self, "No device of this type exists.\n");
            return;
        }

        let Some(orig) = self.userconf_add_read("Clone Device (DevNo, 'q' or '?')", b'a', dev, len)
        else {
            return;
        };
        let Some(val) =
            self.userconf_add_read("Insert before Device (DevNo, 'q' or '?')", b'i', dev, len)
        else {
            return;
        };

        // Fix indexes in pv, first: the owner renumbers copies of the constant vectors, so
        // running out of memory changes nothing. The clone, copied below from `orig`, gets
        // the renumbered vector, as the C's `new` shares the `pv[]` it fixes.
        let maxdev = self.maxdev as usize;
        let val_ = val as usize;
        if !self.t.parents_shift(maxdev, val as i16) {
            uc_printf!(self, "out of memory.\n");
            return;
        }

        // XXX add cmd 'a' <orig> <val> eoc
        self.userconf_hist_cmd(b'a');
        self.userconf_hist_int(orig);
        self.userconf_hist_int(i64::from(unit));
        self.userconf_hist_int(i64::from(state));
        self.userconf_hist_int(val);
        self.userconf_hist_eoc();

        // Insert the new record: every entry from `val` on one slot up, over the free slot
        // after the last; then the clone of `orig` (moved up if it was among them) in `val`.
        for i in (val_..=maxdev).rev() {
            self.t.slot_copy(i + 1, i);
        }
        let orig_ = (if orig >= val { orig + 1 } else { orig }) as usize;
        self.t.slot_copy(val_, orig_);
        self.t.set_unit(val_, unit);
        self.t.set_fstate(val_, state);

        // Fix indexes in cfroots
        for r in 0..self.t.roots().len() {
            let root = self.t.roots()[r];
            if root != -1 && i64::from(root) >= val {
                self.t.set_root(r, root + 1);
            }
        }

        self.maxdev += 1;

        // Find max unit number of the device type
        let mut max_unit: i16 = -1;
        let mut i = 0;
        while self.configured(i) {
            if name_is(self.t.name(i), dev, len)
                && matches!(self.t.fstate(i), FSTATE_NOTFOUND | FSTATE_DNOTFOUND)
            {
                max_unit = max_unit.max(self.t.unit(i));
            }
            i += 1;
        }

        // For all * entries set unit number to max+1, and update cf_starunit1 if necessary.
        // (The C counts `star_unit` in a second walk, the same as `max_unit`.)
        max_unit += 1;
        let star_unit = max_unit;
        let mut i = 0;
        while self.configured(i) {
            if name_is(self.t.name(i), dev, len)
                && matches!(self.t.fstate(i), FSTATE_STAR | FSTATE_DSTAR)
            {
                self.t.set_unit(i, max_unit);
                if self.t.starunit1(i) < star_unit {
                    self.t.set_starunit1(i, star_unit);
                }
            }
            i += 1;
        }
        self.userconf_pdev(val);
    }

    /// `userconf_parse(cmd)`: runs one command line; true for `quit`.
    pub fn userconf_parse(&mut self, cmd: &[u8]) -> bool {
        let v = skip_blanks(cmd, 0).min(cmd.len());
        let word = from(cmd, v);
        let i = word_len(word);

        let mut k = None;
        for &(name, letter) in USERCONF_CMDS {
            if name_is(name, word, i) {
                k = Some(letter);
            }
        }

        let c = from(word, skip_blanks(word, i));
        let none = at(c, 0) == 0;

        let Some(k) = k else {
            if at(word, 0) != b'\n' {
                uc_printf!(self, "Unknown command, try help\n");
            }
            return false;
        };
        match k {
            b'L' => {
                if none {
                    uc_printf!(self, "Argument expected\n");
                } else if let Ok(a) = userconf_number(c, i64::from(INT_MAX)) {
                    self.lines = a;
                } else {
                    uc_printf!(self, "Unknown argument\n");
                }
            }
            b'a' => {
                if none {
                    uc_printf!(self, "Dev expected\n");
                } else if let Some((len, unit, state)) = userconf_device(c) {
                    self.userconf_add(c, len, unit, state);
                } else {
                    uc_printf!(self, "Unknown argument\n");
                }
            }
            b'b' => {
                if none {
                    uc_printf!(self, "8|10|16 expected\n");
                } else if let Ok(a) = userconf_number(c, i64::from(INT_MAX)) {
                    if a == 8 || a == 10 || a == 16 {
                        self.base = a;
                    } else {
                        uc_printf!(self, "8|10|16 expected\n");
                    }
                } else {
                    uc_printf!(self, "Unknown argument\n");
                }
            }
            b'c' => {
                if none {
                    uc_printf!(self, "DevNo or Dev expected\n");
                } else if let Ok(a) = userconf_number(c, i64::from(INT_MAX)) {
                    self.userconf_change(a);
                } else if let Some((len, unit, state)) = userconf_device(c) {
                    self.userconf_common_dev(c, len, unit, state, UC_CHANGE);
                } else {
                    uc_printf!(self, "Unknown argument\n");
                }
            }
            b'D' => self.cons.db_enter(),
            b'd' | b'e' => {
                let (routine, one): (u8, fn(&mut Self, i64)) = if k == b'd' {
                    (UC_DISABLE, Self::userconf_disable)
                } else {
                    (UC_ENABLE, Self::userconf_enable)
                };
                if none {
                    uc_printf!(self, "Attr, DevNo or Dev expected\n");
                } else if let Some(a) = self.userconf_attr(c) {
                    self.userconf_common_attr(c, a, routine);
                } else if let Ok(a) = userconf_number(c, i64::from(INT_MAX)) {
                    one(self, a);
                } else if let Some((len, unit, state)) = userconf_device(c) {
                    self.userconf_common_dev(c, len, unit, state, routine);
                } else {
                    uc_printf!(self, "Unknown argument\n");
                }
            }
            b'f' => {
                if none {
                    uc_printf!(self, "DevNo or Dev expected\n");
                } else if let Ok(a) = userconf_number(c, i64::from(INT_MAX)) {
                    self.userconf_pdev(a);
                } else if let Some((len, unit, state)) = userconf_device(c) {
                    self.userconf_common_dev(c, len, unit, state, UC_FIND);
                } else {
                    uc_printf!(self, "Unknown argument\n");
                }
            }
            b'h' => self.userconf_help(),
            b'l' => {
                if none {
                    self.userconf_list();
                } else {
                    uc_printf!(self, "Unknown argument\n");
                }
            }
            b'q' => {
                // XXX add cmd 'q' eoc
                self.userconf_hist_cmd(b'q');
                self.userconf_hist_eoc();
                return true;
            }
            b's' => {
                if none {
                    self.userconf_show();
                } else {
                    self.userconf_show_attr(c);
                }
            }
            b'v' => {
                let verbose = AUTOCONF_VERBOSE.load(Ordering::Relaxed) == 0;
                AUTOCONF_VERBOSE.store(i32::from(verbose), Ordering::Relaxed);
                uc_printf!(
                    self,
                    "autoconf verbose {}abled\n",
                    if verbose { "en" } else { "dis" }
                );
            }
            _ => uc_printf!(self, "Unknown command\n"),
        }
        false
    }

    /// `user_config()`'s body: the `UKC>` loop until `quit`, the console polled meanwhile.
    pub fn run(&mut self) {
        self.userconf_init();
        uc_printf!(self, "User Kernel Config\n");

        self.cons.cnpollc(true);
        loop {
            uc_printf!(self, "UKC> ");
            let mut cmdbuf = [0u8; USERCONF_BUFSZ];
            let n = getsn(&mut cmdbuf, &mut self.cons);
            if n > 0 && self.userconf_parse(&cmdbuf[..n]) {
                break;
            }
        }
        self.cons.cnpollc(false);

        uc_printf!(self, "Continuing...\n");
    }
}

impl GetsnCons for Cons {
    fn cngetc(&mut self) -> i32 {
        hal::cons::cngetc()
    }

    fn cnputs(&mut self, s: &[u8]) {
        printf(format_args!("{}", Str(s)));
    }
}

impl UkcCons for Cons {
    fn printf(&mut self, args: fmt::Arguments<'_>) {
        printf(args);
    }

    fn cnpollc(&mut self, on: bool) {
        hal::cons::cnpollc(on);
    }

    fn db_enter(&mut self) {
        db_enter();
    }
}

/// `user_config()`: the `UKC>` prompt on the console, from `cpu_startup` when the kernel was
/// booted with `-c`, over the tables `t`.
pub fn user_config(t: &mut dyn UkcTables) {
    Userconf::new(t, Cons).run();
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // LZ's eleven tests over a fake `ioconf.c` (the expectations as LZ's), and the shape's
    // own: the console's polling and ddb, `add`'s renumbering, `change`'s copy, no memory.

    use std::string::String;

    use super::*;
    use crate::dev::machine::mainbus::MAINBUS;
    use crate::dev::pv::viornd::VIORND;

    /// One `cfdata[]` entry of the fake tables.
    #[derive(Clone, Debug, PartialEq)]
    struct Row {
        name: &'static [u8],
        free: bool,
        unit: i16,
        fstate: i16,
        loc: Vec<i64>,
        flags: i32,
        parents: Vec<i16>,
        locnames: i32,
        starunit1: i16,
    }

    fn row(
        name: &'static [u8],
        unit: i16,
        fstate: i16,
        loc: &[i64],
        parents: &[i16],
        locnames: i32,
    ) -> Row {
        Row {
            name,
            free: false,
            unit,
            fstate,
            loc: loc.to_vec(),
            flags: 0,
            parents: parents.to_vec(),
            locnames,
            starunit1: 0,
        }
    }

    fn free() -> Row {
        Row {
            name: b"",
            free: true,
            unit: 0,
            fstate: 0,
            loc: Vec::new(),
            flags: 0,
            parents: Vec::new(),
            locnames: 0,
            starunit1: 0,
        }
    }

    static LOCNAMES: [&[u8]; 5] = [b"bus", b"port", b"irq", b"dev", b"function"];
    static LOCNAMP: [i16; 9] = [-1, 0, -1, 1, 2, -1, 3, 4, -1];
    static PDEVNAMES: [&[u8]; 2] = [b"pty", b"loop"];

    /// The fake tables, with `change`'s working copy, a count of the copies kept as an
    /// entry's locators and a switch that makes `loc_copy_begin` and `parents_shift` fail.
    #[derive(Clone, Debug, PartialEq)]
    struct Fake {
        cf: Vec<Row>,
        roots: Vec<i16>,
        pdev: Vec<i32>,
        lk: Option<Vec<i64>>,
        kept: usize,
        no_memory: bool,
    }

    impl UkcTables for Fake {
        fn slots(&self) -> usize {
            self.cf.len()
        }
        fn is_free(&self, dev: usize) -> bool {
            self.cf[dev].free
        }
        fn name(&self, dev: usize) -> &'static [u8] {
            self.cf[dev].name
        }
        fn unit(&self, dev: usize) -> i16 {
            self.cf[dev].unit
        }
        fn set_unit(&mut self, dev: usize, unit: i16) {
            self.cf[dev].unit = unit;
        }
        fn fstate(&self, dev: usize) -> i16 {
            self.cf[dev].fstate
        }
        fn set_fstate(&mut self, dev: usize, fstate: i16) {
            self.cf[dev].fstate = fstate;
        }
        fn starunit1(&self, dev: usize) -> i16 {
            self.cf[dev].starunit1
        }
        fn set_starunit1(&mut self, dev: usize, unit: i16) {
            self.cf[dev].starunit1 = unit;
        }
        fn flags(&self, dev: usize) -> i32 {
            self.cf[dev].flags
        }
        fn set_flags(&mut self, dev: usize, flags: i32) {
            self.cf[dev].flags = flags;
        }
        fn loc(&self, dev: usize) -> &[i64] {
            &self.cf[dev].loc
        }
        fn loc_copy_begin(&mut self, dev: usize) -> bool {
            assert!(self.lk.is_none(), "one copy at a time");
            if self.no_memory {
                return false;
            }
            self.lk = Some(self.cf[dev].loc.clone());
            true
        }
        fn loc_copy_at(&self, k: usize) -> i64 {
            self.lk.as_ref().unwrap()[k]
        }
        fn set_loc_copy_at(&mut self, k: usize, val: i64) {
            self.lk.as_mut().unwrap()[k] = val;
        }
        fn loc_copy_end(&mut self, dev: usize) {
            let lk = self.lk.take().unwrap();
            if lk != self.cf[dev].loc {
                self.cf[dev].loc = lk;
                self.kept += 1;
            }
        }
        fn parents(&self, dev: usize) -> &[i16] {
            &self.cf[dev].parents
        }
        fn locnames_at(&self, dev: usize) -> i32 {
            self.cf[dev].locnames
        }
        fn slot_copy(&mut self, to: usize, from: usize) {
            self.cf[to] = self.cf[from].clone();
        }
        fn parents_shift(&mut self, last: usize, from: i16) -> bool {
            if self.no_memory {
                return false;
            }
            for r in &mut self.cf[..=last] {
                for p in &mut r.parents {
                    if *p >= from {
                        *p += 1;
                    }
                }
            }
            true
        }
        fn roots(&self) -> &[i16] {
            &self.roots
        }
        fn set_root(&mut self, i: usize, dev: i16) {
            self.roots[i] = dev;
        }
        fn pdevs(&self) -> usize {
            self.pdev.len()
        }
        fn pdev_name(&self, p: usize) -> &'static [u8] {
            PDEVNAMES[p]
        }
        fn pdev_count(&self, p: usize) -> i32 {
            self.pdev[p]
        }
        fn set_pdev_count(&mut self, p: usize, n: i32) {
            self.pdev[p] = n;
        }
        fn locname(&self, i: usize) -> Option<&'static [u8]> {
            LOCNAMES.get(i).copied()
        }
        fn locnamp(&self) -> &[i16] {
            &LOCNAMP
        }
    }

    /// mainbus0 at root; pci* at mainbus0; com0 and com1 (disabled) at mainbus0 with `port`
    /// and `irq`; vio* at pci*; eight free slots; pty and loop.
    fn table() -> Fake {
        let mut cf = std::vec![
            row(b"mainbus", 0, FSTATE_NOTFOUND, &[], &[], 0),
            row(b"pci", 0, FSTATE_STAR, &[-1], &[0], 1),
            row(b"com", 0, FSTATE_NOTFOUND, &[0x3f8, 4], &[0], 3),
            row(b"com", 1, FSTATE_DNOTFOUND, &[0x2f8, 3], &[0], 3),
            row(b"vio", 0, FSTATE_STAR, &[-1, -1], &[1], 6),
        ];
        cf.extend((0..8).map(|_| free()));
        Fake {
            cf,
            roots: std::vec![0],
            pdev: std::vec![16, 1],
            lk: None,
            kept: 0,
            no_memory: false,
        }
    }

    /// The keys typed, what was printed, and the console's polling and ddb calls.
    struct Script {
        keys: Vec<u8>,
        next: usize,
        out: String,
        polls: Vec<bool>,
        ddb: usize,
    }

    impl GetsnCons for Script {
        fn cngetc(&mut self) -> i32 {
            let k = self.keys[self.next];
            self.next += 1;
            i32::from(k)
        }

        fn cnputs(&mut self, s: &[u8]) {
            self.out.push_str(core::str::from_utf8(s).unwrap());
        }
    }

    impl UkcCons for Script {
        fn printf(&mut self, args: fmt::Arguments<'_>) {
            use core::fmt::Write;
            self.out.write_fmt(args).unwrap();
        }

        fn cnpollc(&mut self, on: bool) {
            self.polls.push(on);
        }

        fn db_enter(&mut self) {
            self.ddb += 1;
        }
    }

    /// Runs a session on `keys` over `t`; returns what it printed, the history and the
    /// console.
    fn session(keys: &str, t: &mut dyn UkcTables) -> (String, Vec<u8>, Script) {
        let cons = Script {
            keys: keys.as_bytes().to_vec(),
            next: 0,
            out: String::new(),
            polls: Vec::new(),
            ddb: 0,
        };
        let mut uc = Userconf::new(t, cons);
        uc.run();
        let hist = uc.history().to_vec();
        let cons = uc.into_cons();
        assert_eq!(cons.next, cons.keys.len(), "every key read");
        (cons.out.clone(), hist, cons)
    }

    fn run(keys: &str) -> (String, Fake, Vec<u8>) {
        let mut t = table();
        let (out, hist, _) = session(keys, &mut t);
        (out, t, hist)
    }

    #[test]
    fn find_and_disable_a_device_by_name() {
        let (out, t, hist) = run("find vio\rdisable vio\rquit\r");
        assert!(out.starts_with("User Kernel Config\nUKC> find vio\n"));
        assert!(out.contains("  4 vio* at pci* dev -1 function -1 flags 0x0\n"));
        assert!(out.contains("UKC> disable vio\n  4 vio* disabled\n"));
        assert!(out.ends_with("UKC> quit\nContinuing...\n"));
        assert_eq!(t.cf[4].fstate, FSTATE_DSTAR);
        assert_eq!(hist, b"d 4\nq\n");
    }

    #[test]
    fn list_pages_and_shows_free_slots_and_pseudo_devices() {
        // 5 entries, 7 free slots (the eighth stays the end), 2 pseudo-devices: 14 lines,
        // a `--- more ---` after 12, answered with a space.
        let (out, ..) = run("list\r quit\r");
        assert!(out.contains("  0 mainbus0 at root flags 0x0\n"));
        assert!(out.contains("  1 pci* at mainbus0 bus -1 flags 0x0\n"));
        assert!(out.contains("  2 com0 at mainbus0 port 0x3f8 irq 4 flags 0x0\n"));
        assert!(out.contains("  3 com1 at mainbus0 disable port 0x2f8 irq 3 flags 0x0\n"));
        assert!(out.contains("  5 free slot (for add)\n"));
        assert!(out.contains(" 11 free slot (for add)\n"));
        assert!(!out.contains(" 12 free slot"));
        assert!(out.contains("--- more ---\r            \r"));
        assert!(out.contains(" 12 pty count 16 (pseudo device)\n"));
        assert!(out.contains(" 13 loop count 1 (pseudo device)\n"));
    }

    #[test]
    fn enable_and_disable_by_locator_and_number() {
        let (out, t, _) = run("disable irq 4\renable port 0x2f8\rdisable 2\renable 7\rquit\r");
        assert!(out.contains("UKC> disable irq 4\n  2 com0 disabled\n"));
        assert!(out.contains("UKC> enable port 0x2f8\n  3 com1 enabled\n"));
        assert!(out.contains("UKC> disable 2\n  2 com0 already disabled\n"));
        assert!(out.contains("UKC> enable 7\n  7 can't enable free slot\n"));
        assert_eq!(t.cf[2].fstate, FSTATE_DNOTFOUND);
        assert_eq!(t.cf[3].fstate, FSTATE_NOTFOUND);
    }

    #[test]
    fn units_and_stars_select_entries() {
        let (out, t, _) = run("disable com1\rdisable com0\rfind com\rfind 99\rquit\r");
        assert!(out.contains("UKC> disable com1\n  3 com1 already disabled\n"));
        assert!(out.contains("UKC> disable com0\n  2 com0 disabled\n"));
        assert!(out.contains("  2 com0 at mainbus0 disable port 0x3f8 irq 4 flags 0x0\n"));
        assert!(out.contains("UKC> find 99\nUnknown devno (max is 4)\n"));
        assert_eq!(t.cf[2].fstate, FSTATE_DNOTFOUND);
    }

    #[test]
    fn pseudo_devices_are_disabled_by_a_negative_count() {
        let (out, t, hist) = run("disable pty\rfind pty\renable 12\rdisable loop\rquit\r");
        assert!(out.contains("UKC> disable pty\n 12 pty disabled\n"));
        assert!(out.contains(" 12 pty count 16 disable (pseudo device)\n"));
        assert!(out.contains("UKC> enable 12\n 12 pty enabled\n"));
        assert!(out.contains("UKC> disable loop\n 13 loop disabled\n"));
        assert_eq!(t.pdev, [16, -1]);
        assert_eq!(hist, b"d 12\ne 12\nd 13\nq\n");
    }

    #[test]
    fn change_edits_a_copy_of_the_locators_and_the_flags() {
        let (out, t, _) = run("change 2\rxy0x3e8\r\r1\rchange com0\rn quit\r");
        assert!(out.contains("change (y/n) ?\n"));
        assert!(out.contains("port [0x3f8] ? 0x3e8\nirq [4] ? \nflags [0] ? 1\n"));
        assert!(
            out.contains("  2 com0 changed\n  2 com0 at mainbus0 port 0x3e8 irq 4 flags 0x1\n")
        );
        assert_eq!(t.cf[2].loc, [0x3e8, 4]);
        assert_eq!(t.cf[2].flags, 1);
        assert_eq!((t.kept, t.lk.as_ref()), (1, None));
    }

    #[test]
    fn change_keeps_the_locators_when_nothing_changed() {
        // No locator edited: the copy is freed, not kept; the flags are stored.
        let (_, t, _) = run("change 2\ry\r\r5\rquit\r");
        assert_eq!((t.kept, t.lk.as_ref()), (0, None));
        assert_eq!(t.cf[2].loc, [0x3f8, 4]);
        assert_eq!(t.cf[2].flags, 5);
    }

    #[test]
    fn change_without_memory_for_the_copy_asks_nothing_and_changes_nothing() {
        let mut t = table();
        t.no_memory = true;
        let before = t.clone();
        let (out, hist, _) = session("change 2\ryquit\r", &mut t);
        assert!(out.contains("change (y/n) ?\nout of memory.\nUKC> "));
        assert!(!out.contains("port ["));
        assert_eq!(t, before);
        // A device's `change` record is never ended (the C's): `quit`'s takes its place.
        assert_eq!(hist, b"q\n");
    }

    #[test]
    fn add_inserts_a_clone_and_renumbers_parents_and_roots() {
        let mut t = table();
        t.roots = std::vec![0, 3];
        let before = t.clone();
        let (out, hist, _) = session("add vio1\r?\r4\r1\rfind vio\rquit\r", &mut t);
        // `?` lists the candidates.
        assert!(out.contains("Clone Device (DevNo, 'q' or '?') ? ?\n  4 vio* at pci* dev -1"));
        assert!(out.contains("Insert before Device (DevNo, 'q' or '?') ? 1\n"));
        assert!(out.contains("  1 vio1 at pci* dev -1 function -1 flags 0x0\n"));
        assert!(out.contains("  5 vio* at pci* dev -1 function -1 flags 0x0\n"));
        assert_eq!(t.cf[1].name, b"vio");
        assert_eq!(t.cf[2].name, b"pci");
        assert_eq!(t.cf[1].parents, [2]);
        assert_eq!(t.cf[5].parents, [2]);
        assert_eq!(t.cf[3].parents, [0]);
        assert_eq!(t.roots, [0, 4]);
        assert_eq!((t.cf[5].unit, t.cf[5].starunit1), (2, 2));
        assert!(!t.cf[5].free && t.cf[6].free);
        assert_eq!(hist, b"a 4 1 0 1\nq\n");

        // Every other entry is the one it was, one slot up from 1 on, with only its parents
        // at or above 1 bumped; the clone is vio*'s entry with the unit and state asked for;
        // the starred vio's unit and `cf_starunit1` move past it.
        let mut want = before.cf.clone();
        let mut clone = want[4].clone();
        clone.unit = 1;
        clone.fstate = FSTATE_NOTFOUND;
        want.insert(1, clone);
        want.pop();
        for r in &mut want {
            for p in &mut r.parents {
                if *p >= 1 {
                    *p += 1;
                }
            }
        }
        want[5].unit = 2;
        want[5].starunit1 = 2;
        assert_eq!(t.cf, want);
        assert_eq!(t.pdev, before.pdev);
    }

    #[test]
    fn add_without_memory_for_the_parents_changes_nothing() {
        let mut t = table();
        t.no_memory = true;
        let before = t.clone();
        let (out, hist, _) = session("add vio1\r4\r1\rquit\r", &mut t);
        assert!(out.contains("Insert before Device (DevNo, 'q' or '?') ? 1\nout of memory.\n"));
        assert_eq!(t, before);
        assert_eq!(hist, b"q\n");
    }

    #[test]
    fn add_refuses_what_it_cannot_do() {
        let (out, t, _) = run("add vio\radd foo0\radd vio1\rq\rquit\r");
        assert!(out.contains("UKC> add vio\nDevice not complete number or * is missing\n"));
        assert!(out.contains("UKC> add foo0\nNo device of this type exists.\n"));
        assert!(t.cf[5].free);

        // Seven adds fill the seven usable slots.
        let keys = "add vio1\r4\r4\r".repeat(7) + "add vio1\rquit\r";
        let (out, t, _) = run(&keys);
        assert!(out.contains("No more space for new devices.\n"));
        assert!(!t.cf[11].free && t.cf[12].free);
    }

    #[test]
    fn show_help_base_and_errors() {
        let (out, ..) =
            run("show\rshow irq\rshow irq 3\rbase 10\rfind 2\rbase 7\rlines\rfoo\rhelp\rquit\r");
        assert!(out.contains("UKC> show\nbus\nport\nirq\ndev\nfunction\n"));
        assert!(
            out.contains(
                "UKC> show irq\n  2 com0 at mainbus0 port 0x3f8 irq 4 flags 0x0\n  3 com1"
            )
        );
        assert!(out.contains("UKC> show irq 3\n  3 com1 at mainbus0 disable port 0x2f8 irq 3"));
        assert!(out.contains("UKC> find 2\n  2 com0 at mainbus0 port 1016 irq 4 flags 0x0\n"));
        assert!(out.contains("UKC> base 7\n8|10|16 expected\n"));
        assert!(out.contains("UKC> lines\nArgument expected\n"));
        assert!(out.contains("UKC> foo\nUnknown command, try help\n"));
        assert!(out.contains("command   args                description\n"));
        assert!(out.contains("disable   attr val|devno|dev  disable devices\n"));
        assert!(out.contains(&std::format!("?{}this message\n", " ".repeat(29))));
    }

    #[test]
    fn ddb_enters_the_debugger_and_the_console_is_polled_for_the_session() {
        let mut t = table();
        let (out, _, cons) = session("ddb\rquit\r", &mut t);
        assert_eq!(cons.ddb, 1);
        assert_eq!(cons.polls, [true, false]);
        assert!(out.starts_with("User Kernel Config\nUKC> ddb\nUKC> quit\n"));
    }

    #[test]
    fn numbers_and_device_names_parse_as_in_c() {
        assert_eq!(userconf_number(b"0x10", i64::from(INT_MAX)), Ok(16));
        assert_eq!(userconf_number(b"010", i64::from(INT_MAX)), Ok(8));
        assert_eq!(userconf_number(b"-5 x", i64::from(INT_MAX)), Ok(-5));
        assert_eq!(userconf_number(b"08", i64::from(INT_MAX)), Ok(8)); // the C's `cc > base`
        assert_eq!(userconf_number(b"1g", i64::from(INT_MAX)), Err(-1));
        assert_eq!(userconf_number(b"-0x80000000", i64::from(INT_MAX)), Err(1));
        assert_eq!(userconf_number(b"", i64::from(INT_MAX)), Ok(0));
        assert_eq!(userconf_device(b"com0"), Some((3, 0, FSTATE_NOTFOUND)));
        assert_eq!(userconf_device(b"com12 "), Some((3, 12, FSTATE_NOTFOUND)));
        assert_eq!(userconf_device(b"vio*"), Some((3, 0, FSTATE_STAR)));
        assert_eq!(userconf_device(b"vio"), Some((3, 0, FSTATE_FOUND)));
        assert_eq!(userconf_device(b"vio x"), None);
    }

    // The kernel's own tables: what the editor writes is what autoconfiguration reads.

    static SHARED: [i16; 2] = [0, 1];
    /// mainbus0, vio* and vio0, the last two sharing one parent vector.
    static ROWS: [Cfdata; 3] = [
        Cfdata::new(&MAINBUS, 0, FSTATE_NOTFOUND, &[], 0, &[], 0, 0),
        Cfdata::new(&VIORND, 0, FSTATE_STAR, &[-1], 0, &SHARED, 1, 0),
        Cfdata::new(&VIORND, 0, FSTATE_NOTFOUND, &[3], 7, &SHARED, 1, 1),
    ];
    static CONF: Ioconf = Ioconf {
        cfdata: &ROWS,
        roots: &[0],
        pdevinit: &[Pdevinit::new(b"pty", |_| {}, 16)],
        locnames: &[b"early"],
        locnamp: &[-1, 0, -1],
        nam2blk: &[],
    };

    fn edited(f: impl FnOnce(&mut IoconfEdit)) -> Ioconf {
        let mut t = IoconfEdit::new(&CONF).unwrap();
        f(&mut t);
        t.freeze()
    }

    #[test]
    fn a_copy_has_config_s_free_slots_and_freezes_to_the_same_tables() {
        let mut slots = 0;
        let c = edited(|t| {
            slots = t.slots();
            assert!(!t.is_free(2) && t.is_free(3) && t.name(3).is_empty());
        });
        assert_eq!(slots, 3 + NFREE);
        assert_eq!(
            (c.cfdata.len(), c.roots, c.pdevinit.len()),
            (3, &[0][..], 1)
        );
        assert!(
            ptr::eq(c.cfdata[2].loc, ROWS[2].loc),
            "constants stay shared"
        );
    }

    #[test]
    fn a_disabled_row_is_what_config_search_reads() {
        let c = edited(|t| t.set_fstate(1, FSTATE_DSTAR));
        assert_eq!(c.cfdata[1].fstate(), FSTATE_DSTAR);
        assert_eq!(c.cfdata[2].fstate(), FSTATE_NOTFOUND);
        assert_eq!(
            ROWS[1].fstate(),
            FSTATE_STAR,
            "the machine's row is left alone"
        );
    }

    #[test]
    fn rows_sharing_a_parent_vector_are_renumbered_alike() {
        let c = edited(|t| assert!(t.parents_shift(2, 1)));
        assert_eq!(c.cfdata[1].parents, [0, 2]);
        assert!(ptr::eq(c.cfdata[1].parents, c.cfdata[2].parents));
        assert_eq!(SHARED, [0, 1], "the constant vector is left alone");
        assert!(c.cfdata[0].parents.is_empty());
    }

    #[test]
    fn a_slot_copy_is_the_whole_entry_and_a_changed_copy_the_new_locators() {
        let c = edited(|t| {
            t.slot_copy(3, 2);
            assert!(t.loc_copy_begin(3));
            assert_eq!(t.loc_copy_at(0), 3);
            t.set_loc_copy_at(0, 5);
            t.loc_copy_end(3);
            t.set_flags(3, 9);
            assert!(t.is_free(4));
        });
        assert_eq!(c.cfdata.len(), 4);
        let new = &c.cfdata[3];
        assert_eq!(new.driver().name(), b"viornd");
        assert_eq!((new.unit(), new.fstate()), (0, FSTATE_NOTFOUND));
        assert_eq!((new.loc, new.flags), (&[5][..], 9));
        assert_eq!(c.cfdata[2].loc, [3], "the source keeps its locators");
        assert!(ptr::eq(new.parents, &SHARED[..]));
        assert_eq!((new.locnames, new.starunit1), (1, 1));
    }

    #[test]
    fn an_unchanged_copy_is_not_kept() {
        let c = edited(|t| {
            assert!(t.loc_copy_begin(2));
            t.set_loc_copy_at(0, 3);
            t.loc_copy_end(2);
        });
        assert!(ptr::eq(c.cfdata[2].loc, ROWS[2].loc));
    }

    /// A whole session over the kernel's tables: a row disabled, one added, its parents
    /// renumbered, a pseudo-device disabled.
    #[test]
    fn a_session_edits_the_kernel_s_tables() {
        let mut t = IoconfEdit::new(&CONF).unwrap();
        let (out, _, _) = session(
            "disable viornd*\rdisable pty\radd viornd5\r1\r1\rquit\r",
            &mut t,
        );
        let c = t.freeze();
        assert_eq!(c.pdevinit[0].count, -16, "{out}");
        assert_eq!(c.cfdata.len(), 4, "{out}");
        assert!(
            c.cfdata
                .iter()
                .any(|cf| cf.unit() == 5 && cf.driver().name() == b"viornd"),
            "{out}"
        );
        assert!(
            c.cfdata.iter().any(|cf| cf.fstate() == FSTATE_DSTAR),
            "{out}"
        );
    }
}
/* </TESTS> */
