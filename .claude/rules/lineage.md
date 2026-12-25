# lineage.toml

The record of what each native module derives from in LandingZone. `cargo xtask lz check`
validates it; `just ci` runs that. It replaces LZ's `ports.toml`: native never tracks C files,
it tracks LZ files.

```toml
[meta]
lz = "<full LZ commit>"            # must equal the Commit: line of lz/PINNED.md

[[module]]
rust   = "sys/bsd/kern/sched/runqueue.rs"      # the native file (LZ's sys/<x> is sys/bsd/<x>)
lz     = ["sys/kern/kern_sched.rs"]            # LZ files it derives from, at the pinned commit
status = "inherited"                           # inherited | adapted | redesigned
adapted_by = ["sys/bsd/kern/sched/runqueue.rs"] # adapted only: the redesigned modules whose API forced the change
notes = "..."                                  # optional: LZ's wip notes carried over at N0 (what is partial)
license = "Mach"                               # optional: a non-ISC/BSD/MIT licence, or "none"
unsafe_left = [{ item = "db_addr_as", paid_by = "N9" }] # redesigned bsd modules only (U34, below)
[[module.fn]]                                  # function level: only the exceptions (below)
lz     = "sys/kern/kern_sched.rs::sched_choosecpu"
native = ["RunQueue::choose_cpu"]              # one or more; empty for dropped
kind   = "renamed"                             # split | renamed | moved | merged | dropped
reason = "..."                                 # required for dropped
lines  = "L120-L188"                           # optional, LZ lines at the pin, split only

[[extra]]                                      # a native file with no LZ source
rust   = "sys/bsd/kern/unported.rs"
reason = "project helper: visible stubs for unported subsystems"

[[extra]]                                      # a file written from OpenBSD's C that LZ never ported
rust     = "sys/kernel/dev/ofw/ofw_clock.rs"
reason   = "ofw_clock.c, which LZ never ported, written here from the C"
upstream = ["sys/dev/ofw/ofw_clock.c"]         # paths under reference/openbsd-src, at its pin

[[dropped]]                                    # an LZ file nothing derives from any more
lz     = "sys/kern/kern_foo.rs"
reason = "absorbed by sys/bsd/kern/sched/runqueue.rs"
```

- `inherited` means untouched since the pin: the file's blob id equals the LZ file's at the
  pinned commit, both taken after the RCS ident lines (`/* $OpenBSD: ... $ */`, `/* $NetBSD:
  ... $ */`) are stripped (`git hash-object --stdin` of the stripped text on each side). Those
  lines are removed from every native file at N0 (decision 20); the original `<LICENSES>`
  blocks are never touched. The author's ISC block (`scope-and-stubs.md`, Authorship) is removed from
  the native side before the comparison, so a module that differs from LZ only by it stays
  `inherited`. So is a line that is exactly `#[forbid(unsafe_code)]` sitting on a `mod name;`
  declaration (other attributes may come between): the zero-unsafe ratchet, dropped from both
  sides; an inner `#![forbid]`, any other lint or the attribute on any other item is a change.
  A module an `applied` record of `lz-sync.toml` names in `modules` is compared
  with that LZ commit (the newest such record) instead of the pin, so a sync is green before
  the pin bump (`lz-sync.md`).
  The first commit that changes the file sets `status = "adapted"` or `"redesigned"` in the
  same commit.
- `adapted` means the module changed only at its call sites, because a type or API it uses was
  redesigned elsewhere (`Proc`, the pool API, ...): nothing of its own changed. `adapted_by`
  names the redesigned module(s) that forced it; each must be `redesigned`. An adapted module
  needs no `//! LZ:` lines, no `## Redesign` section and no `[[module.fn]]` rows; an LZ change
  to it is applied by cherry-pick with conflicts expected at the call sites (`lz-sync.md`). The
  transition is recorded in the redesign commit that caused it, with that commit's `Unsafe:`
  trailer. `lz status` shows the three columns.
- A `redesigned` module keeps the whole licence blocks and the
  `//! Upstream:` lines of every file in its `lz` list, and has one `//! LZ: <path>@<12-hex>`
  line per entry (`rust-kernel.md`, file layout). Since v2 (`docs/ZERO_UNSAFE.md` section 0,
  decision 20) a redesigned module lives in `sys/kernel/` (or `sys/abi/`, `sys/hal/`); the
  `[[module]]` row of its copy in `bsd` is deleted, and the LZ file stays covered by the `lz`
  list of the kernel module that absorbs it (with that module's `[[module.fn]]` rows).
  `[[dropped]]` is only for an LZ file that no native module lists, and stays the user's
  decision. `lineage.toml` gains `crate`; the crate root's `#![forbid(unsafe_code)]` replaces the per-`mod` attribute of
  v1 (the paragraph that follows is v1 and applies to the modules redesigned inside `bsd`
  before 2026-10-16). v1: outside the core of `unsafe-core.toml` it is
  also `forbid`: its `mod` declaration (or an ancestor's) carries `#[forbid(unsafe_code)]`
  (`lz check` enforces it). The attribute lives in the parent `mod.rs`
  or crate root, never in the module's own file, so an `inherited` module can be `forbid` and
  stay byte-identical to LZ. Those parents are not modules of `lineage.toml`, with one
  exception: `sys/lib/libkern/lib.rs` is an `inherited` `[[module]]`, and it stays inherited
  with its declarations' attributes through the comparison rule above. A module that needs no redesign and is `forbid` as it stands
  may carry a per-file verdict (`reviewed`, with its reason) once the xtask supports it.
  The amendment of U34 (the user, 2026-11-28): a module of `bsd` (`sys/bsd/`) may be
  `redesigned` and not `forbid` when its row lists in `unsafe_left` every item that still
  holds `unsafe` and the milestone that removes it (`item`, a `fn`, `static`, ... of the
  file; `paid_by`, an `N` row of `docs/ROADMAP.md`). `lz check` verifies the list: every
  `unsafe` of the file's code (tests apart) is covered by a listed item (the `fn` or `static`
  it sits in, the `unsafe fn` it introduces, the `type` alias or the `struct`/`union`/`enum`
  body that holds an `unsafe fn(..)` pointer type, an `unsafe impl`, or an `unsafe { .. }`
  block that names a free item; N7.9b5; since N7.12b also an outer `#[unsafe(..)]`
  attribute, `export_name` or `no_mangle`, part of the item it decorates as Rust's grammar
  has it (a method's by its `Type::method`, never by a free item of the same name); since N7.4f also the `unsafe trait` it declares,
  with its default methods' blocks, and the `macro_rules!` whose body holds it, such as the
  `unsafe impl` it writes per type), every listed item is defined in the file and still
  covers one, and `paid_by` is a ROADMAP row. An item is named as the file defines it: a
  free item by its name, a method of an `impl` block (inherent or of a trait) as
  `Type::method`, which covers that method alone, and an `unsafe impl Trait for Name` as
  `impl Trait for Name`; a listed type covers its own body, never its `impl` blocks. The row is refused outside `bsd`, on a module that is not `redesigned` and on
  a `forbid` one. It moves no budget: the counts are `unsafe-report`'s as before, and the
  listed items stay `bsd`'s legacy until their milestone.
- v1 (decision 9, superseded on 2026-10-16 by the bridges of decision 20: `kernel` reaches what
  is still in `bsd` only through a trait registered in `hal`, a row of `bridges.toml`; no seam
  is written any more). A seam (a safe function a legacy module exports, with the
  `unsafe` inside it, so a `forbid` module could use it before that module's own slice) was never
  hidden in `adapted`: it was a `[[seam]]` row, `module = "sys/uvm/uvm_km.rs"`, `item = "KmBuf"`,
  `for = ["sys/kern/sys_pipe.rs"]`, `paid_by = "N3"` (the milestone whose owner removes it), and
  the module's status stays what it was. `lz status` and `cargo xtask unsafe-report` print the
  seams as their own group. A seam into `file` or `kern_event` is refused: those slots are typed
  first.
- LZ's tree is flat; this one keeps LZ's files under two directories of their own (the user's
  layout of 2026-11-26): the legacy package `bsd` in `sys/bsd/` (LZ's `sys/<x>` is
  `sys/bsd/<x>`) and the boot loaders in `sys/boot/` (LZ's `sys/lib/libsa/`, `sys/stand/efi/`,
  `sys/stand/boot/`, `sys/arch/<arch>/stand/efiboot/` and amd64's `sys/arch/amd64/stand/libsa/`
  are `sys/boot/libsa/`, `efi/`, `loader/`, `sys/boot/<arch>/` and `sys/boot/amd64/{disk,libsa,mdrandom}.rs`). `rust`, `adapted_by` and a fn row's `sys/...` targets are
  native paths; `lz` lists and fn rows' `lz` are LZ's. "The LZ file of the same path" reads a
  native path in LZ's layout (`lz_flat` in `tools/xtask/src/main.rs`, under `lz check`'s
  `lz_home`), and so do the exclusions below and an `lz-sync.toml` record's `modules`, which
  may name either form. Since N9.0.4 (2026-12-24, decision 74) `sys/frozen/<x>` is LZ's `sys/<x>`
  too: amd64's tree, ntfs and the drivers arm64 does not configure, in no crate until N10. Its
  modules keep their rows and status, and `lz check` compares the inherited ones as before.
- Every `.rs` under `sys/` except `mod.rs`, `lib.rs`, `main.rs`, `build.rs`, `sys/bsd/machine/`,
  `sys/bsd/arch/host/`, `sys/bsd/stand/`, `sys/boot/loader/` and `sys/boot/efi/` (LZ's
  `sys/machine/`, `sys/arch/host/` and `sys/stand/`) is referenced by exactly one `[[module]]`
  or `[[extra]]`.
- The reverse direction: every `.rs` at the LZ pin (same exclusions) appears in some `lz` list,
  is an `[[extra]]` of the same path (a project helper N0 carried over), or is a `[[dropped]]`
  with a reason. Dropping an LZ file is the user's decision, recorded in
  the commit body.
- A file written from OpenBSD's C that LZ never ported (the user's decision of 2026-11-29,
  "portar aqui") is an `[[extra]]` with
  `upstream`, the C files it is written from (paths under `reference/openbsd-src`, as the
  `Upstream:` lines name them). `lz check` then requires: each listed file exists in the
  OpenBSD tree at its pin (`reference/PINNED.md`); the file has one `//! Upstream: <path> @
  <12-hex of that pin>` line per entry; and its `<LICENSES>` zone is the author's block, one
  blank line, then every listed file's licence blocks (the C's leading comments, its RCS ident
  line left out), whole, line for line equal to the C's, in the order of the list (blank lines
  between them allowed, nothing else). A listed file without licence text adds no block. It
  has no `//! LZ:` line and no `[[module.fn]]` rows; its `## Deviations` names what differs
  from the C's behaviour, and its `## Redesign` what its shape changes against the C's. An
  `[[extra]]` without `upstream` keeps the author's block alone, and a C notice there is
  refused, as before. If LZ ports the
  file later, its `lz-sync:` triage (`lz-sync.md`) decides how the row becomes a `[[module]]`
  listing that port.
  `lz trace --c <path>:<item>` names the extra's item of the same name.
- `license` carries what LZ's `ports.toml` recorded (`notes = "license: ..."` or
  `license = "none"`): the licence family when it is not ISC, BSD or MIT, or `"none"` when the
  C source has no licence text: it describes the C, not the Rust file, whose `<LICENSES>` zone
  then holds only the author's block. `LICENSE` lists the families; a new
  one is added there in the same commit.
- A subsystem that moves as a whole is one `lineage:` commit that rewrites the `rust` paths and
  nothing else.
- Function level, only the exceptions: an item the LZ file defines at the pin (a function, a
  method of an `impl` block as `Type::method`, a `struct`, `enum`, `trait`, `type`, `const`,
  `static` or `macro_rules!`) needs no row while an item of the same qualified name exists in a
  module whose `lz` list names that file. Otherwise it is one `[[module.fn]]` row under the
  module: `lz = "<LZ path>::<item>"`; `native` lists the targets (`name`, `Type::method`, or
  `sys/<path>.rs::name` for a native file that does not list the LZ file; empty for `dropped`);
  `kind` is `split`, `renamed`, `moved`, `merged` or `dropped`; `reason` is required for
  `dropped` (where the behaviour went, or why none is needed; userland never sees a
  difference); `lines` (`"L120-L188"`, LZ lines at the pin) only on `split`. No C path is
  written: it follows from the LZ file's `//! Upstream:` line.
- A rename has one record, the row; no doc-comment convention repeats it. `cargo xtask lz check`
  parses the LZ files' items and enforces coverage and targets; `cargo xtask lz trace` answers
  LZ -> native, native -> LZ and C -> native; `cargo xtask lz drift --functions` lands an LZ
  change on the native items that own the code now (`lz-sync.md`).
- Zone markers: `lz check` validates `/* <LICENSES> */`, `/* <CODE> */` and `/* <TESTS> */` as
  LZ's `ports check` does since M15. `<LICENSES>` is required in every `.rs` under `sys/` and
  `tools/` and starts with the author's block (`scope-and-stubs.md`): in a module with an `lz` list and a
  licensed C source the author's comes first, then that source's blocks, whole; with
  `license = "none"`, in
  an `[[extra]]` and in every file outside `lineage.toml` it holds the author's block alone;
  in an `[[extra]]` with `upstream`, the author's, then the listed C files' blocks (above).
- `[meta].lz` equals `lz/PINNED.md`; the `Commit:` of `reference/PINNED.md` equals the one LZ
  records at the pinned commit (`git -C reference/emibsd-lz show <PIN>:reference/PINNED.md`).
- `cargo xtask lz status --write` regenerates the table between the markers in `README.md` and
  the summary line between the markers in `docs/STATUS.md`. Never edit them by hand.
