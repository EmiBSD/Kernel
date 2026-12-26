# EmiBSD

An operating system in Rust, derived from LandingZone (LZ, formerly EmiBSD.LZ; `lz/PINNED.md`),
the faithful file-by-file port of the OpenBSD kernel: a standalone `#![no_std]` kernel for amd64 and arm64, booted by its
own boot(8)/efiboot (decision 57: Limine is gone; amd64 boots again at N10), running in QEMU, with OpenBSD's own userland unmodified.
OpenBSD's behaviour is the specification; LZ's shape is the starting point. What userland sees
never changes; the inside may: this repository, `EmiBSD/Kernel`, redesigns; LZ ports. `docs/PHASE2.md` is the
process.

Everything in this repository (code, comments, docs, commits) is in English.

## Non-negotiables

- arm64 builds and is tested on every commit (`just build`, the smokes). amd64 is frozen until
  N10 homologates it (decision 44, 2026-10-18): no amd64 code is written, fixed, built or booted
  before then, and a `hal` boundary type is still designed with the amd64 C in view (the
  planner's "amd64 constraints" paragraph).
- Generic code names the machine by function: `hal`'s modules, the constants of `hal::arch::current`,
  and the kernel's machine modules (`kernel::{base,dev,ddb}::arm64`). `hal::arch::arm64` and
  `hal::arch::amd64` are never named outside `sys/hal/` and `sys/entry/arch/`.
- The system-call ABI and the behaviour OpenBSD's userland sees never change: the ABI equals
  LZ's at the pin, and additions arrive only through `lz-sync:` commits (`.claude/rules/lz-sync.md`).
  One exception, decision 48: `exec_elf` also accepts the ELF note name "EmiBSD" (same id as
  "OpenBSD"), for Userland's renamed binaries.
- `reference/openbsd-src/`, `reference/emibsd-lz/` and `lz/` are read-only. LZ is never written
  to and never told this repository exists. Never copy C verbatim (`.claude/rules/reference-readonly.md`).
- Every file keeps the full copyright/licence block(s) of every LZ file it derives from, whole,
  and every `.rs` under `sys/` and `tools/` starts its `<LICENSES>` zone with the author's ISC block
  (`.claude/rules/scope-and-stubs.md`, Authorship).
- `lineage.toml` is updated in the same commit as the change it describes (`.claude/rules/lineage.md`).
- Every commit carries its numbers: `LZ:` per source file, `Unsafe:` when a count moved
  (`.claude/rules/git-commits.md`). `cargo xtask unsafe-report --check` stays green.
- **Zero `unsafe` in the kernel** (`docs/ZERO_UNSAFE.md` section 0, the plan in force since
  2026-10-16, decisions 20-24): five crates, `sys/kernel/` and `sys/abi/` with
  `#![forbid(unsafe_code)]` at their roots (the compiler refuses one `unsafe`), `sys/entry/`
  (decisions 56 and 58, `docs/ENTRY.md`) safe Rust under `#![deny(unsafe_code)]` with exactly
  one allowed item, the `#[unsafe(no_mangle)]` symbol `hal`'s trap assembly calls (`unsafe` 1,
  `asm` 0, held by `unsafe-report --check` and `entry-check`), `sys/hal/` the only crate with
  `unsafe` blocks and assembly (the hardware and the runtime, every site with a `// SAFETY:`
  proof, a ceiling that only the user raises), and `sys/` (`bsd`, the LZ tree) the legacy that is
  replaced subsystem by subsystem and deleted at N9. `abi` is linked into the kernel image
  (decision 47) and holds no logic (`.claude/rules/abi.md`). Section 0 of that document and its one diagram are the
  only description of the architecture; `unsafe-core.toml` and the per-module `forbid` of v1
  are superseded.
- No `std` outside `sys/bsd/arch/host/`, `sys/hal/arch/host/`, `#[cfg(test)]` code, the host benchmark
  targets under `sys/*/benches/` (`harness = false`, never linked into a kernel image) and `tools/xtask/`.
- The toolchain is EmiBSD's own, DevTools' build of stable Rust and LLVM (decision 49, the user,
  2026-11-11): the justfile pins the releases (`devtools_rust`, `devtools_llvm`; `just
  toolchain`) and runs their `cargo` and `rustc` straight from `~/devel/emibsd/toolchains`.
  Never rustup, its proxies or an official toolchain; a bare `cargo` is
  `just cargo <args>`. No nightly features, ever.
- A new crate dependency needs the user's OK, a row in `docs/ARCHITECTURE.md` ("Dependencies") and
  the allowlist in `.claude/rules/rust-kernel.md`.

## Directory map

```
reference/openbsd-src/       OpenBSD C source at LZ's pin: sparse clone, gitignored, READ-ONLY (the behavioural spec)
reference/emibsd-lz/         LandingZone, full history, gitignored, READ-ONLY (what every module started from)
lz/PINNED.md                 the LZ commit this tree is synced to (machine-read by `cargo xtask lz check`)
lineage.toml                 native module -> LZ files and items, the source of truth for provenance
lz-sync.toml                 one triage record per LZ commit after the pin
unsafe-budget.toml           per-subsystem unsafe totals that `just ci` enforces
sys/                         eight purpose directories (the user's layout of 2026-11-26, entry, and frozen)
  hal/                       crate `hal`: the hardware (arch/amd64, arch/arm64, moved here at N2) and the runtime; the ONLY unsafe
                             groups: sync/ mem/ ds/ cpu/ vm/ dev/ (docs/ARCHITECTURE.md)
  kernel/                    crate `kernel`: every decision of the OS, #![forbid(unsafe_code)] at the root
                             groups: proc/ sched/ sig/ time/ file/ tty/ base/ dev/ vm/ fs/ net/ crypto/
  abi/                       crate `abi`: OpenBSD's userland interface, linked into the kernel image, forbid, no logic
  entry/                     crate `entry`: classifies every trap from userland and calls down (abi, kernel::trap, hal); safe Rust, one exported symbol, no state, nothing registered (decisions 56, 58)
  lib/libkern/ lib/libz/     leaf crates, forbid(unsafe_code) at their roots (decision 55)
  lib/crypto/                crate `crypto`: OpenBSD's cryptographic primitives, one copy for crypto(9), IPsec, WireGuard and softraid (decision 59, N8.1); forbid, no state, no allocation; of `hal` only the wipe (hal-check C1); groups base/ cipher/ hash/ mac/ aead/ dh/
  lib/sysdefs/               crate `sysdefs`: OpenBSD's basic types, constants and #[repr(C)] ABI structures, the data under every layer (decision 54); forbid, no logic
                             the three leaf crates are grouped by purpose, root = lib.rs only (hal-check L1): sysdefs base/proc/sig/time/vm/file/fs/dev/net/netinet/netinet6, libkern string/mem/hash/rand, libz base/deflate/inflate/check
  bsd/                       package `bsd`: the LZ tree, legacy, replaced subsystem by subsystem, deleted at N9; LZ's sys/<x> is sys/bsd/<x>
    kern/ uvm/ dev/ net/ ... LZ's subsystems, still the kernel that boots while they move out; stand/ is the kernel binary's boot entry (boot(8)'s bootarg)
  frozen/                    LZ's amd64 tree, ntfs(4) and the drivers arm64 does not configure: in no crate, not compiled, unchanged until N10 redesigns them (N9.0.4, decision 74); LZ's sys/<x> is sys/frozen/<x>
  boot/                      the boot loaders, separate binaries outside the zero-unsafe plan: libsa/ efi/ loader/ (boot(8)) arm64/ amd64/ (efiboot, with amd64's libsa files)
                             (LZ's sys/lib/libsa, sys/stand/{efi,boot}, sys/arch/<arch>/stand/*; libsa is the exception to decision 55)
tools/xtask/                 host tooling: `cargo xtask {image,qemu,smoke,lz,unsafe-report,diff-openbsd,...}`
docs/                        PHASE2 (the process), ARCHITECTURE, IDIOMS, ROADMAP (N0..), SYNC, JOURNAL, STATUS, SETUP, C_TO_RUST (frozen)
```

Two provenance rules:

1. Every `.rs` under `sys/` is a `[[module]]` of `lineage.toml` naming the LZ files it derives
   from, or an `[[extra]]` with a reason. An `inherited` module is byte-identical to LZ's (modulo
   the RCS ident lines); an `adapted` module changed only because a module it uses was
   redesigned; a `redesigned` module is ours.
2. A redesigned module keeps the licence blocks and the `//! Upstream:` lines of every LZ source,
   adds one `//! LZ: <path>@<12-hex>` per source and a `## Redesign` section, and lists in
   `lineage.toml` (`[[module.fn]]`) every item it splits, renames, moves, merges or drops.

## Commands

| Command | What |
|---|---|
| `just build` | kernel for the archs of `EMIBSD_ARCHS` (arm64 until N10, decision 44; N4.0 lands the switch, until then it still builds both) |
| `just run-amd64` / `just run-arm64` | boot in QEMU, serial on stdio |
| `just smoke` | boot the archs of `EMIBSD_ARCHS` headless (arm64 until N10; an amd64 boot is `SKIPPED (decision 44)`, never green), assert serial output and exit code; recipes run `JOBS` (4) at a time |
| `just test` | host unit tests (libkern + bsd through arch/host) |
| `just test-ref` | tests that cross-check constants against the C reference |
| `just clippy` / `just fmt` | clippy for arm64 and host (amd64 at N10) with `-D warnings` / format check |
| `just check-lineage` | `cargo xtask lz check`: every module's provenance, blobs, rows and zones |
| `just check-drift` | `cargo xtask lz drift --strict`: no LZ commit after the pin without a record |
| `just check-unsafe` | `cargo xtask unsafe-report --check`: no subsystem over its budget |
| `just check-hal` | `cargo xtask hal-check`: no `pub unsafe fn`, a `// SAFETY:` on every block, no `static mut`, `hal` under `hal_ceiling`; C1: `sys/lib/crypto/` names of `hal` only `hal::mem::explicit_bzero` and `explicit_bzero_pod`, and depends on `sysdefs`, `libkern` and `hal` alone |
| `just check-abi` | `cargo xtask abi-check`: `sys/abi/` holds no logic (decision 25) and names `kernel` only through `kernel::api`, `hal` only through `hal::syscall`'s passive types (it registers nothing, decision 56), `sysdefs` freely (R6, decisions 47, 52 and 54); every translation passes its registers in `syscalls.master`'s order (R7) |
| `just check-headers` | `cargo xtask abi-headers --check`: every module of `sysdefs` agrees with the C headers of the pin, by a C compiler; `just abi-headers` regenerates its file |
| `just check-entry` | `cargo xtask entry-check`: `sys/entry/` holds no assembly, state, macro or registration, one allowed item (the export, pinned to `hal`'s `UserTrapFn`), the closed class list with each class's callee, and names only `abi`'s svc function, `kernel::trap`'s functions and `hal`'s trap tokens (decisions 56 and 58, `docs/ENTRY.md` section 5) |
| `just check` | build (arm64), clippy, fmt, `lz check`, `unsafe-report --check`, `just test`: no QEMU; runs at the milestone close, not per commit (the user's decision of 2026-10-16: develop first, compile later) |
| `just ci` | all of the above plus the smokes, drift and `diff-openbsd`; run at the milestone close, not per slice (the user's decision of 2026-10-16) |
| `just ci-full` | `ci` with every smoke on `-smp 4` (not 2), then the installer end to end on the archs of `EMIBSD_ARCHS` (`smoke-install-*`, needs `just comp`; amd64's recipes at N10); green before a milestone is met, except N2, whose close runs without it; N3's close runs it for both (decision 24) |
| `just lz-sync` | fetch LZ, list the commits to triage with the items they touch (`docs/SYNC.md`) |
| `just diff-openbsd` | the oracle: the same scenarios on EmiBSD and on a real OpenBSD, compared step by step |
| `just interop-openbsd` | an EmiBSD VM and the installed OpenBSD snapshot on one private link: pfsync, ESP and WireGuard between them; beside `ci`, needs one earlier `just diff-openbsd` |

Never call `qemu-system-*` or `cargo build --target ...` by hand; use `just`. `rustup` is not used at all.
Tool installation lives in `docs/SETUP.md` and needs the user's explicit go-ahead.

## Re-engineering one module (the loop)

1. Pick: one module of the subsystem the roadmap names; `cargo xtask lz status` shows what is
   still inherited. Since v2 (`docs/ZERO_UNSAFE.md` section 0.3) a module is redesigned **into
   `sys/kernel/`** from the C's behaviour, deleted from `bsd`, and reaches what has not moved
   only through a bridge registered in `hal` (`bridges.toml`); the cycle is surveyor ->
   planner -> redesigner -> reviewer -> integrate.
2. Measure: `cargo xtask unsafe-report` for the subsystem, the smokes that cover the module, the
   `diff-openbsd` scenarios, a benchmark when performance is the point.
3. Read the LZ module(s) completely (the `<CODE>` zone) and the C they ported. No skimming.
4. Redesign with ownership first; the ABI edge untouched. A new idiom is a
   row of `docs/IDIOMS.md` in the same commit.
5. Prove: `// SAFETY:` soundness arguments for what stays, tests in `<TESTS>` for what changed,
   the smokes, `just diff-openbsd`; `.claude/rules/security-review.md` for its areas.
6. Record: `lineage.toml` (`redesigned`, the `lz` list, a `[[module.fn]]` row per item split,
   renamed, moved, merged or dropped, `adapted` on the modules whose call sites followed,
   `[[dropped]]`), the `//! LZ:` lines and `## Redesign`. `cargo xtask lz trace` must answer
   where every item went.
7. Commit one step, trailers `LZ:`, `Unsafe:`, `Bench:`; no build per commit. `just check`,
   the smokes, `just ci` and `just diff-openbsd` run once, at the milestone close (`testing.md`).

Details: `.claude/rules/re-engineering.md`; LZ's later work: `.claude/rules/lz-sync.md` and
`docs/SYNC.md`.

## Definition of done

For a slice: committed with `cargo fmt --check` and `cargo xtask lz check` green (the hook), no
build (decision 23). For a milestone: `just check` (the compile-and-fix pass), one `just ci` and
one `just diff-openbsd` green; `just ci-full` at the N3 close for N2 and N3 together (decision
24) and at every close after it. `lineage.toml` updated; `LZ:` and `Unsafe:` trailers in the commit; `docs/IDIOMS.md` or `docs/ARCHITECTURE.md`
updated if a new idiom or structural decision was made; `docs/STATUS.md` updated at the end of
the session.

## Never

- Edit, format or create anything under `reference/` or `lz/`; write to, push to, or mention
  this repository in, `reference/emibsd-lz/`.
- Change anything userland can see: a syscall, a sysctl MIB, an ioctl, a device major, a
  `#[repr(C)]` shared with userland, a line a smoke or `diff-openbsd` compares (decision 48's
  ELF note name excepted).
- Copy C verbatim or translate line by line without re-expressing the semantics in Rust.
- `todo!()`, `unimplemented!()`, or silently dropping a code path (`.claude/rules/scope-and-stubs.md`).
- `unsafe` without a `// SAFETY:` comment; `unsafe fn` without a `# Safety` section.
- `static mut`. Use atomics, `hal`'s `Mutexed<T>`/`Rwlocked<T>` or `OnceStatic<T>` (in `bsd`
  legacy code, the inherited `Mutex` and `StaticCell` stay until their file is replaced).
- `unsafe` in `sys/kernel/` or `sys/abi/` (the build refuses it), or in `sys/entry/` beyond its
  one exported symbol's attribute; a symbol of `entry` named or stored anywhere but the `bl` of
  `hal`'s EL0 handlers; a path added to `hal`'s
  ceiling or a new bridge without a `bridges.toml` row.
- Raise a subsystem's unsafe budget, bump `lz/PINNED.md` or drop an LZ file without the user.
- Touch amd64 before N10 (decision 44): build, boot, fix or redesign `sys/frozen/`, `sys/boot/amd64/`,
  `sys/hal/arch/amd64/` or the amd64 half of a `hal` boundary; an LZ commit that touches only
  those files is cherry-picked without compiling or recorded `deferred-to-N10`.
- Mix a redesign with an `lz-sync:` or a `lineage:` commit.
- Nightly features, `std` in kernel code, `[build] target` in `.cargo/config.toml`.
- Run `brew`, `rustup`, or change anything outside the repo without asking.
- Force-push, amend published commits, commit `reference/`, `*.img` or `target/`.

## Working with the user

- Reply in the language the user writes in (usually Spanish). All artifacts stay in English.
- The user is new to Rust but knows other languages. When a choice rests on a non-obvious Rust
  concept (ownership, `UnsafeCell`, `cfg`, traits vs generics, `Pin`, `MaybeUninit`), add a one- or
  two-sentence **Rust note**. One concept at a time. Short.
- When explaining a redesign, show the LZ excerpt (cite `reference/emibsd-lz/sys/<path>:<line>`)
  and the native side by side, and the C where the semantics come from.
- Call out every `unsafe` block you write and why it is sound.
- Ask before: adding a dependency, raising an unsafe budget, bumping the toolchain or the LZ
  pin, dropping an LZ file, moving a whole subsystem, running anything outside the repo.
- Be honest about scale: the full redesign is a multi-year effort. Progress is measured by
  `cargo xtask lz status`, `cargo xtask unsafe-report` against the baseline, and `just smoke`,
  not by promises.

## Where things are documented

- `docs/PHASE2.md`: the process, the origin, the decisions.
- `docs/ARCHITECTURE.md`: the design, inherited from LZ at `lz-origin` and rewritten as
  subsystems are redesigned.
- `docs/OPENBSD_BUGS.md`: the register of bugs in OpenBSD's C found here, fixed or kept (one row each).
- `docs/IDIOMS.md`: LZ shape -> native shape decisions. `docs/C_TO_RUST.md` (frozen): C -> LZ.
- `docs/ROADMAP.md`: milestones N0.. with mechanical exit criteria. `docs/SYNC.md`: the monthly
  sync with LZ, step by step.
- `docs/SETUP.md`: toolchain, QEMU and the boot loaders on macOS.
- `docs/GLOSSARY.md`: every term and acronym (`hal`, `abi`, LZ, bridge, slice, ratchet, ...), one row
  each; a new unexplained term is a new row in the same commit.
- `.claude/agents/`: the subagent roles (`milestone-coordinator`, `redesigner`, `mechanical`,
  `integrator`, `debugger`, `reviewer`, `surveyor`, `planner`, `openbsd-probe`, `image-worker`); launch them by
  `subagent_type`; their lessons persist in `.claude/agent-memory/<agent>/`. The shared
  contract is `.claude/rules/subagents.md`; the main session drives the redesign and launches
  them one by one. `/progress` (`.claude/skills/progress/`) measures the redesign per milestone;
  `/insight` (`.claude/skills/insight/`, the user's decision of 2026-10-19) asks external models
  through OpenRouter for a second opinion on one bounded question (an unexplained hot-path
  measurement, a design fork, a second reviewer, the heads-up at a milestone start) and verifies
  it claim by claim; it applies nothing.
- `docs/STATUS.md` and `lz/PINNED.md` are imported below, so they are always in context.

@docs/STATUS.md
@lz/PINNED.md
