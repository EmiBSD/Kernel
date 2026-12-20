# The native process

EmiBSD is an operating system in Rust, derived from LandingZone (LZ, formerly EmiBSD.LZ), the
faithful file-by-file port of the OpenBSD kernel. LZ ports; this repository, Kernel, redesigns. This document is the process: where the code
comes from, what never changes, how a change is made, measured and reviewed, how LZ's later
work is absorbed, and the decisions that shaped all of it. The design itself is in
`docs/ARCHITECTURE.md`; the rules Claude follows are in `.claude/rules/`.

## Origin

EmiBSD started as the port itself. On 2026-10-09 the port's repository became
[LandingZone](https://github.com/EmiBSD/LandingZone) (then named EmiBSD.LZ), with its whole history (tag `lz-origin`,
commit `f5985f1d055a`, `docs: M16b met`), and this repository, which keeps that history up to that
commit, became the native system from there on (milestone N0). `lz/PINNED.md` records the LZ commit EmiBSD is synced to;
`lineage.toml` records what every module derives from; `docs/JOURNAL.md` keeps the port's
milestones M0..M14 as the first part of this system's history. LZ never refers to this
repository: the dependency points one way.

## What never changes

- The system-call ABI and the behaviour OpenBSD's userland sees. The ABI equals LZ's at the
  pin; additions arrive only through `lz-sync:` commits.
- The same userland runs on LZ and on EmiBSD, and `just diff-openbsd` is the oracle: EmiBSD
  against LZ against OpenBSD.
- Every smoke stays green (`just ci`, `just ci-full`).
- Licences: every file keeps the whole licence blocks of every LZ file it derives from (the RCS
  ident lines are not licence text and were dropped at N0), with the author's ISC block before
  them (the authorship rule of 2026-10-09); new code is ISC; code from outside OpenBSD's tree is the user's decision.
- The `machine` contract and the two architectures.

## Goals, in priority order

1. **Safety.** Zero `unsafe` in the kernel: `sys/kernel/` and `sys/abi/` are crates with
   `#![forbid(unsafe_code)]` at their roots; `sys/hal/` is the only crate with `unsafe`, every
   site argued and reviewed under a ceiling; the LZ tree (`bsd`) is replaced subsystem by
   subsystem and deleted at N9 (`docs/ZERO_UNSAFE.md` section 0, the one diagram;
   `.claude/rules/unsafe-budget.md`).
2. **Maintainability.** Idiomatic Rust where the LZ shape exists only to mirror C:
   `Cell`-everywhere structs, raw-pointer links, C-shaped out parameters (`docs/IDIOMS.md`).
3. **Performance.** Measured improvements only (`just bench`), never at the cost of 1 or 2.

These are the criteria of DARPA's TRACTOR program (functional correctness, safety guarantees,
competitive performance, long-term maintainability); LZ covers correctness, this system the rest.

## How a change is made

`.claude/rules/re-engineering.md`, in one line: pick one module of one subsystem, measure it,
read the LZ module and the C it ported, redesign with ownership first, prove it (soundness
arguments, tests, smokes, `diff-openbsd`), record it (`lineage.toml`, `//! LZ:`, `## Redesign`,
`docs/IDIOMS.md`), commit one step with the numbers (`.claude/rules/git-commits.md`).

Layout (decided 2026-10-07): the subsystem directories under `sys/` are fixed, as the unit for
metrics and lineage; inside a subsystem the module tree is free; a whole subsystem moves only
when it is redesigned, in a `lineage:` commit. A module is `inherited` (byte for byte LZ's, modulo
the RCS ident lines), `adapted` (only its call sites changed, because a module it uses was
redesigned) or `redesigned`; a redesign of an item used by more than 50 modules waits for the
LZ milestone that touches them to close (`.claude/rules/re-engineering.md`).

## Who redesigns: the agents

Since 2026-10-10 the redesign is done by Claude Code subagents with fixed roles, defined in
`.claude/agents/` and sharing one contract, `.claude/rules/subagents.md` (setup in a worktree,
the machine lock, the long-run watcher, when to stop, what to report). The set-up is LandingZone's
(its commit `b0901dd3`, where 196 hand-written launch prompts had carried the same rules),
adapted: the porter became the redesigner, `ports.toml` became `lineage.toml`, the trailers are
this repository's, and there is no bug-log role, since LZ is never told this repository exists.

| Agent | Model | Does |
|---|---|---|
| `milestone-coordinator` | opus | an `N` milestone: measure the baseline, split, launch, integrate, close CI and docs |
| `redesigner` | opus | a delicate redesign: locking, `unsafe`, data structures, the areas of `security-review.md`, any module over 3,000 lines |
| `mechanical` | sonnet | tests added to a module, `lineage.toml` bookkeeping, the same call-site change over many files, docs once decided |
| `integrator` | opus | merge agent branches, resolve the shared files (`lineage.toml`, the budget, the justfile), `just ci` |
| `debugger` | opus | the root cause of a failing or flaky smoke, test or `diff-openbsd` scenario, fixed without weakening an expectation |
| `reviewer` | opus | a read-only review of a branch: behaviour kept, `unsafe`, rules, security; it writes the `Security-Review:` text |
| `planner` | fable | a design burst from an inventory: the brief a redesigner executes and the decisions for the user; proposes, never decides |
| `surveyor` | opus | a read-only inventory of a module before its redesign is designed: `unsafe` by pattern, the primitives it needs, callers, the C's constraints, coverage; facts, not a design |
| `openbsd-probe` | sonnet | boot the real OpenBSD 8.0 on a QEMU setup and report what it does |
| `image-worker` | sonnet | view, crop, resize images, so the coordinator's context stays small |

Six of them keep a memory, `.claude/agent-memory/<agent>/MEMORY.md`: one line per lesson that
outlives a run (an idiom that took two attempts, a known flake, a conflict pattern), committed
with the tree so the whole team of agents learns. An agent in a worktree writes it on its branch;
the `integrator` keeps both sides on merge. Task state lives in a `HANDOFF.md`, never in memory.
The `reviewer` has no memory on purpose: every change gets fresh eyes.

The main session drives the redesign: it measures the baseline, splits the milestone into
clusters, launches the roles one by one with the Agent tool (at most four at once, two for a
coordinator), has every branch reviewed, integrates and runs `just ci`; the user sees every plan
and approves every commit. LZ's batch workflow (`/port`) was brought over as `/redesign` and
retired the same day, after its first run (the user's decision of 2026-10-10): it hid the plan
inside a script, could not be watched from VS Code, and had never been exercised. The machine
lock, `/tmp/emibsd/ci.lock`, is shared with LZ: one Mac, one `ci` at a time.

## How it is measured

- `cargo xtask unsafe-report`: per subsystem, blocks, `unsafe fn`, `unsafe impl`, `unsafe
  trait`, other, total; the baseline at `lz-origin` and the current totals in `docs/STATUS.md`;
  the budget in `unsafe-budget.toml`, checked in `just ci`.
- `cargo xtask lz status`: inherited and redesigned modules per subsystem.
- `just bench`: boot time per arch, `tcpbench` between two VMs, vioblk throughput; before and
  after in the commit (`Bench:` trailer).
- `just diff-openbsd`: steps compared, equal, expected; the expected list never grows.

Baseline at `lz-origin` (`f5985f1d055a`), from the tools: the `Unsafe` line and the lineage table of
`docs/STATUS.md`, `unsafe-budget.toml` (the per-subsystem totals, written by
`cargo xtask unsafe-report --write`), the smoke count and the `diff-openbsd` result of the
first `just ci` and `just diff-openbsd` in this tree (recorded in the N0 section of
`docs/JOURNAL.md`), and the benchmarks of `just bench` once it exists (boot to `login:` per
arch, `smoke-tcpbench`, a vioblk number; amd64 under TCG is indicative only until M17 brings
real hardware). The blockers LZ had at `lz-origin` are inherited and listed in `docs/STATUS.md`:
an N-milestone report is not a regression for them.

## Measuring progress

`/progress [milestone]` (`.claude/skills/progress/`) prints one row per ROADMAP milestone,
computed when asked from `lineage.toml`, `docs/ROADMAP.md`, the LZ clone at the pin and git:
modules redesigned, adapted and inherited, LZ lines done and left (the lines of each module's LZ
sources at the pin), Rust lines, and the time the rest would take at the project's own average
of LZ lines redesigned per active day. Its conventions:

- a module belongs to the `N` row whose scope cell names its path in backticks (a directory, a
  file or a glob), the most specific pattern winning; a row whose scope is prose resolves
  nothing; modules no row names are listed apart;
- `adapted` modules are shown apart from `redesigned` ones: their call sites followed a
  redesign, nothing of their own changed; extras count nowhere;
- the time column is a linear extrapolation of the past; it promises nothing.

The numbers in README, STATUS and JOURNAL do not come from it: they come from
`cargo xtask lz status`, `cargo xtask unsafe-report` and the git commands `docs/JOURNAL.md` names.

## How LZ's later work is absorbed

`.claude/rules/lz-sync.md` and `docs/SYNC.md`: `cargo xtask lz drift` lists the LZ commits
after the pin, the native modules they touch and (`--functions`) the items; every one gets a
record in `lz-sync.toml` (`applied` with the EmiBSD commit and its `method`: `cherry-pick`,
`cherry-pick-conflicts` or `reimplemented`; `not-applicable` with a reason;
`covered-by-redesign` with the proof); security fixes are never skipped silently; the pin
moves in a `lz: bump pin` commit. `just ci` fails on an untriaged LZ commit. The three method
totals in each sync commit say whether the roadmap's order is costing re-implementations.

## How security changes are reviewed

`.claude/rules/security-review.md`: the listed areas are redesigned last in their subsystem,
carry a `Security-Review:` trailer, and pass `just diff-openbsd` and their smokes before the
commit; crypto, IPsec, WireGuard and softraid CRYPTO change last of all, with extra tests.

## Decisions

| Date | Decision |
|---|---|
| 2026-10-07 | Three stages: OpenBSD -> EmiBSD.LZ (the port, continuous) -> EmiBSD (native). Governance files live inside each repository. |
| 2026-10-07 | The migration happens when M14 is complete, on the user's signal, never with agents running. |
| 2026-10-07 | `enavarre-cl/EmiBSD` stays the public home of the native system; `enavarre-cl/EmiBSD.LZ` is public and locked down (Issues only). |
| 2026-10-07 | LZ never names EmiBSD; EmiBSD declares LZ in `lz/PINNED.md`, `lineage.toml`, the `LZ:` trailer, this section and the README. |
| 2026-10-07 | Layout: subsystem directories fixed, free inside. |
| 2026-10-08 | Function-level traceability lives in `lineage.toml` (`[[module.fn]]`, exceptions only), not in the files; the RCS ident lines are dropped (decision 20). |
| 2026-10-09 | The port's repository became EmiBSD.LZ (public, locked down); this one is native from `lz-origin` = `f5985f1d055a`; `reference/openbsd-src` kept at LZ's pin; the milestone order N1..N8 recommended, the user's call at each start. |
| 2026-10-09 | Authorship, the user's decision: every `.rs` under `sys/` and `tools/` carries the author's ISC block ("Copyright (c) 2026 Emilio Navarrete Lineros <enavarre@outlook.com>") in its `<LICENSES>` zone, first (the latest change), before the original blocks, which never change, or alone where there are none; `license = "none"` now describes the C source, not the Rust file; `lz check` requires the block and compares inherited modules without it. |
| 2026-10-09 | From the external review: `adapted` as a third module status; the `method` of every applied sync; a timing rule for widely used items; `docs/SYNC.md`; the blockers inherited at `lz-origin` recorded in the baseline. |
| 2026-10-10 | EmiBSD.LZ's subagent set-up (`b0901dd3`) adopted: roles in `.claude/agents/` (`redesigner` and `mechanical` for LZ's porters), one contract in `.claude/rules/subagents.md`, `.claude/agent-memory/` committed, the machine lock `/tmp/emibsd/ci.lock` shared with LZ, `/redesign` and `/progress` (the ROADMAP scope resolved against `lineage.toml`; no milestone key in its rows); no `external-bugs` role: slips go to the user. |
| 2026-10-10 | `/redesign` retired after its first run, stopped in its Plan phase: the session drives the redesign and launches the roles one by one (a `milestone-coordinator` when a whole milestone runs in the background); a workflow hid the plan, could not be watched from VS Code and was never tested. The roles, the contract, the memories and `/progress` stay. |
| 2026-10-10 | Zero `unsafe` outside a listed core (`docs/ZERO_UNSAFE.md`): every module outside `unsafe-core.toml` compiles under `#[forbid(unsafe_code)]`, set on its `mod` declaration; the core (hardware, boot, the host harness, a runtime of primitives, `explicit_bzero.rs`) is budgeted and reviewed; the legacy total only falls, an LZ sync aside; "redesigned" means "compiles with `forbid`"; N2 becomes "Core runtime", N9 "Close" is added; first slice pipe(2); `Adapter` a safe trait checked by `lz check`; `reimplemented` normal for `forbid` modules; Miri and the core crate decided at N9. Iterative: the plan follows what each step teaches. |
| 2026-10-16 | **v2 of the zero-unsafe plan** (`docs/ZERO_UNSAFE.md` section 0, decisions 20-24): the kernel is the crate `sys/kernel/` with `#![forbid(unsafe_code)]` at its root; `sys/abi/`, also `forbid`, is OpenBSD's userland interface as the loadable module `abi_openbsd.ko` with no logic (linked into the kernel image since decision 47, 2026-11-06); `sys/hal/` holds the only `unsafe` (hardware and runtime, ceiling 2,150 at N2); `bsd` (the LZ tree) is replaced subsystem by subsystem through bridges registered in `hal` and deleted at N9; develop first, compile later (no build per commit; `just check` and QEMU at the milestone close). Supersedes the row above: no core list, no per-module `forbid`. |
| 2026-10-18 | Decisions 42 and 43 (`docs/ZERO_UNSAFE.md` section 10): N3's performance regression measured before N4 (a release diagnostic, host microbenchmarks over the real `kernel::vm`, seven optimizations: host fork and exec -36 to -49 %; under QEMU amd64 `forkexit` -12 %, `forkexec` -10 %, arm64 unchanged, the rest in the pmaps and the trap), and the hot-path rule: `Bench:` lines before every hot-path commit, an op more than 10 % slower without a reason stops the agent. |
| 2026-10-18 | **Decision 44: arm64 first.** Only arm64 is built, booted and measured until N10 homologates amd64 (`EMIBSD_ARCHS`, landed by N4.0); no amd64 code is written or fixed before then; the planner records the amd64 constraints of every `hal` boundary type; N9 closes on arm64 with the amd64 tree frozen; N10 homologates amd64, N11 verifies (the TRACTOR gaps of 2026-10-17), N12 closes performance on both archs. The user's reason: the tokens spent advancing two architectures in parallel. |
| 2026-10-22 | EmiBSD.LZ's repository moved to the EmiBSD organisation as `EmiBSD/LandingZone` (public; GitHub redirects the old URL). `lz/PINNED.md` and every link follow; the name of the stage stays EmiBSD.LZ. |
| 2026-10-22 | The user's decision: the repositories are named for what they hold. EmiBSD.LZ is **LandingZone** (`EmiBSD/LandingZone`), the native system's repository is **Kernel** (`EmiBSD/Kernel`), and the website is `EmiBSD/Portal` (www.emibsd.org); the operating system keeps the name EmiBSD. `LZ` stays LandingZone's short name in the tooling (`lz/`, `cargo xtask lz`, the `LZ:` trailer and `//! LZ:` lines). Supersedes the row above's last clause; older rows keep the names of their day. The old landing page in `docs/` (emibsd.github.io/Kernel) is retired, GitHub Pages turned off for this repository, and LandingZone's Issues are turned on (they had been off since the transfer). |
| 2026-11-06 | **Decision 47: the ABI is linked into the kernel image** (`docs/ZERO_UNSAFE.md` section 10): `abi_openbsd.ko` no longer exists; `abi` stays a crate of its own, `#![forbid(unsafe_code)]`, no logic (`abi-check` R1-R5 unchanged), reaching the kernel only through `KernelApi`, which `bsd`'s boot glue hands `abi::abi_init` before `main()` (Cargo keeps `abi` away from `kernel` and `bsd`; `hal`'s public API acts on the kernel's own state, so `abi-check` R6, the user's answer to the slice's review, confines `abi` to `hal::api`, `hal::sys::*` and `hal::syscall`'s types); the syscall ABI is identical, the boot line reads `abi: 331 syscalls, 170 native`. The loader, its 3 `unsafe`, the module windows, the `ModulePlatform` bridge, hal's `module-rt` and the second file on every medium go; decision 22's module and decision 29 are superseded. |
| 2026-11-07 | **Decision 48: the ELF note name "EmiBSD"** (`docs/ZERO_UNSAFE.md` section 10): `exec_elf` accepts the ident note named "EmiBSD" beside "OpenBSD", with the same id, for Userland's renamed binaries; no numeric value changes and OpenBSD binaries exec as before. A deliberate, bounded exception to the unchanged-userland and lz-sync-only rules of CLAUDE.md; any further rename is a decision of its own. |
| 2026-11-11 | **Decision 49: the kernel is built with EmiBSD's own toolchain** (`docs/ZERO_UNSAFE.md` section 10): the justfile runs DevTools' Rust straight from `~/devel/emibsd/toolchains` (no rustup; `just cargo` for a bare cargo); arm64's target is `aarch64-emibsd-none-softfloat`; the linker and `llvm-objcopy` are DevTools' LLVM's. Never rustup or an official toolchain. amd64 follows at N10; the userland's compiler is a separate switch. |
| 2026-11-26 | **Decision 51: N7's scope** (the user, on the N7 plan's U2-U10): the drivers arm64's `ioconf.rs` does not configure move with amd64 to N10 (`adapted` at N7, redesigned with their smokes at N10); the LZ pin stays at e8249449 through N7 ("LandingZone esta con un trabajo muy incompleto": no fetch, LZ's TD commits on moved files are `reimplemented` later); `Devsw` is replaced at N7.3c and its legacy rows (pf's device) are paid at N8; one OpenBSD driver LZ did not port is added as the driver model's test, an exception to the rule that LZ's gaps come from LZ, with LandingZone told by a note left in its checkout; N7's hot paths (virtqueue enqueue and dequeue, interrupt dispatch, `device_lookup`, `bus_dmamap_load_mbuf`, `sd`'s strategy) join decision 43's list with `sys/kernel/benches/dev.rs`; wave D runs two wide, minding the weekly token limit; U2, option A: the arch glue's logic (the DMA segment loop, interrupt routing, the FDT and ACPI glue) is rewritten as safe code in `kernel`, and only the hardware access (registers, cache maintenance, ID registers, CPU start) lands in `hal` as small primitives with their proofs, `hal` about 300 at N7's end under the unchanged ceiling of 600 (option B, the glue files moved whole into `hal`, about +675 and a ceiling above 900, was declined). |
| 2026-11-26 | **Decision 52: `abi` calls the kernel directly** (the user, option A of three): the chain is userland -> `abi` -> `kernel` -> `hal`; `abi` depends on `kernel` and names only `kernel::api` (one function per system call, enforced by `abi-check`), `hal::api` and its `KernelApi` table go (they existed for the loadable module of decision 22, gone since decision 47), so a system call is a direct call instead of an indirect one; `hal` keeps only the trap's entry and the dispatcher `abi` registers, and the passive `hal::sys` and `hal::syscall` types. Rejected: B, a composition root where the image crate fills an `abi`-defined table (one indirect call per system call, about 980 lines moved, the same isolation `abi-check` already gives); D, a trait in `abi` that `kernel` implements (the kernel would name OpenBSD's ABI). `.claude/rules/abi.md` rewritten. |
| 2026-11-26 | **Decision 53: abi owns the system call convention; hal is only the cable** (the user, on N7.abi2's brief): the trap still enters `hal`'s vector (the hardware), but `hal` interprets nothing userland sends: it hands `abi` a `&UserRegs` view of the frame (three methods, no unsafe added) and `abi::arch::<arch>` reads the number and arguments, writes the return register and the carry, decides a restart and a forked child's first return, then calls `kernel::api::syscall_return`. Registers are a per-arch `Gpr` enum with names (the domain, not numbers). `hal::syscall::dispatch` goes; frozen amd64's call site waits for N10. One more frame borrow per system call is accepted until the N7 close measures it (fallback written in the brief: `hal` copies the registers `abi` declares at registration in its own entry borrow). `sendsig`/`setregs` (the signal frame, exec's registers) stay in `hal` for a later N7.abi3 with the user's go. R6 of `.claude/rules/abi.md` widened accordingly. Why: a second ABI (an EmiBSD-native userland after N9) becomes one more safe crate, with `hal` untouched. |
| 2026-11-26 | **Decision 54: `sysdefs`, the basic types in one leaf crate under every layer** (the user, "me parece perfecto"): OpenBSD's basic types, constants and `#[repr(C)]` ABI structures, which lived in `hal::sys` (72 modules), are the crate `sysdefs` (`sys/lib/sysdefs/`, beside `libkern` and `libz`), `#![forbid(unsafe_code)]`, no dependencies, no state, no logic; `hal`, `kernel`, `abi` and `bsd` depend on it (no re-export: every importer names `sysdefs::`). **sysdefs = data shapes, hal = byte reinterpretation**: `AbiPod` and `abi_pod!` (a safe marker and its compile-time layout checks) moved in, but every function that views bytes as a value or a value as bytes is `unsafe` underneath and stays in `hal` (`hal::user::{bytes_of, pod_from_bytes, zeroed, AbiBytes}`, `hal::mem::pod`, the extension traits of `hal::sysbytes`), with the tests that need them. Why: one definition of each shape instead of each layer inventing its own (`Register` and `Timespec` were each defined twice, and are now one), `abi` no longer touches `hal` for data (R6 shrinks to `hal::syscall`'s types and `set_handler`), and `hal` holds only mechanism. `libsa` (the boot loaders' library) keeps its own copies of `Dev`, `Off`, `Mode`, `Time`, `Uid` and `Gid`: they are not all identical to the kernel's and it is tested against `bsd`'s headers, so it is not switched; the page arithmetic of `Paddr`/`Vaddr`/`Vsize` (const shifts and masks over `sysdefs::base::param`, asserted equal to the machine's by `hal`) moved with the types so no call site changed |
| 2026-11-26 | **Decision 55: the kernel's `sys/lib/` crates hold no `unsafe`** (the user, "sip"): `libkern`, `libz` and `sysdefs` are `#![forbid(unsafe_code)]` at their roots; `libsa`, the boot loaders' library, stays the declared exception, since the loaders are separate binaries that run before the kernel. `explicit_bzero` (one volatile store) moved into `hal::mem` as a safe function with a spelled-out `SAFETY` argument and a compiler fence; `StaticCell` (the `static` with interior mutability, 9 `unsafe`) split in two copies: `sys/sys/staticcell.rs` for `bsd` (about 52 files, dying with its last user at N9) and `sys/lib/libsa/staticcell.rs` for the loaders (`libsa`, `sys/stand/boot` and the efiboot crates, which do not depend on `bsd`). Why: the boundary of `unsafe` is the crate, and a leaf library that the kernel layers share should not be the one place it hides; the second copy costs one small file in a crate that is excepted anyway, and the legacy `unsafe` count does not rise (the copy keeps its `unsafe-core.toml` classification) |
| 2026-11-26 | **Decision 56: `entry` is the crate userland traps into; `hal` stays the only crate with `unsafe` Rust** (the user: "mi objetivo [es] evitar a toda costa que userland entre directo a hal"; "kernel ni hal deberian llamar a entry"; taken with the plan's ten points as recommended, `docs/ENTRY.md` section 10). It amends decision 20's "a HAL crate ... holds the only `unsafe` the system has". A fifth crate, `sys/entry/`, owns every instruction a trap from userland runs first: the vector tables, the switch to the kernel's page tables, the arrival stubs and the save of the user's registers; then, in safe Rust, the classification of the event and the calls down: `abi` for a system call, `kernel` (`kernel::trap`) for a fault, a signal and the work before the return, `hal` for an interrupt, the FPU and the frame. Its root is `#![deny(unsafe_code)]`; one module, allowed, holds one `global_asm!` and nothing else; it has no `pub` item, no state and no registration, and only the image crate names it. No code of `kernel` or `hal` calls, branches to or stores a symbol of `entry`; `hal` knows the pages userland runs with by the linker script's bounds and writes their address to the CPU's vector register. The way out is downward: the kernel runs the AST loop over `hal`'s exit gate, `entry`'s assembly ends by branching into `hal`'s exit, and a new thread leaves through `hal -> kernel -> hal`. `entry`'s assembly is part of the proof of `hal`'s frame premise, written in both crates. The chain is userland -> `entry` -> `abi` -> `kernel` -> `hal`. `hal::syscall`'s registration (`set_handler`, `SyscallFn`, `ChildFn`, `HandlerInfo`) and `abi_init` go: decisions 47, 52 and 53 are amended, `abi` registers nothing. Enforced by Cargo, the lint and `cargo xtask entry-check`. What `hal` still calls upward on a trap from userland is listed, each with its milestone: `bsd`'s `CpuHooks` and interrupt dispatch (N7), the registered interrupt handlers and the thread start (for ever). amd64 is N10's: its interrupt table serves both rings, so there the CPU also vectors into `entry` from kernel mode, a caveat signed at N10 with the choice of option. Why: the first instruction a user program's trap runs was `hal`'s, and `hal` called upward through eight registrations. Rejected: the vectors left in `hal`; a shared assembly file; an exit that does not return; a `forbid` root (it refuses `global_asm!`). Not built yet: four slices after the removal of Limine (coverage, the way out, the crate, the documents); until they land the tree is as decisions 20, 52 and 53 describe. Amended by decision 58 (2026-11-27) before E2 merged: the vectors, the stubs and the EL0 save stay in `hal`, `entry` holds no assembly and is reached from `hal`'s assembly by one symbol, the two rules are restated, and decision 20 is not amended; of this row the sentences on the assembly, the linker bounds, the proof, decision 20 and amd64 no longer hold, and row 58 says which |
| 2026-11-26 | **Decision 57: Limine removed; every boot goes through boot(8)/efiboot** (the user: "quita limine y usemos unicamente boot", "eliminalo nomas deja cojo amd64"; the plan's U1-U7 taken as recommended: "si tomas las u1 a 7"). The kernel is booted only by OpenBSD's `boot(8)`/efiboot: on arm64, QEMU -> EDK2 -> `BOOTAA64.EFI` -> `/bsd` on an FFS root -> `locore0.S` -> `bootarg_main`. `sys/bsd/stand/` keeps `mod.rs` and `bootarg.rs`; `limine.rs`, `fdtfb.rs` and `limine.conf` are deleted, with `BootInfo`'s modules and frame buffer, the boot-module path of init and `exec_image`. xtask has one image builder (`efiboot::image`, `efiboot::tree_image`; shared images `target/efiboot/<arch>/emibsd-{tree,init}.img`, read-only under QEMU `snapshot=on`); the smokes' root is the tree as an FFS `a` partition found by the DUID efiboot passes, and init is `/sbin/init` exec'd through `check_exec` as in OpenBSD. `selftest=` is a preset the image builder writes into the kernel file (IDIOMS). Why: a second loader meant a boot path OpenBSD never runs (its modules, command line words, MP request, frame buffer response) beside the one the release uses, and efiboot's 64 MB block rules out the 96 MiB ramdisk module. Rejected: keeping Limine for amd64 until N10 (a builder kept alive for a frozen arch), keeping both on arm64, shrinking the tree into a miniroot kernel (every smoke would boot `bsd.rd`, not `bsd.mp`) and raising efiboot's block (a loader deviation from the C). Consequences: amd64 is unbootable until N10's first step (decision 44), which converts its recipes to boot(8); smoke-ahci boots the shared image and the AHCI disk is a data disk, because `setroot`'s `RB_ASKNAME` prompt is an LZ gap; `unsafe-report` counts `sys/bsd/stand/` with `bsd` (crates `boot` 629 -> 574, `bsd` 6861 -> 6864); the bench `pagefault` median rose 117055 -> 130767 ns (a run of Limine with a disk root gave 115086, so the rise follows the loader) and is accepted as the new baseline, its cause left for N12; `boot-arm64` 9.55 -> 9.12 s, `pipe` 229148 -> 241109 ns, tcpbench 94.0 -> 92.3 Mbps. |
| 2026-11-27 | **Decision 58: `entry` dispatches and `hal` keeps every instruction of the trap; decision 56 is amended, decision 20 is not** (the user: "todo trap desde userland lo clasifica y lo despacha solo `entry`, con llamadas directas hacia abajo; nada se registra en runtime"; "`kernel` nunca llama a `entry`; `hal` lo alcanza solo por un único símbolo resuelto al enlazar, desde su assembly, y no guarda ningún puntero"; "lo que me importa es eliminar los punteros registrados y que el despacho baje, no de qué crate es la primera instrucción"). These two rules replace decision 56's two ("userland never enters `hal`"; "neither `kernel` nor `hal` calls `entry`"). All the assembly of the trap stays in `hal`, as it is on `main`: the vector tables, the arrival stubs, the EL0 register save, the restore, `tramp_return`; the tables are `hal`'s own again, addressed by its labels and not by position from the linker script. `entry` (`sys/entry/`) is safe Rust with no `global_asm!`: it receives the `Arrival` and the vector slot, classifies (the slot, then the exception class: a closed `match` fixed when the kernel is built, the user's lock of the same day) and calls down: `abi`'s one entry function for `svc`; `kernel::trap`'s function of the class for a fault, `udf`, `brk`, a single step, an alignment fault, an identification register's read, the FPU and SVE traps, BTI and FPAC; `hal`'s `Arrival` for an IRQ, an FIQ and an SError; a class the list does not name takes `trap.c`'s `default:` through `kernel::trap`. It returns `hal`'s `UserExit`; `hal`'s exit masks IRQ and FIQ itself before it restores the registers, so its proof does not rest on the code that carried the token. The export: `entry`'s root is `#![deny(unsafe_code)]` and exactly one item is allowed, `#[allow(unsafe_code)] #[unsafe(no_mangle)] extern "C" fn` taking the `Arrival` and the slot and returning the `UserExit`, with no `pub` (edition 2024 makes `no_mangle` an unsafe attribute, which a `forbid` root refuses); `hal` publishes the signature its assembly assumes (`UserTrapFn`) and `entry` pins its function to it with one `const` assertion, so the one fact `hal`'s proof takes from `entry` is checked by the compiler. `hal`'s assembly calls that symbol with `bl` from its four EL0 handlers, between the save and the restore; no Rust of `hal` names it and nothing stores its address (the precedent of a link-time call from `hal`'s assembly is `bl pmap_setttb`, `sys/hal/arch/arm64/cpuswitch.S:74`). Counted: `entry` `unsafe 1` (the attribute, kind Other) and `asm 0`, and `unsafe-report --check` holds exactly that; the export adds nothing to `hal`'s count. `hal-check` gains a rule: `hal`'s assembly names exactly one symbol of `entry`, by `bl` only, and nothing else under `sys/` names it; `hal`'s assembly names one other symbol above it, `bsd`'s `pmap_setttb` (the context switch, not the trap), listed in the rule with its date and gone with `bsd`'s arm64 glue. `entry-check` keeps who may name `entry` (E2), no state and no loop (E4), the door (E5) and the lock's three rules; it changes E1 (no `.S` and no `global_asm!` under `sys/entry/`) and E3 (one `allow`, on the exported item); it drops E6, E7 and E8, which checked assembly `entry` no longer has. In E8's place a register round trip joins `diff-openbsd`, runs on OpenBSD too and is equal before anything moves: x0-x30, sp, NZCV, TPIDR_EL0, V0-V31, FPCR and FPSR filled with a pattern and compared after a system call, a resolved page fault, an interrupt during a loop and a signal handler with `sigreturn`. What stays of decision 56: `Arrival`, the exit gate and its `UserExit`, `kernel::trap`, the forked child's return as data, `abi` registering nothing (`set_handler`, `SyscallFn`, `HandlerInfo`, `abi_init` and `hal`'s `TrapHandler` go), the lock, the bench (+10 %) and coverage criteria, and E0 and E1 as built. Below `entry`'s direct calls three registrations remain, each with its date, as decision 56 listed them: `kernel::trap`'s table, which `bsd` installs until N9; `bsd`'s `CpuHooks` and interrupt dispatch (N7); the registered interrupt handlers and the thread start (for ever). The round trip makes its system call from a site the test pins itself (OpenBSD kills a `svc` outside the pinned sites, `sys/sys/syscall_mi.h:55`) and leaves nothing out: where OpenBSD's own C changes a register (the result, the carry; FPSR and FPCR after a signal handler, which the signal trampoline does not write back) the step expects that value. What it replaces: the vectors, the stubs and the EL0 save in `entry`; `entry`'s one `global_asm!` and its `asm 1`; the linker section for the pages userland runs with and `hal` reading its bounds; `entry-check` E6-E8; "`entry`'s assembly is part of the proof of `hal`'s frame premise"; and the amendment of decision 20, which stands as written: `hal` is the only crate with assembly and the only one with an `unsafe` block. amd64 (N10; nothing is built, decision 44): rule 1 reads "every trap the CPU takes at CPL 3 (the user arm of `alltraps` and of `INTRENTRY`, and `Xsyscall`) is classified and dispatched only by `entry`"; rule 2 reads "`hal` reaches `entry` through the one symbol, named only in the user arm of its stubs, and stores no pointer: the IDT's gates and `LSTAR` hold `hal`'s stubs"; no kernel-mode event runs an instruction of `entry`, so decision 56's caveat on rule 2 is gone; the non-maskable interrupt and the double fault, which the C serves on one path for both rings, are placed by the user at N10. Why: moving the vectors and the EL0 save split the save/restore pair over two crates, made `hal`'s soundness proof depend on another crate's assembly, forced an amendment of decision 20 and did not hold on amd64. Rejected: the vectors in `entry` (decision 56's first shape, built on a branch and never merged); `#[unsafe(export_name)]` (the same lint and the same count, no gain); a linker alias to the mangled name (it carries a per-build hash); a shim exported by `bsd` (new `unsafe` in the legacy crate and a `pub` item in `entry`). Signed by the user on 2026-11-27 with the planner's points as recommended. Not built yet: E2 resumes with the round trip; three of the branch's six commits are reused as they are (`docs/ENTRY.md` section 11) |
| 2026-12-20 | **Decision 59: N8's scope and shape** (the user: U1 "NO TE MUEVAS DE LA VERSION FIJADA", said three times, then "ok con las dudas de 2 a 13", the recommended options of `DECISIONS-N8.md`): U1 no LZ commit after the pin `e8249449d905` is read, triaged or applied during N8, and the pin does not move; U2 `pf.rs` and `pf_table.rs` are N8's, not N12's; U3 hfsc, fq_codel, `ifq.rs`'s `IfqOps` adapter, ip_spd, ip_ipip, if_enc and the IPsec halves of three files are N8's, the switch's tables are N9's, the seven odd devices (rd, ipmi, midi, mem, com, lpt, gpio) stay behind one legacy adapter; U4 the shims' `*_CD` statics move at N9.1 with `cfdata[]`; U5 the leaf crate names `hal::mem::explicit_bzero` and one typed helper only (option C), held by `hal-check`; U6 `xform` goes with crypto(9) into `kernel`, the leaf crate is on `sysdefs` and `libkern` with no state; U7 four `hal` pieces: the typed wipe, the FP reset in exec's registers, the signal trampoline bytes and the two-lock list for pf's states (its API by 5a); U8 the new code is built beside the old and flipped once, jointly; U9 the missing coverage is written first (slice 0b); U10 the area smokes run at the six image-changing slices and `just ci` once at the close; U11 the OpenBSD sparse clone is widened at its pin by `regress/sys/{crypto,net,netinet/ipsec,kern}` (read-only); U12 one debugger takes the futex rows on day one, before the bench baseline; U13 the exit criterion is restated and `ProcGlue`, `FileGlue` and `Devsw` are re-dated N9. U14-U18 still open. Recorded in `docs/ROADMAP.md`'s N8 and N9 rows and `bridges.toml` |

## Later

Graphics (drm, nouveau, Mesa, GSP firmware) is a proposal for LZ after M17; it would reach this
system through `lz-sync` like any other LZ work.
