# The unsafe budget

**v2 (2026-10-16, docs/ZERO_UNSAFE.md section 0, decisions 20-24) supersedes the core list
and the per-module `forbid` below:** the boundary is the crate. `sys/kernel/` and `sys/abi/`
carry `#![forbid(unsafe_code)]` at their roots (no budget: the build refuses one `unsafe`);
`sys/hal/` is the only crate with `unsafe`, under `hal_ceiling` in `unsafe-budget.toml`
(lowered by `--write`, raised only by the user, in a commit of its own, when a milestone adds a
listed piece: 2,150 at N2, 2,230 by N7); `sys/bsd/` (`bsd`, the LZ tree), legacy under a
`legacy_ceiling` that only fell, was deleted at N9.15 with its ceiling. `cargo xtask
unsafe-report` prints, beside its rows, a `crates` block: `kernel`, `abi`, `hal`, `lib` (the leaf crates under `sys/lib/`:
`sysdefs`, `libkern`, `libz`, forbid like `kernel` and `abi`), `init` (`init/`, the first program of the boots without a userland: its own row, N15-D1), `entry` (two attributes, decision 75) and `boot` (`sys/boot/`, the
loaders), files and
`unsafe` each, and the headline ends with them. Since N9.0.4 it also prints `frozen` (`sys/frozen/`, in no
crate until N10): its `unsafe` left `bsd` by a move, not a reduction, and no budget, floor or ceiling
reads it; `unsafe-report` refuses a crate file that names one of its files. `--check` fails when `kernel`, `abi` or `lib` is above 0,
`hal` above `hal_ceiling` (`[ratchet]`, lowered by `--write`, raised only by the user), when
a file that `unsafe-core.toml` does not list holds one `unsafe` (but `init/`'s, under its row,
and the frozen tree's), or when a file under `sys/` is in no crate; the rows `kernel`, `abi` and `hal`
have no per-row budget. `hal-check` and `abi-check` (`xtask.md`) run in `just check`. The v1
groups below still print (`legacy` is `init/`'s 11, and what the pace baseline reads);
`forbid_floor` still gates; `unsafe-core.toml` is still read for them.

Safety is the first goal of the native system (`docs/PHASE2.md`): zero `unsafe` in the kernel
(`docs/ZERO_UNSAFE.md`). The budget makes that measurable and keeps it from regressing.

- v1 (2026-10-10 to 2026-10-16, superseded; kept so the v1 tool's output still reads): the core
  was the list of paths in `unsafe-core.toml`, and every module outside it was `forbid` (the
  attribute on its `mod` declaration) or legacy; the `forbid` count never fell and the legacy
  total never rose, except in the re-baseline commit of an LZ sync (below). In v2 the crate is
  the boundary (the header above); the modules `forbid` under v1 keep the attribute until they
  move into `sys/kernel/`.
### The v1 groups (beside the crates of docs/ZERO_UNSAFE.md 0.4)

- `cargo xtask unsafe-report` prints, beside the per-subsystem rows, the three groups over the
  kernel counts (test code apart): core (the `unsafe` in the files of `unsafe-core.toml`, per
  row), `forbid` (the modules so declared, read from the module tree down from every `lib.rs`
  and `main.rs`, out of all the modules under `sys/` that `lineage.toml` tracks) and legacy
  (the `unsafe` outside the core). It also prints the shape counts (`StaticCell` uses,
  `unsafe impl Send`/`Sync`, `Cell<*const|*mut T>`, `UnsafeCell`) per subsystem, per module
  with `--shapes`; they gate nothing.
- `unsafe-budget.toml` holds the `[ratchet]` table (`forbid_floor`, `hal_ceiling`) and, per
  `cargo xtask unsafe-report` row (`kern`, `uvm`, `net`, `dev/pci`, `arch/amd64`,
  `lib/libkern`, ...; named as LZ lays the files out, so `sys/frozen/kern/` would be `kern` and
  `sys/boot/libsa/` is `lib/libsa`), the kernel total (blocks + fn + impl + trait + other) the subsystem may
  not exceed; the core's rows among them. Test code is not budgeted.
- `cargo xtask unsafe-report --check` runs in `just ci` and fails when any subsystem exceeds its
  budget, when the `forbid` modules fall below `forbid_floor`, when an `unsafe` is out of its
  place (above), or when a pattern of `unsafe-core.toml` names nothing.
  `cargo xtask unsafe-report --write` records the totals and the groups in `docs/STATUS.md`,
  lowers the budgets to the current counts, raises the floor and lowers `hal_ceiling`; it never
  moves any of them the other way.
- Raising a budget is a commit of its own (`build: raise the unsafe budget of <subsystem> to
  <n>`) with the reason in the body, after the user's OK. A redesign that needs more `unsafe`
  than LZ had is suspect by default.
- An LZ sync re-baselines the budget (the user's decision of 2026-10-10, after the M16 sync
  brought 122 inherited modules and put 14 rows over or without a budget): once its `lz-sync:`
  commits and the pin bump are in, one `build: re-baseline the unsafe budget after the LZ sync
  to <12-hex>` commit raises each row to the count the synced tree has, with the before/after table and the LZ range in
  the body; `forbid_floor` never falls. It covers only what the inherited files and the
  cherry-picks into inherited files brought: a row that grew because of an adapted or
  redesigned module is raised only by the user, as above.
- Every commit whose change moves a subsystem's count carries the trailer
  `Unsafe: <subsystem> <before> -> <after>`, numbers from the tool, one line per subsystem.
- In a redesigned module, every `unsafe` that stays has a `// SAFETY:` that is a soundness
  argument: the invariant, who establishes it, who upholds it, and why the operation cannot
  violate it. "The C does this" is not an argument. Every `unsafe fn` has a `# Safety` section;
  `static mut` stays forbidden; the workspace lints stay denied and are never `#[allow]`ed.
- A safe abstraction that replaces `unsafe` across modules (a typed MMIO accessor, an owned
  DMA buffer, a lock that owns its data) is a row of `docs/IDIOMS.md` and, if it wants a crate,
  goes through the dependency allowlist (`rust-kernel.md`).
- `docs/STATUS.md` keeps the baseline table (the totals at `lz-origin`) next to the current
  ones; a milestone's exit criterion names the subsystems it lowered and by how much.
