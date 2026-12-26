# Zero unsafe in the kernel

The kernel is a crate the compiler refuses to build with one `unsafe` in it; the only `unsafe`
of the system lives in a small HAL below it, proved site by site; an ABI crate above it keeps
OpenBSD's userland interface byte-identical and decides nothing. Section 0 is the plan in force (v2,
2026-10-16); section 10 is the decisions log; v1's sections are in docs/ZERO_UNSAFE_V1.md.

## 0. v2 (2026-10-16): the kernel is a crate with no `unsafe`

Decisions 20 and 21 (section 10) replace the shape of sections 4, 6 and 7: the kernel is not
"the LZ tree with a listed core", it is a **new crate with `#![forbid(unsafe_code)]` at its
root**, and the LZ tree is what that crate replaces. Everything below here is the plan in force;
v1 and its measurements are docs/ZERO_UNSAFE_V1.md.

### 0.1 The crates

The one diagram of the architecture. Every other drawing (a chat, a slide, a session's notes)
is a copy of this one or wrong.
The module view of it, the crates at N9 box by box, is in `README.md` ("The target: the
kernel at N9", 2026-10-21); it follows this section and 0.8, never the reverse.

```mermaid
flowchart TB
    L0["0 · USERLAND of OpenBSD<br/>binaries unchanged · ABI byte-identical"]
    LE["1' · entry · sys/entry/ · linked into the kernel image (decisions 56 and 58)<br/>#![deny(unsafe_code)] · one #[allow(unsafe_code)] item, the exported symbol (unsafe 1, asm 0)<br/>classifies every trap from userland: the vector slot, then a closed match on the exception class · no state, nothing registered"]
    L1["1 · abi · sys/abi/ · linked into the kernel image (decision 47)<br/>#![forbid(unsafe_code)] · 0 unsafe · translation only, no logic<br/>syscall table (Native | Legacy) · bytes ⇄ the kernel's types · errno from Result"]
    L2["2 · kernel · sys/kernel/<br/>#![forbid(unsafe_code)] at the root · 0 unsafe, the compiler refuses one<br/>every decision of the OS · kernel::api: one function per syscall, abi's only door (decision 52)<br/>bridge traits for what has not moved yet (bridges.toml → 0 at N9)"]
    L3["3 · hal · sys/hal/ · the ONLY unsafe blocks and assembly · hal_ceiling lowered to the count at each close (35 at N2, 100 at N3), raised only by the user<br/>hardware moved from LZ by owner: the pmaps behind hal::Pmap (N3.1), then arch/amd64, arch/arm64, machine, arch/host<br/>runtime written new: Mutexed, Rwlocked, SharedRwlock + Guarded, TypedPool/PoolArc/PoolBox, MBox, MArray, KmBuf, MappedBytes, OnceStatic, List/Tree and their owned forms, UserPtr + abi_pod!, PerCpu, Refcnt, Smr, Mmio, DmaBuf<br/>the registry, the vectors, the register save and restore, the exit gate: all the assembly"]
    L4["4 · hardware · QEMU amd64 / arm64, real machines"]
    L0 -->|"trap: svc, fault, interrupt"| L3
    L3 -->|"one link-time symbol, from hal's assembly"| LE
    L3 -->|"kernel_start, once, from _start (decision 74)"| B
    LE -->|"a system call"| L1
    LE -->|"kernel::trap: fault, signal, the work before the return"| L2
    LE -->|"interrupt · the exit token"| L3
    L1 -->|"kernel::api, one function per syscall"| L2
    L1 -->|"hal::syscall's types"| L3
    L2 -->|"safe API"| L3
    L3 --> L4
    S["S · sysdefs · sys/lib/sysdefs/ · a leaf crate under every layer (decision 54)<br/>#![forbid(unsafe_code)] · 0 unsafe · data only: OpenBSD's basic types, constants and #[repr(C)] ABI structures, AbiPod and abi_pod!<br/>depends on nothing · no state, no logic, no byte reinterpretation (that is hal::user and hal::sysbytes)"]
    L1 -->|"data"| S
    L2 -->|"data"| S
    L3 -->|"data"| S
    C["C · crypto · sys/lib/crypto/ · the cryptographic primitives, one leaf crate (decision 59, U5 and U6; built by N8.1)<br/>#![forbid(unsafe_code)] · 0 unsafe · no state, no allocation, no dispatch (crypto(9) and xform are kernel's)<br/>on sysdefs and libkern · of hal only the wipe: hal::mem::explicit_bzero and explicit_bzero_pod, held by hal-check"]
    L2 -->|"primitives"| C
    C -->|"the wipe, nothing else"| L3
    C -->|"data"| S
    B["stand · sys/stand/ · the kernel image, /bsd (decision 74, N9.14)<br/>#![deny(unsafe_code)] · 1 unsafe, the attribute that exports kernel_start<br/>links the four crates · gives the kernel the ABI's facts and the build's strings · no logic, no state, held by entry-check"]
    B -->|"kernel::base::init::start, once"| L2
    B -->|"two constants"| L1
    B -->|"extern crate, so that it is linked"| LE
```

The arrows go down only, but for two. A trap from userland enters `hal`'s vectors
(assembly) and `hal`'s four EL0 handlers `bl` one symbol of `entry`, resolved when the image
is linked, which `hal` never stores (decision 56 as amended by decision 58, `docs/ENTRY.md`).
The other arrow up is the boot's: `hal`'s `_start` ends with a `bl` to `kernel_start`, the image's
first function (decision 74), before which nothing can be registered.
A trap goes on `entry` -> `abi` -> `kernel` -> `hal` (decision 52). `entry` classifies and calls
down: `abi` for a system call, `kernel::trap` for a fault, a signal and the work before the
return, `hal` for an interrupt, and it returns the exit token `hal`'s gate gave the kernel.
`abi` registers nothing (`abi_init`, `set_handler`, `SyscallFn` and `HandlerInfo` are gone;
`ChildFn` went with decision 56's E1); `SyscallFn` and the user half of `TrapHandler` are
gone with them. What still goes up below `entry` is a registration made by `bsd`'s boot glue
before `main()`, each with its date: `bsd`'s interrupt dispatch (N7; `CpuHooks` gone at N7.2c c2), the
registered interrupt handlers, the debugger and the thread start, plus the bridge
implementations. This is the whole of it:

```mermaid
sequenceDiagram
    participant HAL as hal
    participant K as kernel
    participant E as entry
    participant A as abi (linked in)
    participant B as bsd (until N9)
    HAL->>HAL: init hardware
    B->>HAL: register the bridge impls (dyn Trait in OnceStatic)
    Note over HAL: abi registers nothing. From here every trap from userland: hal's vectors save the registers and bl entry_user_trap (no pointer)
    HAL->>E: the Arrival and the vector slot
    E->>A: a system call: abi's svc (the registers as UserRegs, decision 53)
    A->>K: kernel::api (the call's function, or nosys, through mi_syscall); then abi writes x0 and the carry and calls kernel::api::syscall_return
    E->>K: any other class: kernel::trap's function of it, then the work before the return
    E-->>HAL: the exit token; hal restores the registers and returns
```


Dependencies, one direction: `bsd → abi → kernel → hal` and `bsd → kernel`, `bsd → hal`, and every one of
these crates `→ sysdefs` (decision 54, the user, 2026-11-26: the basic types in one leaf crate under every
layer, instead of each layer inventing its own; `abi` names it freely, and `hal` holds only mechanism);
`entry → abi, kernel, hal` (calls down only; nothing depends on `entry` but the image crate, and `hal`
reaches it by the one link-time symbol, never by a dependency);
`abi` calls the kernel directly, and only through `kernel::api`, one function per system
call (decision 52: the `KernelApi` table of `hal::api`, needed while `abi` was a loadable
module, is gone, so a system call is a direct call where it was an indirect one). Only the
image crate names `abi` and `entry` (`bsd` until N9, then the `kernel` + `abi` + `entry` + `hal` binary); `kernel`
and `hal` never name `abi` or `entry`, and `kernel`, `abi` and `entry` never name `bsd`. Arrows up exist only as
registrations made by `bsd`'s boot glue before `main()` (listed above) and the two link-time calls,
`entry_user_trap` and `kernel_start`.


| Crate | Path | `unsafe` | Holds |
|---|---|---|---|
| `hal` | `sys/hal/` | the only `unsafe` of the system, every site with a soundness proof, Miri on its host tests | the hardware primitives (page tables, traps, context switch, the interrupt level, ports and MMIO, caches, `bus_dma`'s hardware side, early boot: moved in from `sys/arch` and `sys/machine` with the kernel owner of each boundary, decision 26; the drivers of `sys/arch` go to `kernel::dev`, decision 28), the host test double (`sys/arch/host`), the constant headers of `sys/sys/` (decision 27: 18 at N2, `types.rs` at N3.1), the pmaps behind `hal::Pmap` (N3.1), and the runtime written new: `Mutexed<T>`, `Rwlocked<T>`, `SharedRwlock` with `Guarded` cells and witnesses (locks that own their data), `TypedPool<T>`/`PoolArc<T>`/`PoolBox<T>`, `MBox<T>`, `MArray<T>`, `KmBuf` (owned memory), `MappedBytes` (a byte view of busy frames, N3.4), `OnceStatic<T>` (the init-once static that replaces `StaticCell`), `List`/`Tree` over `'static` elements (N3.3) and the owned intrusive trees and lists (N3.5), written new for `kernel::vm` (`queue.rs`, `tree.rs`, `subr_tree.rs` stay in `bsd` for their legacy users), `PinQueue` (N8.5a0: `struct pf_state_list`, the two-lock tail queue of pinned elements), `PinTree` (N8.5a0: `RBT_HEAD` of pinned elements the tree lends, on the owned trees' red-black engine), `ArcSlot` (N8.5a0: one word holding a `PoolArc`, set once under a shared witness), `ThinArc` (N8.5g0: an `AnyArc` in one word, until N9; 1 `unsafe`, docs/SCAFFOLDING.md), `PerCpu<T>`, `Smr`, `Refcnt`, `UserPtr<T>` with `abi_pod!` (typed copyin/copyout), `Mmio<Regs>`, `DmaBuf`, the interrupt-level guard, the console primitive, the bridge registry |
| `kernel` | `sys/kernel/` | **0**, `#![forbid(unsafe_code)]` at the root: the compiler refuses any | every decision the operating system makes: memory (vm), processes, scheduler, signals, descriptors, kqueue, pipes, VFS and the file systems, the network stack, the drivers' logic, crypto, pf, pledge, unveil, exec. Its own types, ownership first, no C shape |
| `sysdefs` | `sys/lib/sysdefs/` | **0**, `#![forbid(unsafe_code)]` at the root; depends on nothing | OpenBSD's basic types, constants and `#[repr(C)]` ABI structures (what was `hal::sys`, 72 modules), `AbiPod` and `abi_pod!` (`pod`), the page geometry (`param`): data shapes only, no logic, no state; the byte views of them (`bytes_of`, `pod_from_bytes`, `AbiBytes`, `hal::sysbytes`) are `hal`'s, because a reinterpretation of bytes is `unsafe` |
| `crypto` | `sys/lib/crypto/` (decision 59, U5 and U6; built by N8.1) | **0**, `#![forbid(unsafe_code)]` at the root; depends on `sysdefs`, `libkern` and, for the wipe alone, `hal` | the cryptographic primitives, one copy for crypto(9), IPsec, WireGuard, softraid and TCP's signatures: ciphers, hashes, MACs, the AEAD and curve25519, grouped `cipher/ hash/ mac/ aead/ dh/`, with their vectors; no state, no allocation, no dispatch (the framework and `xform` are `kernel`'s); every secret wiped through `hal::mem::explicit_bzero` or `explicit_bzero_pod`, never `black_box` |
| `entry` | `sys/entry/`, linked into the kernel image (decisions 56 and 58, 2026-11-27) | **1**, `asm` **0**: `#![deny(unsafe_code)]` at the root and one `#[allow(unsafe_code)]` item, the `#[unsafe(no_mangle)]` function `entry_user_trap(Arrival, UserVector) -> UserExit` that `hal`'s assembly calls; held by `unsafe-report --check` and `entry-check` | the door of userland: the classification of every trap from a user program, nothing else. A match on the vector slot and a closed match on the exception class, fixed when the kernel is built (the user's lock); it calls `abi` for a system call, `kernel::trap` for the rest of what a program can cause, `hal` for an interrupt. No assembly (the vectors and the register save and restore stay in `hal`), no state, no registration, no loop; the `unsafe` budget is `entry`'s own number, the one `unsafe` that is not in `hal` |
| `abi` | `sys/abi/`, linked into the kernel image (decision 47; the loadable module of decision 22 until the N5 close) | **0**, `#![forbid(unsafe_code)]` (the user allowed `unsafe` here; none is needed: `UserPtr` is safe) | OpenBSD's userland interface, byte-identical: the syscall table, the `#[repr(C)]` structs (`stat`, `kevent`, `sockaddr`, `kinfo_*`, ...), ioctl and sysctl encodings, errno (the constant headers through `hal`, decision 27). Translation only (decision 21): bytes to the kernel's types, one kernel entry point per syscall, the `Result` to an errno; no check on what a value means, no state |
| `bsd` | `sys/bsd/` (the LZ tree, today's crate; `sys/` until 2026-11-26) | 10,196 in 1,069 files at the N3 close (`unsafe-report`, 2026-10-18; 10,583 in 1,103 at the N2 close, 10,604 in 1,161 before N2): 1,538 of them the hardware, the host double and the lists and trees that have not moved yet, the other 8,658 legacy (8,501 outside `unsafe-core.toml`) (a file counts as `hal` only once it compiles there), **0 files at N9** | what gets replaced. It keeps booting, running every smoke and `diff-openbsd` throughout; it links the crates and calls down into them; the kernel crate never calls it except through a registered bridge (0.3) |
| `stand` | `sys/stand/`, the kernel image (decision 74, N9.14), its binary `bsd` | **1**, `asm` **0**: `#![deny(unsafe_code)]` at the root and one `#[allow(unsafe_code)]` item, `kernel_start`; held by `unsafe-report --check` and `entry-check` (S1 to S4) | what links the other crates into `/bsd` and what only it can say: the facts of the ABI's table and the build's strings, given to `kernel::base::init::start` as values; no logic, no state |

The boot loaders (`sys/boot/`, LZ's `sys/stand`, `sys/lib/libsa` and `sys/arch/*/stand`, the kernel's own boot entry is the image's, `sys/stand/`: 574 `unsafe` in the crates block) are separate
binaries that run before the kernel; they are outside the crates of the design and unchanged. `libkern`,
`libz` and `sysdefs` stay crates of their own, leaves below `hal`, and since decision 55 (the
user, 2026-11-26) each is `#![forbid(unsafe_code)]` at its root: `explicit_bzero` is
`hal::mem::explicit_bzero`, and `StaticCell` is the frozen files' (`sys/frozen/sys/staticcell.rs` since N9.4: `bsd` has no
user left, and N10 replaces the last) and `libsa`'s (the boot loaders' own copy; `libsa`, `sys/lib/libsa` until
2026-11-26 and `sys/boot/libsa` since, keeps `unsafe`, as the boot loaders' exception). `hal::OnceStatic` replaces
`StaticCell`'s uses one by one.

Dependencies, one direction: `stand -> entry, abi, kernel, hal`; `abi -> kernel` (`kernel::api` alone)
and `abi -> hal` (`hal::syscall`'s passive types, decisions 52 and 56); `entry -> abi, kernel, hal`; only the image crate names `abi` and `entry`; plus `libkern`/`libz` under `kernel`; and `abi`, `kernel` and `hal` `-> sysdefs` (`entry` names no data of its own). `hal` depends on nothing of ours but `libkern` and `sysdefs`. `crypto` (decision 59, U5 option C and U6; N8.1) is the one leaf crate above `hal`: `kernel -> crypto`, `crypto -> sysdefs, libkern`, and `crypto -> hal` for the wipe alone (`hal::mem::explicit_bzero`, `explicit_bzero_pod`; a `hal-check` rule refuses any other `hal` path there). No cycle: a kernel-to-legacy call is a bridge.

### 0.2 What the compiler guarantees

- `cargo build` of `kernel` or `abi` with one `unsafe` anywhere, in any module, under any
  `cfg`, fails: `#![forbid(unsafe_code)]` cannot be overridden below the root. There is no
  allow list, no core list, no per-module attribute.
- `hal`'s API is safe: an `unsafe fn` in `hal` is `pub(crate)`. `cargo xtask hal-check` fails
  `just check` on a `pub unsafe fn`, on an `unsafe` block without a `// SAFETY:`, and on a
  `hal` count above `hal_ceiling` in `unsafe-budget.toml` (lowered by `--write`, never raised
  without the user).
- `abi` holds no logic: `cargo xtask abi-check` fails `just check` on a function of `abi` that
  branches on anything but the syscall number, its own conversion's `Ok`/`Err` and the byte
  layout, that calls more than one `kernel` entry point, or that exceeds the per-syscall line
  limit (decision 21), and on a path into `kernel` outside `kernel::api` or into `hal`
  outside `hal::syscall`'s passive types (`set_handler` is gone; `sysdefs` is free, decision 54; R6, decisions 47 and 52:
  linked into the image, `abi` shares `hal`'s and `kernel`'s statics; decision 53 adds
  `UserRegs`, `Gpr` and `ChildFn` (`ChildReturn` since decision 56's E1), with which `abi::arch::<arch>` owns the system call
  convention and `hal`'s trap interprets nothing userland sends).
- `entry` holds only the door: `cargo xtask entry-check` fails `just check` on assembly, a
  `static`, a lock, a loop, a function pointer or a registration under `sys/entry/`, on a
  second `unsafe` item or a signature other than `hal`'s `UserTrapFn`, on a name of `abi`,
  `kernel` or `hal` outside its list, and on a catch-all arm that is not `trap.c`'s `default:`;
  `hal-check` H7 and H8 hold the other end: `Arrival` is named outside `hal` only in `entry` and
  `kernel::trap`, and `hal`'s assembly names two symbols above it, `entry_user_trap` and the
  image's `kernel_start`, each only by `bl` (`bsd`'s `pmap_setttb` went at N9.10). `unsafe-report --check` holds `entry` at `unsafe` 1 and `asm` 0.

What `hal` still calls upward, and who registers it. These are for good, not scaffolding: each is a call
the C resolves at link time from its lowest layer, and the kernel makes it once, on the boot CPU
(`kernel::base::init`, N9.14):

| Registration | What `hal` asks | Where |
|---|---|---|
| the console (`register_console`) | a character out or in with `cn_tab` | `register_early` |
| `printf(9)`, `log(9)`, `panic(9)` (`register_printf`) | the text of `hal`'s own messages | `register_early` |
| the debugger (`install_debugger`) | `db_ktrap` for a kernel-mode trap or a panic | `register_early` |
| sleep and wakeup (`register_sleep`) | the scheduler, for a lock or a pool that waits | `register_late` |
| the memory's host (`kernel::base::pool::install`) | pages, the uptime and `yield()` for pool(9) and malloc(9) | `register_late` |
| `KernelFault` (`hal::cpu::trap::install`) | the kernel's answer to a kernel-mode page fault | `register_late` |
| `arc4random(9)` (`register_random`) | the ASID allocator's draws | `register_late` |
| the start of a thread (`kernel::proc::fork::init`) | a new thread's first step, with what `fork(2)` returns in a child | `register_late` |
| the u-areas' memory | a thread's kernel stack | `uvm_init` |
| the interrupt controller (`hal::cpu::intr::install`) | the dispatch and the priority mask | its attach |

What it does not guarantee yet (`hal`'s known soundness gaps, one row each; a gap is safe
code that could break a premise of `hal`'s `unsafe`, kept as a documented convention until a
check closes it):

| Gap | Premise it breaks | Kept by | Closed by | Milestone |
|---|---|---|---|---|
| An element of a `hal::ds::pinlist` `PinList` or `PinRing` whose own `Drop` moves its linked `PinEntry` out (`mem::replace`, `swap`, `take` with a fresh entry, the linked one forgotten): the fresh entry's drop does not panic, the element's memory goes, and the list still names it (N8.5a0's closing review, G1) | `pinlist`'s I1: the entry that drops with the element is the one linked | the convention in `pinlist.rs`'s I1 and "What stays a convention"; the four list elements with a `Drop` of their own (`Timeout`, `Socket`, `BpfD`, `Extent`) were read at N8.5a0 and none moves its entry. `PinQueue` and `PinTree` refuse an element with a `Drop` impl at compile time (`pin_queue_adapter!`, `pin_tree_adapter!`) | a pinned-drop hook in `hal` through which those elements unlink, or `pin_adapter!` refusing a `Drop` impl as the two others do once `Timeout`, `Socket`, `BpfD` and `Extent` do their unlink and teardown in such a hook or in their fields' types | to be scheduled by the user |
| A homed pool value (`Homed`, the `pool_home!` types) whose own `Drop` takes its recorded `PoolHome` out by value (`mem::replace` or `swap` with a new one) and leaves it elsewhere (found by N8.6b1's agent, by reading; no test) | `PoolArc::homed_view`'s: a home's bytes never leave the value they were recorded in, so a home that names an address proves an item is there | the convention in `homed_view`'s `// SAFETY:`; a grep of the tree (2026-12-22) finds no type that moves its home | refusing a homed type with a `Drop` impl that can reach the field, as `pin_queue_adapter!` does | open, the user's |

### 0.3 The migration mechanism

1. **A subsystem moves, it is not patched.** The unit of work is still one owner module (or
   cluster) of the ROADMAP row: the surveyor inventories the LZ module and the C, the planner
   writes the brief, the redesigner writes the subsystem **in `kernel`** from the C's behaviour
   (LZ's shape is reference, never the starting text), deletes the LZ module from `bsd`, and
   leaves in `bsd` at most a call-site adapter with 0 `unsafe` (`adapted`, `adapted_by` the
   kernel module) until the callers move too.
2. **Bridges, for the kernel's calls into what has not moved yet.** `kernel` declares a trait
   (`pub trait Vfs`, `pub trait Sockets`, ...) and holds it in a `hal::OnceStatic<&'static dyn
   Trait>`; `bsd` implements it over its legacy code and registers it in `main()` before first
   use. Every bridge is a row of `bridges.toml` (`trait`, `for`, `paid_by` = the milestone whose
   subsystem removes it); `cargo xtask` counts them; N9 requires 0. A bridge carries no logic
   of its own (the same rule as `abi`). A trait a crate declares and receives as a value
   (`hal::vm::pmap::PhysPages` passed to `bootstrap`, `kernel::file::pipe::PipeGlue` the pair's generic
   parameter) is API, not a slot: it is a row only while `bsd` implements it, and the row goes
   at the milestone whose `kernel` module implements it, the trait staying (decision 39).
3. **The syscall table lives in `abi` from N2 on.** Each entry is `Native(fn)` (translation into
   `kernel`) or `Legacy` (the fallback `bsd` registers at boot). A migrated syscall flips its
   entry; `diff-openbsd` and the smokes see no difference, which is the test.
4. **Lineage keeps every provenance rule.** A kernel module is `redesigned` with its `lz` list
   and `//! LZ:` lines; the `[[module]]` row of its copy in `bsd` is deleted, and the LZ
   file stays covered by the `lz` list of the kernel module that absorbs it (with that
   module's `[[module.fn]]` rows). `[[dropped]]` is only for an LZ file that no native module
   lists, and stays the user's decision. `lineage.toml` gains `crate`. An LZ change to an
   absorbed file is `covered-by-redesign` or `reimplemented` in `kernel` (`lz-sync.md`).
5. **Tests.** `kernel`'s host tests run on `hal`'s host backend; `just check` (build on both
   archs, clippy, fmt, `lz check`, `hal-check`, `abi-check`, `unsafe-report --check`, host
   tests) gates every commit; the smokes, `just ci`, `ci-full` and `diff-openbsd` run at the
   milestone close (the user's rule of 2026-10-16).

### 0.4 The metric

`cargo xtask unsafe-report` prints four numbers and `/progress` shows them per milestone:
`kernel` (always 0, else the build failed), `abi` (always 0), `hal` (today's hardware code plus
the new runtime; the ceiling in `unsafe-budget.toml`, lowered only), and `bsd` (legacy: the
`unsafe` still in the LZ tree, per ROADMAP row). A row is **complete when its files in `bsd`
are 0** (deleted, or a 0-`unsafe` adapter listed as such) and its subsystem answers in
`kernel`. The old `forbid` count is gone: nothing in `kernel` needs marking.

Since decisions 54 and 55 (2026-11-26) a fifth number sits beside them: `lib`, the kernel's
leaf crates under `sys/lib/` (`sysdefs`, `libkern`, `libz`; `libsa` is the boot loaders'),
`#![forbid(unsafe_code)]` at their roots, so always 0 and held there by `--check`. They are
under every layer and are not the LZ tree, so their files never count as a row's `bsd` files.

Since decision 44 (2026-10-18) a fifth class exists from N9 on: `frozen`, the amd64 tree
(`sys/arch/amd64/`, `sys/hal/arch/amd64/`, the amd64 implementations of `sys/machine`) left as
it is, `inherited`, outside every crate, until N10 homologates it; `/progress` and
`unsafe-report` print it beside the boot loaders, and a row is complete when its `bsd` files are
0 whatever `frozen` holds. Until N9 those files are still `bsd`'s and belong to N10's row.

### 0.5 Milestones, replanned

Measured on `main` at `47e1c4f` with `/progress`. "Files" and "`unsafe`" are what leaves `bsd`.
The estimate is continuous agent time (sessions open around the clock), from the one slice
measured end to end on 2026-10-16 (the typed slots: 4 h for two series of a mid-size slice);
it is the planning session's number, labelled as such, and `/progress` replaces it once five
active days have moved 100 `unsafe`.

| Milestone | Scope (what moves into `kernel`/`abi`/`hal`) | Files | `unsafe` | Exit (mechanical) | Est. |
|---|---|---:|---:|---|---:|
| **N2 Foundations** (met 2026-10-16; section 0.9) | the crates `hal`, `kernel`, `abi` exist and `bsd` links them; `hal` holds the 24 `bsd`-free machine headers and 18 constant headers of `sys/sys/` (decisions 26, 27; `types.rs` at N3) and the new runtime (locks, pools, `MBox`, `KmBuf`, `OnceStatic`, lists and trees, `UserPtr`/`abi_pod!`, the bridge registry); `abi` holds the syscall table (all `Legacy`); `kernel` holds crypto (28 files, already safe), and the first subsystem by the new path, **pipe(2)** (`sys_pipe.rs`, `pipe.rs`), with bridges to descriptors, kqueue and sigio; `xtask`: `hal-check`, `abi-check`, `unsafe-report` v2, `/progress` v2, `bridges.toml` | 2 + 18 + 24 + 18 | 21 (+ 1 moved into `hal`; + 30 new for the module loader; the hardware's remaining 1,626 move by owner: N3 the pmap cluster ~150, N4 cpu/clock/trap ~740, N7 bus/autoconf/glue ~675, N9 ddb glue and tables ~60; decision 26) | `kernel` and `abi` build with `forbid` at the root; `hal` ≤ 2,150 with every site proved; `sys_pipe.rs` and `pipe.rs` deleted from `bsd`; the 24 + 18 headers under `sys/hal/`; `just ci` and `diff-openbsd` equal (`ci-full` at N3's close, decision 24) | 8.5 d |
| **N3 Memory** (met 2026-10-18, section 0.10) | `sys/uvm/` → `kernel::vm` in owner slices (km, object, anon, amap, aobj, vnode pager, page, pmemrange, addr, map, mmap, glue; `uvm_fault` before the map, re-planned at N3.4, with `security-review.md`); the pmap behind a safe `hal::Pmap` API: no file of the cluster was movable as it stood (all 14 name `bsd`), so N3.1 redesigned the two pmaps into `hal` (the LZ pmap files and `pmap_module.rs` out of `sys/arch`); the two `cpufunc.rs` and `vm_machdep.rs` stay for N4 (decision 26) | 26 + 14 | 215 (measured at the close: `bsd` 10,583 -> 10,196, the `uvm` row gone, `hal` 35 -> 100) | `sys/uvm/` gone from `bsd`; `kernel::vm` answers every `uvm_*` call through its API; `hal::Pmap` has no `pub unsafe fn` | ~15.5 d estimated (N3.1 ~9 and N3.2 ~2 by their planners, items 3-6 of 0.8 4.5); measured: 35 h of wall time, 2026-10-16 23:01 to 2026-10-18 09:49, many agents in parallel |
| **N4 Processes** | `sys/kern/` by owner into `kernel`: timeout, task, event/kqueue, descriptors (`file`, `kern_descrip`), signals, proc, the scheduler, sysctl's core, tty; `StaticCell` uses in `kern` → `OnceStatic` | 75 + 4 (kqueue and descriptors, N2's before) + 97 of `sys/arch` (cpu, clock, interrupts, trap, syscall entry, copy, into `hal`; decision 26) | 680 + 95 (+ 742 moved) | `sys/kern/` in `bsd` holds only the VFS (N5), the sockets (N6) and the N8 files; the bridges `Proc`, `Fd`, `Kq` removed from `bridges.toml` | 15 d |
| **N5 VFS and file systems** | `sys/kern/vfs_*`, `sys/ufs/`, `sys/isofs/`, `sys/msdosfs/`, `sys/tmpfs/`, `sys/miscfs/` → `kernel::fs`; `sys/nfs/` moves at N6 and `sys/ntfs/` at N10 (D3, D4, the user's decisions of 2026-10-28), `adapted` over `Vnops`/`Vfs` until then | 161 | 850 | those directories gone from `bsd` but nfs (N6) and ntfs (N10); the eight rows `paid_by = "N5"` removed, `Vnops` and `Vfs` paid at N10 | 14 d |
| **N6 Network** | `sys/net/`, `sys/netinet/`, `sys/netinet6/`, the sockets of `sys/kern/uipc_*` → `kernel::net`, except N8's files | 99 | 1,840 | those directories gone from `bsd` but N8's files; the `Sockets` bridge removed | 18 d |
| **N7 Devices** | `sys/dev/` and `sys/scsi/` → `kernel::dev`, one bus at a time, over `hal::Mmio<Regs>` and `hal::DmaBuf`; `sys/dev/rnd.rs` last; the bus, autoconf and ACPI/FDT glue of `sys/arch` (74 files) into `hal`, its 19 drivers into `kernel::dev` (decisions 26, 28) | 383 + 74 | 4,101 (+ 675 moved; 4,124 with `softraid_crypto`, N8's) | `sys/dev/` and `sys/scsi/` gone from `bsd` but `softraid_crypto.rs` (N8) | 44 d |
| **N8 Security subsystems** | `pf*`, `if_wg`/`wg_*`, IPsec, `softraid_crypto`, `pledge`, `unveil`, `exec_*`, the crypto framework → `kernel`, each with `Security-Review:` and the area's smokes before every commit | 75 (+3 edited; counted 2026-12-20, 36 at `47e1c4f`) | 965 (849 at `47e1c4f`; 286 pf core, 169 pf edges, 86 hfsc, fq_codel and `net/ifq.rs`, 220 IPsec, 35 `ip_spd`, `ip_ipip`, `if_enc` and the IPsec halves of three files, 84 WireGuard, 5 crypto(9), 0 primitives, 1 softraid, 17 pledge and exec, 0 switch shims, 62 `net/art.rs`) | those files gone from `bsd`; `lz drift --security` against the pin empty (the user's U1: no LZ commit after the pin); the area's smokes at the six image-changing slices and `just ci` once at the close (U10) | 8 d |
| **N9 Close** | what is left: `sys/ddb/`, `sys/conf/`, `init/`, the old runtime files (`subr_pool`, `kern_lock`, `kern_rwlock`, `kern_malloc`, `smr`, `percpu`: deleted with their last user), `sys/sys/` emptied into `abi`/`kernel`; the `bsd` crate deleted; the binary is `kernel` + `abi` + `hal`; `bridges.toml` empty; `hal`'s floor recorded with its proof list; Miri green on `hal` | 14 + the old runtime 19 + the ddb glue and configuration tables of `sys/arch` (15) | 28 + 159 (+ ~60 moved) | `sys/` holds `hal/`, `kernel/`, `abi/`, `stand/`, `lib/`; `unsafe-report`: `bsd` does not exist, `kernel` 0, `abi` 0, `hal` = its floor | 5 d |
| **N10 amd64 homologation** (decision 44; after N9) | the compile-and-fix pass of the frozen amd64 tree against `hal`'s and `kernel`'s APIs at N9; the amd64 halves N4 and N7 deferred (cpu, clock, trap, syscall entry, copy; bus, autoconf, the ACPI glue; the amd64 drivers of `sys/arch` into `kernel::dev`); the orphans of decision 47 (the module window, `BootInfo::abi_module`, `BOOTARG_ABIMODULE`, the efiboot's module room; docs/ROADMAP.md, N10); the open amd64 performance of decision 42 (`pagefault` +49 %, the pmap side of the fault, `fileread`); the `deferred-to-N10` LZ records applied | the amd64 tree | its count at N9 | `EMIBSD_ARCHS=amd64,arm64 just ci` rc=0 with the recipes' amd64 expectations unchanged; `ci-full` with the amd64 installer recipes and `cd80.iso`; `diff-openbsd` amd64 0 unexpected; `bench` amd64 at or under its value before N3 per measurement, or a written reason; `frozen` 0 files; no `deferred-to-N10` record open | n/a |
| **N11 Verification** | the gaps deferred on 2026-10-17 after the TRACTOR comparison: the semantic count of unsafe operations beside the syntactic one; the six-dimension idiomaticity rubric as the reviewer's scorecard; an organic and hidden battery (OpenBSD's `regress` through `diff-openbsd`; the clone's widening is the user's); decision 8's renames; `-accel hvf` for arm64 tried once and recorded | 0 | 0 | `unsafe-report` prints operations and keywords; every module redesigned from N11 carries its six scores; the `regress` battery runs with its own `expected.toml`, 0 unexpected; the hvf result recorded | n/a |
| **N12 Performance** | what decision 42 left open, on both archs: the QEMU profile of the fault and of fork (the pmaps in `hal`, the page system's locks under TCG, the trap, the TLB shootdowns), the lookups beyond the C listed for `sys/kernel/vm/map.rs`, `zero_page`/`copy_page` over typed pages | 0 | 0 | `just bench` on both archs: every ratio at or under its value before N3 (`docs/bench/n3-before-<arch>.toml`) or a written reason per measurement; `Bench:` on every commit (decision 43); no new `unsafe`, no check relaxed | n/a |

Total: 8,906 `unsafe` out of `bsd` (8,747 legacy + 159 old runtime files), 580 + 19 files, about **112 days of continuous agent
time** at the measured pace, serial (the slices share files); this number is the planning
session's and promises nothing: `/progress` measures.

Measured pace, N7 (the user, 2026-11-26: "dale", after the plan's day figures proved far too
high). The planner sized N7's slices in agent days from LZ's lines and `unsafe`; the first day of
N7 measured them (wall time from git, subagent tokens from the session's task notifications;
the main session's own tokens are not counted):

| Work | Plan | Wall time | Subagent tokens |
|---|---|---|---|
| survey + plan + first briefs | — | ~1 h | 0.8 M |
| N7.0 + N7.1a + N7.1b (parallel, one review each) | 7.5 d | ~7 h | 2.4 M |
| N7.1c (brief, redesign, review) | 1 d | ~2.5 h | 0.8 M |
| N7.1d (brief, redesign, blocking review, closing) | 2.5 d | ~3 h | 1.3 M |
| N7.abi direct + N7.abi2 (decisions 52, 53) | — | ~3 h | 1.4 M |
| sysdefs (decisions 54, 55), mechanical, no review | — | ~1 h | 0.5 M |
| N7.2b0 (brief, redesign, blocking review, closing, fixes) | (in 4 d) | ~2.5 h | ~1.2 M |

So wave A's 11 plan days took about 10 hours and 5 M subagent tokens. Since that day an
estimate is given in wall hours and subagent tokens, from this table: a reviewed slice of the
wave-A size is 2-4 h and 0.7-1.3 M tokens (the upper end when a review blocks). The plan's
remaining 93 N7 days come to about 90-125 h and 45-65 M tokens, slice by slice, with the large
slices (N7.7 storage, N7.9 display, N7.10 usb: several redesigners each, more review rounds)
counted above the ratio; an estimate that promises nothing, revised as slices close. The binding limit is the weekly token budget, not the machine: hours turn
into calendar days only against the share of the week the user spends per day.

What does not change in any milestone: what userland sees (`abi` is byte-identical, the smokes
and `diff-openbsd` are the proof), the LZ sync (`lz-sync.md`, with `covered-by-redesign` for
dropped files), the two architectures on every commit, the per-commit `just check`.

### 0.6 The work in flight on 2026-10-16

The two branches of the typed-slots slice (`worktree-agent-ab058223a74c4dcd6` at `ade1ddb`,
series 0 and 1 reviewed; `worktree-agent-ad1fb0331db500561`, series 2 half done) redesign
inside `bsd`. Under v2 that is not the goal: `bsd` is deleted, not improved. They are **not
merged**; their shapes (`FileData` by value to the close, `CredRef`, the typed hook over `dyn
Any`, `KlistLock`) are reused when descriptors and kqueue move into `kernel` at N4. About
eight hours of agent work set aside by the architecture change; said here so it is not
recounted as progress.


### 0.7 The whole account (measured 2026-10-16 with `unsafe-report --json`)

| Today | `unsafe` | At N9 | `unsafe` |
|---|---:|---|---:|
| LZ code not redesigned (580 files) | 8,747 | rewritten in `kernel`, deleted | 0 |
| old LZ runtime files (19: `subr_pool` 58, `subr_percpu` 16, `kern_malloc` 14, `staticcell` 9, `kern_lock` 8, `smr` 8, `kern_tc` 7, `subr_prf` 7, `percpu` 7, `kern_smr` 6, `kern_subr` 6, `malloc` 3, `kern_rwlock` 2, `mutex` 2, `rwlock` 2, `explicit_bzero` 1, `pool` 1, `refcnt` 1, `systm` 1) | 159 | deleted with their last user; `hal` replaces them | 0 |
| hardware (`arch/amd64` 732, `arch/arm64` 772, `machine` 85; without `sys/arch/*/stand`) | 1,589 | the primitives (1,094) moved into `hal`; the 19 arch drivers (495) rewritten in `kernel::dev` over `hal::Mmio`/`DmaBuf` (decision 28) | 1,094 |
| host test double (`arch/host`) | 38 | moved into `hal` | 38 |
| ours (`queue`, `tree`, `subr_tree`) | 71 | moved into `hal` | 71 |
| new `hal` code, written new, each site proved: N2 runtime 120 + ELF loader 30, N3 `Pmap` ~60 (the two pmaps redesigned into `hal`, not a wrapper over moved code; 40 measured at N3.2's close with `PoolBox`), N4 `cpu_switch`/clock glue 10, N7 `Mmio`/`DmaBuf`/interrupts 60 | 0 | added by the milestone that needs it, a commit each | 230 (estimate) |
| boot loaders (`stand` 235, `libsa` 84, `arch/*/stand` 302), separate binaries | 621 | unchanged | 621 |
| **total** | **11,225** | | **2,054** |

Removed from the repository: 9,171 (8,747 + 159 + 495 − 230). `kernel` 0 and `abi` 0 by the
compiler; `hal` 1,433 by this table (the planner's estimate is ~1,700; both are estimates
until the first cluster moves; the first did at N3.1: the pmap cluster landed in `hal` at about a quarter of LZ's count, so 1,433 is an upper bound), 84 % of it the hardware primitives, the host double and the
lists and trees that exist today; the boot loaders apart. The 2,150 and 2,230 ceilings of 0.1
were set on the 1,891 figure, which counted 302 of boot-loader code; they stand as ceilings,
`unsafe-report --write` lowers them to the measured count, and they rise only in the commit
that adds a listed piece, with the user's OK.

What `cargo xtask unsafe-report` printed before N2 (2026-10-16): `kernel` 0, `abi` 0, `hal` 0,
`bsd` 10,604 (1,698 of them to move into `hal`), boot 621. At the N2 close (the first cluster
moved, pipe(2), section 0.9): `kernel` 0, `abi` 0, `hal` 35 (the runtime and the ELF loader,
ceiling 35), `bsd` 10,583 (legacy 8,726; the hardware's 1,698, one more for amd64's module
window of decision 37, move by owner: the pmap cluster at N3, cpu/clock/trap at N4,
bus/autoconf at N7, the ddb glue and tables at N9), boot 621; total 11,239. The per-close series the planning
session wrote here counted the hardware as `hal` from N2 on; it is withdrawn until the N2.2
decision (the survey of 2026-10-16: 1,627 hardware `unsafe` in 198 files, 36 of them movable
as they stand), and each close records the five numbers the tool prints.

### 0.8 The slices, milestone by milestone

Each slice is one surveyor -> planner -> redesigner -> reviewer -> `just check` cycle; the
smokes, `just ci`, `ci-full` and `diff-openbsd` run at the close. Files and `unsafe` are the
tool's at `47e1c4f`; days are continuous agent time, the planning session's estimate.

**N2 Foundations, 8.5 d.** 1. The crates: `sys/hal/`, `sys/kernel/` and `sys/abi/` with
`#![forbid(unsafe_code)]` on the last two, `bsd` linking `kernel` and `hal`, `just check` green
(0.5 d). 2. The hardware into `hal`, staged (decision 26, 2026-10-16; the survey: 135 of 198 files name
`bsd`, 1,514 of 1,627 `unsafe`): now the 24 `bsd`-free machine headers (1 `unsafe`) and the 19
constant headers of `sys/sys/` (decision 27), `git mv` with the old paths kept by `pub use`
(0.5 d); the pmap cluster with N3.1, cpu/clock/interrupts/trap with N4.1 and N4.5, bus/autoconf
with N7.0-N7.2 (the arch drivers to `kernel::dev`, decision 28), ddb glue and the tables at
N9.1. 3. The runtime, each piece with its first user in `kernel` or in the move:
`List`/`Tree` (not moved: written new with their first `kernel` user), `Mutexed<T>`, `Rwlocked<T>`, `TypedPool<T>`/`PoolArc<T>`, `MBox<T>`,
`KmBuf`, `OnceStatic<T>`, `PerCpu<T>`, `Refcnt`, `UserPtr<T>` with `abi_pod!`, the bridge
registry, the interrupt-level guard, the console primitive; `hal-check` (3 d). 4. `KernelApi`
(the vtable), the ELF loader, `abi_openbsd.ko` with every entry `Legacy` and the 41 constant
headers, the boot loaders and the installer reading two files, `smoke-abi`, `abi-check`,
`unsafe-report` v2 (kernel/abi/hal/bsd), `/progress` v2, `bridges.toml` (2 d). 5. Crypto into
`kernel` (28 files, 0 `unsafe`, already safe) (0.5 d). 6. **pipe(2)** into `kernel`: its own
`Pipe`/`PipePair` over `Rwlocked`, `PoolArc`, `KmBuf`; bridges `Fd` (descriptor and `File`
glue), `Kq` (knote/klist), `Sigio`, `Uio` (the copy); `sys_pipe.rs` and `pipe.rs` deleted from
`bsd`; the two syscall entries flipped to `Native` (1.5 d). 7. Close: `just ci`, `ci-full`,
`diff-openbsd`, docs, push (0.5 d). Out of `bsd`: 21 `unsafe` removed and 1 moved, 62 files (2 + 18 + 24 + 18; the 10 crypto files that
name `bsd` follow their unblockers, the framework at N8).

**N3 Memory, ~15.5 d** (6 d in this plan; the planners' estimates for N3.1 and N3.2 replace
items 1 and 2; met 2026-10-18, as built in 0.10, where the order changed: N3.3 took items 3's
page and pmemrange, N3.4 the owners of item 4 and the fault of item 6, which had to go before
the map, N3.5 item 5 and `uvm_addr`; no N3.6). 1. `hal::Pmap`: a safe typed API over the two arch pmaps
(`enter`, `remove`, `protect`, `extract`, `activate`; `uvm_pmap.rs` is the shape), the page
allocator's hardware side (~9 d: no movable file, two pmaps re-expressed, 55 callers, a
`security-review.md` area); `types.rs` moves in its first commit. 2. `uvm_km` -> `kernel::vm::km`
(~2 d; `uvm_km` holds the `KernelMapper`, so it follows N3.1); re-scoped at N3.2: `uvm_object`
and `uvm_anon` move with item 3's `Page` (one lock protocol with the page's owner fields),
`uvm_extern`'s `Vmspace` and `uvm` with item 5. 3. `uvm_page`, `uvm_pmemrange`, `uvm_addr`
with `uvm_object` and `uvm_anon` (86 `unsafe` + 13, the free lists over `List`/`Tree`;
`kernel::vm::Page` implements `PhysPages` and embeds `PageMd`) (1.5 d). 4. `uvm_amap`, `uvm_aobj`, `uvm_vnode`, `uvm_pager` (61; bridge `Vfs` for the
vnode pager) (1 d). 5. `uvm_map`, `uvm_mmap`, `uvm_glue`, `uvm_io`, `uvm_meter`, `uvm_percpu`,
`uvmexp`, `uvm_init`, `uvm_pdaemon`, `uvm_swap`, `uvm_unix` (bridge `Proc` for the current
vmspace, `Swap` for the device) (1.5 d). 6. `uvm_fault`, `security-review.md`, its smokes before
every commit (0.5 d). Out of `bsd`: 215 `unsafe`, 26 files; `sys/uvm/` deleted.

**N4 Processes and scheduling, 12 d.** 1. `kern_timeout`, `kern_task`, `subr_extent` (hal: the
clock interrupt as a registered handler) (1 d). 2. `kern_proc`, `kern_prot` (credentials, the
`CredRef` shape), `kern_fork`, `kern_exit`, `kern_resource`, `kern_sysctl`'s core (2 d). 3.
Descriptors: `sys/sys/file.rs`, `kern_descrip.rs`, `sys_generic` (the `FileData` shape; the `Fd`
bridge of N2 removed) (1.5 d). 4. kqueue: `kern_event.rs`, `sys/sys/event.rs` (the typed hook
over `dyn Any`, `KlistLock`; the `Kq` bridge removed) (1.5 d). 4b. `Filter<G>` over N4.4's
`Filterops<G>`, the corrective slice of decision 46 (0.11), after 5 lands (0.5 d). 5. `kern_sig`, `kern_synch`,
`kern_sched`, `sched_bsd`, `kern_kthread`, `kern_smr`'s logic (the sleep queues and run queues in
`kernel` over `hal::cpu_switch`; the `Sigio` bridge removed) (2.5 d). 6. `tty`, `tty_pty`,
`tty_tty`, `tty_conf`, `subr_log` (1.5 d). 7. `kern_bufq`, `subr_disk`, `subr_autoconf`,
`subr_hibernate`, `kern_time`, `kern_clock`, `kern_xxx`, `subr_*`, `selftest.rs` rewritten as
`kernel` tests (1.5 d). 8. Close (0.5 d). Out of `bsd`: 699 `unsafe`, 56 files + the 4 of the
old N2 (`kern_event`, `kern_descrip`, `event.rs`, `file.rs`) = 775 in 60 files.

**N5 VFS and file systems, 14 d.** 1. The VFS core: `vfs_subr`, `vfs_bio`, `vfs_lockf`,
`vfs_syscalls`, `vfs_lookup`, `vfs_vnops`, `vfs_cache`, `vfs_init`, `vfs_sync`, `vfs_getcwd`,
`vfs_vops`, `vfs_default`, `spec_vnops` (the `VnodeOps` bridge is deleted with the old vnode and
the kernel's `Vnops`/`Vfs` replace it; `Devsw` serves the block drivers until N7) (4 d). 2. `ufs` + `ffs` + `ext2fs` (43 files, 228; the `ufs` row 0 since N5.6c3) (3 d).
3. `nfs` (24, 143; moved to N6 by D3: it needs `kernel::net`'s sockets) (2 d). 4. `isofs`
(cd9660, udf; 16, 89) (1.5 d). 5. `msdosfs` (12, 60) and `ntfs` (9, 54; moved to N10 by D4) (1.5 d). 6. `miscfs`
(fuse, fifofs, deadfs) (11, 34) and `tmpfs` (8, 23) (1.5 d). 7. Close (0.5 d). Out of `bsd`:
850 `unsafe` in 161 files at the baseline; at the close 202 in 53 files remain (nfs 131 in 24 and ntfs 52 in 9, N6 and N10, and 20 adapters with 19, 2026-11-07), those directories otherwise deleted.

**N6 Network stack, 18 d.** 1. The core: `if_`, `route`, `rtable`, `art`, `radix`, `rtsock`,
`if_ether`, `if_loop`, `netisr`, `pfkeyv2`'s stub (858 in `sys/net/` minus N8's files; bridge
`Ifnet` to the NIC drivers until N7) (5 d). 2. `netinet`: `in_`, `in_pcb`, `ip_input`,
`ip_output`, `tcp_*`, `udp_usrreq`, `raw_ip`, `igmp`, `ip_icmp`, `if_ether` (38, 465) (5 d). 3.
`netinet6` (25, 355) (4 d). 4. The sockets: `uipc_socket`, `uipc_socket2`, `uipc_usrreq`,
`uipc_syscalls`, `uipc_mbuf`, `uipc_domain`, `sys_socket` (9, 155; `mbuf` over `TypedPool`;
the `Sockets` bridge removed) (3 d). 5. Close (0.5 d). Out of `bsd`: 1,840 `unsafe`, 95 files.

**N7 Devices, 40 d.** 0. `hal`: `Mmio<Regs>`, `DmaBuf`, typed interrupt handlers, `bus_space`
and `bus_dma` behind them, the attach protocol of one bus as safe traits (decision 45) (3 d). 1. `dev/pv` first,
virtio: every smoke boots on it (12, 249) (3 d). 2. `dev/pci` core and `ppb`, then `dev/ic`'s
shared chips with their `pci` front ends, bus by bus (`com`, `pckbc`, `ahci`, `nvme`, `em`,
`ix`, `re`, `vmx`, `mpi`, `azalia`, `auich`, `eap`, `vga`, ...) (135, 1,401; the `Ifnet` and
`Disk` bridges removed as each driver moves; with virtio, one PCI and one FDT driver moved,
`Driver` and `Bus` are fixed (N7.6, decision 45: five model drivers on them, the rest of the
native drivers at N7.14), every later driver implements them, and the roles come with `Devsw`
at N8) (14 d). 3. `wscons` + `rasops` + `wsfont` (47,
606) (4 d). 4. `usb` (43, 528) (5 d). 5. `acpi` (18, 205), `fdt` + `ofw` (15, 115), `isa` (19,
106) (4 d). 6. `scsi` (10, 139), `ata` (9, 82), `sdmmc` (13, 109; 114 with `sdhc_pci`'s 5, counted in `dev/pci`), `softraid` (9, 210; 8 and 187 without
`softraid_crypto`) (4 d). 7. `audio`, `midi`, `mii`, `ipmi`, `gpio`, `i2c`, `hid`, `rd`, `vnd`,
`bio`, `cons`, `puc`, `efi`, `clock_subr`, `firmload`, `microcode` (2 d; measured at N7.12b + N7.7e:
101 `unsafe` in 14 files). 8. `dev/rnd.rs` last,
`security-review.md` (0.5 d). 9. Close, with `docs/DRIVERS.md` (decision 45) (0.5 d). Out of `bsd`: 4,101 `unsafe`, 383 files (408 with `mod.rs`; measured by the
legacy-hardware study of 2026-10-17, decision 41). Honest
limit: a driver no QEMU device exercises is verified by `just check` and its host tests only;
the list of those drivers, generated by `cargo xtask drivers`, goes in the close commit.

**N8 Security subsystems, 8 d.** Every commit with `Security-Review:`; the area's smokes run at the
six slices that change the image, `just ci` and `diff-openbsd` once at the close (decision 23; the user's
U10 of 2026-12-20), and no LZ commit after the pin is read (U1). 1. pf: `pf`, `pfvar`, `pfvar_priv`, `pf_table`, `pf_ioctl`,
`pf_norm`, `pf_if`, `pf_osfp`, `pf_lb` and `pf_syncookies` (already safe, 0 `unsafe`), `pf_ruleset`,
`if_pfsync`, `if_pflog`, `if_pflow`; `hfsc`, `fq_codel` and `bsd`'s `net/ifq.rs` adapter (86 `unsafe`,
named by no earlier list; `QueueDiscipline` went at N8.7) (3 d). 2. WireGuard: `if_wg`, `wg_cookie`, `wg_noise` (1 d). 3. IPsec:
`ip_ipsp`, `ip_esp`, `ip_ah`, `ip_ipcomp`, `ipsec_input`, `ipsec_output`, `pfkeyv2`,
`pfkeyv2_convert`, `pfkeyv2_parsemessage` (220 `unsafe` in the nine); `ip_spd`, `ip_ipip`, `if_enc` and
the IPsec halves of `netinet/ip_output`, `netinet6/ip6_output` and `netinet/tcp_subr` (35, named by no
earlier list) (2 d). 4. `kern_pledge`, `kern_unveil`, `exec_*` and
the ELF loader of userland (8 files, 17 `unsafe`) and the device switch's 22 shims (1 d; their `*_CD` statics stay for N9.1, the switch's tables and the `ProcGlue`, `FileGlue` and `Devsw` rows are N9's: the user's U3, U4 and U13). 5. The crypto framework: `crypto`, `cryptosoft`, `criov`,
`cryptodev`, `xform`; `softraid_crypto` and `softraid_raid1c` (done, N8.3, with softraid's shim file); the primitives still in `sys/bsd/crypto/`
(`aes`, `rijndael`, `gmac`, `blake2s`, `curve25519`; 0 `unsafe`), one leaf crate on `sysdefs` and `libkern` with no state, its wipe the user's U5 option C (it names `hal::mem::explicit_bzero` and one typed helper only, held by `hal-check`); `xform` goes with crypto(9) into `kernel` (U6) (0.5 d). 6. Close (0.5 d). Out of `bsd`: 965 `unsafe`, about 75 files (measured 2026-12-20; 849 and 32 at `47e1c4f`).
As of 2026-12-23 items 1 to 5 are done in code: pf, WireGuard, IPsec, softraid's CRYPTO,
pledge, unveil, exec and crypto(9) are `kernel`'s, the primitives are `sys/lib/crypto/`. Of the
cluster `bsd` keeps only row functions and re-exports (`dev/rnd.rs`,
`crypto/mod.rs`, `kern/kern_xxx.rs`'s `sys_pledge`).

**N9 Close, 5 d.** 1. `ddb` (10, 15), `sys/conf/` (3, 2) and the four configuration tables,
which become one table per architecture in the kernel (decision 45, amended by decision 74's D4), `sys/reftest.rs`, `init/` (the
stand-in, 11) (1.5 d). 2. The old runtime files deleted with their last user: `subr_pool`,
`subr_percpu`, `kern_malloc`, `kern_lock`, `kern_smr`, `kern_rwlock`, `kern_tc`, `subr_prf`,
`kern_subr`, `staticcell`, `explicit_bzero` and their `sys/sys/` headers (19, 159);
`sys/sys/` emptied into `abi` and `kernel` (1.5 d). 3. The `bsd` crate deleted; the binary is
`kernel` + `hal`; `bridges.toml` empty; `hal`'s floor recorded with its proof list; Miri green on
`hal`'s host tests; `README`, `ARCHITECTURE`, `JOURNAL` (1.5 d). 4. `ci-full`, `diff-openbsd`,
push (0.5 d). Out of `bsd`: 192 `unsafe`, 33 files; `sys/` holds `hal/`, `kernel/`, `abi/`,
`stand/`, `lib/` and nothing else.

Sum: 8,906 `unsafe` and 599 files out of `bsd`; 112 days. Order of risk, highest first: the
sleep/wakeup and run queues over `hal::cpu_switch` (N4.5), the ELF loader (N2.4), the VFS
core's locking (N5.1), `if_` and the routing tables (N6.1); `uvm_map` and `uvm_fault` were N3's
(N3.5, N3.4d).

### 0.9 N2 as built (the close, 2026-10-16)

What 0.8's N2 plan became, measured on the merged tree with the tools.

- **The crates and the headers** (N2.1, N2.2 slice 1): `hal`, `kernel` and `abi` exist, the
  last two `#![forbid(unsafe_code)]`; `bsd` links `kernel` and `hal`. The 24 `bsd`-free machine
  headers and 18 constant headers of `sys/sys/` are `inherited` modules under `sys/hal/`
  (`types.rs` stays in `bsd` until N3). The lists and trees (`sys/sys/queue.rs`,
  `sys/sys/tree.rs`, `sys/kern/subr_tree.rs`) went back to `bsd` after the runtime's review:
  `hal`'s own `List`/`Tree` come with their first `kernel` user.
- **The runtime** (N2.3): `OnceStatic<T>`, `Mutexed<T>`, `Rwlocked<T>` (with `rwsleep` on the
  guard), `PerCpu<T>`, `Refcnt`, `KmBuf`, `TypedPool<T>`/`PoolArc<T>`, `MBox<T>`,
  `UserPtr<T>` with `abi_pod!`, the spl guard, CPU identity, the console primitive and the
  bridge registry (decisions 30, 32-36).
- **The ABI module** (N2.4a): `hal::api::KernelApi`, the dispatch point
  `hal::syscall`, the ELF loader `hal::module`, `abi_openbsd.ko` with the table of 331
  entries; boot(8) and Limine hand it over, every medium carries it but `cd80.iso` until
  its name is settled (decision 29; docs/ARCHITECTURE.md, "abi_openbsd.ko"). On amd64 it
  executes from a window of the kernel's L4 slot, kernel_map keeping the C's NX (decision
  37).
- **Crypto** (N2.5): 18 of the 28 files of `sys/crypto/` in `kernel`, 0 `unsafe`; the 10 that
  name `bsd` follow their unblockers, the framework at N8.
- **pipe(2)** (N2.6), the first subsystem by the new path: `sys/kernel/file/pipe.rs` (0 `unsafe`),
  generic over `bsd`'s glue through three bridges (`PipeGlue`, `UioMove`, `PipeFiles`, paid by
  N4; not the `Fd`/`Kq`/`Sigio`/`Uio` of 0.8's text); `sys/kern/sys_pipe.rs` and
  `sys/sys/pipe.rs` are gone from `bsd`; `sys/kern/pipe_glue.rs` is the 0-`unsafe` call-site
  adapter; pipe and pipe2 are `Native` in the module's table (`abi_openbsd.ko: 331 syscalls,
  2 native`). `KernelApi` v2 adds `pipe2(nr, fdp, flags)`, which carries the number for
  `pin_check` and pledge.

The glue's deviations, gone at N4 when `File`, `Klist` and `Sigio` are the kernel's:

- The klist and sigio of each pipe live in a glue-allocated `PipeKlists`, recycled and never
  freed: they stay allocated at the peak number of pipes and show under `M_TEMP` in
  `vmstat -m` instead of inside the `pipepl` items. No `diff-openbsd` scenario prints
  `vmstat -m`. Option (i), an `unsafe impl Send` for `Klist` and `SigioRef` in `bsd` so the
  pair could hold them by value, was not taken: it is the pattern decision 30 refused (an
  `unsafe impl` in `bsd` to meet a `hal` bound), and `bsd` gets no new `unsafe`.
- The file's typed slot `File::f_pipe: Mutexed<Option<PipeFile>>` costs one uncontended mutex
  and one atomic per pipe operation; `pipe_stat`'s uid and gid come from the slot (the
  opener's cred, the one `f_cred` holds), since reading `f_cred` needs `unsafe` until N4.
- Both pipe files are `FREAD | FWRITE` in the C, so a file's end travels with its handle
  (`Dir`), never from `f_flag`. The filters read four atomics (state, `peer_alive`, `cnt`,
  `size`) written only under the guard, because kqueue calls them back under the lock
  without a guard (beside decision 12). `sys/kernel/file/pipe.rs` is one file of about 2,150
  lines (code zone about 1,280), left unsplit.

Open for N3 and N4 (the reviewers' notes; N3 closed the first four, section 0.10):

- On arm64, `ModulePlatform::reserve` maps the module's range read-write in `kernel_map`
  (`km_alloc(KP_NONE)`), so a stray kernel write to a text page goes through `uvm_fault`
  instead of panicking: a `uvm_map_protect` of the range to R/RX after the loop closes it.
  amd64 no longer has the question: its window lies outside every uvm map (decision 37).
- `sys/arch/amd64/amd64/pmap_module.rs` (the window) moves into `hal` with the pmap cluster;
  arm64 then takes a window too, or PXN on its tables, for the symmetry of decision 37.
  A pure `module_leaf` function with `const` asserts would check W^X on every amd64 build.
  `sys/arch/amd64/amd64/pmap.rs` is `adapted` now, so its LZ syncs are
  `cherry-pick-conflicts`.
- `ModulePlatform` is a safe trait and `load` a safe function: a lying `image()` is undefined
  behaviour reached from safe code, accepted as the bridge N3 pays (an `unsafe trait` or
  `hal`-owned code then).
- `release` uses `km_free(KP_NONE)` (`uvm_unmap` -> `pmap_remove`); OpenBSD's `km_free` does
  `pmap_kremove` and `pmap_update` (`reference/openbsd-src/sys/uvm/uvm_km.c:700-711`), an
  `unsafe fn` in `bsd`, so not done until the pmap is `hal`'s.
- `hal::bridges::register_module_platform` is `pub` and the first registration wins (the
  `let _ =` in `sys/kern/abi_module.rs`); so does `kernel::testutil::install` for the test
  doubles. locore0's early tables with `esym` raised by up to 64 MiB were not checked by
  anyone.

Numbers at the close (`cargo xtask unsafe-report`, `hal-check`, `lz check`): `kernel` 0, `abi`
0, `hal` 35 in 72 files (ceiling 35), `bsd` 10,583 in 1,103 files (legacy 8,726, ceiling
8,726; arch/amd64 863, its budget raised by the user for decision 37), boot 621; `forbid` 320
of 1,196 modules; `lz check` 1,156 modules (1,058 inherited, 40 adapted, 58 redesigned), 157
fn rows, 60 extras; 12 bridges open (N3 2, N4 7, N7 1, N9 2).

### 0.10 N3 as built (the close, 2026-10-18)

What 0.8's N3 items became, on the merged tree (d612f9c5), measured with the tools. N3.1 and
N3.2 were integrated and booted once before the rest (the checkpoint 54f48bd4, whose `just ci`
found the two boot defects fixed in 74eabc4d and 6e996212); `sys/uvm/` is gone from `bsd`.

- **N3.0** (621a179d): the module renamed `abi_openbsd.ko` (decision 38), 41 files with the
  cargo package (`abi_openbsd`, since the `.ko` takes its name); `cd80.iso` carries it.
- **N3.1, `hal::Pmap`** (80cdbac9 .. 1fa20789). `types.rs` and the page arithmetic first
  (decision 27); `PoolBox<T>`, the owned pool item of the pv entries and pteds; the API
  (`Pmap`, `PmapRef` a counted handle: `pmap_reference` is a clone, `pmap_destroy` the drop,
  and a last drop with mappings left panics where the C frees; `PageMd`; `PhysPages` passed to
  `bootstrap` as a value, decision 39) with its host backend; the amd64 backend (walks under
  `pm_mtx`, loads only through the `Switcher` token, PTPs without `pm_obj`, the pv chain owned
  by its page) and the arm64 one (a pted owned by its level-3 slot and torn down inside its
  page's `pv_mtx`, the C's 40-byte pted, ASIDs with rollover). Commit 6 moved `bsd`'s 55
  caller files onto it: `sys/machine/pmap.rs` is an adapter over `hal::vm::pmap` with no `unsafe`
  block (its three legacy `unsafe fn` signatures, and arm64's `pmap_kenter_cache`, leave with
  their last caller); the LZ pmap files and `pmap_module.rs` left `sys/arch` (157 `[[module.fn]]`
  rows; no `[[dropped]]`, since `hal` modules list those files in `lz`). Commit 7 gave arm64
  amd64's module window and PXN on `kernel_map`'s tables (decision 37). Commit 8 maps arm64's
  image by section in `hal`'s own tables, text RX, rodata R, data and BSS RW and PXN, nothing
  past `round_page(_end)`, and switches TTBR1 from a one-page identity map as the C does
  (`pmap_map_stolen`, `switch_mmu_kernel_table`): the user's decision of 2026-10-17 ("as the
  C", option (a) of three), closing the inherited 64 MB RW and EL1-executable block of
  boot(8)/efiboot, whose tail past `kernel_end` was uvm's; `kernel.ld` gained OpenBSD's four
  section symbols and an `ASSERT` each. Its fix-up 8b: TTBR1 is the root with ASID 0, no guard
  bit on the image's, the identity page's and the window's leaves (the kernel has no BTI pads),
  PXNTable and UXNTable on the direct map's level-0 slots, where a block entry panics.
- **The kernel pmap's authority is a token** (the N3.1 plan's G8): `hal::vm::pmap::KernelMapper`,
  zero-sized, not `Clone`, returned once by `bootstrap`; its `kenter`, `kremove` and the kernel
  pmap's `enter` are safe, possession being the proof. N3.2 moves it once into
  `kernel::vm::km` (`adopt_mapper`), which lent it to `bsd`'s legacy wrappers only through
  `LegacyLend`, a handle made once, until N9.4: nothing outside `kernel::vm` borrows it now.
- **N3.2, `kernel::vm::km`** (5b9db7f0 .. 7aba0866): `km_alloc`/`km_free` in `kernel` over two
  bridges, `KmMaps` (the kernel map's record, until N3.5) and `KmPages` (the frames, until
  N3.3); frees go through `uvm_pmr_freepages` to the free list with its wakeups, in the C's
  kremove-then-free order per 32-page chunk; `TailqHead::pop_head` in `queue.rs` (sys 327 ->
  328, the user's raise); the loader's writable copy is a `ModuleMemory` value and
  `ModulePlatform` keeps only `image`. Re-scoped from 0.8's item 2 (the N3.2 plan's G11): only
  `uvm_km` moved (`sys/uvm/uvm_km.rs` stayed as `bsd`'s adapter, 9 -> 0 `unsafe`, until N3.5);
  `uvm_object` and `uvm_anon` go with N3.3's `Page` (one lock protocol with the page's owner
  fields), `uvm_extern`'s `Vmspace` and `uvm` with N3.5.
- **An inherited deviation, kept visible**: the C's `uvm_km_pages` and its thread (the
  single-page allocator of the machines without `__HAVE_PMAP_DIRECT`, arm64 in OpenBSD) were
  never ported, because LZ gives arm64 a direct map (`HAVE_PMAP_DIRECT`,
  `sys/arch/arm64/mod.rs:371`); `sys/kernel/vm/km.rs`'s Deviations says so and
  the two `unported!` lines stay (`uvm_km_page_init` in `sys/kern/vm_bsd.rs`,
  `uvm_km_page_lateinit` in `sys/kernel/vm/init.rs` since N3.5).
- **Closed from 0.9's open list**: arm64's module range read-write in `kernel_map` (the window
  replaces it, 7a); `pmap_module.rs` in `hal` (`sys/hal/arch/amd64/pmap/window.rs`) and arm64's
  window with PXN (7); `ModulePlatform::reserve`/`enter` removed; `release` removes the
  writable alias with `pmap_kremove` before `km_free(kp_none)`, the C's sequence (N3.2).
- **Still open**: the trusted inputs until their owners type them (`Pmap::enter`'s pa and the
  frames of `zero_page`/`copy_page` until N3.3's `Page`, `KmMaps::map`'s answer until N3.5,
  `BootstrapParams` from the boot glue); both direct maps alias the image's text writable, as
  OpenBSD amd64's does; Limine's HHDM leaf attributes are unchecked (PXN on its level-0 entry
  covers execution); for the user: `Lx_PT_AP01` on arm64's direct-map level-0 entries (beyond
  the C) and the xtask gaps (`lz check` misses a row for an item leaving an `adapted` module,
  `lz trace` lowercases its answer, neither sees `extern` blocks' fns, one `license` per
  module cannot say "one source none"). The 9 MP host-test failures the checkpoint saw went to
  0 with the boot fixes (ae33901a) and decision 40 (b79f0ed2).
- **The boot fixes** (74eabc4d, 6e996212, ae33901a, 799ca7ad): the amd64 kernel window is one
  whole PML4 slot from `roundup(direct_end, NBPD_L4)`, always the C's 512 GiB (Limine's HHDM
  reaches slot 258 on QEMU's 1 TiB map); the pools made before `kmeminit` take a static
  `struct pool` (`NSTATIC_POOLS`, 16 at the close; gone at N9.2, a pool is in its own `static`), since the Rust allocator is `malloc(9)`.
- **N3.3, the page system** (8f5e43c0 .. c5a55961): `hal` gained `Link`, `List` and `Tree`
  over `'static` elements (no `unsafe`, a broken precondition panics before anything changes),
  boot memory stolen by `Layout` and the `uvmexp` statistics with their symbol;
  `kernel::vm::page` and `vm::pmemrange` hold the page array (stolen once, never freed), the
  free ranges and the per-CPU magazines; a page's owner is a compared, never dereferenced
  `OwnerTag`; `kernel::vm::Page` implements `PhysPages` and the bridge row went (decision 39).
  The review's K1 (unwiring an entry without an amap panicked, reachable from userland through
  `munlock(2)` and `vslock`) was fixed before the merge (6d90d0f2).
- **Decision 40, one MP kernel** (b79f0ed2 .. 2f861075): the uniprocessor paths of `hal`, the
  page allocator, the two redesigned machdeps and the amd64 pmap deleted (96 owned `cfg` sites
  to 0); `multiprocessor` a default of `bsd` only; `smoke-up` boots that kernel with `-smp 1`;
  the sets keep `bsd` and `bsd.mp`, identical, as before.
- **N3.4, the owners and the fault** (acc64229 .. 5962c446), re-planned after N3.4b found that
  the owners could not flip before the fault held witnesses (the planner's REPLAN, its order
  (ii-A) taken under the user's N3 authority; N3.6 folded into N3.4d/e): `hal`'s
  `SharedRwlock` with `Guarded` cells and read/write witnesses (`RwMode`, `RwWitness`, the
  consumed-guard sleep), `MArray`, `MappedBytes` (a byte view of busy, claimed frames, only
  through the kernel map's token), pool high-water marks; `kernel::vm::anon`, `amap`,
  `object`, `aobj`, `pager`, `vnode` and `fault` (`uvm_fault.c` with witnesses carried through
  the fault loop, generic over a `FaultMap` bridge until N3.5); one flip (69559939) turned the
  six owners and the fault on together, with `smoke-mmap` (tools/mmapstress) new. A new
  difference from the C, recorded in `hal`'s `pmap.rs` and `mapped.rs` Deviations: a
  deactivated multi-page pager window keeps its kernel entry where the C removes it and would
  panic in the middle of a `VOP_WRITE`.
- **N3.5, the map and the rest** (6e795add .. 925cce59): `hal`'s owned intrusive trees and lists
  with a counted secondary link and the augmented red-black tree, `StaticArena`,
  `ForeignWindow` over the `UserCopy` bridge's `kcopy`, `arc4random`, `sched_pause`;
  `kernel::vm::map` and `vm::addr` (the map, the vmspace, the selectors), `mmap`, `unix`,
  `glue`, `io`, `meter`, `init`, `pdaemon`, `swap`, `proc`; the 15 vm system calls (`mmap`,
  `munmap`, `mprotect`, `msync`, `minherit`, `madvise`, `mlock`, `munlock`, `mlockall`,
  `munlockall`, `mquery`, `mimmutable`, `pinsyscalls`, `kbind`, `obreak`) made `Native` in
  `abi` through `KernelApi` v3, so the boot line reads `abi_openbsd.ko: 331 syscalls, 17
  native`; the flip (04eb1108) deleted `sys/uvm/`. LZ's `unported!` on `mprotect` against
  `RLIMIT_DATA` is closed (the C's check; `expected.toml` had no entry for it and keeps its
  three: fifofs, the branding, the coredump); the swap device and
  the page daemon stay visible stubs (`vm::swap`, `vm::pdaemon` Deviations; `unported:
  uvm_wait` once per boot), the coredump was one until N8.9d.
- **`vmstat -m` item sizes** (userland-visible, accepted under the user's N3 authority):
  `anonpl` 48, `rwobjpl` 48 (the C's 40), `amappl` 280, `aobjpl` 128, `uvmvnodes` 136, `bufpl`
  +8 (`b_uobj` is a kernel object), `vmmpepl`/`vmmpekpl` 216 (LZ's 200), `vmsppl` 448 (LZ's
  288), `uaddr`/`uaddrrnd` 16 (24), `uaddrbest` 40 (32); at N5.9 `tmpfs_node` 384 (C 272), `tmpfs_dirent` 128 (C 48) (the user's U3, confirmed) and `fmsg` 304 (C 224).
- **`vmstat -m` MemUse column** (N5.5b0 on): every `MArc` block (`ufsmount`, `msdosfsmount`, `denode`, `fuse_d`) is charged from the malloc size classes, so the bucket can be larger than the C's request: `fuse_d` goes 128 -> 512 (+384 bytes per open fuse device) and `fusefs_mnt` 32 -> 64 (+32 per mount); `ufsmount`, `msdosfsmount` and `denode` are the same class. Accepted as U3 was: the recommended option, taken under the user's overnight authority on 2026-11-07 and recorded as such (source: the N5.9 reviews of f1 and f2).
- **C slips found by reading** (for the user, never reported upstream): `uvm_fault.c:1468-1485`
  (`uvm_anfree` of an anon with `an_ref` 1 after the lock is released, and `amap_populate`
  after the map is unlocked; confirmed by a reviewer, fixed in `kernel::vm::fault`);
  `uvm_aobj.c:428-432` (the swap hash resize, latent with tmpfs and swap); `uvm_pager.c:292`
  with `uvm_page.c:1238` (the window removed under `VOP_WRITE`, probable); `uvm_map.c:2214-2221`
  (early returns that keep the lock under `UVM_LK_ENTER`, unreachable from its caller).
- **Still open after N3**: `MappedBytes`' token contract (no view of a frame that backs kernel
  memory) waits for typed pages (decision 30's extension; `mapped.rs` still says "until N3.5");
  21 bridges (N4 13, N5 2, N6 1, N7 2, N9 3); a diagnostic `bsd` does not compile
  (`sys/dev/usb/ucom.rs`, adapted, not inherited; N7, the user's answer of 2026-10-17; the kernel's since N7.10e).

Numbers at the close (`cargo xtask unsafe-report`, `hal-check`, `lz check`, 20035fd0 -> the
merge): `kernel` 0 in 48 files, `abi` 0, `hal` 100 in 108 files (`hal-check` 111 files, 100
sites <= `hal_ceiling` 110 before `--write`), `bsd` 10,583 -> 10,196 in 1,069 files (legacy
8,726 -> 8,501; 1,698 -> 1,538 to move into `hal`), boot 621; rows: arch/amd64 863 -> 773,
arch/arm64 943 -> 881, arch/host 38 -> 35, machine 85 -> 79, kern 1,126 -> 1,117, dev/pv 249 ->
246, sys 327 -> 328, uvm 215 -> no row; `forbid` 320 -> 348 of 1,218 modules; `lz check`
1,170 modules (937 inherited, 123 adapted, 110 redesigned), 594 fn rows, 68 extras; 21 bridges
open. Host tests 3,229 -> 3,775 (bsd 2,396, kernel 308, hal 292, abi 9, xtask 260). The close: `just jobs=3 ci` at a043de71: 86 of 86 smokes in 18 min 32 s, rc=1 only at `check-drift` (the record of LZ 602141098d1d named the deleted `sys/uvm/uvm_init.rs`), fixed in 614d65af, the steps after it rc=0; `just jobs=3 ci-full` at 614d65af rc=0 in 2,248 s (its `ci` on four CPUs, 86 of 86 smokes in 21 min 18 s, no retry, then the eight installer recipes); `just diff-openbsd` rc=0 (107 steps per arch, 104 equal, 3 expected, 0 unexpected, as at N2); `just bench` printed 14 of 14 ratios; against the baselines (`bench compare`), the page fault and fork are slower on both machines (amd64 `pagefault` 7,956 -> 12,269 ns, `forkexit` 459,233 -> 680,755 ns; arm64 `forkexit` 1,686,982 -> 2,672,794 ns), boot, pipe and tcpbench unchanged within their spreads but arm64 boot (8.33 -> 8.65 s) and amd64 tcpbench (767.3 -> 787.6 Mbps); the table is in docs/JOURNAL.md.

### 0.11 The C's switch tables and their traits (decision 46, 2026-10-22)

OpenBSD dispatches through structs of function pointers: a `struct fileops` per file type, a
`struct vops` per vnode kind, a `struct protosw` per protocol. Each one is a trait in `kernel`,
or a reason why not. This table is the inventory, kept current at every close; a milestone's
planner names in the brief the trait each of its rows becomes, with its methods, before the
redesigner starts (the rule of decision 46). The sketches give the shape; the brief fixes the
signatures against the C and the glue generics the crate already uses (`FileOps<G: FileGlue>`).
What userland sees is unchanged by any of them: a trait reproduces the C's dispatch, it never
adds an operation the C's switch lacks.

| C table | `reference/openbsd-src/sys/` | Trait | Milestone | State |
|---|---|---|---|---|
| `struct fileops` | `sys/file.h` | `FileOps<G>`; since N9.7 a file holds it as `&'static dyn FileOps<G>`, the four tables statics of the kernel's | N4.3 | done, `sys/kernel/file/mod.rs` |
| `struct pool_allocator` | `sys/pool.h` | `PageSource`, the `pa_alloc`/`pa_free`/`pa_pagesz` half (N6.0); the default allocators are the kernel's `KmPages`, reached through `MemHost` (N9.2: `PoolBackend` paid, `RawPool` the static arena's and the hosts' doubles') | N2, N9.2 | done, `hal` |
| `struct uvm_pagerops` | `uvm/uvm_pager.h` | `PageObject`, `FaultObject`; the vnode pager behind `VnodeOps` until N5 | N3 | done |
| `struct consdev` | `dev/cons.h` | `Console` | N2 | done, `hal` |
| `struct sysent`, `KernelApi` | `sys/systm.h` | the `Native`/`Nosys` table (`abi`'s); `abi` calls the kernel through `KernelApi` until decision 52, through `kernel::api` since (N7), which runs the kernel's function itself since N9.9 (the rows were `bsd`'s until then) | N2 | done, `abi` |
| `struct filterops` | `sys/event.h:234` | `Filter<G>`; `Filterops<G>` stays as the erased table for `bsd`'s 41 statics (44 at N4.4b; the pipe's three are `kernel::file::pipe`'s impls since N5.0) | N4.4b | **corrective slice** (below) |
| `struct arm_intr_func` (`raise`, `lower`, `x`, `setipl`, the wakeup hooks) | `arch/arm64/include/intr.h` | `hal::cpu::intr::IntrHardware` (default methods: the `arm_dflt_*`); `bsd`'s `ArmIntrHardware` over the table the GIC drivers fill, registered by `initarm`; since N7.2a2 the slot is `hal::cpu::intr::install`'s, the kernel's `ampintc` implements the trait and installs itself, `ArmIntrHardware` is installed by `bsd`'s `arm_set_intr_handler` for the legacy `agintc` | N4.5c | done, `hal` (the bridge is paid N7.2a3) |
| `struct interrupt_controller` (`ic_establish`, `ic_disestablish`, `ic_route`, `ic_barrier`, ...) | `arch/arm64/include/intr.h` | `kernel::dev::arm64::intr::InterruptController` (default methods: the C's `NULL` entries; `barrier` answers the CPU, `intr_barrier::<G>` waits), registered as an `IcDesc`, the handle `IntrHandle` by value; implemented by the pre-registration (`PreregIc`) by the kernel's `ampintc` and its GICv2m frames (N7.2a2; `has_msi` and `IcReg::establish`/`establish_msi` with them), and by `bsd`'s `LegacyIc` over the legacy tables (`agintc` until N7.2a3, pciecam until N7.5d, acpipci until N7.11a) | N7.2a1 | done, `kernel` |
| psci(4)'s `sc_callfn`, `cpuresetfn`/`powerdownfn`, `EFI_RUNTIME_SERVICES` | `dev/fdt/psci.c`, `arch/arm64/arm64/machdep.c`, `dev/efi/efi.h` | not traits: `hal::cpu::smccc::Conduit` (two instructions held by value), two replaceable slots of `kernel::base::reboot`, and `hal::cpu::efi::EfiRuntime`'s typed methods for the two entries the C calls | N7.2b2a | done |
| `struct softintr_hand` | `kern/kern_softintr.c` | not a trait: one function and its argument, a callback, not an operations table | N4.5c | kept as `fn(*mut c_void)` + argument for `bsd`; N7.3c: `hal::cpu::softintr::establish_shared`, `fn(&AnyArc)` + the softc's counted handle, for the kernel's drivers (pluart(4)) |
| `struct linesw` | `sys/conf.h` | `LineDiscipline` | N4.6 | to name in the brief |
| `struct timecounter`, `struct todr_chip_handle` | `sys/timetc.h`, `dev/clock_subr.h` | `Timecounter`, `Todr` (`kernel::time::tc`, `kernel::time`) | N4.7 | done (N4.8a); `Todr` native on arm64 since N7.2b2a (efi(4)'s `EfiTodr`, plrtc(4)'s `Plrtc`), its bridge gone; `Timecounter` native on arm64 at N7.2b2b (agtimer), amd64's at N10 |
| `arm_clock_func` (`initclocks`, `delay`, `setstatclockrate`, `mpstartclock`; amd64's `initclock_func`, `startclock_func`, `delay_func`), `struct intrclock` | `arch/arm64/arm64/intr.c`, `sys/clockintr.h` | `ClockHardware` (`kernel::time::clock`), `Intrclock` (`kernel::time::clockintr`) | N4.8a | done; arm64's implementer is the kernel's agtimer itself (`Agtimer` implements `Timecounter`, `Intrclock` and `ClockHardware`, N7.2b2b; `bsd`'s clock table gone); amd64's machine code through `bsd`'s `BsdClockHardware` until N10 |
| the `*_sysctl` dispatch, `vfs_sysctl`, `pr_sysctl` | `kern/kern_sysctl.c` | `SysctlNode` (`VmSysctl` is the precedent) | N4.7, then N5 and N6 register theirs | to name |
| `struct vops`, `struct vfsops` | `sys/vnode.h`, `sys/mount.h` | `Vnops`, `Vfs` | N5.2 | done, `kernel::fs::vops` (named in the N5 plan, section 3); every file system but nfs (N6) and ntfs (N10) implements them natively, those two through `bsd`'s `Vops` and `Vfsops`, which implement the traits over their old tables; nfs's are the kernel's since N6.7a5, and `vfsops`' `vfs_checkexp` is `Vfs::checkexp` since N6.7b0 (its one caller the kernel's `nfsrv_fhtovp` since N6.7b4); the bridge rows `Vnops` and `Vfs` are paid at N10 |
| `struct inode_vtbl` (ffs and ext2fs's inode operations) | `ufs/ufs/inode.h` | `InodeOps` | N5.5a | done, then removed with bsd's ffs (N5.5b2) |
| `struct bufq_impl` | `sys/buf.h`, `kern/kern_bufq.c` | `BufqDiscipline` | N5.1 | done, `kernel::fs::bufq` |
| `struct protosw`, `struct pr_usrreqs`, `struct domain` | `sys/protosw.h`, `sys/domain.h` | `Protocol`, `Usrreqs`, `Domain` | N6.2a | done, `kernel::net::{proto, domain}` (the NULL entries default methods answering the C's `pru_*` wrappers; every request takes the socket's lock witness `SoLocked`); `pr_input` and `pru_control`'s `ifp` come with N6.3a/N6.4's types (D-N6.2-4); `bsd`'s own `struct domain`, `protosw` and `pr_usrreqs` implement them (`sys/kern/uipc_domain.rs`'s `impl Domain for Domain`, `impl Protocol for Protosw`, `impl Usrreqs for PrUsrreqs`; the `Protocol` row of `bridges.toml`, paid N8; the tables are the kernel's constants since N9.1: `net::domain::DOMAINS`, `INETSW`, `INET6SW`); N6.6a5: TCP's two rows are the kernel's (`kernel::netinet::in_proto::TcpProtocol`, `in6_proto::Tcp6Protocol`, their requests `tcp_usrreq::TcpUsrreqs`), and `pr_ctlinput` carries the caller's proof of the net lock; N6.6b0: UDP's two rows are the kernel's (`UdpProtocol`, `Udp6Protocol`, their requests `udp_usrreq::UdpUsrreqs`, one `send_id` for both, as the C's shared `udp_send`); N6.6b1: raw IP's, raw IPv6's, divert's and the raw wildcards' rows are the kernel's (`RipProtocol`, `Rip6Protocol`, `DivertProtocol`, `Divert6Protocol`, their requests `RipUsrreqs`, `Rip6Usrreqs`, `DivertUsrreqs`, `Divert6Usrreqs`), ICMP's, IGMP's and ICMPv6's name them, and `bsd`'s IPsec, IP-in-IP and pfsync rows serve their sockets with them (`Protosw::pr_rip`, N8) |
| `so_upcall` (`struct socket`'s function and argument) | `sys/socketvar.h` | not a trait: one function and its argument word, as `struct softintr_hand` (D-N6.2-3) | N6.2a | kept as the glue's one registered function (`kernel::net::socket::register_upcall`, nfs's) and two members: the kind an atomic, the argument a counted handle with its type erased since N6.7b4 (`AnyArc`, the server socket's record; D-10), which the function downcasts |
| `inp_upcall` with `inp_upcall_arg` (`struct inpcb`'s function and argument) | `netinet/in_pcb.h` | `InpUpcall` (`kernel::netinet::in_pcb`), one method, `upcall`, whose receiver is the C's argument: the pcb holds a `&'static dyn InpUpcall`, set once by `wg_bind`; a safe `fn` type and the argument's address from N6.6b0 on, which only `unsafe` could turn back | N8.4b | done |
| `wdog_ctl_cb` + `wdog_ctl_cb_arg`, `struct sensor_task`'s `func` + `arg` | `kern/kern_watchdog.c`, `kern/kern_sensors.c` | not a trait: one function and its argument, as `struct softintr_hand` | N7.1b | kept as the legacy driver's `fn(*mut c_void, ..)` and the argument's exposed address, a word the kernel hands back and never reads through (`kernel::dev::watchdog`, `kernel::dev::sensors`); the typed form with the first native caller (ipmi N7.12, nvme N7.7); N7.12b: the watchdog's is typed, `fn(&AnyArc, i32) -> i32` and the driver's counted owner, compared by identity at `wdog_shutdown` |
| `struct ipmi_if` (KCS, SMIC, BT: `reset`, `probe`, `sendmsg`, `recvmsg`, the sizes) | `dev/ipmivar.h` | `IpmiIf` (`kernel::dev::ipmivar`) | N7.12b | done: three unit types, `ipmi_get_if` answers `&'static dyn IpmiIf`; the bus tags are the front's map, `IpmiAttach::map` (decision 46) |
| `mextfree_fns[]` (the external storage free functions `MEXTADD` names by index) | `kern/uipc_mbuf.c` | `ExtFree`, deferred to N7 with its first driver | N6.1 | not a trait: no user at the pin (only the mbuf files register one); a cluster's and a shared cluster's frees are `ClusterBox`'s and `ExtRefs`'s drops (D-N6.1-2) |
| the `pf_mbuf_*` hooks of `uipc_mbuf.c` (`NPF > 0`) | `net/pfvar.h` | none since N8.7: the kernel's own functions (`kernel::net::pf::link`), called directly; until then `Pf`, a bridge row | N6.1 | done |
| `if_output`/`if_ll_output` of `struct ifnet` | `net/if_var.h:212` | `LinkLayer` (the driver side is decision 45's `NetDevice`) | N6.1 | to name |
| `struct cfattach` with its `struct cfdriver`, `struct cfdata` | `sys/device.h` | `DriverOps`, `ConfigRow` (`kernel::dev::device`), the attach protocol `kern/subr_autoconf.c` calls; a row is `Cfdata`, a table `Ioconf` (N9.1; `bsd`'s drivers went through one implementation over LZ's `Cfdata`, a bridge, until then) | N7.1a | done; `Driver` and `Bus` over it since N7.6 (`Typed<D>`, the one `DriverOps` written for every `Driver`) |
| `struct cfattach`, `cdevsw`/`bdevsw`, the driver side of `ifnet` | `sys/device.h`, `sys/conf.h` | `Driver`, `Bus`, `NetDevice`, `BlockDevice`, `CharDevice`, `Console` | N7.6 (`Driver`, `Bus`), N8 (the roles, with `Devsw`): done at N8.8a and N8.8b | decision 45; `Driver` and `Bus` done (`kernel::dev::device`, the markers beside each bus's arguments: `Fdt`, `Virtio`, `Pci`, `Pcibus`; `docs/DRIVERS.md`); the driver side of `ifnet` (`if_qstart`, `if_ioctl`) is `NetDriver::{qstart, ioctl}` and `ifm_change_cb`/`ifm_stat_cb` `MediaCallbacks`, whose first hardware implementer is vio(4)'s core (N7.3b); vlan(4) is the third native `NetDriver` (after lo(4) and vio(4)) and, with svlan(4), the second native `Cloner` (after lo(4); N7.8d, `kernel::net::if_vlan`); enc(4) the next of both (N8.6c2a, `kernel::net::if_enc`, unwired until N8.7); `NetDevice` was not written in N8 (docs/SCAFFOLDING.md); N8.8a: `CharDevice<G>` and `BlockDevice<G>` (`kernel::dev::conf`), one method per member of `struct cdevsw` (`open`, `close`, `read`, `write`, `ioctl`, `stop`, `tty`, `mmap`, `kind` for `d_type`, `flags`, `kqfilter`) and of `struct bdevsw` (`open`, `close`, `strategy`, `ioctl`, `dump`, `psize`, `kind`), every default `cdev_notdef()`'s or `bdev_notdef()`'s entry (`NotDef`), plus the row's identity (its `TypeId`, where the C compares `d_open`'s address), answered since N8.8b by the sealed supertrait `RowType`, whose one impl covers every type, so no row can answer for another; the switch dispatches every entry through them (`Devsw<G>`, a bridge, until N9.1; since then `cdevsw[]` and `bdevsw[]` are the data `DevSwitch<G>` of `kernel::fs::spec`), audio(4) the first native row; since N8.8b every switch row whose driver is the kernel's is native (arm64's 25 character majors and 4 block majors, and pluart(4)'s in the serial slot, set once at `consinit`), and since N9.1 the tables themselves are the kernel's (`kernel::dev::arm64::conf`: mm(4) native, wd, com, lpt, midi and gpio the rows of a driver without a unit, `NoUnit`). `TtyDevsw` (`d_stop` from `ttstart`) is paid: `kernel::tty` calls the row's `stop` through the switch. Not traits, with the reason: a timeout's function and argument (`Timeout::set_shared` with a counted handle, as `softintr_hand`'s row) |
| `struct virtio_ops` (19 entries: `kick` .. `intr_establish`) with the softc members a child sets through its parent (`sc_child`, `sc_ipl`, `sc_driver_features`, `sc_vqs`/`sc_nvqs`, `sc_dmat`) | `dev/pv/virtiovar.h` | `kernel::dev::pv::virtio::VirtioTransport`, received as a value (`VirtioArgs::transport`); `bsd`'s implementation over the legacy transports (`dev/pv/virtio_native.rs`, a `bridges.toml` row) from N7.3a to N7.3d, then the kernel's two transports (`kernel::dev::pci::virtio_pci`, `kernel::dev::fdt::virtio_mmio`) and the tests' `FakeTransport`; `intr_establish` with its first caller (vio, N7.3b) | N7.3a | done, with `bsd`'s implementation; `intr_establish` done at N7.3b (a vector's handler and argument are data, `VecWork`: the C has three handlers and no table; `bsd`'s vector records run it, `virtio_mmio`'s default answers `ENXIO`); the native transports done at N7.3d (`bsd`'s implementation, its row and the legacy core deleted) |
| `vq_done` (per queue) and `sc_config_change`, the child's callbacks in its parent's softc | `dev/pv/virtiovar.h` | `kernel::dev::pv::virtio::VirtioChild` of the child's state, handed to the transport as a `ChildRef` | N7.3a | done; vio's since N7.3b (`kernel::dev::pv::if_vio`); viogpu's since N7.9ac4 (`kernel::dev::pv::viogpu`); vioblk's and vioscsi's since N7.4c (`kernel::dev::pv::vioblk`, `vioscsi`); viocon alone (amd64's, compiled everywhere, configured by no arm64 kernel) keeps the C's two pointers in `bsd`'s core until N7.3d |
| `wsdisplay_accessops`, `wskbd_accessops`, `wsmouse_accessops` (and `wskbd_consops`) | `dev/wscons/*var.h` | `WsDisplay`, `WsKbd`, `WsMouse`, `WsKbdCons` (`kernel::dev::wscons::{wsdisplay,wskbd,wsmouse}`), received as values (`Ws*Args::ops`, the console's `wsdisplay_cnattach` and `wskbd_cnattach`); `WsDisplay`'s optional entries answer `has_*` where the C tests a NULL | N7.9b3, N7.9b4 | done; the image runs them since N7.9b5, the displays (simplefb, viogpu) natively since N7.9ac4, the input drivers (ukbd, ums, uwacom over hidkbd and hidms) natively since N7.10b (`legacy.rs` and its three bridge rows gone) |
| `wsdisplay_emulops` (the screen's drawing entries, with its cookie) | `dev/wscons/wsdisplayvar.h` | `kernel::dev::wscons::wsemul::WsEmulOps` (0.11's `WsEmul`, renamed: U72), implemented by the screen and passed to each emulator call as a `&dyn WsEmulOps`, never stored; `crippled()` answers what the C reads as a drawing entry being NULL (`wsemul_dumb.c:93`) | N7.9b2 | done (the emulators' side; the kernel's rasops implements it for the displays since N7.9ac4, `legacy.rs`'s `LegacyEmulOps` gone) |
| `struct wsemul_ops` (`cnattach`, `attach`, `output`, `translate`, `detach`, `reset`) and its cookie | `dev/wscons/wsemulvar.h` | `WsEmulator` (the emulation: `name`, `cnattach`, `attach`) and `WsEmulState` (the cookie's `output`, `translate`, `detach`, `reset`), the cookie the enum `WsEmulCookie` (the console's static state or a screen's `MBox`); `kernel::dev::wscons::wsemul` | N7.9b2 | done (the image's emulators since N7.9b5) |
| `wsdisplay_emulbell`, `wsdisplay_emulinput` (the emulator's calls back into wsdisplay) | `dev/wscons/wsdisplayvar.h` | `WsEmulHost` (`bell`, `input`), passed per call beside the emulops | N7.9b2 | done (the kernel's wsdisplay implements it, N7.9b3; the image's since N7.9b5) |
| `struct rasops_info`'s operations (`ri_ops`, the `wsdisplay_emulops` each `rasops*_init` fills by depth; `ri_do_cursor`; `ri_real_ops` and `ri_putchar`, the entries the rotation and the virtual screens save and wrap; `ri_updatecursor`) | `dev/rasops/rasopsvar.h` | not a trait: a closed table, a `Mode` word `rasops_reconfig` stores (the depth, the rotation, the write-only cursor, the families) and a `match` per entry (`kernel::dev::rasops::rasops`); the two `ri_ops` tables are the `WsEmulOps` impls of `RasopsInfo` and of `ScreenHandle` (a virtual screen); `ri_updatecursor` one optional function of the info (`UpdateCursor`) | N7.9a/c | done for the core and 32 bits (N7.9ac2) and every other depth (1, 4, 8, 15, 16, 24 bits and the bit operations, N7.9ac3; no arm left unwritten); the image's displays (simplefb, viogpu) draw through it since N7.9ac4, which deleted `bsd`'s rasops |
| `struct audio_hw_if` | `dev/audio_if.h` | `AudioHw` (`kernel::dev::audio_if`), received as the object `AudioArgs::hw` makes; the NULL members are default methods and `caps()` (`HwCaps`, read once at attach) the C's NULL tests; `freem` is the ring's `Drop` (`RingMem`); `(intr, arg)` is `BlockIntr`; every driver on arm64 implements it in the kernel (uaudio since N7.10d, azalia since N7.12c, when `bsd`'s edge `dev/audio_if.rs` and its two bridges went) | N7.12a | done |
| `struct scsi_adapter` | `scsi/scsiconf.h` | `ScsiAdapter` (`kernel::dev::scsi::scsiconf`), with `IoSource` for `struct scsi_iopool`'s source; `bsd`'s legacy fronts reached it through the SCSI edge's `LegacyAdapter` (N7.4f) until the edge went with its last arm64 user (N7.7h); every arm64 adapter implements it in the kernel | N7.4a | done |
| `struct umass_wire_methods` (`wire_xfer`, `wire_reset`, `wire_state`), the command's `transfer_cb_f` and its `priv`, `struct umass_quirk`'s `uq_init` and `uq_fixup` | `dev/usb/umassvar.h`, `dev/usb/umass_quirks.h` | `UmassWire` (`kernel::dev::usb::umassvar`: `xfer` and `state` on two unit structs, Bulk-Only and CBI; the reset a `fn` passed to the step runner); the callback and its `priv` an owned `Cmd` (the `XsBox` and the enum `Cb` naming the routine that ends it); the hooks two `fn` types over typed handles (`UmassInitQuirk`, `UmassFixupQuirk`) | N7.10c | done |
| `struct mii_phy_funcs`, and `struct mii_data`'s `mii_readreg`, `mii_writereg` and `mii_statchg` | `dev/mii/miivar.h` | `MiiPhy` (`kernel::dev::mii::miivar`: `service`, `status` and `reset` over the PHY being served, a `MiiCtx`), implemented by rgephy, rlphy and ukphy; the parent's three callbacks are `MiiBus` (`readreg`, `writereg`, `statchg` with the instance's two words), implemented by the interface's core (re(4)'s `RlCore`), all under the instance's lock at `IPL_NET` | N7.8a | done (arm64's PHYs and re(4) are the kernel's since N7.8a; em(4), the kernel's since N7.8b, needs neither: its PHY work is the shared code's, `if_em_hw.rs`) |
| `struct execsw` | `sys/exec.h` | `ExecFormat` (`kernel::proc::exec`: `HDRSZ` and `check`), used statically by `check_exec` for its two implementers, `Script` and `Elf64`, in `execsw[]`'s order; `exec_maxhdrsz` is a constant over them (`struct emul` no longer exists in the C) | N8.9b | done, `kernel` |
| `struct cryptocap`'s function members (`cc_newsession`, `cc_process`, `cc_freesession`) | `crypto/cryptodev.h` | `CryptoDriver` (`sys/kernel/crypto/cryptodev.rs`): three methods, each taking the kernel lock's exclusive witness (the C's `KERNEL_ASSERT_LOCKED()` and `splvm()` around the calls) and what the request borrows as `CrpData`; `dyn`, one `static` implementer per driver (the C has no detach). The flags and the algorithms stay registration arguments and data of the row: they are not function members, and constants would make the trait not dyn-compatible | N8.2 | done, `kernel` |
| `struct auth_hash` | `crypto/xform.h` | no trait: a `static` row of data and the maker of its context, `Setkey`/`Reinit`/`Update`/`Final` methods of the closed enum `AuthCtx` (`union authctx`). The C copies the context to the stack for every packet, which a `dyn` object cannot do without an allocation, and the set is the union's | N8.2 | done, `kernel` |
| `struct enc_xform` | `crypto/xform.h` | no trait: a `static` row and the maker of its schedule, `encrypt`/`decrypt`/`setkey`/`reinit` methods of the closed enum `Kschedule`: a block costs one `match` where the C has one indirect call | N8.2 | done, `kernel` |
| `struct comp_algo` | `crypto/xform.h` | no trait: one row, two plain functions over `deflate_global`, no context and no second implementer | N8.2 | done, `kernel` |
| `struct xformsw` (`xf_attach`, `xf_init`, `xf_zeroize`, `xf_input`, `xf_output`) | `netinet/ip_ipsp.h:529-540` | `IpsecXform` (`kernel::netinet::ip_ipsp`): `init` with the net lock's writer, `zeroize` over the TDB's own fields (it runs from its drop), `input` and `output` with the net lock's reader, giving the packet back for the caller to make the C's tail call (`ipsec_common_input_cb`, `ipsp_process_done`); `xf_attach`, which nothing calls, has no method | N8.6b1 | the trait and its implementers `TcpSignatureXform` (`kernel::netinet::tcp_subr`), `Ipe4` (`kernel::netinet::ip_ipip`, N8.6c2c), `EspXform` (`kernel::netinet::ip_esp`), `IpcompXform` (`kernel::netinet::ip_ipcomp`, N8.6c1b) and `AhXform` (`kernel::netinet::ip_ah`, N8.6c1c): the C's five rows, wired at N8.7 |
| `struct ifq_ops` (`ifqop_idx`, `ifqop_enq`, `ifqop_deq_begin`, `ifqop_deq_commit`, `ifqop_purge`, `ifqop_alloc`, `ifqop_free`) with `void *ifq_q` | `net/ifq.h` | no trait: the closed enum `kernel::net::ifq::Discipline` (`Priq`, `FqCodel`, `Hfsc`), each arm its own state. The C has three tables and no way to add a fourth; the state belongs inside `ifq_mtx` with the arm that says what it is, where a `dyn` object would need the C's word and cast back or a second allocation; a packet costs one `match` where the C has one indirect call. `ifqop_alloc` is the value handed to `ifq_attach`, `ifqop_free` its drop, begin and commit one call. | N6.3a (priq), N8.5d | done, `kernel`; the bridge to `bsd`'s tables, the trait `QueueDiscipline`, went with them at N8.7 |
| `struct pfq_ops` (`pfq_alloc`, `pfq_addqueue`, `pfq_free`, `pfq_qstats`, `pfq_qlength`, `pfq_enqueue`, `pfq_deq_begin`, `pfq_deq_commit`, `pfq_purge`) | `net/pfvar.h:1316` | no trait (N8.5a had named one, `PfQueueOps`): the C uses the table in two places with two sets. For an interface's root queue (hfsc or fq_codel, `pf_queue_manager`'s answer): `HfscIf::new` or `Fqcodel::new`, their `addqueue`, `Drop`, and `hfsc_pf_qstats` or `fqcodel_pf_qstats`; `pf_create_queues` keeps the two in the enum `Conditioner` until it attaches them (`kernel::net::pf::ioctl_queue`, N8.5h). For the queue of an HFSC class (`cl_qops`, `cl_qdata`: hfsc's own list or a flow queue): the closed enum `HfscClassQ`, whose `match` is `qlength`, `enq`, `deq` and `purge` (`bsd`'s `PfqOps`, `sys/bsd/net/pfvar.rs`, until N8.7) | N8.5d | done, `kernel::net::{hfsc, fq_codel}` |
| `rbt_op`, the argument of `pf_statelim_get`, `pf_sourcelim_get` and `pf_source_get`: `RBT_FIND` or `RBT_NFIND` over one tree | `net/pf_ioctl.c:1382, :1588, :1657` | not a trait: a `bool`, `next`: the entry of the key, or the first from it on | N8.5h | done, `kernel::net::pf::ioctl_limit` |
| `struct noise_upcall` (`u_arg`, `u_remote_get`, `u_index_set`, `u_index_drop`) | `net/wg_noise.h` | `NoiseUpcall` (`kernel::net::wg_noise`): `remote_get`, `index_set`, `index_drop` and `remote`, a peer's `NoiseRemote` (the C's `CONTAINER_OF` the other way); its `Peer` type is who holds the remote. `u_arg` is `self`: the interface is passed to each call that needs it, never stored | N8.4a | done, `kernel`; implemented by the kernel's `if_wg` since N8.4b (its `bridges.toml` row gone) |
| `struct db_command` (a command's function, `fcn`; `struct db_variable`'s is the same shape) | `ddb/db_command.h`, `ddb/db_variables.h` | `DbCommand` (`kernel::ddb::command`), implemented by every function of a command's arguments, so the tables stay static rows (`DbRow`); `DbVariable` (`get`, `set`; `kernel::ddb::variables`), of an atomic and of a register | N9.11 | done, `kernel` |
| `pfsync_acts[]` (`struct pfsync_act`: what an action's messages do, and their least length, by the action number of the wire) | `net/if_pfsync.c:2562-2611` | not a trait: an array of (function, length), `PFSYNC_ACTS`, of one function type over the messages as `Msgs`, an action without a function an empty slot; plain functions with no state of their own, as `nfsrv3_procs[]` | N8.5j | `kernel::net::if_pfsync_input`: done |
| `pfsync_qs[]` (`struct pfsync_q`: how a state of each of a slice's queues is written, the length of its message and its action) | `net/if_pfsync.c:1289-1295` | not a trait: an array of (function, length, action), `PFSYNC_QS`, by the queue's number; plain functions of a state and the bytes of its message | N8.5j | done (run B), `kernel::net::if_pfsync` |
| `nfsrv3_procs[]` (the server's procedures by number) | `nfs/nfs_syscalls.c:78` | not a trait: an array of one function type, `NfsrvProc<G>`, indexed by `nd_procnum` (N6.7b2/b3) | N6.7b4 | done, `kernel::fs::nfs::nfs_serv::nfsrv3_procs`, handed to `sys_nfssvc` by `sysent[155]`'s row |
| arm64 `struct bus_space` (`_space_read_1` .. `_space_write_8`, `_space_map`, `_space_unmap`, `_space_subregion`, `_space_vaddr`, `_space_mmap`) | `arch/arm64/include/bus.h` | not a trait: one implementation of the reads and writes (`generic_space_*`), so they are `hal::dev::mmio::Mmio<R>`'s methods; the two entries a bus ever overrides (`_space_map` and `_space_mmap`, `simplebus`'s and `pciecam`'s copies of the tag) become each bus's own `map` over `kernel::vm::km::map_device` | N7.0, N7.2b1b | done for the reads, writes and the map (`sys/hal/dev/mmio.rs`); simplebus's `_space_map`/`_space_mmap` are `kernel::dev::arm64::fdt::FdtBus::{step, mmap_step}`, `FdtBus::map` the chain's `bus_space_map` (N7.2b1b; one concrete type, not a trait); `bsd`'s tag keeps its table for its drivers (163 modules name `machine::bus`), and a native simplebus lends its legacy children a copy whose two entries call the kernel's (scaffolding, N7.14); pciecam's `map` at N7.5 |
| arm64 `struct machine_bus_dma_tag` (15 entries: `_dmamap_create` .. `_dmamem_mmap`) | `arch/arm64/include/bus.h` | `hal::dev::dma::DmaMemory` for the memory half (`_dmamem_alloc_range` of one segment with `_dmamem_map`; `_dmamem_unmap` with `_dmamem_free`), implemented by `kernel::vm::km::bus_dma_memory` and passed as a value; the map half (`create`, `load`, `load_mbuf`, `load_uio`, `load_raw`, `unload`, `sync`, `mmap`) is `kernel::dev::bus_dma`'s `DmaTag` and `DmaMap`, each entry with its first user: `map_create` and `load_mbuf`, `unload`, `sync` with vio's packets (N7.3b, `MbufMap` owning the loaded mbuf, U36 = C), `load` with vioblk's and vioscsi's `xs->data` (N7.4c, `XsMap` owning the transfer from the load to the unload), `load_raw` with pciecam's MSI doorbell (N7.5b); the SMMU implements `DmaTag` over its parent tag (N7.11b, `kernel::dev::arm64::smmu::SmmuTag`); the kernel's own streaming tag (N7.11c, F1) is `kernel::dev::arm64::bus_dma::BusDmaTag`, one type for mainbus0 and every simplebus, the bus's `dma-ranges` data it holds (`FdtBus::dma_addr`, simplebus's `_dmamap_load_buffer`/`_dmamap_load_raw` entries) rather than a table per bus level; `load_uio` and `mmap` wait for theirs (no kernel user) | N7.0, N7.3b, N7.4c, N7.11b, N7.11c | done (N7.11c): every `DmaRef` starts at a tag of the kernel's, the `FdtOffer`, `DmaMemory`, `DmaTag` and `DmaMap` bridges are gone with `bsd`'s `bus_dma.rs` and `bus_dma_native.rs`; arm64's and the host's `impl BusDma` and `include/bus.rs`'s types are deleted (N7.14a), the legacy `BusDma` contract is amd64's alone (`machine_x86`) until N10 |
| `struct gpio_controller` (4 entries: `gc_config_pin`, `gc_get_pin`, `gc_set_pin`, `gc_intr_establish`, `dev/ofw/ofw_gpio.h`) | `dev/ofw/ofw_gpio.h` | not a trait: `GpioController`, each member an `Option<fn>` over the controller's counted cookie (`AnyArc`), as `struct clock_device` (one registrant per controller, records leaked for ever); no adapter, no bridge | N7.12 | done (N7.12b): `kernel::dev::ofw::ofw_gpio`, its users plgpio(4) and gpiokeys(4) the kernel's; `bsd`'s three files deleted |
| `struct iommu_device` (`id_map`, `id_reserve`, `dev/ofw/ofw_misc.h`) | `dev/ofw/ofw_misc.h` | `Iommu` (`kernel::dev::ofw::ofw_misc`: the registry, `iommu_device_lookup`/`_map`/`_map_pci`/`_reserve_region_pci`), implemented by `SmmuCore` through smmu_fdt(4) (ACPI's IORT keeps its own list and calls `smmu_device_map` itself, N7.11a); `iommu_device_map` is the kernel's `fdt::of_node`'s, the PCI half pciecam's probe hook | N7.11b | done, N7.11b (`bsd`'s `ofw_misc.rs` and `smmu_fdt.rs` deleted, the `PciOffer` bridge removed) |
| `struct pinctrl` (`pc_pinctrl` and its cookie, `dev/ofw/ofw_pinctrl.h`) | `dev/ofw/ofw_pinctrl.h` | not a trait: one function and its argument, with its first native reader (`pluart_fdt`) | N7.3c | done: `kernel::dev::ofw::ofw_pinctrl`'s `PinctrlFn` over the controller's counted cookie (`AnyArc`), no registrant yet; `bsd`'s copy deleted, gpiokeys imports it |
| `struct clock_device` (`cd_enable`, `cd_get_frequency`, `cd_set_frequency`, `cd_set_parent`, `dev/ofw/ofw_clock.h`) and `struct reset_device` (`rd_reset`) | `dev/ofw/ofw_clock.h` | not a trait: `ClockDevice` and `ResetDevice`, each member an `Option<fn>` over the controller's counted cookie (`AnyArc`), as `struct pinctrl` | N7.3e | done: `kernel::dev::ofw::ofw_clock`, the whole of `ofw_clock.c` written from the C (LZ has no port; the user's decision of 2026-11-29), read by `pluart_fdt` and arm64's `cpu_clockspeed`; no registrant yet |
| `struct usbd_bus_methods` (`open_pipe`, `dev_setaddr`, `soft_intr`, `do_poll`, `allocx`, `freex`) | `dev/usb/usbdivar.h` | `kernel::dev::usb::usbdivar::UsbBus`, made by the controller as a `Box<dyn UsbBus>` and owned by its bus; `dev_setaddr` required (every controller's table fills it: uhci with `usbd_set_address`, ehci and ohci reopening pipe 0, xhci, dwc2) | N7.10a.c1 | done, `sys/kernel/dev/usb/usbdivar.rs`; the controllers implement it at 10a.x (xhci, `XhciBus`, written), 10a.e, 10a.o, 10a.u |
| `struct usbd_pipe_methods` (`transfer`, `start`, `abort`, `close`, `cleartoggle`, `done`) | `dev/usb/usbdivar.h` | `kernel::dev::usb::usbdivar::UsbPipe`, made by `UsbBus::open_pipe` and owned by the pipe (the controller's per-pipe state is `&self`, LZ's cast to the larger pipe gone); `transfer` a default method (`usb_insert_transfer` then `start` of the head, what every non-isochronous `transfer` of the C does), `cleartoggle`'s `NULL` a no-op; `done` is called on every completion, the core's polled timeout included, as the C; a controller forgets its in-flight record there (the C's xhci `xhci_noop` does not: U120, `docs/OPENBSD_BUGS.md` row 125, fixed in `kernel::dev::usb::xhci` at N7.10a.x); `Any` a supertrait (N7.10a.x) so a controller finds its own pipe state from another pipe of the core (`downcast_ref`) | N7.10a.c1 | done, `sys/kernel/dev/usb/usbdivar.rs`; the test controller `FakeHc` (`usbdi.rs`), xhci (`sys/kernel/dev/usb/xhci.rs`, N7.10a.x) |
| uhidev's `sc_intr` (the child's interrupt function in the head of its softc, which the parent calls with the child's softc cast from the header) | `dev/usb/uhidev.h` | `kernel::dev::usb::uhidev::UhidevChild` (one method, `intr(&self, &mut [u8])`), boxed by the child and registered with its counted header through the attach argument (`UhidevAttachArg::register`); the slots of several report IDs alias one child, as the C's | N7.10b | done, `sys/kernel/dev/usb/uhidev.rs`; ukbd, ums, uwacom and uhid implement it |
| `struct cfattach`/`struct cfdriver` of uhidev(4) and its children | `sys/device.h` | `Driver` (`Bus = Usb` for uhidev, `Bus = Uhidbus` for the children, `UhidevAttachArg` owned and `'static`) | N7.10b | done; the children's `Typed` statics are `bsd`'s glue (`BsdProcGlue`) until N9 |
| `wskbd_accessops`, `wskbd_consops`, `wsmouse_accessops` of ukbd(4), ums(4), uwacom(4) | `dev/wscons/wskbdvar.h`, `wsmousevar.h` | the existing `WsKbd`, `WsKbdCons`, `WsMouse`, implemented natively over each driver's counted core (`UkbdOps`, `UkbdCons`, `UmsOps`, `UwacomOps`) | N7.10b | done |
| uhid(4)'s `filterops` | `sys/event.h` | `Filter<G>` (`UhidRead`) | N7.10b | done |
| `sc_munge` (hidkbd), the keyboard bell hook (`hidkbd_bell_fn` + its argument), `uhidev_async_info` (the async report's callback and argument) | `dev/hid/hidkbdsc.h`, `dev/usb/uhidev.c` | not traits: one function each (and its counted argument), as `struct softintr_hand` | N7.10b | done |
| `struct ucom_methods` (`ucom_get_status`, `ucom_set`, `ucom_param`, `ucom_ioctl`, `ucom_open`, `ucom_close`, `ucom_read`, `ucom_write`) with `ucom_attach_args.arg` | `dev/usb/ucomvar.h` | `kernel::dev::usb::ucomvar::UcomMethods<G>`, whose `self` is the parent's core (the C's `void *sc`), handed boxed in `UcomAttachArgs<G>` and owned by the `ucom` child; a `NULL` entry is a default method doing what ucom(4) does for it (`ENOTTY`, the plain copy, a zeroed status); `read` gets the calling port for `ucom_status_change` (U161) | N7.10e | done, `sys/kernel/dev/usb/ucomvar.rs`; uftdi(4)'s `UftdiCore` (`sys/kernel/dev/usb/uftdi.rs`) |
| ucom(4)'s `t_oproc`/`t_param`, its `struct cfattach`/`struct cfdriver` and uftdi(4)'s, and `cdevsw[66]` | `sys/tty.h`, `sys/device.h`, `sys/conf.h` | `TtyDriver<G>` (`UcomTty<G>`, one per glue, which finds the port by the tty's minor), `Driver` (`Bus = Ucombus<G>` for ucom, `Bus = Usb` for uftdi); the switch's row is the native `UcomDev<G>` since N8.8b | N7.10e | done (the switch's row in N8.8b) |
| `struct nvme_ops` (`op_enable`, `op_q_alloc`, `op_q_free`, `op_sq_enter`/`op_sq_leave` and their `_locked` forms, `op_cq_done`) | `dev/ic/nvmevar.h` | not a trait yet: its only other implementation is aplns(4) (`arch/arm64/dev/aplns.c`, not in the tree), so the hooks are the generic controller's own methods in `kernel::dev::ic::nvme` (`Queue`'s submission and completion steps, the core's enable and queue allocation), the seam a later `NvmeOps` trait cuts along; the trait comes with aplns (U305) | N7.7a | kept as methods (a trait with aplns) |
| `struct atascsi_methods` (`ata_probe`, `ata_free`, `ata_get_xfer`, `ata_put_xfer`, `ata_cmd`) with `aaa_minphys` | `dev/ata/atascsi.h` | `AtaHost` (`kernel::dev::ata::atascsi_host`, `atascsi.h`'s module), implemented by ahci(4)'s host; `aaa_minphys` a default method (U310); the transfer an owned `AtaXfer` that moves through it | N7.7b | written, `sys/kernel/dev/ata/atascsi_host.rs` (part B, over a test host); ahci(4)'s host with part C |
| `struct sr_discipline`'s function members (`sd_create`, `sd_assemble`, `sd_alloc_resources`, `sd_free_resources`, `sd_ioctl_handler`, `sd_start_discipline`, `sd_rebuild`, `sd_set_chunk_state`, `sd_set_vol_state`, `sd_openings`, `sd_meta_opt_handler`, `sd_scsi_rw` .. `sd_scsi_req_sense`, `sd_scsi_intr`, `sd_scsi_wu_done`, `sd_scsi_done`) with the `mds` union; `struct sr_meta_driver` (`smd_*`) | `dev/softraidvar.h` | `SrDiscipline` (`kernel::dev::softraidvar`): one implementer per discipline, its state the union's member, the C's `NULL` entries and the core's `sr_raid_*` defaults default methods; `sr_meta_driver` no trait: its one entry, the native metadata, is a set of functions | N7.7f | done; CRYPTO and RAID 1C implement it in the kernel since N8.3 (from `bsd`, through the `SrLegacyDisciplines` bridge, until then) |
| `struct sdmmc_chip_functions` (13 entries, `host_reset` .. `execute_tuning`, `dev/sdmmc/sdmmcchip.h`); `sdhc_softc`'s four front hooks (`dev/sdmmc/sdhcvar.h`) | `dev/sdmmc/sdmmcchip.h`, `sdhcvar.h` | `SdmmcChip` (the bus's view of its host; the NULL-tested entries `card_intr_mask` and `hibernate_init` are default methods and a `has_*` query), implemented by sdhc(4) and a `FakeChip`; the hooks `SdhcFront`, with one user (GL9755) | N7.7d | done, `sys/kernel/dev/sdmmc/sdmmcchip.rs`, `sdhcvar.rs` (sdhc(4)'s `SdhcChip` in `sdhc.rs`, the GL9755's front in `sys/kernel/dev/pci/sdhc_pci.rs`) |
| `struct sdmmc_task` (`func`, `arg`, `dev/sdmmc/sdmmcvar.h`) | `dev/sdmmc/sdmmcvar.h` | not a trait: the closed enum `Task` (`sdmmc_discover_task`, `sdmmc_intr_task`, `sdmmc_complete_xs`: all in the stack), run from an index queue | N7.7d | done, `sys/kernel/dev/sdmmc/sdmmcvar.rs` (`Task::Discover`, `Intr`, `Xs(slot)`) |
| `struct sdmmc_intr_handler` (`fun`, `arg`, `dev/sdmmc/sdmmcvar.h`) | `dev/sdmmc/sdmmcvar.h` | not a trait: one function and its counted argument, as `IntrHandler::Shared` | N7.7d | done, `sys/kernel/dev/sdmmc/sdmmc_io.rs` (`sdmmc_intr_establish(.., fn(&AnyArc) -> i32, AnyArc, ..)`) |
| `sdmmc_switch` (the SCSI adapter table of the SD memory card, `dev/sdmmc/sdmmc_scsi.c`) | `dev/sdmmc/sdmmc_scsi.c` | `ScsiAdapter`'s row (`ScsiAdapter` implemented in `kernel::dev::sdmmc::sdmmc_scsi`) | N7.7d | done, `SdmmcAdapter` in `sys/kernel/dev/sdmmc/sdmmc_scsi.rs` |
| rnd(4)'s `randomread_filtops` and `randomwrite_filtops`, and `cdevsw[45]` | `sys/event.h`, `sys/conf.h` | `Filter<G>` (`RandomRead`, `RandomWrite`; the tables `RndFiltops<G>::READ` and `WRITE`); the switch's row is the native `RandomDev<G>` since N8.8b | N7.13 | done (the switch's row in N8.8b) |

Not traits: the per-architecture backends of `hal` (the pmaps, `bus_space`, `cpu_switch`) are
`cfg`, one implementation per machine; only the host double needs a trait, and `MachineExec`,
`MachineParam`, `VmParam` already are. `struct emul` and `execsw`'s emulation hooks are gone
from the C at the pin.

**The sketches.** `Errno` results, slices and owned handles at the API; the `void *` argument
of the C becomes `&self` or the typed first argument; a `NULL` entry becomes a default method
whose body is what `vfs_default`, `knote_modify` or `sys_nosys` does.

```rust
// N4.4b. The C's six members; FLAGS carries FILTEROP_ISFD/MPSAFE and the DEAD/BADFD/USER bits.
pub trait Filter<G: ProcGlue>: 'static {
    const FLAGS: FilterFlags;
    fn attach(kn: &Knote<G>) -> Result<(), Errno> { Ok(()) }        // f_attach
    fn detach(kn: &Knote<G>);                                        // f_detach
    fn event(kn: &Knote<G>, hint: Hint) -> bool { false }            // f_event, through knote()
    fn modify(kev: &Kevent, kn: &Knote<G>) -> bool;                  // f_modify, default knote_modify
    fn process(kn: &Knote<G>, kev: Option<&mut Kevent>) -> bool;     // f_process, default knote_process
}
impl<G: ProcGlue> Filterops<G> { pub const fn of<F: Filter<G>>() -> Self { /* the erased table */ } }

// N4.6. struct linesw: one impl per line discipline (termios, nmea, msts, endrun, ...).
pub trait LineDiscipline: Sync {
    fn open(&self, dev: Dev, tp: &Tty, p: &Proc) -> Result<(), Errno>;
    fn close(&self, tp: &Tty, flags: OpenFlags, p: &Proc) -> Result<(), Errno>;
    fn read(&self, tp: &Tty, uio: &mut Uio, flag: IoFlag) -> Result<(), Errno>;
    fn write(&self, tp: &Tty, uio: &mut Uio, flag: IoFlag) -> Result<(), Errno>;
    fn ioctl(&self, tp: &Tty, cmd: Ioctl, data: &mut [u8], flag: IoFlag, p: &Proc) -> Result<Handled, Errno>;
    fn rint(&self, c: RintChar, tp: &Tty) -> Result<(), Errno>;      // the TTY_FE/TTY_PE bits ride in RintChar
    fn start(&self, tp: &Tty) -> Result<(), Errno>;
    fn modem(&self, tp: &Tty, carrier: bool) -> Result<bool, Errno>;
}

// N4.7. tc_priv is self; the [I] fields are constants or getters.
pub trait Timecounter: Sync + 'static {
    const NAME: &'static str; const QUALITY: i32; const USER: bool;
    fn counter_mask(&self) -> u32; fn frequency(&self) -> u64;
    fn get_timecount(&self) -> u32;
}
pub trait Todr: Sync {
    const QUALITY: i32;
    fn gettime(&self) -> Result<Timeval, Errno>; fn settime(&self, t: Timeval) -> Result<(), Errno>;
    fn set_write_enable(&self, on: bool) -> Result<(), Errno>;
}
pub trait SysctlNode: Sync {   // one per top-level MIB (kern, hw, vm, net, fs, ddb, vfs) and per pr_sysctl/vfs_sysctl
    fn sysctl(&self, name: &[i32], old: Option<UserBuf>, new: Option<UserBuf>, p: &Proc) -> Result<usize, Errno>;
}

// N5.2. struct vops's 34 entries, grouped; vfs_default's bodies are the default methods;
// spec and dead are impls (no fifo table exists in the C's kernel here). lock/unlock/islocked
// ARE methods (the lock is the node's, RecursiveRwlock; vn_lock returns the core's guard).
pub trait Vnops: Sync {
    // namespace
    fn lookup(&self, dvp: &Vnode, cnp: &mut ComponentName) -> Result<Lookup, Errno>;
    fn create(&self, ...); fn mknod(&self, ...); fn link(&self, ...); fn remove(&self, ...);
    fn rename(&self, ...); fn mkdir(&self, ...); fn rmdir(&self, ...); fn symlink(&self, ...);
    // data
    fn open(&self, vp: &Vnode, mode: OpenMode, cred: &Cred, p: &Proc) -> Result<(), Errno>;
    fn close(&self, ...); fn read(&self, vp: &Vnode, uio: &mut Uio, ioflag: IoFlag, cred: &Cred) -> Result<(), Errno>;
    fn write(&self, ...); fn ioctl(&self, ...); fn kqfilter(&self, ...); fn fsync(&self, ...);
    fn strategy(&self, ...); fn bmap(&self, ...); fn bwrite(&self, ...); fn readdir(&self, ...); fn readlink(&self, ...);
    // attributes
    fn access(&self, ...); fn getattr(&self, ...); fn setattr(&self, ...); fn pathconf(&self, ...); fn advlock(&self, ...);
    // lifecycle
    fn inactive(&self, ...); fn reclaim(&self, ...); fn revoke(&self, ...); fn abortop(&self, ...); fn print(&self, ...);
}
pub trait Vfs: Sync + 'static {   // struct vfsops, one per file system; NAME is vfsconf's vfc_name
    const NAME: &'static str;
    fn mount(&self, mp: &Mount, path: &str, data: UserPtr<u8>, ndp: &mut Nameidata, p: &Proc) -> Result<(), Errno>;
    fn start(&self, ...); fn unmount(&self, ...); fn root(&self, mp: &Mount) -> Result<VnodeRef, Errno>;
    fn quotactl(&self, ...); fn statfs(&self, ...); fn sync(&self, ...);
    fn vget(&self, mp: &Mount, ino: Ino) -> Result<VnodeRef, Errno>;
    fn fhtovp(&self, ...); fn vptofh(&self, ...); fn init(&self, ...); fn checkexp(&self, ...);
    fn sysctl(&self) -> Option<&dyn SysctlNode>;
}

// N6. struct protosw + pr_usrreqs + domain; the stack side of ifnet.
pub trait Protocol: Sync + 'static {
    const TYPE: SockType; const NUMBER: i32; const FLAGS: PrFlags;
    type Usrreqs: Usrreqs;
    fn input(&self, m: Mbuf, off: usize, proto: i32, af: Af, ns: &mut Netstack) -> Result<Input, Errno>;
    fn ctlinput(&self, cmd: PrcCmd, sa: &Sockaddr, rdomain: u32, arg: CtlArg);
    fn ctloutput(&self, op: SockoptOp, so: &Socket, level: i32, name: i32, m: &mut Mbuf) -> Result<(), Errno>;
    fn init(&self) {} fn fasttimo(&self) {} fn slowtimo(&self) {}
    fn sysctl(&self) -> Option<&dyn SysctlNode> { None }
}
pub trait Usrreqs: Sync {        // the 19 pru_* entries, same names without the prefix
    fn attach(&self, so: &Socket, proto: i32, wait: Wait) -> Result<(), Errno>;
    fn detach(&self, so: &Socket) -> Result<(), Errno>;
    fn bind(&self, ...); fn listen(&self, ...); fn connect(&self, ...); fn accept(&self, ...);
    fn disconnect(&self, ...); fn shutdown(&self, ...); fn rcvd(&self, so: &Socket);
    fn send(&self, so: &Socket, m: Mbuf, nam: Option<Mbuf>, control: Option<Mbuf>) -> Result<(), Errno>;
    fn abort(&self, so: &Socket); fn control(&self, ...); fn sense(&self, so: &Socket) -> Result<Stat, Errno>;
    fn rcvoob(&self, ...); fn sendoob(&self, ...); fn sockaddr(&self, ...); fn peeraddr(&self, ...);
    fn flowid(&self, ...); fn connect2(&self, ...);
}
pub trait Domain: Sync + 'static {
    const FAMILY: Af; const NAME: &'static str; const SASIZE: usize; const RTOFFSET: usize; const MAXPLEN: u32;
    fn init(&self) {} fn externalize(&self, m: &mut Mbuf, len: usize, flags: i32) -> Result<(), Errno>;
    fn dispose(&self, m: Mbuf);
    fn protocols(&self) -> &'static [&'static dyn ProtocolDyn];
}
pub trait LinkLayer: Sync {     // if_output / if_ll_output: ether, loop, wg, ...; NetDevice (decision 45) is the driver's half
    fn output(&self, ifp: &Ifnet, m: Mbuf, dst: &Sockaddr, rt: Option<&Rtentry>) -> Result<(), Errno>;
    fn ll_output(&self, ifp: &Ifnet, m: Mbuf) -> Result<(), Errno>;
}

// N7, the fine roles under decision 45's four: one trait per accessops/hw_if, the C's entries one to one.
pub trait WsDisplay: Send + Sync { fn ioctl; fn mmap; fn alloc_screen; fn free_screen; fn show_screen; fn load_font;
    fn list_font; fn scrollback; fn getchar; fn burn_screen; fn pollc; fn enter_ddb; }   // + has_* for the optional ones
pub trait WsEmulOps: Sync { fn cursor; fn mapchar; fn putchar; fn copycols; fn erasecols; fn copyrows; fn eraserows;
    fn pack_attr; fn unpack_attr; fn crippled; }   // 0.11's WsEmul (U72), passed per call, never stored
pub trait WsEmulHost: Sync { fn bell; fn input(&self, data: &[u8]); }   // wsdisplay_emulbell, wsdisplay_emulinput
pub trait WsEmulator: Sync { fn name; fn cnattach; fn attach; }   // struct wsemul_ops's first half; the cookie WsEmulCookie
pub trait WsEmulState: Sync { fn output; fn translate; fn detach; fn reset; }   // the cookie's half: dumb, vt100
pub trait WsKbd: Send + Sync { fn enable; fn set_leds; fn ioctl; }
pub trait WsKbdCons: Sync { fn getc; fn pollc; fn bell; fn debugger; }   // struct wskbd_consops
pub trait WsSource<G>: Send + Sync { fn src_type; fn evsrc; fn dopen; fn dclose; fn dioctl; fn ddispioctl; fn dsetdisplay; }   // struct wssrcops
pub trait WsMouse: Send + Sync { fn enable; fn disable; fn ioctl; }
pub trait ConsDev: Sync { fn probe; fn init; fn getc; fn putc; fn pollc; fn bell; }   // struct consdev (kernel::dev::cons)
pub trait AudioHw: Send + Sync { fn caps; fn open; fn close; fn set_params; fn round_blocksize; fn commit_settings;
    fn init_output; fn init_input; fn start_output; fn start_input; fn halt_output; fn halt_input; fn set_port;
    fn get_port; fn query_devinfo; fn allocm; fn round_buffersize; fn trigger_output; fn trigger_input;
    fn copy_output; fn underrun; fn set_blksz; fn set_nblks; fn display_name; }   // N7.12a; freem is RingMem's Drop
pub trait ScsiAdapter: Sync { fn scsi_cmd(&self, xs: ScsiXfer); fn dev_minphys; fn dev_probe; fn dev_free; fn ioctl; }
pub trait MiiPhy: Sync { fn service(&self, ctx: &mut MiiCtx<'_>, cmd: i32) -> Result<(), Errno>; fn status; fn reset; }   // N7.8a
pub trait MiiBus: Sync { fn readreg(&self, phy: i32, reg: i32) -> i32; fn writereg; fn statchg(&self, words: MiiWords); }   // N7.8a

// N8.
pub trait ExecFormat { const HDRSZ: usize;   // N8.9b
    fn check<'a, P: ProcGlue>(p: &'a Thread<P>, epp: &mut ExecPackage<'a, P>, ndp: &mut Nameidata<'_, P>) -> Result<(), Errno>; }
pub trait CryptoDriver: Sync {   // N8.2; the flags and the algorithms are crypto_register's arguments
    fn newsession(&self, w: &mut KernelWitness, hid: u32, cri: &[Cryptoini<'_>]) -> Result<u32, Errno>;
    fn process(&self, w: &mut KernelWitness, crp: &mut Cryptop, d: &mut CrpData<'_>) -> Result<(), Errno>;
    fn freesession(&self, w: &mut KernelWitness, sid: u64) -> Result<(), Errno>;
}
```

**N4.4b, the corrective slice (the user, 2026-10-22: "para N4.4 tomemos una medida correctiva
en un slice adicional").** N4.4 landed `Filterops<G>` as the C's struct of `Option<fn>`
pointers (`sys/kernel/file/event.rs:509`), with the six kernel filters as `const` tables and 44
statics in 20 `bsd` files. N4.4b adds `Filter<G>` above it: the six kernel filters become
impls, `Filterops::of::<F>()` builds the erased table from an impl at compile time, and
`kn_fop: Link<Filterops<G>>` and every `bsd` static stay as they are; `bsd`'s owners move
their filters to impls in N5 (vnodes), N6 (sockets) and N7 (devices), and `Filterops` goes
with the last one. No behaviour changes; `sys/kernel/benches/event.rs` runs before and after
(decision 43); one review. Runs after N4.5 lands and before N4.6. Estimate: 0.5 d.

## 10. Decisions

Status under v2 (2026-10-16), so no one applies a superseded one: **in force**: 1 (the goal,
restated by 20), 4, 6, 8 (the names), 10 (no `&'static` from a pool), 11, 12, 13 (the pipe's
shape, now in `kernel`), 17, 18, 19 (`abi_pod!`, typed `kn_kq`, `MBox`: `hal` designs), 20, 21,
22 (but for the module: 47), 23, 24, 25-41 (30 extended at N3; 29, 37's window half and 38
superseded by 47). **Superseded**: 2 (the core list: the crate boundary replaces it), 3 (pipe is still
the first subsystem, in `kernel`, after the foundations), 5 (closed by 20: the core is a crate),
7 (the safe `Adapter` stays, in `hal`), 9 (seams: replaced by bridges in `hal`, `bridges.toml`),
14, 15, 16 (the typed slots inside `bsd`: not merged; their shapes are reused when descriptors
and kqueue move into `kernel` at N4). Sections 1-9 of v1 are in docs/ZERO_UNSAFE_V1.md.

Taken by the user on 2026-10-10 ("ta bien, demosle, igual esto es iterativo. lz check porfa"):

1. **The goal: adopted** as stated in section 1.
2. **The initial core list: as listed** in section 4, `explicit_bzero.rs` included, `conf` and
   `init` left as legacy. A later addition is a commit of its own, with the user's OK.
3. **The first slice: pipe(2)** (section 6); since decision 9, after the two slot slices.
4. **Miri: deferred.** Decided at N9; the plan does not depend on it.
5. **The core at N9, crate or list: deferred** to N9. Nothing before it depends on it.
6. **LZ: `reimplemented` is the normal method for `forbid` modules** (section 8).
7. **The adapter: a safe trait checked by `lz check`.** `Adapter` (`sys/sys/queue.rs`) becomes a
   safe trait whose impls only `queue_adapter!` and `tree_adapter!` write; `cargo xtask lz check`
   refuses a hand-written impl. The alternative (back links that point at the element or the
   head, so no offset and no `container_of`) was set aside for now; it stays open if the
   tool-enforced boundary proves weak.

Taken by the user on 2026-10-16 ("vamos por la recta, lo barato me sale caro siempre"):

8. **Names.** The owning primitives are `Rwlocked<T>`, `TypedPool<T>` with `PoolArc<T>`, and
   later `Mutexed<T>`, beside the C-shaped `Rwlock`, `Pool` and `Mutex` (72, 73 and 129 files:
   the timing rule). The renames (`RawRwlock`, ... and the plain names for the owning types) are
   N9's.
9. **No hidden seams.** The two type-erased slots are typed first (section 6, "Before pipe"); pipe
   follows with no seam into `file` or `kern_event`. The one seam left, an owned pageable
   allocation (`KmBuf`) in `sys/uvm/uvm_km.rs` until N3 owns uvm, is recorded as such: a
   `[[seam]]` row of `lineage.toml` (`module`, `for`, `paid_by`) that `lz status` and
   `unsafe-report` print as their own group, never as `adapted`.
10. **No `&'static` from a pool** (docs/IDIOMS.md): `PoolArc<T>` is an owned handle; a raw form
    exists only inside the core.
11. **The pipe's `PIPE_LOCK`** stays a bit of `pipe_state` (userland sees the word whole through
    `kinfo_file`); the buffer is an owned `KmBuf` moved out of the lock while `uiomove` runs, so
    no I/O-lock primitive is needed.
12. **`pipe_state` and `peer_alive`** are atomics written only under the pair's write guard, so
    `kern_sysctl` keeps the C's unlocked read; a race the C has, kept on purpose and named here.
13. **sigio and klist need no primitive** for pipe: their APIs are safe. After its slice the
    pipe's klists lock through `KlistLock::Kernel` semantics replaced by the pair's guard: every
    call is the `_locked` form under it (today they use the rwlock klistops, as the C). Five
    items became three. Implemented at N2.6 as an owner-locked klist kind, `Klist::owned()`:
    the pipe's klists take only the `_locked` forms under the pair's write guard,
    `KLIST_ASSERT_LOCKED` skips that kind, and the forms that lock the list themselves panic
    on it.
14. **`FileData`** (2026-10-16, from the `f_data` survey): `File.f_data` is an `OnceCell<enum
    FileData { None, Vnode, Socket, Pipe, Kqueue }>` whose payloads are the handles the owners
    hold today; `fo_close` receives it by value from `fdrop`, the only taker (one `unsafe` there,
    on the invariant `pool_put` already rests on). `f_cred` is an owned counted `CredRef`
    (`kern_prot.rs`, the second `[[seam]]`, paid by N4). No cast is moved: the five are deleted.
15. **The knote's hook** is `OnceCell<Hook>`, `Borrowed(&'static dyn Any)` or `Owned(Box<dyn
    Any>)` (the timer), read by `downcast_ref`: typed at run time, no `unsafe` per filter. The
    klist's lock is `enum KlistLock { Kernel, Mutex(&'static Mutex), Rwlock(&'static Rwlock) }`;
    `Klistops` and the three `unsafe fn klist_init*` go. A filter with no `&'static` object in
    hand stops the work; no cast is added for it.
16. **`[[seam]]` is tooling first**: `lz check`, `lz status` and `unsafe-report` learn the table
    before the first seam lands.

Taken by the planning session on 2026-10-16 under the user's standing authority of that day
("autorizo dentro de reglas"), after the slots redesigner stopped before its series 2:

17. **`AbiPod` is a safe trait checked by `lz check`**, like `Adapter` (decision 7): the only
    impls are written by `abi_pod!(Type { field: Type, ... })` in the core (`sys/machine/copy.rs`),
    which checks every field's exact type at compile time against the primitives the core
    declares `AbiPod`; `lz check` refuses a hand-written `impl` (`unsafe` or not). First user:
    `Kevent` (`sys/sys/event.rs`), so that file can be `forbid`; the other ~200 impls convert
    as their owners' slices come. Rejected: moving the `unsafe impl` into `kern_event.rs` (an
    `unsafe` moved, not removed).
18. **`kn_kq` and `kqs_kq`** become `Cell<Option<&'static Kqueue>>`, like `kn_fp`; the callers
    already hold the `&'static` (`fp.kqueue()`, `p.kq()`). No new cast. A hook site that has no
    `&'static` object in hand takes it from the same owner lookup the other device filters use
    (`device_lookup`-style, the softc the autoconf tree owns); where the owner holds only a raw
    pointer, the site stops and reports: none is cast here.
19. **The timer's hook owns its object through `MBox<T>`**, an owned typed `malloc` in the core
    (`sys/sys/malloc.rs`, `sys/kern/kern_malloc.rs`, already core paths): `MBox::new(ty, flags,
    value) -> Option<MBox<T>>` with the C's `M_KEVENT, M_WAITOK`, so `vmstat -m` and the wait
    behaviour stay the C's; `Drop` frees. `Hook` is `Borrowed(&'static dyn Any) |
    Timer(MBox<FiltTimer>)`: the one owned hook is kqueue's own, named, not generic. Rejected:
    `Box` (the global allocator is `M_TEMP, M_NOWAIT`: a different `vmstat` row and a panic
    where the C sleeps).

Taken by the user on 2026-10-16, late ("OK te voy a permitir eso por ahora"), after rejecting
every design that kept `unsafe` inside the kernel:

20. **The kernel is a crate with `#![forbid(unsafe_code)]` at its root: zero `unsafe`, enforced
    by the compiler, with no exception inside it.** Below it, a HAL crate, new code, small, holds
    the only `unsafe` the system has (locks and the allocator: `UnsafeCell`, bytes to `T`; page
    tables, traps, context switch, MMIO, DMA), each with a soundness proof, Miri on its host
    tests: the kernel's `std`. Above it, an ABI compatibility crate keeps OpenBSD's userland
    interface byte-identical (the syscall table, the `#[repr(C)]` structs, ioctl and sysctl
    encodings) and frees the kernel from the C's shape. The LZ-derived tree is not a layer: it
    is what the kernel crate replaces, subsystem by subsystem, until it is empty; while it runs,
    it calls the new crates, never the reverse except through the HAL's registered bridges.
    This supersedes sections 4 (the core list) and 7 (the milestones): a v2 of this document
    rewrites them with the crate split, the migration mechanism and the new N2/N3. The
    Asterinas framekernel (OS services in safe Rust over an `unsafe` OSTD) is the precedent.
    The user's words: zero `unsafe` in the kernel, "por ahora" the HAL may have it.

21. **The ABI compatibility crate holds no business logic** (the user, 2026-10-16: "solo debe
    orquestar con la basura unsafe llamadas al verdadero núcleo safe"). It only translates: the
    syscall number and its register arguments to a typed call into the kernel crate, the
    userland bytes of a `#[repr(C)]` struct to the kernel's own type and back, an errno from the
    kernel's `Result`. No permission check, no semantic validation, no state of its own, no
    branch on a value's meaning: every decision OpenBSD's behaviour requires lives in the
    kernel crate, where it is safe code. Mechanical criterion, checked by `cargo xtask`: a
    function of the ABI crate contains no `if`/`match` on anything but the syscall number, the
    conversion's own result (`Ok`/`Err`) and the layout of the bytes; it calls exactly one
    kernel entry point; its size stays under a fixed line count per syscall. A violation fails
    `just check`.

22. *Superseded by 47 for the module (2026-11-06): the ABI is linked into the kernel image;
    the separate crate, `forbid`, no logic and `KernelApi` stay.* **The ABI is a loadable
    module, from N2 on** (the user, 2026-10-16: the compatibility layer
    out of the kernel, "una biblioteca dinámica"). `abi_openbsd.ko` is a separate ELF file on the
    boot medium: the boot loader reads it, `hal`'s loader relocates it before `init(8)` and the
    module registers its syscall handler in `hal`'s registry and receives `KernelApi`, the vtable
    of safe functions the kernel exports: the only face of the kernel the module sees. The
    kernel does not name the ABI; the ABI does not name `bsd`. The syscall trap in `hal` calls
    the registered handler. Costs, stated: an ELF loader in `hal` (about 30 `unsafe`, the
    parsing in safe code), `KernelApi` as a vtable, the boot loaders and the installer reading
    two files, one smoke for the load. The layers are, top down: userland (0), the module (1,
    0 `unsafe`, no logic), `kernel` (2, 0 `unsafe`), `hal` (3, the only `unsafe`, ceiling
    2,150), hardware (4); `bsd` beside them until N9, calling down and registering up. There is
    no "static first, dynamic later": the module exists from N2's close.

23. **Develop first, compile later** (the user, 2026-10-16: "desarrolla primero compila
    después"; "necesito que termine en 2 semanas"). No per-commit build, clippy or test gate:
    the agents write a milestone's slices without compiling; `just check`, the smokes, `ci-full`
    and `diff-openbsd` run once, at the milestone close, where the errors are fixed in a
    compile-and-fix pass before the close. The pre-commit hook keeps only what takes seconds
    (`cargo fmt --check`, `cargo xtask lz check`). The planning session said the risk: errors
    found at the close compound across the milestone's commits; the user took it. The two-week
    target is N2 and N3 closed, with parallel redesigners from N2.3 on (section 0.8).

24. **The N2 close** (the user, 2026-10-16): integrate the agents' branches into `main`, then
    compile without QEMU until green (`just build` on both archs, then `just check`), fixing
    the integration errors between `hal`, `kernel`, `abi` and `bsd`; no `just ci-full`; one
    `just ci` and one `just diff-openbsd`, both rc=0, mark N2 closed and push. `ci-full` is
    recorded as pending in `docs/STATUS.md` and runs once at the N3 close for both milestones.

25. **`abi-check`'s mechanical criteria** (the launching session, 2026-10-16, under the user's standing authority of that day, fixing the numbers decision 21 left open): in `sys/abi/`, kernel code: no `loop`/`while`/`for`; an `if`/`match` only on the identifier `nr` (the syscall number) or on `Ok`/`Err`/`Some`/`None` arms (the conversion's own result); at most one call per function into `kernel::` or through the `&KernelApi` parameter; at most 40 lines per function body; no `static` with interior mutability. A violation fails `just check`. The limits are the planning session's and change only by a decision here. Decision 47 adds R6: `sys/abi/` names `hal` only through `hal::api`, `hal::sys::*` and `hal::syscall`'s types (linked into the image, `abi` shares `hal`'s statics).

Taken by the user on 2026-10-16, later, on the planner's options after the N2.2 survey
(scratchpad n2/hwmove/INVENTORY.md and PLAN.md: the hardware is 1,627 `unsafe` in 198 files,
135 of them naming `bsd`, 36 movable as they stand):

26. **N2.2 is staged, not a move** (the user: "(c) por etapas"). The hardware enters `hal` with
    the kernel owner that defines each boundary: now the 24 `bsd`-free machine headers (1
    `unsafe`); the pmap cluster (14 files, 213 measured at the N2 close; 147 without the two `cpufunc.rs`) with N3.1 `hal::Pmap`; cpu, clock, interrupts,
    trap and syscall entry, copy (97 files, 742) with N4.1 and N4.5; bus, autoconf, the ACPI/FDT
    glue (74 files, 675) with N7.0-N7.2; ddb glue and the configuration tables at N9.1. Each
    boundary (`Proc`, `Device`, `Clockqueue`, `VmPage`) is typed once, by its owner: `CpuInfo`'s
    by-value `SchedstatePercpu` and `Clockqueue` wait for N4.5, the softcs' `Device` for N7.0,
    `VmPage` in two halves (N3.1 typed `hal`'s side, `PageMd` and `PhysPages`; N3.3 types the
    kernel's, `Page` and its impl);
    the four configuration tables stay in `bsd` as the registration of drivers until N9.1; the
    runtime's `IntrLevel` and `CpuId` bridges are `paid_by = "N4"`. The N2 exit drops "the
    hardware moved": `hal` holds the runtime, the module loader and the headers; `unsafe-report`
    marks the rest "to move into hal". Rejected: everything now (~4 d more, every boundary
    designed against `bsd`'s shape and again at N4/N7) and everything at N7 (N3.1 blocked, four
    milestones of `dyn` bridges on `splx`, `copyin`, `curcpu`).

27. **The constant headers live in `hal`** (the user: "en hal, inherited"; amends decision 22's
    placement). The 19 leaf files of `sys/sys/` that name nothing of the crate and hold 0
    `unsafe` (`endian`, `errno`, `exec_elf`, `futex`, `intrmap`, `kernel`, `limits`, `mman`,
    `pclock`, `pledge`, `reboot`, `select`, `softintr`, `syscall`, `types`, `unistd`, `uuid`,
    `vmmeter`, `wait`) move to `sys/hal/sys/` as `inherited` modules (`lz_home` maps them back;
    18 moved on 2026-10-16: `types.rs` stayed in `bsd`, because `sys/uvm/uvm_param.rs` defines
    inherent impls on its newtypes (`Paddr`, `Vaddr`, `Vsize`), which Rust allows only in the
    defining crate; it moved at N3.1's first commit, 80cdbac9, into `sys/hal/sys/types.rs`,
    the page arithmetic into `sys/hal/vm/param.rs`, the per-arch page and address constants
    into `sys/hal/arch/<arch>/include/{param,vmparam}.rs` and `IPL_VM`/`IPL_HIGH` into
    `hal::cpu::intr` until N4;
    `sys/sys/mod.rs` re-exports them so every path stands); `kernel` and `abi` name them through
    `hal`, byte-identical. One `Errno`: the runtime's interim `hal::errno::Errno` folds into
    `hal::sys::errno::Errno` at integration. The "41 constant headers" of decision 22 were never
    listed; these 19 are the measured set. Rejected: a new leaf crate (structural, not needed
    yet), `libkern` (the C's never held them), one copy per layer.

28. **`hal` holds the primitives, not the drivers of `sys/arch`** (the user: "solo primitivas").
    Page tables, traps, context switch, the interrupt level, port and MMIO access, cache
    operations, `bus_dma`'s hardware side, early boot. The 19 driver files under `sys/arch` (21
    `Cfattach` statics: `agintc`, `ampintc`, `ioapic`, `smmu*`, `bios`, `efifb`, `acpipci`,
    `mainbus`, `simplebus`, ...; 495 `unsafe`) go to `kernel::dev` over `hal::Mmio`/`DmaBuf` at
    N7 like every driver. `hal`'s floor at N9 is therefore about 1,430 by 0.7's table (the
    planner estimated ~1,700; both are estimates until the first cluster moves); the ceilings of
    0.1 stand until `--write` lowers them. The folder's layout and the driver model: decision 45.

Taken by the redesigner of N2.4a on 2026-10-16 under the user's standing authority of that
day ("yap puedes seguir solo? hasta acabar?"):

29. *Superseded by 47 (2026-11-06): there is no module to miss, and the fallback is gone.*
    **A kernel without its ABI module still boots** (docs/ARCHITECTURE.md, "abi_openbsd.ko").
    When the boot loader hands over no `/abi_openbsd.ko`, or the loader refuses it (another
    machine, another `KernelApi`, a malformed file), the kernel prints one line,
    `abi_openbsd.ko: not loaded, <why>; every system call takes the legacy path`, and every
    system call goes to the `Legacy` fallback, which is the path the traps took before N2.4.
    Reason: the module only translates (decision 21) and every entry is `Legacy` at N2, so
    nothing userland sees depends on it yet, and a medium made before the module, or one a
    builder forgot, must not turn into a kernel that cannot run `init(8)`; `just smoke-abi`
    refuses that line, so a medium that lacks the module is a red smoke, not a silent
    fallback. To be revisited when the first entry is `Native` (N2.6): from then on a missing
    module changes what userland sees, and the fallback becomes a panic or stays with a
    reason here. Also taken: the loader's memory, mapping and hand-over go through the
    `ModulePlatform` bridge `bsd` implements until `hal` holds the pmap (`bridges.toml`); its
    three `unsafe` rest on that premise, stated in `sys/hal/module/load.rs`.
    Revisited at N2.6, and the fallback stays: pipe and pipe2 are `Native`, but the module's
    entry (`KernelApi::pipe2`) runs `bsd`'s `mi_syscall` on the same `sysent[]` row as the
    `Legacy` path (the prologue: `refreshcreds`, `pin_check`, pledge, the kernel-lock rule),
    and that row calls the same `kernel::file::pipe` function, so with the module or without it a
    pipe(2) takes the same steps and a missing module still changes nothing userland sees.
    Since the reviews: boot(8)'s record is range-checked (`sys/stand/mod.rs`
    `abi_module_handover`: one `KernelAndModules` region must cover it) and dropped with one
    line when it lies outside the kernel's image; the open descriptor across `loadfile` holds
    about 8 KiB of libsa's 1 MiB heap, bounded by the file system's block size, not by the
    file. A panic inside the module parks the CPU silently (`hal::module::rt`): the module
    keeps no state to print with (decision 25). `cd80.iso` ships without the module until its
    name is settled (decision 38: `abi_openbsd.ko`, N3's first mechanical slice): ISO 9660 stores `abi-openbsd.ko` as
    `ABI_OPENBSD.KO`, which libsa's cd9660 (no Rock Ridge) cannot open, so `cd-iso` leaves it
    off with one line (1ae6774d) and a kernel booted from the CD takes this decision's
    fallback; the choices are a name ISO 9660 keeps (`abi_openbsd.ko`), a `-` -> `_` mapping
    in boot(8)'s cd9660, or relaxed ISO names.

Taken by the user on 2026-10-16, answering the question decisions 32-36 below left open
(three `unsafe impl`s in `bsd` for `unsafe trait` memory bridges):

30. **The memory bridges are safe traits** (the user, 2026-10-16, rejecting 3 `unsafe impl` in
    `bsd`: "Rechazar: trait seguro"): `PageMemory`, `PoolBackend`/`RawPool` and `Malloc` are
    safe; the trust that the kernel's allocators return valid, exclusive memory is a
    boot-time registration contract that `hal` documents in the `// SAFETY:` of every site
    that dereferences what they return, checked for null, alignment and size on each answer,
    probed under `diagnostic`; `bsd` registers them with 0 `unsafe`. Stated cost: `hal`'s
    soundness rests on that registration until the bridges go (N3, N9); it is a documented
    trust boundary, not a compiler-checked one. (`sys/hal/mem/trust.rs` holds the checks;
    `kernel::base::init` makes the registrations, before `main()`, since N9.14.) N9.2 closed the pools' part and N9.3 `malloc(9)`'s: both are `hal`'s own, so the
    validity of an item and of a block is argued in one crate and only their pages come from
    outside (`PageSource`).

Taken by the user on 2026-10-16, on the day's runs:

31. **The N2 pipeline's repetitions are cut** (Emilio Navarrete Lineros, 2026-10-16), measured
    on the day's launches:
    1. *Rules per agent.* A launch no longer reads CLAUDE.md and the twelve files of
       `.claude/rules/` whole. The launching prompt carries a block "Rules that apply to this
       work": the 10-15 lines that bind it (zones and the author's block, the lineage of a move
       or of a redesign, decision 23, the hook, what is forbidden) and the two or three rule
       files to read whole; the rest only if the work touches them. The reviewer keeps reading
       everything: that is its job.
    2. *Host checks.* One pass per branch, the integrator's on `main` after the merge (`lz
       check`, `unsafe-report --check`, `hal-check`, `abi-check`, fmt, `cargo test -p xtask`).
       The agent reports its lines; the integrator does not repeat them in the worktree.
    3. *Integrations into `main`.* One per milestone, at the close (decision 24), except for a
       real dependency between branches, which is resolved by merging one branch into the
       other, not into `main`. The exception that stays because it paid today: every merge into
       `main` is followed by `just build` and `cargo check -p bsd --tests` (the lesson of
       `types.rs`, f619ca94).
    4. *Docs, STATUS and memory.* One `docs:` commit at the milestone close with the
       accumulated decisions and the tools' numbers; STATUS and the session memory are updated
       at the end of the session, not per slice.
    Not cut: the review per branch (today it found two soundness defects in `abi_pod!`), the
    hook's `lz check` on every commit, and the surveyor's inventory. Expected saving, so it is
    measured: 1 to 1.5 h of the main session and 1.5 to 2 h of agent time per milestone, plus
    the rule reading in tokens; on the critical path, half an hour to an hour.

Taken by the N2.3 runtime redesigner on 2026-10-16 under the user's standing authority of that
day (numbered R1-R5 on its branch so that other slices' entries did not collide; renumbered
32-36 at the N2 close):

32. **A runtime module that re-expresses one C file's algorithm keeps that file's licence and
    provenance.** `sys/hal/sync/mutex.rs` (`kern_lock.c`, `mutex.h`), `rwlock.rs` (`kern_rwlock.c`,
    `rwlock.h`), `percpu.rs` (`subr_percpu.c`, `percpu.h`) and `refcnt.rs` (`refcnt.h`,
    `kern_synch.c`) are `redesigned` `[[module]]`s with those LZ files in `lz`, their notices
    and `//! LZ:` lines, not `[[extra]]`s with the author's block alone: a translation is a
    derivative work (`scope-and-stubs.md`). The pieces that follow no C file (`once`, `bridges`,
    `intr`, `cpu`, `sleep`, `kmbuf`, `pool`, `malloc`, `user`, `cons`, `errno`, `assert`) are
    `[[extra]]`s. The LZ files stay `inherited` in `bsd` for their users.
33. **`TypedPool<T>` is backed by `bsd`'s `pool(9)`, one pool per type, through a bridge**,
    not by a pool allocator written in `hal`: `vmstat -m` and `systat pool` list the pools by
    name (`pipepl`, ...), which userland sees; the same for `MBox<T>` over `malloc(9)` (its
    types' rows, decision 19).
34. **`Mutexed<T>` deviations, until `hal` owns `intr_disable` (N4.1):** a contended mutex
    spins on its owner word (no parking lots); the `panicstr || db_active` bypass is not kept
    (it would hand out a second `&mut`; the console primitive takes no lock instead); entering a
    mutex this CPU holds panics in every configuration. Written in the module's
    `## Deviations`.
35. **No lock's exclusion rests on a bridge.** The owner words are never 0 for an owner
    (`MTX_OWNED`, `RWLOCK_WRLOCK`) and a writer's exit compares the word it stored, so a wrong
    `CpuId` or `Sleep` answer costs a diagnostic, never an aliased `&mut`; the bridges that
    answer such questions are safe traits.
36. **`hal::errno::Errno` is interim** (a transparent `errno(2)` number): the constant
    headers move into `hal` as inherited modules (the user's decision relayed by the
    coordinator); the runtime used only what the legacy enum also has, and after the merge of
    main at 5f9deff1 it was folded: the runtime and `bsd`'s bridges use `hal::sys::errno::Errno`.

Taken by the user on 2026-10-16, at the N2 close ("(C) Ventana del kernel"):

37. *Superseded by 47 for the window (2026-11-06): with no module, both windows go (amd64's
    is an N10 orphan); `kernel_map`'s NX/PXN and the kernel pmap's `PROT_EXEC` refusal stay.*
    **On amd64 the ABI module executes from a window of the kernel's slot.** The close's `just
    ci` panicked every amd64 boot on the jump into `abi_openbsd.ko`: the relocated RX copy sat
    in `kernel_map`, whose directory entries carry `pg_nx` as OpenBSD's `pmap_alloc_level`
    sets them (OpenBSD never executes from `kernel_map`); arm64 has no PXN on its tables and
    loaded it. `kernel_map` keeps the C's directory-level NX. The module runs from a 16 MiB
    window of L4 slot 511 (`KERNBASE`) after the kernel's image (`hal::module::elf::MAX_SPAN`),
    linked once at the end of `pmap_bootstrap` with R|X, R and RW leaves as its segments ask
    (`sys/arch/amd64/amd64/pmap_module.rs`, redesigned; `pmap.rs` adapted; two functions in
    `sys/machine/pmap.rs`); `BsdPlatform::reserve` and `enter` use it on amd64; one `unsafe`
    block (the level-2 link), the `arch/amd64` budget raised to 863 by the user (c3950865).
    arm64 keeps `kernel_map` (no PXN on its tables, as the C) until the pmap cluster enters
    `hal` at N3, where the two machines become symmetric. Met by N3.1 commit 7 (a94d76d9,
    542d433a): arm64 has the window too (16 MiB after the boot loader's last L2 entry of the
    image's gigabyte, eight L3 tables in `.bss`), the loader places the module nowhere else on
    either machine, the kernel pmap refuses `PROT_EXEC` and `growkernel`'s table descriptors
    carry `Lx_PT_PXN` (amd64's directory NX); `arch/amd64` fell with the files (863 -> 779). Rejected: dropping `pg_nx` from the
    directory entries (one line, but it removes the C's protection from all of `kernel_map`),
    a pmap entry point that clears NX over a range (the same exposure), deferring amd64 to N3
    (no ABI module on amd64 until then). The `Security-Review:` paragraph of 8b2ed4e1 and
    2ff6d854 travels with the `docs: close N2` commit, because the commits were already on the
    candidate when the review came, as for the loader (bad16b2a) and pipe (7fc65c78).

38. *Superseded by 47 (2026-11-06): no file carries the ABI any more.* **The ABI module is
    `abi_openbsd.ko`** (the main session, 2026-10-16, under the user's
    standing authority of that night, "acepta las recomendaciones que ofrezcas"; the option it
    recommended): an ISO 9660 name, so cd80.iso carries the module without touching libsa's
    cd9660 or the image format (`iso_name` keeps `A-Z`, `0-9`, `_`; libsa compares the
    upper-cased path with the stored name and reads no Rock Ridge). Renamed in N3's first
    mechanical slice: 36 files (boot(8)'s open path, Limine's module name, the kernel's lines,
    the smoke expectations, the docs), one `lineage:`-free `build:`/`stand:` series; until then
    cd80.iso ships without it (decision 29). Rejected: a `-` -> `_` mapping in boot(8)'s cd9660
    (a deviation from OpenBSD's libsa), relaxed ISO names with `-` (a non-conforming image).

Taken by the main session on 2026-10-16 under the user's standing authority of that night
(the N3.1 plan's D16):

39. **`PhysPages` is a parameter, not a slot.** `hal::vm::pmap::bootstrap(params, pages)` takes the
    page provider as a `&'static dyn PhysPages`, the kernel pmap keeps it and `create` copies it
    (as `KmBuf` keeps its `PageMemory`): the arrows stay down, the host tests pass a fake, and
    no registry slot outlives the bridge. While `bsd`'s `uvm_page` implements it
    (`sys/machine/pmap.rs` `BsdPages`), `bridges.toml` carries its row (`paid_by = "N3"`, the
    slice N3.3 in its comment); the row goes when `kernel::vm::Page` implements it and the
    trait stays as API (0.3.2). Rejected: a `hal::bridges` slot, the N2 pattern, which would
    stay after N3.3 against 0.3.2's "0 at N9". Met at N3.3: `kernel::vm::page` implements it
    (`sys/kernel/vm/page.rs`) and the row went.

Taken by the main session on 2026-10-17 under the user's N3 authority ("porfavor toma
decisiones recomendadas en N3"), on the review of N3.4a:

- **Decision 30, extended to `hal::mem::mapped`.** `MappedBytes` (made only through the kernel
  map's token, `KernelMapper::map_direct`/`map_frames`) trusts the token holder not to view a
  frame that backs kernel memory (the buffer cache's pages, busy with `PG_FAKE` for the
  buffer's life, or the kernel object's between allocation and unbusy) until the pages are
  typed; what `hal` checks itself: each frame managed, busy and claimed for this view alone
  (`PG_HAL_VIEW`, so two views of one frame are refused), the window unmapped and readable,
  and `zero_page`, `copy_page`, `page_protect`, `uvm_pageclean` and reuse refusing a claimed
  frame. The same documented trust boundary as decision 30's, not a compiler-checked one;
  open after N3 (the typed pages did not come with N3.5).

Taken by the user on 2026-10-17:

40. **One MP kernel.** The kernel without `multiprocessor` is no longer maintained: the
    MULTIPROCESSOR kernel is the only one built (every recipe, image, smoke, `abi_openbsd.ko`
    and host test; `multiprocessor` a default of `bsd`, whose `lib.rs` refuses a build
    without it; `hal`, `kernel` and `abi` have no such option), and `smoke-up` boots it with
    `-smp 1`, its expectations unchanged but the CPU count. Started only after N3.3 had landed
    and been reviewed, and only after four figures were measured and shown (8c4c5724: 577
    `cfg` lines in 60 files, 96 of them in owned code; the sets' `bsd` already MP and `bsd.mp`
    a copy; two host tests failing with the feature, asserting UP's IPL; the diagnostic build
    error of `ucom.rs`). The user's answers: "Go, keep bsd.mp" (the sets keep `bsd` and
    `bsd.mp`, identical, both MP, as OpenBSD ships them and install.sub expects), and the UP
    branches of the 9 inherited files (`subr_percpu`, `kern_lock`, `sys/percpu`,
    `kern_sched`, `ioapic`, the two `db_interface`, `db_command`, `cpufunc`) stay unbuilt
    until N4 redesigns them, "as preferred"; `ucom.rs` waits for N7. Done in b79f0ed2 ..
    2f861075: owned UP sites 96 -> 0, MP host-test failures 2 -> 0, no `unsafe` moved.

Studied for the user on 2026-10-17 (the user: "study only; measure and propose; delete
nothing"), recorded as recommended under the user's N3 authority:

41. **No hardware support is dropped: studied, nothing removed.** The criterion, all three
    required: the driver cannot attach to a current amd64 or arm64 machine (directly or
    through an existing bridge); no OpenBSD GENERIC of either arch at the pin configures it;
    no smoke or `diff-openbsd` scenario uses it (its age decides nothing, and QEMU not
    emulating it is no reason). Of 412 driver files (4,713 `unsafe`) none meets it: LZ ported
    only drivers that amd64 or arm64 GENERIC configures, and no PCMCIA, CardBus, EISA, ISAPnP,
    MCA or VLB code exists. The closest, `viocon.rs` (no GENERIC, no smoke; virtio is current)
    and `rd.rs` (no GENERIC, but every ramdisk smoke roots on `rd0a`), stay. The study also
    measured N7: 383 files (408 with `mod.rs`), 4,101 `unsafe` (4,124 with `softraid_crypto`),
    softraid 9 files and 218 (0.5, 0.8).

Taken by the user on 2026-10-18:

42. **N3's performance regression is investigated before N4.** N3's close measured the debug
    kernel slower (`pagefault` amd64 +54 %, `forkexit` +48 % amd64 / +58 % arm64, `forkexec`
    +50 % / +40 %, `fileread` arm64 +25 %). Phase 1 measured, read-only on the kernel: (1) a
    release diagnostic, `just bench` with the MP kernel in the release profile before N3
    (20035fd0) and after, both archs, the same method (ten runs, the worst left out, the 15 %
    limit), through an xtask flag (`bench --profile release`); it never replaces the
    baseline, which stays the debug kernel's; (2) host microbenchmarks of the hot path over
    the real `kernel::vm` code and `testutil`'s doubles (the anonymous fault upper and lower,
    fork, exec, map/unmap), debug and release, with the cost per piece; (3) a table per
    measurement and arch, debug and release, before and after, with the costliest pieces.
    Phase 2 optimized by cost, one commit each with its `Bench:` lines: no new `unsafe`
    (`hal` stays at most 100, else stop and ask), no check the C makes relaxed or removed,
    no soundness check (`Guarded`, `PG_HAL_VIEW`, the counters) removed, only made cheaper or
    moved to a type, nothing userland sees changed, the tests and smokes green, a
    `Security-Review:` in its areas; a stop for any optimization that needed a check removed,
    `unsafe` added or the smokes' build profile changed. At the end, `just bench` again
    (debug, the same method) against `docs/bench/n3-after-*.toml`, and the final table.
    The user's answers on the way: the table needed no approval ("no hace falta que yo
    apruebe la tabla"); `hal::ds::owned`'s ownership check stays per node (checking it once per
    search was measured, fork.big -8 % dev / -6 % release, and refused). Done in eeb155ed
    (the release flag), 737b7b5d (sys/kernel/benches/vm.rs), ac8b9ebf .. f5caa6de (seven
    optimizations), c51cb2c2 (the review's defect: `UVM_MAP_CLIP_END`'s KASSERT restored).
    Outcome: the release kernel takes up to 30 % less time than the debug one but is slower
    after N3 in the same places, so the design, not the profile, was the cost (N3 added entry
    lookups by key, a rebuilt owners snapshot, double per-node views and handle clones); on
    the host fork.big -47 % (dev) / -49 % (release), forkexit -43 % / -44 %, forkexec -36 % /
    -38 %, map.syscall -30 % / -28 %, the faults -1 to -5 %, at the same checks, `hal` 100;
    under QEMU (the final debug `just bench`, against the N3 close) amd64 `forkexit` -12 %
    and `forkexec` -10 % (37 % and 29 % of N3's regression), the page fault and every arm64
    row within the spread (arm64 `tcpbench` refused): the rest of N3's cost is outside what
    the host sees, the pmaps first, and is open (docs/JOURNAL.md, "Decision 42").
    `sys/kernel/benches/vm.rs` uses `std`; the user allowed host bench targets under
    `sys/*/benches/` on 2026-10-18 (relayed by the main session).

43. **No "pig's tails" on the hot paths.** In force from 2026-10-18 for every launch prompt
    (decision 42's phase 2 included); nothing userland sees changes. (1) A slice touching a
    hot path (the page fault, fork, exec, mmap/munmap, the scheduler and what N4 adds) runs
    the host microbenchmarks of `sys/kernel/benches/vm.rs` (and those added for N4), debug
    and release, before its commit; the result is its `Bench:` lines (before -> after); an
    op more than 10 % slower without a reason written in the body stops the agent, who asks
    the user. A bounded exception to decision 23: no QEMU per slice, the QEMU bench stays at
    the close (`testing.md`, `re-engineering.md`). (2) `docs/IDIOMS.md` gains the "hot path"
    row, N3's pattern: whoever holds a reference to an element does not look it up again by
    key in a loop (`next(e)` or a cursor); derived state (`MapState::owners()`) is kept and
    recomputed only when what it derives from changes, computed once per operation and lent;
    a soundness check runs once per operation or per node, never repeated in the same walk,
    and is never removed; a handle is lent (`&T`) instead of cloned when the lock already
    guarantees it lives. (3) The reviewer's checklist gains "does the hot path make more
    lookups, clones or recomputations than the C?", compared with the C and with LZ
    (`.claude/agents/reviewer.md`). (4) N8 (U16, the user, 2026-12-20; decision 59): the
    security subsystems' paths are hot paths too, measured by twelve host rows whose "before"
    N8.0c records over `bsd`'s code (`sys/bsd/benches/legacy_{pf,ipsec,wg,sec}.rs`) and whose
    "after" each lane writes under the same names in `sys/kernel/benches/`:
    `pf.test.state-hit.in`, `pf.test.state-hit.out`, `pf.test.rules-32`, `pf.purge.scan-1k`,
    `esp.out`, `esp.in`, `crypto.getreq-2`, `wg.encap`, `wg.decap`, `pledge.syscall-check`,
    `namei.unveil-3` and `exec.args-64`; with them, at N8's close, a QEMU `tcpbench` row with
    pf enabled.

44. **arm64 first; amd64 is frozen until N10, which homologates it** (the user, 2026-10-18:
    "quiero que de aquí en adelante pruebes únicamente en arm64 y en un hito N10 homologues a
    amd64"; the reason, the user's: the tokens spent advancing two architectures in parallel,
    when the bulk can stabilize on one and be homologated on the second). From N4 on:
    (1) Only arm64 is built, booted and measured: `just build`, `just clippy`, the smokes,
    `ci`, `ci-full`, `diff-openbsd` and `bench` run on the architectures of `EMIBSD_ARCHS`
    (default `arm64`), a switch read by xtask (`smoke`, `smoke2`, `smoke-all`, `diff-openbsd`,
    `bench`) and the justfile (`build`, `clippy`, `ci-full`) that N4.0 lands first; an amd64
    boot is logged `SKIPPED (decision 44)` and counted apart by `smoke-all`, never as a pass;
    the recipes and their amd64 expectations are not touched, so N10 reactivates them with
    `EMIBSD_ARCHS=amd64,arm64`.
    (2) No amd64 code is written, fixed or redesigned: `sys/arch/amd64/`,
    `sys/hal/arch/amd64/` and the amd64 implementations of `sys/machine` stay as they are, and
    the amd64 target may stop compiling while `hal` changes. The amd64 halves of N4's moves
    (cpu, clock, trap, syscall entry, copy) and of N7's (bus, autoconf, the ACPI glue, the
    amd64 drivers of `sys/arch`) are N10's.
    (3) The guard on the design: when N4 or N7 defines a `hal` boundary type (`Proc`,
    `Clockqueue`, `Device`, the trap and syscall entry), the planner reads the amd64 C as well
    and writes an "amd64 constraints" paragraph in the brief, so N10 implements against types
    that had both machines in view (the cost decision 26 set out to avoid). Reading is cheap;
    writing, compiling and debugging are what the decision stops paying.
    (4) N9 closes on arm64: `bsd` is deleted and the amd64 tree stays where it is,
    `inherited` in `lineage.toml`, outside every crate, counted by `/progress` and
    `unsafe-report` as the class `frozen` beside the boot loaders (0.4; the tooling is N9's).
    (5) LZ sync: a commit that touches only frozen amd64 files is applied by cherry-pick
    without compiling (`method = "cherry-pick"`, `frozen = true`), or recorded
    `deferred-to-N10` when it does not apply cleanly; a security fix is never deferred
    silently: its record names the fix (`lz-sync.md`).
    (6) The milestones after N8 (docs/ROADMAP.md): N9 Close on arm64; N10 amd64
    homologation (the compile-and-fix pass, the amd64 halves of N4 and N7, the module window
    of decision 37, the open amd64 performance: `pagefault` +49 %, the pmap side of the fault,
    `fileread`'s spread); N11 Verification (the gaps deferred on 2026-10-17 after the TRACTOR
    comparison: the semantic unsafe-operation count, the six-dimension idiomaticity rubric, an
    organic and hidden battery from OpenBSD's `regress`, decision 8's renames, `-accel hvf`
    for arm64 tried and recorded); N12 Performance (what decision 42 left open on both archs,
    every `just bench` ratio at or under its value before N3 or a written reason).
    The arm64 regression (`forkexit` +60 %, `forkexec` +41 %, `fileread` +24 %, unchanged by
    decision 42's phase 2) does not wait for N12 entirely: decision 43 keeps it from growing
    per slice, and its first measure, the QEMU profile of the arm64 fault, belongs with N4.1,
    which moves the trap and the syscall entry into `hal`, where the diary puts the cost.
    Stated cost, accepted: N10 is long and bisects badly, since amd64's bugs arrive in a block
    instead of per slice (N2's NX window, N3's Limine underflow, the i8254 and i8259 fixes
    were all amd64-only finds). Rejected: amd64 kept compiling (its compile fixes and `hal`
    halves cost the tokens the decision saves) and one amd64 boot per close as a canary (the
    same debugging, deferred a week at most).

45. **The driver model: one folder, three traits, a typed tree** (the user, 2026-10-22: "me
    parece"; the questions were where a new driver goes and whether a standard driver trait is
    possible). (1) Layout: `sys/kernel/dev/` mirrors LZ's bus directories (`pv/`, `pci/`,
    `ic/`, `usb/`, `wscons/`, `acpi/`, `fdt/`, `scsi/`, ...; the 29 files at the root of
    `sys/dev/` stay at its root), so `lz trace` and the `lz-sync` cherry-picks keep mapping one
    to one and OpenBSD's split of `ic/` (the chip) from `pci/` (its bus front end) stays the
    structure. The 19 drivers of `sys/arch` (decision 28) go to `sys/kernel/dev/arm64/` and, at
    N10, `sys/kernel/dev/amd64/`, each `mod` under `#[cfg(target_arch)]` (the rule on
    `crate::arch::*` is about that path, not about a cfg-gated driver; ARCHITECTURE's
    "machine-independent driver listed for one architecture" is the precedent). Rejected:
    grouping by class (net, disk, console): it breaks the trace and the cherry-picks, and the
    bus attachment is structural anyway. (2) Three layers of traits, fixed by the rule of three
    (virtio, one PCI driver and one FDT driver moved first; written before them it would be a
    shape that fights the C, N3's lesson): `Driver`, the lifecycle (`NAME`, `type Bus`,
    `probe`, `attach`, `detach`, `activate`; the C's `cfattach`); `Bus`, with its `Args` as an
    associated type, one marker per bus, beside its arguments in the bus's own directory of
    `kernel::dev` (pci, fdt, acpi, usb, scsibus, mii, ...; U93: the arguments are the
    kernel's, not `hal`'s), so the odd buses do not deform the common ones; and the roles (`NetDevice`, `BlockDevice`,
    `CharDevice`, `Console`: `ifnet`, `bdevsw` with the disk, `cdevsw`, the console), which are
    the ABI edge: a role exposes what the C's switch has, so a driver cannot add an ioctl by
    accident. A chip on several buses is one type in `ic/` and one `impl Driver` per bus. What
    the C makes visible the traits reproduce, never simplify: the attach order and the unit
    numbers (`vio0`, `sd1`: userland sees them in `ifconfig`, in `/dev` and in the dmesg
    `diff-openbsd` compares), the locators, `boot -c` editing the tables, `device_register` and
    `setroot`. As built (N7.6): `Driver` is typed over the object-safe `DriverOps` that
    autoconf calls (N7.1a), through one adapter, `Typed<D>`, which allocates the softc,
    downcasts the bus's arguments and lends both; `Driver` and `Bus` were fixed at N7.6 on
    viornd, plrtc, simplebus, pci and ppb, the other native drivers move at N7.14 (U92), and
    the roles come with `Devsw` at N8. (3) The registry: at N9.1 the four configuration tables become one table per
    architecture in the kernel (`kernel::dev::<arch>::ioconf`; decision 74, D4: not in `hal`,
    which cannot name a driver), whose rows name the drivers themselves in place of LZ's
    `Cfattach` and `Cfdriver` stubs; the device tree is typed (`Device<B>`: parent, bus, driver, role; under a lock,
    since USB and `boot -c` attach and detach after boot) and replaces `alldevs`, traversable by
    parent, bus, role and name, which is what `device_register`, `setroot` and `hw.disknames`
    each do by hand today. A host test can then build the tree with fake drivers and check
    `setroot` without QEMU. (4) The enumeration follows from the types: `cargo xtask drivers`
    lists the drivers per architecture, bus and role, and generates the list of drivers no QEMU
    device exercises that N7's close commit carries (0.8). (5) `docs/DRIVERS.md` is an exit
    criterion of N7, written from virtio; its test is literal: a developer adds an OpenBSD
    driver LZ did not port by touching only `sys/kernel/dev/` and the registry row; if `hal`,
    `bsd` or a `// SAFETY:` has to be opened, the guide fails and N7 does not close. Its first
    line states the limit: until phase 3 a "new driver" is one OpenBSD has, or one behind a
    major and an interface that exist, since a new major, ioctl or `/dev` node is visible to
    userland. The trait design was a design fork for `/insight`.

46. **Every struct of function pointers in the C is a trait, named in the brief** (the user,
    2026-10-22: "dale, define los traits"). Section 0.11 is the inventory: the C table, its
    file, the trait, the milestone and its state, with a sketch of every trait still to
    write. A planner names, in the brief, the trait each table of its slice becomes, with
    its methods against the C's entries, or the reason it is not one (`cfg` per machine, a
    guard type instead of lock/unlock entries); the close of each milestone updates the
    table's state column. The reason: N4.4 reproduced `struct filterops` as a struct of
    `Option<fn>` because nothing asked for the trait, and `struct vops` at N5 is 34 entries
    that a redesigner should not shape on the fly. The corrective slice for N4.4 is N4.4b
    (0.11). Rejected: retrofitting every table now (the traits are written with their first
    `kernel` user, like the runtime's pieces, decision 20's rule).

Taken by the user on 2026-11-06 (the N5 close's first slice; the main session took D2-D9 as
recommended, under the user's standing order):

47. **The ABI is linked into the kernel image** (the user, 2026-11-06: "abi deja de ser un
    módulo cargable. El crate `abi` se enlaza dentro de la imagen del kernel; no existe más
    `abi_openbsd.ko`. Se mantiene: crate separado, `#![forbid(unsafe_code)]` en su raíz, sin
    lógica (`abi-check` igual), y lo que el userland ve no cambia (ABI de syscalls
    idéntica)."). It replaces decision 22's loadable module and decision 29, and the window
    half of 37 and 38. What 22 kept: `abi` a crate of its own, `#![forbid(unsafe_code)]` at
    its root, no logic (`abi-check` R1-R5 unchanged, decision 25), the `Native | Legacy`
    table, `KernelApi` its only face of the kernel; the kernel does not name the ABI and the
    ABI does not name `bsd`. Cargo keeps `abi` away from `kernel` and `bsd`, but linked in,
    `abi` shares `hal`'s statics and `hal`'s public API acts on the kernel's own state
    (the kcopy tokens, the system call's one registration, whose
    "only these callers" premises the module's private copy of `hal` kept out of its reach
    for free): so `abi-check` gains R6 (the slice's reviews; the user's answers of
    2026-11-06, "Sí, añadir la lista (Recomendado)" and "Solo los tipos (Recomendado)"):
    `sys/abi/` names `hal` only through `hal::api` and `hal::sys::*`, whole, and the types of
    `hal::syscall` (`HandlerInfo`, `Register`, `Rval`, `SysArgs`, `SysResult`, `SyscallFn`,
    `ENOSYS`), never its functions (`dispatch` would be a second kernel call R3 does not
    count, `set_handler` could win the one registration) nor the module itself. R6 is
    textual: it trusts what those modules export, so a `pub use` added to `hal::api`,
    `hal::syscall` or `hal::sys` would widen it with no change under `sys/abi/`. Like R1-R5 it
    reads only the files under `sys/abi/`, so a `#[path]` module or an `include!`d file
    outside them would go unread (none exists). The rule: `.claude/rules/abi.md`. What it lost:
    one image instead of two files (22's "una biblioteca dinámica"); "nothing names `abi`"
    (the image crate does: `bsd`'s boot glue then, `sys/stand/` since N9.14); a second ABI
    swapped at boot (it would be a second crate linked in); the boot-time refusal of a module
    built against another table (`ApiPrefix`, `AbiModuleHeader`: the compiler's type check is
    that check, and `KernelApi` is a plain Rust struct, no version, no `#[repr(C)]`). The
    measured costs that went with it: `hal::module` (2,175 lines, 20 host tests, the
    loader's 3 `unsafe`: `hal` 199 -> 196; decision 22 had estimated about 30), the module's
    binary `sys/abi/ko` (199 lines), arm64's module window (`pmap/window.rs`, 291 lines, 32 KiB
    of `.bss` tables) and `hal::vm::pmap`'s `module_window`/`module_enter`, the `ModulePlatform`
    bridge (`bridges.toml` 25 -> 24), `kernel::vm::km`'s `ModuleMemory`, `KernelApi`'s
    `copyin`/`copyout` (no caller but a test), `hal`'s `module-rt` feature (62 `cfg` lines),
    the second file on every medium (boot(8) and arm64's efiboot reading it, Limine's
    `module_path:`, `efiboot-disk`, install80, cd80, the base set, the release tarball) and
    the ~8 KiB of efiboot's 1 MiB heap boot(8) held across `loadfile`; about 3,900 lines in
    all. Decision 29's fallback goes: nothing is loaded, so nothing can be missing;
    `hal::syscall` keeps one registration and answers `ENOSYS` with none, which the boot glue
    makes impossible (it panics when `abi_init` registered nothing). A panic in `abi` now
    reaches `panic(9)` (the module's runtime parked the CPU silently); `abi`'s text is the
    kernel image's, so decision 37's window is moot, while `kernel_map`'s NX (amd64) and PXN
    (arm64) and the kernel pmap's `PROT_EXEC` refusal stay.
    The shape (D2): `bsd`'s boot glue (`sys/kern/abi_module.rs`'s `abi_boot`, from
    `stand::start_kernel` right after `hal_bridges_register`) calls
    `abi::abi_init(&KERNEL_API)` before `main()`, so the handler is registered before the
    first system call with no memory and no mapping, and prints
    `abi: 331 syscalls, 170 native` (D1, the user's answer: the module's line named a file
    that no longer exists; it moved earlier in dmesg). The kcopy tokens' take-once argument
    (D5) is rewritten, not weakened: `abi` runs no function before `abi_init`, which comes
    after both takes; a later take gets `None`; `abi-check` R6 refuses `abi` any path into
    `hal::user`, so it cannot name the tokens, and R5 a static of interior mutability that
    could keep one. Rejected: the module's line kept verbatim (a
    false line in every dmesg), no line (the smokes would lose the handler's check), `abi`
    calling `kernel` directly (every `Native` entry is still a `bsd` wrapper: possible when
    the system-call hop leaves `bsd`, that slice's decision), an `abi-check` rule naming
    `KcopyToken` alone (R6 refuses every `hal` path but `hal::api`, `hal::sys::*` and
    `hal::syscall`'s types, the tokens' `hal::user` among them). amd64 (decision 44): the
    frozen tree
    keeps orphans N10's compile-and-fix pass deletes (docs/ROADMAP.md, N10). Commits
    27b15faa, 505bd530, 041accc9, aaef6e78 and the `docs:` commit that wrote this.
48. **The kernel also accepts the ELF note name "EmiBSD"** (the user, 2026-11-07, on
    Userland's request: "Aceptarlo ya, en paralelo", then "guárdalo como decisión para no
    perderlo"). Userland renames OpenBSD to EmiBSD in the base system at build time
    (`tools/world.py`): phase one changes only C macro names; phase two makes csu's ident note
    and ld.so write and compare the note name "EmiBSD". So `exec_elf`'s `elf_note_names[]`
    (`sys/kern/exec_elf.rs` then) holds "EmiBSD" beside "OpenBSD", both mapped to the same id
    (`ELF_NOTE_NAME_OPENBSD`), and both kinds of binary exec the same way while the sets and
    the media mix them. Nothing numeric changes: `NT_OPENBSD_*`, `PT_OPENBSD_*`,
    `PF_OPENBSD_MUTABLE`, `ELFOSABI_OPENBSD`, the auxiliary vector and the kernel's
    constant names stay the C's; an OpenBSD binary execs exactly as before, so
    `diff-openbsd` is unchanged. xtask's userland check (`tools/xtask/src/userland.rs`)
    accepts `.note.emibsd.ident` beside `.note.openbsd.ident`. The kernel reads no other
    name of a user binary by text (program-header types and the note only; the
    `.openbsd.randomdata` of `kernel.ld` and `hal::mem::randomdata` (`rnd.rs`'s until
    N7.13) is the kernel's own section, which the boot loader fills). It is a deliberate exception to "what userland sees never
    changes" and to "ABI additions arrive only through `lz-sync:`" (CLAUDE.md): an addition
    that refuses nothing OpenBSD's userland does, limited to this one name; any further
    rename (section names, the `.openbsd.*` segments DevTools' lld maps, sysctl text) is a
    decision of its own. `exec_elf` is a `security-review.md` area: the commit carries a
    reviewer's `Security-Review:`. Kept apart from N6.1's mbuf slice, which ran at the same
    time in its own worktree (the user's choice of running it in parallel). It also excepts
    two rules of `.claude/rules/`: `scope-and-stubs.md`'s "never widens" `## Deviations`
    (exec_elf's list gains this line) and `re-engineering.md`'s "no new behavioural
    difference from OpenBSD" (OpenBSD's kernel refuses an "EmiBSD" note). Since N8.9b the
    list is the kernel's (`sys/kernel/proc/exec_elf.rs`, `ELF_NOTE_NAMES`), with its
    `## Deviations` line.
49. **The kernel is built with EmiBSD's own toolchain** (the user, 2026-11-11: "deja de usar
    el rust de brew"). Step 3 of the DevTools adoption the user approved on 2026-10-31
    (`just toolchain`, the hello smoke, then the switch) had never been made: the kernel was
    still built with rustup's official 1.99.1 and its `rust-lld`. Now the justfile runs
    DevTools' pinned Rust (`devtools_rust`) straight from `~/devel/emibsd/toolchains`: its
    `bin/` first on `PATH`, its `rustc` named by `RUSTC`, and `just cargo <args>` for a bare
    cargo. rustup and its proxies are not used at all (the user, the same day: "no uses las
    herramientas rust de brew, usa toolchain"); `rust-toolchain.toml` stays only as a
    tripwire that names `emibsd`, so a proxy run by mistake never reaches an official
    toolchain. arm64's target is `aarch64-emibsd-none-softfloat` (DevTools' D-0008 name for upstream's
    `aarch64-unknown-none-softfloat`: the same target, vendor `emibsd`); the linker and
    efiboot's `llvm-objcopy` are DevTools' LLVM's (`devtools_llvm`). The compiler is the same upstream commit (58cf8f9c3, 1.99.1), so no
    source line changed. amd64 keeps `x86_64-unknown-none` in its frozen recipes until N10
    (decision 44), which moves it to `emibsd-amd64` and `x86_64-emibsd-none-softfloat`. The
    userland's compiler (Apple clang with LLD 17, the user's OK of 2026-10-03) was a separate
    switch, made on 2026-11-12: `just userland` and `just comp` build with DevTools' clang and
    lld (`EMIBSD_LLVM_BIN`). `rust-analyzer` ships in DevTools' Rust since +emibsd.5.

50. **Fewer runs per slice: benches and the full checks once per milestone, the closing
    review only after a blocking finding** (the user, 2026-11-12: "y no podemos escribir todo
    el codigo probar menos veces?", choosing three of four options). A slice cycle was taking
    3 to 4 hours (N6.3c1, N6.4a), most of it in measuring and checking, not in writing.
    - Decision 43's host benches run once per milestone, at its close (all its slices
      together, base = the milestone's start), not per slice and not again after a review's
      fixes; a row over +10 % without a measured cause is still a stop, found then by bisecting
      the slices' commits. A slice that changes a hot path says so in its body ("measured at
      the N<x> close").
    - A slice ends with `just build` and `cargo check -p bsd --tests` (plus `cargo check -p
      kernel --benches --features doubles` when it touches the benches) and the hook's fmt and
      `lz check`; `just test` and `just clippy` run once per milestone, in its compile-and-fix
      pass (decision 23), and at the merge only when the merge itself needs them.
    - Every slice keeps its first review. The closing review runs only when the first found
      something blocking, whatever the area; a `security-review.md` area keeps its
      `Security-Review:` text from the first review, and the main session checks each fix
      against its finding and writes that check in the merge message.
    The fourth option (write a whole milestone and review it once) was not taken.
