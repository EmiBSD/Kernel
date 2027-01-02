# Architecture

Why the tree looks the way it does. Read when changing structure, not every session.

## Goal

Re-implement the OpenBSD kernel in Rust, file by file, preserving OpenBSD's structure, names and
semantics, as a standalone `#![no_std]` kernel for amd64 and arm64, booted by boot(8)'s efiboot, run in QEMU.
The C tree under `reference/openbsd-src/sys` is the specification.

## Vocabulary

The names this repository uses without expanding them anywhere else (the user's request of
2026-10-24: the layers in detail here, a summary in `README.md`, every term in
`docs/GLOSSARY.md`). The layers, top to bottom, as the diagram of `docs/ZERO_UNSAFE.md` 0.1
draws them.

### The layers

| Layer | Name | Expansion | Path | `unsafe` | What it is |
|---|---|---|---|---|---|
| 0 | userland | | outside this repository | | OpenBSD's own programs, binaries unchanged; what they see never changes |
| 0' | `entry` | | `sys/entry/`, the kernel image, its binary `bsd` (decisions 56, 58 and 75) | 2 (the `no_mangle` attributes that export its two symbols, each in its own file), 0 assembly, `#![deny(unsafe_code)]` at the root | the one door by which `hal`'s assembly enters Rust above it. A trap from a user program: classified (the vector slot, then the exception class) and handed down, `abi` for a system call, `kernel::trap` for the rest, `hal` for an interrupt. The boot: `kernel_start` calls the kernel's start with the facts of the ABI's table. It links `abi`, `kernel` and `hal` into `/bsd`; no state, nothing registered (`docs/ENTRY.md`) |
| 1 | `abi` | Application Binary Interface | `sys/abi/`, linked into the kernel image (decision 47) | 0, `#![forbid(unsafe_code)]` | the contract in bytes between the kernel and the binaries of userland: the syscall numbers, the `#[repr(C)]` structs (`stat`, `kevent`, `sockaddr`, `kinfo_*`), the ioctl and sysctl encodings, errno. Translation only, no logic (decision 21): bytes to the kernel's types, one `KernelApi` entry per syscall, an errno from its `Result`. Byte-identical to OpenBSD's, so its userland runs unchanged |
| 2 | `kernel` | | `sys/kernel/` | 0, `#![forbid(unsafe_code)]` at the root; the compiler refuses one | every decision the operating system makes: memory, processes, the scheduler, signals, descriptors, kqueue, VFS and the file systems, the network stack, the drivers' logic, crypto, pf, pledge, unveil, exec. Its own types, ownership first. What only the machine can answer it asks through a trait it declares (`bridges.toml` has the rows that wait for amd64's half, N10's) |
| 3 | `hal` | Hardware Abstraction Layer | `sys/hal/` | the only `unsafe` of the system, under `hal_ceiling`, every site with a soundness proof, Miri on its host tests | the hardware (page tables and the pmaps, traps, the syscall entry, the context switch, the interrupt level, MMIO, caches, early boot) and the runtime written new (locks that own their data, typed pools, owned memory, `OnceStatic`, the typed user copy, per-CPU data, the bridge registry, the system call trap's registration and `UserRegs`, the view of the trap frame it hands `abi`, decision 53). Its API towards `kernel` is safe: `cargo xtask hal-check` refuses a `pub unsafe fn` |
| 3' | `lib` | | `sys/lib/libkern/`, `sys/lib/libz/` | 0 (`unsafe-report`, 141 files at 701f187b; 10 at N1) | the leaf crates below `hal`: `libkern`, what the C kernel takes from libc (string and memory routines, `strlcpy`, `crc32`, siphash; `StaticCell` is the frozen files', `sys/frozen/sys/staticcell.rs`, and `explicit_bzero` is `hal`'s, decision 55), and `libz`, what the kernel compiles of zlib (crc32, adler32, deflate, inflate). Both depend on nothing of ours; `hal` depends on `libkern` |
| frozen | | | `sys/frozen/` (N9.0.4) | counted apart, gates nothing | amd64's half of the LandingZone tree and ntfs(4), which only amd64's GENERIC has: in no crate, not compiled, not one byte changed (decision 44). N10 redesigns it into `hal` and `kernel` |
| 4 | hardware | | | | QEMU amd64 and arm64, real machines |

Beside the layers, outside the crates of the design and unchanged: the boot loaders (`sys/boot/`: LZ's `sys/stand/`,
`sys/lib/libsa/`, `sys/arch/*/stand/`), separate binaries that run before the kernel.

Every other term and acronym of these documents (LZ, MP, KPTI, MMIO, DMA, pmap, UVM, VFS, EFI,
ACPI, bridge, slice, ratchet, zones, ...) is one row of `docs/GLOSSARY.md`.

## The crates: `hal`, `kernel`, `abi`, `entry` and the leaves (decisions 20, 54 to 56 and 59)

`sys/` holds four crates of the design (docs/ZERO_UNSAFE.md section 0, the one diagram) beside the leaves: `sys/hal/`,
the hardware and the runtime, the only crate where `unsafe` may live; `sys/kernel/`, every
decision of the operating system, `#![forbid(unsafe_code)]` at its root; `sys/abi/`, OpenBSD's
userland interface, linked into the kernel image (decision 47), `forbid`, translation only; `sys/entry/`, the one
door above `hal` and the kernel image, `deny(unsafe_code)` with two allowed attributes and no assembly
(decisions 56, 58 and 75, "The image" and "The user door" below). A fifth, `bsd`, was the LZ tree, the kernel that
booted while its subsystems moved into `kernel` and `hal` one by one; it was empty at N9.14 and
N9.15 deleted it. Under all four, the leaf crate `sys/lib/sysdefs/` (decision 54, 2026-11-26)
holds OpenBSD's basic types, constants and `#[repr(C)]` ABI structures (what `hal::sys` was),
`#![forbid(unsafe_code)]`, data only. Dependencies go one way: `entry -> abi -> kernel -> hal`
(only `entry` names `abi`, which calls the kernel through `kernel::api` alone, decision 52, and
nothing names `entry`), and the last three `-> sysdefs`; `hal` depends on nothing
of ours but `libkern` and `sysdefs`.

### The image (N9.14, decision 74; in `entry` since N9.14b, decision 75)

`entry` is above every other crate, so it is the one that links them: the package `entry` builds the
binary `bsd`, and the kernel file keeps OpenBSD's name. Its `boot.rs` exports `kernel_start`, which `hal`'s
`_start` calls, and gives `kernel::base::init::start` one value, `AbiInfo` (`abi::sysent::INFO` and the
constant a forked child returns with), because `kernel` never names `abi`. The boot's registrations and
`main()` are the kernel's. The kernel's options are `sys/entry/Cargo.toml`'s, and `sys/entry/build.rs`
passes `hal`'s linker script. `cargo xtask entry-check` holds the file to its one `unsafe` and those names.

The build's strings (`version`, `osversion`, ...) are constants of the kernel, `kernel::base::vers`, made
by `sys/kernel/build.rs`. So a new build number, which is every commit, compiles `kernel` again; N9.14
had kept them in the image's crate, a crate of its own then, to avoid that.

The cycles OpenBSD resolves at link time (`trap → uvm_fault → pmap → tsleep → sched`) are the
reason LZ is one crate. Here an upward call is never a dependency: `hal` declares a trait or
takes a function, and the kernel's own start gives it once, at boot (section 0.2 of
docs/ZERO_UNSAFE.md has the table). While `bsd` lived, what had not moved was reached the same
way, one row of `bridges.toml` each (section 0.3). `sys/lib/libkern` and
`sys/lib/libz` stay leaves, as `sysdefs` is, and all three are `#![forbid(unsafe_code)]` (decision
55: `explicit_bzero` went to `hal::mem`, `StaticCell` to the LZ tree (what is left of its users is in `sys/frozen/`) and, as the boot loaders' own copy,
to `libsa`, the boot loaders' library in `sys/boot/libsa/`, which keeps `unsafe`) (OpenBSD builds both as libraries too; libz holds what the kernel
compiles of zlib: crc32, adler32, deflate, inflate; zlib licence).

No `src/` directory (`[lib] path = "lib.rs"`), so a path names the crate, the group
and the file. Where OpenBSD's file went is `lineage.toml`'s answer (`cargo xtask lz trace`).

### Repository layout (2026-11-26)

`sys/` holds six purpose directories (the user's decision of 2026-11-26, `entry/` added by decisions 56 and 58) and, since N9.0.4, `frozen/` (below): `abi/`, `entry/`, `hal/`,
`kernel/` and `lib/` (`sysdefs`, `libkern`, `libz`, `crypto`), the crates of the design, `entry/` the kernel image among them;
and `boot/`, the boot loaders, separate binaries outside
the zero-unsafe plan: `libsa/`, `efi/`, `loader/` (boot(8)), `arm64/` and `amd64/` (the efiboot crates, amd64's with
its three libsa files; frozen, decision 44). Package names did not change but `boot`, now `loader`
(`libsa`, `efi`, `efiboot-arm64`, `efiboot-amd64`), nor did any module path. `bsd/` held the LZ tree until N9.15. LZ's
`sys/main.rs`, `sys/build.rs` and `sys/stand/bootarg.rs` are `sys/entry/`'s `main.rs`, `build.rs` and `boot.rs` (`bsd`'s
until N9.14, a crate `sys/stand/` until N9.14b), and its `sys/conf/vers.rs` is `sys/kernel/base/vers.rs`. `init/` stays at the root.

`frozen/` is what N9 leaves of LZ's tree for N10 (N9.0.4, 2026-12-24): amd64's `arch/amd64/`, the
drivers and machine files only it compiled, and `ntfs/`. No crate names it, no cfg reaches it and
`lz check` keeps it byte-identical to LZ (`inherited`) or as its last adaptation left it; its
names of what `bsd` had are amd64's rows of `docs/SCAFFOLDING.md`.

LZ's tree is flat (`sys/kern/`, `sys/lib/libsa/`, `sys/stand/`, `sys/arch/<arch>/stand/`), and
every LZ path in this repository is LZ's: `lineage.toml`'s `lz` lists and fn rows, the
`lz-sync.toml` records, ROADMAP's scope cells, the citations of `reference/emibsd-lz`, the
`LZ:` trailers. One map turns a native path into LZ's, `lz_flat` in `tools/xtask/src/main.rs`:
`sys/boot/libsa/`, `efi/`, `loader/` are `sys/lib/libsa/`,
`sys/stand/efi/`, `sys/stand/boot/`; `sys/boot/<arch>/<x>` is `sys/arch/<arch>/stand/efiboot/<x>`
(amd64's `disk.rs`, `libsa.rs` and `mdrandom.rs`: `sys/arch/amd64/stand/libsa/`); `sys/frozen/<x>` is `sys/<x>`; `sys/bsd/<x>` was, until N9.15, and the documents that tell the time before it still say so.
`lz check` compares an inherited module with the LZ file it names that way, `unsafe-report`
keeps LZ's row names (`kern`, `dev/pci`, `arch/arm64`, `lib/libsa`), `/progress` matches
ROADMAP's rows through it, and `cargo xtask lz patch` applies an LZ commit through its inverse
(`docs/SYNC.md`). In the documents written before the move (this one's sections below, the
JOURNAL, IDIOMS, GLOSSARY, SCAFFOLDING, `docs/ZERO_UNSAFE.md` after 0.1), a `sys/<x>` path of
the LZ tree or a loader is that LZ layout: what the file became is `cargo xtask lz trace`'s answer.

### hal's groups (2026-11-26)

`sys/hal/` is grouped by purpose, one directory per group, so a driver or a subsystem names only
the groups it needs (the user approved the layout on 2026-11-26). The root keeps what other
rules name by path (`syscall`, `sysbytes`, `user`, `arch`) and the small leaves
(`sys` is the leaf crate `sysdefs` since decision 54). `api`,
the `KernelApi` table, is no longer there: decision 52 deleted it (`abi` calls `kernel::api`).

| Group | Holds | Used by |
|---|---|---|
| `hal::sync` | mutex, rwlock, spinlock, seqlock, smr, refcnt, once, klock, netlock, sleep, percpu, slot | everything in `kernel` |
| `hal::mem` | malloc, pool, kmbuf, mapped, bootmem, pod, overlay, trust, randomdata | `kernel::fs`, `kernel::net`, `kernel::dev`, `kernel::vm` |
| `hal::ds` | list, pinlist, pinqueue, pintree, pin, link, tree, owned | `kernel::fs`, `kernel::net`, `kernel::dev` |
| `hal::cpu` | the running CPU (`curcpu`), thread, trap, intr, softintr, clock, sig | proc, sched, signals; `kernel::dev` only for spl and interrupts |
| `hal::vm` | the page arithmetic, uvmexp and the pmap | `kernel::vm` |
| `hal::dev` | mmio, dma, fb, regs and, on amd64, pio: the only driver-facing group (N7 adds the GIC system registers and the SMCCC call) | `kernel::dev` and the drivers |
| root | syscall, sys, user, machine, arch, bridges, assert, prf, cons, random | as before |

`cpu`'s own file is `cpu/curcpu.rs`, re-exported by `cpu/mod.rs`: its `#[forbid(unsafe_code)]`
must not cover `thread.rs`, and a group's own name as a module trips `clippy::module_inception`.
The paths `hal::cpu::cpu_number` and the others did not change. `cargo xtask hal-check` keeps
drivers and devices apart (rules D1 and D2, `.claude/rules/xtask.md`).

`kernel::{base,dev,ddb}` each hold one directory per machine (`arm64/`; amd64's come at N10.4)
and one alias, `machine`, for the one being built (`pub use self::arm64 as machine`, under the
machine's `cfg`). The shared code names `kernel::dev::machine::intr`, never
`kernel::dev::arm64::intr` (`hal-check` rule D3; comments are free, and so is `sysdefs`'
`proc::machdep::arm64`), so a second machine adds its directory and one line to each parent, and
what it does not have yet is a name that does not compile. What two machines would write alike
is in the shared modules (`dev::intr`, `dev::pci::pci`, `dev::acpi::acpi`, `dev::autoconf`,
`ddb::cpus`). `hal`'s own machines have no name in `sys/kernel/` at all: a machine's file says
`hal::arch::current` too (the same rule).

`kernel::trap` holds one file per machine and no alias (N10.3): `trap/mi.rs` is what the
machines' traps share, `trap/arm64.rs` the classes of its exceptions and the CPU identification
registers a program may read. `entry` names both as `kernel::trap::<function>`: `trap/mod.rs`
re-exports the machine's file.

### The leaf crates' groups (2026-11-26)

`sys/lib/sysdefs/`, `libkern/` and `libz/` are grouped by purpose too, and their roots hold
`lib.rs` only (`hal-check` rule L1). `sysdefs`: `base`, `proc`, `sig`, `time`, `vm`, `file`, `fs`
(with `nfs/`), `dev`, `net`, `netinet`, `netinet6` (`net_if` is `net::if_`, `netinet_in` is
`netinet::in_`); `libkern`: `string`, `mem`, `hash`, `rand`; `libz`: `base`, `deflate`,
`inflate`, `check`. No flat re-export: callers name `sysdefs::base::errno`,
`libkern::string::strlcpy::strlcpy`. The few root aliases that remain serve inherited files
that must stay byte-identical to LZ's, and say so where they are.

### The kernel's groups (2026-11-26)

`sys/kernel/` is grouped the same way (the user approved it on 2026-11-26). A group whose name
is also one of its modules keeps that module as the group's `mod.rs` (`kernel::proc::Proc`, not
`kernel::proc::proc::Proc`; `sched`, `sig`, `time`, `file` and `tty` the same), so those paths are
as they were. `netinet` and `netinet6` keep their names. The root keeps `lib.rs`, `api.rs`,
`syscall.rs`, `assert.rs`, `testutil.rs`, `reftest.rs` and `benches/`.

| Group | Holds | hal groups it uses |
|---|---|---|
| `kernel::proc` | proc (mod.rs), fork, exit, cred, prot, resource, acct, thread, sysarch | sync, mem, ds, cpu |
| `kernel::sched` | sched (mod.rs), futex, thrsleep | sync, cpu |
| `kernel::sig` | sig (mod.rs), sigio | sync, cpu |
| `kernel::time` | time (mod.rs), clock, clockintr, tc, timeout | sync, cpu |
| `kernel::file` | file (mod.rs), descrip, event, select, pipe, uio | sync, mem, ds |
| `kernel::tty` | tty (mod.rs), pty, clist, termios | sync, mem, ds |
| `kernel::base` | task, smr, extent, log, sysctl, reboot, prf | sync, mem, ds |
| `kernel::dev` | autoconf, device, evcount, sensors, watchdog, clock_subr, ofw (the device tree reader over `hal::mem::fdtblob`'s bytes, N7.2b0) | dev, sync, mem, ds, cpu's spl and interrupts, cons (rule D2) |
| `kernel::vm` | the page system | vm, mem |
| `kernel::fs`, `net`, `netinet`, `netinet6`, `crypto` | VFS and file systems, the network stack, crypto | sync, mem, ds |

### The runtime API (N2.3)

What `kernel` builds on, all safe to call, every `unsafe` inside `hal` with its proof
(docs/ZERO_UNSAFE.md decisions 30, 32-36): `hal::sync::once::OnceStatic<T>` (a global set once at
boot), `hal::sync::mutex::Mutexed<T>` and `hal::sync::rwlock::Rwlocked<T>` (locks that own their data; the
write guard sleeps with `rwsleep` and runs a closure unlocked), `hal::sync::percpu::PerCpu<T>`,
`hal::sync::refcnt::Refcnt`, `hal::cpu::intr::splraise` (a guard that restores only a level it raised),
`hal::cpu` (the CPU's identity), `hal::mem::kmbuf::KmBuf` (pageable kernel memory it owns),
`hal::mem::pool::TypedPool<T>` with `PoolArc<T>` (one `pool(9)` per type, so `vmstat -m` and
`systat pool` name it; `pool(9)` itself is `hal::mem::poolcore` and `poolcache` since N9.2), `hal::mem::malloc::MBox<T>` (a `T` in a `malloc(9)` block of the C's type; `malloc(9)` itself is `hal::mem::kmem` and the global allocator `hal::mem::galloc` since N9.3),
`hal::user::UserPtr<T>` with `abi_pod!` (typed user copies), `hal::sync::sleep` (`wakeup`) and
`hal::cons` (the console primitive). What `hal` calls upward it reaches through
`hal::bridges`, a registry of safe traits the kernel fills at boot (`kernel::base::init`,
before `main`) and checked on every answer
(`sys/hal/mem/trust.rs`). At the N3 close, 21: `IntrLevel`, `CpuId`, `Sleep`, `UserCopy`,
`ModulePlatform` (the boot entry; gone with the module at the N5 close, decision 47), `TlbCpus` (paid at N10.4.15), `KernelLock`, `SysInfo`, `VmProc`, `VmSysctl` and
pipe's `PipeGlue`, `UioMove`, `PipeFiles` (paid by N4); `BufCacheStats`, `VnodeOps` (N5);
`NetLock` (N6); `Console`, `Random` (N7); `PoolBackend`, `Malloc`, `Printf` (N9; `PoolBackend` paid at N9.2, `Malloc` at N9.3, `Printf` by N9.11). N3 paid
`PageMemory`, `PhysPages`'s row, `KmMaps`, `KmPages` and `FaultMap` with the kernel modules that
implement them. Each is a row of `bridges.toml`; `lz check` counts them.

## Path and name mapping

| OpenBSD | Here |
|---|---|
| `sys/kern/subr_prf.c` | `sys/hal/panic.rs` (`panicstr`, the messages), `sys/kernel/base/prf.rs` (`printf`, `log`), `sys/kernel/base/panic.rs` (the rest of `panic`), `sys/kernel/assert.rs` |
| `sys/sys/proc.h` (`struct proc`) | `sys/kernel/proc/mod.rs` (`Thread` and `Process`) |
| `sys/kern/kern_fork.c` (`fork1()`) | `sys/kernel/proc/fork.rs` (`pub fn fork1`) |
| `sys/arch/amd64/amd64/pmap.c` | `sys/frozen/arch/amd64/amd64/pmap.rs` |
| `sys/arch/amd64/include/pte.h` | `sys/frozen/arch/amd64/include/pte.rs` |
| `sys/lib/libkern/strlcpy.c` | `sys/lib/libkern/strlcpy.rs` |
| `sys/net/if.h`, `sys/netinet/in.h` (Rust keywords) | `sys/kernel/net/if_.rs`, `sys/kernel/netinet/in_.rs` (`docs/C_TO_RUST.md`) |
| `sys/arch/*/stand/`, `boot(8)`, `efiboot` | `sys/boot/` (the loaders, ported at M14 by the user's decision of 2026-10-03; all of them in `sys/boot/` since 2026-11-26) and `sys/entry/boot.rs` (the kernel's own entry from them). Limine, the stand-in used until M14, was removed (decision 57) |
| `sys/conf/`, `config(8)`, Makefiles, `newvers.sh` | Cargo features and `tools/xtask`; `ioconf.c` is the kernel's `dev/<arch>/ioconf.rs`, by hand (M7b; the kernel's since N9.1, amd64's in `sys/frozen/` until N10); the `vers.c` that `newvers.sh` generates is `sys/kernel/base/vers.rs`, fed by `sys/kernel/build.rs` ("The system's identity", below); not ported |

Types live where the **header** is; functions live where the **`.c`** is. Rust allows inherent
`impl` blocks in any module of the defining crate, which is exactly the header/implementation split.

### Zones in a file (M15)

Every `.rs` under `sys/` and `tools/` (not `init/`) is split into zones by comment lines of their
own: `/* <LICENSES> */`, `/* <CODE> */`, `/* <TESTS> */`, each with its closing marker, in that
order (`.claude/rules/rust-kernel.md` has the layout, `tools/xtask/src/layout.rs` the validator
that `cargo xtask ports check` runs). The reason is reading cost: a ported file is mostly licence
text on top and tests at the bottom, and an agent that wants the code reads
`sed -n '/<CODE>/,/<\/CODE>/p' file.rs`. The tests are inline in the same file, however long:
the former `<name>/tests.rs` files (324 of them) became `#[cfg(test)] mod tests { .. }` in the
TESTS zone, so the module path of every test (`crate::x::tests::name`) is unchanged and one file
holds a module and its tests. Every LICENSES zone starts with the author's ISC block (the
user's decision of 2026-10-09): before the original notices of a port, or alone in the ports whose
C file has no licence text (or is generated, `license = "none"` in `lineage.toml`), the
`[[extra]]` files and the files outside `lineage.toml`. One exception is written down: the test
helpers other modules share (`mod testutil;`, `fn foo_reset()` under `#[cfg(test)]`)
stay in CODE, since they are code for other files' tests. `init/` (a stand-in) is outside.

## The machine

Until N9.12 generic code reached the architecture through `crate::machine`, one trait per
`<machine/*.h>` header that each machine and the host's double implemented. The contract went with
its last implementation in `bsd`. A caller now names the function, as the C does, and there are two
places for it:

- `hal`: what touches the hardware or needs `unsafe`. `sys/hal/arch/<arch>/` is reached inside
  `hal` alone (and by `sys/entry/arch/`, `docs/ENTRY.md`); everything else goes through `hal`'s
  modules (`hal::cpu`, `hal::vm::pmap`, `hal::cpu::intr`,
  `hal::dev::mmio`, ...), whose functions are the same on every machine, or, for the constants of
  `<machine/param.h>` and `<machine/vmparam.h>`, as `hal::arch::current::{param, vmparam}`. The
  host's half is `sys/hal/arch/host/`. Its modules are of two classes (N10.3):
  - The shared names: every machine fills them, shared code names them with no `cfg`, and a
    missing one does not compile. A machine that has nothing to do for one says so in its own
    backend: amd64's `fault_fixup` and `is_current` answer `false`, its `device_va` will answer `None`.
  - A machine's own doors, which only that machine's directories of the kernel name. arm64's are
    `cpu::{icc, smccc, timer, ident, start, efi}`, and amd64's is `dev::pio`, its I/O ports. They
    keep their gate. Shared code asks the machine's kernel module for what it needs of one
    (`dev::machine::cpu::rnd_messybits`), or its bus: a PCI host says that its I/O space is ports
    (`PciChipset::io_is_ports`), and `pci_mapreg_map_regs` gives the driver a
    `hal::dev::regs::BusRegs`, whose second arm exists only where ports do.

  Inside `hal`, a shared module names the machine as `arch::current`, so what a machine has to
  write is what does not resolve there: `boot`, `cpu`, `fault`, `gpr`, `sig`, `sigcode`,
  `switch`, `syscall`, `timer`'s clock frame, `trap`, `include` and the pmap's backend, and `pio`
  where there are ports. `fault` is a fault as data (`Faulted`): the machine's registers and the lines its C
  prints, which shared code passes along and prints, and never reads.
- `kernel::base::arm64::machdep`: `machdep.c`, safe code: `initarm`, `cpu_startup`, `consinit`,
  `cpu_sysctl` and the numbers of the virtual memory system, `VM_MACHINE`. Beside it is boot(9),
  `kernel::base::boot`. They are not device services (rule D2 of `hal-check`), so they may name
  `hal::boot` and `hal::vm`.
- `kernel::dev::arm64`: the machine's half of the devices: `conf` holds the device switch of
  `conf.c`, `ioconf` the tables of config(8), `autoconf` has
  `cpu_configure` and `diskconf` (what the machine gives `subr_autoconf.c` is in the shared
  `kernel::dev::autoconf` since N10.2); `cpu`, `intr`, `mainbus`, `pci_machdep`,
  `acpi_machdep`, `bus_dma` and the rest are their files' (`readdisklabel` and `writedisklabel` are
  `kernel::dev::disksubr`'s).

Both are compiled for the host on an arm64 Mac too, so their tests run there.

A second machine (amd64, N10) writes the same names in `kernel::base::amd64` and
`kernel::dev::amd64`, and the shared code reaches them by the alias `machine` (N10.2, above): a
missing one does not compile. Nothing is
registered at run time for it. Its device tables, tag types and boot argument list are its own: no
trait asks for them. The halves of the contract only it used are in `sys/frozen/machine/`.

Since N3, memory is the kernel's (docs/ZERO_UNSAFE.md 0.10): `sys/kernel/vm/` holds the page
array and its free ranges, the owners (anon, amap, object, aobj, pager, vnode), the fault
handler, the map and the vmspace, the vm system calls (`Native` entries of the module) and the
rest of uvm's 26 files, all `#![forbid(unsafe_code)]`. Their locks are `hal::sync::rwlock`'s
`SharedRwlock` with `Guarded` cells: a cell opens only for a witness of its own lock, and the
fault carries its witnesses through its loop; the lock order (map, amap, object, anon) stays
the code's, as in the C, each acquisition saying where it stands. What they reach of the hardware is `hal`'s
safe API: `hal::vm::pmap` (the kernel pmap through the `KernelMapper` token, held by
`kernel::vm::km`), `MappedBytes` for the pager's windows, `ForeignWindow` for `uvm_io`'s
copies, the intrusive lists and trees of the page system and the map.

## Boot flow

OpenBSD's `boot(8)` on every medium; on arm64 (the only arch built until N10, decision 44)
QEMU -> EDK2 -> `BOOTAA64.EFI` (`sys/boot/arm64/efiboot`, OpenBSD's efiboot) -> `/bsd` read
from the FFS root of the boot disk -> `hal`'s `_start` (`sys/hal/arch/arm64/start.S`; MMU on, an
identity map, `x0` the end of the symbols, `x2` the device tree) -> `hal`'s landing
(`sys/hal/arch/arm64/boot.rs`: the vectors, the device tree mapped and named) -> `kernel_start` in
`sys/entry/boot.rs`, called by name (decisions 74 and 75) with what the loader left
(`hal::boot::LoaderArgs`, the only way to it above `hal`) -> `kernel::base::init::start` with it and the
facts of the ABI's table -> the first registrations
(`register_early`: the take-once tokens, the console table, `printf(9)`, the debugger) ->
`kernel::base::arm64::machdep::initarm` (OpenBSD's: the message buffer, softraid's boot key taken and
wiped, the device tree adopted, `/chosen` (the kernel's arguments, `boothowto`, the boot DUID, the UEFI memory map:
efiboot's `openbsd,*` properties), the memory gathered and given to uvm, `pmap_bootstrap`, `consinit`,
`db_enter()` for `boot -d`, the `bsd: booted on` banner; it consumes the `LoaderArgs`) -> the other registrations
(`register_late`) and the ABI's boot line -> `kernel::base::init`'s `main` (OpenBSD's `main()` in the C's order; every step whose subsystem
is not here yet reports itself with `unported!`). Under feature `qemu`, `main` ends with the success
exit where proc0 would go to sleep. The root is the boot disk's, found by the DUID efiboot
passes (`setroot`); init is `/sbin/init` on it, exec'd through `check_exec` as in OpenBSD
(decision 57: no boot module, no ramdisk module). amd64's `_start` is the same chain through
`BOOTX64.EFI` and `locore0.S`'s 32-bit `start` (sections "The kernel's boot(8) entry"); it
cannot be booted until N10.4 builds an amd64 kernel.

A panic anywhere (`panic!` in any crate) ends in the image's one panic handler, `hal::panic`: it
claims `panicstr`, keeps the CPU's first message (`ci_panicbuf`), and gives the rest of `panic(9)` to
the registered `hal::prf::Printf::panic`. It stops the machine itself before that is
registered, and at the third nested panic of a CPU, which is `panic(9)` or ddb failing: that one's
text goes to the polled console and the firmware (PSCI) resets the machine. The kernel's part prints
`panic: <message>` through `db_printf`, a frame-pointer stack trace (`db_stack_dump`,
addresses only; `cargo xtask symbolize --arch A` names
them offline from the ELF symbol table) and reaches `reboot` -> `kernel::base::boot`, which, cold,
halts; under feature `qemu` the "press any key" wait is the failure exit (status 35).

Leaving the machine goes through `machine::Exit`: under feature `qemu`, amd64 uses the
`isa-debug-exit` device and arm64 the semihosting `SYS_EXIT` call, both making QEMU exit with
status 33 for success and 35 for failure, which `xtask smoke` checks. Without the feature the CPU
halts.

What efiboot guarantees at entry is the C's contract (`reference/openbsd-src/sys/arch/arm64/stand/efiboot/exec_arm64.c`):
the kernel loaded into a 64 MB block, the MMU on with an identity map, interrupts masked, the
device tree and the EFI memory map in loader data. The kernel builds its own direct map and
trap vectors (`hal`'s `start.S`, then its pmap bootstrap) before reclaiming loader memory.

Where a boot died, before the console can say it (N9.10): from `drop_to_el1` until its landing a
CPU's exceptions go to `early_vectors` (`sys/hal/arch/arm64/start.S`), which stop it there, under
feature `qemu` with the emulator's status 37; each step writes its zone mark on the emulator's
error output (`hal::boot::Zone`: `1` to `8`, a secondary CPU's `a` to `e`), and so does `panic(9)`
its text. The smokes' harness prints that output when a boot fails; no serial line changes. An
image made with `--boot-die MARK` dies at that mark, which the `smoke-bootdie-*` recipes use to
prove each one. A release kernel has the early vectors and none of the marks.

### Why Limine, and why it went (history)

Limine (UEFI, both archs, protocol base revision 6) booted the kernel from M1 to the N7 removal
(decision 57, the user, 2026-11-26). It was chosen because it was the only option with an
identical boot contract on amd64 and aarch64 (64-bit mode, MMU on, a higher-half kernel and a
direct map, a memory map, secondary CPUs parked), so the arch split could focus on real kernel
work (traps, pmap, interrupts) before `boot(8)` was ported. `bootloader` (crate) is x86_64-only
and QEMU `-kernel` raw loading on `virt` would have meant two unrelated early-boot paths. The
`limine` crate was never used (0.6+ needs nightly, 0.5 is frozen at base revision 3); the
protocol was about twenty `#[repr(C)]` structs written from its `PROTOCOL.md`.

It went because every smoke and `dist-arm64` booted a path that OpenBSD never runs: its own
modules (`init`, the ramdisk), its command line words, its MP request and its frame buffer
response, none of them in the C, and a second loader to keep correct. Since M14 efiboot boots
the same kernel, so keeping both would have meant two boot contracts for nothing. Rejected:
keeping Limine for amd64 until N10 (a second builder kept alive for a frozen arch) and keeping
both on arm64. Consequence: amd64 had no way to boot until N10 (decision 44):
its loader boots since N10.0 (`just boot-openbsd-amd64`), its kernel comes with N10.4.

## Toolchain and targets

Stable Rust, pinned in `rust-toolchain.toml`.

Since 2026-10-31 the pin is 1.99.1, the version DevTools (github.com/EmiBSD/DevTools) builds:
`just toolchain` installs its releases by tag and sha256 into `~/devel/emibsd/toolchains`
(`docs/SETUP.md`), and since decision 49 (2026-11-11) the kernel is built with them, run
straight from that directory (no rustup). Its rustc ships no `rust-lld`
(the linker is the LLVM release's `ld.lld`) and no `llvm-tools` (`EMIBSD_LLVM_BIN` names its
`llvm-objcopy`).
`just smoke-devtools` is DevTools' T1/T2 proof: C, C++ and Rust hellos linked by its clang and
rustc against `target/userland/<arch>/sysroot`, run from the ramdisk under the kernel.

- `x86_64-emibsd-none-softfloat` (DevTools' name for upstream's bare amd64 target, since N10.0):
  kernel code model, no SSE/AVX, no red zone.
- `aarch64-emibsd-none-softfloat` (DevTools' name for upstream's
  `aarch64-unknown-none-softfloat`, decision 49): no NEON/FP. The hardfloat variant lets the compiler use `q`
  registers in `memcpy`; a kernel that does not save FP state on traps must not touch them. This is
  the Rust equivalent of OpenBSD's `-mgeneral-regs-only`.

No nightly: `asm!`/`global_asm!`, `#[panic_handler]`, `#[global_allocator]`, `#[unsafe(no_mangle)]`
and `#[unsafe(link_section)]` are stable; `core` and `alloc` ship precompiled for both targets.
`extern "x86-interrupt"` is unstable, so interrupt stubs are assembly, like OpenBSD's `vector.S`.
`custom_test_frameworks` is unstable, so in-QEMU tests are serial smoke tests driven by `xtask`.

## Linking

Each machine's script is `sys/hal/arch/<machine>/kernel.ld`, beside the assembly whose labels it orders
(N9.10, amd64's since N10.4.1; `sys/entry/build.rs` names it). arm64: base `0xffffffff80000000` with
physical addresses from 0 and the entry at `_start`'s offset. amd64: OpenBSD's layout, `KERNTEXTOFF`
with physical addresses from `0x1000000` ("Boot loaders").
`PHDRS` text/rodata/data, `.eh_frame`/`.note` discarded.
M16d: both scripts add OpenBSD's `openbsd_randomize` header (`PT_OPENBSD_RANDOMIZE`) over
`.openbsd.randomdata`, page-aligned inside the rodata segment, which boot(8)'s loadfile fills
with its seed (`dev/rnd.c`'s `entropy_pool0`/`rs_buf0`, `__guard_local`); under Limine, which
filled nothing there, the generator started from a zero seed (history, decision 57). arm64's
script provides `etext` too. N7.13: the section's statics are `hal::mem::randomdata`'s
(`entropy_pool0`, `rs_buf0`, `__guard_local`) and are atomics, so the compiler marks the
section `"aw"` and lld would make the rodata `PT_LOAD` and `PT_OPENBSD_RANDOMIZE` segments
RW; arm64's `PHDRS` give both `FLAGS(4)` (`PF_R`), so they stay read-only as OpenBSD's
(`llvm-readelf -lW`), the image maps them so, and `clear_seeds` wipes the seed through the
direct map. amd64's script takes the same at N10.
`sys/build.rs` passes it with `cargo:rustc-link-arg-bins` only when `target_os = "none"`.

Per-target rustflags in `.cargo/config.toml`: `relocation-model=static` (non-PIE higher-half kernel)
and `force-frame-pointers=yes` (backtraces in `panic`). No `[build] target`, so host builds stay
the default and `cargo test` just works.

The ABI (`sys/abi/`) has no build of its own: it is a dependency of the image crate (`entry`
since N9.14b), linked into the kernel (decision 47).

## The ABI (N2.4; linked in at the N5 close)

The ABI crate is linked into the kernel image (decision 47, docs/ZERO_UNSAFE.md 0.1). From N2.4
to the N5 close it was the loadable module of decision 22: a separate ELF on every boot medium,
read by boot(8) or handed over by Limine (history), placed, relocated and mapped by `hal`'s loader in a
window beside the image (decision 37), with the `Legacy` fallback of decision 29 when it was
missing; decision 47 records what went with it. The pieces now:

- **The table.** `sys/abi/sysent.rs`: one `Native(fn) | Nosys` entry per number of
  `<sys/syscall.h>` (`sysdefs::proc::syscall`): 206 of 331 `Native` (`NATIVE`), every system
  call there is, since N9.9; the other 125 numbers no system call has. The translations are one
  file per group of the kernel (`proc.rs`, `sig.rs`, `vm.rs`, `file.rs`, `event.rs`, `time.rs`,
  `base.rs`, `fs.rs`, `net.rs`). A `Native` entry reads the arguments by their C types and
  calls its `kernel::api` function; a `Nosys` entry and a number outside the table call
  `kernel::api::nosys`. `abi-check` R7 compares each translation's arguments with
  `syscalls.master`.
- **The kernel's door.** `kernel::api` (decision 52, 2026-11-26): one plain function per
  system call, grouped as the kernel is (`kernel::api::{proc, sig, vm, file, event, time,
  base, fs, net}`), and `nosys`. `abi` depends on `kernel` and calls them directly;
  `abi-check` R6 confines it to `kernel::api` and, of `hal`, to `hal::syscall`'s
  passive types (`set_handler` is gone), since the rest of both crates' public API acts on the kernel's own
  state. Each function is one call of `kernel::api`'s `run`, the one prologue of a system call:
  the number checked, the call's flags read from `kernel::syscall::flags` (generated from
  `syscalls.master`), and `mi_syscall` on the running thread around the kernel's function, over
  typed arguments. Until N9.9 each ran its row of `bsd`'s `sysent[]` through a bridge
  (`LegacySyscalls`), which packed the arguments into registers again. Until decision 52 the door
  was `hal::api::KernelApi`, a table of `fn` pointers in `hal` (so the loadable module of
  decision 22 named no `kernel`), filled by `bsd`'s glue and handed to `abi_init`: one
  indirect call per system call that the direct calls remove, and the kernel's trampoline
  (`abi_syscall`) with it.
- **No registration** (decision 56's E2, as amended by decision 58). The boot
  prints its line from the constant `abi::sysent::INFO`, which the image gives it, right after
  `kernel::base::init::register_late`, before `main()`; `register_late` hands `abi`'s
  `CHILD_RETURN` to `kernel::proc::fork::init`.
  `abi` registers nothing: `abi_init`, `set_handler`, `SyscallFn` and `HandlerInfo` are gone,
  and `entry` calls `abi`'s one function for `svc` directly. The kcopy tokens are taken before
  it (`register_early`), and `abi-check` R6 keeps `abi` out of `hal::user`.
- **The dispatch** (decision 53, N7.abi2; the caller changed in decision 56's E2). `entry`
  calls `abi::arch::current::svc` with the trapping thread's registers as a
  `&hal::syscall::UserRegs` (three methods: read registers named by the machine's `Gpr`, write
  one with the error flag, `restart()`); `hal` keeps the machine's half (the counter, the
  interrupts, the barrier skip) behind the trap's token. The convention is
  `abi::arch::arm64`'s: the number `x8` read as an `int`, the arguments `x0`..`x5`, the table,
  `x0` and the carry (or the restart, or nothing for `EJUSTRETURN`), then
  `kernel::api::syscall_return` (`mi_syscall_return`). A forked child's `x0 = 0` is the ABI's
  constant `CHILD_RETURN` (a `hal::syscall::ChildReturn`), which `hal` writes while `cpu_fork`
  builds the child's frame (decision 56's E1). amd64's frozen trap still names
  `kern::abi_module::syscall` and `dispatch`, both gone, until N10 writes `abi::arch::amd64`.
  Errnos cross `hal` as `i32`.
- **The boot line.** `abi: 331 syscalls, 206 native` (the module's line, which named its file,
  until the N5 close; the count has followed every `Native` flip: 2, 17, 37, 44, 94, 105,
  170, 189 with the socket calls at N6.2b, 190 with nfssvc(2) at N6.7b4, 191 with getentropy(2) at N8.8b, 192 with execve(2) at N8.9b, 193 with pledge(2) at N8.9c, 206 at N9.9: the signals', `sched_yield`, `sysarch`, `profil`, `__thrsleep` and `__thrwakeup`; every number a system call has). `just smoke-abi`, `smoke-efiboot` (both archs) and `dist-arm64`'s boot check expect it;
  `smoke-abi` also runs a pipeline through the handler (`abi-pipe-43`).
- **The media.** Nothing but the kernel: the boot loaders, the images, install80, cd80, the
  base set and the release tarball carry no ABI file (decision 47).
- **The release tarball's interface files.** Besides the kernels and the loader, `dist-arm64` packs `MANUAL.toml` (`cargo xtask manual`: drivers, system calls native, legacy and absent, and the pages not true here, generated from the tree and from the release kernel's own boot log), `include/` (`cargo xtask include`: the C headers OpenBSD's `include/Makefile` installs from `sys/`, the pin's text, which `sysdefs` is held to, below) and `kabi/` (`cargo xtask kabi`); all are covered by the tarball's `SHA256`.
- **The one change to the pin's text** (N9.0.9, decision 74). `sys/syscall.h` gets, after that text, a `#define _NOSYS_<name> <number>` line for each `SYS_` name it defines whose call the kernel answers with `SIGSYS`; `SYS_<name>` stays, since libc needs the number. The lines come from the function that writes `MANUAL.toml`'s `absent` list, so the two cannot disagree, and none matches `#define SYS_<name> <number>`, which Userland reads. A retired or never assigned slot has no `SYS_` name and no line.
- **`kabi`** (N9.0.9). `sysdefs`' own `.rs` files, licence and code zones as they are, without test zones and `base/reftest.rs`, under a generated `Cargo.toml` named `kabi` with no dependency: one source, not a second crate written by a generator. It therefore holds what `sysdefs` holds: constants, `#[repr(C)]` types, `AbiPod`, the function twins of C's macros, and a user pointer as a `u64`. `check/arm64.rs` and `check/amd64.rs` go with it, so a build asserts the values and layouts of its machine's headers again. `dist-arm64` runs `abi-headers --check` before the boot check, checks a copy of `kabi/` with cargo and records the check's counts and `differs` rows in `BUILDINFO`.

### sysdefs against the C headers (N9.0.6)

Userland compiles the C headers of the release's `include/`; the kernel compiles `sysdefs`. The
header text is OpenBSD's own, kept, and each definition here is proved equal to it:

- a module of `sysdefs` has one `c_abi!` block (`sys/lib/sysdefs/base/cabi.rs`, which describes
  the rows): the C name of each type, and of whatever else is not spelled as in C;
- `cargo xtask abi-headers --arch arm64|amd64` (`just abi-headers` runs both) copies that
  machine's headers as `cargo xtask include` does, writes one C file per module, a `const` object
  per question, has DevTools' clang compile it for the machine's OpenBSD to LLVM's text (nothing is
  run), and writes the answers to `sys/lib/sysdefs/check/<arch>.rs`;
- that file is tracked, and its `const` assertions are part of `sysdefs`: a wrong value, size,
  alignment, offset or sign stops every build for its machine, the unit tests' on a host
  of that machine included, with no C compiler needed;
- `just check-headers` (in `check` and `ci`) asks clang again, for both machines, and fails when a file
  is not what the headers say. A public item with no binding, one the command does not read, or a row that
  names nothing, stops both.

The rows are one set for both machines (N10.1). What one machine alone has is read from the source: a
module whose `Upstream:` lines name only that machine's `include/` (`dev/biosvar.rs`,
`proc/amd64.rs`), a constant in a module of the machine's name (`amd64::CPU_BIOS`), and a row
`amd64 after "sys/time.h";` for a header that includes less on one of them. Plain `char` is unsigned
on arm64 and signed on amd64, while a byte of ours is one type: on amd64 a member of plain `char`
takes a byte of either sign, and the run counts those members. Nothing else is looser there.

A name that a module of `sysdefs` binds has one definition on our side too (N9.0.10b). `REQUIRED` in
`tools/xtask/src/abiheaders.rs` lists the headers the modules bind names of; the command fails when
one of them is not bound, when a bound one is not listed, and when `sys/kernel/`, `sys/hal/` (each machine's directory in that machine's run),
`sys/abi/` or `sys/entry/` defines again, outside test code, a constant or a type that a module binds outside
`_KERNEL`. Since N9.0.11 it also fails when one of them defines a constant that a listed header shows
a program and that no module binds: clang's preprocessed text of each module's headers, with its
`#define` lines, gives the object-like macros that have a value and the enumerators. So a constant of
the ABI that the kernel comes to need goes to `sysdefs`, where it is compared. What stays is a row of
`HOMONYMS` with its reason. Types are not in that second rule: a header shows a program most of the
kernel's own structures too (`struct mbuf`, `struct tcpcb`, for kvm(3)), and those have a shape of
their own here.

What our side says it leaves out is asked of the C too. clang's own list of each type's members
(`-fdump-record-layouts`) shows a member under a hole, or under a field called ours, and places the
bit-fields an integer here holds; a name called ours, or the kernel's alone, must not be in the
headers, as a macro or as anything else. A deliberate difference is a `differs` row with its reason,
asserted to still differ; a flag whose bit 31 sits in a signed word of ours is a `samebits` row,
which asserts the header's bits and that the number differs; what cannot be compared (a table of strings) is an `unchecked` row, and
the C must have it. A C pointer constant is compared as an address (`pointer`) and a structure
constant member by member (`compound`); the name tables a row cannot take are compared by
test-ref tests. An integer member's sign is compared too, of an array's elements and of a
pointer's target (`differs sign T.f` otherwise), and an alias of a bound type is the same C
type. Every run prints those, the names and members that are ours, the bit-fields,
what a macro makes, how many members' signs were not asked, and the modules with no block yet,
which are not checked. Not proved: a function-like macro against its `const fn`; a member's C
type beyond its size and its integer sign (which structure, which pointed-to structure or
function, arrays of those or of two dimensions, `_Bool`); the order of the bit-fields within
their integer and their sign; and that `sysdefs` has every name of a header. The answers are
arm64's; amd64's file is N10's, over the same rows. Reading the headers with a C
compiler, instead of generating them from Rust, keeps their comments, their visibility macros and
their text, which other programs are compiled with; the compiler's text output is read, instead
of a program's, because the headers are for a machine this one is not.

## The user door (`entry`)

A trap from a user program (a system call, a fault, an interrupt) enters `hal`'s vectors,
because they are assembly: the vector tables, the arrival stubs, the EL0 register save, the
restore and `tramp_return` stay in `hal`, both halves of the save in one file as in the C.
`hal`'s four EL0 handlers then `bl` one symbol, `entry_user_trap(Arrival, UserVector) ->
UserExit`, which the linker resolves; `hal` stores no pointer to it. That symbol is the
trap's half of the crate `sys/entry/` (safe Rust, `#![deny(unsafe_code)]` with one allowed
`no_mangle` attribute in the file, no assembly, no state; the other half is the boot's, "The image"
above): it matches the vector slot, then, for a
synchronous trap, a closed match on the exception class fixed when the kernel is built, and
calls down. `abi` takes a system call (and calls `kernel::api`), `kernel::trap` takes a
fault, `udf`, `brk`, an alignment fault, an identification register, the FPU and SVE traps,
BTI, FPAC and the class nobody lists (`trap.c`'s `default:`), `hal`'s `Arrival` takes an
interrupt and an SError. It returns the exit token `hal`'s gate gave the kernel after its
loop over pending signals and rescheduling; `hal` masks IRQ and FIQ itself, restores the
registers and returns to the program.

Why: decision 56 wanted nothing registered at run time and the dispatch going down; decision
58 (the user, 2026-11-27) kept that and withdrew moving the vectors into `entry`, which would
have split the save from the restore across crates and amended decision 20. The one call up
is therefore a link-time call. What is still registered below `entry`, with its date:
`CpuHooks`
(gone at N7.2c c2; the legacy interrupt establish path at N7.14), the registered interrupt handlers and the thread start (for ever). Enforced by
`cargo xtask entry-check` and `hal-check` H7 and H8; measured by `diff-openbsd`
syscalls/entry#1-#4. The design, the flows, the rules and the coverage are in
`docs/ENTRY.md`; this section only places the crate.

## Cargo features ↔ `option(4)`

| Feature | OpenBSD | Effect |
|---|---|---|
| `diagnostic` | `option DIAGNOSTIC` | `kassert!` active |
| `debug` | `option DEBUG` | `kdassert!` active |
| `kmemstats` | `option KMEMSTATS` | `malloc(9)` statistics and per-type limits |
| `pool_debug` | `option POOL_DEBUG` | `pool_debug = 1` (with `diagnostic`, free pool items are filled with a known text and checked, `hal::mem::poison`, N9.2) |
| `ffs` | `option FFS` | the fast file system (`sys/ufs`) and its `vfsconflist[]` entry; default |
| `ffs2` | `option FFS2` | FFS2 (UFS2 dinodes, the 64 KB super-block) in ffs; default |
| `qemu` | — | QEMU-only exits (`isa-debug-exit`, semihosting), the boot self-tests, the TSC under TCG and the `uptime went backwards` check |
| `fuse` | `option FUSE` | FUSE (`sys/miscfs/fuse`), its `vfsconflist[]` entry, `cdevsw[]` 92 (`/dev/fuse0`) and `fuseattach` in `pdevinit[]`; default, as in GENERIC |

More appear as they are needed (`small_kernel`, ...), one per `option(4)`. The image's crate has them
all (`sys/entry/Cargo.toml`, the configuration) and forwards each to the crate that reads it.

`option MULTIPROCESSOR` is no feature: the MULTIPROCESSOR kernel is the only one built (decision 40, the
user, 2026-10-17), and since N9.14 no crate has an option for it. `smoke-up` boots that kernel with `-smp 1`,
every other smoke with `-smp 2` but the `smp4` group ("Parallel smokes"). Nor is `alloc`, which every
crate that allocates has.

IPv6 (`option INET6`, in GENERIC) is no feature since N9.1: `kernel` always has it.

An `option` that only some architectures' GENERIC sets (`option NTFS`, in amd64's alone), a driver
`files.<arch>` lists only for amd64 (the ISA stack, VT-d, the VGA console) and amd64 GENERIC's
commented-out `viocon` were cfgs and cargo features of the LZ tree until N9.0.4: its build script
played `config(8)`'s part with `ARCH_OPTIONS` (`option_ntfs`, `bsd_machine_*`) and `ARCH_MACHINE`
(`machine_pci_chipset`, `machine_x86`). arm64 is the only machine built until N10 (decision 44) and
what those cfgs gated is in `sys/frozen/`, in no crate, so the tables, the cfgs and the two features
are gone. N10 decides, crate by crate, how an amd64-only driver is
selected. `docs/SCAFFOLDING.md` has the rows.

## Dependencies

| Crate | Where | Why it is not OpenBSD code |
|---|---|---|
| (none for Limine) | (history: `sys/stand/limine.rs`, deleted by decision 57) | the `limine` crate was dropped: 0.6+ needs nightly (`ptr_metadata`), 0.5 is stable but frozen at base revision 3. The protocol was about twenty `#[repr(C)]` structs written from `PROTOCOL.md` |
| `bitflags` | `sys/` | typed flag sets for `#define` groups; a macro, no runtime |
| (none for lists and trees) | `sys/sys/queue.rs`, `sys/sys/tree.rs` | `intrusive-collections` was dropped at M1: the OpenBSD macros are short, their semantics are the project's to keep, and a crate's policy changes would bind us as the `limine` crate's did |
| `libsa`, `loader` (was `boot`), `efi` | `sys/lib/libsa`, `sys/stand/boot`, `sys/stand/efi` | not crates.io crates: OpenBSD code ported here (M14), split into crates as OpenBSD builds libsa as a library and compiles `sys/stand/boot` into every boot program; the boot loaders (`sys/arch/amd64/stand/efiboot`, package `efiboot-amd64`) depend on them, the kernel does not. `libsa` dev-depends on `kernel` (FFS's structures on the disk) and `sysdefs` for the host tests that pin its header layouts to the kernel's |
| `sysdefs` | `sys/lib/sysdefs` | not a crates.io crate: our own leaf crate (decision 54), OpenBSD's basic types, constants and `#[repr(C)]` ABI structures, `forbid(unsafe_code)`, no dependencies |
| `crypto` | `sys/lib/crypto` | not a crates.io crate: our own leaf crate (decision 59, U5 and U6; built by N8.1), OpenBSD's cryptographic primitives moved out of `kernel::crypto` and the LZ tree so the framework, IPsec, WireGuard and softraid stand on one copy; `forbid(unsafe_code)`, no state, no allocation; depends on `sysdefs`, `libkern` and `hal` (the wipe alone: `hal::mem::explicit_bzero`, `explicit_bzero_pod`) |
| `proptest` | dev-only | property tests for libkern |
| `serde`, `toml` | `tools/xtask` | tracker parsing |
| `fatfs` | `tools/xtask` | writes the FAT boot image; a host tool, not kernel code |

Not allowed: crates that replace OpenBSD code (`x86_64`, `aarch64-cpu`, `spin`, `uart_16550`,
`fdt`, `linked_list_allocator`, `buddy_system_allocator`). Porting that code is the project.

## The userland build (M8)

The userland is OpenBSD's own C, cross-compiled unmodified (the user's M8 decision), not ported.
`cargo xtask userland --arch A` (`tools/xtask/src/userland.rs`, `just userland`) builds, into
`target/userland/<arch>/`: the `/usr/include` sysroot as `include/Makefile` installs it
(`FILES`, `DIRS`, `LFILES`/`MFILES` links, the kernel headers of `LDIRS`, `<machine/*>`, and of
the `RDIRS` only `lib/libutil`'s headers and `lib/librpcsvc`'s `rpcgen` output, which libc's YP
code includes); `lib/csu`; `libc.a` (988 objects on amd64, 989 on arm64), `libutil.a`, `libm.a`
(259 objects on both; the programs' `-lm`), `libkvm.a` (`kvm_getprocs`, `kvm_getfiles`, ...
over sysctl(2) when no kernel image is named, the way `ps`, `fstat` and `vmstat` use it) and
`libcompiler_rt.a`; and
`sbin/init`, `bin/ksh`, `bin/cat`, `bin/echo`, `bin/ls`, `usr.bin/uname`, `sbin/mount`,
`sbin/mount_ffs`, `libexec/getty`, `usr.bin/login`, `libexec/login_passwd`, the network tools
`sbin/ifconfig`, `sbin/ping` (with its `ping6` link, setuid root), `sbin/route`, `sbin/pfctl` and
`sbin/ipsecctl`, the diagnostic tools `bin/ps`, `bin/df`, `usr.bin/fstat` (and its `fuser`
link) and `usr.bin/vmstat`, the disk tools `sbin/umount`, `sbin/newfs` (with its `mount_mfs` link),
`sbin/fsck`, `sbin/fsck_ffs`, `sbin/disklabel` and `sbin/fdisk` (M10a), the quota tools
`sbin/quotacheck`, `usr.sbin/quotaon` (and `quotaoff`), `usr.sbin/edquota`, `usr.sbin/repquota`
and `usr.bin/quota` (over `librpcsvc.a`, whose sources `rpcgen` makes from its `.x` files) with
`usr.bin/su`, `bin/mkdir` and `bin/chmod` (with its `chgrp` and `/sbin/chown` links; M10b), and a few more as static PIE executables, the form
OpenBSD's `cc -static` gives `/bin` and `/sbin` (`rcrt0.o` relocates the program itself; no
`PT_INTERP`).

A git worktree's first build starts from the main checkout's (the user's decision of
2026-10-09: the OpenBSD sources and the toolchain are pinned, so compiling them again in every
agent's worktree is wasted time). When `target/userland/<arch>` (or, for `comp`,
`target/comp`) is missing in a worktree and the main checkout has it, `userland/seed.rs`
copies it with `cp -Rcp`: an APFS clone, instant and free of space until a file changes, that
keeps the modification times the up-to-date checks compare. The build writes absolute paths
into its records, so the copy's rule stamps (`*.cmd`), dependency files (`*.d`), archive member
lists, include manifests and absolute symbolic links are rebased from the main checkout's path
to the worktree's, except paths into `reference/`, which a worktree shares with the main
checkout. The build then runs as usual and redoes only what differs. Measured on 2026-10-09:
a fresh worktree's `cargo xtask userland --arch amd64` took 23 s, every OpenBSD object `(0
rebuilt)`, only the three `tools/` programs (checked out after the main checkout's objects)
recompiled. A worktree whose own changes touch the userland rebuilds what they touch; a copy
that cannot be made or rebased is removed and the build starts from nothing, as before.

Nothing is listed by hand. `tools/xtask/src/bsdmake.rs` evaluates the subset of `make(1)` the
Makefiles use (assignments, lazy expansion, the `:L :M :N :R :S :old=new` modifiers, `.if`,
`.for`, `.include`, `.PATH`, explicit rules) and fails on anything else. `SRCS`, `OBJS`, `.PATH`
and `CFLAGS` come from it; explicit rules are run through `/bin/sh` as make would, so the
system-call stubs are made exactly as `lib/libc/sys/Makefile.inc` makes them (`GENERATE.*`
piped into `FINISH.*`), and so are the generated hash helpers and the `rpcsvc` headers.
`share/mk` is not in the reference clone: `sys.mk` and `bsd.own.mk` are stood in for by
predefined variables (`CFLAGS?= -O2 -pipe ${DEBUG}`, `COMPILE.c`, `YP=yes`, `STATIC=-static`,
...), `bsd.prog.mk`/`bsd.lib.mk` by their variable effects (`../Makefile.inc`, `COPTS`) and the
implicit `.c.o`/`.S.o` rules; `CDIAGFLAGS` (warnings only) is empty. Upstream clang's OpenBSD
target (DevTools' clang since 2026-11-12, Apple clang before) supplies the rest of OpenBSD's defaults by itself: PIE, `-fstack-protector-strong`,
IBT (`-fcf-protection=branch`) on amd64, BTI and return-address signing on arm64, emulated TLS.

Workarounds, each printed by the build (flags only; no source is edited):

- `-fret-clean` (amd64 libc) is an OpenBSD-local clang option upstream clang does not have; it is
  dropped.
- `rpcgen`, `makefs`, `pwd_mkdb` and `yacc` are built for the Mac with `-D'pledge(p,e)=0'`
  (macOS has no `pledge(2)`).
- `.y` sources (`sbin/pfctl/parse.y`, `sbin/ipsecctl/parse.y`) follow `bsd.sys.mk`'s `.y.c` rule:
  `${YACC.y} parse.y` (`YACC.y` is `${YACC} -d ${YFLAGS}`), then `mv y.tab.c parse.c`, run in the
  program's object directory. `YACC` is OpenBSD's own `usr.bin/yacc`, built for the Mac the first
  time a `.y` is met (`host/bin/yacc`, named by its absolute path, so never macOS's bison-based
  `/usr/bin/yacc`). Its only shim is a force-included `reallocarray(3)`, which macOS's libc lacks.
- `usr.bin/uname`, `usr.bin/id`, `usr.bin/login`, `usr.bin/fstat`, `usr.bin/vmstat`,
  `libexec/getty` and `libexec/login_passwd` are linked `-static` (their Makefiles are dynamic, as `/usr/bin` and `/usr/libexec` are on
  OpenBSD), as the install media's crunched programs are: the ramdisk's programs all stay
  static; `ld.so` and the shared libraries (M14, "Shared libraries and ld.so") serve what
  `cc` links.
- M10e's `usr.sbin/portmap` and `usr.bin/showmount` are linked `-static` for the same reason,
  and so are `sbin/mountd` and `sbin/nfsd`, whose Makefiles end with `LDSTATIC=` (OpenBSD ships
  them dynamic). No source or other flag differs. The ramdisk gets what they need from a base
  install: the `_portmap` user and group (28:28, from `etc/`), `/etc/rpc` (the portmapper, nfs,
  mountd and rquotad lines of `etc/rpc`) and `/var/db` (mountd's `mountdtab`); no `/etc/exports`.
- A program whose Makefile sets `BINOWN`, `BINGRP` or `BINMODE` (`login_passwd`: root:auth,
  setuid 4555, in `/usr/libexec/auth`, where `lib/libc/gen/auth_subr.c`'s `_PATH_AUTHPROG`
  looks for BSD Auth styles) gets them in the image (below).
- `ksh` is built by its own Makefile (`-lcurses`, no `-DSMALL`) since M14c, as OpenBSD's
  base set has it: it sets `KSH_VERSION`, which `rc.subr` wants. There is no terminfo
  database yet (`share/termtypes` needs tic(1)): `setupterm` fails quietly, and only
  emacs mode's `clear-screen` needs it. Until M14c it was the install media's `-DSMALL`
  build; that one is now `distrib/special/ksh`, built for the miniroot only (below).
- macOS file systems ignore case: libc's `_exit.o` stub and `stdlib/_Exit.o` are built in
  separate directories (both are archive members).
- `libcompiler_rt.a` is built from `gnu/lib/libcompiler_rt` over `gnu/llvm/compiler-rt`
  (in the clone since 2026-10-03, Apache-2.0 WITH LLVM-exception) and linked as
  `-lcompiler_rt -lc -lcompiler_rt`, as OpenBSD's clang driver does; arm64 needs its
  quad-float helpers (`__multf3`). The stand-in `bsd.own.mk` sets `BUILD_CLANG=yes`, as the
  real one does on amd64 and arm64.

M9+ adds LibreSSL (`lib/libcrypto`, `lib/libssl`, `lib/libtls`), `lib/libcurses` (ncurses)
and `lib/libedit` (`LIBRARIES` in `userland.rs`, the code in `userland/libraries.rs`), for
`usr.bin/ftp` and `usr.bin/nc` (static, like `login`). Nothing new is listed by hand either:

- Generated sources are made by running the Makefiles' own rules for `BUILDFIRST`, which
  `bsd.lib.mk` makes before any object, each after the sources a rule of its own makes
  (`make_target`, make's recursion). On amd64 that runs libcrypto's perlasm: each `${f}.S`
  rule of `arch/amd64/Makefile.inc` (a two-variable `.for dir f in ${SSLASM}`, which
  `bsdmake.rs` supports) runs `/usr/bin/perl ./asm/${f}.pl openbsd`, the Mac's perl, into
  the object directory; arm64 has only its `.S` sources. `objects.pl` and `obj_dat.pl` make
  `obj_mac.h` and `obj_dat.h` the same way. libcurses's rules run its `MK*.sh`/`MK*.awk`
  scripts with the Mac's `sh`, `awk` (the one-true-awk OpenBSD has) and `sort`, and build
  `make_keys` and `make_hash` with `${HOSTCC}` (the Mac's clang, which `sys.mk`'s `HOSTCC`
  names) and run them; libedit's run its `makelist` script.
- Headers: `include/Makefile`'s `RDIRS` entries for these libraries are installed by running
  each library's own `includes` rule, with an `install(1)` stand-in in `$PATH` that records
  what it is asked to install (and a `cmp(1)` that always says "different"); xtask then
  copies the recorded files. So `<openssl/*.h>` gets libcrypto's generated `obj_mac.h`, and
  libcurses's `curses.h` becomes `<ncurses.h>`, as their Makefiles say.
- LibreSSL's Makefiles add `-Werror`. Where they do, `-Wno-pointer-sign` is added
  (`WERROR_DEFAULTS`): OpenBSD's clang does not warn about mixing `char *` and
  `unsigned char *` by default, upstream clang does, and libcrypto mixes them.
- `share/mk`'s `bsd.subdir.mk` (recursion into `SUBDIR`, the `man` directories) is stood in
  for by nothing.

Every OpenBSD file compiled or included is classified by licence into `licences.txt`;
LibreSSL's two licences are named `OpenSSL` and `SSLeay` there (accepted by the user on
2026-10-03), not counted as BSD-4-Clause.

### The ramdisk image

The ffs image the kernel boots from (`target/userland/<arch>/ramdisk.ffs`, the `rd(4)` root) is
made by OpenBSD's own makefs(8), built for the Mac from `usr.sbin/makefs` (in the clone since
2026-10-03), not by a file system writer of our own (decided by the user on 2026-10-03). The
on-disk format is then OpenBSD's by construction. makefs runs as OpenBSD's `distrib/` runs it
for its ramdisks (`-t ffs -o disklabel=rdroot,minfree=0,density=4096`). The `rdroot` entry
is read by OpenBSD's own `getdiskbyname` (`lib/libc/gen/disklabel.c`, built in) from a disktab
xtask writes (`target/userland/<arch>/host/disktab`, OpenBSD's `/etc/disktab` is not in the
clone): one track of one cylinder spanning the image, partition `a` FFS at offset 0 with
4096/512 blocks/fragments. makefs's own `rdroot=1` label is not used: it leaves `d_nsectors`
0, which `checkdisklabel` rejects. The result is FFS1 in `a` and the label in sector 1; the
size is twice the contents in whole MiB (at least 2 MiB), the timestamps fixed (`-T`).
Its tree is `root/` plus `/etc`, `/dev` and the directories below.
M10c adds `/root/images` (`images.rs`): a FAT12 and an ISO 9660 image made by the same makefs
(`-t msdos`, `-t cd9660 -o rockridge`) and a UDF image made by macOS's own `hdiutil makehybrid
-udf` (OpenBSD has no UDF writer; nothing is installed), for vnd(4) to attach in `smoke-fs`.
Disk nodes follow MAKEDEV: `UNITMULT` 64 minors per unit (`MAXPARTITIONSUNIT`).

M10d adds `/root/images/ntfs.img` on amd64 only (ntfs is only in amd64's kernel): a 4 MiB
NTFS 3.1 volume made by a generator of our own, `tools/xtask/src/ntfsgen.rs` (ISC, written
from the public description of the format, no code of ntfs-3g or any other implementation;
`cargo xtask ntfs-image OUT [--check]` makes it alone). Why our own: OpenBSD has no NTFS
writer, and the usual one, ntfs-3g's `mkntfs`, does not build on macOS (decided by the user,
2026-10-04). It holds the 16 system files ($MFT .. $Extend, a full $UpCase, a $LogFile of
0xff bytes, which readers take as empty and clean), a root that is a large index (one `INDX`
block), a resident `m10d-ntfs.txt` and a non-resident `m10d-ntfs-big.txt`. So that a
generator bug shared with our kernel cannot pass unseen, every image is mounted read-only by
an independent reader, macOS's own NTFS driver (`ntfs.fs`, an FSKit module on macOS 26:
`diskutil mount readOnly` over an `hdiutil attach -nomount` raw device, no root), which must
list exactly the two files and read their bytes back (docs/SETUP.md, "NTFS check").

`/etc` is our own minimal set (OpenBSD's `etc/` is not in the clone), text in `ramdisk.rs`:
`motd`, `shells`, `fstab` (`/dev/rd0a / ffs rw 1 1`, which `mount -uw /` needs), `ttys` (a
`getty std.9600` on `tty00`, `console` off), `gettytab`, `login.conf` (a `default` class with
`auth=passwd`, a `daemon` class), `group`, `master.passwd` (root, daemon, nobody; only root
has a password, `emibsd`, docs/SETUP.md) and `rc`, a minimal script that runs `mount -uw /`,
creates `utmp`, `wtmp`, `lastlog` and `failedlogin` and prints `rc: multi-user`. `pwd.db`,
`spwd.db` and `passwd` are made by OpenBSD's own pwd_mkdb(8) (`-p -d <staging>/etc`), built
for the Mac like makefs from `usr.sbin/pwd_mkdb` (in the clone since 2026-10-03), over OpenBSD's
own db(3) (`lib/libc/db`, hash and btree) and `pw_scan` (`lib/libutil/passwd.c`), not macOS's
`dbopen`, so the databases have OpenBSD's format by construction. The hash is OpenBSD's
`bcrypt.c` with `blowfish.c`, in a small helper that replaces `arc4random_buf` with a fixed
salt before including the unmodified source, so the image is reproducible. For the network
clients (M9+): `resolv.conf` (`nameserver 10.0.2.3`, QEMU's user-network DNS), `hosts`
(`localhost`, and `emibsd-host` for `10.0.2.2`, QEMU's alias of the Mac, where
`smoke --https-server` runs test servers), and `/etc/ssl`: `cert.pem`, LibreSSL's CA bundle
(`lib/libcrypto/cert.pem`, as its `distribution` target installs it, 0444), and
`emibsd-test-ca.pem`, the certificate of the test CA `userland/testca.rs` makes once with the
Mac's `openssl` (docs/SETUP.md, "The test CA"). With LibreSSL, ftp and nc the image is about
22 MiB, so the boot image (`boot.rs`, `IMAGE_SECTORS`) is 128 MiB. The directories are
`/home`, `/mnt`, `/root` (0700), `/tmp` and `/var/tmp` (1777), `/var/{log,mail,run}`. `/dev` has
`console`, `tty`, `mem`, `kmem`, `null`, `zero`, `klog`, `tty00` (the console on both
architectures: `com0` on amd64, and on arm64 `pluart0` takes `com`'s slot, major 8, in
`pluartcnattach`), `rd0{a,b,c}` (block 17), `rrd0{a,b,c}` (47), `sd{0,1}{a..p}` (block 4) and `rsd{0,1}{a..p}`
(character 13; minor `unit * 16 + partition`, 0640 root:operator, as `MAKEDEV`'s `dodisk`;
the image has `sd0` and `sd1`), `fd/0..63` and
`stdin`/`stdout`/`stderr`; the majors and minors, with their `conf.c` lines, are in
`DEVICES`'s comment.

makefs is written for OpenBSD only; the Mac build takes host shims, all in
`tools/xtask/src/userland/ramdisk.rs` and none in the sources: a force-included header
(`daddr_t` is 64-bit, `st_*tim`, OpenBSD's `MAXBSIZE`, no-op `pledge`/`unveil`,
`srandom_deterministic` as `srandom`), OpenBSD headers macOS lacks taken from the clone
(`ufs/`, `msdosfs/`, `sys/disklabel.h`, `machine/disklabel.h`, `sys/uuid.h` with `uuid_t`
renamed), a `sys/endian.h` over `<libkern/OSByteOrder.h>`, `scan_scaled` from
`lib/libutil/fmt_scaled.c`, `cgetent` pointed at `$EMIBSD_DISKTAB`, and an `lstat` wrapper for device nodes: macOS lets only root
`mknod` and OpenBSD's makefs has no mtree spec, so a staging file holding one
`emibsd-makefs-device c <major> <minor> <mode>` line is reported to makefs as that device (with
OpenBSD's `makedev()` encoding). The same wrapper makes every file root:wheel and applies a
table (`$EMIBSD_OWNERS`, `mode uid gid path`; paths relative to `$EMIBSD_STAGING`) for the
exceptions (`login_passwd` setuid, `spwd.db` root:_shadow, `master.passwd` 0600, `/tmp`
sticky, `/dev` modes); makefs would otherwise take owner and group from the host files, the
building user's. `pwd_mkdb`'s shims (`passwd.rs`) are likewise a force-included header
(`__BSD_VISIBLE`, OpenBSD's `<pwd.h>` before macOS's, `__dead`, libc's `DEF_WEAK`/`PROTO_*`
macros as nothing, `explicit_bzero`, a check that the host is little-endian as the db(3) files
are made in host order), OpenBSD's `<pwd.h>`, `<util.h>`, `<mpool.h>` and `hidden/db.h` from the
clone in a directory searched first, and a `getgrnam("_shadow")` that answers with the building
user's group (macOS has no such group, and `pwd_mkdb` insists on one).

EmiBSD's own test programs (M10f) are the one thing in the userland build that is not OpenBSD's
C. `OWN_PROGRAMS` in `userland.rs` lists directories of this repository (`tools/<name>/`, paths
relative to the workspace root), each with an OpenBSD-style `Makefile` (`PROG`, `BINDIR`,
`LDSTATIC= -static`, `NOMAN`, `.include <bsd.prog.mk>`) and an ISC-licensed source naming the
EmiBSD authors. They are built after `PROGRAMS` by the same `build_prog`, with the same
clang, sysroot, libc and static-PIE link, and installed stripped under `root/` where `BINDIR`
says; only `make_for` differs, taking the Makefile's directory from the workspace instead of
the reference tree. The licence report lists reference-tree files only, so they do not appear
in it. First user: `tools/sr6create` (`/usr/sbin/sr6create`), which creates a softraid(4) RAID 6
volume through `BIOCCREATERAID`; OpenBSD's bioctl(8) refuses `-c 6` ("unsupported RAID level")
although `softraid_raid6.c` is in the kernel, and the userland is compiled unmodified, so
the test program does what bioctl's `bio_createraid()` does for a non-crypto level, for level 6.
Second user (M10d): `tools/fusehello` (`/usr/sbin/fusehello`), a read-only FUSE file system
with a fixed tree (`/hello.txt`, `/sub/deep.txt`) over OpenBSD's own libfuse (`fuse_main` with
`getattr`, `readdir`, `open`, `read` and `statfs`), for `smoke-fuse`: OpenBSD has no FUSE file
system of its own in base, only the library. Its Makefile adds `-I${DESTDIR}/usr/include/fuse`
and `-lfuse`, what libfuse's `fuse.pc` gives its users.

M10d adds `lib/libfuse` to `LIBRARIES`. Its `includes` rule makes `/usr/include/fuse` with
`install -d` before installing its headers there; the `install(1)` stand-in records a `-d dir`
line for that, and xtask makes the directory. Its sources include the kernel's
`<sys/fusebuf.h>` from the sysroot. ext2fs's `newfs_ext2fs(8)`, `fsck_ext2fs(8)` and
`mount_ext2fs(8)` and `mount_ntfs(8)` are in `PROGRAMS`; mount_ntfs's Makefile sets `NOPROG=`
unless `MACHINE` is alpha, amd64 or i386, and `build_prog` then builds nothing, as
`bsd.prog.mk` does, so arm64's ramdisk has no mount_ntfs. The ramdisk has `/dev/fuse0`
(character 92, minor 0, 0600, as `MAKEDEV` makes it), the one node libfuse opens.

`smoke-ext2fs` checks the guest's ext2 file system twice: with OpenBSD's `fsck_ext2fs(8)` in
the guest and with e2fsprogs on the Mac (`cargo xtask e2fsck`, `tools/xtask/src/e2fs.rs`;
docs/SETUP.md, "e2fsprogs"), an independent implementation, so a bug shared by our kernel and
OpenBSD's tools cannot pass unseen. xtask finds partition `a` as `readdoslabel` does (the MBR's
0xA6 partition, its label in sector 1) and hands e2fsck and debugfs `image?offset=BYTES`.

### The comp set (M14)

The compiler is OpenBSD's: clang and lld from `gnu/llvm` (LLVM 22.1.6, Apache-2.0 WITH
LLVM-exception, compiled unmodified, not ported; the user's decision of 2026-10-04), built by
OpenBSD's own build glue (`gnu/usr.bin/clang`, `gnu/lib/libcxx`, `gnu/lib/libcxxabi`,
`gnu/lib/libclang_rt`, `lib/librthread`) through `bsdmake.rs`, with the userland's toolchain.
`cargo xtask comp --arch A [--jobs N]` (`tools/xtask/src/userland/comp.rs`, `just comp`)
writes `target/comp/`:

- `host/`: the build tools `gnu/usr.bin/clang/Makefile` builds and runs during the build
  (`llvm-min-tblgen`, `llvm-tblgen`, `clang-tblgen`, with `libLLVMSupport`, `libLLVMTableGen`
  and `libclangSupport`), built for macOS from the same Makefiles, once for both
  architectures. The target trees reach them where the generation rules look
  (`${.OBJDIR}/../../../llvm-tblgen/llvm-tblgen`) through symbolic links.
- `<arch>/sysroot`: `userland`'s sysroot (copied; `just userland` must have run), plus
  `/usr/include/c++/v1` by libc++'s and libc++abi's own `includes` rules (with OpenBSD's
  `__config_site`), `libpthread.a`, `libc++abi.a` (with the libunwind sources OpenBSD builds
  into it) and `libc++.a`.
- `<arch>/obj`: `gnu/usr.bin/clang`'s `SUBDIR` for that `MACHINE` (`Makefile.arch`: the X86
  or AArch64 backend, plus AMDGPU, as OpenBSD builds): every `include/*` directory's
  generation rules (tblgen, `llvm-config.h`, the `.def` files), then the libraries, all
  compiled in one parallel run (`libLLVM.a` is all of LLVM, as `libLLVM/Makefile` includes
  every `libLLVM*/Makefile`), then the programs, linked with `ld.lld` as OpenBSD's
  `c++ -static` would (static PIE: `rcrt0.o`, `-lc++ -lc++abi -lpthread -lm`,
  `-lcompiler_rt -lc -lcompiler_rt`).
- `<arch>/root`: the staging root. The programs at their Makefiles' `BINDIR` with their
  `LINKS` (`clang` as `cc`, `c++`, `cpp`, `clang++`, `clang-cpp`; `ld.lld` as `ld`; `ar` as
  `ranlib`; `llvm-objcopy` as `strip`; ...), stripped; clang's resource headers
  (`/usr/lib/clang/22/include`, by `include/clang/intrin`'s own `install` rule);
  `libclang_rt.profile.a` and `libclang_rt.ubsan_minimal.a` in `/usr/lib/clang/22/lib`; and
  the sysroot's `/usr/include` and `/usr/lib`, what `cc` needs to compile and link there.
  `comp.ffs` is that root as an ffs image (OpenBSD's makefs as `userland` builds it; owners
  and modes as the Makefiles say), the disk `just smoke-cc` mounts.
- `<arch>/licences.txt`: the licence report, as for `userland`.

Incremental: objects are remade only when a source, a header or the command changed (the
`.d` files and `.cmd` stamps of `userland`), archives only when an object is newer, links
only when an input is; installed headers keep their mtime when unchanged. `just comp` is not
part of `ci`: a first build compiles about 2,850 C++ files per
architecture (measured: 30 minutes for arm64 with 5 jobs, while other builds kept the Mac at
a load average near 30), plus about 200 files of build tools for macOS, once; a run with
nothing changed takes 15 to 20 seconds (most of it checking the objects' `.d` files and the
licence report). Its job count defaults to about half the Mac's cores (`COMP_JOBS`):
other builds share the machine.

What of OpenBSD's comp set (`distrib/sets/lists/comp/{mi,md.<arch>,clang.<arch>}`) and of
the base set's compiler is built: `clang` (and links), `ld.lld` (`ld`), `clang-scan-deps`,
`llvm-config`, `llvm-objcopy` (`strip`), `llvm-objdump`, `llvm-readobj` (`llvm-readelf`),
`llvm-symbolizer` (`llvm-addr2line`), `llvm-profdata`, `llvm-cov`, `ar` (`ranlib`), libc++,
libc++abi, libpthread, `libclang_rt.*.a` and the headers. Not built: lldb and lldb-server
(`BUILD_LLDB=no`: the debugger needs ptrace(2) work and a host `libLLVM` for
`lldb-tblgen`; the exit criterion is `cc hello.c`); the profiled `*_p.a` libraries (none are
built anywhere here); `/usr/include/llvm` (libLLVM's `includes`), binutils' `as`, `gdb`,
`ldscripts` (`md.amd64`; GPL, not in the clone); the `mi` list's other libraries and tools
that `userland` builds or not, as its lists say.

Workarounds, each printed by the build (flags only; no source is edited):

- `-fno-ret-protector` (`gnu/usr.bin/clang/Makefile.inc`) is OpenBSD-local; dropped
  (`UNSUPPORTED_FLAGS`).
- macOS's file system ignores case, OpenBSD's does not. An `-I` directory holding a header
  whose name differs from a libc or libc++ header only in case (`llvm/Support/Errno.h`,
  `Locale.h`, `llvm/BinaryFormat/ELF.h`) becomes `-iquote`: `<errno.h>` would find it.
  Where two `-I` directories of one compile hold such a pair (JITLink's `x86.h` and the X86
  backend's `X86.h` in `libLLVM`), the header `CASE_COLLISIONS` names is hidden behind a
  directory of symbolic links to the rest; an unnamed collision stops the build.
- The build tools are built against macOS with OpenBSD's `include/llvm/Config/config.h`:
  `-DHAVE_MACH_MACH_H=1` (its `ENABLE_CRASH_OVERRIDES` code on macOS needs `<mach/mach.h>`)
  and a force-included header mapping `pthread_set_name_np`/`pthread_get_name_np` to
  macOS's `pthread_setname_np`/`pthread_getname_np` (`HOST_FLAGS`, `HOST_COMPAT_H`).
- `bsdmake.rs`: a whole-line comment ends at its newline even after a backslash, as in
  OpenBSD's make (`libclangASTMatchers/Makefile` comments out a continued line); the
  `<bsd.lib.mk>` stand-in includes `<bsd.own.mk>` first, as the real one does (the glue's
  `Makefile.inc` sets `CXX=clang++` unless `COMPILER_VERSION` is clang). A target compile
  whose `CC` or `CXX` is not the cross compiler stops the build.

Deviations: the programs are static PIE executables, like the rest of the userland's;
OpenBSD links them dynamically and ships `libLLVM` as a shared
library (`NOLIBSTATIC`), here `libLLVM.a` is linked into each program.

`just smoke-cc` (not in `smokes`: it needs `just comp`) boots the ramdisk kernel with
`comp.ffs` as `sd0`, mounts it on `/mnt`, runs `/mnt/usr/bin/clang --version` (`OpenBSD
clang version 22.1.6`, `Target: amd64-unknown-openbsd8.0` or `aarch64-unknown-openbsd8.0`),
compiles a hello world with `cc --sysroot=/mnt -static` and runs it. On the way the kernel
reports one gap it works around: `unported: amap_copy: chunking`. Then the plain dynamic link
of an installed system: `chroot /mnt /usr/bin/cc -o /tmp/d /tmp/h.c` (a dynamic PIE linked
against `libc.so.M.m` with `-dynamic-linker /usr/libexec/ld.so`), run in the chroot, and
`ldd /mnt/tmp/d` from the ramdisk, whose own `ld.so` and `libc.so` serve it.

### Shared libraries and ld.so (M14)

A plain `cc hello.c` on OpenBSD makes a dynamic PIE, so the system needs the run-time
link-editor and the shared libc. `userland` builds them (`tools/xtask/src/userland/shlib.rs`)
after the static libraries, as OpenBSD's Makefiles say:

- `libc.so.104.0`, `libutil.so.22.0`, `libm.so.10.1`, `libpthread.so.28.1` (`lib/librthread`,
  also built static, as `comp` does): `bsd.lib.mk`'s `${FULLSHLIBNAME}`. Every object again
  as a `.so` object (`.c.so` and `.S.so`: `${PICFLAG} -DPIC`, `-DSOLIB`; libc's system-call
  stubs by its own `${SASM}` rules), linked `-shared -soname lib${LIB}.so.M.m` with the
  Makefile's `LDADD` (libc: `-nostdlib -lcompiler_rt -Wl,-zinitfirst,-znow`; libpthread:
  `-Wl,-znodelete`) and its `VERSION_SCRIPT` (libc's `Symbols.map` made by its rule from the
  `Symbols.list` files). The version is `shlib_version`'s. Installed in the sysroot and the
  staging root at `/usr/lib`, root:bin 444. `libcompiler_rt` stays static, as on OpenBSD.
- `/usr/libexec/ld.so`: its sources, libc's string functions through its `VPATH`, the
  `dl_<syscall>.o` stubs of its `.for` loop, linked by its rule (`-e _dl_start`, its
  `Symbols.map` and `ld.script`, `--shared -Bsymbolic --no-undefined`) and checked by its
  `CHECK_LDSO` (only `R_X86_64_RELATIVE` / `R_AARCH64_RELATIVE` dynamic relocations; read
  with `llvm-objdump --dynamic-reloc` where the Makefile runs `readelf`). root:bin 444.
- `ldconfig(8)`, `ldd(1)` and `chroot(8)` join `PROGRAMS`, static like the rest of the
  ramdisk. No ramdisk program is dynamic: OpenBSD's install media are static too; dynamic
  programs are what `cc` makes.
- `comp` copies `/usr/libexec` of the sysroot into its root with `/usr/lib`, so `comp.ffs`
  carries `ld.so` and the shared libraries.

Deviations, each written in `shlib.rs`: the host's lld is given two defaults OpenBSD's lld
has built in (`--undefined-version`: libc's `Symbols.list` names symbols that only other
architectures define; `--ignore-function-address-equality`); ld.so is built with
`STACK_PROTECTOR=` (its `__guard_local` and `__stack_smash_handler` stubs), the branch of
the architectures OpenBSD's clang has no retguard for, because the host's clang has no
retguard and emits the stack protector on amd64 and arm64 too; objects are linked in
Makefile order, not shuffled (`sort -R`), and no relink kits (`/usr/share/relink`,
`ld.so.a`) are made; `test-ld.so` is not built or run on the Mac (as in OpenBSD's cross
builds), `smoke-cc` is that test. The kernel side is `uvm_mmap.c`'s file half
(`uvm_mmapfile` over `uvn_attach`; device mappings other than `/dev/zero` report the
unported `udv_attach`). `__thrsleep`/`__thrwakeup` (`kern_synch.c`) are `kernel::sched::thrsleep`'s
(LZ 9fd12af2c575, taken by `lz-sync`), reached through `kernel::api::proc` as every call is
(N9.9); the one compiled caller at the pin is the shared librthread's `_rthread_dl_lock`, when
two threads contend for ld.so's lock (libc's `FILE` locks and the pthread mutexes are
`futex(2)`'s on arm64 and amd64).

## The install media (M14c)

OpenBSD's installer is run unmodified: `distrib/miniroot/install.sub`, the arch's `install.md`,
`dot.profile`, over a `bsd.rd` and signed sets that this build makes. Commands (all in
`tools/xtask/src/install.rs`; recipes in the justfile, "the install media"):

- `cargo xtask miniroot|sets|install-media --arch A`, `just install-media-<arch>`: the
  miniroot, `bsd.rd` and the sets in `target/install/<arch>`. Needs `just userland` and
  `just comp`.
- `just smoke-install-<arch>` (`cargo xtask install`, `--check-only` repeats only its
  check boot): the install run; not in `smokes` (a few minutes, below).
- `just smoke-install-boot-<arch>` (`cargo xtask install-boot`): the disk the install made,
  booted through the loader installboot(8) put on it; not in `smokes` either (it needs
  the disk `smoke-install-<arch>` made).

**bsd.rd.** OpenBSD's RAMDISK_CD kernel is a smaller GENERIC with `option MINIROOTSIZE`
and `rdsetroot(8)` patches the file system into it. Here the kernel is our GENERIC MP kernel
with cargo feature `miniroot` (`sys/hal/mem/rdimage.rs`): `rd_root_image[ROOTBYTES]` and `rd_root_size`
are compiled in under the C names, `ROOTBYTES` is `$EMIBSD_MINIROOTSIZE` sectors (the
justfile's `miniroot_sectors`, 65536 = 32 MiB, the miniroot is padded to it so one kernel
serves every run), and `rdattach` roots on `rd0a` itself. `cargo xtask rdsetroot`
(`rdsetroot.rs`) is `usr.sbin/rdsetroot` over our ELF; `bsd.rd` is that kernel with its debug
information stripped. (The Limine module `ramdisk.ffs` path that used to win went with decision 57.) The
kernel is built in `target/bsdrd` (in `smoke-build` only).

**The miniroot** (`userland/miniroot.rs`) is built from the arch's list
(`distrib/amd64/ramdisk_cd/list`, `distrib/arm64/ramdisk/list`) with `list2sh.awk`'s meaning
(`COPY SCRIPT LINK SYMLINK MKDIR REMOVE SPECIAL TZ TERMCAP`), the directories of
`mtree.conf`, and `install.sub`, `install.md`, `dot.profile`, `group`, `master.passwd`
(`pwd_mkdb`), `protocols`, `services`, `/dev/MAKEDEV`. Deviations: no crunchgen `instbin`
(each name is the static program `userland` built, from the normal Makefiles; `distrib/special`'s
-DSMALL -Oz variants are not used, except `init`, which must be `-DDEFAULT_STATE=single_user`
without `DEBUGSHELL`/`SECURE`, `more`, and `doas`: the media's own is a root-only `doas -u user
command` with no `doas.conf`, which `install.sub`'s `unpriv` runs `ftp` and `signify` through);
`/dev` from the smoke ramdisk's node table plus `diskmap` (`MAKEDEV ramdisk` makes it;
opendev(3) opens a disk by its DUID through it, and `install.sub` names every partition by
DUID); `usr/mdec/mbr` a 512-byte
stub; no firmware, termcap or Raspberry Pi files; `/etc/signify/openbsd-80-base.pub` is a test
key (`userland/signify.rs`: OpenBSD's signify built for macOS with shims, key pair made once
in `target/install/test-signify`), never OpenBSD's. The entries not satisfied go to
`miniroot.txt`.

**The sets** (`userland/sets.rs`): `base80.tgz`, `comp80.tgz`, `bsd` (our MP kernel as built, debug
info kept; only `bsd.rd` is stripped), `bsd.mp` (the same kernel: OpenBSD ships a
uniprocessor `bsd` beside it, and `install.sub` insists on `bsd.mp` when `hw.ncpufound` is
above 1, installs it as `/bsd` and keeps `bsd` as `/bsd.sp`), `bsd.rd`, `INSTALL.<arch>` (host
m4 on `distrib/notes/INSTALL`), `SHA256` and `SHA256.sig`. A set is its list
(`distrib/sets/lists`) applied to the tree this build has: `userland`'s and `comp`'s roots,
`etc/mtree/4.4BSD.dist`'s directories, the `etc` distribution of `etc/Makefile` (as a table,
with `var/sysmerge/etc.tgz` that `install.sub` extracts after base), zoneinfo from OpenBSD's
`zic` built for macOS, `usr/mdec` (efiboot; `BOOTIA32.EFI` is a zero sector because installboot
copies it; `biosboot` is a placeholder i386 ELF whose one segment is a sector of text saying
so, because installboot loads the BIOS boot record (`md_loadboot`) before it looks at the
disk and never writes it on a GPT disk with an EFI system partition, while the BIOS boot
programs are not built (`stand/biosboot`'s Makefile wants GNU as); `BOOTX64.EFI` and
`BOOTAA64.EFI` come from `target/efiboot/<arch>`, and the set build fails without them). Archives are
written by xtask (ustar with OpenBSD's owner names and ids, hard links) and the host's gzip.
What the lists name and the build lacks is printed and written to `MISSING-<set>.txt` with a
reason: perl, cvs, texinfo and GNU `as`, `gdb`, `ld.bfd` and the binutils tools are GPL and not
in the clone (the user's decision of 2026-10-05), and man pages, terminfo, locale, `usr/share/misc`,
firmware, httpd/nsd/unbound files, the BIOS boot programs and the programs and libraries
`userland` does not build are not built yet. Built files in no list are `EXTRA-<set>.txt`
(our test programs). Every program is static, as in the rest of the userland.

**The install run** (`install.rs`): a fresh 3 GiB disk is `sd0` (the install media's own disk
is `sd1`; on arm64 `virt` the virtio-mmio slots are probed top-down, so the disk QEMU is
given last is `sd0` there too). `bsd.rd` is booted by our efiboot (`BOOTX64.EFI`,
`BOOTAA64.EFI`) from a disk laid out as OpenBSD's `miniroot80.img` (`cargo xtask efiboot-image`: the
OpenBSD partition's FFS holding `/bsd`, which is `bsd.rd`, and the EFI system partition; the
run answers `boot> `). Its ramdisk holds
`/auto_install.conf` (autoinstall(8): `.profile` starts the install after five seconds when
that file exists, the way OpenBSD does when no DHCP server names a response file; static
`10.0.2.15`, so dhcpleased is not needed), the sets come over HTTP from this machine
(`10.0.2.2:PORT`, the server of `diff-openbsd`), the disk is set up by the arch's
`md_prep_fdisk`: on amd64 a GPT with an EFI system partition (`fdisk -gy`, answer `G`, so
installboot(8) uses its EFI path and copies `BOOTX64.EFI`), on arm64 an MBR whose FAT
partition (`fdisk -iy -b 32768@32768:C`, answer `whole`) `installboot -p` formats and
installboot fills with `BOOTAA64.EFI` and `startup.nsh`; both are then partitioned by
`disklabel -T` (a template: `/` 2400M first, so it is `a`, and 64M of swap), `newfs`, the
sets (`-all bsd bsd.mp base* comp*`) verified by signify. The run ends at `CONGRATULATIONS!`
and the installer's reboot (boot(9)'s `vfs_shutdown`: "syncing disks... done"); a second
boot of the plain `bsd.rd` makes the disk's nodes (`MAKEDEV sd0`), prints its label, mounts
it read-only and lists `/bsd`, `/bsd.sp`, `/usr/bin/cc`, `/etc/rc`, `/usr/libexec/ld.so`,
amd64's `/etc/boot.conf` (arm64's installer writes none: its console is already the serial
one), the EFI system partition (`efi/BOOT/BOOTX64.EFI` or `bootaa64.efi`, and the copy in
`efi/openbsd/`) and runs `fsck_ffs -n` (five phases, clean).

`install-boot` copies the installed disk into a fresh VM's boot image: the firmware (OVMF,
EDK2 AArch64) starts `\EFI\BOOT\BOOTX64.EFI` (`BOOTAA64.EFI`) from its ESP, efiboot reads
amd64's `boot.conf` the installer wrote (`stty com0 115200`, `set tty com0`), loads `/bsd`
and boots it; the kernel finds its root by
boot(8)'s DUID, `/etc/rc` from the base set runs (fsck, pf, the network, rc.firsttime) to
`login:`, root logs in and `cc hello.c && ./a.out` prints `hello from cc 42` (the source is
written with ksh's `print -r`: base has no printf(1) yet).

On an ACPI arm64 machine (`just smoke-install-arm64-acpi`, `smoke-install-boot-arm64-acpi`:
both runs with `--acpi`, QEMU `virt,acpi=on`, the disks and vio0 on PCI) the same media install
and boot; there the media's disk is probed first and is `sd0`, so the answers name the fresh
disk `sd1` (`install.rs`, `target_sd`, checked against the kernel's `sd1: 3072MB` line), with
the run's disks in `target/smoke/smoke-install-acpi` and its logs in `target/install/arm64/acpi`.

Status (2026-10-05): both architectures pass both (`smoke-install-amd64` about 3 minutes with
the media already made, the installer itself 2.5; arm64 about 4.5, the installer 4;
`smoke-install-boot-<arch>` under a minute each). What the installed system lacks shows in
its `/etc/rc` run: the programs `userland` does not build (`sort`, `head`, `cut`, `mktemp`,
`find`, `install`, `printf`, `swapctl`, `ttyflags`, `kvm_mkdb`, `dev_mkdb`, `savecore`,
`ssh-keygen`, `openssl`, `mail`, ...), so the rc.d daemons (`syslogd`, `pflogd`, `ntpd`,
`smtpd`, `sndiod`, `cron`) say `(failed)`: rc.subr accepts base's `/bin/ksh`, the full build
(`install-boot` fails on `wrong shell`); `/dev/random` (`random` was not a driver yet; rnd(4) and `/dev/random` came with M16d);
`/dev/ttyC*` (wscons is not ported); installboot cannot add its UEFI boot entry (`/dev/efi`,
efi(4), is not ported), so the firmware boots the ESP's fallback `\EFI\BOOT\BOOTX64.EFI`
(`BOOTAA64.EFI`). On arm64 the installed kernel has `rd0` with no image; it once took the
root disk's DUID from a stale buffer and `fsck` failed (`sys/kernel/dev/rd.rs`, deviations: an
empty `rd0` reads no label now).

## The release images (M16g)

OpenBSD ships its installer on two more images, which `distrib/` makes from the install
media: `install80.img`, a disk image for a USB stick with `bsd.rd`, efiboot and the sets on it
(`distrib/amd64/iso/Makefile`, `distrib/arm64/iso/Makefile`), and amd64's boot-only
`cd80.iso` (`distrib/amd64/ramdisk_cd/Makefile`). xtask makes both from what
`install-media` made (`tools/xtask/src/distrib.rs`; recipes `install-img-<arch>`,
`cd-iso-amd64`), into `target/install/<arch>`:

- **install80.img** is laid out as the Makefile lays it out, sector for sector (checked against
  the snapshot's own image, `target/openbsd/<arch>/install80.img`, and in the module's tests):
  the MBR `fdisk -i -b` writes (amd64: an EFI system partition of 960 sectors at 64, the
  OpenBSD partition from 1024 to `FSSIZE`=1638400, active, in an image of `FSSIZE+960`
  sectors; arm64: a FAT partition of type `0x0C` at 32768, 16384 sectors, active, then the
  OpenBSD partition to 1433600), with fdisk's CHS values; the label `disklabel -wAT-` writes
  with `/ *` on the image's vnd(4) (`vnd device`, 100 sectors a track, `a` the OpenBSD
  partition, `c` the disk, `i` the boot partition as MSDOS); the boot partition as
  `newfs -t msdos` makes it (amd64 FAT12, 8 sectors a cluster, `efi/boot/BOOTX64.EFI` and
  `BOOTIA32.EFI`; arm64 FAT16 labelled `BOOT`, one sector a cluster, `efi/boot/bootaa64.efi`,
  `startup.nsh`, `config.txt`, an empty `overlays/`), by OpenBSD's makefs with the matching
  options; and `a` an FFS1 (`newfs -O 1 -m 0 -o space -i 524288`: 16 KB blocks, 2 KB
  fragments) by makefs, holding `8.0/<arch>/` with the sets, the kernels, `INSTALL.<arch>`
  and `SHA256` but no `SHA256.sig` (the Makefile's `XXX no SHA256.sig`), and the install
  kernel as `/bsd` and its link `/bsd.rd` (amd64, with `/etc/boot.conf` saying `set image
  /8.0/amd64/bsd.rd`; arm64's are links to `8.0/arm64/bsd.rd`).
- **cd80.iso** holds `8.0/amd64/bsd.rd`, `etc/boot.conf` (the same `set image`) and
  `8.0/amd64/eficdboot`, the 350 KB FAT image (`makefs -t msdos -o create_size=350K`) with
  efiboot, named by the El Torito catalogue `8.0/amd64/boot.catalog`. OpenBSD makes it with
  mkhybrid, GNU code outside the clone (`gnu/usr.sbin/mkhybrid`), and no host tool is
  installed for it: `tools/xtask/src/iso9660.rs` writes the ISO 9660 image as `mkhybrid -a -R
  -T -L -l -d -D -N` does (Rock Ridge with `SP`, and `ER` through a `CE`, which the kernel
  requires; `TRANS.TBL` in every directory; upper-case names, directories keeping their dots,
  as libsa's `pnmatch` needs for `/8.0/amd64/bsd.rd`). `cd-iso --rd-kernel` makes the miniroot
  and `bsd.rd` first, as `install-media` does, so the CD needs no comp build and `smoke-build`
  makes it.

Deviations: what the build does not make is not on the images (printed when they are made):
the BIOS boot programs (the MBR's code, `biosboot`, `boot`, `cdbr`, `cdboot`; `stand/` wants
GNU as), so the CD has no BIOS El Torito entry and its EFI image is the default entry; the
`game`, `man` and X sets and `BUILDINFO`; arm64's Raspberry Pi firmware and U-Boot
(packages). The label's `d_uid` is fixed per arch (`I80AMD64`, `I80ARM64`); makefs makes its
own cylinder groups (newfs's `-c FSSIZE` has no makefs option). The CD's descriptors name
EmiBSD and its author where mkhybrid's command line names OpenBSD and its release engineer,
as the kernel's `ostype` does. makefs needs two workarounds (EXT-223 and EXT-224 in LZ's
external bugs log).

**The smokes.** `just smoke-install80-<arch>` (`cargo xtask install80`, part of `ci-full`,
not `smokes`: two minutes on amd64, four on arm64) boots `install80.img` as a USB stick
(`boot.rs`, `BootMedium::UsbStick`: a `qemu-xhci` of its own and `usb-storage` with
`bootindex=0`, QEMU's writes to an overlay) beside a fresh 2304 MB disk, small enough that
disklabel's automatic layout is one `/` and swap (`alloc_small`). The firmware boots efiboot
from the stick (on amd64 the run types `set tty com0` and `boot` at its prompt, as one does on
a serial console; the kernel comes from `boot.conf`'s `set image`), and OpenBSD's installer is
answered over the console as a person answers it (`Vm::respond_in_turn`: a question asked
twice gets its answers in turn, and one no answer covers fails the run at once): no response
file, no network, no HTTP server; the sets come from `disk`, `sd1`, partition `a`,
`8.0/<arch>`, and the installer goes on without `SHA256.sig`. After `CONGRATULATIONS!` the
installed disk boots to `login:` and compiles a program (`install-boot`'s run,
`install.rs::boot_installed`). The fresh disk is `sd0` and the stick `sd1` (umass attaches
after the virtio disk); the run checks both attach lines. At efiboot's prompt each line is
typed a character at a time, a character again when its echo does not come back
(`distrib.rs`, `type_echoed`): after `set tty com0` a `boot` typed at once under the load of
four smokes once reached efiboot as `b` alone, and efiboot waited for the rest for ever.
`cargo xtask install80 --image FILE` puts another image on the stick: with OpenBSD's own
`install80.img` (the `diff-openbsd` snapshot's) the same answers install OpenBSD on both archs
(2026-10-09), its installer asking the same questions in the same order, with the same
automatic layout, but for one: EmiBSD's amd64 installer also asks `An EFI/GPT disk may not
boot. Proceed?`, because efi(4) is not ported, so `efi0 at bios0` is not in the dmesg and
`install.md` does not set `MDEFI` (M14's known gap, as `installboot`'s `/dev/efi`). `just smoke-cd80` (`cargo xtask
cd80`, part of `smoke`, about a minute) boots `cd80.iso` as q35's CD-ROM (`ide-cd` on AHCI's
first port): OVMF loads the El Torito EFI image, efiboot reads `etc/boot.conf` from the CD
(`cd0a:`) and loads `bsd.rd`, the kernel attaches the drive (`cd0 at scsibus1`, ahci's ATAPI)
and the installer asks its first question; a shell then mounts the CD with mount_cd9660(8)
and lists it by its Rock Ridge names.

## Boot loaders (M14)

OpenBSD's boot programs are ported as OpenBSD builds them (the user's decision of 2026-10-03,
M14; track A1 did amd64's efiboot): three crates and one binary.

- `sys/lib/libsa` (package `libsa`): the standalone library, as efiboot's
  `Makefile.common` builds it (`__INTERNAL_LIBSA_CREAD`: `open`/`read`... decompress, the
  plain ones are `oopen`...). A leaf like `libkern`: it depends on `libkern` and `libz` only,
  as the C takes `mem*`, `strlcpy` and `inflate` from `${S}/lib/libkern` and `${S}/lib/libz`
  through `.PATH`. The kernel headers libsa includes (`<ufs/ffs/fs.h>`, `<sys/disklabel.h>`,
  `<sys/exec_elf.h>`...) are ported in the kernel crate, tied to kernel types; libsa cannot
  link the kernel, so `sys/lib/libsa/hdr/` declares the parts it reads again, one file per
  header, and the TESTS zone of `hdr/mod.rs` checks their layouts against the kernel's (dev-dependencies on
  `kernel` and `sysdefs`). The module for `alloc.c` is `sa_alloc` (`alloc` is Rust's crate). Host tests run
  the FFS1, FFS2 and ISO 9660 readers on images OpenBSD's makefs made
  (`testdata/gen_fixtures.py`), and `loadfile` on a hand-made ELF.
- `sys/stand/boot` (`sys/boot/loader/`, package `loader`; the efiboot crates' inherited sources still name it `boot::`, a dependency rename): boot(8)'s machine-independent files (`boot.c`,
  `cmd.c`, `vars.c`, `bootarg.c`), which OpenBSD compiles into each boot program. The
  command state is passed to the commands (`fn(&mut CmdState) -> i32`).
- `sys/stand/efi` (package `efi`): the UEFI headers of `sys/stand/efi/include` as
  `#[repr(C)]` types, the specification's names kept, function pointers `extern "efiapi"`.
- `sys/arch/amd64/stand/efiboot` (package `efiboot-amd64`, binary `bootx64`): efiboot's
  files, with those of `sys/arch/amd64/stand/libsa` it compiles (`disk.h`, `libsa.h`,
  `mdrandom.c`). `<machine/biosvar.h>`, the boot arguments that the loader writes and the
  kernel reads, is `sysdefs::dev::biosvar` (N10.0): the loader links neither `hal` nor `kernel`.
- What a library takes from the program at link time in C (libsa's `file_system[]`,
  `devsw[]`, `constab[]`, `devopen()`, `_rtt()`, `LOADADDR`; boot(8)'s `machdep()`,
  `devboot()`, `run_loadfile()`, the `machine` table...) is one table of `fn` pointers and
  slices the program registers at its entry (`libsa::stand::SaConf`, `boot::boot::BootMd`,
  efiboot's `conf.rs`); the C options that select those routines (`MDRANDOM`, `FWRANDOM`,
  `HIBERNATE`, `BOOT_STTY`...) are its `Option`s (`docs/C_TO_RUST.md`).
- `SOFTRAID=yes` (bootx64's Makefile) is the cargo feature `softraid` of efiboot, not ported
  yet: its libsa files are `todo` in `ports.toml`, and efiboot says so where the C opens or
  probes softraid volumes. `IDLE_POWEROFF`, which the option also defines, is compiled with
  the feature.
- The banner names the system as the kernel does ("The system's identity"):
  `>> EmiBSD/amd64 BOOTX64 3.71`, where the C prints `OpenBSD`.

Building BOOTX64.EFI (`just efiboot-amd64`, part of `just build`). Deviations, each for a
reason:

- The UEFI Rust targets are not installed (and the toolchain is not changed): efiboot is
  built for `x86_64-emibsd-none-softfloat`, linked position-independent at 0 by
  `sys/arch/amd64/stand/efiboot/ldscript.amd64`, and made a PE32+ image the way OpenBSD's
  arm64 efiboot makes its own: a hand-written PE header (`.peheader`, first in the image,
  in `start_amd64.S` in front of amd64's `_start`), one `.text` and one `.data` section
  (rodata, data, GOT, bss as file bytes, then `.dynamic` and `.rela.dyn`), and
  `llvm-objcopy -O binary` (`cargo xtask efiboot`; llvm-objcopy is the toolchain's
  `llvm-tools`). OpenBSD's amd64 Makefile uses GNU objcopy's `efi-app-x86_64` output
  target, which llvm-objcopy does not have.
- `self_reloc` applies the image's `R_X86_64_RELATIVE` relocations at entry, as in C. The
  code is compiled with `-C relocation-model=pie` (the `RUSTFLAGS` of the recipe, which
  replace `.cargo/config.toml`'s `relocation-model=static` for this build only): with `pic`,
  calls between crates go through the GOT, which `self_reloc` itself would call before it
  is relocated. The build has its own target directory (`target/efiboot`), so switching the
  flags never rebuilds the kernel. `build.rs` passes the script, `-Bsymbolic`,
  `--pack-dyn-relocs=none` (efiboot's `LDFLAGS`) and `-z norelro` (one `.data`).
- `just smoke-efiboot` boots it under OVMF from a disk laid out as OpenBSD installs one
  (`cargo xtask efiboot-image`: an MBR with the OpenBSD partition, its disklabel and an FFS
  holding `/bsd`, made by OpenBSD's makefs; and the EFI system partition holding
  `EFI/BOOT/BOOTX64.EFI`), types at `boot>` and stops once efiboot has loaded the kernel
  and boots the kernel to `login:` (next section).
- `just boot-openbsd-amd64` (N10.0) boots OpenBSD's own kernel to `login:` with it, on a clone of
  the installed snapshot's disk whose `EFI/BOOT/BOOTX64.EFI` xtask replaced (`diff-openbsd
  --loader FILE probe`): the loader and the firmware are tested with no kernel of ours.
- OVMF's flash holds its variables after its code, and QEMU 11 ships no empty store for it any
  more. xtask writes one per VM (`tools/xtask/src/varstore.rs`): three headers and erased flash,
  the bytes of the template that QEMU 10 shipped.

arm64's efiboot, BOOTAA64.EFI (M14 track A3; `just efiboot-arm64`, part of `just build`,
output `target/efiboot/arm64/BOOTAA64.EFI`, which `installboot` copies from `/usr/mdec`):

- `sys/arch/arm64/stand/efiboot` (package `efiboot-arm64`, binary `bootaa64`): every file of
  OpenBSD's directory, on the same three crates and registration tables as amd64's.
  OpenBSD's arm64 Makefile already makes the PE image with its `.peheader` in `start.S`
  and `objcopy -O binary`, which is what is done here, for `aarch64-emibsd-none-softfloat`.
  `dt_blob.S` (dtc's output of `acpi.dts`, the template efiacpi fills from the ACPI tables
  when the firmware has no device tree) is built by a `const fn` in `dt_blob.rs`; a
  reference-backed test checks its bytes against `dt_blob.S`. efipxe uses libsa's network
  stack (`netif`, `ether`, `arp`, `netudp`, `tftp`, ported for it), which a program
  registers through `SaConf::netif_drivers` (and `SaConf::getsecs`).
- Link flags: the aarch64 `none` target is not static-pie, so `build.rs` adds `-pie
  --no-dynamic-linker -z notext` to amd64's (the precompiled `core`/`alloc` keep absolute
  addresses in read-only data, which become `R_AARCH64_RELATIVE` relocations that
  `self_reloc` applies).
- `softraid_arm64.c` is not ported (efiboot's feature `softraid`, as amd64's); its `sr`
  devsw entries say so. Which device tree the kernel gets is the C's choice: the firmware's
  (EDK2 on `virt,acpi=off`, what the smokes run) and, only without one or after `machine
  acpi`, efiacpi's. The efiacpi path is covered by host tests on synthetic tables; the
  arm64 kernel has no acpi(4) to use the tables it points at.

### The kernel's boot(8) entry (amd64, M14 track A2)

The kernel ELF boots from efiboot, since N10.4.1 as far as its first line.

- Link: amd64's `kernel.ld` is OpenBSD's layout (`conf/ld.script`): linked at
  `KERNTEXTOFF` (`0xffffffff81000000`), physical addresses from `0x1000000` (`AT()`), so
  efiboot's `paddr & 0xfffffff` move puts the image where `locore0.S` expects it; the ELF
  entry is `locore0.S`'s 32-bit `start`. `.got` is kept in `.data`:
  nothing may follow `end`, where `locore0.S` puts its tables. arm64's `kernel.ld` has its
  own layout (next section).
- `sys/hal/arch/amd64/start.S` (`locore0.S`; `hal`'s since N10.4.1): copies boot(8)'s words and
  the `bootarg` list out of the loader's memory, probes the CPU, builds the bootstrap page tables
  (the kernel at `KERNBASE`, the first 4 GB of the direct map at a random slot, the recursive
  slot), enters long mode on a boot stack of `.bss` and calls `boot_landing`
  (`sys/hal/arch/amd64/boot.rs`: the loader's version and the list's size checked) and
  `kernel_start` with the landing's `LoaderArgs`, where the C calls `init_x86_64` and `main`.
- `base::init` calls the machine's start by one name, `machine_init`: amd64's is `init_x86_64`
  (`sys/kernel/base/amd64/machdep.rs`), which reads the list (`getbootinfo`,
  `sys/kernel/base/bootinfo.rs`), takes the I/O ports and probes the console by the loader's
  word.
- `boot_landing`'s first act loads the boot CPU's GDT, TSS and the IDT
  (`sys/hal/arch/amd64/gdt.rs`), so an exception from the first line of Rust on says what it was.
  The gates name `vector.S`'s stubs: a trap from the kernel's own code runs `trap.rs`'s `kerntrap`
  on the stack it interrupts; the double fault, the NMI and the machine check run on a stack of
  their own each. Every such stack, and the boot stack, has an unmapped page under it from
  `pmap_bootstrap` on. ddb writes the kernel's text through one page that names its frame
  (`pmap::write_text`): no page is ever writable and executable.
- Processors (N10.4.15): acpimadt(4) attaches one cpu(4) for each enabled entry of the MADT, and
  that of another processor starts it (`hal::cpu::start`, `sys/hal/arch/amd64/mptramp.rs`). Of the
  memory below 640 KB that the firmware calls free, `init_x86_64` keeps five pages: the page
  tables of the first 2 MB (`pmap_prealloc_lowmem_ptps`), and two that are mapped only while a
  processor starts, `mptramp.S`'s code, to be run, and the words it reads, to be written. INIT and
  two STARTUPs send it there; it goes through protected mode to the kernel's page table, with
  `%gs` and a stack of its own, and lands in `ap_landing`, which loads its own descriptor tables.
  The two pages are then unmapped and zeroed. It says what it is, waits, and at the end of
  autoconfiguration is let into the scheduler (`cpu_boot_secondary_processors`).
- A processor is interrupted by another through one door, `hal::cpu::ipi`: the commands that there
  are, a list. One that is online (`ipi::online`) answers every one; it says so and then forgets
  its whole TLB, and a shootdown writes the page table and then asks who is online, so nobody
  keeps an old entry.
- Known limits: no Meltdown/SEV probe (`pg_g_kern` 0), the direct map
  stops at 4 GB (pmap_bootstrap's extension is not ported; more memory is reported and left
  out), `dkcsum.c` is not ported (the root is found by the DUID, not by `bootdev`).

### The kernel's boot(8) entry (arm64, M14 track A3)

The arm64 kernel ELF boots from arm64's efiboot (and, until decision 57, from Limine).

- Link: `sys/hal/arch/arm64/kernel.ld` keeps the image at `0xffffffff80000000` (the higher half
  `hal`'s pmap adopts) and gives it physical addresses from 0 (`AT()`): efiboot's
  `LOADADDR` keeps the low 39 bits of an address and adds its 64 MB block's
  (`efi_loadaddr`), which puts the image at the block's start. The ELF entry is
  `__start_phys`, the offset of `start.S`'s `_start` in the image, because `e_entry` goes
  through `LOADADDR` too; `_start` is first in `.text` (`.text.locore0`, asserted), so efiboot's
  cache clean from the entry to the end of the symbols covers the whole image. `start.S`
  zeroes `__bss_start`..`_end`, and its `esym` starts at `end`.
- `sys/hal/arch/arm64/start.S` (`locore0.S` with the boot half of `locore.S`: `drop_to_el1`,
  `get_virt_delta`, `start_mmu`, the page tables, `initstack`; `hal`'s since N9.10): efiboot enters with the MMU
  on and an identity map, `x0` its end of the symbols, `x2` the device tree. `_start` drops
  to EL1, turns the MMU off and builds the kernel's own tables: a
  four-level `TTBR1_EL1` (`T1SZ` 16) with the 64 MB block at the link address by 2 MB
  blocks and a direct map at `0xffff000000000000` by 1 GB blocks, and an
  identity map of the block in `TTBR0_EL1`; `MAIR_EL1` in this kernel's layout
  (`include/pte.rs`); then it jumps high, zeroes the BSS and calls `boot_landing`
  (`sys/hal/arch/arm64/boot.rs`) on a 64 KiB stack with the `arm64_bootparams`
  (`bootconfig.h`), and `kernel_start` with the landing's `LoaderArgs`: the image's sections,
  the symbols' end, the 64 MB block, the direct map until `pmap_bootstrap`, and a copy out of
  the loader's memory.
- `initarm` (`kernel::base::arm64::machdep`) reads
  `bootargs`, `openbsd,boothowto`, `openbsd,bootduid`, `openbsd,bootmac`, the softraid boot
  volume and key, `openbsd,uefi-mmap-*`, `openbsd,uefi-system-table` and
  `openbsd,dma-constraint`, and the memory as `initarm` loads it (the EFI map's conventional
  and boot services memory less `/reserved-memory`'s `no-map` ranges and the 64 MB block,
  whose part after the symbols is usable). It maps those gigabytes in the direct map before
  handing them over; the device tree is read in place (loader data, never given to uvm) and
  the EFI map copied from there (`LoaderArgs::read_phys`).
- Processors (N7.2c c1): the `/cpus` nodes, each started by its `enable-method` through
  `hal::cpu::start` (psci(4)'s `CPU_ON` conduit and id, `hvc` on QEMU, or the spin table) at
  `hal`'s `start.S` entry, with the physical address of `hal`'s record of the processor (its
  core, the kernel's `TTBR1_EL1`, its stack) as context, as the C passes the `cpu_info`'s:
  the entry brings the MMU up with `start_mmu` on `start.S`'s identity map, installs the
  core in `TPIDR_EL1`, moves onto the stack `cpu_attach` allocated and lands in `cpu.rs`'s
  `cpu_hatch_secondary`, which runs `cpu_init_secondary`. The boot protocol's `BootMp` only
  counts the processors for the banner (`bsd: N processors`).
- ACPI (M14, the user's decision of 2026-10-08: the install media must boot an ACPI
  machine too): on `virt,acpi=on` EDK2 hands efiboot ACPI tables and no device tree, and
  efiboot's `efiacpi` builds one from them (the GIC and its MSI frame, the generic timer,
  PSCI, the CPUs from the MADT, the SPCR's UART as `/serial`, left disabled, and an
  `openbsd,acpi-5.0` node whose `reg` is the RSDP). The kernel attaches what that tree
  names as on `acpi=off`, then acpi0 at the ACPI node (`arm64/acpi_machdep.rs`'s
  `acpi_fdt` attachment, as `files.arm64` has it): `acpimcfg` maps the ECAM window
  (`pci_mcfg_init`, a `machine::pci_machdep` method that amd64 implements too),
  `acpiiort` reads the IORT, `acpipci` attaches the `PNP0A08` host bridge with bus spaces
  that translate its `_CRS` windows and MSI through the GICv2m frame (the requester ID
  mapped by the IORT), and `pluart` attaches at acpi0 (`ARMH0011`) and is the console when
  the SPCR names its address. Interrupts that ACPI describes go to the controller with
  phandle 1, which efiacpi gives the GIC. The PCI virtio disk then holds the root, found by
  its DUID. `just smoke-acpi` boots this way; the extents acpipci fills (`subr_extent.rs`)
  are not handed to the PCI bus yet (`pcivar.rs` has no extent members), so a BAR the
  firmware left unassigned would not be placed (EDK2 assigns them all).

## Deviations from OpenBSD (deliberate)

- One kernel is both `bsd` and `bsd.rd` (M8). OpenBSD builds GENERIC (`config bsd swap
  generic`, `swapgeneric.c`) and RAMDISK (`config bsd root on rd0a swap on rd0b`, with
  `rd(4)` and its image) and boot(8) loads one. Here `kernel::dev::disk` holds the
  generic values and the kernel stays generic: since decision 57 the smokes boot it from a
  disk root (an FFS `a` partition on the efiboot disk, found by the DUID efiboot passes), as an
  installed OpenBSD does, and `start_init` execs `/sbin/init` from it through `check_exec`.
  `bsd.rd` is the same kernel with a miniroot written by `rdsetroot` (above). A kernel with no
  root file system still says `cannot mount root` (`setroot`'s `RB_ASKNAME` prompt is not
  ported, an LZ gap); no boot runs that mode any more.
- boot(8)'s `BOOTARG_BOOTDUID` (efiboot's `openbsd,bootduid` on arm64), the DUID of the disk
  the kernel came from, is the kernel's `bootduid`, written by `initarm` before `main`
  from `/chosen`. `setroot` finds the boot disk by its label's DUID, as in OpenBSD, and
  mounts its `a` partition (`root on sd1a (454649424f4f5430.a)`); the fstab names it by the
  same DUID, as the installer writes it. History: under Limine the DUID was a `bootduid=` word
  of its command line and the kernel sat on a FAT image, not on that disk.
- amd64's FPU state uses `fxsave64`/`fxrstor64` only (`amd64/fpu.rs`): the XSAVE family and
  its codepatches are not ported, so there is no AVX state; the switch is eager as in C
  (`CPUPF_USERXSTATE`, saved in `cpu_switchto`, reloaded on the way back to user mode).
- (Closed by decision 57.) Limine instead of `boot(8)`/`efiboot`, and the application
  processors started by Limine (M11a) instead of by the kernel's own trampoline: both are
  gone. arm64's PSCI `CPU_ON` (or spin table) into the secondary entry is the C's, the
  entry `hal`'s since N7.2c c1 (above), and amd64's `mptramp.S` starts them again when amd64
  boots (N10). The `MULTIPROCESSOR` kernel is the only one built (decision 40).
- amd64 processor enumeration: since M13 `acpimadt0` attaches the processors from the MADT
  at mainbus, as OpenBSD does (`CPU_ROLE_BP` for the one whose local APIC is running, the
  others `CPU_ROLE_AP`, `mp_cpu_funcs` with `MULTIPROCESSOR`; with one processor
  (`smoke-up`'s `-smp 1`) `cpu0` is `apid 0 (boot processor)`, as `bsd.sp` prints it). `mp_cpu_start` starts the application processors (amd64, N10). Without a MADT (a kernel without ACPI, until `mpbios.c` is ported) the M11a
  stand-in remains: mainbus maps the local APIC at `LAPIC_BASE` and the `MULTIPROCESSOR`
  kernel attaches one `cpu` per processor the bootloader found (`BootInfo::mp`), the boot
  processor first as `CPU_ROLE_BP`, the others as `CPU_ROLE_AP` in the bootloader's order;
  one processor attaches as `CPU_ROLE_SP`. Without I/O APICs the application processors mask
  `LINT0` (QEMU wires the 8259's ExtINT to every local APIC); with them every CPU masks it, as
  the C does.
- amd64 interrupt routing (M13): `ioapic.c` drives the I/O APICs `acpimadt` attaches; every
  ISA interrupt goes through `mp_isa_bus` (the MADT's overrides, the rest identity-mapped),
  every PCI INTx through `mp_busses[bus]` (`acpiprt`), MSI and MSI-X straight to the local
  APIC (`msi_pic`, `msix_pic`, with the I/O APIC's edge stubs, as in C); the 8259 is left
  masked (nothing is established on it) and `LINT0`'s ExtINT is masked on every CPU.
  Routes are recorded while `ioapic_cold` and programmed by `ioapic_enable` at the end of
  `cpu_configure`, as in C, so no device interrupt arrives during autoconfiguration. All
  device interrupts still go to the boot processor (`apic_set_redir`'s destination, as in
  C). `acpimadt` and `acpiprt` are x86 code in `dev/acpi`: they reach the I/O APICs, the
  `mp_*` globals and the x86 attach arguments through the `machine::mpconfig` contract
  (`<machine/mpconfig.h>`; `struct mp_bus`/`struct mp_intr_map` are defined there because
  the generic drivers build them, the MP-spec and I/O APIC constants are associated
  constants), frozen with them (`sys/frozen/machine/mpconfig.rs`, N9.0.5): nothing on arm64
  or the host reaches it.
- The kernel lock (M11a, audited in M11e). M11a took it around everything ported against one
  CPU, OpenBSD's own way of bringing code under MP. M11e audited every `MULTIPROCESSOR` site
  and every `KERNEL_LOCK` the port had kept as a comment, module by module, and now the lock
  covers what it covers in OpenBSD: each `KERNEL_LOCK`/`KERNEL_UNLOCK`/`KERNEL_ASSERT_LOCKED`
  is a real call (nothing without `MULTIPROCESSOR`), `SIF_MPSAFE` soft interrupts,
  `TASKQ_MPSAFE` task queues (`systqmp`, the softnet queues, wg's) and `TIMEOUT_PROC |
  TIMEOUT_MPSAFE` timeouts (the `softclockmp` thread: TCP, ARP, TDB, syn cache, socket
  timers) run without it, and so do `IPL_MPSAFE` interrupt handlers (vio's). `mi_syscall`
  honours `SY_NOLOCK`, except for the system calls in `SY_NOLOCK_DEFERRED`
  (`sys/kernel/syscall.rs`, empty now), each group with the reason it still takes the lock; a host test
  keeps the unlocked set equal to the audited list. `uvm_fault` and `uvm_grow` run unlocked
  in both machines' traps, `exit1` drops the lock around `uvm_purge` and the reaper runs
  unlocked. printf takes `kprintf_mutex` and the message buffer `log_mtx`, so CPUs do not
  interleave characters. Unlocked as in OpenBSD since M11a: the scheduler and the idle loop,
  `mi_switch`, the clock interrupt (`clockintr_dispatch`), the SMR thread and the IPIs.
  Deviations: poll's rate-limit static (`poll_lasterr`, `kernel::file::select`) and wg's
  `wg_last_underload` are guarded (each by its own mutex): the C touches them
  unlocked, which is a data race in Rust. The network takes SMR as in C for the ART, the
  rtable maps (the C's SRP is `smr_call` here), `rt_next`, bpf's listener lists and filters,
  pflow's list and pfsync's softc (`SMR_SLIST` is ported for them). Open, a deviation: the
  statistics counters the C bumps with a plain `++` from several softnet threads (pf's rule,
  state and table counters, `rmx_pksent`) and a few words the C reads unlocked from softnet
  (`rt_flags`, `rt_priority`, `rt_gateway`, bpf's `bd_dirfilt`/`bd_fildrop`, `if_bpf`) stay
  `Cell`s like the C's plain words; making them atomics changes every user. The `qemu`-only `uptime went backwards` check compares each CPU's readings with that
  CPU's previous one (`kern_clockintr.rs`); since M11b it counts them per CPU, and the MP boot
  self-test `clockintr_percpu` checks that every CPU runs its own clock interrupts.
- Memory allocators under MP (M11a): the pool lock is the C's mutex or rwlock with and without
  `MULTIPROCESSOR` (the uniprocessor C kernel takes the same mutex); `malloc_mtx` and
  `uvm.fpageqlock` are real mutexes at `IPL_VM`. With `MULTIPROCESSOR` the pools' per-CPU
  caches are ported (`pool_cache_init` on the anon pool, the `selftest=mpstress` pools and,
  since M11e, the knote pool and the mbuf, tag, ext-ref and cluster pools; pfsync's deferral
  pool cache is commented out in the C too) and
  `pool_gc_pages` runs every second; `evcount` and `mbstat` have per-CPU counters. A
  `PR_WAITOK` `pool_get` with no memory sleeps for a request as in C, except while cold or on
  proc0, where it fails (the C panics under `DIAGNOSTIC`). N9.2: `pool(9)` is `hal`'s
  (`sys/hal/mem/poolcore.rs`, `poolcache.rs`), `kern.pool` and the GC the kernel's
  (`sys/kernel/base/pool.rs`). M11e: `uvm.pageqlock` is the C's
  mutex at `IPL_VM`; the pmaps take their `pm_mtx` where the C does (amd64's
  `pmap_map_ptes`/`pmap_unmap_ptes` only lock: the page tables are walked through the direct
  map, with no `%cr3` borrow); pmap and `uvm_object` reference counts are atomics. The per-CPU
  page cache (`__HAVE_UVM_PERCPU`, `uvm_pmr_cache_*`) is ported, its magazines in an array
  indexed by `cpu_number()` rather than in `struct cpu_info`. arm64's `pmap_purge`
  (`__HAVE_PMAP_PURGE`) is `kernel::vm::pmap`'s, a no-op on amd64. amd64's mainbus counts every application processor in `ncpusfound`, as `acpimadt` does.
- arm64 turns on the generic timer's event stream (`CNTKCTL_EL1.EVNTEN`, a `wfe` wake-up
  about every 130 us) on every CPU, which OpenBSD does not (M11e). Reason: QEMU's TCG can lose
  the `sev` that ends a `wfe` wait (its sev helper kicks the halted vCPU without the global
  lock), and an application processor waiting for `CPUF_GO`, whose GIC CPU interface is not
  enabled yet, then never wakes. The event stream bounds every lost event, as Linux keeps it
  on for the same reason.
- ddb (`sys/kernel/ddb/` since N9.11; `hal` has its breakpoint, its step and the trap that enters
  it) on MP (M11c): `db_ktrap` stays at `splhigh` for its whole `db_enter_ddb` loop, where
  the C drops back to the trapped level between iterations. Reason: a CPU that handed ddb to
  another (`machine ddbcpu`) waits in that loop with interrupts on, and at a low level it
  runs the console's interrupt and eats the active CPU's input. Without `longjmp`, a fault
  inside a ddb command prints `Faulted in DDB` and panics instead of returning to the prompt.
- Cargo features and `xtask` instead of `config(8)`, Makefiles and `newvers.sh`; the
  autoconfiguration tables `config(8)` generates are written by hand ("Autoconfiguration",
  below).
- `aarch64-emibsd-none-softfloat` target; Intel syntax for amd64 inline assembly.
- `Result<T, Errno>` instead of `int` returns; RAII guards for `spl`/mutex.
- A host test double (`arch/host`), which OpenBSD does not have. It has no MMU: its
  `Pmap::PMAP_NOMMU` makes `km_alloc` and `kmeminit` serve everything through the direct map
  (the test process's memory), where amd64 and arm64 map `kernel_map`/`kmem_map` as OpenBSD does.
- Console attach before autoconfiguration exists (M2 to M4): `consinit()` attaches `com(4)` at
  `CONADDR` (amd64, `consinit.rs`) directly instead of `cninit()`'s `constab[]` walk; arm64
  finds its PL011 in the device tree since M4 (`pluart_init_cons`). This stays after M8: the
  console's tty is the one autoconfiguration attaches later (`com0 at acpi0`, `pluart0 at
  mainbus0`), which recognises the console's registers and takes it over as OpenBSD's drivers
  do. On arm64 the loader maps RAM but not devices; `consinit` runs right after
  `pmap_bootstrap` (N7.3c) and `bus_space_map` maps every device in the kernel half from
  then on (`kernel::vm::km::map_device`, the C's `pmap_bootstrap_bs_map`; N7.9ac0 removed
  LZ's identity map of the first GiB in `TTBR0_EL1`, which `bus_space_map` used before
  `pmap_init`).
- `delay(9)` before the clocks: amd64 polls the i8254 (`kernel::dev::amd64::clock`) until
  `delay_init` hands it to a better clock: `tsc_delay` when the TSC frequency is known from CPUID
  or an MSR, as in OpenBSD (under QEMU it is measured, so `acpitimer_delay` and then
  `acpihpet_delay` take over when they attach; N10.4.8), and `delay_fini` gives it back; arm64 uses `intr.c`'s `arm_dflt_delay` until `agtimer` attaches (M4).
- ddb-lite: `db_enter()` is a breakpoint trap (`int3`, `brk #0xf000`) that lands in `db_ktrap`
  and `db_trap`, which print `Stopped at <pc>` and the stack trace from `ddb_regs` and then
  return, as the `c` command would, because there is no command loop (`db_command.c`,
  `db_run.c`). A panic prints its trace through `db_stack_dump`. `db_panic` therefore defaults
  to 0: a fatal trap is printed by `kerntrap`/`do_el1h_sync` and panics instead of entering a
  debugger that could not be left. No symbols in the kernel yet (`db_sym.c`): traces are
  addresses, symbolised by `xtask symbolize`.
- Traps (M4, part a): the entry stubs are OpenBSD's `vector.S`/`locore.S` and `exception.S`,
  kept as `.S` files and included by `global_asm!` with the `assym.h` symbols (frame offsets,
  selectors, trap numbers) passed as `const` placeholders. amd64 builds its GDT, TSS and IDT in
  `init_x86_64` (the IDT is a static page; `cpu_init_msrs` runs first thing because there is no
  `locore0.S`), NMI and double fault take `alltraps` on their IST stacks (the `calltrap_specstk`
  path exists for user-mode GS/CR3, M6), and `alltraps_kern` does not re-enable interrupts until
  the interrupt stubs exist. arm64's `initarm` switches to `SP_EL1` (the loader enters with
  `SPSel = 0`, whose vectors are empty, as in C), sets `tpidr_el1` and `VBAR_EL1` itself; `x18`
  is a general register here, so the EL1 paths of `exception.S` save and restore it instead of
  keeping `curcpu()` in it, and `do_el1h_sync` keeps interrupts masked. Without processes every
  kernel page fault or data abort is fatal (`kpageflttrap` returns 0 when `curproc` is NULL, as
  in C; `kdata_abort` has no `pcb_onfault` and `uvm_fault` is reported), which is what the
  `selftest=trap` boot of `smoke` asserts on both archs.
- Interrupts (M4, part b1, amd64): `spl(9)` is OpenBSD's: `splraise`/`spllower` in `intr.c`,
  `Xspllower`/`Xdoreti` in `spl.S`, the per-source masks in `cpu_info`, the `INTRSTUB` stubs of
  `vector.S` for the sixteen legacy IRQs and the MI soft interrupts (`kern_softintr.c`, the
  `Xsoft*` stubs). What autoconfiguration would do was done by `cpu_configure` directly until
  `config_rootfound` existed (M7b, "Autoconfiguration" below): `lapic_boot_init` at the
  architectural LAPIC base (the MADT and MP tables are not ported), `cpu_intr_init`,
  `intr_enable`. `lapic_set_lvt` programs LINT0 as
  ExtINT and LINT1 as NMI, the MP default configuration, because the firmware leaves LINT0
  masked and there are no tables to read it from; the IOAPIC stays off, so the 8259 is the
  PIC. The mutex is the uniprocessor one (`kern_lock.c`), `evcount` has no per-CPU counters
  yet. Until M8 the console's receive interrupt was armed by the machine
  (`Console::cn_rx_intr_establish`) for the `selftest=uart` boot, which types a line on the
  serial console and expects it echoed; since M8 `com_isa`'s attach establishes it and the
  boot reads the line through the console's tty (`comintr`, `comsoft`, `ttyinput`, `ttread`).
- Interrupts (M4, part b2, arm64): the device tree is the one efiboot hands over (`fdt.c`
  parses it in place); QEMU `virt` boots with `acpi=off`, because EDK2 installs the device
  tree only when it does not publish ACPI tables, and OpenBSD arm64 needs the tree. The
  console is found through `/chosen` (`pluart_init_cons`), which retires the fixed PL011
  address. `mainbus_attach` pre-registers the interrupt controllers (`arm_intr_init_fdt`)
  and attaches the GICv2 (`ampintc`) from the device tree (built by hand in `cpu_configure`
  until M7b); `ampintc` then owns `spl` through `arm_set_intr_handler`. `do_el1h_sync` enables interrupts
  as the C does. The console's receive interrupt goes through `arm_intr_establish_fdt` (since
  M8 from `pluart_fdt_attach`, `fdt_intr_establish`), so the `selftest=uart` boot exercises
  the same path on arm64 as on amd64.
- Clocks (M5-a): the time code is OpenBSD's (`kern_tc.c` over the timehands ring,
  `kern_clockintr.c`'s per-CPU queue, `kern_timeout.c`'s timing wheel, `kern_clock.c`), reached
  from the machine through the `Cpu` trait's `CpuInfo`/`ClockFrame` associated types and
  accessors. `main` brings up the wheel, the clock queue, the four per-CPU clock interrupts
  (`sched_init_cpu`'s binds) and `initclocks`. amd64 starts the i8254, calibrates the LAPIC
  timer against it (`lapic_calibrate_timer`, as the boot CPU's `cpu_attach` does) and drives
  `clockintr_dispatch` from `Xintr_lapic_ltimer`. The timecounter is the TSC (`tsc.c`, with
  `identcpu.c`'s TSC part; `kern.timecounter.hardware=tsc`), the i8254 the fallback. Behind
  the LAPIC timer the i8254 counts 15 bits (`i8254_inittimecounter_simple`) and wraps every
  27.46 ms: uptime moves forward only while hardclock winds the timehands up within each wrap,
  so a clock interrupt held off longer (a QEMU vCPU descheduled by a busy host) steps
  `nanouptime` back a period, as it would on OpenBSD with this counter; the time code keeps
  the C's modular arithmetic for it. The TSC's 32-bit count wraps after seconds. Under feature
  `qemu`, `clockintr_dispatch` prints `uptime went backwards` if a reading is behind the
  previous one, and every smoke run rejects that line (`--reject`). Since M13 `acpitimer0`
  and `acpihpet0` (amd64, under acpi0) are timecounters too and the TSC's reference
  (`kern.timecounter.choice=i8254(0) acpihpet0(1000) tsc(2000) acpitimer0(1000)`: since acpimadt
  attaches the CPUs from acpi0, the TSC registers between the HPET and the PM timer). In the
  kernel since N10.4.8 (`kernel::dev::amd64::{tsc, i8254_tc}`, `kernel::dev::acpi::{acpitimer,
  acpihpet}`). arm64 attaches `agtimer` from the device tree (through mainbus
  since M7b) and takes the virtual timer's PPI through `ampintc`. The `selftest=clock` boot waits for
  `hz` hardclocks and a `timeout(9)`. The host double owns a `CpuCore` of its own so the
  clock queue and the wheel are unit-tested over the dummy timecounter.
- Processes (M5-b, part 1): `struct proc`/`struct process` are OpenBSD's with the members
  the scheduler and the kernel threads use; the machine-dependent parts (`mdproc`, `pcb`)
  are `hal`'s (constant initialisers, so `proc0` is a `static`). `proc0paddr` is a static u-area
  per arch (`Uarea`, `USPACE` bytes, page aligned, as `locore` reserves it in C): proc0's
  kernel stack stays the boot stack
  the loader gave us, its pcb and the trap frame `cpu_fork` copies live in the static. `main`
  sets `curproc` first and builds process 0 as `init_main.c` does.
- Processes (M5-b, part 2, the scheduler): the sleep queues, `mi_switch`, the run queues,
  `fork1` and the kernel threads are OpenBSD's, single-CPU (`MULTIPROCESSOR` paths such as
  stealing, `SPCF_SHOULDHALT` and the barrier task are not configured, `sched_choosecpu` is
  `curcpu()`). The machine contract gained `cpu_switchto`, `cpu_fork`, `clear_resched`,
  `cpu_unidle`, the idle hooks, `cpu_info_foreach` and the mutex nesting counter. The
  context switches are the kernel-thread subsets of `locore.S`/`cpuswitch.S`: stack
  pointers, `curproc`/`curpcb`/`p_cpu`/`p_stat` and, on amd64, `%cr3`; the FPU/xstate and
  user segment handling, the Meltdown CR3s, retguard and the RSB refill come with user
  mode. `proc_trampoline` hands the thread function and its argument to a Rust
  `proc_trampoline_run` instead of calling the function itself (Rust `fn` pointers have no C
  calling convention); the syscall return path after it is M6. Every thread runs on the
  kernel pmap until vmspaces exist: amd64 `pmap_activate` loads it, arm64 `pmap_setttb`
  records `ci_curpm` and leaves `TTBR0_EL1` (still the bootloader's) alone. `uvm_uarea_alloc`
  hands out `USPACE` blocks from the direct map without the guard page (`km_alloc` cannot
  punch a hole in the direct map; the guard returns with `kernel_map`). `cold` and `safepri`
  are `sys/systm.rs` statics like `physmem`. The `selftest=kthread` boot runs two kernel
  threads passing a turn with `msleep`/`wakeup` through the run queues and the idle thread.
- System calls (M6-a): the tables are generated, as in C, but by `cargo xtask gen-syscalls`
  from `syscalls.master` instead of `makesyscalls.sh`: the numbers
  (`sys/lib/sysdefs/proc/syscall.rs`), the flags and the names
  (`sys/kernel/syscall/{flags,names}.rs`), a number with no system call marked `SY_NOSYS`; the
  generator's `--check` keeps the three files current in `just ci` and compares the parameters
  of every `kernel::api` function with the master file's arguments. The entry paths are OpenBSD's: amd64 `Xsyscall` (`syscall`
  instruction, `MSR_LSTAR`) building the trap frame on `ci_kern_rsp`, `syscall()`,
  `mi_syscall` and the AST loop before `sysretq`; arm64 `handle_el0_sync` → `entry_user_trap`
  (`entry`, which replaced `do_el0_sync`, `svc_handler` and `do_ast`; "The user door" below), the kernel's AST loop over `hal`'s exit gate and `eret`. Not here: the Meltdown U-K page and `Xsyscall_meltdown`,
  the xstate/FS.base restores and the Spectre code patches on amd64; the trampoline vectors
  (`trampoline.S`) on arm64, so `VBAR_EL1` keeps the kernel vectors. `pin_check` is the C's
  since M8: a system call must come from the site the executable's `PT_OPENBSD_SYSCALLS`
  (`ps_pin`) or `pinsyscalls(2)` (`ps_libcpin`) names for its number, or be `sigreturn` from
  the trampoline (`hal::cpu::sig`'s `sigcodecall_offset`/`sigcoderet_offset` give the
  instruction's length), else the process gets `SIGABRT`. `copyin(9)` is each arch's
  `copy.S` behind `hal::user`, with `pcb_onfault` recovery in both page fault
  handlers (amd64 checks it against `copy.S`'s two ends, where the C has the `.nofault` table);
  amd64's `stac` and `clac` are patch sites that N10.7 turns on (`CR4.SMAP` is not set).
- The first user program (M6-b): `init/` is a freestanding Rust crate (`#![no_std]`, static ELF at
  `0x400000`, raw `syscall`/`svc` with OpenBSD's carry-flag convention) built for the two
  bare targets by `just build-init-*`; it is not OpenBSD code and lives outside `sys/`.
  Since `pin_check` is real (M8) it carries a `PT_OPENBSD_SYSCALLS` table like any OpenBSD
  program: its one system call instruction (`syscall6`, `inline(never)`) emits a
  `.openbsd.syscalls` entry for every system call number, all naming that instruction,
  and `init.ld` puts the section in a segment of type `0x65a3dbe9`. Its `_start` is assembly
  that hands the initial stack pointer to the program, which checks `argc`, `argv` and the
  auxiliary vector `execve` built (`init: argv and auxv ok` in `smoke`).
- Process exit (M6-b): `kern_exit.c`'s `exit1`/`exit2`/`reaper`/`process_zap` are OpenBSD's
  with the pieces that need signals, file descriptors, limits, credentials or a vmspace
  reported; `initprocess` is null until `init` exists and process 0 adopts orphans meanwhile.
  The `selftest=kthread` threads now `kthread_exit` and proc0 checks the reaper freed them.
- User address spaces (M6-b, then M7a): M6 built `exec`'s segments from wired pages outside
  the entry tree; M7a-3b retired those stand-ins. `exec` maps each segment with `uvm_map`:
  a vnode's text and data copy-on-write from its `uvn_attach` object, as OpenBSD does, and
  the boot module's anonymous with the image bytes copied in (`sys/kern/exec_subr.rs`);
  either way the pages are faulted in by `uvm_fault`.
- Raw disk I/O (M10a): `kern_physio.c` is OpenBSD's. A disk's character device (`rdread`/
  `rdwrite`, `sdread`/`sdwrite`) calls `physio(strategy, dev, B_READ|B_WRITE, minphys, uio)`,
  which pins the pages of each `minphys`-sized piece of the user buffer with
  `uvm_vslock_device`
  (bouncing it through `dma_constraint` pages when the device cannot reach them), maps it
  into `phys_map` with `vmapbuf` (`vm_machdep.c` on each arch) and runs one private buffer
  through the strategy routine. `phys_map`, like
  `exec_map`, is a static in `uvm_extern.rs` (`PHYS_MAP`) that each machine's `cpu_startup`
  sets (`VM_PHYS_SIZE` = `USRIOSIZE` pages).
- Exec (M8; the kernel's since N8.9b, `sys/kernel/proc/exec.rs`, `exec_elf.rs`,
  `exec_script.rs` and `exec_subr.rs`). `sys_execve`
  finds the file with `namei` (`EXECPATH`: the realpath becomes `AUX_openbsd_execpath`),
  checks it (`VOP_GETATTR`, `VOP_ACCESS`, `VOP_OPEN`), reads the header with `vn_rdwr`,
  copies `argv`/`envp` into an `NCARGS` buffer of `exec_map` (a submap every machine's
  `cpu_startup` makes, as in C) and builds the stack: `argc`, the vectors, room for the
  twelve auxiliary vector entries, the strings, a random stack gap (`stackgap_random`),
  `ps_strings` and the execpath. `exec_elf_makecmds` loads `ET_EXEC` and static PIE
  (`ET_DYN`, base from `uvm_map_pie`) executables with `PT_OPENBSD_RANDOMIZE`,
  `PT_OPENBSD_MUTABLE`, `PT_GNU_RELRO`, `DT_TEXTREL` and the `PT_OPENBSD_SYSCALLS` pin
  table; `exec_elf_fixup` writes the auxiliary vector (`AUX_base` is the executable's own
  base for a static PIE, which `rcrt0` relocates itself from). A `PT_INTERP` program loads
  `ld.so` through `elf_load_file` (M14: `userland` builds it, "Shared libraries and ld.so").
  `exec_timekeep_map` maps the shared timekeep page (wired in `kernel_map`, written by
  `tc_update_timekeep`); where the timecounter has no user-mode reader (`tk_user` 0, the
  i8254 on amd64) libc falls back to `clock_gettime(2)`; amd64's TSC has one
  (`TC_TSC_LFENCE`/`TC_TSC_RDTSCP`). The exec has three
  parts: `prepare`, whose errors go back to the old image; `commit`, whose only error is
  `Dead`, a type without an errno, since the old image is gone; and the two guards around
  them (`ExecTurn`, `PS_INEXEC` and the single thread; `ExecPackage`, the file, the vmcmds
  and the arguments). `start_init` tries `initpaths[]` through the same `sys_execve`. What a file system must give `execve`: `namei` of the path, a
  regular-file vnode whose `VOP_GETATTR`, `VOP_ACCESS`, `VOP_OPEN`/`VOP_CLOSE` and
  `VOP_READ` work, and pages through the vnode pager (`uvn_attach`, `uvn_get` over
  `VOP_READ`). Reported: the profiling reset (profil(2) is not ported).
- Process system calls (M8): `fork`, `vfork`, `__tfork` (`kern_fork.c`, the child returning
  with the return registers `hal` wrote while `cpu_fork` built its frame, decision 56), `wait4`, `waitid`, `__threxit` (`kern_exit.c`),
  `futex` (`sys_futex.c`), `sched_yield`, `getentropy` (`dev/rnd.c`; the syscall generator
  also scans `sys/dev`), `reboot`, `utrace` (no `KTRACE`: it succeeds and records nothing),
  `setrtable`/`getrtable` and `sendsyslog` are OpenBSD's. `option ACCOUNTING` is configured,
  as in GENERIC: `kern_acct.c` is whole and the generator takes the `#ifdef ACCOUNTING`
  branch of `syscalls.master`, so `init`'s `acct(NULL)` succeeds. `pledge(2)` is enforced
  (`sys/kernel/proc/pledge.rs`, N8.9c), and so is `unveil(2)` (`sys/kernel/fs/unveil.rs`,
  N8.9a); `profil(2)`
  beyond its checks is reported. Without `syslogd(8)` (no log device, no sockets) `sendsyslog` writes a
  `LOG_CONS` message to the console and answers `ENOTCONN`, the rest goes to the log stash;
  `ypconnect` answers `EAFNOSUPPORT` without a YP domain. The stand-in `init` forks children
  and waits for them, one of which makes a system call from an unpinned site and dies of
  `SIGABRT` (`pinsyscalls addr ...` and `init: processes ok` in `smoke`).
- Time system calls (M8): `kern_time.c` is OpenBSD's whole file: `clock_gettime`,
  `clock_settime`, `clock_getres`, `nanosleep`, `gettimeofday`, `settimeofday`, `adjtime`,
  `adjfreq`, the interval timers (`setitimer`/`getitimer`; `ITIMER_REAL` through the
  process's `ps_realit_to` timeout and `realitexpire`, the virtual and profiling timers
  through `itimer_update` and the machine's `need_proftick`) and the periodic `resettodr`.
  No time-of-day chip driver is ported (`todr_attach` has no caller), so the clock starts at
  the epoch and `resettodr` has nothing to write. The stand-in `init` checks the clocks, a
  sleep and a `SIGALRM` from `ITIMER_REAL` interrupting `nanosleep` (`init: time ok`).
- `select(2)`, `pselect(2)`, `poll(2)`, `ppoll(2)` (M8, `sys_generic.c`): OpenBSD builds
  them on the thread's poll kqueue (there is no `fo_poll` in `struct fileops` any more), and
  `kern_event.c` is not ported. The system calls and their conversions are, with
  `kqueue_register` a reporting stand-in that fails: without descriptors they sleep for
  their timeout as OpenBSD's do; with descriptors `select` fails with `ENOSYS` and `poll`
  answers `POLLERR` for each. They become real with `kern_event.c` and each file type's
  `kqfilter` (pipes already compute their filters, `PipeFilter`).
- Signals (M7, `kern_sig.c`): the whole file is OpenBSD's, and the traps of both archs call
  its `trapsignal`. The machine half (`sendsig`, `sys_sigreturn`, the `sigcode` trampoline of
  each `locore.S`) is `hal::cpu::sig`'s, called by `kernel::sig`. `exec_image` maps the trampoline with the
  C's `exec_sigcode_map` (one shared aobj, `PROT_EXEC`, immutable) and draws a new
  `ps_sigcookie`. amd64 has no FPU code yet (`fpu.c`): `sendsig` copies out the pcb's
  `fxsave`-sized area as it is and `sigreturn` copies it back without `xrstor`, so a handler
  shares the interrupted code's FPU/SSE registers. arm64's trampoline saves the `q`
  registers itself, which needs `fpu_load` (the first FP use of a thread traps): `fpu_save`
  and `fpu_load` are ported, SVE is reported. The kqueue notes, ptrace stops (the code is
  there; nothing sets `PS_TRACED`) are reported. Core dumps are written since N8.9d
  (`sys/kernel/proc/coredump.rs`), and `kill(2)`'s pledge check is `pledge_kill`
  (N8.9c). The stand-in `init` checks `sigaction`, `kill`,
  delivery on the way back from a system call, `sigreturn`, `sigprocmask` and `sigpending`
  (`init: signals ok` in `smoke`).
- User pmaps (M6-b2): amd64 walks a user pmap's tables through the direct map
  (`pmap_get_ptp`, `pmap_enter`, `pmap_do_remove`) instead of borrowing its `%cr3` for the
  recursive mapping (`pmap_map_ptes`), has no pv entries yet and no `pmaps` list, and
  `pmap_pdp_ctor` copies the kernel's whole upper half of the PML4; `cpu_init_msrs` sets
  `EFER.SCE` (the C's `locore0.S` does). On arm64 the bootstrap device map lived in `TTBR0`
  (the lower half), which user pmaps now own: `pmap_init` initialises the pools, remaps the
  console into the kernel half (`pluartcn_remap`), switches `bus_space_map` to kernel-half
  mappings from the `vmmap` range (a 4 MiB window below `virtual_avail`, so device mappings
  never overlap what `kernel_map` hands out; the C takes them from `kernel_map` with
  `km_alloc(kv_any)`), sets `TCR_EL1.T0SZ` for `USER_SPACE_BITS` and points
  `TTBR0_EL1` at the empty table, as the C's `locore` and `pmap_init` do between them; user
  pmaps are three-level, their tables come from the same two-page allocator as the kernel's
  (no `pmap_vp_pool`), and ASIDs are an 8-bit bitmap without rollover. `init` is linked with
  `-z nobtcfi` so `setregs` leaves `pm_guarded` clear (no BTI landing pads yet).
- Autoconfiguration (M7b): `subr_autoconf.c` and `<sys/device.h>` are OpenBSD's and
  `cpu_configure` starts them with `config_rootfound("mainbus")` on both archs. `config(8)`
  is not ported: what it would generate into `ioconf.c` (`cfdata[]` with its locators and
  parent vectors, `cfroots[]`) is written by hand per architecture in
  `sys/kernel/dev/<arch>/ioconf.rs` (N9.1; LZ's `sys/arch/<arch>/conf/ioconf.rs`), following `config(8)`'s layout, for the GENERIC lines
  whose drivers exist: `mainbus0 at root`, `cpu0 at mainbus?`, `bios0 at mainbus0`,
  `acpi0 at bios0` (M13) and `pci* at mainbus0` on amd64; `mainbus0 at
  root`, `ampintc* at fdt? early 1` and `agtimer* at fdt?` on arm64. The tables, the
  root's unit table and `device_register` reach `kernel::dev::autoconf` through the
  `ConfigGlue` that `main` gives `config_init` (`kernel::dev::autoconf::KERN_CONFIG`), so
  autoconfiguration never names an arch; a test gives it tables of its own. A device that
  GENERIC configures but whose driver is not ported is reported with `unported!` where its bus
  would probe or attach it (amd64's `efi0`, `mpbios0`, ...); on arm64 every device-tree node
  and on amd64 every PCI function without a driver prints OpenBSD's `not configured` line. The counts
  `config(8)` writes into `<dev>.h` follow the tables: `NMPATH` is 0, the `hotplug(4)` calls
  are reported. Without ACPI or MP tables, amd64's mainbus attaches the boot CPU as
  `CPU_ROLE_SP`, as the C does on such a machine; `cpu_configure` keeps doing after
  `config_rootfound` what the boot processor's attach would add (`lapic_enable`,
  `lapic_calibrate_timer`) and mainbus maps the LAPIC at its architectural base (with ACPI,
  `acpimadt` does both from the MADT, M13). Adding a driver means its
  `Driver` and one `Cfdata` row in each `ioconf.rs` that has it in GENERIC (`docs/DRIVERS.md`).
- UKC, `boot -c` (M16e; N9.1): the C's `subr_userconf.c` edits `ioconf.c`'s tables in place
  before autoconfiguration. Here the machine's tables (`Ioconf`: `cfdata[]`, `cfroots[]`,
  `pdevinit[]`, the locators' names and `nam2blk[]`) are constant, and `cpu_startup` calls
  `kernel::dev::autoconf::user_config` when `boothowto` has `RB_CONFIG`: it copies the
  first three with `config(8)`'s eight free slots at the end (`IoconfEdit`), lends the copy to
  the editor (`kernel::dev::userconf`, N7.1c) as a `UkcTables` and publishes it, frozen, as the
  tables `ioconf()` answers from then on. A row's locators and parents stay the machine's own
  slices until `change` or `add` gives it a copy. The locators' names are one run per
  locator attribute (the compression `mkioconf.c`'s XXX asks for); an entry with locators
  and no names prints none of them in UKC (and fails a `kassert!` under `diagnostic`). The
  option is the default cargo feature `boot_config` (`option BOOT_CONFIG`).
- ACPI (M13, amd64): `acpi0 at bios0 at mainbus0`, as in GENERIC. bios0 (`bios.c`) gets the
  RSDP from boot(8)'s (`BootInfo::rsdp`, kept by `init_x86_64` as
  `BIOS_EFIINFO_CONFIG_ACPI`, the C's `bios_efiinfo->config_acpi`), so `acpi_probe` finds it
  as on an EFI boot. Its SMBIOS half (M16e) takes the SMBIOS 2 entry point from
  efiboot's `SMBIOS_TABLE_GUID` table (`BootInfo::smbios`, `bios_efiinfo->config_smbios`), maps the structure table and sets `hw.vendor`,
  `hw.product`, `hw.version` (`QEMU`, `Standard PC (Q35 + ICH9, 2009)`, `pc-q35-11.1` on
  q35, as on OpenBSD 8.0 there); ipmi(4)'s mainbus probe reads its IPMI record (type 38)
  with `smbios_find_table`. acpi0 copies the tables, loads
  the DSDT and the SSDTs into the AML interpreter at boot, and owns power: `boot(RB_HALT |
  RB_POWERDOWN)` enters S5 (`acpi_powerdown`), `cpu_reset` tries `cpuresetfn` (`acpi_reset`,
  the FADT's reset register) before the keyboard controller and the triple fault. acpi0's
  children: `acpimadt0` (the MADT: processors, `ioapic*` at mainbus, the ISA overrides and
  the local APIC NMIs, `mp_busses`), `acpiprt*` (each PCI bus's `_PRT`: INTx pins on the I/O
  APIC, link devices through `_CRS`/`_PRS`/`_SRS`) and `acpipci*` (the host bridges:
  `acpi_haspci`, `_OSC`, MSI enabled for the bus mainbus then attaches) are ported (M13; see
  "amd64 interrupt routing"); `acpitimer`, `acpihpet` and the rest print OpenBSD's `not
  configured` line. The SCI is on its ISA line, which `isa_intr_establish` maps to the I/O
  APIC pin through `mp_isa_bus`. arm64 attaches no acpi0 until M14 (EFI ACPI boot, `efiacpi.c`); its
  `machine::acpi_machdep` answers as a machine without ACPI. The S3/hibernate machinery
  (`acpi_x86.c`, `acpi_wakecode.S`, `subr_suspend.c`) is not M13's and is reported where
  reached. `just smoke-power` checks `halt -p` (QEMU powers off, status 0) and `reboot` (QEMU
  without `-no-reboot`, xtask `--reboot`, boots a second time), on both archs: arm64 goes through
  psci(4) (`dev/fdt/psci.c`, `psci0 at mainbus0`: SYSTEM_OFF and SYSTEM_RESET as `powerdownfn` and
  `cpuresetfn`; the `hvc`/`smc` instruction is `hal`'s SMCCC trap, `hal::cpu::smccc::call`,
  since N7.2b2a, and `CPU_ON` `hal::cpu::start`'s since N7.2c c1). `just smoke-rtc` compares `date +%s` after boot with the host within 60 s
  (amd64: mc146818 `rtcinit`; arm64: efi0 GetTime, EDK2 disables the pl031 node).
- File descriptors (M7b): `kern_descrip.c`, `<sys/file.h>`, `<sys/filedesc.h>` and the
  read/write/ioctl paths of `sys_generic.c` are OpenBSD's: process 0 gets `fdinit()`,
  `fork1` copies or shares the table, `exec` runs `fdprepforexec`, `exit1` runs `fdfree`,
  and every `read`/`write`/`ioctl` goes through `fd_getfile_mode` and the file's
  `fileops`. The kqueue hook (`knote_fdclose`) is made, and `pledge(2)` is enforced
  (N8.9c); the
  vnode paths (`VOP_ADVLOCK`, `VOP_PATHCONF`, `fd_cdir`/`fd_rdir`) are the vfs core's.
- Pipes (`sys_pipe.c`, `<sys/pipe.h>`; John S. Dyson's licence, accepted by the user on
  2026-10-03): OpenBSD's whole file. A pair is a `pipe_pair_pool` item freed with its second
  pipe (`pipe_destroy` is `unsafe`), the buffers are pageable kernel memory
  (`km_alloc(kv_any, kp_pageable)`) that `uvm_fault` fills on `kernel_map`, and a write to a
  pipe without a reader gets `EPIPE` and `SIGPIPE` (`dofilewritev`). Without `kern_event.c`
  there are no knotes: `pipe_wakeup`'s `knote_locked` and `pipe_kqfilter` are reported, the
  filter bodies return what they would set (`PipeFilter`) for `kern_event.c` to apply. The
  host double has no pageable kernel memory, so `pipe_pair_create` fails there and the host
  tests build their pairs with heap buffers; the stand-in `init` checks pipes from user mode
  (`init: pipes ok` in `smoke`).
- The console as a file (M7b, stand-in): in OpenBSD `init(8)` opens `/dev/console`, a
  vnode of the console's character device whose tty does the I/O. Without a root file
  system to hold that node, `start_init` installs `sys/kernel/dev/consfile.rs` instead: one `struct
  file` of type `DTYPE_CONSFILE` (127, outside OpenBSD's range), put at descriptors 0, 1 and
  2 of process 1 by `falloc`/`fdinsert`/`fdalloc`. Since M8 its `fileops` are what
  `vn_read`/`vn_write`/`vn_ioctl`/`vn_close` would do for the console's vnode: `cnopen` when
  it is installed, then `cnread`, `cnwrite`, `cnioctl`, `cnkqfilter` and `cnclose` through the
  device switch, so the descriptors are the console's tty (line discipline, `TIOCGETA`,
  `TIOCSCTTY`; `init: tty ok` in `smoke`). `TIOCSCTTY` records the tty in the session but no
  vnode (`s_ttyvp` stays NULL), so `/dev/tty` cannot reach it. A console that is not a tty
  falls back to the polled `cnputc`/`cngetc` path. It goes away when `init` can open
  `/dev/console`.
- The device switch (M8): `cdevsw[]` and `bdevsw[]` are data of the machine, `CDEVSW` and
  `BDEVSW` in `kernel::dev::arm64::conf` (since N9.1; N10 writes amd64's), arrays of rows of
  the roles `CharDevice` and `BlockDevice` (`kernel::dev::conf`). `kernel::fs::spec` holds the
  published `DevSwitch` and every caller asks it: one load and one indirect call for an entry,
  as the C. Every slot keeps OpenBSD's major number (they are ABI: `MAKEDEV(8)` uses them); a
  slot with no driver holds `NotDef`, and one whose driver has no unit on arm64 holds
  `NoUnit`, which answers as the C's driver does without one. The C's KLUDGE
  (`cdevsw[com's major] = pluartdev`, `pluartcnattach`) is the row `SERIAL`, a `SerialSlot`
  the console takes once at boot.
- The tty layer (M8): `tty.c`, `tty_subr.c`, `tty_conf.c`, `tty_tty.c`, `tty_pty.c` and their
  headers are OpenBSD's; `struct tty` is a structure of `Cell`s shared by the reading
  process, the driver's interrupt and soft interrupt and the clock (`docs/C_TO_RUST.md`).
  The console is a tty on both archs: amd64 attaches `com0 at acpi0`, by the firmware's
  namespace (`com_acpi.c`), or `com0 at isa0` on a machine without ACPI (`isa.c`, `com_isa.c`,
  the ISA machine hooks behind `machine::isa_machdep`), arm64
  `pluart* at fdt?` (`pluart_fdt.c`, the kernel's `kernel::dev::fdt::pluart_fdt`, which
  takes the typed `kernel::dev::arm64::fdt::FdtArgs` its simplebus parent hands it). Kernel `printf` stays polled (`cnputc`) unless `TIOCCONS` redirects it;
  tty output is interrupt driven (`comstart`/`pluart_start`). What needs `kern_event.c`
  (`ttkqfilter`, `ptckqfilter`, the `klist` of `struct selinfo`) is reported or left out, and
  `PTMGET`/`TIOCCONS` look their `/dev` nodes up with `namei`, which fails with `ENOENT` until
  there is a root file system.
- The VFS (N5): `kernel::fs` (`sys/kernel/fs/`, `#![forbid(unsafe_code)]`) holds the VFS core and
  the file systems. Module map: the buffer header and its owner's token
  (`buf`, `BufRef`), the buffer cache and its memory (`bio`, `biomem`), disk queues (`bufq`,
  `BufqDiscipline`) and `physio`; the vnode, the mount and the operation tables (`vnode`,
  `mount`, `vops`), `subr` (the vnode table, `getnewvnode`, the free and hold lists, the
  export check), `default`, `init` (`vfsinit`, `vfsconflist`), `sync` (the syncer), `spec`
  (device vnodes) and `miscfs/deadfs`; names (`namei`, `lookup`, `cache`, `getcwd`), the
  vnode file operations (`vnops`), `lockf`, the VFS system calls (`syscalls`); the words of
  in-core structures (`word`) and the views of on-disk ones (`pod`); `testfs`, the tests'
  file system. The file systems are subdirectories behind cargo features: `ufs/{ufs,ffs,mfs,ext2fs}`,
  `msdosfs`, `isofs/{cd9660,udf}`, `tmpfs` and `fuse`.
- A file system is an implementation of two traits of `vops` (`struct vops` is `Vnops<G>`, one
  method per operation with a default answering `EOPNOTSUPP`, as a NULL slot does; `struct
  vfsops` is `Vfs<G>`), and a `Vfsconf` line in `vfsconflist`. Every file system above is native, and
  nfs is since N6.7 (`nfs/`). ntfs, which only amd64's GENERIC has, is in `sys/frozen/ntfs/` with
  LZ's `static` tables of `Option<fn(&mut VopXArgs)>` until N10.
- A vnode is a never-freed pool item recycled through the free lists and reached by a counted
  handle; its lock is the node's own (`RecursiveRwlock`), and `vn_lock` returns the core's
  guard. A mount is reference counted; the file system's node hangs on the vnode and its
  state on the mount's typed slot (ffs, msdosfs, cd9660, udf, tmpfs, fuse and nfs; `Vnode::data`
  and `Mount::data` remain for ntfs). `mountroot`, `setroot` and the first mount follow
  the C: the root file system is the one `rootdev` names, and `cpu_startup` calls `bufinit`,
  which reserves the buffer arena in `kernel_map`; `main` starts the `cleaner` and `update`
  threads.
- The buffer cache is OpenBSD's (`getblk`, `bread`, `bwrite`/`bawrite`/`bdwrite`, `brelse`).
  A busy buffer is a [`BufRef`]: the `B_BUSY` owner's token, consumed by `brelse`, `bwrite` or
  `biodone`, holding the view of the buffer's mapped bytes while it is mapped; a buffer
  that waits in a disk's queue has its token parked in it. `spec_strategy` hands a buffer to
  `bdevsw[].d_strategy` through the device switch (`kernel::fs::spec::DevSwitch`).
- The vnode pager (`kernel::vm::vnode`) reads pages through `VOP_READ` and writes clusters
  through `VOP_WRITE`; `exec` maps executables through it. `pledge(2)` and `unveil(2)`
  are enforced (N8.9c, N8.9a).
- The host tests mount `testfs` (`kernel::fs::testfs`) to drive `namei`, the name cache,
  `getcwd` and the vnode life cycle, and each file system has its own double (`testffs`,
  `testext2fs`, `testmsdosfs`, `testcd9660`, `testudf`, `testtmpfs`, `testfuse`).
- The fast file system (M8): `sys/ufs/ufs` (the UFS layer: `ufs_bmap.c`, `ufs_ihash.c`,
  `ufs_inode.c`, `ufs_lookup.c`, `ufs_vfsops.c`, `ufs_vnops.c` and `dinode.h`, `dir.h`,
  `inode.h`, `quota.h`, `ufsmount.h`, `ufs_extern.h`) and `sys/ufs/ffs` (`ffs_alloc.c`,
  `ffs_balloc.c`, `ffs_inode.c`, `ffs_subr.c`, `ffs_tables.c`, `ffs_vfsops.c`,
  `ffs_vnops.c`, `fs.h`, `ffs_extern.h`) are OpenBSD's whole files, FFS1 and FFS2, behind
  features `ffs`/`ffs2` (both default) with `ffs` in `vfsconflist[]`. OpenBSD has no soft
  updates any more. The on-disk structures keep their C layout: `struct ufs1_dinode`/
  `ufs2_dinode` are plain `#[repr(C)]` integers, `struct fs` and `struct cg` are
  `#[repr(C)]` structures of `Cell`s (the C changes them in place through shared pointers),
  checked offset by offset at compile time and against the headers in `test-ref`. An inode
  is an `ffs_ino_pool` item reached by `vtoi(vp)`, its dinode a pool item behind `DIP`-like
  accessors (`dip_size()`, `dip_set_size()`); the in-core super-block and `ufsmount` are
  `malloc(M_UFSMNT)`ed and reached by `vfstoufs(mp)`. Mounting the root is
  `ffs_mountroot`: `bdevvp(rootdev)` (`sys/systm.rs`'s `ROOTDEV`, set by `setroot`), then
  `ffs_mountfs`, which opens the device (`VOP_OPEN` -> `spec_open` -> `bdevsw[].d_open`),
  reads the super-block at 64 KB, 8 KB or 256 KB through the buffer cache
  (`spec_strategy` -> `bdevsw[].d_strategy`) and needs nothing else from the device: no
  `DIOCGPART`, no disk label. Until the device switch and a disk driver exist,
  `mountroot` stays NULL. Not configured or not ported, and so reported: `option QUOTA`
  (`quota.rs` answers as a kernel without quotas; `ufs_quota_stub.c` has no licence block
  and is skipped), `option UFS_DIRHASH` (directories are searched linearly), `option
  FIFO` (`fifofs`; a fifo on an FFS is refused with `EOPNOTSUPP`), the knotes of
  `kern_event.c` (`VN_KNOTE`, `ufs_kqfilter`), `disk_map` and `inittodr`. The host tests
  build FFS1 and FFS2 images with a `newfs`-like helper (the TESTS zone of `ffs_vfsops.rs`), mount them
  on a block device vnode whose strategy reads a `Vec`, use them through the system calls,
  and check the counters of the unmounted image as `fsck` would.
- The system's identity (the user's decision, 2026-10-03): the system is **EmiBSD**, release
  **8.0** (the release number tracks the OpenBSD release the reference pin follows: the
  pin's `newvers.sh` has `osr="8.0"` with `STATUS "-current"`; it was 7.8 until
  2026-10-03, a misreading corrected the same day). OpenBSD's
  `conf/newvers.sh` writes `ostype`, `osrelease`, `osversion`, `sccs` and `version` into a
  generated `vers.c` at every build, from a counter file, `date`, `logname` and `hostname`.
  Here `sys/kernel/base/vers.rs` holds those strings, built by `concat!` from what `sys/kernel/build.rs`
  passes as `EMIBSD_VERS_*` compile-time variables, and `build.rs` reads only its
  environment: `EMIBSD_BUILD` (the build number), `SOURCE_DATE_EPOCH` (the build date,
  printed in `date(1)`'s format in UTC), `USER`, `EMIBSD_BUILD_HOST` and the `sys/`
  directory. The justfile exports the commit count, the last commit's time and `hostname
  -s`, so one commit gives one kernel: no clock, no counter file, no network. The result is
  `EmiBSD 8.0 (GENERIC) #<commits>: <date>\n    <user>@<host>:<dir>\n` (`STATUS` is the
  release one, empty; the configuration name is always `GENERIC`), `osversion` is
  `GENERIC#<commits>`. `kern.ostype`/`kern.osrelease`/`kern.version`/`kern.osversion`
  (`kern_sysctl.c`) and the line each `cpu_startup` prints after the copyright, as OpenBSD's
  do, come from there (since N9.14b the kernel's own constants, `kernel::base::vers`; a new build
  number compiles the kernel crate again, for the image and not for the host's tests: its build
  script reads these variables for the kernel's own target alone); `kern.osrevision` stays the `OpenBSD` API date of `<sys/param.h>`
  that programs test, and the copyright notice stays OpenBSD's text (it is the licence
  notice, not the identity). The stand-in `init` checks the identity through `sysctl(2)`
  (`init: EmiBSD 8.0` in `smoke`).
- `sysctl(2)` (`kern_sysctl.c`): the helpers take user addresses as `usize` and the name as a
  slice; structures are copied out as bytes through `sys::sysctl::SysctlPlain`, which C does
  with a `void *` and a size. Nodes whose variable or subsystem is not here yet report
  themselves with `unported!`, so a walk of the tree prints its gaps on the console.
- DMA (M7b, N7.14a, N10.4.10): `kernel::dev::bus_dma` has the contract (`DmaTag`, `DmaMap`), each
  machine its tag (`kernel::dev::<arch>::bus_dma`), and `kernel::dev::bus_dma_load` the one loader:
  the segments of a buffer, an mbuf chain or raw segments under the map's limits. arm64's `sync`
  maintains the cache unless the tag is coherent (the `dma-coherent` copy of `mainbus_dma_tag` per
  node); amd64's is the compiler's barrier. amd64 has one tag for mainbus and PCI, and refuses an
  address above 4 GB by a visible gap until N10.6.3 brings the bounce pages. The host double has no
  DMA (its operations fail with `EOPNOTSUPP`); the tags are tested on the machines too, by a boot
  self-test each `cpu_configure` runs on its own (`selftest: bus_dma ok`).
- The crash dump's place (`kernel::base::dump`) and the boot disk (`dkcsum.c`, over the record of the
  BIOS's disks in `kernel::base::bootinfo`) are read by `diskconf`. `dumpsys` is there too, one for
  every machine; what a dump holds is the machine's: amd64's headers and memory
  (`kernel::base::amd64::dump`), and nothing on arm64, whose C writes none. `smoke --dump` reads one
  back from the image's swap partition (`tools/xtask/src/dumpcheck.rs`).
- PCI (M7b): `dev/pci/pci.c`, `pci_map.c`, `pci_subr.c`, `pci_quirks.c` and the headers are
  OpenBSD's; the machine side is `machine::pci_machdep`. On amd64 (`kernel::dev::amd64::pci_machdep`,
  N10.4.9) mainbus attaches the buses that `acpipci` found, or `pci0` for bus 0 when ACPI names
  none, once the processors are there. Configuration space is reached with mechanism #1 (ports
  `0xcf8`/`0xcfc`, inside the lock that guards them) or in the window of memory that `acpimcfg`
  tells, a bus of it mapped when it is first asked for; what is in neither reads as all ones. A
  bus has extents, from its bridge's `_CRS`, and a memory BAR's addresses have one holder
  (`kernel::dev::pio`'s `iomem_ex`). `acpiprt` gives each pin's route, so INTx maps to I/O APIC
  pins (`apic 0 int N`), and `acpipci` enables MSI on the bus, so `pci_intr_map_msi*` work (`msi`,
  `msix`): `intr` gives the vectors, and a function is told of its message once its handler is
  there. A kernel without ACPI still maps the line register to the 8259 and
  refuses MSI, exactly as the C does without tables. `option PCIVERBOSE` is not configured: the 800 KB name tables
  (`pcidevs_data.h`) and most of `pcidevs.h` are generated by `devlist2h.awk` in C and would
  need a generator in `tools/xtask` (as `gen-syscalls` is for `syscalls.master`), so the attach
  lines print IDs (`vendor 0x8086 product 0x29c0 (class bridge subclass host, rev 0x02) at
  pci0 dev 0 function 0 not configured`) and `pcidevs.rs` holds only the IDs ported code
  names. On arm64 (M12) `pciecam` (`dev/fdt/pciecam.c`) attaches QEMU `virt`'s ECAM host
  bridge from the device tree: it maps the 256 MiB ECAM region (beyond the `vmmap` window,
  so `generic_space_map` takes `km_alloc(kv_any)` space as the C does), gives the bus a copy
  of its parent's bus space that translates PCI addresses through `ranges`, routes INTx
  through `interrupt-map` (`arm_intr_establish_fdt_imap`) and MSI/MSI-X through
  `msi-parent` to the GICv2m frame (`ampintcmsi`, attached below the GIC by
  `simplebus_attach` as in C; `arm_intr_establish_fdt_msi`), loading the doorbell into a
  DMA map and programming the function with `arm64/pci_machdep.c`. On `virt,gic-version=3`
  (M16f, `EMIBSD_GIC=3`, `smoke-gicv3`) the GIC is agintc(4) and the pcie node's `msi-map`
  (ACPI: the IORT) names its ITS (`agintcmsi`), which translates each MSI into an LPI. The
  ITS's tables and the LPI tables are uncached DMA memory, so `pmap_kenter_cache` cleans
  the caches of those managed pages first (`cpu_idcache_wbinv_range`), as in C. agintc's
  attach puts back the boot CPU's interrupt mask as it found it (ampintc's unmasks), so the
  `qemu` self-tests that wait for an interrupt before the first context switch
  (`selftest=uart`, `selftest=clock`) unmask it themselves through `hal::cpu::intr_enable`.
  The extents are absent
  there too, so BARs must be assigned by the firmware (EDK2 does). `virtio* at pci?` is
  configured on arm64 as in GENERIC. PCI-PCI bridges (M16e, `ppb.c`, both archs): with no
  extents, a bridge needs its bus numbers and windows from the firmware too (EDK2 and OVMF
  number QEMU's `pcie-root-port` and `pci-bridge`); `ppb_alloc_busrange` and
  `ppb_alloc_resources` are ported over the extents they are given (`ParentExtents`), all
  `None`. The bridge's four INTx handles reach the bus behind it as `pba_bridgeih`, a slice
  of `Option`s: `None` is the C's unmapped handle (`line = -1` on amd64, `PCI_NONE` on arm64),
  so generic code needs no arch encoding of failure. `PCITAG_NODE` (the FDT `bus-range`) and
  the `PCI_IO_START`/`PCI_MEM_START` bounds are `machine::pci_machdep` items (0 and ppb.c's
  defaults where the arch's header sets none). Memory BARs are mapped by
  `kernel::vm::km`'s `map_device` on both machines.
- i2c and the SMBus controllers (M16e, `dev/i2c/`, `ichiic.c`, `piixpm.c`, amd64): the
  `i2c_controller` is `I2cController`, a struct of `Cell<Option<fn>>` hooks taking the
  controller's cookie (the softc is made zero-filled and filled in by the attach), `i2c_tag_t`
  a `&'static` to it; `ic_exec`'s `(pointer, length)` pairs are slices. The scan's probe state
  (`probe_ic`, `probe_addr`, `probe_val[]`, `skip_fc`: file statics in `i2c_scan.c`) is a
  `Probe` passed down, which is what lets the host tests run the identification rules on fake
  register files. Both controllers clear the transfer's buffer pointer when an exec call
  returns, so a late interrupt after a timeout cannot write into a buffer that is gone. EDK2
  leaves the ICH SMBus host controller disabled (a BIOS enables it), and `ichiic_attach` does
  what the C does: it prints `SMBus disabled` and stops, as OpenBSD 8.0 does on the same
  q35/OVMF machine (`ichiic0 at pci0 dev 31 function 3 "Intel 82801I SMBus" rev 0x02: SMBus
  disabled`, `cargo xtask diff-openbsd probe`; the user's decision of 2026-10-08, after a
  first port that enabled it). On `--machine pc` piixpm(4) finds its controller enabled and
  runs the scan. QEMU's SPD EEPROMs are blank (the memory type, register 2, reads 0), so
  `iic_probe_eeprom` names none and the scan prints nothing: `smoke-iic` checks the attach
  lines and that no transfer fails. `--machine pc` (xtask, `hwopts.rs`) runs
  i440fx's `pc` for piixpm(4), with the boot image on an `ich9-ahci` instead of the PIIX3 IDE
  channel (EDK2 reads that one with programmed I/O, minutes for the boot files).
- virtio (M7b): `dev/pv/virtio.c` and its headers are OpenBSD's, with both transports:
  `virtio_pci.c` (`virtio* at pci?`, amd64; QEMU's transitional virtio-net-pci attaches with
  the virtio 1.0 capabilities) and `virtio_mmio.c` (`virtio* at fdt?`, arm64; QEMU `virt`'s
  32 `virtio,mmio` nodes attach, the empty ones print `Virtio Unknown (0) Device` as OpenBSD
  does). The rings are DMA memory the device changes, so the core reaches them only through
  raw pointers with volatile accesses; the barriers `virtio_membar_*` are a new machine
  contract, `machine::atomic` (amd64 compiler barriers and `mfence`, arm64 `dmb st/ld/sy`).
  `virtio_mmio`, a machine-independent driver, gets `struct fdt_attach_args` and
  `fdt_intr_establish` through `machine::fdt` (a generic associated type per machine; amd64
  and the host double have the members but never attach anything with them), and
  `intr_barrier` joined `machine::intr` (both amd64's alone since N7.14a: arm64's drivers
  establish through `kernel::dev::arm64::intr`). The C's `#if defined(__amd64__)` around forcing MSI
  for virtio is `machine::pci_machdep::PCI_MSI_PER_BRIDGE`. Interrupts: since M13 amd64's
  virtio devices take an MSI-X vector per queue (`msix per-VQ`); arm64's come from the node
  through `ampintc`.
- USB (M12): the machine-independent core (`dev/usb/usb.c`, `usbdi.c`, `usb_subr.c`, ...)
  runs under the kernel lock at `splusb()`, as in OpenBSD. xhci(4) (`dev/usb/xhci.c`,
  `dev/pci/xhci_pci.c`) attaches at PCI on both archs (INTx on amd64 QEMU, MSI-X through the
  GICv2m frame on arm64). Its interrupt is `IPL_MPSAFE` as in OpenBSD: the handler only
  reads the status registers and schedules the USB soft interrupt, so the `usbd_bus` members
  it touches (`use_polling`, `dying`, `no_intrs`) are relaxed atomics. The TRB rings,
  contexts and tables live in DMA memory and are reached only through bounds-checked
  volatile accessors (`XhciTrbRef`, the `*_ctx_update` closures). uhub(4) drives both the
  emulated root hub and external hubs. umass(4) (`dev/usb/umass.c`, `umass_scsi.c`,
  `umass_quirks.c`) attaches at `uhub?` and hangs a `scsibus` below it (`umass` is a parent of
  the `scsi` attribute, as vioblk and softraid are), so a USB stick is an `sd(4)` disk. The
  SCSI probe's commands are polled (`umass_polled_transfer` turns the state machine's
  recursion into iteration); later I/O completes from the USB soft interrupt.
  uhidev(4) and ukbd(4) attach for USB keyboards over the HID parser (`dev/hid/hid.c`) and
  hidkbd; the keyboard's interrupt pipe opens only when a `wskbd` child enables it (M13), so
  until then the keyboard attaches but is silent, as on an OpenBSD kernel without `wskbd`.
  ehci(4) (M16b, `dev/usb/ehci.c`, `dev/pci/ehci_pci.c`) is the second host controller:
  `usb*` takes both `xhci` and `ehci` as parents (one cfdata entry, as config(8) merges its
  lines). Its soft QHs, qTDs and iTDs/siTDs are carved from DMA chunks that are never freed,
  so they are `&'static`, the hardware descriptor first as `#[repr(C)]` `Cell<u32>`s read and
  written volatile (`ehci_get`/`ehci_set`, the siop idiom). In QEMU two behaviours stop the
  faithful port short of a mounted stick, left to the user: on amd64 `ehci_init` raises INTx
  while the I/O APIC pin is still masked and edge-triggered (`ioapic_addroute` leaves pins to
  `ioapic_enable` while cold, as in C) and QEMU's I/O APIC drops masked edges, so the level
  that never falls is never delivered; on arm64 `ehci_pci_attach`'s 16-bit
  `EOWRITE2(EHCI_USBINTR, 0)` is refused by QEMU's EHCI (4-byte operational registers) as a
  synchronous external abort.
  uhci(4) (M16b, `dev/usb/uhci.c`, `dev/pci/uhci_pci.c`) is the third: its soft TDs and QHs
  are carved from DMA chunks the same way; a TD's `link` (a C union of a QH and a TD pointer)
  is an enum, so a walk that meets a QH where it expects a TD stops instead of
  reinterpreting it. On arm64 `virt` EDK2 leaves its I/O BAR at 0; as in OpenBSD, the PCI
  bus now carries the host bridge's extents (`pciecam`, arm64 `acpipci`) and
  `pci_mapreg_assign` places such a BAR from them (amd64's buses have no extents yet).
  ohci(4) (M16b, `dev/usb/ohci.c`, `dev/pci/ohci_pci.c`) is the fourth `usb*` parent, built
  the same way (soft EDs, TDs and ITDs `&'static` in never-freed DMA chunks, `ohci_get`/
  `ohci_set`; the done queue's bus addresses found through the C's hash). Its interrupt is
  not `IPL_MPSAFE`, as in C, so it runs with the kernel lock. In QEMU (`pci-ohci`) the stick
  mounts and reads on both archs; the first write makes QEMU's OHCI raise
  UnrecoverableError, exactly as OpenBSD 8.0 does on the same setup, and `smoke-ohci`
  asserts that (the user's rule for QEMU behaviours OpenBSD shares).
- Audio (M12): audio(4) (`dev/audio.c`) is machine-independent; drivers reach it only
  through `AudioHwIf`, `audio_attach_mi` and `audio_pintr`/`audio_rintr`, called with
  `AUDIO_LOCK` held. azalia(4) attaches QEMU's `intel-hda` on both architectures (through
  pciecam on arm64) and auich(4) with ac97(4) its `AC97` on amd64 (GENERIC has auich on
  amd64 only). QEMU's HD Audio controller stops fetching commands while a RIRB interrupt is
  unacknowledged, and the handler cannot run during autoconf, so `azalia_get_response` does
  the handler's RIRB work itself when the flag is up (a deviation, harmless on hardware).
  The generic mixer of `azalia_codec.c` is ported: mixerctl(1) lists the codec's
  amplifiers, selectors and pins (QEMU's hda-output: `inputs.dac-0:1`, `outputs.master`)
  and sets them.
  Userland plays with aucat(1), which falls back to `/dev/audio0` (`rsnd/0`) when no
  sndiod(8) runs, as `sio_open(3)` does; sndiod itself is not needed for the smokes.
- QEMU's disks (M10a, `boot.rs`, `qemu_command`): besides the boot image every VM has one
  persistent virtio-blk disk, the raw 64 MiB sparse file `target/disk-<arch>.img`
  (`disk-<arch>-a.img` / `-b.img` for `smoke2`'s two VMs; in `target/smoke/<recipe>/` instead
  of `target/` when `just smoke` runs the recipe, see "Parallel smokes"), created zero-filled when missing
  and reused as is, so what a guest wrote survives the next boot; `--disk-fresh` (`qemu`,
  `smoke`, `smoke2`) recreates it. It is added after every NIC: on amd64 it is
  `virtio-blk-pci` on a later PCI slot (the NIC stays `virtio0`/`vio0`, dev 2; the boot
  image is on port 0 of q35's AHCI controller, `ahci0` at dev 31 since M13: PCI is probed by
  device number, so the virtio-blk disks come first and the boot image is the `sd` unit
  after them, `sd1` with the one disk, its `scsibus` the one after theirs; softraid's
  `scsibus` and volumes follow); on arm64 `virt` it takes the lowest
  virtio-mmio slot in use (slots go out top down, the kernel attaches bottom up), so it is
  the first block device found (`sd0`) and the boot disk (`virtio31`) the second (`sd1`).
  `--nvme FILE` (M13a, `qemu` and `smoke`; `hwopts.rs`, the home of M13's QEMU device
  options) adds an NVMe controller whose namespace is FILE. On amd64 it is added right after
  the NICs, so it takes slot 3, attaches before the virtio-blk disk (then at slot 4) and its
  namespace is `sd0`. On arm64 (M13) it is the first device on `virt`'s PCI bus (`pci0 dev
  1`; its NIC and disks are virtio-mmio): `pciecam` comes after the `virtio_mmio` nodes in
  QEMU's device tree, so the virtio disks attach first and the namespace is `sd2` (after the
  persistent disk `sd0` and the boot image `sd1`).
- QEMU's M13 devices (`tools/xtask/src/hwopts.rs`, one option each, hooked into
  `boot::qemu_command` by one call): `--scsi-cd ISO` (`qemu`, `smoke`, `smoke2`) adds a virtio
  SCSI adapter with a read-only `scsi-cd` drive holding the file (`virtio-scsi-pci` on amd64,
  `virtio-scsi-device` on arm64) as the LAST device of the command line, so the numbering of
  the other virtio devices does not change: amd64's PCI slots go up (`vioscsi0 at virtio2`,
  after the NIC and the disk), and on arm64 the adapter takes the lowest virtio-mmio slot, so
  the kernel finds it first (`vioscsi0`, and its `scsibus0`) while the NIC and the disks keep
  the slots, hence the names, they have without it. `smoke-cd` mounts the ramdisk's makefs ISO
  through it (`cd0`, `mount_cd9660 /dev/cd0c`). `--ahci FILE` (`qemu`, `smoke`)
  puts FILE on port 1 of q35's built-in AHCI controller (`ide-hd` on `ide.1`): `sd2` after the
  virtio-blk disk (`sd0`) and the boot image (`sd1`, port 0). `virt` has no AHCI controller
  of its own, so on arm64 (M13) it adds an `ich9-ahci` as the first device on the PCI bus
  (`pci0 dev 1`) with FILE on port 0 (`ahci0.0`): `sd2` there too, after the two virtio-mmio
  disks. `smoke-ahci` mounts it on both archs as a data disk, which `nvme-root` writes; on amd64
  the boot image is on that controller too, so there the root is on AHCI.
  `--lsi FILE` (`qemu`, `smoke`; amd64 only:
  arm64's GENERIC has no siop) adds QEMU's `lsi53c895a` after that, with a `scsi-hd` at
  target 0 on FILE (in the run directory, made afresh, zeroed, 64 MiB, each run) and, with
  `--lsi-cd ISO`, a read-only `scsi-cd` at target 1: being last, it takes the next PCI slot
  (`siop0 at pci0 dev 4` beside the NIC and the disk) and its `scsibus` attaches after
  vioblk's and before ahci's (dev 31), so its disk is `sd1` (`smoke-siop`).
  `--pci-serial FILE` (`qemu`, `smoke`) adds QEMU's `pci-serial` (1b36:0002) last, its
  line a file chardev in the run directory, and `--expect-pci-serial TEXT` checks the file once
  the serial expectations passed (`smoke-puc`, amd64 only: arm64's GENERIC has no `puc*`; the
  guest's `echo ... >/dev/cua04` reaches the host). For a future arm64 `puc*`: the card's
  BAR is I/O space that EDK2 leaves unassigned and the kernel cannot place without extents,
  and `com` shares `cdevsw` major 8 with the PL011 console (`pluartcnattach`'s KLUDGE).
  `--nic MODEL` (`qemu`, `smoke`; `e1000`, `e1000e` or `igb`) makes the NIC on the user
  network an Intel PRO/1000 of that model, for em(4), in vio0's place on the command line
  and on its netdev: no other device moves, em0 is the only Ethernet interface and the
  kernel's network self-test configures it as it does vio0 (on arm64 it sits on `virt`'s
  PCIe bus). Not with `--vio-mq`. `smoke-em` pings QEMU's gateway through the 82574L on both
  archs and the 82540EM on amd64; QEMU's 82576 (`igb`) attaches and links up but passes no
  traffic, probably because its model writes back only advanced receive descriptors and
  em(4) programs legacy ones, as OpenBSD's does (not checked against QEMU's source).
  `--nic rtl8139` is QEMU's Realtek 8139C+ (PCI 10ec:8139 revision 0x20), which re(4)
  drives; `smoke-re` pings the gateway through it on both archs, on INTx. `--nic vmxnet3`
  is QEMU's VMware VMXNET3 (PCI 15ad:07b0), which vmx(4) drives; `smoke-vmx` pings the
  gateway through it on both archs, with 4 queues on MSI-X.
- `em(4)` (M13): `dev/pci/if_em.c` is OpenBSD's whole driver over the shared code of
  `if_em_hw.c`. The C changes `sc->hw` only under the kernel lock and reads `mac_type` and
  the registers unlocked from its MP-safe paths (the send queue, the interrupt's ring work).
  Since N7.8b em(4) and its shared code are the kernel's (`sys/kernel/dev/pci/if_em.rs`,
  `if_em_hw.rs`, `if_em_osdep.rs`, `if_em_soc.rs`, `gcu_reg.rs`, `gcu_var.rs`): `sc->hw` is a
  `Mutexed` at `IPL_NET` taken in sections, never across a barrier (docs/IDIOMS.md), the
  unlocked paths read the registers through a second `EmHw` fixed when the core is built,
  and each queue's rings are owned as re(4)'s (a `Mutexed` per ring holding its `DmaBuf`,
  its `MbufMap` slots and its indices); `## Redesign` of each file says what changed
  against LZ. `kstat(4)` is compiled out (`NKSTAT` 0) and
  its `NVLAN` blocks are in since N7.8b's F1 (vlan(4) is configured since N7.8d): em(4)
  offers `IFCAP_VLAN_HWTAGGING` as in OpenBSD's GENERIC. MSI-X stays off as in C
  (`em_enable_msix`): the 82574L and 82576 run on MSI, the 82540EM on INTx.
- `ifmedia`, `mii(4)` and `re(4)` (M13): `net/if_media.c` keeps a driver's media list
  (`struct ifmedia`, now in em, vio and re) and answers `SIOCGIFMEDIA`/`SIOCSIFMEDIA`.
  `dev/mii/` is the MII layer: `mii_attach` probes the PHY addresses through the driver's
  `mii_readreg` and attaches the PHY drivers at the `mii` attribute (locator `phy`;
  `rlphy`, `rgephy`, `ukphy` are ported). re(4) (`dev/ic/re.c` with `dev/pci/if_re_pci.c`)
  drives the Realtek 8139C+/8169/8168 family; QEMU's `rtl8139` is an 8139C+ at revision
  0x20, which `re_pci_probe` takes (`rl_pci_match` takes the RT8139 only at revision 0x10,
  so rl(4) stays deferred). As in em(4), the descriptors are read and written whole and
  volatile, and what the MP-safe send queue and interrupt share (`rl_flags`, the transmit
  producer and consumer) are atomics. Since N7.8a mii(4), its three PHYs and re(4) are the
  kernel's (`sys/kernel/dev/mii/`, `sys/kernel/dev/ic/re.rs`, `sys/kernel/dev/pci/if_re_pci.rs`):
  the core is built whole after its rings and leaked, each ring a `Mutexed` at `IPL_NET` that
  owns its descriptor memory, its maps and its indices, the registers one `Mmio` window, the
  PHY reached through the `MiiBus` the core implements; `## Redesign` of each file says what
  changed against LZ. One deviation fixes a race QEMU exposes: `re_init`
  acknowledges `RL_ISR` before it starts the simulated-moderation timer, which can expire
  into the C's later acknowledgement and leave the timer-only interrupt mask silent.
  `__STRICT_ALIGNMENT` (arm64's) is decided in `rtl81x9reg.rs`, for `RE_ETHER_ALIGN`.
- `vmx(4)` (M13): `dev/pci/if_vmx.c` and `if_vmxreg.h` whole, for QEMU's `vmxnet3`. As in
  em(4) and re(4), the descriptors are read and written whole and volatile, the shared
  structures member by member, and the transmit ring's producer and consumer (the send
  queue's and the interrupt's) are atomics; each receive ring's fill state stays under its
  mutex. QEMU offers 25 MSI-X vectors: vector 0 takes the device's events and intrmap(9)
  gives each queue its own vector on its own CPU, 4 queues with `-smp 4` on both archs
  (transmit spreads over them by flow id; QEMU receives on queue 0 only). `kstat(4)` is
  compiled out (`NKSTAT` 0), its `NVLAN` blocks stay out (vlan(4) tags in software over it
  since N7.8d, U84). Its `init` calls `intr_barrier` for each queue vector, which waits for that vector's CPU to go through the
  scheduler; so the kernel's `qemu` network self-test (`kernel::selftest::net::ping_gateway`, which
  configures the first Ethernet interface) runs after `cpu_boot_secondary_processors`, as
  OpenBSD's netstart(8) runs with every processor up.
- `disklabel(8)` and `fdisk(8)` embed their manual page in a generated `manual.c` rendered
  with mandoc(1); the userland build takes their Makefiles' own `.ifdef NOMAN` branch
  (`NOMAN_PROGRAMS` in `tools/xtask/src/userland.rs`), so the embedded page reads
  `no manual`. Only that text differs.
- `vio(4)` (M7b): `dev/pv/if_vio.c` is OpenBSD's whole driver (`vio* at virtio?`), attached
  with the NIC API of the network-interface layer (`if_attach`, `ether_ifattach`, one send
  and one receive queue). QEMU's user-mode network gives it no offloads (slirp has no
  virtio-net header), so it runs with `MRG_RXBUF`, event indexes, indirect descriptors and
  the control queue. Multi-queue (`VIRTIO_NET_F_MQ`, asked for with more than one CPU and
  four MSI-X vectors) goes through `intrmap(9)` since M13, as in C; QEMU's user network
  offers it only with `mq=on` (xtask `--vio-mq`) and with one queue pair, so the default
  boots keep virtio_pci's per-queue vectors. Not ported and reported where called:
  `ifmedia` (`net/if_media.c`: only the five media words
  of `<net/if_media.h>` it reports are here), `tcpstat`. The interrupts work on both
  machines: amd64's through MSI-X since M13 (INTx through the 8259 before),
  arm64's SPI through `ampintc`; the `selftest=vio` boot brings `vio0` up through `ifioctl`
  (the control queue's answers arrive only through the interrupt once `cold` is over),
  stops the receive tick, sends an ARP request built by hand and sees QEMU's answer reach
  `ifiq_input` through `vio_rx_intr`, where `ether_input` reports `arpinput` until netinet
  is here.
- Network interfaces (M7b): `net/if.c`, `net/ifq.c`, `net/if_ethersubr.c` and `net/if_loop.c`
  are OpenBSD's. `netlock` lives in `net/if_.rs` (as in `if.c`) and the `NET_LOCK()` family
  is `sys/systm.rs`'s functions over it; `main` runs `ifinit` and `softnet_init` (one softnet
  task queue, `NET_TASKQ` 1 without `MULTIPROCESSOR`) and attaches the pseudo-devices from
  `pdevinit[]`, which each `ioconf.rs` lists (only `loop` then, so `lo0` attaches at boot). SMR is not ported: the interface index map is
  read without a lock and replaced under its rwlock as in C, but the old map is freed at once
  (`smr_call`) and `smr_barrier` is empty, which is sound on one CPU with a kernel that is not
  preempted. `MPLS` (and, until M9+, `INET6`) and the pseudo-devices that are not
  ported (`vlan`, the kernel's since N7.8d, `bridge`, `carp`, `pf`, the kernel's since N8.7,
  `bpfilter`, `kstat`,
  `af_frame`, ...) are not configured: their code is a comment at each site. A driver embeds a `struct arpcom`
  (all-zero valid, so it fits an `M_ZERO` softc; `Rwlock`'s name became an `Option` for
  this), calls `if_attach(&ac.ac_if)` and `ether_ifattach(&ac)`, and hands received frames
  to `if_input`.
- IPv4 and routing (M7b): `net/art.c`, `net/rtable.c`, `net/route.c`, `netinet/in.c`,
  `if_ether.c` (ARP), `ip_input.c`, `ip_output.c`, `ip_icmp.c` and the checksums are OpenBSD's.
  `main` calls `rtable_init` before the pseudo-devices and `domaininit` after them, as in C;
  `domains[]` is the constant `kernel::net::domain::DOMAINS` since N9.1 (`pfkey`, `inet6`,
  `inet`, `unix`, `route`), with `inetsw[]` and `inet6sw[]` beside it (`INETSW`, `INET6SW`). At
  M7b it held `inetdomain` and `routedomain` alone and there were no sockets: a kernel caller
  of `in_control` passes a NULL socket, which counts as privileged. SMR and SRP are not ported, so routes and ART tables
  are freed at once instead of after a grace period, sound on one CPU with a kernel that is
  not preempted. At M7b the socket options waited for sockets, and most protocols were not
  configured. Since then TCP, UDP, raw IP, IGMP and IPv6 are the kernel's (N6), and so are
  IPsec, `pf` and divert (N8.7); `carp` and multicast routing are not ported. ARP's `rt_expire` 0 means
  "permanent", so an entry made while `time_uptime` is still 0 never expires and never
  re-asks; the boot ping selftest (`kernel::selftest::net`, feature `qemu`) waits for the first
  second of uptime before it configures `10.0.2.15/24` on the first Ethernet interface,
  adds the default route through `10.0.2.2` and sends an ICMP echo.
- `unported!("name")` (`sys/kern/unported.rs`) marks every call into a subsystem that is not here
  yet: it prints once per site and yields `ENOSYS`. The serial transcript of a boot is therefore an
  honest list of what the kernel skipped.
- Physical memory and the direct map (M3): on arm64 `initarm` walks the firmware's map with
  `Memreg`, the C's `memreg_*`, for the memory handed to `uvm_page_physload`; the direct map is
  `start.S`'s, extended by `LoaderArgs::direct_map`. On amd64 (N10.4.2) `init_x86_64` gives
  boot(8)'s memory map to `kernel::base::memmap`, which says what of it is used (the ISA hole, the
  low pages, what the firmware keeps and overlaps are its rules); the direct map is the kernel's
  own: `start.S` maps the first 4 GB at one of 32 random places, and `pmap_bootstrap` every other
  gigabyte that has memory, read-write and never executable. Both pmaps use that map as
  `__HAVE_PMAP_DIRECT`, and `pmap_direct_base` is its offset. amd64's `virtual_avail` starts at
  `VM_MIN_KERNEL_ADDRESS`: the direct map is never in the kernel's window. OpenBSD arm64 has
  no direct map and no `PMAP_STEAL_MEMORY` (it uses `pmap_steal_avail` and maps page by page);
  here it has both, so `uvm_pageboot_alloc` works before any `pmap_kenter_pa` exists. The
  `vm_physmem[]` half of amd64's `pmap_steal_memory` is `uvm_page_physsteal` (`uvm/uvm_page.rs`),
  shared by amd64, arm64 and the host double instead of being written three times.
- Kernel page tables (M3, part 2): both kernels keep running on the tables they started with and
  extend them. amd64's are `start.S`'s (N10.4.1), as the C's `locore0.S` makes them: `pmap_bootstrap`
  adopts the PML4 in `CR3` as `pmap_kernel()->pm_pdir`, checks that its recursive mapping, in slot
  255, is its own frame and panics if not, and counts the kernel's PTPs from `virtual_avail`;
  `pmap_alloc_level` keeps the page-table pages that are there. arm64 copies the bootloader's
  level-0 table and the level-1 table of the kernel's slot into `pmapvp0`/`pmapvp1` so the vp shadow exists,
  switches `TTBR1_EL1` to the copy and fills `MAIR_EL1` indices 2 to 4 around the bootloader's
  0 (write-back) and 1 (device); the kernel pmap is four-level where OpenBSD's is three-level,
  and `pmap_growkernel` populates the first GiB that the C's `pmap_bootstrap` pre-allocates.
  The level-2/3 tables of the kernel image and of the direct map stay those of the start on both
  archs. amd64's `pg_nx` is what `start.S` asked CPUID, which sets `EFER.NXE` by it.
  `uvm_km_init` only records the kernel map's bounds until `uvm_map.c`; `kernel::selftest::mem` (feature `qemu`) maps a page there
  at boot and `smoke` asserts `selftest: pmap kernel mapping ok` on both archs.
- Kernel allocators (M3, part 3): `km_alloc` has no `kernel_map`/`kmem_map` yet (`uvm_map.c`
  is M6), so every request is served physically contiguous through the direct map, which the C
  does only for single pages and single segments; `kmem_map` is therefore the direct map and
  `kmemusage` has one entry per loaded page frame. `pool(9)` and `malloc(9)` are ported on top
  with their locks reduced to assertion flags (M5), no sleeping (`PR_WAITOK`/`M_WAITOK` fail
  where the C would wait), no idle-page timestamps (`getnsecuptime` is in `kern_tc.c`, whose
  beerware licence needs the user's decision) and the freelist poison (`subr_poison.c`) reported
  (what M3 had; `pool(9)`'s state today is "Memory allocators under MP" above).
  `dev/rnd.rs` was a placeholder stream (SplitMix64, constant seed, NOT random) behind
  `arc4random`, which pools and `XSIMPLEQ` need for their cookies, until M16d ported `rnd.c`
  whole (the entropy pool, ChaCha20, `random_start`, `/dev/random`). The Rust `GlobalAlloc` over `malloc(9)`
  (`M_TEMP`, `M_NOWAIT`) was `kern/rust_alloc.rs`, and is `hal::mem::galloc` since N9.3; feature `alloc` is on by default. `physmem` lives in `sys/systm.rs`
  (the C defines it per arch) and `<machine/intr.h>`'s `IPL_*` are `hal::cpu::intr`'s.
- `uvmexp` is a static of atomics (exported under its C name so the amd64 interrupt stubs can
  count `V_INTR`) and the page-queue locks (`uvm_lock_pageq`, `uvm_lock_fpageq`) are no-ops
  until the pools and uvm take the mutex (M5): the boot CPU is alone. `wakeup` and `uvm_wait` report
  themselves unported, so a `UVM_PLA_WAITOK` allocation that cannot be met fails with `ENOMEM`
  instead of sleeping.
- Licences: `ddb/` and the `db_*` arch files carry the Mach licence (Carnegie Mellon);
  `dev/ic/comvar.h` and amd64 `include/bus.h` have a BSD block with the 4-clause advertising
  clause. Since 2026-10-04 every licence in the pinned OpenBSD tree is accepted (the user's rule,
  `.claude/rules/scope-and-stubs.md`). A translation is still a derivative work, so each ported
  file keeps its original licence block whatever the language; code from outside the tree needs
  the user's decision.

- The crypto framework (`sys/crypto`, M9b/M9c) is the software driver only: `crypto.c`,
  `cryptosoft.c`, `xform.c`, `criov.c` and the primitives they and WireGuard use. Since N8 the
  framework is `sys/kernel/crypto/` (N8.2) and the primitives are `sys/lib/crypto/`
  (N8.1). `cryptop_pool`
  is not ported (a request is a value, see `crypto/crypto.rs`). The IPCOMP transform
  (`CRYPTO_DEFLATE_COMP`, `comp_algo_deflate`, `xform_ipcomp.c`'s `deflate_global`) runs on
  the `libz` crate's deflate and inflate (M9+). `crypto_init` and `swcr_init`
  run in `main` after the pseudo-devices, as `init_main.c` calls them under `#ifdef CRYPTO`
  (GENERIC's `option CRYPTO`, M9b). Primitives
  whose C is public domain (`chacha_private.h`, `poly1305`, `rijndael`, `sha1`, `md5`, `cast`)
  keep their notice verbatim between the licence markers (accepted 2026-10-03).

Every file-level deviation is in that file's `//! ## Deviations` list and in `ports.toml` `notes`.

- rd(4)'s image (M8): OpenBSD links a RAMDISK kernel with an `rd_root_image[]` array that
  `rdsetroot(8)` fills with a file system image. Here the image is not in the kernel: the smokes boot a disk root (decision 57), and
  `bsd.rd` carries its miniroot as `rdsetroot` writes it. `pseudo-device rd 1` (from RAMDISK,
  not GENERIC) is in each `ioconf.rs`; without an image rd0 attaches empty. History: until
  decision 57 the image was a Limine module, `/ramdisk.ffs`, which `sys/stand` handed to
  `rd_root_image_set` before `main`.

- pf(4) (M9d): `pseudo-device pf` and `pflog` are configured as in GENERIC (`/dev/pf` is
  character major 73 on both archs, `pfattach` and `pflogattach` run from `pdevinit[]`), and
  so is `stoeplitz` (pf's state hashes, `inp_flowid`), and so are `pseudo-device pfsync` and
  `pflow` (the user's decision of 2026-10-03): `pfsyncattach` and `pflowattach` in
  `pdevinit[]`, `IPPROTO_PFSYNC` in `inetsw[]`, `net.pflow` in `net_sysctl`, the pf and IPsec
  hooks. `INET6` is configured since M9+, so pf's IPv6 and NAT64 (`af-to`, `netinet/inet_nat64.c`) paths are real.
  All of it is the kernel's since N8.7 (`sys/kernel/net/pf/`, `if_pflog.rs`, `if_pfsync.rs`,
  `if_pflow.rs`), with bpf(4)'s taps on `pflog0` and `divert-packet` to the divert sockets
  (`sys/kernel/netinet/ip_divert.rs`). The ABI structures pf shares with pfctl(8) keep the C
  layout to the byte; they are `sysdefs`'s, whose tests check their sizes and offsets against clang's.

- amd64's TSC under QEMU (the user's decision of 2026-10-04). OpenBSD registers the TSC
  timecounter only with `CPUF_CONST_TSC` and `CPUF_INVAR_TSC`, which on AMD both come from
  cpuid 0x80000007 `%edx` bit 8 (invariant TSC). QEMU's TCG never sets it (QEMU 11.1.2, Apple
  Silicon host, so TCG only):

  | `-cpu` | 0x80000007 `%edx` | cpuid(1) `CPUID_TSC` | highest leaf |
  |---|---|---|---|
  | `qemu64` | 0 | set | 0xd |
  | `qemu64,+invtsc` | 0 | set | 0xd |
  | `max,+invtsc` | 0 | set | 0xd |

  With `+invtsc` QEMU warns `TCG doesn't support requested feature:
  CPUID[eax=80000007h].EDX.invtsc [bit 8]`, so `boot.rs` keeps plain `qemu64`. TCG's TSC is
  monotonic all the same (it follows the host clock). Under feature `qemu` only,
  `tsc_identify` takes the counter for a clock whenever cpuid(1) reports `CPUID_TSC` (LZ's
  `identifycpu` set both flags; N10.4.8). The frequency is then
  unknown to CPUID (no leaf 0x15, and the P0 MSR is AMD family 17h/19h hardware), so
  `tsc_timecounter_init` takes `identifycpu`'s `cpu_freq` and recalibrates it as OpenBSD
  does (M13): `acpitimer0` attaches under acpi0 at bios0 before cpu0 does and `acpihpet0` after
  it, and each calls `cpu_recalibrate_tsc`, so `measure_tsc_freq` measures the TSC against
  acpitimer0 when cpu0 attaches and against acpihpet0 when that one does (three 100 ms rounds
  with interrupts off, at least two within 50 us). The quality
  follows the C: 2000 after a good measurement, -1000 if every round was disturbed (a busy
  host descheduling the vCPU), in which case acpihpet0 (1000) is the timecounter. When
  only the second measurement is good, the TSC was registered at -1000 before it:
  `tc_requalify` then chooses the active counter again by `tc_init`'s rule. The M11
  stand-in (quality 2000 for a TSC no reference had recalibrated, measured against the
  i8254, which under load read 1.2-1.3 GHz for ~1.0 and ran the clock 20-30 % slow) is gone;
  the invariant-TSC flags above are what remains of this deviation. Under `qemu` only,
  `calibrate_tsc_freq` prints its result (`tsc: calibrated against acpihpet0: 1000000000
  Hz`), beside `machdep.tscfreq` (`cpu_sysctl`, ported in M13); `smoke-clock`
  checks that `date` keeps the host's rate across `sleep 45`, within 2 s, on both archs.
- amd64's TSC synchronisation test with `MULTIPROCESSOR` (M11b). `cpu.c` runs `tsc.c`'s test
  against each application processor where the C does, and a failure prints the C's
  `tsc: cpu0/cpuN: sync test failed` and drops the TSC to quality -1000. The C prints nothing
  when the test passes, and nothing for the APs it skips after a failure. So under features
  `qemu` and `multiprocessor` only, `cpu_start_secondary` adds one line per AP:
  `tsc: cpu0/cpuN: sync test passed`, or `... sync test not run: <why>`
  (`tsc_report_verdict`). `smoke-mp` then expects one `tsc: cpu0/cpuN: sync test` line
  per AP, whatever the verdict. Under TCG the test passes: every vCPU reads its TSC from one
  host clock that QEMU keeps monotonic across vCPUs.
- softraid's boot keys (`sr_bootuuid`, `sr_bootkey`) had no source under Limine (M10f, history).
  OpenBSD's own loaders set them: amd64 boot(8) through `bios_bootsr`, arm64 efiboot through
  the `openbsd,sr-bootuuid` and `openbsd,sr-bootkey` properties. Here they stay zero
  (comments mark both `machdep.rs` sites; efiboot's softraid feature is not ported), so no
  crypto volume is unlocked at boot. It is unlocked afterwards with `bioctl -c C -p <passfile> -l <chunk>`.
- Frame buffer (M13, the video console's first step). OpenBSD's loaders hand
  the kernel the UEFI GOP frame buffer: amd64 boot(8)/efiboot in `bios_efiinfo`'s `fb_*`
  fields (`BOOTARG_EFIINFO`), arm64 efiboot as a `simple-framebuffer` node `framebuffer`
  under `/chosen` (`efi_framebuffer()`). The kernel reads what efiboot writes, so `simplefb`
  and `mainbus_attach_framebuffer` are ported unchanged; QEMU's `virt` tree, as EDK2 passes
  it on, has no frame buffer node of its own (`ramfb` is set up through fw_cfg). The display
  QEMU gives the GOP: q35's standard VGA on amd64 (present even with `-display none`;
  1280x800 under OVMF), `-device ramfb` on arm64 (800x600 under ArmVirtQemu). `xtask`'s `--fb`
  adds it, `--screenshot-after` checks a QEMU `screendump` against the kernel's
  `selftest=fb` (`smoke-fb`). Under feature `qemu` the drivers also hand their
  `wsdisplay` attach arguments to that self-test. History: under Limine the boot glue turned
  Limine's framebuffer response into `BootInfo::framebuffer` and `sys/stand/fdtfb.rs` built
  the node efiboot adds (decision 57 deleted both, and the `bsd: framebuffer 800x600, 32 bpp`
  line only that entry printed).
- The console is the screen or the serial line, as the loader says (M13, N7.9ac0, N10.6.2), chosen as
  OpenBSD chooses it. On amd64 `cninit` asks the two entries of `constab[]`: wscons's (`ws_constab`,
  `base/amd64/wscons_machdep.rs`, `CN_MIDPRI`) and com(4)'s (`com_constab`, `CN_HIGHPRI` when boot(8)
  says `set tty com0` and the port is there). On arm64 `consinit` takes the frame buffer only when
  `/chosen`'s `stdout-path` names it (`set tty fb0`). With a serial console, which nearly every smoke
  has because it reads the line, `wsdisplay0 at efifb0 mux 1` (or `at simplefb0`) attaches without
  `: console`, makes its six screens (`ttyC0`..`ttyC5`), and the kernel's messages do not appear on
  it: `just smoke-wscons` writes to `/dev/ttyC0` and checks the screendump (`--screen-text`, with the
  grid `selftest=wscons` prints). With the screen as the console `just smoke-fbcons`
  reads the picture (`--screen-expect`) and types on the keyboard, on both machines.
- The screen is drawn on twice mapped (N10.6.2). amd64 prints its first line before there is a pmap,
  so `hal`'s `map_early` gives the screen a slot of the top-level page table, which every address
  space has and nothing takes away; the driver's attach maps it again, and from then on every line
  goes through the second mapping, `wsdisplay`'s one console configuration. arm64 maps both with
  `km::map_device`. The two mappings have one memory type: whoever changes it changes both.
- vga(4) under UEFI (M13). `vga0 at isa?`, `vga* at pci?` and `wsdisplay0 at vga? console 1`
  are in amd64's ioconf, as in GENERIC (arm64's GENERIC has no vga). On the smokes' q35 with
  OVMF the std VGA is in the graphics mode OVMF set for the GOP: its I/O and memory decoding
  are on (command register 0x7), but the legacy text memory at 0xb8000 reads back 0xffff, so
  `vga_common_probe` fails at both buses and the device stays "not configured", which is what
  an OpenBSD 8.0 snapshot prints on the same machine (`just diff-openbsd`'s VM: `"Bochs VGA"
  rev 0x02 at pci0 dev 1 function 0 not configured`, no vga line, `efifb0` takes the
  display); `smoke-vga` checks it. Text mode would need a BIOS boot (SeaBIOS), which EmiBSD
  does not have. The probe maps the ISA hole: a loader's direct map covers
  only its memory map's regions and leaves the VGA window out, so amd64's `bus_space_map`
  takes the hole shortcut (`atdevbase`, which `locore0.S` maps after a boot by boot(8)) only
  for pages that are mapped there and maps the others like any device memory. Without the
  `ioport_ex` extent a second probe of claimed ports does not fail: where a PCI VGA does
  attach, `vga0 at isa?` would attach too (OpenBSD's ISA probe fails there).
- smmu(4) on an SMMUv3 without EL2 support (`SMMU_IDR0.Hyp` clear, QEMU's
  `virt,iommu=smmuv3`) uses the non-secure EL1 regime: `STRW` NS-EL1, no `CR2.E2H`, and
  `TLBI_NH_ASID`/`TLBI_NH_VA` instead of `TLBI_EL2_*`, the forms `smmu.c` keeps commented
  out; with `Hyp` set the C's EL2 forms stay (M16f; `v3.sc_has_hyp` is not in the C). QEMU
  ignores the EL2 invalidations, so a map's IOTLB entries outlived its unload and the next
  load of the same IOVA read the old pages: the NVMe root's disklabel came back wrong.

## Testing architecture

See `.claude/rules/testing.md`. Host tests exist because of `sys/hal/arch/host`. QEMU smoke tests exist
because `custom_test_frameworks` is unstable. Reference-backed tests exist because constants copied
by hand drift.

Two-machine tests (the M9b/M9c tunnels) are `cargo xtask smoke2` (`tools/xtask/src/twovm.rs`):
two QEMUs of one arch run at once, each with its own image and EDK2 variable store, each
driven by its own `send-after`/`expect` script; the run passes when both are done. The second
virtio-net NIC of each VM (`vio1`) is on QEMU's `dgram` netdev, a pair of UDP sockets on
localhost: unlike `socket,mcast=` it does not depend on the host's multicast routing, and
unlike `socket,listen=`/`connect=` neither VM has to start first. No kernel change is needed:
`vio* at virtio?` already attaches a second device on both archs. One harness detail follows
from the kernel finding virtio-mmio slots bottom up while QEMU `virt` hands them out top down:
on arm64 the link NIC is added to QEMU's command line before the user-mode one, so that
`vio0` is still the user-mode NIC. `just smoke-link` is the first user, and is part of
`smoke`.

QEMU's command line makes EDK2 boot the boot image at once: the boot image's device has
`bootindex=0` (QEMU's `bootorder` fw_cfg file puts it first in the firmware's `BootOrder`, so
the blank persistent disk is no longer tried first: `BdsDxe: failed to load Boot0001 "UEFI
Misc Device"`), and `-boot menu=on,splash-time=0` sets the boot manager's timeout to 0 through
`etc/boot-menu-wait`. ArmVirtQemu otherwise waits its platform default: about 5 s of every
arm64 boot (firmware start to `BdsDxe: starting` went from 5.5 s to 0.5 s). OVMF's default is
already 0, so amd64 boots gain nothing measurable there.

### Host tests of arch code

arm64's machine code in `kernel` (`sys/kernel/{base,dev,ddb}/arm64/`) is compiled on an arm64
Mac too, so its tests run; `sys/hal/arch/arm64` is compiled for the bare target only (its pure
parts apart, as the pmap's `layout`), so the tests in its other files do not run under
`just test`. Where an arch file holds plain logic worth
testing that has no machine-independent home in OpenBSD, the host double compiles that file
for its tests (M16e: amd64's `bios.c`, the SMBIOS structure-table walk and its strings, which
OpenBSD writes again in arm64's `dev/smbios.c`): `sys/arch/host/mod.rs` has a `#[cfg(test)]`
module whose `#[path]` is `../amd64`, holding the file and the self-contained headers it reads
in their own layout (`include/biosvar.rs`, `include/smbiosvar.rs`, `amd64/bios.rs`), so the
file reaches its headers by relative paths (`super::super::include`) in both builds. What
reaches the machine (bios0's attach, its mappings, `bios_efiinfo`) is `#[cfg(target_os =
"none")]` in the file. This adds no logic to the host double, which only names the files.
`hal` does the same since N3.1: `sys/hal/arch/host/mod.rs` compiles, for their tests, each
arch's `include/param.rs`, `include/pte.rs`, `include/vmparam.rs` and the pure constants of
its pmap (`pmap/layout.rs`) in their own layout (`#[path = "../amd64"]`, `"../arm64"`).
One arm64 file is compiled into every host build, not for its tests alone: `gpr.rs`
(N7.abi2, decision 53), the names of the general registers, `hal::arch::host::gpr` by
`#[path = "../arm64/gpr.rs"]`: `abi::arch::arm64`'s convention runs in `abi`'s host tests
over the host double's `UserRegs`, which must name the same registers; it holds an enum and
its index, no logic. amd64's names join at N10.

### Parallel smokes

`just smoke` (and so `just ci`) runs its recipes several at a time, four by default, since a
sequential run had grown to about 35 minutes of boots under TCG. Decided on 2026-10-04 (the
user's plan). The shape is one build phase, then one run phase:

- `smoke-build` builds everything a recipe boots, once and in order: the MULTIPROCESSOR
  kernels with `--features qemu` (`smoke-up` boots them too, with `-smp 1`, since decision
  40), the init stand-ins, the media kernels and cd80.iso. No recipe builds while others boot.
- `cargo xtask smoke-all -j N` (`tools/xtask/src/smokeall.rs`) runs each recipe of the
  justfile's `smokes` list as `just --no-deps <recipe>`, N at a time, longest first by the
  time each took last. A recipe runs exactly as `just <recipe>` would, with the same
  expectations; `just <recipe>` alone still builds what it needs and runs in `target/`.
- Every recipe gets a run directory, `target/smoke/<recipe>/` (`EMIBSD_RUN_DIR`, read by
  `boot::run_dir`): its boot images, EDK2 variable stores and persistent disks are there, so
  no two recipes write the same file (QEMU's image locking would refuse the second writer,
  and `smoke-disk` and `smoke-ufsopts` both format `sd0`). The disks persist between runs as
  `target/disk-*.img` do; the boot images and variable stores of a passed recipe are deleted.
  Its output goes to `log` there: one line is printed per recipe as it ends, and the whole log
  of every failed recipe after the last one; the command fails if any recipe failed.
- The other shared resources were already per run: `smoke2`'s link is a pair of free UDP
  ports asked of the system (asked again, up to three times, if QEMU finds one taken in
  between); the HTTPS test servers' ports (8443-8445) are fixed, but only `smoke-https` uses
  them, and a server waits for a port another run holds (another worktree's `just ci`).
- Time limits (180 s per boot, or a recipe's `--timeout`) are multiplied by
  `EMIBSD_TIMEOUT_SCALE`, which `smoke-all` sets to N/2 rounded up (2 for N = 4): the VMs
  share the host's cores, and the limits are there to catch hangs. No expectation changes.
- A watchdog outside each recipe (the user's decision of 2026-10-09). The limits above live
  inside the recipe's xtask process, so a process that hangs before it gets to them is stopped
  by nothing: in one `ci-full` run an `xtask smoke` of `smoke-softraid` sat in macOS's dynamic
  loader (`_dyld_start`, before `main`, so QEMU never started) for 2 h 30 min while
  `smoke-all` waited and the log stayed still. Now `smoke-all` polls every recipe once a
  second and stops it when it runs longer than its limit, or when its log has not grown for
  ten minutes. The limit is the sum of the recipe's boot limits, read from
  `just --no-deps --dry-run <recipe>` (180 s per `xtask smoke`, a `smoke2`'s `--timeout`; an
  hour when none shows), times the scale, plus five minutes for what runs between boots;
  `smoke-boot`'s 16 boots give 101 min at N = 4, `smoke-ntfs`'s one boot 11 min. The log's
  first line says both. For the still-log rule a waiting boot prints
  `xtask: <arch>: still running after Ns, B serial bytes` once a minute (`boot::Heartbeat`,
  also in `smoke2` and in the serial VMs of `install` and `diff-openbsd`), since a boot
  otherwise prints nothing until it ends. Stopping a recipe SIGKILLs its whole process tree,
  read from `ps` and killed parents first (`just`, its shell, `cargo`, xtask, QEMU, swtpm), not
  a process group: in a group of its own a recipe would no longer get the terminal's Ctrl-C.
  The cause goes at the end of the log, with what `ps` showed of each process of the tree just
  before (state, CPU, wait channel, command), the recipe is reported `TIMEOUT` (a failure, its log
  printed with the others'), the other recipes go on, and `smoke-all` exits non-zero.
- The architectures (decision 44, 2026-10-18; N4.0): `EMIBSD_ARCHS` (default `arm64`) names
  the archs booted. `xtask smoke` and `smoke2` of a disabled arch print one line, `smoke:
  amd64 SKIPPED (decision 44): EMIBSD_ARCHS=unset`, and exit 0 before they look at a kernel or
  an image; the recipes and their amd64 expectations stay as they are. `smoke-all` counts
  those lines in each recipe's log (`[N skipped]` beside the firmware-retry note); a recipe
  that passed with no boot run is reported `SKIPPED` and is not counted as passed, and the
  last line reads `P of T passed, S skipped (decision 44), B boot(s) skipped in ...`, the
  skipped recipes named like the failed ones. The exit status is unchanged: only failures
  fail. The watchdog's limit still counts the skipped boots of a recipe (a larger limit,
  harmless). N10 runs with `EMIBSD_ARCHS=amd64,arm64`, which gives today's commands back.

`JOBS=N just smoke` (or `just jobs=N smoke`, or `JOBS=N just ci`) picks another N; `JOBS=1`
runs the recipes one after the other, still each in its own directory.

How many processors the VMs get (the user's decision of 2026-10-07, replacing the `-smp 4`
of every recipe decided on 2026-10-03 for M11):

- Every recipe boots the MULTIPROCESSOR kernel with the justfile's `smp`, `-smp 2` by
  default. `ncpu` comes from `EMIBSD_NCPU` (2 or 4; anything else stops `just` with an
  error) and is exported, because `smoke-all` runs each recipe as a new `just --no-deps`
  process: an environment variable reaches it, a `just ncpu=4` override on the command line
  alone would not (the export carries it). Expectations that name the count follow `ncpu`:
  `aps` (the application processors, also the last CPU's number) in `smoke-efiboot`,
  `smoke-acpi` and `smoke-ddbmp`, whose `machine ddbcpu` walk and `cpuinfo` lines depend on
  it. The install recipes (`smoke-install-*`) follow `smp` too.
- The `smp4` group stays on `-smp 4` whatever `ncpu` says, to stress MP: `smoke-mp`
  (mpstress, the kthread ping-pong, the vio multiqueue boot), `smoke-vmx` and `smoke-net-mp`
  (multi-queue and softnet networking; the latter's `-smp 8` boot stays) and
  `smoke-softraid` (the disk smoke under load). `diff-openbsd` also keeps four processors,
  the configuration its expected differences were recorded with. `smoke-up` stays the one
  single-processor boot, of the same MP kernel with `-smp 1` since decision 40.
- `just ci-full` runs `EMIBSD_NCPU=4 just ci`: every recipe on four processors, as before
  2026-10-07. Then, still on four, the installer end to end on both archs (the user's
  decision of 2026-10-07): `smoke-install-<arch>` and `smoke-install-boot-<arch>` for amd64,
  arm64 and arm64 on ACPI, which make the install media from the tree (so `just comp` must
  have run), so every milestone close regenerates and checks the installer. Mandatory before
  a milestone is marked met; its result goes in the closing commit.
- Why two is enough by default: every MP bug found until then needs only two CPUs (one
  CPU sleeping in vio_ctrl_submit while the interrupt lands on another; one SMR reader and
  one freer in art, rtable, bpf and pfsync; soreceive's sender and receiver; the consfile tty
  race; QEMU's lost `sev` on arm64 with any MTTCG of two or more vCPUs; vmx's intr_barrier on
  an AP that is not running yet, which intrmap reaches with `-smp 2` too). Fewer CPUs make
  them rarer, not impossible, hence `ci-full` before every milestone close.

### diff-openbsd

`just diff-openbsd` (`cargo xtask diff-openbsd`, `tools/xtask/src/diffopenbsd.rs`, M12+) runs
the same scenarios on EmiBSD and on a real OpenBSD and compares them step by step. The smokes
check that EmiBSD does what we expect; this checks that it does what OpenBSD does.

- **The OpenBSD VM** (the user's decision of 2026-10-05): the official -current snapshot
  nearest the pin, amd64 and arm64. The mirrors keep only the latest snapshot; the one used
  was built a day (amd64, 2026-10-03) and two days (arm64, 2026-10-04) after the pin.
  `tools/xtask/openbsd-snapshot.toml` records the mirror, the build dates and two SHA256s per
  arch: the snapshot's own `SHA256` file, and `install80.img` as that file lists it. `fetch`
  downloads the image once into `target/openbsd/<arch>/` and refuses it unless both match.
  Once the mirror moves on, a fresh clone cannot fetch it: copy `target/openbsd/` from a
  machine that has it, or record a new snapshot (the user's decision).
- **Install**: autoinstall(8), headless. The image boots under EDK2 (on amd64 `set tty com0`
  is typed at efiboot's `boot>`); the installer is told `A` and given
  `http://10.0.2.2:<port>/install.conf` (`tools/xtask/diff-openbsd/install.conf`), served by
  a small HTTP/1.0 file server of xtask (`diffopenbsd/http.rs`) with a disklabel template
  (`/` and swap). Sets: `bsd*`, `base`, `comp`. The image's set directory has no
  `SHA256.sig`, so the installer is told to go on without it: the whole image was checked on
  the host. The installer gets two processors (it offers `bsd.mp` only on a multiprocessor).
  A first boot, without network (`restrict=on`, so rc.firsttime's fw_update and syspatch
  reach nothing), sets `library_aslr=NO` and removes `/usr/share/relink/kernel`, so later
  boots do not relink, and halts. The disk is kept with an `installed` marker.
- **A run**: EmiBSD (the smokes' MP kernel and ramdisk, `--smp 4`) and OpenBSD (the installed
  disk under `-snapshot`, never changed) boot side by side, each with a blank 64 MiB scratch
  disk (`sd0` on EmiBSD, `sd1` on OpenBSD; `$D` in the scripts). Both log in as root on the
  serial console and fetch each set's script and the test program with ftp(1) from the HTTP
  server. Each script runs every step between `@@B <k>` and `@@E <k> <status>` markers.
- **Scenarios** (`tools/xtask/diff-openbsd/*.scn`, format in `diffopenbsd/scenario.rs`): one
  shell line per step, `$` compares output and status, `?` the status, `!` nothing. `setup`
  partitions, labels, formats and mounts the scratch disk; `syscalls` runs `tools/difftest`
  (ISC, our own: 291 probes printing return values and errno names, inode numbers as labels)
  one section per step; `fs` uses OpenBSD's own utilities, built into the ramdisk for
  it (cp, ln, mv, rm, rmdir, readlink, stat, touch, wc). The same static difftest binary runs
  on both systems.
- **Normalized**: host names, the scratch disk's name, `prog[pid]`, tabs (expanded on both),
  and, where a step asks, ls dates, inode numbers, or all numbers.
- **Expected differences** (`tools/xtask/diff-openbsd/expected.toml`): each with the step id,
  its command and a reason. Any other difference fails, and so does an entry that no longer
  differs. An entry covers a whole step, so a step that hits an unported part stays alone.
- **Environment, not kernel**: the two root file systems differ (the ramdisk has no
  `/usr/mdec/mbr`, its own `/etc/fstab`, `/etc/group` and gettytab, and no root `.profile`
  running tset(1)). The scenarios avoid or normalize those, and each place says why.

First results (2026-10-05): one stale stub fixed (`amap_copy` chunking, `uvm_amap.c` now
ported); five expected differences on both archs: fifofs, `exec_script.c`, file `mmap`, core
dumps (all visible EmiBSD stubs) and `kern.ostype` (branding). Since M14 `exec_script.c` and
file `mmap` are ported, so their two entries are gone: three expected differences remain
(fifofs, core dumps, branding). Core dumps are written since N8.9d, so the second is gone, and
two steps of `syscalls/coreids` take its place, one for each bug of OpenBSD's core dumps that is
fixed here and shows there (OPENBSD_BUGS, rows 806 and 807): four expected differences.

Timings on the M-series Mac with the other milestone agents running: download about 1 minute
for both images (1.5 GB); install and first boot 272 s (amd64) and 426 s (arm64), once. A run
after that: about 35 to 65 s for amd64 and 80 s for arm64, image build included. It stays
**beside `just ci`**, a documented recipe, not part of it: the first run needs the network and
a snapshot that the mirrors drop within days, so `ci` could not stay reproducible on a fresh
clone; and it adds no build step `ci` does not already do. `testing.md` says when to run it.

Three recipes put an EmiBSD and that snapshot on one wire (`just interop-openbsd`, N8.7,
decided 2026-12-23, D5 of BRIEF-N8.7-TESTS): `cargo xtask smoke2 --b-openbsd` boots our image as VM A and
the installed disk, under `-snapshot`, as VM B on `smoke2`'s private link, and it neither
fetches nor installs; B's `vio0` is restricted (`restrict=on`), since all it takes goes over the
console and the link (`diff-openbsd`'s own VM is not). `interop-pfsync` has each VM own states and send them to the other,
`interop-esp` runs IPsec's transforms both ways and `interop-wg` a handshake begun by each.
What differs from two OpenBSDs is asserted by a marker of its own in the recipe, never
tolerated: no scenario file and no `expected.toml` entry. They stay beside `ci`, outside
`smokes`, for the same reason as `diff-openbsd`, and run where it runs.

### bench

`just bench` (`cargo xtask bench`, `tools/xtask/src/bench.rs`, N3) measures EmiBSD against
OpenBSD 8.0 on the same emulated machine, so that a redesign of a hot path (N3's uvm and pmap:
page faults, fork, exec, mmap) has a before and an after. PHASE2's goal 3 ("measured
improvements only") rests on it; a milestone close that moved a number carries `Bench:`
trailers (`git-commits.md`), printed by `cargo xtask bench compare BEFORE AFTER`.

- **Two systems, one machine.** Per arch, EmiBSD (the smokes' MP kernel, a debug build at
  `opt-level = 1`, with the ramdisk) and `diff-openbsd`'s installed snapshot (under
  `-snapshot`, never installed or downloaded by `bench`) boot on `diff-openbsd`'s QEMU
  configuration: four processors, the same CPU model, firmware, virtio disks and NICs, and
  the same memory (`boot::VM_MEMORY`, 512 MiB; `diff-openbsd` gives OpenBSD 1 GiB, which a
  ratio cannot have). They boot one after the other, never side by side, so neither steals the
  host's cores from the other, and the order alternates from run to run, so a drift of the
  host's speed falls on both. Ten runs each.
- **What is measured.** `boot`: QEMU's start to the first `login:` (firmware and boot loader
  included: OpenBSD's efiboot waits at `boot>`; the EmiBSD side boots the same way since decision 57). `tools/bench` (ISC, ours,
  one static binary for both, in the ramdisk as `difftest` is and fetched by OpenBSD over
  `diff-openbsd`'s HTTP server) prints ns per op of `pagefault` (the first touch of a page of
  a fresh anonymous mapping), `forkexit`, `forkexec` (the program executes itself as a
  trivial `true`: the ramdisk has no true(1) and OpenBSD's is dynamic), `pipe` (a one-byte
  round trip between two processes) and `fileread` (64 KiB reads of a 256 MiB file on a
  fresh 384 MiB scratch disk, FFS, mounted again after the file is written, so it is read
  cold through vioblk). Each boot runs the program twice: a warm-up pass, checked and
  discarded, then, with the scratch disk mounted again, the recorded one. After both, so that
  they stay as they were, a second group of five (`bench more`, N9.16), also a warm-up pass and
  a recorded one: `munmap`, `mprotect` and `mlock` with munlock, ns per call over 1,024 touched
  pages in as many map entries (the layout of the host rows `munmap.1024`, `mprotect.1024` and
  `mlock-munlock.1024`, over the real pmap instead of the host's double), `readdir`, one pass
  over a cached directory of 500 files, and `sockpair`, a one-byte round trip between two
  processes; `--more-only` measures these and `boot` alone. `tcpbench`:
  `smoke-tcpbench`'s two VMs on `smoke2`'s private link, for each system, pf disabled on both,
  a 2 s run retried until the server answers, one 10 s run as a warm-up, discarded, and then
  ten 10 s runs in the same boot (Mbps, tcpbench(1)'s average).
- **Warm-up and sizes** (the user's decision of 2026-10-17, after the first baseline): five
  runs of one pass each left six of fourteen spreads above 15 %, most from one sample, the
  first after boot (the first tcpbench run, arm64's first `forkexit`). So a pass is discarded
  per boot, and the noisiest measurements do more work per sample: `forkexit` 500 -> 2,000
  ops, `forkexec` 200 -> 800, the file 64 -> 256 MiB.
- **Ten runs, the worst left out** (the user's decision of 2026-10-17, after the second
  baseline): with five runs one disturbed boot set the max-min spread on amd64 (EmiBSD's
  first run once, OpenBSD's second the next time, on whichever side). So each side boots ten
  times and, per measurement, its worst sample (the slowest for times, the lowest for Mbps)
  is left out of the statistics; the 15 % limit stays.
- **Why ratios.** Under TCG (amd64 always on this Mac, arm64 too: no hvf) an absolute number
  says how fast QEMU translates, not how fast the kernel is; the same emulation running both
  kernels cancels that out to first order, as TRACTOR reports a translation's overhead against
  the C it came from. The ratio is EmiBSD's median over OpenBSD's: below 1 is faster for times,
  above 1 for Mbps. It is only indicative of real hardware (M17), and EmiBSD's side is a debug
  kernel against OpenBSD's release one.
- **Spread.** Each side's spread is `(max - min) / median` over the nine samples it keeps
  of its ten runs, and its median is theirs. A ratio is printed
  only when both are at most 15 %; otherwise the table says `spread` and the report gives the
  numbers. The limit is not tuned to make a run pass: a measurement that stays above it is
  reported as it is, and the cause found.
- **Report.** A table per arch on stdout and in `<run dir>/<arch>/report.txt`, and
  `<run dir>/<arch>/report.toml` (`schema = 1`): the kernel's commit, whether `sys/` was
  clean, its SHA-256, the QEMU command lines, the date, the configuration and the method
  (`reps`, `discard_worst`), and every raw sample, all ten, with the index of the discarded one
  (`emibsd_discarded`, `openbsd_discarded`) and each side's median, minimum, maximum and spread
  over the others; the table lists the discarded samples. `compare` reads two of them,
  refuses two of different methods (runs, `discard_worst`, the file's size, tcpbench's
  length), and prints a `Bench: <measurement>-<arch> <before> -> <after> <unit>` line for each
  EmiBSD median that moved by more than the larger spread of the two, and why not for the
  others.
- **Host diagnostic.** Around every run of each side (tcpbench's runs too) the host's
  one-minute load average at the start and the end and its five busiest processes but QEMU
  are printed and kept in `report.toml` (`[[host]]`), so a sample can be read against the
  host: a debugger traced a step in amd64's `pipe` and `fileread` to host contention (VS
  Code's cpptools bursts, macOS's idle-time daemons). It changes no sample, rule or limit.
- **Where it runs.** Beside `just ci`, not in it, like `diff-openbsd`: under the machine lock,
  with nothing else running on the Mac (a concurrent build moves every number). The baseline
  and each milestone's after go in that milestone's section of `docs/JOURNAL.md`.
- **The release diagnostic** (decision 42, the user's of 2026-10-18). `just bench-release`
  (`cargo xtask bench --profile release`) builds the kernel alone in Cargo.toml's
  `[profile.release]` (LTO, one codegen unit, symbols kept, `panic = "abort"`) and boots
  `target/<triple>/release/bsd` in place of the debug kernel (the ABI linked in); init and the
  ramdisk are the files `just bench` boots (debug), so only the kernel's profile differs. The
  method is the same (ten runs, the worst left out, the 15 % limit, the warm-up, the host
  diagnostic); `report.toml` records `profile = "release"` (a report without the key is a
  debug one, so the debug reports are written as before and stay readable), the table's
  first line names it, and `compare` reads two release reports as two debug ones and says so
  first when the two differ in profile. It tells how much of a ratio is the debug build's
  rather than the design's; it never replaces the baseline, which stays the debug kernel's.
  Its reports go to `target/bench-release/<arch>/` unless `EMIBSD_RUN_DIR` says otherwise.
- **Host microbenchmarks** (decision 42, phase 1; decision 43 runs them per slice).
  `sys/kernel/benches/vm.rs`, a `harness = false` bench target of `kernel` (feature
  `doubles`, an `[[extra]]` of `lineage.toml`, never a kernel image), drives the real
  `kernel::vm` code over `kernel::testutil`'s doubles, with recycling pool(9) and malloc(9)
  doubles of its own: the anonymous and lower faults, fork, exit, exec, map/unmap and the
  primitives (a `PoolArc` clone, the map lock, a page allocation), ns per op, seven
  repetitions of about 300 ms, median and spread. `cargo build -p kernel --features doubles
  --bench vm --profile dev` (the kernel's `opt-level = 1`) and `--release`; the binary takes
  bench names, `list`, or `--profile NAME SECS` for a profiler. What it cannot see: the real
  pmaps (the host pmap is a `BTreeMap`), TLB shootdowns, the trap and syscall entry, the
  page contents and TCG's costs; so it attributes and compares, and `just bench` stays the
  measurement of record.
