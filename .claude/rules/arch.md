---
paths:
  - "sys/hal/arch/**"
  - "sys/kernel/base/arm64/**"
  - "sys/kernel/dev/arm64/**"
  - "sys/kernel/ddb/arm64/**"
  - "sys/bsd/arch/**"
---

# Architecture code

- A machine is one directory of `hal` and three of the kernel; there is no machine contract since
  N9.12 (docs/ARCHITECTURE.md, "The machine"). `sys/hal/arch/<arch>/` has the assembly, the
  registers and everything that needs `unsafe`. `sys/kernel/base/<arch>/` has `machdep.c` and
  boot(9), `sys/kernel/dev/<arch>/` the machine's devices, `autoconf`, `cpu`, `intr` and the
  tables of `conf.c` and config(8), `sys/kernel/ddb/<arch>/` the debugger's half. A file of
  `sys/kernel/dev/` may not name `hal::arch`, `hal::boot` or `hal::vm` (`hal-check` D2): what
  needs them goes in `base/<arch>/`.
- Generic code names the function, as the C does: `hal`'s own modules (`hal::cpu`,
  `hal::vm::pmap`, `hal::cpu::intr`, `hal::user`, ...), the constants of
  `hal::arch::current::{param, vmparam}`, and the kernel's machine modules. It never names
  `hal::arch::arm64` or `hal::arch::amd64`.
- Nothing generic lives in a machine's directory. If two archs would write the same code, it
  belongs in the generic module. Where the machines differ, one generic function holds the choice
  by `target_arch`, with an empty body where a machine has nothing to do, and its callers do not
  choose. Another machine writes the same names in its own directories; a missing one does not
  compile. amd64's are N10's (decision 44); a new function is still designed for both.
- `include/` (`sys/hal/arch/<arch>/include/`) holds constants, `#[repr(C)]` hardware structs and
  `#[inline]` register accessors, under OpenBSD's header names: `param`, `vmparam`, `frame`,
  `pte`, `pcb`. Never state. State lives in `machdep`/`cpu` modules. The linker script is
  `sys/hal/arch/arm64/kernel.ld`, beside the assembly whose labels it orders.
- The boot entry is `hal`'s since N9.10: `sys/hal/arch/arm64/start.S` (`_start`, the page tables,
  the first stack), then `boot.rs`'s `boot_landing`, which calls the image's `kernel_start` by
  name (`boot-and-link.md`); that calls `kernel::base::arm64::machdep::initarm` with the
  `LoaderArgs`, which it consumes.
- `asm!`/`global_asm!` only under `sys/hal/arch/` and `sys/boot/<arch>/`. Every `asm!` has
  justified `options(...)` (`nomem`, `nostack`, `preserves_flags` only when true) and a
  `// SAFETY:`. amd64 uses Intel syntax (the
  Rust default). Whole-file assembly stays a real `.S` file next to the Rust and is pulled in with
  `global_asm!(include_str!("locore.S"))`, so it can be diffed against OpenBSD's.
- Interrupt and exception entry stubs are assembly (like OpenBSD's `vector.S`/`exception.S`), not
  `extern "x86-interrupt"` (unstable).
- `sys/hal/arch/host/` is a test double (its fake pmap is a `BTreeMap`, `pmap.rs`);
  `sys/bsd/arch/host/` is the console of `bsd`'s host tests, until N9.15. They must not grow
  logic. If a test needs behaviour, the behaviour belongs in generic code. The kernel's machine
  directories are compiled on an arm64 Mac too, so their tests run there: what decides goes
  there, not in `hal`.
- Targets: arm64 is `aarch64-emibsd-none-softfloat`, DevTools' name for upstream's
  `aarch64-unknown-none-softfloat` (decision 49); amd64 stays `x86_64-unknown-none` in the
  frozen tree and becomes `x86_64-emibsd-none-softfloat` at N10. No FP/SIMD in kernel code:
  the softfloat target enforces it on arm64, the `none` target on amd64.
- Hardware addresses and IRQ numbers come from firmware (ACPI, DTB). A hardcoded address is a
  bootstrap shortcut and carries a `// TODO(Mn):` naming the milestone that removes it.
