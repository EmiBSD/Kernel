---
name: debugger-ddb-arm64-mp
description: debugger lessons: ddb, arm64 MP/IPI/GIC, traps, CPU features (SVE, BTI)
metadata:
  type: project
---

# debugger: ddb, arm64 MP/IPI/GIC, traps, CPU features (SVE, BTI)

One line per lesson, appended at the end (moved here from MEMORY.md on 2026-12-20, when the index passed its read limit).

- arm64 SVE CPUs (QEMU `-cpu neoverse-n2`, `max`): "FP exception in kernel", esr 0x1fe00000 (EC 0x07) at cpu_init's `msr ZCR_EL1` is OpenBSD's own bug (2026-11-16): cpu_init opens only CPACR.ZEN, but efi0 attaches before cpu0 and efi_leave's fpu_kernel_exit left FPEN trapped (APs set it in cpu_hatch); real OpenBSD 8.0 faults the same way. LZ and Kernel inherit it unchanged; fixing it is the user's decision.
- `EMIBSD_CPU=<model>` picks the arm64 `-cpu` of smokes, and (debug/sve-fault, if merged) of `diff-openbsd probe`. A model that boots OpenBSD's real userland can still hang the test init at its `signals` step (neoverse-n2, with sve=off too); that is not SVE.
- Bisecting a CPU feature: `EMIBSD_CPU=neoverse-n2,sve=off` (QEMU property syntax) against the plain model separates SVE from BTI, PAC and MTE in one boot each; a temporary kprintf of CPACR_EL1 at the faulting site settles a trap-enable question.
- smoke-ddbmp `machine ddbcpu 0` hang (2026-11-28, pre-existing, 2/600 at base and tip with 10 boots in parallel, 0/30 alone): CPU0 ran softclock at the timer IRQ's tail with PSTATE.I masked (the C's arm_do_pending_intr restores the dispatch's masked state) and spun on the kernel lock CPU1 holds in ddb (sysctl_vslock), so ARM_IPI_DDB never landed; fixed by running tail soft interrupts unmasked (hal::cpu::intr::do_pending_intr_in_irq).
- Hang-in-ddb trick: a temporary dump from the waiting CPU's spin in db_enter_ddb after ~400M loops (each CPU's ci_ddb_paused, cpl, idepth, spinning, kernel-lock depth via a temp hal accessor, the IPI reason word) names the stuck CPU's state in the failing boot; reverted after.
- QEMU's GICv2 (virt, cortex-a72) reads every SGI priority back as 0x00 whatever ampintc writes (0xF0 for IPL_IPI), so an IPI is masked only at IPL_HIGH (PMR 0) or with PSTATE.I set.
- smoke-ddbmp's second, rarer failure (1 in ~1400): a CPU re-enters ddb by itself after `continue` ("Stopped at ...Debugger::enter+0x8"): db_stopcpu sent a second ARM_IPI_DDB while the target was SHOULDSTOP (its first IPI's reasons already swapped), the C's race too; reported, not fixed.
- QEMU virt + EDK2 leaves GICC_BPR = 7 (no preemption) on the boot CPU and 0 on the others; ampintc, as OpenBSD's C, never writes ICPBPR (agintc writes ICC_BPR1 = 0): on GICv2 an IPI cannot preempt an active device interrupt on CPU0, so a non-MPSAFE handler spinning for the kernel lock a ddb CPU holds never stops (`machine startcpu 0` then `ddbcpu 0`, 2026-11-28); BPR 0 fixed it 15/15 in an experiment, left to the user.
- The ddb MP code (sys/bsd/arch/arm64/arm64/db_interface.rs) never builds on the host: a rule there is tested by a `const _: () = { assert!(..) }` table beside it, which every arm64 build evaluates (a wrong rule fails `just build`).
- A nested ddb trap is typed as `call 0x<addr>` (our ddb has no symbol lookup): the address of `bsd::machine::db_machdep::db_enter` from DevTools' llvm-nm -C on target/aarch64-emibsd-none-softfloat/debug/bsd, read at run time (it moves per build); `ddb{N}> 0x0` after the nested `continue` is the call's return.
- OpenBSD-in-QEMU hang trick: diff-openbsd probe's hang dump (info registers -a twice, 64 stack words per CPU) plus a second boot of the same snapshot whose own ddb names each PC and frame LR (`x/i 0x...`; ddb has symbols there, /bsd is not relinked in single user).
- kcopy (hal arm64 copy.S) loads ci_curpcb and writes pcb_onfault with no null check: before the first thread a kcopy faults at PCB_ONFAULT's offset ("attempt to access user address 0x18 from EL1"); a caller that may run that early (a panic's trace) needs its own fallback.
- ddb's db_printf wraps at 80 columns, as the C: a smoke --expect on a long ddb line can be cut ("Faulted in DDB; con" / "tinuing..." after we_re_toast's newline-less syndrome line); expect the prefix.
- db_printf also logs to the message buffer while ddb.log=1 (the default, db_usrreq.c, as the C's TOLOG): a "line not in dmesg" check of a ddb line needs `sysctl ddb.log=0` first, and its ddb.log=1 twin shows the C's behaviour.
- A member added to a type that zeroed memory is read as (the pcb in a fresh u-area, `Pcb::new()` = zero bytes) must be valid and meaningful as zeros: no Option<enum> (zero bytes may be Some), use words with 0 = none.
- clippy struct_field_names fires only on the non-exported fields of a pub struct (pub(crate) `pcb_x` beside pub `pcb_*`): name hal-private members without the struct's prefix.
- A ddb read that must recover at the session's depth (an IPI-stopped CPU is idepth 1) cannot go through kcopy (a copy routine's pcb_onfault counts only at idepth 0, as the C): run hal's one-load `hal_db_peek` through the ddb call trampoline (DbCallToken::peek); with no pcb it is the C's plain load (boot -d's trace).
- Supersedes the neoverse-n2 `signals` hang above (2026-11-28): BTI, not the CPU model. init.ld's PHDRS replaced lld's header list, so `-znobtcfi` wrote no PT_OPENBSD_NOBTCFI, setregs guarded init's text, sigcode's `blr` into the handler (no `bti c`) took EC 0x0d (esr 0x36000002, BTYPE 2) and SIGILL's default action is ignored for pid 1 (kern_sig.c:1424): ~35k traps/s on one pc, no output. Fixed by naming the header in PHDRS.
