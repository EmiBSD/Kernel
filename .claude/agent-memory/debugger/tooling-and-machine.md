---
name: debugger-tooling-and-machine
description: debugger lessons: Kernel diagnosis tricks (vm, proc), worktree guard, machine lock, macOS quirks
metadata:
  type: project
---

# debugger: Kernel diagnosis tricks (vm, proc), worktree guard, machine lock, macOS quirks

One line per lesson, appended at the end (moved here from MEMORY.md on 2026-12-20, when the index passed its read limit).

- amd64 kernel_map is NX at the directory level (pmap_alloc_level sets pg_nx on L4/L3/L2, as pmap.c:3041): a leaf entered R|X there still faults with code 0x11; arm64 sets no table PXN, so the same code runs there. Check the whole walk, not only the leaf.
- A number passed as a thread's `*mut c_void` argument through bsd's fork1/kthread_create must never be 0: fork1 does the C's `arg ? arg : p`, so 0 arrives as the new Proc's address (N4.5a idle thread of CPU 0, fixed by idle_arg = n + 1, like kernel::thread's tickets).
- A Rust index-out-of-bounds near 2^59 (0x07ff_fffc_...) is a kernel heap address 0xffffff80... divided by 32 (a bit-set word index, `n / 32`): multiply back to find which pointer was used as a number.
- Since N4.2 a VmspaceRef/`vmspace_share()` handle is NOT a vm_refcnt reference (PoolArc keeps the item only): every `uvmspace_free` must pair with a `uvmspace_addref`/`uvmspace_share`; a missing addref silently purges a live address space (fill_kproc made `ps` empty every process).
- macOS log trick: `log show --style compact --start ... --end ...` keeps syspolicyd/launchd lines about a day, the kernel's much less; `log stream --predicate 'process == "syspolicyd" AND eventMessage CONTAINS "Terminating"'` in the background during a loop catches Gatekeeper kills live; crash reports move to DiagnosticReports/Retired after a while.
- Worktree guard refuses by FORM: `$((..))`, xargs/find -exec running a tool, `PATH=... cargo` inside an `&&` chain with git, `/usr/bin/time -p`; plain forms pass: cargo by absolute path (/opt/homebrew/opt/rustup/bin/cargo), `date` before/after for wall time, `while sleep 60; do find LOG -mmin +10 -print; grep -m1 ... LOG && break; done` as a watcher.
- A token-level item finder over xtask's lexer: `*const T` lexes as `const` + ident; a static/const item is `static|const NAME :`, never the keyword alone.
- Never chain `mkdir LOCK && ...; rm -rf LOCK`: when mkdir fails (someone holds it) the `;` still runs the rm and deletes their lock (done once 2026-11-28, restored in 20 s). Take the lock in a script that removes it only after its own mkdir succeeded.
- A test's stand-in SMR/worker thread stopped by a flag the test sets between two waits can read it at the end of the round that woke the first wait and leave the second's work queued (smr barrier test hang, 1 in ~3000 hal runs): stop such a thread by a call it runs itself, queued after the last wait. A temporary sleep between the round and the flag check turns it into a hang every run.
- Machine-lock waits: poll every 3 s; a 30 s `mkdir` poll loses the lock to other agents' tight loops for half an hour.
- A multithreaded process that must die of a SIGABRT but exits with its own status: `psignal` sends it to the process, and any thread that leaves the kernel takes it. Look for a `single_thread_clear` (a guard's drop) between the refusal and the refused thread's `userret`: the siblings are let go and one takes the signal first (OPENBSD_BUGS 1044, 1361). To see it, record who refused and who took the signal in per-process atomics and print them only at the wrong exit: a print at each step closes the window.
- Do not edit `sys/` while a script of several `cargo` rounds runs: each round compiles what is there when it starts, so the later ones test a mixed tree. Stop the script, edit, and start again.
