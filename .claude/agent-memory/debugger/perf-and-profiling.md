---
name: debugger-perf-and-profiling
description: debugger lessons: Host benches, profiling, disassembly, dev-vs-release codegen
metadata:
  type: project
---

# debugger: Host benches, profiling, disassembly, dev-vs-release codegen

One line per lesson, appended at the end (moved here from MEMORY.md on 2026-12-20, when the index passed its read limit).

- Host profiling on the Mac without root: `xctrace record --template 'Time Profiler' --launch -- BIN`, `xctrace export --xpath '.../table[@schema="time-profile"]'`, then `atos -o BIN -l <load-addr> -i` per frame expands inlined frames (run `dsymutil` on a dev binary first or atos gives no lines); `sample <pid>` is function-level only. Rust v0 symbols need a demangler (no rustfilt; legacy mangling is gone from stable).
- Re-analysing a profile after `cargo build` changed the binary resolves garbage: atos maps addresses against the current file; record and analyse against the same build.
- N3 perf (decision 42): fork/exec/map cost is dominated by map.rs re-finding entries by key (`ent(&st.addr, key)`, ~12-15 tree searches per cloned entry) with hal::owned's per-node ownership check, plus MapState::owners() rebuilt per call; host fork70 8.4 -> 19.5 us vs LZ at 20035fd0.
- "netlock rwlock: lend when lock not held" in a host bench/test = the fixture called a path whose `with_net_held` bridge lends from `hal::netlock::lend_detached` without `hal::netlock::lock()` first (net.rs arp.resolve.miss, 2026-11-26: the first ARP miss's request reads rt_ifa since N6.5e); real callers hold NET_LOCK, bsd's BsdNetLegs lends write or read share. Take the lock in the fixture, never relax the check.
- A dev-only host bench rise (release flat) is usually a call the optimiser no longer inlines: the dev profile is opt-level 1 and incremental, and rustc then inlines no non-`#[inline]`, non-generic fn of another crate (N7 close munmap.1024 +45 %: `sysdefs`'s `Vaddr::as_usize` called per element of the host pmap's retain walk after decision 54 moved it out of `hal`). Disassemble the hot loop of both builds and compare its `bl`s before reading code.
- Disassembly trick: `llvm-nm BIN | grep <loop>` then `llvm-objdump -d --no-show-raw-insn --disassemble-symbols=<mangled> BIN` (DevTools' llvm under ~/devel/emibsd/toolchains/llvm-*-arm64/bin); keep a copy of each bisect step's bench binary (target/debug/deps/vm-*) so steps can be compared after.
- hal's host pmap double removes a range with `BTreeMap::retain` over the whole map, so host `munmap.k` is O(k^2) and any per-element cost in that closure is multiplied by k: suspect it first when munmap.1024 moves more than munmap.64.
- A +12 % dev step across a merge that only added unused hal modules (N7.1d) with the hot loop's code instruction-identical (same length, same 64-byte alignment, 192 bytes apart) is code placement, not a regression: diff the loop's disassembly before bisecting into the merge.
- xctrace's time-profile export puts frames straight inside `<tagged-backtrace>` (ids and `ref`s shared across rows), names Rust v0-mangled; a 60-line Python aggregator (self/inclusive per frame, filtered by a root frame) replaces Instruments' call tree.
