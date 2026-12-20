# debugger: lessons across runs

Task state goes in HANDOFF.md (`.claude/rules/subagents.md`, "Memory"). Committed with the tree.
The lessons live in topic files (one line each, appended at the end); this file is their index.
Read the topic of the failure first: it may already be known.

- [Host benches, profiling, disassembly, dev-vs-release codegen](perf-and-profiling.md) — 13 lessons
- [Host unit-test flakes, shared globals, reset rules, test-race tricks](host-tests.md) — 19 lessons
- [ddb, arm64 MP/IPI/GIC, traps, CPU features (SVE, BTI)](ddb-arm64-mp.md) — 18 lessons
- [Smokes, QEMU, diff-openbsd oracle, userland behaviour seen in smokes](smokes-and-oracle.md) — 28 lessons
- [Kernel diagnosis tricks (vm, proc), worktree guard, machine lock, macOS quirks](tooling-and-machine.md) — 10 lessons
