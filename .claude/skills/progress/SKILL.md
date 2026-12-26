---
name: progress
description: Redesign progress of EmiBSD per ROADMAP milestone (N0..), measured live from `cargo xtask unsafe-report --json` by crate (docs/ZERO_UNSAFE.md section 0) - the files and unsafe still frozen per milestone (what N10 thaws), the files in the crates, the bridges open, the crates' totals (kernel 0, abi 0, hal under its ceiling, init) and the unsafe removed since the baseline. Use when the user asks how far the redesign is, how much is left, or wants status numbers.
argument-hint: [milestone]
allowed-tools: Bash(python3 -I ${CLAUDE_SKILL_DIR}/scripts/progress.py*)
---

The table below was computed just now from `cargo xtask unsafe-report --json`,
`docs/ROADMAP.md`, `lineage.toml`, the LZ clone at the pin and git by
`${CLAUDE_SKILL_DIR}/scripts/progress.py` (its docstring defines every column).

```!
python3 -I ${CLAUDE_SKILL_DIR}/scripts/progress.py $ARGUMENTS
```

How to answer:

- Show the table as it is; never retype or round its numbers. Reply in the user's language,
  keeping the table's English headers (artifacts stay in English).
- Under it, three to six lines: the last milestone met and the one under way, what is left and
  where it concentrates (Frozen files and Frozen unsafe: amd64's tree, ntfs and the drivers
  arm64 does not configure, in `sys/frozen/` and in no crate until N10, which alone owes
  them), and the caveats that matter for the question asked: In the crates counts the row's
  files in `hal`, `kernel`, `abi`, `entry`, `lib` or `init/` (a move into `hal` keeps
  its `unsafe`: it is not a reduction, the Crates line shows where it went); an `adapted`
  module only followed a redesign and is shown apart. The Crates line is the whole picture:
  kernel, abi and lib are 0 by the compiler, hal has its unsafe under its ceiling, entry
  holds the attributes of its two exported symbols, init/ has its own row (N9.15), the boot loaders (sys/boot/) are outside the plan. LZ's tree, `bsd`, was
  deleted at N9.15, so there is no time estimate any more: the Pace line is history.
- A `Warning:` line under the table names files of `sys/` that are in no crate: say so.
- With a milestone argument (`/progress N2`) the file list follows the table, frozen files first
  and the most unsafe first: say what is left in it and which files hold the most.
- If the output starts with `Note:`, unsafe-report could not run (the note says why) and the
  table is the old lineage one (modules and LZ lines, no unsafe metric): say so.
- If the table is missing or starts with `progress: error`, run the script with Bash and
  report the error. Never estimate by hand.
- These numbers are for the conversation. The docs (README, STATUS, JOURNAL) take theirs from
  `cargo xtask lz status`, `cargo xtask unsafe-report` and the git commands `docs/JOURNAL.md`
  names.
