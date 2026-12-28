/* <LICENSES> */
/*
 * Copyright (c) 2026 Emilio Navarrete Lineros <enavarre@outlook.com>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
/* </LICENSES> */

/* <CODE> */
//! `cargo xtask entry-check`: the rules of the crate `entry` (decisions 56, 58 and 75,
//! docs/ENTRY.md section 5; the user's lock of 2026-11-27, widened on 2026-12-26 by the boot's
//! symbol and nothing else), as token scans of the tree, every machine's; and `hal-check`'s H7 and H8,
//! the other side of the same door. Each finding prints `path:line: message`; with no
//! `sys/entry/` the command fails.
//!
//! The crate has two doors, a file each: a trap from userland (`arch/trap.rs`, the exported
//! function, whose body is the call of the machine's `user_trap`, `arch/<machine>/trap.rs`; rules
//! E, L) and the boot (`boot.rs`, rules S). The root (`main.rs`) declares them and holds the host's
//! `main`; `build.rs` is a program of the build's host. Any other file is held to the trap's
//! rules.
//!
//! - E1 (R4): no `.S` file, no `global_asm!`, no `asm!` under `sys/entry/`, `build.rs` included.
//! - E2 (R3): no `pub` item under `sys/entry/`; no `.rs` outside it starts a path with
//!   `entry::` or writes `extern crate entry`; no `Cargo.toml` under `sys/` names `entry` as a
//!   dependency, and its own depends on `abi`, `hal` and `kernel` only (S4 of decision 74, in it).
//! - E3 (R4): the root has `#![deny(unsafe_code)]`; exactly two `allow(unsafe_code)` under
//!   `sys/entry/`, whatever the machines are, each in its own file: in `arch/trap.rs` on the item `#[unsafe(no_mangle)] extern "C"
//!   fn entry_user_trap`, pinned there by `const _: UserTrapFn = entry_user_trap;`, and in
//!   `boot.rs` S1's; no other `unsafe` token, no `extern` block, no `export_name`,
//!   `link_section`, `link_name`, `naked` or `used`.
//! - E4 (R5): no `static`, no `loop`, `while` or `for`, no cell, atomic or lock type (`boot.rs`:
//!   S3).
//! - E5, L1 (R5, the lock's door), the trap's files: of `abi` only `abi::arch::current::svc`; of
//!   `kernel` only `kernel::trap`'s functions; of `hal` only `Arrival` (and, as method calls, its
//!   destinations, arm64's `irq`, `fiq` and `serror`), `UserVector`, `UserExit` and arm64's
//!   exception classes, each file its own machine's ([`Machine`]), and `UserTrapFn` in the
//!   export's; no other crate but `core`, no `#[path]`. A path is read the same with a `::` before
//!   it. The export's body is the one call of `user_trap`.
//! - L2 (the lock): the vector match has one arm for each vector and no catch-all, and each arm
//!   calls exactly what the lock's table says, in its order. arm64's class match: its catch-all
//!   arm is `kernel::trap::unknown` and nothing else, every other pattern is exception classes.
//!   amd64 has none: the number of the exception is `kernel::trap::usertrap`'s argument.
//! - L3 (R2): no function pointer type, no `dyn`, no call that registers (`install*`,
//!   `register*`, `set_*`).
//! - S1 (N14-D1), `boot.rs`: exactly one `allow(unsafe_code)`, on the item
//!   `#[unsafe(no_mangle)] extern "C" fn kernel_start`, pinned by `const _: KernelStartFn =
//!   kernel_start;`; no other `unsafe` token, no `extern` block, no `export_name`,
//!   `link_section`, `link_name`, `naked` or `used`, no assembly.
//! - S2: of `abi` it names only `abi::sysent::INFO` and `abi::arch::current::CHILD_RETURN`; of
//!   `kernel` only `kernel::base::init::start` and `AbiInfo`; of `hal` only
//!   `hal::boot::LoaderArgs` and `KernelStartFn`; nothing else, not even this crate's own modules. No
//!   `as` in a `use`, no glob, no `extern crate`, no `#[path]`, no `mod`.
//! - S3: no `loop`, `while` or `for`, no `if`, `match` or `else`; no cell, atomic or lock type, no
//!   `dyn`, no macro, no `static` but of type `AbiInfo`.
//! - M1, the root: its items are `mod arch;`, `mod boot;` and the host's `main`, the one under
//!   `#[cfg(not(target_os = "none"))]`, in no kernel image; that `main` may branch and name
//!   `std`, and nothing more.
//! - H7 (`hal-check`, R1): `Arrival`, `SyncTrap` and `IdRead` are named outside `sys/hal/` only
//!   under `sys/entry/arch/` and in `sys/kernel/trap/<machine>.rs`; the registration's names (`set_handler`,
//!   `SyscallFn`, `HandlerInfo`, `abi_init`, `TrapHandler`) nowhere under `sys/`.
//! - H8 (`hal-check`, R1 and R3): each `handle_el0_*` of `hal`'s `exception.S` holds exactly one
//!   `bl entry_user_trap`; no `do_el0_sync`, `do_el0_error`, `arm_cpu_irq_el0`,
//!   `arm_cpu_fiq_el0` function and no `do_ast` macro under `sys/hal/`; the symbol appears under
//!   `sys/` only at its definition and as a `bl` operand in `hal`'s `.S` files; it is one of
//!   the two external symbols `hal`'s assembly references (`HAL_EXTERNALS`), with `kernel_start`,
//!   which `_start` calls (N9.10, decision 74), each only by `bl` and each named in Rust in its own
//!   file of `sys/entry/` alone (decision 75): exactly one
//!   `bl kernel_start` in each machine's `start.S` (amd64's `bl` is `call`), outside a macro, and
//!   no other in `hal`. amd64's stubs hold exactly one `call entry_user_trap` in each of the four arms
//!   that a program's trap takes ([`ARMS_AMD64`]), all in `vector.S`, and none anywhere else: a
//!   kernel arm, a macro, another file; the symbol is in no other statement, whatever its form; and
//!   each arm is what the table says it is, reached only past its own test of who was interrupted,
//!   with its own [`UserVector`]s, and with no label past its beginning that other code could jump to; `kernel_start`'s name nowhere in `hal`'s `.rs` files, as an identifier or in a string, nor in its linker
//!   script. No name above `hal` is reached by a data word (`.quad` and its kin), a literal
//!   (`ldr x0, =name`) or a relocation (`:lo12:name`) either: those would store its address.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::Result;
use crate::halcheck::Finding;
use crate::unsafereport::{Tok, lex_pos, matching};

/// The crate's directory.
const ENTRY_DIR: &str = "sys/entry/";
/// The crate's root.
const ROOT_FILE: &str = "sys/entry/main.rs";
/// The trap's file: the one that exports [`SYMBOL`], for every machine.
const TRAP_FILE: &str = "sys/entry/arch/trap.rs";
/// The function of a machine's `trap.rs` that the export calls, and all it calls.
const MACHINE_FN: &str = "user_trap";
/// The directory of the trap's files, the only ones of the crate that may name a trap's tokens (H7).
const TRAP_DIR: &str = "sys/entry/arch/";
/// The boot's file: the one that exports [`START_SYMBOL`].
const BOOT_FILE: &str = "sys/entry/boot.rs";
/// The crate's build script, a program of the host.
const BUILD_FILE: &str = "sys/entry/build.rs";
/// The paths of the other crates `boot.rs` may name (S2).
const BOOT_PATHS: [&str; 8] = [
    "abi::sysent::INFO",
    "abi::sysent::INFO::syscalls",
    "abi::sysent::INFO::native",
    "abi::arch::current::CHILD_RETURN",
    "kernel::base::init::start",
    "kernel::base::init::AbiInfo",
    "hal::boot::LoaderArgs",
    "hal::boot::KernelStartFn",
];
/// The type a `static` of `boot.rs` may have (S3): what it gives the kernel.
const BOOT_STATIC: &str = "AbiInfo";
/// The symbol `hal`'s EL0 handlers call, a trap's.
const SYMBOL: &str = "entry_user_trap";
/// The boot's symbol, which `hal`'s `_start` calls (decision 74).
const START_SYMBOL: &str = "kernel_start";
/// The files of `hal` that call [`START_SYMBOL`], once each: a machine's own.
const START_FILES: [&str; 2] = ["sys/hal/arch/arm64/start.S", "sys/hal/arch/amd64/start.S"];
/// amd64's assembly of `hal`, in AT&T syntax: a name is an operand without a `%`, a comment starts
/// with `#` too, and the call is `call`.
const AMD64_DIR: &str = "sys/hal/arch/amd64/";
/// amd64's stubs: the one file of it that calls [`SYMBOL`].
const STUBS_AMD64: &str = "sys/hal/arch/amd64/vector.S";
/// How the CPU comes to an arm of [`STUBS_AMD64`] that a program's trap takes.
enum Way {
    /// From the test above it alone, the last two statements of the code that ends where it begins:
    /// the saved `%cs` is no program's, `je` to this kernel arm. It begins with its `swapgs`.
    Falls(&'static str),
    /// It is the `syscall` instruction's entry, which only a program executes. It begins with its
    /// `swapgs`.
    Syscall,
    /// Every special vector's: its own test, after what both sides need. The program's side is the
    /// one that a `jne` takes, past the kernel's call of this function and a `jmp`.
    Tests(&'static str),
}
/// An arm of amd64's stubs that a program's trap takes (H8).
struct Arm {
    /// Its label.
    label: &'static str,
    /// How the CPU comes to it.
    way: Way,
    /// The `UserVector`s it passes, by the names of `vector.rs`.
    vectors: &'static [&'static str],
}
/// amd64's four, each with one call of [`SYMBOL`].
const ARMS_AMD64: [Arm; 4] = [
    Arm {
        label: "alltraps_user",
        way: Way::Falls("alltraps_kern"),
        vectors: &["{USER_TRAP}"],
    },
    Arm {
        label: "intr_user",
        way: Way::Falls("intr_kern"),
        vectors: &["{USER_INTR}"],
    },
    Arm {
        label: "hal_syscall",
        way: Way::Syscall,
        vectors: &["{USER_SYSCALL}"],
    },
    Arm {
        label: "alltraps_special",
        way: Way::Tests("{SPECIAL_TRAP}"),
        vectors: &["{USER_NMI}", "{USER_DOUBLE_FAULT}", "{USER_MACHINE_CHECK}"],
    },
];
/// The symbols above `hal` its assembly may name: two for good, each only as a `bl` operand.
pub const HAL_EXTERNALS: [&str; 2] = [SYMBOL, START_SYMBOL];
/// The dependencies `entry` may have.
const ENTRY_DEPS: [&str; 3] = ["abi", "hal", "kernel"];
/// What the lock fixes for one machine.
struct Machine {
    /// Its directory under `sys/entry/arch/`, and its name in `hal::arch`.
    name: &'static str,
    /// The `Arrival`'s methods it may call (R6's destinations in `hal`).
    methods: &'static [&'static str],
    /// The vector match's arms (L2): each `UserVector`, and the functions its arm calls, in order.
    vectors: &'static [(&'static str, &'static [&'static str])],
    /// The class match's arms (L2), empty for a machine whose vectors say it all.
    classes: &'static [(&'static str, &'static str, &'static str)],
}
/// The machines `entry` is built for.
const MACHINES: [Machine; 2] = [
    Machine {
        name: "amd64",
        methods: &["intr"],
        vectors: &[
            ("Syscall", &["svc", "svc", "leave"]),
            ("Trap", &["begin", "usertrap", "leave"]),
            ("Intr", &["intr", "exit"]),
            ("Nmi", &["nmi"]),
            ("DoubleFault", &["double_fault"]),
            ("MachineCheck", &["machine_check"]),
        ],
        classes: &[],
    },
    Machine {
        name: "arm64",
        methods: &["irq", "fiq", "serror"],
        vectors: &[
            ("Sync", &["do_el0_sync"]),
            ("Irq", &["irq", "exit"]),
            ("Fiq", &["fiq", "exit"]),
            ("SError", &["serror"]),
        ],
        classes: &CLASSES,
    },
];
/// The path of `hal` that any file of the trap's may name (E5).
const HAL_EXIT: &str = "hal::cpu::usertrap::UserExit";
/// The paths of `hal` the export's file may name (E5): what its signature is made of.
const HAL_EXPORT: [&str; 3] = [
    "hal::arch::current::usertrap::Arrival",
    "hal::arch::current::usertrap::UserTrapFn",
    "hal::arch::current::usertrap::UserVector",
];
/// The one path of `abi` `entry` may name.
const ABI_PATH: &str = "abi::arch::current::svc";
/// The roots a path in `entry` may start with.
const ROOTS: [&str; 9] = [
    "abi", "kernel", "hal", "core", "crate", "super", "self", "Self", "clippy",
];
/// arm64's half of the lock's table (L2): every exception class the class match names, with the one call its
/// arm makes (and an argument its body must hold, `true` or `false` for an abort's `exe`).
const CLASSES: [(&str, &str, &str); 14] = [
    ("EXCP_UNKNOWN", "kernel::trap::undefined", ""),
    ("EXCP_SVE", "kernel::trap::sve", ""),
    ("EXCP_FP_SIMD", "kernel::trap::fpu", ""),
    ("EXCP_TRAP_FP", "kernel::trap::fpu", ""),
    ("EXCP_BRANCH_TGT", "kernel::trap::bti", ""),
    ("EXCP_MSR", "kernel::trap::msr", ""),
    ("EXCP_FPAC", "kernel::trap::fpac", ""),
    ("EXCP_SVC", "abi::arch::current::svc", "svc"),
    ("EXCP_INSN_ABORT_L", "kernel::trap::udata_abort", "true"),
    ("EXCP_PC_ALIGN", "kernel::trap::pc_align", ""),
    ("EXCP_SP_ALIGN", "kernel::trap::sp_align", ""),
    ("EXCP_DATA_ABORT_L", "kernel::trap::udata_abort", "false"),
    ("EXCP_BRK", "kernel::trap::breakpoint", ""),
    ("EXCP_SOFTSTP_EL0", "kernel::trap::single_step", ""),
];
/// The macros `entry` may invoke: none.
const MACROS: [&str; 0] = [];
/// The kernel's door for a trap (`kernel::trap`).
const DOOR_DIR: &str = "sys/kernel/trap/";
/// The trap tokens only `entry` and the kernel's door may name outside `hal` (H7).
const TOKENS: [&str; 3] = ["Arrival", "SyncTrap", "IdRead"];
/// The registration's names, gone (H7, R2).
const GONE: [&str; 5] = [
    "set_handler",
    "SyscallFn",
    "HandlerInfo",
    "abi_init",
    "TrapHandler",
];
/// `hal`'s handlers of a trap from user mode, gone into `entry` and the kernel (H8).
const GONE_HAL: [&str; 5] = [
    "do_el0_sync",
    "do_el0_error",
    "arm_cpu_irq_el0",
    "arm_cpu_fiq_el0",
    "do_ast",
];

/// The files the rules read: path relative to the root, and text.
pub(crate) type Tree = BTreeMap<String, String>;

pub(crate) fn entry_check(root: &Path) -> Result<()> {
    if !root.join(ENTRY_DIR).is_dir() {
        return Err(format!("entry-check: no {ENTRY_DIR} (decision 56)").into());
    }
    let tree = load(root)?;
    let findings = check_entry(&tree);
    for f in &findings {
        println!("error: {f}");
    }
    if !findings.is_empty() {
        return Err(format!("entry-check: {} finding(s)", findings.len()).into());
    }
    let n = tree.keys().filter(|k| k.starts_with(ENTRY_DIR)).count();
    println!(
        "entry-check: {n} files of sys/entry/; E1-E5, M1 and the lock (L1-L3) hold: no assembly, nothing names entry, two exported functions, each in its own file, and no other unsafe, no state, the matches closed for each machine, a trap goes to abi only through svc, to kernel only through kernel::trap, to hal only through Arrival, UserVector, UserTrapFn, UserExit and the classes"
    );
    println!(
        "entry-check: {BOOT_FILE}, the boot; S1-S3 hold: kernel_start's attribute its one unsafe, no logic, no state, of the other crates only what kernel::base::init::start takes"
    );
    Ok(())
}

/// `hal-check`'s H7 and H8 over the tree under `root`.
pub(crate) fn hal_upward(root: &Path) -> Result<Vec<Finding>> {
    Ok(check_hal(&load(root)?))
}

/// The `.rs`, `.S`, `.ld` and `Cargo.toml` files under `root/sys`.
fn load(root: &Path) -> Result<Tree> {
    let mut files = Vec::new();
    walk(&root.join("sys"), &mut files)?;
    let mut tree = Tree::new();
    for f in files {
        let rel = f
            .strip_prefix(root)
            .unwrap_or(&f)
            .to_string_lossy()
            .replace('\\', "/");
        let text = fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
        tree.insert(rel, text);
    }
    Ok(tree)
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for e in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let p = e?.path();
        if p.is_dir() {
            walk(&p, out)?;
        } else if let Some(name) = p.file_name().and_then(|n| n.to_str())
            && (name.ends_with(".rs")
                || name.ends_with(".S")
                || name.ends_with(".ld")
                || name == "Cargo.toml")
        {
            out.push(p);
        }
    }
    Ok(())
}

fn finding(path: &str, line: usize, message: impl Into<String>) -> Finding {
    Finding {
        path: path.to_string(),
        line,
        message: message.into(),
    }
}

/// E1 to E5, M1, L1 to L3 and S1 to S3 over `tree`.
pub(crate) fn check_entry(tree: &Tree) -> Vec<Finding> {
    let mut out = Vec::new();
    let door = door_fns(tree, &mut out);
    let allows = allows_under(tree, ENTRY_DIR);
    if allows != 2 {
        out.push(finding(
            ROOT_FILE,
            1,
            format!("E3: {allows} allow(unsafe_code) under sys/entry/; exactly two, on the exported items"),
        ));
    }
    for (rule, file, ty, symbol) in [
        ("E3", TRAP_FILE, "UserTrapFn", SYMBOL),
        ("S1", BOOT_FILE, "KernelStartFn", START_SYMBOL),
    ] {
        let allows = allows_under(tree, file);
        if allows != 1 {
            out.push(finding(
                file,
                1,
                format!(
                    "{rule}: {allows} allow(unsafe_code) in {file}; exactly one, on `{symbol}`"
                ),
            ));
        }
        if !pinned_under(tree, file, ty, symbol) {
            out.push(finding(
                file,
                1,
                format!(
                    "{rule}: no `const _: {ty} = {symbol};` (the signature hal's assembly assumes)"
                ),
            ));
        }
    }
    if !tree.contains_key(ROOT_FILE) {
        out.push(finding(ROOT_FILE, 1, "M1: the crate has no root here"));
    }
    for m in &MACHINES {
        let file = m.trap_file();
        if !tree.contains_key(&file) {
            out.push(finding(
                &file,
                1,
                format!("L2: {} has no `trap.rs`, its closed match", m.name),
            ));
        }
    }
    for (path, text) in tree {
        let in_entry = path.starts_with(ENTRY_DIR);
        if in_entry && path.ends_with(".S") {
            out.push(finding(
                path,
                1,
                "E1: an assembly file in entry (the vectors are hal's)",
            ));
        } else if path.ends_with("Cargo.toml") {
            check_manifest(path, text, &mut out);
        } else if path.ends_with(".rs") {
            match path.as_str() {
                BUILD_FILE => check_build_rs(path, text, &mut out),
                BOOT_FILE => check_boot_rs(path, text, &mut out),
                ROOT_FILE => check_root_rs(path, text, &door, &mut out),
                _ if in_entry => check_entry_rs(path, text, &door, &mut out),
                _ => check_other_rs(path, text, &mut out),
            }
        }
    }
    out
}

/// The `allow(unsafe_code)`s of the `.rs` files under `dir` (or of the file `dir`).
fn allows_under(tree: &Tree, dir: &str) -> usize {
    tree.iter()
        .filter(|(k, _)| k.starts_with(dir) && k.ends_with(".rs"))
        .map(|(_, t)| {
            lex_pos(t)
                .toks
                .windows(3)
                .filter(|w| {
                    id(&w[0], "allow") && w[1] == Tok::Punct('(') && id(&w[2], "unsafe_code")
                })
                .count()
        })
        .sum()
}

/// Whether a `.rs` file under `dir` (or the file `dir`) holds the exported function `symbol` to `ty`:
/// `const _: <ty> = <symbol>;`.
fn pinned_under(tree: &Tree, dir: &str, ty: &str, symbol: &str) -> bool {
    tree.iter()
        .filter(|(k, _)| k.starts_with(dir) && k.ends_with(".rs"))
        .any(|(_, t)| {
            lex_pos(t).toks.windows(6).any(|w| {
                id(&w[0], "const")
                    && id(&w[1], "_")
                    && w[2] == Tok::Punct(':')
                    && id(&w[3], ty)
                    && w[4] == Tok::Punct('=')
                    && id(&w[5], symbol)
            })
        })
}

/// Whether the root's tokens hold `#![deny(unsafe_code)]`.
fn denies_unsafe(toks: &[Tok]) -> bool {
    toks.windows(7).any(|w| {
        w[0] == Tok::Punct('#')
            && w[1] == Tok::Punct('!')
            && w[2] == Tok::Punct('[')
            && id(&w[3], "deny")
            && w[4] == Tok::Punct('(')
            && id(&w[5], "unsafe_code")
            && w[6] == Tok::Punct(')')
    })
}

/// The root's items that are no `main`: its two modules.
const ROOT_MODS: [&str; 2] = ["arch", "boot"];

/// M1 and, outside the host's `main`, E1 to E5 on the crate's root.
fn check_root_rs(path: &str, text: &str, door: &BTreeSet<String>, out: &mut Vec<Finding>) {
    let lx = lex_pos(text);
    let toks = &lx.toks;
    let line = |k: usize| lx.lines.get(k).copied().unwrap_or(0);
    if !denies_unsafe(toks) {
        out.push(finding(
            path,
            1,
            "E3: the root has no #![deny(unsafe_code)]",
        ));
    }
    let main = host_main(toks);
    if main.is_empty() {
        out.push(finding(
            path,
            1,
            "M1: the root has no host's `main` under #[cfg(not(target_os = \"none\"))]",
        ));
    }
    // The root without the host's `main` is held as any file of the trap's door is.
    let mut rest = toks.clone();
    let mut lines = lx.lines.clone();
    rest.drain(main.clone());
    lines.drain(main.clone());
    check_entry_toks(path, &rest, &lines, door, out);
    let mut depth = 0i32;
    for (k, t) in rest.iter().enumerate() {
        match t {
            Tok::Punct('(' | '[' | '{') => depth += 1,
            Tok::Punct(')' | ']' | '}') => depth -= 1,
            Tok::Ident(w) if w == "path" => out.push(finding(
                path,
                lines.get(k).copied().unwrap_or(0),
                "M1: a `#[path]` in the root: its modules are this crate's files",
            )),
            Tok::Ident(w) if depth == 0 => {
                let module = |k: usize| ROOT_MODS.iter().any(|m| id_at(&rest, k, m));
                let ok = w == "mod" && module(k + 1) && rest.get(k + 2) == Some(&Tok::Punct(';'))
                    || k >= 1 && id(&rest[k - 1], "mod") && module(k);
                if !ok {
                    out.push(finding(
                        path,
                        lines.get(k).copied().unwrap_or(0),
                        format!("M1: `{w}`: the root's items are `mod arch;`, `mod boot;` and the host's `main`"),
                    ));
                }
            }
            _ => {}
        }
    }
    // The host's `main`: in no kernel image, so it may branch and name `std`; nothing more.
    for k in main.clone() {
        let Tok::Ident(w) = &toks[k] else { continue };
        let bad = matches!(
            w.as_str(),
            "unsafe" | "extern" | "allow" | "use" | "static" | "loop" | "while" | "for" | "dyn"
        ) || matches!(w.as_str(), "asm" | "global_asm" | "include" | "macro_rules")
            && toks.get(k + 1) == Some(&Tok::Punct('!'));
        if bad {
            out.push(finding(
                path,
                line(k),
                format!("M1: `{w}` in the host's `main`"),
            ));
        }
    }
    for (k, full) in paths(&toks[main.clone()]) {
        if !full.starts_with("std::") {
            out.push(finding(
                path,
                line(main.start + k),
                format!("M1: `{full}`: the host's `main` names only std"),
            ));
        }
    }
}

/// E1 and E3 on the build script, a program of the host that no rule on the image's code reaches:
/// no assembly, no `unsafe`, no text of another file compiled in.
fn check_build_rs(path: &str, text: &str, out: &mut Vec<Finding>) {
    let lx = lex_pos(text);
    for (k, t) in lx.toks.iter().enumerate() {
        let Tok::Ident(w) = t else { continue };
        let bang = lx.toks.get(k + 1) == Some(&Tok::Punct('!'));
        let rule = match w.as_str() {
            "asm" | "global_asm" if bang => "E1",
            "unsafe" => "E3",
            "include" if bang => "E3",
            _ => continue,
        };
        out.push(finding(
            path,
            lx.lines.get(k).copied().unwrap_or(0),
            format!("{rule}: `{w}` in entry's build script"),
        ));
    }
}

/// The tokens of the host's `main` of the root, `#[cfg(not(target_os = "none"))] fn main`: it is
/// in no kernel image, so M1 lets it branch. Empty when there is none.
fn host_main(toks: &[Tok]) -> std::ops::Range<usize> {
    let head = lex_pos("#[cfg(not(target_os = \"none\"))]\nfn main() {").toks;
    let Some(start) = toks.windows(head.len()).position(|w| w == head) else {
        return 0..0;
    };
    let mut depth = 1;
    let mut end = start + head.len();
    while end < toks.len() && depth > 0 {
        match toks[end] {
            Tok::Punct('{') => depth += 1,
            Tok::Punct('}') => depth -= 1,
            _ => {}
        }
        end += 1;
    }
    start..end
}

/// E2's `pub` and S1 to S3 on the boot's file.
fn check_boot_rs(path: &str, text: &str, out: &mut Vec<Finding>) {
    let lx = lex_pos(text);
    let toks = &lx.toks;
    let line = |k: usize| lx.lines.get(k).copied().unwrap_or(0);
    let p = |k: usize, c: char| toks.get(k) == Some(&Tok::Punct(c));
    let mut in_use = false;
    for (k, t) in toks.iter().enumerate() {
        match t {
            Tok::Punct(';') => in_use = false,
            Tok::Punct('*') if in_use => {
                out.push(finding(
                    path,
                    line(k),
                    "S2: a glob import in the boot's file",
                ));
            }
            _ => {}
        }
        let Tok::Ident(w) = t else { continue };
        let msg = match w.as_str() {
            "pub" => Some("E2: a `pub` item in the boot's file (nothing names it)".into()),
            "use" => {
                in_use = true;
                None
            }
            "unsafe"
                if !(p(k + 1, '(')
                    && id_at(toks, k + 2, "no_mangle")
                    && exports(toks, k, START_SYMBOL)) =>
            {
                Some(
                    "S1: `unsafe` in the boot's file but the export's `#[unsafe(no_mangle)]`"
                        .into(),
                )
            }
            "allow" if p(k + 1, '(') && id_at(toks, k + 2, "unsafe_code") => {
                (!exports(toks, k, START_SYMBOL)).then(|| {
                    "S1: allow(unsafe_code) on something else than the exported function".into()
                })
            }
            "extern"
                if p(k + 1, '{')
                    || matches!(toks.get(k + 1), Some(Tok::Str(_))) && p(k + 2, '{') =>
            {
                Some("S1: an extern block in the boot's file".into())
            }
            "export_name" | "link_section" | "link_name" | "naked" | "used"
                if k >= 1 && (p(k - 1, '[') || p(k - 1, '(')) =>
            {
                Some(format!("S1: `{w}` in the boot's file"))
            }
            "global_asm" | "asm" if p(k + 1, '!') => Some(format!("S1: {w}! in the boot's file")),
            "path" if p(k + 1, '=') => Some("S2: a `#[path]` in the boot's file".into()),
            // Its file would be held to the trap's rules, and could name `super::start`.
            "mod" => Some("S2: a `mod` in the boot's file (its one file)".into()),
            "macro_rules" => Some("S3: `macro_rules` in the boot's file (no macro)".into()),
            _ if p(k + 1, '!') && matches!(toks.get(k + 2), Some(Tok::Punct('(' | '[' | '{'))) => {
                Some(format!(
                    "S3: the macro `{w}!` in the boot's file (no macro)"
                ))
            }
            "extern" if id_at(toks, k + 1, "crate") => {
                Some("S2: an `extern crate` in the boot's file".into())
            }
            "as" if in_use => Some("S2: a renamed import in the boot's file".into()),
            "loop" | "while" | "for" | "if" | "match" | "else" => {
                Some(format!("S3: `{w}` in the boot's file (no logic)"))
            }
            "dyn" | "Cell" | "RefCell" | "UnsafeCell" | "OnceStatic" | "Mutexed" | "Rwlocked" => {
                Some(format!("S3: `{w}` in the boot's file (no state)"))
            }
            a if a.starts_with("Atomic") => {
                Some(format!("S3: `{w}` in the boot's file (no state)"))
            }
            "static" if !(p(k + 2, ':') && id_at(toks, k + 3, BOOT_STATIC) && p(k + 4, '=')) => {
                Some("S3: a `static` in the boot's file but of type AbiInfo".into())
            }
            _ => None,
        };
        if let Some(m) = msg {
            out.push(finding(path, line(k), m));
        }
    }
    for (k, full) in paths(toks) {
        if !BOOT_PATHS.contains(&full.as_str()) {
            out.push(finding(
                path,
                line(k),
                format!("S2: `{full}`: boot.rs names only what kernel::base::init::start takes and hal's two boot types"),
            ));
        }
    }
}

fn id(t: &Tok, s: &str) -> bool {
    matches!(t, Tok::Ident(w) if w == s)
}

/// E2: nothing depends on `entry`, under its name, a renamed one or by its path; and what `entry`
/// depends on, in a `[dependencies]` table of any kind or a table of its own.
fn check_manifest(path: &str, text: &str, out: &mut Vec<Finding>) {
    let own = path == "sys/entry/Cargo.toml";
    let mut dependencies = false;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        let key = if let Some(section) = t.strip_prefix('[') {
            let section = section.trim_matches(['[', ']']);
            match section.rsplit_once("dependencies.") {
                Some((_, name)) => {
                    dependencies = false;
                    name
                }
                None => {
                    dependencies = section.ends_with("dependencies");
                    continue;
                }
            }
        } else if t.is_empty() || t.starts_with('#') {
            continue;
        } else if dependencies {
            t.split(['=', '.', ' ']).next().unwrap_or("")
        } else {
            ""
        };
        let named = key == "entry"
            || t.contains("package = \"entry\"")
            || t.contains("path") && t.contains("/entry\"");
        if own && !key.is_empty() && !ENTRY_DEPS.contains(&key) {
            out.push(finding(
                path,
                i + 1,
                format!("E2: entry depends on `{key}`; only abi, hal and kernel"),
            ));
        } else if !own && named {
            out.push(finding(path, i + 1, "E2: nothing depends on entry"));
        }
    }
}

/// E2 outside `entry`: no `entry::` path, no `extern crate entry`.
fn check_other_rs(path: &str, text: &str, out: &mut Vec<Finding>) {
    let lx = lex_pos(text);
    let toks = &lx.toks;
    let sep = |k: usize| {
        toks.get(k) == Some(&Tok::Punct(':')) && toks.get(k + 1) == Some(&Tok::Punct(':'))
    };
    for (k, t) in toks.iter().enumerate() {
        if !id(t, "entry") {
            continue;
        }
        let path_start = !(k >= 2 && sep(k - 2)) && sep(k + 1);
        let extern_crate = k >= 2 && id(&toks[k - 1], "crate") && id(&toks[k - 2], "extern");
        if path_start || extern_crate {
            out.push(finding(
                path,
                lx.lines.get(k).copied().unwrap_or(0),
                "E2: entry is named outside sys/entry/",
            ));
        }
    }
}

/// Whether `path` is a machine's file of the kernel's door, which spends the trap's tokens.
fn is_door_machine(path: &str) -> bool {
    path.strip_prefix(DOOR_DIR)
        .and_then(|f| f.strip_suffix(".rs"))
        .is_some_and(|m| crate::halcheck::M1_MACHINES.contains(&m))
}

/// The `pub fn`s of `kernel::trap` (the files of [`DOOR_DIR`]), the only kernel functions
/// `entry` may name (b). A `pub use` there, which would widen the door, is a finding, but for
/// the root's `pub use <module>::*;` of a module of its own, whose functions are read here.
fn door_fns(tree: &Tree, out: &mut Vec<Finding>) -> BTreeSet<String> {
    let mut fns = BTreeSet::new();
    let own = |module: &str| {
        module != "mod"
            && tree.contains_key(&format!("{DOOR_DIR}{}.rs", crate::halcheck::plain(module)))
    };
    for (path, text) in tree.iter().filter(|(p, _)| p.starts_with(DOOR_DIR)) {
        let lx = lex_pos(text);
        for (k, w) in lx.toks.windows(3).enumerate() {
            if id(&w[0], "pub")
                && id(&w[1], "fn")
                && let Tok::Ident(name) = &w[2]
            {
                fns.insert(name.clone());
            }
            let own_glob = path.strip_prefix(DOOR_DIR) == Some("mod.rs")
                && matches!(&w[2], Tok::Ident(m) if own(m))
                && lx.toks.get(k + 3..k + 7)
                    == Some(&[
                        Tok::Punct(':'),
                        Tok::Punct(':'),
                        Tok::Punct('*'),
                        Tok::Punct(';'),
                    ]);
            if id(&w[0], "pub") && id(&w[1], "use") && !own_glob {
                out.push(finding(
                    path,
                    lx.lines.get(k).copied().unwrap_or(0),
                    "E5: a `pub use` in kernel::trap would widen entry's door",
                ));
            }
        }
    }
    fns
}

/// E1 to E5 and the lock on one of the trap's `.rs` files.
fn check_entry_rs(path: &str, text: &str, door: &BTreeSet<String>, out: &mut Vec<Finding>) {
    let lx = lex_pos(text);
    check_entry_toks(path, &lx.toks, &lx.lines, door, out);
    if path == TRAP_FILE {
        check_export(path, &lx.toks, out);
    } else if let Some(m) = machine_of(path)
        && path == m.trap_file()
    {
        check_matches(path, m, &lx.toks, &lx.lines, out);
    }
}

impl Machine {
    /// The file of its closed match.
    fn trap_file(&self) -> String {
        format!("{TRAP_DIR}{}/trap.rs", self.name)
    }

    /// Whether its files may name `full`, a path of `hal` (E5).
    fn names(&self, full: &str) -> bool {
        let Some(rest) = full
            .strip_prefix("hal::arch::")
            .and_then(|r| r.strip_prefix(self.name))
            .and_then(|r| r.strip_prefix("::"))
        else {
            return false;
        };
        let class = |c: &str| c.starts_with("EXCP_") && c.len() > "EXCP_".len();
        rest == "usertrap::Arrival"
            || rest == "usertrap::UserVector"
            || rest
                .strip_prefix("usertrap::UserVector::")
                .is_some_and(|v| self.vectors.iter().any(|(name, _)| *name == v))
            || !self.classes.is_empty() && rest.strip_prefix("include::armreg::").is_some_and(class)
    }
}

/// The machine whose file `path` is.
fn machine_of(path: &str) -> Option<&'static Machine> {
    let (dir, _) = path.strip_prefix(TRAP_DIR)?.split_once('/')?;
    MACHINES.iter().find(|m| m.name == dir)
}

/// The functions `body` calls, by their last names, in the order written.
fn calls(body: &[Tok]) -> Vec<&str> {
    body.windows(2)
        .filter_map(|w| match w {
            [Tok::Ident(f), Tok::Punct('(')] if f != "let" => Some(f.as_str()),
            _ => None,
        })
        .collect()
}

/// L1 on the export's file: the body of `entry_user_trap` is the call of the machine's
/// [`MACHINE_FN`], and the file has no other function.
fn check_export(path: &str, toks: &[Tok], out: &mut Vec<Finding>) {
    let fns = toks.iter().filter(|t| id(t, "fn")).count();
    let body = toks
        .windows(2)
        .position(|w| id(&w[0], "fn") && id(&w[1], SYMBOL))
        .and_then(|k| (k..toks.len()).find(|&j| toks[j] == Tok::Punct('{')))
        .and_then(|open| Some(&toks[open + 1..matching(toks, open)?]));
    let one_call = body.is_some_and(|b| {
        calls(b) == [MACHINE_FN] && id_at(b, 0, MACHINE_FN) && b.last() == Some(&Tok::Punct(')'))
    });
    if fns != 1 || !one_call {
        out.push(finding(
            path,
            1,
            format!("L1: `{SYMBOL}` is the file's one function, and its body the one call of the machine's `{MACHINE_FN}`"),
        ));
    }
}

/// E1 to E5, L1 and L3 on `toks`, each token's line in `lines`.
fn check_entry_toks(
    path: &str,
    toks: &[Tok],
    lines: &[usize],
    door: &BTreeSet<String>,
    out: &mut Vec<Finding>,
) {
    let line = |k: usize| lines.get(k).copied().unwrap_or(0);
    let p = |k: usize, c: char| toks.get(k) == Some(&Tok::Punct(c));
    let methods = machine_of(path).map_or(&[][..], |m| m.methods);
    for (k, t) in toks.iter().enumerate() {
        let Tok::Ident(w) = t else { continue };
        let msg = match w.as_str() {
            "pub" if !p(k + 1, '(') => {
                Some("E2: a `pub` item in entry (pub(crate) or pub(super) only)".to_string())
            }
            "global_asm" | "asm" if p(k + 1, '!') => {
                Some(format!("E1: {w}! in entry (no assembly)"))
            }
            "unsafe"
                if !(p(k + 1, '(') && id_at(toks, k + 2, "no_mangle") && exported_fn(toks, k)) =>
            {
                Some("E3: `unsafe` in entry but the export's `#[unsafe(no_mangle)]`".to_string())
            }
            "extern"
                if p(k + 1, '{')
                    || matches!(toks.get(k + 1), Some(Tok::Str(_))) && p(k + 2, '{') =>
            {
                Some("E3: an extern block in entry".to_string())
            }
            "export_name" | "link_section" | "link_name" | "naked" | "used"
                if k >= 1 && (p(k - 1, '[') || p(k - 1, '(')) =>
            {
                Some(format!("E3: `{w}` in entry"))
            }
            "allow" if p(k + 1, '(') && id_at(toks, k + 2, "unsafe_code") => {
                let mut j = k + 3;
                while j < toks.len() && !p(j, ']') {
                    j += 1;
                }
                (!exported_fn(toks, j + 1)).then(|| {
                    "E3: allow(unsafe_code) on something else than the exported function"
                        .to_string()
                })
            }
            "as" => Some("E5: `as` in entry (no alias of a token, no cast)".to_string()),
            // Another file's rules are not this one's: the build script has almost none.
            "path" if p(k + 1, '=') => {
                Some("E5: a `#[path]` in entry (a module is the file of its name)".to_string())
            }
            "macro_use" | "macro_rules" => Some(format!("E5: `{w}` in entry (no macro)")),
            m if p(k + 1, '!')
                && matches!(toks.get(k + 2), Some(Tok::Punct('(' | '[' | '{')))
                && !MACROS.contains(&m)
                && m != "global_asm"
                && m != "asm" =>
            {
                Some(format!("E5: the macro `{w}!` in entry (no macro)"))
            }
            "static" => Some("E4/L3: a `static` in entry (no state)".to_string()),
            "loop" | "while" | "for" => Some(format!("E4: `{w}` in entry (no loop)")),
            "Cell" | "RefCell" | "UnsafeCell" | "OnceStatic" | "Mutexed" | "Rwlocked" => {
                Some(format!("E4: `{w}` in entry (no state)"))
            }
            a if a.starts_with("Atomic") => Some(format!("E4: `{w}` in entry (no state)")),
            "dyn" => Some("L3: `dyn` in entry (no table)".to_string()),
            "fn" if p(k + 1, '(') => Some("L3: a function pointer type in entry".to_string()),
            r if (r.starts_with("install")
                || r.starts_with("register")
                || r.starts_with("set_"))
                && p(k + 1, '(') =>
            {
                Some(format!("L3: `{w}(`: entry registers nothing"))
            }
            m if k >= 1
                && p(k - 1, '.')
                && (p(k + 1, '(') || p(k + 1, ':'))
                && !methods.contains(&m) =>
            {
                Some(format!(
                    "L1: `.{w}(`: entry calls no method but the Arrival's own destinations ({})",
                    methods.join(", ")
                ))
            }
            _ => None,
        };
        if let Some(m) = msg {
            out.push(finding(path, line(k), m));
        }
    }
    for (k, full) in paths(toks) {
        check_path(path, line(k), &full, door, out);
    }
}

fn id_at(toks: &[Tok], k: usize, s: &str) -> bool {
    toks.get(k).is_some_and(|t| id(t, s))
}

/// Whether the next item from `k` on (its attributes skipped) is `extern "C" fn
/// entry_user_trap`.
fn exported_fn(toks: &[Tok], k: usize) -> bool {
    exports(toks, k, SYMBOL)
}

/// Whether the next item from `k` on (its attributes skipped) is `extern "C" fn <symbol>`.
fn exports(toks: &[Tok], mut k: usize, symbol: &str) -> bool {
    while k < toks.len() && !id(&toks[k], "extern") {
        if id(&toks[k], "fn") || matches!(toks[k], Tok::Punct(';' | '{')) {
            return false;
        }
        k += 1;
    }
    matches!(toks.get(k + 1), Some(Tok::Str(s)) if s == "C")
        && id_at(toks, k + 2, "fn")
        && id_at(toks, k + 3, symbol)
}

/// The keywords that a path from the crates' root may follow, `return ::a::b`: no part of it.
const BEFORE_A_PATH: [&str; 7] = ["return", "break", "in", "if", "else", "match", "while"];

/// Every path a file names, with the index of its first token: plain `a::b::c`, also with a `::`
/// before it, which is the same path here, and the leaves of `use` trees (`use a::{b, c::d}` gives
/// `a::b` and `a::c::d`). A name after a type in angle brackets, `<T>::f`, is `<_>::f`: the type's
/// own path is read by itself.
fn paths(toks: &[Tok]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let sep = |k: usize| {
        toks.get(k) == Some(&Tok::Punct(':')) && toks.get(k + 1) == Some(&Tok::Punct(':'))
    };
    let mut k = 0;
    while k < toks.len() {
        if id(&toks[k], "use") {
            let mut end = k + 1;
            while end < toks.len() && toks[end] != Tok::Punct(';') {
                end += 1;
            }
            use_tree(toks, k + 1, end, "", &mut out);
            k = end + 1;
            continue;
        }
        if let Tok::Ident(w) = &toks[k]
            && !sep(k + 1)
            && k >= 3
            && sep(k - 2)
            && toks[k - 3] == Tok::Punct('>')
        {
            out.push((k, format!("<_>::{w}")));
        }
        if let Tok::Ident(w) = &toks[k]
            && sep(k + 1)
            && !BEFORE_A_PATH.contains(&w.as_str())
        {
            let mut full = w.clone();
            let mut j = k + 1;
            while sep(j) {
                if let Some(Tok::Ident(n)) = toks.get(j + 2) {
                    full.push_str("::");
                    full.push_str(n);
                    j += 3;
                } else {
                    j += 2;
                    break;
                }
            }
            out.push((k, full));
            k = j;
            continue;
        }
        k += 1;
    }
    out
}

/// The leaves of the `use` tree in `toks[from..end]` under `prefix`.
fn use_tree(toks: &[Tok], from: usize, end: usize, prefix: &str, out: &mut Vec<(usize, String)>) {
    let mut cur = prefix.to_string();
    let mut k = from;
    while k < end {
        match &toks[k] {
            Tok::Ident(w) if w == "as" => k += 1,
            Tok::Ident(w) => {
                if !cur.is_empty() {
                    cur.push_str("::");
                }
                cur.push_str(w);
            }
            Tok::Punct('{') => {
                let Some(close) = matching(toks, k) else {
                    return;
                };
                let mut depth = 0;
                let mut start = k + 1;
                for j in k + 1..close {
                    match toks[j] {
                        Tok::Punct('{') => depth += 1,
                        Tok::Punct('}') => depth -= 1,
                        Tok::Punct(',') if depth == 0 => {
                            use_tree(toks, start, j, &cur, out);
                            start = j + 1;
                        }
                        _ => {}
                    }
                }
                use_tree(toks, start, close, &cur, out);
                return;
            }
            _ => {}
        }
        k += 1;
    }
    if cur != prefix {
        out.push((from, cur));
    }
}

/// E5/L1: a path `entry` names.
fn check_path(
    path: &str,
    line: usize,
    full: &str,
    door: &BTreeSet<String>,
    out: &mut Vec<Finding>,
) {
    let root = full.split("::").next().unwrap_or("");
    let machine = machine_of(path);
    // The one path with a type's name first `entry` may write (a): a vector of its machine's.
    let vector = || {
        let v = full.strip_prefix("UserVector::");
        machine.is_some_and(|m| m.vectors.iter().any(|(name, _)| Some(*name) == v))
    };
    if !ROOTS.contains(&root) {
        if root.starts_with(|c: char| c == '<' || c.is_uppercase()) && !vector() {
            out.push(finding(
                path,
                line,
                format!("E5/L1: `{full}`: a call through a type's path; entry calls only kernel::trap's functions, abi's svc and the Arrival's own destinations"),
            ));
        } else if root.chars().next().is_some_and(char::is_lowercase) {
            out.push(finding(
                path,
                line,
                format!("E5: `{full}`: entry names abi, kernel, hal and core only"),
            ));
        }
        return;
    }
    let ok = match root {
        "abi" => full == ABI_PATH,
        "kernel" => full
            .strip_prefix("kernel::trap::")
            .is_some_and(|f| door.contains(f)),
        "hal" => {
            full == HAL_EXIT
                || path == TRAP_FILE && HAL_EXPORT.contains(&full)
                || machine.is_some_and(|m| m.names(full))
        }
        _ => true,
    };
    if !ok {
        out.push(finding(path, line, format!("E5/L1: `{full}`: of abi entry names only {ABI_PATH}, of kernel only kernel::trap's functions, of hal only its machine's Arrival, UserVector and exception classes, UserExit, and UserTrapFn in {TRAP_FILE}")));
    }
}

/// L2: the matches of `m`'s `trap.rs`: the vector match without a catch-all, each arm's calls the
/// table's; the class match's catch-all `kernel::trap::unknown` and its other patterns exception
/// classes.
fn check_matches(path: &str, m: &Machine, toks: &[Tok], lines: &[usize], out: &mut Vec<Finding>) {
    let line = |k: usize| lines.get(k).copied().unwrap_or(0);
    let Machine {
        vectors, classes, ..
    } = *m;
    let mut classes_seen: Vec<&str> = Vec::new();
    let mut vectors_seen: Vec<&str> = Vec::new();
    for m in (0..toks.len()).filter(|&k| id(&toks[k], "match")) {
        let Some(open) = (m..toks.len()).find(|&k| toks[k] == Tok::Punct('{')) else {
            continue;
        };
        let Some(close) = matching(toks, open) else {
            continue;
        };
        let class = toks[m..open].iter().any(|t| id(t, "class"));
        let mut k = open + 1;
        while k < close {
            let start = k;
            while k + 1 < close && !(toks[k] == Tok::Punct('=') && toks[k + 1] == Tok::Punct('>')) {
                k += 1;
            }
            let pat = &toks[start..k];
            k += 2;
            let body_start = k;
            let body_end;
            if toks.get(k) == Some(&Tok::Punct('{'))
                && let Some(end) = matching(toks, k)
            {
                body_end = end + 1;
                k = end + 1;
                if toks.get(k) == Some(&Tok::Punct(',')) {
                    k += 1;
                }
            } else {
                let mut depth = 0i32;
                while k < close {
                    match toks[k] {
                        Tok::Punct('(' | '[' | '{') => depth += 1,
                        Tok::Punct(')' | ']' | '}') => depth -= 1,
                        Tok::Punct(',') if depth == 0 => break,
                        _ => {}
                    }
                    k += 1;
                }
                body_end = k.min(close);
                k += 1;
            }
            let body = &toks[body_start..body_end];
            if pat.is_empty() {
                continue;
            }
            let catch_all = catch_all_pat(pat);
            if class {
                if catch_all {
                    let unknown = body.len() >= 7
                        && id(&body[0], "kernel")
                        && id(&body[3], "trap")
                        && id(&body[6], "unknown")
                        && body.iter().filter(|t| matches!(t, Tok::Ident(_))).count() <= 5;
                    if !unknown || !id(&pat[0], "_") {
                        out.push(finding(path, line(start), "L2: the class match's catch-all goes elsewhere than kernel::trap::unknown (trap.c's default)"));
                    }
                } else if pat.iter().all(|t| {
                    matches!(t, Tok::Ident(w) if w.starts_with("EXCP_")) || *t == Tok::Punct('|')
                }) {
                    let callee = first_path(body);
                    for t in pat {
                        let Tok::Ident(c) = t else { continue };
                        match classes.iter().find(|(name, _, _)| name == c) {
                            Some((name, dest, arg)) => {
                                classes_seen.push(name);
                                let arg_ok = arg.is_empty() || body.iter().any(|t| id(t, arg));
                                if callee != *dest || !arg_ok {
                                    out.push(finding(path, line(start), format!("L2: `{c}` goes to `{callee}`; the lock sends it to `{dest}`{}", if arg.is_empty() { String::new() } else { format!(" with `{arg}`") })));
                                }
                            }
                            None => out.push(finding(
                                path,
                                line(start),
                                format!("L2: `{c}` is not a class of the lock's table"),
                            )),
                        }
                    }
                } else {
                    out.push(finding(
                        path,
                        line(start),
                        "L2: a class match arm whose pattern is not exception classes",
                    ));
                }
            } else if catch_all {
                out.push(finding(
                    path,
                    line(start),
                    "L2: the vector match has a catch-all arm (one arm for each vector)",
                ));
            } else if let [Tok::Ident(ty), _, _, Tok::Ident(v)] = pat
                && ty == "UserVector"
            {
                match vectors.iter().find(|(name, _)| name == v) {
                    Some((name, lock)) => {
                        vectors_seen.push(name);
                        let made = calls(body);
                        if made != *lock {
                            out.push(finding(
                                path,
                                line(start),
                                format!("L2: `UserVector::{v}` calls {made:?}; the lock's table says {lock:?}"),
                            ));
                        }
                    }
                    None => out.push(finding(
                        path,
                        line(start),
                        format!("L2: `UserVector::{v}` is not a vector"),
                    )),
                }
            }
        }
    }
    for (name, _, _) in classes {
        let n = classes_seen.iter().filter(|c| *c == name).count();
        if n != 1 {
            out.push(finding(
                path,
                1,
                format!(
                    "L2: `{name}` has {n} arms in the class match; exactly one (the lock's table)"
                ),
            ));
        }
    }
    for (name, _) in vectors {
        let n = vectors_seen.iter().filter(|c| *c == name).count();
        if n != 1 {
            out.push(finding(
                path,
                1,
                format!("L2: `UserVector::{name}` has {n} arms in the vector match; exactly one"),
            ));
        }
    }
}

/// The first path of `body` (`kernel::trap::msr` of `kernel::trap::msr(t, s)`), or its first
/// word.
fn first_path(body: &[Tok]) -> String {
    let mut out = String::new();
    let mut k = 0;
    while k < body.len() {
        match &body[k] {
            Tok::Ident(w) => {
                out.push_str(w);
                if body.get(k + 1) == Some(&Tok::Punct(':'))
                    && body.get(k + 2) == Some(&Tok::Punct(':'))
                {
                    out.push_str("::");
                    k += 3;
                    continue;
                }
                return out;
            }
            _ if out.is_empty() => k += 1,
            _ => return out,
        }
    }
    out
}

/// A catch-all pattern: `_` or a binding.
fn catch_all_pat(pat: &[Tok]) -> bool {
    pat.len() == 1
        && (id(&pat[0], "_")
            || matches!(&pat[0], Tok::Ident(w) if w.chars().next().is_some_and(char::is_lowercase)))
}

/// The file of `sys/entry/` that defines `symbol`, one of [`HAL_EXTERNALS`], the only Rust that
/// names it.
fn home_of(symbol: &str) -> &'static str {
    if symbol == START_SYMBOL {
        BOOT_FILE
    } else {
        TRAP_FILE
    }
}

/// H7 and H8 over `tree`.
pub(crate) fn check_hal(tree: &Tree) -> Vec<Finding> {
    let mut out = Vec::new();
    let hal_files = || tree.iter().filter(|(k, _)| k.starts_with("sys/hal/"));
    let hal_labels: BTreeSet<String> = hal_files()
        .filter(|(k, _)| k.ends_with(".S"))
        .flat_map(|(_, t)| labels(t))
        .chain(
            hal_files()
                .filter(|(k, _)| k.ends_with(".ld"))
                .flat_map(|(_, t)| ld_symbols(t)),
        )
        .collect();
    let mut starts: Vec<(&str, usize)> = Vec::new();
    for (path, text) in tree {
        let in_hal = path.starts_with("sys/hal/");
        if path.ends_with(".rs") {
            let lx = lex_pos(text);
            let toks = &lx.toks;
            for (k, t) in toks.iter().enumerate() {
                let line = lx.lines.get(k).copied().unwrap_or(0);
                match t {
                    Tok::Ident(w) if GONE.contains(&w.as_str()) => {
                        out.push(finding(path, line, format!("H7: `{w}`: the registration of a trap's handler is gone (decision 56)")));
                    }
                    Tok::Ident(w)
                        if !in_hal
                            && TOKENS.contains(&w.as_str())
                            && !path.starts_with(TRAP_DIR)
                            && !is_door_machine(path) =>
                    {
                        out.push(finding(
                            path,
                            line,
                            format!("H7: `{w}` named outside hal, entry and kernel::trap"),
                        ));
                    }
                    Tok::Ident(w)
                        if in_hal
                            && GONE_HAL.contains(&w.as_str())
                            && k >= 1
                            && id(&toks[k - 1], "fn") =>
                    {
                        out.push(finding(
                            path,
                            line,
                            format!("H8: `fn {w}` in hal (the classification is entry's)"),
                        ));
                    }
                    Tok::Ident(w)
                        if HAL_EXTERNALS.contains(&w.as_str())
                            && !(path == home_of(w)
                                && k >= 1
                                && (id(&toks[k - 1], "fn") || toks[k - 1] == Tok::Punct('='))) =>
                    {
                        out.push(finding(
                            path,
                            line,
                            format!("H8: `{w}` named in Rust outside its definition"),
                        ));
                    }
                    Tok::Str(s) if s.contains(SYMBOL) => {
                        out.push(finding(
                            path,
                            line,
                            format!("H8: a string names `{SYMBOL}`"),
                        ));
                    }
                    Tok::Str(s) if in_hal && s.contains(START_SYMBOL) => {
                        out.push(finding(
                            path,
                            line,
                            format!("H8: a string of hal's names `{START_SYMBOL}`"),
                        ));
                    }
                    _ => {}
                }
            }
        } else if path.ends_with(".ld") {
            for name in HAL_EXTERNALS {
                if text.contains(name) && (in_hal || name == SYMBOL) {
                    out.push(finding(
                        path,
                        1,
                        format!("H8: the linker script names `{name}`"),
                    ));
                }
            }
        } else if path.ends_with(".S") && in_hal {
            if path.starts_with(AMD64_DIR) {
                check_hal_s_amd64(path, text, &hal_labels, &mut out);
            } else {
                check_hal_s(path, text, &hal_labels, &mut out);
            }
            starts.extend(start_calls(text).into_iter().map(|n| (path.as_str(), n)));
        }
    }
    check_arms_amd64(tree, &mut out);
    for file in START_FILES {
        let here = starts.iter().filter(|(p, _)| *p == file);
        match here.clone().count() {
            1 => {}
            0 => out.push(finding(
                file,
                1,
                format!("H8: no call of `{START_SYMBOL}`; exactly one, here"),
            )),
            _ => out.extend(here.map(|&(path, line)| {
                finding(
                    path,
                    line,
                    format!("H8: a call of `{START_SYMBOL}`; exactly one in the file"),
                )
            })),
        }
    }
    for (path, line) in starts {
        if !START_FILES.contains(&path) {
            out.push(finding(
                path,
                line,
                format!("H8: a call of `{START_SYMBOL}` outside a machine's start.S"),
            ));
        }
    }
    out
}

/// The symbols a linker script defines (`name = .`, `PROVIDE(name = .)`).
fn ld_symbols(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let (left, right) = l.split_once('=')?;
            let name = left.trim().trim_start_matches("PROVIDE(").trim();
            (!right.starts_with('=')
                && !name.is_empty()
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
            .then(|| name.to_string())
        })
        .collect()
}

/// Whether `s` is one of `hal`'s own symbols: a label, or one a macro's label (`name_\arg`)
/// makes.
fn is_hals(hal_labels: &BTreeSet<String>, s: &str) -> bool {
    hal_labels.contains(s)
        || hal_labels.iter().any(|l| {
            l.split_once('\\')
                .is_some_and(|(p, _)| !p.is_empty() && s.starts_with(p) && s.len() > p.len())
        })
}

/// The statements of a `.S` line's code: its words, one list per statement (`;` ends one);
/// a label before an instruction is its first word.
fn statements(code: &str) -> Vec<Vec<&str>> {
    code.split(';')
        .map(|s| {
            s.split(|c: char| !(c.is_ascii_alphanumeric() || "_.\\{}".contains(c)))
                .filter(|w| !w.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|ws| !ws.is_empty())
        .collect()
}

/// The lines of a `.S` with a `bl kernel_start` (amd64's: `call kernel_start`); one in a macro's or a repeat's body counts
/// twice, since the assembler may write it any number of times.
fn start_calls(text: &str) -> Vec<usize> {
    let mut in_comment = false;
    let mut depth = 0usize;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let code = code_of(line, &mut in_comment);
        for ws in statements(&code) {
            match ws[0] {
                ".macro" | ".rept" | ".irp" | ".irpc" => depth += 1,
                ".endm" | ".endr" => depth = depth.saturating_sub(1),
                _ => {}
            }
            // A label may be on the line, before the instruction.
            if ws.ends_with(&["bl", START_SYMBOL]) || ws.ends_with(&["call", START_SYMBOL]) {
                out.push(i + 1);
                if depth > 0 {
                    out.push(i + 1);
                }
            }
        }
    }
    out
}

/// The names of `code` whose address it stores or computes other than by a branch: a data
/// word's (`.quad name`), a literal's (`=name`), a relocation's (`:lo12:name`).
fn addressed(code: &str) -> Vec<&str> {
    const DATA: [&str; 12] = [
        ".quad", ".xword", ".8byte", ".octa", ".word", ".long", ".4byte", ".int", ".hword",
        ".short", ".2byte", ".byte",
    ];
    let word = |s: &str| -> usize {
        s.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .unwrap_or(s.len())
    };
    let mut out = Vec::new();
    for ws in statements(code) {
        if let Some(k) = ws.iter().position(|w| DATA.contains(w)) {
            out.extend(&ws[k + 1..]);
        }
    }
    for (k, c) in code.char_indices() {
        let rest = &code[k + c.len_utf8()..];
        let name = match c {
            '=' => rest.trim_start(),
            ':' => match rest.split_once(':') {
                Some((op, after))
                    if !op.is_empty()
                        && op.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') =>
                {
                    after
                }
                _ => continue,
            },
            _ => continue,
        };
        out.push(&name[..word(name)]);
    }
    out.retain(|w| w.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_' || c == '.'));
    out
}

/// The labels a `.S` defines (`name:` at a line's start; numeric local labels apart; a macro's
/// label keeps its `\` part).
fn labels(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let (name, _) = l.trim_start().split_once(':')?;
            let first = name.chars().next()?;
            (!first.is_ascii_digit()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '\\'))
            .then(|| name.to_string())
        })
        .collect()
}

/// The code of a `.S` line, comments apart (`in_comment` carries a `/* .. */` over lines).
fn code_of(line: &str, in_comment: &mut bool) -> String {
    let mut code = String::new();
    let mut rest = line;
    loop {
        if *in_comment {
            match rest.find("*/") {
                Some(k) => {
                    *in_comment = false;
                    rest = &rest[k + 2..];
                }
                None => break,
            }
        } else if let Some(k) = rest.find("/*") {
            code.push_str(&rest[..k]);
            *in_comment = true;
            rest = &rest[k + 2..];
        } else {
            code.push_str(rest.split("//").next().unwrap_or(""));
            break;
        }
    }
    code
}

/// The instruction or the directive of an AT&T statement of `.S` code (`code` without its
/// comments), and the names among its operands: a register (`%rax`), a number, an operand of
/// `global_asm!` (between braces) and a macro's argument are none.
fn att_names(code: &str) -> (&str, Vec<&str>) {
    let word = |c: char| c.is_ascii_alphanumeric() || "_.\\{}%".contains(c);
    let mut words = code
        .split(|c: char| !word(c))
        .filter(|w| !w.is_empty())
        .skip_while(|w| code.contains(&format!("{w}:")) || ["rep", "lock"].contains(w));
    let op = words.next().unwrap_or("");
    let names = words
        .filter(|w| w.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_' || c == '.'))
        .collect();
    (op, names)
}

/// H8 on one of amd64's `.S` files of `hal`: every name an instruction or a data word uses is
/// `hal`'s own, or one of [`HAL_EXTERNALS`] as the whole operand of a `call`. Where
/// `entry_user_trap` is called from is [`check_arms_amd64`]'s.
fn check_hal_s_amd64(
    path: &str,
    text: &str,
    hal_labels: &BTreeSet<String>,
    out: &mut Vec<Finding>,
) {
    /// The directives whose words name nothing the image holds.
    const NO_NAME: [&str; 16] = [
        ".section",
        ".pushsection",
        ".text",
        ".data",
        ".bss",
        ".globl",
        ".type",
        ".size",
        ".align",
        ".balign",
        ".p2align",
        ".macro",
        ".purgem",
        ".code32",
        ".code64",
        ".org",
    ];
    let mut in_comment = false;
    for (i, line) in text.lines().enumerate() {
        let code = code_of(line, &mut in_comment);
        let code = code.split('#').next().unwrap_or("");
        for statement in code.split(';') {
            let (op, names) = att_names(statement);
            if NO_NAME.contains(&op) {
                continue;
            }
            for name in names {
                // The statement after its label, whole: no offset, and no word that holds the address.
                let external = HAL_EXTERNALS.contains(&name);
                let words = statement.rsplit(':').next().unwrap_or("");
                let called = words.split_whitespace().eq(["call", name]);
                if called && external || !external && is_hals(hal_labels, name) {
                    continue;
                }
                out.push(finding(
                    path,
                    i + 1,
                    format!(
                        "H8: hal's assembly names `{name}`, above hal; only {}, each as `call NAME`",
                        HAL_EXTERNALS.join(" and ")
                    ),
                ));
            }
        }
    }
}

/// A label or a statement of an AT&T `.S`, with where it is.
struct Line {
    /// Its line, from 1.
    at: usize,
    /// Whether it is in the body of a macro or of a repeat.
    repeated: bool,
    /// The function's label it is under (neither numeric nor `.L`), empty before the first and
    /// `.macro NAME` in a macro's body, which is no function's.
    under: String,
    /// The label's name, or `None` for a statement.
    label: Option<String>,
    /// The statement, its words one space apart; empty for a label.
    text: String,
}

/// The labels and the statements of an AT&T `.S`, comments apart.
fn att_lines(text: &str) -> Vec<Line> {
    let mut in_comment = false;
    let mut depth = 0usize;
    let mut under = String::new();
    let mut around = None;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let code = code_of(line, &mut in_comment);
        let code = code.split('#').next().unwrap_or("");
        for statement in code.split(';') {
            let mut rest = statement.trim();
            while let Some((name, after)) = rest.split_once(':')
                && !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_.$\\".contains(c))
            {
                if !name.starts_with(".L") && !name.starts_with(|c: char| c.is_ascii_digit()) {
                    under = name.to_string();
                }
                out.push(Line {
                    at: i + 1,
                    repeated: depth > 0,
                    under: under.clone(),
                    label: Some(name.to_string()),
                    text: String::new(),
                });
                rest = after.trim();
            }
            if rest.is_empty() {
                continue;
            }
            let text = rest.split_whitespace().collect::<Vec<_>>().join(" ");
            match text.split(' ').next().unwrap_or("") {
                ".macro" => {
                    depth += 1;
                    let name = text.split([' ', ',']).nth(1).unwrap_or("");
                    around = Some(core::mem::replace(&mut under, format!(".macro {name}")));
                }
                ".rept" | ".irp" | ".irpc" => depth += 1,
                ".endm" => {
                    depth = depth.saturating_sub(1);
                    under = around.take().unwrap_or_default();
                }
                ".endr" => depth = depth.saturating_sub(1),
                _ => {}
            }
            out.push(Line {
                at: i + 1,
                repeated: depth > 0,
                under: under.clone(),
                label: None,
                text,
            });
        }
    }
    out
}

/// The numeric label that `to` names (`2f`, `1b`), and whether it is the next one or the last one.
fn numeric(to: &str) -> Option<(&str, bool)> {
    let (n, next) = match (to.strip_suffix('f'), to.strip_suffix('b')) {
        (Some(n), _) => (n, true),
        (_, Some(n)) => (n, false),
        _ => return None,
    };
    (!n.is_empty() && n.bytes().all(|c| c.is_ascii_digit())).then_some((n, next))
}

/// H8 on where the stubs of amd64 may jump: to a name, whole, or to a numeric label of the same
/// function (or macro). So the place of another function that a statement can reach is one with a
/// name of its own, which [`check_arms_amd64`] looks for.
fn check_jumps_amd64(code: &[&Line], out: &mut Vec<Finding>) {
    for (i, l) in code.iter().enumerate() {
        let mut bad = |why: &str| {
            out.push(finding(
                STUBS_AMD64,
                l.at,
                format!("H8: `{}` {why}", l.text),
            ));
        };
        let here = |m: &&&Line| m.under == l.under;
        let words = l
            .text
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
        for (n, next) in words.filter_map(numeric) {
            let is = |m: &&Line| m.label.as_deref() == Some(n);
            let found = if next {
                code[i + 1..].iter().take_while(here).any(is)
            } else {
                code[..i].iter().rev().take_while(here).any(is)
            };
            if !found {
                bad("names a label that its own function has not there");
            }
        }
        let (op, to) = l.text.split_once(' ').unwrap_or((&l.text, ""));
        let name = |c: char| c.is_ascii_alphanumeric() || "_.\\{}".contains(c);
        if (op.starts_with('j') || op.starts_with("call")) && !to.chars().all(name) {
            bad("goes to no plain name");
        }
    }
}

/// H8 on where amd64's assembly calls `entry_user_trap`: once in each arm of [`ARMS_AMD64`] and
/// nowhere else, since what the function takes the frame for is that arm's word. So the arm is held
/// too: the way to it, which is what says that a program was interrupted, and the vectors it passes.
fn check_arms_amd64(tree: &Tree, out: &mut Vec<Finding>) {
    let call = format!("call {SYMBOL}");
    for (path, text) in tree {
        if !path.starts_with(AMD64_DIR) || !path.ends_with(".S") {
            continue;
        }
        for l in att_lines(text) {
            if l.text != call {
                continue;
            }
            let arm = path == STUBS_AMD64 && ARMS_AMD64.iter().any(|a| a.label == l.under);
            if !arm || l.repeated {
                out.push(finding(
                    path,
                    l.at,
                    format!(
                        "H8: `{call}` outside the arms of {STUBS_AMD64} that a program's trap takes"
                    ),
                ));
            }
        }
    }
    let lines = att_lines(tree.get(STUBS_AMD64).map_or("", String::as_str));
    // A directive is no step of the way: what is before a label is what the CPU ran.
    let code: Vec<&Line> = lines.iter().filter(|l| !l.text.starts_with('.')).collect();
    check_jumps_amd64(&code, out);
    for arm in &ARMS_AMD64 {
        let start = code
            .iter()
            .position(|l| l.label.as_deref() == Some(arm.label));
        let at = start.map_or(1, |k| code[k].at);
        let mut bad = |why: String| {
            out.push(finding(
                STUBS_AMD64,
                at,
                format!("H8: `{}`: {why}", arm.label),
            ));
        };
        let Some(start) = start else {
            bad(format!("no such arm; it holds one `{call}`"));
            continue;
        };
        let body: Vec<&str> = code[start + 1..]
            .iter()
            .take_while(|l| l.under == arm.label)
            .map(|l| l.label.as_deref().unwrap_or(l.text.as_str()))
            .collect();
        // A label of its own is a way in past its beginning, for any code that can name it. The special
        // arm has numeric ones, which its own code alone can (`check_jumps_amd64`).
        let special = matches!(arm.way, Way::Tests(_));
        if let Some(name) = code[start + 1..]
            .iter()
            .take_while(|l| l.under == arm.label)
            .filter_map(|l| l.label.as_deref())
            .find(|name| !special || name.starts_with('.'))
        {
            bad(format!("the label `{name}` in it is another way in"));
        }
        let calls = body.iter().filter(|t| **t == call).count();
        if calls != 1 {
            bad(format!("it holds {calls} `{call}`; exactly one"));
        }
        // The kernel's side of the special arm is the one other call.
        let other = match arm.way {
            Way::Tests(kernel) => format!("call {kernel}"),
            Way::Falls(_) | Way::Syscall => String::new(),
        };
        if let Some(t) = body
            .iter()
            .find(|t| t.starts_with("call") && **t != call && **t != other)
        {
            bad(format!("a `{t}`: it calls {SYMBOL} and nothing else"));
        }
        let passed: Vec<&str> = body
            .iter()
            .filter_map(|t| t.strip_prefix("movl $")?.strip_suffix(",%esi"))
            .collect();
        if passed != arm.vectors {
            bad(format!(
                "it passes {passed:?} in %esi, not {:?}",
                arm.vectors
            ));
        }
        // Nothing jumps to it, or takes its address: its test, or the CPU, is the only way.
        let named = |t: &str| {
            t.split(|c: char| !(c.is_ascii_alphanumeric() || "_.".contains(c)))
                .any(|w| w == arm.label)
        };
        if !special && let Some(l) = code.iter().find(|l| l.label.is_none() && named(&l.text)) {
            bad(format!("`{}` (line {}) names it", l.text, l.at));
        }
        match arm.way {
            Way::Falls(kernel) => {
                let before = start.checked_sub(2).map(|k| {
                    let w = &code[k..start];
                    (w[0].text.as_str(), w[1].text.as_str())
                });
                let je = format!("je {kernel}");
                if before != Some(("testb ${SEL_RPL},24(%rsp)", je.as_str())) {
                    bad(format!(
                        "what is before it is not its test of the saved %cs and a `{je}`"
                    ));
                }
                if body.first() != Some(&"swapgs") {
                    bad("it does not begin with a swapgs".to_string());
                }
            }
            Way::Syscall => {
                if body.get(..2) != Some(&["endbr64", "swapgs"]) {
                    bad("it does not begin with an endbr64 and a swapgs".to_string());
                }
            }
            Way::Tests(_) => {
                // testb; jne N; the kernel's call; jmp M; N:; ours; M:. No jump before N: goes round
                // the test, or from the kernel's side to ours.
                let lands = |i: usize| {
                    let (n, next) = numeric(body[i].split_once(' ')?.1)?;
                    if next {
                        (i + 1..body.len()).find(|&k| body[k] == n)
                    } else {
                        (0..i).rev().find(|&k| body[k] == n)
                    }
                };
                let test = body
                    .iter()
                    .position(|t| *t == "testb ${SEL_RPL},{TF_CS}(%rsp)");
                let side = test.and_then(|k| {
                    body.get(k + 1)?.strip_prefix("jne ")?;
                    Some((k + 1, lands(k + 1)?))
                });
                let ours = body.iter().position(|t| *t == call);
                let theirs = body.iter().position(|t| *t == other);
                let sides = match (side, ours, theirs) {
                    (Some((jne, to)), Some(ours), Some(theirs)) => {
                        let round = |i: usize| lands(i).is_some_and(|k| jne <= k && k <= ours);
                        jne < theirs
                            && theirs < to
                            && to < ours
                            && body[to - 1].starts_with("jmp ")
                            && lands(to - 1).is_some()
                            && !(0..to).any(|i| i != jne && body[i].starts_with('j') && round(i))
                    }
                    _ => false,
                };
                if !sides {
                    bad(
                        "its test of the saved %cs does not part the kernel's call from ours"
                            .to_string(),
                    );
                }
                if body.contains(&"swapgs") {
                    bad("a swapgs: whose %gs it found is what it asks the register".to_string());
                }
            }
        }
    }
}

/// H8 on one of `hal`'s `.S` files, arm64's.
fn check_hal_s(path: &str, text: &str, hal_labels: &BTreeSet<String>, out: &mut Vec<Finding>) {
    let mut in_comment = false;
    let mut handler: Option<(String, usize, usize)> = None;
    let done = |h: Option<(String, usize, usize)>, out: &mut Vec<Finding>| {
        if let Some((name, at, calls)) = h
            && calls != 1
        {
            out.push(finding(
                path,
                at,
                format!("H8: `{name}` holds {calls} `bl {SYMBOL}`; exactly one"),
            ));
        }
    };
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let code = code_of(line, &mut in_comment);
        let t = code.trim();
        if let Some(label) = t.strip_suffix(':')
            && !label.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            done(handler.take(), out);
            if label.starts_with("handle_el0_") {
                handler = Some((label.to_string(), n, 0));
            }
            continue;
        }
        let ws: Vec<&str> = t
            .split(|c: char| {
                !(c.is_ascii_alphanumeric()
                    || c == '_'
                    || c == '.'
                    || c == '\\'
                    || c == '{'
                    || c == '}')
            })
            .filter(|w| !w.is_empty())
            .collect();
        if ws.first() == Some(&".macro") && ws.get(1) == Some(&"do_ast") {
            out.push(finding(
                path,
                n,
                "H8: the macro do_ast in hal (the AST loop is the kernel's)",
            ));
        }
        let op = ws.first().copied().unwrap_or("");
        for name in HAL_EXTERNALS {
            if statements(&code)
                .iter()
                .any(|s| s.contains(&name) && *s != ["bl", name])
            {
                out.push(finding(
                    path,
                    n,
                    format!(
                        "H8: `{name}` is not a `bl` operand here (never adr, adrp, ldr or data)"
                    ),
                ));
            }
        }
        for s in addressed(&code) {
            if !is_hals(hal_labels, s) && !HAL_EXTERNALS.contains(&s) {
                out.push(finding(
                    path,
                    n,
                    format!("H8: hal's assembly takes the address of `{s}`, above hal"),
                ));
            }
        }
        if handler.is_some() && (op == "blr" || op == "bl" && ws.get(1) != Some(&SYMBOL)) {
            out.push(finding(
                path,
                n,
                format!("H8: a `{t}` in an EL0 handler: it calls {SYMBOL} and nothing else"),
            ));
        }
        if op == "bl"
            && ws.get(1) == Some(&SYMBOL)
            && let Some(h) = handler.as_mut()
        {
            h.2 += 1;
        }
        let target = match op {
            "b" | "bl" | "b.ne" | "b.eq" | "cbz" | "cbnz" | "tbz" | "tbnz" | "adrp" | "adr" => {
                ws.last().copied()
            }
            "add" if code.contains(":lo12:") => ws.last().copied(),
            _ => None,
        };
        if let Some(s) = target {
            let local = s
                .trim_end_matches(['b', 'f'])
                .chars()
                .all(|c| c.is_ascii_digit());
            let operand = s.starts_with('{') || s.contains('\\') || s.starts_with('#');
            if !local && !operand && !is_hals(hal_labels, s) && !HAL_EXTERNALS.contains(&s) {
                out.push(finding(
                    path,
                    n,
                    format!(
                        "H8: hal's assembly names `{s}`, above hal; only {}",
                        HAL_EXTERNALS.join(" and ")
                    ),
                ));
            }
        }
    }
    done(handler.take(), out);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// arm64's.
    const START_FILE: &str = START_FILES[0];

    /// `hal`'s `start.S`, with its one call and the names its data words may have.
    const GOOD_START: &str = "/* calls kernel_start */\n_start:\n\tadrp\tx0, pagetable\n\tadd\tx0, x0, :lo12:pagetable\n\tbl\tkernel_start\n.Lbss:\n\t.quad\t__bss_start\nesym:\t.xword\tend\n\t.quad\t{MAIR}, 0x10\npagetable:\n\t.byte\t\\c, 0, 0\n";

    /// amd64's, in its syntax.
    const GOOD_START_AMD64: &str = "/* calls kernel_start */\n\t.section .text.locore0,\"ax\"\nstart:\tmovw\t$0x1234,0x472\t# warm kern_foo\n1:\tmovl\t$tmpstk - {KERNBASE},%esp\n\trep movsb\n\tjz\t1b\n\tcall\t{BOOT_LANDING}\n\tcall\tkernel_start\n\t.long\tstart - {KERNBASE}\ntmpstk:\n";

    /// The crate's root: two modules and the host's `main`.
    const GOOD_ROOT: &str = "#![cfg_attr(target_os = \"none\", no_std)]\n#![cfg_attr(target_os = \"none\", no_main)]\n#![deny(unsafe_code)]\n\
        #[cfg(target_os = \"none\")]\nmod arch;\nmod boot;\n\
        #[cfg(not(target_os = \"none\"))]\nfn main() {\n eprintln!(\"bsd\");\n std::process::exit(2);\n}\n";

    /// The boot's file, with its one export.
    const GOOD_BOOT: &str = "use hal::boot::{KernelStartFn, LoaderArgs};\nuse kernel::base::init::{AbiInfo, start};\n\
        static ABI: AbiInfo = AbiInfo { syscalls: abi::sysent::INFO.syscalls, child_return: abi::arch::current::CHILD_RETURN };\n\
        #[allow(unsafe_code, reason = \"x\")]\n#[unsafe(no_mangle)]\nextern \"C\" fn kernel_start(args: LoaderArgs) -> ! {\n start(args, &ABI)\n}\n\
        const _: KernelStartFn = kernel_start;\n";

    /// The trap's export, one for every machine.
    const GOOD_EXPORT: &str = "use hal::arch::current::usertrap::{Arrival, UserTrapFn, UserVector};\nuse hal::cpu::usertrap::UserExit;\n\
        #[cfg(target_arch = \"x86_64\")]\nuse super::amd64::trap::user_trap;\n#[cfg(target_arch = \"aarch64\")]\nuse super::arm64::trap::user_trap;\n\
        #[allow(unsafe_code)]\n#[unsafe(no_mangle)]\nextern \"C\" fn entry_user_trap(a: Arrival, v: UserVector) -> UserExit {\n user_trap(a, v)\n}\n\
        const _: UserTrapFn = entry_user_trap;\n";

    const ARM64_TRAP: &str = "sys/entry/arch/arm64/trap.rs";
    const AMD64_TRAP: &str = "sys/entry/arch/amd64/trap.rs";

    /// amd64's match: a vector for each way in, no class.
    const GOOD_AMD64: &str = "use hal::arch::amd64::usertrap::{Arrival, UserVector};\nuse hal::cpu::usertrap::UserExit;\n\
        pub(crate) fn user_trap(a: Arrival, v: UserVector) -> UserExit {\n match v {\n\
        UserVector::Syscall => { abi::arch::current::svc(&kernel::trap::svc(a)); kernel::trap::leave() }\n\
        UserVector::Trap => { let (t, s) = kernel::trap::begin(a); kernel::trap::usertrap(t, s); kernel::trap::leave() }\n\
        UserVector::Intr => { a.intr(); kernel::trap::exit() }\n UserVector::Nmi => kernel::trap::nmi(a),\n\
        UserVector::DoubleFault => kernel::trap::double_fault(a),\n UserVector::MachineCheck => kernel::trap::machine_check(a),\n }\n}\n";

    /// amd64's stubs: the four arms that a program's trap takes, and the kernel's.
    const GOOD_STUBS: &str = "/* entry_user_trap, in each arm */\n\
        .macro G\n\tswapgs\n.endm\n\
        alltraps:\n\ttestb\t${SEL_RPL},24(%rsp)\t/* %cs */\n\tje\talltraps_kern\n\t.size\talltraps, . - alltraps\n\
        \t.type\talltraps_user,@function\nalltraps_user:\n\tswapgs\n\tG\n\tmovq\t%rsp,%rdi\n\tmovl\t${USER_TRAP},%esi\n\tcall\tentry_user_trap\n\tjmp\thal_user_return\n\
        alltraps_kern:\n\tcall\t{KERNTRAP}\n\tiretq\n\
        alltraps_special:\n\ttestb\t${SEL_RPL},{TF_CS}(%rsp)\n\tjne\t2f\n\tcall\t{SPECIAL_TRAP}\n\tjmp\t4f\n\
        2:\tmovl\t${USER_NMI},%esi\n\tje\t3f\n\tmovl\t${USER_DOUBLE_FAULT},%esi\n\tje\t3f\n\tmovl\t${USER_MACHINE_CHECK},%esi\n\
        3:\tcall\tentry_user_trap\n4:\tiretq\n\
        intr_common:\n\ttestb\t${SEL_RPL},24(%rsp)\n\tje\tintr_kern\n\
        intr_user:\n\tswapgs\n\tmovl\t${USER_INTR},%esi\n\tcall\tentry_user_trap\n\tjmp\thal_user_return\n\
        intr_kern:\n\tcall\t{KERNINTR}\n\tiretq\n\
        \t.globl\thal_syscall\nhal_syscall:\n\tendbr64\n\tswapgs\n\tmovl\t${USER_SYSCALL},%esi\n\tcall\tentry_user_trap\n\
        .macro H s\n\tmovl\t$\\s,%esi\n\tcall\t{EXIT_WRONG}\n.endm\n\
        hal_syscall_return:\n\tH 1\n\tsysretq\nhal_user_return:\n\tiretq\n";

    /// The crate's build script.
    const GOOD_BUILD: &str = "#[allow(clippy::panic)]\nfn main() { for x in std::env::vars() { if true { panic!() } } }\n";

    /// A tree that holds every rule: entry's root, its two exported functions and the
    /// match, hal's handlers.
    fn good() -> Tree {
        let mut t = Tree::new();
        t.insert(ROOT_FILE.into(), GOOD_ROOT.into());
        t.insert(BOOT_FILE.into(), GOOD_BOOT.into());
        t.insert(BUILD_FILE.into(), GOOD_BUILD.into());
        t.insert(
            "sys/entry/Cargo.toml".into(),
            "[package]\nname = \"entry\"\n[dependencies]\nabi = { path = \"../abi\" }\nhal = { path = \"../hal\" }\nkernel = { path = \"../kernel\" }\n[lints]\nworkspace = true\n".into(),
        );
        t.insert(
            ARM64_TRAP.into(),
            "use hal::arch::arm64::include::armreg::{EXCP_BRANCH_TGT, EXCP_BRK, EXCP_DATA_ABORT_L, EXCP_FP_SIMD, EXCP_FPAC, EXCP_INSN_ABORT_L, EXCP_MSR, EXCP_PC_ALIGN, EXCP_SOFTSTP_EL0, EXCP_SP_ALIGN, EXCP_SVC, EXCP_SVE, EXCP_TRAP_FP, EXCP_UNKNOWN};\n\
             use hal::arch::arm64::usertrap::{Arrival, UserVector};\n\
             use hal::cpu::usertrap::UserExit;\n\
             #[inline]\n\
             pub(crate) fn user_trap(a: Arrival, v: UserVector) -> UserExit {\n\
             match v { UserVector::Sync => do_el0_sync(a), UserVector::Irq => { a.irq(); kernel::trap::exit() } UserVector::Fiq => { a.fiq(); kernel::trap::exit() } UserVector::SError => a.serror(), }\n}\n\
             fn do_el0_sync(a: Arrival) -> UserExit {\n let (t, s) = kernel::trap::begin(a);\n\
             match s.class { EXCP_UNKNOWN => kernel::trap::undefined(t, s), EXCP_SVE => kernel::trap::sve(t), EXCP_FP_SIMD | EXCP_TRAP_FP => kernel::trap::fpu(t), EXCP_BRANCH_TGT => kernel::trap::bti(t, s), EXCP_MSR => kernel::trap::msr(t, s), EXCP_FPAC => kernel::trap::fpac(t, s), EXCP_SVC => abi::arch::current::svc(&kernel::trap::svc(t)), EXCP_INSN_ABORT_L => kernel::trap::udata_abort(t, s, true), EXCP_PC_ALIGN => kernel::trap::pc_align(t, s), EXCP_SP_ALIGN => kernel::trap::sp_align(t, s), EXCP_DATA_ABORT_L => kernel::trap::udata_abort(t, s, false), EXCP_BRK => kernel::trap::breakpoint(t, s), EXCP_SOFTSTP_EL0 => kernel::trap::single_step(t, s), _ => kernel::trap::unknown(t, s), }\n\
             kernel::trap::leave()\n}\n"
                .into(),
        );
        t.insert(TRAP_FILE.into(), GOOD_EXPORT.into());
        t.insert(AMD64_TRAP.into(), GOOD_AMD64.into());
        t.insert(STUBS_AMD64.into(), GOOD_STUBS.into());
        t.insert(
            "sys/kernel/trap/mod.rs".into(),
            "mod mi;\npub use mi::*;\n".into(),
        );
        t.insert(
            "sys/kernel/trap/mi.rs".into(),
            "pub fn begin() {}\npub fn usertrap() {}\npub fn undefined() {}\npub fn sve() {}\npub fn fpu() {}\npub fn bti() {}\npub fn msr() {}\npub fn fpac() {}\npub fn svc() {}\npub fn udata_abort() {}\npub fn pc_align() {}\npub fn sp_align() {}\npub fn breakpoint() {}\npub fn single_step() {}\npub fn unknown() {}\npub fn nmi() {}\npub fn double_fault() {}\npub fn machine_check() {}\npub fn leave() {}\npub fn exit() {}\nfn hidden() {}\n".into(),
        );
        t.insert(
            "sys/hal/arch/arm64/exception.S".into(),
            "handle_el0_sync:\n\tmov\tx0, sp\n\tbl\tentry_user_trap\n\tb\thal_user_return\nhal_user_return:\n\tbl\thal_user_return\n\tb\t1f\n1:\n".into(),
        );
        t.insert(START_FILE.into(), GOOD_START.into());
        t.insert(START_FILES[1].into(), GOOD_START_AMD64.into());
        t.insert(
            "sys/hal/arch/arm64/kernel.ld".into(),
            "PROVIDE(end = .);\n__bss_start = .;\n".into(),
        );
        t
    }

    fn rules(t: &Tree) -> Vec<String> {
        check_entry(t)
            .into_iter()
            .chain(check_hal(t))
            .map(|f| f.message.split(':').next().unwrap_or("").to_string())
            .collect()
    }

    /// `good()` passes; `edit` makes exactly the finding `rule`.
    fn fails(rule: &str, edit: impl FnOnce(&mut Tree)) {
        let mut t = good();
        edit(&mut t);
        let r = rules(&t);
        assert!(r.iter().any(|x| x == rule), "{rule} not found in {r:?}");
    }

    fn edit_trap(t: &mut Tree, from: &str, to: &str) {
        let s = t.get_mut(ARM64_TRAP).unwrap();
        assert!(s.contains(from), "{from}");
        *s = s.replacen(from, to, 1);
    }

    #[test]
    fn the_good_tree_passes() {
        assert_eq!(rules(&good()), Vec::<String>::new());
    }

    #[test]
    fn e1_no_assembly_in_entry() {
        fails("E1", |t| {
            t.insert("sys/entry/arch/arm64/vectors.S".into(), "nop\n".into());
        });
        fails("E1", |t| {
            edit_trap(
                t,
                "fn do_el0_sync",
                "core::arch::global_asm!(\"nop\");\nfn do_el0_sync",
            )
        });
    }

    #[test]
    fn e2_nothing_names_entry() {
        fails("E2", |t| {
            edit_trap(t, "fn do_el0_sync(a", "pub fn do_el0_sync(a")
        });
        fails("E2", |t| {
            t.insert("sys/kernel/x.rs".into(), "fn f() { entry::x(); }\n".into());
        });
        // No file outside the crate names it any more, whoever builds the image.
        for path in ["sys/kernel/x.rs", "sys/stand/main.rs"] {
            fails("E2", |t| {
                t.insert(path.into(), "extern crate entry as _;\n".into());
            });
        }
        for text in [
            "[dependencies]\nentry = { path = \"../entry\" }\n",
            "[dependencies]\nentry.workspace = true\n",
            "[dependencies.entry]\npath = \"../x\"\n",
            "[dependencies.x]\npath = \"../entry\"\n",
            "[build-dependencies]\nx = { package = \"entry\", path = \"../y\" }\n",
        ] {
            for path in ["sys/hal/Cargo.toml", "sys/stand/Cargo.toml"] {
                fails("E2", |t| {
                    t.insert(path.into(), text.into());
                });
            }
        }
    }

    /// What the crate depends on: S4 of decision 74's image, now its own.
    #[test]
    fn e2_the_crates_dependencies() {
        for text in [
            "[dependencies]\nlibkern.workspace = true\n",
            "[dependencies]\nlibkern = { path = \"../lib/libkern\" }\n",
            "[dependencies]\nsysdefs.workspace = true\n",
            "[dependencies.sysdefs]\npath = \"../x\"\n",
            "[build-dependencies]\ncc = \"1\"\n",
            "[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n",
        ] {
            fails("E2", |t| {
                let s = t.get_mut("sys/entry/Cargo.toml").unwrap();
                s.push_str(text);
            });
        }
    }

    #[test]
    fn e3_one_unsafe_the_export() {
        fails("E3", |t| {
            let s = t.get_mut(ROOT_FILE).unwrap();
            *s = s.replace("#![deny(unsafe_code)]", "#![forbid(missing_docs)]");
        });
        edit_fails(
            "E3",
            TRAP_FILE,
            "const _: UserTrapFn = entry_user_trap;\n",
            "",
        );
        fails("E3", |t| {
            edit_trap(
                t,
                "fn do_el0_sync(a",
                "#[allow(unsafe_code)]\nfn do_el0_sync(a",
            )
        });
        fails("E3", |t| {
            edit_trap(
                t,
                "fn do_el0_sync(a: Arrival) -> UserExit {\n",
                "fn do_el0_sync(a: Arrival) -> UserExit {\n unsafe { x() };\n",
            )
        });
        fails("E3", |t| {
            edit_trap(t, "fn do_el0_sync(a", "#[used]\nfn do_el0_sync(a")
        });
    }

    #[test]
    fn e4_no_state_no_loop() {
        fails("E4", |t| {
            edit_trap(
                t,
                "fn do_el0_sync(a: Arrival) -> UserExit {\n",
                "fn do_el0_sync(a: Arrival) -> UserExit {\n loop {}\n",
            )
        });
        fails("E4", |t| {
            edit_trap(
                t,
                "fn do_el0_sync(a",
                "fn g(c: AtomicU8) {}\nfn do_el0_sync(a",
            )
        });
    }

    #[test]
    fn e5_the_door() {
        fails("E5/L1", |t| {
            edit_trap(t, "kernel::trap::leave()", "kernel::sig::userret()")
        });
        fails("E5/L1", |t| {
            edit_trap(t, "abi::arch::current::svc", "abi::sysent::dispatch")
        });
        fails("E5/L1", |t| {
            edit_trap(
                t,
                "fn do_el0_sync(a",
                "fn h() { hal::cpu::intr::intr_disable(); }\nfn do_el0_sync(a",
            )
        });
        fails("E5", |t| {
            edit_trap(
                t,
                "fn do_el0_sync(a",
                "fn h() { libkern::x(); }\nfn do_el0_sync(a",
            )
        });
    }

    /// The path from the crates' root, `::kernel::..`, is the path without the `::`, wherever it
    /// is, and a call through a type in brackets is no way round the names either.
    #[test]
    fn e5_a_path_from_the_root_is_the_path() {
        for body in [
            "::kernel::base::init::main();",
            "let _ = 1 > ::kernel::base::init::main();",
            "match 1 { _ => ::kernel::base::init::main() }",
            "return ::kernel::base::init::main();",
            "::abi::sysent::INFO;",
            "::hal::cpu::intr::intr_disable();",
            "<Arrival>::new(1);",
            "<::hal::arch::arm64::usertrap::Arrival>::new(1);",
        ] {
            fails("E5/L1", |t| {
                let s = t.entry("sys/entry/arch/arm64/x.rs".into()).or_default();
                s.push_str(&format!("fn g() {{ {body} }}\n"));
            });
        }
        fails("E5/L1", |t| {
            edit_trap(
                t,
                "fn do_el0_sync(a",
                "use ::kernel::base::init::main;\nfn do_el0_sync(a",
            )
        });
        fails("E5", |t| {
            edit_trap(
                t,
                "fn do_el0_sync(a",
                "fn h() { ::sysdefs::x(); }\nfn do_el0_sync(a",
            )
        });
        fails("E5", |t| {
            edit_trap(
                t,
                "fn do_el0_sync(a",
                "fn h() { sysdefs::x(); }\nfn do_el0_sync(a",
            )
        });
        // What the door has stays open with the `::`.
        let mut t = good();
        t.insert(
            "sys/entry/arch/arm64/x.rs".into(),
            "fn g() { ::kernel::trap::leave(); }\n".into(),
        );
        assert_eq!(rules(&t), Vec::<String>::new());
    }

    /// No file of the trap's door takes another file in under its own rules.
    #[test]
    fn e5_no_path_attribute() {
        for (path, attr) in [
            (TRAP_FILE, "#[path = \"../../build.rs\"]"),
            ("sys/entry/arch/mod.rs", "#[path = \"../build.rs\"]"),
            (
                "sys/entry/arch/arm64/x.rs",
                "#[cfg_attr(all(), path = \"../../boot.rs\")]",
            ),
        ] {
            fails("E5", |t| {
                t.entry(path.into())
                    .or_default()
                    .push_str(&format!("{attr}\nmod b;\n"));
            });
        }
    }

    #[test]
    fn the_lock() {
        fails("L1", |t| edit_trap(t, "a.irq();", "a.begin();"));
        fails("L2", |t| {
            edit_trap(
                t,
                "_ => kernel::trap::unknown(t, s),",
                "_ => kernel::trap::undefined(t, s),",
            )
        });
        fails("L2", |t| {
            edit_trap(t, "UserVector::SError => a.serror(),", "_ => a.serror(),")
        });
        fails("L2", |t| edit_trap(t, "EXCP_BRK => kernel", "x => kernel"));
        fails("L3", |t| {
            edit_trap(
                t,
                "fn do_el0_sync(a",
                "fn h(f: fn(u8)) {}\nfn do_el0_sync(a",
            )
        });
        fails("L3", |t| {
            edit_trap(
                t,
                "fn do_el0_sync(a",
                "fn h(f: &dyn Fn()) {}\nfn do_el0_sync(a",
            )
        });
        fails("L3", |t| {
            edit_trap(
                t,
                "kernel::trap::leave()",
                "{ kernel::trap::install(x); kernel::trap::leave() }",
            )
        });
    }

    /// The review's holes: a call through a type's path or an alias, a function of
    /// kernel::trap that is not its own, a macro, the lock's destinations and completeness, an
    /// extra call in an EL0 handler.
    #[test]
    fn the_reviews_holes() {
        // (a)
        fails("E5/L1", |t| {
            edit_trap(t, "kernel::trap::begin(a)", "Arrival::begin(a)")
        });
        fails("E5", |t| {
            edit_trap(
                t,
                "use hal::cpu::usertrap::UserExit;",
                "use hal::cpu::usertrap::UserExit;\nuse hal::arch::arm64::usertrap::Arrival as A;",
            )
        });
        // (b)
        fails("E5/L1", |t| {
            edit_trap(t, "kernel::trap::leave()", "kernel::trap::hidden()")
        });
        fails("E5", |t| {
            let s = t.get_mut("sys/kernel/trap/mi.rs").unwrap();
            s.push_str("pub use crate::sig::sigexit;\n");
        });
        for widened in [
            "pub use crate::sig::*;\n",
            "pub use sig::*;\n",
            "pub use mi::leave as go;\n",
        ] {
            fails("E5", |t| {
                let s = t.get_mut("sys/kernel/trap/mod.rs").unwrap();
                s.push_str(widened);
            });
        }
        // (c)
        fails("E5", |t| {
            edit_trap(
                t,
                "kernel::trap::leave()",
                "{ boom!(); kernel::trap::leave() }",
            )
        });
        fails("E5", |t| {
            edit_trap(
                t,
                "#[inline]",
                "#[macro_use]\nextern crate kernel;\n#[inline]",
            )
        });
        // (d)
        fails("L2", |t| {
            edit_trap(t, "EXCP_BRK => kernel::trap::breakpoint(t, s), ", "")
        });
        fails("L2", |t| {
            edit_trap(
                t,
                "EXCP_SVC => abi::arch::current::svc(&kernel::trap::svc(t))",
                "EXCP_SVC => kernel::trap::undefined(t, s)",
            )
        });
        fails("L2", |t| {
            edit_trap(
                t,
                "kernel::trap::udata_abort(t, s, true)",
                "kernel::trap::udata_abort(t, s, false)",
            )
        });
        fails("L2", |t| {
            edit_trap(
                t,
                "UserVector::Fiq => { a.fiq(); kernel::trap::exit() } ",
                "",
            )
        });
        // (e)
        fails("H8", |t| {
            let s = t.get_mut("sys/hal/arch/arm64/exception.S").unwrap();
            *s = s.replacen(
                "\tbl\tentry_user_trap\n",
                "\tbl\tentry_user_trap\n\tbl\t{AST}\n",
                1,
            );
        });
    }

    /// amd64's half of the lock: its six vectors, each with the calls of the table and no others,
    /// and nothing of arm64's.
    #[test]
    fn the_lock_of_amd64() {
        let bad = |rule: &str, from: &str, to: &str| edit_fails(rule, AMD64_TRAP, from, to);
        // An arm that is missing, a default, a vector that is not there.
        bad(
            "L2",
            "UserVector::DoubleFault => kernel::trap::double_fault(a),\n",
            "",
        );
        bad(
            "L2",
            "UserVector::MachineCheck => kernel::trap::machine_check(a)",
            "_ => kernel::trap::machine_check(a)",
        );
        bad("L2", "UserVector::Nmi =>", "UserVector::Fiq =>");
        // Another destination, one more call, one less, another order.
        bad("L2", "kernel::trap::usertrap(t, s); ", "");
        bad(
            "L2",
            "a.intr(); kernel::trap::exit()",
            "a.intr(); kernel::trap::leave()",
        );
        bad("L2", "a.intr(); ", "a.intr(); a.intr(); ");
        // An event with a stack of its own goes back by its own token, no AST looked for.
        bad(
            "L2",
            "UserVector::Nmi => kernel::trap::nmi(a)",
            "UserVector::Nmi => { kernel::trap::nmi(a); kernel::trap::exit() }",
        );
        bad(
            "L2",
            "UserVector::Nmi => kernel::trap::nmi(a)",
            "UserVector::Nmi => { a.intr(); kernel::trap::exit() }",
        );
        bad("L1", "kernel::trap::nmi(a)", "a.special()");
        bad(
            "L2",
            "abi::arch::current::svc(&kernel::trap::svc(a)); kernel::trap::leave()",
            "kernel::trap::leave(); abi::arch::current::svc(&kernel::trap::svc(a))",
        );
        bad("E5/L1", "abi::arch::current::svc", "abi::sysent::dispatch");
        // arm64's names, in amd64's file, and the export's in either.
        bad("L1", "a.intr();", "a.irq();");
        bad(
            "E5/L1",
            "hal::arch::amd64::usertrap::{Arrival",
            "hal::arch::arm64::usertrap::{Arrival",
        );
        bad(
            "E5/L1",
            "use hal::cpu",
            "use hal::arch::amd64::include::armreg::EXCP_SVC;\nuse hal::cpu",
        );
        bad("E5/L1", "::{Arrival,", "::{Arrival, UserTrapFn,");
        bad("E5/L1", "::{Arrival,", "::{Arrival, SyncTrap,");
        // No state, no loop, no `unsafe`, no public item: the same rules as arm64's.
        bad("E4", "match v {", "loop {}\nmatch v {");
        bad("E4/L3", "pub(crate)", "static X: u8 = 0;\npub(crate)");
        bad("E3", "match v {", "unsafe { x() };\nmatch v {");
        bad("E2", "pub(crate) fn", "pub fn");
        // The file itself.
        fails("L2", |t| {
            t.remove(AMD64_TRAP);
        });
        fails("L2", |t| {
            t.remove(ARM64_TRAP);
        });
    }

    /// The export hands the trap to its machine's match and does nothing else.
    #[test]
    fn the_export_is_one_call() {
        let bad = |rule: &str, from: &str, to: &str| edit_fails(rule, TRAP_FILE, from, to);
        bad("L1", " user_trap(a, v)", " kernel::trap::exit()");
        bad(
            "L1",
            " user_trap(a, v)",
            " kernel::trap::enter(); user_trap(a, v)",
        );
        bad(
            "L1",
            " user_trap(a, v)",
            " user_trap(a, v); kernel::trap::exit()",
        );
        bad(
            "L1",
            " user_trap(a, v)",
            " match v { _ => user_trap(a, v) }",
        );
        bad("L1", "const _:", "fn g() {}\nconst _:");
        bad("L1", " user_trap(a, v)", " a.irq(); user_trap(a, v)");
        bad(
            "E5/L1",
            "hal::arch::current::usertrap::{Arrival",
            "hal::arch::arm64::usertrap::{Arrival",
        );
        // A second export in a machine's own file.
        for file in [ARM64_TRAP, AMD64_TRAP] {
            fails("E3", |t| {
                t.get_mut(file).unwrap().push_str(
                    "#[allow(unsafe_code)]\n#[unsafe(no_mangle)]\nextern \"C\" fn entry_user_trap(a: Arrival, v: UserVector) -> UserExit { user_trap(a, v) }\n",
                );
            });
        }
    }

    /// Two `allow(unsafe_code)`, each on its own export in its own file: a third anywhere, a
    /// missing one, or either export in the other's file fails.
    #[test]
    fn e3_each_export_in_its_own_file() {
        // A third, in each file of the crate, a new one included.
        for path in [
            ROOT_FILE,
            BOOT_FILE,
            BUILD_FILE,
            TRAP_FILE,
            "sys/entry/arch/arm64/mod.rs",
            "sys/entry/x.rs",
        ] {
            fails("E3", |t| {
                t.entry(path.into())
                    .or_default()
                    .push_str("#[allow(unsafe_code)]\nfn g() {}\n");
            });
        }
        // A third export, of a third name, in either file.
        let third = "#[allow(unsafe_code)]\n#[unsafe(no_mangle)]\nextern \"C\" fn third() {}\n";
        for (rule, path) in [("E3", TRAP_FILE), ("S1", BOOT_FILE)] {
            fails(rule, |t| t.get_mut(path).unwrap().push_str(third));
        }
        // Either export moved into the other file (still two in the crate).
        let boot = "#[allow(unsafe_code)]\n#[unsafe(no_mangle)]\nextern \"C\" fn kernel_start(args: LoaderArgs) -> ! { x(args) }\nconst _: KernelStartFn = kernel_start;\n";
        let mut t = good();
        t.get_mut(TRAP_FILE).unwrap().push_str(boot);
        t.insert(BOOT_FILE.into(), String::new());
        let r = rules(&t);
        for rule in ["E3", "S1", "H8"] {
            assert!(r.iter().any(|x| x == rule), "{rule}: {r:?}");
        }
        let trap = "#[allow(unsafe_code)]\n#[unsafe(no_mangle)]\nextern \"C\" fn entry_user_trap(a: Arrival, v: UserVector) -> UserExit { x(a) }\nconst _: UserTrapFn = entry_user_trap;\n";
        let mut t = good();
        t.get_mut(BOOT_FILE).unwrap().push_str(trap);
        t.insert(TRAP_FILE.into(), String::new());
        let r = rules(&t);
        for rule in ["E3", "S1", "H7", "H8"] {
            assert!(r.iter().any(|x| x == rule), "{rule}: {r:?}");
        }
        // The two exchanged, each whole: two in the crate, one in each file.
        let mut t = good();
        let (a, b) = (t[BOOT_FILE].clone(), t[TRAP_FILE].clone());
        t.insert(TRAP_FILE.into(), a);
        t.insert(BOOT_FILE.into(), b);
        let r = rules(&t);
        for rule in ["E3", "S1", "H8"] {
            assert!(r.iter().any(|x| x == rule), "{rule}: {r:?}");
        }
        // One of them missing.
        fails("S1", |t| {
            t.remove(BOOT_FILE);
        });
        fails("E3", |t| {
            t.remove(TRAP_FILE);
        });
    }

    /// `good()` with `text` at the end of the boot's file breaks `rule`.
    fn boot_fails(rule: &str, text: &str) {
        fails(rule, |t| t.get_mut(BOOT_FILE).unwrap().push_str(text));
    }

    /// `good()` with `from` replaced by `to` in `path` breaks `rule`.
    fn edit_fails(rule: &str, path: &str, from: &str, to: &str) {
        fails(rule, |t| {
            let s = t.get_mut(path).unwrap();
            assert!(s.contains(from), "{from}");
            *s = s.replacen(from, to, 1);
        });
    }

    #[test]
    fn s1_the_boots_one_unsafe_is_its_export() {
        edit_fails(
            "S1",
            BOOT_FILE,
            "#[allow(unsafe_code, reason = \"x\")]\n",
            "",
        );
        edit_fails(
            "S1",
            BOOT_FILE,
            "const _: KernelStartFn = kernel_start;",
            "",
        );
        for text in [
            "#[allow(unsafe_code)]\nfn g() { unsafe { x() }; }\n",
            "fn g() { unsafe { x() }; }\n",
            "#[unsafe(no_mangle)]\nfn g() {}\n",
            "extern \"C\" { fn f(); }\n",
            "#[used]\nfn g() {}\n",
            "global_asm!(\"nop\");\n",
        ] {
            boot_fails("S1", text);
        }
        fails("E1", |t| {
            t.insert("sys/entry/x.S".into(), "nop\n".into());
        });
        boot_fails("E2", "pub fn g() {}\n");
        boot_fails("E2", "pub(crate) fn g() {}\n");
    }

    #[test]
    fn s2_the_boots_names() {
        for text in [
            "fn g() { kernel::base::init::main(); }\n",
            "fn g() { kernel::base::vers::VERSION; }\n",
            "fn g() { kernel::trap::leave(); }\n",
            "fn g() { abi::sysent::SYSENT; }\n",
            "fn g() { abi::arch::current::svc(x); }\n",
            "fn g() { hal::cpu::intr::disable(); }\n",
            "use hal::arch::arm64::usertrap::Arrival;\n",
            "fn g() { sysdefs::base::param::PAGE_SIZE; }\n",
            "fn g() { std::process::exit(2); }\n",
            "fn g() { crate::arch::x(); }\n",
            "use super::arch;\n",
            "use kernel::base::init as i;\n",
            "use kernel::base::init::*;\n",
            "extern crate kernel as k;\n",
            "extern crate entry as _;\n",
            "#[path = \"../x.rs\"]\nmod x;\n",
            "mod x;\n",
            "mod x { }\n",
            "fn g() { ::kernel::base::init::main(); }\n",
            "fn g() -> u32 { match 1 { _ => ::kernel::base::init::main() } }\n",
            "fn g() { <LoaderArgs>::new(1); }\n",
        ] {
            boot_fails("S2", text);
        }
    }

    #[test]
    fn s3_the_boot_has_no_state_and_no_logic() {
        for text in [
            "fn g() { loop {} }\n",
            "static N: u32 = 0;\n",
            "static N: AbiInfo<Cell<u8>> = X;\n",
            "static mut N: AbiInfo = X;\n",
            "fn f(x: &dyn Fn()) {}\n",
            "fn f(x: AtomicU32) {}\n",
            "fn g() { if true {} }\n",
            "fn g() { boom!(); }\n",
            "macro_rules! m { () => {} }\n",
        ] {
            boot_fails("S3", text);
        }
        // A branch in the function the machine starts, of each kind.
        for to in [
            "-> ! {\n if args.x { start(args, &ABI) }",
            "-> ! {\n match args.x { _ => {} }",
            "-> ! {\n let Some(_) = args.x else { start(args, &ABI) };",
        ] {
            edit_fails("S3", BOOT_FILE, "-> ! {", to);
        }
        // The host's `main` is the root's: under the same `cfg`, the boot's file has none.
        boot_fails(
            "S3",
            "#[cfg(not(target_os = \"none\"))]\nfn main() { if true {} }\n",
        );
    }

    /// The root: two modules and the host's `main`, which is in no image and may branch.
    #[test]
    fn m1_the_root() {
        let cfg = "#[cfg(not(target_os = \"none\"))]\n";
        let mut t = good();
        *t.get_mut(ROOT_FILE).unwrap() = GOOD_ROOT.replacen(
            "fn main() {",
            "fn main() { if true { match 1 { _ => {} } }",
            1,
        );
        assert_eq!(rules(&t), Vec::<String>::new());
        // Without its `cfg` it is an image's function; and there must be one.
        edit_fails("M1", ROOT_FILE, cfg, "");
        edit_fails("M1", ROOT_FILE, "mod boot;", "mod boot;\nmod more;");
        edit_fails("M1", ROOT_FILE, "mod boot;", "mod boot { }");
        edit_fails(
            "M1",
            ROOT_FILE,
            "mod boot;",
            "#[path = \"../x.rs\"]\nmod boot;",
        );
        for text in [
            "fn f() {}\n",
            "use kernel::trap::leave;\n",
            "const N: u32 = 0;\n",
            "extern crate kernel;\n",
            "#[cfg(not(target_os = \"none\"))]\nfn f() {}\n",
        ] {
            fails("M1", |t| t.get_mut(ROOT_FILE).unwrap().push_str(text));
        }
        for (rule, text) in [
            ("E1", "core::arch::global_asm!(\"nop\");\n"),
            ("E2", "pub fn f() {}\n"),
            ("E3", "fn f() { unsafe { x() } }\n"),
            ("E4/L3", "static N: u32 = 0;\n"),
            ("E4", "fn f() { loop {} }\n"),
            ("E5", "include!(\"../x.rs\");\n"),
            ("E5/L1", "fn f() { kernel::base::init::start(x); }\n"),
        ] {
            fails(rule, |t| t.get_mut(ROOT_FILE).unwrap().push_str(text));
        }
        // The host's `main` does nothing else.
        for to in [
            "fn main() { unsafe { x() };",
            "fn main() { loop {}",
            "fn main() { kernel::trap::leave();",
            "fn main() { global_asm!(\"nop\");",
        ] {
            edit_fails("M1", ROOT_FILE, "fn main() {", to);
        }
        fails("M1", |t| {
            t.remove(ROOT_FILE);
        });
    }

    /// The build script is a program of the host, with no assembly and no `unsafe`.
    #[test]
    fn the_build_script() {
        for (rule, text) in [
            ("E1", "fn f() { asm!(\"nop\") }\n"),
            ("E3", "fn f() { unsafe { x() } }\n"),
            ("E3", "include!(\"../x.rs\");\n"),
        ] {
            fails(rule, |t| t.get_mut(BUILD_FILE).unwrap().push_str(text));
        }
    }

    #[test]
    fn h7_the_tokens_and_the_registration() {
        for path in [
            "sys/kernel/sig/x.rs",
            "sys/kernel/trap/mi.rs",
            "sys/entry/boot.rs",
            "sys/entry/x.rs",
        ] {
            fails("H7", |t| {
                t.entry(path.into())
                    .or_default()
                    .push_str("fn f(a: Arrival) {}\n");
            });
        }
        let mut t = good();
        t.insert(
            "sys/kernel/trap/arm64.rs".into(),
            "pub fn begin(a: Arrival) {}\n".into(),
        );
        assert_eq!(rules(&t), Vec::<String>::new());
        fails("H7", |t| {
            t.insert(
                "sys/hal/syscall.rs".into(),
                "pub fn set_handler() {}\n".into(),
            );
        });
    }

    #[test]
    fn h8_one_symbol_upward() {
        let edit_s = |t: &mut Tree, from: &str, to: &str| {
            let s = t.get_mut("sys/hal/arch/arm64/exception.S").unwrap();
            *s = s.replacen(from, to, 1);
        };
        fails("H8", |t| edit_s(t, "\tbl\tentry_user_trap\n", ""));
        fails("H8", |t| {
            edit_s(
                t,
                "\tbl\tentry_user_trap\n",
                "\tadrp\tx1, entry_user_trap\n\tbl\tentry_user_trap\n",
            )
        });
        fails("H8", |t| {
            edit_s(t, "\tbl\thal_user_return\n", "\tbl\tkern_foo\n")
        });
        fails("H8", |t| {
            edit_s(t, "\tbl\thal_user_return\n", "\tbl\tpmap_setttb\n")
        });
        fails("H8", |t| {
            edit_s(
                t,
                "hal_user_return:\n",
                ".macro do_ast\n.endm\nhal_user_return:\n",
            )
        });
        fails("H8", |t| {
            t.insert(
                "sys/hal/arch/arm64/trap.rs".into(),
                "fn do_el0_sync() {}\n".into(),
            );
        });
        fails("H8", |t| {
            t.insert(
                "sys/kernel/x.rs".into(),
                "fn f() { entry_user_trap(); }\n".into(),
            );
        });
        fails("H8", |t| {
            t.insert(
                "sys/hal/arch/arm64/kernel.ld".into(),
                "EXTERN(entry_user_trap)\n".into(),
            );
        });
    }

    /// H8's findings of `good()` with `text` added to `file`.
    fn h8_with(file: &str, text: &str) -> Vec<String> {
        let mut t = good();
        t.entry(file.into()).or_default().push_str(text);
        rules(&t)
    }

    /// `_start`'s call is `hal`'s one mention of `kernel_start`.
    #[test]
    fn h8_the_boots_function_is_called_once() {
        let mut t = good();
        t.insert(
            START_FILE.into(),
            GOOD_START.replace("\tbl\tkernel_start\n", ""),
        );
        assert_eq!(rules(&t), ["H8"], "no call");
        for (file, text) in [
            // A second call, in the same file, in another, in a macro of either.
            (START_FILE, "\tbl\tkernel_start\n"),
            ("sys/hal/arch/arm64/copy.S", "f:\n\tbl\tkernel_start\n"),
            (START_FILE, "\t.macro G\n\tbl\tkernel_start\n\t.endm\n"),
            // Rust that names it, as an item or in assembly.
            (
                "sys/hal/boot.rs",
                "unsafe extern \"C\" { fn kernel_start(); }\n",
            ),
            (
                "sys/hal/boot.rs",
                "fn f() { unsafe { asm!(\"bl kernel_start\") } }\n",
            ),
            (
                "sys/hal/boot.rs",
                "global_asm!(\"g: .quad kernel_start\");\n",
            ),
            ("sys/hal/arch/arm64/kernel.ld", "ENTRY(kernel_start)\n"),
        ] {
            let r = h8_with(file, text);
            assert!(
                !r.is_empty() && r.iter().all(|x| x == "H8"),
                "{text}: {r:?}"
            );
        }
        // The one call moved out of `start.S`, or into a macro.
        let mut t = good();
        t.insert(
            START_FILE.into(),
            GOOD_START.replace("\tbl\tkernel_start\n", "\tbl\tg\n"),
        );
        t.insert(
            "sys/hal/arch/arm64/copy.S".into(),
            "g:\n\tbl\tkernel_start\n".into(),
        );
        assert_eq!(rules(&t), ["H8", "H8"], "none here, one in another file");
        let mut t = good();
        t.insert(
            START_FILE.into(),
            GOOD_START.replace(
                "\tbl\tkernel_start\n",
                "\t.macro G\n\tbl\tkernel_start\n\t.endm\n\tG\n\tG\n",
            ),
        );
        assert_eq!(rules(&t), ["H8", "H8"], "a macro");
        // A comment and the type's name are no mention.
        assert!(
            h8_with(
                "sys/hal/boot.rs",
                "/// `kernel_start`'s\npub type KernelStartFn = ();\n"
            )
            .is_empty()
        );
        // In Rust, its own file alone names it, where it is defined; so with the trap's.
        for name in HAL_EXTERNALS {
            for path in ["sys/kernel/x.rs", "sys/abi/lib.rs", ROOT_FILE] {
                let r = h8_with(path, &format!("fn f() {{ {name}(); }}\n"));
                assert!(r.iter().any(|x| x == "H8"), "{path}: {r:?}");
                let r = h8_with(path, &format!("fn {name}() {{}}\n"));
                assert!(r.iter().any(|x| x == "H8"), "{path}: {r:?}");
            }
        }
        for (path, name) in [(BOOT_FILE, SYMBOL), (TRAP_FILE, START_SYMBOL)] {
            let r = h8_with(path, &format!("const _: X = {name};\n"));
            assert!(r.iter().any(|x| x == "H8"), "{path}: {r:?}");
        }
    }

    /// No name above `hal` has its address stored or computed by `hal`'s assembly, the two it
    /// may call included.
    #[test]
    fn h8_no_address_of_an_upper_name() {
        for name in [SYMBOL, START_SYMBOL, "kern_foo"] {
            for line in [
                format!("\t.quad\t{name}\n"),
                format!("\t.xword 0, {name}\n"),
                format!(".Lx:\t.quad {name}\n"),
                format!("\t.word {name} - _start\n"),
                format!("\tldr\tx0, ={name}\n"),
                format!("\tadrp\tx0, {name}\n"),
                format!("\tadr\tx0, {name}\n"),
                format!("\tadd\tx0, x0, :lo12:{name}\n"),
                format!("\tldr\tx0, [x0, #:lo12:{name}]\n"),
                format!("\tmovz\tx0, #:abs_g3:{name}\n"),
                format!("\tb\t{name}\n"),
                format!("\tbl\t_start; .quad {name}\n"),
            ] {
                let r = h8_with(START_FILE, &line);
                assert!(
                    !r.is_empty() && r.iter().all(|x| x == "H8"),
                    "{line:?}: {r:?}"
                );
            }
        }
    }

    /// amd64's `start.S` calls `kernel_start` once, and no name above `hal` is an operand of
    /// anything else there.
    #[test]
    fn h8_amd64s_assembly_names_nothing_above_hal() {
        let file = START_FILES[1];
        let mut t = good();
        t.insert(
            file.into(),
            GOOD_START_AMD64.replace("\tcall\tkernel_start\n", ""),
        );
        assert_eq!(rules(&t), ["H8"], "no call");
        for name in [SYMBOL, START_SYMBOL, "kern_foo"] {
            for line in [
                format!("\tjmp\t{name}\n"),
                format!("\tmovq\t${name},%rax\n"),
                format!("\tmovl\t{name} - {{KERNBASE}},%eax\n"),
                format!("\tleaq\t{name}(%rip),%rax\n"),
                format!("2:\tpushq\t${name}; ret\n"),
                format!("\t.quad\t{name}\n"),
                format!("x:\t.long 0, {name} - {{KERNBASE}}\n"),
            ] {
                let r = h8_with(file, &line);
                assert_eq!(r, ["H8"], "{line:?}");
            }
        }
        for line in [
            "\tcall\tkernel_start\n",
            "\tcall\tkern_foo\n",
            "\t.macro G\n\tcall\tkernel_start\n\t.endm\n",
        ] {
            assert!(!h8_with(file, line).is_empty(), "{line:?}");
        }
        let r = h8_with("sys/hal/arch/amd64/copy.S", "f:\tcall\tkernel_start\n");
        assert_eq!(r, ["H8"], "another file");
    }

    /// `good()` with `from` of amd64's stubs replaced by `to`: the findings, all H8's, and `why` in
    /// one of them.
    fn stubs_fail(from: &str, to: &str, why: &str) {
        let mut t = good();
        let s = t.get_mut(STUBS_AMD64).unwrap();
        assert!(s.contains(from), "{from:?}");
        *s = s.replacen(from, to, 1);
        let f: Vec<String> = check_hal(&t).into_iter().map(|f| f.message).collect();
        assert!(f.iter().all(|m| m.starts_with("H8")), "{f:?}");
        assert!(
            f.iter().any(|m| m.contains(why)),
            "{from:?} -> {to:?}: {f:?}"
        );
    }

    /// Each arm of amd64's stubs that a program's trap takes calls `entry_user_trap` once, and has
    /// that call with the vector that is its own.
    #[test]
    fn h8_amd64s_user_arms_call_once_each() {
        assert!(rules(&good()).is_empty());
        for (vector, arm) in [
            ("{USER_TRAP}", "alltraps_user"),
            ("{USER_INTR}", "intr_user"),
            ("{USER_SYSCALL}", "hal_syscall"),
        ] {
            let load = format!("\tmovl\t${vector},%esi\n");
            let call = format!("{load}\tcall\tentry_user_trap\n");
            let holds = |n: u32| format!("`{arm}`: it holds {n} `call entry_user_trap`");
            stubs_fail(&call, &load, &holds(0));
            stubs_fail(
                &call,
                &format!("{call}\tcall\tentry_user_trap\n"),
                &holds(2),
            );
            stubs_fail(&load, "\tmovl\t${USER_NMI},%esi\n", "it passes");
            stubs_fail(&load, "", "it passes");
            stubs_fail(&load, &format!("{load}\tcall\tG\n"), "nothing else");
            stubs_fail(&load, &format!("{load}\tcall\t*%rax\n"), "nothing else");
            stubs_fail(&format!("\n{arm}:"), "\nx:", "no such arm");
        }
        stubs_fail("3:\tcall\tentry_user_trap\n", "3:\n", "it holds 0");
        stubs_fail(
            "3:\tcall\tentry_user_trap\n",
            "3:\tcall\tentry_user_trap\n\tcall\tentry_user_trap\n",
            "it holds 2",
        );
        stubs_fail("\tmovl\t${USER_NMI},%esi\n", "\n", "it passes");
        let mut t = good();
        t.remove(STUBS_AMD64);
        assert_eq!(rules(&t), ["H8"; 4], "no stubs");
    }

    /// The call is nowhere else: not in an arm of the kernel's, nor in a way out, a macro, a repeat,
    /// before the first label or in another file.
    #[test]
    fn h8_amd64s_kernel_arms_never_call_it() {
        const OUT: &str = "outside the arms";
        const CALL: &str = "\tcall\tentry_user_trap\n";
        for (line, more) in [
            ("alltraps_kern:\n", CALL),
            ("intr_kern:\n", CALL),
            ("hal_user_return:\n", CALL),
            ("hal_syscall_return:\n", CALL),
            ("alltraps_kern:\n", "9:\tcli; call entry_user_trap\n"),
            (".macro G\n", CALL),
            (
                "\tmovl\t${USER_INTR},%esi\n",
                "\t.rept 1\n\tcall\tentry_user_trap\n\t.endr\n",
            ),
        ] {
            stubs_fail(line, &format!("{line}{more}"), OUT);
        }
        for file in [START_FILES[1], "sys/hal/arch/amd64/copy.S"] {
            assert_eq!(h8_with(file, CALL), ["H8"], "{file}");
            // In an arm's name, in another file.
            let r = h8_with(file, &format!("intr_user:\n{CALL}"));
            assert_eq!(r, ["H8"], "{file}");
            let r = h8_with(file, "/* call entry_user_trap */\n# call entry_user_trap\n");
            assert!(r.is_empty(), "{file}: a comment");
        }
        // By any other statement, a call that is not the plain one among them.
        for line in [
            "\tjmp\tentry_user_trap\n",
            "\tleaq\tentry_user_trap(%rip),%rax\n",
            "\tcall\tentry_user_trap+0\n",
            "\tcall\t*entry_user_trap(%rip)\n",
            "9:\tcallq\tentry_user_trap\n",
        ] {
            for arm in ["intr_user:\n", "alltraps_kern:\n"] {
                stubs_fail(arm, &format!("{arm}{line}"), "above hal");
            }
        }
    }

    /// What says that a program was interrupted is on the way to each arm, and nothing goes round it.
    #[test]
    fn h8_amd64s_user_arms_are_behind_their_test() {
        const NOT: &str = "is not its test";
        for (kernel, user) in [
            ("alltraps_kern", "alltraps_user"),
            ("intr_kern", "intr_user"),
        ] {
            let je = format!("\tje\t{kernel}\n");
            stubs_fail(&je, "", NOT);
            stubs_fail(&je, &format!("\tjne\t{kernel}\n"), NOT);
            stubs_fail(&je, &format!("{je}\tnop\n"), NOT);
            stubs_fail(&je, &format!("{je}1:\n"), NOT);
            let jmp = format!("\tjmp\t{user}\n");
            stubs_fail(
                &format!("{kernel}:\n"),
                &format!("{kernel}:\n{jmp}"),
                "names it",
            );
            let begin = format!("{user}:\n\tswapgs\n");
            stubs_fail(&begin, &format!("{user}:\n"), "begin with a swapgs");
        }
        stubs_fail(
            "testb\t${SEL_RPL},24(%rsp)",
            "testb\t${SEL_RPL},16(%rsp)",
            NOT,
        );
        stubs_fail(
            "\tendbr64\n\tswapgs\n",
            "\tendbr64\n",
            "begin with an endbr64",
        );
        stubs_fail("\tiretq\n", "\tjmp\thal_syscall\n", "names it");
        // The special stacks' arm: the two sides, and which is whose.
        const PART: &str = "does not part";
        stubs_fail("\tjne\t2f\n", "", PART);
        stubs_fail("\tjne\t2f\n", "\tje\t2f\n", PART);
        stubs_fail("\tjne\t2f\n", "\tjne\t4f\n", PART);
        stubs_fail("\tjmp\t4f\n", "", PART);
        stubs_fail("\tjmp\t4f\n", "\tjmp\t3f\n", PART);
        stubs_fail("\tjmp\t4f\n", "\tje\t3f\n\tjmp\t4f\n", PART);
        stubs_fail("alltraps_special:\n", "alltraps_special:\n\tje\t3f\n", PART);
        stubs_fail("{TF_CS}(%rsp)", "{TF_SS}(%rsp)", PART);
        stubs_fail(
            "alltraps_special:\n",
            "alltraps_special:\n\tswapgs\n",
            "a swapgs",
        );
    }

    /// No arm can be come into past its beginning: the three that need no label have none, and no
    /// statement jumps to a numeric one of another function or to a place with no name.
    #[test]
    fn h8_amd64s_user_arms_have_one_way_in() {
        for vector in ["{USER_TRAP}", "{USER_INTR}", "{USER_SYSCALL}"] {
            let load = format!("\tmovl\t${vector},%esi\n");
            for label in ["9", ".Lpast"] {
                stubs_fail(&load, &format!("{label}:{load}"), "another way in");
            }
        }
        stubs_fail("3:\tcall", "3:\n.Lours:\tcall", "another way in");
        for (jump, why) in [
            ("jmp\t2f", "its own function has not"),
            ("je\t3f", "its own function has not"),
            ("leaq\t2f(%rip),%rcx", "its own function has not"),
            ("jmp\talltraps+7", "no plain name"),
            ("jmp\t*%rax", "no plain name"),
        ] {
            let to = format!("alltraps_kern:\n\t{jump}\n");
            stubs_fail("alltraps_kern:\n", &to, why);
        }
        stubs_fail("\tsysretq\n", "\tjmp\t4b\n", "its own function has not");
    }
}
/* </TESTS> */
