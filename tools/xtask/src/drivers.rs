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
//! `cargo xtask drivers [--check] [--untested]`: the native drivers, from the types
//! (decision 45 (4), N7.6; `docs/DRIVERS.md`).
//!
//! The list reads every `impl Driver for T` in the code of `sys/kernel/dev/` (its bus from
//! `type Bus`, its name from `const NAME`, the `static S: Typed<T>` that is its attachment,
//! its role from the role traits its file implements) and the `cfdata[]` rows of each
//! architecture's `ioconf.rs` (a row's driver from its `// N: name* at ..` comment, its
//! attachment `&S` from `Cfdata::new(&S, ..)`). A driver is listed per architecture whose table
//! has a row of its name: `native` when the row names its attachment, `legacy` when the row is
//! still a legacy driver's of the same name (amd64's frozen table, LZ's form: a `cfattach` and
//! a `cfdriver`).
//!
//! `--check` fails on:
//! 1. an `impl Driver` with no attachment or no row of its name in any table; a native row
//!    whose attachment is neither a `Typed<T>` of an `impl Driver` (of the row's name) nor a
//!    type with a hand-written `impl DriverOps` (the model before N7.6), or that cannot be
//!    found. The attachment is a `static` under `sys/kernel/dev/`; a driver generic over the
//!    process glue (`impl<G: ProcGlue> Driver for D<G>`) has its one `Typed<D<Kern>>` in the
//!    table's own file. A pseudo-device the C attaches by hand (rd(4)'s `rdattach`, with a
//!    fake `cfdata`) has its row in its own file instead of a table: a `static NAME: Cfdata =
//!    Cfdata::new(&S, ..)` whose `S` is that file's `Typed` ([`hand_rows`], N7.12b);
//! 2. more hand-written `impl DriverOps` (outside `sys/kernel/dev/device.rs` and test code) than [`DRIVEROPS_CEILING`], 0 since N7.14 moved the last eighteen
//!    native drivers to `Driver` (U92): a driver is a `Driver`;
//! 3. a driver file outside the directory of its sources' name: `sys/kernel/dev/<dir>/` is
//!    LZ's (or, for an `[[extra]]` with `upstream`, the C's) `sys/dev/<dir>/`,
//!    `sys/arch/<arch>/...` is `sys/kernel/dev/<arch>/` (decision 45 (1)), and a driver
//!    directory of the C outside `sys/dev/` ([`TOP_DIRS`]: `sys/scsi/`) is
//!    `sys/kernel/dev/<its name>/`;
//! 4. a driver file that names of `hal` anything but [`HAL_ALLOWED`] and, for the
//!    machine's own drivers alone, what [`MACHINE_ALLOWED`] gives that file;
//! 5. a table of the crates whose rows are not where their comments say, or whose parents are
//!    not ([`joins`]): a row's number is its place, and its `pv[]` list has the rows of every
//!    driver after `at`, and no other. The machine finds a device's parents by these numbers
//!    alone, so a row put in, or a merge of two that git calls clean, moves a driver to
//!    another bus in silence.
//!
//! `--untested`: every driver name of a table that no smoke recipe's `--expect` names as a
//! unit (`name` and a digit), the list N7's close carries (docs/ZERO_UNSAFE.md 0.8).
//!
//! amd64's table is read for the list (decision 44: nothing of amd64 is built; its rows are
//! all legacy until N10).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::Result;
use crate::halcheck::{impl_trait, plain, skip_angles};
use crate::unsafereport::{Tok, lex_pos};

/// Where the drivers live.
const DEV_DIR: &str = "sys/kernel/dev/";

/// The C's driver directories outside `sys/dev/` (rule 3), each `sys/kernel/dev/<name>/`:
/// the SCSI midlayer and its device drivers (`sys/scsi/sd.c`, N7.4).
const TOP_DIRS: [(&str, &str); 1] = [("sys/scsi/", "scsi")];

/// The file of the typed traits and of the one adapter, whose `impl DriverOps` is not a
/// hand-written one.
const DEVICE_RS: &str = "sys/kernel/dev/device.rs";

/// Every architecture's `cfdata[]`, and, until its last row has a native driver, LZ's table for
/// amd64 in the frozen tree.
const IOCONFS: [(&str, &str); 3] = [
    ("amd64", "sys/kernel/dev/amd64/ioconf.rs"),
    ("frozen", "sys/frozen/arch/amd64/conf/ioconf.rs"),
    ("arm64", "sys/kernel/dev/arm64/ioconf.rs"),
];

/// The hand-written `impl DriverOps` allowed: none since N7.14 (N7.6 counted eighteen, the
/// native drivers before the typed model, which U92 left to N7.14's sweep). A ratchet at its
/// floor: every one is a finding.
const DRIVEROPS_CEILING: usize = 0;

/// What of `hal` a driver file may name (rule 4), each a module or an item with what is
/// under it: registers, DMA memory, locks, allocation and handles, the lists and pins, the
/// interrupt levels and context, the C's memory barrier (`membar_sync`), the entropy input
/// (rnd(4)'s `enqueue_randomness`); and, by the user's decision of 2026-12-12, six items of
/// `hal::user` by name (an ioctl's copies to and from userland, `copyin`/`copyout`, and the
/// byte views of an `AbiPod` value, the C's casts of a structure to its bytes; never the rest
/// of `hal::user`), the root's three adapter macros (`hal::ds`'s, exported at the crate root
/// by `#[macro_export]`; hal-check D2 allows them too) and the soft interrupt a driver
/// establishes as the C's `softintr_establish` (usb(4)); and, by the user's F1 of 2026-12-17
/// (N7.10c), `hal::user::XsKcopyToken`, the copy of a SCSI transfer's data the kernel has
/// only as an address, which the midlayer (`sys/kernel/dev/scsi/scsiconf.rs`) holds; and, by
/// the user's F2 of 2026-12-19 (N7.14b), two names each one driver's C needs: `hal`'s frame
/// buffer type and `ncpus`. The three entries of the debugger allowed with them went at N9.11,
/// with ddb in the kernel (`kernel::ddb`), whose functions a driver calls by name.
const HAL_ALLOWED: [&str; 23] = [
    "dev::mmio",
    // uhci(4): registers behind an I/O BAR, ports on amd64 and memory on arm64 (N10.3.2).
    "dev::regs",
    "dev::dma",
    "sync",
    "mem",
    "ds",
    "cpu::intr",
    "cpu::barrier",
    "random",
    "user::UserPtr",
    "user::bytes_of",
    "user::bytes_of_mut",
    "user::zeroed",
    "user::pod_from_bytes",
    "user::pod_to_bytes",
    "list_adapter",
    "tree_adapter",
    "pin_adapter",
    "cpu::softintr::SoftHandle",
    "cpu::softintr::establish_shared",
    "user::XsKcopyToken",
    // simplefb(4) and viogpu(4): the frame buffer `hal` maps for the console (`FrameBuf`).
    "dev::fb",
    // vio(4): the C's `ncpus > 1` before it asks for a queue per CPU (`if_vio.c:666`).
    "cpu::ncpus",
];

/// What of `hal` the machine's own drivers may name besides [`HAL_ALLOWED`] (rule 4), per
/// file: the interrupt controllers, the CPU, the timer, the firmware's runtime services and
/// the root implement `hal`'s hardware traits and cannot be written without them (the user's
/// F1 of 2026-12-19, N7.14b). A closed table keyed by path: no other file gains a name, and
/// N10 adds amd64's rows (its `lapic`, `ioapic`, cpu and mainbus) beside these.
const MACHINE_ALLOWED: [(&str, &[&str]); 10] = [
    (
        "sys/kernel/dev/amd64/cpu.rs",
        &[
            "cpu::CpuCore",
            "cpu::MAXCPUS",
            "cpu::Rng",
            "cpu::attach",
            "cpu::by_number",
            "cpu::codepatch::no_cr3_switch",
            "cpu::cores",
            "cpu::cpu_number",
            "cpu::cpu_wfi",
            "cpu::cpuid",
            "cpu::curcpu",
            "cpu::fpu::Errata",
            "cpu::fpu::cpu_init_xstate",
            "cpu::fpu::cpu_init_xstate_ap",
            "cpu::hold_all_priorities",
            "cpu::idle_hlt",
            "cpu::idle_mwait",
            "cpu::intr_disable",
            "cpu::intr_enable",
            "cpu::intr_masked",
            "cpu::ipi::X86_IPI_NOP",
            "cpu::ipi::offline",
            "cpu::ipi::online",
            "cpu::ipi::x86_send_ipi",
            "cpu::msr",
            "cpu::random",
            "cpu::rdtsc",
            "cpu::start::ApStart",
            "cpu::start::STACK",
            "cpu::start::StartError",
            "cpu::start::StartMethod",
            "cpu::start::start_page",
            "cpu::start::start_secondary",
            "cpu::start::stops_after_go",
            "cpu::take_all_priorities",
            "cpu::thread::clear_current",
            "cpu::thread::sched_unlocked",
            "cpu::thread::thread_restart",
            "cpu::tlbflushg",
            "cpu::wbinvd",
        ],
    ),
    ("sys/kernel/dev/arm64/agintc.rs", &["cpu"]),
    ("sys/kernel/dev/arm64/ampintc.rs", &["cpu"]),
    ("sys/kernel/dev/arm64/cpu.rs", &["cpu"]),
    (
        "sys/kernel/dev/arm64/agtimer.rs",
        &["cpu::clock", "cpu::cpu_number", "cpu::timer"],
    ),
    ("sys/kernel/dev/arm64/efi_machdep.rs", &["cpu::efi"]),
    (
        "sys/kernel/dev/arm64/mainbus.rs",
        &["cpu::hwid", "cpu::smccc::seal_psci_0_1"],
    ),
    ("sys/kernel/dev/fdt/psci.rs", &["cpu::smccc"]),
    ("sys/kernel/dev/amd64/ioapic.rs", &["cpu::intr_disable"]),
    (
        "sys/kernel/dev/amd64/mainbus.rs",
        &["cpu::codepatch::disable"],
    ),
];

/// The role traits a driver's file may implement, with the role's name (the roles of decision
/// 45 arrive with `Devsw` at N8; `NetDriver` is today's network role).
const ROLES: [(&str, &str); 5] = [
    ("NetDevice", "net"),
    ("NetDriver", "net"),
    ("BlockDevice", "block"),
    ("CharDevice", "char"),
    ("Console", "console"),
];

/// A `[[module]]` or `[[extra]]` of `lineage.toml`, what rule 3 reads.
#[derive(Deserialize)]
struct Row {
    rust: String,
    #[serde(default)]
    lz: Vec<String>,
    #[serde(default)]
    upstream: Vec<String>,
}

/// The rows of `lineage.toml` rule 3 reads.
#[derive(Deserialize)]
struct LineageRows {
    #[serde(default, rename = "module")]
    modules: Vec<Row>,
    #[serde(default, rename = "extra")]
    extras: Vec<Row>,
}

/// What the tool reads, from the tree or from a test.
#[derive(Default)]
pub(crate) struct Inputs {
    /// Every `.rs` under `sys/kernel/` and `sys/frozen/`: path, text.
    pub(crate) files: BTreeMap<String, String>,
    /// Each architecture's `ioconf.rs` (also in `files`): arch, path.
    pub(crate) ioconfs: Vec<(String, String)>,
    /// `lineage.toml`'s native path -> its LZ files, or its C files for an extra.
    pub(crate) sources: BTreeMap<String, Vec<String>>,
    /// The justfile.
    pub(crate) justfile: String,
}

/// An `impl Driver for T`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Typed {
    pub(crate) ty: String,
    pub(crate) file: String,
    pub(crate) line: usize,
    /// `const NAME`, `cd_name`.
    pub(crate) name: String,
    /// `type Bus`, the marker's name.
    pub(crate) bus: String,
    /// The roles its file implements.
    pub(crate) roles: Vec<String>,
}

/// A hand-written `impl DriverOps for T`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HandOps {
    pub(crate) ty: String,
    pub(crate) file: String,
    pub(crate) line: usize,
}

/// A `static NAME: TYPE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Static {
    pub(crate) name: String,
    /// The type's name without its arguments (`Typed`, `CpuDriver`).
    pub(crate) ty: String,
    /// For a `Typed<T>`, `T`'s name (`SdDriver` of `Typed<SdDriver<Kern>>`).
    pub(crate) typed: Option<String>,
}

/// One row of a `cfdata[]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CfRow {
    pub(crate) index: usize,
    pub(crate) line: usize,
    /// The driver's name, from the row's comment (`viornd` of `viornd* at virtio?`).
    pub(crate) name: String,
    /// The attachment's static, `None` for a legacy row.
    pub(crate) native: Option<String>,
    /// What the comment says after the row's number (`viornd* at virtio?`).
    said: String,
    /// The row's `pv[]` list, its sixth argument: the constant's name or `&[]`.
    pv: String,
}

/// What a native row's attachment is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Attachment {
    /// A `Typed<T>` of an `impl Driver for T` named `name`.
    Typed { ty: String, name: String },
    /// A type with a hand-written `impl DriverOps`.
    Hand(String),
}

/// The analysis: the list and the findings of `--check`.
#[derive(Debug, Default)]
pub(crate) struct Report {
    pub(crate) typed: Vec<Typed>,
    pub(crate) hand: Vec<HandOps>,
    /// Per architecture, the rows.
    pub(crate) rows: BTreeMap<String, Vec<CfRow>>,
    /// Per architecture and row index, a native row's attachment when it was found.
    pub(crate) attachments: BTreeMap<(String, usize), Attachment>,
    /// Per typed driver (its type), its attachment's statics.
    pub(crate) statics_of: BTreeMap<String, Vec<String>>,
    /// Per driver name, the glue's row of a pseudo-device attached by hand (`file:line`).
    pub(crate) by_hand: BTreeMap<String, String>,
    pub(crate) findings: Vec<String>,
}

/// `cargo xtask drivers`.
pub(crate) fn drivers(root: &Path, args: &[&str]) -> Result<()> {
    let check = args.contains(&"--check");
    let untested = args.contains(&"--untested");
    if let Some(a) = args
        .iter()
        .find(|a| !matches!(**a, "--check" | "--untested"))
    {
        return Err(format!("drivers: unknown argument `{a}` (--check, --untested)").into());
    }
    let inputs = read_inputs(root)?;
    let mut report = analyse(&inputs);
    // Rule 5: LZ's table in the frozen tree is of another form, and in no crate.
    for (arch, path) in inputs.ioconfs.iter().filter(|(a, _)| a != "frozen") {
        let found = joins(path, &inputs.files[path]);
        let found = found.into_iter().map(|f| format!("{arch}: {f}"));
        report.findings.extend(found);
    }
    print!("{}", listing(&report));
    if untested {
        print!("{}", untested_listing(&report, &inputs.justfile));
    }
    if check {
        for f in &report.findings {
            println!("error: {f}");
        }
        if !report.findings.is_empty() {
            return Err(format!("drivers --check: {} finding(s)", report.findings.len()).into());
        }
        println!(
            "drivers --check: {} typed drivers, {} hand-written DriverOps (ceiling {DRIVEROPS_CEILING}); rows, directories and the hal allow-list hold",
            report.typed.len(),
            report.hand.len()
        );
    }
    Ok(())
}

/// The tree's inputs.
fn read_inputs(root: &Path) -> Result<Inputs> {
    let mut inputs = Inputs::default();
    for dir in ["sys/kernel", "sys/frozen"] {
        let mut files = Vec::new();
        crate::walk_rs(&root.join(dir), &mut files)?;
        for f in files {
            let rel = f
                .strip_prefix(root)
                .unwrap_or(&f)
                .to_string_lossy()
                .replace('\\', "/");
            let text = fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
            inputs.files.insert(rel, text);
        }
    }
    for (arch, path) in IOCONFS {
        if inputs.files.contains_key(path) {
            inputs.ioconfs.push((arch.to_string(), path.to_string()));
        }
    }
    let lineage = root.join("lineage.toml");
    let text = fs::read_to_string(&lineage).map_err(|e| format!("{}: {e}", lineage.display()))?;
    let rows: LineageRows =
        toml::from_str(&text).map_err(|e| format!("{}: {e}", lineage.display()))?;
    for r in rows.modules.into_iter().chain(rows.extras) {
        let mut src = r.lz;
        src.extend(r.upstream);
        inputs.sources.insert(r.rust, src);
    }
    let just = root.join("justfile");
    inputs.justfile = fs::read_to_string(&just).map_err(|e| format!("{}: {e}", just.display()))?;
    Ok(inputs)
}

/// The file with every line outside its `<CODE>` zone blank (the lines keep their numbers):
/// licences and tests are not code. A file without zones is all code.
pub(crate) fn code_only(src: &str) -> String {
    if !src.contains("/* <CODE> */") {
        return src.to_string();
    }
    let mut out = String::with_capacity(src.len());
    let mut inside = false;
    for line in src.lines() {
        match line.trim() {
            "/* <CODE> */" => inside = true,
            "/* </CODE> */" => inside = false,
            _ if inside => out.push_str(line),
            _ => {}
        }
        out.push('\n');
    }
    out
}

/// The index of the token that closes the `{` at `j`.
fn close_brace(toks: &[Tok], j: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (k, t) in toks.iter().enumerate().skip(j) {
        match t {
            Tok::Punct('{') => depth += 1,
            Tok::Punct('}') => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(k);
                }
            }
            _ => {}
        }
    }
    None
}

/// The type an `impl .. for` at `i` is for: the last identifier of its path before its
/// arguments, and the index of the body's `{`.
fn impl_for(toks: &[Tok], i: usize) -> Option<(String, usize)> {
    let mut j = i + 1;
    if toks.get(j) == Some(&Tok::Punct('<')) {
        j = skip_angles(toks, j)?;
    }
    while toks.get(j)? != &Tok::Ident("for".to_string()) {
        if toks.get(j)? == &Tok::Punct('<') {
            j = skip_angles(toks, j)?;
        } else {
            j += 1;
        }
    }
    // The type's path: its last identifier.
    let mut ty = None;
    j += 1;
    while let Some(Tok::Ident(w)) = toks.get(j) {
        ty = Some(plain(w).to_string());
        if toks.get(j + 1) == Some(&Tok::Punct(':')) && toks.get(j + 2) == Some(&Tok::Punct(':')) {
            j += 3;
        } else {
            j += 1;
            break;
        }
    }
    // Its arguments and a `where` clause, up to the body.
    loop {
        match toks.get(j)? {
            Tok::Punct('<') => j = skip_angles(toks, j)?,
            Tok::Punct('{') => return Some((ty?, j)),
            _ => j += 1,
        }
    }
}

/// The `b"..."` of a `const NAME: &'static [u8] = b"...";` among `lines[from..=to]` (1-based).
fn const_name(src: &str, from: usize, to: usize) -> Option<String> {
    src.lines()
        .skip(from.saturating_sub(1))
        .take(to.saturating_sub(from) + 1)
        .find_map(|l| {
            let l = l.trim();
            let rest = l.strip_prefix("const NAME: &'static [u8] = b\"")?;
            Some(rest.split('"').next()?.to_string())
        })
}

/// The last identifier of the path after `type <assoc> =` inside `toks[from..to]`.
fn assoc_type(toks: &[Tok], from: usize, to: usize, assoc: &str) -> Option<String> {
    let k = (from..to).find(|&k| {
        toks[k] == Tok::Ident("type".into())
            && toks.get(k + 1) == Some(&Tok::Ident(assoc.into()))
            && toks.get(k + 2) == Some(&Tok::Punct('='))
    })?;
    let mut last = None;
    for t in &toks[k + 3..to] {
        match t {
            Tok::Ident(w) => last = Some(plain(w).to_string()),
            Tok::Punct(';' | '<') => break,
            _ => {}
        }
    }
    last
}

/// One file's `impl Driver`s, hand-written `impl DriverOps`es, statics and roles.
pub(crate) fn scan_file(rel: &str, src: &str) -> (Vec<Typed>, Vec<HandOps>, Vec<Static>) {
    let code = code_only(src);
    let lexed = lex_pos(&code);
    let toks = &lexed.toks;
    let mut roles = BTreeSet::new();
    let mut impls = Vec::new();
    let mut hand = Vec::new();
    let mut statics = Vec::new();
    for (i, t) in toks.iter().enumerate() {
        match t {
            Tok::Ident(w) if w == "impl" => {
                let Some(tr) = impl_trait(toks, i) else {
                    continue;
                };
                if let Some((_, role)) = ROLES.iter().find(|(r, _)| *r == tr) {
                    roles.insert(role.to_string());
                }
                let Some((ty, open)) = impl_for(toks, i) else {
                    continue;
                };
                let line = lexed.lines[i];
                if tr == "Driver" {
                    let close = close_brace(toks, open).unwrap_or(toks.len() - 1);
                    impls.push((ty, line, open, close));
                } else if tr == "DriverOps" && rel != DEVICE_RS {
                    hand.push(HandOps {
                        ty,
                        file: rel.to_string(),
                        line,
                    });
                }
            }
            Tok::Ident(w) if w == "static" => {
                if let Some(s) = static_at(toks, i) {
                    statics.push(s);
                }
            }
            _ => {}
        }
    }
    let typed = impls
        .into_iter()
        .map(|(ty, line, open, close)| Typed {
            name: const_name(&code, lexed.lines[open], lexed.lines[close]).unwrap_or_default(),
            bus: assoc_type(toks, open, close, "Bus").unwrap_or_default(),
            ty,
            file: rel.to_string(),
            line,
            roles: roles.iter().cloned().collect(),
        })
        .collect();
    (typed, hand, statics)
}

/// The `static NAME: TYPE` at `i` (the keyword), when it is one.
fn static_at(toks: &[Tok], i: usize) -> Option<Static> {
    let Tok::Ident(name) = toks.get(i + 1)? else {
        return None;
    };
    if toks.get(i + 2)? != &Tok::Punct(':') {
        return None;
    }
    let mut j = i + 3;
    let mut ty = None;
    while let Some(Tok::Ident(w)) = toks.get(j) {
        ty = Some(plain(w).to_string());
        if toks.get(j + 1) == Some(&Tok::Punct(':')) && toks.get(j + 2) == Some(&Tok::Punct(':')) {
            j += 3;
        } else {
            j += 1;
            break;
        }
    }
    let ty = ty?;
    let mut typed = None;
    if ty == "Typed" && toks.get(j) == Some(&Tok::Punct('<')) {
        // The argument's path: its last identifier.
        let mut k = j + 1;
        while let Some(Tok::Ident(w)) = toks.get(k) {
            typed = Some(plain(w).to_string());
            if toks.get(k + 1) == Some(&Tok::Punct(':'))
                && toks.get(k + 2) == Some(&Tok::Punct(':'))
            {
                k += 3;
            } else {
                break;
            }
        }
    }
    Some(Static {
        name: plain(name).to_string(),
        ty,
        typed,
    })
}

/// The attachment a row names, from its text (`Cfdata::new(&S, 0, ..)`): the last segment of
/// `S`. `None` for LZ's form, whose first two arguments are the `cfattach` and the `cfdriver`.
fn attachment(row: &str) -> Option<String> {
    let mut args = row.split_once("Cfdata::new(")?.1.split(',').map(str::trim);
    let native = args.next()?.strip_prefix('&')?;
    if args.next()?.starts_with('&') {
        return None;
    }
    Some(native.rsplit("::").next()?.to_string())
}

/// A row's sixth argument, `cf_parents`; empty when the row has no such argument.
fn pv_argument(row: &str) -> String {
    let args = row.split_once("Cfdata::new(").map_or("", |(_, a)| a);
    let (mut depth, mut nth, mut out) = (0i32, 0, String::new());
    for c in args.chars() {
        match c {
            ',' if depth == 0 => {
                nth += 1;
                continue;
            }
            '(' | '[' => depth += 1,
            ')' if depth == 0 => break,
            ')' | ']' => depth -= 1,
            _ => {}
        }
        if nth == 5 && !c.is_whitespace() {
            out.push(c);
        }
    }
    out
}

/// A table's rows: from `static CFDATA` to its closing bracket, each starting at its
/// `// N: name ..` comment.
pub(crate) fn cf_rows(src: &str) -> Vec<CfRow> {
    let mut rows: Vec<CfRow> = Vec::new();
    let mut text = String::new();
    let mut inside = false;
    for (n, line) in src.lines().enumerate() {
        let l = line.trim();
        if !inside {
            inside = l.contains("static CFDATA");
            continue;
        }
        let start = l
            .strip_prefix("// ")
            .and_then(|rest| rest.split_once(": "))
            .and_then(|(idx, tail)| Some((idx.parse::<usize>().ok()?, tail)));
        let end = l == "];" || l == "]);";
        if start.is_some() || end {
            if let Some(row) = rows.last_mut() {
                row.native = attachment(&text);
                row.pv = pv_argument(&text);
            }
            text.clear();
        }
        if end {
            break;
        }
        if let Some((index, tail)) = start {
            let word: String = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let name = word
                .trim_end_matches(|c: char| c.is_ascii_digit())
                .to_string();
            rows.push(CfRow {
                index,
                line: n + 1,
                name,
                native: None,
                said: tail.to_string(),
                pv: String::new(),
            });
        } else if !l.starts_with("//") {
            text.push_str(l);
        }
    }
    rows
}

/// The attributes of config(8) that a row's comment names and gives no drivers of, with the
/// drivers that carry each. A row at any other says them itself: `at scsi? (vioblk, ahci)`.
const ATTRIBUTES: [(&str, &[&str]); 2] = [
    ("fdt", &["mainbus", "ampintc", "simplebus", "agintc"]),
    ("mii", &["re"]),
];

/// The drivers that a row's comment gives as its parents (`at a?, b* at c?`), each a name of
/// the table: `names` are the table's. What is between parentheses is a note, but after an
/// attribute that is not of [`ATTRIBUTES`], whose drivers it lists. None for `at root`.
fn parents(said: &str, names: &BTreeSet<&str>) -> std::result::Result<BTreeSet<String>, String> {
    let word = |s: &str| -> String {
        s.chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect()
    };
    let mut out = BTreeSet::new();
    let mut rest = said;
    let mut any = false;
    while let Some(at) = rest.find(" at ") {
        if let Some(open) = rest.find('(').filter(|open| *open < at) {
            rest = rest[open..].split_once(')').map_or("", |(_, r)| r);
            continue;
        }
        any = true;
        rest = &rest[at + 4..];
        let full = word(rest);
        rest = &rest[full.len()..];
        let name = full.trim_end_matches(|c: char| c.is_ascii_digit());
        if name == "root" {
            continue;
        }
        if names.contains(name) {
            out.insert(name.to_string());
            continue;
        }
        let listed = rest
            .trim_start_matches('?')
            .strip_prefix(" (")
            .and_then(|r| r.split_once(')'));
        let carriers: Vec<&str> = match (ATTRIBUTES.iter().find(|(a, _)| *a == name), listed) {
            (Some((_, drivers)), _) => drivers.to_vec(),
            (None, Some((list, r))) => {
                rest = r;
                list.split(',').map(str::trim).collect()
            }
            (None, None) => {
                return Err(format!(
                    "`{name}` is no driver of the table, and the comment does not say whose attribute it is"
                ));
            }
        };
        for d in carriers {
            if !names.contains(d) {
                return Err(format!("`{d}`, of `{name}`, is no driver of the table"));
            }
            out.insert(d.to_string());
        }
    }
    if any {
        Ok(out)
    } else {
        Err("the comment says no parent".to_string())
    }
}

/// The table's lists of parents, `const PV_X: &[i16] = &[..]`, each with its rows.
fn pv_lists(src: &str) -> BTreeMap<String, Vec<usize>> {
    let code = code_only(src);
    let mut out = BTreeMap::new();
    for part in code.split("const PV_").skip(1) {
        let Some((name, value)) = part.split_once(": &[i16] = &[") else {
            continue;
        };
        let value = value.split(']').next().unwrap_or("");
        // An entry that is no number is one that no row can have.
        let rows = value
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| v.parse().unwrap_or(usize::MAX))
            .collect();
        out.insert(format!("PV_{name}"), rows);
    }
    out
}

/// Rule 5, over one table.
fn joins(path: &str, src: &str) -> Vec<String> {
    let rows = cf_rows(src);
    let lists = pv_lists(src);
    let names: BTreeSet<&str> = rows.iter().map(|r| r.name.as_str()).collect();
    let mut findings = Vec::new();
    for (place, row) in rows.iter().enumerate() {
        let at = format!("{path}:{}: row {place}, `{}`", row.line, row.said);
        if row.index != place {
            findings.push(format!("{at}, says that it is row {}", row.index));
        }
        let want: Vec<usize> = match parents(&row.said, &names) {
            Ok(of) => (0..rows.len())
                .filter(|i| of.contains(&rows[*i].name))
                .collect(),
            Err(why) => {
                findings.push(format!("{at}: {why}"));
                continue;
            }
        };
        let mut has = match (row.pv.as_str(), lists.get(&row.pv)) {
            ("&[]", _) => Vec::new(),
            (_, Some(l)) => l.clone(),
            (pv, None) => {
                findings.push(format!(
                    "{at}: its parents, `{pv}`, are no list of the file"
                ));
                continue;
            }
        };
        has.sort_unstable();
        if has != want {
            findings.push(format!(
                "{at}: its parents are the rows {want:?}, but `{}` has {has:?}",
                row.pv
            ));
        }
    }
    findings
}

/// A file's rows written by hand (a pseudo-device's fake `cfdata`): each `static NAME:
/// Cfdata = ..` of its code with the attachment it names, and the line of the `static`.
pub(crate) fn hand_rows(src: &str) -> Vec<(usize, String)> {
    let code = code_only(src);
    let mut rows = Vec::new();
    let mut open: Option<(usize, String)> = None;
    for (n, line) in code.lines().enumerate() {
        let l = line.trim();
        if open.is_none() {
            let decl = l.strip_prefix("pub ").unwrap_or(l);
            if decl.starts_with("static ") && decl.contains(": Cfdata") {
                open = Some((n + 1, String::new()));
            } else {
                continue;
            }
        }
        if let Some((at, text)) = open.as_mut() {
            text.push_str(l);
            if l.contains(';') {
                if let Some(native) = attachment(text) {
                    rows.push((*at, native));
                }
                open = None;
            }
        }
    }
    rows
}

/// The flattened `use` trees of a file: each imported name (its alias when renamed) and the
/// path it names (`crate::dev::ic::pluart::PLUART`).
pub(crate) fn use_map(src: &str) -> BTreeMap<String, String> {
    let code = code_only(src);
    let toks = lex_pos(&code).toks;
    let mut out = BTreeMap::new();
    let mut i = 0;
    while i < toks.len() {
        if toks[i] == Tok::Ident("use".into()) {
            let mut j = i + 1;
            use_tree(&toks, &mut j, &mut Vec::new(), &mut out);
            i = j;
        }
        i += 1;
    }
    out
}

/// One `use` tree from `toks[*j]`, under `prefix`.
fn use_tree(
    toks: &[Tok],
    j: &mut usize,
    prefix: &mut Vec<String>,
    out: &mut BTreeMap<String, String>,
) {
    let depth = prefix.len();
    while let Some(t) = toks.get(*j) {
        match t {
            Tok::Ident(w) if w == "as" => {
                // The leaf under its alias; popped, so the `,` that follows adds nothing.
                if let Some(Tok::Ident(alias)) = toks.get(*j + 1)
                    && prefix.len() > depth
                {
                    out.insert(plain(alias).to_string(), leaf_path(prefix));
                    prefix.truncate(depth);
                }
                *j += 2;
                continue;
            }
            Tok::Ident(w) => prefix.push(plain(w).to_string()),
            Tok::Punct(':') => {}
            Tok::Punct('{') => {
                *j += 1;
                loop {
                    use_tree(toks, j, prefix, out);
                    match toks.get(*j) {
                        Some(Tok::Punct(',')) => *j += 1,
                        Some(Tok::Punct('}')) | None => break,
                        _ => *j += 1,
                    }
                    if toks.get(*j) == Some(&Tok::Punct('}')) {
                        break;
                    }
                }
                *j += 1;
                prefix.truncate(depth);
                return;
            }
            Tok::Punct(',' | '}' | ';') => {
                if prefix.len() > depth {
                    // `{self}` imports the prefix itself, under its last segment's name
                    // (`use hal::cpu::trap::{self}` names `trap`, the path `hal::cpu::trap`).
                    let name = match prefix.as_slice() {
                        [.., parent, last] if last == "self" => Some(parent),
                        [.., last] if last != "self" => Some(last),
                        _ => None,
                    };
                    if let Some(name) = name {
                        out.insert(name.clone(), leaf_path(prefix));
                    }
                }
                prefix.truncate(depth);
                return;
            }
            _ => {}
        }
        *j += 1;
    }
}

/// The path a `use` leaf names: the prefix, without a last `self` (`a::b::{self}` is `a::b`).
fn leaf_path(prefix: &[String]) -> String {
    match prefix {
        [head @ .., last] if last == "self" => head.join("::"),
        _ => prefix.join("::"),
    }
}

/// The file a module path named in `from` is of: `crate::a::b` in a file of the kernel,
/// `kernel::a::b` anywhere. `None` for another crate's, and for `crate::` in the frozen tree,
/// which is in no crate.
fn module_file(files: &BTreeMap<String, String>, from: &str, path: &str) -> Option<String> {
    let mut segs: Vec<&str> = path.split("::").collect();
    segs.pop();
    let base = match *segs.first()? {
        "crate" if from.starts_with("sys/kernel/") => "sys/kernel",
        "kernel" => "sys/kernel",
        _ => return None,
    };
    let rel = segs[1..].join("/");
    [format!("{base}/{rel}.rs"), format!("{base}/{rel}/mod.rs")]
        .into_iter()
        .find(|f| files.contains_key(f))
}

/// Rule 3's directory of a source path: `sys/dev/<dir>/` gives `<dir>` (`""` at its root),
/// `sys/arch/<arch>/..` gives `<arch>`, a file of a directory of [`TOP_DIRS`] its name; any
/// other, `None`.
pub(crate) fn source_dir(src: &str) -> Option<String> {
    if let Some((_, name)) = TOP_DIRS.iter().find(|(top, _)| {
        src.strip_prefix(top)
            .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
    }) {
        return Some(name.to_string());
    }
    if let Some(rest) = src.strip_prefix("sys/dev/") {
        return Some(
            rest.rsplit_once('/')
                .map_or(String::new(), |(d, _)| d.to_string()),
        );
    }
    let rest = src.strip_prefix("sys/arch/")?;
    Some(rest.split('/').next()?.to_string())
}

/// Rule 4 over one driver file's code.
pub(crate) fn check_paths(rel: &str, src: &str) -> Vec<String> {
    let code = code_only(src);
    let lexed = lex_pos(&code);
    let toks = &lexed.toks;
    let colons = |k: usize| {
        toks.get(k) == Some(&Tok::Punct(':')) && toks.get(k + 1) == Some(&Tok::Punct(':'))
    };
    let mut out = Vec::new();
    let mut paths: Vec<(usize, String)> = Vec::new();
    let mut k = 0;
    while k < toks.len() {
        let root = matches!(&toks[k], Tok::Ident(w) if w == "hal")
            && colons(k + 1)
            && !(k >= 2 && colons(k - 2));
        if !root {
            k += 1;
            continue;
        }
        let line = lexed.lines[k];
        let mut j = k;
        let mut segs = Vec::new();
        while let Some(Tok::Ident(w)) = toks.get(j) {
            segs.push(plain(w).to_string());
            if colons(j + 1) {
                j += 3;
            } else {
                break;
            }
        }
        if toks.get(j) == Some(&Tok::Punct('{')) {
            // A use group: every leaf under the prefix.
            let mut leaf = BTreeMap::new();
            let mut jj = j;
            use_tree(toks, &mut jj, &mut segs.clone(), &mut leaf);
            for p in leaf.values() {
                paths.push((line, p.clone()));
            }
            k = jj;
        } else {
            paths.push((line, segs.join("::")));
            k = j + 1;
        }
    }
    let machine: &[&str] = MACHINE_ALLOWED
        .iter()
        .find(|(f, _)| *f == rel)
        .map_or(&[], |(_, names)| names);
    for (line, p) in paths {
        if let Some(rest) = p.strip_prefix("hal::") {
            let ok = HAL_ALLOWED
                .iter()
                .chain(machine)
                .any(|a| rest == *a || rest.starts_with(&format!("{a}::")));
            if !ok {
                let extra = if machine.is_empty() {
                    String::new()
                } else {
                    format!(" and, as a machine driver, {}", machine.join(", "))
                };
                out.push(format!(
                    "{rel}:{line}: names `{p}`; a driver names of hal only {}{extra} (docs/DRIVERS.md, section 6)",
                    HAL_ALLOWED.join(", ")
                ));
            }
        }
    }
    out
}

/// The list and the findings.
pub(crate) fn analyse(inputs: &Inputs) -> Report {
    let mut r = Report::default();
    let mut statics: BTreeMap<String, Vec<Static>> = BTreeMap::new();
    for (rel, src) in &inputs.files {
        let (typed, hand, st) = scan_file(rel, src);
        if rel.starts_with(DEV_DIR) {
            r.typed.extend(typed);
        }
        r.hand.extend(hand);
        if !st.is_empty() {
            statics.insert(rel.clone(), st);
        }
    }
    r.typed
        .sort_by(|a, b| (&a.bus, &a.name).cmp(&(&b.bus, &b.name)));
    let typed_names: BTreeMap<&str, &str> = r
        .typed
        .iter()
        .map(|t| (t.ty.as_str(), t.name.as_str()))
        .collect();
    let hand_types: BTreeSet<&str> = r.hand.iter().map(|h| h.ty.as_str()).collect();
    for (file, st) in &statics {
        for s in st {
            if let Some(t) = &s.typed
                && typed_names.contains_key(t.as_str())
                && file.starts_with(DEV_DIR)
            {
                r.statics_of
                    .entry(t.clone())
                    .or_default()
                    .push(s.name.clone());
            }
        }
    }

    // Rule 1, the rows written by hand.
    for (file, src) in &inputs.files {
        if !file.starts_with(DEV_DIR) || inputs.ioconfs.iter().any(|(_, p)| p == file) {
            continue;
        }
        for (line, native) in hand_rows(src) {
            let at = format!("{file}:{line}");
            let found = statics
                .get(file)
                .and_then(|st| st.iter().find(|s| s.name == native));
            match found {
                Some(Static { typed: Some(t), .. }) if typed_names.contains_key(t.as_str()) => {
                    r.by_hand
                        .insert(typed_names[t.as_str()].to_string(), at);
                }
                _ => r.findings.push(format!(
                    "{at}: a row written by hand names {native}, which is not this file's Typed<T> of an impl Driver"
                )),
            }
        }
    }

    // Rule 1.
    for (arch, path) in &inputs.ioconfs {
        let src = &inputs.files[path];
        let rows = cf_rows(src);
        let uses = use_map(src);
        for row in &rows {
            let Some(native) = &row.native else { continue };
            let file = match uses.get(native) {
                Some(p) => module_file(&inputs.files, path, p),
                None => Some(path.clone()),
            };
            let found = file
                .as_ref()
                .and_then(|f| statics.get(f))
                .and_then(|st| st.iter().find(|s| &s.name == native));
            let at = format!("{path}:{}", row.line);
            match found {
                Some(Static { typed: Some(t), .. }) if typed_names.contains_key(t.as_str()) => {
                    let name = typed_names[t.as_str()];
                    if name != row.name {
                        r.findings.push(format!(
                            "{at}: row {} is `{}` but names {native}, the attachment of `{name}`",
                            row.index, row.name
                        ));
                    }
                    r.attachments.insert(
                        (arch.clone(), row.index),
                        Attachment::Typed {
                            ty: t.clone(),
                            name: name.to_string(),
                        },
                    );
                }
                Some(s) if hand_types.contains(s.ty.as_str()) => {
                    r.attachments
                        .insert((arch.clone(), row.index), Attachment::Hand(s.ty.clone()));
                }
                Some(s) => r.findings.push(format!(
                    "{at}: row {} names {native}, a `{}` that is neither a Typed<T> of an impl Driver nor a hand-written DriverOps",
                    row.index, s.ty
                )),
                None => r.findings.push(format!(
                    "{at}: row {} names {native}, whose static was not found",
                    row.index
                )),
            }
        }
        r.rows.insert(arch.clone(), rows);
    }
    for t in &r.typed {
        let at = format!("{}:{}", t.file, t.line);
        if t.name.is_empty() || t.bus.is_empty() {
            r.findings.push(format!(
                "{at}: impl Driver for {} without a `const NAME: &'static [u8] = b\"..\"` or a `type Bus`",
                t.ty
            ));
        }
        if !r.statics_of.contains_key(&t.ty) {
            r.findings.push(format!(
                "{at}: impl Driver for {} has no `static ..: Typed<{}>` under {DEV_DIR}",
                t.ty, t.ty
            ));
        }
        if !r.rows.values().flatten().any(|row| row.name == t.name)
            && !r.by_hand.contains_key(&t.name)
        {
            r.findings.push(format!(
                "{at}: `{}` has no cfdata[] row in any ioconf.rs",
                t.name
            ));
        }
    }

    // Rule 2.
    if r.hand.len() > DRIVEROPS_CEILING {
        r.findings.push(format!(
            "{} hand-written impl DriverOps, above the ceiling {DRIVEROPS_CEILING}: a driver implements Driver and its row names its Typed attachment (docs/DRIVERS.md)",
            r.hand.len()
        ));
    }

    // Rules 3 and 4, over the files with an impl Driver.
    let files: BTreeSet<&str> = r.typed.iter().map(|t| t.file.as_str()).collect();
    for file in files {
        let dir = file
            .strip_prefix(DEV_DIR)
            .and_then(|f| f.rsplit_once('/'))
            .map_or(String::new(), |(d, _)| d.to_string());
        match inputs.sources.get(file) {
            None => r.findings.push(format!(
                "{file}: no [[module]] or [[extra]] in lineage.toml"
            )),
            Some(srcs) => {
                let dirs: Vec<String> = srcs.iter().filter_map(|s| source_dir(s)).collect();
                if !dirs.contains(&dir) {
                    r.findings.push(format!(
                        "{file}: in `{DEV_DIR}{dir}`, but its sources ({}) name the director{} {}",
                        srcs.join(", "),
                        if dirs.len() == 1 { "y" } else { "ies" },
                        dirs.iter()
                            .map(|d| format!("`{DEV_DIR}{d}`"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
        }
        r.findings.extend(check_paths(file, &inputs.files[file]));
    }
    r
}

/// The list: the typed drivers per architecture, bus and role, then the rest of the tables.
pub(crate) fn listing(r: &Report) -> String {
    let mut s = String::new();
    s.push_str("drivers: the typed native drivers (impl Driver), per architecture\n");
    s.push_str(&format!(
        "{:<6} {:<8} {:<8} {:<10} {:<9} {}\n",
        "arch", "bus", "role", "driver", "row", "file"
    ));
    for (arch, rows) in &r.rows {
        for t in &r.typed {
            let mine: Vec<&CfRow> = rows.iter().filter(|row| row.name == t.name).collect();
            if mine.is_empty() {
                continue;
            }
            let native = mine.iter().any(|row| {
                matches!(r.attachments.get(&(arch.clone(), row.index)),
                    Some(Attachment::Typed { ty, .. }) if *ty == t.ty)
            });
            let role = if t.roles.is_empty() {
                "-".to_string()
            } else {
                t.roles.join(",")
            };
            s.push_str(&format!(
                "{:<6} {:<8} {:<8} {:<10} {:<9} {}\n",
                arch,
                t.bus,
                role,
                t.name,
                if native { "native" } else { "legacy" },
                t.file
            ));
        }
    }
    for (name, at) in &r.by_hand {
        s.push_str(&format!(
            "{:<6} {:<8} {:<8} {:<10} {:<9} {}\n",
            "-", "-", "-", name, "by hand", at
        ));
    }
    s.push_str(&format!(
        "hand-written DriverOps (none allowed since N7.14): {}\n",
        r.hand.len()
    ));
    for h in &r.hand {
        s.push_str(&format!("  {:<22} {}:{}\n", h.ty, h.file, h.line));
    }
    for (arch, rows) in &r.rows {
        let natives = rows.iter().filter(|row| row.native.is_some()).count();
        let typed = r
            .attachments
            .iter()
            .filter(|((a, _), at)| a == arch && matches!(at, Attachment::Typed { .. }))
            .count();
        s.push_str(&format!(
            "{arch}: {} cfdata[] rows, {natives} native ({typed} typed, {} hand-written), {} legacy\n",
            rows.len(),
            natives - typed,
            rows.len() - natives
        ));
    }
    s
}

/// The `--expect` texts of the justfile's recipes.
pub(crate) fn expects(justfile: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in justfile.split("--expect ").skip(1) {
        let mut chars = part.chars();
        let Some(q) = chars.next().filter(|c| *c == '\'' || *c == '"') else {
            continue;
        };
        out.push(chars.take_while(|c| *c != q).collect());
    }
    out
}

/// `name` followed by a digit, not inside a longer word: a unit of the driver (`viornd0`).
pub(crate) fn names_unit(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + name.len()..].chars().next();
        !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            && after.is_some_and(|c| c.is_ascii_digit())
    })
}

/// `--untested`: per architecture, the drivers of its table no smoke recipe's `--expect`
/// names as a unit.
pub(crate) fn untested_listing(r: &Report, justfile: &str) -> String {
    let ex = expects(justfile);
    let mut s = String::new();
    for (arch, rows) in &r.rows {
        let names: BTreeSet<&str> = rows.iter().map(|row| row.name.as_str()).collect();
        let left: Vec<&str> = names
            .into_iter()
            .filter(|n| !ex.iter().any(|e| names_unit(e, n)))
            .collect();
        s.push_str(&format!(
            "{arch}: {} drivers no smoke expects: {}\n",
            left.len(),
            left.join(" ")
        ));
    }
    s
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// A typed driver's file, in the tree's shape: its zones' markers are written `@CODE@`
    /// here, so this file's own zones stay the only ones.
    const VIORND_SRC: &str = "@CODE@
use hal::mem::malloc::{M_NOWAIT, MArc};
use hal::sync::mutex::Mutexed;
use crate::dev::pv::virtio::{Virtio, VirtioArgs};

pub struct ViorndDriver;

/// The attachment.
pub static VIORND: Typed<ViorndDriver> = Typed::NEW;

static VIORND_UNITS: UnitTable = UnitTable::new();

impl Driver for ViorndDriver {
    const NAME: &'static [u8] = b\"viornd\";
    const CLASS: Devclass = DV_DULL;
    type Bus = Virtio;
    type Softc = Viornd;
    fn units() -> &'static UnitTable {
        &VIORND_UNITS
    }
}
@/CODE@

@TESTS@
mod tests {
    impl DriverOps for Leaf {}
}
@/TESTS@
";

    /// [`VIORND_SRC`] with its markers.
    fn viornd() -> String {
        let mut s = VIORND_SRC.to_string();
        for (at, zone) in [
            ("@CODE@", "<CODE>"),
            ("@/CODE@", "</CODE>"),
            ("@TESTS@", "<TESTS>"),
            ("@/TESTS@", "</TESTS>"),
        ] {
            s = s.replace(at, &format!("/* {zone} */"));
        }
        s
    }

    /// A hand-written driver of the model before N7.6.
    const PSCI: &str = "pub struct PsciDriver;
pub static PSCI: PsciDriver = PsciDriver;
impl DriverOps for PsciDriver {
    fn name(&self) -> &'static [u8] { b\"psci\" }
}
impl<G: ProcGlue> DriverOps for CpuDriver<G> {}
";

    /// The table's path.
    const TABLE: &str = "sys/kernel/dev/arm64/ioconf.rs";

    /// A table with a typed row, a hand-written row, a row in LZ's form (a legacy driver's)
    /// and a row whose driver is in the table itself.
    const IOCONF: &str = "use crate::dev::pv::viornd::VIORND;
use crate::dev::fdt::psci::{PSCI, PSCI_X as Other};
static CPU: CpuDriver<Kern> = CpuDriver::new();
static CFDATA: [Cfdata; 4] = [
    // 0: viornd* at virtio?
    Cfdata::new(&VIORND, 0, FSTATE_STAR, &LOC[0], 0, &PV[0], 0, 0),
    // 1: psci0 at fdt?
    Cfdata::new(
        &PSCI,
        0,
        FSTATE_NOTFOUND,
    ),
    // 2: pci* at pcibus?
    Cfdata::new(&PCI_CA, &PCI_CD, 0),
    // 3: cpu0 at mainbus0
    Cfdata::new(&CPU, 0, FSTATE_NOTFOUND),
];
";

    /// The findings of `r` but rule 2's: [`inputs`] is a tree of before N7.14, whose two
    /// hand-written impls (`PSCI`, `CPU`) keep the hand-written paths tested.
    fn but_rule_2(r: &Report) -> Vec<&String> {
        r.findings
            .iter()
            .filter(|f| !f.contains("hand-written impl DriverOps, above the ceiling"))
            .collect()
    }

    fn inputs() -> Inputs {
        let mut i = Inputs::default();
        for (p, s) in [
            ("sys/kernel/dev/pv/viornd.rs", viornd().as_str()),
            ("sys/kernel/dev/fdt/psci.rs", PSCI),
            (TABLE, IOCONF),
        ] {
            i.files.insert(p.to_string(), s.to_string());
        }
        i.ioconfs = vec![("arm64".to_string(), TABLE.to_string())];
        i.sources.insert(
            "sys/kernel/dev/pv/viornd.rs".to_string(),
            vec!["sys/dev/pv/viornd.rs".to_string()],
        );
        i.justfile = "smoke:\n    --expect 'viornd0 at virtio1' --expect \"psci0\"\n".to_string();
        i
    }

    #[test]
    fn a_typed_driver_is_read_with_its_bus_name_and_attachment() {
        let (typed, hand, statics) = scan_file("sys/kernel/dev/pv/viornd.rs", &viornd());
        assert_eq!(typed.len(), 1);
        assert_eq!(typed[0].ty, "ViorndDriver");
        assert_eq!(typed[0].name, "viornd");
        assert_eq!(typed[0].bus, "Virtio");
        assert!(hand.is_empty(), "the tests' DriverOps is not counted");
        assert!(
            statics
                .iter()
                .any(|s| s.name == "VIORND" && s.typed.as_deref() == Some("ViorndDriver"))
        );
    }

    #[test]
    fn hand_written_driverops_are_counted_but_the_adapter() {
        let (_, hand, statics) = scan_file("sys/kernel/dev/fdt/psci.rs", PSCI);
        let tys: Vec<&str> = hand.iter().map(|h| h.ty.as_str()).collect();
        assert_eq!(tys, ["PsciDriver", "CpuDriver"]);
        assert_eq!(statics[0].ty, "PsciDriver");
        let (_, hand, _) = scan_file(DEVICE_RS, "impl<D: Driver> DriverOps for Typed<D> {}\n");
        assert!(hand.is_empty(), "the adapter");
    }

    #[test]
    fn rows_uses_and_static_types_are_read() {
        let rows = cf_rows(IOCONF);
        let names: Vec<(&str, Option<&str>)> = rows
            .iter()
            .map(|r| (r.name.as_str(), r.native.as_deref()))
            .collect();
        assert_eq!(
            names,
            [
                ("viornd", Some("VIORND")),
                ("psci", Some("PSCI")),
                ("pci", None),
                ("cpu", Some("CPU")),
            ]
        );
        let uses = use_map(IOCONF);
        assert_eq!(uses["VIORND"], "crate::dev::pv::viornd::VIORND");
        assert_eq!(uses["PSCI"], "crate::dev::fdt::psci::PSCI");
        assert_eq!(uses["Other"], "crate::dev::fdt::psci::PSCI_X");
        let nested = use_map("use a::{b::{C, D}, E};\nuse crate::x::Y;\n");
        assert_eq!(nested["C"], "a::b::C");
        assert_eq!(nested["D"], "a::b::D");
        assert_eq!(nested["E"], "a::E");
        assert_eq!(nested["Y"], "crate::x::Y");
    }

    #[test]
    fn a_crate_path_is_of_the_file_s_own_crate() {
        let mut files = BTreeMap::new();
        for p in ["sys/kernel/dev/x.rs", "sys/frozen/dev/x.rs"] {
            files.insert(p.to_string(), String::new());
        }
        let of = |from: &str, path: &str| module_file(&files, from, path);
        assert_eq!(
            of(TABLE, "crate::dev::x::X").as_deref(),
            Some("sys/kernel/dev/x.rs")
        );
        assert_eq!(
            of("sys/frozen/kern/y.rs", "kernel::dev::x::X").as_deref(),
            Some("sys/kernel/dev/x.rs")
        );
        assert_eq!(of("sys/frozen/kern/y.rs", "crate::dev::x::X"), None);
        assert_eq!(of(TABLE, "hal::dev::x::X"), None);
    }

    #[test]
    fn the_tree_lists_its_rows_and_refuses_only_its_hand_written_impls() {
        let r = analyse(&inputs());
        // The fixture is a tree of before N7.14: its rows hold, its two hand-written impls
        // are rule 2's one finding.
        assert_eq!(
            r.findings,
            [
                "2 hand-written impl DriverOps, above the ceiling 0: a driver implements Driver and its row names its Typed attachment (docs/DRIVERS.md)"
            ],
        );
        let list = listing(&r);
        assert!(
            list.contains("arm64  Virtio   -        viornd     native"),
            "{list}"
        );
        assert!(
            list.contains("hand-written DriverOps (none allowed since N7.14): 2"),
            "{list}"
        );
        assert!(
            list.contains("arm64: 4 cfdata[] rows, 3 native (1 typed, 2 hand-written), 1 legacy"),
            "{list}"
        );
        let un = untested_listing(&r, &inputs().justfile);
        assert_eq!(un, "arm64: 2 drivers no smoke expects: cpu pci\n");
    }

    #[test]
    fn rule_1_a_driver_without_a_row_or_an_attachment() {
        let mut i = inputs();
        let src = viornd().replace("b\"viornd\"", "b\"virnd\"");
        i.files.insert("sys/kernel/dev/pv/viornd.rs".into(), src);
        let r = analyse(&i);
        assert!(
            r.findings
                .iter()
                .any(|f| f.contains("`virnd` has no cfdata[] row")),
            "{:?}",
            r.findings
        );
        assert!(
            r.findings.iter().any(
                |f| f.contains("row 0 is `viornd` but names VIORND, the attachment of `virnd`")
            ),
            "{:?}",
            r.findings
        );
        let mut i = inputs();
        let src = viornd().replace("pub static VIORND: Typed<ViorndDriver> = Typed::NEW;", "");
        i.files.insert("sys/kernel/dev/pv/viornd.rs".into(), src);
        let r = analyse(&i);
        assert!(
            r.findings
                .iter()
                .any(|f| f.contains("has no `static ..: Typed<ViorndDriver>`")),
            "{:?}",
            r.findings
        );
        assert!(
            r.findings
                .iter()
                .any(|f| f.contains("names VIORND, whose static was not found")),
            "{:?}",
            r.findings
        );
    }

    #[test]
    fn rule_1_a_row_that_names_neither_model() {
        let mut i = inputs();
        let src = IOCONF.replace("Cfdata::new(&CPU,", "Cfdata::new(&CPU_CD,")
            + "pub static CPU_CD: Cfdriver = Cfdriver::new(b\"cpu\", DV_DULL, 0);\n";
        i.files.insert(TABLE.into(), src);
        let r = analyse(&i);
        assert!(
            r.findings
                .iter()
                .any(|f| f.contains("names CPU_CD, a `Cfdriver` that is neither")),
            "{:?}",
            r.findings
        );
    }

    /// A table of the crates' form: a bridge's bus, an attribute of each kind and a note.
    const JOINED: &str = "const PV_MAINBUS: &[i16] = &[0];
const PV_PCI: &[i16] = &[
    1, 5,
];
const PV_PPB: &[i16] = &[4];
const PV_SCSI: &[i16] = &[2];
const PV_MII: &[i16] = &[6];
static CFDATA: [Cfdata; 8] = [
    // 0: mainbus0 at root
    Cfdata::new(&MAINBUS, 0, FSTATE_NOTFOUND, &[], 0, &[], 0, 0),
    // 1: pci* at mainbus0
    Cfdata::new(&PCI, 0, FSTATE_STAR, &LOC[f(1, 2)..], 0, PV_MAINBUS, 0, 0),
    // 2: ahci* at pci? flags 0x0000
    Cfdata::new(&AHCI, 0, FSTATE_STAR, LOC, 0, PV_PCI, 0, 0),
    // 3: scsibus* at scsi? (ahci)
    Cfdata::new(&SCSIBUS, 0, FSTATE_STAR, &[], 0, PV_SCSI, 0, 0),
    // 4: ppb* at pci? (attach ppb at nothing with ppb_x)
    Cfdata::new(&PPB, 0, FSTATE_STAR, LOC, 0, PV_PCI, 0, 0),
    // 5: pci* at ppb?
    Cfdata::new(
        &PCI,
        0,
        FSTATE_STAR,
        LOC,
        0,
        PV_PPB,
        0,
        0,
    ),
    // 6: re* at pci?
    Cfdata::new(&RE, 0, FSTATE_STAR, LOC, 0, PV_PCI, 0, 0),
    // 7: ukphy* at mii? (a note)
    Cfdata::new(&UKPHY, 0, FSTATE_STAR, LOC, 0, PV_MII, 0, 0),
];
";

    #[test]
    fn rule_5_every_row_is_in_its_place_and_under_its_parents() {
        assert_eq!(joins("t", JOINED), [""; 0]);
        for (from, to, said) in [
            // The merge that git calls clean: the bridge moved, the list did not.
            (
                "PV_PPB: &[i16] = &[4]",
                "PV_PPB: &[i16] = &[3]",
                "row 5, `pci* at ppb?`: its parents are the rows [4], but `PV_PPB` has [3]",
            ),
            (
                "    1, 5,\n",
                "    1,\n",
                "`ahci* at pci? flags 0x0000`: its parents are the rows [1, 5], but `PV_PCI` has [1]",
            ),
            ("    1, 5,\n", "    1, 5, X,\n", "`PV_PCI` has [1, 5, "),
            (
                "// 6: re*",
                "// 7: re*",
                "row 6, `re* at pci?`, says that it is row 7",
            ),
            (
                "scsi? (ahci)",
                "scsi?",
                "`scsi` is no driver of the table, and the comment",
            ),
            (
                "scsi? (ahci)",
                "scsi? (ahci, nvme)",
                "`nvme`, of `scsi`, is no driver",
            ),
            (
                "scsi? (ahci)",
                "scsi? (ahci), scsibus* at re?",
                "the rows [2, 6], but `PV_SCSI` has [2]",
            ),
            ("mainbus0 at root", "mainbus0", "the comment says no parent"),
            (
                "&[], 0, &[], 0, 0",
                "&[], 0, PV_PPB, 0, 0",
                "the rows [], but `PV_PPB` has [4]",
            ),
            (
                "LOC, 0, PV_MII, 0",
                "LOC, 0, PV_GONE, 0",
                "its parents, `PV_GONE`, are no list",
            ),
        ] {
            assert_eq!(JOINED.matches(from).count(), 1, "{from}");
            let f = joins("t", &JOINED.replace(from, to));
            assert!(f.iter().any(|f| f.contains(said)), "{to}: {f:?}");
        }
    }

    #[test]
    fn rule_2_one_hand_written_impl_is_refused_at_ceiling_0() {
        assert_eq!(DRIVEROPS_CEILING, 0);
        let mut i = Inputs::default();
        assert!(analyse(&i).findings.is_empty());
        i.files.insert(
            "sys/kernel/dev/ic/extra.rs".into(),
            "pub struct Extra;\nimpl DriverOps for Extra {}\n".into(),
        );
        let r = analyse(&i);
        assert!(
            r.findings
                .iter()
                .any(|f| f.starts_with("1 hand-written impl DriverOps, above the ceiling 0")),
            "{:?}",
            r.findings
        );
    }

    #[test]
    fn rule_3_the_directory_of_the_sources_name() {
        for (src, dir) in [
            ("sys/dev/pv/viornd.rs", Some("pv")),
            ("sys/dev/pci/pci.rs", Some("pci")),
            ("sys/dev/rnd.rs", Some("")),
            ("sys/dev/fdt/rkclock.c", Some("fdt")),
            ("sys/arch/arm64/dev/simplebus.rs", Some("arm64")),
            ("sys/arch/arm64/include/fdt.rs", Some("arm64")),
            ("sys/kern/subr_autoconf.rs", None),
            ("sys/scsi/sd.rs", Some("scsi")),
            ("sys/scsi/sdvar.rs", Some("scsi")),
            ("sys/scsi/x/y.rs", None),
            ("sys/scsi/", None),
        ] {
            assert_eq!(source_dir(src).as_deref(), dir, "{src}");
        }
        let mut i = inputs();
        let src = i
            .files
            .remove("sys/kernel/dev/pv/viornd.rs")
            .unwrap_or_default();
        i.files.insert("sys/kernel/dev/ic/viornd.rs".into(), src);
        i.sources.insert(
            "sys/kernel/dev/ic/viornd.rs".into(),
            vec!["sys/dev/pv/viornd.rs".into()],
        );
        let r = analyse(&i);
        assert!(r.findings.iter().any(|f| f.contains("in `sys/kernel/dev/ic`, but its sources (sys/dev/pv/viornd.rs) name the directory `sys/kernel/dev/pv`")), "{:?}", r.findings);
        i.sources.remove("sys/kernel/dev/ic/viornd.rs");
        let r = analyse(&i);
        assert!(
            r.findings
                .iter()
                .any(|f| f.contains("no [[module]] or [[extra]]")),
            "{:?}",
            r.findings
        );
    }

    #[test]
    fn rule_4_the_hal_allow_list() {
        let rel = "sys/kernel/dev/pv/x.rs";
        let ok = "use hal::dev::mmio::{Mmio, Reg};\nuse hal::cpu::intr::{IPL_BIO, InIrq};\nuse hal::{mem::malloc::MArc, sync::mutex::Mutexed};\nfn f() { hal::cpu::barrier(); hal::random::enqueue_randomness(1); }\n// hal::vm::pmap in a comment\nlet s = \"hal::vm::x\";\n";
        assert!(
            check_paths(rel, ok).is_empty(),
            "{:?}",
            check_paths(rel, ok)
        );
        let bad = "use hal::vm::pmap::Pmap;\nuse hal::{sync::Mutexed, user::KcopyToken};\nfn f() { hal::cpu::start::boot(); }\n";
        let f = check_paths(rel, bad);
        assert_eq!(f.len(), 3, "{f:?}");
        assert!(f[0].contains(":1: names `hal::vm::pmap::Pmap`"));
        assert!(f[1].contains(":2: names `hal::user::KcopyToken`"));
        assert!(f[2].contains(":3: names `hal::cpu::start::boot`"));
    }

    /// sd(4) generic over the glue and scsibus on its own.
    const SD_SRC: &str = "pub struct SdDriver<G>(PhantomData<fn() -> G>);
impl<G: ProcGlue> Driver for SdDriver<G> {
    const NAME: &'static [u8] = b\"sd\";
    type Bus = Scsibus;
}
";
    const SCSIBUS_SRC: &str = "pub struct ScsibusDriver;
pub static SCSIBUS: Typed<ScsibusDriver> = Typed::NEW;
impl Driver for ScsibusDriver {
    const NAME: &'static [u8] = b\"scsibus\";
    type Bus = Scsi;
}
";
    /// sd(4)'s one instantiation, in the table's own file.
    const SD_STATIC: &str = "static SD: Typed<SdDriver<Kern>> = Typed::NEW;\n";

    /// [`inputs`] with scsibus and sd(4), whose attachment is `sd` in the table.
    fn scsi_inputs(sd: &str) -> Inputs {
        let mut i = inputs();
        let ioconf = sd.to_string()
            + &IOCONF
                .replace(
                    "use crate::dev::pv::viornd::VIORND;\n",
                    "use crate::dev::pv::viornd::VIORND;\nuse crate::dev::scsi::scsiconf::SCSIBUS;\n",
                )
                .replace(
                    "];\n",
                    "    // 4: scsibus* at scsi?\n    Cfdata::new(&SCSIBUS, 0),\n    // 5: sd* at scsibus?\n    Cfdata::new(&SD, 0),\n];\n",
                );
        for (p, s) in [
            (TABLE, ioconf.as_str()),
            ("sys/kernel/dev/scsi/sd.rs", SD_SRC),
            ("sys/kernel/dev/scsi/scsiconf.rs", SCSIBUS_SRC),
        ] {
            i.files.insert(p.to_string(), s.to_string());
        }
        for (p, s) in [
            (
                "sys/kernel/dev/scsi/sd.rs",
                ["sys/scsi/sd.rs", "sys/scsi/sdvar.rs"].as_slice(),
            ),
            ("sys/kernel/dev/scsi/scsiconf.rs", &["sys/scsi/scsiconf.rs"]),
        ] {
            i.sources
                .insert(p.to_string(), s.iter().map(|x| x.to_string()).collect());
        }
        i
    }

    #[test]
    fn a_driver_generic_over_the_glue_is_attached_in_the_table() {
        let st = static_at(
            &lex_pos("static SD: Typed<crate::x::SdDriver<Kern>> = Typed::NEW;").toks,
            0,
        );
        assert_eq!(
            st.as_ref().and_then(|s| s.typed.as_deref()),
            Some("SdDriver")
        );
        let r = analyse(&scsi_inputs(SD_STATIC));
        assert!(but_rule_2(&r).is_empty(), "{:?}", r.findings);
        let list = listing(&r);
        assert!(
            list.contains(
                "arm64  Scsibus  -        sd         native    sys/kernel/dev/scsi/sd.rs"
            ),
            "{list}"
        );
        assert!(
            list.contains("arm64  Scsi     -        scsibus    native"),
            "a native row: {list}"
        );
        // No instantiation: no attachment, and the row names a static that is nowhere.
        let r = analyse(&scsi_inputs(""));
        for finding in [
            "impl Driver for SdDriver has no `static ..: Typed<SdDriver>` under sys/kernel/dev/",
            "row 5 names SD, whose static was not found",
        ] {
            assert!(
                r.findings.iter().any(|f| f.ends_with(finding)),
                "{finding}: {:?}",
                r.findings
            );
        }
        // An attachment is the kernel's: one in the frozen tree counts for nothing.
        let mut i = scsi_inputs(SD_STATIC);
        let src = viornd().replace("pub static VIORND: Typed<ViorndDriver> = Typed::NEW;", "");
        i.files.insert("sys/kernel/dev/pv/viornd.rs".into(), src);
        i.files.insert(
            "sys/frozen/dev/pv/viornd.rs".into(),
            "pub static VIORND: Typed<ViorndDriver> = Typed::NEW;\n".into(),
        );
        let r = analyse(&i);
        assert!(
            r.findings
                .iter()
                .any(|f| f
                    .ends_with("has no `static ..: Typed<ViorndDriver>` under sys/kernel/dev/")),
            "{:?}",
            r.findings
        );
    }

    /// rd(4): a driver whose row is written by hand in its own file.
    const RD_SRC: &str = "pub struct RdDriver<G>(PhantomData<fn() -> G>);
static RD: Typed<RdDriver<Kern>> = Typed::NEW;
static RD_CF: Cfdata =
    Cfdata::new(&RD, 0, FSTATE_NOTFOUND, &[], 0, &[], 0, 0);
impl<G: ProcGlue> Driver for RdDriver<G> {
    const NAME: &'static [u8] = b\"rd\";
    type Bus = ByHand;
}
";

    #[test]
    fn a_pseudo_device_attached_by_hand_has_its_row_in_its_file() {
        assert_eq!(hand_rows(RD_SRC), vec![(3, "RD".to_string())]);
        let with = |src: &str| {
            let mut i = inputs();
            i.files
                .insert("sys/kernel/dev/rd.rs".into(), src.to_string());
            i.sources
                .insert("sys/kernel/dev/rd.rs".into(), vec!["sys/dev/rd.rs".into()]);
            analyse(&i)
        };
        let r = with(RD_SRC);
        assert!(but_rule_2(&r).is_empty(), "{:?}", r.findings);
        assert_eq!(
            r.by_hand.get("rd").map(String::as_str),
            Some("sys/kernel/dev/rd.rs:3")
        );
        assert!(
            listing(&r).contains("rd         by hand   sys/kernel/dev/rd.rs:3"),
            "{}",
            listing(&r)
        );
        // Without the row: no row anywhere.
        let r = with(&RD_SRC.replace("RD_CF: Cfdata", "RD_CF: Other"));
        assert!(
            r.findings
                .iter()
                .any(|f| f.ends_with("`rd` has no cfdata[] row in any ioconf.rs")),
            "{:?}",
            r.findings
        );
        // A row by hand that names something else.
        let r = with(&RD_SRC.replace("Cfdata::new(&RD,", "Cfdata::new(&OTHER,"));
        assert!(
            r.findings
                .iter()
                .any(|f| f.contains("a row written by hand names OTHER")),
            "{:?}",
            r.findings
        );
    }

    #[test]
    fn rule_4_the_items_the_user_allowed_on_2026_12_12() {
        let rel = "sys/kernel/dev/scsi/x.rs";
        // Each accepted form: hal::user's six items by name (in a group, alone, with a path
        // below an item), the three root adapter macros, the soft interrupt's two items.
        let ok = "use hal::user::{UserPtr, bytes_of, bytes_of_mut, zeroed};\n\
use hal::user::pod_from_bytes;\n\
fn f() {\n\
    hal::user::pod_to_bytes(&v, b);\n\
    hal::user::UserPtr::<u8>::new(a).copyout_slice(d);\n\
    let h = hal::cpu::softintr::establish_shared(IPL_SOFTUSB, f, arg);\n\
}\n\
use hal::cpu::softintr::SoftHandle;\n\
hal::list_adapter!(pub L: E, entry);\n\
hal::tree_adapter!(pub T: E, node);\n\
hal::pin_adapter!(pub P: E, entry);\n";
        assert!(
            check_paths(rel, ok).is_empty(),
            "{:?}",
            check_paths(rel, ok)
        );
        // Their neighbours stay refused: the rest of hal::user, the rest of softintr, a name
        // that only starts like an allowed one.
        let bad = "use hal::user::{kcopy_token, copyin, AbiBytes};\n\
fn f() { hal::cpu::softintr::establish(1, g, p); hal::user::bytes_of_ptr(x); }\n\
hal::pin_adapter_unsealed!(X);\n";
        let f = check_paths(rel, bad);
        for name in [
            "hal::user::kcopy_token",
            "hal::user::copyin",
            "hal::user::AbiBytes",
            "hal::cpu::softintr::establish",
            "hal::user::bytes_of_ptr",
            "hal::pin_adapter_unsealed",
        ] {
            assert!(
                f.iter().any(|m| m.contains(&format!("names `{name}`;"))),
                "{name}: {f:?}"
            );
        }
        assert_eq!(f.len(), 6, "{f:?}");
    }

    #[test]
    fn rule_4_the_two_names_left_of_those_of_2026_12_19() {
        let rel = "sys/kernel/dev/pv/x.rs";
        let ok = "use hal::dev::fb::FrameBuf;\n\
fn f() { if hal::cpu::ncpus() > 1 {} }\n";
        assert!(
            check_paths(rel, ok).is_empty(),
            "{:?}",
            check_paths(rel, ok)
        );
        // Their neighbours stay refused for every driver.
        let bad = "fn f() { hal::cpu::ncpus_found(); hal::cpu::trap::breakpoint(); hal::dev::fbx::X; hal::cpu::cpu_number(); }\n";
        let f = check_paths(rel, bad);
        for name in [
            "hal::cpu::ncpus_found",
            "hal::cpu::trap::breakpoint",
            "hal::dev::fbx::X",
            "hal::cpu::cpu_number",
        ] {
            assert!(
                f.iter().any(|m| m.contains(&format!("names `{name}`;"))),
                "{name}: {f:?}"
            );
        }
        assert_eq!(f.len(), 4, "{f:?}");
    }

    #[test]
    fn rule_4_a_self_import_names_its_prefix() {
        // `{self}` imports the module itself: the prefix is what the file names, so a
        // plain driver's `trap::breakpoint()` after `use hal::cpu::trap::{self}` is refused.
        let plain = "sys/kernel/dev/pv/x.rs";
        for src in [
            "use hal::cpu::trap::{self};\nfn f() { trap::breakpoint(); }\n",
            "use hal::cpu::softintr::{self, SoftHandle};\nfn f() { softintr::run(); }\n",
            "use hal::cpu::trap::{self as t};\nfn f() { t::breakpoint(); }\n",
            "use hal::cpu::{self};\nfn f() { cpu::smccc::Conduit; }\n",
        ] {
            let f = check_paths(plain, src);
            assert!(
                f.iter().any(|m| m.contains("names `hal::cpu::trap`;")
                    || m.contains("names `hal::cpu::softintr`;")
                    || m.contains("names `hal::cpu`;")),
                "{src}: {f:?}"
            );
            assert!(f.iter().all(|m| !m.contains("self")), "{src}: {f:?}");
        }
        // The allowed name beside it is still allowed alone.
        assert_eq!(
            check_paths(plain, "use hal::cpu::softintr::{self, SoftHandle};\n").len(),
            1
        );
        // agintc.rs's table entry is `cpu`: the module itself is allowed there.
        let agintc = "sys/kernel/dev/arm64/agintc.rs";
        let src = "use hal::cpu::{self};\nfn f() { cpu::icc::read_iar(); }\n";
        assert!(
            check_paths(agintc, src).is_empty(),
            "{:?}",
            check_paths(agintc, src)
        );
        // And the map names the module under its own name.
        let uses = use_map("use hal::cpu::trap::{self, breakpoint};\nuse a::b::{self as c};\n");
        assert_eq!(uses["trap"], "hal::cpu::trap");
        assert_eq!(uses["breakpoint"], "hal::cpu::trap::breakpoint");
        assert_eq!(uses["c"], "a::b");
    }

    #[test]
    fn rule_4_the_machine_drivers_table_is_per_file() {
        // Each entry of the table: a name it gives its own file, refused in any other driver,
        // and a neighbour its own file is still refused.
        for (file, own, refused) in [
            (
                "sys/kernel/dev/arm64/agintc.rs",
                "hal::cpu::icc::read_iar()",
                "hal::vm::pmap::Pmap",
            ),
            (
                "sys/kernel/dev/arm64/ampintc.rs",
                "hal::cpu::trap::breakpoint()",
                "hal::user::copyin()",
            ),
            (
                "sys/kernel/dev/arm64/cpu.rs",
                "hal::cpu::start::start_secondary()",
                "hal::prf::log()",
            ),
            (
                "sys/kernel/dev/arm64/agtimer.rs",
                "hal::cpu::timer::cntv_ctl()",
                "hal::cpu::start::STACK",
            ),
            (
                "sys/kernel/dev/arm64/efi_machdep.rs",
                "hal::cpu::efi::EfiRuntime",
                "hal::cpu::smccc::Conduit",
            ),
            (
                "sys/kernel/dev/arm64/mainbus.rs",
                "hal::cpu::smccc::seal_psci_0_1()",
                "hal::cpu::smccc::Conduit",
            ),
            (
                "sys/kernel/dev/fdt/psci.rs",
                "hal::cpu::smccc::Conduit",
                "hal::cpu::hwid()",
            ),
        ] {
            let src = format!("fn f() {{ {own}; }}\n");
            assert!(
                check_paths(file, &src).is_empty(),
                "{file}: {:?}",
                check_paths(file, &src)
            );
            let other = "sys/kernel/dev/fdt/pciecam.rs";
            let f = check_paths(other, &src);
            assert_eq!(f.len(), 1, "{own} outside {file}: {f:?}");
            let src = format!("fn f() {{ {refused}; }}\n");
            let f = check_paths(file, &src);
            assert_eq!(f.len(), 1, "{refused} in {file}: {f:?}");
            assert!(f[0].contains("as a machine driver"), "{f:?}");
        }
    }

    #[test]
    fn untested_drivers_are_the_names_no_expect_has_as_a_unit() {
        let ex = expects(
            "a --expect 'viornd0 at virtio1' --expect \"pci0 at pciecam0\" --expect-parallel x\n",
        );
        assert_eq!(ex, ["viornd0 at virtio1", "pci0 at pciecam0"]);
        assert!(names_unit("viornd0 at virtio1", "viornd"));
        assert!(names_unit("pci0 at pciecam0", "pci"));
        assert!(
            !names_unit("pciecam0 at simplebus0", "pci"),
            "a longer word"
        );
        assert!(!names_unit("ppb at pci", "ppb"), "no unit");
        assert!(
            names_unit("ppb0 at pci0", "pci"),
            "the parent's unit names it too"
        );
    }
}
/* </TESTS> */
