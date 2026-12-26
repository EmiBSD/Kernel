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
//! `cargo xtask gen-syscalls [--check]`: what `sys/kern/makesyscalls.sh` does for the C tree,
//! for the Rust tree. Reads `reference/openbsd-src/sys/kern/syscalls.master` and writes
//!
//! - `sys/lib/sysdefs/proc/syscall.rs` (the `SYS_*` numbers, `syscall.h`; in `hal` since N2.2),
//! - `sys/kernel/syscall/flags.rs` (what the kernel's prologue asks of a number, `sy_flags`),
//! - `sys/kernel/syscall/names.rs` (the names and argument counts, `syscalls.c`).
//!
//! Then it compares `kernel::api` (`sys/kernel/api/`) with the master file: every system call
//! has one function there, and its parameters are the call's arguments, by the master file's
//! names and in its order (the types are `abi-check`'s R7). Its body uses each of them, for the
//! first time in that order too ([`REORDERED`] lists the calls that cannot), so two arguments
//! handed on the wrong way round are refused; and a call whose C type is neither `int` nor
//! `void` (`ssize_t`, `pid_t`, ...) uses its return registers. What it does not see: a swap
//! after the first uses, and a call the master file says returns `int`, which names a value
//! for some (`dup(2)`) and only 0 for the others. LZ's argument structs
//! (`syscallargs.h`) and switch table (`init_sysent.c`) are not written since N9.9: the
//! parameters are the first, and `abi::sysent::SYSENT` the second.
//!
//! `--check` regenerates in memory and fails if the files on
//! disk differ (`just ci`). Of the kernel options the master file tests, `ACCOUNTING`,
//! `NFSCLIENT` and `NFSSERVER` are configured (as in GENERIC); for `PTRACE`, `KTRACE` and
//! `SYSV*`, not ported, the `#else` branches are taken. `NFSCLIENT` and `NFSSERVER` are cargo
//! features of the kernel (`nfsclient`, `nfsserver`), so an entry they guard (`nfssvc`) is in
//! [`GATED`]: its flags are `cfg`-selected between the call's and the `#else` branch's
//! `SY_NOSYS`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::Result;

/// A parsed line of `syscalls.master`.
#[derive(Debug, Clone)]
struct Entry {
    number: u32,
    kind: Kind,
    nolock: bool,
    /// `sys_write`.
    func: String,
    /// `write` (the alias or the function name without `sys_`).
    alias: String,
    /// `ssize_t`.
    ret: String,
    /// `(int, fd)`, ...; empty for `(void)`.
    args: Vec<(String, String)>,
    /// How many arguments precede a `...`: `None` when not variadic.
    varargc: Option<usize>,
    /// The comment of an `OBSOL`/`UNIMPL` line: `unimplemented ptrace`.
    comment: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Std,
    NoDef,
    NoArgs,
    Obsol,
    Unimpl,
}

/// Kernel options the master file may test that the kernel configures: `ACCOUNTING`
/// (`kern_acct.c`) and `NFS*`. `KTRACE`, `PTRACE` and `SYSV*`, in GENERIC too, are not
/// ported.
const CONFIGURED_OPTIONS: &[&str] = &["ACCOUNTING", "NFSCLIENT", "NFSSERVER"];

/// Syscalls whose `sys_*` function exists only with a cargo feature (the C kernel option):
/// (function, `cfg` predicate). Without it the number is `SY_NOSYS`, which is what the master
/// file's `#else` branch (`UNIMPL`) gives.
const GATED: &[(&str, &str)] = &[(
    "sys_nfssvc",
    "any(feature = \"nfsclient\", feature = \"nfsserver\")",
)];

/// Syscalls the master file has and the kernel does not: their numbers answer as unimplemented
/// ones (`SY_NOSYS`).
const NOT_PORTED: &[&str] = &["sys_swapctl"];

/// Parses the master file: the sed+awk of `makesyscalls.sh`.
fn parse(master: &str) -> Result<(String, Vec<Entry>)> {
    // (1) drop dollar signs, (2) join continuation lines.
    let text = master.replace('$', "").replace("\\\n", "");
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default().to_string();
    let mut entries = Vec::new();
    let mut expected: u32 = 0;
    // (active, number saved at #if)
    let mut stack: Vec<(bool, u32)> = Vec::new();
    for (lineno, raw) in lines.enumerate() {
        let lineno = lineno + 2;
        let line = raw.trim_end();
        if line.trim().is_empty() || line.trim_start().starts_with(';') {
            continue;
        }
        if let Some(directive) = line.trim_start().strip_prefix('#') {
            let directive = directive.trim_start();
            if directive.starts_with("include") {
                continue;
            }
            if directive.starts_with("if") {
                let active = CONFIGURED_OPTIONS.iter().any(|opt| directive.contains(opt));
                stack.push((active, expected));
                continue;
            }
            if directive.starts_with("else") {
                let Some((active, saved)) = stack.pop() else {
                    return Err(format!("syscalls.master:{lineno}: unbalanced #else").into());
                };
                // The #if branch, if it was taken, consumed its numbers; the #else branch
                // is then skipped and the numbering goes on from where it stopped.
                stack.push((!active, saved));
                continue;
            }
            if directive.starts_with("endif") {
                if stack.pop().is_none() {
                    return Err(format!("syscalls.master:{lineno}: unbalanced #endif").into());
                }
                continue;
            }
            return Err(format!("syscalls.master:{lineno}: unknown directive {line}").into());
        }
        if stack.iter().any(|(active, _)| !active) {
            continue;
        }
        // insert spaces around {, }, (, ), *, and commas
        let mut spaced = String::new();
        for c in line.chars() {
            if "{}()*,".contains(c) {
                spaced.push(' ');
                spaced.push(c);
                spaced.push(' ');
            } else {
                spaced.push(c);
            }
        }
        let fields: Vec<&str> = spaced.split_whitespace().collect();
        let number: u32 = fields[0]
            .parse()
            .map_err(|_| format!("syscalls.master:{lineno}: bad number {}", fields[0]))?;
        if number != expected {
            return Err(format!(
                "syscalls.master:{lineno}: syscall number out of sync at {expected}"
            )
            .into());
        }
        let kind = match fields[1] {
            "STD" => Kind::Std,
            "NODEF" => Kind::NoDef,
            "NOARGS" => Kind::NoArgs,
            "OBSOL" => Kind::Obsol,
            "UNIMPL" => Kind::Unimpl,
            other => {
                return Err(
                    format!("syscalls.master:{lineno}: unrecognized keyword {other}").into(),
                );
            }
        };
        let entry = match kind {
            Kind::Obsol | Kind::Unimpl => {
                let what = if kind == Kind::Obsol {
                    "obsolete"
                } else {
                    "unimplemented"
                };
                let comment = std::iter::once(what)
                    .chain(fields[2..].iter().copied())
                    .collect::<Vec<_>>()
                    .join(" ");
                Entry {
                    number,
                    kind,
                    nolock: false,
                    func: String::new(),
                    alias: String::new(),
                    ret: String::new(),
                    args: Vec::new(),
                    varargc: None,
                    comment,
                }
            }
            _ => parse_decl(number, kind, &fields, lineno)?,
        };
        entries.push(entry);
        expected += 1;
    }
    if !stack.is_empty() {
        return Err("syscalls.master: unterminated #if".into());
    }
    Ok((first, entries))
}

/// `parseline()`: `number type [NOLOCK] [alias] { ret sys_name(args); }`.
fn parse_decl(number: u32, kind: Kind, fields: &[&str], lineno: usize) -> Result<Entry> {
    let err = |msg: &str| -> Box<dyn std::error::Error> {
        format!("syscalls.master:{lineno}: {msg}").into()
    };
    let mut f = 2;
    let mut nolock = false;
    let mut alias = String::new();
    let mut end = fields.len();
    if fields[end - 1] != "}" {
        alias = fields[end - 1].to_string();
        end -= 1;
    }
    if fields[f] == "NOLOCK" {
        nolock = true;
        f += 1;
    }
    if fields[f]
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        alias = fields[f].to_string();
        f += 1;
    }
    if fields[f] != "{" {
        return Err(err("expected {"));
    }
    f += 1;
    if fields[end - 1] != "}" {
        return Err(err("expected }"));
    }
    end -= 1;
    if fields[end - 1] != ";" {
        return Err(err("expected ;"));
    }
    end -= 1;
    if fields[end - 1] != ")" {
        return Err(err("expected )"));
    }
    end -= 1;
    // the return type: everything up to the token before "("
    let paren = fields[f..end]
        .iter()
        .position(|&t| t == "(")
        .ok_or_else(|| err("function argument definition (maybe \"(\"?)"))?
        + f;
    let func = fields[paren - 1].to_string();
    let ret = join_type(&fields[f..paren - 1]);
    if alias.is_empty() {
        alias = func.strip_prefix("sys_").unwrap_or(&func).to_string();
    }
    f = paren + 1;
    let mut args = Vec::new();
    let mut varargc = None;
    if f == end - 1 || (f < end && fields[f] == "void" && f + 1 == end) {
        if fields[f] != "void" {
            return Err(err("argument definition"));
        }
    } else {
        // split the argument list on commas
        let mut cur: Vec<&str> = Vec::new();
        let mut tokens: Vec<Vec<&str>> = Vec::new();
        for &t in &fields[f..end] {
            if t == "," {
                tokens.push(std::mem::take(&mut cur));
            } else {
                cur.push(t);
            }
        }
        tokens.push(cur);
        for mut toks in tokens {
            if toks.first() == Some(&"...") {
                varargc = Some(args.len());
                toks.remove(0);
            }
            let Some(name) = toks.pop() else {
                return Err(err("argument definition"));
            };
            if toks.is_empty() {
                return Err(err("argument definition"));
            }
            args.push((join_type(&toks), name.to_string()));
        }
        if args.len() > 6 {
            return Err(err("too many syscall arguments (> 6)"));
        }
    }
    Ok(Entry {
        number,
        kind,
        nolock,
        func,
        alias,
        ret,
        args,
        varargc,
        comment: String::new(),
    })
}

/// Joins type tokens the way the awk does: a space between words, none after `*`.
fn join_type(tokens: &[&str]) -> String {
    let mut s = String::new();
    let mut prev = "";
    for &t in tokens {
        if !s.is_empty() && prev != "*" {
            s.push(' ');
        }
        s.push_str(t);
        prev = t;
    }
    s
}

/// The pinned commit, from `reference/PINNED.md`.
fn pin(root: &Path) -> Result<String> {
    let text = fs::read_to_string(root.join("reference/PINNED.md"))?;
    text.lines()
        .find_map(|l| l.strip_prefix("Commit: "))
        .map(|c| c[..12].to_string())
        .ok_or_else(|| "reference/PINNED.md: no Commit: line".into())
}

/// A function of `kernel::api`: its name, its parameters' names (the number and the return
/// registers apart) and the system calls (`SYS_*`) its body names.
#[derive(Debug, PartialEq, Eq)]
struct ApiFn {
    name: String,
    params: Vec<String>,
    calls: BTreeSet<String>,
    /// The parameters its body uses, by their first use.
    uses: Vec<String>,
    /// Whether it gives a value back: its body uses the return registers, or its result is not
    /// a `SysResult` and so carries the value itself (`mmap(2)`).
    value: bool,
}

/// A function of `kernel::api` whose body first uses its parameters in another order than the
/// master file's: that order, and why.
struct Reordered {
    name: &'static str,
    uses: &'static [&'static str],
    why: &'static str,
}

/// Every such function. One that follows the master file again is refused here.
const REORDERED: &[Reordered] = &[
    Reordered {
        name: "sysctl",
        uses: &["name", "oldlenp", "new", "namelen", "old", "newlen"],
        why: "the two pointers it reads itself are typed first",
    },
    Reordered {
        name: "select",
        uses: &["in", "ou", "ex", "nd", "tv"],
        why: "the three sets are typed first, as one array",
    },
    Reordered {
        name: "pselect",
        uses: &["in", "ou", "ex", "ts", "mask", "nd"],
        why: "the sets are typed first, then the timeout and the mask are copied in, as the C does",
    },
    Reordered {
        name: "ppoll",
        uses: &["ts", "mask", "fds", "nfds"],
        why: "the timeout and the mask are copied in first, as the C does",
    },
    Reordered {
        name: "thrsigdivert",
        uses: &["info", "timeout", "sigmask"],
        why: "the two pointers are typed first",
    },
    Reordered {
        name: "profil",
        uses: &["buf", "buflen", "samplesize", "offset", "dirfd", "scale"],
        why: "only the scale is looked at; the others are named as unused before it",
    },
];

/// The identifiers of `s`, without the `r#` of a raw one.
fn idents(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '#')
        .map(|w| w.strip_prefix("r#").unwrap_or(w))
        .filter(|w| !w.is_empty())
}

/// The `pub fn`s of one file of `kernel::api`, its tests apart.
fn api_fns(src: &str) -> Result<Vec<ApiFn>> {
    let code = src.split("/* <TESTS> */").next().unwrap_or_default();
    let mut fns = Vec::new();
    for item in code.split("\npub fn ").skip(1) {
        let item = item.split("\n}\n").next().unwrap_or_default();
        let (name, rest) = item
            .split_once('(')
            .ok_or("gen-syscalls: a pub fn with no parameters")?;
        // The parameter list, cut at its own commas.
        let (mut depth, mut list, mut end) = (0u32, vec![String::new()], None);
        for (i, c) in rest.char_indices() {
            match c {
                '(' | '[' | '<' => depth += 1,
                ')' if depth == 0 => {
                    end = Some(i);
                    break;
                }
                ')' | ']' | '>' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    list.push(String::new());
                    continue;
                }
                _ => {}
            }
            if let Some(p) = list.last_mut() {
                p.push(c);
            }
        }
        let end = end.ok_or_else(|| format!("gen-syscalls: {name}: no end of parameters"))?;
        let params = list
            .iter()
            .filter_map(|p| p.rsplit_once(':'))
            .map(|(pat, ty)| (pat.trim(), ty.trim()))
            .filter(|&(pat, ty)| pat != "nr" && ty != "&mut Rval")
            .flat_map(|(pat, _)| idents(pat))
            .map(String::from)
            .collect();
        let (result, body) = rest[end..]
            .split_once('{')
            .ok_or_else(|| format!("gen-syscalls: {name}: no body"))?;
        let body: String = body
            .lines()
            .map(|l| l.split("//").next().unwrap_or_default())
            .flat_map(|l| [l, "\n"])
            .collect();
        let calls = idents(&body)
            .filter_map(|w| w.strip_prefix("SYS_"))
            .map(String::from)
            .collect();
        let params: Vec<String> = params;
        let mut uses = Vec::new();
        for w in idents(&body) {
            if params.iter().any(|p| p == w) && !uses.iter().any(|u| u == w) {
                uses.push(w.to_string());
            }
        }
        // `run`'s closure takes the thread and the return registers: `|p, rv| ..`.
        let regs = body.split('|').nth(1).and_then(|c| c.split_once(", "));
        let value = !result.contains("SysResult")
            || regs
                .is_some_and(|(_, rv)| rv != "_" && idents(&body).filter(|w| *w == rv).count() > 1);
        fns.push(ApiFn {
            name: name.to_string(),
            params,
            calls,
            uses,
            value,
        });
    }
    Ok(fns)
}

/// What is wrong with `fns` (the functions of `kernel::api`'s groups) next to the master file:
/// a call with no function or two, a function with no call or with a name that is no call's, a
/// parameter that is not the argument in its place. A function may serve two calls (`pipe(2)`
/// and `pipe2(2)`): it takes the arguments of the one with more, and the other's come first
/// among them. Then what its body does with them: a parameter it never uses, first uses in
/// another order that `reordered` does not list (or lists for nothing), and a value the call
/// returns that it never writes.
fn api_findings(fns: &[ApiFn], entries: &[Entry], reordered: &[Reordered]) -> Vec<String> {
    let calls: BTreeMap<&str, &Entry> = entries
        .iter()
        .filter(|e| !matches!(e.kind, Kind::Obsol | Kind::Unimpl))
        .filter(|e| !NOT_PORTED.contains(&e.func.as_str()))
        .map(|e| (e.alias.as_str(), e))
        .collect();
    let mut out = Vec::new();
    for f in fns {
        let mut most = 0;
        for c in &f.calls {
            let Some(e) = calls.get(c.as_str()) else {
                out.push(format!("{}: SYS_{c} is no system call", f.name));
                continue;
            };
            if !f.value && !matches!(e.ret.as_str(), "int" | "void") {
                out.push(format!(
                    "{}: SYS_{c} returns {}, and its body leaves the return registers alone",
                    f.name, e.ret
                ));
            }
            let args: Vec<&str> = e.args.iter().map(|(_, n)| n.as_str()).collect();
            most = most.max(args.len());
            if !f.params.iter().take(args.len()).eq(args.iter()) {
                out.push(format!(
                    "{}: its parameters are ({}), SYS_{c}'s arguments ({})",
                    f.name,
                    f.params.join(", "),
                    args.join(", ")
                ));
            }
        }
        if f.calls.is_empty() {
            out.push(format!("{}: names no SYS_ call", f.name));
        } else if f.params.len() > most {
            out.push(format!("{}: more parameters than arguments", f.name));
        }
        for p in f.params.iter().filter(|p| !f.uses.contains(p)) {
            out.push(format!("{}: never uses its parameter {p}", f.name));
        }
        // The parameters it does use: one it does not is told above, not here again.
        let in_order = f.params.iter().filter(|p| f.uses.contains(p)).eq(&f.uses);
        let listed = reordered.iter().find(|r| r.name == f.name);
        let uses = f.uses.join(", ");
        match listed {
            None if !in_order => out.push(format!(
                "{}: first uses its parameters as ({uses}), and takes ({})",
                f.name,
                f.params.join(", ")
            )),
            Some(_) if in_order => out.push(format!(
                "{}: uses its parameters in order: REORDERED lists it for nothing",
                f.name
            )),
            Some(r) if !r.uses.iter().eq(&f.uses) => out.push(format!(
                "{}: first uses its parameters as ({uses}), and REORDERED has ({}): {}",
                f.name,
                r.uses.join(", "),
                r.why
            )),
            _ => {}
        }
    }
    for r in reordered {
        if !fns.iter().any(|f| f.name == r.name) {
            out.push(format!(
                "{}: REORDERED lists it, and there is no such function",
                r.name
            ));
        }
    }
    for c in calls.keys() {
        match fns.iter().filter(|f| f.calls.contains(*c)).count() {
            1 => {}
            n => out.push(format!("SYS_{c}: {n} functions of kernel::api name it")),
        }
    }
    out
}

/// Compares `kernel::api` with the master file ([`api_findings`]); the number of functions.
fn check_api(root: &Path) -> Result<usize> {
    let (_, entries) = parse(&fs::read_to_string(root.join(MASTER))?)?;
    let mut fns = Vec::new();
    for f in fs::read_dir(root.join("sys/kernel/api"))? {
        fns.extend(api_fns(&fs::read_to_string(f?.path())?)?);
    }
    let findings = api_findings(&fns, &entries, REORDERED);
    if findings.is_empty() {
        Ok(fns.len())
    } else {
        Err(format!(
            "gen-syscalls: kernel::api and syscalls.master disagree:\n{}",
            findings.join("\n")
        )
        .into())
    }
}

/// The master file.
const MASTER: &str = "reference/openbsd-src/sys/kern/syscalls.master";

/// The generated files, as (path, contents).
pub fn generate(root: &Path) -> Result<Vec<(&'static str, String)>> {
    let master = fs::read_to_string(root.join(MASTER))?;
    let (created_from, entries) = parse(&master)?;
    // doc comments may not hold tabs (clippy::tabs_in_doc_comments)
    let created_from = created_from.replace('\t', " ");
    let pin = pin(root)?;
    let lz = crate::lz::commit_line(root, "lz/PINNED.md")?;
    let lz = lz.get(..12).ok_or("lz/PINNED.md: a short commit")?;
    let maxsyscall = entries.len();
    let banner = |what: &str| {
        format!(
            "//! DO NOT EDIT: this file is automatically generated by `cargo xtask gen-syscalls`\n\
             //! (`tools/xtask/src/syscalls.rs`, what `kern/makesyscalls.sh` does for the C tree)\n\
             //! from `sys/kern/syscalls.master`.\n\
             //! created from{created_from}\n\
             //!\n\
             //! Upstream: {what} @ {pin}\n"
        )
    };

    // --- sys/lib/sysdefs/proc/syscall.rs -----------------------------------------------------------
    let mut numbers = String::new();
    numbers.push_str("//! `<sys/syscall.h>`: system call numbers.\n//!\n");
    numbers.push_str(&banner("sys/sys/syscall.h"));
    numbers.push_str(&format!(
        "//! LZ: sys/sys/syscall.rs@{}\n\
         //!\n\
         //! ## Redesign\n\
         //! - N9.0.7: `c_abi!` binds every number to its C name, and `crate::check` holds its value\n\
         //!   to the header's in every build.\n",
        lz
    ));
    numbers.push_str("\n#![allow(non_upper_case_globals)] // the C names: SYS_write\n\n");
    numbers.push_str("crate::c_abi! {}\n\n");
    for e in &entries {
        match e.kind {
            Kind::Std | Kind::NoArgs => {
                numbers.push_str(&format!(
                    "/// syscall: \"{}\" ret: \"{}\" args:{}\n",
                    e.alias,
                    e.ret,
                    args_doc(e)
                ));
                numbers.push_str(&format!(
                    "pub const SYS_{}: i32 = {};\n\n",
                    e.alias, e.number
                ));
            }
            Kind::NoDef => {
                numbers.push_str(&format!("// {} is {}\n\n", e.number, e.alias));
            }
            Kind::Obsol => {
                numbers.push_str(&format!("// {} is {}\n\n", e.number, e.comment));
            }
            Kind::Unimpl => {}
        }
    }
    numbers.push_str(&format!(
        "/// `SYS_MAXSYSCALL`: one past the last system call number.\npub const SYS_MAXSYSCALL: usize = {maxsyscall};\n"
    ));

    // --- sys/kernel/syscall/names.rs -------------------------------------------------------
    let mut names = String::new();
    names.push_str(
        "//! `syscallnames[]`: the system calls' names, and how many arguments each takes.\n//!\n",
    );
    names.push_str(&banner("sys/kern/syscalls.c"));
    names.push_str(&format!("//! LZ: sys/kern/syscalls.rs@{lz}\n"));
    names.push_str(
        "//!\n//! ## Redesign\n\
         //! - N9.9: the kernel's, for `SYSCALL_DEBUG`'s `scdebug_call`; [`NARGS`] is `sysent[]`'s\n\
         //!   `sy_narg`, which nothing else reads: a call's arguments are its `kernel::api`\n\
         //!   function's parameters.\n\n\
         use sysdefs::proc::syscall::SYS_MAXSYSCALL;\n\n\
         /// `syscallnames[]`: the name of every system call number.\n\
         pub static SYSCALLNAMES: [&str; SYS_MAXSYSCALL] = [\n",
    );
    for e in &entries {
        match e.kind {
            Kind::Obsol | Kind::Unimpl => names.push_str(&format!(
                "    \"#{} ({})\", // {} = {}\n",
                e.number, e.comment, e.number, e.comment
            )),
            _ => names.push_str(&format!(
                "    \"{}\", // {} = {}\n",
                e.alias, e.number, e.alias
            )),
        }
    }
    names.push_str(
        "];\n\n/// `sy_narg`: how many arguments every system call number takes.\n\
         pub static NARGS: [u8; SYS_MAXSYSCALL] = [\n",
    );
    for e in &entries {
        let narg = if e.kind == Kind::NoArgs {
            0
        } else {
            e.args.len()
        };
        names.push_str(&format!("    {narg}, // {} = {}\n", e.number, label(e)));
    }
    names.push_str("];\n");

    // --- sys/kernel/syscall/flags.rs -------------------------------------------------------
    let mut flags = String::new();
    flags.push_str("//! `sysent[]`'s flags, by system call number.\n//!\n");
    flags.push_str(&banner("sys/kern/init_sysent.c"));
    flags.push_str(&format!("//! LZ: sys/kern/init_sysent.rs@{lz}\n"));
    flags.push_str(
        "//!\n//! ## Redesign\n\
         //! - N9.9: of the switch table only the flags are left. The function of a call is what its\n\
         //!   `kernel::api` function runs, and the table by number is the ABI's\n\
         //!   (`abi::sysent::SYSENT`). `SY_NOSYS` marks the numbers whose entry was `sys_nosys`: the\n\
         //!   master file's `OBSOL` and `UNIMPL` lines, and `swapctl(2)`.\n\
         //!\n//! ## Deviations\n\
         //! - `swapctl(2)` is not ported: its number answers as an unimplemented one's.\n\
         //! - `nfssvc(2)` exists with `NFSCLIENT` or `NFSSERVER` (the cargo features `nfsclient`,\n\
         //!   `nfsserver`); without them its number is the master file's `#else` branch.\n\n\
         use sysdefs::proc::syscall::SYS_MAXSYSCALL;\n\n\
         use super::{SY_NOLOCK, SY_NOSYS};\n\n\
         /// `sy_flags` of every system call number: `SY_NOLOCK` for the master file's `NOLOCK`,\n\
         /// `SY_NOSYS` for a number no system call has. A `const`, so that a call's own flags are\n\
         /// known when its `kernel::api` function is compiled.\n\
         pub const FLAGS: [u8; SYS_MAXSYSCALL] = [\n",
    );
    for e in &entries {
        let flag = if matches!(e.kind, Kind::Obsol | Kind::Unimpl)
            || NOT_PORTED.contains(&e.func.as_str())
        {
            "SY_NOSYS"
        } else if e.nolock {
            "SY_NOLOCK"
        } else {
            "0"
        };
        let row = format!("{flag}, // {} = {}", e.number, label(e));
        match GATED.iter().find(|(func, _)| *func == e.func) {
            Some((_, cfg)) => flags.push_str(&format!(
                "    #[cfg({cfg})]\n    {row}\n    #[cfg(not({cfg}))]\n    SY_NOSYS, // {} = {} without {cfg}\n",
                e.number,
                label(e)
            )),
            None => flags.push_str(&format!("    {row}\n")),
        }
    }
    flags.push_str("];\n");

    Ok(vec![
        (
            "sys/lib/sysdefs/proc/syscall.rs",
            rustfmt(root, &zoned(&numbers))?,
        ),
        (
            "sys/kernel/syscall/names.rs",
            rustfmt(root, &zoned(&names))?,
        ),
        (
            "sys/kernel/syscall/flags.rs",
            rustfmt(root, &zoned(&flags))?,
        ),
    ])
}

/// The generated source in the zones of `layout.rs`: the author's block alone in `<LICENSES>`
/// (the C files carry no notice, `license = "none"` in lineage.toml; the authorship rule), then all of the
/// source in `<CODE>`. The C files' RCS ident lines are not carried over (decision 20,
/// docs/PHASE2.md): the `//! Upstream:` banner names the pinned source.
fn zoned(src: &str) -> String {
    format!(
        "/* <LICENSES> */\n{}/* </LICENSES> */\n\n/* <CODE> */\n{}\n/* </CODE> */\n",
        crate::layout::AUTHOR_BLOCK,
        src.trim()
    )
}

/// A number's name in a generated row's comment.
fn label(e: &Entry) -> &str {
    match e.kind {
        Kind::Obsol | Kind::Unimpl => &e.comment,
        _ => &e.alias,
    }
}

/// Formats generated source with the workspace's `rustfmt.toml`, so `just fmt` and
/// `gen-syscalls --check` agree.
fn rustfmt(root: &Path, src: &str) -> Result<String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("rustfmt")
        .args(["--edition", "2024", "--config-path"])
        .arg(root.join("rustfmt.toml"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("rustfmt: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("rustfmt: no stdin")?
        .write_all(src.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err("rustfmt failed on generated source".into());
    }
    Ok(String::from_utf8(out.stdout)?)
}

/// The ` "int" "const void *" "size_t"` part of the number file's comment.
fn args_doc(e: &Entry) -> String {
    let mut s = String::new();
    let n = e.varargc.unwrap_or(e.args.len());
    for (t, _) in &e.args[..n] {
        s.push_str(&format!(" \"{t}\""));
    }
    if e.varargc.is_some() {
        s.push_str(" \"...\"");
        for (t, _) in &e.args[n..] {
            s.push_str(&format!(" \"{t}\""));
        }
    }
    s
}

/// `cargo xtask gen-syscalls`: writes the files; with `check`, only compares them.
pub fn gen_syscalls(root: &Path, check: bool) -> Result<()> {
    let files = generate(root)?;
    let mut stale = Vec::new();
    for (rel, contents) in &files {
        let path = root.join(rel);
        let current = fs::read_to_string(&path).unwrap_or_default();
        if current == *contents {
            continue;
        }
        if check {
            stale.push(*rel);
        } else {
            fs::write(&path, contents)?;
            println!("wrote {rel}");
        }
    }
    if check && !stale.is_empty() {
        return Err(format!(
            "generated syscall files are stale: {}; run `just gen-syscalls`",
            stale.join(", ")
        )
        .into());
    }
    let fns = check_api(root)?;
    if check {
        println!(
            "gen-syscalls: {} files up to date; the {fns} functions of kernel::api take their calls' arguments as syscalls.master names them",
            files.len()
        );
    }
    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = ";\t$OpenBSD: syscalls.master,v 1.1 2026/01/01 00:00:00 x Exp $\n\
#include <sys/param.h>\n\
0\tUNIMPL\t\tsyscall\n\
1\tSTD\t\t{ void sys_exit(int rval); }\n\
2\tSTD NOLOCK\t{ ssize_t sys_write(int fd, const void *buf, \\\n\t\t\t    size_t nbyte); }\n\
3\tSTD\t\t{ int sys_open(const char *path, int flags, ... mode_t mode); } open\n\
#ifdef PTRACE\n\
4\tSTD\t\t{ int sys_ptrace(int req); }\n\
#else\n\
4\tUNIMPL\t\tptrace\n\
#endif\n\
5\tOBSOL\t\tvtrace\n\
6\tSTD\t\t{ int sys_obreak(char *nsize); } break\n";

    #[test]
    fn parses_the_master_grammar() {
        let (first, entries) = parse(SAMPLE).unwrap();
        assert!(first.contains("OpenBSD: syscalls.master"));
        assert_eq!(entries.len(), 7);
        assert_eq!(entries[0].kind, Kind::Unimpl);
        assert_eq!(entries[0].comment, "unimplemented syscall");
        let w = &entries[2];
        assert_eq!(w.func, "sys_write");
        assert_eq!(w.alias, "write");
        assert!(w.nolock);
        assert_eq!(w.ret, "ssize_t");
        assert_eq!(
            w.args,
            vec![
                ("int".to_string(), "fd".to_string()),
                ("const void *".to_string(), "buf".to_string()),
                ("size_t".to_string(), "nbyte".to_string())
            ]
        );
        let o = &entries[3];
        assert_eq!(o.varargc, Some(2));
        assert_eq!(o.args.len(), 3);
        assert_eq!(entries[4].kind, Kind::Unimpl); // PTRACE not configured: the #else branch
        assert_eq!(entries[5].comment, "obsolete vtrace");
        assert_eq!(entries[6].alias, "break");
    }

    /// The functions of a `kernel::api` made of `src`, against [`SAMPLE`].
    fn findings(src: &str) -> Vec<String> {
        let (_, entries) = parse(SAMPLE).unwrap();
        api_findings(&api_fns(src).unwrap(), &entries, &[])
    }

    const API: &str = "
pub fn exit(nr: Register, rval: i32, retval: &mut Rval) -> SysResult {
    run(nr, SYS_exit, retval, |p, _| x(p, rval))
}

pub fn write(
    nr: Register,
    fd: i32,
    (buf, nbyte): (usize, usize),
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_write, rval, |p, rv| {
        // nbyte, then buf: a comment is no use.
        rv[0] = file::sys_write(&p, fd, UserPtr::new(buf), nbyte)? as Register;
        Ok(())
    })
}

pub fn open(nr: Register, path: usize, flags: i32, mode: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_open, rval, |p, rv| fs::sys_open(&p, path, flags, mode, rv))
}

pub fn obreak(nr: Register, nsize: usize) -> SysResult {
    run(nr, SYS_break, &mut [0; 2], |p, _| vm::sys_obreak(&p, nsize))
}
// /* <TESTS> */
pub fn other(a: i32) {
    SYS_write;
}
";

    #[test]
    fn an_api_function_takes_its_calls_arguments() {
        assert_eq!(findings(API), Vec::<String>::new());
        let fns = api_fns(API).unwrap();
        assert_eq!(fns.len(), 4);
        assert_eq!(fns[0].params, ["rval"]);
        assert_eq!(fns[1].params, ["fd", "buf", "nbyte"]);
        assert!(fns[1].calls.iter().eq(["write"]));
        assert_eq!(fns[1].uses, ["fd", "buf", "nbyte"]);
        assert!(fns[1].value && fns[2].value && !fns[3].value);
        for (from, to, want) in [
            // Two arguments the wrong way round, one too many, one of another name.
            // (Its body then uses them in another order, not at all, or not all of them.)
            ("path: usize, flags: i32", "flags: i32, path: usize", 2),
            ("nsize: usize", "nsize: usize, extra: i32", 2),
            ("(buf, nbyte)", "(buf, len)", 2),
            // One call's body under another's name: its arguments, two functions, none.
            ("SYS_open", "SYS_write", 3),
            // A number that is no call: that, and a call with no function.
            ("SYS_exit", "SYS_ptrace", 3),
            ("SYS_exit", "number", 2),
        ] {
            assert!(API.contains(from), "{from}");
            let got = findings(&API.replace(from, to));
            assert_eq!(got.len(), want, "{to}: {got:?}");
        }
    }

    /// A function that serves two calls takes the arguments of the one with more.
    #[test]
    fn a_function_may_serve_a_call_and_its_shorter_form() {
        let entry = |args: &[&str], func: &str| Entry {
            number: 1,
            kind: Kind::Std,
            nolock: false,
            func: format!("sys_{func}"),
            alias: func.into(),
            ret: "int".into(),
            args: args.iter().map(|a| ("int".into(), (*a).into())).collect(),
            varargc: None,
            comment: String::new(),
        };
        let two = [entry(&["fdp"], "pipe"), entry(&["fdp", "flags"], "pipe2")];
        let f = |params: &[&str]| ApiFn {
            name: "pipe2".into(),
            params: params.iter().map(|p| (*p).into()).collect(),
            calls: ["pipe".into(), "pipe2".into()].into(),
            uses: params.iter().map(|p| (*p).into()).collect(),
            value: false,
        };
        let found = |f: ApiFn| api_findings(&[f], &two, &[]).len();
        assert_eq!(found(f(&["fdp", "flags"])), 0);
        assert_eq!(found(f(&["fdp"])), 1);
        assert_eq!(found(f(&["fdp", "flags", "x"])), 1);
    }

    /// The last step of a call, from the function of `kernel::api` to the kernel's: what the
    /// body does with the arguments and with the return registers.
    #[test]
    fn a_body_hands_its_arguments_on_in_order() {
        let master = "x\tOpenBSD\n\
0\tSTD\t\t{ int sys_link(const char *path, const char *link); }\n\
1\tSTD\t\t{ int sys_rename(const char *from, const char *to); }\n\
2\tSTD\t\t{ int sys_setreuid(uid_t ruid, uid_t euid); }\n\
3\tSTD\t\t{ pid_t sys_getpid(void); }\n";
        let api = "
pub fn link(nr: Register, path: usize, link: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_link, rval, |p, _| {
        fs::sys_link(&p, UserPtr::new(path), UserPtr::new(link))
    })
}

pub fn rename(nr: Register, from: usize, to: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_rename, rval, |p, _| {
        fs::sys_rename(&p, UserPtr::new(from), UserPtr::new(to))
    })
}

pub fn setreuid(nr: Register, ruid: u32, euid: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setreuid, rval, |p, _| {
        prot::sys_setreuid(&p, ruid, euid)
    })
}

pub fn getpid(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getpid, rval, |p, rv| {
        rv[0] = Register::from(prot::sys_getpid(&p));
        Ok(())
    })
}
";
        let (_, entries) = parse(master).unwrap();
        let found = |src: &str, listed: &[Reordered]| {
            api_findings(&api_fns(src).unwrap(), &entries, listed)
        };
        assert_eq!(found(api, &[]), Vec::<String>::new());
        for (from, to, want) in [
            (
                "(path), UserPtr::new(link)",
                "(link), UserPtr::new(path)",
                "link: first uses",
            ),
            (
                "(from), UserPtr::new(to)",
                "(to), UserPtr::new(from)",
                "rename: first uses",
            ),
            ("&p, ruid, euid", "&p, euid, ruid", "setreuid: first uses"),
            (
                "&p, ruid, euid",
                "&p, ruid, ruid",
                "setreuid: never uses its parameter euid",
            ),
            (
                "rv[0] = Register::from(prot::sys_getpid(&p));",
                "",
                "getpid: SYS_getpid returns pid_t",
            ),
            (
                "|p, rv| {\n        rv[0] = ",
                "|p, _| {\n        let _ = ",
                "getpid: SYS_getpid returns pid_t",
            ),
        ] {
            assert!(api.contains(from), "{from}");
            let got = found(&api.replace(from, to), &[]);
            assert!(got.len() == 1 && got[0].starts_with(want), "{to}: {got:?}");
        }

        // A listed order is that one order, for a function that is there and needs it.
        let listed = [Reordered {
            name: "rename",
            uses: &["to", "from"],
            why: "a test",
        }];
        let swapped = api.replace("(from), UserPtr::new(to)", "(to), UserPtr::new(from)");
        assert_eq!(found(&swapped, &listed), Vec::<String>::new());
        assert!(found(api, &listed)[0].contains("for nothing"));
        let other = |name, uses| {
            [Reordered {
                name,
                uses,
                why: "a test",
            }]
        };
        assert!(found(&swapped, &other("rename", &["from", "to"]))[0].ends_with("a test"));
        assert!(found(api, &other("gone", &[]))[0].contains("no such function"));
    }
}
/* </TESTS> */
