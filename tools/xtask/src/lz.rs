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
//! `cargo xtask lz {check,status,drift,trace}`: the lineage of this tree against LandingZone.
//!
//! Kernel derives from LandingZone (LZ), the faithful port of OpenBSD. `lineage.toml` records, per
//! native module, the LZ files it derives from (file level), its status (`inherited`: byte for
//! byte LZ's; `adapted`: only its call sites changed, because a module it uses was redesigned;
//! `redesigned`) and, only as exceptions, the items a redesign split, renamed, moved, merged or
//! dropped (`[[module.fn]]`, function level).
//! `lz/PINNED.md` names the LZ commit the tree is synced to; `reference/emibsd-lz/` is a
//! read-only full-history clone of LZ that every subcommand reads with `git`.
//!
//! ```text
//! cargo xtask lz check                     validate lineage.toml against the tree and the pin
//! cargo xtask lz status [--write]          inherited and redesigned modules per subsystem,
//!                                          the `forbid` ones of those outside the core, and
//!                                          the core's line; --write regenerates the tables
//!                                          of README.md and docs/STATUS.md between the lz
//!                                          markers
//! cargo xtask lz drift [--fetch] [--security] [--functions] [--strict]
//!                                          the LZ commits after the pin without a record in
//!                                          lz-sync.toml, with the native modules they touch;
//!                                          --functions maps the items their diffs touch
//! cargo xtask lz trace <lz rs path>:<item>  where that LZ item's code is now
//! cargo xtask lz trace --rust <path>:<item> where this native item came from
//! cargo xtask lz trace --c <c path>:<item>  the C item, through the LZ file's Upstream: line
//! ```
//!
//! Rules: `.claude/rules/lineage.md`, `lz-sync.md`. The item lexer is line based, in the
//! house style of `unsafereport.rs`: no `syn`, no ctags.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::layout::{drop_empty_licenses_zone, strip_author_block, trim_licenses_edges};
use crate::unsafereport::Tok;
use crate::{REFERENCE_DIR, Result, git, is_structural, short, walk_rs};

const LINEAGE_FILE: &str = "lineage.toml";
const SYNC_FILE: &str = "lz-sync.toml";
const LZ_PINNED: &str = "lz/PINNED.md";
const LZ_DIR: &str = "reference/emibsd-lz";
const REFERENCE_PINNED: &str = "reference/PINNED.md";
const TABLE_BEGIN: &str = "<!-- lz:begin -->";
const TABLE_END: &str = "<!-- lz:end -->";
const TABLE_DOCS: [&str; 2] = ["README.md", "docs/STATUS.md"];
const SECURITY_WORDS: [&str; 6] = [
    "security",
    "errata",
    "cve",
    "overflow",
    "use-after-free",
    "reference: bump",
];

#[derive(Deserialize)]
struct Lineage {
    meta: Meta,
    #[serde(default, rename = "module")]
    modules: Vec<Module>,
    #[serde(default, rename = "extra")]
    extras: Vec<Extra>,
    #[serde(default, rename = "dropped")]
    dropped: Vec<Dropped>,
}

#[derive(Deserialize)]
struct Meta {
    lz: String,
}

#[derive(Deserialize)]
struct Module {
    rust: String,
    #[serde(default)]
    lz: Vec<String>,
    status: Status,
    /// A licence family that is not ISC/BSD/MIT, or `"none"`: no `<LICENSES>` zone.
    #[serde(default)]
    license: String,
    /// `adapted` only: the redesigned modules whose API forced this module's call sites to change.
    #[serde(default)]
    adapted_by: Vec<String>,
    /// Free text: LZ's `wip` notes carried over at N0 (what the port left partial), or later notes.
    #[serde(default)]
    notes: String,
    #[serde(default, rename = "fn")]
    fns: Vec<FnRow>,
    /// v2: `hal`, `kernel` or `abi`, agreeing with the path prefix (`bridges.rs`).
    #[serde(default, rename = "crate")]
    krate: Option<String>,
    /// U34 (the user, 2026-11-28): a `redesigned` module of `bsd` that is not `forbid` lists
    /// here every item that still holds `unsafe` and the milestone that removes it
    /// ([`unsafe_left_errors`]).
    #[serde(default)]
    unsafe_left: Vec<UnsafeLeft>,
}

/// One item of a redesigned `bsd` module that keeps `unsafe` (U34): its name (a `fn`, a
/// `static`, ... of the file) and the `N` row of docs/ROADMAP.md that removes it.
#[derive(Deserialize, Debug)]
struct UnsafeLeft {
    item: String,
    paid_by: String,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
enum Status {
    Inherited,
    Adapted,
    Redesigned,
}

/// One exception of the by-name default: an LZ item that no longer has a same-named item.
#[derive(Deserialize)]
struct FnRow {
    lz: String,
    #[serde(default)]
    native: Vec<String>,
    kind: Kind,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    lines: String,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Split,
    Renamed,
    Moved,
    Merged,
    Dropped,
}

/// A native file under `sys/` with no LZ source (project helpers), or written from OpenBSD's
/// C where LZ never ported it (`upstream`).
#[derive(Deserialize)]
struct Extra {
    rust: String,
    reason: String,
    #[serde(default, rename = "crate")]
    krate: Option<String>,
    /// The C files of the OpenBSD tree at the pin the file is written from (paths under
    /// `reference/openbsd-src`, `sys/dev/ofw/ofw_clock.c`), when LZ has no port of them (the
    /// user's decision of 2026-11-29, `lineage.md`): the file then carries their notices and
    /// their `//! Upstream:` lines ([`upstream_errors`]).
    #[serde(default)]
    upstream: Vec<String>,
}

/// An LZ file nothing derives from any more.
#[derive(Deserialize)]
struct Dropped {
    lz: String,
    reason: String,
}

#[derive(Deserialize)]
struct Sync {
    meta: Meta,
    #[serde(default, rename = "commit")]
    commits: Vec<Record>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    lz: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    modules: Vec<String>,
    status: SyncStatus,
    #[serde(default)]
    emibsd: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    security: bool,
    /// `applied` only: `cherry-pick`, `cherry-pick-conflicts` or `reimplemented`.
    #[serde(default)]
    method: String,
    /// `applied` only: the commit's frozen amd64 half taken without compiling (decision 44);
    /// at least one of `modules` is under the frozen tree.
    #[serde(default)]
    frozen: bool,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "kebab-case")]
enum SyncStatus {
    Applied,
    NotApplicable,
    CoveredByRedesign,
    /// Decision 44: a commit that touches only frozen amd64 files and does not cherry-pick
    /// cleanly; N10 applies it, and cannot close with one open.
    #[serde(rename = "deferred-to-N10")]
    DeferredToN10,
}

/// The trees frozen until N10 (decision 44), as LZ lays them out: a `frozen` record names a
/// module under one, or any file of `sys/frozen/` (N9.0.4).
const FROZEN_PREFIXES: [&str; 3] = ["sys/arch/amd64/", "sys/hal/arch/amd64/", "sys/machine/"];

/// An item a Rust file defines: its qualified name (`fork1`, `Proc::fork_thread`,
/// `memmap_type::USABLE`) and its line span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Item {
    pub(crate) name: String,
    pub(crate) start: usize,
    pub(crate) end: usize,
}

/// The LZ clone and the pinned commit, checked once.
struct Lz {
    repo: PathBuf,
    pin: String,
}

fn load_lineage(root: &Path) -> Result<Lineage> {
    let path = root.join(LINEAGE_FILE);
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()).into())
}

fn load_sync(root: &Path) -> Result<Sync> {
    let path = root.join(SYNC_FILE);
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()).into())
}

/// The `Commit:` line of a PINNED.md.
pub(crate) fn commit_line(root: &Path, rel: &str) -> Result<String> {
    let path = root.join(rel);
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    text.lines()
        .find_map(|l| l.strip_prefix("Commit:"))
        .map(|s| s.trim().to_string())
        .ok_or_else(|| format!("{}: no `Commit:` line", path.display()).into())
}

fn open_lz(root: &Path) -> Result<Lz> {
    let repo = root.join(LZ_DIR);
    if !repo.join(".git").exists() {
        return Err(format!(
            "{LZ_DIR} not present: git clone the LandingZone repository there (lz/PINNED.md names it)"
        )
        .into());
    }
    let pin = commit_line(root, LZ_PINNED)?;
    if pin.len() != 40 || !pin.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(
            format!("{LZ_PINNED}: `Commit:` must be a full 40-hex commit, not `{pin}`").into(),
        );
    }
    git(&repo, &["cat-file", "-e", &format!("{pin}^{{commit}}")]).map_err(|e| {
        format!(
            "{LZ_PINNED}: commit {} is not in {LZ_DIR} ({e})",
            short(&pin)
        )
    })?;
    Ok(Lz { repo, pin })
}

impl Lz {
    /// The content of `path` at the pin.
    fn show(&self, path: &str) -> Result<String> {
        self.show_at(&self.pin, path)
    }

    /// The content of `path` at `commit`: the pin, or the LZ commit a module is synced to.
    fn show_at(&self, commit: &str, path: &str) -> Result<String> {
        git_raw(&self.repo, &["show", &format!("{commit}:{path}")])
    }

    /// Whether `path` exists at `commit`.
    fn exists_at(&self, commit: &str, path: &str) -> bool {
        git(&self.repo, &["cat-file", "-e", &format!("{commit}:{path}")]).is_ok()
    }

    /// The commits after the pin up to the clone's `origin/main`, oldest first, a parent
    /// before its children; empty while the clone has no `origin/main`.
    fn history(&self) -> Result<Vec<String>> {
        let Ok(tip) = git(&self.repo, &["rev-parse", "--verify", "-q", "origin/main"]) else {
            return Ok(Vec::new());
        };
        let out = git(
            &self.repo,
            &[
                "log",
                "--format=%H",
                "--topo-order",
                "--reverse",
                &format!("{}..{tip}", self.pin),
            ],
        )?;
        Ok(out
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect())
    }

    /// Every non-structural `.rs` under `sys/` at the pin.
    fn rs_files(&self) -> Result<Vec<String>> {
        let out = git(
            &self.repo,
            &["ls-tree", "-r", "--name-only", &self.pin, "--", "sys"],
        )?;
        Ok(out
            .lines()
            .filter(|l| l.ends_with(".rs") && !is_structural(l))
            .map(str::to_string)
            .collect())
    }
}

/// The LZ commit each module is synced to (`lz-sync.md`): the newest `applied` record of
/// `lz-sync.toml` that names it in `modules`, by LZ history order (`Lz::history`); a module
/// no applied record names stays at the pin. `lz check` compares a module with its own
/// commit, so a sync is green before the pin catches up. A record names a module of the legacy
/// tree or a boot loader by LZ's path (the records before 2026-11-26 do) or by its native one
/// under `sys/bsd/` or `sys/boot/`: both are read as LZ's (`crate::lz_flat`), the key
/// `lz_home` looks up.
fn synced_commits(records: &[Record], history: &[String]) -> HashMap<String, String> {
    let mut newest: HashMap<String, (usize, String)> = HashMap::new();
    for r in records
        .iter()
        .filter(|r| r.status == SyncStatus::Applied && is_hex12(&r.lz))
    {
        let Some(i) = history.iter().position(|h| h.starts_with(&r.lz)) else {
            continue;
        };
        for m in &r.modules {
            let e = newest
                .entry(crate::lz_flat(m))
                .or_insert_with(|| (i, history[i].clone()));
            if i > e.0 {
                *e = (i, history[i].clone());
            }
        }
    }
    newest.into_iter().map(|(m, (_, h))| (m, h)).collect()
}

/// `git` without trimming, for file contents.
fn git_raw(repo: &Path, args: &[&str]) -> Result<String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if !out.status.success() {
        let cmd = args.join(" ");
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("git {cmd}: {stderr}").into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `src` without the RCS ident lines (`/* $OpenBSD: ... $ */`, `$NetBSD`, `$FreeBSD`): CVS
/// keyword expansions, not licence text, dropped from this tree and kept in LZ (decision 20).
///
/// Dropping an ident line at the top of a file, or one between two blank lines, leaves a
/// leading blank line or two blank lines in a row, which rustfmt removes; the commit that
/// dropped the lines (`3a7e877`) removed them too. So the blank line that follows a dropped
/// ident goes with it when the text kept so far is empty or ends in a blank line. No other
/// blank line is touched.
pub(crate) fn strip_ident_lines(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut drop_next_blank = false;
    for line in src.split_inclusive('\n') {
        let t = line.trim();
        let ident = t.starts_with("/*")
            && t.ends_with("*/")
            && ["$OpenBSD:", "$NetBSD:", "$FreeBSD:"]
                .iter()
                .any(|k| t.contains(k));
        if ident {
            drop_next_blank |= out.is_empty() || out.ends_with("\n\n");
            continue;
        }
        if drop_next_blank && t.is_empty() {
            drop_next_blank = false;
            continue;
        }
        drop_next_blank = false;
        out.push_str(line);
    }
    out
}

/// `src` without the `#[forbid(unsafe_code)]` lines that sit on a `mod name;` declaration
/// (other attributes may come between): the zero-unsafe ratchet lives on the declarations of
/// the `mod.rs` files and crate roots (docs/ZERO_UNSAFE.md, section 3), and one crate root
/// that `lineage.toml` tracks (`sys/lib/libkern/lib.rs`) stays `inherited` with them. Only a
/// line that is exactly the attribute is dropped; `#![forbid(..)]` and any other lint stay.
pub(crate) fn strip_forbid_decl_attrs(src: &str) -> String {
    let lines: Vec<&str> = src.split_inclusive('\n').collect();
    let is_decl = |l: &str| {
        let t = l.trim();
        let t = t.strip_prefix("pub").map_or(t, |rest| {
            let rest = rest.trim_start();
            match rest.strip_prefix('(') {
                Some(r) => r.split_once(')').map_or(rest, |(_, after)| after),
                None => rest,
            }
        });
        t.trim_start()
            .strip_prefix("mod ")
            .is_some_and(|r| r.trim_end().ends_with(';'))
    };
    let mut out = String::with_capacity(src.len());
    for (i, line) in lines.iter().enumerate() {
        if line.trim() == "#[forbid(unsafe_code)]"
            && lines[i + 1..]
                .iter()
                .find(|l| !l.trim_start().starts_with("#["))
                .is_some_and(|l| is_decl(l))
        {
            continue;
        }
        out.push_str(line);
    }
    out
}

/// A module's text as `lz check` compares it with its LZ source: without the RCS ident lines
/// (decision 20), the author's block (the authorship rule) and the `forbid` attributes of its
/// `mod` declarations, with the blank lines that start or end the LICENSES zone dropped, and
/// an empty LICENSES zone dropped. Applied to both sides.
fn comparable(src: &str) -> String {
    drop_empty_licenses_zone(&trim_licenses_edges(&strip_author_block(
        &strip_forbid_decl_attrs(&strip_ident_lines(src)),
    )))
}

fn rel_of(root: &Path, f: &Path) -> String {
    f.strip_prefix(root)
        .unwrap_or(f)
        .to_string_lossy()
        .replace('\\', "/")
}

/// The LZ path an inherited or adapted module of the native tree derives from. A module that
/// moved into a crate at N2 (`hal`, `kernel`) keeps the LZ file it came from at its old path;
/// every other module has the same path in both trees. `sysdefs` is grouped by purpose
/// (`sys/lib/sysdefs/<group>/<header>.rs`), and a header's LZ file is `sys/sys/<header>.rs`;
/// `libkern` and `libz` are grouped the same way, their LZ files `sys/lib/<crate>/<file>.rs`;
/// so is `crypto` (decision 59), whose LZ files are `sys/crypto/<file>.rs`. The legacy tree (`sys/bsd/`) and the boot loaders (`sys/boot/`) are LZ's paths under
/// directories of their own (`crate::lz_flat`).
pub(crate) fn lz_home(rust: &str) -> String {
    let flat = crate::lz_flat(rust);
    if flat != rust {
        return flat;
    }
    if let Some(rest) = rust.strip_prefix("sys/lib/sysdefs/")
        && let Some((_group, file)) = rest.split_once('/')
    {
        return format!("sys/sys/{file}");
    }
    // The crypto leaf crate (decision 59): `sys/lib/crypto/<group>/<f>.rs` is LZ's
    // `sys/crypto/<f>.rs`.
    if let Some(rest) = rust.strip_prefix("sys/lib/crypto/")
        && let Some((_group, file)) = rest.split_once('/')
    {
        return format!("sys/crypto/{file}");
    }
    for leaf in ["libkern", "libz"] {
        if let Some(rest) = rust.strip_prefix(&format!("sys/lib/{leaf}/"))
            && let Some((_group, file)) = rest.split_once('/')
        {
            return format!("sys/lib/{leaf}/{file}");
        }
    }
    const MOVED: [(&str, &str); 5] = [
        ("sys/hal/arch/", "sys/arch/"),
        ("sys/hal/machine/", "sys/machine/"),
        ("sys/abi/sys/", "sys/sys/"),
        ("sys/kernel/crypto/", "sys/crypto/"),
        ("sys/kernel/dev/", "sys/dev/"),
    ];
    for (native, lz) in MOVED {
        if let Some(rest) = rust.strip_prefix(native) {
            return format!("{lz}{rest}");
        }
    }
    rust.to_string()
}

fn is_hex12(s: &str) -> bool {
    s.len() == 12 && s.chars().all(|c| c.is_ascii_hexdigit())
}

// --- the item lexer ---------------------------------------------------------------------

/// `line` with comments and string/char literals blanked (their delimiters kept), tracking a
/// block comment across lines.
fn blank_line(line: &str, in_block: &mut bool) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if *in_block {
            if c == '*' && next == Some('/') {
                *in_block = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        match c {
            '/' if next == Some('/') => break,
            '/' if next == Some('*') => {
                *in_block = true;
                i += 2;
            }
            '"' => {
                out.push('"');
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    i += if chars[i] == '\\' { 2 } else { 1 };
                }
                out.push('"');
                i += 1;
            }
            '\'' => {
                // A char literal (`'x'`, `'\n'`) or a lifetime (`'a`).
                let lit_len = match (chars.get(i + 1), chars.get(i + 2), chars.get(i + 3)) {
                    (Some('\\'), _, Some('\'')) => 4,
                    (Some(ch), Some('\''), _) if *ch != '\\' => 3,
                    _ => 0,
                };
                if lit_len > 0 {
                    out.push('\'');
                    i += lit_len;
                } else {
                    out.push('\'');
                    i += 1;
                }
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// `sys/crypto/sha2.rs::Sha2Ctx::default` -> (`sys/crypto/sha2.rs`, `Sha2Ctx::default`): the
/// file ends at the first `.rs::`, so an item may itself be a `Type::method` path.
fn split_rs_item(s: &str) -> Option<(String, String)> {
    let (file, item) = s.split_once(".rs::")?;
    (!item.is_empty()).then(|| (format!("{file}.rs"), item.to_string()))
}

fn ident_prefix(s: &str) -> &str {
    let n = s
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || *c == '_'))
        .map_or(s.len(), |(i, _)| i);
    &s[..n]
}

/// The name declared by a line such as `pub unsafe fn name(` or `pub(crate) struct Name<T>`.
fn decl_name(line: &str) -> Option<String> {
    let mut words = line.split_whitespace().peekable();
    loop {
        let w = *words.peek()?;
        if w == "pub" || w.starts_with("pub(") || matches!(w, "unsafe" | "async" | "default") {
            words.next();
        } else if w == "extern" {
            words.next();
            if words.peek().is_some_and(|n| n.starts_with('"')) {
                words.next();
            }
        } else {
            break;
        }
    }
    let kw = words.next()?;
    let name = match kw {
        "fn" | "struct" | "enum" | "union" | "trait" | "type" | "macro_rules!" => words.next()?,
        "const" => match words.next()? {
            "fn" => words.next()?,
            n => n,
        },
        "static" => match words.next()? {
            "mut" => words.next()?,
            n => n,
        },
        _ => return None,
    };
    let name = ident_prefix(name);
    (!name.is_empty()).then(|| name.to_string())
}

/// The type an `impl` line implements for: `impl<T> fmt::Display for Foo<T> {` → `Foo`.
fn impl_type(line: &str) -> Option<String> {
    let line = line.trim_start();
    let rest = line.strip_prefix("unsafe ").unwrap_or(line);
    let rest = rest.strip_prefix("impl")?;
    if !(rest.starts_with('<') || rest.starts_with(char::is_whitespace)) {
        return None;
    }
    let rest = &rest[skip_generics(rest).len()..];
    let rest = rest.split(" where ").next().unwrap_or(rest);
    let rest = rest.trim().trim_end_matches(['{', '}', ' ']);
    let target = match rest.find(" for ") {
        Some(i) => &rest[i + 5..],
        None => rest,
    };
    let target = target.trim_start_matches(['&', ' ']);
    let target = target.strip_prefix("mut ").unwrap_or(target);
    let target = if target.starts_with('\'') {
        target.split_once(' ').map_or("", |(_, t)| t)
    } else {
        target
    };
    let head = target.trim_start().split('<').next().unwrap_or(target);
    let last = head.rsplit("::").next().unwrap_or(head);
    let name = ident_prefix(last.trim());
    (!name.is_empty()).then(|| name.to_string())
}

/// The `<...>` right after `impl`, balanced, so `impl<T: Into<U>> Foo` finds `Foo`.
fn skip_generics(s: &str) -> &str {
    if !s.starts_with('<') {
        return "";
    }
    let mut depth = 0;
    for (i, c) in s.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => {
                depth -= 1;
                if depth == 0 {
                    return &s[..=i];
                }
            }
            _ => {}
        }
    }
    s
}

fn mod_name(line: &str) -> Option<String> {
    let rest = line.trim_start_matches("pub ").trim_start();
    let rest = if rest.starts_with("pub(") {
        rest.split_once(' ')?.1
    } else {
        rest
    };
    let rest = rest.strip_prefix("mod ")?;
    if rest.trim_end().ends_with(';') {
        return None;
    }
    let name = ident_prefix(rest.trim_start());
    (!name.is_empty()).then(|| name.to_string())
}

/// The items `src` defines, with their line spans: free items at the top level, the methods
/// of `impl` blocks as `Type::method`, the items of an inline `mod m` as `m::item`; the
/// contents of `mod tests` are skipped.
pub(crate) fn items(src: &str) -> Vec<Item> {
    struct Scope {
        depth: usize,
        prefix: String,
        skip: bool,
    }
    let mut out: Vec<Item> = Vec::new();
    let mut open: Vec<(usize, usize)> = Vec::new();
    let mut scopes: Vec<Scope> = Vec::new();
    let mut pending: Option<Scope> = None;
    let mut depth = 0usize;
    let mut in_block = false;
    for (i, raw) in src.lines().enumerate() {
        let lineno = i + 1;
        let code = blank_line(raw, &mut in_block);
        let trimmed = code.trim();
        let skipping = scopes.last().is_some_and(|s| s.skip);
        let at_scope = scopes.last().map_or(depth == 0, |s| depth == s.depth + 1);
        if !skipping && at_scope && !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some(ty) = impl_type(trimmed) {
                pending = Some(Scope {
                    depth,
                    prefix: ty,
                    skip: false,
                });
            } else if let Some(m) = mod_name(trimmed) {
                let skip = m == "tests";
                pending = Some(Scope {
                    depth,
                    prefix: if skip { String::new() } else { m },
                    skip,
                });
            } else if let Some(name) = decl_name(trimmed) {
                let prefix: Vec<&str> = scopes
                    .iter()
                    .map(|s| s.prefix.as_str())
                    .filter(|p| !p.is_empty())
                    .collect();
                let name = if prefix.is_empty() {
                    name
                } else {
                    format!("{}::{name}", prefix.join("::"))
                };
                out.push(Item {
                    name,
                    start: lineno,
                    end: lineno,
                });
                open.push((out.len() - 1, depth));
            }
        }
        for ch in code.chars() {
            match ch {
                '{' => {
                    if let Some(s) = pending.take() {
                        scopes.push(s);
                    }
                    depth += 1;
                }
                '}' => {
                    depth = depth.saturating_sub(1);
                    if scopes.last().is_some_and(|s| s.depth == depth) {
                        scopes.pop();
                    }
                    while let Some(&(idx, d)) = open.last() {
                        if d == depth {
                            out[idx].end = lineno;
                            open.pop();
                        } else {
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(&(idx, d)) = open.last()
            && d == depth
            && trimmed.ends_with(';')
        {
            out[idx].end = lineno;
            open.pop();
        }
    }
    out
}

// --- lz check ---------------------------------------------------------------------------

/// `cargo xtask lz check`.
pub(crate) fn check(root: &Path) -> Result<()> {
    use crate::layout::Licenses;

    let lineage = load_lineage(root)?;
    let lz = open_lz(root)?;
    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    if lineage.meta.lz != lz.pin {
        errors.push(format!(
            "[meta].lz ({}) != {LZ_PINNED} Commit: ({})",
            short(&lineage.meta.lz),
            short(&lz.pin)
        ));
    }
    let sync = match load_sync(root) {
        Ok(sync) => {
            if sync.meta.lz != lz.pin {
                errors.push(format!(
                    "{SYNC_FILE} [meta].lz ({}) != {LZ_PINNED} Commit: ({})",
                    short(&sync.meta.lz),
                    short(&lz.pin)
                ));
            }
            Some(sync)
        }
        Err(e) => {
            errors.push(e.to_string());
            None
        }
    };
    // A module an applied record names is compared with that LZ commit, not with the pin.
    let synced = match &sync {
        Some(s) => synced_commits(&s.commits, &lz.history()?),
        None => HashMap::new(),
    };

    // The OpenBSD pins agree: LZ's at the pinned commit, this tree's, the clone's HEAD.
    let lz_openbsd = lz
        .show(REFERENCE_PINNED)?
        .lines()
        .find_map(|l| l.strip_prefix("Commit:"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let openbsd = commit_line(root, REFERENCE_PINNED)?;
    if lz_openbsd != openbsd {
        errors.push(format!(
            "{REFERENCE_PINNED} ({}) differs from LZ's at the pin ({})",
            short(&openbsd),
            short(&lz_openbsd)
        ));
    }
    let reference = root.join(REFERENCE_DIR);
    if reference.join("sys").is_dir() {
        if let Ok(head) = git(&reference, &["rev-parse", "HEAD"])
            && head != openbsd
        {
            errors.push(format!(
                "{REFERENCE_DIR} is at {} but {REFERENCE_PINNED} says {}",
                short(&head),
                short(&openbsd)
            ));
        }
    } else {
        warnings.push(format!(
            "{REFERENCE_DIR} not present; the OpenBSD clone was not checked"
        ));
    }

    // Native coverage: every non-structural .rs under sys/ is one module or one extra.
    let mut owners: HashMap<&str, usize> = HashMap::new();
    for m in &lineage.modules {
        *owners.entry(m.rust.as_str()).or_insert(0) += 1;
    }
    for x in &lineage.extras {
        *owners.entry(x.rust.as_str()).or_insert(0) += 1;
    }
    for (rust, n) in &owners {
        if *n > 1 {
            errors.push(format!("{rust}: named by {n} entries of {LINEAGE_FILE}"));
        }
    }
    let mut rs_files = Vec::new();
    walk_rs(&root.join("sys"), &mut rs_files)?;
    for f in &rs_files {
        let rel = rel_of(root, f);
        if is_structural(&rel) || owners.contains_key(rel.as_str()) {
            continue;
        }
        errors.push(format!(
            "{rel}: not in {LINEAGE_FILE} (add a [[module]] with its lz list, or an [[extra]] with a reason)"
        ));
    }
    // The licence policy of the extras written from the C (`upstream`): their notices'.
    let mut upstream_policy: HashMap<&str, Licenses> = HashMap::new();
    let openbsd_present = reference.join("sys").is_dir();
    for x in &lineage.extras {
        let rust = &x.rust;
        if !root.join(rust).is_file() {
            errors.push(format!("[[extra]] rust = \"{rust}\": file does not exist"));
        }
        if x.reason.trim().is_empty() {
            errors.push(format!("[[extra]] rust = \"{rust}\": `reason` is required"));
        }
        if x.upstream.is_empty() {
            continue;
        }
        let src = fs::read_to_string(root.join(rust)).unwrap_or_default();
        let read = |path: &str| -> Option<PinObject> {
            let spec = format!("{openbsd}:{path}");
            let kind = git(&reference, &["cat-file", "-t", &spec]).ok()?;
            if kind.trim() != "blob" {
                return Some(PinObject::Other(kind.trim().to_string()));
            }
            git_raw(&reference, &["show", &spec])
                .ok()
                .map(PinObject::Blob)
        };
        let reader: PinReader<'_> = &read;
        let (e, w, lic) =
            upstream_extra(x, &src, short(&openbsd), openbsd_present.then_some(reader));
        errors.extend(e);
        warnings.extend(w);
        upstream_policy.insert(rust.as_str(), lic);
    }

    // v2 bookkeeping: the `crate` keys and bridges.toml.
    for m in &lineage.modules {
        let (e, w) = crate::bridges::check_crate_key("[[module]]", &m.rust, m.krate.as_deref());
        errors.extend(e);
        warnings.extend(w);
    }
    for x in &lineage.extras {
        let (e, w) = crate::bridges::check_crate_key("[[extra]]", &x.rust, x.krate.as_deref());
        errors.extend(e);
        warnings.extend(w);
    }
    let bridges = crate::bridges::load_bridges(root)?;
    errors.extend(crate::bridges::check_bridges(&bridges, |p| {
        root.join(p).is_file()
    }));

    // LZ coverage: every LZ file at the pin is derived from or dropped.
    let lz_files: HashSet<String> = lz.rs_files()?.into_iter().collect();
    let extra_homes: Vec<String> = lineage.extras.iter().map(|x| lz_home(&x.rust)).collect();
    let mut derived: HashSet<&str> = HashSet::new();
    for m in &lineage.modules {
        for l in &m.lz {
            derived.insert(l.as_str());
        }
    }
    // A project helper of the same path in LZ is derived by the native [[extra]] (N0 carried
    // them over); a dropped LZ file needs its reason.
    for h in &extra_homes {
        derived.insert(h.as_str());
    }
    let dropped: HashSet<&str> = lineage.dropped.iter().map(|d| d.lz.as_str()).collect();
    for d in &lineage.dropped {
        if d.reason.trim().is_empty() {
            errors.push(format!(
                "[[dropped]] lz = \"{}\": `reason` is required",
                d.lz
            ));
        }
        if derived.contains(d.lz.as_str()) {
            errors.push(format!(
                "[[dropped]] lz = \"{}\": still in a module's lz list",
                d.lz
            ));
        }
        if !lz_files.contains(d.lz.as_str()) {
            errors.push(format!(
                "[[dropped]] lz = \"{}\": not an LZ file at the pin",
                d.lz
            ));
        }
    }
    let mut missing: Vec<&String> = lz_files
        .iter()
        .filter(|f| !derived.contains(f.as_str()) && !dropped.contains(f.as_str()))
        .collect();
    missing.sort();
    for f in missing {
        errors.push(format!(
            "{f}: an LZ file at the pin that no module derives from (list it in a module's lz, or add a [[dropped]] with a reason)"
        ));
    }

    // Per module: files, blobs, headers, rows. LZ item lists are shared across modules.
    let mut lz_items: HashMap<String, Vec<Item>> = HashMap::new();
    let mut lz_sources: HashMap<String, String> = HashMap::new();
    let mut native_items: HashMap<String, Vec<Item>> = HashMap::new();
    let mut by_lz: HashMap<&str, Vec<&Module>> = HashMap::new();
    for m in &lineage.modules {
        for l in &m.lz {
            by_lz.entry(l.as_str()).or_default().push(m);
        }
    }
    let status_of: HashMap<&str, Status> = lineage
        .modules
        .iter()
        .map(|m| (m.rust.as_str(), m.status))
        .collect();
    let mut n_inherited = 0usize;
    let mut n_adapted = 0usize;
    let mut n_rows = 0usize;
    for m in &lineage.modules {
        let rust = &m.rust;
        let tag = format!("[[module]] rust = \"{rust}\"");
        let home = lz_home(rust);
        let at = synced
            .get(home.as_str())
            .map(String::as_str)
            .unwrap_or(lz.pin.as_str());
        if !rust.starts_with("sys/") || !rust.ends_with(".rs") {
            errors.push(format!("{tag}: `rust` must be a .rs path under sys/"));
            continue;
        }
        let Ok(src) = fs::read_to_string(root.join(rust)) else {
            errors.push(format!("{tag}: file does not exist"));
            continue;
        };
        if m.lz.is_empty() {
            errors.push(format!(
                "{tag}: `lz` must name at least one LZ file (or make it an [[extra]])"
            ));
            continue;
        }
        for l in &m.lz {
            if !lz_files.contains(l.as_str()) && !is_structural(l) && !lz.exists_at(at, l) {
                errors.push(format!(
                    "{tag}: lz = \"{l}\" is not a file of LZ at {}",
                    short(at)
                ));
            }
        }
        match m.status {
            Status::Inherited => {
                n_inherited += 1;
                if m.lz.len() != 1 || m.lz[0] != home {
                    errors.push(format!(
                        "{tag}: inherited modules derive from the LZ file of the same path only"
                    ));
                    continue;
                }
                if !m.fns.is_empty() {
                    errors.push(format!(
                        "{tag}: inherited modules have no [[module.fn]] rows"
                    ));
                }
                let theirs = lz.show_at(at, &home).unwrap_or_default();
                if comparable(&src) != comparable(&theirs) {
                    errors.push(format!(
                        "{tag}: differs from LZ at {}; set status = \"redesigned\" in the commit that changes it",
                        short(at)
                    ));
                }
            }
            Status::Adapted => {
                n_adapted += 1;
                if m.adapted_by.is_empty() {
                    errors.push(format!(
                        "{tag}: adapted modules name the redesigned modules in `adapted_by`"
                    ));
                }
                for a in &m.adapted_by {
                    if status_of.get(a.as_str()) != Some(&Status::Redesigned) {
                        errors.push(format!(
                            "{tag}: adapted_by = \"{a}\" is not a redesigned module"
                        ));
                    }
                }
                if !m.fns.is_empty() {
                    errors.push(format!("{tag}: adapted modules have no [[module.fn]] rows (nothing of their own changed)"));
                }
                if m.lz.len() != 1 || m.lz[0] != home {
                    errors.push(format!(
                        "{tag}: adapted modules derive from the LZ file of the same path only"
                    ));
                } else {
                    let theirs = lz.show_at(at, &home).unwrap_or_default();
                    if comparable(&src) == comparable(&theirs) {
                        errors.push(format!(
                            "{tag}: identical to LZ at {}; an unchanged module is `inherited`",
                            short(at)
                        ));
                    }
                }
            }
            Status::Redesigned => {
                for l in &m.lz {
                    let want = format!("//! LZ: {l}@");
                    let ok = src
                        .lines()
                        .any(|line| line.strip_prefix(&want).is_some_and(|h| is_hex12(h.trim())));
                    if !ok {
                        errors.push(format!("{tag}: lacks a `//! LZ: {l}@<12-hex>` line"));
                    }
                    if let Ok(theirs) = lz.show_at(at, l) {
                        for up in theirs.lines().filter(|x| x.starts_with("//! Upstream:")) {
                            if !src.lines().any(|x| x == up) {
                                errors.push(format!("{tag}: lacks the line `{up}` of {l}"));
                            }
                        }
                    }
                }
                if !src.lines().any(|x| x.starts_with("//! ## Redesign")) {
                    errors.push(format!("{tag}: lacks a `//! ## Redesign` section"));
                }
            }
        }
        for row in &m.fns {
            n_rows += 1;
            let rtag = format!("{tag} [[module.fn]] lz = \"{}\"", row.lz);
            let Some((file, item)) = split_rs_item(&row.lz) else {
                errors.push(format!("{rtag}: `lz` must be `<LZ rs path>::<item>`"));
                continue;
            };
            if !m.lz.contains(&file) {
                errors.push(format!("{rtag}: {file} is not in this module's lz list"));
                continue;
            }
            let key = format!("{at}:{file}");
            let theirs = match lz_items.get(&key) {
                Some(v) => v,
                None => {
                    let text = lz.show_at(at, &file).unwrap_or_default();
                    lz_items.insert(key.clone(), items(&text));
                    lz_sources.insert(key.clone(), text);
                    &lz_items[&key]
                }
            };
            if !theirs.iter().any(|it| it.name == item) {
                errors.push(format!(
                    "{rtag}: {file} defines no item `{item}` at {}",
                    short(at)
                ));
            }
            if row.kind == Kind::Dropped {
                if !row.native.is_empty() {
                    errors.push(format!("{rtag}: a dropped row has no `native` targets"));
                }
                if row.reason.trim().is_empty() {
                    errors.push(format!("{rtag}: a dropped row needs a `reason`"));
                }
            } else if row.native.is_empty() {
                errors.push(format!("{rtag}: `native` must name at least one target"));
            }
            if !row.lines.is_empty() && row.kind != Kind::Split {
                errors.push(format!("{rtag}: `lines` is allowed on split rows only"));
            }
            for target in &row.native {
                let (tfile, tname) = match target.strip_prefix("sys/") {
                    Some(_) => match split_rs_item(target) {
                        Some(found) => found,
                        None => {
                            errors.push(format!("{rtag}: target `{target}` must be `name`, `Type::method` or `sys/<path>.rs::name`"));
                            continue;
                        }
                    },
                    None => (rust.clone(), target.clone()),
                };
                if !native_items.contains_key(&tfile) {
                    let text = fs::read_to_string(root.join(&tfile)).unwrap_or_default();
                    native_items.insert(tfile.clone(), items(&text));
                }
                if !native_items[&tfile].iter().any(|it| it.name == tname) {
                    errors.push(format!("{rtag}: target `{target}` not found in {tfile}"));
                }
            }
        }
    }

    // Function-level coverage: every item of every LZ file a redesigned module derives from is
    // found by name in a module that lists the file, or has a row.
    let mut checked_lz_files: HashSet<&str> = HashSet::new();
    for m in lineage
        .modules
        .iter()
        .filter(|m| m.status == Status::Redesigned)
    {
        let at = synced
            .get(lz_home(&m.rust).as_str())
            .map(String::as_str)
            .unwrap_or(lz.pin.as_str());
        for l in &m.lz {
            if !checked_lz_files.insert(l.as_str()) {
                continue;
            }
            let key = format!("{at}:{l}");
            let theirs = match lz_items.get(&key) {
                Some(v) => v.clone(),
                None => {
                    let text = lz.show_at(at, l).unwrap_or_default();
                    let v = items(&text);
                    lz_items.insert(key, v.clone());
                    v
                }
            };
            let listing = &by_lz[l.as_str()];
            let mut names: HashSet<String> = HashSet::new();
            for lm in listing {
                if !native_items.contains_key(&lm.rust) {
                    let text = fs::read_to_string(root.join(&lm.rust)).unwrap_or_default();
                    native_items.insert(lm.rust.clone(), items(&text));
                }
                names.extend(native_items[&lm.rust].iter().map(|it| it.name.clone()));
            }
            let rows: HashSet<String> = listing
                .iter()
                .flat_map(|lm| lm.fns.iter().map(|r| r.lz.clone()))
                .collect();
            for it in &theirs {
                let key = format!("{l}::{}", it.name);
                if names.contains(&it.name) || rows.contains(&key) {
                    continue;
                }
                errors.push(format!(
                    "{l}::{}: no same-named item in {} and no [[module.fn]] row (split, renamed, moved, merged or dropped?)",
                    it.name,
                    listing.iter().map(|lm| lm.rust.as_str()).collect::<Vec<_>>().join(", ")
                ));
            }
        }
    }

    // Zone markers, with the licence policy of lineage.toml.
    let mut policy: HashMap<&str, Licenses> = HashMap::new();
    for m in &lineage.modules {
        let lic = if m.license == "none" {
            Licenses::AuthorOnly
        } else {
            Licenses::Port
        };
        policy.insert(m.rust.as_str(), lic);
    }
    policy.extend(upstream_policy);
    let mut n_author = 0usize;
    let mut files = Vec::new();
    for tree in ["sys", "tools"] {
        walk_rs(&root.join(tree), &mut files)?;
    }
    files.sort();
    for f in &files {
        let rel = rel_of(root, f);
        if rel.ends_with("/tests.rs") {
            errors.push(format!(
                "{rel}: tests live inline in the file of the module they test (`mod tests` in <TESTS>)"
            ));
            continue;
        }
        let lic = policy
            .get(rel.as_str())
            .copied()
            .unwrap_or(Licenses::AuthorOnly);
        let src = fs::read_to_string(f).map_err(|e| format!("{rel}: {e}"))?;
        errors.extend(crate::layout::check(&rel, &src, lic));
        let author = crate::layout::check_author(&rel, &src, lic, true);
        if author.is_empty() && src.contains(crate::layout::AUTHOR_BLOCK) {
            n_author += 1;
        }
        errors.extend(author);
    }

    // The zero-unsafe rules (docs/ZERO_UNSAFE.md, sections 3 and 5): only the adapter macros
    // implement `Adapter`, whose `OFFSET` the core's `container_of` trusts; and "redesigned"
    // means "compiles with forbid" outside the core.
    let lexed = crate::unsafereport::lex_tree(root)?;
    for (f, toks) in &lexed {
        let rel = rel_of(root, f);
        let n = adapter_impls(&rel, toks);
        if n > 0 {
            errors.push(format!(
                "{rel}: {n} hand-written `impl Adapter`, rename of the trait, or `impl $t for` with the trait in a macro variable; only queue_adapter! and tree_adapter! implement sys/sys/queue.rs's Adapter, whose OFFSET the core's container_of trusts (docs/ZERO_UNSAFE.md, section 3)"
            ));
        }
        let n = abi_pod_impls(&rel, toks);
        if n > 0 {
            errors.push(format!(
                "{rel}: {n} hand-written `impl AbiPod`, rename `AbiPod as`, or `impl $t for` with the trait in a macro variable; only abi_pod! (and sys/lib/sysdefs/base/pod.rs's primitives) implement sysdefs' AbiPod, whose checks UserPtr's byte views trust (docs/ZERO_UNSAFE.md, decision 17)"
            ));
        }
        for (name, n) in hal_macro_trait_impls(&rel, toks) {
            errors.push(format!(
                "{rel}: {n} hand-written `impl {name}` or rename `{name} as`; only its macro in hal implements hal's {name}, whose purity an unsafe block of hal trusts (N6.0's review)"
            ));
        }
    }
    let core = crate::unsafereport::CoreList::load(root)?;
    let forbid: HashSet<String> = crate::unsafereport::forbid_files(&lexed)
        .iter()
        .map(|f| rel_of(root, f))
        .collect();
    errors.extend(redesigned_not_forbid(&lineage.modules, &core, &forbid));
    let milestones = roadmap_milestones(
        &fs::read_to_string(root.join("docs/ROADMAP.md"))
            .map_err(|e| format!("docs/ROADMAP.md: {e}"))?,
    );
    for m in lineage.modules.iter().filter(|m| !m.unsafe_left.is_empty()) {
        let src = fs::read_to_string(root.join(&m.rust)).unwrap_or_default();
        let lexed = crate::unsafereport::lex_pos(&src);
        errors.extend(unsafe_left_errors(
            m,
            forbid.contains(&m.rust),
            &lexed,
            &milestones,
        ));
    }

    for w in &warnings {
        println!("warning: {w}");
    }
    for e in &errors {
        println!("error: {e}");
    }
    let nfiles = files.len();
    let (nmod, nx, nd, nerr, nwarn) = (
        lineage.modules.len(),
        lineage.extras.len(),
        lineage.dropped.len(),
        errors.len(),
        warnings.len(),
    );
    let nred = nmod - n_inherited - n_adapted;
    let n_synced = lineage
        .modules
        .iter()
        .filter(|m| synced.contains_key(lz_home(&m.rust).as_str()))
        .count();
    println!(
        "lz check: {nmod} modules ({n_inherited} inherited, {n_adapted} adapted, {nred} redesigned), {n_rows} fn rows, {nx} extras, {nd} dropped; author's block in {n_author} of {nfiles} .rs; pin {}, {n_synced} synced ahead of it; {}: {nerr} error(s), {nwarn} warning(s)",
        short(&lz.pin),
        crate::bridges::summary(&bridges)
    );
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!("{nerr} error(s) in {LINEAGE_FILE}").into())
    }
}

/// What the OpenBSD clone holds at a path at its pin (`git cat-file -t`): a file's text, or
/// the type of anything else (a `tree` for a directory).
enum PinObject {
    /// A file (`blob`), its text.
    Blob(String),
    /// Another object, its type.
    Other(String),
}

/// The clone at the pin, read by path ([`PinObject`]; `None`: nothing at that path).
type PinReader<'a> = &'a dyn Fn(&str) -> Option<PinObject>;

/// An `[[extra]]` with `upstream`: its errors, its warnings and its zone's licence policy.
/// `read` is the clone at the pin, `None` without the clone: nothing can then be compared
/// (a warning), and the zone gets a port's policy, so the C's notices the file carries are
/// not refused as an extra's (the author's block alone).
fn upstream_extra(
    x: &Extra,
    src: &str,
    pin12: &str,
    read: Option<PinReader<'_>>,
) -> (Vec<String>, Vec<String>, crate::layout::Licenses) {
    match read {
        Some(read) => {
            let (e, lic) = upstream_errors(x, src, pin12, read);
            (e, Vec::new(), lic)
        }
        None => (
            Vec::new(),
            vec![format!(
                "[[extra]] rust = \"{}\": {REFERENCE_DIR} not present; its `upstream` was not checked",
                x.rust
            )],
            crate::layout::Licenses::Port,
        ),
    }
}

/// The rule of an `[[extra]]` written from the C that LZ never ported (`upstream`, the user's
/// decision of 2026-11-29, `lineage.md`): every listed path is a file of the OpenBSD tree at
/// the pin (`read` gives its text there, `None` when it has none), named once, safely
/// relative; `src` has one `//! Upstream: <path> @ <pin12>` line per entry; and its
/// `<LICENSES>` zone holds, after the author's block, every listed file's notices whole
/// ([`crate::layout::check_upstream_notices`]). Returns the errors and the zone's policy: a
/// port's when some listed file has licence text, the author's block alone when none has.
fn upstream_errors(
    x: &Extra,
    src: &str,
    pin12: &str,
    read: PinReader<'_>,
) -> (Vec<String>, crate::layout::Licenses) {
    use crate::layout::Licenses;

    let tag = format!("[[extra]] rust = \"{}\"", x.rust);
    let mut errors = Vec::new();
    let mut texts: Vec<(&str, String)> = Vec::new();
    for (i, p) in x.upstream.iter().enumerate() {
        if p.is_empty() || p.starts_with('/') || p.split('/').any(|c| c == ".." || c == ".") {
            errors.push(format!(
                "{tag}: upstream = \"{p}\" is not a path under {REFERENCE_DIR}"
            ));
            continue;
        }
        if x.upstream[..i].contains(p) {
            errors.push(format!("{tag}: upstream = \"{p}\" is listed twice"));
            continue;
        }
        match read(p) {
            Some(PinObject::Blob(t)) => texts.push((p.as_str(), t)),
            Some(PinObject::Other(kind)) => errors.push(format!(
                "{tag}: upstream = \"{p}\" is a {kind} of {REFERENCE_DIR} at the pin ({pin12}), not a file"
            )),
            None => errors.push(format!(
                "{tag}: upstream = \"{p}\" is not a file of {REFERENCE_DIR} at the pin ({pin12})"
            )),
        }
        let want = format!("//! Upstream: {p} @ {pin12}");
        match src.lines().filter(|l| l.trim_end() == want).count() {
            1 => {}
            0 => errors.push(format!(
                "{tag}: lacks the line `{want}` (one per `upstream` entry)"
            )),
            n => errors.push(format!("{tag}: has the line `{want}` {n} times")),
        }
    }
    // Only the listed files' lines: one for another file, or of another commit, is refused.
    let wanted: Vec<String> = x
        .upstream
        .iter()
        .map(|p| format!("//! Upstream: {p} @ {pin12}"))
        .collect();
    for l in src
        .lines()
        .map(str::trim_end)
        .filter(|l| l.starts_with("//! Upstream:"))
    {
        if !wanted.iter().any(|w| w == l) {
            errors.push(format!(
                "{tag}: `{l}` names no `upstream` entry at the pin (a file written from the C \
                 carries the lines of its listed files only)"
            ));
        }
    }
    let sources: Vec<(&str, Vec<Vec<&str>>)> = texts
        .iter()
        .map(|(p, t)| (*p, crate::layout::c_notices(t)))
        .collect();
    let lic = if sources.iter().any(|(_, n)| !n.is_empty()) {
        Licenses::Port
    } else {
        Licenses::AuthorOnly
    };
    if errors.is_empty() {
        errors.extend(crate::layout::check_upstream_notices(
            &x.rust, src, &sources,
        ));
    }
    (errors, lic)
}

/// "Redesigned" means "compiles with `forbid`" (docs/ZERO_UNSAFE.md, section 5): one error
/// per `redesigned` module outside the core whose `mod` declaration (or an ancestor's) does
/// not carry `#[forbid(unsafe_code)]`. U34 (the user, 2026-11-28): a module of `bsd` whose
/// row lists its remaining `unsafe` (`unsafe_left`) is let through here and checked by
/// [`unsafe_left_errors`] instead. A module of the frozen tree has no `mod` declaration to carry
/// the attribute and is compiled by nothing: N10 redesigns it again, or makes it `forbid`.
fn redesigned_not_forbid(
    modules: &[Module],
    core: &crate::unsafereport::CoreList,
    forbid: &HashSet<String>,
) -> Vec<String> {
    modules
        .iter()
        .filter(|m| m.status == Status::Redesigned && !crate::unsafereport::is_frozen(&m.rust))
        .filter(|m| !core.contains(&m.rust) && !forbid.contains(&m.rust))
        .filter(|m| !(m.rust.starts_with("sys/bsd/") && !m.unsafe_left.is_empty()))
        .map(|m| {
            format!(
                "[[module]] rust = \"{}\": redesigned outside unsafe-core.toml but its mod declaration is not #[forbid(unsafe_code)]; a redesigned module compiles with forbid (docs/ZERO_UNSAFE.md, section 5)",
                m.rust
            )
        })
        .collect()
}

/// The `N` rows of docs/ROADMAP.md's milestone table (`| **N9 Close** | ...`): `N9`, `N9.0`,
/// `N10`, ...
fn roadmap_milestones(roadmap: &str) -> HashSet<String> {
    roadmap
        .lines()
        .filter_map(|l| l.strip_prefix("| **N"))
        .filter_map(|rest| {
            let id: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            let id = id.trim_end_matches('.');
            (!id.is_empty()).then(|| format!("N{id}"))
        })
        .collect()
}

/// The header of the `impl` block at token `q`: its trait's name (the last segment, `None`
/// for an inherent impl), its type's name (the last segment, generics left out) and the
/// indices of its body's `{` and `}` (`None` when it is not an `impl` with a body).
fn impl_header(toks: &[Tok], q: usize) -> Option<(Option<String>, String, usize, usize)> {
    use crate::unsafereport::matching;
    if toks.get(q) != Some(&Tok::Ident("impl".into())) {
        return None;
    }
    // The header's tokens at angle depth 0, up to the body's `{` (a `where` clause left out).
    let mut k = q + 1;
    let mut depth = 0usize;
    let mut idents: Vec<(usize, String)> = Vec::new();
    let mut for_at = None;
    let mut in_where = false;
    while k < toks.len() {
        match &toks[k] {
            Tok::Punct('<') => depth += 1,
            // `->` inside the generics (`F: Fn() -> u8`) is no closing bracket.
            Tok::Punct('>') if k > 0 && toks[k - 1] != Tok::Punct('-') => {
                depth = depth.saturating_sub(1);
            }
            Tok::Punct('{') if depth == 0 => break,
            Tok::Punct(';') => return None,
            Tok::Ident(w) if depth == 0 && w == "where" => in_where = true,
            Tok::Ident(f) if depth == 0 && !in_where && f == "for" => for_at = Some(idents.len()),
            Tok::Ident(x)
                if depth == 0 && !in_where && !matches!(x.as_str(), "dyn" | "mut" | "const") =>
            {
                idents.push((k, x.clone()));
            }
            _ => {}
        }
        k += 1;
    }
    let open = k;
    let close = matching(toks, open)?;
    let (trait_, ty) = match for_at {
        Some(f) => (
            idents[..f].last().map(|(_, t)| t.clone()),
            idents.get(f..)?.last()?.1.clone(),
        ),
        None => (None, idents.last()?.1.clone()),
    };
    Some((trait_, ty, open, close))
}

/// The type whose `impl` block's body holds token `p` (the innermost one), for the name of a
/// method (`Type::method`).
fn impl_type_at(toks: &[Tok], p: usize) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for q in 0..p {
        if let Some((_, ty, open, close)) = impl_header(toks, q)
            && open < p
            && p < close
            && best.as_ref().is_none_or(|(b, _)| q > *b)
        {
            best = Some((q, ty));
        }
    }
    best.map(|(_, t)| t)
}

/// The name of the innermost `fn` whose signature or body holds token `i` (`Type::method`
/// for a method of an `impl` block, inherent or of a trait), or of the `static`/`const`
/// whose declaration does, of the `type` alias whose definition does (an `unsafe fn(..)`
/// pointer type), of the `struct`/`union`/`enum` whose body does (a field of such a type),
/// of the `trait` whose declaration or body does (an `unsafe trait`, a default method's
/// block), of the `macro_rules!` whose body does (the `unsafe impl` it writes), or of an
/// `unsafe impl Trait for Name`, named `impl Trait for Name` (`None` outside all).
/// A struct's name never covers its `impl` blocks: their methods are named by their type.
fn enclosing_item(toks: &[Tok], i: usize) -> Option<String> {
    use crate::unsafereport::matching;
    let mut best: Option<(usize, String)> = None;
    let mut trait_span: Option<(usize, usize)> = None;
    // A macro's body is the macro's, whatever items it writes.
    let mut in_macro: Option<String> = None;
    for (p, t) in toks.iter().enumerate().take(i + 3) {
        let Tok::Ident(kw) = t else { continue };
        // `unsafe impl [<..>] Trait for Name [<..>] { .. }`: the item is `Name`, the span the
        // `unsafe` keyword to the block's end (or the `;` of an empty one).
        if kw == "impl" && p > 0 && toks[p - 1] == Tok::Ident("unsafe".into()) {
            let name = impl_header(toks, p)
                .and_then(|(t, ty, _, close)| t.map(|t| (format!("impl {t} for {ty}"), close)));
            if let Some((name, end)) = name
                && p - 1 <= i
                && i <= end
                && best.as_ref().is_none_or(|(b, _)| p > *b)
            {
                best = Some((p, name));
            }
            continue;
        }
        // `macro_rules! name { .. }`: the item is `name`, the span its body (an `unsafe impl`
        // a macro writes for each type it is given is the macro's).
        if kw == "macro_rules"
            && toks.get(p + 1) == Some(&Tok::Punct('!'))
            && let Some(Tok::Ident(name)) = toks.get(p + 2)
            && let Some(open) = toks[p + 3..]
                .iter()
                .position(|t| matches!(t, Tok::Punct('{' | '(' | '[')))
                .map(|d| p + 3 + d)
            && let Some(end) = matching(toks, open)
            && p <= i
            && i <= end
        {
            in_macro = Some(name.clone());
            continue;
        }
        let Some(Tok::Ident(name)) = toks.get(p + 1) else {
            continue;
        };
        let end = match kw.as_str() {
            // The body: the first `{` after the name outside the signature's brackets, or a
            // `;` first (no body). `unsafe trait Name: Bound { .. }`: the same, so a bound's
            // parentheses (`Fn(u8)`) or a generic's are skipped, never taken for the body; the
            // span is the declaration and its body, default methods included (a method is the
            // trait's, since no `impl` encloses it).
            "fn" | "trait" => {
                let mut k = p + 2;
                let mut end = None;
                while k < toks.len() {
                    match toks[k] {
                        Tok::Punct('(' | '[') => k = matching(toks, k).unwrap_or(toks.len()),
                        Tok::Punct('{') => {
                            end = matching(toks, k);
                            break;
                        }
                        Tok::Punct(';') => {
                            end = Some(k);
                            break;
                        }
                        _ => {}
                    }
                    k += 1;
                }
                end
            }
            // A declaration, `static NAME:`; never `*const T` (a raw pointer type) or
            // `const fn`.
            "static" | "const" if toks.get(p + 2) == Some(&Tok::Punct(':')) => toks[p..]
                .iter()
                .position(|t| *t == Tok::Punct(';'))
                .map(|d| p + d),
            // `type Name = ..;` (an alias; an associated `type Name;` spans nothing unsafe).
            "type" => toks[p..]
                .iter()
                .position(|t| *t == Tok::Punct(';'))
                .map(|d| p + d),
            // `struct Name { .. }`, `struct Name(..);`, `union`, `enum`: the body, after any
            // generics (`<..>` holds no bracket these bodies open).
            "struct" | "union" | "enum" => {
                let mut k = p + 2;
                let mut end = None;
                while k < toks.len() {
                    match toks[k] {
                        Tok::Punct('{' | '(') => {
                            end = matching(toks, k);
                            break;
                        }
                        Tok::Punct(';') => {
                            end = Some(k);
                            break;
                        }
                        _ => {}
                    }
                    k += 1;
                }
                end
            }
            _ => None,
        };
        // `unsafe fn name`: the keyword sits right before the item it introduces.
        let start = if p > 0 && toks[p - 1] == Tok::Ident("unsafe".into()) {
            p - 1
        } else {
            p
        };
        if let Some(end) = end
            && start <= i
            && i <= end
            && best.as_ref().is_none_or(|(b, _)| p > *b)
        {
            let ty = impl_type_at(toks, p);
            // A default method of a trait (a `fn` in the trait's body, no `impl` around it)
            // stays the trait's.
            if kw == "fn" && ty.is_none() && trait_span.is_some_and(|(s, e)| s < p && p < e) {
                continue;
            }
            if kw == "trait" {
                trait_span = Some((p, end));
            }
            let name = match (kw.as_str(), ty) {
                ("fn", Some(ty)) => format!("{ty}::{name}"),
                _ => name.clone(),
            };
            best = Some((p, name));
        }
    }
    in_macro.or(best.map(|(_, n)| n))
}

/// Every name [`enclosing_item`] can give in `toks`: the items it names, methods as
/// `Type::method` and `unsafe impl`s as `impl Trait for Name`.
fn item_names(toks: &[Tok]) -> HashSet<String> {
    let mut names = HashSet::new();
    for (p, w) in toks.windows(2).enumerate() {
        let (Tok::Ident(kw), Tok::Ident(name)) = (&w[0], &w[1]) else {
            continue;
        };
        match kw.as_str() {
            "fn" => {
                names.insert(match impl_type_at(toks, p) {
                    Some(ty) => format!("{ty}::{name}"),
                    None => name.clone(),
                });
            }
            "static" | "const" | "struct" | "enum" | "type" | "trait" | "union" => {
                names.insert(name.clone());
            }
            _ => {}
        }
    }
    for w in toks.windows(3) {
        if let (Tok::Ident(kw), Tok::Punct('!'), Tok::Ident(name)) = (&w[0], &w[1], &w[2])
            && kw == "macro_rules"
        {
            names.insert(name.clone());
        }
    }
    for p in 1..toks.len() {
        if toks[p - 1] == Tok::Ident("unsafe".into())
            && let Some((Some(t), ty, _, _)) = impl_header(toks, p)
        {
            names.insert(format!("impl {t} for {ty}"));
        }
    }
    names
}

/// The name of the item an outer attribute decorates when the `unsafe` at `i` opens that
/// attribute's argument (`#[unsafe(no_mangle)]`, `#[unsafe(export_name = "..")]`): past its
/// `]`, any further attributes and the visibility, the keyword and its name; a method of an
/// `impl` block as `Type::method`, as [`enclosing_item`] names it, so a free item of the
/// same name never covers it.
fn attributed_item(toks: &[Tok], i: usize) -> Option<String> {
    if i < 2 || toks[i - 1] != Tok::Punct('[') || toks[i - 2] != Tok::Punct('#') {
        return None;
    }
    let mut k = crate::unsafereport::matching(toks, i - 1)? + 1;
    loop {
        match toks.get(k)? {
            Tok::Punct('#') if toks.get(k + 1) == Some(&Tok::Punct('[')) => {
                k = crate::unsafereport::matching(toks, k + 1)? + 1;
            }
            Tok::Ident(w) if w == "pub" => {
                k += 1;
                if toks.get(k) == Some(&Tok::Punct('(')) {
                    k = crate::unsafereport::matching(toks, k)? + 1;
                }
            }
            Tok::Ident(w) if matches!(w.as_str(), "unsafe" | "extern" | "mut") => k += 1,
            Tok::Str(_) => k += 1,
            Tok::Ident(kw)
                if matches!(kw.as_str(), "static" | "fn" | "const" | "struct" | "enum") =>
            {
                let name = match toks.get(k + 1)? {
                    Tok::Ident(name) if name == "mut" => match toks.get(k + 2)? {
                        Tok::Ident(name) => name.clone(),
                        _ => return None,
                    },
                    Tok::Ident(name) => name.clone(),
                    _ => return None,
                };
                return match (kw.as_str(), impl_type_at(toks, k)) {
                    ("fn", Some(ty)) => Some(format!("{ty}::{name}")),
                    _ => Some(name),
                };
            }
            _ => return None,
        }
    }
}

/// U34 (the user, 2026-11-28): a `redesigned` module of `bsd` may keep `unsafe` when its row
/// lists every item that still holds it, with the milestone that removes it. Errors when the
/// row is on a module that may not carry one (not `bsd`, not `redesigned`, or `forbid`, which
/// has nothing to list); when an `unsafe` of the file's code (tests apart) is covered by no
/// listed item (an item covers the `unsafe` inside its own `fn` or declaration, an `unsafe fn
/// item` it introduces, and, a free item only, an `unsafe { .. }` block that names it; a
/// method is listed as `Type::method` and covers that method alone, an `unsafe impl` as
/// `impl Trait for Name`); when a listed item is not defined in the file or covers no
/// `unsafe` any more; and when `paid_by` is not an `N` row of docs/ROADMAP.md.
fn unsafe_left_errors(
    m: &Module,
    is_forbid: bool,
    lexed: &crate::unsafereport::Lexed,
    milestones: &HashSet<String>,
) -> Vec<String> {
    let rel = &m.rust;
    let mut errors = Vec::new();
    if !rel.starts_with("sys/bsd/") || m.status != Status::Redesigned || is_forbid {
        errors.push(format!(
            "[[module]] rust = \"{rel}\": unsafe_left is only for a redesigned module of bsd that is not forbid (U34)"
        ));
        return errors;
    }
    let toks = &lexed.toks;
    let listed: HashSet<&str> = m.unsafe_left.iter().map(|u| u.item.as_str()).collect();
    let mut covering: HashSet<&str> = HashSet::new();
    let scan = crate::unsafereport::scan(toks, false);
    for &(i, kind, in_test) in &scan.sites {
        if in_test {
            continue;
        }
        let mut covers: Vec<&str> = Vec::new();
        if let Some(item) = enclosing_item(toks, i)
            && let Some(l) = listed.get(item.as_str())
        {
            covers.push(l);
        }
        // An outer attribute (`#[unsafe(export_name = ..)]`) is part of the item it
        // decorates, as Rust's grammar has it: that item covers it.
        if let Some(item) = attributed_item(toks, i)
            && let Some(l) = listed.get(item.as_str())
        {
            covers.push(l);
        }
        if kind == crate::unsafereport::Kind::Block
            && let Some(open) = (i + 1 < toks.len()).then_some(i + 1)
            && toks[open] == Tok::Punct('{')
            && let Some(close) = crate::unsafereport::matching(toks, open)
        {
            // A block names a free item (a `static`, a free `fn`); a method or an impl is
            // covered by its own name only.
            for t in &toks[open..=close] {
                if let Tok::Ident(x) = t
                    && let Some(l) = listed.get(x.as_str())
                    && !l.contains("::")
                    && !l.starts_with("impl ")
                {
                    covers.push(l);
                }
            }
        }
        if covers.is_empty() {
            let line = lexed.lines.get(i).copied().unwrap_or(0);
            errors.push(format!(
                "{rel}:{line}: unsafe not covered by the module's unsafe_left (U34: list its item, the fn or static it sits in or names, with paid_by)"
            ));
        }
        covering.extend(covers);
    }
    let names = item_names(toks);
    for u in &m.unsafe_left {
        if !names.contains(&u.item) {
            errors.push(format!(
                "[[module]] rust = \"{rel}\": unsafe_left item {} is not defined in the file",
                u.item
            ));
        } else if !covering.contains(u.item.as_str()) {
            errors.push(format!(
                "[[module]] rust = \"{rel}\": unsafe_left item {} holds no unsafe any more; drop it",
                u.item
            ));
        }
        if !milestones.contains(&u.paid_by) {
            errors.push(format!(
                "[[module]] rust = \"{rel}\": unsafe_left item {}: paid_by = \"{}\" is not an N row of docs/ROADMAP.md",
                u.item, u.paid_by
            ));
        }
    }
    errors
}

/// The files where the adapter macros are defined, with the macros whose bodies may write
/// `impl Adapter`; by LZ's path, which a native file is read as (`crate::lz_flat`: the
/// legacy tree's `sys/bsd/sys/queue.rs` is `sys/sys/queue.rs`).
const ADAPTER_MACROS: [(&str, &str); 2] = [
    ("sys/sys/queue.rs", "queue_adapter"),
    ("sys/sys/tree.rs", "tree_adapter"),
];

/// How many `impl .. Adapter for` (and renames `Adapter as`) the file `rel`, lexed as `toks`,
/// writes outside the bodies of `macro_rules! queue_adapter` and `macro_rules! tree_adapter`
/// in the files that define them, plus the `impl $t for` whose trait is a macro variable (any
/// `$name` but `$crate` in the trait path), which the rule cannot see through. `Adapter` is
/// the safe trait of sys/sys/queue.rs; its contract (`OFFSET` is the offset of the field
/// `entry` returns) is kept by those macros alone, so a hand-written impl is refused
/// (docs/ZERO_UNSAFE.md, decision 7). Raw identifiers count as the plain name
/// (`r#Adapter`). No other macro of the tree names a trait through a variable (none did when
/// the rule was written), so there is no allowlist beyond the two adapter macros.
pub(crate) fn adapter_impls(rel: &str, toks: &[Tok]) -> usize {
    let ident = |i: usize, s: &str| matches!(toks.get(i), Some(Tok::Ident(x)) if unraw(x) == s);
    let mut allowed = vec![false; toks.len()];
    for (file, mac) in ADAPTER_MACROS {
        if crate::lz_flat(rel) != file {
            continue;
        }
        for i in 0..toks.len() {
            if ident(i, "macro_rules")
                && toks.get(i + 1) == Some(&Tok::Punct('!'))
                && ident(i + 2, mac)
                && let Some(open) = (i + 3 < toks.len()).then_some(i + 3)
                && matches!(toks[open], Tok::Punct('{' | '(' | '['))
                && let Some(end) = closing(toks, open)
            {
                allowed[open..=end].iter_mut().for_each(|a| *a = true);
            }
        }
    }
    let mut n = 0;
    for i in 0..toks.len() {
        if allowed[i] {
            continue;
        }
        let renamed = ident(i, "Adapter") && ident(i + 1, "as");
        let hand_impl = ident(i, "impl")
            && impl_trait_path(&toks[i + 1..]).is_some_and(|path| {
                let last = path.iter().rev().find_map(|t| match t {
                    Tok::Ident(x) => Some(unraw(x)),
                    _ => None,
                });
                let via_var = path
                    .windows(2)
                    .any(|w| matches!(w, [Tok::Punct('$'), Tok::Ident(v)] if v != "crate"));
                last == Some("Adapter") || via_var
            });
        if renamed || hand_impl {
            n += 1;
        }
    }
    n
}

/// The file where `hal`'s safe `AbiPod` lives with the only code allowed to implement it:
/// `abi_pod!` (which checks the type at compile time), `abi_pod_primitive!` and the impl for
/// arrays (docs/ZERO_UNSAFE.md, decision 17).
const ABI_POD_FILES: [&str; 1] = ["sys/lib/sysdefs/base/pod.rs"];

/// How many hand-written impls of `hal`'s safe `AbiPod` the file `rel`, lexed as `toks`,
/// writes: an `impl .. AbiPod for` not preceded by `unsafe`, an `impl $t for` with the trait
/// in a macro variable (as [`adapter_impls`] refuses it), and any rename `AbiPod as`,
/// whatever path precedes it (`use hal::user::{AbiPod as P}` names the trait with no path
/// before it; the legacy trait of sys/machine/copy.rs is never renamed in the tree), anywhere
/// but in [`ABI_POD_FILES`]. The byte views of `hal::user::UserPtr` rest on every impl having
/// passed `abi_pod!`'s checks, so a hand-written one is refused. An `unsafe impl .. AbiPod`
/// is the legacy trait (the compiler refuses an `unsafe impl` of a safe trait), so it is not
/// counted. Raw identifiers count as the plain name.
pub(crate) fn abi_pod_impls(rel: &str, toks: &[Tok]) -> usize {
    if ABI_POD_FILES.contains(&rel) {
        return 0;
    }
    let ident = |i: usize, s: &str| matches!(toks.get(i), Some(Tok::Ident(x)) if unraw(x) == s);
    let mut n = 0;
    for i in 0..toks.len() {
        let renamed = ident(i, "AbiPod") && ident(i + 1, "as");
        let hand_impl = ident(i, "impl")
            && !(i > 0 && ident(i - 1, "unsafe"))
            && impl_trait_path(&toks[i + 1..]).is_some_and(|path| {
                let last = path.iter().rev().find_map(|t| match t {
                    Tok::Ident(x) => Some(unraw(x)),
                    _ => None,
                });
                let via_var = path
                    .windows(2)
                    .any(|w| matches!(w, [Tok::Punct('$'), Tok::Ident(v)] if v != "crate"));
                last == Some("AbiPod") || via_var
            });
        if renamed || hand_impl {
            n += 1;
        }
    }
    n
}

/// `hal`'s safe traits whose impls only a macro of `hal` writes, because an `unsafe` block of
/// `hal` trusts what the impl returns: the trait, the file that defines the macro, the macro,
/// and the legacy file that defines a trait of the same name of its own (whose impls are not
/// `hal`'s). `SlistAdapter` (N6.0): `OwnedSlist`'s raw tail rests on `link` and `link_mut`
/// naming the same field of the element, which `slist_adapter!` alone guarantees;
/// `sys/sys/queue.rs` has a `SlistAdapter` of its own (the `SLIST` adapters' blanket impl).
/// The legacy file is named by LZ's path (`crate::lz_flat`), the other by its native one.
const HAL_MACRO_TRAITS: [(&str, &str, &str, &str); 1] = [(
    "SlistAdapter",
    "sys/hal/ds/owned.rs",
    "slist_adapter",
    "sys/sys/queue.rs",
)];

/// The hand-written impls (`impl .. T for`) and renames (`T as`) of each trait of
/// [`HAL_MACRO_TRAITS`] that the file `rel`, lexed as `toks`, writes outside the body of the
/// trait's macro in the file that defines it; the traits with a count above 0. An impl through
/// a macro variable is [`adapter_impls`]'s refusal. Raw identifiers count as the plain name.
pub(crate) fn hal_macro_trait_impls(rel: &str, toks: &[Tok]) -> Vec<(&'static str, usize)> {
    let ident = |i: usize, s: &str| matches!(toks.get(i), Some(Tok::Ident(x)) if unraw(x) == s);
    let mut out = Vec::new();
    for (name, file, mac, legacy) in HAL_MACRO_TRAITS {
        // In the legacy file an unqualified name is its own trait; a path through `hal` or
        // `owned` is still hal's.
        let in_legacy = crate::lz_flat(rel) == legacy;
        let mut allowed = vec![false; toks.len()];
        if rel == file {
            for i in 0..toks.len() {
                if ident(i, "macro_rules")
                    && toks.get(i + 1) == Some(&Tok::Punct('!'))
                    && ident(i + 2, mac)
                    && let Some(open) = (i + 3 < toks.len()).then_some(i + 3)
                    && matches!(toks[open], Tok::Punct('{' | '(' | '['))
                    && let Some(end) = closing(toks, open)
                {
                    allowed[open..=end].iter_mut().for_each(|a| *a = true);
                }
            }
        }
        let mut n = 0;
        for i in 0..toks.len() {
            if allowed[i] {
                continue;
            }
            let renamed = ident(i, name) && ident(i + 1, "as");
            let hand_impl = ident(i, "impl")
                && impl_trait_path(&toks[i + 1..]).is_some_and(|path| {
                    let names_hal = path
                        .iter()
                        .any(|t| matches!(t, Tok::Ident(x) if matches!(unraw(x), "hal" | "owned")));
                    path.iter().rev().find_map(|t| match t {
                        Tok::Ident(x) => Some(unraw(x)),
                        _ => None,
                    }) == Some(name)
                        && (!in_legacy || names_hal)
                });
            let renamed = renamed && !in_legacy;
            if renamed || hand_impl {
                n += 1;
            }
        }
        if n > 0 {
            out.push((name, n));
        }
    }
    out
}

/// An identifier without its `r#`: `r#Adapter` names `Adapter`.
fn unraw(x: &str) -> &str {
    x.strip_prefix("r#").unwrap_or(x)
}

/// After `impl`: the tokens of the trait path (at angle depth 0, generic arguments left out)
/// up to `for`, past the impl's own `<..>`; `None` for an inherent impl (no `for` before the
/// body or a `where`). The `>` of a `->` is not a closing angle bracket.
fn impl_trait_path(after: &[Tok]) -> Option<Vec<&Tok>> {
    let mut depth = 0usize;
    let mut path = Vec::new();
    let mut prev: Option<&Tok> = None;
    for t in after {
        match t {
            Tok::Punct('<') => depth += 1,
            Tok::Punct('>') if prev != Some(&Tok::Punct('-')) => {
                depth = depth.saturating_sub(1);
            }
            Tok::Ident(x) if depth == 0 && x == "for" => return Some(path),
            Tok::Ident(x) if depth == 0 && x == "where" => return None,
            Tok::Punct('{' | ';') if depth == 0 => return None,
            _ if depth == 0 => path.push(t),
            _ => {}
        }
        prev = Some(t);
    }
    None
}

/// The index of the bracket that closes the one at `open`.
fn closing(toks: &[Tok], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, t) in toks.iter().enumerate().skip(open) {
        match t {
            Tok::Punct('(' | '[' | '{') => depth += 1,
            Tok::Punct(')' | ']' | '}') => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

// --- lz status ---------------------------------------------------------------------------

/// Each path `lineage.toml` names, with its status: `inherited`, `adapted` or `redesigned`
/// for a `[[module]]`, `extra` for an `[[extra]]` (`cargo xtask unsafe-report --json`).
pub(crate) fn lineage_statuses(root: &Path) -> Result<BTreeMap<String, &'static str>> {
    let lineage = load_lineage(root)?;
    let mut out: BTreeMap<String, &'static str> = lineage
        .modules
        .iter()
        .map(|m| (m.rust.clone(), status_name(m.status)))
        .collect();
    for e in &lineage.extras {
        out.insert(e.rust.clone(), "extra");
    }
    Ok(out)
}

/// The word `lineage.toml` writes for `s`.
fn status_name(s: Status) -> &'static str {
    match s {
        Status::Inherited => "inherited",
        Status::Adapted => "adapted",
        Status::Redesigned => "redesigned",
    }
}

/// The `lz status` table: per subsystem, the modules by status, those outside the core, and
/// the `forbid` ones among those (docs/ZERO_UNSAFE.md, section 5: a row's progress is its
/// non-core modules made `forbid`). Returns the Markdown, the totals (inherited, adapted,
/// redesigned, non-core, forbid) and how many modules the core and the frozen tree hold
/// (`sys/frozen/`, the row `frozen`: in no crate, so neither core nor to be made `forbid`).
fn status_table(
    root: &Path,
    modules: &[Module],
    core: &crate::unsafereport::CoreList,
    forbid: &HashSet<&str>,
) -> (String, [usize; 5], [usize; 2]) {
    let mut table: BTreeMap<String, [usize; 5]> = BTreeMap::new();
    let [mut core_modules, mut frozen_modules] = [0usize; 2];
    for m in modules {
        let row = table
            .entry(crate::unsafereport::subsystem(root, &m.rust))
            .or_default();
        match m.status {
            Status::Inherited => row[0] += 1,
            Status::Adapted => row[1] += 1,
            Status::Redesigned => row[2] += 1,
        }
        if crate::unsafereport::is_frozen(&m.rust) {
            frozen_modules += 1;
        } else if core.contains(&m.rust) {
            core_modules += 1;
        } else {
            row[3] += 1;
            row[4] += usize::from(forbid.contains(m.rust.as_str()));
        }
    }
    let mut md = String::from(
        "| Subsystem | inherited | adapted | redesigned | total | non-core | forbid |\n\
         |---|---:|---:|---:|---:|---:|---:|\n",
    );
    let mut t = [0usize; 5];
    for (sub, [i, a, r, n, f]) in &table {
        md.push_str(&format!(
            "| {sub} | {i} | {a} | {r} | {} | {n} | {f} |\n",
            i + a + r
        ));
        for (sum, x) in t.iter_mut().zip([i, a, r, n, f]) {
            *sum += x;
        }
    }
    let [ti, ta, tr, tn, tf] = t;
    md.push_str(&format!(
        "| **total** | {ti} | {ta} | {tr} | {} | {tn} | {tf} |\n",
        ti + ta + tr
    ));
    (md, t, [core_modules, frozen_modules])
}

/// `cargo xtask lz status [--write]`.
pub(crate) fn status(root: &Path, write: bool) -> Result<()> {
    let lineage = load_lineage(root)?;
    let pin = commit_line(root, LZ_PINNED)?;
    let measured = crate::unsafereport::measure(root)?;
    let forbid: HashSet<&str> = measured
        .files
        .iter()
        .filter(|f| f.forbid)
        .map(|f| f.rel.as_str())
        .collect();
    let (md, [_, _, _, non_core, forbid_n], [core_modules, frozen_modules]) =
        status_table(root, &lineage.modules, &measured.core, &forbid);
    let core_line = format!(
        "Core (`unsafe-core.toml`): {core_modules} modules, {} `unsafe`, budget {}.\n",
        measured.groups.core,
        measured.core_budget()
    );
    let rows: usize = lineage.modules.iter().map(|m| m.fns.len()).sum();
    let head = format!(
        "_Generated by `cargo xtask lz status --write` against LandingZone {}: {} modules \
         ({forbid_n} `forbid` of {non_core} non-core, {core_modules} core, {frozen_modules} \
         frozen), {rows} function \
         rows, {} extras, {} dropped._\n\n",
        short(&pin),
        lineage.modules.len(),
        lineage.extras.len(),
        lineage.dropped.len()
    );
    println!("LandingZone @ {}", short(&pin));
    print!("{md}\n{core_line}");
    println!(
        "{}",
        crate::bridges::summary(&crate::bridges::load_bridges(root)?)
    );
    if write {
        for doc_rel in TABLE_DOCS {
            let path = root.join(doc_rel);
            let doc = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let (Some(b), Some(e)) = (doc.find(TABLE_BEGIN), doc.find(TABLE_END)) else {
                return Err(
                    format!("{doc_rel}: markers {TABLE_BEGIN} / {TABLE_END} not found").into(),
                );
            };
            if e < b {
                return Err(format!("{doc_rel}: {TABLE_END} appears before {TABLE_BEGIN}").into());
            }
            // The README gets the table and the core's line; docs/STATUS.md (under 30 lines)
            // only the summary line.
            let body = if doc_rel == "README.md" {
                format!("{head}{md}\n{core_line}")
            } else {
                format!("{}\n", head.trim_end())
            };
            let new = format!("{}{TABLE_BEGIN}\n{body}{}", &doc[..b], &doc[e..]);
            fs::write(&path, new).map_err(|e| format!("{}: {e}", path.display()))?;
            println!("wrote {doc_rel}");
        }
    }
    Ok(())
}

// --- lz drift ----------------------------------------------------------------------------

/// What `lz drift` reports about one LZ commit after the pin.
struct Pending {
    hash: String,
    subject: String,
    files: Vec<String>,
    security: bool,
}

/// `cargo xtask lz drift [--fetch] [--security] [--functions] [--strict]`.
/// Whether the LZ commit `commit` is the pin or one of its ancestors, so its record is
/// history (`git merge-base --is-ancestor`; an unknown commit is not).
fn at_or_before_pin(lz: &Lz, commit: &str) -> bool {
    git(&lz.repo, &["merge-base", "--is-ancestor", commit, &lz.pin]).is_ok()
}

/// What is wrong with a record's `frozen` flag: only an `applied` record carries it, and it
/// names at least one module of the frozen amd64 tree (`FROZEN_PREFIXES`).
fn frozen_problems(r: &Record) -> Vec<String> {
    let mut problems = Vec::new();
    if !r.frozen {
        return problems;
    }
    if r.status != SyncStatus::Applied {
        problems.push(format!(
            "`frozen` is only for applied records, not {:?}",
            r.status
        ));
    }
    if !r.modules.iter().any(|m| {
        let lz = crate::lz_flat(m);
        crate::unsafereport::is_frozen(m) || FROZEN_PREFIXES.iter().any(|p| lz.starts_with(p))
    }) {
        problems.push("`frozen` names no module of the frozen amd64 tree".to_string());
    }
    problems
}

pub(crate) fn drift(
    root: &Path,
    fetch: bool,
    security: bool,
    functions: bool,
    strict: bool,
) -> Result<()> {
    let lineage = load_lineage(root)?;
    let sync = load_sync(root)?;
    let lz = open_lz(root)?;
    if fetch {
        git(&lz.repo, &["fetch", "-q", "origin"])?;
    }
    let tip = git(&lz.repo, &["rev-parse", "--verify", "-q", "origin/main"])
        .map_err(|_| format!("{LZ_DIR}: no origin/main; run with --fetch"))?;
    let log = git(
        &lz.repo,
        &[
            "log",
            "--format=%H%x09%s",
            "--reverse",
            &format!("{}..{tip}", lz.pin),
        ],
    )?;
    let mut by_lz: HashMap<&str, Vec<&str>> = HashMap::new();
    for m in &lineage.modules {
        for l in &m.lz {
            by_lz.entry(l.as_str()).or_default().push(m.rust.as_str());
        }
    }
    let dropped: HashSet<&str> = lineage.dropped.iter().map(|d| d.lz.as_str()).collect();
    // A record names a module by its native path or, for the legacy tree and the boot loaders
    // (`sys/bsd/`, `sys/boot/`), by LZ's (`crate::lz_flat`).
    let known: HashSet<String> = lineage
        .modules
        .iter()
        .flat_map(|m| [m.rust.clone(), crate::lz_flat(&m.rust)])
        .collect();
    let mut errors = 0usize;
    for r in &sync.commits {
        if !is_hex12(&r.lz) {
            println!(
                "error: {SYNC_FILE}: lz = \"{}\" ({}) is not a 12-hex commit",
                r.lz, r.subject
            );
            errors += 1;
        }
        for m in &r.modules {
            // A record the pin has passed is history: its `modules` named what the commit
            // touched then, and a module deleted since (its file moved into the kernel crate)
            // is no longer in lineage.toml. Only a record after the pin must name live ones.
            if !known.contains(m.as_str()) && !at_or_before_pin(&lz, &r.lz) {
                println!(
                    "error: {SYNC_FILE}: {} ({}): module {m} is not in {LINEAGE_FILE}",
                    r.lz, r.subject
                );
                errors += 1;
            }
        }
        match r.status {
            SyncStatus::Applied if r.emibsd.is_empty() => {
                println!("error: {SYNC_FILE}: {}: applied without `emibsd`", r.lz);
                errors += 1;
            }
            SyncStatus::Applied => {
                if git(
                    root,
                    &["cat-file", "-e", &format!("{}^{{commit}}", r.emibsd)],
                )
                .is_err()
                {
                    println!(
                        "error: {SYNC_FILE}: {}: emibsd commit {} not found",
                        r.lz, r.emibsd
                    );
                    errors += 1;
                }
                if !matches!(
                    r.method.as_str(),
                    "cherry-pick" | "cherry-pick-conflicts" | "reimplemented"
                ) {
                    println!(
                        "error: {SYNC_FILE}: {}: applied records need `method` = cherry-pick | cherry-pick-conflicts | reimplemented",
                        r.lz
                    );
                    errors += 1;
                }
            }
            SyncStatus::NotApplicable
            | SyncStatus::CoveredByRedesign
            | SyncStatus::DeferredToN10
                if r.reason.trim().is_empty() =>
            {
                println!(
                    "error: {SYNC_FILE}: {}: `reason` is required for {:?}",
                    r.lz, r.status
                );
                errors += 1;
            }
            _ => {}
        }
        for problem in frozen_problems(r) {
            println!("error: {SYNC_FILE}: {}: {problem}", r.lz);
            errors += 1;
        }
        if r.security && r.status == SyncStatus::NotApplicable && r.reason.trim().is_empty() {
            println!(
                "error: {SYNC_FILE}: {}: a security fix is never not-applicable without a reason",
                r.lz
            );
            errors += 1;
        }
    }
    let mut pending: Vec<Pending> = Vec::new();
    let mut triaged = 0usize;
    for line in log.lines().filter(|l| !l.is_empty()) {
        let (hash, subject) = line.split_once('\t').unwrap_or((line, ""));
        if sync.commits.iter().any(|r| hash.starts_with(&r.lz)) {
            triaged += 1;
            continue;
        }
        let files: Vec<String> = git(&lz.repo, &["show", "--format=", "--name-only", hash])?
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        let body = git(&lz.repo, &["show", "-s", "--format=%s%n%b", hash])?.to_lowercase();
        let sec = SECURITY_WORDS.iter().any(|w| body.contains(w));
        pending.push(Pending {
            hash: hash.to_string(),
            subject: subject.to_string(),
            files,
            security: sec,
        });
    }
    if security {
        pending.sort_by_key(|p| !p.security);
    }
    for p in &pending {
        let flag = if p.security { " (security)" } else { "" };
        println!("{} {}{flag}", short(&p.hash), p.subject);
        for f in &p.files {
            let where_ = match by_lz.get(f.as_str()) {
                Some(mods) => mods.join(", "),
                None if dropped.contains(f.as_str()) => "(dropped here)".to_string(),
                None if f.starts_with("sys/") && f.ends_with(".rs") => {
                    "(new in LZ: add an inherited module)".to_string()
                }
                None => "(not a module)".to_string(),
            };
            println!("    {f} -> {where_}");
            if functions && by_lz.contains_key(f.as_str()) {
                for line in touched_items(&lz, &p.hash, f, &lineage, &by_lz, root)? {
                    println!("        {line}");
                }
            }
        }
    }
    let mut methods: Vec<String> = ["cherry-pick", "cherry-pick-conflicts", "reimplemented"]
        .iter()
        .map(|m| {
            format!(
                "{m} {}",
                sync.commits.iter().filter(|r| r.method == *m).count()
            )
        })
        .collect();
    let deferred = sync
        .commits
        .iter()
        .filter(|r| r.status == SyncStatus::DeferredToN10)
        .count();
    if deferred > 0 {
        methods.push(format!("deferred-to-N10 {deferred}"));
    }
    println!(
        "lz drift: {} commit(s) after pin {} on {}: {triaged} triaged ({}), {} open, {errors} record error(s)",
        triaged + pending.len(),
        short(&lz.pin),
        short(&tip),
        methods.join(", "),
        pending.len()
    );
    if strict && (!pending.is_empty() || errors > 0) {
        Err(format!(
            "{} LZ commit(s) without a record in {SYNC_FILE}",
            pending.len()
        )
        .into())
    } else if errors > 0 {
        Err(format!("{errors} record error(s) in {SYNC_FILE}").into())
    } else {
        Ok(())
    }
}

/// The LZ items a commit's diff of `file` touches, mapped to the native items that own them.
fn touched_items(
    lz: &Lz,
    hash: &str,
    file: &str,
    lineage: &Lineage,
    by_lz: &HashMap<&str, Vec<&str>>,
    root: &Path,
) -> Result<Vec<String>> {
    let diff = git_raw(&lz.repo, &["show", "--format=", "-U0", hash, "--", file])?;
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for l in diff.lines().filter(|l| l.starts_with("@@")) {
        let Some(plus) = l.split_whitespace().find(|w| w.starts_with('+')) else {
            continue;
        };
        let (start, len) = plus[1..]
            .split_once(',')
            .map_or((plus[1..].to_string(), "1".to_string()), |(a, b)| {
                (a.to_string(), b.to_string())
            });
        let (start, len): (usize, usize) = (start.parse().unwrap_or(0), len.parse().unwrap_or(1));
        ranges.push((start, start + len.max(1) - 1));
    }
    let after = match git_raw(&lz.repo, &["show", &format!("{hash}:{file}")]) {
        Ok(t) => t,
        Err(_) => return Ok(vec!["(deleted in LZ)".to_string()]),
    };
    let mut out = Vec::new();
    for it in items(&after) {
        if !ranges.iter().any(|(a, b)| *a <= it.end && *b >= it.start) {
            continue;
        }
        let targets = resolve_lz_item(file, &it.name, lineage, by_lz, root);
        out.push(format!("{}  ->  {}", it.name, targets.join(", ")));
    }
    if out.is_empty() {
        out.push("(no item touched: comments, docs or structure)".to_string());
    }
    Ok(out)
}

/// Where an LZ item's code lives now: the rows first, then the by-name default.
fn resolve_lz_item(
    file: &str,
    item: &str,
    lineage: &Lineage,
    by_lz: &HashMap<&str, Vec<&str>>,
    root: &Path,
) -> Vec<String> {
    let key = format!("{file}::{item}");
    let mut out = Vec::new();
    for m in &lineage.modules {
        for row in m.fns.iter().filter(|r| r.lz == key) {
            if row.kind == Kind::Dropped {
                out.push(format!("- (dropped: {})", row.reason));
            }
            for t in &row.native {
                out.push(if t.starts_with("sys/") {
                    format!("{t} ({:?})", row.kind).to_lowercase()
                } else {
                    format!("{}::{t} ({:?})", m.rust, row.kind).to_lowercase()
                });
            }
        }
    }
    if !out.is_empty() {
        return out;
    }
    for rust in by_lz.get(file).map(|v| v.as_slice()).unwrap_or(&[]) {
        let text = fs::read_to_string(root.join(rust)).unwrap_or_default();
        if items(&text).iter().any(|it| it.name == item) {
            out.push(format!("{rust}::{item} (by name)"));
        }
    }
    if out.is_empty() {
        out.push("(not found in native: new in LZ, or missing a row)".to_string());
    }
    out
}

// --- lz trace ----------------------------------------------------------------------------

/// `cargo xtask lz trace <lz path>:<item>` | `--rust <path>:<item>` | `--c <c path>:<item>`.
/// `cargo xtask lz patch <commit>`: the LZ commit's `git format-patch` mail on stdout, with the
/// paths of its file headers (`diff --git`, `---`, `+++`, `rename`/`copy from`/`to`) in this
/// tree's layout (`crate::native_of_lz`: the legacy tree's `sys/bsd/`, the loaders'
/// `sys/boot/`, the frozen tree's `sys/frozen/`), so `cargo xtask lz patch <hash> | git am -3` applies it where the files are
/// (docs/SYNC.md). The message and the hunks are LZ's, untouched.
pub(crate) fn patch(root: &Path, commit: &str) -> Result<()> {
    let lz = open_lz(root)?;
    let mail = git_raw(&lz.repo, &["format-patch", "-1", "--stdout", commit])?;
    print!("{}", native_patch(&mail, &crate::in_tree(root)));
    Ok(())
}

/// [`patch`]'s rewrite: only the header lines of each file's diff (from its `diff --git` line
/// to its first `@@` hunk or `GIT binary patch`) are touched, so a hunk line that happens to
/// read `--- a/...` stays as it is.
fn native_patch(mail: &str, is_file: &dyn Fn(&str) -> bool) -> String {
    let mut out = String::with_capacity(mail.len() + mail.len() / 16);
    let mut in_header = false;
    for line in mail.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        if let Some(paths) = body.strip_prefix("diff --git a/") {
            in_header = true;
            let rewritten = paths.split_once(" b/").map_or_else(
                || body.to_string(),
                |(a, b)| {
                    format!(
                        "diff --git a/{} b/{}",
                        crate::native_of_lz(a, is_file),
                        crate::native_of_lz(b, is_file)
                    )
                },
            );
            out.push_str(&rewritten);
            out.push_str(nl);
            continue;
        }
        if in_header && (body.starts_with("@@") || body.starts_with("GIT binary patch")) {
            in_header = false;
        }
        let mut done = false;
        if in_header {
            for prefix in [
                "--- a/",
                "+++ b/",
                "rename from ",
                "rename to ",
                "copy from ",
                "copy to ",
            ] {
                if let Some(p) = body.strip_prefix(prefix) {
                    out.push_str(prefix);
                    out.push_str(&crate::native_of_lz(p, is_file));
                    out.push_str(nl);
                    done = true;
                    break;
                }
            }
        }
        if !done {
            out.push_str(line);
        }
    }
    out
}

pub(crate) fn trace(root: &Path, args: &[&str]) -> Result<()> {
    let lineage = load_lineage(root)?;
    let lz = open_lz(root)?;
    let mut by_lz: HashMap<&str, Vec<&str>> = HashMap::new();
    for m in &lineage.modules {
        for l in &m.lz {
            by_lz.entry(l.as_str()).or_default().push(m.rust.as_str());
        }
    }
    let split = |s: &str| -> Result<(String, String)> {
        // A path has no `:`, so it ends at the first one and the item may be `Type::method`.
        s.split_once(':')
            .filter(|(_, i)| !i.is_empty())
            .map(|(f, i)| (f.to_string(), i.to_string()))
            .ok_or_else(|| format!("expected <path>:<item>, got `{s}`").into())
    };
    match args {
        ["--rust", spec] => {
            let (file, item) = split(spec)?;
            // The native path, or LZ's for a module of the legacy tree or a boot loader
            // (`sys/kern/x.rs` for `sys/bsd/kern/x.rs`, `crate::lz_flat`).
            let Some(m) = lineage.modules.iter().find(|m| m.rust == file).or_else(|| {
                lineage.modules.iter().find(|m| {
                    let flat = crate::lz_flat(&m.rust);
                    flat != m.rust && flat == file
                })
            }) else {
                return Err(format!("{file}: not a module of {LINEAGE_FILE}").into());
            };
            let file = m.rust.clone();
            let mut found = false;
            for row in m.fns.iter().filter(|r| {
                r.native.iter().any(|t| *t == item || t.ends_with(&format!("::{item}")))
            }) {
                println!("{file}::{item}  <-  {} ({:?})", row.lz, row.kind);
                found = true;
            }
            if !found {
                for l in &m.lz {
                    let text = lz.show(l).unwrap_or_default();
                    if items(&text).iter().any(|it| it.name == item) {
                        println!("{file}::{item}  <-  {l}::{item} (by name)");
                        found = true;
                    }
                }
            }
            if !found {
                println!("{file}::{item}: no LZ origin found (native code, or not an item)");
            }
            if !m.notes.is_empty() {
                println!("    notes: {}", m.notes);
            }
            for l in &m.lz {
                for up in lz.show(l).unwrap_or_default().lines().filter(|x| x.starts_with("//! Upstream:")) {
                    println!("    {l}: {up}");
                }
            }
            Ok(())
        }
        ["--c", spec] => {
            let (cpath, item) = split(spec)?;
            let hits = git(
                &lz.repo,
                &["grep", "-l", &format!("Upstream: {cpath} @"), &lz.pin, "--", "sys"],
            )
            .unwrap_or_default();
            let files: Vec<String> = hits
                .lines()
                .filter_map(|l| l.split_once(':').map(|(_, p)| p.to_string()))
                .collect();
            // A file written from the C that LZ never ported: an `[[extra]]` naming it in
            // `upstream`, its item found by name.
            let written: Vec<&Extra> = lineage
                .extras
                .iter()
                .filter(|x| x.upstream.iter().any(|u| u == &cpath))
                .collect();
            for x in &written {
                let text = fs::read_to_string(root.join(&x.rust)).unwrap_or_default();
                if items(&text).iter().any(|it| it.name == item) {
                    println!("{cpath}:{item}  ->  {}::{item} (written from the C, [[extra]])", x.rust);
                } else {
                    println!(
                        "{cpath}:{item}  ->  {} (written from the C, [[extra]]; no item of that name)",
                        x.rust
                    );
                }
            }
            if files.is_empty() && !written.is_empty() {
                return Ok(());
            }
            if files.is_empty() {
                return Err(format!("{cpath}: no LZ file names it in an Upstream: line at the pin").into());
            }
            for f in files {
                for t in resolve_lz_item(&f, &item, &lineage, &by_lz, root) {
                    println!("{cpath}:{item}  ->  {f}::{item}  ->  {t}");
                }
            }
            Ok(())
        }
        [spec] => {
            let (file, item) = split(spec)?;
            if !by_lz.contains_key(file.as_str()) {
                return Err(format!("{file}: no module derives from it ({LINEAGE_FILE})").into());
            }
            for t in resolve_lz_item(&file, &item, &lineage, &by_lz, root) {
                println!("{file}::{item}  ->  {t}");
            }
            Ok(())
        }
        _ => Err("usage: cargo xtask lz trace <lz path>:<item> | --rust <path>:<item> | --c <c path>:<item>".into()),
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    fn record(lz: &str, status: SyncStatus, modules: &[&str]) -> Record {
        Record {
            lz: lz.to_string(),
            subject: String::new(),
            modules: modules.iter().map(|m| m.to_string()).collect(),
            status,
            emibsd: String::new(),
            reason: String::new(),
            security: false,
            method: String::new(),
            frozen: false,
        }
    }

    #[test]
    fn the_deferred_status_and_the_frozen_flag_parse() {
        let text = r#"
            [meta]
            lz = "0123456789abcdef0123456789abcdef01234567"
            [[commit]]
            lz = "aaaaaaaaaaaa"
            status = "deferred-to-N10"
            reason = "amd64 only"
            [[commit]]
            lz = "bbbbbbbbbbbb"
            status = "applied"
            emibsd = "cccccccccccc"
            method = "cherry-pick"
            modules = ["sys/arch/amd64/amd64/x.rs"]
            frozen = true
        "#;
        let sync: Sync = toml::from_str(text).expect("parses");
        assert_eq!(sync.commits[0].status, SyncStatus::DeferredToN10);
        assert!(sync.commits[1].frozen);
        assert!(frozen_problems(&sync.commits[1]).is_empty());
    }

    #[test]
    fn an_unknown_key_in_a_record_is_refused() {
        let text = r#"
            [meta]
            lz = "0123456789abcdef0123456789abcdef01234567"
            [[commit]]
            lz = "aaaaaaaaaaaa"
            status = "applied"
            frozn = true
        "#;
        assert!(toml::from_str::<Sync>(text).is_err());
    }

    #[test]
    fn frozen_needs_an_applied_record_and_a_frozen_module() {
        let mut r = record("aaaaaaaaaaaa", SyncStatus::Applied, &["sys/kernel/x.rs"]);
        r.frozen = true;
        assert_eq!(frozen_problems(&r).len(), 1);
        r.modules.push("sys/hal/arch/amd64/y.rs".to_string());
        assert!(frozen_problems(&r).is_empty());
        r.modules = vec!["sys/frozen/dev/pci/pciide.rs".to_string()];
        assert!(frozen_problems(&r).is_empty());
        r.modules = vec!["sys/bsd/dev/pci/pciidereg.rs".to_string()];
        assert_eq!(frozen_problems(&r).len(), 1);
        r.modules = vec!["sys/hal/arch/amd64/y.rs".to_string()];
        r.status = SyncStatus::DeferredToN10;
        assert_eq!(frozen_problems(&r).len(), 1);
    }

    #[test]
    fn a_patch_takes_the_native_paths_in_its_headers_only() {
        let mail = "From 0123 Mon Sep 17 00:00:00 2001\n\
                    Subject: [PATCH] kern: x\n\
                    \n\
                    \x20sys/kern/a.rs | 2 +-\n\
                    \n\
                    diff --git a/sys/kern/a.rs b/sys/kern/a.rs\n\
                    index 1..2 100644\n\
                    --- a/sys/kern/a.rs\n\
                    +++ b/sys/kern/a.rs\n\
                    @@ -1,2 +1,2 @@\n\
                    --- a/sys/kern/not_a_header.rs\n\
                    +x\n\
                    diff --git a/sys/lib/libsa/old.rs b/sys/arch/arm64/stand/efiboot/new.rs\n\
                    similarity index 90%\n\
                    rename from sys/lib/libsa/old.rs\n\
                    rename to sys/arch/arm64/stand/efiboot/new.rs\n\
                    diff --git a/sys/dev/ic/dc.rs b/sys/dev/ic/dc.rs\n\
                    --- a/sys/dev/ic/dc.rs\n\
                    +++ b/sys/dev/ic/dc.rs\n\
                    @@ -1 +1 @@\n\
                    diff --git a/justfile b/justfile\n\
                    --- a/justfile\n\
                    +++ b/justfile\n\
                    @@ -1 +1 @@\n\
                    -a\n\
                    +b";
        let want = "From 0123 Mon Sep 17 00:00:00 2001\n\
                    Subject: [PATCH] kern: x\n\
                    \n\
                    \x20sys/kern/a.rs | 2 +-\n\
                    \n\
                    diff --git a/sys/bsd/kern/a.rs b/sys/bsd/kern/a.rs\n\
                    index 1..2 100644\n\
                    --- a/sys/bsd/kern/a.rs\n\
                    +++ b/sys/bsd/kern/a.rs\n\
                    @@ -1,2 +1,2 @@\n\
                    --- a/sys/kern/not_a_header.rs\n\
                    +x\n\
                    diff --git a/sys/boot/libsa/old.rs b/sys/boot/arm64/new.rs\n\
                    similarity index 90%\n\
                    rename from sys/boot/libsa/old.rs\n\
                    rename to sys/boot/arm64/new.rs\n\
                    diff --git a/sys/frozen/dev/ic/dc.rs b/sys/frozen/dev/ic/dc.rs\n\
                    --- a/sys/frozen/dev/ic/dc.rs\n\
                    +++ b/sys/frozen/dev/ic/dc.rs\n\
                    @@ -1 +1 @@\n\
                    diff --git a/justfile b/justfile\n\
                    --- a/justfile\n\
                    +++ b/justfile\n\
                    @@ -1 +1 @@\n\
                    -a\n\
                    +b";
        let is_file = |rel: &str| rel == "sys/frozen/dev/ic/dc.rs";
        assert_eq!(native_patch(mail, &is_file), want);
    }

    #[test]
    fn lz_home_maps_the_moved_trees_back() {
        assert_eq!(
            lz_home("sys/hal/arch/amd64/amd64/pmap.rs"),
            "sys/arch/amd64/amd64/pmap.rs"
        );
        assert_eq!(lz_home("sys/kernel/crypto/sha2.rs"), "sys/crypto/sha2.rs");
        assert_eq!(lz_home("sys/lib/crypto/hash/sha2.rs"), "sys/crypto/sha2.rs");
        assert_eq!(
            lz_home("sys/lib/crypto/dh/curve25519.rs"),
            "sys/crypto/curve25519.rs"
        );
        assert_eq!(
            lz_home("sys/kernel/dev/acpi/acpireg.rs"),
            "sys/dev/acpi/acpireg.rs"
        );
        assert_eq!(lz_home("sys/abi/sys/errno.rs"), "sys/sys/errno.rs");
        assert_eq!(lz_home("sys/hal/machine/mod.rs"), "sys/machine/mod.rs");
        assert_eq!(lz_home("sys/lib/sysdefs/base/types.rs"), "sys/sys/types.rs");
        assert_eq!(lz_home("sys/kern/kern_sched.rs"), "sys/kern/kern_sched.rs");
        assert_eq!(
            lz_home("sys/bsd/kern/kern_sched.rs"),
            "sys/kern/kern_sched.rs"
        );
        assert_eq!(
            lz_home("sys/frozen/dev/pci/pciide.rs"),
            "sys/dev/pci/pciide.rs"
        );
        assert_eq!(lz_home("sys/bsd/stand/bootarg.rs"), "sys/stand/bootarg.rs");
        assert_eq!(lz_home("sys/boot/libsa/open.rs"), "sys/lib/libsa/open.rs");
        assert_eq!(
            lz_home("sys/boot/arm64/fdt.rs"),
            "sys/arch/arm64/stand/efiboot/fdt.rs"
        );
    }

    #[test]
    fn synced_commits_take_the_newest_applied_record_per_module() {
        let history: Vec<String> = ["aaaaaaaaaaaa1", "bbbbbbbbbbbb2", "cccccccccccc3"]
            .iter()
            .map(|h| h.to_string())
            .collect();
        let records = [
            record(
                "bbbbbbbbbbbb",
                SyncStatus::Applied,
                &["sys/x.rs", "sys/y.rs"],
            ),
            record(
                "aaaaaaaaaaaa",
                SyncStatus::Applied,
                &["sys/y.rs", "sys/z.rs"],
            ),
            record("cccccccccccc", SyncStatus::NotApplicable, &["sys/x.rs"]),
            record("dddddddddddd", SyncStatus::Applied, &["sys/w.rs"]),
            record("not-a-hash", SyncStatus::Applied, &["sys/v.rs"]),
        ];
        let synced = synced_commits(&records, &history);
        // The newest applied record wins, whatever the order of the file.
        assert_eq!(
            synced.get("sys/x.rs").map(String::as_str),
            Some("bbbbbbbbbbbb2")
        );
        assert_eq!(
            synced.get("sys/y.rs").map(String::as_str),
            Some("bbbbbbbbbbbb2")
        );
        assert_eq!(
            synced.get("sys/z.rs").map(String::as_str),
            Some("aaaaaaaaaaaa1")
        );
        // A not-applicable record, a commit outside the history and a bad hash name nothing.
        assert_eq!(synced.get("sys/w.rs"), None);
        assert_eq!(synced.get("sys/v.rs"), None);
        assert_eq!(synced.len(), 3);
    }

    #[test]
    fn strips_only_the_ident_lines() {
        let src = "/*\t$OpenBSD: a.c,v 1.1 2020/01/01 00:00:00 x Exp $\t*/\n/* <LICENSES> */\n/*\n * Copyright\n */\n";
        assert_eq!(
            strip_ident_lines(src),
            "/* <LICENSES> */\n/*\n * Copyright\n */\n"
        );
    }

    #[test]
    fn strips_the_blank_line_a_dropped_ident_leaves_behind() {
        // At the top of a file without a licence block: the blank line under the ident goes.
        let top = "/*\t$OpenBSD: a.h,v 1.1 x $\t*/\n\npub const A: u32 = 1;\n";
        assert_eq!(strip_ident_lines(top), "pub const A: u32 = 1;\n");
        // Between two blank lines (a second header merged in): one blank line stays.
        let mid = "a\n\n/*\t$OpenBSD: _types.h,v 1.10 x $\t*/\n\nb\n";
        assert_eq!(strip_ident_lines(mid), "a\n\nb\n");
        // Right after code: the blank line under it is real separation and stays.
        let after_code = "a\n/*\t$NetBSD: b.h,v 1.2 x $\t*/\n\nb\n";
        assert_eq!(strip_ident_lines(after_code), "a\n\nb\n");
        // The native side, already without the ident, is unchanged.
        assert_eq!(strip_ident_lines("a\n\nb\n"), "a\n\nb\n");
    }

    #[test]
    fn row_paths_split_at_the_file() {
        assert_eq!(
            split_rs_item("sys/crypto/sha2.rs::Sha2Ctx::default"),
            Some(("sys/crypto/sha2.rs".into(), "Sha2Ctx::default".into()))
        );
        assert_eq!(
            split_rs_item("sys/kern/kern_sched.rs::sched_choosecpu"),
            Some(("sys/kern/kern_sched.rs".into(), "sched_choosecpu".into()))
        );
        assert_eq!(split_rs_item("Type::method"), None);
        assert_eq!(split_rs_item("sys/a.rs::"), None);
    }

    #[test]
    fn items_find_free_functions_methods_and_types() {
        let src = "pub struct Proc {\n    x: u32,\n}\n\nimpl Proc {\n    pub fn fork_thread(&self) {}\n    fn helper() -> u32 { 1 }\n}\n\nimpl fmt::Display for Proc {\n    fn fmt(&self) {}\n}\n\npub(crate) unsafe fn fork1() {\n    let s = \"{ not a brace }\";\n}\n\npub const MAXCOMLEN: usize = 16;\nmacro_rules! kassert { () => {} }\n\n#[cfg(test)]\nmod tests {\n    fn not_an_item() {}\n}\n";
        let names: Vec<String> = items(src).into_iter().map(|i| i.name).collect();
        assert_eq!(
            names,
            vec![
                "Proc",
                "Proc::fork_thread",
                "Proc::helper",
                "Proc::fmt",
                "fork1",
                "MAXCOMLEN",
                "kassert",
            ]
        );
    }

    #[test]
    fn items_have_line_spans() {
        let src = "fn a() {\n    1\n}\n\nfn b() {\n    2\n}\n";
        let found = items(src);
        assert_eq!((found[0].start, found[0].end), (1, 3));
        assert_eq!((found[1].start, found[1].end), (5, 7));
    }

    #[test]
    fn impl_type_handles_generics_and_paths() {
        assert_eq!(
            impl_type("impl<T: Into<U>> fmt::Display for Foo<T> {").as_deref(),
            Some("Foo")
        );
        assert_eq!(impl_type("impl Bar {").as_deref(), Some("Bar"));
        assert_eq!(
            impl_type("unsafe impl Send for Baz {}").as_deref(),
            Some("Baz")
        );
        assert_eq!(
            impl_type("impl<'a> Iterator for Iter<'a> {").as_deref(),
            Some("Iter")
        );
    }

    #[test]
    fn decl_name_skips_qualifiers() {
        assert_eq!(
            decl_name("pub(crate) const fn page_shift() -> u32 {").as_deref(),
            Some("page_shift")
        );
        assert_eq!(
            decl_name("pub const PAGE_SIZE: usize = 4096;").as_deref(),
            Some("PAGE_SIZE")
        );
        assert_eq!(decl_name("static mut X: u32 = 0;").as_deref(), Some("X"));
        assert_eq!(decl_name("use foo::bar;"), None);
        assert_eq!(
            decl_name("extern \"C\" fn trap() {").as_deref(),
            Some("trap")
        );
    }
    #[test]
    fn abi_pod_impls_only_in_sysdefs_pod() {
        use crate::unsafereport::lex;
        let user = r#"
        pub trait AbiPod: Copy + 'static {}
        macro_rules! abi_pod_primitive { ($($t:ty),+) => { $(impl AbiPod for $t {})+ }; }
        impl<T: AbiPod, const N: usize> AbiPod for [T; N] {}
        macro_rules! abi_pod {
            ($ty:path { $($field:ident : $fty:ty),+ }) => {
                impl $crate::pod::AbiPod for $ty {}
            };
        }
    "#;
        assert_eq!(abi_pod_impls("sys/lib/sysdefs/base/pod.rs", &lex(user)), 0);
        // The same text anywhere else is a hand-written impl.
        assert_eq!(abi_pod_impls("sys/kernel/x.rs", &lex(user)), 3);
        let allowed = r#"
        sysdefs::abi_pod!(Kevent { ident: u64, filter: i16 });
        unsafe impl AbiPod for Sigaction {}
        unsafe impl<T: Copy> AbiPod for Wrap<T> {}
        use crate::machine::copy::AbiPod;
        fn f<T: AbiPod>(t: T) -> T { t }
    "#;
        assert_eq!(abi_pod_impls("sys/kern/kern_sig.rs", &lex(allowed)), 0);
        for refused in [
            "impl AbiPod for Mine {}",
            "impl hal::user::AbiPod for Mine {}",
            "impl<T: Copy + 'static> user::AbiPod for Wrap<T> {}",
            "impl r#AbiPod for Mine {}",
            "use hal::user::AbiPod as P;",
            "use hal::user::{AbiPod as P}; type Q = P;",
            "use hal::user::r#AbiPod as P;",
            "macro_rules! m { ($t:path) => { impl $t for Mine {} } }",
        ] {
            assert_eq!(abi_pod_impls("sys/abi/x.rs", &lex(refused)), 1, "{refused}");
        }
    }

    #[test]
    fn slist_adapter_impls_only_inside_its_macro() {
        use crate::unsafereport::lex;
        let owned = r#"
        pub trait SlistAdapter: 'static { type Elem; }
        macro_rules! slist_adapter {
            ($name:ident: $elem:ty, $field:ident) => {
                impl $crate::owned::SlistAdapter for $name { type Elem = $elem; }
            };
        }
        impl<A: SlistAdapter> OwnedSlist<A> {}
        impl<A: SlistAdapter> Default for OwnedSlist<A> {}
        impl<'a, A: SlistAdapter> IntoIterator for &'a OwnedSlist<A> {}
    "#;
        assert!(hal_macro_trait_impls("sys/hal/ds/owned.rs", &lex(owned)).is_empty());
        // The same macro body elsewhere is not the one the check trusts.
        assert_eq!(
            hal_macro_trait_impls("sys/kernel/x.rs", &lex(owned)),
            [("SlistAdapter", 1)]
        );
        let users = "hal::slist_adapter!(pub MChain: Mbuf, m_next); crate::slist_adapter!(SlChain: Sl, next);";
        assert!(hal_macro_trait_impls("sys/kernel/x.rs", &lex(users)).is_empty());
        // bsd's own SlistAdapter of sys/sys/queue.rs is not hal's.
        let legacy =
            "impl<A: Adapter<Entry = SlistEntry<<A as Adapter>::Elem>>> SlistAdapter for A {}";
        assert!(hal_macro_trait_impls("sys/sys/queue.rs", &lex(legacy)).is_empty());
        // ... but hal's trait named there is still refused.
        assert_eq!(
            hal_macro_trait_impls(
                "sys/sys/queue.rs",
                &lex("impl hal::ds::owned::SlistAdapter for X {}")
            ),
            [("SlistAdapter", 1)]
        );
        for src in [
            "impl SlistAdapter for Mine { type Elem = u8; }",
            "impl hal::ds::owned::SlistAdapter for Mine {}",
            "impl<T> r#SlistAdapter for W<T> {}",
            "use hal::ds::owned::SlistAdapter as S;",
        ] {
            assert_eq!(
                hal_macro_trait_impls("sys/kernel/x.rs", &lex(src)),
                [("SlistAdapter", 1)],
                "{src}"
            );
        }
    }

    #[test]
    fn adapter_impls_only_inside_the_macros() {
        use crate::unsafereport::lex;
        let queue = r#"
        macro_rules! queue_adapter {
            ($name:ident: $elem:ty, $field:ident => $entry:ty) => {
                impl $crate::sys::queue::Adapter for $name {
                    type Elem = $elem;
                }
            };
        }
        pub trait Adapter { type Elem; }
        pub trait SlistAdapter: Adapter<Entry = SlistEntry<<Self as Adapter>::Elem>> {}
        impl<A: Adapter<Entry = SlistEntry<<A as Adapter>::Elem>>> SlistAdapter for A {}
        impl<A: Adapter> Step<A::Elem> for NextStep<A> {}
    "#;
        assert_eq!(adapter_impls("sys/sys/queue.rs", &lex(queue)), 0);
        // The same macro body in another file is not the one the check trusts.
        assert_eq!(adapter_impls("sys/kern/x.rs", &lex(queue)), 1);
        let tree = r#"
        macro_rules! tree_adapter {
            ($name:ident: $elem:ty, $field:ident => $entry:ty, $cmp:expr) => {
                $crate::queue_adapter!($name: $elem, $field => $entry);
                impl $crate::sys::tree::TreeAdapter for $name {}
            };
        }
        impl<A: TreeAdapter<Entry = RbtEntry>> RbtAdapter for A {}
    "#;
        assert_eq!(adapter_impls("sys/sys/tree.rs", &lex(tree)), 0);
        let users = r#"
        queue_adapter!(pub ProcList: Proc, p_list => ListEntry<Proc>);
        tree_adapter!(VmMapTree: VmMapEntry, rb_entry => RbtEntry, cmp);
        impl TreeAdapter for Mine {}
        impl<A: Adapter<Entry = SmrSlistEntry<<A as Adapter>::Elem>>> SmrSlistAdapter for A {}
    "#;
        assert_eq!(adapter_impls("sys/kern/kern_proc.rs", &lex(users)), 0);
        let by_hand = [
            "impl Adapter for Mine { type Elem = u8; }",
            "unsafe impl Adapter for Mine {}",
            "impl crate::sys::queue::Adapter for Mine {}",
            "impl<T> queue::Adapter for Wrap<T> where T: Sized {}",
            "use crate::sys::queue::Adapter as Q;",
            "impl r#Adapter for Mine {}",
            "impl queue::r#Adapter for Mine {}",
            "use crate::sys::queue::r#Adapter as Q;",
            "impl<F: Fn() -> u8> Adapter for Wrap<F> {}",
            "macro_rules! mk { ($t:path) => { impl $t for Mine {} } }",
            "macro_rules! mk { ($t:ident) => { impl<T> crate::sys::queue::$t for W<T> {} } }",
        ];
        // A trait named by `$crate` is not a variable; other traits and inherent impls pass.
        for src in [
            "macro_rules! m { () => { impl $crate::sys::tree::TreeAdapter for X {} } }",
            "macro_rules! m { ($s:ty) => { impl core::ops::Add<$s> for A { } } }",
            "impl<F: Fn() -> u8> Wrap<F> { fn f() {} }",
            "impl AdapterX for Mine {}",
        ] {
            assert_eq!(adapter_impls("sys/net/if.rs", &lex(src)), 0, "{src}");
        }
        for src in by_hand {
            assert_eq!(adapter_impls("sys/net/if.rs", &lex(src)), 1, "{src}");
        }
    }
    #[test]
    fn forbid_attributes_on_declarations_are_not_a_change() {
        let lz = "#![no_std]\npub mod crc32c;\n#[cfg(test)]\nmod t;\n    pub(crate) mod x;\n";
        let native = "#![no_std]\n#[forbid(unsafe_code)]\npub mod crc32c;\n#[forbid(unsafe_code)]\n#[cfg(test)]\nmod t;\n    #[forbid(unsafe_code)]\n    pub(crate) mod x;\n";
        assert_eq!(strip_forbid_decl_attrs(native), lz);
        assert_eq!(comparable(native), comparable(lz));
        // Anything else stays a change: an inner attribute, another lint, an attribute on an
        // item that is not an out-of-line module, a forbid on an inline module.
        for changed in [
            "#![forbid(unsafe_code)]\npub mod crc32c;\n",
            "#[forbid(missing_docs)]\npub mod crc32c;\n",
            "#[forbid(unsafe_code)]\nfn f() {}\n",
            "#[forbid(unsafe_code)]\nmod inline {}\n",
            "#[forbid(unsafe_code)]\n",
        ] {
            let kept = strip_forbid_decl_attrs(changed);
            assert_eq!(kept, changed, "{changed}");
        }
    }
    #[test]
    fn a_redesigned_module_outside_the_core_is_forbid() {
        #[derive(Deserialize)]
        struct L {
            module: Vec<Module>,
        }
        let l: L = toml::from_str(
            r#"
            [[module]]
            rust = "sys/crypto/sha2.rs"
            status = "redesigned"
            [[module]]
            rust = "sys/kern/sys_pipe.rs"
            status = "redesigned"
            [[module]]
            rust = "sys/sys/queue.rs"
            status = "redesigned"
            [[module]]
            rust = "sys/arch/amd64/amd64/pmap.rs"
            status = "redesigned"
            [[module]]
            rust = "sys/frozen/arch/amd64/amd64/machdep.rs"
            status = "redesigned"
            [[module]]
            rust = "sys/kern/kern_sig.rs"
            status = "inherited"
            [[module]]
            rust = "sys/netinet/tcp_subr.rs"
            status = "adapted"
        "#,
        )
        .unwrap();
        let core = crate::unsafereport::CoreList::parse(
            "[core]\npaths = [\"sys/arch/amd64/**\", \"sys/sys/queue.rs\"]\n",
        )
        .unwrap();
        let forbid: HashSet<String> = ["sys/crypto/sha2.rs".to_string()].into();
        let errors = redesigned_not_forbid(&l.module, &core, &forbid);
        // The core may hold unsafe, the frozen tree is in no crate; inherited and adapted modules are legacy until redesigned.
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("sys/kern/sys_pipe.rs"));
        let forbid: HashSet<String> = [
            "sys/crypto/sha2.rs".to_string(),
            "sys/kern/sys_pipe.rs".to_string(),
        ]
        .into();
        assert!(redesigned_not_forbid(&l.module, &core, &forbid).is_empty());
    }

    /// U34: a redesigned `bsd` module that lists its remaining `unsafe` passes the forbid
    /// rule, and the list is checked: every `unsafe` covered, every item real and still
    /// unsafe, `paid_by` a ROADMAP row; the row is refused outside `bsd` or on a forbid file.
    #[test]
    fn unsafe_left_lists_every_remaining_unsafe_item_with_its_milestone() {
        #[derive(Deserialize)]
        struct L {
            module: Vec<Module>,
        }
        let l: L = toml::from_str(
            r#"
            [[module]]
            rust = "sys/bsd/ddb/db_x.rs"
            status = "redesigned"
            unsafe_left = [{ item = "peek", paid_by = "N9" }, { item = "LAST", paid_by = "N9" }, { item = "walk", paid_by = "N9" }]
            [[module]]
            rust = "sys/kernel/x.rs"
            status = "redesigned"
            unsafe_left = [{ item = "peek", paid_by = "N9" }]
            [[module]]
            rust = "sys/bsd/ddb/db_x.rs"
            status = "redesigned"
            unsafe_left = [
                { item = "peek", paid_by = "N9" },
                { item = "LAST", paid_by = "N9" },
                { item = "walk", paid_by = "N9" },
                { item = "other", paid_by = "N9" },
                { item = "gone", paid_by = "N99" },
            ]
        "#,
        )
        .unwrap();
        let core = crate::unsafereport::CoreList::parse("[core]\npaths = []\n").unwrap();
        // The forbid rule lets the listed bsd module through, not the kernel one.
        let errors = redesigned_not_forbid(&l.module, &core, &HashSet::new());
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("sys/kernel/x.rs"));

        let milestones = roadmap_milestones(
            "| Milestone | Scope |\n|---|---|\n| **N9 Close** | x |\n| **N9.0 The ABI** | y |\n| **N10 amd64** (d) | z |\n",
        );
        assert_eq!(
            milestones,
            ["N9", "N9.0", "N10"]
                .iter()
                .map(|s| s.to_string())
                .collect()
        );
        let src = "
            static LAST: Cell<u8> = Cell::new(0);
            /// # Safety
            unsafe fn peek(a: usize) -> u8 {
                // SAFETY: x
                unsafe { *(a as *const u8) }
            }
            fn show(a: usize) {
                // SAFETY: x
                let v = unsafe { peek(a) };
                // SAFETY: x
                unsafe { LAST.write(v) };
            }
            // A raw pointer type in the signature is no `const` item.
            fn walk(v: *const u8, w: *const u8) {
                // SAFETY: x
                let _ = unsafe { &*v };
            }
            fn other() {}
            #[cfg(test)]
            mod tests {
                fn t() { unsafe { other() } }
            }
        ";
        let m = &l.module[0];
        let lexed = crate::unsafereport::lex_pos(src);
        assert!(
            unsafe_left_errors(m, false, &lexed, &milestones).is_empty(),
            "{:?}",
            unsafe_left_errors(m, false, &lexed, &milestones)
        );
        // An unsafe no listed item covers (in `other`, outside the tests).
        let more = src.replace(
            "fn other() {}",
            "fn other() { unsafe { core::hint::unreachable_unchecked() } }",
        );
        let e = unsafe_left_errors(m, false, &crate::unsafereport::lex_pos(&more), &milestones);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("not covered"), "{e:?}");
        // A listed item that no longer holds unsafe, one not defined, a milestone not in the
        // ROADMAP.
        let e = unsafe_left_errors(&l.module[2], false, &lexed, &milestones);
        assert_eq!(e.len(), 3, "{e:?}");
        assert!(
            e.iter().any(|x| x.contains("other holds no unsafe")),
            "{e:?}"
        );
        assert!(e.iter().any(|x| x.contains("gone is not defined")), "{e:?}");
        assert!(e.iter().any(|x| x.contains("N99")), "{e:?}");
        // Refused outside bsd and on a forbid module.
        assert_eq!(
            unsafe_left_errors(&l.module[1], false, &lexed, &milestones).len(),
            1
        );
        assert_eq!(unsafe_left_errors(m, true, &lexed, &milestones).len(), 1);
    }

    /// U34's items also cover an `unsafe fn` pointer type in a `type` alias or a struct's
    /// field, and an `unsafe impl Trait for Name` (listed as `impl Trait for Name`); nothing
    /// else is let through.
    #[test]
    fn unsafe_left_covers_aliases_fields_and_unsafe_impls() {
        #[derive(Deserialize)]
        struct L {
            module: Vec<Module>,
        }
        let l: L = toml::from_str(
            r#"
            [[module]]
            rust = "sys/bsd/dev/x/legacy.rs"
            status = "redesigned"
            unsafe_left = [
                { item = "CursorFn", paid_by = "N7" },
                { item = "Ops", paid_by = "N7" },
                { item = "impl Send for Descr", paid_by = "N7" },
                { item = "Tuple", paid_by = "N7" },
            ]
        "#,
        )
        .unwrap();
        let milestones = roadmap_milestones("| **N7 Devices** | x |\n");
        let src = "
            pub type CursorFn = unsafe fn(c: *mut u8, on: i32) -> i32;
            pub struct Ops {
                pub cursor: Option<CursorFn>,
                pub detach: unsafe fn(*mut u8),
            }
            pub struct Descr<T> { pub p: *const T }
            // SAFETY: x
            unsafe impl<T> Send for Descr<T> {}
            pub struct Tuple(pub unsafe fn());
        ";
        let lexed = crate::unsafereport::lex_pos(src);
        let e = unsafe_left_errors(&l.module[0], false, &lexed, &milestones);
        assert!(e.is_empty(), "{e:?}");
        // An `unsafe impl` for a type no item lists is not covered.
        let more =
            format!("{src}\npub struct Other;\n// SAFETY: x\nunsafe impl Sync for Other {{}}\n");
        let e = unsafe_left_errors(
            &l.module[0],
            false,
            &crate::unsafereport::lex_pos(&more),
            &milestones,
        );
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("not covered"), "{e:?}");
    }

    /// N7.12b: an outer `#[unsafe(..)]` attribute is covered by the item it decorates, as
    /// the item's own `unsafe`; an unlisted one is not.
    #[test]
    fn unsafe_left_covers_an_items_unsafe_attribute() {
        #[derive(Deserialize)]
        struct L {
            module: Vec<Module>,
        }
        let l: L = toml::from_str(
            r#"
            [[module]]
            rust = "sys/bsd/dev/x/legacy.rs"
            status = "redesigned"
            unsafe_left = [
                { item = "ROOT_IMAGE", paid_by = "N9" },
                { item = "entry", paid_by = "N9" },
            ]
        "#,
        )
        .unwrap();
        let milestones = roadmap_milestones("| **N9 Delete bsd** | x |\n");
        let src = r#"
            /// The image.
            #[cfg(feature = "miniroot")]
            #[unsafe(export_name = "rd_root_image")]
            static ROOT_IMAGE: [u64; 4] = [0; 4];
            #[unsafe(no_mangle)]
            #[inline(never)]
            pub(crate) extern "C" fn entry() {}
        "#;
        let lexed = crate::unsafereport::lex_pos(src);
        let e = unsafe_left_errors(&l.module[0], false, &lexed, &milestones);
        assert!(e.is_empty(), "{e:?}");
        let more = format!("{src}\n#[unsafe(export_name = \"x\")]\nstatic OTHER: u32 = 0;\n");
        let e = unsafe_left_errors(
            &l.module[0],
            false,
            &crate::unsafereport::lex_pos(&more),
            &milestones,
        );
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("not covered"), "{e:?}");
        // A method's attribute is the method's, `Type::method`: the free `entry` listed
        // above does not cover a method of the same name (N7.12b part E review).
        let method = format!(
            "{src}\nstruct S;\nimpl S {{\n    #[unsafe(no_mangle)]\n    extern \"C\" fn entry() {{}}\n}}\n"
        );
        let e = unsafe_left_errors(
            &l.module[0],
            false,
            &crate::unsafereport::lex_pos(&method),
            &milestones,
        );
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("not covered"), "{e:?}");
        // Listed as `S::entry`, the method covers its own attribute.
        let with_method: L = toml::from_str(
            r#"
            [[module]]
            rust = "sys/bsd/dev/x/legacy.rs"
            status = "redesigned"
            unsafe_left = [
                { item = "ROOT_IMAGE", paid_by = "N9" },
                { item = "entry", paid_by = "N9" },
                { item = "S::entry", paid_by = "N9" },
            ]
        "#,
        )
        .unwrap();
        let e = unsafe_left_errors(
            &with_method.module[0],
            false,
            &crate::unsafereport::lex_pos(&method),
            &milestones,
        );
        assert!(e.is_empty(), "{e:?}");
    }

    /// N7.4f: a listed `unsafe trait` covers its declaration and its default methods' blocks,
    /// and a listed `macro_rules!` the `unsafe impl` its body writes; a method of an `impl`
    /// of that trait is still named by its type, and an unlisted macro covers nothing.
    #[test]
    fn unsafe_left_covers_traits_and_macros() {
        #[derive(Deserialize)]
        struct L {
            module: Vec<Module>,
        }
        let l: L = toml::from_str(
            r#"
            [[module]]
            rust = "sys/bsd/scsi/x.rs"
            status = "redesigned"
            unsafe_left = [
                { item = "Wire", paid_by = "N7" },
                { item = "wire", paid_by = "N7" },
            ]
            [[module]]
            rust = "sys/bsd/scsi/x.rs"
            status = "redesigned"
            unsafe_left = [{ item = "Wire", paid_by = "N7" }]
        "#,
        )
        .unwrap();
        let milestones = roadmap_milestones("| **N7 Devices** | x |\n");
        let src = "
            /// # Safety
            pub unsafe trait Wire: Copy {
                fn zeroed() -> Self {
                    // SAFETY: x
                    unsafe { core::mem::zeroed() }
                }
            }
            macro_rules! wire {
                ($($t:ty),*) => {
                    $(
                        // SAFETY: x
                        unsafe impl Wire for $t {}
                    )*
                };
            }
            wire!(A, B);
        ";
        let lexed = crate::unsafereport::lex_pos(src);
        let e = unsafe_left_errors(&l.module[0], false, &lexed, &milestones);
        assert!(e.is_empty(), "{e:?}");
        // A method of an `impl` of the trait is not the trait's.
        let more = format!(
            "{src}\nimpl Other for A {{\n fn zeroed() -> Self {{\n // SAFETY: x\n unsafe {{ core::mem::zeroed() }}\n }}\n }}\n"
        );
        let e = unsafe_left_errors(
            &l.module[0],
            false,
            &crate::unsafereport::lex_pos(&more),
            &milestones,
        );
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("not covered"), "{e:?}");
        // Unlisted, the macro's `unsafe impl` is not covered.
        let e = unsafe_left_errors(&l.module[1], false, &lexed, &milestones);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("not covered"), "{e:?}");
        // A supertrait's parentheses are not the trait's body: the default method's block,
        // after `Fn(u8)` and a generic's own bound, is still the trait's.
        let bounded = "
            pub trait Call<T: Fn(u8)>: Fn(u8) -> u8 {
                fn f() -> u8 {
                    // SAFETY: x
                    unsafe { core::mem::zeroed() }
                }
            }
        ";
        let l: L = toml::from_str(
            r#"
            [[module]]
            rust = "sys/bsd/scsi/x.rs"
            status = "redesigned"
            unsafe_left = [{ item = "Call", paid_by = "N7" }]
        "#,
        )
        .unwrap();
        let e = unsafe_left_errors(
            &l.module[0],
            false,
            &crate::unsafereport::lex_pos(bounded),
            &milestones,
        );
        assert!(e.is_empty(), "{e:?}");
    }

    /// A method is listed as `Type::method` and covers that method alone: not the same name
    /// on another type, not the type's other methods; a listed struct covers its body, not
    /// its `impl` blocks; and a block that calls a method does not cover it by the name.
    #[test]
    fn unsafe_left_names_methods_by_their_type() {
        #[derive(Deserialize)]
        struct L {
            module: Vec<Module>,
        }
        let l: L = toml::from_str(
            r#"
            [[module]]
            rust = "sys/bsd/dev/x/legacy.rs"
            status = "redesigned"
            unsafe_left = [
                { item = "Display::ioctl", paid_by = "N7" },
                { item = "List", paid_by = "N7" },
            ]
        "#,
        )
        .unwrap();
        let milestones = roadmap_milestones("| **N7 Devices** | x |\n");
        let src = "
            pub struct List { pub f: unsafe fn() }
            pub struct Display;
            pub struct Kbd;
            impl Ioctl for Display {
                fn ioctl(&self) {
                    // SAFETY: x
                    unsafe { (self.f)() }
                }
            }
            impl Ioctl for Kbd {
                fn ioctl(&self) {}
            }
        ";
        let lexed = crate::unsafereport::lex_pos(src);
        let e = unsafe_left_errors(&l.module[0], false, &lexed, &milestones);
        assert!(e.is_empty(), "{e:?}");
        // The same name on another type is not covered.
        let other = src.replace(
            "impl Ioctl for Kbd {\n                fn ioctl(&self) {}",
            "impl Ioctl for Kbd {\n                fn ioctl(&self) { unsafe { (self.f)() } }",
        );
        let e = unsafe_left_errors(
            &l.module[0],
            false,
            &crate::unsafereport::lex_pos(&other),
            &milestones,
        );
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("not covered"), "{e:?}");
        // The listed struct does not cover its inherent impl's methods.
        let inherent =
            format!("{src}\nimpl List {{ fn call(&self) {{ unsafe {{ (self.f)() }} }} }}\n");
        let e = unsafe_left_errors(
            &l.module[0],
            false,
            &crate::unsafereport::lex_pos(&inherent),
            &milestones,
        );
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("not covered"), "{e:?}");
        // Nor does a block that calls the listed method by its bare name.
        let caller = format!("{src}\nfn use_it(d: &Display) {{ unsafe {{ ioctl(d) }} }}\n");
        let e = unsafe_left_errors(
            &l.module[0],
            false,
            &crate::unsafereport::lex_pos(&caller),
            &milestones,
        );
        assert_eq!(e.len(), 1, "{e:?}");
        // A bare method name is not an item of the file.
        let bare: L = toml::from_str(
            r#"
            [[module]]
            rust = "sys/bsd/dev/x/legacy.rs"
            status = "redesigned"
            unsafe_left = [{ item = "ioctl", paid_by = "N7" }, { item = "List", paid_by = "N7" }]
        "#,
        )
        .unwrap();
        let e = unsafe_left_errors(&bare.module[0], false, &lexed, &milestones);
        assert!(
            e.iter().any(|x| x.contains("ioctl is not defined")),
            "{e:?}"
        );
    }

    #[test]
    fn status_counts_forbid_among_the_non_core() {
        #[derive(Deserialize)]
        struct L {
            module: Vec<Module>,
        }
        let l: L = toml::from_str(
            r#"
            [[module]]
            rust = "sys/kern/a.rs"
            status = "inherited"
            [[module]]
            rust = "sys/kern/b.rs"
            status = "redesigned"
            [[module]]
            rust = "sys/kern/kern_lock.rs"
            status = "inherited"
            [[module]]
            rust = "sys/uvm/c.rs"
            status = "adapted"
            [[module]]
            rust = "sys/frozen/ntfs/ntfs_subr.rs"
            status = "redesigned"
            [[module]]
            rust = "sys/frozen/arch/amd64/amd64/cpu.rs"
            status = "inherited"
        "#,
        )
        .unwrap();
        let core =
            crate::unsafereport::CoreList::parse("[core]\npaths = [\"sys/kern/kern_lock.rs\"]\n")
                .unwrap();
        // A core module is never counted as forbid, even with the attribute.
        let forbid: HashSet<&str> = ["sys/kern/b.rs", "sys/kern/kern_lock.rs"].into();
        let (md, totals, core_and_frozen) =
            status_table(Path::new("/w"), &l.module, &core, &forbid);
        assert_eq!(totals, [3, 1, 2, 3, 1]);
        assert_eq!(core_and_frozen, [1, 2]);
        assert_eq!(
            md,
            "| Subsystem | inherited | adapted | redesigned | total | non-core | forbid |\n\
             |---|---:|---:|---:|---:|---:|---:|\n\
             | frozen | 1 | 0 | 1 | 2 | 0 | 0 |\n\
             | kern | 2 | 0 | 1 | 3 | 2 | 1 |\n\
             | uvm | 0 | 1 | 0 | 1 | 1 | 0 |\n\
             | **total** | 3 | 1 | 2 | 6 | 3 | 1 |\n"
        );
        assert_eq!(status_name(Status::Adapted), "adapted");
    }

    /// The C file `upstream_errors`' tests read at the pin, and a file written from it.
    const C_SRC: &str = "/*\t$OpenBSD: ofw_x.c,v 1.1 2016/01/01 00:00:00 x Exp $\t*/\n\
                         /*\n * Copyright (c) 2016 Someone\n *\n * Permission ...\n */\n\n\
                         #include <sys/types.h>\n";

    fn extra(toml_text: &str) -> Extra {
        #[derive(Deserialize)]
        struct L {
            extra: Vec<Extra>,
        }
        let mut l: L = toml::from_str(toml_text).unwrap();
        l.extra.remove(0)
    }

    fn written(zone: &str, upstream_lines: &str) -> String {
        format!(
            "/* <LICENSES> */\n{}\n{zone}/* </LICENSES> */\n\n/* <CODE> */\n//! X.\n//!\n\
             {upstream_lines}fn f() {{}}\n/* </CODE> */\n",
            crate::layout::AUTHOR_BLOCK
        )
    }

    fn read_pin(path: &str) -> Option<PinObject> {
        match path {
            "sys/dev/ofw/ofw_x.c" | "sys/dev/ofw/ofw_x.h" => {
                Some(PinObject::Blob(C_SRC.to_string()))
            }
            "sys/dev/ofw" => Some(PinObject::Other("tree".to_string())),
            _ => None,
        }
    }

    #[test]
    fn an_extra_written_from_the_c_carries_its_notice_and_upstream_line() {
        use crate::layout::Licenses;
        let x = extra(
            r#"
            [[extra]]
            rust = "sys/kernel/dev/ofw/ofw_x.rs"
            reason = "written from the C"
            upstream = ["sys/dev/ofw/ofw_x.c"]
        "#,
        );
        let notice = "/*\n * Copyright (c) 2016 Someone\n *\n * Permission ...\n */\n";
        let line = "//! Upstream: sys/dev/ofw/ofw_x.c @ 3ce1f3f79392\n";
        let good = written(notice, line);
        let (e, lic) = upstream_errors(&x, &good, "3ce1f3f79392", &read_pin);
        assert!(e.is_empty(), "{e:?}");
        assert_eq!(lic, Licenses::Port);
        // The zone rules then pass as for a port.
        assert!(crate::layout::check(&x.rust, &good, lic).is_empty());
        assert!(crate::layout::check_author(&x.rust, &good, lic, true).is_empty());

        // The author's block alone, an altered notice, no Upstream line, the line twice or of
        // another commit: refused.
        let (e, _) = upstream_errors(&x, &written("", line), "3ce1f3f79392", &read_pin);
        assert!(e[0].contains("lacks notice 1"), "{e:?}");
        let altered = written(&notice.replace("2016", "2017"), line);
        let (e, _) = upstream_errors(&x, &altered, "3ce1f3f79392", &read_pin);
        assert!(e[0].contains("lacks notice 1"), "{e:?}");
        let (e, _) = upstream_errors(&x, &written(notice, ""), "3ce1f3f79392", &read_pin);
        assert!(e[0].contains("lacks the line"), "{e:?}");
        let twice = written(notice, &format!("{line}{line}"));
        let (e, _) = upstream_errors(&x, &twice, "3ce1f3f79392", &read_pin);
        assert!(e[0].contains("2 times"), "{e:?}");
        let other = written(notice, &line.replace("3ce1f3f79392", "0123456789ab"));
        let (e, _) = upstream_errors(&x, &other, "3ce1f3f79392", &read_pin);
        assert!(e[0].contains("lacks the line"), "{e:?}");
    }

    #[test]
    fn an_upstream_path_must_be_a_file_of_the_pin_named_once() {
        let x = extra(
            r#"
            [[extra]]
            rust = "sys/kernel/a.rs"
            reason = "r"
            upstream = ["sys/dev/ofw/gone.c", "../etc/passwd", "sys/dev/ofw/ofw_x.c", "sys/dev/ofw/ofw_x.c"]
        "#,
        );
        let src = written("", "");
        let (e, _) = upstream_errors(&x, &src, "3ce1f3f79392", &read_pin);
        assert!(
            e.iter().any(|m| m.contains("gone.c\" is not a file")),
            "{e:?}"
        );
        assert!(
            e.iter()
                .any(|m| m.contains("../etc/passwd\" is not a path")),
            "{e:?}"
        );
        assert!(e.iter().any(|m| m.contains("listed twice")), "{e:?}");
    }

    #[test]
    fn an_extra_without_upstream_keeps_the_author_s_block_alone() {
        use crate::layout::Licenses;
        let x = extra(
            r#"
            [[extra]]
            rust = "sys/kernel/a.rs"
            reason = "a project helper"
        "#,
        );
        assert!(x.upstream.is_empty());
        // lz check gives such an extra the author-only policy, which refuses a C notice.
        let with_notice = written("/*\n * Copyright (c) 2016 Someone\n */\n", "");
        let e = crate::layout::check_author(&x.rust, &with_notice, Licenses::AuthorOnly, true);
        assert!(
            e.iter().any(|m| m.contains("author's block alone")),
            "{e:?}"
        );
        // An upstream C file without licence text leaves the author's block alone too.
        let y = extra(
            r#"
            [[extra]]
            rust = "sys/kernel/b.rs"
            reason = "r"
            upstream = ["sys/dev/ofw/bare.c"]
        "#,
        );
        let bare = |p: &str| {
            (p == "sys/dev/ofw/bare.c").then(|| PinObject::Blob("#include <x.h>\n".to_string()))
        };
        let src = written("", "//! Upstream: sys/dev/ofw/bare.c @ 3ce1f3f79392\n");
        let src = src.replacen(
            &format!("{}\n", crate::layout::AUTHOR_BLOCK),
            crate::layout::AUTHOR_BLOCK,
            1,
        );
        let (e, lic) = upstream_errors(&y, &src, "3ce1f3f79392", &bare);
        assert!(e.is_empty(), "{e:?}");
        assert_eq!(lic, Licenses::AuthorOnly);
        assert!(crate::layout::check_author(&y.rust, &src, lic, true).is_empty());
    }

    #[test]
    fn an_upstream_directory_or_a_stray_upstream_line_is_refused() {
        let x = extra(
            r#"
            [[extra]]
            rust = "sys/kernel/a.rs"
            reason = "r"
            upstream = ["sys/dev/ofw"]
        "#,
        );
        let (e, _) = upstream_errors(
            &x,
            &written("", "//! Upstream: sys/dev/ofw @ 3ce1f3f79392\n"),
            "3ce1f3f79392",
            &read_pin,
        );
        assert!(e.iter().any(|m| m.contains("is a tree")), "{e:?}");

        let y = extra(
            r#"
            [[extra]]
            rust = "sys/kernel/dev/ofw/ofw_x.rs"
            reason = "r"
            upstream = ["sys/dev/ofw/ofw_x.c"]
        "#,
        );
        let notice = "/*\n * Copyright (c) 2016 Someone\n *\n * Permission ...\n */\n";
        let line = "//! Upstream: sys/dev/ofw/ofw_x.c @ 3ce1f3f79392\n";
        for stray in [
            "//! Upstream: sys/dev/ofw/other.c @ 3ce1f3f79392\n",
            "//! Upstream: sys/dev/ofw/ofw_x.c @ 0123456789ab\n",
        ] {
            let src = written(notice, &format!("{line}{stray}"));
            let (e, _) = upstream_errors(&y, &src, "3ce1f3f79392", &read_pin);
            assert!(
                e.iter().any(|m| m.contains("names no `upstream` entry")),
                "{e:?}"
            );
        }
    }

    #[test]
    fn two_files_with_the_same_notice_carry_it_twice() {
        let x = extra(
            r#"
            [[extra]]
            rust = "sys/kernel/dev/ofw/ofw_x.rs"
            reason = "r"
            upstream = ["sys/dev/ofw/ofw_x.c", "sys/dev/ofw/ofw_x.h"]
        "#,
        );
        let notice = "/*\n * Copyright (c) 2016 Someone\n *\n * Permission ...\n */\n";
        let lines = "//! Upstream: sys/dev/ofw/ofw_x.c @ 3ce1f3f79392\n\
                     //! Upstream: sys/dev/ofw/ofw_x.h @ 3ce1f3f79392\n";
        let (e, _) = upstream_errors(
            &x,
            &written(&format!("{notice}\n{notice}"), lines),
            "3ce1f3f79392",
            &read_pin,
        );
        assert!(e.is_empty(), "{e:?}");
        let (e, _) = upstream_errors(&x, &written(notice, lines), "3ce1f3f79392", &read_pin);
        assert!(e[0].contains("notice 1 of sys/dev/ofw/ofw_x.h"), "{e:?}");
    }

    #[test]
    fn without_the_clone_an_upstream_extra_is_a_warning_and_keeps_its_notices() {
        use crate::layout::Licenses;
        let x = extra(
            r#"
            [[extra]]
            rust = "sys/kernel/dev/ofw/ofw_x.rs"
            reason = "r"
            upstream = ["sys/dev/ofw/ofw_x.c"]
        "#,
        );
        let src = written(
            "/*\n * Copyright (c) 2016 Someone\n *\n * Permission ...\n */\n",
            "//! Upstream: sys/dev/ofw/ofw_x.c @ 3ce1f3f79392\n",
        );
        let (e, w, lic) = upstream_extra(&x, &src, "3ce1f3f79392", None);
        assert!(e.is_empty(), "{e:?}");
        assert!(w[0].contains("not present"), "{w:?}");
        assert_eq!(lic, Licenses::Port);
        // The zone passes with that policy; an extra's (the author's block alone) would refuse
        // the notice, the error a run without the clone gave before.
        assert!(crate::layout::check_author(&x.rust, &src, lic, true).is_empty());
        assert!(!crate::layout::check_author(&x.rust, &src, Licenses::AuthorOnly, true).is_empty());
        // With the clone, the same file is checked and passes.
        let (e, w, lic) = upstream_extra(&x, &src, "3ce1f3f79392", Some(&read_pin));
        assert!(e.is_empty() && w.is_empty(), "{e:?} {w:?}");
        assert_eq!(lic, Licenses::Port);
    }
}
/* </TESTS> */
