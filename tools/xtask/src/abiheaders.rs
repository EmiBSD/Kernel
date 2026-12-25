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
//! `cargo xtask abi-headers --arch arm64 [--check]`: the kernel's definitions of the ABI held to
//! OpenBSD's headers with a C compiler (N9.0.6, decision 74).
//!
//! Every fact of the user-visible ABI has two texts: the header in the release's `include/`,
//! which userland compiles, and a module of `sysdefs` (`sys/lib/sysdefs/`), which the kernel
//! compiles. The header is the specification. This command reads what each module defines and
//! its `c_abi!` block (`sys/lib/sysdefs/base/cabi.rs` describes the rows), asks DevTools' clang
//! for the value of each constant and the layout of each type, and writes the answers as the
//! `const` assertions of `sys/lib/sysdefs/check/arm64.rs`, a tracked file that every build of
//! `sysdefs` evaluates. So a slip on the Rust side stops the next `just build`, with no C
//! compiler at hand, and a change of the headers (a pin move) or of the file by hand stops
//! `--check`, which writes nothing.
//!
//! Four steps:
//! - [`scan`]: a line scanner over rustfmt's text (no parser crate): the public `const`s and
//!   `static`s, `struct`s with their fields, `enum`s with their variants, `type`s, and the
//!   `c_abi!` rows. A public item of a bound module that neither has a C name by default nor a
//!   row is an error; a module with no `c_abi!` block is not bound, and is counted and named in
//!   every run's output until it is.
//! - [`probe`]: one C file per module (two when it has `kernel` rows, the second compiled with
//!   `-D_KERNEL`), a `const` object per question. It is compiled and never run.
//! - [`read_ir`]: the objects' values out of clang's LLVM text (`-S -emit-llvm`).
//! - [`expectations`]: the assertions.
//!
//! The headers are the ones the release ships: `manual::copy_headers`, the function behind
//! `cargo xtask include`, copies them to `target/abi-headers/<arch>/include`; `<limits.h>` and
//! the like come from the pin's own `include/`, and a `-D_KERNEL` probe also sees the pin's
//! `sys/`. The reference tree must be at its pin with no local change under those two
//! directories, since the release's headers are copied from that working tree.
//!
//! What is not proved: a function-like macro against its `const fn` (their unit tests are), a
//! field's C type beyond its offset and size, and that no member of the C's hides in a field
//! named `_pad` (a hole). A `differs` or `unchecked` row is printed with its reason in every run.
//!
//! arm64 only (decision 44): amd64's run is N10's, over the same rows.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::Result;

/// The crate whose definitions are checked.
const SYSDEFS: &str = "sys/lib/sysdefs";

/// The generated file.
const EXPECTATIONS: &str = "sys/lib/sysdefs/check/arm64.rs";

/// clang's name of the architecture's OpenBSD.
const TARGET: &str = "aarch64-unknown-openbsd";

/// Rust's keywords that are fine names in C: a field `type_` is the C's `type`.
const KEYWORDS: &[&str] = &[
    "as", "async", "await", "box", "crate", "dyn", "final", "fn", "gen", "impl", "in", "let",
    "loop", "macro", "match", "mod", "move", "mut", "override", "priv", "pub", "ref", "self",
    "super", "trait", "try", "type", "unsafe", "use", "virtual", "where", "yield",
];

/// Where a name of ours stands against the C's.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Class {
    /// In the headers as userland compiles them.
    C,
    /// In the headers under `_KERNEL`.
    Kernel,
    /// Ours: no such C name.
    Rust,
    /// The C has it, in a form that cannot be compared; the reason.
    Unchecked(String),
    /// Deliberately not the header's value; the reason.
    Differs(String),
}

/// How a constant's value is compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    /// As an integer.
    Value,
    /// As bytes: a `&[u8]`, a `&str`, a `[u8; N]`.
    Bytes,
    Str,
    Array,
    /// Neither: a table, a tuple.
    Other,
}

/// A public constant.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Const {
    name: String,
    c: String,
    form: Form,
    class: Class,
}

/// What a `c_abi!` row binds a type to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tag {
    Struct,
    Union,
    Typedef,
    Enum,
}

/// A type bound to a C one.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Type {
    rust: String,
    tag: Tag,
    /// The C name: `ifreq`, or `pf_rule.divert` for the anonymous type of a member.
    c: String,
    kernel: bool,
    /// A Rust `type`, whose sign is checked when the C's is an integer.
    alias: bool,
    /// Fields (or variants) and their C names; `None`: not bound.
    fields: Vec<(String, Option<String>)>,
    /// The reason of a `differs align` row.
    align_differs: Option<String>,
}

/// A module of `sysdefs` with a `c_abi!` block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Module {
    /// Relative to the crate: `net/if_.rs`.
    path: String,
    headers: Vec<String>,
    after: Vec<String>,
    kernel_after: Vec<String>,
    consts: Vec<Const>,
    types: Vec<Type>,
    /// Types with no C layout: `rust` and `unchecked` rows.
    loose_types: Vec<(String, Class)>,
}

/// A module without one: its path and how many public items it defines.
type Unbound = (String, usize);

/// A public type as the scanner sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Item {
    name: String,
    kind: ItemKind,
    /// The attributes above it, joined.
    attrs: String,
    /// The fields of a struct (and whether each is public) or the variants of an enum.
    fields: Vec<(String, bool)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ItemKind {
    Struct,
    Enum,
    Alias,
}

/// What one file defines, before its rows are applied.
#[derive(Debug, Default)]
struct Source {
    headers: Vec<String>,
    /// Name (`aux_id::AUX_null` in an inline module) and type.
    consts: Vec<(String, String)>,
    types: Vec<Item>,
    /// How many types the module's own macros make, unseen by the scanner.
    made: usize,
    /// The text inside `c_abi! { .. }`.
    rows: Option<String>,
}

/// The identifier `s` starts with.
fn ident(s: &str) -> &str {
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(s.len());
    &s[..end]
}

/// The item a line declares after `prefix` (`pub struct `): its name and the rest of the line.
fn decl<'a>(line: &'a str, prefix: &str) -> Option<(&'a str, &'a str)> {
    let rest = line.strip_prefix(prefix)?;
    let rest = rest.strip_prefix("r#").unwrap_or(rest);
    let name = ident(rest);
    (!name.is_empty()).then(|| (name, &rest[name.len()..]))
}

/// The constant a line declares, and its type: `pub const X: T = ..` or `pub static X: T`.
fn const_decl(line: &str) -> Option<(&str, &str)> {
    let (name, rest) = decl(line, "pub const ").or_else(|| decl(line, "pub static "))?;
    let ty = rest.strip_prefix(':')?;
    Some((name, ty.split(" =").next().unwrap_or(ty).trim()))
}

/// The header an `//! Upstream: <path> @ <commit>` line names, as C includes it. A `.c` file
/// and the headers outside `sys/` are none.
fn upstream_header(line: &str) -> Option<String> {
    let path = line.strip_prefix("//! Upstream: ")?.split(" @").next()?;
    let path = path.trim().strip_prefix("sys/")?;
    if !path.ends_with(".h") {
        return None;
    }
    Some(match path.strip_prefix("arch/arm64/include/") {
        Some(machine) => format!("machine/{machine}"),
        None => path.to_string(),
    })
}

/// The public items of one file of rustfmt's text, its headers and its `c_abi!` rows.
fn read_source(text: &str) -> Result<Source> {
    let mut src = Source::default();
    let mut attrs = String::new();
    let mut in_code = false;
    let mut macros: BTreeMap<String, usize> = BTreeMap::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        match line {
            "/* <CODE> */" => in_code = true,
            "/* </CODE> */" => in_code = false,
            _ => {}
        }
        if !in_code {
            continue;
        }
        src.headers.extend(upstream_header(line));
        if line.starts_with("//") {
            continue;
        }
        if line.starts_with("#[") {
            // An attribute may span lines; its end is the first `]` that ends one.
            attrs.push_str(line);
            let mut last = line;
            while !(last.contains(")]") || last.ends_with(']') || last.contains("] //")) {
                last = lines.next().ok_or("an attribute without its end")?;
                attrs.push_str(last.trim());
            }
            continue;
        }
        let attrs = std::mem::take(&mut attrs);
        // The lines up to the closing brace in column 0.
        let mut body = || {
            lines
                .by_ref()
                .take_while(|l| *l != "}")
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        if let Some((name, ty)) = const_decl(line) {
            src.consts.push((name.to_string(), ty.to_string()));
        } else if let Some((name, rest)) = decl(line, "pub struct ") {
            let mut fields = Vec::new();
            if rest.trim_start().starts_with('(') {
                fields.push(("0".to_string(), rest.contains("(pub ")));
            } else if rest.ends_with('{') {
                fields = body().iter().filter_map(|l| field(l)).collect();
            }
            src.types.push(Item {
                name: name.to_string(),
                kind: ItemKind::Struct,
                attrs,
                fields,
            });
        } else if let Some((name, _)) = decl(line, "pub enum ") {
            let variants = body();
            src.types.push(Item {
                name: name.to_string(),
                kind: ItemKind::Enum,
                attrs,
                fields: variants
                    .iter()
                    .filter_map(|l| l.strip_prefix("    "))
                    .filter(|l| l.starts_with(|c: char| c.is_ascii_uppercase()))
                    .map(|l| (ident(l).to_string(), true))
                    .collect(),
            });
        } else if let Some((name, _)) = decl(line, "pub type ") {
            src.types.push(Item {
                name: name.to_string(),
                kind: ItemKind::Alias,
                attrs,
                fields: Vec::new(),
            });
        } else if let Some((name, rest)) = decl(line, "pub mod ") {
            if rest.trim() == "{" {
                for l in body() {
                    let l = l.strip_prefix("    ").unwrap_or(&l);
                    if let Some((c, ty)) = const_decl(l) {
                        src.consts.push((format!("{name}::{c}"), ty.to_string()));
                    } else if ["pub struct ", "pub enum ", "pub type "]
                        .iter()
                        .any(|p| l.starts_with(p))
                    {
                        return Err(format!("`{name}`: a type in an inline module: {l}").into());
                    }
                }
            }
        } else if let Some((name, _)) = decl(line, "macro_rules! ") {
            // An expansion's own items are two levels in; an `impl`'s are deeper.
            let made = body()
                .iter()
                .filter_map(|l| l.strip_prefix("        pub "))
                .filter(|l| {
                    ["struct ", "enum ", "type "]
                        .iter()
                        .any(|p| l.starts_with(p))
                })
                .count();
            macros.insert(name.to_string(), made);
        } else if line.starts_with("crate::c_abi! {") {
            // `{}`: every item by its default, and no type.
            let rows = if line.ends_with("{}") {
                String::new()
            } else {
                body().join("\n")
            };
            if src.rows.replace(rows).is_some() {
                return Err("two `c_abi!` blocks: a module has one".into());
            }
        } else if let Some((name, _)) = line.split_once('!')
            && let Some(made) = macros.get(name)
        {
            src.made += made;
        }
    }
    Ok(src)
}

/// The field a line of a struct's body declares, and whether it is public.
fn field(line: &str) -> Option<(String, bool)> {
    let l = line.strip_prefix("    ")?;
    let (l, public) = match l.strip_prefix("pub ") {
        Some(rest) => (rest, true),
        None => match l.strip_prefix("pub(") {
            Some(rest) => (rest.split_once(") ")?.1, false),
            None => (l, false),
        },
    };
    let l = l.strip_prefix("r#").unwrap_or(l);
    let name = ident(l);
    (!name.is_empty() && l[name.len()..].starts_with(':')).then(|| (name.to_string(), public))
}

/// How a constant of type `ty` is compared.
fn form(ty: &str) -> Form {
    match ty {
        "&[u8]" | "&'static [u8]" => Form::Bytes,
        "&str" | "&'static str" => Form::Str,
        _ if ty.starts_with("[u8;") => Form::Array,
        _ if ident(ty).len() == ty.len() => Form::Value,
        _ => Form::Other,
    }
}

/// A word of a `c_abi!` block. A name keeps its path, `aux_id::AUX_null` or `pf_rule.divert`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Name(String),
    Text(String),
    Mark(char),
}

/// The words of a `c_abi!` block, comments dropped.
fn tokens(rows: &str) -> Result<Vec<Tok>> {
    let mut out = Vec::new();
    for line in rows.lines() {
        let mut s = line.trim_start();
        while let Some(c) = s.chars().next() {
            if s.starts_with("//") {
                break;
            }
            if c == '"' {
                let end = s[1..]
                    .find('"')
                    .ok_or_else(|| format!("c_abi!: a string without its end: {line}"))?;
                out.push(Tok::Text(s[1..=end].to_string()));
                s = &s[end + 2..];
            } else if c.is_ascii_alphabetic() || c == '_' {
                let mut len = ident(s).len();
                for sep in ["::", "."] {
                    while let Some(next) = s[len..].strip_prefix(sep)
                        && !ident(next).is_empty()
                    {
                        len += sep.len() + ident(next).len();
                    }
                }
                out.push(Tok::Name(s[..len].to_string()));
                s = &s[len..];
            } else {
                out.push(Tok::Mark(c));
                s = &s[c.len_utf8()..];
            }
            s = s.trim_start();
        }
    }
    Ok(out)
}

/// The C name of a field of ours, when it has one by default.
fn default_field(name: &str) -> Option<String> {
    if let Some(n) = name.strip_prefix("_pad")
        && n.chars().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    Some(match name.strip_suffix('_') {
        Some(k) if KEYWORDS.contains(&k) => k.to_string(),
        _ => name.to_string(),
    })
}

/// The C enumerator of a variant of ours, by default.
fn default_enumerator(name: &str) -> String {
    if name.contains('_') || !name.contains(|c: char| c.is_ascii_lowercase()) {
        return name.to_string();
    }
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

/// What a row says of one field.
#[derive(Clone, Debug, PartialEq, Eq)]
enum FieldRow {
    /// `f`
    Named,
    /// `f = "u.b"`
    Path(String),
    /// `f: bits`, `f: rust`
    NotBound,
}

/// The rows of a `c_abi!` block.
#[derive(Debug, Default)]
struct Rows {
    after: Vec<String>,
    kernel_after: Vec<String>,
    /// The `const C = RUST` rows, by our name.
    renamed: BTreeMap<String, String>,
    /// The names of `kernel`, `rust`, `unchecked` and `differs` rows.
    names: Vec<(String, Class)>,
    align_differs: Vec<(String, String)>,
    types: Vec<TypeRow>,
}

/// A `struct`, `union`, `typedef` or `enum` row.
#[derive(Debug, PartialEq, Eq)]
struct TypeRow {
    tag: Tag,
    c: String,
    rust: String,
    kernel: bool,
    fields: Vec<(String, FieldRow)>,
}

/// The rows of a block's text.
fn read_rows(text: &str) -> Result<Rows> {
    let toks = tokens(text)?;
    let mut rows = Rows::default();
    for row in toks.split(|t| *t == Tok::Mark(';')) {
        if row.is_empty() {
            continue;
        }
        read_row(row, &mut rows).ok_or_else(|| {
            let words: Vec<String> = row
                .iter()
                .map(|t| match t {
                    Tok::Name(n) => n.clone(),
                    Tok::Text(s) => format!("{s:?}"),
                    Tok::Mark(c) => c.to_string(),
                })
                .collect();
            format!("c_abi!: not a row: {}", words.join(" "))
        })?;
    }
    if toks.last().is_some_and(|t| *t != Tok::Mark(';')) {
        return Err("c_abi!: the last row has no `;`".into());
    }
    Ok(rows)
}

/// Reads one row into `rows`; `None` when it is not one.
fn read_row(row: &[Tok], rows: &mut Rows) -> Option<()> {
    let word = |t: Option<&Tok>| match t {
        Some(Tok::Name(n)) => Some(n.clone()),
        _ => None,
    };
    let texts = |list: &[Tok]| -> Option<Vec<String>> {
        comma_list(list)
            .iter()
            .map(|one| match one {
                [Tok::Text(s)] => Some(s.clone()),
                _ => None,
            })
            .collect()
    };
    let first = word(row.first())?;
    let (kernel, row) = match first.as_str() {
        "kernel" => (true, &row[1..]),
        _ => (false, row),
    };
    let tag = match word(row.first())?.as_str() {
        "struct" => Some(Tag::Struct),
        "union" => Some(Tag::Union),
        "typedef" => Some(Tag::Typedef),
        "enum" => Some(Tag::Enum),
        _ => None,
    };
    if let Some(tag) = tag {
        let [_, Tok::Name(c), Tok::Mark('='), Tok::Name(rust), rest @ ..] = row else {
            return None;
        };
        let fields = match rest {
            [] => Vec::new(),
            [Tok::Mark('{'), list @ .., Tok::Mark('}')] => comma_list(list)
                .iter()
                .map(|one| match one {
                    [Tok::Name(f)] => Some((f.clone(), FieldRow::Named)),
                    [Tok::Name(f), Tok::Mark('='), Tok::Text(p)] => {
                        Some((f.clone(), FieldRow::Path(p.clone())))
                    }
                    [Tok::Name(f), Tok::Mark(':'), Tok::Name(m)] if m == "bits" || m == "rust" => {
                        Some((f.clone(), FieldRow::NotBound))
                    }
                    _ => None,
                })
                .collect::<Option<_>>()?,
            _ => return None,
        };
        rows.types.push(TypeRow {
            tag,
            c: c.clone(),
            rust: rust.clone(),
            kernel,
            fields,
        });
        return Some(());
    }
    if let [Tok::Name(k), Tok::Name(c), Tok::Mark('='), Tok::Name(rust)] = row
        && k == "const"
    {
        if kernel {
            rows.names.push((rust.clone(), Class::Kernel));
        }
        return rows
            .renamed
            .insert(rust.clone(), c.clone())
            .is_none()
            .then_some(());
    }
    match (first.as_str(), row) {
        ("kernel", [Tok::Name(a), list @ ..])
            if a == "after" && matches!(list.first(), Some(Tok::Text(_))) =>
        {
            rows.kernel_after.extend(texts(list)?);
        }
        ("after", [_, list @ ..]) => rows.after.extend(texts(list)?),
        ("kernel", list) | ("rust", [_, list @ ..]) => {
            let class = if kernel { Class::Kernel } else { Class::Rust };
            for one in comma_list(list) {
                let [Tok::Name(n)] = one else { return None };
                rows.names.push((n.clone(), class.clone()));
            }
        }
        ("differs", [_, Tok::Name(a), Tok::Name(t), Tok::Text(why)]) if a == "align" => {
            rows.align_differs.push((t.clone(), why.clone()));
        }
        ("differs", [_, Tok::Name(n), Tok::Text(why)]) => {
            rows.names.push((n.clone(), Class::Differs(why.clone())));
        }
        ("unchecked", [_, Tok::Name(n), Tok::Text(why)]) => {
            rows.names.push((n.clone(), Class::Unchecked(why.clone())));
        }
        _ => return None,
    }
    Some(())
}

/// The parts of a comma-separated list, a trailing comma allowed.
fn comma_list(list: &[Tok]) -> Vec<&[Tok]> {
    let mut parts: Vec<&[Tok]> = list.split(|t| *t == Tok::Mark(',')).collect();
    if parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    parts
}

/// Applies the rows of a bound module to what it defines. Every slip is reported, not the
/// first alone.
fn bind(path: &str, src: &Source, mut rows: Rows) -> std::result::Result<Module, Vec<String>> {
    let mut errors = Vec::new();
    let mut names: BTreeMap<String, Class> = BTreeMap::new();
    for (n, class) in rows.names {
        if names.insert(n.clone(), class).is_some() {
            errors.push(format!("`{n}` has two rows"));
        }
    }
    let mut aligns: BTreeMap<String, String> = rows.align_differs.into_iter().collect();
    let mut m = Module {
        path: path.to_string(),
        headers: src.headers.clone(),
        after: rows.after,
        kernel_after: rows.kernel_after,
        ..Module::default()
    };
    if m.headers.is_empty() {
        errors.push("no `//! Upstream: sys/...h` line names a header".to_string());
    }
    // A `cfg`-split constant is defined once per architecture under one name.
    let mut seen = BTreeSet::new();
    for (name, ty) in &src.consts {
        if !seen.insert(name) {
            continue;
        }
        let class = names.remove(name).unwrap_or(Class::C);
        let form = form(ty);
        let compared = matches!(class, Class::C | Class::Kernel | Class::Differs(_));
        if compared && form == Form::Other {
            errors.push(format!(
                "`{name}`: a `{ty}` cannot be compared: `unchecked {name} \"why\";`"
            ));
        }
        if matches!(class, Class::Differs(_)) && form != Form::Value {
            errors.push(format!(
                "`{name}`: only an integer can have a `differs` row"
            ));
        }
        // An inline module is ours, not the C's.
        let c = rows
            .renamed
            .remove(name)
            .unwrap_or_else(|| name.rsplit("::").next().unwrap_or(name).to_string());
        m.consts.push(Const {
            name: name.clone(),
            c,
            form,
            class,
        });
    }
    let mut type_rows: BTreeMap<String, TypeRow> = BTreeMap::new();
    for r in rows.types {
        if let Some(old) = type_rows.insert(r.rust.clone(), r) {
            errors.push(format!("`{}` has two rows", old.rust));
        }
    }
    for item in &src.types {
        let name = &item.name;
        if let Some(class) = names.remove(name) {
            match class {
                Class::Rust | Class::Unchecked(_) => m.loose_types.push((name.clone(), class)),
                _ => errors.push(format!(
                    "`{name}` is a type: `kernel struct x = {name};`, or `differs align`"
                )),
            }
            continue;
        }
        let Some(row) = type_rows.remove(name) else {
            errors.push(format!(
                "the type `{name}` is not bound: `struct x = {name};`, or a `rust` or \
                 `unchecked` row"
            ));
            continue;
        };
        if item.kind == ItemKind::Struct
            && !["repr(C", "repr(transparent)"]
                .iter()
                .any(|r| item.attrs.contains(r))
        {
            errors.push(format!("`{name}` is bound and has no `#[repr(C)]`"));
        }
        if (item.kind == ItemKind::Enum) != (row.tag == Tag::Enum) && item.kind != ItemKind::Alias {
            errors.push(format!(
                "`{name}`: an `enum` row binds a Rust `enum` or `type`"
            ));
        }
        let mut given: BTreeMap<String, FieldRow> = BTreeMap::new();
        for (f, r) in row.fields {
            if given.insert(f.clone(), r).is_some() {
                errors.push(format!("`{name}.{f}` is named twice"));
            }
        }
        let mut fields = Vec::new();
        for (f, public) in &item.fields {
            let c = match given.remove(f) {
                Some(FieldRow::Path(p)) => Some(p),
                Some(FieldRow::NotBound) => None,
                Some(FieldRow::Named) | None if item.kind == ItemKind::Enum => {
                    Some(default_enumerator(f))
                }
                // A tuple structure is its one field: the size and the alignment say it.
                Some(FieldRow::Named) | None if f == "0" => None,
                Some(FieldRow::Named) => Some(f.clone()),
                None => default_field(f),
            };
            if c.is_some() && !public {
                errors.push(format!(
                    "`{name}.{f}` is private, out of the check's reach: `{f}: rust`"
                ));
            }
            fields.push((f.clone(), c));
        }
        for f in given.keys() {
            errors.push(format!("`{name}` has no field `{f}`"));
        }
        m.types.push(Type {
            rust: name.clone(),
            tag: row.tag,
            c: row.c,
            kernel: row.kernel,
            alias: item.kind == ItemKind::Alias,
            fields,
            align_differs: aligns.remove(name),
        });
    }
    // The rows left name types the scanner did not see: the module's macros make them, and the
    // compiler refuses the row of one that does not exist.
    if type_rows.len() != src.made {
        errors.push(format!(
            "the module's macros make {} types and {} rows name one not written out ({}): each \
             needs its row, with the fields to check",
            src.made,
            type_rows.len(),
            type_rows.keys().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    for (name, row) in type_rows {
        m.types.push(Type {
            fields: row
                .fields
                .into_iter()
                .map(|(f, r)| {
                    let c = match r {
                        FieldRow::Path(p) => Some(p),
                        FieldRow::NotBound => None,
                        FieldRow::Named if row.tag == Tag::Enum => Some(default_enumerator(&f)),
                        FieldRow::Named => default_field(&f),
                    };
                    (f, c)
                })
                .collect(),
            tag: row.tag,
            c: row.c,
            kernel: row.kernel,
            alias: false,
            align_differs: aligns.remove(&name),
            rust: name,
        });
    }
    for n in names.keys().chain(aligns.keys()).chain(rows.renamed.keys()) {
        errors.push(format!(
            "a row names `{n}`, which the module does not define"
        ));
    }
    if errors.is_empty() {
        Ok(m)
    } else {
        Err(errors)
    }
}

/// Every module of the crate at `dir`: those bound, and those not yet.
fn scan(dir: &Path) -> Result<(Vec<Module>, Vec<Unbound>)> {
    let mut files = Vec::new();
    crate::walk_rs(dir, &mut files)?;
    files.sort();
    let (mut bound, mut unbound, mut errors) = (Vec::new(), Vec::new(), Vec::new());
    for file in files {
        let path = file.strip_prefix(dir)?.to_string_lossy().into_owned();
        let src = read_source(&fs::read_to_string(&file)?).map_err(|e| format!("{path}: {e}"))?;
        let items = src.consts.len() + src.types.len() + src.made;
        match &src.rows {
            Some(text) => {
                let rows = read_rows(text).map_err(|e| format!("{path}: {e}"))?;
                match bind(&path, &src, rows) {
                    Ok(m) => bound.push(m),
                    Err(es) => errors.extend(es.into_iter().map(|e| format!("{path}: {e}"))),
                }
            }
            None if items > 0 => unbound.push((path, items)),
            None => {}
        }
    }
    if errors.is_empty() {
        Ok((bound, unbound))
    } else {
        Err(format!(
            "{} slips in the bindings:\n  {}",
            errors.len(),
            errors.join("\n  ")
        )
        .into())
    }
}

/// A name as part of a C identifier.
fn flat(name: &str) -> String {
    name.replace("::", "__")
}

/// The C declaration of a bound type.
fn c_type(t: &Type) -> String {
    let word = match t.tag {
        Tag::Struct => "struct ",
        Tag::Union => "union ",
        Tag::Enum => "enum ",
        Tag::Typedef => "",
    };
    match t.c.split_once('.') {
        Some((outer, member)) => format!("__typeof__((({word}{outer} *)0)->{member})"),
        None => format!("{word}{}", t.c),
    }
}

/// The C file that asks the headers of `m` for what is bound: a `const` object per question.
/// `kernel` picks the questions, those of the `kernel` rows or all the others.
fn probe(m: &Module, kernel: bool) -> String {
    let mut c = String::new();
    let after = if kernel && !m.kernel_after.is_empty() {
        &m.kernel_after
    } else {
        &m.after
    };
    for h in after.iter().chain(&m.headers) {
        let _ = writeln!(c, "#include <{h}>");
    }
    for k in &m.consts {
        let (id, name) = (flat(&k.name), &k.c);
        let asked = match k.class {
            Class::C | Class::Differs(_) => !kernel,
            Class::Kernel => kernel,
            Class::Rust | Class::Unchecked(_) => false,
        };
        if asked && k.form == Form::Value {
            let _ = writeln!(c, "const __int128 emi_c_{id} = (__int128)({name});");
        } else if asked {
            let _ = writeln!(c, "const unsigned char emi_t_{id}[] = {name};");
        }
        // A `rust` name the headers define is not ours, a `kernel` one that userland sees is
        // not the kernel's alone. The preprocessor answers, so for macros only.
        if k.class == Class::Rust || (k.class == Class::Kernel && !kernel) {
            let _ = writeln!(c, "#ifdef {name}\nconst __int128 emi_d_{id} = 1;\n#endif");
        }
    }
    for t in m.types.iter().filter(|t| t.kernel == kernel) {
        let r = &t.rust;
        // `enum _`: the enumerators of an unnamed C `enum`, or macros.
        if t.c != "_" {
            let _ = writeln!(c, "typedef {} emi_{r};", c_type(t));
            let _ = writeln!(c, "const __int128 emi_s_{r} = sizeof(emi_{r});");
        }
        if t.tag == Tag::Enum {
            for (f, e) in &t.fields {
                if let Some(e) = e {
                    let _ = writeln!(c, "const __int128 emi_c_{r}__{f} = {e};");
                }
            }
            continue;
        }
        let _ = writeln!(c, "const __int128 emi_a_{r} = _Alignof(emi_{r});");
        if t.alias {
            // 1 for a signed integer type, 2 for an unsigned one, 0 for any other.
            let _ = writeln!(
                c,
                "const __int128 emi_g_{r} = _Generic((emi_{r} *)0, \
                 char *: (char)-1 < 0 ? 1 : 2, signed char *: 1, short *: 1, int *: 1, \
                 long *: 1, long long *: 1, unsigned char *: 2, unsigned short *: 2, \
                 unsigned int *: 2, unsigned long *: 2, unsigned long long *: 2, default: 0);"
            );
        }
        for (f, member) in &t.fields {
            if let Some(member) = member {
                let _ = writeln!(
                    c,
                    "const __int128 emi_o_{r}__{f} = __builtin_offsetof(emi_{r}, {member}), \
                     emi_z_{r}__{f} = sizeof(((emi_{r} *)0)->{member});"
                );
            }
        }
    }
    c
}

/// The value of a probe's object.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Int(i128),
    /// A string's bytes, without the NUL that ends it.
    Bytes(Vec<u8>),
}

/// The probe's objects in clang's LLVM text: `@emi_c_X = dso_local constant i128 16, align 16`
/// and `@emi_t_X = dso_local constant [4 x i8] c"all\00", align 1`.
fn read_ir(ir: &str) -> Result<BTreeMap<String, Value>> {
    let mut out = BTreeMap::new();
    for line in ir.lines().filter(|l| l.starts_with("@emi_")) {
        let unread = || format!("clang's text not understood: {line}");
        let (name, rest) = line[1..].split_once(" = ").ok_or_else(unread)?;
        let (_, value) = rest.split_once("constant ").ok_or_else(unread)?;
        let value = if let Some(n) = value.strip_prefix("i128 ") {
            let n = n.split(',').next().unwrap_or(n);
            Value::Int(n.trim().parse().map_err(|_| unread())?)
        } else {
            let (_, text) = value.split_once(" x i8] ").ok_or_else(unread)?;
            if text.starts_with("zeroinitializer") {
                Value::Bytes(Vec::new())
            } else {
                let text = text.strip_prefix("c\"").ok_or_else(unread)?;
                Value::Bytes(ir_bytes(text).ok_or_else(unread)?)
            }
        };
        out.insert(name.to_string(), value);
    }
    Ok(out)
}

/// The bytes of an LLVM string up to its closing quote (`\` and two hex digits escape), the
/// NUL that ends a C string dropped.
fn ir_bytes(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut b = text.bytes();
    loop {
        match b.next()? {
            b'"' => break,
            b'\\' => {
                let (hi, lo) = (b.next()?, b.next()?);
                let hex = |d: u8| (d as char).to_digit(16);
                out.push(u8::try_from(hex(hi)? * 16 + hex(lo)?).ok()?);
            }
            c => out.push(c),
        }
    }
    if out.last() == Some(&0) {
        out.pop();
    }
    Some(out)
}

/// The compiler and where it finds the headers.
struct Clang {
    program: PathBuf,
    include: PathBuf,
    /// The pin's own `include/` and `sys/`.
    libc: PathBuf,
    sys: PathBuf,
}

impl Clang {
    /// The LLVM text of the C file `c`.
    fn emit(&self, c: &str, kernel: bool) -> Result<String> {
        let mut cmd = Command::new(&self.program);
        cmd.arg(format!("--target={TARGET}"))
            .args(["-x", "c", "-", "-S", "-emit-llvm", "-O0", "-o", "-"])
            .args([
                "-w",
                "-ffreestanding",
                "-fno-caret-diagnostics",
                "-nostdinc",
            ])
            .arg("-isystem")
            .arg(&self.include);
        if kernel {
            cmd.arg("-D_KERNEL").arg("-isystem").arg(&self.sys);
        } else {
            cmd.arg("-isystem").arg(&self.libc);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{}: {e}", self.program.display()))?;
        // clang reads its whole input before it writes: no deadlock on the pipes.
        let fed = child
            .stdin
            .take()
            .ok_or("clang: no stdin")?
            .write_all(c.as_bytes());
        let out = child.wait_with_output()?;
        if !out.status.success() {
            let said = String::from_utf8_lossy(&out.stderr);
            let errors: Vec<&str> = said.lines().filter(|l| l.contains("error")).collect();
            return Err(format!("  {}", errors.join("\n  ")).into());
        }
        fed?;
        Ok(String::from_utf8(out.stdout)?)
    }

    /// Everything asked of the headers of `m`.
    fn ask(&self, m: &Module) -> Result<BTreeMap<String, Value>> {
        let mut values = BTreeMap::new();
        let has_kernel =
            m.types.iter().any(|t| t.kernel) || m.consts.iter().any(|k| k.class == Class::Kernel);
        for kernel in [false, true] {
            if kernel && !has_kernel {
                continue;
            }
            let ir = self.emit(&probe(m, kernel), kernel).map_err(|e| {
                format!(
                    "{}{}: the headers do not answer:\n{e}",
                    m.path,
                    if kernel { " (-D_KERNEL)" } else { "" }
                )
            })?;
            values.extend(read_ir(&ir)?);
        }
        let public: Vec<&str> = m
            .consts
            .iter()
            .filter(|k| values.contains_key(&format!("emi_d_{}", flat(&k.name))))
            .map(|k| k.name.as_str())
            .collect();
        if public.is_empty() {
            Ok(values)
        } else {
            Err(format!(
                "{}: a `rust` or `kernel` row names what the header defines for userland: {}",
                m.path,
                public.join(", ")
            )
            .into())
        }
    }
}

/// A number as the generated file writes it: hexadecimal when long (an ioctl, a mask).
fn number(n: i128) -> String {
    if n >= 0x10000 {
        format!("{n:#x}")
    } else {
        n.to_string()
    }
}

/// The assertions of one module, as a `const` block.
fn module_text(m: &Module, values: &BTreeMap<String, Value>) -> Result<String> {
    let int = |key: String| match values.get(&key) {
        Some(Value::Int(n)) => Ok(number(*n)),
        _ => Err(format!("{}: clang gave no number for {key}", m.path)),
    };
    let (mut vals, mut texts, mut signs) = (String::new(), String::new(), String::new());
    let (mut differs, mut layouts) = (String::new(), String::new());
    for k in &m.consts {
        let (name, id) = (&k.name, flat(&k.name));
        match (&k.class, k.form) {
            (Class::Rust | Class::Unchecked(_), _) => {}
            (Class::Differs(_), _) => {
                let _ = writeln!(
                    differs,
                    "        {name}: not {};",
                    int(format!("emi_c_{id}"))?
                );
            }
            (_, Form::Value) => {
                let _ = writeln!(vals, "        {name} = {};", int(format!("emi_c_{id}"))?);
            }
            (_, form) => {
                let Some(Value::Bytes(b)) = values.get(&format!("emi_t_{id}")) else {
                    return Err(format!("{}: clang gave no string for {name}", m.path).into());
                };
                let expr = match form {
                    Form::Str => format!("{name}.as_bytes()"),
                    Form::Array => format!("&{name}"),
                    _ => name.clone(),
                };
                let _ = writeln!(texts, "        {expr} => b\"{}\";", b.escape_ascii());
            }
        }
    }
    for t in &m.types {
        let r = &t.rust;
        if t.tag == Tag::Enum {
            for (f, e) in &t.fields {
                if e.is_some() {
                    let v = int(format!("emi_c_{r}__{f}"))?;
                    let _ = writeln!(vals, "        {r}::{f} = {v};");
                }
            }
            continue;
        }
        let align = int(format!("emi_a_{r}"))?;
        if t.align_differs.is_some() {
            let _ = writeln!(differs, "        align {r}: not {align};");
        }
        if t.alias {
            match int(format!("emi_g_{r}"))?.as_str() {
                "1" => signs.push_str(&format!("        {r}: signed;\n")),
                "2" => signs.push_str(&format!("        {r}: unsigned;\n")),
                _ => {}
            }
        }
        let _ = write!(
            layouts,
            "    // {}\n    c_layout! {{ {r}: {}, {} {{",
            c_label(t),
            int(format!("emi_s_{r}"))?,
            if t.align_differs.is_some() {
                "_"
            } else {
                &align
            }
        );
        let mut empty = true;
        for (f, c) in &t.fields {
            if c.is_some() {
                let off = int(format!("emi_o_{r}__{f}"))?;
                let size = int(format!("emi_z_{r}__{f}"))?;
                let _ = write!(layouts, "\n        {f}: {off}, {size};");
                empty = false;
            }
        }
        layouts.push_str(if empty { "} }\n" } else { "\n    } }\n" });
    }
    let mut out = format!(
        "// {}: {}\nconst _: () = {{\n    use crate::{}::*;\n\n",
        m.path,
        m.headers.join(", "),
        m.path.trim_end_matches(".rs").replace('/', "::")
    );
    for (mac, body) in [
        ("c_value", vals),
        ("c_string", texts),
        ("c_differs", differs),
        ("c_sign", signs),
    ] {
        if !body.is_empty() {
            let _ = write!(out, "    {mac}! {{\n{body}    }}\n");
        }
    }
    out.push_str(&layouts);
    out.push_str("};\n");
    Ok(out)
}

/// A bound type's C name, for the reader of the generated file.
fn c_label(t: &Type) -> String {
    match t.tag {
        Tag::Struct => format!("struct {}", t.c),
        Tag::Union => format!("union {}", t.c),
        Tag::Enum => format!("enum {}", t.c),
        Tag::Typedef => t.c.clone(),
    }
}

/// The whole generated file: the zones of `layout.rs`, the author's block alone, since the
/// numbers are clang's and no header's text is here.
fn expectations(modules: &[(&Module, BTreeMap<String, Value>)]) -> Result<String> {
    let mut code = String::from(
        "//! The C headers' values and layouts for arm64, asserted of the modules of this crate.\n\
         //!\n\
         //! DO NOT EDIT: this file is generated by `cargo xtask abi-headers --arch arm64`\n\
         //! (`tools/xtask/src/abiheaders.rs`) from the pin's headers, with DevTools' clang, and\n\
         //! from the `c_abi!` rows. An assertion that fails here says that a definition of this\n\
         //! crate is not the header's: fix the definition, never this file.\n\n\
         #![allow(\n    clippy::wildcard_imports,\n    \
         reason = \"generated: each block names all of one module\"\n)]\n",
    );
    for (m, values) in modules {
        code.push('\n');
        code.push_str(&module_text(m, values)?);
    }
    Ok(format!(
        "{}\n{}\n{}\n\n{}\n{code}{}\n",
        "/* <LICENSES> */",
        crate::layout::AUTHOR_BLOCK.trim_end(),
        "/* </LICENSES> */",
        "/* <CODE> */",
        "/* </CODE> */"
    ))
}

/// Refuses a reference tree that is not its pin's: the release's headers are copied from it.
fn reference_is_the_pins(root: &Path) -> Result<()> {
    let repo = root.join(crate::REFERENCE_DIR);
    let pinned = fs::read_to_string(root.join("reference/PINNED.md"))?;
    let pin = pinned
        .lines()
        .find_map(|l| l.strip_prefix("Commit:"))
        .ok_or("reference/PINNED.md: no `Commit:` line")?
        .trim();
    let head = crate::git(&repo, &["rev-parse", "HEAD"])?;
    if head != pin {
        return Err(format!("{}: at {head}, not at the pin {pin}", crate::REFERENCE_DIR).into());
    }
    let status = ["--no-optional-locks", "status", "--porcelain", "--"];
    let changed = crate::git(&repo, &[&status[..], &["sys", "include"]].concat())?;
    if changed.is_empty() {
        Ok(())
    } else {
        Err(format!("{}: changed from its pin:\n{changed}", crate::REFERENCE_DIR).into())
    }
}

/// Asks clang for every module, a few at a time, in the modules' order.
fn ask_all<'a>(
    clang: &Clang,
    modules: &'a [Module],
) -> Result<Vec<(&'a Module, BTreeMap<String, Value>)>> {
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let answers = std::sync::Mutex::new(BTreeMap::new());
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(m) = modules.get(i) else { break };
                    let answer = clang.ask(m).map_err(|e| e.to_string());
                    if let Ok(mut a) = answers.lock() {
                        a.insert(i, answer);
                    }
                }
            });
        }
    });
    let answers = answers.into_inner().map_err(|_| "a worker panicked")?;
    let mut out = Vec::new();
    let mut errors = Vec::new();
    for (m, answer) in modules.iter().zip(answers.into_values()) {
        match answer {
            Ok(v) => out.push((m, v)),
            Err(e) => errors.push(e),
        }
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors.join("\n").into())
    }
}

/// The run's report: what is bound, each exception with its reason, and what is not bound yet.
fn summary(bound: &[Module], unbound: &[Unbound]) -> String {
    let consts = || bound.iter().flat_map(|m| &m.consts);
    let types = || bound.iter().flat_map(|m| &m.types);
    let of = |c: Class| consts().filter(|k| k.class == c).count();
    let fields = types().flat_map(|t| &t.fields).filter(|f| f.1.is_some());
    let mut notes = Vec::new();
    for m in bound {
        let names = m.consts.iter().map(|k| (&k.name, &k.class));
        for (name, class) in names.chain(m.loose_types.iter().map(|(n, c)| (n, c))) {
            match class {
                Class::Differs(why) => notes.push(format!("differs: {}: {name}: {why}", m.path)),
                Class::Unchecked(why) => {
                    notes.push(format!("unchecked: {}: {name}: {why}", m.path));
                }
                _ => {}
            }
        }
        for t in &m.types {
            if let Some(why) = &t.align_differs {
                notes.push(format!("differs: {}: align {}: {why}", m.path, t.rust));
            }
        }
    }
    let rust_types = bound
        .iter()
        .flat_map(|m| &m.loose_types)
        .filter(|(_, c)| *c == Class::Rust)
        .count();
    let mut out = format!(
        "abi-headers: arm64: {} modules bound: {} constants and {} types ({} fields and \
         enumerators) held to the C headers, {} constants and {} types of them under _KERNEL; {} \
         names of ours alone; {} differ or are unchecked\n",
        bound.len(),
        consts()
            .filter(|k| matches!(k.class, Class::C | Class::Kernel))
            .count(),
        types().count(),
        fields.count(),
        of(Class::Kernel),
        types().filter(|t| t.kernel).count(),
        of(Class::Rust) + rust_types,
        notes.len(),
    );
    for n in notes {
        let _ = writeln!(out, "  {n}");
    }
    if unbound.is_empty() {
        out.push_str("abi-headers: every module of sysdefs is bound\n");
    } else {
        let _ = writeln!(
            out,
            "abi-headers: NOT BOUND, so not checked: {} modules, {} public constants and types:",
            unbound.len(),
            unbound.iter().map(|u| u.1).sum::<usize>()
        );
        for (path, items) in unbound {
            let _ = writeln!(out, "  {path} ({items})");
        }
    }
    out
}

/// The lines of `new` that are not in `old` and the reverse, the first few.
fn difference(old: &str, new: &str) -> String {
    let (olds, news): (BTreeSet<&str>, BTreeSet<&str>) =
        (old.lines().collect(), new.lines().collect());
    let gone = old.lines().filter(|l| !news.contains(l));
    let come = new.lines().filter(|l| !olds.contains(l));
    gone.map(|l| format!("  tracked: {}", l.trim()))
        .take(10)
        .chain(come.map(|l| format!("  headers: {}", l.trim())).take(10))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `cargo xtask abi-headers --arch arm64 [--check]`.
pub fn abi_headers(root: &Path, args: &[&str]) -> Result<()> {
    crate::manual::arch_arm64(args)?;
    let bin = std::env::var_os("EMIBSD_LLVM_BIN").ok_or(
        "$EMIBSD_LLVM_BIN is not set: the bin/ of DevTools' LLVM (the justfile sets it: `just \
         abi-headers`)",
    )?;
    reference_is_the_pins(root)?;
    let (bound, unbound) = scan(&root.join(SYSDEFS))?;
    let include = root.join("target/abi-headers/arm64/include");
    crate::manual::copy_headers(root, &include)?;
    let reference = root.join(crate::REFERENCE_DIR);
    let clang = Clang {
        program: PathBuf::from(bin).join("clang"),
        include,
        libc: reference.join("include"),
        sys: reference.join("sys"),
    };
    let text = expectations(&ask_all(&clang, &bound)?)?;
    print!("{}", summary(&bound, &unbound));
    let path = root.join(EXPECTATIONS);
    let tracked = fs::read_to_string(&path).unwrap_or_default();
    if tracked == text {
        println!("abi-headers: {EXPECTATIONS} is up to date");
    } else if args.contains(&"--check") {
        return Err(format!(
            "{EXPECTATIONS} is not what the headers say:\n{}\nrun `just abi-headers` and `just \
             build`: a definition that fails is the one to look at",
            difference(&tracked, &text)
        )
        .into());
    } else {
        fs::write(&path, text)?;
        println!("abi-headers: wrote {EXPECTATIONS}; a build of sysdefs evaluates it");
    }
    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// A module as `sysdefs` has them. `@CODE@` keeps the zone marker off a line of this file.
    const FIXTURE: &str = r#"@CODE@
//! `<sys/fix.h>`.
//!
//! Upstream: sys/sys/fix.h @ 3ce1f3f79392
//! Upstream: sys/kern/kern_fix.c @ 3ce1f3f79392

crate::c_abi! {
    after "sys/types.h"; // for u_int
    kernel after "sys/param.h";
    struct fix = Fix { f_vhl: bits, f_data = "f_un.data" };
    struct fix.f_rate = FixRate;
    typedef fix_t = FixT;
    enum fix_kind = FixKind;
    kernel FIX_KERNEL, aux_id::FIX_AUX;
    rust FIX_OURS, FixOurs;
    unchecked FIX_TABLE "a table";
    differs FIX_LESS "fewer here";
    differs align FixTag "byte aligned";
    struct fix_tag = FixTag;
    const _FIX_OLD = FIX_OLD;
}

/// The size.
pub const FIX_MAX: usize = 0x20_0000;
pub const FIX_NEG: i32 = -2;
pub const FIX_NAME: &[u8] = b"fix\0";
pub const FIX_WORD: &str = "a\"b";
pub const FIX_KERNEL: u32 = 3;
pub const FIX_OURS: u32 = 4;
pub const FIX_TABLE: [&str; 2] = ["a", "b"];
pub const FIX_LESS: usize = 8;
pub const FIX_OLD: u8 = 1;
const FIX_PRIVATE: u32 = 9;

pub mod aux_id {
    pub const FIX_AUX: u64 = 6;
}

pub type FixT = i32;

#[repr(C)]
#[derive(
    Clone, Copy,
)]
pub struct Fix {
    /// Two nibbles.
    pub f_vhl: u8,
    pub _pad: [u8; 3],
    pub type_: u32,
    pub f_data: u64,
    pub f_rate: FixRate,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FixRate {
    pub limit: u32,
    pub seconds: u32,
}

#[repr(C)]
pub struct FixTag {
    pub tag: [u8; 4],
}

pub struct FixOurs {
    private: u32,
}

#[repr(u32)]
pub enum FixKind {
    FixNone = 0,
    FIX_LAST = 7,
}

pub const fn fix_round(x: usize) -> usize {
    x + FIX_PRIVATE as usize
}
@END@
"#;

    /// Recorded from DevTools' clang (`llvm-23.1.4+emibsd.7`): the fixture's two probes over
    /// ```c
    /// #define FIX_MAX 0x200000
    /// #define FIX_NEG -2
    /// #define FIX_NAME "fix"
    /// #define FIX_WORD "a\"b"
    /// #define FIX_LESS 9
    /// #define _FIX_OLD 1
    /// #ifdef _KERNEL
    /// #define FIX_KERNEL 3
    /// #define FIX_AUX 6
    /// #endif
    /// typedef int fix_t;
    /// enum fix_kind { fix_none, FIX_LAST = 7 };
    /// struct fix {
    ///     u_char vl:4, vh:4;
    ///     int type;
    ///     union { long l; void *data; } f_un;
    ///     struct { u_int limit; u_int seconds; } f_rate;
    /// };
    /// struct fix_tag { u_int tag; };
    /// ```
    const IR: &str = r#"
source_filename = "-"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32"
target triple = "aarch64-unknown-openbsd"
@emi_c_FIX_MAX = dso_local constant i128 2097152, align 16
@emi_c_FIX_NEG = dso_local constant i128 -2, align 16
@emi_t_FIX_NAME = dso_local constant [4 x i8] c"fix\00", align 1
@emi_t_FIX_WORD = dso_local constant [4 x i8] c"a\22b\00", align 1
@emi_c_FIX_LESS = dso_local constant i128 9, align 16
@emi_c_FIX_OLD = dso_local constant i128 1, align 16
@emi_s_FixT = dso_local constant i128 4, align 16
@emi_a_FixT = dso_local constant i128 4, align 16
@emi_g_FixT = dso_local constant i128 1, align 16
@emi_s_Fix = dso_local constant i128 24, align 16
@emi_a_Fix = dso_local constant i128 8, align 16
@emi_o_Fix__type_ = dso_local constant i128 4, align 16
@emi_z_Fix__type_ = dso_local constant i128 4, align 16
@emi_o_Fix__f_data = dso_local constant i128 8, align 16
@emi_z_Fix__f_data = dso_local constant i128 8, align 16
@emi_o_Fix__f_rate = dso_local constant i128 16, align 16
@emi_z_Fix__f_rate = dso_local constant i128 8, align 16
@emi_s_FixRate = dso_local constant i128 8, align 16
@emi_a_FixRate = dso_local constant i128 4, align 16
@emi_o_FixRate__limit = dso_local constant i128 0, align 16
@emi_z_FixRate__limit = dso_local constant i128 4, align 16
@emi_o_FixRate__seconds = dso_local constant i128 4, align 16
@emi_z_FixRate__seconds = dso_local constant i128 4, align 16
@emi_s_FixTag = dso_local constant i128 4, align 16
@emi_a_FixTag = dso_local constant i128 4, align 16
@emi_o_FixTag__tag = dso_local constant i128 0, align 16
@emi_z_FixTag__tag = dso_local constant i128 4, align 16
@emi_s_FixKind = dso_local constant i128 4, align 16
@emi_c_FixKind__FixNone = dso_local constant i128 0, align 16
@emi_c_FixKind__FIX_LAST = dso_local constant i128 7, align 16
source_filename = "-"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32"
target triple = "aarch64-unknown-openbsd"
@emi_c_FIX_KERNEL = dso_local constant i128 3, align 16
@emi_c_aux_id__FIX_AUX = dso_local constant i128 6, align 16
"#;

    fn fixture() -> String {
        FIXTURE
            .replace("@CODE@", "/* <CODE> */")
            .replace("@END@", "/* </CODE> */")
    }

    fn module(text: &str) -> std::result::Result<Module, Vec<String>> {
        let src = read_source(text).map_err(|e| vec![e.to_string()])?;
        let rows =
            read_rows(src.rows.as_deref().unwrap_or_default()).map_err(|e| vec![e.to_string()])?;
        bind("net/fix.rs", &src, rows)
    }

    /// The generated file for the fixture `text`, with the recorded answers.
    fn generated(text: &str) -> String {
        let m = module(text).unwrap();
        let values = read_ir(IR).unwrap();
        expectations(&[(&m, values)]).unwrap()
    }

    /// What rustc says of a crate made of `sysdefs`' macros, the fixture `text` as `net::fix`
    /// and the generated file `check`: nothing when every assertion holds.
    fn build(name: &str, text: &str, check: &str) -> std::result::Result<(), String> {
        let dir = std::env::temp_dir().join(format!("emi-abi-{}-{name}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let sysdefs = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(SYSDEFS);
        let path = |p: PathBuf| format!("#[path = {:?}]", p.display().to_string());
        let lib = format!(
            "#![no_std]\n#![forbid(unsafe_code)]\n#![allow(warnings)]\n\
             pub(crate) use cabi::c_abi;\n{}\nmod cabi;\n\
             mod net {{\n{}\npub mod fix;\n}}\n\
             mod check {{\n#[macro_use]\n{}\nmod assert;\n{}\nmod arm64;\n}}\n",
            path(sysdefs.join("base/cabi.rs")),
            path(dir.join("fix.rs")),
            path(sysdefs.join("check/assert.rs")),
            path(dir.join("arm64.rs")),
        );
        fs::write(dir.join("lib.rs"), lib).unwrap();
        fs::write(dir.join("fix.rs"), text).unwrap();
        fs::write(dir.join("arm64.rs"), check).unwrap();
        let out = Command::new("rustc")
            .args(["--edition=2024", "--crate-type=lib", "--emit=metadata"])
            .arg("--out-dir")
            .arg(&dir)
            .arg(dir.join("lib.rs"))
            .output()
            .unwrap();
        fs::remove_dir_all(&dir).unwrap();
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
    }

    /// Replaces the one `from` of `text`.
    fn with(text: &str, from: &str, to: &str) -> String {
        assert_eq!(text.matches(from).count(), 1, "{from}");
        text.replace(from, to)
    }

    #[test]
    fn the_scanner_reads_a_modules_items_and_rows() {
        let m = module(&fixture()).unwrap();
        assert_eq!(m.headers, ["sys/fix.h"], "the .c file is no header");
        assert_eq!(m.after, ["sys/types.h"]);
        assert_eq!(m.kernel_after, ["sys/param.h"]);
        let consts: Vec<(&str, &str, Form, &Class)> = m
            .consts
            .iter()
            .map(|k| (k.name.as_str(), k.c.as_str(), k.form, &k.class))
            .collect();
        let (table, less) = (
            Class::Unchecked("a table".into()),
            Class::Differs("fewer here".into()),
        );
        assert_eq!(
            consts,
            [
                ("FIX_MAX", "FIX_MAX", Form::Value, &Class::C),
                ("FIX_NEG", "FIX_NEG", Form::Value, &Class::C),
                ("FIX_NAME", "FIX_NAME", Form::Bytes, &Class::C),
                ("FIX_WORD", "FIX_WORD", Form::Str, &Class::C),
                ("FIX_KERNEL", "FIX_KERNEL", Form::Value, &Class::Kernel),
                ("FIX_OURS", "FIX_OURS", Form::Value, &Class::Rust),
                ("FIX_TABLE", "FIX_TABLE", Form::Other, &table),
                ("FIX_LESS", "FIX_LESS", Form::Value, &less),
                ("FIX_OLD", "_FIX_OLD", Form::Value, &Class::C),
                ("aux_id::FIX_AUX", "FIX_AUX", Form::Value, &Class::Kernel),
            ]
        );
        let fix = m.types.iter().find(|t| t.rust == "Fix").unwrap();
        let fields: Vec<(&str, Option<&str>)> = fix
            .fields
            .iter()
            .map(|(f, c)| (f.as_str(), c.as_deref()))
            .collect();
        assert_eq!(
            fields,
            [
                ("f_vhl", None),
                ("_pad", None),
                ("type_", Some("type")),
                ("f_data", Some("f_un.data")),
                ("f_rate", Some("f_rate")),
            ]
        );
        assert_eq!(m.loose_types, [("FixOurs".to_string(), Class::Rust)]);
    }

    #[test]
    fn what_has_no_binding_is_an_error() {
        let f = fixture();
        for (from, to, says) in [
            // A type, a field or a constant that appears with no row.
            (
                "    struct fix_tag = FixTag;\n",
                "",
                "the type `FixTag` is not bound",
            ),
            ("    pub limit: u32,", "    limit: u32,", "is private"),
            (
                "    unchecked FIX_TABLE \"a table\";\n",
                "",
                "cannot be compared",
            ),
            // A row that outlives what it names.
            (
                "pub const FIX_LESS: usize = 8;\n",
                "",
                "names `FIX_LESS`, which the module does not define",
            ),
            (
                "pub const FIX_OLD: u8 = 1;\n",
                "",
                "names `FIX_OLD`, which the module does not define",
            ),
            ("f_vhl: bits", "f_gone: bits", "has no field `f_gone`"),
            (
                "typedef fix_t = FixT;",
                "typedef fix_t = FixT; typedef fix_t = Gone;",
                "1 rows name one not written out (Gone)",
            ),
            (
                "rust FIX_OURS, FixOurs;",
                "rust FIX_OURS, FIX_OURS, FixOurs;",
                "two rows",
            ),
            (
                "#[repr(C)]\npub struct FixTag",
                "pub struct FixTag",
                "no `#[repr(C)]`",
            ),
            ("struct fix = Fix {", "struct fix Fix {", "not a row"),
            (
                "    const _FIX_OLD = FIX_OLD;",
                "    const _FIX_OLD = FIX_OLD",
                "no `;`",
            ),
            (
                "//! Upstream: sys/sys/fix.h",
                "//! From: sys/sys/fix.h",
                "names a header",
            ),
        ] {
            let errors = module(&with(&f, from, to)).unwrap_err().join("\n");
            assert!(errors.contains(says), "{from:?} -> {to:?}: {errors}");
        }
    }

    #[test]
    fn a_macros_types_need_their_rows_with_their_fields() {
        let f = with(
            &fixture(),
            "pub type FixT = i32;\n",
            "pub type FixT = i32;\n\n\
             macro_rules! pair {\n    ($n:ident) => {\n        #[repr(C)]\n        \
             pub struct $n {\n            pub a: u32,\n        }\n    };\n}\n\n\
             pair!(One);\npair!(Two);\n",
        );
        let said = module(&f).unwrap_err().join("\n");
        assert!(
            said.contains("make 2 types and 0 rows name one not written out"),
            "{said}"
        );
        let f = with(
            &f,
            "    rust FIX_OURS, FixOurs;\n",
            "    rust FIX_OURS, FixOurs;\n    struct one = One { a };\n    struct two = Two { a };\n",
        );
        let m = module(&f).unwrap();
        let two = m.types.iter().find(|t| t.rust == "Two").unwrap();
        assert_eq!(two.fields, [("a".to_string(), Some("a".to_string()))]);
    }

    #[test]
    fn clangs_text_gives_numbers_with_their_sign_and_strings_without_their_nul() {
        let v = read_ir(IR).unwrap();
        for (name, value) in [
            ("emi_c_FIX_MAX", Value::Int(0x20_0000)),
            ("emi_c_FIX_NEG", Value::Int(-2)),
            ("emi_o_Fix__f_data", Value::Int(8)),
            ("emi_t_FIX_NAME", Value::Bytes(b"fix".to_vec())),
            ("emi_t_FIX_WORD", Value::Bytes(b"a\"b".to_vec())),
        ] {
            assert_eq!(v.get(name), Some(&value), "{name}");
        }
        let more = "@emi_c_A = dso_local constant i128 18446744073709551615, align 16\n\
                    @emi_c_B = dso_local constant i128 -9223372036854775808, align 16\n\
                    @emi_t_C = dso_local constant [1 x i8] zeroinitializer, align 1\n\
                    @emi_t_D = dso_local constant [4 x i8] c\"\\5C\\FF\\00\\00\", align 1\n\
                    @other = global i32 0\n";
        let v = read_ir(more).unwrap();
        assert_eq!(v["emi_c_A"], Value::Int(i128::from(u64::MAX)));
        assert_eq!(v["emi_c_B"], Value::Int(i128::from(i64::MIN)));
        assert_eq!(v["emi_t_C"], Value::Bytes(Vec::new()));
        assert_eq!(v["emi_t_D"], Value::Bytes(b"\\\xff\0".to_vec()));
        assert_eq!(v.len(), 4);
        for bad in [
            "@emi_c_A = dso_local global i128 1",
            "@emi_c_A = dso_local constant i128 undef",
            "@emi_c_A = dso_local constant i64 1",
            "@emi_t_A = dso_local constant [2 x i8] c\"a",
        ] {
            assert!(read_ir(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_probe_asks_each_question_of_the_headers_that_have_the_answer() {
        let m = module(&fixture()).unwrap();
        let (user, kernel) = (probe(&m, false), probe(&m, true));
        assert!(user.starts_with("#include <sys/types.h>\n#include <sys/fix.h>\n"));
        assert!(kernel.starts_with("#include <sys/param.h>\n#include <sys/fix.h>\n"));
        for (text, line, there) in [
            (&user, "emi_c_FIX_OLD = (__int128)(_FIX_OLD);", true),
            (&user, "emi_c_FIX_KERNEL", false),
            (&kernel, "emi_c_FIX_KERNEL = (__int128)(FIX_KERNEL);", true),
            // Userland must not see a `kernel` name, nor anyone a `rust` one.
            (
                &user,
                "#ifdef FIX_KERNEL\nconst __int128 emi_d_FIX_KERNEL",
                true,
            ),
            (&kernel, "emi_d_FIX_KERNEL", false),
            (
                &kernel,
                "#ifdef FIX_OURS\nconst __int128 emi_d_FIX_OURS",
                true,
            ),
            (&kernel, "emi_Fix;", false),
        ] {
            assert_eq!(text.contains(line), there, "{line}\n{text}");
        }
    }

    #[test]
    fn a_module_that_agrees_with_its_header_builds() {
        let f = fixture();
        build("good", &f, &generated(&f)).unwrap();
    }

    #[test]
    fn a_definition_that_is_not_the_headers_does_not_build() {
        let f = fixture();
        // The header's answers stay; the definition slips.
        let check = generated(&f);
        for (i, (from, to, says)) in [
            (
                "FIX_MAX: usize = 0x20_0000",
                "FIX_MAX: usize = 0x20_0001",
                "the C header has FIX_MAX = 0x200000",
            ),
            (
                "FIX_NEG: i32 = -2",
                "FIX_NEG: u32 = 0xffff_fffe",
                "the C header has FIX_NEG = -2",
            ),
            ("b\"fix\\0\"", "b\"fxi\\0\"", "the C header has FIX_NAME"),
            (
                "FIX_AUX: u64 = 6",
                "FIX_AUX: u64 = 7",
                "the C header has aux_id::FIX_AUX = 6",
            ),
            (
                "FIX_LAST = 7",
                "FIX_LAST = 8",
                "the C header has FixKind::FIX_LAST = 7",
            ),
            (
                "    pub limit: u32,\n    pub seconds: u32,",
                "    pub seconds: u32,\n    pub limit: u32,",
                "the C member of FixRate.limit is at offset 0",
            ),
            (
                "    pub f_vhl: u8,\n    pub _pad: [u8; 3],\n    pub type_: u32,",
                "    pub f_vhl: u8,\n    pub type_: u8,\n    pub _pad: [u8; 6],",
                "the C member of Fix.type_ is at offset 4",
            ),
            (
                "    pub type_: u32,",
                "    pub type_: u16,\n    pub _pad1: [u8; 2],",
                "the C member of Fix.type_ has size 4",
            ),
            (
                "    pub f_rate: FixRate,",
                "    pub f_rate: FixRate,\n    pub _pad2: u64,",
                "the C type of Fix has size 24",
            ),
            (
                "type FixT = i32",
                "type FixT = u32",
                "the C typedef of FixT is signed",
            ),
            // A `differs` row that is no longer true.
            (
                "FIX_LESS: usize = 8",
                "FIX_LESS: usize = 9",
                "its `differs` row is stale",
            ),
            (
                "    pub tag: [u8; 4],",
                "    pub tag: u32,",
                "its `differs align` row is stale",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let said = build(&format!("bad{i}"), &with(&f, from, to), &check).unwrap_err();
            assert!(said.contains(says), "{from:?} -> {to:?}: {said}");
        }
    }

    #[test]
    fn a_row_that_names_nothing_does_not_build() {
        let f = fixture();
        let check = generated(&f);
        for (i, name) in ["FIX_OLD", "FixTag"].into_iter().enumerate() {
            let bad = with(
                &f,
                "    rust FIX_OURS, FixOurs;",
                &format!("    rust FIX_OURS, FixOurs, {name}Gone;"),
            );
            let said = build(&format!("gone{i}"), &bad, &check).unwrap_err();
            assert!(said.contains(&format!("{name}Gone")), "{said}");
        }
    }

    #[test]
    fn the_modules_with_no_binding_are_named_in_every_report() {
        let bound = [module(&fixture()).unwrap()];
        let said = summary(&bound, &[("net/other.rs".to_string(), 12)]);
        for line in [
            "1 modules bound: 7 constants and 5 types (8 fields and enumerators)",
            "NOT BOUND, so not checked: 1 modules, 12 public constants and types",
            "  net/other.rs (12)",
            "  unchecked: net/fix.rs: FIX_TABLE: a table",
            "  differs: net/fix.rs: FIX_LESS: fewer here",
            "  differs: net/fix.rs: align FixTag: byte aligned",
        ] {
            assert!(said.contains(line), "{line}\n{said}");
        }
        assert!(summary(&bound, &[]).contains("every module of sysdefs is bound"));
    }

    #[test]
    fn default_names() {
        for (ours, c) in [
            ("ifr_name", Some("ifr_name")),
            ("type_", Some("type")),
            ("__st_birthtim", Some("__st_birthtim")),
            ("pad", Some("pad")),
            ("_pad", None),
            ("_pad12", None),
            ("_padding", Some("_padding")),
        ] {
            assert_eq!(default_field(ours).as_deref(), c, "{ours}");
        }
        for (ours, c) in [
            ("AhsHdrops", "ahs_hdrops"),
            ("IPS_TOTAL", "IPS_TOTAL"),
            ("EPERM", "EPERM"),
        ] {
            assert_eq!(default_enumerator(ours), c);
        }
        for (line, header) in [
            (
                "//! Upstream: sys/net/if.h @ 3ce1f3f79392",
                Some("net/if.h"),
            ),
            (
                "//! Upstream: sys/arch/arm64/include/param.h @ 3ce1f3f79392",
                Some("machine/param.h"),
            ),
            ("//! Upstream: sys/net/if.c @ 3ce1f3f79392", None),
            ("//! LZ: sys/net/if_.rs@3c62ede68802", None),
        ] {
            assert_eq!(upstream_header(line).as_deref(), header, "{line}");
        }
    }
}
/* </TESTS> */
