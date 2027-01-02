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
//! `cargo xtask abi-headers --arch arm64|amd64 [--check]`: the kernel's definitions of the ABI held
//! to OpenBSD's headers with a C compiler (N9.0.6, decision 74; amd64's since N10.1).
//!
//! Every fact of the user-visible ABI has two texts: the header in the release's `include/`,
//! which userland compiles, and a module of `sysdefs` (`sys/lib/sysdefs/`), which the kernel
//! compiles. The header is the specification. This command reads what each module defines and
//! its `c_abi!` block (`sys/lib/sysdefs/base/cabi.rs` describes the rows), asks DevTools' clang
//! for the value of each constant and the layout of each type, and writes the answers as the
//! `const` assertions of `sys/lib/sysdefs/check/<arch>.rs`, a tracked file that every build of
//! `sysdefs` for that machine evaluates. So a slip on the Rust side stops the next `just build`, with no C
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
//! And one text on our side per name ([`REQUIRED`], [`copies`]): the headers the modules bind
//! are listed, none missing and none more, and two kinds of name are defined in `sysdefs` or
//! nowhere (`sys/kernel/`, `sys/hal/`, `sys/abi/`, `sys/entry/`): a constant or type that a
//! module binds outside `_KERNEL`, and a constant that a listed header shows a program, bound or
//! not ([`shown`]: the object-like macros with a value and the enumerators of the preprocessed
//! headers, N9.0.11). So a constant of the ABI that the kernel needs goes to `sysdefs`, where it
//! is compared. A `static` is the kernel's variable, not the header's name, and test code may
//! write a value down to compare it. What has the name and stays is a row of [`HOMONYMS`] with
//! its reason; a row that names nothing is an error.
//!
//! What this does not see: a type that a listed header shows a program and no module binds. Most
//! are the kernel's insides, shown for kvm(3) (`struct mbuf`, `struct tcpcb`, `struct proc`), and
//! have a shape of their own here under the C's name. Nor, since the definitions are read line by
//! line and by name, a constant that a macro makes (`pub const $n: ..`), or a variant of a Rust
//! `enum` that carries a header enumerator's value under a name of Rust's.
//!
//! No side is taken at its word. A hole of ours, or a field called ours, that lies where the C
//! has a member is an error (clang's list of each type's members says so, [`cover`]); so is a
//! `rust` name the headers define, and a public item the scanner does not read. Every run prints
//! each row that leaves something out, with its reason. What is not proved: a function-like macro
//! against its `const fn` (their unit tests are), a field's C type beyond its offset and size,
//! and the order of the bit-fields within the integer that holds them here.
//!
//! ## Two machines
//! Each run is one machine's, over the same rows: `--arch` picks clang's target, whose `include/`
//! is copied, and the file written. What one machine alone has is read from the source, with no
//! row for it: a module whose `Upstream:` lines all name that machine's headers
//! (`dev/biosvar.rs`), and a constant of an inline module of the machine's name
//! (`amd64::CPU_BIOS` of `proc/machdep.rs`, which names both machines' `<machine/cpu.h>`). The
//! other machine's run leaves it out, and names the modules left out.
//!
//! One thing of C's differs between the two and not in ours: plain `char` is unsigned on arm64
//! and signed on amd64, and a byte of ours is one type for both. So where the compiler's `char`
//! is signed, a member of plain `char` (an array of them, a pointer to them) is a row `char`,
//! which takes a byte of ours of either sign; `signed char`, `unsigned char` and every other
//! integer are held to their sign as on arm64. The run's report counts those rows.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::Result;
use crate::boot::Arch;

/// The crate whose definitions are checked.
const SYSDEFS: &str = "sys/lib/sysdefs";

/// The generated file of a machine.
fn expectations_file(arch: Arch) -> String {
    format!("{SYSDEFS}/check/{}.rs", arch.name())
}

/// clang's name of a machine's OpenBSD.
fn clang_target(arch: Arch) -> &'static str {
    match arch {
        Arch::Amd64 => "x86_64-unknown-openbsd",
        Arch::Arm64 => "aarch64-unknown-openbsd",
    }
}

/// The machine that a path names, of a file or of a name of ours: `sys/hal/arch/amd64/cpu.rs`,
/// `amd64::CPU_BIOS`. What is there is that machine's alone.
fn machine_of(path: &str) -> Option<Arch> {
    path.split(['/', ':'])
        .find_map(|part| Arch::parse(part.trim_end_matches(".rs")).ok())
}

/// Whether what is at `path` is there for `arch`: every machine's, or its own.
fn is_for(path: &str, arch: Arch) -> bool {
    machine_of(path).is_none_or(|m| m == arch)
}

/// The headers of `<machine/...>` that the modules of one machine alone bind names of, beside
/// [`REQUIRED`]'s.
fn required_of(arch: Arch) -> &'static [&'static str] {
    match arch {
        Arch::Amd64 => &[
            "machine/biosvar.h",
            "machine/fpu.h",
            "machine/reg.h",
            "machine/signal.h",
            "machine/sysarch.h",
        ],
        Arch::Arm64 => &[],
    }
}

/// The headers the modules of `sysdefs` bind names of. A name that a module of `sysdefs` binds
/// is defined there alone ([`copies`]), and so is a constant they show a program ([`shown`]). A
/// header joins the list in the commit that binds the first of its names.
const REQUIRED: &[&str] = &[
    "dev/biovar.h",
    "dev/efi/efi.h",
    "dev/ic/nvmeio.h",
    "dev/ipmi.h",
    "dev/isa/spkrio.h",
    "dev/softraidvar.h",
    "dev/usb/usb.h",
    "dev/usb/usbcdc.h",
    "dev/usb/usbhid.h",
    "dev/vndioctl.h",
    "dev/wscons/wsconsio.h",
    "dev/wscons/wsdisplay_usl_io.h",
    "dev/wscons/wsksymdef.h",
    "dev/wscons/wsksymvar.h",
    "machine/cpu.h",
    "machine/disklabel.h",
    "net/bpf.h",
    "net/ethertypes.h",
    "net/fq_codel.h",
    "net/hfsc.h",
    "net/if.h",
    "net/if_arp.h",
    "net/if_dl.h",
    "net/if_enc.h",
    "net/if_media.h",
    "net/if_pflog.h",
    "net/if_pflow.h",
    "net/if_pfsync.h",
    "net/if_types.h",
    "net/if_vlan_var.h",
    "net/if_wg.h",
    "net/pfkeyv2.h",
    "net/pfvar.h",
    "net/route.h",
    "netinet/icmp6.h",
    "netinet/icmp_var.h",
    "netinet/if_ether.h",
    "netinet/igmp.h",
    "netinet/igmp_var.h",
    "netinet/in.h",
    "netinet/in_var.h",
    "netinet/ip.h",
    "netinet/ip6.h",
    "netinet/ip_ah.h",
    "netinet/ip_divert.h",
    "netinet/ip_esp.h",
    "netinet/ip_icmp.h",
    "netinet/ip_ipcomp.h",
    "netinet/ip_ipip.h",
    "netinet/ip_ipsp.h",
    "netinet/ip_mroute.h",
    "netinet/ip_var.h",
    "netinet/tcp.h",
    "netinet/tcp_fsm.h",
    "netinet/tcp_var.h",
    "netinet/udp.h",
    "netinet/udp_var.h",
    "netinet6/in6.h",
    "netinet6/in6_var.h",
    "netinet6/ip6_var.h",
    "netinet6/mld6.h",
    "netinet6/nd6.h",
    "netinet6/raw_ip6.h",
    "nfs/nfs.h",
    "nfs/nfsproto.h",
    "nfs/rpcv2.h",
    "sys/_endian.h",
    "sys/_time.h",
    "sys/_types.h",
    "sys/acct.h",
    "sys/ataio.h",
    "sys/audioio.h",
    "sys/cdio.h",
    "sys/dirent.h",
    "sys/disk.h",
    "sys/disklabel.h",
    "sys/dkio.h",
    "sys/endian.h",
    "sys/errno.h",
    "sys/event.h",
    "sys/exec.h",
    "sys/exec_elf.h",
    "sys/fcntl.h",
    "sys/filedesc.h",
    "sys/filio.h",
    "sys/fusebuf.h",
    "sys/futex.h",
    "sys/gpio.h",
    "sys/intrmap.h",
    "sys/ioccom.h",
    "sys/kernel.h",
    "sys/limits.h",
    "sys/malloc.h",
    "sys/mbuf.h",
    "sys/memrange.h",
    "sys/mman.h",
    "sys/mount.h",
    "sys/mtio.h",
    "sys/namei.h",
    "sys/param.h",
    "sys/pclock.h",
    "sys/pipe.h",
    "sys/pledge.h",
    "sys/poll.h",
    "sys/pool.h",
    "sys/proc.h",
    "sys/reboot.h",
    "sys/resource.h",
    "sys/sched.h",
    "sys/scsiio.h",
    "sys/select.h",
    "sys/sensors.h",
    "sys/siginfo.h",
    "sys/signal.h",
    "sys/socket.h",
    "sys/sockio.h",
    "sys/softintr.h",
    "sys/stat.h",
    "sys/swap.h",
    "sys/syscall.h",
    "sys/sysctl.h",
    "sys/syslimits.h",
    "sys/syslog.h",
    "sys/termios.h",
    "sys/time.h",
    "sys/timetc.h",
    "sys/tty.h",
    "sys/ttycom.h",
    "sys/ttydefaults.h",
    "sys/types.h",
    "sys/ucred.h",
    "sys/uio.h",
    "sys/un.h",
    "sys/unistd.h",
    "sys/uuid.h",
    "sys/vmmeter.h",
    "sys/wait.h",
    "ufs/ufs/quota.h",
    "uvm/uvmexp.h",
];

/// Where a name of a [`REQUIRED`] header may not be defined again.
const READERS: &[&str] = &["sys/kernel", "sys/hal", "sys/abi", "sys/entry"];

/// Definitions of [`READERS`] that have the name of a header's and stay: the file, the names and
/// what they are.
const HOMONYMS: &[(&str, &[&str], &str)] = &[
    (
        "sys/hal/dev/mmio.rs",
        &["Reg"],
        "a device's register: its offset and width",
    ),
    (
        "sys/hal/sync/rwlock.rs",
        &["Key"],
        "what a guarded cell is keyed to",
    ),
    (
        "sys/hal/syscall.rs",
        &["ENOSYS"],
        "sysdefs' Errno::ENOSYS as the number a system call returns: abi may name it",
    ),
    (
        "sys/kernel/ddb/amd64/machdep.rs",
        &["Reg"],
        "the name of one register, a debugger's variable",
    ),
    (
        "sys/kernel/dev/fdt/gpiokeys.rs",
        &["Key"],
        "a button of the device tree",
    ),
    (
        "sys/kernel/dev/pci/azalia.rs",
        &["VMIN"],
        "the controller's minor version register",
    ),
    (
        "sys/kernel/dev/rasops/rasops.rs",
        &["Mode"],
        "how a frame buffer's text is drawn",
    ),
    (
        "sys/kernel/dev/rasops/rasops_masks.rs",
        &["BIG_ENDIAN"],
        "whether the target is",
    ),
    (
        "sys/kernel/dev/usb/ukbd.rs",
        &["KB_NONE"],
        "ukbd.c's (kbd_t)-1, no layout, where wsksymdef.h's is 0",
    ),
    (
        "sys/kernel/dev/usb/usb_subr.rs",
        &["Dev"],
        "a device of the bus",
    ),
    (
        "sys/kernel/dev/vnd.rs",
        &["Key"],
        "the cipher's key schedule",
    ),
    (
        "sys/kernel/fs/nfs/nfs.rs",
        &["B_INVAFTERWRITE"],
        "B_INVAL of <sys/buf.h>, a header of the kernel's insides",
    ),
    (
        "sys/kernel/fs/nfs/nfs_srvsubs.rs",
        &["NODEV"],
        "NFSERR_NODEV in the table of NFSv2's errors",
    ),
    (
        "sys/kernel/fs/vops.rs",
        &["NOCRED", "FSCRED"],
        "variants of Cred, where the C's are the pointers -1 and -2",
    ),
    (
        "sys/kernel/net/pfkeyv2.rs",
        &["Mode"],
        "how a message's reply is made",
    ),
    (
        "sys/kernel/netinet/ipsec_input.rs",
        &["Stat"],
        "which counter of a protocol",
    ),
    (
        "sys/kernel/proc/resource.rs",
        &["UWord"],
        "a counter of struct tusage",
    ),
];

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
    /// In the headers both ways with two values, and ours is the one under `_KERNEL`:
    /// `kernel_value A, B;`.
    KernelValue,
    /// Ours: no such C name.
    Rust,
    /// The C has it, asked, in a form that cannot be compared; the reason.
    Unchecked(String),
    /// Deliberately not the header's value; the reason.
    Differs(String),
    /// The C's bits in a type of ours of the other sign: `samebits NAME "why";`.
    SameBits(String),
    /// `Unchecked`, of a name the headers have under `_KERNEL` alone; the reason.
    UncheckedKernel(String),
    /// The C's is a pointer (`SIG_DFL`), ours that address as an integer: `pointer A, B;`.
    Pointer,
    /// The C's is the initializer of a structure of this type, compared member by member:
    /// `compound A = "T" "m n[8]";`, an array member with its length.
    /// The last field: the header has it under `_KERNEL` (`kernel compound`).
    Compound(String, Vec<(String, Option<usize>)>, bool),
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
    /// Our type, as written.
    ty: String,
}

/// What a `c_abi!` row binds a type to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Tag {
    Struct,
    Union,
    Typedef,
    Enum,
}

/// What a field of ours (or a variant) is in the C.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Bound {
    /// The member (`u.b` for one inside another) or the enumerator of this name.
    To(String),
    /// These bit-fields, in one integer.
    Bits(String),
    /// A named hole: no member, which the C's own list of members confirms.
    Hole,
    /// No member of the C's; the reason.
    Ours(String),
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
    /// Made by a macro of the module: its fields are the row's.
    made: bool,
    fields: Vec<(String, Bound)>,
    /// The fields of `f: flex "m"`: `m` is a flexible array member, ours `[T; 0]`.
    flex: Vec<String>,
    /// The reasons of its `differs size`, `differs align` and `differs sign` rows.
    differs: BTreeMap<String, String>,
    /// The reasons of its `differs sign T.f` rows, by field.
    field_signs: BTreeMap<String, String>,
    /// The reason of an `unchecked` row: nothing but the C type's existence is asked.
    unchecked: Option<String>,
    /// Of a `pub type` of a type bound in the same module: that one, by our name. The two C
    /// types have to be the same, and the members are the other's to compare.
    same_as: Option<String>,
}

/// A module of `sysdefs` with a `c_abi!` block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Module {
    /// Relative to the crate: `net/if_.rs`.
    path: String,
    /// The machine whose headers are the only ones it binds names of; `None` for every machine.
    machine: Option<Arch>,
    headers: Vec<String>,
    /// The `libc` row: the headers refuse a program that is not libc.
    libc: bool,
    /// The `defines` rows.
    defines: Vec<String>,
    /// The `through` rows: headers of `headers` that refuse to be included by themselves.
    through: Vec<String>,
    after: Vec<String>,
    /// The `amd64 after` rows: `after`, in that machine's run alone.
    after_of: Vec<(Arch, String)>,
    kernel_after: Vec<String>,
    consts: Vec<Const>,
    types: Vec<Type>,
    /// The types of `rust` rows.
    our_types: Vec<String>,
    /// Public constants a macro makes, out of the scanner's sight.
    hidden: Vec<String>,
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
    /// What a `pub type` is written as, its `;` left out.
    target: String,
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
    /// Whose each named header is.
    machines: Vec<Option<Arch>>,
    /// Name (`aux_id::AUX_null` in an inline module) and type.
    consts: Vec<(String, String)>,
    types: Vec<Item>,
    /// How many types the module's own macros make, and which constants.
    made: usize,
    hidden: Vec<String>,
    /// An `Upstream:` line, of a header or not.
    upstream: bool,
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

/// The headers an `//! Upstream: <path> @ <commit>[, <path> @ <commit>]` line names, as C
/// includes them, each with the machine whose `<machine/...>` it is. A `.c` file and a header
/// outside `sys/` are none.
fn upstream_headers(line: &str) -> Vec<(String, Option<Arch>)> {
    let files = line.strip_prefix("//! Upstream: ").unwrap_or("").split(',');
    files
        .filter_map(|f| f.split(" @").next()?.trim().strip_prefix("sys/"))
        .filter(|p| p.ends_with(".h"))
        .map(|p| {
            let machine = p.strip_prefix("arch/").and_then(|p| {
                let (arch, rest) = p.split_once("/include/")?;
                Some((format!("machine/{rest}"), Arch::parse(arch).ok()?))
            });
            match machine {
                Some((header, arch)) => (header, Some(arch)),
                None => (p.to_string(), None),
            }
        })
        .collect()
}

/// Whether a line declares a public constant or type, at any depth.
fn declares(line: &str) -> bool {
    let l = line.trim_start();
    let types = [
        "pub static ",
        "pub struct ",
        "pub enum ",
        "pub union ",
        "pub type ",
    ];
    const_decl(l).is_some() || types.iter().any(|p| l.starts_with(p))
}

/// The public items of one file of rustfmt's text, its headers and its `c_abi!` rows.
fn read_source(text: &str) -> Result<Source> {
    let mut src = Source::default();
    let mut attrs = String::new();
    let mut in_code = false;
    let mut macros: BTreeMap<String, usize> = BTreeMap::new();
    // Every declaration has to be read below, or the file is refused: none is skipped unseen.
    let zone = text.lines().skip_while(|l| *l != "/* <CODE> */");
    let zone = zone.take_while(|l| *l != "/* </CODE> */");
    let declared = zone.filter(|l| declares(l)).count();
    // Those that are read and are no item of the module: in a macro's text, in a private `mod`.
    let mut aside = 0;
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
        src.upstream |= line.starts_with("//! Upstream: ");
        for (header, machine) in upstream_headers(line) {
            src.machines.push(machine);
            // Each machine's text of one `<machine/...>` header is one header here.
            if !src.headers.contains(&header) {
                src.headers.push(header);
            }
        }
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
                target: String::new(),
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
                target: String::new(),
            });
        } else if let Some((name, rest)) = decl(line, "pub type ") {
            let target = rest.trim_start_matches([' ', '=']).trim_end_matches(';');
            src.types.push(Item {
                name: name.to_string(),
                kind: ItemKind::Alias,
                attrs,
                fields: Vec::new(),
                target: target.to_string(),
            });
        } else if let Some((name, "{" | " {")) =
            decl(line, "pub mod ").or_else(|| decl(line, "impl "))
        {
            // `aux_id::AUX_null`, `Errno::ELAST`.
            for l in body() {
                if let Some((c, ty)) = l.strip_prefix("    ").and_then(const_decl) {
                    src.consts.push((format!("{name}::{c}"), ty.to_string()));
                }
            }
        } else if line.starts_with("mod ") && line.ends_with('{') {
            aside += body().iter().filter(|l| declares(l)).count();
        } else if let Some((name, _)) = decl(line, "macro_rules! ") {
            let body = body();
            let (consts, types): (Vec<&String>, Vec<&String>) = body
                .iter()
                .filter(|l| declares(l))
                .partition(|l| const_decl(l.trim_start()).is_some());
            let made = consts.len() + types.len();
            if made > 0 && attrs.contains("macro_export") {
                return Err(format!(
                    "{name}! is exported and makes public items, unseen where another module \
                     uses it"
                )
                .into());
            }
            aside += made;
            for c in consts {
                src.hidden.push(format!("`{}` of {name}!", c.trim()));
            }
            macros.insert(name.to_string(), types.len());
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
    let read = src.consts.len() + src.types.len() + aside;
    if read != declared {
        return Err(format!(
            "{declared} public constants and types are declared and {read} were read: one is \
             written where this scanner does not look"
        )
        .into());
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
                    // A field named by a keyword of Rust's is `T.r#type`.
                    while let Some(next) = s[len..].strip_prefix(sep) {
                        let raw = next.strip_prefix("r#");
                        let name = ident(raw.unwrap_or(next));
                        if name.is_empty() {
                            break;
                        }
                        len += sep.len() + raw.map_or(0, |_| 2) + name.len();
                    }
                }
                // `outer.member[]`: the type of the elements of a member that is an array.
                if s[..len].contains('.') && s[len..].starts_with("[]") {
                    len += 2;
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

/// The C name of a field named as in C: a keyword of Rust's has `_` behind it here.
fn c_field(name: &str) -> String {
    match name.strip_suffix('_') {
        Some(k) if KEYWORDS.contains(&k) => k.to_string(),
        _ => name.to_string(),
    }
}

/// A field of ours as Rust writes it: one named by a keyword is `r#type`.
fn written(name: &str) -> String {
    if KEYWORDS.contains(&name) {
        format!("r#{name}")
    } else {
        name.to_string()
    }
}

/// What a field with no row is: `_pad`, `_pad0`, ... a hole, any other the C's member.
fn default_field(name: &str) -> Bound {
    match name.strip_prefix("_pad") {
        Some(n) if n.chars().all(|c| c.is_ascii_digit()) => Bound::Hole,
        _ => Bound::To(c_field(name)),
    }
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

/// The rows of a `c_abi!` block.
#[derive(Debug, Default)]
struct Rows {
    libc: bool,
    /// The `defines "X"` rows: macros a program defines to ask for more of a header.
    defines: Vec<String>,
    /// The `through "X"` rows: a header read through one of `after`, which includes it.
    through: Vec<String>,
    after: Vec<String>,
    /// The `amd64 after "X"` rows.
    after_of: Vec<(Arch, String)>,
    kernel_after: Vec<String>,
    /// The `const C = RUST` rows, by our name.
    renamed: BTreeMap<String, String>,
    /// The names of `kernel`, `rust`, `unchecked` and `differs` rows.
    names: Vec<(String, Class)>,
    /// `differs size T "why"`: the type, the aspect, the reason.
    type_differs: Vec<(String, String, String)>,
    types: Vec<TypeRow>,
}

/// A `struct`, `union`, `typedef` or `enum` row.
#[derive(Debug, PartialEq, Eq)]
struct TypeRow {
    tag: Tag,
    c: String,
    rust: String,
    kernel: bool,
    /// `None`: named as in C, whatever the default would be.
    fields: Vec<(String, Option<Bound>)>,
    flex: Vec<String>,
    unchecked: Option<String>,
}

/// The rows of a block's text.
fn read_rows(text: &str) -> Result<Rows> {
    let toks = tokens(text)?;
    if toks
        .iter()
        .any(|t| matches!(t, Tok::Text(s) if s.trim().is_empty()))
    {
        return Err("c_abi!: an empty reason or name".into());
    }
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
    if first == "libc" && row.len() == 1 {
        rows.libc = true;
        return Some(());
    }
    if let (Ok(arch), [_, Tok::Name(a), list @ ..]) = (Arch::parse(&first), row)
        && a == "after"
    {
        let headers = texts(list)?.into_iter().map(|h| (arch, h));
        rows.after_of.extend(headers);
        return Some(());
    }
    let (kernel, row) = match first.as_str() {
        "kernel" => (true, &row[1..]),
        _ => (false, row),
    };
    let (unchecked, row) = match row {
        [Tok::Name(u), type_row @ .., Tok::Text(why)] if u == "unchecked" && type_row.len() > 1 => {
            (Some(why.clone()), type_row)
        }
        _ => (None, row),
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
        let mut flex = Vec::new();
        let fields = match rest {
            [] => Vec::new(),
            [Tok::Mark('{'), list @ .., Tok::Mark('}')] => comma_list(list)
                .iter()
                .map(|one| match one {
                    [Tok::Name(f)] => Some((f.clone(), None)),
                    [Tok::Name(f), Tok::Mark('='), Tok::Text(c)] => {
                        Some((f.clone(), Some(Bound::To(c.clone()))))
                    }
                    [Tok::Name(f), Tok::Mark(':'), Tok::Name(m), Tok::Text(s)] => {
                        match m.as_str() {
                            "bits" => Some((f.clone(), Some(Bound::Bits(s.clone())))),
                            "flex" => {
                                flex.push(f.clone());
                                Some((f.clone(), Some(Bound::To(s.clone()))))
                            }
                            "rust" => Some((f.clone(), Some(Bound::Ours(s.clone())))),
                            _ => None,
                        }
                    }
                    _ => None,
                })
                .collect::<Option<_>>()?,
            _ => return None,
        };
        rows.types.push(TypeRow {
            flex,
            tag,
            c: c.clone(),
            rust: rust.clone(),
            kernel,
            fields,
            unchecked,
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
        (
            _,
            [
                Tok::Name(k),
                Tok::Name(n),
                Tok::Mark('='),
                Tok::Text(c),
                Tok::Text(members),
            ],
        ) if k == "compound" => {
            let members = members
                .split_whitespace()
                .map(|w| match w.split_once('[') {
                    None => Some((w.to_string(), None)),
                    Some((m, len)) => {
                        let len = len.strip_suffix(']')?.parse().ok()?;
                        Some((m.to_string(), Some(len)))
                    }
                })
                .collect::<Option<Vec<_>>>()?;
            rows.names
                .push((n.clone(), Class::Compound(c.clone(), members, kernel)));
        }
        ("kernel", [Tok::Name(u), Tok::Name(n), Tok::Text(why)]) if u == "unchecked" => {
            let class = Class::UncheckedKernel(why.clone());
            rows.names.push((n.clone(), class));
        }
        ("kernel", [Tok::Name(a), list @ ..])
            if a == "after" && matches!(list.first(), Some(Tok::Text(_))) =>
        {
            rows.kernel_after.extend(texts(list)?);
        }
        ("after", [_, list @ ..]) => rows.after.extend(texts(list)?),
        ("defines", [_, list @ ..]) => rows.defines.extend(texts(list)?),
        ("through", [_, list @ ..]) => rows.through.extend(texts(list)?),
        ("kernel", list) | ("rust", [_, list @ ..]) => {
            let class = if kernel { Class::Kernel } else { Class::Rust };
            for one in comma_list(list) {
                let [Tok::Name(n)] = one else { return None };
                rows.names.push((n.clone(), class.clone()));
            }
        }
        ("kernel_value", [_, list @ ..]) if !kernel => {
            for one in comma_list(list) {
                let [Tok::Name(n)] = one else { return None };
                rows.names.push((n.clone(), Class::KernelValue));
            }
        }
        ("differs", [_, Tok::Name(a), Tok::Name(t), Tok::Text(why)])
            if ["size", "align", "sign"].contains(&a.as_str()) =>
        {
            let row = (t.clone(), a.clone(), why.clone());
            rows.type_differs.push(row);
        }
        ("differs", [_, Tok::Name(n), Tok::Text(why)]) => {
            rows.names.push((n.clone(), Class::Differs(why.clone())));
        }
        ("samebits", [_, Tok::Name(n), Tok::Text(why)]) => {
            rows.names.push((n.clone(), Class::SameBits(why.clone())));
        }
        ("pointer", [_, list @ ..]) => {
            for one in comma_list(list) {
                let [Tok::Name(n)] = one else { return None };
                rows.names.push((n.clone(), Class::Pointer));
            }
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
    let mut differs: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut field_signs: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for (t, aspect, why) in rows.type_differs {
        match t.split_once('.') {
            Some((t, f)) if aspect == "sign" => {
                let of_t = field_signs.entry(t.to_string()).or_default();
                of_t.insert(f.strip_prefix("r#").unwrap_or(f).to_string(), why);
            }
            _ => {
                differs.entry(t).or_default().insert(aspect, why);
            }
        }
    }
    let first = src.machines.first().copied().flatten();
    let mut m = Module {
        path: path.to_string(),
        machine: first.filter(|_| src.machines.iter().all(|m| *m == first)),
        after_of: rows.after_of,
        headers: src.headers.clone(),
        libc: rows.libc,
        defines: rows.defines,
        through: rows.through,
        after: rows.after,
        kernel_after: rows.kernel_after,
        hidden: src.hidden.clone(),
        ..Module::default()
    };
    if m.headers.is_empty() {
        errors.push("no `//! Upstream: sys/...h` line names a header".to_string());
    }
    // A header left out of the probe is one the module names, and another has to bring it.
    for h in &m.through {
        if !m.headers.contains(h) {
            errors.push(format!(
                "`through \"{h}\"`: no `//! Upstream:` line names it"
            ));
        }
    }
    // The text goes into the probe as it is: a name alone, and never the one that turns the
    // question to userland into the kernel's.
    for d in &m.defines {
        if d.is_empty() || ident(d).len() != d.len() || d == "_KERNEL" {
            errors.push(format!(
                "`defines \"{d}\"`: one identifier, and never _KERNEL"
            ));
        }
    }
    // A `cfg`-split constant is defined once per architecture under one name.
    let mut seen = BTreeSet::new();
    for (name, ty) in &src.consts {
        if !seen.insert(name) {
            continue;
        }
        // Each machine's run leaves out the other's modules and the other's names: such a
        // constant would be asked in neither.
        if m.machine.is_some_and(|its| !is_for(name, its)) {
            errors.push(format!(
                "`{name}`: the module binds the other machine's headers alone, so no run asks it"
            ));
        }
        let class = names.remove(name).unwrap_or(Class::C);
        let form = form(ty);
        let compared = matches!(
            class,
            Class::C
                | Class::Kernel
                | Class::KernelValue
                | Class::Differs(_)
                | Class::SameBits(_)
                | Class::Pointer
                | Class::Compound(..)
        );
        if compared && form == Form::Other {
            errors.push(format!(
                "`{name}`: a `{ty}` cannot be compared: `unchecked {name} \"why\";`"
            ));
        }
        if matches!(
            class,
            Class::KernelValue
                | Class::Differs(_)
                | Class::SameBits(_)
                | Class::Pointer
                | Class::Compound(..)
        ) && form != Form::Value
        {
            errors.push(format!(
                "`{name}`: a `{ty}` can have no `kernel_value`, `differs`, `samebits`, `pointer` \
                 or `compound` row"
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
            ty: ty.clone(),
        });
    }
    let mut type_rows: BTreeMap<String, TypeRow> = BTreeMap::new();
    for r in rows.types {
        if let Some(old) = type_rows.insert(r.rust.clone(), r) {
            errors.push(format!("`{}` has two rows", old.rust));
        }
    }
    // What an alias of ours can be held to: a type whose own row is compared.
    let compared_types: BTreeSet<String> = type_rows
        .values()
        .filter(|r| r.unchecked.is_none())
        .map(|r| r.rust.clone())
        .collect();
    for item in &src.types {
        let name = &item.name;
        if let Some(class) = names.remove(name) {
            if class == Class::Rust {
                m.our_types.push(name.clone());
            } else {
                errors.push(format!(
                    "`{name}` is a type: its row says which C type it is (`unchecked struct x = \
                     {name} \"why\";`)"
                ));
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
            && row.unchecked.is_none()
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
        let mut given: BTreeMap<String, Option<Bound>> = BTreeMap::new();
        for (f, r) in row.fields {
            if given.insert(f.clone(), r).is_some() {
                errors.push(format!("`{name}.{f}` is named twice"));
            }
        }
        let mut fields = Vec::new();
        for (f, public) in &item.fields {
            let bound = match given.remove(f) {
                Some(Some(b)) => b,
                Some(None) | None if item.kind == ItemKind::Enum => {
                    Bound::To(default_enumerator(f))
                }
                // A tuple structure is its one field: the size and the alignment say it.
                Some(None) | None if f == "0" => Bound::Hole,
                Some(None) => Bound::To(c_field(f)),
                None => default_field(f),
            };
            if matches!(bound, Bound::To(_) | Bound::Bits(_)) && !public && row.unchecked.is_none()
            {
                errors.push(format!(
                    "`{name}.{f}` is private, out of the check's reach: make it `pub`, or \
                     `{f}: rust \"why\"` when the C has no such member"
                ));
            }
            fields.push((f.clone(), bound));
        }
        for f in given.keys() {
            errors.push(format!("`{name}` has no field `{f}`"));
        }
        let left_alone = row.unchecked.is_some();
        m.types.push(Type {
            rust: name.clone(),
            tag: row.tag,
            c: row.c,
            kernel: row.kernel,
            alias: item.kind == ItemKind::Alias,
            made: false,
            fields,
            flex: row.flex,
            differs: differs.remove(name).unwrap_or_default(),
            field_signs: field_signs.remove(name).unwrap_or_default(),
            unchecked: row.unchecked,
            same_as: (item.kind == ItemKind::Alias
                && !left_alone
                && compared_types.contains(&item.target))
            .then(|| item.target.clone()),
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
            flex: row.flex,
            fields: row
                .fields
                .into_iter()
                .map(|(f, b)| {
                    let b = b.unwrap_or_else(|| match row.tag {
                        Tag::Enum => Bound::To(default_enumerator(&f)),
                        _ => Bound::To(c_field(&f)),
                    });
                    (f, b)
                })
                .collect(),
            tag: row.tag,
            c: row.c,
            kernel: row.kernel,
            alias: false,
            made: true,
            differs: differs.remove(&name).unwrap_or_default(),
            field_signs: field_signs.remove(&name).unwrap_or_default(),
            unchecked: row.unchecked,
            same_as: None,
            rust: name,
        });
    }
    for t in &m.types {
        for f in t.field_signs.keys() {
            let compared = |(n, b): &(String, Bound)| n == f && matches!(b, Bound::To(_));
            if t.tag == Tag::Enum || t.unchecked.is_some() || !t.fields.iter().any(compared) {
                errors.push(format!(
                    "`differs sign {}.{f}`: no member of that name is compared",
                    t.rust
                ));
            }
        }
    }
    for n in names
        .keys()
        .chain(differs.keys())
        .chain(field_signs.keys())
        .chain(rows.renamed.keys())
    {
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
        let items = src.consts.len() + src.types.len() + src.made + src.hidden.len();
        match &src.rows {
            Some(text) => {
                let rows = read_rows(text).map_err(|e| format!("{path}: {e}"))?;
                match bind(&path, &src, rows) {
                    Ok(m) => bound.push(m),
                    Err(es) => errors.extend(es.into_iter().map(|e| format!("{path}: {e}"))),
                }
            }
            // A port of the C's in which nothing is recognised is named too.
            None if items > 0 || src.upstream => unbound.push((path, items)),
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

/// What of `bound` is there for `arch`.
fn for_machine(bound: &[Module], arch: Arch) -> Vec<Module> {
    let mut modules: Vec<Module> = (bound.iter())
        .filter(|m| m.machine.is_none_or(|m| m == arch))
        .cloned()
        .collect();
    for m in &mut modules {
        let its = m.after_of.iter().filter(|(of, _)| *of == arch);
        m.after.extend(its.map(|(_, h)| h.clone()));
        m.consts.retain(|k| is_for(&k.name, arch));
    }
    modules
}

/// What is wrong with [`REQUIRED`] against the headers the modules of `sysdefs` name.
fn required(bound: &[Module], required: &[&str]) -> Vec<String> {
    let named: BTreeSet<&str> = (bound.iter())
        .flat_map(|m| m.headers.iter().map(String::as_str))
        .collect();
    let listed: BTreeSet<&str> = required.iter().copied().collect();
    let missing = (listed.difference(&named))
        .map(|h| format!("<{h}> is in REQUIRED and no module of sysdefs binds it"));
    let unlisted = (named.difference(&listed))
        .map(|h| format!("<{h}> is bound by a module of sysdefs and is not in REQUIRED"));
    missing.chain(unlisted).collect()
}

/// The constant or the type a line defines, public or not, at any depth, and whether it is a
/// constant.
fn defined(line: &str) -> Option<(&str, bool)> {
    let mut l = line.trim_start();
    if let Some(rest) = l.strip_prefix("pub") {
        l = match rest.strip_prefix('(') {
            Some(scope) => scope.split_once(')')?.1.trim_start(),
            None => rest.strip_prefix(' ')?,
        };
    }
    let (name, rest) = ["const ", "struct ", "enum ", "union ", "type "]
        .iter()
        .find_map(|p| decl(l, p))?;
    let constant = l.starts_with("const ");
    // `const fn f()` is a function and `const _: () = ..` an assertion.
    ((!constant || rest.starts_with(':')) && name != "_").then_some((name, constant))
}

/// The names the modules bind outside `_KERNEL`, each with its module. The constants of an
/// inline module or of a type have a path of their own, and no bare name.
fn header_names(bound: &[Module]) -> BTreeMap<&str, &str> {
    let mut names = BTreeMap::new();
    for m in bound {
        let consts = m.consts.iter().filter(|k| {
            !k.name.contains("::")
                && !matches!(
                    k.class,
                    Class::Kernel
                        | Class::KernelValue
                        | Class::UncheckedKernel(_)
                        | Class::Compound(_, _, true)
                        | Class::Rust
                )
        });
        names.extend(consts.map(|k| (k.name.as_str(), m.path.as_str())));
        let types = m.types.iter().filter(|t| !t.kernel);
        names.extend(types.map(|t| (t.rust.as_str(), m.path.as_str())));
    }
    names
}

/// The enumerators in `code`, a header's text without its preprocessor's lines.
fn enumerators(code: &str) -> Vec<&str> {
    let mut names = Vec::new();
    for (at, _) in code.match_indices("enum") {
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let after = &code[at + "enum".len()..];
        if code[..at].ends_with(word) || after.starts_with(word) {
            continue;
        }
        // `enum tag {`, `enum {`; `enum tag x;` has no body.
        let after = after.trim_start();
        let Some(body) = after[ident(after).len()..].trim_start().strip_prefix('{') else {
            continue;
        };
        let body = body.split('}').next().unwrap_or(body);
        let mut depth = 0;
        let mut first = true;
        for (i, c) in body.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => first = true,
                c if first && word(c) => {
                    names.push(ident(&body[i..]));
                    first = false;
                }
                _ => {}
            }
        }
    }
    names
}

/// The constants that the headers `listed` show in `text`, clang's preprocessed text with its
/// `#define` lines ([`DEFINES`]), each with its header: the object-like macros that have a value
/// and are defined at the end, and the enumerators. `header` is the `#include` name of a file.
fn shown(
    text: &str,
    listed: &[&str],
    header: impl Fn(&str) -> Option<String>,
) -> BTreeMap<String, String> {
    let mut names = BTreeMap::new();
    let mut code: BTreeMap<String, String> = BTreeMap::new();
    let mut at: Option<String> = None;
    for line in text.lines() {
        if let Some(marker) = line.strip_prefix("# ") {
            let file = marker.split('"').nth(1).unwrap_or_default();
            at = header(file).filter(|h| listed.contains(&h.as_str()));
        } else if let Some(name) = line.strip_prefix("#undef ") {
            names.remove(name.trim());
        } else if let Some(rest) = line.strip_prefix("#define ") {
            let name = ident(rest);
            // A function-like macro's `(` follows its name.
            let value = rest[name.len()..].strip_prefix(' ').unwrap_or_default();
            match &at {
                Some(h) if !value.trim().is_empty() => {
                    names.insert(name.to_string(), h.clone());
                }
                _ => {
                    names.remove(name);
                }
            }
        } else if let Some(h) = at.as_ref().filter(|_| !line.starts_with('#')) {
            let code = code.entry(h.clone()).or_default();
            code.push_str(line);
            code.push('\n');
        }
    }
    for (header, code) in &code {
        for name in enumerators(code) {
            names.insert(name.to_string(), header.clone());
        }
    }
    names
}

/// The definitions of `files` (path and text, code zones only) that repeat a name the modules
/// bind or a constant the headers show a program (`shown`, with its header), but the `homonyms`,
/// and the homonyms that name nothing. It is `arch`'s run: a file of the other machine is not
/// read, and one of this machine may have the other's names.
fn copies(
    arch: Arch,
    bound: &[Module],
    shown: &BTreeMap<String, String>,
    files: &[(String, String)],
    homonyms: &[(&str, &[&str], &str)],
) -> Vec<String> {
    let of_machine = for_machine(bound, arch);
    let (every, own) = (header_names(bound), header_names(&of_machine));
    let mut unused: BTreeSet<(&str, &str)> = (homonyms.iter())
        .filter(|(path, _, _)| is_for(path, arch))
        .flat_map(|(path, names, _)| names.iter().map(move |n| (*path, *n)))
        .collect();
    let allowed = unused.clone();
    let mut errors = Vec::new();
    for (path, text) in files.iter().filter(|(path, _)| is_for(path, arch)) {
        let names = if machine_of(path).is_some() {
            &own
        } else {
            &every
        };
        let mut in_code = false;
        for (n, line) in text.lines().enumerate() {
            match line {
                "/* <CODE> */" => in_code = true,
                "/* </CODE> */" => in_code = false,
                _ => {}
            }
            let Some((name, constant)) = defined(line).filter(|_| in_code) else {
                continue;
            };
            let slip = if let Some(module) = names.get(name) {
                format!("is defined again: it is sysdefs' ({module}); import it")
            } else if let Some(header) = shown.get(name).filter(|_| constant) {
                format!("is <{header}>'s, which shows it to a program: define it in sysdefs")
            } else {
                continue;
            };
            if allowed.contains(&(path.as_str(), name)) {
                unused.remove(&(path.as_str(), name));
            } else {
                errors.push(format!(
                    "{path}:{}: `{name}` {slip}, or give what is another thing another name or a \
                     row of HOMONYMS",
                    n + 1
                ));
            }
        }
    }
    errors.extend(unused.iter().map(|(path, name)| {
        format!("HOMONYMS: {path} defines no `{name}` of a header's name: the row goes")
    }));
    errors
}

/// The files of [`READERS`]: their paths and texts.
fn readers(root: &Path) -> Result<Vec<(String, String)>> {
    let mut files = Vec::new();
    for dir in READERS {
        crate::walk_rs(&root.join(dir), &mut files)?;
    }
    files.sort();
    let mut read = Vec::new();
    for file in files {
        let path = file.strip_prefix(root)?.to_string_lossy().into_owned();
        read.push((path, fs::read_to_string(&file)?));
    }
    Ok(read)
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
        Some((outer, member)) => {
            let member = member.replace("[]", "[0]");
            format!("__typeof__((({word}{outer} *)0)->{member})")
        }
        None => format!("{word}{}", t.c),
    }
}

/// Asks that the headers have no `name`: a `rust` name they define is not ours, a `kernel` one
/// userland sees is not the kernel's alone. A macro answers through `emi_d_`; an enumerator, a
/// function, an object or a type is a redefinition, which clang refuses by its name.
fn absent(id: &str, name: &str) -> String {
    // The enumerator is written once for each C name: two Rust paths may end in it
    // (`UfsArgs::SIZE`, `MfsArgs::SIZE`), and a second one would be refused by itself.
    format!(
        "#ifdef {name}\nconst __int128 emi_d_{id} = 1;\n#elif !defined(emi_once_{name})\n\
         #define emi_once_{name}\nenum {{ {name} }};\n#endif\n"
    )
}

/// Asks that userland's headers have no complete `t`, one of a `kernel` row: clang refuses a
/// second definition by its name. Of the anonymous type of a member it is the outer type that
/// is asked about.
fn absent_type(t: &Type) -> String {
    let r = &t.rust;
    let name = t.c.split('.').next().unwrap_or(&t.c);
    match t.tag {
        Tag::Struct => format!("struct {name} {{ char emi_absent_{r}; }};\n"),
        Tag::Union => format!("union {name} {{ char emi_absent_{r}; }};\n"),
        Tag::Typedef => format!("typedef struct emi_absent_{r} {name};\n"),
        // `enum _` has its enumerators alone.
        Tag::Enum if name == "_" => t
            .fields
            .iter()
            .filter_map(|(f, b)| match b {
                Bound::To(e) => Some(absent(&format!("{r}__{f}"), e)),
                _ => None,
            })
            .collect(),
        Tag::Enum => format!("enum {name} {{ emi_absent_{r} }};\n"),
    }
}

/// The integer types `sign_of` knows.
const INTEGERS: &[&str] = &[
    "char",
    "signed char",
    "unsigned char",
    "short",
    "unsigned short",
    "int",
    "unsigned int",
    "long",
    "unsigned long",
    "long long",
    "unsigned long long",
];

/// The sign of plain `char` as the questions answer it: 2, unsigned, or [`PLAIN_CHAR`].
const CHAR_SIGN: &str = "((char)-1 < 0 ? 5 : 2)";

/// Plain `char` where the compiler's is signed: no sign of ours is held to it.
const PLAIN_CHAR: i128 = 5;

/// Asks the sign of the member `at`: 1 signed and 2 unsigned for an integer or an array of
/// them, [`PLAIN_CHAR`] for a plain `char` that is signed; 2 more for a pointer to one; 100 for
/// anything else, which is not compared (`classify` says what it is).
fn sign_of(name: &str, at: &str) -> String {
    let mut arms = String::new();
    for t in INTEGERS {
        let sign = match *t {
            "char" => CHAR_SIGN.to_string(),
            _ if t.starts_with("unsigned") => "2".to_string(),
            _ => "1".to_string(),
        };
        for q in ["", "const ", "volatile "] {
            let _ = write!(
                arms,
                "{q}{t} *: {sign}, {q}{t} (*)[]: {sign}, {q}{t} **: {sign} + 2, "
            );
        }
    }
    format!(
        "const __int128 {name} = _Generic((__typeof__({at}) *)0, {arms}\
         default: 100);\n"
    )
}

/// The headers of `through` that no line marker of the preprocessed text `read` names: those
/// were never read, and what is asked about them would be answered by their absence.
fn unread<'a>(through: &'a [String], read: &str) -> Vec<&'a str> {
    through
        .iter()
        .filter(|h| {
            let end = format!("/{h}\"");
            !read
                .lines()
                .any(|l| l.starts_with("# ") && l.contains(&end))
        })
        .map(String::as_str)
        .collect()
}

/// What a question file of `m` begins with: the macros defined first and the includes.
fn preamble(m: &Module, kernel: bool) -> String {
    let mut c = String::new();
    // What libc defines to read a header that is its own and no program's (`<sys/timetc.h>`).
    if m.libc && !kernel {
        c.push_str("#define _LIBC\n");
    }
    for d in &m.defines {
        let _ = writeln!(c, "#define {d}");
    }
    let after = if kernel && !m.kernel_after.is_empty() {
        &m.kernel_after
    } else {
        &m.after
    };
    let own = m.headers.iter().filter(|h| !m.through.contains(h));
    for h in after.iter().chain(own) {
        let _ = writeln!(c, "#include <{h}>");
    }
    c
}

/// The question of one constant's value, one line: an address, an integer or a string.
fn value_question(c: &mut String, k: &Const) {
    let (id, name) = (flat(&k.name), &k.c);
    if k.class == Class::Pointer {
        let _ = writeln!(
            c,
            "const __int128 emi_c_{id} = (__int128)(__UINTPTR_TYPE__)({name});"
        );
    } else if k.form == Form::Value {
        // `| 0` is an error for what is no integer (a cast would cut `1.5` to 1).
        let _ = writeln!(c, "const __int128 emi_c_{id} = (__int128)(({name}) | 0);");
    } else {
        let _ = writeln!(c, "const unsigned char emi_t_{id}[] = {name};");
    }
}

/// The questions of a `compound` row's members, one a line.
fn compound_questions(c: &mut String, k: &Const, of: &str, members: &[(String, Option<usize>)]) {
    let (id, name) = (flat(&k.name), &k.c);
    for (member, len) in members {
        let Some(len) = len else {
            let _ = writeln!(
                c,
                "const __int128 emi_c_{id}__{member} = (__int128)((({of}){name}).{member});"
            );
            continue;
        };
        let at = format!("(({of} *)0)->{member}");
        let _ = writeln!(
            c,
            "const __int128 emi_n_{id}__{member} = sizeof({at}) / sizeof({at}[0]);"
        );
        for i in 0..*len {
            let _ = writeln!(
                c,
                "const __int128 emi_c_{id}__{member}_{i} = \
                 (__int128)((({of}){name}).{member}[{i}]);"
            );
        }
    }
}

/// A constant asked of userland's headers alone: one of no `kernel`, `differs` or other row
/// that says where its value is.
fn plain(k: &Const) -> bool {
    match k.class {
        Class::C | Class::Pointer => true,
        Class::Compound(_, _, under) => !under,
        _ => false,
    }
}

/// The plain constants of `m`, asked again of the headers under `_KERNEL`.
fn again(m: &Module) -> String {
    let mut c = preamble(m, true);
    for k in m.consts.iter().filter(|k| plain(k)) {
        match &k.class {
            Class::Compound(of, members, _) => compound_questions(&mut c, k, of, members),
            _ => value_question(&mut c, k),
        }
    }
    c
}

/// The C file that asks the headers of `m` for what is bound: a `const` object per question.
/// `kernel` picks the questions, those of the `kernel` rows or all the others.
fn probe(m: &Module, kernel: bool) -> String {
    let mut c = preamble(m, kernel);
    for k in &m.consts {
        let (id, name) = (flat(&k.name), &k.c);
        let asked = match k.class {
            Class::C | Class::Differs(_) | Class::SameBits(_) | Class::Pointer => !kernel,
            Class::Compound(..) => false,
            Class::Kernel => kernel,
            Class::KernelValue => kernel,
            Class::Rust | Class::Unchecked(_) | Class::UncheckedKernel(_) => false,
        };
        if let Class::Compound(of, members, under) = &k.class
            && *under == kernel
        {
            compound_questions(&mut c, k, of, members);
        }
        if k.class == Class::KernelValue && !kernel {
            let _ = writeln!(c, "const __int128 emi_u_{id} = (__int128)(({name}) | 0);");
        }
        if asked {
            value_question(&mut c, k);
        }
        // The C has it, as a macro or as anything `sizeof` takes.
        let there = match k.class {
            Class::Unchecked(_) => !kernel,
            Class::UncheckedKernel(_) => kernel,
            _ => false,
        };
        if there {
            let _ = writeln!(
                c,
                "#ifndef {name}\nconst __int128 emi_e_{id} = sizeof({name});\n#endif"
            );
        }
        let kernels = matches!(
            k.class,
            Class::Kernel | Class::UncheckedKernel(_) | Class::Compound(_, _, true)
        );
        if k.class == Class::Rust || (kernels && !kernel) {
            c.push_str(&absent(&id, name));
        }
    }
    for t in &m.our_types {
        c.push_str(&absent(t, t));
    }
    if !kernel {
        // Two rows may name one C type (an alias of ours): a second question would answer itself.
        let mut asked = BTreeSet::new();
        for t in m.types.iter().filter(|t| t.kernel) {
            if asked.insert((&t.c, t.tag)) {
                c.push_str(&absent_type(t));
            }
        }
    }
    for t in m.types.iter().filter(|t| t.kernel == kernel) {
        let r = &t.rust;
        // `enum _`: the enumerators of an unnamed C `enum`, or macros.
        if t.c != "_" {
            let _ = writeln!(c, "typedef {} emi_{r};", c_type(t));
            let _ = writeln!(c, "const __int128 emi_s_{r} = sizeof(emi_{r});");
        }
        if t.unchecked.is_some() {
            continue;
        }
        if let Some(other) = t
            .same_as
            .as_ref()
            .and_then(|o| m.types.iter().find(|t| t.rust == *o))
        {
            let _ = writeln!(
                c,
                "const __int128 emi_k_{r} = __builtin_types_compatible_p(emi_{r}, {});",
                c_type(other)
            );
        }
        if t.alias && t.c != "_" {
            // As `sign_of`, and 0 for what is no integer.
            let _ = writeln!(
                c,
                "const __int128 emi_g_{r} = _Generic((emi_{r} *)0, \
                 char *: {CHAR_SIGN}, signed char *: 1, short *: 1, int *: 1, \
                 long *: 1, long long *: 1, unsigned char *: 2, unsigned short *: 2, \
                 unsigned int *: 2, unsigned long *: 2, unsigned long long *: 2, default: 0);"
            );
        }
        if t.tag == Tag::Enum {
            for (f, e) in &t.fields {
                if let Bound::To(e) = e {
                    let _ = writeln!(c, "const __int128 emi_c_{r}__{f} = ({e}) | 0;");
                }
            }
            continue;
        }
        let _ = writeln!(c, "const __int128 emi_a_{r} = _Alignof(emi_{r});");
        // One name for the dump of any type's members, unnamed ones included (`read_members`).
        let _ = writeln!(c, "struct emi_w_{r} {{ emi_{r} w; }};");
        let _ = writeln!(c, "const __int128 emi_x_{r} = sizeof(struct emi_w_{r});");
        for (f, member) in &t.fields {
            if let Bound::To(member) = member {
                let at = format!("((emi_{r} *)0)->{member}");
                // A flexible array has no bytes of its own: its element is measured. A member
                // that does have bytes is left uncovered by the 0 here (`cover`).
                let size = if t.flex.contains(f) {
                    let _ = writeln!(c, "const __int128 emi_q_{r}__{f} = sizeof(({at})[0]);");
                    "0".to_string()
                } else {
                    format!("sizeof({at})")
                };
                let _ = writeln!(
                    c,
                    "const __int128 emi_o_{r}__{f} = __builtin_offsetof(emi_{r}, {member}), \
                     emi_z_{r}__{f} = {size};"
                );
                c.push_str(&sign_of(&format!("emi_y_{r}__{f}"), &at));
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

/// A member of a C type, one inside another member included.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Member {
    name: String,
    ty: String,
    /// How deep it is; a member followed by a deeper one is made of those.
    depth: usize,
    /// The bits it starts and ends at; the end only of a bit-field.
    start: i128,
    bit_end: Option<i128>,
}

/// How deep a member of the type itself is in clang's dump of `struct emi_w_T`.
const TOP: usize = 4;

/// The members of each bound type, by our name of it, out of clang's `-fdump-record-layouts`:
/// the lines below the one member `w` of its `struct emi_w_T`, `8 |     long l` or, for a
/// bit-field (byte, first and last bit), `0:4-7 |     u_char vh`.
fn read_members(dump: &str) -> Result<BTreeMap<String, Vec<Member>>> {
    let mut out: BTreeMap<String, Vec<Member>> = BTreeMap::new();
    let mut ours: Option<String> = None;
    for line in dump.lines() {
        let Some((at, what)) = line.split_once(" | ") else {
            ours = None;
            continue;
        };
        if let Some(t) = what.strip_prefix("struct emi_w_") {
            ours = Some(t.to_string());
            out.insert(t.to_string(), Vec::new());
        }
        let member = what.trim_start();
        let depth = what.len() - member.len();
        let Some(t) = ours.as_ref().filter(|_| depth >= TOP) else {
            continue;
        };
        let unread = || format!("clang's layout not understood: {line}");
        let number = |s: &str| s.parse::<i128>().map_err(|_| unread());
        let (start, bit_end) = match at.trim().split_once(':') {
            None => (number(at.trim())? * 8, None),
            Some((byte, bits)) => {
                let (first, last) = bits.split_once('-').ok_or_else(unread)?;
                let byte = number(byte)? * 8;
                (byte + number(first)?, Some(byte + number(last)? + 1))
            }
        };
        let (ty, name) = member.rsplit_once(' ').ok_or_else(unread)?;
        let member = Member {
            name: name.to_string(),
            ty: ty.to_string(),
            depth,
            start,
            bit_end,
        };
        out.entry(t.clone()).or_default().push(member);
    }
    Ok(out)
}

/// The member `all[i]` as written from its outer type: `un.e.member`.
fn path(all: &[Member], i: usize) -> String {
    let mut names = vec![all[i].name.as_str()];
    let mut depth = all[i].depth;
    for m in all[..i].iter().rev() {
        if m.depth < depth {
            depth = m.depth;
            names.push(m.name.as_str());
        }
    }
    names.retain(|n| !n.is_empty());
    names.reverse();
    names.join(".")
}

/// The members of `all` that are made of no others, each with its number.
fn leaves(all: &[Member]) -> impl Iterator<Item = (usize, &Member)> {
    let deeper = |i: usize| all.get(i + 1).is_some_and(|n| n.depth > all[i].depth);
    all.iter().enumerate().filter(move |(i, _)| !deeper(*i))
}

/// Asks the size of each of those members, which the layouts do not give. A flexible array has
/// none: no byte of the type is its own.
fn member_sizes(members: &BTreeMap<String, Vec<Member>>) -> String {
    let mut c = String::new();
    for (t, all) in members {
        for (i, m) in leaves(all) {
            if m.bit_end.is_none() && !m.ty.ends_with("[]") {
                // A structure with no name cannot be written; the member is asked through
                // the type itself instead.
                let of = if m.ty.contains("(unnamed") {
                    format!("((emi_{t} *)0)->{}", path(all, i))
                } else {
                    m.ty.clone()
                };
                let _ = writeln!(c, "const __int128 emi_m_{t}__{i} = sizeof({of});");
            }
        }
    }
    c
}

/// Places the `bits` fields of `t` among the C's `members`, as `emi_o_` and `emi_z_` in
/// `values` like the others', then finds each member with a byte that no field of ours covers: a
/// hole or a `rust` field is not taken at its word.
fn cover(t: &Type, members: &[Member], values: &mut BTreeMap<String, Value>) -> Vec<String> {
    let r = &t.rust;
    let mut errors = Vec::new();
    let mut named = BTreeSet::new();
    for (f, b) in &t.fields {
        let Bound::Bits(list) = b else { continue };
        let mut span: Option<(i128, i128)> = None;
        for bit in list.split_whitespace() {
            let found = members.iter().find(|m| m.name == bit);
            let Some((start, end)) = found.and_then(|m| Some((m.start, m.bit_end?))) else {
                errors.push(format!("`{r}.{f}`: the C type has no bit-field `{bit}`"));
                continue;
            };
            named.insert(bit);
            let (a, z) = span.unwrap_or((start, end));
            span = Some((a.min(start), z.max(end)));
        }
        if let Some((a, z)) = span {
            let bytes = (z + 7) / 8 - a / 8;
            values.insert(format!("emi_o_{r}__{f}"), Value::Int(a / 8));
            values.insert(format!("emi_z_{r}__{f}"), Value::Int(bytes));
        }
    }
    let int = |key: String| match values.get(&key) {
        Some(Value::Int(n)) => *n * 8,
        _ => 0,
    };
    let checked: Vec<(i128, i128)> = t
        .fields
        .iter()
        .filter(|(_, b)| matches!(b, Bound::To(_)))
        .map(|(f, _)| {
            let start = int(format!("emi_o_{r}__{f}"));
            (start, start + int(format!("emi_z_{r}__{f}")))
        })
        .collect();
    // A tuple structure is its one field.
    if t.fields.iter().any(|(f, _)| f == "0") {
        return errors;
    }
    for (i, m) in leaves(members) {
        // `int :7;`: padding the C cannot name, so nothing here stands for it.
        if m.name.is_empty() && m.bit_end.is_some() {
            continue;
        }
        let end = m
            .bit_end
            .unwrap_or_else(|| m.start + int(format!("emi_m_{r}__{i}")));
        let inside = |bit: i128| checked.iter().any(|(a, z)| (*a..*z).contains(&bit));
        let missed = (m.start / 8..(end + 7) / 8).find(|byte| !inside(byte * 8));
        // A flexible array member has no bytes to miss: it has to be named.
        if m.ty.ends_with("[]") {
            let at = path(members, i);
            let flex = |(f, b): &(String, Bound)| {
                t.flex.contains(f) && matches!(b, Bound::To(c) if *c == at)
            };
            if !t.fields.iter().any(flex) {
                errors.push(format!(
                    "`{r}`: the C member `{at}` is a flexible array member: a `flex` row names it"
                ));
            }
        }
        if let Some(byte) = missed
            && !named.contains(m.name.as_str())
        {
            errors.push(format!(
                "`{r}`: no field covers byte {byte}, of the C member `{}`",
                m.name
            ));
        }
    }
    errors
}

/// The compiler and where it finds the headers.
struct Clang {
    program: PathBuf,
    arch: Arch,
    include: PathBuf,
    /// The pin's own `include/` and `sys/`.
    libc: PathBuf,
    sys: PathBuf,
}

/// clang's arguments for its LLVM text and for the records' layouts.
const IR: &[&str] = &["-S", "-emit-llvm", "-O0", "-o", "-"];
const LAYOUTS: &[&str] = &["-fsyntax-only", "-Xclang", "-fdump-record-layouts"];
/// The preprocessed text: its line markers name every header that was read.
const PREPROCESSED: &[&str] = &["-E"];
/// The same with every `#define` and `#undef` in its place.
const DEFINES: &[&str] = &["-E", "-dD"];

impl Clang {
    /// What clang writes for the C file `c`: `what` is `IR` or `LAYOUTS`.
    fn emit(&self, c: &str, kernel: bool, what: &[&str]) -> Result<String> {
        let mut cmd = Command::new(&self.program);
        cmd.arg(format!("--target={}", clang_target(self.arch)))
            .args(["-x", "c", "-"])
            .args(what)
            .args([
                "-w",
                "-ffreestanding",
                "-fno-caret-diagnostics",
                "-ferror-limit=0",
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

    /// The constants that the headers `listed` show a program that includes `m`'s ([`shown`]).
    fn shown(&self, m: &Module, listed: &[&str]) -> Result<BTreeMap<String, String>> {
        let text = self
            .emit(&preamble(m, false), false, DEFINES)
            .map_err(|e| format!("{}: its headers, as a program reads them:\n{e}", m.path))?;
        Ok(shown(&text, listed, |file| {
            let file = Path::new(file);
            let name = [&self.include, &self.libc]
                .iter()
                .find_map(|dir| file.strip_prefix(dir).ok())?;
            Some(name.to_string_lossy().into_owned())
        }))
    }

    /// Asks the plain constants of `m` under `_KERNEL` too, where the module has `_KERNEL`
    /// questions or binds a network header: a value of its own there needs a `kernel_value` row.
    /// Returns those that differ. What the `_KERNEL` headers cannot be asked is noted in
    /// `values` (`emi_note_*`), for the report.
    fn under_kernel(
        &self,
        m: &Module,
        has_kernel: bool,
        values: &mut BTreeMap<String, Value>,
    ) -> Vec<String> {
        let network = ["net/", "netinet/", "netinet6/"]
            .iter()
            .any(|d| m.path.starts_with(d));
        if !(has_kernel || network) || !m.consts.iter().any(plain) {
            return Vec::new();
        }
        let names: BTreeMap<String, &str> = m
            .consts
            .iter()
            .map(|k| (flat(&k.name), k.name.as_str()))
            .collect();
        // The constant a question's line asks about: `emi_c_{id}`, `emi_c_{id}__{member}`.
        let asked_on = |line: &str| {
            let at = line.find("emi_")?;
            let symbol = line.get(at + "emi_c_".len()..)?;
            let symbol = symbol.split([' ', '[']).next()?;
            let id = names.get(symbol).map(|_| symbol);
            let id = id.or_else(|| symbol.split_once("__").map(|(id, _)| id));
            names.get(id?).copied()
        };
        let mut lines: Vec<String> = again(m).lines().map(str::to_string).collect();
        let mut unseen = BTreeSet::new();
        let answer = loop {
            let said = match self.emit(&(lines.join("\n") + "\n"), true, IR) {
                Ok(out) => break read_ir(&out).map_err(|e| e.to_string()),
                Err(e) => e.to_string(),
            };
            // A question clang refuses (a name the kernel does not have) is left out and the
            // rest asked again; an error of the headers themselves ends it.
            let refused: BTreeSet<usize> = said
                .lines()
                .filter_map(|l| l.trim().strip_prefix("<stdin>:"))
                .filter_map(|l| l.split(':').next()?.parse::<usize>().ok())
                .collect();
            let mut left_out = false;
            for n in refused {
                let Some(line) = n.checked_sub(1).and_then(|n| lines.get_mut(n)) else {
                    continue;
                };
                if let Some(name) = asked_on(line) {
                    unseen.insert(name);
                    line.clear();
                    left_out = true;
                }
            }
            if !left_out {
                break Err(said);
            }
        };
        let mut note = |n: usize, text: String| {
            values.insert(format!("emi_note_{n}"), Value::Bytes(text.into_bytes()));
        };
        if !unseen.is_empty() {
            let unseen: Vec<&str> = unseen.iter().copied().collect();
            note(
                0,
                format!(
                    "not compared under _KERNEL, which refuses the question: {}",
                    unseen.join(", ")
                ),
            );
        }
        let answer = match answer {
            Ok(answer) => answer,
            Err(e) => {
                let first = e.lines().next().unwrap_or_default().trim();
                note(
                    1,
                    format!(
                        "no constant compared under _KERNEL, the headers do not answer: {first}"
                    ),
                );
                return Vec::new();
            }
        };
        let mut differ = BTreeSet::new();
        for (key, under) in &answer {
            if values.get(key).is_some_and(|user| user != under) {
                let symbol = key.get("emi_c_".len()..).unwrap_or_default();
                let name = names
                    .get(symbol)
                    .or_else(|| names.get(symbol.split_once("__")?.0));
                differ.insert(name.copied().unwrap_or(symbol));
            }
        }
        differ
            .into_iter()
            .map(|name| {
                format!(
                    "`{name}`: userland's headers and the _KERNEL ones give two values: \
                     bind the kernel's with a `kernel_value` row"
                )
            })
            .collect()
    }

    /// Everything asked of the headers of `m`.
    fn ask(&self, m: &Module) -> Result<BTreeMap<String, Value>> {
        let mut values = BTreeMap::new();
        let mut members = BTreeMap::new();
        let ours = |k: &Const| {
            matches!(
                k.class,
                Class::Kernel
                    | Class::KernelValue
                    | Class::Rust
                    | Class::UncheckedKernel(_)
                    | Class::Compound(_, _, true)
            )
        };
        let has_kernel = m.types.iter().any(|t| t.kernel)
            || m.consts.iter().any(ours)
            || !m.our_types.is_empty();
        for kernel in [false, true] {
            if kernel && !has_kernel {
                continue;
            }
            let c = probe(m, kernel);
            let ask = |c: &str, what| {
                self.emit(c, kernel, what).map_err(|e| {
                    format!(
                        "{}{}: the headers do not answer:\n{e}",
                        m.path,
                        if kernel { " (-D_KERNEL)" } else { "" }
                    )
                })
            };
            if !m.through.is_empty() {
                let read = ask(&c, PREPROCESSED)?;
                let unread = unread(&m.through, &read);
                if !unread.is_empty() {
                    return Err(format!(
                        "{}{}: `through \"{}\"`: what is included does not bring it",
                        m.path,
                        if kernel { " (-D_KERNEL)" } else { "" },
                        unread.join("\", \"")
                    )
                    .into());
                }
            }
            let found = read_members(&ask(&c, LAYOUTS)?)?;
            values.extend(read_ir(&ask(&(c + &member_sizes(&found)), IR)?)?);
            members.extend(found);
        }
        let mut errors = self.under_kernel(m, has_kernel, &mut values);
        for k in m.consts.iter().filter(|k| k.class == Class::KernelValue) {
            let id = flat(&k.name);
            if values.get(&format!("emi_u_{id}")) == values.get(&format!("emi_c_{id}")) {
                errors.push(format!(
                    "`{}`: a `kernel_value` row, and the header has one value: take the row out",
                    k.name
                ));
            }
        }
        for t in &m.types {
            if let Some(other) = &t.same_as {
                if values.get(&format!("emi_k_{}", t.rust)) != Some(&Value::Int(1)) {
                    errors.push(format!(
                        "`{}` is an alias of `{other}`, and their C types are not the same",
                        t.rust
                    ));
                }
                continue;
            }
            if let Some(c) = members.get(&t.rust) {
                errors.extend(cover(t, c, &mut values));
                classify(t, c, &mut values);
            }
        }
        if !errors.is_empty() {
            return Err(format!("{}: {}", m.path, errors.join(&format!("\n{}: ", m.path))).into());
        }
        let consts = m.consts.iter().map(|k| k.name.as_str());
        let public: Vec<&str> = consts
            .chain(m.our_types.iter().map(String::as_str))
            .filter(|n| values.contains_key(&format!("emi_d_{}", flat(n))))
            .collect();
        if public.is_empty() {
            Ok(values)
        } else {
            Err(format!(
                "{}: a `rust` or `kernel` row names what the header defines: {}",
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

/// A type that a macro of the module makes is not read from the source: its fields or variants
/// are those of its row. This makes rustc demand every one of them: a pattern with no `..` and
/// a `match` with no `_` refuse a row that leaves one out, which would otherwise be compared
/// with nothing. A row with no field is a tuple of one.
fn whole(t: &Type) -> String {
    let r = &t.rust;
    let names = t.fields.iter().map(|(f, _)| f);
    if t.tag == Tag::Enum {
        let arms: Vec<String> = names.map(|v| format!("{r}::{v}")).collect();
        let body = if arms.is_empty() {
            "match *v {}".to_string()
        } else {
            format!(
                "match v {{\n        {} => {{}}\n    }}",
                arms.join("\n        | ")
            )
        };
        format!("    const _: fn(&{r}) = |v| {body};\n")
    } else {
        let pattern = if t.fields.is_empty() {
            format!("{r}(_)")
        } else {
            let fields: Vec<String> = names.map(|f| format!("{}: _", written(f))).collect();
            format!("{r} {{ {} }}", fields.join(", "))
        };
        // rustfmt would break a long pattern over lines, and the file is compared as written.
        format!(
            "    #[rustfmt::skip]\n    const _: fn(&{r}) = |v| {{\n        let {pattern} = v;\n    }};\n"
        )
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
    let (mut same, mut elements) = (String::new(), String::new());
    let (mut parts, mut whole_consts) = (String::new(), String::new());
    let mut field_signs = String::new();
    for k in &m.consts {
        let (name, id) = (&k.name, flat(&k.name));
        match (&k.class, k.form) {
            (Class::Rust | Class::Unchecked(_) | Class::UncheckedKernel(_), _) => {}
            (Class::SameBits(_), _) => {
                let _ = writeln!(same, "        {name} = {};", int(format!("emi_c_{id}"))?);
            }
            (Class::Compound(_, members, _), _) => {
                let mut fields = Vec::new();
                for (member, len) in members {
                    fields.push(format!("{}: _", written(member)));
                    let ours = written(member);
                    let Some(len) = len else {
                        let v = int(format!("emi_c_{id}__{member}"))?;
                        let _ = writeln!(parts, "        {name}.{ours} => {v};");
                        continue;
                    };
                    if values.get(&format!("emi_n_{id}__{member}"))
                        != i128::try_from(*len).ok().map(Value::Int).as_ref()
                    {
                        return Err(format!(
                            "{}: `compound {name}`: the C's `{member}` has not {len} elements",
                            m.path
                        )
                        .into());
                    }
                    let _ = writeln!(parts, "        {name}.{ours}.len() => {len};");
                    for i in 0..*len {
                        let v = int(format!("emi_c_{id}__{member}_{i}"))?;
                        let _ = writeln!(parts, "        {name}.{ours}[{i}] => {v};");
                    }
                }
                // Our type has no member the row leaves out.
                let _ = writeln!(
                    whole_consts,
                    "    #[rustfmt::skip]\n    const _: fn(&{}) = |v| {{\n        let {} {{ {} }} = v;\n    }};",
                    k.ty,
                    k.ty,
                    fields.join(", ")
                );
            }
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
    for t in m.types.iter().filter(|t| t.unchecked.is_none()) {
        let r = &t.rust;
        let mut compared = BTreeSet::new();
        // What a `differs` row names is asserted to differ, and `_` in the layout.
        let mut aspect = |name: &str, value: String| {
            compared.insert(name.to_string());
            if t.differs.contains_key(name) {
                let _ = writeln!(differs, "        {name} {r}: not {value};");
                "_".to_string()
            } else {
                value
            }
        };
        if t.alias && t.c != "_" {
            let sign = match int(format!("emi_g_{r}"))?.as_str() {
                "1" => "signed",
                "2" => "unsigned",
                "5" => "char",
                _ => "_",
            };
            if sign != "_" && aspect("sign", sign.to_string()) != "_" {
                let _ = writeln!(signs, "        {r}: {sign};");
            }
        }
        let size = match t.c.as_str() {
            "_" => "_".to_string(),
            _ => aspect("size", int(format!("emi_s_{r}"))?),
        };
        let align = match t.tag {
            Tag::Enum => "_".to_string(),
            _ => aspect("align", int(format!("emi_a_{r}"))?),
        };
        if t.tag == Tag::Enum {
            for (f, e) in &t.fields {
                if matches!(e, Bound::To(_)) {
                    let v = int(format!("emi_c_{r}__{f}"))?;
                    let _ = writeln!(vals, "        {r}::{f} = {v};");
                }
            }
        }
        if let Some(a) = t.differs.keys().find(|a| !compared.contains(*a)) {
            return Err(format!("{}: `differs {a} {r}`: its {a} is not compared", m.path).into());
        }
        if size == "_" && align == "_" && t.tag == Tag::Enum {
            continue;
        }
        let label = c_label(t);
        let _ = write!(
            layouts,
            "    // {label}\n    c_layout! {{ {r}: {size}, {align} {{"
        );
        let mut empty = true;
        for (f, b) in &t.fields {
            if t.tag != Tag::Enum && matches!(b, Bound::To(_) | Bound::Bits(_)) {
                let off = int(format!("emi_o_{r}__{f}"))?;
                let size = int(format!("emi_z_{r}__{f}"))?;
                if t.flex.contains(f) {
                    let each = int(format!("emi_q_{r}__{f}"))?;
                    let _ = writeln!(elements, "        {r}.{} = {each};", written(f));
                }
                let why = t.field_signs.get(f);
                let held = match values.get(&format!("emi_y_{r}__{f}")) {
                    Some(Value::Int(1)) => Some("signed"),
                    Some(Value::Int(2)) => Some("unsigned"),
                    Some(Value::Int(3)) => Some("pointer signed"),
                    Some(Value::Int(4)) => Some("pointer unsigned"),
                    Some(Value::Int(5)) => Some("char"),
                    Some(Value::Int(7)) => Some("pointer char"),
                    _ => None,
                };
                if why.is_some() && held.is_none() {
                    return Err(format!(
                        "{}: `differs sign {r}.{f}`: its sign is not compared",
                        m.path
                    )
                    .into());
                }
                if let Some(held) = held {
                    // A row that says our byte is not of `char`'s sign speaks of a machine whose
                    // `char` has the other one: a `char` row takes both.
                    let not = if why.is_some() && !held.ends_with("char") {
                        "not "
                    } else {
                        ""
                    };
                    let _ = writeln!(field_signs, "        {r}.{}: {not}{held};", written(f));
                }
                let f = written(f);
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
        ("c_member", parts),
        ("c_string", texts),
        ("c_differs", differs),
        ("c_same_bits", same),
        ("c_sign", signs),
    ] {
        if !body.is_empty() {
            let _ = write!(out, "    {mac}! {{\n{body}    }}\n");
        }
    }
    out.push_str(&whole_consts);
    out.push_str(&layouts);
    if !field_signs.is_empty() {
        let _ = write!(out, "    c_field_sign! {{\n{field_signs}    }}\n");
    }
    if !elements.is_empty() {
        let _ = write!(out, "    c_element! {{\n{elements}    }}\n");
    }
    for t in m.types.iter().filter(|t| t.made) {
        out.push_str(&whole(t));
    }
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
fn expectations(arch: Arch, modules: &[(&Module, BTreeMap<String, Value>)]) -> Result<String> {
    let arch = arch.name();
    let mut code = format!(
        "//! The C headers' values and layouts for {arch}, asserted of the modules of this crate.\n\
         //!\n\
         //! DO NOT EDIT: this file is generated by `cargo xtask abi-headers --arch {arch}`\n\
         //! (`tools/xtask/src/abiheaders.rs`) from the pin's headers, with DevTools' clang, and\n\
         //! from the `c_abi!` rows. An assertion that fails here says that a definition of this\n\
         //! crate is not the header's: fix the definition, never this file.\n\n\
         #![allow(\n    clippy::wildcard_imports,\n    \
         clippy::used_underscore_binding,\n    \
         reason = \"generated: each block names all of one module, by the C's member names\"\n)]\n",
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
    let pin = crate::lz::commit_line(root, "reference/PINNED.md")?;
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

/// What `ask` gets of clang for every module, a few at a time, in the modules' order.
fn ask_all<T: Send>(
    modules: &[Module],
    ask: impl Fn(&Module) -> Result<T> + Sync,
) -> Result<Vec<(&Module, T)>> {
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let answers = std::sync::Mutex::new(BTreeMap::new());
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(m) = modules.get(i) else { break };
                    let answer = ask(m).map_err(|e| e.to_string());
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

/// What the answers could not compare (`emi_note_*`), a line a module and note.
fn notes(answers: &[(&Module, BTreeMap<String, Value>)]) -> String {
    let mut out = String::new();
    for (m, values) in answers {
        for (key, value) in values {
            if key.starts_with("emi_note_")
                && let Value::Bytes(text) = value
            {
                let _ = writeln!(out, "  {}: {}", m.path, String::from_utf8_lossy(text));
            }
        }
    }
    out
}

/// The run's report: what is bound, everything a binding leaves out of the comparison with its
/// reason, and what is not bound yet. `bound` is every module, the other machine's too.
fn summary(arch: Arch, bound: &[Module], unbound: &[Unbound]) -> String {
    let every = bound;
    let bound = &for_machine(bound, arch);
    let consts = || bound.iter().flat_map(|m| &m.consts);
    let types = || {
        let all = bound.iter().flat_map(|m| &m.types);
        all.filter(|t| t.unchecked.is_none())
    };
    let is = |k: &&Const| {
        matches!(
            k.class,
            Class::C | Class::Kernel | Class::KernelValue | Class::Pointer | Class::Compound(..)
        )
    };
    let fields = types().flat_map(|t| &t.fields);
    let mut out = format!(
        "abi-headers: {}: {} modules bound: {} constants and {} types ({} fields and \
         enumerators) held to the C headers, {} constants and {} types of them under _KERNEL\n",
        arch.name(),
        bound.len(),
        consts().filter(is).count(),
        types().count(),
        fields
            .filter(|f| matches!(f.1, Bound::To(_) | Bound::Bits(_)))
            .count(),
        consts()
            .filter(|k| matches!(k.class, Class::Kernel | Class::Compound(_, _, true)))
            .count(),
        types().filter(|t| t.kernel).count(),
    );
    for m in bound {
        let mut note = |s: String| {
            let _ = writeln!(out, "  {}: {s}", m.path);
        };
        let mut ours: Vec<&str> = m.our_types.iter().map(String::as_str).collect();
        let kernels: Vec<&str> = (m.consts.iter())
            .filter(|k| k.class == Class::KernelValue)
            .map(|k| k.name.as_str())
            .collect();
        if !kernels.is_empty() {
            note(format!(
                "the _KERNEL value, userland's is another: {}",
                kernels.join(", ")
            ));
        }
        for k in &m.consts {
            match &k.class {
                Class::Differs(why) => note(format!("differs: {}: {why}", k.name)),
                Class::SameBits(why) => note(format!("same bits: {}: {why}", k.name)),
                Class::Unchecked(why) | Class::UncheckedKernel(why) => {
                    note(format!("unchecked: {}: {why}", k.name));
                }
                Class::Rust => ours.push(&k.name),
                Class::C
                | Class::Kernel
                | Class::KernelValue
                | Class::Pointer
                | Class::Compound(..) => {}
            }
        }
        for t in &m.types {
            let r = &t.rust;
            for (aspect, why) in &t.differs {
                note(format!("differs: {aspect} of {r}: {why}"));
            }
            for (f, why) in &t.field_signs {
                note(format!("differs: sign of {r}.{f}: {why}"));
            }
            if let Some(why) = &t.unchecked {
                note(format!("unchecked: {r}: {why}"));
            }
            for (f, b) in &t.fields {
                match b {
                    Bound::Bits(l) => {
                        note(format!("bits: {r}.{f}: their order is not checked: {l}"))
                    }
                    Bound::Ours(why) => note(format!("no member of the C's: {r}.{f}: {why}")),
                    Bound::To(_) | Bound::Hole => {}
                }
            }
            if t.made {
                let fields: Vec<&str> = t.fields.iter().map(|f| f.0.as_str()).collect();
                note(format!("made by a macro: {r}: {}", fields.join(", ")));
            }
        }
        if m.libc {
            note("asked with _LIBC defined, as libc reads these headers".to_string());
        }
        if !m.defines.is_empty() {
            note(format!("asked with {} defined", m.defines.join(", ")));
        }
        if !m.through.is_empty() {
            note(format!(
                "read through {}: {}",
                m.after.join(", "),
                m.through.join(", ")
            ));
        }
        if !ours.is_empty() {
            note(format!("ours, not the C's: {}", ours.join(", ")));
        }
        for h in &m.hidden {
            note(format!("NOT CHECKED: {h}: a macro makes it"));
        }
    }
    let names = every.iter().flat_map(|m| m.consts.iter().map(|k| &k.name));
    let left_out: Vec<&str> = (every.iter())
        .filter(|m| m.machine.is_some_and(|m| m != arch))
        .map(|m| m.path.as_str())
        .collect();
    let _ = writeln!(
        out,
        "abi-headers: the other machine's, for its own run: {} constants of shared modules; \
         modules: {}",
        names.filter(|n| !is_for(n, arch)).count(),
        if left_out.is_empty() {
            "none".to_string()
        } else {
            left_out.join(", ")
        }
    );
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

/// Says of each member `sign_of` had no answer for (100) what clang's layout shows it to be:
/// 101 a structure or union, 102 a pointer, 103 an array, 100 anything else.
fn classify(t: &Type, members: &[Member], values: &mut BTreeMap<String, Value>) {
    for (f, b) in &t.fields {
        let Bound::To(c) = b else { continue };
        let Some(v) = values.get_mut(&format!("emi_y_{}__{f}", t.rust)) else {
            continue;
        };
        if *v != Value::Int(100) {
            continue;
        }
        let Some(i) = (0..members.len()).find(|i| path(members, *i) == *c) else {
            continue;
        };
        let inside = |n: &Member| n.depth > members[i].depth;
        *v = Value::Int(if members.get(i + 1).is_some_and(inside) {
            101
        } else if members[i].ty.contains('*') {
            102
        } else if members[i].ty.ends_with(']') {
            103
        } else {
            100
        });
    }
}

/// How many members had their sign compared, and what the others are.
fn sign_counts(answers: &[(&Module, BTreeMap<String, Value>)]) -> String {
    let (mut compared, mut pointers, mut bits, mut chars) = (0, 0, 0, 0);
    let (mut records, mut addresses, mut arrays, mut others) = (0, 0, 0, 0);
    for (m, values) in answers {
        for t in &m.types {
            for (f, b) in &t.fields {
                if matches!(b, Bound::Bits(_)) {
                    bits += 1;
                }
                let Some(Value::Int(n)) = values.get(&format!("emi_y_{}__{f}", t.rust)) else {
                    continue;
                };
                match *n {
                    PLAIN_CHAR => chars += 1,
                    // A pointer to one.
                    n if n == PLAIN_CHAR + 2 => chars += 1,
                    1 | 2 => compared += 1,
                    3 | 4 => {
                        compared += 1;
                        pointers += 1;
                    }
                    101 => records += 1,
                    102 => addresses += 1,
                    103 => arrays += 1,
                    _ => others += 1,
                }
            }
        }
    }
    format!(
        "abi-headers: signs of {compared} members compared ({pointers} of them pointers to \
         integers); not asked: {records} structures or unions, {addresses} other pointers, \
         {arrays} arrays of another kind, {bits} fields that hold bit-fields, {others} others\n\
         abi-headers: {chars} members of plain char, signed on this machine, take a byte of ours of \
         either sign\n"
    )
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

/// `cargo xtask abi-headers --arch arm64|amd64 [--check]`.
pub fn abi_headers(root: &Path, args: &[&str]) -> Result<()> {
    // A slip in `--check` must not write the file it was to compare.
    let (arch, check) = match args {
        ["--arch", arch] => (arch, false),
        ["--arch", arch, "--check"] | ["--check", "--arch", arch] => (arch, true),
        _ => {
            let args = args.join(" ");
            return Err(format!("abi-headers {args}: usage: --arch arm64|amd64 [--check]").into());
        }
    };
    let arch = Arch::parse(arch)?;
    let bin = std::env::var_os("EMIBSD_LLVM_BIN").ok_or(
        "$EMIBSD_LLVM_BIN is not set: the bin/ of DevTools' LLVM (the justfile sets it: `just \
         abi-headers`)",
    )?;
    reference_is_the_pins(root)?;
    let (every, unbound) = scan(&root.join(SYSDEFS))?;
    let bound = for_machine(&every, arch);
    let include = root.join(format!("target/abi-headers/{}/include", arch.name()));
    crate::manual::copy_headers(root, arch, &include)?;
    let reference = root.join(crate::REFERENCE_DIR);
    let clang = Clang {
        program: PathBuf::from(bin).join("clang"),
        arch,
        include,
        libc: reference.join("include"),
        sys: reference.join("sys"),
    };
    let mut seen = BTreeMap::new();
    let listed = [REQUIRED, required_of(arch)].concat();
    for (_, names) in ask_all(&bound, |m| clang.shown(m, &listed))? {
        seen.extend(names);
    }
    let mut twice = required(&bound, &listed);
    twice.extend(copies(arch, &every, &seen, &readers(root)?, HOMONYMS));
    if !twice.is_empty() {
        return Err(format!(
            "{} slips against one definition per name:\n  {}",
            twice.len(),
            twice.join("\n  ")
        )
        .into());
    }
    let answers = ask_all(&bound, |m| clang.ask(m))?;
    let text = expectations(arch, &answers)?;
    print!(
        "{}{}{}",
        summary(arch, &every, &unbound),
        sign_counts(&answers),
        notes(&answers)
    );
    let file = expectations_file(arch);
    let path = root.join(&file);
    let tracked = fs::read_to_string(&path).unwrap_or_default();
    if tracked == text {
        println!("abi-headers: {file} is up to date");
    } else if check {
        return Err(format!(
            "{file} is not what the headers say:\n{}\nrun `just abi-headers` and `just \
             build`: a definition that fails is the one to look at",
            difference(&tracked, &text)
        )
        .into());
    } else {
        fs::write(&path, text)?;
        println!("abi-headers: wrote {file}; a build of sysdefs evaluates it");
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
    struct fix = Fix { f_vhl: bits "vl vh", f_data = "f_un.data" };
    struct fix.f_rate = FixRate;
    typedef fix_t = FixT;
    enum fix_kind = FixKind;
    enum fix_side = FixSide;
    enum fix_wide = FixWide;
    differs size FixWide "wider here";
    differs sign FixWide "signed here";
    struct fix_head = FixHead { _pad };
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

mod private {
    pub const FIX_UNSEEN: u64 = 6;
}

pub type FixT = i32;
pub type FixSide = u32;
pub type FixWide = i64;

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

#[repr(C)]
pub struct FixHead {
    pub tag: u32,
    pub _pad: u32,
}

pub struct FixOurs {
    private: u32,
}

#[repr(u32)]
pub enum FixKind {
    FixNone = 0,
    FIX_LAST = 7,
}

impl FixKind {
    pub const FIX_LIMIT: usize = 12;
}

pub const fn fix_round(x: usize) -> usize {
    x + FIX_PRIVATE as usize
}
@END@
"#;

    /// Its header; `<sys/types.h>` and `<sys/param.h>` have `u_int` and `u_char`.
    const HEADER: &str = r#"
#define FIX_MAX 0x200000
#define FIX_NEG -2
#define FIX_NAME "fix"
#define FIX_WORD "a\"b"
#define FIX_TABLE { "a", "b" }
#define FIX_LESS 9
#define FIX_LIMIT 12
#define _FIX_OLD 1
#ifdef _KERNEL
#define FIX_KERNEL 3
#define FIX_AUX 6
#endif
typedef int fix_t;
enum fix_wide { FW_ONE };
enum fix_kind { fix_none, FIX_LAST = 7 };
enum fix_side { FS_LEFT, FS_RIGHT };
struct fix {
	u_char vl:4, vh:4;
	u_int type;
	union { long l; void *data; } f_un;
	struct { u_int limit; u_int seconds; } f_rate;
};
struct fix_tag { u_int tag; };
struct fix_head { u_int tag; u_int _pad; };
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

    /// The generated file of the fixture `text` over the header `header`, or what stopped it.
    /// It asks DevTools' clang, so it needs `$EMIBSD_LLVM_BIN` (`just cargo test`).
    fn ask(name: &str, text: &str, header: &str) -> std::result::Result<String, String> {
        ask_of(Arch::Arm64, name, text, header)
    }

    /// `ask` for the machine `arch`.
    fn ask_of(
        arch: Arch,
        name: &str,
        text: &str,
        header: &str,
    ) -> std::result::Result<String, String> {
        let (m, answer) = answers(arch, name, text, header)?;
        expectations(arch, &[(&m, answer)]).map_err(|e| e.to_string())
    }

    /// What clang answers for `arch` to the questions of the fixture `text` over `header`.
    fn answers(
        arch: Arch,
        name: &str,
        text: &str,
        header: &str,
    ) -> std::result::Result<(Module, BTreeMap<String, Value>), String> {
        let m = module(text).map_err(|e| e.join("\n"))?;
        let answer = over(arch, name, header, |clang| clang.ask(&m)).map_err(|e| e.to_string())?;
        Ok((m, answer))
    }

    /// `ask` of a clang for `arch` whose only headers are the fixture's, `<sys/fix.h>` being
    /// `header`.
    fn over<T>(arch: Arch, name: &str, header: &str, ask: impl FnOnce(&Clang) -> T) -> T {
        let bin = std::env::var_os("EMIBSD_LLVM_BIN").expect("$EMIBSD_LLVM_BIN: use `just`");
        let dir = std::env::temp_dir().join(format!("emi-hdr-{}-{name}", std::process::id()));
        fs::create_dir_all(dir.join("sys")).unwrap();
        let types = "typedef unsigned int u_int; typedef unsigned char u_char;\n";
        let via = "#define FIX_VIA\n#include <sys/fix.h>\n#undef FIX_VIA\n";
        for (file, text) in [
            ("types.h", types),
            ("param.h", types),
            ("via.h", via),
            ("fix.h", header),
        ] {
            fs::write(dir.join("sys").join(file), text).unwrap();
        }
        let clang = Clang {
            program: PathBuf::from(bin).join("clang"),
            arch,
            include: dir.clone(),
            libc: dir.clone(),
            sys: dir.clone(),
        };
        fs::write(dir.join("sys/other.h"), "#define FIX_X 1\n").unwrap();
        let answer = ask(&clang);
        fs::remove_dir_all(&dir).unwrap();
        answer
    }

    /// The generated file for the fixture `text`, over its header as it is.
    fn generated(name: &str, text: &str) -> String {
        ask(name, text, HEADER).unwrap()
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
                ("FixKind::FIX_LIMIT", "FIX_LIMIT", Form::Value, &Class::C),
            ]
        );
        let fix = m.types.iter().find(|t| t.rust == "Fix").unwrap();
        let to = |c: &str| Bound::To(c.to_string());
        assert_eq!(
            fix.fields,
            [
                ("f_vhl".to_string(), Bound::Bits("vl vh".to_string())),
                ("_pad".to_string(), Bound::Hole),
                ("type_".to_string(), to("type")),
                ("f_data".to_string(), to("f_un.data")),
                ("f_rate".to_string(), to("f_rate")),
            ]
        );
        assert_eq!(m.our_types, ["FixOurs"]);
    }

    #[test]
    fn the_headers_bound_are_the_ones_required() {
        let bound = [module(&fixture()).unwrap()];
        assert!(required(&bound, &["sys/fix.h"]).is_empty());
        let errors = required(&bound, &["sys/gone.h"]);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors[0].starts_with("<sys/gone.h> is in REQUIRED"));
        assert!(errors[1].starts_with("<sys/fix.h> is bound"));
        // The real lists are in order, with no header twice.
        for arch in [Arch::Arm64, Arch::Amd64] {
            assert!(required_of(arch).is_sorted_by(|a, b| a < b));
            assert!(required_of(arch).iter().all(|h| !REQUIRED.contains(h)));
        }
        assert!(REQUIRED.is_sorted_by(|a, b| a < b));
    }

    #[test]
    fn a_module_of_one_machines_headers_alone_is_that_machines() {
        const COMMON: &str = "//! Upstream: sys/sys/fix.h @ 3ce1f3f79392\n";
        let of = |headers: &str| module(&with(&fixture(), COMMON, headers)).unwrap();
        let amd64 = "//! Upstream: sys/arch/amd64/include/fix.h @ 3ce1f3f79392\n";
        let arm64 = "//! Upstream: sys/arch/arm64/include/fix.h @ 3ce1f3f79392\n";
        for (headers, machine) in [
            (COMMON.to_string(), None),
            (amd64.to_string(), Some(Arch::Amd64)),
            (arm64.to_string(), Some(Arch::Arm64)),
            // One header of both machines, or one that is everybody's: every machine's.
            (format!("{amd64}{arm64}"), None),
            (format!("{COMMON}{amd64}"), None),
        ] {
            let bound = [of(&headers)];
            assert!(bound[0].machine == machine, "{headers}");
            for arch in [Arch::Arm64, Arch::Amd64] {
                let there = usize::from(machine.is_none_or(|m| m == arch));
                assert_eq!(for_machine(&bound, arch).len(), there, "{headers}");
            }
        }
        // The other machine's run says which modules it leaves out.
        let said = summary(Arch::Arm64, &[of(amd64)], &[]);
        assert!(said.contains("modules: net/fix.rs"), "{said}");
        // Its names are defined once in that machine's code; the other machine's may have its own.
        let bound = [of(amd64)];
        let copy = |path: &str| {
            let text = "/* <CODE> */\npub const FIX_MAX: i32 = 1;\n/* </CODE> */\n";
            [(path.to_string(), text.to_string())]
        };
        let slips = |arch, path| copies(arch, &bound, &BTreeMap::new(), &copy(path), &[]).len();
        assert_eq!(slips(Arch::Amd64, "sys/hal/arch/amd64/fix.rs"), 1);
        assert_eq!(slips(Arch::Arm64, "sys/hal/arch/arm64/fix.rs"), 0);
        // Each run reads its own machine's directory, and every run the code of both.
        assert_eq!(slips(Arch::Arm64, "sys/hal/arch/amd64/fix.rs"), 0);
        for arch in [Arch::Arm64, Arch::Amd64] {
            assert_eq!(slips(arch, "sys/kernel/net/fix.rs"), 1);
        }
    }

    #[test]
    fn a_constant_that_neither_machines_run_would_ask_is_an_error() {
        const COMMON: &str = "//! Upstream: sys/sys/fix.h @ 3ce1f3f79392\n";
        let amd64 = "//! Upstream: sys/arch/amd64/include/fix.h @ 3ce1f3f79392\n";
        let of = |headers: &str, machine: &str| {
            let inline = format!(
                "pub mod {machine} {{\n    pub const FIX_X: i32 = 1;\n}}\n\nmod private {{"
            );
            let text = with(&fixture(), COMMON, headers);
            module(&with(&text, "mod private {", &inline))
        };
        let slips = of(amd64, "arm64").unwrap_err();
        assert_eq!(slips.len(), 1, "{slips:?}");
        assert!(slips[0].contains("`arm64::FIX_X`"), "{slips:?}");
        assert!(of(amd64, "amd64").is_ok());
        assert!(of(COMMON, "arm64").is_ok());
    }

    #[test]
    fn a_constant_in_a_module_of_a_machines_name_is_that_machines() {
        let text = with(
            &with(
                &fixture(),
                "    after \"sys/types.h\"; // for u_int\n",
                "    after \"sys/types.h\";\n    amd64 after \"sys/other.h\";\n",
            ),
            "mod private {",
            "pub mod amd64 {\n    pub const FIX_X: i32 = 1;\n}\n\n\
             pub mod arm64 {\n    pub const FIX_Y: i32 = 2;\n}\n\nmod private {",
        );
        let every = [module(&text).unwrap()];
        let has = |m: &Module, name: &str| m.consts.iter().any(|k| k.name == name);
        assert!(has(&every[0], "amd64::FIX_X") && has(&every[0], "arm64::FIX_Y"));
        for (arch, own, other, after) in [
            (
                Arch::Amd64,
                "amd64::FIX_X",
                "arm64::FIX_Y",
                &["sys/types.h", "sys/other.h"][..],
            ),
            (
                Arch::Arm64,
                "arm64::FIX_Y",
                "amd64::FIX_X",
                &["sys/types.h"],
            ),
        ] {
            let m = &for_machine(&every, arch)[0];
            assert!(has(m, own) && !has(m, other) && has(m, "FIX_MAX"));
            assert_eq!(m.after, after);
        }
    }

    #[test]
    fn a_header_s_name_defined_again_is_an_error() {
        let bound = [module(&fixture()).unwrap()];
        let file = |code: &str| {
            let text = format!(
                "/* <CODE> */\n{code}\n/* </CODE> */\n/* <TESTS> */\nconst FIX_MAX: u8 = 1;\n"
            );
            [("sys/kernel/a.rs".to_string(), text)]
        };
        for copy in [
            "const FIX_MAX: usize = 9;",
            "pub const FIX_MAX: usize = 9;",
            "    pub(crate) const FIX_NEG: i32 = -2;",
            "pub(in crate::net) struct Fix {",
            "enum FixKind {",
            "pub type FixT = u32;",
        ] {
            let errors = copies(Arch::Arm64, &bound, &BTreeMap::new(), &file(copy), &[]);
            assert_eq!(errors.len(), 1, "{copy}: {errors:?}");
            assert!(errors[0].starts_with("sys/kernel/a.rs:2: "), "{errors:?}");
        }
        for fine in [
            // The kernel's variable, a function, an assertion, a longer name, a use of it.
            "static FIX_MAX: AtomicU32 = AtomicU32::new(9);",
            "pub const fn FIX_MAX() -> usize {",
            "const _: () = assert!(FIX_MAX == 9);",
            "const FIX_MAXIMUM: usize = FIX_MAX;",
            "use sysdefs::net::fix::FIX_MAX;",
            // What the header keeps for the kernel, and what is sysdefs' own.
            "const FIX_KERNEL: u32 = 3;",
            "const FIX_OURS: u32 = 4;",
        ] {
            assert_eq!(
                copies(Arch::Arm64, &bound, &BTreeMap::new(), &file(fine), &[]),
                [""; 0],
                "{fine}"
            );
        }
    }

    #[test]
    fn a_constant_the_headers_show_a_program_is_sysdefs_to_define() {
        let bound = [module(&fixture()).unwrap()];
        let more = r#"
#define FIX_FREE 5
#define FIX_ROUND(x) ((x) + 1)
#define FIX_GUARD
#define FIX_GONE 1
#undef FIX_GONE
#ifdef _KERNEL
#define FIX_HIDDEN 7
#endif
typedef enum { FE_ONE = (sizeof(int) + (1, 2)),
#define FE_ONE FE_ONE
	FE_TWO } fix_enum_t;
struct enumerated { int FE_NOT; };
enum fix_kind fix_find(enum fix_kind FE_ARG);
"#;
        let shown = over(Arch::Arm64, "shown", &format!("{HEADER}{more}"), |clang| {
            let seen = clang.shown(&bound[0], &["sys/fix.h"]).unwrap();
            // Nothing of a header that is not listed.
            let none = clang.shown(&bound[0], &["sys/types.h"]).unwrap();
            assert!(none.is_empty(), "{none:?}");
            seen
        });
        for name in ["FIX_FREE", "FIX_MAX", "FE_ONE", "FE_TWO", "FIX_LAST"] {
            assert_eq!(
                shown.get(name).map(String::as_str),
                Some("sys/fix.h"),
                "{name}"
            );
        }
        for name in [
            "FIX_ROUND",
            "FIX_GUARD",
            "FIX_GONE",
            "FIX_HIDDEN",
            "FIX_KERNEL",
            "FE_NOT",
            "FE_ARG",
        ] {
            assert!(!shown.contains_key(name), "{name}");
        }

        let file = |code: &str| {
            let text = format!("/* <CODE> */\n{code}\n/* </CODE> */\n");
            [("sys/kernel/a.rs".to_string(), text)]
        };
        for slip in ["pub const FIX_FREE: u32 = 5;", "    const FE_TWO: i32 = 1;"] {
            let errors = copies(Arch::Arm64, &bound, &shown, &file(slip), &[]);
            assert_eq!(errors.len(), 1, "{slip}: {errors:?}");
            assert!(errors[0].contains("is <sys/fix.h>'s"), "{errors:?}");
        }
        // A type of the kernel's own, what the header keeps for the kernel, a row's exception.
        let row: (&str, &[&str], &str) = ("sys/kernel/a.rs", &["FIX_FREE"], "another five");
        for (fine, rows) in [
            ("struct FIX_FREE;", &[][..]),
            ("const FIX_HIDDEN: u32 = 7;", &[]),
            ("const FIX_FREE: u32 = 5;", &[row]),
        ] {
            assert_eq!(
                copies(Arch::Arm64, &bound, &shown, &file(fine), rows),
                [""; 0],
                "{fine}"
            );
        }
    }

    #[test]
    fn a_homonym_has_its_row_and_a_row_its_homonym() {
        let bound = [module(&fixture()).unwrap()];
        let text = "/* <CODE> */\nstruct Fix;\n/* </CODE> */\n".to_string();
        let files = [("sys/kernel/a.rs".to_string(), text)];
        let row: (&str, &[&str], &str) = ("sys/kernel/a.rs", &["Fix"], "a repair");
        assert!(copies(Arch::Arm64, &bound, &BTreeMap::new(), &files, &[row]).is_empty());
        let elsewhere = ("sys/kernel/b.rs", row.1, row.2);
        let errors = copies(Arch::Arm64, &bound, &BTreeMap::new(), &files, &[elsewhere]);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors[1].contains("sys/kernel/b.rs defines no `Fix`"));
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
            ("f_vhl: bits \"", "f_gone: bits \"", "has no field `f_gone`"),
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
            // A row that leaves something out says why.
            (
                "unchecked FIX_TABLE \"a table\"",
                "unchecked FIX_TABLE \"\"",
                "an empty reason or name",
            ),
            ("f_vhl: bits \"vl vh\"", "f_vhl: bits", "not a row"),
            // An item the scanner does not read.
            (
                "    pub const FIX_AUX: u64 = 6;\n",
                "    pub const FIX_AUX: u64 = 6;\n    pub mod deep {\n        \
                 pub const FIX_DEEP: u64 = 6;\n    }\n",
                "written where this scanner does not look",
            ),
            (
                "pub type FixT = i32;\n",
                "pub type FixT = i32;\n\n#[macro_export]\nmacro_rules! fix_max {\n    \
                 ($n:ident) => {\n        pub const $n: u32 = 1;\n        \
                 pub const FIX_M: u32 = 1;\n    };\n}\n",
                "fix_max! is exported and makes public items",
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
        assert_eq!(two.fields, [("a".to_string(), Bound::To("a".to_string()))]);
        let said = summary(Arch::Arm64, &[m], &[]);
        assert!(
            said.contains("net/fix.rs: made by a macro: Two: a"),
            "{said}"
        );
    }

    #[test]
    fn what_the_headers_contradict_is_an_error() {
        let f = fixture();
        // A row, or a hole, that says of the C what is not so.
        for (i, (from, to, says)) in [
            (
                "{ _pad }",
                "",
                "`FixHead`: no field covers byte 4, of the C member `_pad`",
            ),
            (
                "f_data = \"f_un.data\"",
                "f_data = \"f_un.data\", f_rate: rust \"no such thing\"",
                "`Fix`: no field covers byte 16, of the C member `limit`",
            ),
            (
                "bits \"vl vh\"",
                "bits \"vl\"",
                "`Fix`: no field covers byte 0, of the C member `vh`",
            ),
            (
                "bits \"vl vh\"",
                "bits \"vl vh type\"",
                "`Fix.f_vhl`: the C type has no bit-field `type`",
            ),
            (
                "differs align FixTag",
                "differs sign Fix \"what\"; differs align FixTag",
                "`differs sign Fix`: its sign is not compared",
            ),
            (
                "typedef fix_t = FixT;",
                "unchecked struct fix_gone = FixT \"gone\";",
                "incomplete type 'emi_FixT'",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let said = ask(&format!("row{i}"), &with(&f, from, to), HEADER).unwrap_err();
            assert!(said.contains(says), "{from:?} -> {to:?}: {said}");
        }
        // The same of a header that has more, or less, than the rows say.
        let limit = "#define FIX_LIMIT 12\n";
        for (i, (from, to, says)) in [
            (limit, "#define FIX_LIMIT 12.5\n", "invalid operands"),
            (
                limit,
                "#define FIX_LIMIT 12\n#define FIX_OURS 4\n",
                "names what the header defines: FIX_OURS",
            ),
            (
                limit,
                "#define FIX_LIMIT 12\nenum { FIX_OURS };\n",
                "redefinition of enumerator 'FIX_OURS'",
            ),
            (
                "#define FIX_AUX 6\n",
                "#define FIX_AUX 6\nenum { FIX_OURS };\n",
                "(-D_KERNEL): the headers do not answer:\n  <stdin>",
            ),
            (
                "#ifdef _KERNEL\n#define FIX_KERNEL 3\n",
                "enum { FIX_KERNEL = 3 };\n#ifdef _KERNEL\n",
                "redefinition of enumerator 'FIX_KERNEL'",
            ),
            (
                "#define FIX_TABLE { \"a\", \"b\" }\n",
                "",
                "undeclared identifier 'FIX_TABLE'",
            ),
            // A longer arm of the union reaches into what follows it.
            (
                "u_int _pad; }",
                "union { u_int _pad; char more[8]; }; }",
                "`FixHead`: no field covers byte 8, of the C member `more`",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let said = ask(&format!("hdr{i}"), &f, &with(HEADER, from, to)).unwrap_err();
            assert!(said.contains(says), "{from:?} -> {to:?}: {said}");
        }
    }

    #[test]
    fn the_command_takes_no_argument_it_does_not_know() {
        for args in [
            &["--arch", "arm64", "--chek"][..],
            &["--arch", "arm64", "--check", "x"],
            &["--check"],
            &["--arch"],
            &[],
        ] {
            let said = abi_headers(Path::new("/nonexistent"), args).unwrap_err();
            assert!(said.to_string().contains("usage: "), "{args:?}: {said}");
        }
        // A machine there is not, and never the other one in its place.
        let said = abi_headers(Path::new("/nonexistent"), &["--arch", "riscv64"]).unwrap_err();
        assert!(said.to_string().contains("riscv64"), "{said}");
    }

    #[test]
    fn a_port_in_which_nothing_is_recognised_is_named() {
        let dir = std::env::temp_dir().join(format!("emi-scan-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = |doc: &str| format!("/* <CODE> */\n//! {doc}\n/* </CODE> */\n");
        fs::write(
            dir.join("a.rs"),
            file("Upstream: sys/sys/a.h @ 3ce1f3f79392"),
        )
        .unwrap();
        fs::write(dir.join("b.rs"), file("Ours.")).unwrap();
        let found = scan(&dir);
        fs::remove_dir_all(&dir).unwrap();
        let (bound, unbound) = found.unwrap();
        assert_eq!(unbound, [("a.rs".to_string(), 0)]);
        assert!(summary(Arch::Arm64, &bound, &unbound).contains("  a.rs (0)\n"));
    }

    #[test]
    fn clangs_text_gives_numbers_with_their_sign_and_strings_without_their_nul() {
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
    fn a_header_that_refuses_a_direct_include_is_read_through_another() {
        let guard = "#ifndef FIX_VIA\n#error \"include sys/via.h\"\n#endif\n";
        let header = format!("{guard}{HEADER}");
        let after = "after \"sys/types.h\";";
        let direct = ask("through-no", &fixture(), &header).unwrap_err();
        assert!(direct.contains("include sys/via.h"), "{direct}");
        // Including the other header first is not enough: the header is then asked again.
        let via = "after \"sys/types.h\", \"sys/via.h\";";
        let text = with(&fixture(), after, via);
        let again = ask("through-again", &text, &header).unwrap_err();
        assert!(again.contains("include sys/via.h"), "{again}");
        let row = format!("{via}\n    through \"sys/fix.h\";");
        let text = with(&fixture(), after, &row);
        // `kernel after` is the `_KERNEL` questions' own list, and needs the other header too.
        let under = "kernel after \"sys/param.h\";";
        let both = with(&text, under, "kernel after \"sys/param.h\", \"sys/via.h\";");
        ask("through-yes", &both, &header).unwrap();
        let text = with(
            &fixture(),
            after,
            &format!("{after}\n    through \"sys/no.h\";"),
        );
        let unnamed = module(&text).unwrap_err().join("\n");
        assert!(unnamed.contains("names it"), "{unnamed}");
    }

    #[test]
    fn a_through_header_that_nothing_brings_is_refused_by_name() {
        let header = HEADER.to_string();
        let base = with(
            &fixture(),
            "/* </CODE> */",
            "pub const FIX_X: u32 = 1;\n/* </CODE> */",
        );
        // `sys/other.h` defines the `rust` name; nothing includes it.
        let up = "//! Upstream: sys/sys/fix.h @ 3ce1f3f79392";
        let text = with(
            &base,
            up,
            &format!("{up}\n//! Upstream: sys/sys/other.h @ 3ce1f3f79392"),
        );
        let text = with(
            &text,
            "    rust FIX_OURS, FixOurs;\n",
            "    rust FIX_OURS, FixOurs, FIX_X;\n    through \"sys/other.h\";\n",
        );
        let said = ask("unread", &text, &header).unwrap_err();
        assert!(said.contains("`through \"sys/other.h\"`"), "{said}");
        // Brought for the `_KERNEL` questions only: userland's probe still has not read it.
        let under = "kernel after \"sys/param.h\";";
        let text = with(
            &text,
            under,
            "kernel after \"sys/param.h\", \"sys/other.h\";",
        );
        let said = ask("unread-user", &text, &header).unwrap_err();
        assert!(
            said.contains("`through \"sys/other.h\"`") && !said.contains("-D_KERNEL"),
            "{said}"
        );
    }

    #[test]
    fn a_plain_constant_with_a_kernel_value_of_its_own_is_refused() {
        let order = "#ifdef _KERNEL\n#define FIX_LOOP 0x0100007f\n#else\n\
                     #define FIX_LOOP 0x7f000001\n#endif\n";
        let header = format!("{HEADER}{order}");
        let text = with(
            &fixture(),
            "/* </CODE> */",
            "pub const FIX_LOOP: u32 = 0x7f00_0001;\n/* </CODE> */",
        );
        let said = ask("two-values", &text, &header).unwrap_err();
        assert!(
            said.contains("`FIX_LOOP`") && said.contains("kernel_value"),
            "{said}"
        );
        // A name the kernel does not have is not compared there, and the report says so.
        let header = format!("{HEADER}#ifndef _KERNEL\n#define FIX_LOOP 0x7f000001\n#endif\n");
        let (m, answer) = answers(Arch::Arm64, "user-only", &text, &header).unwrap();
        let said = notes(&[(&m, answer)]);
        assert!(
            said.contains("which refuses the question: FIX_LOOP"),
            "{said}"
        );
    }

    #[test]
    fn a_probe_asks_each_question_of_the_headers_that_have_the_answer() {
        let m = module(&fixture()).unwrap();
        let (user, kernel) = (probe(&m, false), probe(&m, true));
        assert!(user.starts_with("#include <sys/types.h>\n#include <sys/fix.h>\n"));
        assert!(kernel.starts_with("#include <sys/param.h>\n#include <sys/fix.h>\n"));
        for (text, line, there) in [
            (&user, "emi_c_FIX_OLD = (__int128)((_FIX_OLD) | 0);", true),
            (&user, "emi_c_FIX_KERNEL", false),
            (
                &kernel,
                "emi_c_FIX_KERNEL = (__int128)((FIX_KERNEL) | 0);",
                true,
            ),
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
        build("good", &f, &generated("good", &f)).unwrap();
    }

    /// A header whose plain `char` is what the machines differ in, and the fixture over it.
    fn plain_char() -> (String, String) {
        let header = format!(
            "{HEADER}\nstruct fix_char {{ char c; char n[16]; char *p; signed char sc; \
             u_char uc; char m[2][4]; int i; }};\n"
        );
        let f = with(
            &fixture(),
            "/* </CODE> */",
            "#[repr(C)]\npub struct FixChar {\n    pub c: u8,\n    pub n: [u8; 16],\n    \
             pub p: *const u8,\n    pub sc: i8,\n    pub uc: u8,\n    pub m: [[u8; 4]; 2],\n    \
             pub i: i32,\n}\n/* </CODE> */",
        );
        let f = with(
            &f,
            "    rust FIX_OURS, FixOurs;\n",
            "    rust FIX_OURS, FixOurs;\n    struct fix_char = FixChar;\n",
        );
        (header, f)
    }

    #[test]
    fn a_plain_char_takes_a_byte_of_either_sign_where_the_machine_has_it_signed() {
        let (header, f) = plain_char();
        // amd64's `char` is signed: a byte of ours, of either sign, and nothing wider.
        let check = ask_of(Arch::Amd64, "char-amd64", &f, &header).unwrap();
        build("char-amd64", &f, &check).unwrap();
        for (i, (from, to)) in [
            ("pub c: u8", "pub c: i8"),
            ("pub n: [u8; 16]", "pub n: [i8; 16]"),
            ("pub p: *const u8", "pub p: *const i8"),
        ]
        .into_iter()
        .enumerate()
        {
            build(&format!("char-either{i}"), &with(&f, from, to), &check).unwrap();
        }
        for (i, (from, to)) in [
            // The very size, another type.
            ("pub n: [u8; 16]", "pub n: [u16; 8]"),
            // An address is an unsigned integer. (What a pointer points at is held to its sign
            // alone, on both machines.)
            ("pub p: *const u8", "pub p: isize"),
            // What names its sign keeps it.
            ("pub sc: i8", "pub sc: u8"),
            ("pub uc: u8", "pub uc: i8"),
            ("pub i: i32", "pub i: u32"),
        ]
        .into_iter()
        .enumerate()
        {
            let bad = with(&f, from, to);
            assert!(
                build(&format!("char-bad{i}"), &bad, &check).is_err(),
                "{to}"
            );
        }
        // They are counted (`m`, an array of arrays, is asked its sign on neither machine). arm64's
        // `char` is unsigned, and no member there takes that row.
        let (m, answer) = answers(Arch::Amd64, "char-count", &f, &header).unwrap();
        let said = sign_counts(&[(&m, answer)]);
        assert!(said.contains(" 3 members of plain char"), "{said}");
        let (m, answer) = answers(Arch::Arm64, "char-arm64", &f, &header).unwrap();
        let said = sign_counts(&[(&m, answer)]);
        assert!(said.contains(" 0 members of plain char"), "{said}");
        let check = ask("char-strict", &f, &header).unwrap();
        build("char-strict", &f, &check).unwrap();
        let bad = with(&f, "pub c: u8", "pub c: i8");
        assert!(build("char-arm64-bad", &bad, &check).is_err());
    }

    #[test]
    fn amd64s_check_fails_on_a_definition_that_is_not_its_headers() {
        let header = format!(
            "{HEADER}\n#ifdef __amd64__\n#define FIX_OF 1\n#else\n#define FIX_OF 2\n#endif\n"
        );
        let f = with(
            &fixture(),
            "const FIX_PRIVATE",
            "pub const FIX_OF: i32 = 1;\nconst FIX_PRIVATE",
        );
        let check = ask_of(Arch::Amd64, "amd64-row", &f, &header).unwrap();
        assert!(check.contains("--arch amd64"), "{check}");
        build("amd64-row", &f, &check).unwrap();
        for (i, (from, to, says)) in [
            // The value that arm64's headers have.
            (
                "FIX_OF: i32 = 1",
                "FIX_OF: i32 = 2",
                "the C header has FIX_OF = 1",
            ),
            (
                "FIX_LAST = 7",
                "FIX_LAST = 8",
                "the C header has FixKind::FIX_LAST = 7",
            ),
            ("pub limit: u32", "pub limit: u64", "FixRate"),
            ("pub seconds: u32", "pub seconds: i32", "FixRate.seconds"),
        ]
        .into_iter()
        .enumerate()
        {
            let bad = with(&f, from, to);
            let said = build(&format!("amd64-row{i}"), &bad, &check).unwrap_err();
            assert!(said.contains(says), "{to}: {said}");
        }
        // And arm64's check refuses amd64's value.
        let check = ask("arm64-row", &f, &header).unwrap();
        let said = build("arm64-row", &f, &check).unwrap_err();
        assert!(said.contains("the C header has FIX_OF = 2"), "{said}");
    }

    #[test]
    fn a_definition_that_is_not_the_headers_does_not_build() {
        let f = fixture();
        // The header's answers stay; the definition slips.
        let check = generated("bad", &f);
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
            // An `enum` has a width, and a Rust `type` for one its sign too.
            (
                "#[repr(u32)]",
                "#[repr(usize)]",
                "the C type of FixKind has size 4",
            ),
            (
                "type FixSide = u32",
                "type FixSide = usize",
                "the C type of FixSide has size 4",
            ),
            (
                "type FixSide = u32",
                "type FixSide = i32",
                "the C typedef of FixSide is unsigned",
            ),
            (
                "FIX_LIMIT: usize = 12",
                "FIX_LIMIT: usize = 13",
                "the C header has FixKind::FIX_LIMIT = 12",
            ),
            (
                "    pub f_vhl: u8,\n    pub _pad: [u8; 3],",
                "    pub f_vhl: u16,\n    pub _pad: [u8; 2],",
                "the C member of Fix.f_vhl has size 1",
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
            (
                "type FixWide = i64",
                "type FixWide = i32",
                "its `differs size` row is stale",
            ),
            (
                "type FixWide = i64",
                "type FixWide = u64",
                "its `differs sign` row is stale",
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
    fn a_flag_of_the_other_sign_is_held_to_the_headers_bits() {
        let f = with(
            &fixture(),
            "/* </CODE> */",
            "pub const FIX_HIGH: i32 = 0x8000_0000_u32 as i32;\n/* </CODE> */",
        );
        let f = with(
            &f,
            "    rust FIX_OURS, FixOurs;\n",
            "    rust FIX_OURS, FixOurs;\n    samebits FIX_HIGH \"an int flags word\";\n",
        );
        let header = |v: &str| {
            let line = format!("#define FIX_LIMIT 12\n#define FIX_HIGH {v}\n");
            with(HEADER, "#define FIX_LIMIT 12\n", &line)
        };
        for (i, (v, holds)) in [
            ("0x80000000", true),
            // Another bit, a value wider than ours, and the very number (a stale row).
            ("0x40000000", false),
            ("0x180000000", false),
            ("(-0x7fffffff - 1)", false),
        ]
        .into_iter()
        .enumerate()
        {
            let check = ask(&format!("bits{i}"), &f, &header(v)).unwrap();
            let built = build(&format!("bits{i}"), &f, &check);
            assert_eq!(built.is_ok(), holds, "{v}: {built:?}");
        }
    }

    #[test]
    fn a_samebits_row_of_the_very_number_does_not_build() {
        let f = with(
            &fixture(),
            "/* </CODE> */",
            "pub const FIX_SAME: i32 = 5;\n/* </CODE> */",
        );
        let f = with(
            &f,
            "    rust FIX_OURS, FixOurs;\n",
            "    rust FIX_OURS, FixOurs;\n    samebits FIX_SAME \"an int\";\n",
        );
        let header = with(
            HEADER,
            "#define FIX_LIMIT 12\n",
            "#define FIX_LIMIT 12\n#define FIX_SAME 5\n",
        );
        let check = ask("samenumber", &f, &header).unwrap();
        let said = build("samenumber", &f, &check).unwrap_err();
        assert!(said.contains("the C header has FIX_SAME = 5"), "{said}");
    }

    #[test]
    fn a_defines_row_is_one_name_and_never_the_kernels() {
        for text in ["_KERNEL", "A B", "X 1\\n#define _KERNEL", "-D"] {
            let f = with(
                &fixture(),
                "    rust FIX_OURS, FixOurs;\n",
                &format!("    rust FIX_OURS, FixOurs;\n    defines \"{text}\";\n"),
            );
            let said = module(&f).unwrap_err().join("\n");
            assert!(said.contains("one identifier, and never _KERNEL"), "{said}");
        }
    }

    #[test]
    fn a_kernel_type_userland_sees_is_not_the_kernels() {
        // The row's tag, the C's declaration of it, ours, and what clang says of the second one.
        let cases = [
            (
                "struct fix_secret = FixSecret",
                "struct fix_secret { u_int a; };\n",
                "#[repr(C)]\npub struct FixSecret {\n    pub a: u32,\n}\n",
                "redefinition of 'fix_secret'",
            ),
            (
                "typedef fix_handle_t = FixHandle",
                "typedef u_int fix_handle_t;\n",
                "pub type FixHandle = u32;\n",
                "typedef redefinition with different types",
            ),
            (
                "union fix_either = FixEither",
                "union fix_either { u_int a; };\n",
                "#[repr(C)]\npub struct FixEither {\n    pub a: u32,\n}\n",
                "redefinition of 'fix_either'",
            ),
            (
                "enum fix_mood = FixMood",
                "enum fix_mood { MOOD_GOOD };\n",
                "#[repr(C)]\npub enum FixMood {\n    MOOD_GOOD,\n}\n",
                "redefinition of 'fix_mood'",
            ),
            (
                "enum _ = FixAnon",
                "enum { ANON_ONE };\n",
                "#[repr(C)]\npub enum FixAnon {\n    ANON_ONE,\n}\n",
                "redefinition of enumerator 'ANON_ONE'",
            ),
        ];
        let (mut ours, mut rows) = (String::new(), String::new());
        for (row, _, item, _) in cases {
            ours.push_str(item);
            let _ = writeln!(rows, "    kernel {row};");
        }
        let f = with(&fixture(), "/* </CODE> */", &format!("{ours}/* </CODE> */"));
        let f = with(
            &f,
            "    rust FIX_OURS, FixOurs;\n",
            &format!("    rust FIX_OURS, FixOurs;\n{rows}"),
        );
        // `seen` is the case userland has; the others are the kernel's.
        let header = |seen: Option<usize>| {
            let mut kernel = String::new();
            let mut user = String::new();
            for (i, (_, c, ..)) in cases.iter().enumerate() {
                let to = if seen == Some(i) {
                    &mut user
                } else {
                    &mut kernel
                };
                to.push_str(c);
            }
            format!("{HEADER}\n{user}#ifdef _KERNEL\n{kernel}#endif\n")
        };
        let check = ask("secret", &f, &header(None)).unwrap();
        build("secret", &f, &check).unwrap();
        for (i, (row, .., says)) in cases.iter().enumerate() {
            let said = ask(&format!("seen{i}"), &f, &header(Some(i))).unwrap_err();
            assert!(said.contains(says), "{row}: {said}");
        }
    }

    #[test]
    fn an_alias_of_a_bound_type_is_held_to_the_same_c_type() {
        let f = with(
            &fixture(),
            "/* </CODE> */",
            "pub type FixAlias = Fix;\n/* </CODE> */",
        );
        let f = with(
            &f,
            "    rust FIX_OURS, FixOurs;\n",
            "    rust FIX_OURS, FixOurs;\n    typedef fix_a = FixAlias;\n",
        );
        let header = format!("{HEADER}\ntypedef struct fix fix_a;\n");
        let check = ask("alias", &f, &header).unwrap();
        build("alias", &f, &check).unwrap();
        let other = format!("{HEADER}\ntypedef struct fix_head fix_a;\n");
        let said = ask("alias-other", &f, &other).unwrap_err();
        assert!(
            said.contains("`FixAlias` is an alias of `Fix`, and their C types are not the same"),
            "{said}"
        );
        // Two `kernel` rows of one C type are asked to be absent once.
        let k = with(
            &fixture(),
            "/* </CODE> */",
            "#[repr(C)]\npub struct FixSecret {\n    pub a: u32,\n}\n\
             pub type FixHidden = FixSecret;\n/* </CODE> */",
        );
        let k = with(
            &k,
            "    rust FIX_OURS, FixOurs;\n",
            "    rust FIX_OURS, FixOurs;\n    kernel typedef fix_s = FixSecret;\n    \
             kernel typedef fix_s = FixHidden;\n",
        );
        let header =
            format!("{HEADER}\n#ifdef _KERNEL\ntypedef struct {{ u_int a; }} fix_s;\n#endif\n");
        let check = ask("twice", &k, &header).unwrap();
        build("twice", &k, &check).unwrap();
    }

    #[test]
    fn a_pointer_and_a_structure_constant_are_compared() {
        let header = format!(
            "{HEADER}\n#define FIX_NONE (void (*)(int))-1\n\
             typedef struct {{ u_int one; u_char four[4]; }} FIX_ID;\n\
             #define FIX_THE_ID {{ 7, {{ 1, 2, 3, 4 }} }}\n"
        );
        let f = with(
            &fixture(),
            "/* </CODE> */",
            "#[repr(C)]\npub struct FixId {\n    pub one: u32,\n    pub four: [u8; 4],\n}\n\
             pub const FIX_NONE: usize = usize::MAX;\n\
             pub const FIX_THE_ID: FixId = FixId { one: 7, four: [1, 2, 3, 4] };\n\
             /* </CODE> */",
        );
        let row = |members: &str| {
            with(
                &f,
                "    rust FIX_OURS, FixOurs;\n",
                &format!(
                    "    rust FIX_OURS, FixOurs;\n    typedef FIX_ID = FixId;\n    \
                     pointer FIX_NONE;\n    compound FIX_THE_ID = \"FIX_ID\" \"{members}\";\n"
                ),
            )
        };
        let good = row("one four[4]");
        let check = ask("compound", &good, &header).unwrap();
        build("compound", &good, &check).unwrap();
        for (i, (from, to, says)) in [
            (
                "usize::MAX;",
                "1;",
                "the C header has FIX_NONE = 0xffffffffffffffff",
            ),
            ("one: 7,", "one: 8,", "the C header has FIX_THE_ID.one = 7"),
            (
                "[1, 2, 3, 4] };",
                "[1, 2, 9, 4] };",
                "the C header has FIX_THE_ID.four[2] = 3",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let said = build(&format!("comp{i}"), &with(&good, from, to), &check).unwrap_err();
            assert!(said.contains(says), "{to:?}: {said}");
        }
        let said = ask("comp-len", &row("one four[3]"), &header).unwrap_err();
        assert!(said.contains("the C's `four` has not 3 elements"), "{said}");
        let part = row("one");
        let check = ask("comp-part", &part, &header).unwrap();
        let said = build("comp-part", &part, &check).unwrap_err();
        assert!(
            said.contains("pattern does not mention field `four`"),
            "{said}"
        );
        // The same initializer under `_KERNEL`: a `kernel compound` row asks there, and no
        // other row finds it.
        let under = header.replace(
            "#define FIX_THE_ID { 7, { 1, 2, 3, 4 } }\n",
            "#ifdef _KERNEL\n#define FIX_THE_ID { 7, { 1, 2, 3, 4 } }\n#endif\n",
        );
        assert!(ask("comp-hidden", &good, &under).is_err());
        let kernel = with(&good, "compound FIX_THE_ID", "kernel compound FIX_THE_ID");
        let check = ask("comp-kernel", &kernel, &under).unwrap();
        build("comp-kernel", &kernel, &check).unwrap();
        let slip = with(&kernel, "one: 7,", "one: 8,");
        let said = build("comp-kslip", &slip, &check).unwrap_err();
        assert!(
            said.contains("the C header has FIX_THE_ID.one = 7"),
            "{said}"
        );
        // And it says so of a name userland has too.
        let both = ask("comp-shown", &kernel, &header).unwrap_err();
        assert!(both.contains("FIX_THE_ID"), "{both}");
    }

    #[test]
    fn the_sign_of_an_integer_member_is_compared() {
        let header = format!(
            "{HEADER}\nstruct fix_sign {{ char c; signed char sc; int i; u_int u; short a[4]; \
             int *p; const u_int *q; struct fix_rate *r; struct {{ int x; }} s; \
             int m[2][2]; u_int set:1; int e[]; }};\nstruct fix_rate {{ u_int l; }};\n"
        );
        let f = with(
            &fixture(),
            "/* </CODE> */",
            "#[repr(C)]\npub struct FixSign {\n    pub c: u8,\n    pub sc: i8,\n    \
             pub i: i32,\n    pub u: u32,\n    pub a: [i16; 4],\n    pub p: usize,\n    \
             pub q: *const u32,\n    pub r: usize,\n    pub s: u32,\n    \
             pub m: [u32; 4],\n    pub flags: u8,\n    pub e: [i32; 0],\n}\n/* </CODE> */",
        );
        let row = |extra: &str| {
            with(
                &f,
                "    rust FIX_OURS, FixOurs;\n",
                &format!(
                    "    rust FIX_OURS, FixOurs;\n    struct fix_sign = FixSign {{ flags: bits \
                     \"set\", e: flex \"e\" }};\n    {extra}\n"
                ),
            )
        };
        let good = row("");
        let check = ask("signs", &good, &header).unwrap();
        build("signs", &good, &check).unwrap();
        for (i, (from, to, says)) in [
            ("pub c: u8", "pub c: i8", "FixSign.c is unsigned"),
            ("pub sc: i8", "pub sc: u8", "FixSign.sc is signed"),
            ("pub i: i32", "pub i: u32", "FixSign.i is signed"),
            ("pub u: u32", "pub u: i32", "FixSign.u is unsigned"),
            ("pub a: [i16; 4]", "pub a: [u16; 4]", "FixSign.a is signed"),
            // An address is an unsigned integer; a pointer of ours has the target's sign.
            (
                "pub p: usize",
                "pub p: isize",
                "FixSign.p is pointer signed",
            ),
            (
                "pub q: *const u32",
                "pub q: *const i32",
                "FixSign.q is pointer unsigned",
            ),
            ("pub e: [i32; 0]", "pub e: [u32; 0]", "FixSign.e is signed"),
        ]
        .into_iter()
        .enumerate()
        {
            let said = build(&format!("sign{i}"), &with(&good, from, to), &check).unwrap_err();
            let says = format!("the C member of {says}");
            assert!(said.contains(&says), "{to:?}: {said}");
        }
        // A `differs sign` row holds while the sign differs, and only of a member asked.
        let differs = with(&row("differs sign FixSign.i \"ours\";"), "i: i32", "i: u32");
        let check = ask("signrow", &differs, &header).unwrap();
        build("signrow", &differs, &check).unwrap();
        let stale = with(&differs, "i: u32", "i: i32");
        let said = build("signstale", &stale, &check).unwrap_err();
        assert!(said.contains("its `differs sign` row is stale"), "{said}");
        for (name, field, says) in [
            ("signof-record", "s", "its sign is not compared"),
            ("signof-none", "gone", "no member of that name is compared"),
        ] {
            let bad = row(&format!("differs sign FixSign.{field} \"ours\";"));
            let said = ask(name, &bad, &header).unwrap_err();
            assert!(said.contains(says), "{name}: {said}");
        }
        // What is not asked is counted, by what it is.
        let m = module(&good).unwrap();
        let bin = std::env::var_os("EMIBSD_LLVM_BIN").expect("$EMIBSD_LLVM_BIN: use `just`");
        let dir = std::env::temp_dir().join(format!("emi-hdr-{}-count", std::process::id()));
        fs::create_dir_all(dir.join("sys")).unwrap();
        let types = "typedef unsigned int u_int; typedef unsigned char u_char;\n";
        for (file, text) in [("types.h", types), ("param.h", types), ("fix.h", &header)] {
            fs::write(dir.join("sys").join(file), text).unwrap();
        }
        let clang = Clang {
            program: PathBuf::from(bin).join("clang"),
            arch: Arch::Arm64,
            include: dir.clone(),
            libc: dir.clone(),
            sys: dir.clone(),
        };
        let answer = clang.ask(&m).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        let said = sign_counts(&[(&m, answer)]);
        assert!(
            said.contains("2 structures or unions, 2 other pointers, 1 arrays"),
            "{said}"
        );
    }

    #[test]
    fn a_macros_type_with_a_field_or_variant_left_out_of_its_row_does_not_build() {
        let f = with(
            &fixture(),
            "pub type FixT = i32;\n",
            "pub type FixT = i32;\n\n\
             macro_rules! made {\n    ($e:ident, $s:ident) => {\n        \
             #[repr(u32)]\n        pub enum $e {\n            FixNone = 0,\n            \
             FIX_LAST = 7,\n        }\n        #[repr(C)]\n        \
             pub struct $s {\n            pub tag: u32,\n            pub spare: (),\n        \
             }\n    };\n}\n\nmade!(Made, MadeHead);\n",
        );
        let f = with(
            &f,
            "    rust FIX_OURS, FixOurs;\n",
            "    rust FIX_OURS, FixOurs;\n    \
             enum fix_kind = Made { FixNone, FIX_LAST };\n    \
             struct fix_tag = MadeHead { tag, spare: rust \"ours\" };\n",
        );
        let check = generated("whole", &f);
        build("whole", &f, &check).unwrap();
        // The row, and with it the generated file, forgets one.
        for (i, (from, to, says)) in [
            (
                "Made { FixNone, FIX_LAST }",
                "Made { FIX_LAST }",
                "non-exhaustive patterns",
            ),
            (
                "MadeHead { tag, spare: rust \"ours\" }",
                "MadeHead { tag }",
                "pattern does not mention field `spare`",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let bad = with(&f, from, to);
            let check = generated(&format!("short{i}"), &bad);
            let said = build(&format!("short{i}"), &bad, &check).unwrap_err();
            assert!(said.contains(says), "{from:?} -> {to:?}: {said}");
        }
    }

    #[test]
    fn what_a_header_shows_only_on_request_is_asked_with_the_request() {
        let header = format!("{HEADER}\n#ifdef FIX_WANT\n#define FIX_EXTRA 5\n#endif\n");
        let f = with(
            &fixture(),
            "/* </CODE> */",
            "pub const FIX_EXTRA: u32 = 5;\n/* </CODE> */",
        );
        let said = ask("nodefine", &f, &header).unwrap_err();
        assert!(said.contains("FIX_EXTRA"), "{said}");
        let f = with(
            &f,
            "    rust FIX_OURS, FixOurs;\n",
            "    rust FIX_OURS, FixOurs;\n    defines \"FIX_WANT\";\n",
        );
        let check = ask("define", &f, &header).unwrap();
        assert!(check.contains("FIX_EXTRA = 5;"), "{check}");
        build("define", &f, &check).unwrap();
        let m = module(&f).unwrap();
        assert!(summary(Arch::Arm64, &[m], &[]).contains("asked with FIX_WANT defined"));
    }

    #[test]
    fn the_element_of_an_array_member_of_an_unnamed_type_is_compared() {
        let header = format!(
            "{HEADER}\nstruct fix_set {{ int n; struct {{ u_int a; u_int b; }} member[4]; }};\n"
        );
        let f = with(
            &fixture(),
            "/* </CODE> */",
            "#[repr(C)]\npub struct FixMember {\n    pub a: u32,\n    pub b: u32,\n}\n\
             /* </CODE> */",
        );
        let f = with(
            &f,
            "    rust FIX_OURS, FixOurs;\n",
            "    rust FIX_OURS, FixOurs;\n    struct fix_set.member[] = FixMember;\n",
        );
        let check = ask("element", &f, &header).unwrap();
        build("element", &f, &check).unwrap();
        // The parent, whose member's type has no name, is measured too.
        let parent = with(
            &f,
            "/* </CODE> */",
            "#[repr(C)]\npub struct FixSet {\n    pub n: i32,\n    pub member: [FixMember; 4],\n}\n\
             /* </CODE> */",
        );
        let parent = with(
            &parent,
            "struct fix_set.member[] = FixMember;\n",
            "struct fix_set.member[] = FixMember;\n    struct fix_set = FixSet;\n",
        );
        let check = ask("parent", &parent, &header).unwrap();
        build("parent", &parent, &check).unwrap();
        // The same member one union and one structure deeper.
        let nest = with(
            &header,
            "struct fix_set { int n; struct { u_int a; u_int b; } member[4]; };",
            "struct fix_set { int n; union { struct { struct { u_int a; u_int b; } member[4]; } e; \
             } un; };",
        );
        let parent = with(
            &parent,
            "pub member: [FixMember; 4],",
            "pub un: [FixMember; 4],",
        );
        let parent = with(
            &parent,
            "struct fix_set.member[] = FixMember;\n",
            "struct fix_set.un.e.member[] = FixMember;\n",
        );
        let check = ask("nest", &parent, &nest).unwrap();
        build("nest", &parent, &check).unwrap();
        let wider = with(&header, "u_int b; } member", "u_int b; u_int c; } member");
        assert!(ask("wider", &f, &wider).is_err());
    }

    #[test]
    fn a_bit_field_with_no_name_is_no_member() {
        let header = format!("{HEADER}\nstruct fix_bits {{ u_int :8; u_int set:1; u_char n; }};\n");
        let f = with(
            &fixture(),
            "/* </CODE> */",
            "#[repr(C, align(4))]\npub struct FixBits {\n    pub _pad: u8,\n    pub flags: u8,\n    pub n: u8,\n}\n\
             /* </CODE> */",
        );
        let f = with(
            &f,
            "    rust FIX_OURS, FixOurs;\n",
            "    rust FIX_OURS, FixOurs;\n    struct fix_bits = FixBits { flags: bits \"set\" };\n",
        );
        let check = ask("unnamed", &f, &header).unwrap();
        build("unnamed", &f, &check).unwrap();
        // A named one, alone in its byte, still has to be somewhere.
        let named = with(&header, "u_int :8;", "u_int other:8;");
        let said = ask("named", &f, &named).unwrap_err();
        assert!(
            said.contains("`FixBits`: no field covers byte 0, of the C member `other`"),
            "{said}"
        );
    }

    #[test]
    fn a_flexible_array_member_is_placed_and_has_no_size() {
        let header = format!("{HEADER}\nstruct fix_flex {{ u_int n; u_int e[]; }};\n");
        let f = with(
            &fixture(),
            "/* </CODE> */",
            "#[repr(C)]\npub struct FixFlex {\n    pub n: u32,\n    pub e: [u32; 0],\n}\n\
             /* </CODE> */",
        );
        let row = |fields: &str| {
            with(
                &f,
                "    rust FIX_OURS, FixOurs;\n",
                &format!("    rust FIX_OURS, FixOurs;\n    struct fix_flex = FixFlex{fields};\n"),
            )
        };
        assert!(ask("noflex", &row(""), &header).is_err());
        let flex = row(" { e: flex \"e\" }");
        let check = ask("flex", &flex, &header).unwrap();
        build("flex", &flex, &check).unwrap();
        // The element is compared.
        let short = with(&flex, "pub e: [u32; 0],", "pub e: [u16; 0],");
        let said = build("element-size", &short, &check).unwrap_err();
        assert!(
            said.contains("the C element of FixFlex.e has size 4"),
            "{said}"
        );
        // An array with bytes is not flexible, whether or not the type's size says so.
        let one = with(&header, "u_int e[];", "u_int e[1];");
        let padded = with(
            &flex,
            "pub e: [u32; 0],",
            "pub e: [u32; 0],\n    pub _pad: [u32; 1],",
        );
        for (name, text) in [("one", &flex), ("padded", &padded)] {
            let said = ask(name, text, &one).unwrap_err();
            assert!(said.contains("of the C member `e`"), "{name}: {said}");
        }
        // And one that ours leaves out is named.
        let without = with(&row(""), "    pub e: [u32; 0],\n", "");
        let said = ask("leftout", &without, &header).unwrap_err();
        assert!(
            said.contains("`FixFlex`: the C member `e` is a flexible array member"),
            "{said}"
        );
    }

    #[test]
    fn a_name_of_two_values_is_held_to_the_kernels() {
        let header = format!(
            "{HEADER}\n#ifdef _KERNEL\n#define FIX_BOTH 2\n#else\n#define FIX_BOTH 1\n#endif\n\
             #define FIX_ONE 3\n"
        );
        let f = |name: &str, value: u32| {
            with(
                &with(
                    &fixture(),
                    "/* </CODE> */",
                    &format!("pub const {name}: u32 = {value};\n/* </CODE> */"),
                ),
                "    rust FIX_OURS, FixOurs;\n",
                &format!("    rust FIX_OURS, FixOurs;\n    kernel_value {name};\n"),
            )
        };
        let good = f("FIX_BOTH", 2);
        let check = ask("kvalue", &good, &header).unwrap();
        assert!(check.contains("FIX_BOTH = 2;"), "{check}");
        build("kvalue", &good, &check).unwrap();
        // Userland's value is not the kernel's.
        let check = ask("kwrong", &f("FIX_BOTH", 1), &header).unwrap();
        assert!(build("kwrong", &f("FIX_BOTH", 1), &check).is_err());
        // One value: no row.
        let said = ask("kone", &f("FIX_ONE", 3), &header).unwrap_err();
        assert!(said.contains("one value"), "{said}");
        let m = module(&good).unwrap();
        assert!(summary(Arch::Arm64, &[m], &[]).contains("userland's is another: FIX_BOTH"));
    }

    #[test]
    fn a_header_that_is_libcs_own_is_asked_as_libc_does() {
        let header = format!(
            "#if !defined(_KERNEL) && !defined(_LIBC)\n#error \"no user-serviceable parts\"\n\
             #endif\n{HEADER}"
        );
        let said = ask("nolibc", &fixture(), &header).unwrap_err();
        assert!(said.contains("no user-serviceable parts"), "{said}");
        let f = with(
            &fixture(),
            "    rust FIX_OURS, FixOurs;\n",
            "    rust FIX_OURS, FixOurs;\n    libc;\n",
        );
        let check = ask("libc", &f, &header).unwrap();
        build("libc", &f, &check).unwrap();
        let m = module(&f).unwrap();
        assert!(summary(Arch::Arm64, &[m], &[]).contains("asked with _LIBC defined"));
    }

    #[test]
    fn a_name_that_cannot_be_compared_and_is_the_kernels_is_asked_under_kernel() {
        let header = format!("#ifdef _KERNEL\n#define FIX_PAIR 1,0\n#endif\n{HEADER}");
        let f = with(
            &fixture(),
            "pub const FIX_OLD: u8 = 1;\n",
            "pub const FIX_OLD: u8 = 1;\npub const FIX_PAIR: (i32, i32) = (1, 0);\n",
        );
        let row = |r: &str| {
            with(
                &f,
                "    rust FIX_OURS, FixOurs;\n",
                &format!("    rust FIX_OURS, FixOurs;\n    {r}\n"),
            )
        };
        // Userland has no such name, so a row that asks userland fails.
        assert!(ask("pairu", &row("unchecked FIX_PAIR \"a pair\";"), &header).is_err());
        let ok = row("kernel unchecked FIX_PAIR \"a pair\";");
        let check = ask("pairk", &ok, &header).unwrap();
        build("pairk", &ok, &check).unwrap();
        // And one userland sees is not the kernel's alone.
        let public = header.replace(
            "#ifdef _KERNEL\n#define FIX_PAIR 1,0\n#endif",
            "#define FIX_PAIR 1,0",
        );
        assert!(ask("pairp", &ok, &public).is_err());
    }

    #[test]
    fn a_member_named_by_a_keyword_of_rusts_is_compared() {
        let f = with(
            &fixture(),
            "    pub limit: u32,\n",
            "    pub r#type: u32,\n",
        );
        let header = with(HEADER, "u_int limit;", "u_int type;");
        let check = ask("keyword", &f, &header).unwrap();
        assert!(check.contains("r#type: 0, 4;"), "{check}");
        build("keyword", &f, &check).unwrap();
        // Its sign, and a `differs sign` row of it.
        let signed = with(&f, "pub r#type: u32,", "pub r#type: i32,");
        let said = build("keyword-sign", &signed, &check).unwrap_err();
        assert!(said.contains("FixRate.r#type is unsigned"), "{said}");
        let row = with(
            &signed,
            "    rust FIX_OURS, FixOurs;\n",
            "    rust FIX_OURS, FixOurs;\n    differs sign FixRate.r#type \"ours\";\n",
        );
        let check = ask("keyword-row", &row, &header).unwrap();
        build("keyword-row", &row, &check).unwrap();
    }

    #[test]
    fn two_names_of_ours_that_end_alike_are_asked_once() {
        let f = with(
            &fixture(),
            "/* </CODE> */",
            "pub mod one {\n    pub const SIZE: u32 = 1;\n}\npub mod two {\n    \
             pub const SIZE: u32 = 2;\n}\n/* </CODE> */",
        );
        let f = with(
            &f,
            "    rust FIX_OURS",
            "    rust one::SIZE, two::SIZE;\n    rust FIX_OURS",
        );
        ask("alike", &f, HEADER).unwrap();
        // A header that does define the name is still caught.
        let header = with(
            HEADER,
            "#define FIX_LIMIT 12\n",
            "#define FIX_LIMIT 12\n#define SIZE 4\n",
        );
        let said = ask("alike-hdr", &f, &header).unwrap_err();
        assert!(said.contains("names what the header defines"), "{said}");
    }

    #[test]
    fn a_row_that_names_nothing_does_not_build() {
        let f = fixture();
        let check = generated("gone", &f);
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
        let said = summary(Arch::Arm64, &bound, &[("net/other.rs".to_string(), 12)]);
        for line in [
            "1 modules bound: 8 constants and 8 types (11 fields and enumerators)",
            "NOT BOUND, so not checked: 1 modules, 12 public constants and types",
            "  net/other.rs (12)",
            "  net/fix.rs: unchecked: FIX_TABLE: a table\n",
            "  net/fix.rs: differs: FIX_LESS: fewer here\n",
            "  net/fix.rs: differs: align of FixTag: byte aligned\n",
            "  net/fix.rs: differs: size of FixWide: wider here\n",
            "  net/fix.rs: bits: Fix.f_vhl: their order is not checked: vl vh\n",
            "  net/fix.rs: ours, not the C's: FixOurs, FIX_OURS\n",
        ] {
            assert!(said.contains(line), "{line}\n{said}");
        }
        assert!(summary(Arch::Arm64, &bound, &[]).contains("every module of sysdefs is bound"));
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
            let bound = c.map_or(Bound::Hole, |c| Bound::To(c.to_string()));
            assert_eq!(default_field(ours), bound, "{ours}");
        }
        for (ours, c) in [
            ("AhsHdrops", "ahs_hdrops"),
            ("IPS_TOTAL", "IPS_TOTAL"),
            ("EPERM", "EPERM"),
        ] {
            assert_eq!(default_enumerator(ours), c);
        }
        for (line, headers) in [
            (
                "//! Upstream: sys/net/if.h @ 3ce1f3f79392",
                &["net/if.h"][..],
            ),
            (
                "//! Upstream: sys/arch/arm64/include/param.h @ 3ce1f3f79392",
                &["machine/param.h"],
            ),
            (
                "//! Upstream: sys/net/if.c @ 3ce1f3f79392, sys/net/if.h @ 3ce1f3f79392",
                &["net/if.h"],
            ),
            ("//! LZ: sys/net/if_.rs@3c62ede68802", &[]),
        ] {
            let named: Vec<String> = upstream_headers(line).into_iter().map(|h| h.0).collect();
            assert_eq!(named, headers, "{line}");
        }
    }
}
/* </TESTS> */
