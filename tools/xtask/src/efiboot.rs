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
//! M14: OpenBSD's efiboot as the boot loader (`sys/boot/amd64`, `sys/boot/arm64`).
//!
//! - `cargo xtask efiboot --arch amd64 --elf FILE [--out FILE]`: the PE32+ image
//!   `BOOTX64.EFI` of the efiboot ELF that `just efiboot-amd64` linked (position-independent,
//!   at 0, with its PE header first: `ldscript.amd64`, `start_amd64.S`), made as arm64's
//!   efiboot makes its own: `llvm-objcopy -O binary` (OpenBSD's amd64 Makefile uses GNU
//!   objcopy's `efi-app-x86_64` target, which llvm-objcopy does not have). The default output
//!   is `target/efiboot/<arch>/BOOTX64.EFI`. llvm-objcopy is `$EMIBSD_LLVM_BIN`'s (DevTools'
//!   LLVM, which the justfile names), else the Rust toolchain's own when it has one.
//! - The efiboot image ([`image`], the one builder): a disk
//!   laid out as OpenBSD installs one that boots with efiboot: an MBR whose first partition is
//!   the OpenBSD one (`DOSPTYP_OPENBSD`, from sector 64; the disklabel in its sector 1, with
//!   the image's DUID, partition `a` an FFS, `c` the whole disk) and whose second is the EFI
//!   system partition (FAT, `EFI/BOOT/BOOT{X64,AA64}.EFI`). The FFS is made by OpenBSD's
//!   makefs, the host build `cargo xtask userland` leaves (`userland/ramdisk.rs`); the label
//!   and the MBR come from `hwopts.rs`, as `nvme-root`'s. Partition `a` always holds `/bsd`
//!   (stripped of its debug sections, as OpenBSD installs `bsd` and keeps `bsd.gdb`;
//!   `.symtab` stays, and ddb, which prints addresses alone here, shows the same; the
//!   unstripped build is `xtask symbolize`'s), `/etc/boot.conf` and
//!   `/etc/random.seed`; [`Root`] says what else: nothing (install media), `/sbin/init` (the
//!   freestanding stand-in of `init/`, which the kernel's own `initpaths` loop execs), or a
//!   whole staged tree (`target/userland/<arch>/ramdisk-root` by default, with its ownership
//!   table `host/owners.txt`), whose fstab root line names the label's DUID
//!   (`454649424f4f5430.a / ffs rw 1 1`, as the installer writes it; diskmap(4) resolves it).
//!   boot(8) passes the label's DUID
//!   (`BOOTARG_BOOTDUID`, arm64's `openbsd,bootduid`), by which the kernel finds its root.
//! - `cargo xtask efiboot-image --arch A --kernel K --root bare|init[=FILE]|tree[=DIR]
//!   [--owners FILE] [--duid HEX16] [--efi FILE] [--selftest WORD] [--boot-die MARK]
//!   (--shared | --out FILE)`:
//!   one such image. `--selftest WORD` writes `selftest=WORD` into the self-test preset of
//!   the image's copy of the kernel (`sys/kernel/selftest/mod.rs`, feature `qemu`), as
//!   rdsetroot(8) writes a ramdisk into `bsd.rd`: boot(8) passes the kernel only its flags,
//!   so the word has no other channel. `--boot-die MARK` writes
//!   the mark of a zone of the boot into `BOOT_DIE` (`sys/hal/boot.rs`) the same way: the CPU
//!   that reaches it dies there. `--shared` writes one of the two images every recipe may boot
//!   ([`Shared`], `target/efiboot/<arch>/emibsd-{tree,init}.img`, made by `just
//!   efiboot-images-arm64`); a VM attaches it with `snapshot=on`, so it is never written and
//!   is as fresh at each QEMU start as a ramdisk. `--out FILE` is a per-run image in the run
//!   directory (`EMIBSD_RUN_DIR`). The file is written whole under a temporary name and
//!   renamed, so a reader never sees half an image.
//! - `smoke --dump` (N10.4.14, amd64, a per-run image): partition `b` is a swap that the machine's
//!   memory fits in, the image is attached without `snapshot=on`, the kernel is asked to mark its
//!   memory (`selftest=dump`), and once the boot has passed the crash dump that it left there is read
//!   back (`dumpcheck.rs`).
//! - `--screen-console` (N10.6.2, amd64, a per-run image) leaves the console on the screen and the
//!   keyboard: no `set tty com0` in `boot.conf`, and the tree's getty on ttyC0, or still on tty00
//!   when the machine has no display (`--no-vga`).
//! - `--gop WxH` (N10.6.2, amd64): before the boot line, xtask types boot(8)'s `machine gop`, looks for
//!   a mode of that size in the answer and types `machine gop N` ([`BootTypist`]). A firmware with no
//!   such mode fails the run, with the modes that it has.
//! - The installer's media (`install.rs`) are [`image`]s of [`Root::Bare`] with `bsd.rd` at
//!   `/bsd`.
//! - [`replace_loader`] puts an efiboot of ours on an installed OpenBSD's own disk, for
//!   `diff-openbsd --loader FILE probe`: our loader boots OpenBSD's kernel.

use std::fs;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::Result;
use crate::boot::{self, Arch};
use crate::devtools::elf_machine;
use crate::{flag, optional_flag};

/// The bytes of a sector.
const SECTOR: u64 = 512;
/// The OpenBSD partition's first sector (and partition `a`'s), as `hwopts.rs` has it.
const OPENBSD_START: u64 = 64;
/// The disk is a whole number of MiB.
const ALIGN: u64 = 2048;
/// The EFI system partition's size: 8 MiB.
pub(crate) const ESP_SECTORS: u64 = 16384;
/// The first blocks of the disk that `selftest=disk` reads (`sys/kernel/selftest/disk.rs`, `LEAD`).
const LEAD: u64 = 128;
/// The DUID of the efiboot images' label (`EFIBOOT0` in ASCII, `454649424f4f5430`).
pub(crate) const DUID: [u8; 8] = *b"EFIBOOT0";

/// The magic of the kernel's self-test preset (`sys/kernel/selftest/mod.rs`, `PRESET`,
/// feature `qemu`): the same 16 bytes, which a host test checks against that file.
const PRESET_MAGIC: [u8; 16] = *b"EMIBSD-SELFTEST\0";
/// The preset's slot after the magic, which [`write_preset`] fills.
const PRESET_SLOT: usize = 48;
/// The magic of the kernel's `BOOT_DIE` (`sys/hal/boot.rs`, feature `qemu`): the same 16
/// bytes, which a host test checks against that file. Its slot is one byte.
const DIE_MAGIC: [u8; 16] = *b"EMIBSD-BOOTDIE\0\0";
/// The zones an image can be made to die in (`--boot-die`), by their marks: `start.S`'s, then
/// those of `sys/hal/boot.rs`'s `Zone`.
pub(crate) const DIE_MARKS: &str = "12345abc678de";

/// `boot.conf` on the disk: efiboot runs it before its prompt. It sets no `boot` command,
/// so the prompt comes, and turns the prompt's timeout off so that the smoke types at it.
/// amd64's first moves the console to the first serial port, as OpenBSD's installer writes it:
/// efiboot starts on the firmware's console and the kernel takes the console efiboot has.
/// arm64's kernel finds its serial port in the device tree. With `--screen-console` (`screen`)
/// that line is not there, as on a PC: the console is the firmware's, and then the kernel's own on
/// the screen.
fn boot_conf(arch: Arch, screen: bool) -> &'static str {
    match arch {
        Arch::Amd64 if !screen => "set tty com0\nset timeout 0\necho efiboot: boot.conf read\n",
        _ => "set timeout 0\necho efiboot: boot.conf read\n",
    }
}

/// `text`, the staged tree's ttys(5), with its getty on the screen's terminal instead of the serial
/// port's, as OpenBSD's amd64 has it (`--screen-console`).
fn screen_ttys(text: &str) -> Result<String> {
    if !text.contains("\ntty00\t") {
        return Err("etc/ttys: no tty00 line".into());
    }
    Ok(text.replace("\ntty00\t", "\nttyC0\t"))
}

/// The `.EFI` file name of `arch`'s efiboot.
fn efi_name(arch: Arch) -> &'static str {
    match arch {
        Arch::Amd64 => "BOOTX64.EFI",
        Arch::Arm64 => "BOOTAA64.EFI",
    }
}

/// `$EMIBSD_LLVM_BIN`'s llvm-objcopy (DevTools' LLVM), else the Rust toolchain's own
/// (`llvm-tools`, which DevTools' Rust does not carry).
fn llvm_objcopy() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("EMIBSD_LLVM_BIN") {
        let p = PathBuf::from(dir).join("llvm-objcopy");
        if p.is_file() {
            return Ok(p);
        }
    }
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let out = |args: &[&str]| -> Option<String> {
        let o = Command::new(&rustc).args(args).output().ok()?;
        o.status
            .success()
            .then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    if let (Some(sysroot), Some(vv)) = (out(&["--print", "sysroot"]), out(&["-vV"]))
        && let Some(host) = vv.lines().find_map(|l| l.strip_prefix("host: "))
    {
        let p = Path::new(&sysroot)
            .join("lib/rustlib")
            .join(host)
            .join("bin/llvm-objcopy");
        if p.is_file() {
            return Ok(p);
        }
    }
    Err(
        "llvm-objcopy not found: set EMIBSD_LLVM_BIN to the bin/ of DevTools' LLVM (the \
         justfile does; `just toolchain` installs it, docs/SETUP.md)"
            .into(),
    )
}

/// `cargo xtask efiboot`: the PE image of the efiboot ELF (module docs).
pub(crate) fn efiboot(root: &Path, arch: Arch, elf: &Path, out: Option<&str>) -> Result<()> {
    let out = match out {
        Some(o) => root.join(o),
        None => root.join(format!("target/efiboot/{}/{}", arch.name(), efi_name(arch))),
    };
    if let Some(dir) = out.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let objcopy = llvm_objcopy()?;
    let st = Command::new(&objcopy)
        .args(["-O", "binary"])
        .arg(elf)
        .arg(&out)
        .status()
        .map_err(|e| format!("{}: {e}", objcopy.display()))?;
    if !st.success() {
        return Err(format!("{} -O binary {} failed", objcopy.display(), elf.display()).into());
    }
    let image = fs::read(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    check_pe(&image).map_err(|e| format!("{}: {e}", out.display()))?;
    println!("efiboot: {} ({} KiB)", out.display(), image.len() / 1024);
    Ok(())
}

/// The PE32+ image's sanity: the DOS and PE signatures, a PE32+ optional header, and a
/// `SizeOfImage` that the file holds whole.
fn check_pe(image: &[u8]) -> std::result::Result<(), String> {
    let le32 = |o: usize| {
        image
            .get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    if image.get(..2) != Some(b"MZ") {
        return Err("no MZ signature (is .peheader first?)".into());
    }
    let pe = le32(0x3c).ok_or("truncated")? as usize;
    if image.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err("no PE signature".into());
    }
    let opt = pe + 24;
    if image.get(opt..opt + 2) != Some(&[0x0b, 0x02]) {
        return Err("not PE32+".into());
    }
    let size_of_image = le32(opt + 56).ok_or("truncated")? as usize;
    if size_of_image != image.len() {
        return Err(format!(
            "SizeOfImage {size_of_image} != file size {}",
            image.len()
        ));
    }
    Ok(())
}

/// What partition `a` holds besides `/bsd`, `/etc/boot.conf` and `/etc/random.seed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Root {
    /// Nothing else: the installer's media (`/bsd` is then bsd.rd).
    Bare,
    /// `/sbin/init`: this file (the freestanding stand-in of `init/`).
    Init(PathBuf),
    /// A whole root: the staged tree `dir`, with its ownership table `owners` (the makefs
    /// shim's `mode uid gid path` lines).
    Tree { dir: PathBuf, owners: PathBuf },
}

/// One efiboot image ([`image`]).
#[derive(Clone, Debug)]
pub(crate) struct ImageSpec {
    pub arch: Arch,
    /// efiboot's PE image (`target/efiboot/<arch>/BOOT*.EFI`).
    pub efi: PathBuf,
    /// The kernel, copied to `/bsd`.
    pub kernel: PathBuf,
    pub root: Root,
    /// The label's DUID, which efiboot passes and the kernel finds its root by (and, with
    /// [`Root::Tree`], the fstab root line names).
    pub duid: [u8; 8],
    /// `--selftest WORD`: `selftest=WORD` written into the kernel's preset ([`write_preset`])
    /// in the image's copy of the kernel; `--dump` adds `dump`.
    pub selftest: Vec<String>,
    /// `--boot-die MARK`: the zone of the boot this image dies in ([`write_die`]).
    pub boot_die: Option<char>,
    /// `--dump`: the sectors of the swap partition, `b`, at the end of the disk; 0 for none.
    pub swap: u64,
    /// `--screen-console` (amd64): the console is the screen and the keyboard ([`boot_conf`]), and the
    /// tree's getty is there too if the machine has a display ([`screen_ttys`]).
    pub screen: Option<Display>,
}

/// Whether the machine of a `--screen-console` boot has a display (`--no-vga`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Display {
    Yes,
    No,
}

/// The two images every recipe may boot ([`shared_path`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shared {
    /// [`Root::Tree`] of the default staged tree.
    Tree,
    /// [`Root::Init`] of the default stand-in.
    Init,
}

impl Shared {
    /// The name `--image` and `--root` take.
    pub(crate) fn parse(name: &str) -> Result<Shared> {
        match name {
            "tree" => Ok(Shared::Tree),
            "init" => Ok(Shared::Init),
            other => Err(format!("`{other}`: the shared images are `tree` and `init`").into()),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Shared::Tree => "tree",
            Shared::Init => "init",
        }
    }
}

/// `target/efiboot/<arch>/emibsd-{tree,init}.img`: a shared image, made by `just
/// efiboot-images-<arch>` and booted read-only (`snapshot=on`) by any number of VMs.
pub(crate) fn shared_path(root: &Path, arch: Arch, which: Shared) -> PathBuf {
    root.join(format!(
        "target/efiboot/{}/emibsd-{}.img",
        arch.name(),
        which.name()
    ))
}

/// efiboot's PE image as `just efiboot-<arch>` leaves it.
pub(crate) fn default_efi(root: &Path, arch: Arch) -> PathBuf {
    root.join(format!("target/efiboot/{}/{}", arch.name(), efi_name(arch)))
}

/// The tree `just userland` stages, with its ownership table.
fn default_tree(root: &Path, arch: Arch) -> Root {
    Root::Tree {
        dir: root.join(format!("target/userland/{}/ramdisk-root", arch.name())),
        owners: root.join(format!("target/userland/{}/host/owners.txt", arch.name())),
    }
}

/// The stand-in `just build-init-<arch>` leaves.
fn default_init(root: &Path, arch: Arch) -> Result<PathBuf> {
    boot::default_init(root, arch).ok_or_else(|| {
        format!(
            "no init stand-in in target/{}/debug/init: run `just build-init-{}` first",
            arch.target(),
            arch.name()
        )
        .into()
    })
}

/// `--root bare|init[=FILE]|tree[=DIR]` (with `--owners FILE` for a tree of its own).
pub(crate) fn parse_root(
    root: &Path,
    arch: Arch,
    spec: &str,
    owners: Option<&str>,
) -> Result<Root> {
    let (name, path) = match spec.split_once('=') {
        Some((n, p)) if !p.is_empty() => (n, Some(PathBuf::from(p))),
        Some(_) => return Err(format!("--root {spec}: a path after `=`").into()),
        None => (spec, None),
    };
    if owners.is_some() && !(name == "tree" && path.is_some()) {
        return Err("--owners FILE goes with --root tree=DIR".into());
    }
    match (name, path) {
        ("bare", None) => Ok(Root::Bare),
        ("init", None) => default_init(root, arch).map(Root::Init),
        ("init", Some(file)) => Ok(Root::Init(file)),
        ("tree", None) => Ok(default_tree(root, arch)),
        ("tree", Some(dir)) => match owners {
            Some(o) => Ok(Root::Tree {
                dir,
                owners: PathBuf::from(o),
            }),
            None => Err(
                format!("--root {spec}: needs --owners FILE, the tree's ownership table").into(),
            ),
        },
        _ => Err(format!("--root {spec}: expected bare, init[=FILE] or tree[=DIR]").into()),
    }
}

/// The DUID as `disklabel(8)` and fstab(5) write it: 16 lowercase hexadecimal digits.
pub(crate) fn duid_hex(duid: [u8; 8]) -> String {
    duid.iter().map(|b| format!("{b:02x}")).collect()
}

/// The bytes of the regular files under `dir` (symbolic links not followed).
fn tree_bytes(dir: &Path) -> Result<u64> {
    let mut total = 0;
    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.is_dir() {
            total += tree_bytes(&entry.path())?;
        } else {
            total += meta.len();
        }
    }
    Ok(total)
}

/// The staged tree's fstab with its root line (`/dev/rd0a /`) naming partition `a` of the
/// label `duid` instead (`<duid>.a`, as the installer writes it).
fn root_fstab(fstab: &str, duid: [u8; 8]) -> Result<String> {
    let spec = format!("{}.a", duid_hex(duid));
    let mut seen = false;
    let lines: Vec<String> = fstab
        .lines()
        .map(|l| match l.strip_prefix("/dev/rd0a / ") {
            Some(rest) => {
                seen = true;
                format!("{spec} / {rest}")
            }
            None => l.to_string(),
        })
        .collect();
    if !seen {
        return Err("the staged tree's fstab has no `/dev/rd0a /` root line".into());
    }
    Ok(lines.join("\n") + "\n")
}

/// Whether `elf`, a kernel file, is one that `arch` runs, by its ELF header's `e_machine`: `Err`
/// says which machine it is of, or that it is no ELF file.
fn check_kernel(elf: &[u8], arch: Arch) -> std::result::Result<(), String> {
    let machine = match elf.get(..20) {
        Some(h) if h.starts_with(b"\x7fELF") => u16::from_le_bytes([h[18], h[19]]),
        _ => return Err("not an ELF file".into()),
    };
    if machine == elf_machine(arch) {
        return Ok(());
    }
    let of = [Arch::Amd64, Arch::Arm64]
        .into_iter()
        .find(|&a| elf_machine(a) == machine)
        .map_or_else(|| format!("e_machine {machine}"), |a| a.name().to_string());
    let want = arch.name();
    Err(format!("a kernel of {of}, and the image is {want}'s"))
}

/// Copies the kernel to `to` without its debug sections; one of another machine than `arch` is
/// refused ([`check_kernel`]).
fn stage_kernel(kernel: &Path, arch: Arch, to: &Path) -> Result<()> {
    let elf = fs::read(kernel).map_err(|e| format!("{}: {e}", kernel.display()))?;
    check_kernel(&elf, arch).map_err(|e| format!("{}: {e}", kernel.display()))?;
    let objcopy = llvm_objcopy()?;
    let st = Command::new(&objcopy)
        .arg("--strip-debug")
        .arg(kernel)
        .arg(to)
        .status()
        .map_err(|e| format!("{}: {e}", objcopy.display()))?;
    if !st.success() {
        return Err(format!(
            "{} --strip-debug {} failed",
            objcopy.display(),
            kernel.display()
        )
        .into());
    }
    Ok(())
}

/// Writes `selftest=WORD` for each of `words`, one space between two, into the self-test preset of
/// `kernel` (the bytes of the kernel file), as rdsetroot(8) writes a ramdisk into `bsd.rd`: the file
/// must hold exactly one [`PRESET_MAGIC`] followed by an empty (zero) slot, and a word is lowercase
/// letters and digits, all of them at most [`PRESET_SLOT`] bytes (NUL padded). A kernel built without
/// feature `qemu` has no preset.
fn write_preset<S: AsRef<str>>(kernel: &mut [u8], words: &[S]) -> std::result::Result<(), String> {
    let mut text = String::new();
    for word in words {
        let word = word.as_ref();
        let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if word.is_empty() || !word.bytes().all(plain) {
            return Err(format!(
                "--selftest {word}: a self-test name such as trap or fb"
            ));
        }
        if !text.is_empty() {
            text.push(' ');
        }
        text.push_str("selftest=");
        text.push_str(word);
    }
    if text.len() > PRESET_SLOT {
        return Err(format!(
            "{text}: longer than the preset's {PRESET_SLOT} bytes"
        ));
    }
    fill_slot(
        kernel,
        PRESET_MAGIC,
        PRESET_SLOT,
        text.as_bytes(),
        "the self-test preset",
    )
}

/// Writes `mark`, one of [`DIE_MARKS`], into the kernel's `BOOT_DIE`: the CPU that reaches
/// that zone of the boot dies in it.
fn write_die(kernel: &mut [u8], mark: char) -> std::result::Result<(), String> {
    let Ok(byte) = u8::try_from(mark) else {
        return Err(format!("--boot-die {mark}: one of {DIE_MARKS}"));
    };
    fill_slot(kernel, DIE_MAGIC, 1, &[byte], "BOOT_DIE")
}

/// `--boot-die`'s value: one of [`DIE_MARKS`].
fn parse_die(s: &str) -> std::result::Result<char, String> {
    let mut c = s.chars();
    match (c.next(), c.next()) {
        (Some(m), None) if DIE_MARKS.contains(m) => Ok(m),
        _ => Err(format!("--boot-die {s}: one of {DIE_MARKS}")),
    }
}

/// `text` into the empty (zero) slot of `len` bytes after the one `magic` of `kernel`; `what`
/// names it in an error. `text` fits.
fn fill_slot(
    kernel: &mut [u8],
    magic: [u8; 16],
    len: usize,
    text: &[u8],
    what: &str,
) -> std::result::Result<(), String> {
    let at: Vec<usize> = kernel
        .windows(magic.len())
        .enumerate()
        .filter(|(_, w)| *w == magic)
        .map(|(i, _)| i)
        .collect();
    let [i] = at[..] else {
        return Err(format!(
            "{} copies of the magic of {what}, not one (a kernel built without feature qemu \
             has none)",
            at.len()
        ));
    };
    let start = i + magic.len();
    let slot = kernel
        .get_mut(start..start + len)
        .ok_or_else(|| format!("the slot of {what} runs past the file's end"))?;
    if slot.iter().any(|&b| b != 0) {
        return Err(format!("the slot of {what} is not empty"));
    }
    slot[..text.len()].copy_from_slice(text);
    Ok(())
}

/// `/sbin/init`, a copy of `file`, in the tree `staging`, and its lines of the ownership table.
fn stage_init(staging: &Path, file: &Path) -> Result<&'static str> {
    fs::create_dir_all(staging.join("sbin")).map_err(|e| format!("{}: {e}", staging.display()))?;
    fs::copy(file, staging.join("sbin/init")).map_err(|e| format!("{}: {e}", file.display()))?;
    Ok("0755 0 0 /sbin\n0555 0 0 /sbin/init\n")
}

/// An FFS of `size` bytes with the tree `staging`, by OpenBSD's makefs, as the file `image`.
fn makefs(
    makefs: &Path,
    staging: &Path,
    owners: &Path,
    size: u64,
    image: &Path,
) -> Result<Vec<u8>> {
    let _ = fs::remove_file(image);
    let out = Command::new(makefs)
        .args(["-t", "ffs", "-T", "1790985600", "-o"])
        .args(["version=1,minfree=0,density=4096", "-s"])
        .arg(size.to_string())
        .env("EMIBSD_OWNERS", owners)
        .env("EMIBSD_STAGING", staging)
        .arg(image)
        .arg(staging)
        .output()
        .map_err(|e| format!("{}: {e}", makefs.display()))?;
    if !out.status.success() {
        return Err(format!(
            "makefs failed: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    fs::read(image).map_err(|e| format!("{}: {e}", image.display()).into())
}

/// Writes the FFS of partition `a` in `work` and returns it: `/bsd`, `/etc/boot.conf`,
/// `/etc/random.seed` and what [`ImageSpec::root`] adds.
fn make_ffs(root: &Path, spec: &ImageSpec, work: &Path) -> Result<Vec<u8>> {
    let arch = spec.arch;
    let tool = root.join(format!("target/userland/{}/host/bin/makefs", arch.name()));
    if !tool.is_file() {
        return Err(format!(
            "{}: no makefs; run `just userland` first (it builds OpenBSD's makefs for the host)",
            tool.display()
        )
        .into());
    }
    let staging = work.join("root");
    let _ = fs::remove_dir_all(&staging);
    let mut owners_text = String::new();
    match &spec.root {
        Root::Bare => {}
        Root::Init(file) => owners_text.push_str(stage_init(&staging, file)?),
        Root::Tree { dir, owners } => {
            if !dir.join("etc/fstab").is_file() {
                return Err(format!(
                    "{}: no staged root; run `just userland` first",
                    dir.display()
                )
                .into());
            }
            // cp -pR copies symbolic links as links and keeps the modes.
            let status = Command::new("cp")
                .arg("-pR")
                .arg(dir)
                .arg(&staging)
                .status()
                .map_err(|e| format!("cp: {e}"))?;
            if !status.success() {
                return Err(format!("cp -pR {} failed", dir.display()).into());
            }
            let fstab = staging.join("etc/fstab");
            let text =
                fs::read_to_string(&fstab).map_err(|e| format!("{}: {e}", fstab.display()))?;
            fs::write(&fstab, root_fstab(&text, spec.duid)?)?;
            if spec.screen == Some(Display::Yes) {
                let ttys = staging.join("etc/ttys");
                let text =
                    fs::read_to_string(&ttys).map_err(|e| format!("{}: {e}", ttys.display()))?;
                fs::write(&ttys, screen_ttys(&text)?)?;
            }
            owners_text =
                fs::read_to_string(owners).map_err(|e| format!("{}: {e}", owners.display()))?;
        }
    }
    fs::create_dir_all(staging.join("etc")).map_err(|e| format!("{}: {e}", staging.display()))?;
    let bsd = staging.join("bsd");
    stage_kernel(&spec.kernel, spec.arch, &bsd)?;
    if !spec.selftest.is_empty() || spec.boot_die.is_some() {
        let mut k = fs::read(&bsd).map_err(|e| format!("{}: {e}", bsd.display()))?;
        if !spec.selftest.is_empty() {
            write_preset(&mut k, &spec.selftest)
                .map_err(|e| format!("{}: {e}", spec.kernel.display()))?;
        }
        if let Some(mark) = spec.boot_die {
            write_die(&mut k, mark).map_err(|e| format!("{}: {e}", spec.kernel.display()))?;
        }
        fs::write(&bsd, k)?;
    }
    fs::write(
        staging.join("etc/boot.conf"),
        boot_conf(arch, spec.screen.is_some()),
    )?;
    // A seed boot(8) can read (and marks used, sticky bit, as on a real install).
    let seed: Vec<u8> = (0..256u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    fs::write(staging.join("etc/random.seed"), seed)?;
    let owners = work.join("owners.txt");
    owners_text.push_str(
        "0755 0 0 /etc\n0555 0 0 /bsd\n0644 0 0 /etc/boot.conf\n0600 0 0 /etc/random.seed\n",
    );
    fs::write(&owners, owners_text)?;
    // makefs's own estimate leaves no room for the indirect blocks of a big kernel: a tenth
    // more and 4 MiB, in whole MiB; a root gets room to write besides (twice its size).
    const MIB: u64 = 1 << 20;
    let kernel_len = fs::metadata(&bsd).map(|m| m.len()).unwrap_or(0);
    let tree_len = match spec.root {
        Root::Bare => 0,
        Root::Init(_) | Root::Tree { .. } => tree_bytes(&staging)? - kernel_len,
    };
    let size = (kernel_len + kernel_len / 10 + 2 * tree_len + 4 * MIB).div_ceil(MIB) * MIB;
    makefs(&tool, &staging, &owners, size, &work.join("a.ffs"))
}

/// The bytes at the end of a disk that no file takes, where a smoke writes raw while a file system of
/// the disk is mounted (the justfile's `raw_end`): on an image without a swap the end of the EFI
/// system partition, on `hwopts::nvme_root`'s disk what follows the file system.
pub(crate) const RAW_END: usize = 512 * 1024;

/// The FAT system partition holding `EFI/BOOT/<efi_name>`, its last [`RAW_END`] bytes free.
fn make_esp(arch: Arch, efi: &[u8]) -> Result<Vec<u8>> {
    let mut part = Cursor::new(vec![0u8; (ESP_SECTORS * SECTOR) as usize]);
    fatfs::format_volume(
        &mut part,
        fatfs::FormatVolumeOptions::new().volume_label(*b"EFIBOOT    "),
    )?;
    {
        let fs = fatfs::FileSystem::new(&mut part, fatfs::FsOptions::new())?;
        {
            let dir = fs.root_dir().create_dir("EFI")?.create_dir("BOOT")?;
            dir.create_file(efi_name(arch))?.write_all(efi)?;
        }
        fs.unmount()?;
    }
    let part = part.into_inner();
    if part[part.len() - RAW_END..].iter().any(|&b| b != 0) {
        return Err(format!(
            "{} ({} bytes) reaches the last {RAW_END} bytes of the EFI system partition, \
             where the smokes write raw: raise ESP_SECTORS",
            efi_name(arch),
            efi.len()
        )
        .into());
    }
    Ok(part)
}

/// A part of a disk image as a file of its own: the bytes from `start`, `len` of them.
struct Part {
    disk: fs::File,
    start: u64,
    len: u64,
    at: u64,
}

impl Part {
    /// How many of `want` bytes the part has left, with the file's position set at the next one.
    fn seek_next(&mut self, want: usize) -> io::Result<usize> {
        self.disk.seek(SeekFrom::Start(self.start + self.at))?;
        let left = self.len - self.at;
        Ok(usize::try_from(left).map_or(want, |left| left.min(want)))
    }
}

impl Read for Part {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.seek_next(buf.len())?;
        let n = self.disk.read(&mut buf[..n])?;
        self.at += n as u64;
        Ok(n)
    }
}

impl Write for Part {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.seek_next(buf.len())?;
        let n = self.disk.write(&buf[..n])?;
        self.at += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.disk.flush()
    }
}

impl Seek for Part {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let at = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(d) => self.at.checked_add_signed(d),
            SeekFrom::End(d) => self.len.checked_add_signed(d),
        };
        match at {
            Some(at) if at <= self.len => {
                self.at = at;
                Ok(at)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a seek outside the partition",
            )),
        }
    }
}

/// The first sector and the count of sectors of the EFI system partition, from the disk's first
/// sectors `head` (34: the MBR, the GPT's header and its entries): the MBR's partition of
/// type 0xef, or the GPT's of the system partition's type when the MBR is the protective one.
fn find_esp(head: &[u8]) -> Option<(u64, u64)> {
    let le32 = |at: usize| Some(u32::from_le_bytes(head.get(at..at + 4)?.try_into().ok()?));
    let le64 = |at: usize| Some(u64::from_le_bytes(head.get(at..at + 8)?.try_into().ok()?));
    if head.get(510..512)? != [0x55, 0xaa] {
        return None;
    }
    for e in (446..510).step_by(16) {
        if head[e + 4] == 0xef {
            return Some((le32(e + 8)?.into(), le32(e + 12)?.into()));
        }
    }
    if head.get(512..520)? != b"EFI PART" {
        return None;
    }
    // c12a7328-f81f-11d2-ba4b-00a0c93ec93b, as the disk has it.
    const ESP_TYPE: [u8; 16] = [
        0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9,
        0x3b,
    ];
    let entries = usize::try_from(le64(512 + 72)?.checked_mul(SECTOR)?).ok()?;
    let (count, size) = (le32(512 + 80)? as usize, le32(512 + 84)? as usize);
    (0..count).find_map(|i| {
        let e = i.checked_mul(size)?.checked_add(entries)?;
        let (first, last) = (le64(e.checked_add(32)?)?, le64(e + 40)?);
        (head.get(e..e + 16)? == ESP_TYPE && first <= last).then(|| (first, last - first + 1))
    })
}

/// Writes `efi` over `EFI/BOOT/<efi_name>` in the EFI system partition of the disk image
/// `disk`, which must have that file: the disk of an installed OpenBSD, a clone of its own for
/// this run. Nothing else of the disk changes.
pub(crate) fn replace_loader(disk: &Path, arch: Arch, efi: &Path) -> Result<()> {
    let image = fs::read(efi).map_err(|e| format!("{}: {e}", efi.display()))?;
    check_pe(&image).map_err(|e| format!("{}: {e}", efi.display()))?;
    let at = |e: io::Error| format!("{}: {e}", disk.display());
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(disk)
        .map_err(at)?;
    let mut head = vec![0u8; 34 * SECTOR as usize];
    file.read_exact(&mut head).map_err(at)?;
    let (first, count) =
        find_esp(&head).ok_or_else(|| format!("{}: no EFI system partition", disk.display()))?;
    let part = Part {
        disk: file,
        start: first * SECTOR,
        len: count * SECTOR,
        at: 0,
    };
    let fs = fatfs::FileSystem::new(part, fatfs::FsOptions::new())?;
    let path = format!("EFI/BOOT/{}", efi_name(arch));
    {
        let mut f = fs
            .root_dir()
            .open_file(&path)
            .map_err(|e| format!("{}: {path}: {e}", disk.display()))?;
        let old = f.seek(SeekFrom::End(0))?;
        f.seek(SeekFrom::Start(0))?;
        f.truncate()?;
        f.write_all(&image)?;
        // The directory entry too: dropping `f` would only log an error of its write.
        f.flush()?;
        println!(
            "xtask: {path} of {}: {old} bytes -> {} bytes, {}",
            disk.display(),
            image.len(),
            efi.display()
        );
    }
    fs.unmount()?;
    Ok(())
}

/// The disk of `ffs` (partition `a`) and `esp`: the MBR, the label with `duid`, the two
/// partitions. A partition `b` of `swap` sectors, all zero, is what follows it in the file.
fn assemble(ffs: &[u8], esp: &[u8], swap: u64, duid: [u8; 8]) -> Vec<u8> {
    let fs_sectors = (ffs.len() as u64).div_ceil(SECTOR);
    let esp_start = (OPENBSD_START + fs_sectors).div_ceil(ALIGN) * ALIGN;
    let total = esp_start + ESP_SECTORS;
    let mut disk = vec![0u8; (total * SECTOR) as usize];

    // The MBR: hwopts's one OpenBSD partition, and the EFI system partition beside it.
    let mut mbr = crate::hwopts::mbr(OPENBSD_START, esp_start - OPENBSD_START);
    mbr[446] = 0; // only the ESP is "active" for the firmware's sake
    let e = &mut mbr[462..478];
    e[1..4].copy_from_slice(&[0xfe, 0xff, 0xff]);
    e[4] = 0xef; // DOSPTYP_EFISYS
    e[5..8].copy_from_slice(&[0xfe, 0xff, 0xff]);
    e[8..12].copy_from_slice(&(esp_start as u32).to_le_bytes());
    e[12..16].copy_from_slice(&(ESP_SECTORS as u32).to_le_bytes());
    disk[..512].copy_from_slice(&mbr);

    let fs_at = (OPENBSD_START * SECTOR) as usize;
    disk[fs_at..fs_at + ffs.len()].copy_from_slice(ffs);
    // The label goes in the file system's boot area, which ffs leaves free (`LABELSECTOR`).
    let label_at = ((OPENBSD_START + 1) * SECTOR) as usize;
    disk[label_at..label_at + 512].copy_from_slice(&crate::hwopts::disklabel(
        total + swap,
        fs_sectors,
        swap,
        duid,
    ));

    let esp_at = (esp_start * SECTOR) as usize;
    disk[esp_at..esp_at + esp.len()].copy_from_slice(esp);
    disk
}

/// Writes the efiboot image `spec` describes to `out` (module docs): staged in
/// `<out>.work/`, written whole to `<out>.tmp`, then renamed.
pub(crate) fn image(root: &Path, spec: &ImageSpec, out: &Path) -> Result<()> {
    let started = Instant::now();
    let efi_bytes = fs::read(&spec.efi).map_err(|e| {
        format!(
            "{}: {e} (run `just efiboot-{}` first)",
            spec.efi.display(),
            spec.arch.name()
        )
    })?;
    let dir = out
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.join("target"));
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let name = out
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| format!("{}: not a file path", out.display()))?;
    // A pid suffix: two runs that write the same image never share a staging file.
    let pid = std::process::id();
    let work = dir.join(format!("{name}.work.{pid}"));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).map_err(|e| format!("{}: {e}", work.display()))?;

    let ffs = make_ffs(root, spec, &work)?;
    let kernel_kib = fs::metadata(work.join("root/bsd")).map_or(0, |m| m.len() / 1024);
    let _ = fs::remove_dir_all(work.join("root"));
    let esp = make_esp(spec.arch, &efi_bytes)?;
    let disk = assemble(&ffs, &esp, spec.swap, spec.duid);
    let sectors = disk.len() as u64 / SECTOR + spec.swap;
    let tmp = dir.join(format!("{name}.tmp.{pid}"));
    fs::write(&tmp, &disk)
        // The swap is a hole.
        .and_then(|()| fs::File::options().write(true).open(&tmp))
        .and_then(|f| f.set_len(sectors * SECTOR))
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    fs::rename(&tmp, out).map_err(|e| format!("{} -> {}: {e}", tmp.display(), out.display()))?;
    let _ = fs::remove_dir_all(&work);
    let what = match &spec.root {
        Root::Bare => String::new(),
        Root::Init(file) => format!(", /sbin/init from {}", file.display()),
        Root::Tree { dir, .. } => format!(
            ", the tree {} with fstab root {}.a",
            dir.display(),
            duid_hex(spec.duid)
        ),
    };
    println!(
        "efiboot-image: {} ({} sectors, DUID {}; a = ffs of {} sectors with /bsd ({kernel_kib} \
         KiB, debug sections stripped{}{}){what}, /etc/boot.conf, /etc/random.seed; ESP with \
         EFI/BOOT/{} ({} KiB); made in {:.1}s)",
        out.display(),
        sectors,
        duid_hex(spec.duid),
        (ffs.len() as u64).div_ceil(SECTOR),
        spec.selftest
            .iter()
            .map(|w| format!(", preset selftest={w}"))
            .collect::<String>(),
        spec.boot_die
            .map(|m| format!(", dies at mark {m}"))
            .unwrap_or_default(),
        efi_name(spec.arch),
        efi_bytes.len() / 1024,
        started.elapsed().as_secs_f32()
    );
    Ok(())
}

/// The image `args` describe, as `efiboot-image` and a per-run boot (`--kernel K --root ...`)
/// spell it: `--kernel`, `--root` (with `--owners`), `--duid` (the default [`DUID`]),
/// `--selftest`, `--boot-die`; the default efiboot of `arch`; the kernel always stripped of its debug
/// sections (ddb prints addresses alone, with or without them).
fn spec_from_args(root: &Path, arch: Arch, args: &[&str]) -> Result<ImageSpec> {
    let duid = optional_flag(args, "--duid")
        .map(crate::hwopts::parse_duid)
        .transpose()?
        .unwrap_or(DUID);
    let dump = dump_memory(args)?;
    Ok(ImageSpec {
        arch,
        efi: default_efi(root, arch),
        kernel: PathBuf::from(flag(args, "--kernel")?),
        root: parse_root(
            root,
            arch,
            flag(args, "--root")?,
            optional_flag(args, "--owners"),
        )?,
        duid,
        selftest: dump
            .map(|_| "dump")
            .into_iter()
            .chain(optional_flag(args, "--selftest"))
            .map(str::to_string)
            .collect(),
        boot_die: optional_flag(args, "--boot-die")
            .map(parse_die)
            .transpose()?,
        swap: dump.map_or(0, dump_swap),
        screen: args.contains(&"--screen-console").then(|| {
            if args.contains(&"--no-vga") {
                Display::No
            } else {
                Display::Yes
            }
        }),
    })
}

/// The sectors of a swap partition that a dump of `mib` megabytes of memory fits in, with the headers
/// and the page that a dump leaves alone.
fn dump_swap(mib: u32) -> u64 {
    (u64::from(mib) + 1) * ALIGN
}

/// `--dump`: the megabytes of the machine's memory (`--memory`); `None` without the option.
fn dump_memory(args: &[&str]) -> Result<Option<u32>> {
    if !args.contains(&"--dump") {
        return Ok(None);
    }
    let memory = crate::memory_flag(args)?;
    let mib = crate::memory_mib(memory.as_deref().unwrap_or(boot::VM_MEMORY));
    Ok(Some(mib.ok_or("--dump: the memory's size")?))
}

/// `cargo xtask efiboot-image` (module docs).
pub(crate) fn image_command(root: &Path, args: &[&str]) -> Result<()> {
    let arch = Arch::parse(flag(args, "--arch")?)?;
    if boot::skip_disabled("efiboot-image", arch)? {
        return Ok(());
    }
    let mut spec = spec_from_args(root, arch, args)?;
    if let Some(efi) = optional_flag(args, "--efi") {
        spec.efi = PathBuf::from(efi);
    }
    let out = match (args.contains(&"--shared"), optional_flag(args, "--out")) {
        (true, None) => {
            // The shared images are the standard ones: the default tree or stand-in, the
            // default DUID (what `--image` and `--expect-root` assume), no preset.
            let which = Shared::parse(flag(args, "--root")?)?;
            if optional_flag(args, "--duid").is_some()
                || !spec.selftest.is_empty()
                || spec.boot_die.is_some()
                || spec.screen.is_some()
            {
                return Err(
                    "--shared images carry the default DUID and no preset: no --duid, no \
                     --selftest, no --boot-die, no --screen-console"
                        .into(),
                );
            }
            shared_path(root, arch, which)
        }
        (false, Some(o)) => boot::run_dir(root).join(o),
        _ => return Err("efiboot-image: exactly one of --shared and --out FILE".into()),
    };
    image(root, &spec, &out)
}

/// The image `bench` and `diff-openbsd` boot EmiBSD from: the default staged tree with
/// `kernel` at `/bsd` (stripped of its debug sections), the default DUID, no preset, at
/// `out`; attached with `snapshot=on` (set here for the VMs this run starts) by every VM of
/// the run, so each boot sees it as made. `kernel` is their own (`--profile release`,
/// `diff-openbsd --kernel-dir`), so the shared image of `just efiboot-images-<arch>` is not
/// theirs.
pub(crate) fn tree_image(root: &Path, arch: Arch, kernel: &Path, out: &Path) -> Result<()> {
    image(
        root,
        &ImageSpec {
            arch,
            efi: default_efi(root, arch),
            kernel: kernel.to_path_buf(),
            root: default_tree(root, arch),
            duid: DUID,
            selftest: Vec::new(),
            boot_die: None,
            swap: 0,
            screen: None,
        },
        out,
    )?;
    boot::set_boot_medium(boot::BootMedium::Disk);
    boot::set_boot_snapshot(true);
    Ok(())
}

/// The prompt boot(8) prints when `boot.conf` set no `boot` command ([`boot_conf`]).
pub(crate) const BOOT_PROMPT: &str = "boot> ";

/// What a boot without `--boot-flags` types at [`BOOT_PROMPT`].
pub(crate) const BOOT_LINE: &str = "boot\n";

/// The options of `smoke`, `smoke2` and `qemu` that are retired: boot(8) passes no command line
/// and loads no modules. The amd64 halves that wait for a step of N10 still name them
/// (`waiting.rs`): a boot that is skipped reads none of its options.
const RETIRED: &[&str] = &["--cmdline", "--init", "--ramdisk"];
const RETIRED_SWITCHES: &[&str] = &["--expect-ramdisk"];

/// The refusal of [`RETIRED`] and [`RETIRED_SWITCHES`] in `args`, if any is there.
fn retired_options(args: &[&str]) -> Option<String> {
    let named: Vec<&str> = RETIRED
        .iter()
        .filter(|o| optional_flag(args, o).is_some())
        .chain(RETIRED_SWITCHES.iter().filter(|o| args.contains(o)))
        .copied()
        .collect();
    (!named.is_empty()).then(|| {
        format!(
            "{}: retired; boot(8) passes only its flags \
             (--boot-flags), init is /sbin/init on the root (--root init), the root is the \
             image's partition a (--expect-root); N10.5 converts amd64's recipes",
            named.join(", ")
        )
    })
}

/// How a boot goes through efiboot: `--image tree|init` (a [`Shared`] image) or `--kernel K
/// --root ...` (a per-run image, [`image`], in the run directory).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EfiBoot {
    /// The image the VM attaches with `snapshot=on` (never written, but with [`EfiBoot::dump`]).
    pub image: PathBuf,
    /// What xtask types at every `boot> ` (`boot`, with `--boot-flags`' flags); `None` with
    /// `--boot-manual`, where the recipe's own sends type there.
    pub boot_line: Option<String>,
    /// `--gop WxH`: the screen's mode, chosen at the prompt before [`EfiBoot::boot_line`].
    pub gop: Option<(u32, u32)>,
    /// `--expect-root`: the root line's tail, `(<duid>.a) swap on`: the kernel found its root
    /// by the DUID efiboot passed.
    pub expect_root: Option<String>,
    /// `--boot-on virtio --selftest disk`: the checksum of the image's first blocks, as the kernel
    /// reads them through its own driver.
    pub expect_disk: Option<String>,
    /// `--dump`: the image is this run's alone and is written, and the crash dump in its partition
    /// `b` is checked once the boot has passed ([`crate::dumpcheck`]) against the megabytes of memory
    /// that the machine had, these.
    pub dump: Option<u32>,
}

/// What the kernel's `selftest=disk` says of the disk `image` is.
fn lead_line(image: &Path) -> Result<String> {
    let mut lead = Vec::new();
    fs::File::open(image)?
        .take(LEAD * SECTOR)
        .read_to_end(&mut lead)?;
    let sum = crate::varstore::crc32(&lead);
    Ok(format!("sd0's first {LEAD} blocks have crc32 {sum:08x}"))
}

/// The line typed at `boot> ` for `--boot-flags FLAGS` (boot(8)'s own `-a`, `-c`, `-d`,
/// `-s`: `boot -s`); plain `boot` without them.
fn boot_line(flags: Option<&str>) -> Result<String> {
    match flags {
        None => Ok(BOOT_LINE.to_string()),
        Some(f) => {
            let ok = f
                .strip_prefix('-')
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b"acds".contains(&b)));
            if !ok {
                return Err(format!(
                    "--boot-flags {f}: boot(8)'s flags, `-` and some of a, c, d, s"
                )
                .into());
            }
            Ok(format!("boot {f}\n"))
        }
    }
}

/// `--boot-on nvme|virtio`: the disk the image is on ([`boot::BootMedium`]); without it, a virtio
/// disk on arm64 and an AHCI one on amd64, where `virtio` makes it the kernel's `sd0`. EDK2 AArch64
/// has no AHCI driver, so no image of arm64's boots from AHCI: its smoke-ahci boots the virtio
/// image (`--image tree`) and its AHCI disk is a data disk, since the kernel's `boot -a` has no
/// `root device:` prompt to name an AHCI root at (setroot's RB_ASKNAME dialogue is unported, LZ's
/// gap, sys/kernel/dev/disk.rs).
fn boot_medium(arch: Arch, args: &[&str]) -> Result<boot::BootMedium> {
    match optional_flag(args, "--boot-on") {
        None => Ok(boot::BootMedium::Disk),
        Some("nvme") if optional_flag(args, "--nvme").is_none() => Ok(boot::BootMedium::Nvme),
        Some("nvme") => {
            Err("--boot-on nvme and --nvme FILE: the boot disk is the NVMe namespace".into())
        }
        Some("virtio") if arch == Arch::Amd64 => Ok(boot::BootMedium::Virtio),
        Some("virtio") => Err("--boot-on virtio: arm64's boot disk is one already".into()),
        Some(other) => Err(format!("--boot-on {other}: expected nvme or virtio").into()),
    }
}

/// The efiboot boot `args` ask for: `--image tree|init` or `--kernel K --root ...`; with `--root` the per-run image is made
/// here, at the run directory's `emibsd-<arch>.img`, once every other option has been
/// checked. Sets the boot medium (`--boot-on nvme`) and `snapshot=on` for the VMs this run
/// starts.
pub(crate) fn boot_args(root: &Path, arch: Arch, args: &[&str]) -> Result<EfiBoot> {
    if let Some(refusal) = retired_options(args) {
        return Err(refusal.into());
    }
    let shared = optional_flag(args, "--image");
    let root_spec = optional_flag(args, "--root");
    let boot_line = if args.contains(&"--boot-manual") {
        if optional_flag(args, "--boot-flags").is_some() {
            return Err(
                "--boot-manual and --boot-flags: the recipe types its own boot line".into(),
            );
        }
        None
    } else {
        Some(boot_line(optional_flag(args, "--boot-flags"))?)
    };
    let gop = optional_flag(args, "--gop").map(parse_gop).transpose()?;
    if gop.is_some() && (arch != Arch::Amd64 || boot_line.is_none()) {
        return Err(
            "--gop: a boot of --arch amd64, whose loader alone sets a mode, without --boot-manual"
                .into(),
        );
    }
    let medium = boot_medium(arch, args)?;
    let dump = dump_memory(args)?;
    if dump.is_some() && (arch != Arch::Amd64 || shared.is_some()) {
        return Err(
            "--dump: a boot of --arch amd64, whose kernel alone writes a crash dump, from an image \
             of its own (--kernel K --root ...)"
                .into(),
        );
    }
    if args.contains(&"--screen-console") && (arch != Arch::Amd64 || shared.is_some()) {
        return Err(
            "--screen-console: a boot of --arch amd64, whose loader alone chooses between the \
             screen and the serial port, from an image of its own (--kernel K --root ...)"
                .into(),
        );
    }
    let (image_path, duid) = match (shared, root_spec) {
        (Some(_), Some(_)) => return Err("--image and --root: one or the other".into()),
        (Some(name), None) => {
            let fixed: Vec<&str> = ["--kernel", "--duid", "--selftest", "--boot-die", "--owners"]
                .into_iter()
                .filter(|o| optional_flag(args, o).is_some())
                .collect();
            if !fixed.is_empty() {
                return Err(format!(
                    "--image {name}: a shared image is made by `just efiboot-images-{}`; {} \
                     go with --kernel K --root ...",
                    arch.name(),
                    fixed.join(", ")
                )
                .into());
            }
            let p = shared_path(root, arch, Shared::parse(name)?);
            if !p.is_file() {
                return Err(format!(
                    "{} does not exist; run `just efiboot-images-{}`",
                    p.display(),
                    arch.name()
                )
                .into());
            }
            (p, DUID)
        }
        (None, Some(_)) => {
            let spec = spec_from_args(root, arch, args)?;
            let out = boot::image_path(root, arch, None);
            image(root, &spec, &out)?;
            (out, spec.duid)
        }
        (None, None) => {
            return Err(format!(
                "a boot is an efiboot image's: --image tree|init (`just efiboot-images-{}`) \
                 or --kernel K --root bare|init|tree",
                arch.name()
            )
            .into());
        }
    };
    let expect_disk = (medium == boot::BootMedium::Virtio
        && optional_flag(args, "--selftest") == Some("disk"))
    .then(|| lead_line(&image_path))
    .transpose()?;
    boot::set_boot_medium(medium);
    boot::set_boot_snapshot(dump.is_none());
    Ok(EfiBoot {
        image: image_path,
        boot_line,
        gop,
        expect_root: args
            .contains(&"--expect-root")
            .then(|| format!("({}.a) swap on", duid_hex(duid))),
        expect_disk,
        dump,
    })
}

/// `--gop`'s `WxH`.
fn parse_gop(spec: &str) -> Result<(u32, u32)> {
    spec.split_once('x')
        .and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)))
        .ok_or_else(|| format!("--gop {spec:?}: expected WxH").into())
}

/// The modes that boot(8)'s `machine gop` lists in `answer`: each one's number and size
/// (`Mode 3: 800 x 600 (stride = 800)`).
fn gop_modes(answer: &str) -> Vec<(u32, (u32, u32))> {
    let mode = |line: &str| {
        let (n, rest) = line.trim().strip_prefix("Mode ")?.split_once(": ")?;
        let (w, rest) = rest.split_once(" x ")?;
        let (h, _) = rest.split_once(' ')?;
        Some((n.parse().ok()?, (w.parse().ok()?, h.parse().ok()?)))
    };
    answer.lines().filter_map(mode).collect()
}

/// How long a typed character may take to come back on the console before it is typed again
/// (scaled by [`boot::time_limit`]).
pub(crate) const ECHO_WAIT: Duration = Duration::from_secs(10);

/// Types the boot line once at each `boot> ` that appears on a serial transcript (the
/// prompt of every boot, a `--reboot`'s second one included). It keeps the offset where the
/// next prompt may start, so each poll scans only the bytes that arrived since the last one.
///
/// arm64's efiboot reads the firmware's console, and takes the line whole. amd64's reads the port
/// through the firmware's serial protocol once its console is com0, and the firmware's own console
/// reads the same port on a timer: of a line typed at once it may take all but the first character
/// (`boot> b`), and efiboot waits for the rest for ever. So there the line is typed as
/// `distrib.rs`'s `type_echoed` does: a character at a time, each one again when its echo does not
/// come back, and the Enter, which has no echo, again when nothing at all does.
#[derive(Clone, Debug)]
pub(crate) struct BootTypist {
    line: String,
    /// Where in the transcript the next prompt is looked for: past the last one answered,
    /// or where a prompt cut by the end of what had arrived may begin.
    from: usize,
    /// Whether a line is typed by its echo (amd64).
    echoed: bool,
    /// The character of the line that waits for its answer.
    typing: Option<Typing>,
    /// Where in the transcript the answer to the last line typed by its echo begins, until
    /// [`BootTypist::typed`] takes it.
    typed: Option<usize>,
    /// `--gop`.
    gop: Option<Gop>,
    /// Why there is nothing more to type.
    refused: Option<String>,
}

/// `--gop`'s mode, which takes two lines of its own before the boot line.
#[derive(Clone, Debug)]
struct Gop {
    /// The size asked for.
    size: (u32, u32),
    /// The boot line.
    boot: String,
    /// What the next prompt gets.
    next: GopLine,
}

/// A line of [`Gop`]'s.
#[derive(Clone, Copy, Debug)]
enum GopLine {
    /// `machine gop`, which lists the modes.
    List,
    /// `machine gop N`, N from the list, which begins here in the transcript.
    Set(usize),
    /// The boot line.
    Boot,
}

/// A character typed, and not yet answered.
#[derive(Clone, Copy, Debug)]
struct Typing {
    /// Its index in the line.
    at: usize,
    /// Where in the transcript its answer may begin.
    from: usize,
    /// When it was typed last.
    since: Instant,
}

impl BootTypist {
    pub(crate) fn new(arch: Arch, line: &str) -> BootTypist {
        BootTypist {
            line: line.to_string(),
            from: 0,
            echoed: arch == Arch::Amd64,
            typing: None,
            typed: None,
            gop: None,
            refused: None,
        }
    }

    /// The same typist, which first sets the screen's mode to the one of `size`, if that is asked.
    pub(crate) fn with_gop(mut self, size: Option<(u32, u32)>) -> BootTypist {
        self.gop = size.map(|size| Gop {
            size,
            boot: self.line.clone(),
            next: GopLine::List,
        });
        self
    }

    /// Why this boot cannot go on: the firmware has no mode of `--gop`'s size.
    pub(crate) fn refused(&self) -> Option<&str> {
        self.refused.as_deref()
    }

    /// With `--gop`, the line for the prompt that ends at `prompt` of `transcript`.
    fn take_gop_line(&mut self, transcript: &[u8], prompt: usize) {
        let Some(gop) = self.gop.as_mut() else {
            return;
        };
        (self.line, gop.next) = match gop.next {
            GopLine::List => ("machine gop\n".to_string(), GopLine::Set(prompt)),
            GopLine::Set(from) => {
                let answer = String::from_utf8_lossy(&transcript[from..prompt]).into_owned();
                let modes = gop_modes(&answer);
                let Some((n, _)) = modes.iter().find(|(_, size)| *size == gop.size) else {
                    let (w, h) = gop.size;
                    self.refused = Some(format!(
                        "--gop {w}x{h}: the firmware has no such mode; its modes: {modes:?}"
                    ));
                    return;
                };
                (format!("machine gop {n}\n"), GopLine::Boot)
            }
            // A `--reboot`'s next prompt starts again.
            GopLine::Boot => (gop.boot.clone(), GopLine::List),
        };
    }

    /// The typist of `line`, a recipe's `--send` after the trigger `after`, when that line has to be
    /// typed by its echo: at amd64's `boot> `. The prompt is the first one past `from`.
    pub(crate) fn of_send(arch: Arch, after: &str, line: &str, from: usize) -> Option<BootTypist> {
        (arch == Arch::Amd64 && after == BOOT_PROMPT).then(|| BootTypist {
            from,
            ..BootTypist::new(arch, line)
        })
    }

    /// Refuses `sends` that ask, at amd64's `boot> `, for something that is not a character: there a
    /// send is typed one by one ([`BootTypist::of_send`]), and would spell the placeholder.
    pub(crate) fn check_sends(arch: Arch, sends: &[(&str, &str)]) -> Result<()> {
        for &(after, text) in sends {
            if let Some(what) = crate::hwopts::placeholder(text)
                && BootTypist::of_send(arch, after, text, 0).is_some()
            {
                return Err(format!(
                    "--send {text:?}: no {what} at amd64's {BOOT_PROMPT:?}, where a send is typed \
                     by its echo"
                )
                .into());
            }
        }
        Ok(())
    }

    /// Whether a line has been typed by its echo and answered since the last call: where in the
    /// transcript the answer begins.
    pub(crate) fn typed(&mut self) -> Option<usize> {
        self.typed.take()
    }

    /// The line it types.
    pub(crate) fn line(&self) -> &str {
        &self.line
    }

    /// What is to be typed now, given `transcript` (the whole serial output so far) and the time:
    /// the line at a prompt not answered yet, one prompt per call, or the character of it whose
    /// turn it is. The text that ends with the line's Enter ends the line.
    pub(crate) fn poll(&mut self, transcript: &[u8], now: Instant) -> Option<String> {
        if let Some(t) = self.typing {
            return self.next_character(t, transcript, now);
        }
        let prompt = BOOT_PROMPT.as_bytes();
        let from = self.from.min(transcript.len());
        let Some(i) = transcript[from..]
            .windows(prompt.len())
            .position(|w| w == prompt)
        else {
            self.from = transcript.len().saturating_sub(prompt.len() - 1).max(from);
            return None;
        };
        self.from = from + i + prompt.len();
        self.take_gop_line(transcript, self.from);
        if self.refused.is_some() {
            None
        } else if self.echoed {
            self.type_character(0, transcript.len(), now)
        } else {
            Some(self.line.clone())
        }
    }

    /// The character after `t`'s, once `t`'s was answered; `t`'s again after [`ECHO_WAIT`].
    fn next_character(&mut self, t: Typing, transcript: &[u8], now: Instant) -> Option<String> {
        let c = self.line.as_bytes().get(t.at).copied()?;
        let new = transcript.get(t.from..).unwrap_or_default();
        let answered = if c == b'\n' {
            !new.is_empty()
        } else {
            new.contains(&c)
        };
        if answered && t.at + 1 == self.line.len() {
            self.typing = None;
            self.typed = Some(t.from);
            None
        } else if answered {
            self.type_character(t.at + 1, transcript.len(), now)
        } else if now.duration_since(t.since) >= boot::time_limit(ECHO_WAIT) {
            self.type_character(t.at, transcript.len(), now)
        } else {
            None
        }
    }

    fn type_character(&mut self, at: usize, from: usize, now: Instant) -> Option<String> {
        let c = self.line.as_bytes().get(at).copied()?;
        self.typing = Some(Typing {
            at,
            from,
            since: now,
        });
        Some(char::from(c).to_string())
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_fstab_names_the_duid_as_the_installer_writes_it() {
        // Only the root line is renamed; the others stay as they are.
        let fstab = "/dev/rd0a / ffs rw 1 1\n/dev/sd0a /mnt ffs rw,userquota,noauto 1 2\n";
        assert_eq!(
            root_fstab(fstab, DUID).unwrap(),
            "454649424f4f5430.a / ffs rw 1 1\n/dev/sd0a /mnt ffs rw,userquota,noauto 1 2\n"
        );
        assert_eq!(duid_hex(*b"NVMEROOT"), "4e564d45524f4f54");
        assert!(root_fstab("/dev/sd0a / ffs rw 1 1\n", DUID).is_err());
        assert!(root_fstab("/dev/sd0a /mnt ffs rw 1 2\n", DUID).is_err());
    }

    #[test]
    fn a_kernel_of_another_machine_is_refused() {
        let elf = |machine: u16| {
            let mut e = b"\x7fELF\x02\x01".to_vec();
            e.resize(64, 0);
            e[18..20].copy_from_slice(&machine.to_le_bytes());
            e
        };
        let (amd64, arm64) = (elf(62), elf(183));
        assert_eq!(check_kernel(&amd64, Arch::Amd64), Ok(()));
        assert_eq!(check_kernel(&arm64, Arch::Arm64), Ok(()));
        let no = |e: &[u8], a| check_kernel(e, a).unwrap_err();
        assert_eq!(
            no(&arm64, Arch::Amd64),
            "a kernel of arm64, and the image is amd64's"
        );
        assert_eq!(
            no(&amd64, Arch::Arm64),
            "a kernel of amd64, and the image is arm64's"
        );
        assert_eq!(
            no(&elf(3), Arch::Amd64),
            "a kernel of e_machine 3, and the image is amd64's"
        );
        assert_eq!(no(&amd64[..19], Arch::Amd64), "not an ELF file");
        assert_eq!(no(&[0; 64], Arch::Amd64), "not an ELF file");

        // The file's name goes before it, and nothing is written.
        let dir = std::env::temp_dir().join(format!("emibsd-kernel-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (from, to) = (dir.join("in"), dir.join("bsd"));
        fs::write(&from, &arm64).unwrap();
        let e = stage_kernel(&from, Arch::Amd64, &to).unwrap_err();
        assert!(e.to_string().starts_with(&from.display().to_string()));
        assert!(
            e.to_string()
                .ends_with("a kernel of arm64, and the image is amd64's")
        );
        assert!(!to.exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn root_spec_names_bare_init_and_tree() {
        let r = Path::new("/w");
        let a = Arch::Arm64;
        assert_eq!(parse_root(r, a, "bare", None).unwrap(), Root::Bare);
        assert_eq!(
            parse_root(r, a, "init=/x/init", None).unwrap(),
            Root::Init(PathBuf::from("/x/init"))
        );
        assert_eq!(
            parse_root(r, a, "tree", None).unwrap(),
            Root::Tree {
                dir: PathBuf::from("/w/target/userland/arm64/ramdisk-root"),
                owners: PathBuf::from("/w/target/userland/arm64/host/owners.txt"),
            }
        );
        assert_eq!(
            parse_root(r, a, "tree=/t", Some("/t.owners")).unwrap(),
            Root::Tree {
                dir: PathBuf::from("/t"),
                owners: PathBuf::from("/t.owners"),
            }
        );
        assert!(parse_root(r, a, "tree=/t", None).is_err());
        assert!(parse_root(r, a, "tree", Some("/o")).is_err());
        assert!(parse_root(r, a, "bare=/x", None).is_err());
        assert!(parse_root(r, a, "init=", None).is_err());
        assert!(parse_root(r, a, "ramdisk", None).is_err());
        assert_eq!(Shared::parse("tree").unwrap(), Shared::Tree);
        assert!(Shared::parse("bare").is_err());
        assert_eq!(
            shared_path(r, a, Shared::Init),
            PathBuf::from("/w/target/efiboot/arm64/emibsd-init.img")
        );
    }

    #[test]
    fn the_disk_holds_the_label_with_its_duid_and_both_partitions() {
        let ffs = vec![0xa5u8; 3 * SECTOR as usize];
        let esp = vec![0x5au8; (ESP_SECTORS * SECTOR) as usize];
        let disk = assemble(&ffs, &esp, 0, DUID);
        assert_eq!(disk.len() as u64, (ALIGN + ESP_SECTORS) * SECTOR);
        assert_eq!(&disk[510..512], &[0x55, 0xaa]);
        assert_eq!(disk[462 + 4], 0xef);
        let fs_at = (OPENBSD_START * SECTOR) as usize;
        assert_eq!(disk[fs_at], 0xa5);
        let label = (OPENBSD_START + 1) as usize * SECTOR as usize;
        assert_eq!(&disk[label + 64..label + 72], &DUID);
        assert_eq!(disk[(ALIGN * SECTOR) as usize], 0x5a);
        assert!(crate::dumpcheck::swap_of(&disk[label..label + 512]).is_none());

        // The same with a swap, which is past what is written.
        let with = assemble(&ffs, &esp, 4096, DUID);
        assert_eq!(with.len(), disk.len());
        let swap = crate::dumpcheck::swap_of(&with[label..label + 512]);
        assert_eq!(swap, Some((ALIGN + ESP_SECTORS, 4096)));
    }

    #[test]
    fn the_end_of_the_system_partition_stays_free() {
        let whole = (ESP_SECTORS * SECTOR) as usize;
        for arch in [Arch::Arm64, Arch::Amd64] {
            // One that fills half of it leaves the end alone; one whose last byte is there does not.
            let esp = make_esp(arch, &vec![0xa5; whole / 2]).unwrap();
            assert_eq!(esp.len(), whole);
            assert!(esp[whole - RAW_END..].iter().all(|&b| b == 0));
            let e = make_esp(arch, &vec![0xa5; whole - RAW_END]).unwrap_err();
            assert!(e.to_string().contains("raise ESP_SECTORS"), "{e}");
        }
    }

    #[test]
    fn a_dump_wants_room_for_the_memory() {
        assert_eq!(dump_memory(&["--memory", "1G"]).unwrap(), None);
        assert_eq!(dump_memory(&["--dump"]).unwrap(), Some(512));
        assert_eq!(
            dump_memory(&["--dump", "--memory", "4G"]).unwrap(),
            Some(4096)
        );
        assert_eq!(dump_swap(4096), 4097 * 2048);
        let r = Path::new("/nonexistent-root");
        for (arch, args) in [
            (Arch::Arm64, ["--dump", "--root", "init"]),
            (Arch::Amd64, ["--dump", "--image", "init"]),
        ] {
            let e = boot_args(r, arch, &args).unwrap_err().to_string();
            assert!(e.contains("--dump"), "{e}");
        }
    }

    #[test]
    fn the_efi_system_partition_is_found_in_an_mbr_and_in_a_gpt() {
        let ffs = vec![0u8; SECTOR as usize];
        let esp = vec![0u8; (ESP_SECTORS * SECTOR) as usize];
        let mbr = assemble(&ffs, &esp, 0, DUID);
        assert_eq!(find_esp(&mbr[..34 * 512]), Some((ALIGN, ESP_SECTORS)));

        // The table of an installed OpenBSD/amd64: a protective MBR, then the GPT.
        let mut gpt = vec![0u8; 34 * 512];
        gpt[446 + 4] = 0xee;
        gpt[510..512].copy_from_slice(&[0x55, 0xaa]);
        gpt[512..520].copy_from_slice(b"EFI PART");
        gpt[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        gpt[512 + 80..512 + 84].copy_from_slice(&128u32.to_le_bytes());
        gpt[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        assert_eq!(find_esp(&gpt), None);
        let e = 1024 + 128;
        gpt[e..e + 16].copy_from_slice(&[
            0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e,
            0xc9, 0x3b,
        ]);
        gpt[e + 32..e + 40].copy_from_slice(&64u64.to_le_bytes());
        gpt[e + 40..e + 48].copy_from_slice(&532_543u64.to_le_bytes());
        assert_eq!(find_esp(&gpt), Some((64, 532_480)));
        // A table that points outside what was read, and no table at all.
        gpt[512 + 72..512 + 80].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(find_esp(&gpt), None);
        assert_eq!(find_esp(&[0u8; 512]), None);
    }

    #[test]
    fn a_loader_replaces_the_one_of_the_same_name_and_nothing_else() {
        let dir = std::env::temp_dir().join(format!("emibsd-loader-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        // The PE signatures and a SizeOfImage that `check_pe` reads.
        let pe = |len: usize, fill: u8| {
            let mut b = vec![fill; len];
            b[..2].copy_from_slice(b"MZ");
            b[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
            b[0x40..0x44].copy_from_slice(b"PE\0\0");
            b[0x58..0x5a].copy_from_slice(&0x20bu16.to_le_bytes());
            b[0x58 + 56..0x58 + 60].copy_from_slice(&(len as u32).to_le_bytes());
            b
        };
        let ffs = vec![0xa5u8; 3 * SECTOR as usize];
        let old = make_esp(Arch::Amd64, &pe(9000, 1)).unwrap();
        let disk = dir.join("disk.img");
        fs::write(&disk, assemble(&ffs, &old, 0, DUID)).unwrap();
        let efi = dir.join("new.efi");
        fs::write(&efi, pe(5000, 2)).unwrap();
        replace_loader(&disk, Arch::Amd64, &efi).unwrap();
        let after = fs::read(&disk).unwrap();
        let esp_at = (ALIGN * SECTOR) as usize;
        assert_eq!(after[..esp_at], assemble(&ffs, &old, 0, DUID)[..esp_at]);
        let fat = fatfs::FileSystem::new(
            Cursor::new(after[esp_at..].to_vec()),
            fatfs::FsOptions::new(),
        )
        .unwrap();
        let mut got = Vec::new();
        fat.root_dir()
            .open_file("EFI/BOOT/BOOTX64.EFI")
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert_eq!(got, pe(5000, 2));
        // A disk without that file is refused.
        assert!(replace_loader(&disk, Arch::Arm64, &efi).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn amd64s_boot_conf_moves_the_console_to_the_serial_port_first() {
        assert!(boot_conf(Arch::Amd64, false).starts_with("set tty com0\n"));
        assert!(!boot_conf(Arch::Arm64, false).contains("com0"));
        for a in [Arch::Amd64, Arch::Arm64] {
            assert!(boot_conf(a, false).ends_with("set timeout 0\necho efiboot: boot.conf read\n"));
        }
    }

    #[test]
    fn a_screen_console_has_no_serial_line_in_boot_conf_and_its_getty_on_the_screen() {
        assert!(!boot_conf(Arch::Amd64, true).contains("set tty"));
        let ttys = "console\tx\toff secure\ntty00\tx\ton secure\n";
        assert_eq!(
            screen_ttys(ttys).unwrap(),
            "console\tx\toff secure\nttyC0\tx\ton secure\n"
        );
        assert!(screen_ttys("console\tx\n").is_err());
        let refused = |arch, args: &[&str]| {
            boot_args(Path::new("/nonexistent"), arch, args)
                .unwrap_err()
                .to_string()
        };
        assert!(
            refused(Arch::Amd64, &["--image", "tree", "--screen-console"])
                .contains("an image of its own")
        );
        assert!(
            refused(Arch::Arm64, &["--root", "tree", "--screen-console"]).contains("--arch amd64")
        );
        assert!(refused(Arch::Arm64, &["--root", "tree", "--gop", "800x600"]).contains("--gop"));
        assert!(
            refused(
                Arch::Amd64,
                &["--root", "tree", "--boot-manual", "--gop", "800x600"]
            )
            .contains("without --boot-manual")
        );
    }

    #[test]
    fn the_boot_line_is_boot_with_boot8s_own_flags() {
        assert_eq!(boot_line(None).unwrap(), "boot\n");
        assert_eq!(boot_line(Some("-s")).unwrap(), "boot -s\n");
        assert_eq!(boot_line(Some("-ds")).unwrap(), "boot -ds\n");
        assert_eq!(boot_line(Some("-c")).unwrap(), "boot -c\n");
        for bad in ["s", "-", "-x", "-s selftest=fb", "/bsd"] {
            assert!(boot_line(Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_typist_answers_each_prompt_once() {
        let mut typist = BootTypist::new(Arch::Arm64, "boot -s\n");
        let now = Instant::now();
        struct Whole<'a>(&'a mut BootTypist, Instant);
        impl Whole<'_> {
            fn line(&self) -> &str {
                self.0.line()
            }
            /// Whether the line is typed, whole.
            fn poll(&mut self, serial: &[u8]) -> bool {
                let text = self.0.poll(serial, self.1);
                assert!(text.is_none() || text.as_deref() == Some(self.0.line()));
                text.is_some()
            }
        }
        let mut t = Whole(&mut typist, now);
        assert_eq!(t.line(), "boot -s\n");
        let mut serial: Vec<u8> =
            b">> EmiBSD/arm64 BOOTAA64 1.26\nefiboot: boot.conf read\nbo".to_vec();
        assert!(!t.poll(&serial));
        // The prompt completes in the next bytes.
        serial.extend_from_slice(b"ot> ");
        assert!(t.poll(&serial));
        assert!(!t.poll(&serial));
        serial.extend_from_slice(b"boot -s\nbooting sd0a:/bsd\n");
        assert!(!t.poll(&serial));
        // A `--reboot`: the firmware, efiboot and its prompt again; and two prompts at once
        // are answered one per poll.
        serial.extend_from_slice(b">> EmiBSD/arm64 BOOTAA64 1.26\nboot> boot\nboot> ");
        assert!(t.poll(&serial));
        assert!(t.poll(&serial));
        assert!(!t.poll(&serial));
    }

    /// amd64: a character waits for the echo of the one before, one that was lost is typed again,
    /// and so is the Enter, but only while efiboot says nothing.
    #[test]
    fn the_typist_types_by_the_echo_on_amd64() {
        let mut t = BootTypist::new(Arch::Amd64, "boot\n");
        let start = Instant::now();
        let late = boot::time_limit(ECHO_WAIT);
        let mut serial = b"efiboot: boot.conf read\r\n".to_vec();
        assert_eq!(t.poll(&serial, start), None);
        serial.extend_from_slice(b"boot> ");
        // The prompt's own letters are no echo.
        assert_eq!(t.poll(&serial, start).as_deref(), Some("b"));
        assert_eq!(t.poll(&serial, start), None);
        serial.push(b'b');
        assert_eq!(t.poll(&serial, start).as_deref(), Some("o"));
        // Lost: nothing until its time is over, then the same one.
        assert_eq!(t.poll(&serial, start + late / 2), None);
        assert_eq!(t.poll(&serial, start + late).as_deref(), Some("o"));
        assert_eq!(t.poll(&serial, start + late), None);
        serial.push(b'o');
        assert_eq!(t.poll(&serial, start + late).as_deref(), Some("o"));
        serial.push(b'o');
        assert_eq!(t.poll(&serial, start + late).as_deref(), Some("t"));
        serial.push(b't');
        assert_eq!(t.poll(&serial, start + late).as_deref(), Some("\n"));
        assert_eq!(t.poll(&serial, start + late), None);
        assert_eq!(t.poll(&serial, start + late * 2).as_deref(), Some("\n"));
        serial.extend_from_slice(b"\r\nbooting hd0a:/bsd: ");
        assert_eq!(t.poll(&serial, start + late * 9), None);
        assert_eq!(t.poll(&serial, start + late * 9), None);
        // The next prompt, a reboot's.
        serial.extend_from_slice(b"boot> ");
        assert_eq!(t.poll(&serial, start + late * 9).as_deref(), Some("b"));
    }

    #[test]
    fn a_mode_is_chosen_by_its_size() {
        assert_eq!(parse_gop("800x600").unwrap(), (800, 600));
        for bad in ["800", "800x", "x600", "ax1", ""] {
            assert!(parse_gop(bad).is_err(), "{bad:?}");
        }
        let now = Instant::now();
        // A loader that echoes what it is sent and lists its modes; the line of each Enter.
        let boot = |size| {
            let mut t = BootTypist::new(Arch::Amd64, "boot\n").with_gop(Some(size));
            let mut serial = b"boot> ".to_vec();
            let (mut lines, mut line) = (Vec::new(), String::new());
            while lines.last().is_none_or(|l| l != "boot") && t.refused().is_none() {
                match t.poll(&serial, now).as_deref() {
                    Some("\n") => {
                        let answer = match line.as_str() {
                            "machine gop" => {
                                "Mode 0: 1280 x 800 (stride = 1280)\r\n\
                                 Mode 7: 800 x 600 (stride = 832)\r\n\r\nCurrent Mode = 0\r\n"
                            }
                            "boot" => "booting hd0a:/bsd\r\n",
                            _ => "Current Mode = 7\r\n",
                        };
                        serial.extend(format!("\r\n{answer}boot> ").bytes());
                        lines.push(std::mem::take(&mut line));
                    }
                    Some(c) => {
                        line.push_str(c);
                        serial.extend(c.bytes());
                    }
                    None => {}
                }
            }
            (lines, t.refused().map(str::to_string))
        };
        assert_eq!(
            boot((800, 600)),
            (
                ["machine gop", "machine gop 7", "boot"]
                    .map(String::from)
                    .to_vec(),
                None
            )
        );
        let (lines, refused) = boot((1024, 768));
        assert_eq!(lines, ["machine gop"]);
        let refused = refused.unwrap();
        assert!(refused.contains("--gop 1024x768") && refused.contains("(7, (800, 600))"));
    }

    /// A recipe's lines at amd64's prompt: each at the prompt after the answer to the one before.
    #[test]
    fn a_send_at_amd64_s_prompt_is_typed_by_its_echo() {
        let of = BootTypist::of_send;
        assert!(of(Arch::Arm64, "boot> ", "ls /\n", 0).is_none());
        assert!(of(Arch::Amd64, "login:", "root\n", 0).is_none());
        let now = Instant::now();
        // A loader that echoes what it is sent and answers an Enter with a line and a prompt.
        let mut serial = b">> EmiBSD/amd64 BOOTX64\r\nboot> ".to_vec();
        let mut from = 0;
        for (line, answer) in [("ls /\n", "bsd"), ("boot\n", "booting")] {
            let mut t = of(Arch::Amd64, "boot> ", line, from).unwrap();
            let mut sent = String::new();
            from = loop {
                if let Some(c) = t.poll(&serial, now) {
                    assert_eq!(c.len(), 1);
                    sent.push_str(&c);
                    match c.as_str() {
                        "\n" => serial.extend(format!("\r\n{answer}\r\nboot> ").bytes()),
                        c => serial.extend(c.bytes()),
                    }
                }
                if let Some(at) = t.typed() {
                    break at;
                }
                assert!(sent.len() <= line.len());
            };
            assert_eq!(sent, line);
            assert!(t.typed().is_none());
            // The next trigger is looked for in the answer, whole.
            assert_eq!(
                serial[from..],
                *format!("\r\n{answer}\r\nboot> ").as_bytes()
            );
        }
    }

    #[test]
    fn a_send_at_amd64_s_prompt_has_no_placeholder() {
        let check =
            |arch, after, text| BootTypist::check_sends(arch, &[("# ", "ls\n"), (after, text)]);
        for text in ["{break}", "{nmi}", "echo {host-ms}\n"] {
            let e = check(Arch::Amd64, "boot> ", text).unwrap_err().to_string();
            let what = text.trim_start_matches("echo ").trim_end();
            assert!(e.contains(&format!("no {what} at amd64's")), "{e}");
            // Elsewhere, and at arm64's prompt, they are sent as ever.
            check(Arch::Amd64, "# ", text).unwrap();
            check(Arch::Arm64, "boot> ", text).unwrap();
        }
        check(Arch::Amd64, "boot> ", "boot -s\n").unwrap();
    }

    #[test]
    fn boot_args_want_an_efiboot_image() {
        let r = Path::new("/nonexistent-root");
        let a = Arch::Arm64;
        let err = |args: &[&str]| boot_args(r, a, args).unwrap_err().to_string();
        // No image named: every boot is an efiboot image's.
        assert!(err(&["--arch", "arm64"]).contains("--image tree|init"));
        assert!(err(&["--kernel", "k"]).contains("--root bare|init|tree"));
        assert!(err(&["--boot-flags", "-s"]).contains("--image tree|init"));
        assert!(err(&["--expect-root"]).contains("--image tree|init"));
        // The retired options, alone or beside an efiboot boot's, are refused first, naming
        // each of them and the step that converts the recipes.
        for args in [
            &["--kernel", "k", "--cmdline", "-s"][..],
            &["--image", "tree", "--cmdline", "-s"],
            &[
                "--root",
                "tree",
                "--kernel",
                "k",
                "--cmdline",
                "selftest=clock",
            ],
        ] {
            let e = err(args);
            assert!(e.contains("--cmdline: retired"), "{e}");
            assert!(e.contains("N10.5"), "{e}");
        }
        assert!(err(&["--image", "tree", "--expect-ramdisk"]).contains("--expect-ramdisk"));
        assert!(err(&["--root", "tree", "--init", "none"]).contains("--init"));
        assert!(err(&["--kernel", "k", "--ramdisk", "none"]).contains("--ramdisk"));
        assert!(
            err(&["--init", "i", "--ramdisk", "r", "--expect-ramdisk"])
                .contains("--init, --ramdisk, --expect-ramdisk: retired")
        );
        // amd64's boot is an efiboot image's too, with its own shared images.
        let amd64 = |args: &[&str]| boot_args(r, Arch::Amd64, args).unwrap_err().to_string();
        assert!(amd64(&["--kernel", "k", "--ramdisk", "none"]).contains("--ramdisk: retired"));
        assert!(amd64(&["--image", "tree"]).contains("efiboot-images-amd64"));
        assert!(err(&["--image", "tree", "--root", "tree"]).contains("one or the other"));
        assert!(err(&["--image", "tree", "--kernel", "k"]).contains("--kernel"));
        assert!(err(&["--image", "bare"]).contains("shared images"));
        assert!(err(&["--image", "tree"]).contains("efiboot-images-arm64"));
        // Checked before a per-run image is made (no --kernel needed to see them).
        assert!(err(&["--root", "tree", "--boot-flags", "s"]).contains("--boot-flags"));
        assert!(err(&["--root", "tree", "--boot-on", "ahci"]).contains("expected nvme"));
        assert!(err(&["--root", "tree", "--boot-on", "nvme", "--nvme", "x.img"]).contains("NVMe"));
        let virtio = |arch| boot_medium(arch, &["--boot-on", "virtio"]);
        assert_eq!(virtio(Arch::Amd64).unwrap(), boot::BootMedium::Virtio);
        assert!(virtio(Arch::Arm64).is_err());
        assert!(
            err(&["--root", "tree", "--boot-manual", "--boot-flags", "-s"])
                .contains("--boot-manual")
        );
        assert!(err(&["--root", "tree"]).contains("--kernel"));
        assert!(boot_args(r, Arch::Amd64, &["--image", "tree"]).is_err());
    }

    #[test]
    fn the_preset_is_written_once_into_an_empty_slot() {
        let mut k = vec![0u8; 256];
        k[100..116].copy_from_slice(&PRESET_MAGIC);
        write_preset(&mut k, &["mpstress"]).unwrap();
        assert_eq!(&k[116..133], b"selftest=mpstress");
        assert!(k[133..164].iter().all(|&b| b == 0));
        // Its slot is no longer empty.
        assert!(
            write_preset(&mut k, &["trap"])
                .unwrap_err()
                .contains("not empty")
        );
        // No magic: a kernel without feature qemu.
        assert!(
            write_preset(&mut [0u8; 256], &["trap"])
                .unwrap_err()
                .contains("0 copies")
        );
        // Two magics.
        let mut two = vec![0u8; 256];
        two[0..16].copy_from_slice(&PRESET_MAGIC);
        two[128..144].copy_from_slice(&PRESET_MAGIC);
        assert!(
            write_preset(&mut two, &["trap"])
                .unwrap_err()
                .contains("2 copies")
        );
        // A slot cut by the file's end.
        let mut short = vec![0u8; 40];
        short[8..24].copy_from_slice(&PRESET_MAGIC);
        assert!(write_preset(&mut short, &["trap"]).is_err());
        // Words.
        let mut k = vec![0u8; 256];
        k[0..16].copy_from_slice(&PRESET_MAGIC);
        for bad in ["", "Trap", "trap fb", "-s", &"x".repeat(40)] {
            assert!(write_preset(&mut k, &[bad]).is_err(), "{bad}");
        }
        let mut two = k.clone();
        write_preset(&mut k, &["x".repeat(39)]).unwrap();
        write_preset(&mut two, &["dump", "acpilock"]).unwrap();
        assert_eq!(&two[16..50], b"selftest=dump selftest=acpilock\0\0\0");
    }

    #[test]
    fn the_preset_magic_is_the_kernels() {
        let selftest =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sys/kernel/selftest/mod.rs");
        let text = fs::read_to_string(&selftest).unwrap();
        assert!(text.contains("const PRESET_MAGIC: [u8; 16] = *b\"EMIBSD-SELFTEST\\0\";"));
        assert!(text.contains(&format!("const PRESET_SLOT: usize = {PRESET_SLOT};")));
        assert_eq!(PRESET_MAGIC, *b"EMIBSD-SELFTEST\0");
    }

    #[test]
    fn the_zone_to_die_in_is_one_mark() {
        let mut k = vec![0u8; 64];
        k[8..24].copy_from_slice(&DIE_MAGIC);
        write_die(&mut k, 'd').unwrap();
        assert_eq!(k[24], b'd');
        assert!(k[25..].iter().all(|&b| b == 0));
        assert!(write_die(&mut k, '1').unwrap_err().contains("not empty"));
        assert!(
            write_die(&mut [0u8; 64], '1')
                .unwrap_err()
                .contains("0 copies")
        );
        for m in DIE_MARKS.chars() {
            assert_eq!(parse_die(&m.to_string()), Ok(m));
        }
        for bad in ["", "9", "f", "12", "\u{e9}"] {
            assert!(parse_die(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_zones_are_the_kernels() {
        let hal = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sys/hal");
        let boot = fs::read_to_string(hal.join("boot.rs")).unwrap();
        assert!(boot.contains("const DIE_MAGIC: [u8; 16] = *b\"EMIBSD-BOOTDIE\\0\\0\";"));
        assert_eq!(DIE_MAGIC, *b"EMIBSD-BOOTDIE\0\0");
        for m in DIE_MARKS[8..].chars() {
            assert!(boot.contains(&format!(" = b'{m}',")), "{m}");
        }
        assert_eq!(
            boot.matches(" = b'").count(),
            DIE_MARKS[8..].len(),
            "a zone of boot.rs that --boot-die does not name"
        );
    }

    #[test]
    fn pe_check_wants_signatures_and_a_whole_image() {
        let mut img = vec![0u8; 0x200];
        img[..2].copy_from_slice(b"MZ");
        img[0x3c] = 0x40;
        img[0x40..0x44].copy_from_slice(b"PE\0\0");
        img[0x58..0x5a].copy_from_slice(&[0x0b, 0x02]);
        img[0x58 + 56..0x58 + 60].copy_from_slice(&0x200u32.to_le_bytes());
        assert_eq!(check_pe(&img), Ok(()));
        img[0x58 + 56..0x58 + 60].copy_from_slice(&0x100u32.to_le_bytes());
        assert!(check_pe(&img).is_err());
        img[0] = b'X';
        assert!(check_pe(&img).is_err());
    }
}
/* </TESTS> */
