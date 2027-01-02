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
//! QEMU: `xtask qemu`, `xtask smoke`.
//!
//! The boot image is an efiboot disk (`efiboot.rs`: an OpenBSD partition with `/bsd` and the
//! root, an EFI system partition with `BOOT{X64,AA64}.EFI`): a shared image of `just
//! efiboot-images-<arch>` or one made for the run. QEMU boots it with EDK2 firmware, efiboot
//! loads `/bsd` (there is no other boot loader); the
//! kernel's serial console is on stdio and, under feature `qemu`, the kernel ends the emulator
//! with a status `smoke` checks.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::Result;

/// A kernel architecture, as `--arch` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    /// x86-64, QEMU `q35`.
    Amd64,
    /// AArch64, QEMU `virt`.
    Arm64,
}

impl Arch {
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "amd64" => Ok(Arch::Amd64),
            "arm64" => Ok(Arch::Arm64),
            other => Err(format!("unknown arch `{other}`; expected amd64 or arm64").into()),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Arch::Amd64 => "amd64",
            Arch::Arm64 => "arm64",
        }
    }

    /// The Rust target triple the kernel is built for.
    pub fn target(self) -> &'static str {
        match self {
            Arch::Amd64 => "x86_64-emibsd-none-softfloat",
            Arch::Arm64 => "aarch64-emibsd-none-softfloat",
        }
    }

    pub(crate) fn qemu(self) -> &'static str {
        match self {
            Arch::Amd64 => "qemu-system-x86_64",
            Arch::Arm64 => "qemu-system-aarch64",
        }
    }

    pub(crate) fn edk2_code(self) -> &'static str {
        match self {
            Arch::Amd64 => "edk2-x86_64-code.fd",
            Arch::Arm64 => "edk2-aarch64-code.fd",
        }
    }

    /// Makes `to` an empty variable store for this machine's EDK2, for one VM to write. arm64's
    /// is a copy of QEMU's template: QEMU 11 ships it as `edk2-aarch64-vars.fd` and no longer as
    /// `edk2-arm-vars.fd`, the name QEMU 10 and older used for it (same 64 MiB template).
    /// amd64's template (`edk2-i386-vars.fd`) is not in QEMU 11, so xtask writes the store
    /// itself (`varstore.rs`).
    pub(crate) fn new_vars(self, to: &Path) -> Result<()> {
        let made = match self {
            Arch::Amd64 => fs::write(to, crate::varstore::empty_amd64()),
            Arch::Arm64 => {
                let from = edk2_first(&["edk2-arm-vars.fd", "edk2-aarch64-vars.fd"])?;
                fs::copy(from, to).map(|_| ())
            }
        };
        made.map_err(|e| format!("{}: {e}", to.display()).into())
    }
}

/// The environment variable that names the architectures built, booted and measured
/// (decision 44, 2026-10-18): a comma-separated list of `amd64` and `arm64`, `arm64` when
/// unset or empty. The justfile reads the same variable; N10 sets `amd64,arm64` again.
pub const ARCHS_ENV: &str = "EMIBSD_ARCHS";

/// The line a skipped boot logs (after the arch and before the reason); `smoke-all` counts
/// it in each recipe's log.
pub const SKIPPED_LINE: &str = "SKIPPED (decision 44)";

/// The architectures of a list as [`ARCHS_ENV`] spells it: `None` or empty is `[Arm64]`;
/// names are trimmed, duplicates collapse, the order is the one written; an unknown name is
/// an error that names it.
pub fn parse_archs(value: Option<&str>) -> Result<Vec<Arch>> {
    let value = value.map(str::trim).unwrap_or("");
    if value.is_empty() {
        return Ok(vec![Arch::Arm64]);
    }
    let mut arches = Vec::new();
    for name in value.split(',') {
        let arch = Arch::parse(name.trim()).map_err(|e| format!("{ARCHS_ENV}={value}: {e}"))?;
        if !arches.contains(&arch) {
            arches.push(arch);
        }
    }
    Ok(arches)
}

/// The architectures enabled by `$EMIBSD_ARCHS` (see [`parse_archs`]).
pub fn enabled_arches() -> Result<Vec<Arch>> {
    parse_archs(std::env::var(ARCHS_ENV).ok().as_deref())
}

/// Whether `arch` is enabled by `$EMIBSD_ARCHS`.
pub fn arch_enabled(arch: Arch) -> Result<bool> {
    Ok(enabled_arches()?.contains(&arch))
}

/// When `arch` is disabled, prints the one line `<who>: <arch> SKIPPED (decision 44):
/// EMIBSD_ARCHS=<value or "unset">` and returns true: the caller runs nothing.
pub fn skip_disabled(who: &str, arch: Arch) -> Result<bool> {
    if arch_enabled(arch)? {
        return Ok(false);
    }
    let value = std::env::var(ARCHS_ENV).unwrap_or_default();
    let shown = if value.trim().is_empty() {
        "unset"
    } else {
        value.as_str()
    };
    println!("{who}: {} {SKIPPED_LINE}: {ARCHS_ENV}={shown}", arch.name());
    Ok(true)
}

/// Exit status QEMU reports when the kernel leaves with `ExitStatus::Success`
/// (`hal::cpu::qemu`).
pub const QEMU_SUCCESS_STATUS: i32 = 33;
/// Longest a smoke boot may take, EDK2 and efiboot included, under TCG.
pub(crate) const SMOKE_TIMEOUT: Duration = Duration::from_secs(180);

/// The environment variable that multiplies every smoke and smoke2 time limit (see
/// [`time_limit`]).
pub(crate) const TIMEOUT_SCALE_ENV: &str = "EMIBSD_TIMEOUT_SCALE";

/// A smoke or smoke2 time limit (the default [`SMOKE_TIMEOUT`] or a recipe's `--timeout`)
/// multiplied by `$EMIBSD_TIMEOUT_SCALE`, a whole number from 1 (the default) to 10.
/// `smoke-all` sets it when recipes run side by side: their VMs share the host's cores, so a
/// boot that takes 60 s alone may take two or three times that, and the limits exist to catch
/// hangs, not slowness. No expectation changes with it.
pub(crate) fn time_limit(base: Duration) -> Duration {
    base * timeout_scale(std::env::var(TIMEOUT_SCALE_ENV).ok().as_deref())
}

/// How often a waiting boot says it is still running ([`Heartbeat`]).
pub(crate) const HEARTBEAT: Duration = Duration::from_secs(60);

/// One line every [`HEARTBEAT`] while a boot waits for QEMU, which otherwise prints nothing
/// until it ends (a boot may take its limit times `$EMIBSD_TIMEOUT_SCALE`, minutes). So a
/// run's log grows for as long as xtask itself is alive, and `smoke-all`'s watchdog can take a
/// log that stays still for ten minutes as a hung recipe (`smokeall.rs`).
pub(crate) struct Heartbeat {
    started: Instant,
    next: Duration,
}

impl Heartbeat {
    pub(crate) fn new() -> Heartbeat {
        Heartbeat {
            started: Instant::now(),
            next: HEARTBEAT,
        }
    }

    /// Prints `xtask: NAME: still running after Ns, B serial bytes` when one is due.
    pub(crate) fn tick(&mut self, name: &str, serial_bytes: usize) {
        if let Some(line) = self.due(self.started.elapsed(), name, serial_bytes) {
            println!("{line}");
        }
    }

    /// The line due at `elapsed`, if any; the next one is due a whole [`HEARTBEAT`] later.
    fn due(&mut self, elapsed: Duration, name: &str, serial_bytes: usize) -> Option<String> {
        if elapsed < self.next {
            return None;
        }
        while self.next <= elapsed {
            self.next += HEARTBEAT;
        }
        Some(format!(
            "xtask: {name}: still running after {}s, {serial_bytes} serial bytes",
            elapsed.as_secs()
        ))
    }
}

/// The factor of [`time_limit`], from the variable's value; anything not in 1..=10 is 1.
fn timeout_scale(value: Option<&str>) -> u32 {
    value
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|n| (1..=10).contains(n))
        .unwrap_or(1)
}

/// The environment variable naming a run's directory (see [`run_dir`]).
pub(crate) const RUN_DIR_ENV: &str = "EMIBSD_RUN_DIR";

/// Where a run keeps the files it writes for its VMs: boot images, EDK2 variable stores and
/// persistent disks. `target/` by default; `$EMIBSD_RUN_DIR` (relative to the workspace root,
/// or absolute) otherwise, which `smoke-all` sets to `target/smoke/<recipe>` so that recipes
/// running at the same time never share a writable file (QEMU's image locking refuses a
/// second writer, and a disk one recipe formats must not surprise another).
pub(crate) fn run_dir(root: &Path) -> PathBuf {
    match std::env::var_os(RUN_DIR_ENV) {
        Some(dir) if !dir.is_empty() => root.join(dir),
        _ => root.join("target"),
    }
}

/// The boot image's path. `tag` names one VM of a two-VM run (`smoke2`): `emibsd-<arch>-<tag>.img`,
/// so concurrent QEMUs never share a writable disk. Like every per-run file it lives in
/// [`run_dir`].
pub(crate) fn image_path(root: &Path, arch: Arch, tag: Option<&str>) -> PathBuf {
    run_dir(root).join(format!("emibsd-{}{}.img", arch.name(), dash(tag)))
}

/// The memory of every EmiBSD VM ([`qemu_command`]), and of the OpenBSD VMs `bench` boots
/// beside them (`diffopenbsd::Boot::Bench`), so both systems run on the same machine.
pub(crate) const VM_MEMORY: &str = "512M";

/// Size of the persistent disk: 64 MiB, sparse.
pub(crate) const DISK_SIZE: u64 = 64 * 1024 * 1024;

/// The persistent disk's path: `disk-<arch>.img`, or `disk-<arch>-<tag>.img` for a `smoke2` VM.
/// Unlike the boot image it is never rebuilt, so what a guest wrote survives across boots.
pub(crate) fn disk_path(root: &Path, arch: Arch, tag: Option<&str>) -> PathBuf {
    run_dir(root).join(format!("disk-{}{}.img", arch.name(), dash(tag)))
}

/// The most persistent disks a VM can have (`--disks`, M10f's softraid smokes).
pub(crate) const MAX_DISKS: usize = 4;

/// The most processors a VM can have (`--smp`, M11): `q35` and `virt`'s GICv2 take eight.
pub(crate) const MAX_SMP: u32 = 8;

/// `--smp N` for every VM this run starts (set once by `main`, read by [`qemu_command`]).
static SMP: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

static MEMORY: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Records `--memory SIZE` (QEMU's `-m`); `None` leaves [`VM_MEMORY`].
pub(crate) fn set_memory(size: Option<String>) {
    if let Some(s) = size {
        let _ = MEMORY.set(s);
    }
}

/// The guest memory of this run: `--memory SIZE`, else [`VM_MEMORY`].
pub(crate) fn memory() -> &'static str {
    MEMORY.get().map_or(VM_MEMORY, String::as_str)
}

/// `--accel hvf` (qemu, smoke): the arm64 guest under Hypervisor.framework instead of TCG
/// (set once by `main`), for a VM that builds inside EmiBSD and for a check on the host's own
/// CPU features (PAN3/EPAN, BTI); no recipe of `smokes` uses it, so the smokes keep testing
/// under TCG.
static ACCEL_HVF: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Records `--accel hvf`.
pub(crate) fn set_accel_hvf(on: bool) {
    let _ = ACCEL_HVF.set(on);
}

/// Whether this run's arm64 VMs run under hvf.
pub(crate) fn accel_hvf() -> bool {
    ACCEL_HVF.get().copied().unwrap_or(false)
}

/// Records `--smp N`; `None` leaves QEMU's default of one processor.
pub(crate) fn set_smp(n: Option<u32>) {
    if let Some(n) = n {
        let _ = SMP.set(n);
    }
}

/// The `--smp N` of this run, if one was given.
pub(crate) fn smp() -> Option<u32> {
    SMP.get().copied()
}

/// What the boot image is to the VM ([`qemu_command`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BootMedium {
    /// A hard disk: AHCI's first port on amd64 `q35`, a virtio disk on arm64 (every smoke).
    Disk,
    /// A USB stick (`usb-storage`) on a `qemu-xhci` of its own, as `install80.img` is used
    /// (M16g, `distrib.rs`). QEMU writes go to a temporary overlay (`snapshot=on`): the
    /// image is the release's and stays as made.
    UsbStick,
    /// A CD-ROM (`ide-cd`, read-only) on AHCI's first port, as `cd80.iso` is used (M16g,
    /// amd64 only).
    Cdrom,
    /// An NVMe namespace on the PCI bus (`--boot-on nvme`, an efiboot image): EDK2 hands efiboot
    /// that disk, and the kernel's root is on it (smoke-nvme's case). No medium of arm64's is
    /// AHCI: EDK2 AArch64 maps no `ich9-ahci` disk (S0's probe 4).
    Nvme,
    /// A `virtio-blk-pci` on amd64's PCI bus (`--boot-on virtio`), after the NIC and before the
    /// persistent disks: the kernel's `sd0`, with its root, as real OpenBSD's in `diff-openbsd`.
    Virtio,
}

/// The boot medium of the next VM [`qemu_command`] makes ([`BootMedium::Disk`] unless an
/// M16g command says otherwise; it sets it back for the VMs after).
static BOOT_MEDIUM: std::sync::Mutex<BootMedium> = std::sync::Mutex::new(BootMedium::Disk);

/// Sets the boot medium of the next VMs.
pub(crate) fn set_boot_medium(m: BootMedium) {
    if let Ok(mut b) = BOOT_MEDIUM.lock() {
        *b = m;
    }
}

/// The boot medium of the next VM.
pub(crate) fn boot_medium() -> BootMedium {
    BOOT_MEDIUM.lock().map(|b| *b).unwrap_or(BootMedium::Disk)
}

/// Whether the boot image is attached with `snapshot=on` (an efiboot image: `--image` or
/// `--root`, `efiboot.rs`): QEMU's writes go to a temporary overlay, so a shared image serves
/// every recipe and both VMs of a two-VM run, and each QEMU start sees it as made.
static BOOT_SNAPSHOT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Sets [`BOOT_SNAPSHOT`] for the VMs this run starts.
pub(crate) fn set_boot_snapshot(on: bool) {
    BOOT_SNAPSHOT.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// The `-drive` suffix [`BOOT_SNAPSHOT`] asks for.
fn snapshot_suffix() -> &'static str {
    if BOOT_SNAPSHOT.load(std::sync::atomic::Ordering::Relaxed) {
        ",snapshot=on"
    } else {
        ""
    }
}

/// The QEMU id of the boot stick's own `qemu-xhci` ([`BootMedium::UsbStick`]).
const BOOT_XHCI_ID: &str = "bootxhci";

/// The `-drive` and `-device` arguments of the boot image `image` (id `hd0`) when the
/// medium is not a hard disk ([`BootMedium::Disk`], which `qemu_command` sets up itself).
fn removable_boot_args(medium: BootMedium, image: &Path) -> Option<Vec<String>> {
    match medium {
        BootMedium::Disk | BootMedium::Virtio => None,
        BootMedium::UsbStick => Some(vec![
            "-drive".to_string(),
            format!(
                "if=none,format=raw,file={},id=hd0,snapshot=on",
                image.display()
            ),
            "-device".to_string(),
            format!("qemu-xhci,id={BOOT_XHCI_ID}"),
            "-device".to_string(),
            format!("usb-storage,bus={BOOT_XHCI_ID}.0,drive=hd0,bootindex=0"),
        ]),
        BootMedium::Cdrom => Some(vec![
            "-drive".to_string(),
            format!(
                "if=none,format=raw,media=cdrom,readonly=on,file={},id=hd0",
                image.display()
            ),
            "-device".to_string(),
            "ide-cd,drive=hd0,bus=ide.0,bootindex=0".to_string(),
        ]),
        // The serial is `--nvme`'s, which this medium replaces for the boot disk.
        BootMedium::Nvme => Some(vec![
            "-drive".to_string(),
            format!(
                "if=none,format=raw,file={},id=hd0{}",
                image.display(),
                snapshot_suffix()
            ),
            "-device".to_string(),
            "nvme,drive=hd0,serial=EMIBSD0001,bootindex=0".to_string(),
        ]),
    }
}

/// The arguments of the boot image `image` on amd64: those that go before the NIC and those that go
/// after it. q35 numbers its PCI devices as they come, so a controller of the image's own goes
/// after, and `vio0` keeps device 2. `pc`: `--machine pc`, where the hard disk's controller comes
/// after every other device (`hwopts::add_devices`).
fn amd64_boot_args(medium: BootMedium, image: &Path, pc: bool) -> (Vec<String>, Vec<String>) {
    let mut before = Vec::new();
    let mut after = Vec::new();
    match removable_boot_args(medium, image) {
        Some(args) if medium == BootMedium::Nvme => after = args,
        Some(args) => before = args,
        None => {
            before.push("-drive".to_string());
            before.push(format!(
                "if=none,format=raw,file={},id=hd0{}",
                image.display(),
                snapshot_suffix()
            ));
            if medium == BootMedium::Virtio {
                after.push("-device".to_string());
                after.push(format!(
                    "virtio-blk-pci,drive=hd0,bootindex=0{}",
                    crate::hwopts::virtio_pci_props()
                ));
            } else if !pc {
                before.push("-device".to_string());
                before.push("ide-hd,drive=hd0,bus=ide.0,bootindex=0".to_string());
            }
        }
    }
    (before, after)
}

/// The path of persistent disk `k` (`sd<k>`): disk 0 is [`disk_path`], the others are
/// `disk-<arch>[-<tag>]-sd<k>.img`.
pub(crate) fn disk_path_n(root: &Path, arch: Arch, tag: Option<&str>, k: usize) -> PathBuf {
    if k == 0 {
        return disk_path(root, arch, tag);
    }
    run_dir(root).join(format!("disk-{}{}-sd{k}.img", arch.name(), dash(tag)))
}

/// Makes sure the persistent disk at `path` exists: created sparse and zero-filled when
/// missing (or when `fresh`, which deletes it first), otherwise left exactly as it is.
/// Returns whether the file was (re)created.
pub(crate) fn ensure_disk(path: &Path, fresh: bool) -> Result<bool> {
    let err = |e: io::Error| format!("{}: {e}", path.display());
    if fresh {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(err(e).into()),
        }
    }
    if path.is_file() {
        return Ok(false);
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(err)?;
    }
    let f = File::create(path).map_err(err)?;
    f.set_len(DISK_SIZE).map_err(err)?;
    Ok(true)
}

/// `-<tag>` for a tagged VM, nothing for the single-VM commands.
fn dash(tag: Option<&str>) -> String {
    tag.map(|t| format!("-{t}")).unwrap_or_default()
}

/// `brew --prefix <formula>`, if Homebrew is installed and knows the formula.
pub(crate) fn brew_prefix(formula: &str) -> Option<PathBuf> {
    let out = Command::new("brew")
        .args(["--prefix", formula])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let s = s.trim();
    if s.is_empty() {
        None
    } else {
        Some(PathBuf::from(s))
    }
}

/// Finds `file` in `$<env>`, under `brew --prefix <formula>/<rel>`, or in `extra` directories.
fn locate(env: &str, formula: &str, rel: &str, extra: &[&str], file: &str) -> Result<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dir) = std::env::var_os(env) {
        candidates.push(PathBuf::from(dir).join(file));
    }
    if let Some(prefix) = brew_prefix(formula) {
        candidates.push(prefix.join(rel).join(file));
    }
    for dir in extra {
        candidates.push(PathBuf::from(dir).join(file));
    }
    candidates
        .iter()
        .find(|p| p.is_file())
        .cloned()
        .ok_or_else(|| {
            let looked: Vec<String> = candidates.iter().map(|p| p.display().to_string()).collect();
            format!(
                "{file} not found (looked at {}); install `{formula}` as in docs/SETUP.md or set \
                 ${env}",
                looked.join(", ")
            )
            .into()
        })
}

/// The first of `files` [`edk2_file`] finds; the error is the last one's.
pub(crate) fn edk2_first(files: &[&str]) -> Result<PathBuf> {
    let mut last = None;
    for file in files {
        match edk2_file(file) {
            Ok(path) => return Ok(path),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| "no EDK2 file named".into()))
}

pub(crate) fn edk2_file(file: &str) -> Result<PathBuf> {
    locate(
        "EMIBSD_EDK2_DIR",
        "qemu",
        "share/qemu",
        &["/usr/share/qemu", "/usr/local/share/qemu"],
        file,
    )
}

/// The private link of one VM in a two-VM run (`smoke2`): a second virtio-net NIC (`vio1`)
/// on a QEMU `dgram` netdev, a pair of UDP sockets on localhost, one per VM, each sending to
/// the other's port. `dgram` is symmetric, so neither VM has to start first (`socket,listen=`
/// and `connect=` would), and it needs no multicast routing (`socket,mcast=` depends on the
/// host's loopback multicast). Both VMs have their own MACs, on `vio0` as well.
///
/// On arm64 the NICs sit on virtio-mmio slots, which QEMU `virt` hands out from the top
/// down while the kernel attaches them bottom up: the link NIC is therefore added before the
/// user-mode one there, and `smoke2`'s checks look at the MACs, not only at the names.
pub struct VmLink {
    /// `a` or `b`: suffix of the image and EDK2 variable store files.
    pub tag: &'static str,
    /// MAC of `vio0`, on QEMU's user-mode network.
    pub user_mac: String,
    /// MAC of `vio1`, on the private link.
    pub link_mac: String,
    /// UDP port this VM's end of the link listens on (localhost).
    pub local_port: u16,
    /// UDP port of the other VM's end.
    pub remote_port: u16,
}

impl VmLink {
    /// The `-netdev` argument of the link NIC (`id=n1`).
    pub fn netdev(&self) -> String {
        format!(
            "dgram,id=n1,local.type=inet,local.host=127.0.0.1,local.port={},\
             remote.type=inet,remote.host=127.0.0.1,remote.port={}",
            self.local_port, self.remote_port
        )
    }
}

/// The QEMU command line for `arch` booting `image`, serial on `serial` (`stdio` or
/// `mon:stdio`), display off, firmware from EDK2, and a virtio network card on QEMU's user
/// mode network (`vio(4)`: virtio-net-pci on amd64's PCI bus, virtio-net-device on one of
/// arm64 `virt`'s virtio-mmio slots). A fresh copy of the EDK2 variable store is made per run
/// so boots do not depend on what the firmware remembered last time.
///
/// Besides the boot image there is always one persistent virtio-blk disk, the raw 64 MiB
/// file `target/disk-<arch>.img` (`disk-<arch>-<tag>.img` for a `smoke2` VM). It is created
/// sparse and zero-filled when missing and reused as is otherwise, so what a guest wrote
/// survives across boots; `disk_fresh` (`--disk-fresh`) deletes and recreates it first. It is
/// the LAST device added on both archs: on amd64 the NICs keep their PCI slots (vio0 is dev
/// 2) and the disk is a later `virtio-blk-pci`; on arm64 `virt` the lowest virtio-mmio slot
/// in use goes to it, so the kernel, which attaches bottom up, finds it before the boot
/// disk (virtio31) and it becomes `sd0`.
///
/// `disks` (`--disks N`, 1 to [`MAX_DISKS`]) persistent disks are attached: `sd0` is the file
/// above and `sd<k>` is `disk-<arch>[-<tag>]-sd<k>.img` (see [`disk_path_n`]), all 64 MiB and
/// all recreated by `disk_fresh`. Files of higher disks than `disks` are left alone, not
/// attached (the "one disk missing" boot). The order keeps `sd0` the first one the kernel
/// finds: on amd64 PCI slots go up, so `sd0` is added first; on arm64 the last device added
/// is found first, so `sd<disks - 1>` is added first and `sd0` last.
///
/// `disk_set` (`--disk-set NAME`, `smoke` and `qemu`) names another set of persistent disks,
/// `disk-<arch>-NAME[-sd<k>].img`, as a `smoke2` VM's tag does: `smoke-softraid` keeps its
/// softraid metadata there, off the disk the other smokes boot with (a disk carrying RAID
/// partitions has softraid assemble volumes at every boot, with threads of their own).
/// A VM's persistent disks, as the `--disk-fresh`, `--disks` and `--disk-set` flags give them
/// (see [`qemu_command`]).
#[derive(Clone, Copy, Debug)]
pub struct Disks<'a> {
    /// `--disk-fresh`: delete and recreate the disks before booting.
    pub fresh: bool,
    /// `--disks N`: how many to attach (1 to [`MAX_DISKS`]).
    pub count: usize,
    /// `--disk-set NAME`: `disk-<arch>-NAME[-sd<k>].img` instead of the default set.
    pub set: Option<&'a str>,
}

pub(crate) fn qemu_command(
    root: &Path,
    arch: Arch,
    image: &Path,
    serial: &str,
    vm: Option<&VmLink>,
    disks: &Disks<'_>,
) -> Result<Command> {
    let tag = vm.map(|v| v.tag).or(disks.set);
    let disk_files: Vec<PathBuf> = (0..disks.count)
        .map(|k| disk_path_n(root, arch, tag, k))
        .collect();
    for disk in &disk_files {
        ensure_disk(disk, disks.fresh)?;
    }
    let code = edk2_file(arch.edk2_code())?;
    let vars = run_dir(root).join(format!(
        "edk2-{}{}-vars.fd",
        arch.name(),
        dash(vm.map(|v| v.tag))
    ));
    arch.new_vars(&vars)?;

    let mut cmd = Command::new(arch.qemu());
    // M13 (hwopts.rs): `--screenshot-after` and `--sendkey-after` put the monitor on a socket.
    cmd.args(["-m", memory(), "-display", "none", "-monitor"]);
    cmd.arg(crate::hwopts::monitor_arg());
    // M13 (hwopts.rs): `--reboot` lets a guest reset restart the machine.
    if !crate::hwopts::reboot() {
        cmd.arg("-no-reboot");
    }
    cmd.args(["-serial", serial]);
    // EDK2 boots efiboot at once: `bootindex=0` on the boot image's device (below) puts it
    // first in the firmware's BootOrder (QEMU's `bootorder` fw_cfg file, which OVMF and
    // ArmVirtQemu both honour), so the blank persistent disk is no longer tried first
    // (`BdsDxe: failed to load Boot0001 "UEFI Misc Device"`); and `menu=on,splash-time=0`
    // sets the boot manager's timeout to 0 s through `etc/boot-menu-wait`, where ArmVirtQemu
    // otherwise waits its platform default (about 5 s per arm64 boot; OVMF's default is 0).
    cmd.args(["-boot", "menu=on,splash-time=0"]);
    if let Some(n) = SMP.get() {
        cmd.args(["-smp", &n.to_string()]);
    }
    cmd.arg("-drive").arg(format!(
        "if=pflash,format=raw,readonly=on,file={}",
        code.display()
    ));
    cmd.arg("-drive")
        .arg(format!("if=pflash,format=raw,file={}", vars.display()));
    cmd.args(["-netdev", "user,id=n0"]);
    // vio0 must be the user-mode NIC. On amd64 that is the one added first (PCI slots go up);
    // arm64 is the other way round, see below.
    let nic0 = vm.map_or(String::new(), |v| format!(",mac={}", v.user_mac));
    match arch {
        Arch::Amd64 => {
            // M16e (hwopts.rs): `--machine pc` runs i440fx's `pc` instead of `q35`.
            cmd.args([
                "-M",
                crate::hwopts::amd64_machine(),
                "-cpu",
                &crate::hwopts::cpu(arch)?,
            ]);
            // M16e (hwopts.rs): `--iommu`, before every PCI device.
            cmd.args(crate::hwopts::iommu_args());
            // M16g: the boot image as a USB stick or a CD (`distrib.rs`), on q35 only.
            let pc = crate::hwopts::machine_pc();
            if pc && removable_boot_args(boot_medium(), image).is_some() {
                return Err("a USB stick or CD boot medium needs q35, not --machine pc".into());
            }
            let (before_nic, after_nic) = amd64_boot_args(boot_medium(), image, pc);
            cmd.args(before_nic);
            cmd.args(["-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"]);
            // M13 (hwopts.rs): `--nic` puts an em(4) NIC in vio0's place; M16b
            // (devices.rs): `--usb-net` leaves out the virtio NIC, the USB one is the user
            // network's.
            if !crate::devices::usb_net() {
                cmd.args(crate::hwopts::nic_bridge_args());
                cmd.args(["-device", &crate::hwopts::user_nic(arch, &nic0)]);
            }
            if let Some(v) = vm {
                cmd.args(["-netdev", &v.netdev()]);
                cmd.args([
                    "-device",
                    &format!(
                        "virtio-net-pci,netdev=n1,mac={}{}",
                        v.link_mac,
                        crate::hwopts::virtio_pci_props()
                    ),
                ]);
            }
            cmd.args(after_nic);
            // M13 (hwopts.rs): NVMe and the other PCI storage, before the virtio-blk disks.
            crate::hwopts::pci_storage(&mut cmd, arch)?;
            for (k, disk) in disk_files.iter().enumerate() {
                cmd.arg("-drive").arg(format!(
                    "if=none,format=raw,file={},id=sd{k}",
                    disk.display()
                ));
                cmd.args([
                    "-device",
                    &format!(
                        "virtio-blk-pci,drive=sd{k}{}",
                        crate::hwopts::virtio_pci_props()
                    ),
                ]);
            }
        }
        Arch::Arm64 => {
            // acpi=off: EDK2 then installs the device tree, which the arm64 kernel needs (M4).
            // `--acpi` (hwopts.rs): ACPI tables instead, and the disks on the PCI bus.
            let acpi = crate::hwopts::acpi();
            // M16f: `--gic 3` (or `EMIBSD_GIC=3`) and `--iommu smmuv3` (hwopts.rs).
            let machine = crate::hwopts::virt_machine();
            let blk = if acpi {
                "virtio-blk-pci"
            } else {
                "virtio-blk-device"
            };
            // `--accel hvf`: Apple's Hypervisor.framework runs the guest on the host's cores,
            // so the CPU model is the host's (`EMIBSD_CPU` names a TCG model and does not
            // apply); otherwise TCG emulates `hwopts::cpu`'s model.
            if accel_hvf() {
                cmd.args(["-M", &machine, "-accel", "hvf", "-cpu", "host"]);
            } else {
                let cpu = crate::hwopts::cpu(arch)?;
                cmd.args(["-M", &machine, "-cpu", &cpu]);
            }
            // M16g: the boot image as a USB stick (`distrib.rs`); no CD on arm64.
            // An efiboot image on NVMe or AHCI (`--boot-on`) is a PCI device of `virt`'s,
            // added here, before every other one.
            match removable_boot_args(boot_medium(), image) {
                Some(_) if boot_medium() == BootMedium::Cdrom => {
                    return Err("the CD boot medium is amd64's (cd80.iso)".into());
                }
                Some(args) => {
                    cmd.args(args);
                }
                None => {
                    cmd.arg("-drive").arg(format!(
                        "if=none,format=raw,file={},id=hd0{}",
                        image.display(),
                        snapshot_suffix()
                    ));
                    cmd.args(["-device", &format!("{blk},drive=hd0,bootindex=0")]);
                }
            }
            // QEMU `virt` hands virtio-mmio slots out from the top down and the kernel
            // finds them bottom up, so the device added LAST is vio0: the link NIC goes
            // before the user-mode one.
            if let Some(v) = vm {
                cmd.args(["-netdev", &v.netdev()]);
                cmd.args([
                    "-device",
                    &format!("virtio-net-device,netdev=n1,mac={}", v.link_mac),
                ]);
            }
            if !crate::devices::usb_net() {
                cmd.args(crate::hwopts::nic_bridge_args());
                cmd.args(["-device", &crate::hwopts::user_nic(arch, &nic0)]);
            }
            crate::hwopts::pci_storage(&mut cmd, arch)?;
            for (k, disk) in disk_files.iter().enumerate().rev() {
                cmd.arg("-drive").arg(format!(
                    "if=none,format=raw,file={},id=sd{k}",
                    disk.display()
                ));
                cmd.args(["-device", &format!("{blk},drive=sd{k}")]);
            }
            cmd.args(["-semihosting-config", "enable=on,target=native"]);
        }
    }
    crate::hwopts::add_devices(&mut cmd, root, arch)?;
    // M16a (storage.rs): the storage controllers, after the devices above.
    crate::storage::add_devices(&mut cmd, arch)?;
    // M12: `--usb`, `--audio` (`devices.rs`), after every other device so the PCI slots
    // the older smokes expect do not move. Their files (the stick, the WAV) are named after
    // this run's own image path, in the run directory: a shared efiboot image
    // (`--image tree|init`) lives in target/efiboot/, which every recipe reads.
    cmd.args(crate::devices::qemu_args(&image_path(
        root,
        arch,
        vm.map(|v| v.tag),
    ))?);
    Ok(cmd)
}

pub(crate) fn command_line(cmd: &Command) -> String {
    let mut s = cmd.get_program().to_string_lossy().into_owned();
    for a in cmd.get_args() {
        s.push(' ');
        s.push_str(&a.to_string_lossy());
    }
    s
}

pub(crate) fn spawn_error(arch: Arch, e: &io::Error) -> String {
    format!("{}: {e}; install `qemu` as in docs/SETUP.md", arch.qemu())
}

/// The stand-in init of `init/` that `just build-init-*` left in `target/`, if it exists:
/// what an efiboot image's `--root init` puts at `/sbin/init` (`efiboot.rs`).
pub fn default_init(root: &Path, arch: Arch) -> Option<PathBuf> {
    let p = root
        .join("target")
        .join(arch.target())
        .join("debug")
        .join("init");
    p.is_file().then_some(p)
}

/// Boots `arch` interactively from `efiboot`'s image (`--image` or `--kernel K --root ...`,
/// `efiboot.rs`): serial and the QEMU monitor on stdio (`Ctrl-A X` quits); you type at
/// `boot> ` yourself.
pub fn qemu(
    root: &Path,
    arch: Arch,
    disks: &Disks<'_>,
    efiboot: &crate::efiboot::EfiBoot,
) -> Result<()> {
    // M16e (hwopts.rs): `--tpm`'s swtpm, stopped when this returns, after QEMU.
    let _swtpm = crate::hwopts::start_swtpm()?;
    let mut cmd = qemu_command(root, arch, &efiboot.image, "mon:stdio", None, disks)?;
    println!("xtask: {}", command_line(&cmd));
    let status = cmd.status().map_err(|e| spawn_error(arch, &e))?;
    match status.code() {
        Some(QEMU_SUCCESS_STATUS) => {
            println!("xtask: kernel exited with success");
            Ok(())
        }
        Some(0) => Ok(()),
        Some(code) => Err(format!("qemu exited with status {code}").into()),
        None => Err("qemu was killed by a signal".into()),
    }
}

/// What a smoke boot runs and expects: [`smoke`] boots `arch` headless, captures the serial
/// transcript, and passes when every line of `expects` appears and QEMU exits with `status`
/// before the timeout; each `sends` text is written to QEMU's stdin (the serial console) once
/// its trigger line has appeared.
#[derive(Clone, Copy)]
pub struct SmokeOptions<'a> {
    /// Serial lines that must appear.
    pub expects: &'a [&'a str],
    /// `--expect-any`: for each, one of its texts, which `|` parts, must appear.
    pub any: &'a [&'a str],
    /// `--expect-fn`: functions of the kernel that a stack trace on the console must name, by an
    /// address inside them (the kernel has no symbol table of its own to print names from).
    pub functions: &'a [&'a str],
    /// The kernel whose symbols say where those addresses are.
    pub kernel: &'a Path,
    /// `--reject`: serial lines that must not appear; any of them fails the run.
    pub rejects: &'a [&'a str],
    /// The QEMU exit status expected.
    pub status: i32,
    /// `--expect-marks`: the zones the boot reached, in order, no more and no fewer
    /// ([`zone_marks`]).
    pub marks: Option<&'a str>,
    /// `(after this line, send this text)` on the serial console, in order: each pair waits
    /// for its trigger line after the previous text was sent.
    pub sends: &'a [(&'a str, &'a str)],
    /// `--until-seen`: succeed as soon as every expected line is seen, and stop QEMU (a
    /// shell session has no way to end the emulator).
    pub until_seen: bool,
    /// The persistent disks: `--disk-fresh`, `--disks N`, `--disk-set NAME`.
    pub disks: Disks<'a>,
    /// `--timeout SECS`: the boot's time limit in place of [`SMOKE_TIMEOUT`], for a session
    /// that runs for longer than any boot (a build inside the guest); scaled as that one is.
    pub timeout: Option<Duration>,
    /// `--image` or `--kernel K --root ...` (`efiboot.rs`): the efiboot image to boot, the
    /// line typed at every `boot> ` and `--expect-root`'s line.
    pub efiboot: &'a crate::efiboot::EfiBoot,
}

/// Firmware failures that end a boot before the kernel runs and are not ours: each is the two
/// texts of one line of the firmware's console, logged as an external bug in
/// `docs/EXTERNAL_BUGS.md` (the id is the last field). A smoke boot that fails with one of them
/// on its transcript and no kernel line yet is booted once more ([`smoke`]).
const FIRMWARE_FLAKES: &[(&str, &str, &str)] = &[(
    "ASSERT [UhciDxe]",
    "UhciSched.c(974): CR has Bad Signature",
    "EXT-1",
)];

/// The marker `smoke` prints before booting again after a [`FIRMWARE_FLAKES`] failure;
/// `smoke-all` counts it in each recipe's log.
pub(crate) const FIRMWARE_RETRY_MARKER: &str = "retrying once after a known firmware bug";

/// The external bug id of the firmware failure on `serial`, when the boot ended in one of
/// [`FIRMWARE_FLAKES`] before the kernel printed anything (its first line is `bsd: `).
pub(crate) fn firmware_flake(serial: &str) -> Option<&'static str> {
    if serial.contains("bsd: ") {
        return None;
    }
    FIRMWARE_FLAKES
        .iter()
        .find(|(a, b, _)| serial.lines().any(|l| l.contains(a) && l.contains(b)))
        .map(|(_, _, id)| *id)
}

/// Boots `arch` under QEMU and checks the serial lines and the exit status (`--expect`,
/// `--reject`, `--status`, `--until-seen`, ...). A boot that fails because the firmware hit
/// one of [`FIRMWARE_FLAKES`] before the kernel ran is booted once more (the user's decision
/// of 2026-10-09: the failure is the firmware's, a fresh QEMU each time, and our code never
/// ran); the marker line says so, and a second failure of any kind fails the smoke.
pub fn smoke(root: &Path, arch: Arch, opts: &SmokeOptions<'_>) -> Result<()> {
    let mut flake = None;
    match smoke_once(root, arch, opts, &mut flake) {
        Err(e) if flake.is_some() => {
            println!(
                "xtask: smoke {}: {FIRMWARE_RETRY_MARKER} ({}, docs/EXTERNAL_BUGS.md) before the \
                 kernel ran: {e}",
                arch.name(),
                flake.unwrap_or_default()
            );
            let mut again = None;
            smoke_once(root, arch, opts, &mut again)
        }
        result => result,
    }
}

/// One boot of [`smoke`]; on a failure, `flake` is set to the external bug id when it was a
/// [`FIRMWARE_FLAKES`] one.
fn smoke_once(
    root: &Path,
    arch: Arch,
    opts: &SmokeOptions<'_>,
    flake: &mut Option<&'static str>,
) -> Result<()> {
    let SmokeOptions {
        expects,
        any,
        functions,
        kernel,
        rejects,
        status,
        marks,
        sends,
        until_seen,
        disks,
        timeout,
        efiboot,
    } = *opts;
    let image = &efiboot.image;
    let expected_status = status;
    // Read before the boot: a kernel without symbols says so at once.
    let symbols = if functions.is_empty() {
        None
    } else {
        Some(crate::symbolize::SymbolTable::load(kernel)?)
    };
    let limit = time_limit(timeout.unwrap_or(SMOKE_TIMEOUT));
    crate::efiboot::BootTypist::check_sends(arch, sends)?;
    // M16e (hwopts.rs): `--tpm`'s swtpm, stopped when this returns, after QEMU.
    let _swtpm = crate::hwopts::start_swtpm()?;
    let mut typist = efiboot
        .boot_line
        .as_deref()
        .map(|line| crate::efiboot::BootTypist::new(arch, line).with_gop(efiboot.gop));
    // A `{break}` in a send needs the serial multiplexer's escape (`hwopts::sends_break`).
    let serial = if crate::hwopts::sends_break(sends) {
        "mon:stdio"
    } else {
        "stdio"
    };
    let before = efiboot
        .dump
        .map(|_| crate::dumpcheck::Before::read(image))
        .transpose()?;
    let mut cmd = qemu_command(root, arch, image, serial, None, &disks)?;
    cmd.stdin(if !sends.is_empty() || typist.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    println!("xtask: {}", command_line(&cmd));

    let started = Instant::now();
    let mut child = cmd.spawn().map_err(|e| spawn_error(arch, &e))?;
    let stdout = child.stdout.take().ok_or("qemu stdout is not a pipe")?;
    let stderr = child.stderr.take().ok_or("qemu stderr is not a pipe")?;
    let mut stdin = child.stdin.take();
    // The transcript so far, shared with the reader so `send` can wait for its trigger line.
    let transcript: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let out_reader = {
        let transcript = Arc::clone(&transcript);
        thread::spawn(move || slurp_into(stdout, &transcript))
    };
    let err_reader = thread::spawn(move || slurp(stderr));

    let all_expects: Vec<&str> = expects
        .iter()
        .copied()
        .chain(efiboot.expect_root.as_deref())
        .chain(efiboot.expect_disk.as_deref())
        .collect();
    let mut timed_out = false;
    let mut stopped_when_seen = false;
    // What could not be said to QEMU, and how QEMU was then: such a boot has failed.
    let mut unsaid = None;
    let mut next_send = 0;
    // Where in the transcript the next trigger is looked for: after the previous send.
    let mut search_from = 0;
    // The typist of the next send, when it is a line at amd64's `boot> `.
    let mut at_prompt: Option<crate::efiboot::BootTypist> = None;
    // Until the boot line is typed the screen is boot(8)'s, which is not in the kernel's font: no
    // picture is read, so the typist's characters do not wait for one.
    let mut in_loader = typist.is_some();
    let mut heartbeat = Heartbeat::new();
    let exit = loop {
        heartbeat.tick(arch.name(), transcript.lock().map(|t| t.len()).unwrap_or(0));
        // An efiboot boot: the boot line at each new `boot> ` (efiboot.rs); the typist
        // looks only at the bytes that arrived since its last poll.
        if let Some(typist) = typist.as_mut() {
            let due = transcript
                .lock()
                .ok()
                .and_then(|t| typist.poll(&t, Instant::now()));
            if let Some(why) = typist.refused() {
                unsaid = Some(format!("{why}; {}", how_it_was(&mut child, Duration::ZERO)));
                break None;
            }
            if let (Some(text), Some(stdin)) = (due, stdin.as_mut()) {
                if let Err(e) = send_paced(stdin, &text) {
                    unsaid = Some(not_said(&mut child, "the boot line", &e));
                    break None;
                }
                if text.ends_with('\n') {
                    in_loader &= efiboot.boot_line.as_deref() != Some(typist.line());
                    println!(
                        "xtask: typed {:?} at {:?} after {:.1}s",
                        typist.line(),
                        crate::efiboot::BOOT_PROMPT,
                        started.elapsed().as_secs_f32()
                    );
                }
            }
        }
        if let Some((after, text)) = sends.get(next_send)
            && at_prompt.is_none()
        {
            at_prompt = crate::efiboot::BootTypist::of_send(arch, after, text, search_from);
        }
        if let Some(line) = at_prompt.as_mut() {
            let due = transcript
                .lock()
                .ok()
                .and_then(|t| line.poll(&t, Instant::now()));
            if let (Some(c), Some(stdin)) = (due, stdin.as_mut())
                && let Err(e) = send_paced(stdin, &c)
            {
                unsaid = Some(not_said(&mut child, &format!("{:?}", line.line()), &e));
                break None;
            }
            if let Some(answer) = line.typed() {
                println!(
                    "xtask: typed {:?} at {:?} after {:.1}s",
                    line.line(),
                    crate::efiboot::BOOT_PROMPT,
                    started.elapsed().as_secs_f32()
                );
                search_from = answer;
                next_send += 1;
                at_prompt = None;
            }
        } else if let Some((after, text)) = sends.get(next_send).copied() {
            let found = transcript.lock().ok().and_then(|t| {
                let s = String::from_utf8_lossy(&t[search_from.min(t.len())..]).into_owned();
                s.find(after).map(|_| t.len())
            });
            if let Some(len) = found {
                if text == crate::hwopts::NMI {
                    if let Err(e) = crate::hwopts::send_nmi() {
                        unsaid = Some(not_said(&mut child, "the monitor's nmi", &*e));
                        break None;
                    }
                    println!(
                        "xtask: NMI after {:.1}s (saw {after:?})",
                        started.elapsed().as_secs_f32()
                    );
                } else if let Some(stdin) = stdin.as_mut() {
                    let text = crate::hwopts::expand_send(text);
                    if let Err(e) = send_paced(stdin, &text) {
                        unsaid = Some(not_said(&mut child, &format!("{text:?}"), &e));
                        break None;
                    }
                    println!(
                        "xtask: sent {text:?} after {:.1}s (saw {after:?})",
                        started.elapsed().as_secs_f32()
                    );
                }
                search_from = len;
                next_send += 1;
            }
        }
        if crate::devices::usb_serial_pending() {
            let text = transcript
                .lock()
                .map(|t| String::from_utf8_lossy(&t).into_owned())
                .unwrap_or_default();
            let image = image_path(root, arch, None);
            if let Err(e) = crate::devices::poll_usb_serial(&text, &image) {
                unsaid = Some(not_said(&mut child, "the USB port's text", &*e));
                break None;
            }
        }
        if !in_loader && crate::hwopts::monitor_pending() {
            let text = transcript
                .lock()
                .map(|t| String::from_utf8_lossy(&t).into_owned())
                .unwrap_or_default();
            if let Err(e) = crate::hwopts::poll_monitor(&text) {
                unsaid = Some(not_said(&mut child, "a monitor command", &*e));
                break None;
            }
        }
        if until_seen
            && next_send == sends.len()
            && !crate::hwopts::monitor_pending()
            && !crate::devices::usb_serial_pending()
        {
            let all = transcript
                .lock()
                .map(|t| {
                    let s = String::from_utf8_lossy(&t);
                    all_expects.iter().all(|e| s.contains(e)) && none_of(&s, any).is_empty()
                })
                .unwrap_or(false);
            if all {
                stopped_when_seen = true;
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if started.elapsed() > limit {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(100));
    };
    drop(stdin);
    out_reader.join().ok();
    let serial = transcript
        .lock()
        .map(|t| String::from_utf8_lossy(&t).into_owned())
        .unwrap_or_default();
    let diagnostics = String::from_utf8_lossy(&err_reader.join().unwrap_or_default()).into_owned();

    let mut missing: Vec<&str> = all_expects
        .iter()
        .copied()
        .filter(|e| !serial.contains(e))
        .collect();
    missing.extend(none_of(&serial, any));
    if let Some(symbols) = &symbols {
        let unnamed = functions.iter().filter(|f| !symbols.text_names(&serial, f));
        missing.extend(unnamed);
    }
    let seen_rejects = rejected(&serial, rejects);
    let code = exit.and_then(|s| s.code());
    let reached = zone_marks(&diagnostics);
    let marks_ok = marks.is_none_or(|m| m == reached);
    let ok = unsaid.is_none()
        && missing.is_empty()
        && seen_rejects.is_empty()
        && marks_ok
        && (stopped_when_seen || code == Some(expected_status));
    let elapsed = started.elapsed().as_secs_f32();
    if ok {
        // The kernel's own lines, for the record; firmware and bootloader chatter before the
        // first `bsd: ` line is left out.
        let mut kernel_output = false;
        for line in serial.lines() {
            if let Some(at) = line.find("bsd: ") {
                kernel_output = true;
                println!("  {}", line[at..].trim_end());
            } else if kernel_output {
                println!("  {}", line.trim_end());
            }
        }
        if marks.is_some() {
            println!("smoke {}: zones reached: {reached}", arch.name());
        }
        println!(
            "smoke {}: ok in {elapsed:.1}s ({} expected line(s) seen, {})",
            arch.name(),
            all_expects.len() + any.len() + functions.len(),
            if stopped_when_seen {
                "stopped once all were seen".to_string()
            } else {
                format!("status {expected_status}")
            }
        );
        if let (Some(mib), Some(before)) = (efiboot.dump, &before) {
            let found = crate::dumpcheck::check(image, before, kernel, mib, &serial)?;
            println!("smoke {}: {found}", arch.name());
        }
        crate::hwopts::after_smoke()?;
        // The devices' files are the run's, as `qemu_command` named them.
        return crate::devices::after_smoke(&image_path(root, arch, None));
    }
    *flake = firmware_flake(&serial);
    println!("----- serial transcript ({}) -----", arch.name());
    print!("{serial}");
    if !serial.ends_with('\n') {
        println!();
    }
    if !diagnostics.trim().is_empty() {
        println!("----- qemu stderr -----");
        print!("{diagnostics}");
    }
    println!("-----");
    // `--screen-expect`: what the screen never showed, and its last text.
    crate::hwopts::screen_report();
    let why = if let Some(unsaid) = unsaid {
        unsaid
    } else if timed_out {
        format!("timed out after {elapsed:.0}s")
    } else {
        format!("qemu exited with status {code:?}")
    };
    Err(format!(
        "smoke {}: {} (expected {expected_status}); {}{}{}",
        arch.name(),
        why,
        if missing.is_empty() {
            "every expected line was seen".to_string()
        } else {
            format!("NOT seen: {}", missing.join(" | "))
        },
        if seen_rejects.is_empty() {
            String::new()
        } else {
            format!("; REJECTED line(s) seen: {}", seen_rejects.join(" | "))
        },
        match marks {
            Some(m) if !marks_ok => format!("; zones reached {reached:?}, expected {m:?}"),
            _ => String::new(),
        }
    )
    .into())
}

/// How long a QEMU that no longer listens is given to end by itself.
const LAST_WORD: Duration = Duration::from_secs(1);

/// Why a boot failed whose QEMU did not take `what` (`error`): how QEMU was says whether the kernel had
/// ended the machine before or the monitor is at fault.
fn not_said(child: &mut Child, what: &str, error: &dyn std::fmt::Display) -> String {
    let how = how_it_was(child, LAST_WORD);
    format!("QEMU did not take {what} ({error}); {how}")
}

/// How `child`, a QEMU, was: ended, or ending within `patience`, with its status, or still running, and
/// then it is killed. Nothing of it is left running.
fn how_it_was(child: &mut Child, patience: Duration) -> String {
    let started = Instant::now();
    let ended = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < patience => thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                match child.wait() {
                    // It ended by itself just before the kill.
                    Ok(status) if status.code().is_some() => break status,
                    _ => return "QEMU was still running, killed".into(),
                }
            }
        }
    };
    match ended.code() {
        Some(code) => format!("QEMU had ended with status {code}"),
        None => format!("QEMU had ended by a {ended}"),
    }
}

/// The marks of the zones a boot reached (`sys/hal/boot.rs`, feature `qemu`): what the kernel
/// wrote first on QEMU's error output, before the text of a panic there. QEMU's own warnings,
/// whole lines, may come before them.
fn zone_marks(stderr: &str) -> String {
    let own = stderr
        .lines()
        .find(|l| !l.is_empty() && !l.starts_with("qemu-system-"))
        .unwrap_or("");
    own.chars()
        .take_while(|&c| crate::efiboot::DIE_MARKS.contains(c))
        .collect()
}

/// Those of `any` of which no text is in `serial` (`--expect-any 'A|B'`).
fn none_of<'a>(serial: &str, any: &[&'a str]) -> Vec<&'a str> {
    any.iter()
        .copied()
        .filter(|texts| !texts.split('|').any(|t| serial.contains(t)))
        .collect()
}

/// The lines of `rejects` that appear in `serial` (`--reject`).
pub(crate) fn rejected<'a>(serial: &str, rejects: &[&'a str]) -> Vec<&'a str> {
    rejects
        .iter()
        .copied()
        .filter(|r| serial.contains(r))
        .collect()
}

pub(crate) fn slurp(mut r: impl Read) -> Vec<u8> {
    let mut v = Vec::new();
    let _ = r.read_to_end(&mut v);
    v
}

/// Reads `r` to its end, appending to `into` as the bytes arrive.
/// Bytes written to a guest's serial console at once by [`send_paced`].
const SEND_CHUNK: usize = 32;

/// The pause between two chunks of [`send_paced`].
const SEND_PAUSE: Duration = Duration::from_millis(20);

/// Types `text` on a guest's serial console the way a person or a slow line would: in chunks
/// of [`SEND_CHUNK`] bytes, [`SEND_PAUSE`] apart. QEMU hands a whole line to the UART at
/// once, and arm64's pluart(4) keeps only 128 bytes of input until its soft interrupt runs;
/// when the host is loaded the guest's vCPU may not get there in time, and a long command line
/// loses its middle (`pluart0: 0 silo overflows, 2 ibuf overflows`). Pacing keeps every smoke
/// line whole on both archs.
pub(crate) fn send_paced(out: &mut impl Write, text: &str) -> io::Result<()> {
    let bytes = text.as_bytes();
    for (i, chunk) in bytes.chunks(SEND_CHUNK).enumerate() {
        if i > 0 {
            thread::sleep(SEND_PAUSE);
        }
        out.write_all(chunk)?;
        out.flush()?;
    }
    Ok(())
}

pub(crate) fn slurp_into(mut r: impl Read, into: &Mutex<Vec<u8>>) {
    let mut buf = [0u8; 4096];
    loop {
        match r.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if let Ok(mut t) = into.lock() {
                    t.extend_from_slice(&buf[..n]);
                }
            }
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_zones_a_boot_reached_are_read_off_qemus_stderr() {
        for (stderr, want) in [
            ("", ""),
            ("123", "123"),
            ("12345678abcde", "12345678abcde"),
            ("123456panic: boot-die 6: hal's landing\n", "123456"),
            // `early_write`'s text has letters that are marks too: only the leading run counts.
            ("1234567panic: abcde 12\n", "1234567"),
            ("qemu-system-aarch64: warning: 1\n12", "12"),
            ("12qemu-system-aarch64: terminating on signal 9\n", "12"),
            ("qemu-system-aarch64: 123\n", ""),
            ("\n1\n2\n", "1"),
        ] {
            assert_eq!(zone_marks(stderr), want, "{stderr:?}");
        }
    }

    /// Without QEMU: a child that has ended, one that ends within the patience, one that a signal ended
    /// and one that goes on, which is killed.
    #[test]
    fn a_qemu_that_takes_nothing_more_is_asked_how_it_was() {
        let sh = |script: &str| Command::new("sh").args(["-c", script]).spawn().unwrap();
        let patience = Duration::from_secs(20);
        let mut ended = sh("exit 33");
        ended.wait().unwrap();
        for (mut child, patience, want) in [
            (ended, Duration::ZERO, "QEMU had ended with status 33"),
            (
                sh("sleep 0.2; exit 3"),
                patience,
                "QEMU had ended with status 3",
            ),
            (
                sh("kill -9 $$"),
                patience,
                "QEMU had ended by a signal: 9 (SIGKILL)",
            ),
            (
                sh("exec sleep 60"),
                Duration::from_millis(50),
                "QEMU was still running, killed",
            ),
        ] {
            assert_eq!(how_it_was(&mut child, patience), want);
            assert!(child.try_wait().unwrap().is_some(), "{want}: left running");
        }
        let mut ended = sh("exit 33");
        ended.wait().unwrap();
        let said = not_said(&mut ended, "the monitor's nmi", &"Broken pipe");
        let want =
            "QEMU did not take the monitor's nmi (Broken pipe); QEMU had ended with status 33";
        assert_eq!(said, want);
    }

    #[test]
    fn an_efiboot_image_boots_from_nvme() {
        let img = Path::new("/x/emibsd-tree.img");
        assert_eq!(removable_boot_args(BootMedium::Disk, img), None);
        let nvme = removable_boot_args(BootMedium::Nvme, img).unwrap();
        assert_eq!(nvme[0], "-drive");
        assert!(nvme[1].starts_with("if=none,format=raw,file=/x/emibsd-tree.img,id=hd0"));
        assert_eq!(nvme[3], "nvme,drive=hd0,serial=EMIBSD0001,bootindex=0");
    }

    #[test]
    fn amd64_s_boot_controller_leaves_the_nic_its_slot() {
        let img = Path::new("/x/i.img");
        let of = |medium, pc| {
            let (before, after) = amd64_boot_args(medium, img, pc);
            (before.join(" "), after.join(" "))
        };
        let drive = format!(
            "-drive if=none,format=raw,file=/x/i.img,id=hd0{}",
            snapshot_suffix()
        );
        let ide = format!("{drive} -device ide-hd,drive=hd0,bus=ide.0,bootindex=0");
        let nvme = format!("{drive} -device nvme,drive=hd0,serial=EMIBSD0001,bootindex=0");
        let virtio = "-device virtio-blk-pci,drive=hd0,bootindex=0";
        let none = String::new;
        assert_eq!(of(BootMedium::Disk, false), (ide, none()));
        assert_eq!(of(BootMedium::Disk, true), (drive.clone(), none()));
        assert_eq!(
            of(BootMedium::Virtio, false),
            (drive.clone(), virtio.to_string())
        );
        assert_eq!(of(BootMedium::Nvme, false), (none(), nvme));
        for medium in [BootMedium::UsbStick, BootMedium::Cdrom] {
            let args = removable_boot_args(medium, img).unwrap().join(" ");
            assert_eq!(of(medium, false), (args, none()));
        }
    }

    #[test]
    fn archs_list_parses_as_decision_44_says() {
        let a = Arch::Amd64;
        let r = Arch::Arm64;
        assert_eq!(parse_archs(None).unwrap(), vec![r]);
        assert_eq!(parse_archs(Some("")).unwrap(), vec![r]);
        assert_eq!(parse_archs(Some("arm64")).unwrap(), vec![r]);
        assert_eq!(parse_archs(Some("amd64,arm64")).unwrap(), vec![a, r]);
        assert_eq!(parse_archs(Some(" amd64 , arm64 ")).unwrap(), vec![a, r]);
        assert_eq!(parse_archs(Some("amd64,amd64")).unwrap(), vec![a]);
        let e = parse_archs(Some("riscv")).unwrap_err().to_string();
        assert!(e.contains("riscv"), "{e}");
    }

    #[test]
    fn extra_disks_are_numbered_files_beside_the_first() {
        let root = Path::new("/r");
        assert_eq!(
            disk_path_n(root, Arch::Amd64, None, 0),
            disk_path(root, Arch::Amd64, None)
        );
        assert_eq!(
            disk_path_n(root, Arch::Amd64, None, 3),
            Path::new("/r/target/disk-amd64-sd3.img")
        );
        assert_eq!(
            disk_path_n(root, Arch::Arm64, Some("b"), 1),
            Path::new("/r/target/disk-arm64-b-sd1.img")
        );
    }

    #[test]
    fn disk_paths_are_per_arch_and_per_vm() {
        let root = Path::new("/r");
        assert_eq!(
            disk_path(root, Arch::Amd64, None),
            Path::new("/r/target/disk-amd64.img")
        );
        assert_eq!(
            disk_path(root, Arch::Arm64, Some("a")),
            Path::new("/r/target/disk-arm64-a.img")
        );
        assert_ne!(
            disk_path(root, Arch::Arm64, Some("a")),
            disk_path(root, Arch::Arm64, Some("b"))
        );
    }

    #[test]
    fn disk_is_created_sparse_reused_and_recreated_when_fresh() {
        let dir = std::env::temp_dir().join(format!("xtask-disk-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("disk-test.img");
        // Missing: created at the full size.
        assert!(ensure_disk(&path, false).unwrap());
        assert_eq!(fs::metadata(&path).unwrap().len(), DISK_SIZE);
        // Present: kept as is, contents included.
        fs::write(&path, b"guest data").unwrap();
        assert!(!ensure_disk(&path, false).unwrap());
        assert_eq!(fs::read(&path).unwrap(), b"guest data");
        // Fresh: recreated, zero-filled.
        assert!(ensure_disk(&path, true).unwrap());
        assert_eq!(fs::metadata(&path).unwrap().len(), DISK_SIZE);
        let mut head = [1u8; 16];
        File::open(&path).unwrap().read_exact(&mut head).unwrap();
        assert_eq!(head, [0u8; 16]);
        // Fresh on a missing file just creates it.
        fs::remove_file(&path).unwrap();
        assert!(ensure_disk(&path, true).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn timeout_scale_is_a_small_whole_factor() {
        assert_eq!(timeout_scale(None), 1);
        assert_eq!(timeout_scale(Some("2")), 2);
        assert_eq!(timeout_scale(Some(" 3\n")), 3);
        assert_eq!(timeout_scale(Some("0")), 1);
        assert_eq!(timeout_scale(Some("11")), 1);
        assert_eq!(timeout_scale(Some("1.5")), 1);
    }

    #[test]
    fn only_a_known_firmware_failure_before_the_kernel_is_a_flake() {
        let edk2 = "BdsDxe: loading Boot0001\r\nASSERT [UhciDxe] /home/kraxel/projects/qemu/roms/\
                    edk2/MdeModulePkg/Bus/Pci/UhciDxe/UhciSched.c(974): CR has Bad Signature\r\n";
        assert_eq!(firmware_flake(edk2), Some("EXT-1"));
        // Once the kernel has printed, a failure is ours, whatever came before.
        let late = format!("{edk2}bsd: EmiBSD 8.0\n");
        assert_eq!(firmware_flake(&late), None);
        // Another assertion, or the two halves on different lines, is not this one.
        assert_eq!(
            firmware_flake("ASSERT [UhciDxe] UhciSched.c(1): other\n"),
            None
        );
        assert_eq!(
            firmware_flake("ASSERT [UhciDxe]\nUhciSched.c(974): CR has Bad Signature\n"),
            None
        );
        assert_eq!(firmware_flake("panic: uvm_fault\n"), None);
    }

    #[test]
    fn heartbeat_is_due_once_a_minute() {
        let mut h = Heartbeat::new();
        let s = |n| Duration::from_secs(n);
        assert_eq!(h.due(s(59), "amd64", 10), None);
        assert_eq!(
            h.due(s(60), "amd64", 10).as_deref(),
            Some("xtask: amd64: still running after 60s, 10 serial bytes")
        );
        assert_eq!(h.due(s(61), "amd64", 10), None);
        // A late poll prints one line, not one per minute missed.
        assert!(h.due(s(250), "amd64", 99).is_some());
        assert_eq!(h.due(s(299), "amd64", 99), None);
        assert!(h.due(s(300), "amd64", 99).is_some());
    }

    #[test]
    fn one_text_of_an_expect_any_is_enough() {
        let serial = "selftest: tsc not chosen: Unmeasured\nok\n";
        let either = "time counter tsc of |tsc not chosen: ";
        assert!(none_of(serial, &[either, "ok"]).is_empty());
        assert_eq!(none_of("ok\n", &[either, "ok|no"]), [either]);
    }

    #[test]
    fn rejected_lines_are_the_ones_in_the_transcript() {
        let serial = "boot\nuptime went backwards by 27000000 ns (5 -> 4)\nok\n";
        assert_eq!(
            rejected(serial, &["uptime went backwards", "panic:"]),
            vec!["uptime went backwards"]
        );
        assert!(rejected(serial, &[]).is_empty());
        assert!(rejected("boot\nok\n", &["uptime went backwards"]).is_empty());
    }
}
/* </TESTS> */
