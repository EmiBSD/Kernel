# EmiBSD task runner. `just` lists recipes. Never call qemu or `cargo --target` by hand.
set shell := ["zsh", "-cu"]

# What `newvers.sh` reads, made reproducible: `sys/kernel/build.rs` builds the kernel's `version`
# string (`sys/kernel/base/vers.rs`) from these. The build number is the commit count, the date the
# last commit's; both come from the local repository, so the same commit gives the same kernel.
export EMIBSD_BUILD := `git rev-list --count HEAD 2>/dev/null || echo 0`
export SOURCE_DATE_EPOCH := `git log -1 --format=%ct 2>/dev/null || echo 0`
_build_host := `hostname -s 2>/dev/null || echo localhost`
export EMIBSD_BUILD_HOST := env_var_or_default("EMIBSD_BUILD_HOST", _build_host)

amd64 := "x86_64-emibsd-none-softfloat"
arm64 := "aarch64-emibsd-none-softfloat"
# DevTools' Rust for the Mac (the pinned release `devtools_rust`, unpacked by `just toolchain`):
# every recipe runs its cargo, rustc, clippy and rustfmt straight from `toolchain_dir`, first
# on PATH and named by RUSTC. rustup and its proxies are not used (decision 49, the user,
# 2026-11-11); without the directory a recipe fails, it never falls back to another compiler.
devtools_rust_bin_arm64 := toolchain_dir + "/" + devtools_rust + "-aarch64-apple-darwin-arm64/bin"
export PATH := devtools_rust_bin_arm64 + ":" + env_var_or_default("PATH", "/usr/bin:/bin:/opt/homebrew/bin")
export RUSTC := devtools_rust_bin_arm64 + "/rustc"
# Every rustc runs through tools/rustc-remap.sh, which remaps the toolchain directory and
# cargo's registry so no path of the build machine lands in a binary (Userland's report of
# 2026-11-15 on a release's BOOTAA64.EFI).
export EMIBSD_TOOLCHAIN_DIR := toolchain_dir
export RUSTC_WRAPPER := justfile_directory() + "/tools/rustc-remap.sh"
# DevTools' LLVM for arm64 (the pinned release `devtools_llvm`, unpacked by `just toolchain`):
# the kernel's linker (DevTools' Rust has no rust-lld), efiboot's llvm-objcopy, and the
# userland's and the comp set's compiler, linker and binutils (`EMIBSD_LLVM_BIN`, read by
# xtask: clang, ld.lld, llvm-ar, ...; the user's decision of 2026-11-11, replacing Apple
# clang and swiftly's LLD).
devtools_llvm_bin_arm64 := toolchain_dir + "/" + devtools_llvm + "-aarch64-apple-darwin-arm64/bin"
export CARGO_TARGET_AARCH64_EMIBSD_NONE_SOFTFLOAT_LINKER := devtools_llvm_bin_arm64 + "/ld.lld"
export EMIBSD_LLVM_BIN := devtools_llvm_bin_arm64
# amd64's toolchain (N10.0). DevTools releases one tree per target machine: the amd64 Rust
# alone has a `core` for amd64's targets, the arm64 one for arm64's. What a recipe runs by
# default is arm64's, exported above; a command that builds, lints or cross-compiles for amd64
# starts with `for_amd64`, which puts amd64's cargo, rustc and LLVM in their place for that one
# command (`env` looks the program up in the PATH it was given). The two releases' `rustc` and
# host `std` are the same files, so build scripts and xtask are not built twice.
devtools_rust_bin_amd64 := toolchain_dir + "/" + devtools_rust + "-aarch64-apple-darwin-amd64/bin"
devtools_llvm_bin_amd64 := toolchain_dir + "/" + devtools_llvm + "-aarch64-apple-darwin-amd64/bin"
export CARGO_TARGET_X86_64_EMIBSD_NONE_SOFTFLOAT_LINKER := devtools_llvm_bin_amd64 + "/ld.lld"
for_amd64 := 'env PATH="' + devtools_rust_bin_amd64 + ':$PATH" RUSTC="' + devtools_rust_bin_amd64 + \
    '/rustc" EMIBSD_LLVM_BIN="' + devtools_llvm_bin_amd64 + '" '

# Decision 44 (2026-10-18): from N4 to N9 only arm64 is built, booted and measured. `archs`
# (`EMIBSD_ARCHS`, a comma-separated list of `amd64` and `arm64`, `arm64` when unset or empty)
# names the architectures `build`, `clippy`, `diff-openbsd`, `bench` and `ci-full` work on;
# xtask reads the same variable (exported below) in `smoke`, `smoke2`, `smoke-all`,
# `diff-openbsd` and `bench`, and logs an amd64 boot as `SKIPPED (decision 44)`, counted apart,
# never as a pass. The amd64 recipes keep their names, dependencies and commands: with amd64
# off, their first command line prints `<recipe>: amd64 SKIPPED (decision 44)` and runs
# nothing (`no_amd64` comments out the rest of every other amd64 line). N10 homologates amd64
# with `EMIBSD_ARCHS=amd64,arm64` (`just archs=amd64,arm64 <recipe>`), which gives back
# today's commands exactly. The userland builds (`userland`, `comp`) follow `archs` too: the
# user's decision of 2026-11-07 widened decision 44 to them; amd64's is built again at N10.
archs_raw := env("EMIBSD_ARCHS", "arm64")
archs := if trim(archs_raw) == "" { "arm64" } else { archs_raw }
export EMIBSD_ARCHS := archs
has_amd64 := if archs =~ '(^|,)\s*amd64\s*(,|$)' { "true" } else { "false" }
has_arm64 := if archs =~ '(^|,)\s*arm64\s*(,|$)' { "true" } else { "false" }
no_amd64 := if has_amd64 == "true" { "" } else { "true # " }

# How a recipe runs xtask: `cargo xtask`, or, under `smoke-all`, the private copy of the
# xtask binary it makes for its recipes (`$EMIBSD_XTASK`, smokeall.rs). Every `cargo xtask`
# deletes and rewrites target/debug/xtask even when nothing changed, and macOS's syspolicyd,
# checking an exec of that file from a recipe running beside it, then finds it gone (the
# process is killed: signal 9) or reads it half-written and crashes (the process waits in
# `_dyld_start` forever). The copy is made once, before any recipe starts.
xtask := if env("EMIBSD_XTASK", "") == "" { "cargo xtask" } else { quote(env("EMIBSD_XTASK", "")) }
both_archs_a := if has_amd64 == "true" { if has_arm64 == "true" { " -a " } else { "" } } else { "" }

# What a recipe needs before it boots, checked only for the architectures `archs` names
# (decision 44): a recipe that boots both tests `{{ramdisks}}`, and an amd64-only
# precondition or file-making step carries `{{no_amd64}}`; the amd64 boots themselves skip in
# xtask (`boot::skip_disabled`), which prints the `SKIPPED` line `smoke-all` counts. So a tree
# whose userland has no amd64 build (a fresh worktree) runs the arm64 half of every smoke.
# It is what the efiboot images are made from: `just userland`'s makefs and staged root
# (`efiboot-images-<arch>` checks the same), not the ramdisk image, which no boot loads.
ramdisks := (if has_amd64 == "true" { "-x target/userland/amd64/host/bin/makefs -a -f target/userland/amd64/ramdisk-root/etc/fstab" } else { "" }) + both_archs_a + (if has_arm64 == "true" { "-x target/userland/arm64/host/bin/makefs -a -f target/userland/arm64/ramdisk-root/etc/fstab" } else { "" })

# Every smoke and smoke2 run fails if a VM prints this (kern_clockintr's check under feature
# `qemu`: an uptime reading behind the previous one).
reject := "--reject 'uptime went backwards'"

# Every smoke and smoke2 run boots the MULTIPROCESSOR kernel, the only one built since
# decision 40 (2026-10-17: the kernel is MULTIPROCESSOR code only, with no option for it;
# MP is the configuration that matters, as GENERIC.MP is in
# OpenBSD). Since 2026-10-07 (the user's decision, replacing
# the four processors of 2026-10-03) they boot it on `ncpu` processors, two by default: every
# MP bug found so far needs only two CPUs. `EMIBSD_NCPU=4` (or `just ncpu=4 <recipe>`; it is
# exported, so the recipes `smoke-all` runs see it too) puts every `{{smp}}` recipe on four;
# `ci-full` does that for the whole `ci`, before a milestone is met. Expectations that name
# the count follow `ncpu`: `aps`, the application processors, is also the last CPU's number.
# `smp4` is the fixed group that stays on four to stress MP whatever `ncpu` says: `smoke-mp`
# (mpstress, the kthread ping-pong), the multi-queue network smokes (`smoke-vmx`,
# `smoke-net-mp`), `smoke-softraid` (the disk smoke under load) and `smoke-pfstress` (pf and
# IPsec reloaded under load); their expectations keep their literal counts. `smoke-up` keeps one minimal boot per arch of that same kernel on a
# single processor (`--smp 1`).
ncpu := env("EMIBSD_NCPU", "2")
export EMIBSD_NCPU := ncpu
smp := if ncpu == "2" { "--smp 2" } else if ncpu == "4" { "--smp 4" } else { \
    error("EMIBSD_NCPU (ncpu) must be 2 or 4, not '" + ncpu + "'") }
smp4 := "--smp 4"
aps := if ncpu == "4" { "3" } else { "1" }
# An item of the pool "percpumem": a pointer for each processor (`smoke-diag`'s `vmstat -m`).
percpumem := if ncpu == "4" { "32" } else { "16" }
# The boot's marks (`--expect-marks`) when no application processor reports (`smoke-bootdie-ap1`)
# and when the first one let go stops (`-ap2`).
ap1_marks := if ncpu == "4" { "12345678abcdabcdabcd" } else { "12345678abcd" }
ap2_marks := if ncpu == "4" { "12345678abcdabcdabcde" } else { "12345678abcde" }

# M16f: the interrupt controller of arm64's `virt`. `gic` 2 (the default, QEMU's) is the GICv2
# with its GICv2m MSI frame, ampintc(4) and ampintcmsi; `EMIBSD_GIC=3` (or `just gic=3
# <recipe>`; exported, so `smoke-all`'s recipes and xtask's `--gic` default see it) boots
# every arm64 smoke on `virt,gic-version=3`: agintc(4) and its ITS, agintcmsi. The
# expectations that name the GIC follow it: `gic_attach` (the GIC's attach line on the device
# tree), `gic_acpi_attach` and `gic_msi_attach` (`smoke-acpi`'s GIC and MSI controller).
# `smoke-gicv3` boots GICv3 whatever `gic` says.
gic := env("EMIBSD_GIC", "2")
export EMIBSD_GIC := gic
gic_attach := if gic == "2" { "ampintc0 at mainbus0 nirq " } else if gic == "3" { \
    "agintc0 at mainbus0 shift " } else { error("EMIBSD_GIC (gic) must be 2 or 3, not '" + gic + "'") }
gic_acpi_attach := if gic == "3" { "agintc0 at mainbus0 shift 4:4 nirq 288 nredist " + ncpu } else { \
    "ampintc0 at mainbus0 nirq 288, ncpu " + ncpu }
gic_msi_attach := if gic == "3" { "agintcmsi0 at agintc0" } else { "ampintcmsi0 at ampintc0: nspi 64" }

default:
    @just --list

# --- build -------------------------------------------------------------------

# `features` lets the image recipes build with `--features qemu` (emulator exit codes). Every
# build is the MULTIPROCESSOR kernel (decision 40). The package is `entry`; its
# binary is named `bsd`, as OpenBSD's kernel file.
build-amd64 features="":
    {{ if has_amd64 == "true" { "" } else { "echo 'build-amd64: amd64 SKIPPED (decision 44)' # " } }}{{for_amd64}}cargo build -p entry --target {{amd64}} {{features}}

build-arm64 features="":
    cargo build -p entry --target {{arm64}} {{features}}

# The freestanding init(8) stand-in (init/), a static user ELF (M6): `/sbin/init` on the
# efiboot images of `--root init` (`emibsd-init.img`, efiboot.rs).
build-init-amd64:
    {{ if has_amd64 == "true" { "" } else { "echo 'build-init-amd64: amd64 SKIPPED (decision 44)' # " } }}{{for_amd64}}cargo build -p init --target {{amd64}}

build-init-arm64:
    cargo build -p init --target {{arm64}}

build: build-amd64 build-arm64 build-init-amd64 build-init-arm64 efiboot-amd64 efiboot-arm64

# M14: OpenBSD's efiboot, amd64's BOOTX64.EFI (sys/boot/amd64, with libsa and
# boot(8)'s sys/boot/loader). Linked position-independent at 0 (relocation-model=pie, which
# replaces the kernel's static one: RUSTFLAGS overrides .cargo/config.toml's target
# rustflags), in a target directory of its own so the kernel's builds are not redone, then
# made a PE32+ image with `llvm-objcopy -O binary` (cargo xtask efiboot): target/efiboot/
# amd64/BOOTX64.EFI. docs/ARCHITECTURE.md, "Boot loaders".
efiboot-amd64:
    {{ if has_amd64 == "true" { "" } else { "echo 'efiboot-amd64: amd64 SKIPPED (decision 44)' # " } }}RUSTFLAGS="-C relocation-model=pie" {{for_amd64}}cargo build -p efiboot-amd64 --target {{amd64}} --target-dir target/efiboot
    {{no_amd64}}{{for_amd64}}{{xtask}} efiboot --arch amd64 --elf target/efiboot/{{amd64}}/debug/bootx64

# N10.0 (not in `smokes`, not in ci): our BOOTX64.EFI boots OpenBSD's own kernel to `login:`,
# which tests the loader, the firmware and its variable store with no kernel of ours. The disk
# is a clone, made for the run, of the installed snapshot (target/openbsd/amd64, `just
# diff-openbsd`), with our loader over its EFI/BOOT/BOOTX64.EFI and the disk's own boot.conf
# (`set tty com0`). `sh` runs after the login; `EMIBSD_CPU=max` boots another CPU model than
# qemu64. The serial log: target/boot-openbsd/amd64/openbsd-probe.log.
boot-openbsd-amd64 sh="sysctl hw.model kern.version": efiboot-amd64
    {{no_amd64}}EMIBSD_RUN_DIR=target/boot-openbsd {{xtask}} diff-openbsd --arch amd64 --smp 2 \
        --loader target/efiboot/amd64/BOOTX64.EFI --sh {{quote(sh)}} \
        --expect ">> EmiBSD/amd64 BOOTX64" probe

# M14 track A3: arm64's BOOTAA64.EFI (sys/boot/arm64), built as amd64's:
# target/efiboot/arm64/BOOTAA64.EFI, its PE header OpenBSD's own (`.peheader`, start.S).
efiboot-arm64:
    RUSTFLAGS="-C relocation-model=pie" cargo build -p efiboot-arm64 --target {{arm64}} --target-dir target/efiboot
    {{xtask}} efiboot --arch arm64 --elf target/efiboot/{{arm64}}/debug/bootaa64

# --- boot images and QEMU ---------------------------------------------------

# The two efiboot images every converted recipe boots
# (cargo xtask efiboot-image, tools/xtask/src/efiboot.rs): target/efiboot/arm64/emibsd-tree.img,
# the staged tree of `just userland` as the root on partition `a` (fstab root by the label's
# DUID, 454649424f4f5430.a), and emibsd-init.img, /sbin/init the stand-in of init/; both with
# the smokes' kernel at /bsd, its debug sections stripped (.symtab stays; ddb prints addresses),
# boot.conf, random.seed and BOOTAA64.EFI. Always rebuilt; a VM attaches them with
# `snapshot=on`, so they are never written while recipes run (`smoke-all` runs recipes
# `--no-deps`).
efiboot-images-arm64: (build-arm64 "--features qemu") build-init-arm64 efiboot-arm64
    @test -x target/userland/arm64/host/bin/makefs -a -f target/userland/arm64/ramdisk-root/etc/fstab || \
        { echo "efiboot-images-arm64: no arm64 makefs or staged root; run just userland first"; exit 1; }
    {{xtask}} efiboot-image --arch arm64 --kernel target/{{arm64}}/debug/bsd --root tree --shared
    {{xtask}} efiboot-image --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --shared

# amd64's two images, as arm64's.
efiboot-images-amd64: (build-amd64 "--features qemu") build-init-amd64 efiboot-amd64
    @{{no_amd64}}test -x target/userland/amd64/host/bin/makefs -a -f target/userland/amd64/ramdisk-root/etc/fstab || \
        { echo "efiboot-images-amd64: no amd64 makefs or staged root; run just userland first"; exit 1; }
    {{no_amd64}}{{xtask}} efiboot-image --arch amd64 --kernel target/{{amd64}}/debug/bsd --root tree --shared
    {{no_amd64}}{{xtask}} efiboot-image --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --shared

# As run-arm64, with `EMIBSD_ARCHS=amd64`: it goes to `login:`.
run-amd64: efiboot-images-amd64
    {{ if has_amd64 == "true" { "" } else { "echo 'run-amd64: amd64 SKIPPED (decision 44)' # " } }}{{xtask}} qemu --arch amd64 --image tree

# OpenBSD's makefs for the host, which `just userland` builds and every efiboot image needs:
# listed first among a recipe's dependencies, so the recipe stops before any build without it.
_makefs-arm64:
    @test -x target/userland/arm64/host/bin/makefs || \
        { echo "no arm64 makefs (target/userland/arm64/host/bin/makefs); run just userland first" >&2; exit 1; }

_makefs-amd64:
    @{{no_amd64}}test -x target/userland/amd64/host/bin/makefs || \
        { echo "no amd64 makefs (target/userland/amd64/host/bin/makefs); run just userland first" >&2; exit 1; }

# arm64 boots the shared efiboot image of the staged tree (`snapshot=on`: the session's writes
# go when QEMU stops); type `boot` at efiboot's `boot> ` (boot(8)'s flags too: `boot -s`).
run-arm64: _makefs-arm64 efiboot-images-arm64
    {{xtask}} qemu --arch arm64 --image tree

# `just smoke`: every recipe of `smokes`, `jobs` at a time (`cargo xtask smoke-all`,
# tools/xtask/src/smokeall.rs). `smoke-build` first builds all they boot, once and in order;
# then each recipe runs as `just --no-deps <recipe>` in a directory of its own,
# target/smoke/<recipe> (`EMIBSD_RUN_DIR`: its boot images, EDK2 variable stores and
# persistent disks, and `log`, its output), so no two recipes write the same file, and with
# its time limits scaled for the shared cores. A line is printed as each recipe ends, the log
# of every failed one at the end. `JOBS=8 just smoke` (or `just jobs=8 smoke`) runs eight at a
# time, `JOBS=1` one after the other. A new smoke recipe goes into `smokes`; `just <recipe>`
# alone still builds what it needs and runs in target/.
jobs := env("JOBS", "4")
smokes := "smoke-boot smoke-shell smoke-login smoke-pauth smoke-regs smoke-net smoke-route smoke-diag smoke-link " + \
    "smoke-wg smoke-pf smoke-ipsec smoke-esp smoke-pfsync smoke-pfx smoke-pfstress smoke-ipcomp smoke-https smoke-tcp " + \
    "smoke-divert smoke-tcpdump smoke-vlan smoke-inet6 smoke-disk smoke-ufsopts smoke-fs smoke-cd smoke-softraid " + \
    "smoke-nvme smoke-ahci smoke-smmu smoke-power smoke-siop smoke-wd smoke-wd-isa smoke-fd smoke-mpi smoke-sdmmc smoke-em smoke-igb smoke-re smoke-vmx smoke-pcn smoke-ne smoke-fxp smoke-dc smoke-vmwpvs smoke-efiboot smoke-acpi smoke-gicv3 smoke-clock smoke-rtc " + \
    "smoke-nfs smoke-ext2fs smoke-fuse smoke-thrsleep smoke-limits smoke-ntfs smoke-tcpbench smoke-mp smoke-ddbmp " + \
    "smoke-net-mp smoke-up smoke-audio smoke-usb smoke-puc smoke-fb smoke-wscons smoke-fbcons smoke-noscreen smoke-vga smoke-kbd " + \
    "smoke-powerbtn smoke-ukc smoke-ppb smoke-dmar smoke-iic smoke-ipmi smoke-tpm smoke-virtio smoke-viogpu " + \
    "smoke-mouse smoke-ugen smoke-ehci smoke-uaudio smoke-uhci smoke-ohci smoke-cdce smoke-ucom " + \
    "smoke-pckbc smoke-pckbc-tty smoke-eap smoke-lpt smoke-spkr smoke-bell smoke-cd80 smoke-abi smoke-mmap smoke-rename " + \
    "smoke-traps smoke-fpu smoke-intr smoke-dump smoke-reset " + \
    "smoke-bootdie-z1 smoke-bootdie-z2 smoke-bootdie-z3 smoke-bootdie-z4 smoke-bootdie-ap0 smoke-bootdie-ap1 smoke-bootdie-ap2"

smoke: smoke-build
    cargo xtask smoke-all -j {{jobs}} --just {{quote(just_executable())}} {{smokes}}

# What the smoke recipes boot: the MULTIPROCESSOR kernels with `--features qemu` (`smoke-up`
# boots them too, on one processor), the init stand-ins, `smoke-cd80`'s cd80.iso (M16g) and
# the two efiboot images of each arch (`efiboot-images-amd64`, `efiboot-images-arm64`).
smoke-build: (build-amd64 "--features qemu") (build-arm64 "--features qemu") build-init-amd64 build-init-arm64 efiboot-amd64 efiboot-arm64 build-bsdrd cd-iso-amd64 efiboot-images-amd64 efiboot-images-arm64

# What a plain boot of amd64 says, up to init's end, on however many processors, from the image `init` on
# the AHCI controller's disk, sd1 (smoke-boot, smoke-up, smoke-mp and smoke-fpu). A busy host can keep
# the TSC from being measured, as in OpenBSD: then the self-test says so and acpihpet0 is the clock. So
# two lines ask for one of two texts: that a clock of ACPI measured the TSC, or tried (`tsc: calibrated
# against`, `tsc: calibration against`); and that the TSC is the time counter, or that its measurements
# were too late to be. `smoke-all` fails if no boot at all measured it.
plain_amd64 := "--expect 'bsd: booted on amd64' --expect 'The Regents of the University of California' " + \
    "--expect 'EmiBSD 8.0 (GENERIC) #' " + \
    "--expect 'real mem = ' --expect 'avail mem = ' --expect 'selftest: pmap kernel mapping ok' " + \
    "--expect 'selftest: malloc/pool stress ok' --expect 'selftest: faults that come back ok' " + \
    "--expect 'selftest: buffer cache ok' --expect 'selftest: pager map ok' --expect 'selftest: mbufs ok' " + \
    "--expect 'selftest: bus_dma ok' " + \
    "--expect 'mainbus0 at root' --expect 'bios0 at mainbus0: SMBIOS rev. 2.8 @ 0x' " + \
    "--expect 'bios0: QEMU Standard PC (Q35 + ICH9, 2009)' " + \
    "--expect 'acpi0 at bios0: ACPI 3.0' --expect 'acpi0: sleep states S3 S4 S5' " + \
    "--expect 'acpi0: tables DSDT FACP APIC HPET MCFG' " + \
    "--expect 'acpimadt0 at acpi0 addr 0xfee00000: PC-AT compat' " + \
    "--expect 'cpu0 at mainbus0: apid 0 (boot processor)' --expect 'cpu0: apic clock running at' " + \
    "--expect 'acpitimer0 at acpi0: 3579545 Hz, 24 bits' --expect 'acpihpet0 at acpi0: 100000000 Hz' " + \
    "--expect-any 'tsc: calibrated against |tsc: calibration against ' " + \
    "--expect-any 'selftest: time counter tsc of |selftest: tsc not chosen: no measurement had more than ' " + \
    "--reject 'selftest: tsc not chosen FAILED' " + \
    "--expect 'selftest: best time counter ok: ' --reject 'selftest: best time counter FAILED' " + \
    "--expect 'us by acpihpet0 ok' --expect 'selftest: battery clock ok: 20' " + \
    "--reject 'us by acpitimer0 FAILED' --reject 'us by acpihpet0 FAILED' " + \
    "--expect 'ioapic0 at mainbus0: apid 0 pa 0xfec00000, version 20, 24 pins' " + \
    "--expect 'acpimcfg0: addr 0xe0000000, bus 0-255' --expect 'acpiprt0 at acpi0: bus 0 (PCI0)' " + \
    "--expect 'acpipci0 at acpi0 PCI0: 0x' --expect 'pci0 at mainbus0 bus 0' " + \
    "--expect ' at pci0 dev 0 function 0 not configured' " + \
    "--expect 'virtio0 at pci0 dev 2 function 0 vendor 0x1af4 product 0x1000 rev 0x00' " + \
    "--expect 'vio0 at virtio0: 1 queue, address 52:54:00:12:34:56' " + \
    "--expect 'virtio1 at pci0 dev 3 function 0 vendor 0x1af4 product 0x1001 rev 0x00' " + \
    "--expect 'vioblk0 at virtio1' --expect 'virtio0: msix per-VQ' --expect 'virtio1: msix per-VQ' " + \
    "--expect 'scsibus0 at vioblk0: 1 targets' " + \
    "--expect 'sd0 at scsibus0 targ 0 lun 0: <VirtIO, Block Device, >' " + \
    "--expect 'sd0: 64MB, 512 bytes/sector, 131072 sectors' " + \
    "--expect 'ahci0 at pci0 dev 31 function 2 vendor 0x8086 product 0x2922 rev 0x02: msi, AHCI 1.0' " + \
    "--expect 'ahci0: port 0: 1.5Gb/s' --expect 'scsibus1 at ahci0: 32 targets' " + \
    "--expect 'sd1 at scsibus1 targ 0 lun 0: <ATA, QEMU HARDDISK, 2.5+>' " + \
    "--expect 'enable mbufs in high memory' " + \
    "--expect 'com0 at acpi0 COM1 addr 0x3f8/0x8 irq 4: ns16550a, 16 byte fifo' " + \
    "--expect 'com0: console' --expect 'isa0 at mainbus0' " + \
    "--expect 'root on sd1a ' --expect 'selftest: pmap reuse ok' " + \
    "--expect 'selftest: ping 10.0.2.2: echo reply received' " + \
    "--expect 'warning: /dev/console does not exist' " + \
    "--reject 'init: FAILED' --expect 'init: hello from user mode' --expect 'init: argv and auxv ok' " + \
    "--expect 'init: demand-zero bss ok' --expect 'init: ids and tcb ok' --expect 'init: fds ok' " + \
    "--expect 'init: user copies ok' --expect 'init: registers ok' --expect 'init: floating point ok' " + \
    "--expect 'init: traps ok' --expect 'init: i/o ports ok' " + \
    "--expect 'init: signals ok' --expect 'init: signal frames ok' --expect 'init: signals of traps ok' " + \
    "--expect 'init: interrupted calls ok' --expect 'init: broken signal frames ok' --expect 'init: core file ok' " + \
    "--expect 'init: EmiBSD 8.0' --expect 'init: vfs ok' --expect 'init: tty ok' --expect 'init: pipes ok' --expect 'init: sockets ok' " + \
    "--expect 'init: wg ok' --expect 'init: kqueue ok' --expect 'init: inet sockets ok' --expect 'init: pfkey ok' --expect 'init: tcp ok' " + \
    "--expect 'init: processes ok' --expect 'init: pledge ok' --expect 'init: time ok' " + \
    "--expect 'init: uptime monotonic ok' --expect 'init: unveil ok' --expect 'init: sendsyslog ok' " + \
    "--reject 'pinsyscalls addr' --expect 'init exited with status 0 (signal 0)'"
# What it says besides on `{{smp}}`: each of the others attached with what it has that is not as the
# first's, its counter tested against the first's, an interrupt and a shootdown that each answered, and the
# clock of every one.
mp_amd64 := "--expect 'cpu" + aps + " at mainbus0: apid " + aps + " (application processor)' " + \
    "--expect 'cpu" + aps + ": smt 0, core " + aps + ", package 0, type P' --expect 'tsc: cpu0/cpu" + aps + ": sync test' " + \
    "--expect 'x86_ipi_selftest: X86_IPI_NOP taken by " + aps + " cpus, tlb shootdowns acknowledged' " + \
    "--expect 'selftest: " + ncpu + " cpus running' " + \
    "--expect 'selftest: clockintr on " + ncpu + " cpus ok, uptime monotonic on each'"
# What a boot says that ends in a panic(9) of a running machine, init's end, and in its crash dump, which
# is read back from the swap partition of the image's disk (`--dump`, `selftest=dump`).
dump_amd64 := "--reject 'init: FAILED' --expect 'init: vfs ok' --expect 'panic: init died (signal 0, exit 0)' " + \
    "--expect 'syncing disks... done' --expect ' succeeded' --expect 'rebooting...' --reject 'The operating system has halted'"
# A disk's boot (`selftest=disk`): the root by the label that boot(8) read, and init from it to its end.
disk_amd64 := "--reject 'init: FAILED' --expect 'init: traps ok' --expect 'init: signals ok' " + \
    "--expect 'init: core file ok' --expect 'init: vfs ok' --expect 'init exited with status 0 (signal 0)'"

# `smoke-boot`, the first of `smokes` (it was `smoke`'s own body until the smokes ran in
# parallel). Boots per arch, every one with a virtio network card on QEMU's user network: a
# plain one that must reach the end of main() (status 33), printing the EmiBSD 8.0 version banner and the
# virtio attach lines, with init checking its identity through sysctl(2) and the vfs system
# calls (`check_console` says that /dev/console does not exist) and making the console tty its controlling
# terminal (`init: tty ok`); `boot -d`, which
# enters ddb(4) through a breakpoint trap, prints where it stopped and gives the `ddb{0}> ` prompt,
# where the smoke types an empty line (arm64 reads the first line typed at that early stop as
# newlines: the PL011 is still as the firmware left it), `help` (the command list), `machine`
# (amd64 lists `sysregs`; arm64's table holds only MULTIPROCESSOR commands), `set $lines = 0`
# (no `--db_more--` pager), `show registers`, `trace` and `continue`, after which the boot goes
# on (status 33);
# `selftest=trap`, a deliberate bad access that must print OpenBSD's fatal trap message and
# panic with a stack trace (status 35); and `selftest=uart`, which opens the console's tty through
# the device switch, gets a line typed on the serial console through the line discipline and
# echoes it (status 33);
# `selftest=clock`, which waits for hz clock interrupts and a timeout (status 33);
# `selftest=kthread`, two kernel threads passing a turn with msleep/wakeup (status 33); and
# `selftest=taskq`, tasks run by systq, systqmp and a created then destroyed queue (status 33);
# and `selftest=vio`, which brings vio0 up, sends an ARP request for QEMU's gateway and waits
# for a frame through the receive interrupt (status 33).
# The default boot's init stand-in also checks the Internet sockets (`init: inet sockets ok`:
# vio0's address through SIOCGIFADDR, a ping from a raw ICMP socket, a local UDP datagram) and
# PF_KEY (`init: pfkey ok`: SADB_REGISTER on a PF_KEY socket and its answer) and TCP
# (`init: tcp ok`: lo0 configured, connect/accept on 127.0.0.1, a line each way, FIN, close).
# All of those boot efiboot, with no ramdisk, and run the Rust stand-in init, the kernel's
# self-test: it is /sbin/init on `emibsd-init.img` (`--image init`, `just
# efiboot-images-<arch>`), the root found by the loader's DUID (`--expect-root`), so its vfs
# checks run against that root (`init: vfs ok`) and `main` mounts it; `boot -d` is typed at
# `boot> ` (`--boot-flags -d`) and the self-tests are a preset in a per-run image's kernel
# (`--root init --selftest WORD`). amd64's processors, floating point, interrupts, crash dumps
# and resets have recipes of their own (`smoke-traps` and those after it). Next in `smokes`,
# `smoke-shell` (M8's exit criterion) boots the staged tree of `just userland` `-s` (RB_SINGLE;
# a plain boot goes multi-user, see `smoke-login`): OpenBSD's init(8) runs from it and goes
# single user, and ksh(1) answers `uname -a`, `uname -sr`, `cat /etc/motd` and `ls /` on the
# serial console.
# Since M13 the amd64 boot enumerates its interrupt hardware from ACPI, as OpenBSD does:
# `acpimadt0` reads the MADT (the local APIC address, the processors, which attach at mainbus
# from it, and `ioapic0`, its 24 pins), `acpiprt0` reads bus 0's `_PRT` (the PCI INTx pins
# on the I/O APIC), `acpipci0` is the host bridge (`PCI0`, which printed `"PNP0A08" ... not
# configured` before; its `_OSC` answer follows the name) through which pci0 attaches with
# MSI enabled, and every device interrupt goes through the I/O APIC or MSI(-X); the virtio
# devices take one MSI-X vector per queue (`virtio0: msix per-VQ`, where they printed
# `irq N` through the 8259 before), as OpenBSD/amd64 on QEMU does. Since M16e bios0 reads the
# SMBIOS tables (bios.c) and prints what OpenBSD 8.0 prints on q35/OVMF: the revision, a bare
# type 0 line (OVMF's BIOS strings lie within 64 bytes of the table's end) and the system.
# Since N4.8b pin_check reports init's unpinned getpid (`init: processes ok` checks its
# SIGABRT) with uprintf, as the C does: init has no controlling terminal, so the boot
# rejects the console line LZ printed there ("pinsyscalls addr"). Since U28 the `boot -d` step
# rejects "Faulted in DDB":
# its `trace` runs before the first thread (no pcb), where the read must still print the frames.
# Since N7.5.0 the arm64 boot also expects the PCI host bridge of `virt`'s device tree:
# `pciecam0 at mainbus0`, `pci0 at pciecam0` and QEMU's host bridge (1b36:0008) at pci0 dev 0
# `not configured`, so pci's move into the kernel (N7.5) is seen at its root, not only through
# its children's `at pci0` lines.
smoke-boot: (build-amd64 "--features qemu") (build-arm64 "--features qemu") build-init-amd64 build-init-arm64 efiboot-images-amd64 efiboot-images-arm64
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image init --expect-root {{mp_amd64}} {{plain_amd64}}
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image init --boot-flags -d \
        --send-after "ddb{0}> " --send '\n' --send-after "ddb{0}> " --send 'help\n' \
        --send-after "ddb{0}> " --send 'machine\n' --send-after "ddb{0}> " --send 'set $lines = 0\n' \
        --send-after "ddb{0}> " --send 'show registers\n' --send-after "ddb{0}> " --send 'trace\n' \
        --send-after "ddb{0}> " --send 'continue\n' \
        --expect "Stopped at" --expect "hangman" --expect " at 0x" --expect "sysregs" --expect "rflags  " \
        --expect "end trace frame: 0x0, count: -" --expect-fn init_x86_64 --reject "Faulted in DDB" \
        --expect "selftest: malloc/pool stress ok"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest trap --status 35 \
        --expect "fatal page fault in supervisor mode" --expect "trap type 6 code" --expect-fn trap_bad_access \
        --expect "panic: trap type 6, code=" --expect "Starting stack trace..." \
        --expect "End of stack trace." --expect "The operating system has halted."
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest uart \
        --send-after "selftest: uart rx interrupt armed" --send 'hello\n' \
        --expect "selftest: uart rx interrupt armed" --expect "selftest: uart echo: hello"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest clock \
        --expect "selftest: clock ok:"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest kthread \
        --expect "selftest: kthread ping-pong ok"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest taskq \
        --expect "selftest: taskq ok"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest vio \
        --expect "selftest: vio up ok: running, link up, control queue answered" --expect "selftest: vio rx ok"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image init --expect-root \
        --expect "bsd: booted on arm64" --expect "The Regents of the University of California" \
        --expect "EmiBSD 8.0 (GENERIC) #" --expect "Arica" \
        --expect "real mem  = " --expect "avail mem = " --expect "selftest: pmap kernel mapping ok" \
        --expect "selftest: malloc/pool stress ok" --expect "selftest: mbufs ok" \
        --expect "selftest: faults that come back ok" --expect "selftest: buffer cache ok" --expect "selftest: pager map ok" \
        --expect "mainbus0 at root" --expect "{{gic_attach}}" \
        --expect "agtimer0 at mainbus0: " --expect "selftest: bus_dma ok" \
        --expect "efi0 at mainbus0: UEFI 2." --expect "efi0: EDK II rev 0x" \
        --expect "pciecam0 at mainbus0" --expect "pci0 at pciecam0" \
        --expect "vendor 0x1b36 product 0x0008 (class bridge subclass host, rev 0x00) at pci0 dev 0 function 0 not configured" \
        --expect "virtio0 at mainbus0: Virtio Unknown (0) Device" \
        --expect "virtio30 at mainbus0: Virtio Network Device" \
        --expect "virtio29 at mainbus0: Virtio Block Device" --expect "vioblk0 at virtio29" \
        --expect "virtio31 at mainbus0: Virtio Block Device" --expect "vioblk1 at virtio31" \
        --expect "sd0 at scsibus0 targ 0 lun 0: <VirtIO, Block Device, >" \
        --expect "sd1 at scsibus1 targ 0 lun 0: <VirtIO, Block Device, >" \
        --expect "vio0 at virtio30: 1 queue, address 52:54:00:12:34:56" \
        --expect "pluart0 at mainbus0: rev 1, 16 byte fifo" --reject "unported: pluart_fdt_attach" --expect "pluart0: console" \
        --expect "init: hello from user mode" --expect "init: argv and auxv ok" \
        --expect "init: demand-zero bss ok" --expect "init: ids and tcb ok" \
        --expect "init: fds ok" --expect "init: signals ok" --expect "init: EmiBSD 8.0" \
        --expect "warning: /dev/console does not exist" --expect "init: vfs ok" \
        --expect "init: pipes ok" --expect "init: sockets ok" --expect "init: wg ok" --expect "init: kqueue ok" --expect "init: inet sockets ok" --expect "init: pfkey ok" --expect "init: tcp ok" --expect "init: processes ok" --expect "init: pledge ok" --expect "init: time ok" --expect "init: uptime monotonic ok" --expect "init: unveil ok" --expect "init: sendsyslog ok" --reject "pinsyscalls addr" \
        --expect "selftest: pmap reuse ok" --expect "selftest: ping 10.0.2.2: echo reply received" \
        --expect "init: tty ok" \
        --expect "init exited with status 0 (signal 0)"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image init --boot-flags -d \
        --send-after "ddb{0}> " --send '\n' --send-after "ddb{0}> " --send 'help\n' \
        --send-after "ddb{0}> " --send 'machine\n' --send-after "ddb{0}> " --send 'set $lines = 0\n' \
        --send-after "ddb{0}> " --send 'show registers\n' --send-after "ddb{0}> " --send 'trace\n' \
        --send-after "ddb{0}> " --send 'continue\n' \
        --expect "Stopped at" --expect "hangman" --expect " at 0x" --expect "spsr" \
        --reject "Faulted in DDB" \
        --expect "selftest: malloc/pool stress ok"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --selftest trap --status 35 \
        --expect "panic: uvm_fault failed:" --expect "Starting stack trace..." \
        --expect "End of stack trace." --expect "The operating system has halted."
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --selftest uart \
        --send-after "selftest: uart rx interrupt armed" --send 'hello\n' \
        --expect "selftest: uart rx interrupt armed" --expect "selftest: uart echo: hello"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --selftest clock \
        --expect "selftest: clock ok"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --selftest kthread \
        --expect "selftest: kthread ping-pong ok"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --selftest taskq \
        --expect "selftest: taskq ok"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --selftest vio \
        --expect "selftest: vio up ok" --expect "selftest: vio rx ok"

# N9.10: a boot that dies before the console works must say where. `--boot-die MARK` writes a
# zone's mark into the image's copy of the kernel (`sys/hal/boot.rs`), and the CPU that
# reaches the zone dies in it. The zones a boot reached are on QEMU's error output, and
# `--expect-marks` compares them exactly: a boot that dies in another zone fails here.
# z1 (marks 1, 2, 3) and z2 (4, 5): an undefined instruction in `_start` before and after
# `start_mmu`, which the early vectors end with status 37; at mark 1 they are not loaded yet and
# the firmware's say it on the serial line. z3 (6, 7): a panic in the first Rust
# code and one in `kernel_start` before `consinit`, status 35, the text on QEMU's error output
# after the marks. z4 (8): a panic right after `consinit` reads as any other. ap0 (b, c): a
# secondary CPU's undefined instruction before and after its MMU is on, status 37. ap1 (d): one
# that never reports is given up and the boot goes on; ap2 (e): one that stops after `CPUF_GO`
# is named after ten seconds and still waited for (OPENBSD_BUGS 1130: the C says
# nothing).
# Mark a has no recipe: a secondary CPU has no vectors at all there, so it runs astray in the
# firmware's flash while the boot goes on without it as in ap1, and slows it to about a minute.
# amd64 has no such channel for its marks, so it has only the two whose end the console tells: ap1, a CPU
# that never answers, given up, and ap2, one that stops after the go, which the kernel says after a second
# and does not wait for any longer. Both boots go on to init's end without it.
smoke-bootdie-z1: (build-amd64 "--features qemu") (build-arm64 "--features qemu") build-init-amd64 build-init-arm64 efiboot-images-arm64
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --boot-die 1 --until-seen --expect-marks 1 \
        --expect "booting sd0a:/bsd:" --expect "Synchronous Exception at 0x"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --boot-die 2 --status 37 --expect-marks 12 \
        --expect "booting sd0a:/bsd:"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --boot-die 3 --status 37 --expect-marks 123 \
        --expect "booting sd0a:/bsd:"

smoke-bootdie-z2: (build-amd64 "--features qemu") (build-arm64 "--features qemu") build-init-amd64 build-init-arm64 efiboot-images-arm64
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --boot-die 4 --status 37 --expect-marks 1234 \
        --expect "booting sd0a:/bsd:"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --boot-die 5 --status 37 --expect-marks 12345 \
        --expect "booting sd0a:/bsd:"

smoke-bootdie-z3: (build-amd64 "--features qemu") (build-arm64 "--features qemu") build-init-amd64 build-init-arm64 efiboot-images-arm64
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --boot-die 6 --status 35 --expect-marks 123456 \
        --expect "booting sd0a:/bsd:"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --boot-die 7 --status 35 --expect-marks 1234567 \
        --expect "booting sd0a:/bsd:"

smoke-bootdie-z4: (build-amd64 "--features qemu") (build-arm64 "--features qemu") build-init-amd64 build-init-arm64 efiboot-images-arm64
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --boot-die 8 --status 35 --expect-marks 12345678 \
        --expect "panic: boot-die 8: the console" --expect "Starting stack trace..." \
        --expect "End of stack trace."

smoke-bootdie-ap0: (build-amd64 "--features qemu") (build-arm64 "--features qemu") build-init-amd64 build-init-arm64 efiboot-images-arm64
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --boot-die b --status 37 --expect-marks 12345678ab \
        --expect "booting sd0a:/bsd:"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --boot-die c --status 37 --expect-marks 12345678abc \
        --expect "booting sd0a:/bsd:"

smoke-bootdie-ap1: (build-amd64 "--features qemu") (build-arm64 "--features qemu") build-init-amd64 build-init-arm64 efiboot-images-amd64 efiboot-images-arm64
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --boot-die d \
        --expect "cpu1: failed to become ready" --expect "selftest: 1 cpus running" --expect "init: traps ok" \
        --expect "init exited with status 0 (signal 0)"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --boot-die d --expect-marks {{ap1_marks}} \
        --expect " failed to identify" --expect "init: processes ok" \
        --expect "init exited with status 0 (signal 0)"

smoke-bootdie-ap2: (build-amd64 "--features qemu") (build-arm64 "--features qemu") build-init-amd64 build-init-arm64 efiboot-images-amd64 efiboot-images-arm64
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --boot-die e \
        --expect "cpu failed to start" --expect "init exited with status 0 (signal 0)"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --boot-die e --until-seen --expect-marks {{ap2_marks}} \
        --expect "cpu1: not running"

# amd64's traps, each on the stack it has, and what ddb does with a machine that they stopped (N10.5.1).
#
# `boot -d`: a breakpoint's instruction in the kernel's text written over and put back, which the second
# line shows it read back; one step; and a write to an address that is not mapped, which ddb survives.
# The machine goes on from there as from a plain boot, the other processors and all, to init's end.
# While init spins with every register at a known value, the monitor stops the machine in that loop and
# sends an NMI: the debugger shows the program's registers and its stack (a trace needs a frame pointer,
# which init's `%rbp` is not: it is changed for the trace and put back, 200 in hexadecimal over the value
# that `%rsi` has in the same round) and goes on. That is on one CPU; on `{{smp}}` every one takes the NMI
# at once, one runs the debugger, which goes from CPU to CPU, lets one run and stops it again (cpu1: com0
# interrupts cpu0, which, let run, would take what is typed at the debugger).
#
# The processor refuses the first `iretq` to init in the kernel, which init must not notice
# (`selftest=iretq`). sigreturn(2) leaves the way out to an address that no program has to the end of a
# system call, which must never give it to `sysretq` (`selftest=sysret`). An NMI, a fault that ddb survives
# on its stack, the way back, and a double fault from a push into a guard page (`selftest=special`).
#
# The other processors must forget a page of the kernel and a program's (`selftest=tlb`), on QEMU's plain
# processor and on the one with all it has (`EMIBSD_CPU=max`); and round after round while ddb stops and
# starts them all eight times (`selftest=storm`, which says how many sessions it has seen, each only after
# every processor has worked again; in which step of a round one falls is chance). Part of `smoke`; nothing
# for arm64.
# Every processor takes the monitor's NMI, and each says so with a printf that no lock keeps from ddb's
# own output, as in the C: a prompt may come out as `ddb{3d}eb> ugger`. So what is typed waits for the
# prompt's brace alone, which nothing can split and no other line has.
storm_session := "--send-after 'selftest: storm: <had> of 8' --send '{nmi}' --send-after '}' --send 'set $tabstops = <now>\\n' " + \
    "--send-after '}' --send 'continue\\n' "
storm_amd64 := replace(replace(storm_session, '<had>', '0'), '<now>', '1') + \
    replace(replace(storm_session, '<had>', '1'), '<now>', '2') + \
    replace(replace(storm_session, '<had>', '2'), '<now>', '3') + \
    replace(replace(storm_session, '<had>', '3'), '<now>', '4') + \
    replace(replace(storm_session, '<had>', '4'), '<now>', '5') + \
    replace(replace(storm_session, '<had>', '5'), '<now>', '6') + \
    replace(replace(storm_session, '<had>', '6'), '<now>', '7') + \
    replace(replace(storm_session, '<had>', '7'), '<now>', '8')
smoke-traps: (build-amd64 "--features qemu") build-init-amd64 efiboot-images-amd64
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image init --expect-root --boot-flags -d {{mp_amd64}} {{plain_amd64}} \
        --send-after "ddb{0}> " --send 'w/b $rip-1 90\n' --send-after "ddb{0}> " --send 'w/b $rip-1 0cc\n' \
        --send-after "ddb{0}> " --send 'step\n' --send-after "ddb{0}> " --send 'w/q 0x1000 1\n' \
        --send-after "ddb{0}> " --send 'continue\n' \
        --expect "    cc        =             90" --expect "    90        =             cc" \
        --expect "kernel: page fault trap, code=0" --expect "Faulted in DDB; continuing..."
    {{xtask}} smoke {{reject}} --smp 1 --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init \
        --monitor-after "init: a second of interrupts" --monitor "nmi when CPL=3 RBP=a5c3" \
        --send-after "ddb{0}> " --send 'show registers\n' --send-after "ddb{0}> " --send 'set $rbp = $rsp\n' \
        --send-after "ddb{0}> " --send 'trace\n' --send-after "ddb{0}> " --send 'set $rbp = $rsi+200\n' \
        --send-after "ddb{0}> " --send 'continue\n' \
        --expect "NMI ... going to debugger" --expect "Stopped at      0x4" --expect "cs                              0x23" \
        --expect "ss                              0x1b" --expect "Bad user frame pointer: 0x" --expect "init: registers ok" --expect "init: x87 pointers clear" --expect "init: traps ok"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init \
        --monitor-after "init: a second of interrupts" --monitor nmi --send-after "{" --send 'machine ddbcpu {{ddbmp_via1}}\n' \
        --send-after "{{ddbmp_via1_prompt}}" --send 'machine ddbcpu 1\n' --send-after "ddb{1}> " --send 'machine cpuinfo\n' \
        --send-after "ddb{1}> " --send 'machine ddbcpu 0\n' \
        --send-after "ddb{0}> " --send 'machine startcpu 1\n' --send-after "ddb{0}> " --send 'machine cpuinfo\n' \
        --send-after "ddb{0}> " --send 'machine stopcpu 1\n' --send-after "ddb{0}> " --send 'machine cpuinfo\n' \
        --send-after "ddb{0}> " --send 'continue\n' \
        --expect "NMI ... going to debugger" --expect "    0: stopped" --expect "*   1: ddb" --expect "*   0: ddb" \
        --expect "    1: running" --expect "    1: stopped" --expect "init: registers ok" --expect "init: traps ok" \
        --expect "init exited with status 0 (signal 0)"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest iretq \
        --expect "selftest: a way out refused in the kernel is the program's trap 4 at 0x" --expect "init: registers ok" --expect "init: traps ok"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest sysret --reject "was sysretq" \
        --expect "selftest: the way out to 0x7fffffffffff was iretq" --expect "selftest: the way out to 0x800000000000 was iretq" \
        --expect "selftest: the way out to 0xffff7fffffffffff was iretq" --expect "selftest: the way out to 0xffffffff81000000 was iretq" \
        --expect "init: broken signal frames ok"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest special --status 35 \
        --send-after "ddb{0}> " --send 'w/q 0x1000 1\n' --send-after "ddb{0}> " --send 'continue\n' \
        --expect "NMI ... going to debugger" --expect "Faulted in DDB; continuing..." --expect "selftest: nmi and back ok" \
        --expect "fatal double fault in supervisor mode" --expect "panic: trap type 13, code=0"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest tlb \
        --expect "selftest: tlb ok: {{aps}} cpus told"
    EMIBSD_CPU=max {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest tlb \
        --expect "selftest: tlb ok: {{aps}} cpus told"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest storm \
        {{storm_amd64}} --expect "selftest: {{ncpu}} cpus running" \
        --expect "selftest: storm ok: 8 sessions of ddb in " --expect " rounds, {{aps}} cpus told in each"

# amd64's floating point registers (N10.5.1): two threads whose registers stay their own, on a processor
# without XSAVE and on one with it (`selftest=fpu`), with the debugger's trace of the one that does not run,
# down to the function it began in (`trampoline_run`, or `trampoline` when the compiler makes the one's
# call a jump); and a plain boot on the one with XSAVE, whose signal frames have the extended state too.
# Part of `smoke`; nothing for arm64.
smoke-fpu: (build-amd64 "--features qemu") build-init-amd64 efiboot-images-amd64
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest fpu \
        --expect "selftest: trace of a thread that does not run:" --expect-fn 'trampoline_run|trampoline' --expect "end trace frame: 0x0, count: " \
        --expect "selftest: fpu ok: 2 threads, 400 times away and back to their own registers, fxsave of 512 bytes, x87 pointers reset before each load"
    EMIBSD_CPU=max {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest fpu \
        --expect "selftest: fpu ok: 2 threads, 400 times away and back to their own registers, xsaveopt of 576 bytes"
    EMIBSD_CPU=max {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image init --expect-root {{mp_amd64}} {{plain_amd64}} \
        --expect "init: extended state's header ok"

# amd64's interrupts and the devices that make them (N10.5.1). One that waited for the level and ran
# when it fell, and one that came in on top of another's handler (`selftest=intr`), on QEMU's plain
# processor and on the one with all it has (`EMIBSD_CPU=max`); a device's by its pin, by MSI and by
# MSI-X (`selftest=pci`, with an e1000e for it), on the root bus and behind a root port, with virtio
# disks behind another and behind a PCI bridge. With the image on a virtio disk, sd0 (`--boot-on
# virtio`), its first blocks have the checksum of the image's, and are written, read back and put back
# (`selftest=disk`), and the AHCI controller has QEMU's own DVD drive, cd0, with no disc in it, which
# nothing may read; the same with devices that have no MSI-X, so that they interrupt by their pin
# (`--virtio-pin`). A line typed at com0 and one longer than its FIFO, through `/dev/cons` and by its
# interrupt (`selftest=com`); and with acpi(4) disabled (`boot -c`) the same port at isa(4), where a
# machine without ACPI has it, and every device interrupts by the i8259's lines, the disk of the root
# among them. Part of `smoke`; nothing for arm64.
#
# `no_em`: the check of the PCI interrupts has the e1000e to itself, so em(4), which attaches it since
# N10.5.4, is disabled for that boot (`boot -c`).
no_em := "--boot-flags -c --send-after 'UKC> ' --send 'disable em\\n' --send-after 'UKC> ' --send 'quit\\n' " + \
    "--expect 'em* disabled' --reject 'em0 at pci'"
smoke-intr: (build-amd64 "--features qemu") build-init-amd64 efiboot-images-amd64
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest intr \
        --expect "selftest: intr ok: one waited for the level, a higher one came in"
    EMIBSD_CPU=max {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest intr \
        --expect "selftest: intr ok: one waited for the level, a higher one came in"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest pci --nic e1000e {{no_em}} \
        --expect "selftest: pci pin ok: one interrupt by apic" --expect "selftest: pci msi ok: one interrupt by msi" \
        --expect "selftest: pci msix ok: one interrupt by msix"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest pci \
        --nic e1000e --nic-bridge --pci-bridges {{no_em}} --reject "not configured by system firmware" \
        --expect "ppb0 at pci0 dev 2 function 0 vendor 0x1b36 product 0x000c rev 0x00: apic 0 int 22" \
        --expect "product 0x10d3 (class network subclass ethernet, rev 0x00) at pci1 dev 0 function 0 not configured" \
        --expect "virtio1 at pci2 dev 0 function 0 vendor 0x1af4 product 0x1042 rev 0x01" --expect "virtio1: msix per-VQ" \
        --expect "virtio2 at pci3 dev 1 function 0 vendor 0x1af4 product 0x1001 rev 0x00" --expect "virtio2: msix per-VQ" \
        --expect "selftest: pci pin ok: one interrupt by apic" --expect "selftest: pci msi ok: one interrupt by msi" \
        --expect "selftest: pci msix ok: one interrupt by msix"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --expect-root {{disk_amd64}} --boot-on virtio --selftest disk \
        --expect "virtio0: msix per-VQ" --expect "virtio1: msix per-VQ" --expect "root on sd0a " \
        --expect "cd0 at scsibus2 targ 2 lun 0: <QEMU, QEMU DVD-ROM, 2.5+> removable" --reject "Check Condition" \
        --expect "selftest: ping 10.0.2.2: echo reply received"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --expect-root {{disk_amd64}} --boot-on virtio --virtio-pin --selftest disk \
        --expect "virtio0: apic 0 int " --expect "virtio1: apic 0 int " --reject "msix per-VQ" --expect "root on sd0a " \
        --expect "selftest: ping 10.0.2.2: echo reply received"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest com \
        --send-after "selftest: com: type a line" --send 'hello over com0, by its interrupt\n' \
        --expect "selftest: com: this line has more characters than the UART takes at once: hello over com0, by its interrupt" \
        --expect "selftest: com ok:"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image init --expect-root --boot-flags -c \
        --send-after 'UKC> ' --send 'disable acpi\n' --send-after 'UKC> ' --send 'quit\n' \
        --expect "acpi0 disabled" --reject "acpi0 at bios0" --expect "isa0 at mainbus0" \
        --expect "com0 at isa0 port 0x3f8/8 irq 4: ns16550a, 16 byte fifo" --expect "com0: console" \
        --expect "ahci0 at pci0 dev 31 function 2 vendor 0x8086 product 0x2922 rev 0x02: irq " \
        --reject "init: FAILED" --expect "init: traps ok" --expect "init: vfs ok" --expect "init exited with status 0 (signal 0)"

# amd64's crash dumps (N10.5.1), of the panic that init's end is where nobody ends QEMU before it
# (`--dump`), each read back from the image's swap partition: on the virtio disk while the other processor
# hangs (`selftest=silent`); on the AHCI one while another thread keeps the lock of acpi(4)'s interpreter
# (`selftest=acpilock`): the way down waits a second or two at most for the one, and one for the other; and
# of 4 GB, some of it above the 4 GB that a disk reaches, which goes through the kernel's own memory below.
# The same hang from ddb, by its `boot crash`, with no panic. Part of `smoke`; nothing for arm64.
smoke-dump: (build-amd64 "--features qemu") build-init-amd64 efiboot-images-amd64
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --expect-root --status 0 --dump {{dump_amd64}} --boot-on virtio --memory 256M --selftest silent \
        --expect "root on sd0a " --expect "selftest: cpu1 is silent" --expect "selftest: a page moved without an answer" \
        --expect "dumping to dev 4,1 offset "
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --expect-root --status 0 --dump {{dump_amd64}} --memory 256M --selftest acpilock \
        --expect "selftest: acpi's lock is kept" --expect "root on sd1a " --expect "dumping to dev 4,65 offset "
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --expect-root --status 0 --dump {{dump_amd64}} --boot-on virtio --memory 4G --timeout 600 \
        --expect "root on sd0a " --expect "dumping to dev 4,1 offset "
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --expect-root \
        --selftest silent --status 0 --send-after "ddb{0}> " --send 'boot crash\n' --reject "init: FAILED" \
        --expect "selftest: cpu1 is silent" --expect "selftest: a page moved without an answer" --expect "rebooting..."

# amd64's cpu_reset, from ddb (N10.5.1): the keyboard controller resets the machine, and the next boot's
# message buffer still has this one's lines (`dmesg` in its ddb; with memory above 4 GB, since the firmware
# writes over the end of what is below it at every start); and, on a machine without that controller
# (`--no-i8042`), the fault that the processor cannot deliver does. smoke-power resets by reboot(8). Part of
# `smoke`; nothing for arm64.
smoke-reset: (build-amd64 "--features qemu") build-init-amd64 efiboot-images-amd64
    {{xtask}} smoke {{reject}} {{smp}} --memory 4G --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --boot-flags -d --reboot --until-seen \
        --send-after "ddb{0}> " --send 'boot reboot\n' --send-after "ddb{0}> " --send 'set $lines = 0\n' \
        --send-after "ddb{0}> " --send 'dmesg\n' \
        --send-after "rebooting..." --send '\n' --send-after "ddb{0}> " --send 'show registers\n' --expect "rflags  "
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --boot-flags -d --no-i8042 --status 0 \
        --send-after "ddb{0}> " --send 'boot reboot\n' --expect "rebooting..."

# M8: OpenBSD's init(8) and ksh(1) from the ffs ramdisk, driven over the serial console. Needs
# `just userland` (the ramdisk image); stops once every expected line was seen.
smoke-shell: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-shell: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --boot-flags -s --expect-root --until-seen \
        --send-after "RETURN for sh:" --send '\n' \
        --send-after "# " --send 'uname -a\n' --send-after "GENERIC#" --send 'uname -sr\n' \
        --send-after "EmiBSD 8.0" --send 'cat /etc/motd\n' \
        --send-after "Welcome to EmiBSD" --send 'ls /\n' \
        --send-after "bin  bsd  dev" --send 'ls /sbin\n' \
        --expect "root on sd1a (454649424f4f5430.a) swap on sd1b dump on sd1b" \
        --expect "Enter pathname of shell or RETURN for sh:" \
        --expect " 8.0 GENERIC#" --expect "amd64" \
        --expect "Welcome to EmiBSD 8.0: OpenBSD's init(8) and ksh(1)" \
        --expect "bin  bsd  dev  etc  home mnt  root sbin tmp  usr  var" --expect "pfctl"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --boot-flags -s --expect-root --until-seen \
        --send-after "RETURN for sh:" --send '\n' \
        --send-after "# " --send 'uname -a\n' --send-after "GENERIC#" --send 'uname -sr\n' \
        --send-after "EmiBSD 8.0" --send 'cat /etc/motd\n' \
        --send-after "Welcome to EmiBSD" --send 'ls /\n' \
        --send-after "bin  bsd  dev" --send 'ls /sbin\n' \
        --expect "root on sd1a (454649424f4f5430.a) swap on sd1b dump on sd1b" \
        --expect "Enter pathname of shell or RETURN for sh:" \
        --expect " 8.0 GENERIC#" --expect "arm64" \
        --expect "Welcome to EmiBSD 8.0: OpenBSD's init(8) and ksh(1)" \
        --expect "bin  bsd  dev  etc  home mnt  root sbin tmp  usr  var" --expect "pfctl"

# smoke-login's `#!` script (M14), typed at the shell prompt.
script_line := 'echo "#!/bin/sh" >/tmp/s; echo "echo sh-ran-\$((6*7))-\$0-\$1" >>/tmp/s; chmod +x /tmp/s; /tmp/s ok\n'
ksh_line := 'echo "#!/bin/ksh" >/tmp/k; echo "(( y = 6 * 7 )); echo ksh-arith-\$y" >>/tmp/k; chmod 755 /tmp/k; /tmp/k\n'

# M8b: a plain boot of the ramdisk goes multi-user: init(8) runs /etc/rc (`rc: multi-user`),
# then getty(8) on tty00 prints `login:`; the session logs in as root (the test image's
# password, docs/SETUP.md) and runs `id` and `uname -a`, then checks that the clock came from
# the time-of-day chip (mc146818 on amd64, the UEFI runtime services, efi0, on arm64): later
# than 2026-10-03 (1790985600), a day past the ramdisk's fixed file system time, which is
# what the kernel would run on without one. `rtc-$x` keeps the echoed command line from
# matching. M14: a two-line `#!/bin/sh` script, made executable and run with one argument,
# prints `sh-ran-42-/tmp/s-ok` through the kernel's `exec_script.c` ($0 is the script's path,
# $1 its argument; `$((6*7))` keeps the echoed line from matching), then a `#!/bin/ksh` one
# with `(( ))` arithmetic prints `ksh-arith-42` (`\$y` likewise). Part of `smoke`.
smoke-login: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-login: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send 'id\n' --send-after "uid=0(root)" --send 'uname -a\n' \
        --send-after " 8.0 GENERIC#" --send 'x=ok; [ $(date +%s) -gt 1790985600 ] && echo rtc-$x\n' \
        --send-after "rtc-ok" --send '{{script_line}}' \
        --send-after "sh-ran-42-/tmp/s-ok" --send '{{ksh_line}}' \
        --expect "rc: multi-user" --expect "EmiBSD/amd64 (Amnesiac) (tty00)" \
        --expect "uid=0(root)" --expect " 8.0 GENERIC#" --expect "amd64" --expect "rtc-ok" \
        --expect "sh-ran-42-/tmp/s-ok" --expect "ksh-arith-42"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send 'id\n' --send-after "uid=0(root)" --send 'uname -a\n' \
        --send-after " 8.0 GENERIC#" --send 'x=ok; [ $(date +%s) -gt 1790985600 ] && echo rtc-$x\n' \
        --send-after "rtc-ok" --send '{{script_line}}' \
        --send-after "sh-ran-42-/tmp/s-ok" --send '{{ksh_line}}' \
        --expect "rc: multi-user" --expect "EmiBSD/arm64 (Amnesiac) (tty00)" \
        --expect "uid=0(root)" --expect " 8.0 GENERIC#" --expect "arm64" --expect "rtc-ok" \
        --expect "sh-ran-42-/tmp/s-ok" --expect "ksh-arith-42"

# The pointer authentication keys of each process (arm64; amd64 has none), on a CPU model that
# has them: the smokes' default, cortex-a72, does not. Logs in as `smoke-login` does, then
# `difftest syscalls pauth`: every key signs, a child of fork(2) and of vfork(2) computes its
# parent's signatures, an execve(2) gets other keys, a corrupted signature is SIGILL with
# ILL_ILLOPC (trap.c:411-415: this CPU has FPAC); and `difftest syscalls pauth move`: twice
# as many processes as CPUs (four at least), with keys of their own, each signing the same
# again at every turn while it moves between the CPUs. `DIFFERS` and `SAME` are difftest's two failures. The programs of
# the image sign their return addresses, so the boot itself needs the copy at fork.
# `sve=off` as in diff-openbsd's run on this model. Part of `smoke`.
smoke-pauth: (build-arm64 "--features qemu") efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-pauth: no ramdisk image; run just userland first"; exit 1; }
    EMIBSD_CPU=neoverse-n2,sve=off {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send 'difftest syscalls pauth\n' \
        --send-after "bad: sig" --send 'difftest syscalls pauth move\n' \
        --reject "DIFFERS" --reject "SAME" --reject "child failed" \
        --expect "ia signs" --expect "da signs" --expect "ib signs" --expect "db signs" --expect "ga signs" \
        --expect "fork ia equal" --expect "fork da equal" --expect "fork ib equal" --expect "fork db equal" --expect "fork ga equal" \
        --expect "vfork ia equal" --expect "vfork da equal" --expect "vfork ib equal" --expect "vfork db equal" --expect "vfork ga equal" \
        --expect "exec ia new" --expect "exec da new" --expect "exec ib new" --expect "exec db new" --expect "exec ga new" \
        --expect "bad: sig 4 code 1" --expect "move equal" --expect "move cpus 2"

# A program's registers, whole, from every way out of the kernel (N10.5.5). Logs in as
# `smoke-login` does, then the steps of `difftest` that `just diff-openbsd` compares with OpenBSD's:
# `syscalls regs` (on amd64 tools/difftest/regs_amd64.c: each kind of system call's end, each trap that
# a handler survives, the clock, switches, another processor, signals, fork(2) and its kin, execve(2);
# it says which of sysretq and iretq each case came back by), `syscalls entry` and `syscalls traps`.
# amd64 then runs `regs-load`: the same in more processes than processors, a timer's signals on top. A
# register that is not what it was is `WRONG`; two traps that QEMU's own processor does not raise are
# counted apart (`with nothing compared`); a way out never taken is `NEVER`; a load with few forced
# switches, or moves to another processor, is `FAILED`. `ymm: off` is what the kernel does until N10.7.2,
# and then it is `whole`. arm64's `misaligned sp` raises nothing here: QEMU's
# processor leaves that check out (SCTLR_EL1.SA0 is set), and OpenBSD says the same on it. Part of `smoke`.
regs_cases_amd64 := "--expect 'a call that succeeds: ok, back by sysretq' --expect 'a call that fails: ok, back by sysretq' " + \
    "--expect 'an unknown call: ok, back by sysretq' --expect 'a call that sleeps: ok, back by sysretq' " + \
    "--expect 'a call read again: ok, the handler by sysretq, back by sysretq' " + \
    "--expect 'a call interrupted: ok, the handler by sysretq, back by iretq' " + \
    "--expect 'a sleep without selectors: ok, back by sysretq' --expect 'a fresh page: ok, back by iretq' " + \
    "--expect 'a page copied on write: ok, back by iretq' --expect 'interrupts: ok, back by iretq' " + \
    "--expect 'signals: ok, the handler by iretq, back by iretq' " + \
    "--expect 'one signal: ok, the handler by sysretq, back by iretq' " + \
    "--expect 'a signal in a signal: ok, the handler by sysretq, back by iretq' " + \
    "--expect 'a frame rewritten: ok, the handler by sysretq' --expect 'a child of fork: ok, back by sysretq' " + \
    "--expect 'a child of vfork: ok, back by sysretq' --expect 'a thread: ok, back by sysretq' " + \
    "--expect 'forced switches: ok, back by iretq' --expect 'another processor: ok, back by sysretq and iretq' " + \
    "--expect 'trap: int3: ok, the handler by iretq, back by iretq' --expect 'trap: a step: ok' " + \
    "--expect 'trap: a division by zero: ok, the handler by iretq, back by iretq, its x87 control new, its mxcsr new' " + \
    "--expect 'trap: an x87 exception: ok, the handler by iretq, back by iretq, its x87 control kept, its mxcsr new' " + \
    "--expect 'trap: hlt: ok' " + \
    "--expect 'trap: a read of no address: ok' --expect 'trap: a push to data: ok' " + \
    "--expect 'trap: a push to no address: ok, the handler by iretq, back by iretq, trap 4' " + \
    "--expect 'trap: a write of a read-only page: ok' --expect 'trap: a jump to data: ok' " + \
    "--expect 'trap: a jump to the kernel: ok' --expect 'execve: ok, back by iretq' " + \
    "--expect 'cases: 42, 40 whole, 2 with nothing compared, 0 WRONG' " + \
    "--expect 'ways out of a system call: sysretq seen, iretq seen' --expect 'ymm: off' --expect 'load: whole' "
smoke-regs: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-regs: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send 'difftest syscalls regs\n' \
        --send-after "ways out of a system call:" --send 'difftest syscalls entry; difftest syscalls traps\n' \
        --send-after "xorps: no signal" --send 'difftest regs-load 10\n' \
        --reject ": WRONG" --reject "NEVER" --reject "load: FAILED" {{regs_cases_amd64}} \
        --expect "stackpivot: sig 11" --expect "int-syscall: exit 2" --expect "unpinned-svc: sig 6" \
        --expect "ud2: sig 4 code 5" --expect "int3: sig 5 code 1" --expect "div by 0: sig 8 code 1" \
        --expect "hlt: sig 11 code 1" --expect "xorps: no signal"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send 'difftest syscalls regs; difftest syscalls entry; difftest syscalls traps\n' \
        --expect "syscall: ok" --expect "fault: ok" --expect "interrupt: ok" --expect "signal: ok" \
        --expect "stackpivot: sig 11" --expect "int-syscall: sig 6" --expect "unpinned-svc: sig 6" \
        --expect "udf #0: sig 4" --expect "brk #1: sig 5" --expect "misaligned sp: no signal" --expect "fmov d0, x0: no signal"

# M9a: the routing socket and the `net.route` sysctl from userland. Logs in as `smoke-login`
# does, then runs OpenBSD's route(8) (`show`: a routing socket, then NET_RT_DUMP through
# sysctl(2); `get`: RTM_GET written to the routing socket and its answer read back) and
# ifconfig(8) (getifaddrs(3): NET_RT_IFLIST, then interface ioctls on an AF_INET socket). The kernel's network self-test configured vio0 (10.0.2.15) and the default route
# through 10.0.2.2 before init ran. Part of `smoke`.
smoke-route: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-route: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send 'route -n show -inet\n' \
        --send-after "# " --send 'route -n get 8.8.8.8\n' \
        --send-after "# " --send 'ifconfig -a\n' \
        --expect "rc: multi-user" --expect "Internet:" --expect "default            10.0.2.2" \
        --expect "10.0.2/24" --expect "gateway: 10.0.2.2" --expect "interface: vio0" \
        --expect "lo0: flags=" --expect "vio0: flags=" {{https_run}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send 'route -n show -inet\n' \
        --send-after "# " --send 'route -n get 8.8.8.8\n' \
        --send-after "# " --send 'ifconfig -a\n' \
        --expect "rc: multi-user" --expect "Internet:" --expect "default            10.0.2.2" \
        --expect "10.0.2/24" --expect "gateway: 10.0.2.2" --expect "interface: vio0" \
        --expect "lo0: flags=" --expect "vio0: flags=" {{https_run}}

# M9+, part of `smoke-route` (so `ci` covers the LibreSSL build): ftp(1) and nc(1) run
# (usage), `/etc/ssl` holds `cert.pem` and the test CA, and ftp resolves `emibsd-host` through
# `/etc/hosts` (`Trying 10.0.2.2...`) and fails at the TCP step with status 1 (no TCP in the
# kernel yet: `socket: Protocol not supported`; with TCP and no server: connection refused).
# Lines stay short for arm64's pluart.
https_run := "--send-after '# ' --send 'ls -l /etc/ssl\\n' --send-after '# ' --send 'ftp -? ; nc -h\\n' " + \
    "--send-after '# ' --send 'u=https://emibsd-host:8443/hello.txt\\n' " + \
    "--send-after '# ' --send 'ftp -v -o - $u; echo ftp-exit=$?\\n' " + \
    "--expect emibsd-test-ca.pem --expect 'usage: ftp' --expect 'usage: nc' " + \
    "--expect 'Trying 10.0.2.2...' --expect ftp-exit=1"

# M9+ (docs/ROADMAP.md, "M9+ Network completion"): HTTPS from userland against TLS servers on
# this machine (`--https-server`: `openssl s_server` with the test CA's certificates, reached
# by the guest as `emibsd-host`, 10.0.2.2; docs/SETUP.md, "The test CA"). Logs in as root,
# fetches `hello.txt` with ftp(1) trusting the test CA, is refused by the self-signed server
# (`certificate verification failed`), and has a line echoed back over TLS by nc(1) (`-c`,
# `-R` the CA, `-e` the expected name). Needs `just userland`. Part of `smoke`.
smoke-https: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-https: no ramdisk image; run just userland first"; exit 1; }
    @mkdir -p target/https-www && echo 'hello from emibsd-host over https' >target/https-www/hello.txt
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen {{https_check}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen {{https_check}}

https_check := "--https-server target/https-www:8443:trusted --https-server target/https-www:8444:echo " + \
    "--https-server target/https-www:8445:untrusted " + \
    "--send-after login: --send 'root\\n' --send-after Password: --send 'emibsd\\n' " + \
    "--send-after '# ' --send 'date; c=cafile=/etc/ssl/emibsd-test-ca.pem\\n' " + \
    "--send-after '# ' --send 'h=emibsd-host; u=https://emibsd-host\\n' " + \
    "--send-after '# ' --send 'ftp -S $c -o - $u:8443/hello.txt\\n' " + \
    "--send-after '# ' --send 'ftp -S $c -o - $u:8445/hello.txt\\n' " + \
    "--send-after '# ' --send 'r=\"-R /etc/ssl/emibsd-test-ca.pem\"\\n' " + \
    "--send-after '# ' --send 'echo emibsd-$((6*7))-echo | nc -w 5 -c $r -e $h $h 8444\\n' " + \
    "--expect 'rc: multi-user' --expect 'hello from emibsd-host over https' " + \
    "--expect 'certificate verification failed' --expect emibsd-42-echo"

# M9+, outside `smoke` and `ci` (it needs the Internet): ftp(1) fetches a small file from
# https://www.openbsd.org, resolving the name through QEMU's DNS (10.0.2.3, `/etc/resolv.conf`)
# and verifying the server with LibreSSL's default bundle, `/etc/ssl/cert.pem`. Needs TCP.
smoke-internet: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-internet: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen {{internet_check}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen {{internet_check}}

internet_check := "--send-after login: --send 'root\\n' --send-after Password: --send 'emibsd\\n' " + \
    "--send-after '# ' --send 'ftp -o - https://www.openbsd.org/robots.txt\\n' " + \
    "--expect 'rc: multi-user' --expect 'User-agent:'"

# Diagnostic tools stage 2: OpenBSD's ps(1), fstat(1) and vmstat(8) over libkvm's sysctl(2)
# paths (kern.proc, kern.proc_args, kern.file, vm.uvmexp, hw.diskstats, kern.intrcnt,
# kern.pool, kern.malloc), df(1) and mount(8) over getfsstat(2), and sysctl(8)'s
# kern.timecounter (arm64 runs on agtimer; amd64 offers i8254, tsc, acpihpet0 and acpitimer0
# and runs on the TSC once acpihpet0 calibrated it, quality 2000, else on acpihpet0 with the
# TSC at -1000, as OpenBSD does when every calibration round is disturbed). Logs in as `smoke-login`
# does; `echo diag-$((40+2))` marks the end. vmstat's disk columns are the first two disks
# of hw.disknames: on both archs now sd0 (the virtio-blk disk) and sd1 (the boot image: on
# arm64 a vioblk, on amd64 port 0 of q35's AHCI controller since ahci(4), M13; before it the
# amd64 header read `sd0 rd0`). Part of `smoke`. N4.7: the login shell's terminal through
# `/dev/tty` (ctty, the vnode path), script(1) on a pair from `/dev/ptm` (PTMGET, both
# ioctl paths), and pstat(8)'s `-t` over kern.ttycount and kern.tty.ttyinfo. The
# `kill -TERM` step waits until ps(1) shows the background job as `sleep`: a SIGTERM that
# reaches ksh's forked child before its exec is caught by the trap handler it inherited and
# then forgotten (bin/ksh/jobs.c exchild, trap.c cleartraps), on OpenBSD too, and the job
# exits 0; after 500 looks without `sleep` the step says so and `rc=143` is never seen.
smoke-diag: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-diag: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send 'ps -ax\n' \
        --send-after "# " --send 'ps -aux\n' \
        --send-after "# " --send 'fstat\n' \
        --send-after "# " --send 'vmstat\n' \
        --send-after "# " --send 'vmstat -i\n' \
        --send-after "# " --send 'vmstat -s\n' \
        --send-after "# " --send 'vmstat -m\n' \
        --send-after "# " --send 'df\n' \
        --send-after "# " --send 'mount\n' \
        --send-after "# " --send 'sysctl kern.timecounter\n' \
        --send-after "# " --send 'echo diag-$((40+2))\n' \
        --send-after "# " --send 'sleep 5 & p=$! n=0; until [ "$(ps -ocomm= -p$p)" = sleep ]; do [ $((n+=1)) -lt 500 ] || break; done; [ $n -lt 500 ] && kill -TERM $p || echo diag: sleep never ran; wait $p; echo rc=$?\n' \
        --send-after "# " --send 'echo ctty-$((6*7)) > /dev/tty\n' \
        --send-after "# " --send 'script -c tty /dev/null\n' \
        --send-after "# " --send 'pstat -t\n' \
        --expect "rc: multi-user" --expect " /sbin/init" --expect " -ksh (ksh)" \
        --expect "root         1  " \
        --expect "USER     CMD          PID   FD MOUNT" --expect "root     ksh" \
        --expect "rw    tty00" --expect "sr sd0 sd1  int" \
        --expect "interrupt                       total     rate" --expect "/com0" \
        --expect "bytes per page" --expect "Memory statistics by bucket size" \
        --expect "Memory resource pool statistics" --expect "/dev/sd1a       " \
        --expect "/dev/sd1a on / type ffs (local)" --expect "diag-42" --expect "rc=143" \
        --expect "ctty-42" --expect "/dev/ttyp" --expect "Script done, output file is /dev/null" \
        --expect "terminal device" --expect "  tty00 " \
        --expect "kern.timecounter.hardware=" \
        --expect "kern.timecounter.choice=i8254(0) acpihpet0(1000) tsc(" --expect ") acpitimer0(1000)"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send 'ps -ax\n' \
        --send-after "# " --send 'ps -aux\n' \
        --send-after "# " --send 'fstat\n' \
        --send-after "# " --send 'vmstat\n' \
        --send-after "# " --send 'vmstat -i\n' \
        --send-after "# " --send 'vmstat -s\n' \
        --send-after "# " --send 'vmstat -m\n' \
        --send-after "# " --send 'df\n' \
        --send-after "# " --send 'mount\n' \
        --send-after "# " --send 'sysctl kern.timecounter\n' \
        --send-after "# " --send 'echo diag-$((40+2))\n' \
        --send-after "# " --send 'sleep 5 & p=$! n=0; until [ "$(ps -ocomm= -p$p)" = sleep ]; do [ $((n+=1)) -lt 500 ] || break; done; [ $n -lt 500 ] && kill -TERM $p || echo diag: sleep never ran; wait $p; echo rc=$?\n' \
        --send-after "# " --send 'echo ctty-$((6*7)) > /dev/tty\n' \
        --send-after "# " --send 'script -c tty /dev/null\n' \
        --send-after "# " --send 'pstat -t\n' \
        --expect "rc: multi-user" --expect " /sbin/init" --expect " -ksh (ksh)" \
        --expect "root         1  " \
        --expect "USER     CMD          PID   FD MOUNT" --expect "root     ksh" \
        --expect "rw    tty00" --expect "sr sd0 sd1  int" \
        --expect "interrupt                       total     rate" --expect "/pluart0" \
        --expect "bytes per page" --expect "Memory statistics by bucket size" \
        --expect "Memory resource pool statistics" --expect "/dev/sd1a       " \
        --expect "phpool       112" --expect "mbufpl       256" \
        --expect "percpumem     {{percpumem}}" --expect "plcache      128" \
        --expect "/dev/sd1a on / type ffs (local)" --expect "diag-42" --expect "rc=143" \
        --expect "ctty-42" --expect "/dev/ttyp" --expect "Script done, output file is /dev/null" \
        --expect "terminal device" --expect "  tty00 " \
        --expect "kern.timecounter.hardware=agtimer" --expect "kern.timecounter.choice=agtimer(0)"

# M9b/M9c harness: two VMs of one arch at once (`cargo xtask smoke2`), each with vio0 on QEMU's
# user network and vio1 on a private link between the two (docs/SETUP.md, "Two VMs"). Both log
# in as root, give vio1 an address on 192.168.77.0/24 and ping each other across the link.
# N6.4c2 (U14 (b)): each then pings the other with 2000 data bytes, an IPv4 datagram of 2028
# bytes over vio1's MTU of 1500: the request and the reply fragmented on the wire and
# reassembled by the kernel's ip_reass, all three answered.
smoke-link: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-link: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke2 {{reject}} {{smp}} --arch amd64 --image tree \
        --both-send-after "login:" --both-send 'root\n' --both-send-after "Password:" --both-send 'emibsd\n' \
        --a-send-after "# " --a-send 'ifconfig vio1 inet 192.168.77.1/24 up\n' \
        --a-send-after "# " --a-send 'ping -c 10 192.168.77.2\n' \
        --a-send-after "# " --a-send 'ping -c 3 -s 2000 192.168.77.2\n' \
        --b-send-after "# " --b-send 'ifconfig vio1 inet 192.168.77.2/24 up\n' \
        --b-send-after "# " --b-send 'ping -c 10 192.168.77.1\n' \
        --b-send-after "# " --b-send 'ping -c 3 -s 2000 192.168.77.1\n' \
        --a-expect "vio1 at virtio1: 1 queue, address 52:54:00:bb:00:01" \
        --b-expect "vio1 at virtio1: 1 queue, address 52:54:00:bb:00:02" \
        --a-expect "bytes from 192.168.77.2: icmp_seq=" --b-expect "bytes from 192.168.77.1: icmp_seq=" \
        --a-expect "3 packets transmitted, 3 packets received" \
        --b-expect "3 packets transmitted, 3 packets received"
    {{xtask}} smoke2 {{reject}} {{smp}} --arch arm64 --image tree \
        --both-send-after "login:" --both-send 'root\n' --both-send-after "Password:" --both-send 'emibsd\n' \
        --a-send-after "# " --a-send 'ifconfig vio1 inet 192.168.77.1/24 up\n' \
        --a-send-after "# " --a-send 'ping -c 10 192.168.77.2\n' \
        --a-send-after "# " --a-send 'ping -c 3 -s 2000 192.168.77.2\n' \
        --b-send-after "# " --b-send 'ifconfig vio1 inet 192.168.77.2/24 up\n' \
        --b-send-after "# " --b-send 'ping -c 10 192.168.77.1\n' \
        --b-send-after "# " --b-send 'ping -c 3 -s 2000 192.168.77.1\n' \
        --a-expect "vio1 at virtio30: 1 queue, address 52:54:00:bb:00:01" \
        --b-expect "vio1 at virtio30: 1 queue, address 52:54:00:bb:00:02" \
        --a-expect "bytes from 192.168.77.2: icmp_seq=" --b-expect "bytes from 192.168.77.1: icmp_seq=" \
        --a-expect "3 packets transmitted, 3 packets received" \
        --b-expect "3 packets transmitted, 3 packets received"

# M9b: a wg(4) tunnel between the two VMs of `smoke-link`, configured with OpenBSD's
# ifconfig(8): wg0 is 10.77.0.1 on A and 10.77.0.2 on B, the outer endpoints are vio1's
# addresses, the keys are RFC 7748's test vectors (A = Alice, B = Bob). Each side pings the
# other through the tunnel, then `ifconfig wg0` shows the peer's handshake. Then A loads a pf
# rule on wg0 (M9d): the tunnel's ping is blocked, and passes again after `pfctl -d`.
smoke-wg: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-wg: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke2 {{reject}} {{smp}} --arch amd64 --image tree \
        --both-send-after "login:" --both-send 'root\n' --both-send-after "Password:" --both-send 'emibsd\n' \
        --a-send-after "# " --a-send 'ifconfig vio1 inet 192.168.77.1/24 up\n' \
        --a-send-after "# " --a-send 'ifconfig wg0 create wgport 51820 wgkey dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\n' \
        --a-send-after "# " --a-send 'ifconfig wg0 wgpeer 3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08= wgendpoint 192.168.77.2 51820 wgaip 10.77.0.2/32\n' \
        --a-send-after "# " --a-send 'ifconfig wg0 inet 10.77.0.1/24 up\n' \
        --a-send-after "# " --a-send 'ping -c 15 10.77.0.2\n' \
        --a-send-after "packet loss" --a-send 'ifconfig wg0\n' \
        --a-send-after "last handshake: " --a-send "echo 'block drop quick on wg0 inet proto icmp' | pfctl -e -f -\n" \
        --a-send-after "# " --a-send 'pfctl -sr\n' \
        --a-send-after "# " --a-send 'ping -c 2 -w 2 10.77.0.2 || echo wg-blocked-$((4+4))\n' \
        --a-send-after "# " --a-send 'pfctl -d\n' \
        --a-send-after "# " --a-send 'ping -c 1 10.77.0.2 && echo wg-passes-$((5+5))\n' \
        --b-send-after "# " --b-send 'ifconfig vio1 inet 192.168.77.2/24 up\n' \
        --b-send-after "# " --b-send 'ifconfig wg0 create wgport 51820 wgkey XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os=\n' \
        --b-send-after "# " --b-send 'ifconfig wg0 wgpeer hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo= wgendpoint 192.168.77.1 51820 wgaip 10.77.0.1/32\n' \
        --b-send-after "# " --b-send 'ifconfig wg0 inet 10.77.0.2/24 up\n' \
        --b-send-after "# " --b-send 'ping -c 15 10.77.0.1\n' \
        --b-send-after "packet loss" --b-send 'ifconfig wg0\n' \
        --a-expect "bytes from 10.77.0.2: icmp_seq=" --b-expect "bytes from 10.77.0.1: icmp_seq=" \
        --a-expect "wgpubkey hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=" --b-expect "wgpubkey 3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=" \
        --both-expect "last handshake: " \
        --a-expect "block drop quick on wg0 inet proto icmp all" --a-expect "wg-blocked-8" \
        --a-expect "pf disabled" --a-expect "wg-passes-10"
    {{xtask}} smoke2 {{reject}} {{smp}} --arch arm64 --image tree \
        --both-send-after "login:" --both-send 'root\n' --both-send-after "Password:" --both-send 'emibsd\n' \
        --a-send-after "# " --a-send 'ifconfig vio1 inet 192.168.77.1/24 up\n' \
        --a-send-after "# " --a-send 'ifconfig wg0 create wgport 51820 wgkey dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\n' \
        --a-send-after "# " --a-send 'ifconfig wg0 wgpeer 3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08= wgendpoint 192.168.77.2 51820 wgaip 10.77.0.2/32\n' \
        --a-send-after "# " --a-send 'ifconfig wg0 inet 10.77.0.1/24 up\n' \
        --a-send-after "# " --a-send 'ping -c 15 10.77.0.2\n' \
        --a-send-after "packet loss" --a-send 'ifconfig wg0\n' \
        --a-send-after "last handshake: " --a-send "echo 'block drop quick on wg0 inet proto icmp' | pfctl -e -f -\n" \
        --a-send-after "# " --a-send 'pfctl -sr\n' \
        --a-send-after "# " --a-send 'ping -c 2 -w 2 10.77.0.2 || echo wg-blocked-$((4+4))\n' \
        --a-send-after "# " --a-send 'pfctl -d\n' \
        --a-send-after "# " --a-send 'ping -c 1 10.77.0.2 && echo wg-passes-$((5+5))\n' \
        --b-send-after "# " --b-send 'ifconfig vio1 inet 192.168.77.2/24 up\n' \
        --b-send-after "# " --b-send 'ifconfig wg0 create wgport 51820 wgkey XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os=\n' \
        --b-send-after "# " --b-send 'ifconfig wg0 wgpeer hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo= wgendpoint 192.168.77.1 51820 wgaip 10.77.0.1/32\n' \
        --b-send-after "# " --b-send 'ifconfig wg0 inet 10.77.0.2/24 up\n' \
        --b-send-after "# " --b-send 'ping -c 15 10.77.0.1\n' \
        --b-send-after "packet loss" --b-send 'ifconfig wg0\n' \
        --a-expect "bytes from 10.77.0.2: icmp_seq=" --b-expect "bytes from 10.77.0.1: icmp_seq=" \
        --a-expect "wgpubkey hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=" --b-expect "wgpubkey 3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=" \
        --both-expect "last handshake: " \
        --a-expect "block drop quick on wg0 inet proto icmp all" --a-expect "wg-blocked-8" \
        --a-expect "pf disabled" --a-expect "wg-passes-10"

# M9a: OpenBSD's ifconfig(8) and ping(8) from the ramdisk, multi-user, logged in as root
# (`smoke-login`'s sends). vio0's address (10.0.2.15/24) and the default route through QEMU's
# gateway come from the kernel's boot self-test (`selftest: ping`), so no /etc/hostname.vio0
# is needed. N6.8: then netstat(1) (built by `just userland` since N6.8, the user's request
# of 2026-11-25 and his choice of 2026-11-26), after lo0 gets 127.0.0.1/8 (as
# netstart(8) gives it; the ramdisk's rc does not) and nc(1) listens on TCP port 7777:
# `netstat -rn` (sysctl NET_RT_DUMP: the default route, vio0's network, the loopback hosts of
# both families; no 127/8 network route, which OpenBSD's in_ifinit adds for no loopback),
# `netstat -an` (sysctl KERN_FILE through libkvm: the listening socket) and `netstat -s -p
# tcp` (sysctl TCPCTL_STATS). Only the lines whose columns do not depend on traffic are
# expected (the Refs and Use counts are not). Part of `smoke`.
netstat_sends := "--send-after '# ' --send 'ifconfig lo0 inet 127.0.0.1/8 up; nc -l 7777 & sleep 1\\n' " + \
    "--send-after '# ' --send 'netstat -rn\\n' " + \
    "--send-after '# ' --send 'netstat -an\\n' " + \
    "--send-after '# ' --send 'netstat -s -p tcp && echo netstat-tcp-$((5+5))\\n'"
netstat_expects := "--expect 'Routing tables' --expect 'Internet:' " + \
    "--expect 'Destination        Gateway            Flags   Refs      Use   Mtu  Prio Iface' " + \
    "--expect 'default            10.0.2.2           UGS ' " + \
    "--expect '10.0.2/24          10.0.2.15          UCn ' " + \
    "--expect '127.0.0.1          127.0.0.1          UH' --expect 'Internet6:' " + \
    "--expect '::1                                         ::1                                     UH' " + \
    "--expect 'Active Internet connections (including servers)' " + \
    "--expect 'Proto   Recv-Q Send-Q  Local Address          Foreign Address        TCP-State' " + \
    "--expect 'tcp          0      0  *.7777                 *.*                    LISTEN' " + \
    "--expect 'connections established (including accepts)' --expect 'netstat-tcp-10'"

smoke-net: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-net: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send 'ifconfig vio0\n' --send-after "# " --send 'ping -c 1 10.0.2.2\n' \
        {{netstat_sends}} \
        --expect "rc: multi-user" --expect "vio0: flags=" --expect "inet 10.0.2.15 netmask 0xffffff00" \
        --expect "PING 10.0.2.2 (10.0.2.2): 56 data bytes" \
        --expect "1 packets transmitted, 1 packets received, 0.0% packet loss" \
        {{netstat_expects}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send 'ifconfig vio0\n' --send-after "# " --send 'ping -c 1 10.0.2.2\n' \
        {{netstat_sends}} \
        --expect "rc: multi-user" --expect "vio0: flags=" --expect "inet 10.0.2.15 netmask 0xffffff00" \
        --expect "PING 10.0.2.2 (10.0.2.2): 56 data bytes" \
        --expect "1 packets transmitted, 1 packets received, 0.0% packet loss" \
        {{netstat_expects}}

# M9d: pf(4) from userland. Logs in as `smoke-login` does, then: `pfctl -si` (DIOCGETSTATUS:
# disabled), a ping to QEMU's gateway that gets its reply, `pfctl -e` (DIOCSTART) and `pfctl
# -si` again (enabled), `pfctl -f /etc/pf.conf` (a ruleset transaction: DIOCXBEGIN,
# DIOCADDRULE, DIOCXCOMMIT; the ramdisk's pf.conf blocks ICMP to 10.0.2.2) and `pfctl -sr`, the
# same ping blocked; then a table (N6.8, after the radix tree moved into the kernel): `pfctl
# -t smoke -T add` (DIOCRADDTABLES, DIOCRADDADDRS), `-T show` (DIOCRGETADDRS), `-T test`
# (DIOCRTSTADDRS), a ruleset that blocks ICMP to `<smoke>`, the ping blocked by the table,
# `-T delete` (DIOCRDELADDRS), the test missing and the ping through with the rule still
# loaded; then `pfctl -d` (DIOCSTOP) and the ping through again. The echoes print computed
# markers, and the rule names its table through a shell variable, so that the expected lines
# are not matched by the typed commands. Then a second ruleset: queues, scrub, nat-to and
# rdr-to (N8.0b, `pf2_steps`; synproxy is `smoke-tcp`'s). One of `smokes`, so `smoke` runs it.
smoke-pf: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-pf: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send 'pfctl -si\n' \
        --send-after "# " --send 'ping -c 1 10.0.2.2 && echo before-pf-$((1+1))\n' \
        --send-after "# " --send 'pfctl -e\n' --send-after "# " --send 'pfctl -si\n' \
        --send-after "# " --send 'pfctl -f /etc/pf.conf\n' --send-after "# " --send 'pfctl -sr\n' \
        --send-after "# " --send 'ping -c 1 -w 2 10.0.2.2 || echo blocked-$((2+2))\n' \
        --send-after "# " --send 'pfctl -t smoke -T add 10.0.2.2 192.0.2.0/24\n' \
        --send-after "# " --send 'pfctl -t smoke -T show\n' \
        --send-after "# " --send 'pfctl -t smoke -T test 10.0.2.2 && echo table-match-$((4+4))\n' \
        --send-after "# " --send 't=smoke; echo "block drop quick inet proto icmp from any to <$t>" | pfctl -f -\n' \
        --send-after "# " --send 'pfctl -sr\n' \
        --send-after "# " --send 'ping -c 1 -w 2 10.0.2.2 || echo table-blocked-$((5+5))\n' \
        --send-after "# " --send 'pfctl -t smoke -T delete 10.0.2.2\n' \
        --send-after "# " --send 'pfctl -t smoke -T test 10.0.2.2 || echo table-miss-$((6+6))\n' \
        --send-after "# " --send 'ping -c 1 10.0.2.2 && echo table-pass-$((7+7))\n' \
        --send-after "# " --send 'pfctl -d\n' \
        --send-after "# " --send 'ping -c 1 10.0.2.2 && echo after-pfctl-d-$((3+3))\n' \
        --expect "rc: multi-user" --expect "Status: Disabled" --expect "before-pf-2" \
        --expect "pf enabled" --expect "Status: Enabled" \
        --expect "block drop quick inet proto icmp from any to 10.0.2.2" --expect "blocked-4" \
        --expect "1 table created." --expect "2/2 addresses added." \
        --expect "   10.0.2.2" --expect "   192.0.2.0/24" \
        --expect "1/1 addresses match." --expect "table-match-8" \
        --expect "block drop quick inet proto icmp from any to <smoke>" --expect "table-blocked-10" \
        --expect "1/1 addresses deleted." --expect "0/1 addresses match." --expect "table-miss-12" \
        --expect "table-pass-14" \
        --expect "pf disabled" --expect "after-pfctl-d-6" {{pf2_steps}} {{pf3_steps}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send 'pfctl -si\n' \
        --send-after "# " --send 'ping -c 1 10.0.2.2 && echo before-pf-$((1+1))\n' \
        --send-after "# " --send 'pfctl -e\n' --send-after "# " --send 'pfctl -si\n' \
        --send-after "# " --send 'pfctl -f /etc/pf.conf\n' --send-after "# " --send 'pfctl -sr\n' \
        --send-after "# " --send 'ping -c 1 -w 2 10.0.2.2 || echo blocked-$((2+2))\n' \
        --send-after "# " --send 'pfctl -t smoke -T add 10.0.2.2 192.0.2.0/24\n' \
        --send-after "# " --send 'pfctl -t smoke -T show\n' \
        --send-after "# " --send 'pfctl -t smoke -T test 10.0.2.2 && echo table-match-$((4+4))\n' \
        --send-after "# " --send 't=smoke; echo "block drop quick inet proto icmp from any to <$t>" | pfctl -f -\n' \
        --send-after "# " --send 'pfctl -sr\n' \
        --send-after "# " --send 'ping -c 1 -w 2 10.0.2.2 || echo table-blocked-$((5+5))\n' \
        --send-after "# " --send 'pfctl -t smoke -T delete 10.0.2.2\n' \
        --send-after "# " --send 'pfctl -t smoke -T test 10.0.2.2 || echo table-miss-$((6+6))\n' \
        --send-after "# " --send 'ping -c 1 10.0.2.2 && echo table-pass-$((7+7))\n' \
        --send-after "# " --send 'pfctl -d\n' \
        --send-after "# " --send 'ping -c 1 10.0.2.2 && echo after-pfctl-d-$((3+3))\n' \
        --expect "rc: multi-user" --expect "Status: Disabled" --expect "before-pf-2" \
        --expect "pf enabled" --expect "Status: Enabled" \
        --expect "block drop quick inet proto icmp from any to 10.0.2.2" --expect "blocked-4" \
        --expect "1 table created." --expect "2/2 addresses added." \
        --expect "   10.0.2.2" --expect "   192.0.2.0/24" \
        --expect "1/1 addresses match." --expect "table-match-8" \
        --expect "block drop quick inet proto icmp from any to <smoke>" --expect "table-blocked-10" \
        --expect "1/1 addresses deleted." --expect "0/1 addresses match." --expect "table-miss-12" \
        --expect "table-pass-14" \
        --expect "pf disabled" --expect "after-pfctl-d-6" {{pf2_steps}} {{pf3_steps}}

# N8.0b2: after `pf2_steps`. One bounded read of /dev/klog (`klog-64`), pf's pool names in
# `vmstat -m`, `sysctl kern.pfstatus`, pflow's counters (net.pflow.stats, read by netstat(1):
# sysctl(8) answers `net.pflow` with a message and asks the kernel nothing), then, last since it cannot be undone,
# kern.securelevel raised to 2: a ruleset load is refused, a table change still allowed
# (`sl-load-1`, `sl-table-14`).
pf3_steps := "--send-after '# ' --send 'n=$(dd if=/dev/klog bs=64 count=1 2>/dev/null | wc -c); echo klog-$((n))\\n' " + \
    "--send-after '# ' --send 'vmstat -m | grep \"^pf[a-z_]* \"; sysctl kern.pfstatus; netstat -s -p pflow; echo vm-done-$((4+4))\\n' " + \
    "--send-after '# ' --send 'sysctl kern.securelevel=2\\n' " + \
    "--send-after '# ' --send 'pfctl -f /etc/pf.conf; echo sl-load-$((0+$?))\\n' " + \
    "--send-after '# ' --send 'pfctl -t smoke -T add 10.9.9.9 && echo sl-table-$((7+7))\\n' " + \
    "--expect 'klog-64' --expect 'pfstate ' --expect 'pfstkey ' --expect 'pfstitem ' --expect 'pfrule ' " + \
    "--expect '0 flows sent' --expect 'vm-done-8' --expect 'kern.securelevel: 1 -> 2' --expect 'sl-load-1' --expect 'sl-table-14'"

# N8.0b: `smoke-pf`'s second ruleset, after `pfctl -d`. The file is written one line at a time
# through the variables q (the root queue's name) and f (the file), so that the typed lines
# do not match pfctl's output: an HFSC root queue on vio0 with two children, `std` (the
# default) and `fl` with `flows 64` (fq_codel inside an HFSC class), which ICMP out of vio0 is
# put in (`set queue`); `scrub (no-df random-id max-mss 1400)` on vio0's output (pf_norm);
# `nat-to (vio0:0)` (vio0's first address, 10.0.2.15) for 10.77.1.1, an alias of vio0 (an
# address on another interface would not do: with forwarding off, ip_input's in_ouraddr drops
# the translated reply as received on the wrong interface, ips_wrongif); on lo0, given
# 127.0.0.1 first (the ramdisk's rc configures no interface), `rdr-to` from port 7011 to a
# listening nc(1) on 7012, with lo0's output passed without state. `pfctl -e -f`, `pfctl
# -sq`; a ping from 10.77.1.1 to 10.0.2.2 whose replies prove the reverse translation
# (`nat-ok-6`) and `pfctl -ss` (the NAT state shows the original address in brackets). `rt N
# CMD...` runs CMD every second until it succeeds, at most N times. `u NAME PORT` sends nc's
# line to a port, through the rdr-to rule, read by a background `nc -l`. Then scrub's effect:
# a background tcpdump(8) takes the first SYN to 192.0.2.1:7019 on vio0 (bpf sees it after
# pf), `nc -z` is retried until tcpdump has it, and its MSS must be the clamped 1400
# (pf_normalize_mss; `scrub-mss-13`). Last `pfctl -sq -v`, with a marker only if the fq_codel
# class `fl` counted packets (`fl-queued-11`), `-ss` and `-si` (the baseline). The long
# helpers are split over several sends: the arm64 console can drop characters of a long
# line under load (see `esp_keys`). Then, under a plain
# `pass` that filters lo0 too, a connected UDP pair: nc(1) `-u` on both ends, a line each
# way (`udp-c-4`, `udp-s-2`), and the state `-ss` shows. `synproxy state` acts on inbound SYNs only, which one
# VM cannot send itself (on lo0 the passive end's SYN-ACK comes in on the same interface and
# matches no state): `smoke-tcp` covers it between two VMs (`tcpsyn_a`, `tcpsyn_b`).
pf2_steps := "--send-after '# ' --send 'q=rootq; f=/tmp/pf2.conf; echo \"queue $q on vio0 bandwidth 10M max 10M\" >$f\\n' " + \
    "--send-after '# ' --send 'echo \"queue std parent $q bandwidth 8M default\" >>$f\\n' " + \
    "--send-after '# ' --send 'echo \"queue fl parent $q bandwidth 1M flows 64\" >>$f\\n' " + \
    "--send-after '# ' --send 'echo \"match out on vio0 scrub (no-df random-id max-mss 1400)\" >>$f\\n' " + \
    "--send-after '# ' --send 'echo pass >>$f; echo \"match out on vio0 proto icmp set queue fl\" >>$f\\n' " + \
    "--send-after '# ' --send 'echo \"pass out on vio0 from 10.77.1.1 nat-to (vio0:0)\" >>$f\\n' " + \
    "--send-after '# ' --send 'echo \"pass out on lo0 no state\" >>$f\\n' " + \
    "--send-after '# ' --send 'echo \"pass in on lo0 proto tcp to port 7011 rdr-to 127.0.0.1 port 7012\" >>$f\\n' " + \
    "--send-after '# ' --send 'pfctl -e -f $f; pfctl -sq\\n' " + \
    "--send-after '# ' --send 'ifconfig lo0 inet 127.0.0.1/8 up; ifconfig vio0 inet 10.77.1.1/32 alias\\n' " + \
    "--send-after '# ' --send 'ping -c 2 -I 10.77.1.1 10.0.2.2 && echo nat-ok-$((3+3)); pfctl -ss\\n' " + \
    "--send-after '# ' --send 'rt(){ n=$1; shift; i=0; until \"$@\"; do i=$((i+1)); [ $i -ge $n ] && break; sleep 1; done; }\\n' " + \
    "--send-after '# ' --send 's7(){ echo pf-$1-$((7+7)) | nc -N -w 5 127.0.0.1 $2; }; u(){ rt 10 s7 $1 $2; }\\n' " + \
    "--send-after '# ' --send 'nc -l 127.0.0.1 7012 </dev/null & u rdr 7011\\n' " + \
    "--send-after '# ' --send 'tcpdump -n -l -v -c 1 -i vio0 tcp and port 7019 >/tmp/td 2>&1 & t=$!\\n' " + \
    "--send-after '# ' --send 'k(){ nc -z -w 1 192.0.2.1 7019; grep -q mss /tmp/td; }; rt 30 k\\n' " + \
    "--send-after '# ' --send 'kill $t 2>/dev/null; wait $t; cat /tmp/td\\n' " + \
    "--send-after '# ' --send 'grep -q \"mss 1400\" /tmp/td && echo scrub-mss-$((6+7))\\n' " + \
    "--send-after '# ' --send 'pfctl -sq -v; pfctl -sq -v | grep -A1 \"^queue fl \" >/tmp/fq\\n' " + \
    "--send-after '# ' --send 'grep -Eq \"pkts: *[1-9]\" /tmp/fq && echo fl-queued-$((5+6))\\n' " + \
    "--send-after '# ' --send 'pfctl -ss; pfctl -si; echo pf2-done-$((2+2))\\n' " + \
    "--expect 'queue rootq on vio0 bandwidth 10M, max 10M' --expect 'queue std parent rootq bandwidth 8M default' " + \
    "--expect 'queue fl parent rootq flows 64 bandwidth 1M' --expect 'nat-ok-6' --expect ' (10.77.1.1:' " + \
    "--expect 'pf-rdr-14' --expect 'scrub-mss-13' --expect 'fl-queued-11' --expect 'pf2-done-4' " + \
    "--send-after '# ' --send 'echo pass >/tmp/up.conf; pfctl -f /tmp/up.conf\\n' " + \
    "--send-after '# ' --send 's(){ sleep 3; echo udp-s-$((1+1)); sleep 3; }\\n' " + \
    "--send-after '# ' --send 's | nc -u -l 127.0.0.1 7031 >/tmp/us & l=$!; sleep 1\\n' " + \
    "--send-after '# ' --send '(echo udp-c-$((2+2)); sleep 5) | nc -u -w 3 127.0.0.1 7031 >/tmp/uc\\n' " + \
    "--send-after '# ' --send 'kill $l; cat /tmp/us /tmp/uc; pfctl -ss | grep 7031; echo udp-done-$((3+4))\\n' " + \
    "--expect 'udp-c-4' --expect 'udp-s-2' --expect 'udp 127.0.0.1:7031' --expect 'udp-done-7'"

# M9c: OpenBSD's ipsecctl(8) loads a static ESP tunnel through PF_KEY and reads it back.
# Logged in as root (`smoke-login`'s sends), the session writes the keys and an ipsec.conf(5)
# (a flow between 10.77.1.0/24 and 10.77.2.0/24 through the peer 192.168.77.2, and the SA
# pair, hmac-sha2-256 and aes), loads it with `ipsecctl -f` (SADB_X_ADDFLOW and SADB_ADD) and
# lists it with `ipsecctl -sa` (the net.key SPD and SADB dumps through sysctl(2)). One VM:
# nothing is sent through the tunnel (`smoke-esp` does that). The files are in /tmp, named
# relative to it (an unquoted ipsec.conf word cannot hold a `/`), under umask 077: ipsecctl
# refuses a configuration file others can read.
smoke-ipsec: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-ipsec: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send 'cd /tmp; umask 077\n' \
        {{esp_keys}} \
        --send-after "# " --send 'echo flow esp from 10.77.1.0/24 to 10.77.2.0/24 peer 192.168.77.2 >ipsec.conf\n' \
        {{esp_sa}} \
        --send-after "# " --send 'ipsecctl -f ipsec.conf\n' --send-after "# " --send 'ipsecctl -sa\n' \
        --expect "rc: multi-user" --expect "FLOWS:" \
        --expect "flow esp out from 10.77.1.0/24 to 10.77.2.0/24 peer 192.168.77.2" \
        --expect "esp tunnel from 192.168.77.1 to 192.168.77.2 spi 0x00001001 auth hmac-sha2-256 enc aes" \
        --expect "esp tunnel from 192.168.77.2 to 192.168.77.1 spi 0x00001002 auth hmac-sha2-256 enc aes"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send 'cd /tmp; umask 077\n' \
        {{esp_keys}} \
        --send-after "# " --send 'echo flow esp from 10.77.1.0/24 to 10.77.2.0/24 peer 192.168.77.2 >ipsec.conf\n' \
        {{esp_sa}} \
        --send-after "# " --send 'ipsecctl -f ipsec.conf\n' --send-after "# " --send 'ipsecctl -sa\n' \
        --expect "rc: multi-user" --expect "FLOWS:" \
        --expect "flow esp out from 10.77.1.0/24 to 10.77.2.0/24 peer 192.168.77.2" \
        --expect "esp tunnel from 192.168.77.1 to 192.168.77.2 spi 0x00001001 auth hmac-sha2-256 enc aes" \
        --expect "esp tunnel from 192.168.77.2 to 192.168.77.1 spi 0x00001002 auth hmac-sha2-256 enc aes"

# M9c: an ESP tunnel between two VMs (`cargo xtask smoke2`, `smoke-link`'s private link).
# A is 192.168.77.1 on vio1 with 10.77.1.1 on lo1, B is 192.168.77.2 with 10.77.2.1; each
# loads `smoke-ipsec`'s SA pair and its flow between 10.77.1.0/24 and 10.77.2.0/24 with
# ipsecctl(8), pings the other end of the link, then each pings the other's inner address
# from its own: the echoes and their replies go through ESP in tunnel mode
# (ipsp_process_packet, ipip_output, esp_output; esp_input, ipip_input on the other side).
# Both are plain hosts (no net.inet.ip.forwarding): with bpf(4) configured, ipsec_input
# moves a decapsulated packet to enc0, so its inner address on lo1 is not "the wrong
# interface". Each VM then lists `ipsecctl -sa -v` (the SA counters) and loads a second
# configuration, an AH tunnel and an ESP tunnel in UDP (N8.0b, `esp2_sa`). Part of `smoke`.
smoke-esp: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-esp: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke2 {{reject}} {{smp}} --arch amd64 --image tree --show-transcripts --timeout 400 \
        {{esp_both}} \
        --a-send-after "# " --a-send 'ifconfig vio1 inet 192.168.77.1/24\n' \
        --a-send-after "# " --a-send 'ifconfig lo1 create; ifconfig lo1 inet 10.77.1.1/32\n' \
        {{esp_a}} \
        --b-send-after "# " --b-send 'ifconfig vio1 inet 192.168.77.2/24\n' \
        --b-send-after "# " --b-send 'ifconfig lo1 create; ifconfig lo1 inet 10.77.2.1/32\n' \
        {{esp_b}} \
        {{esp2_a}} {{esp2_b}} {{esp2_expect}} {{esp3_a}} {{esp3_b}} {{esp3_expect}} \
        --a-expect "bytes from 192.168.77.2" --a-expect "bytes from 10.77.2.1" \
        --b-expect "bytes from 192.168.77.1" --b-expect "bytes from 10.77.1.1"
    {{xtask}} smoke2 {{reject}} {{smp}} --arch arm64 --image tree --show-transcripts --timeout 400 \
        {{esp_both}} \
        --a-send-after "# " --a-send 'ifconfig vio1 inet 192.168.77.1/24\n' \
        --a-send-after "# " --a-send 'ifconfig lo1 create; ifconfig lo1 inet 10.77.1.1/32\n' \
        {{esp_a}} \
        --b-send-after "# " --b-send 'ifconfig vio1 inet 192.168.77.2/24\n' \
        --b-send-after "# " --b-send 'ifconfig lo1 create; ifconfig lo1 inet 10.77.2.1/32\n' \
        {{esp_b}} \
        {{esp2_a}} {{esp2_b}} {{esp2_expect}} {{esp3_a}} {{esp3_b}} {{esp3_expect}} \
        --a-expect "bytes from 192.168.77.2" --a-expect "bytes from 10.77.2.1" \
        --b-expect "bytes from 192.168.77.1" --b-expect "bytes from 10.77.1.1"

# N8.0b2: what of pf(4) needs a peer and a second interface, recorded on `bsd`'s pf before
# N8.7's flip. VM A (192.168.77.1) is the client, VM B (192.168.77.2) the pf box, with its
# inner addresses on lo1. Phase 1: B's ruleset has `set syncookies always`, with `set skip on
# lo` since B is the destination itself (the proxy's SYN goes to it over lo0, which strips
# PF_TAG_GENERATED, and would be answered with another cookie); A sends a line to
# B's port 7075 and B shows it, the SYN pf rebuilt from the cookie on pflog0 and `-si -v`,
# whose "syncookies validated" counter is not 0 (`cookie-ok-9`).
# Phase 2 (`set syncookies never`: pfctl(8) sets the mode only when the ruleset names it, so
# `always` would outlive the reload): B loads one ruleset with a state and a source limiter,
# max-src-states, max-src-conn with its overload table (and a `block quick` of that table), a
# round-robin rdr-to with sticky-address, reply-to, max-pkt-rate, IP options (blocked
# without `allow-opts`; a plain ping passes the same rule) and af-to (`inet from (vio0)`, the
# form of pf.conf(5); A's ping6 of 64:ff9b::10.0.2.2 leaves B's vio0 as IPv4). A loads route-to, dup-to and
# nat-to and forwards (replies to 10.89.0.1, on lo1, arrive on vio1, and ip_input drops a
# packet for another interface's address when it does not), then pings, traceroutes and
# connects twice to each limited port (`cnPORT-0`, then `cnPORT-1`). B is traceroute's
# destination (hop 1) and its ICMP error comes back through the nat; the `sleep 2` before it
# lets B's net.inet.icmp.errppslimit, spent by the redirects of the dup-to pings, open again.
# The two VMs wait for each other with one-shot listeners on B (7998, 7999) that send "ready"
# (a connection alone proves nothing while B answers every SYN with a cookie) and A's last
# line to 7997. B ends with `-s Sources`, the overload table, `-si -v` and `-ss`. Part of
# `smoke`.
# Also: 3000-byte echoes, IPv4 and IPv6, fragmented through both pfs (`3008 bytes from`);
# B's inet6 rules block port 7060 and pass 7061 (`cn7060-1`, `cn7061-0`); and, through A's
# nat-to, B's two ICMP errors: a TTL of 1 towards an address B would forward (hop 1 is B)
# and a DF echo longer than the MTU of 1000 B sets on its vio0.
smoke-pfx: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-pfx: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke2 {{reject}} {{smp}} --arch amd64 --image tree --show-transcripts --timeout 400 \
        {{tcpdump_both}} {{pfx_a}} {{pfx_b}} {{pfx_expect}}
    {{xtask}} smoke2 {{reject}} {{smp}} --arch arm64 --image tree --show-transcripts --timeout 400 \
        {{tcpdump_both}} {{pfx_a}} {{pfx_b}} {{pfx_expect}}

# `smoke-pfx`'s sends (after `tcpdump_both`'s login) and expectations.
pfx_a := "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.1/24 up; ifconfig vio1 inet6 fd00:79::1 prefixlen 64\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig lo1 create; ifconfig lo1 inet 10.89.0.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'rt(){ n=$1; shift; i=0; until \"$@\"; do i=$((i+1)); [ $i -ge $n ] && break; sleep 1; done; }\\n' " + \
    "--a-send-after '# ' --a-send 'g(){ nc -w 2 192.168.77.2 $1 </dev/null 2>/dev/null | grep -q ready; }; wb(){ rt 120 g $1; }\\n' " + \
    "--a-send-after '# ' --a-send 'c(){ nc -z -w 3 192.168.77.2 $1 >/dev/null 2>&1; echo cn$1-$?; }\\n' " + \
    "--a-send-after '# ' --a-send 'wb 7998; echo sync-cookie-$((1+1)) | nc -N -w 10 192.168.77.2 7075\\n' " + \
    "--a-send-after '# ' --a-send 'wb 7999; echo phase2-$((2+2))\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass\" >/tmp/a.pf\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass out inet proto icmp to 10.88.0.1 route-to 192.168.77.2\" >>/tmp/a.pf\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass out inet proto icmp from 10.89.0.1 to 10.88.0.2 route-to 192.168.77.2\" >>/tmp/a.pf\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass out inet proto icmp from 192.168.77.1 to 192.168.77.2 dup-to 192.168.77.2\" >>/tmp/a.pf\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass out on vio1 inet from 10.89.0.1 to 10.90.0.1 nat-to (vio1:0)\" >>/tmp/a.pf\\n' " + \
    "--a-send-after '# ' --a-send 'route -qn add -host 10.90.0.1 192.168.77.2; route -qn add -inet6 -net 64:ff9b:: -prefixlen 96 fd00:79::2\\n' " + \
    "--a-send-after '# ' --a-send 'route -qn add -host 10.88.0.3 192.168.77.2; route -qn add -host 10.88.0.4 192.168.77.2\\n' " + \
    "--a-send-after '# ' --a-send 't=\"{ 10.90.0.9 10.0.2.99 }\"\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass out on vio1 inet from 10.89.0.1 to $t nat-to (vio1:0)\" >>/tmp/a.pf\\n' " + \
    "--a-send-after '# ' --a-send 'route -qn add -host 10.90.0.9 192.168.77.2; route -qn add -host 10.0.2.99 192.168.77.2\\n' " + \
    "--a-send-after '# ' --a-send 'sysctl net.inet.ip.forwarding=1\\n' " + \
    "--a-send-after '# ' --a-send 'pfctl -e -f /tmp/a.pf\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 2 -w 2 -I 192.168.77.1 10.88.0.1\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 2 -w 2 -I 10.89.0.1 10.88.0.2\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 3 -w 2 192.168.77.2\\n' " + \
    "--a-send-after '# ' --a-send 'sleep 2; traceroute -n -q 1 -w 2 -m 3 -s 10.89.0.1 10.90.0.1\\n' " + \
    "--a-send-after '# ' --a-send 'ping6 -c 3 -w 2 64:ff9b::10.0.2.2\\n' " + \
    "--a-send-after '# ' --a-send 'ping -q -R -c 1 -w 2 10.88.0.4 >/tmp/o 2>&1; grep -q \" 0 packets rec\" /tmp/o && echo opts-blocked-$((3+3))\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 1 -w 2 10.88.0.4; ping -q -c 3 -w 1 10.88.0.3\\n' " + \
    "--a-send-after '# ' --a-send 'c 7051; c 7051; c 7053; c 7053; c 7054; c 7054\\n' " + \
    "--a-send-after '# ' --a-send 'sleep 15 | nc 192.168.77.2 7052 & sleep 2; c 7052; sleep 1; c 7052\\n' " + \
    "--a-send-after '# ' --a-send 'nc -z -w 2 192.168.77.2 7055; echo st1-$?; nc -z -w 2 192.168.77.2 7055; echo st2-$?\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 1 -w 3 -s 3000 10.88.0.4; ping6 -c 1 -w 3 -s 3000 fd00:79::2\\n' " + \
    "--a-send-after '# ' --a-send 'k(){ nc -6 -z -w 3 fd00:79::2 $1 >/dev/null 2>&1; echo cn$1-$?; }\\n' " + \
    "--a-send-after '# ' --a-send 'k 7060; k 7061\\n' " + \
    "--a-send-after '# ' --a-send 'sleep 2; traceroute -n -q 1 -w 2 -m 1 -s 10.89.0.1 10.90.0.9\\n' " + \
    "--a-send-after '# ' --a-send 'ping -v -D -s 1400 -c 1 -w 2 -I 10.89.0.1 10.0.2.99\\n' " + \
    "--a-send-after '# ' --a-send 'pfctl -ss; echo a-done-$((4+4)) | nc -N -w 10 192.168.77.2 7997; echo a-end-$((6+6))\\n'"
pfx_b := "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.2/24 up; ifconfig vio1 inet6 fd00:79::2 prefixlen 64\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig vio0 mtu 1000\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig lo1 create; ifconfig lo1 inet 10.88.0.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'for h in 2 3 4; do ifconfig lo1 inet 10.88.0.$h/32 alias; done\\n' " + \
    "--b-send-after '# ' --b-send 'for h in 1 2 3; do ifconfig lo1 inet 10.90.0.$h/32 alias; done\\n' " + \
    "--b-send-after '# ' --b-send 'sysctl net.inet.ip.forwarding=1 net.inet6.ip6.forwarding=1\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig pflog0 create; ifconfig pflog0 up\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"set syncookies always\" >/tmp/c.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"set skip on lo\" >>/tmp/c.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass\" >>/tmp/c.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass in log on vio1 proto tcp to port 7075\" >>/tmp/c.pf\\n' " + \
    "--b-send-after '# ' --b-send 'tcpdump -n -l -v -c 1 -i pflog0 tcp and port 7075 >/tmp/pl 2>&1 & t=$!\\n' " + \
    "--b-send-after '# ' --b-send 'nc -l 7075 >/tmp/ck </dev/null & l=$!; sleep 2; pfctl -e -f /tmp/c.pf; while :; do echo ready | nc -N -l 7998 >/dev/null 2>&1; sleep 1; done & wait $l\\n' " + \
    "--b-send-after '# ' --b-send 'sleep 2; kill $t 2>/dev/null; wait $t; cat /tmp/ck; cat /tmp/pl; pfctl -si -v | grep -i -A3 syncook; pfctl -si -v | grep -q \"syncookies validated  *[1-9]\" && echo cookie-ok-$((6+3))\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"set syncookies never\" >/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"table <bad> persist\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"state limiter \\\"t\\\" id 1 limit 1\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"source limiter \\\"s\\\" id 1 entries 10 limit 1\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"block return in on vio1 proto tcp to port { 7051 7053 7054 }\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"block return in quick on vio1 proto tcp from <bad> to port 7052\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass in on vio1 proto tcp to port 7051 keep state (max-src-states 1)\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass in on vio1 proto tcp to port 7052 keep state (max-src-conn 1, overload <bad> flush)\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass in on vio1 proto tcp to port 7053 state limiter \\\"t\\\"\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass in on vio1 proto tcp to port 7054 source limiter \\\"s\\\"\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'p=10.90.0\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass in on vio1 proto tcp to port 7055 rdr-to { $p.2 $p.3 } round-robin sticky-address\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass in on vio1 inet proto icmp to 10.88.0.2 reply-to 192.168.77.1\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"block in on vio1 inet proto icmp to 10.88.0.3\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass in on vio1 inet proto icmp to 10.88.0.3 max-pkt-rate 1/30 no state\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"block in on vio1 inet proto icmp to 10.88.0.4\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass in on vio1 inet proto icmp to 10.88.0.4\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"block return in on vio1 inet6 proto tcp to port 7060\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'a=\"af-to inet from (vio0)\"\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass in on vio1 inet6 proto icmp6 from fd00:79::1 to 64:ff9b::/96 $a\" >>/tmp/b.pf\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -f /tmp/b.pf; pfctl -sr\\n' " + \
    "--b-send-after '# ' --b-send 'for p in 7051 7052 7053 7054 7055; do nc -lk $p </dev/null >/dev/null 2>&1 & done\\n' " + \
    "--b-send-after '# ' --b-send 'for p in 7060 7061; do nc -6 -lk $p </dev/null >/dev/null 2>&1 & done\\n' " + \
    "--b-send-after '# ' --b-send 'tcpdump -n -l -c 1 -i vio1 icmp and dst host 10.88.0.1 >/tmp/rt 2>&1 &\\n' " + \
    "--b-send-after '# ' --b-send 'nc -l 7997 >/tmp/done </dev/null & l=$!; sleep 2; while :; do echo ready | nc -N -l 7999 >/dev/null 2>&1; sleep 1; done & wait $l\\n' " + \
    "--b-send-after '# ' --b-send 'cat /tmp/done; cat /tmp/rt; pfctl -s Sources\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -t bad -T show; pfctl -si -v; pfctl -ss; echo b-end-$((5+5))\\n'"
pfx_expect := "--a-expect 'bytes from 10.88.0.1' --a-expect 'bytes from 10.88.0.2' " + \
    "--a-expect 'duplicates' --a-expect ' 1  10.90.0.1' " + \
    "--a-expect 'bytes from 64:ff9b::a00:202' --a-expect 'opts-blocked-6' " + \
    "--a-expect '3008 bytes from 10.88.0.4' --a-expect '3008 bytes from fd00:79::2' " + \
    "--a-expect 'cn7060-1' --a-expect 'cn7061-0' " + \
    "--a-expect ' 1  192.168.77.2' --a-expect 'frag needed and DF set (MTU 1000)' " + \
    "--a-expect 'bytes from 10.88.0.4' --a-expect '3 packets transmitted, 1 packets received' " + \
    "--a-expect 'cn7051-0' --a-expect 'cn7051-1' --a-expect 'cn7052-0' --a-expect 'cn7052-1' " + \
    "--a-expect 'cn7053-0' --a-expect 'cn7053-1' --a-expect 'cn7054-0' --a-expect 'cn7054-1' " + \
    "--a-expect 'st1-0' --a-expect 'st2-0' " + \
    "--b-expect 'sync-cookie-2' --b-expect 'cookie-ok-9' " + \
    "--b-expect '192.168.77.1 rdr-to 10.90.0.' --b-expect '   192.168.77.1' --b-expect 'a-done-8' " + \
    "--a-expect 'a-end-12' --b-expect 'b-end-10' --b-expect '192.168.77.2.7075: S'"

# N8.7 (U6): pf and IPsec reloaded under load on four processors, recorded on `bsd`'s pf
# before the flip. VM A (192.168.77.1) sends through a nat-to rule (from 10.89.0.1 on lo1 to
# B's 10.90.0.1) and an ESP tunnel (10.77.1.1 to B's 10.77.2.1): short tcpbench(1)
# connections and flood pings. Both VMs filter with the same ruleset (a queue, a table) with
# pfsync0 on the link, and each runs twelve rounds of a churn: states flushed and killed, the
# ruleset reloaded with other timeouts, table and queue, the table replaced, pfsync0 down and
# up, the SAs and flows flushed and loaded. Loss during the churn is the test and is not
# asserted. Asserted: no panic; each reload done all twelve times (a failed one prints its
# error); at least two runs of each load that moved data and ended during the churn
# (tcpbench(1) with 1,000,000 bytes or more, ping(8) with 10 replies or more, over NAT and
# over ESP); the paths alive afterwards (NAT, ESP, the queue, the SAs); and the pools of pf,
# IPsec and the mbufs equal to what they were before the load, both read with the same
# ruleset loaded after the same settle (no connection, state or SA left and the interfaces
# down, which empties the receive rings), and no TCP connection counted half open at the end.
# Both set keepidle and keepintvl to 2 s, so that a closed connection whose peer cannot reach
# it any more leaves FIN_WAIT_2 during the settle.
# At the end each waits for its TCP connections to drain, and for the other's word that its own
# did (`drained-23`), before either flushes its SAs, without which what an ESP connection still
# has to send never leaves.
# Before that wait each takes pfsync0 down and flushes its states. The churn can leave states
# that no connection has any more: a flush tells the peer to forget them, but a peer that misses
# the word (its own pfsync0 is down at that moment, for one) keeps its copies, and the next
# `pfsync0 up` asks for them and brings them back, with their old sequence numbers and a day to
# live. The other end's FIN, more than 67,035 bytes (MAXACKWINDOW) ahead of such a state, is
# dropped, so nothing answers it and its connection stays in FIN_WAIT_1 until TCP gives up,
# 511 s later: the wait has 180 tries. OpenBSD 8.0 does the same, as either VM (measured). With
# the states gone the next FIN is answered by an RST: TCP sends it 1, 3, 7, 15 and 31 s after
# the first.
# Both set keepinittime to 5 s, so that a connect whose SYN is lost gives up and its load goes
# on. A SYN is lost when either VM has its flows and SAs flushed, about a sixth of the time
# (measured): without its flow the sender lets it out in the clear by the default route, and a
# receiver without the SA drops it. That is OpenBSD's behaviour, and so is what follows: TCP
# sends the SYN again 6 s later, then 12, 24 and 48 s after that (tcp_subr.c:450, tcp_timer.c:262).
# A turn of the churn takes 3 to 10 s, so the next SYN may meet a later flush, and the
# default of 75 s let one connect hold its load for most of the churn. Nothing remembers a
# lost SYN: with flushes placed at 0, 6 and 18 s a connect takes 42 s on this kernel, on the
# one before the flip and on OpenBSD 8.0, while pings cross the tunnel in between.
# A turn takes at least 4 s, by the guest's clock (five of its whole seconds): amd64 runs the
# commands of one in 0.65 s where arm64 takes 2.5, and twelve turns with nothing but a `sleep 1`
# between two were over in 21 s there. An SA flush every 1.7 s then fell inside every run of the
# ESP load, which is 2 s of tcpbench(1), and each costs a connection 1 to 3 s until TCP sends
# again: once, one run of the five that fit moved its 1,000,000 bytes. A slower turn waits for
# nothing more. A prints the churn's seconds (`end`) and each load's good runs (`runs1=` to
# `runs4=`), which are the margin.
# Both print at the end their packets blocked on vio1. B's are the RSTs by which A, its NAT
# states flushed, answers B's segments; pf wants an exact sequence number of an RST.
# For a red run to say why, VM A prints after the churn a line per run of each load, the send
# queues of its tcpbench connections every 5 s, and each churn step's start and time.
# A run still going 200 s after its churn began prints ps(1). `kernel=<ELF>` (or the path
# alone) boots another kernel on today's userland: the "before", a bisect, a `diagnostic`
# image; `EMIBSD_ARCHS` then names that kernel's architecture alone.
smoke-pfstress kernel="": (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-pfstress: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke2 {{reject}} {{pfs_reject}} {{smp4}} --arch amd64 {{ if kernel == "" { "--image tree" } else { "--kernel " + quote(trim_start_match(kernel, "kernel=")) + " --root tree" } }} --show-transcripts --timeout 600 \
        {{tcpdump_both}} {{pfs_a}} {{pfs_b}} {{pfs_expect}}
    {{xtask}} smoke2 {{reject}} {{pfs_reject}} {{smp4}} --arch arm64 {{ if kernel == "" { "--image tree" } else { "--kernel " + quote(trim_start_match(kernel, "kernel=")) + " --root tree" } }} --show-transcripts --timeout 600 \
        {{tcpdump_both}} {{pfs_a}} {{pfs_b}} {{pfs_expect}}

# `smoke-pfstress`'s sends, expectations and rejected lines.
pfs_reject := "--reject 'panic:' --reject 'splassert:' --reject 'pools-DIFFER' --reject 'pools-EMPTY'"
pfs_a := "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.1/24 up\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig lo1 create; ifconfig lo1 inet 10.89.0.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig lo2 create; ifconfig lo2 inet 10.77.1.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'sysctl net.inet.ip.forwarding=1\\n' " + \
    "--a-send-after '# ' --a-send 'sysctl net.inet.tcp.keepidle=2 net.inet.tcp.keepintvl=2\\n' " + \
    "--a-send-after '# ' --a-send 'sysctl net.inet.tcp.keepinittime=5\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig pfsync0 create syncdev vio1 up\\n' " + \
    "--a-send-after '# ' --a-send 'cd /tmp; umask 077; k=0123456789abcdef; echo $k$k$k$k >ak; e=fedcba9876543210; echo $e$e >ek\\n' " + \
    "--a-send-after '# ' --a-send 'echo flow esp from 10.77.1.0/24 to 10.77.2.0/24 peer 192.168.77.2 >ipsec.conf\\n' " + \
    "--a-send-after '# ' --a-send 'a=\"esp tunnel from 192.168.77.1 to 192.168.77.2\"\\n' " + \
    "--a-send-after '# ' --a-send 'b=\"spi 0x1001:0x1002 auth hmac-sha2-256 enc aes\"\\n' " + \
    "--a-send-after '# ' --a-send 'echo $a $b authkey file ak:ak enckey file ek:ek >>ipsec.conf\\n' " + \
    "--a-send-after '# ' --a-send 'route -qn add -host 10.90.0.1 192.168.77.2\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"table <t> persist { 192.168.77.1 192.168.77.2 10.90.0.1 10.77.1.1 10.77.2.1 }\" >/tmp/s.pf\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"queue rq on vio1 bandwidth 100M max 100M\" >>/tmp/s.pf\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"queue std parent rq bandwidth 90M default\" >>/tmp/s.pf\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"queue sq parent rq bandwidth 10M\" >>/tmp/s.pf\\n' " + \
    "--a-send-after '# ' --a-send 'echo pass >>/tmp/s.pf\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass on enc0 keep state\" >>/tmp/s.pf\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass in on vio1 from <t> keep state set queue sq\" >>/tmp/s.pf\\n' " + \
    "--a-send-after '# ' --a-send 'x=\"nat-to (vio1:0) keep state set queue sq\"\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass out on vio1 inet from 10.89.0.1 to <t> $x\" >>/tmp/s.pf\\n' " + \
    "--a-send-after '# ' --a-send 'm=\"s/10.77.2.1 }/10.77.2.1 192.0.2.1 }/\"; z=\"s/bandwidth 10M$/bandwidth 20M/\"\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"set timeout { interval 1, tcp.first 1 }\" >/tmp/s2.pf\\n' " + \
    "--a-send-after '# ' --a-send 'sed -e \"$m\" -e \"$z\" /tmp/s.pf >>/tmp/s2.pf\\n' " + \
    "--a-send-after '# ' --a-send 'pfctl -e -f /tmp/s.pf; ipsecctl -f /tmp/ipsec.conf\\n' " + \
    "--a-send-after '# ' --a-send 'P=\"^(pf|tdb|ipsec|mbufpl|mtagpl|mcl)\"\\n' " + \
    "--a-send-after '# ' --a-send 'n=\"([a-z0-9_]+( [a-z]+)*)\"; c=\"[0-9]+ +[0-9]+ +[0-9]+\"\\n' " + \
    "--a-send-after '# ' --a-send 'R=\"s/^$n +$c +([0-9]+).*/\\1 \\3/\"\\n' " + \
    "--a-send-after '# ' --a-send 'v(){ vmstat -mv | grep -E \"$P\" | sed -E \"$R\" >/tmp/$1; }\\n' " + \
    "--a-send-after '# ' --a-send 'w(){ i=0; until \"$@\" >/dev/null 2>&1; do i=$((i+1)); [ $i -ge 180 ] && break; sleep 1; done; }\\n' " + \
    "--a-send-after '# ' --a-send 't(){ echo $2 | nc -N -w 3 192.168.77.2 $1; }\\n' " + \
    "--a-send-after '# ' --a-send 'Z(){ pfctl -si | grep -A1 \"^State Table\" | grep -q \"entries  *0 \"; }\\n' " + \
    "--a-send-after '# ' --a-send 'N(){ [ $(netstat -an -p tcp | grep \"^tcp\" | grep -vc LISTEN) -eq 0 ]; }\\n' " + \
    "--a-send-after '# ' --a-send 'F(){ ifconfig pfsync0 down; ipsecctl -F; pfctl -F states; pfctl -F Sources; }\\n' " + \
    "--a-send-after '# ' --a-send 'L(){ netstat -an -p tcp | grep -v LISTEN; }\\n' " + \
    "--a-send-after '# ' --a-send 'o1(){ w N; if N; then echo tcp-gone$1-$((0+0)); else L; fi; D; pfctl -F states; }\\n' " + \
    "--a-send-after '# ' --a-send 'g(){ o1 $1; w Z; Z && echo states$1-$((0+0)); }\\n' " + \
    "--a-send-after '# ' --a-send 'k(){ grep -q \"^$1 [0-9]\" /tmp/b; }\\n' " + \
    "--a-send-after '# ' --a-send 'eb(){ [ -s /tmp/b ] || echo pools-EM\"\"PTY; }\\n' " + \
    "--a-send-after '# ' --a-send 'D(){ ifconfig vio1 down; ifconfig vio0 down; }\\n' " + \
    "--a-send-after '# ' --a-send 'U(){ ifconfig vio0 up; ifconfig vio1 up; ipsecctl -f /tmp/ipsec.conf; ifconfig pfsync0 up; }\\n' " + \
    "--a-send-after '# ' --a-send 'B(){ v b; j=0; while sleep 2; v b2; ! cmp -s /tmp/b /tmp/b2; do v b; j=$((j+1)); [ $j -ge 30 ] && break; done; }\\n' " + \
    "--a-send-after '# ' --a-send 'w ping -c 1 -w 1 192.168.77.2; w ping -c 2 -w 2 -I 10.89.0.1 10.90.0.1\\n' " + \
    "--a-send-after '# ' --a-send 'w ping -c 2 -w 2 -I 10.77.1.1 10.77.2.1\\n' " + \
    "--a-send-after '# ' --a-send 'tcpbench -n 2 -t 1 -b 10.89.0.1 10.90.0.1 >/dev/null 2>&1; w t 7998 warm\\n' " + \
    "--a-send-after '# ' --a-send 'F >/dev/null 2>&1; g 1; B; echo pools-base-$((6+6))\\n' " + \
    "--a-send-after '# ' --a-send 'eb; k pfstate && k pfstkey && k tdb && k mbufpl && k pfrule && echo base-full-$((4+4))\\n' " + \
    "--a-send-after '# ' --a-send 'U >/dev/null 2>&1; nc -l 7996 >/tmp/up </dev/null\\n' " + \
    "--a-send-after '# ' --a-send 'T=\"^[0-9]{7,} bytes sent\"\\n' " + \
    "--a-send-after '# ' --a-send 'now(){ date +%s; }; date +%s >/tmp/t0\\n' " + \
    "--a-send-after '# ' --a-send 'lb(){ got=$(grep \"bytes sent\" /tmp/o$1); got=${got%% *}; [ -n \"$got\" ] || got=$(sed -n \"\\$p\" /tmp/o$1); }\\n' " + \
    "--a-send-after '# ' --a-send 'wr(){ echo $(($2-$(cat /tmp/t0))) $(($(now)-$2)) $3 \"$got\" >>/tmp/r$1; }\\n' " + \
    "--a-send-after '# ' --a-send 'rep(){ grep -Eq \"$T\" /tmp/o$1; }\\n' " + \
    "--a-send-after '# ' --a-send 'o(){ t1=$(now); tcpbench -n 4 -t 2 -b $2 $3 >/tmp/o$1 2>&1; rc=$?; lb $1; wr $1 $t1 $rc; rep $1; }\\n' " + \
    "--a-send-after '# ' --a-send 'l1(){ until [ -e /tmp/stop ]; do o 1 10.89.0.1 10.90.0.1 && echo x >>/tmp/n1; done; }\\n' " + \
    "--a-send-after '# ' --a-send 'l2(){ until [ -e /tmp/stop ]; do o 2 10.77.1.1 10.77.2.1 && echo x >>/tmp/n2; done; }\\n' " + \
    "--a-send-after '# ' --a-send 'RP=\"s/.*transmitted, \\([0-9]*\\) packets rec.*/\\1/p\"; PG=\"ping -f -c 300 -w 3 -I\"\\n' " + \
    "--a-send-after '# ' --a-send 'ok(){ grep -Eq \" [1-9][0-9]+ packets received\" /tmp/o$1; }\\n' " + \
    "--a-send-after '# ' --a-send 'p(){ t1=$(now); $PG $2 $3 >/tmp/o$1 2>&1; rc=$?; got=$(sed -n \"$RP\" /tmp/o$1); wr $1 $t1 $rc; ok $1; }\\n' " + \
    "--a-send-after '# ' --a-send 'P3(){ p 3 10.89.0.1 10.90.0.1 && echo x >>/tmp/n3; }\\n' " + \
    "--a-send-after '# ' --a-send 'P4(){ p 4 10.77.1.1 10.77.2.1 && echo x >>/tmp/n4; }\\n' " + \
    "--a-send-after '# ' --a-send 'l3(){ until [ -e /tmp/stop ]; do P3; P4; done; }\\n' " + \
    "--a-send-after '# ' --a-send 'ns(){ netstat -an -p tcp | grep \"\\.12345 \" | sed \"s/^/$(($(now)-$(cat /tmp/t0))) /\"; }\\n' " + \
    "--a-send-after '# ' --a-send 'mon(){ while [ ! -e /tmp/stop ]; do ns >>/tmp/ns; sleep 5; done; }; mon >/dev/null 2>&1 &\\n' " + \
    "--a-send-after '# ' --a-send 'l1 >/dev/null 2>&1 & l2 >/dev/null 2>&1 & l3 >/dev/null 2>&1 & echo load-on-$((2+3))\\n' " + \
    "--a-send-after '# ' --a-send ': >/tmp/n1; : >/tmp/n2; : >/tmp/n3; : >/tmp/n4\\n' " + \
    "--a-send-after '# ' --a-send 'q(){ if \"$@\" >/tmp/err 2>&1; then return 0; fi; cat /tmp/err; return 1; }\\n' " + \
    "--a-send-after '# ' --a-send 'tm(){ echo \"$i $1 $SECONDS\" >>/tmp/st; shift; { time \"$@\"; } 2>>/tmp/st; }\\n' " + \
    "--a-send-after '# ' --a-send 'c1(){ tm flush pfctl -F states; tm kill pfctl -k 192.168.77.0/24; }\\n' " + \
    "--a-send-after '# ' --a-send 'c(){ c1; } >/dev/null 2>&1\\n' " + \
    "--a-send-after '# ' --a-send 'tb(){ tm table pfctl -t t -T replace 10.1.1.0/24; }\\n' " + \
    "--a-send-after '# ' --a-send 'h(){ tm load-s2 q pfctl -f /tmp/s2.pf && m2=$((m2+1)); tb >/dev/null 2>&1; }\\n' " + \
    "--a-send-after '# ' --a-send 'J(){ tm sync-down ifconfig pfsync0 down; tm sync-up ifconfig pfsync0 up; }\\n' " + \
    "--a-send-after '# ' --a-send 'j(){ tm load-s q pfctl -f /tmp/s.pf && m1=$((m1+1)); J; }\\n' " + \
    "--a-send-after '# ' --a-send 'k0(){ tm sa-flush ipsecctl -F >/dev/null 2>&1; }\\n' " + \
    "--a-send-after '# ' --a-send 'd(){ k0; tm sa-load q ipsecctl -f /tmp/ipsec.conf && m3=$((m3+1)); }\\n' " + \
    "--a-send-after '# ' --a-send 'm1=0; m2=0; m3=0; i=0\\n' " + \
    "--a-send-after '# ' --a-send 'z(){ sleep 200; [ -e /tmp/end ] || ps -axo pid,ppid,state,wchan,command; }\\n' " + \
    "--a-send-after '# ' --a-send '(z &)\\n' " + \
    "--a-send-after '# ' --a-send 'date +%s >/tmp/t0; SECONDS=0; for f in 1 2 3 4; do echo churn >>/tmp/r$f; done\\n' " + \
    "--a-send-after '# ' --a-send 'while [ $i -lt 12 ]; do u=$SECONDS; c; h; j; d; while sleep 1; [ $((SECONDS-u)) -lt 5 ]; do :; done; i=$((i+1)); done; echo stress-done-$((6+6))\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"end $SECONDS\" >>/tmp/st\\n' " + \
    "--a-send-after '# ' --a-send 'echo reload-s2-$m2; echo reload-s-$m1; echo reload-sa-$m3\\n' " + \
    "--a-send-after '# ' --a-send 'for f in 1 2 3 4; do cp /tmp/n$f /tmp/m$f; done\\n' " + \
    "--a-send-after '# ' --a-send 'y(){ x=$(wc -l </tmp/m$1); echo runs$1=$((x)); [ $x -ge 2 ]; }\\n' " + \
    "--a-send-after '# ' --a-send 'y 1 && echo load-nat-$((1+0)); y 2 && echo load-esp-$((1+1))\\n' " + \
    "--a-send-after '# ' --a-send 'y 3 && echo ping-nat-$((1+2)); y 4 && echo ping-esp-$((2+2))\\n' " + \
    "--a-send-after '# ' --a-send 'touch /tmp/stop; wait; pfctl -f /tmp/s.pf\\n' " + \
    "--a-send-after '# ' --a-send 'for f in 1 2 3 4; do echo runs of load $f: start secs exit got; cat /tmp/r$f; done\\n' " + \
    "--a-send-after '# ' --a-send 'echo queues: secs proto recvq sendq local foreign state; cat /tmp/ns\\n' " + \
    "--a-send-after '# ' --a-send 'echo steps: turn step at, then its time; cat /tmp/st\\n' " + \
    "--a-send-after '# ' --a-send 'g9(){ nc -w 2 192.168.77.2 7999 </dev/null | grep -q ready; }; w g9\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 3 -w 3 -I 10.89.0.1 10.90.0.1 && echo nat-alive-$((3+4))\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 3 -w 3 -I 10.77.1.1 10.77.2.1 && echo esp-alive-$((4+4))\\n' " + \
    "--a-send-after '# ' --a-send 'echo tcp-nat-$((4+5)) | nc -N -w 5 -s 10.89.0.1 10.90.0.1 7001\\n' " + \
    "--a-send-after '# ' --a-send 'pfctl -ss | grep -q \"(10.89.0.1:\" && echo nat-state-$((5+6))\\n' " + \
    "--a-send-after '# ' --a-send 'pfctl -sq -v | grep -A1 \"^queue sq \" | grep -Eq \"pkts: *[1-9]\" && echo q-used-$((4+6))\\n' " + \
    "--a-send-after '# ' --a-send '[ $(ipsecctl -sa | grep -c \"spi 0x0000100[12] \") -eq 2 ] && echo sa-back-$((1+1))\\n' " + \
    "--a-send-after '# ' --a-send 'echo a-done-$((4+4)) | nc -N -w 10 192.168.77.2 7997\\n' " + \
    "--a-send-after '# ' --a-send 'pfctl -vvsI -i vio1 | grep In4/Block\\n' " + \
    "--a-send-after '# ' --a-send 'q0(){ ifconfig pfsync0 down; pfctl -F states; }\\n' " + \
    "--a-send-after '# ' --a-send 'q1(){ q0 >/dev/null 2>&1; w N; if N; then echo drained-$((20+3)); else L; fi; }\\n' " + \
    "--a-send-after '# ' --a-send 'hr(){ nc -l 7995 </dev/null >/tmp/h; }\\n' " + \
    "--a-send-after '# ' --a-send 'tl(){ until echo go | nc -N -w 3 $1 7995; do sleep 1; done 2>/dev/null; }\\n' " + \
    "--a-send-after '# ' --a-send 'q1; hr\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--a-send-after '# ' --a-send 'F >/dev/null 2>&1; g 2\\n' " + \
    "--a-send-after '# ' --a-send 'e(){ v a; j=0; until cmp -s /tmp/b /tmp/a; do sleep 1; v a; j=$((j+1)); [ $j -ge 60 ] && break; done; }\\n' " + \
    "--a-send-after '# ' --a-send 'f(){ cat /tmp/b /tmp/a; echo pools-DIF\"\"FER; }\\n' " + \
    "--a-send-after '# ' --a-send 'em(){ [ -s /tmp/a ] && [ -s /tmp/b ] && return 0; echo pools-EM\"\"PTY; return 1; }\\n' " + \
    "--a-send-after '# ' --a-send 'e; if em && cmp -s /tmp/b /tmp/a; then echo pools-equal-$((3*7)); else f; fi\\n' " + \
    "--a-send-after '# ' --a-send 'H(){ pfctl -si | grep half-open; }\\n' " + \
    "--a-send-after '# ' --a-send 'H; H | grep -q \" 0 \" && echo half-open-$((0+0)); touch /tmp/end\\n'"
pfs_b := "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.2/24 up\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig lo1 create; ifconfig lo1 inet 10.90.0.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig lo2 create; ifconfig lo2 inet 10.77.2.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'sysctl net.inet.ip.forwarding=1\\n' " + \
    "--b-send-after '# ' --b-send 'sysctl net.inet.tcp.keepidle=2 net.inet.tcp.keepintvl=2\\n' " + \
    "--b-send-after '# ' --b-send 'sysctl net.inet.tcp.keepinittime=5\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig pfsync0 create syncdev vio1 up\\n' " + \
    "--b-send-after '# ' --b-send 'cd /tmp; umask 077; k=0123456789abcdef; echo $k$k$k$k >ak; e=fedcba9876543210; echo $e$e >ek\\n' " + \
    "--b-send-after '# ' --b-send 'echo flow esp from 10.77.2.0/24 to 10.77.1.0/24 peer 192.168.77.1 >ipsec.conf\\n' " + \
    "--b-send-after '# ' --b-send 'a=\"esp tunnel from 192.168.77.1 to 192.168.77.2\"\\n' " + \
    "--b-send-after '# ' --b-send 'b=\"spi 0x1001:0x1002 auth hmac-sha2-256 enc aes\"\\n' " + \
    "--b-send-after '# ' --b-send 'echo $a $b authkey file ak:ak enckey file ek:ek >>ipsec.conf\\n' " + \
    "--b-send-after '# ' --b-send 'route -qn add -host 10.89.0.1 192.168.77.1\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"table <t> persist { 192.168.77.1 192.168.77.2 10.90.0.1 10.77.1.1 10.77.2.1 }\" >/tmp/s.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"queue rq on vio1 bandwidth 100M max 100M\" >>/tmp/s.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"queue std parent rq bandwidth 90M default\" >>/tmp/s.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"queue sq parent rq bandwidth 10M\" >>/tmp/s.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo pass >>/tmp/s.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass on enc0 keep state\" >>/tmp/s.pf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass in on vio1 from <t> keep state set queue sq\" >>/tmp/s.pf\\n' " + \
    "--b-send-after '# ' --b-send 'x=\"nat-to (vio1:0) keep state set queue sq\"\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass out on vio1 inet from 10.89.0.1 to <t> $x\" >>/tmp/s.pf\\n' " + \
    "--b-send-after '# ' --b-send 'm=\"s/10.77.2.1 }/10.77.2.1 192.0.2.1 }/\"; z=\"s/bandwidth 10M$/bandwidth 20M/\"\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"set timeout { interval 1, tcp.first 1 }\" >/tmp/s2.pf\\n' " + \
    "--b-send-after '# ' --b-send 'sed -e \"$m\" -e \"$z\" /tmp/s.pf >>/tmp/s2.pf\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -e -f /tmp/s.pf; ipsecctl -f /tmp/ipsec.conf\\n' " + \
    "--b-send-after '# ' --b-send 'P=\"^(pf|tdb|ipsec|mbufpl|mtagpl|mcl)\"\\n' " + \
    "--b-send-after '# ' --b-send 'n=\"([a-z0-9_]+( [a-z]+)*)\"; c=\"[0-9]+ +[0-9]+ +[0-9]+\"\\n' " + \
    "--b-send-after '# ' --b-send 'R=\"s/^$n +$c +([0-9]+).*/\\1 \\3/\"\\n' " + \
    "--b-send-after '# ' --b-send 'v(){ vmstat -mv | grep -E \"$P\" | sed -E \"$R\" >/tmp/$1; }\\n' " + \
    "--b-send-after '# ' --b-send 'w(){ i=0; until \"$@\" >/dev/null 2>&1; do i=$((i+1)); [ $i -ge 180 ] && break; sleep 1; done; }\\n' " + \
    "--b-send-after '# ' --b-send 't(){ echo $2 | nc -N -w 3 192.168.77.1 $1; }\\n' " + \
    "--b-send-after '# ' --b-send 'Z(){ pfctl -si | grep -A1 \"^State Table\" | grep -q \"entries  *0 \"; }\\n' " + \
    "--b-send-after '# ' --b-send 'N(){ [ $(netstat -an -p tcp | grep \"^tcp\" | grep -vc LISTEN) -eq 0 ]; }\\n' " + \
    "--b-send-after '# ' --b-send 'F(){ ifconfig pfsync0 down; ipsecctl -F; pfctl -F states; pfctl -F Sources; }\\n' " + \
    "--b-send-after '# ' --b-send 'L(){ netstat -an -p tcp | grep -v LISTEN; }\\n' " + \
    "--b-send-after '# ' --b-send 'o1(){ w N; if N; then echo tcp-gone$1-$((0+0)); else L; fi; D; pfctl -F states; }\\n' " + \
    "--b-send-after '# ' --b-send 'g(){ o1 $1; w Z; Z && echo states$1-$((0+0)); }\\n' " + \
    "--b-send-after '# ' --b-send 'k(){ grep -q \"^$1 [0-9]\" /tmp/b; }\\n' " + \
    "--b-send-after '# ' --b-send 'eb(){ [ -s /tmp/b ] || echo pools-EM\"\"PTY; }\\n' " + \
    "--b-send-after '# ' --b-send 'D(){ ifconfig vio1 down; ifconfig vio0 down; }\\n' " + \
    "--b-send-after '# ' --b-send 'U(){ ifconfig vio0 up; ifconfig vio1 up; ipsecctl -f /tmp/ipsec.conf; ifconfig pfsync0 up; }\\n' " + \
    "--b-send-after '# ' --b-send 'B(){ v b; j=0; while sleep 2; v b2; ! cmp -s /tmp/b /tmp/b2; do v b; j=$((j+1)); [ $j -ge 30 ] && break; done; }\\n' " + \
    "--b-send-after '# ' --b-send 'd0(){ tcpbench -s >/dev/null 2>&1 & s=$!; nc -lk 7001 >/tmp/l </dev/null & n=$!; }\\n' " + \
    "--b-send-after '# ' --b-send 'd0; nc -l 7998 >/tmp/wm </dev/null\\n' " + \
    "--b-send-after '# ' --b-send 'kill $s $n; wait; F >/dev/null 2>&1; g 1; B; echo pools-base-$((6+6))\\n' " + \
    "--b-send-after '# ' --b-send 'eb; k pfstate && k pfstkey && k tdb && k mbufpl && k pfrule && echo base-full-$((4+4))\\n' " + \
    "--b-send-after '# ' --b-send 'U >/dev/null 2>&1; d0; w t 7996 up\\n' " + \
    "--b-send-after '# ' --b-send 'w4(){ j=0; until pfctl -ss | grep -q 10.90.0.1; do j=$((j+1)); [ $j -ge 60 ] && break; sleep 1; done; }\\n' " + \
    "--b-send-after '# ' --b-send 'w4; pfctl -ss | grep -q 10.90.0.1 && echo saw-load-$((3+3))\\n' " + \
    "--b-send-after '# ' --b-send 'q(){ if \"$@\" >/tmp/err 2>&1; then return 0; fi; cat /tmp/err; return 1; }\\n' " + \
    "--b-send-after '# ' --b-send 'tm(){ echo \"$i $1 $SECONDS\" >>/tmp/st; shift; { time \"$@\"; } 2>>/tmp/st; }\\n' " + \
    "--b-send-after '# ' --b-send 'c1(){ tm flush pfctl -F states; tm kill pfctl -k 192.168.77.0/24; }\\n' " + \
    "--b-send-after '# ' --b-send 'c(){ c1; } >/dev/null 2>&1\\n' " + \
    "--b-send-after '# ' --b-send 'tb(){ tm table pfctl -t t -T replace 10.1.1.0/24; }\\n' " + \
    "--b-send-after '# ' --b-send 'h(){ tm load-s2 q pfctl -f /tmp/s2.pf && m2=$((m2+1)); tb >/dev/null 2>&1; }\\n' " + \
    "--b-send-after '# ' --b-send 'J(){ tm sync-down ifconfig pfsync0 down; tm sync-up ifconfig pfsync0 up; }\\n' " + \
    "--b-send-after '# ' --b-send 'j(){ tm load-s q pfctl -f /tmp/s.pf && m1=$((m1+1)); J; }\\n' " + \
    "--b-send-after '# ' --b-send 'k0(){ tm sa-flush ipsecctl -F >/dev/null 2>&1; }\\n' " + \
    "--b-send-after '# ' --b-send 'd(){ k0; tm sa-load q ipsecctl -f /tmp/ipsec.conf && m3=$((m3+1)); }\\n' " + \
    "--b-send-after '# ' --b-send 'm1=0; m2=0; m3=0; i=0\\n' " + \
    "--b-send-after '# ' --b-send 'z(){ sleep 200; [ -e /tmp/end ] || ps -axo pid,ppid,state,wchan,command; }\\n' " + \
    "--b-send-after '# ' --b-send '(z &)\\n' " + \
    "--b-send-after '# ' --b-send 'date +%s >/tmp/t0; SECONDS=0; for f in 1 2 3 4; do echo churn >>/tmp/r$f; done\\n' " + \
    "--b-send-after '# ' --b-send 'while [ $i -lt 12 ]; do u=$SECONDS; c; h; j; d; while sleep 1; [ $((SECONDS-u)) -lt 5 ]; do :; done; i=$((i+1)); done; echo stress-done-$((6+6))\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"end $SECONDS\" >>/tmp/st\\n' " + \
    "--b-send-after '# ' --b-send 'echo reload-s2-$m2; echo reload-s-$m1; echo reload-sa-$m3\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -f /tmp/s.pf\\n' " + \
    "--b-send-after '# ' --b-send 'R(){ echo ready | nc -N -l 7999; sleep 1; }\\n' " + \
    "--b-send-after '# ' --b-send 'while [ ! -e /tmp/q ]; do R >/dev/null 2>&1; done & r=$!\\n' " + \
    "--b-send-after '# ' --b-send 'nc -l 7997 >/tmp/done </dev/null; cat /tmp/l /tmp/done\\n' " + \
    "--b-send-after '# ' --b-send 'P(){ ps -axo pid,ppid,state,wchan,command; }\\n' " + \
    "--b-send-after '# ' --b-send 'X(){ for x; do kill -0 $x 2>/dev/null && return 0; done; return 1; }\\n' " + \
    "--b-send-after '# ' --b-send 'Y(){ i=0; while X $s $n -$r && [ $i -lt 30 ]; do i=$((i+1)); sleep 1; done; }\\n' " + \
    "--b-send-after '# ' --b-send ': >/tmp/q; kill $s $n; kill -TERM -$r; echo jobs $s $n $r; P\\n' " + \
    "--b-send-after '# ' --b-send 'Y; if X $s $n -$r; then echo jobs-LE\"\"FT; P; else wait; echo jobs-done-$((1+2)); fi\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -vvsI -i vio1 | grep In4/Block\\n' " + \
    "--b-send-after '# ' --b-send 'q0(){ ifconfig pfsync0 down; pfctl -F states; }\\n' " + \
    "--b-send-after '# ' --b-send 'q1(){ q0 >/dev/null 2>&1; w N; if N; then echo drained-$((20+3)); else L; fi; }\\n' " + \
    "--b-send-after '# ' --b-send 'hr(){ nc -l 7995 </dev/null >/tmp/h; }\\n' " + \
    "--b-send-after '# ' --b-send 'tl(){ until echo go | nc -N -w 3 $1 7995; do sleep 1; done 2>/dev/null; }\\n' " + \
    "--b-send-after '# ' --b-send 'q1; tl 192.168.77.1\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--b-send-after '# ' --b-send 'F >/dev/null 2>&1; g 2\\n' " + \
    "--b-send-after '# ' --b-send 'e(){ v a; j=0; until cmp -s /tmp/b /tmp/a; do sleep 1; v a; j=$((j+1)); [ $j -ge 60 ] && break; done; }\\n' " + \
    "--b-send-after '# ' --b-send 'f(){ cat /tmp/b /tmp/a; echo pools-DIF\"\"FER; }\\n' " + \
    "--b-send-after '# ' --b-send 'em(){ [ -s /tmp/a ] && [ -s /tmp/b ] && return 0; echo pools-EM\"\"PTY; return 1; }\\n' " + \
    "--b-send-after '# ' --b-send 'e; if em && cmp -s /tmp/b /tmp/a; then echo pools-equal-$((3*7)); else f; fi\\n' " + \
    "--b-send-after '# ' --b-send 'H(){ pfctl -si | grep half-open; }\\n' " + \
    "--b-send-after '# ' --b-send 'H; H | grep -q \" 0 \" && echo half-open-$((0+0)); touch /tmp/end\\n'"
pfs_expect := "--both-expect 'bsd: 4 processors' --both-expect 'tcp-gone1-0' --both-expect 'states1-0' --both-expect 'pools-base-12' --both-expect 'base-full-8' --both-expect 'stress-done-12' --both-expect 'reload-s2-12' --both-expect 'reload-s-12' --both-expect 'reload-sa-12' --both-expect 'drained-23' --both-expect 'tcp-gone2-0' --both-expect 'states2-0' --both-expect 'pools-equal-21' --both-expect 'half-open-0' --a-expect 'load-on-5' --a-expect 'load-nat-1' --a-expect 'load-esp-2' --a-expect 'ping-nat-3' --a-expect 'ping-esp-4' --a-expect 'nat-alive-7' --a-expect 'esp-alive-8' --a-expect 'nat-state-11' --a-expect 'q-used-10' --a-expect 'sa-back-2' --b-expect 'jobs-done-3' --b-expect 'saw-load-6' --b-expect 'tcp-nat-9' --b-expect 'a-done-8'"

# M9 (pfsync/pflow, the user's decision of 2026-10-03): pfsync(4) and pflow(4) between the two
# VMs of `smoke-link`. Both bring up pfsync0 on vio1 (the 224.0.0.240 group, IPPROTO_PFSYNC);
# A passes with `keep state (pflow)` and has pflow0 send IPFIX to B's UDP port 9995, B passes
# without state except UDP to 9995. A pings B: B polls `pfctl -ss` until A's ICMP state shows
# up, synced over pfsync (B keeps no ICMP state of its own). A then clears its states (the
# flows are exported, pfsync tells B to clear them too) and flushes pflow0 (`pflowproto 10`
# again); B polls until its own state for A's datagrams to 9995 shows up: the flow records
# (or the templates, sent at start and every 30 seconds) arrived. B's polls go through a short
# shell function: a long typed line can lose characters on the busy arm64 VM's serial input.
# The patterns use `?` for the spaces and `<` so that the typed commands do not match the
# expected lines. Part of `smoke`.
smoke-pfsync: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-pfsync: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke2 {{reject}} {{smp}} --arch amd64 --image tree --show-transcripts --timeout 400 \
        {{pfsync_both}} {{tdbsync_both}} {{pfsync_a}} {{pfsync_b}} {{pfsync_expect}} {{tdbsync_a}} {{tdbsync_b}} {{pflow5_a}} {{pflow5_b}} {{syncgone_b}}
    {{xtask}} smoke2 {{reject}} {{smp}} --arch arm64 --image tree --show-transcripts --timeout 400 \
        {{pfsync_both}} {{tdbsync_both}} {{pfsync_a}} {{pfsync_b}} {{pfsync_expect}} {{tdbsync_a}} {{tdbsync_b}} {{pflow5_a}} {{pflow5_b}} {{syncgone_b}}

# `smoke-pfsync`'s sends and expectations.
pfsync_both := "--both-send-after 'login:' --both-send 'root\\n' --both-send-after 'Password:' --both-send 'emibsd\\n'"
pfsync_a := "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.1/24 up\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig pfsync0 create syncdev vio1 up\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig pflow0 create flowsrc 192.168.77.1 flowdst 192.168.77.2:9995 pflowproto 10\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass keep state (pflow)\" | pfctl -e -f -\\n' " + \
    "--a-send-after '# ' --a-send 'sleep 5; ping -c 20 192.168.77.2\\n' " + \
    "--a-send-after 'packet loss' --a-send 'pfctl -ss; pfctl -F states\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig pflow0 pflowproto 10; ifconfig pflow0; ifconfig pfsync0\\n'"
pfsync_b := "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.2/24 up\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig pfsync0 create syncdev vio1 up\\n' " + \
    "--b-send-after '# ' --b-send 'echo pass no state >/tmp/b.conf\\n' " + \
    "--b-send-after '# ' --b-send 'echo pass in proto udp to port 9995 >>/tmp/b.conf\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -e -f /tmp/b.conf\\n' " + \
    "--b-send-after '# ' --b-send 'w(){ until case $(pfctl -ss) in *$1*):;;*)false;;esac;do sleep 1;done;}\\n' " + \
    "--b-send-after '# ' --b-send 'w icmp?192.168.77.1:; pfctl -ss; echo pfsync-synced-$((7+7))\\n' " + \
    "--b-send-after 'pfsync-synced-14' --b-send 'w udp?192.168.77.2:9995????192.168.77.1:\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -ss; echo pflow-seen-$((8+8))\\n'"
pfsync_expect := "--a-expect 'pfsync: syncdev: vio1' " + \
    "--a-expect 'pflow: sender: 192.168.77.1 receiver: 192.168.77.2:9995 version: 10' " + \
    "--b-expect 'pfsync-synced-14' --b-expect 'all icmp 192.168.77.1:' " + \
    "--b-expect 'pflow-seen-16' --b-expect 'all udp 192.168.77.2:9995 <- 192.168.77.1:'"

# N8.0b: the TDB updates of pfsync(4) (pfsync_update_tdb, PFSYNC_ACT_TDB). Right after the
# login both VMs load the same ESP SA pair towards a peer that does not exist (SPI 0x1003
# from 192.168.77.1 to 192.168.77.9, 0x1004 back; `smoke-esp`'s keys), in subshells, so the
# existing steps run as before. At the end A puts 10.77.1.1 on lo1, loads a flow from
# 10.77.1.0/24 to 10.77.9.0/24 through .9 and pings 10.77.9.1 five times: esp_output counts
# the bytes and the replay counter of SA 0x1003 and hands it to pfsync, which sends the
# update over vio1 (nothing answers .9, so the packets themselves go nowhere). B, which never
# sees that traffic, polls `ipsecctl -sa -v` until a byte counter of its own copy of the SA
# is no longer 0 (pfsync_update_net_tdb took A's counters).
tdbsync_both := "--both-send-after '# ' --both-send '(umask 077; cd /tmp; k=0123456789abcdef; echo $k$k$k$k >ak; e=fedcba9876543210; echo $e$e >ek)\\n' " + \
    "--both-send-after '# ' --both-send 'a=\"esp tunnel from 192.168.77.1 to 192.168.77.9 spi 0x1003:0x1004\"\\n' " + \
    "--both-send-after '# ' --both-send 'b=\"auth hmac-sha2-256 enc aes authkey file ak:ak enckey file ek:ek\"\\n' " + \
    "--both-send-after '# ' --both-send '(umask 077; cd /tmp; echo $a $b >tdb.conf; ipsecctl -f tdb.conf)\\n'"
tdbsync_a := "--a-send-after '# ' --a-send 'ifconfig lo1 create; ifconfig lo1 inet 10.77.1.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'cd /tmp; umask 077; echo flow esp from 10.77.1.0/24 to 10.77.9.0/24 peer 192.168.77.9 >f.conf\\n' " + \
    "--a-send-after '# ' --a-send 'ipsecctl -f f.conf; ping -c 5 -w 1 -I 10.77.1.1 10.77.9.1\\n' " + \
    "--a-send-after '# ' --a-send 'ipsecctl -sa -v; echo tdb-sent-$((9+0))\\n' --a-expect 'tdb-sent-9'"
tdbsync_b := "--b-send-after '# ' --b-send 'v(){ until case $(ipsecctl -sa -v) in *bytes?[1-9]*):;;*)false;;esac;do sleep 1;done;}\\n' " + \
    "--b-send-after '# ' --b-send 'v; ipsecctl -sa -v; echo tdb-synced-$((9+9))\\n' " + \
    "--b-expect 'esp tunnel from 192.168.77.1 to 192.168.77.9 spi 0x00001003 auth hmac-sha2-256 enc aes' " + \
    "--b-expect 'tdb-synced-18'"

# N8.0b2: NetFlow version 5. After the TDB steps A sets pflow0 to version 5 and pings B and
# clears its states (each clear exports the flows) until B says, on port 7996, that it has
# one (at most 90 times); B captures one datagram to port 9995 whose version word is 5
# (`v5-seen-12`; `-T cnfp` prints it).
pflow5_a := "--a-send-after '# ' --a-send 'ifconfig pflow0 pflowproto 5; ifconfig pflow0\\n' " + \
    "--a-send-after '# ' --a-send 'nc -l 7996 >/tmp/v </dev/null &\\n' " + \
    "--a-send-after '# ' --a-send 'e(){ ping -c 1 192.168.77.2; pfctl -F states; sleep 2; }\\n' " + \
    "--a-send-after '# ' --a-send 'i=0; until grep -q got /tmp/v || [ $i -ge 90 ]; do e; i=$((i+1)); done\\n' " + \
    "--a-send-after '# ' --a-send 'echo a-loop-$((5+5))\\n' " + \
    "--a-expect 'version: 5' --a-expect 'a-loop-10'"
pflow5_b := "--b-send-after '# ' --b-send 'f=\"udp dst port 9995 and udp[8:2]=5\"\\n' " + \
    "--b-send-after '# ' --b-send 'tcpdump -n -l -T cnfp -c 1 -i vio1 $f && echo v5-seen-$((7+5))\\n' " + \
    "--b-send-after '# ' --b-send 'echo got | nc -N -w 5 192.168.77.1 7996\\n' " + \
    "--b-expect 'v5-seen-12'"

# N8.5i: pfsync(4)'s sync interface destroyed while pfsync0 runs. Last on B, once it has all it
# waits for: pfsync0 moves to vlan7 on vio1, vlan7 is destroyed, and its detach hook
# (pfsync_syncif_detach) takes pfsync0 down, letting the net lock go to wait for the softnets
# (`panic(9)` while `if_deactivate` held it by a witness). pfsync0 is left neither up nor
# running, with no syncdev, and the shell answers.
syncgone_b := "--b-send-after '# ' --b-send 'ifconfig vlan7 create parent vio1 vnetid 7 up; ifconfig pfsync0 down\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig pfsync0 syncdev vlan7 up; ifconfig pfsync0\\n' --b-expect 'pfsync: syncdev: vlan7' " + \
    "--b-send-after '# ' --b-send 'ifconfig vlan7 destroy; ifconfig pfsync0; echo sync-gone-$((20+2))\\n' " + \
    "--b-expect 'pfsync0: flags=0<>' --b-expect 'sync-gone-22'"

# `smoke-esp`'s sends: the login and the keys on both VMs, then each VM's ipsec.conf (its
# flow, the SA pair), ipsecctl -f, a ping across the link, the ping through the tunnel and
# the SA counters.
esp_both := "--both-send-after 'login:' --both-send 'root\\n' --both-send-after 'Password:' --both-send 'emibsd\\n' " + \
    "--both-send-after '# ' --both-send 'cd /tmp; umask 077\\n' " + \
    "--both-send-after '# ' --both-send 'k=0123456789abcdef; echo $k$k$k$k >ak; e=fedcba9876543210; echo $e$e >ek\\n'"
esp_a := "--a-send-after '# ' --a-send 'echo flow esp from 10.77.1.0/24 to 10.77.2.0/24 peer 192.168.77.2 >ipsec.conf\\n' " + \
    replace(replace(esp_sa, "--send-after", "--a-send-after"), "--send ", "--a-send ") + \
    " --a-send-after '# ' --a-send 'ipsecctl -f ipsec.conf\\n' --a-send-after '# ' --a-send 'ping -c 2 192.168.77.2\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 3 -I 10.77.1.1 10.77.2.1\\n' --a-send-after '# ' --a-send 'ipsecctl -sa -v\\n'"
esp_b := "--b-send-after '# ' --b-send 'echo flow esp from 10.77.2.0/24 to 10.77.1.0/24 peer 192.168.77.1 >ipsec.conf\\n' " + \
    replace(replace(esp_sa, "--send-after", "--b-send-after"), "--send ", "--b-send ") + \
    " --b-send-after '# ' --b-send 'ipsecctl -f ipsec.conf\\n' --b-send-after '# ' --b-send 'ping -c 2 192.168.77.1\\n' --b-send-after '# ' --b-send 'ping -c 3 -I 10.77.2.1 10.77.1.1\\n' --b-send-after '# ' --b-send 'ipsecctl -sa -v\\n'"

# The sends that write the keys (files ak and ek) and append the SA pair to ipsec.conf, for
# `smoke-ipsec` and `smoke-esp` (ipsec.conf(5), "MANUAL SECURITY ASSOCIATIONS"): SPI 0x1001
# from 192.168.77.1 to .2, 0x1002 back, the same keys both ways. Every line stays short:
# arm64's pluart drops input past its buffer (`pluart0: ... ibuf overflow`).
esp_keys := "--send-after '# ' --send 'k=0123456789abcdef; echo $k$k$k$k >ak; e=fedcba9876543210; echo $e$e >ek\\n'"
esp_sa := "--send-after '# ' --send 'a=\"esp tunnel from 192.168.77.1 to 192.168.77.2\"\\n' --send-after '# ' --send 'b=\"spi 0x1001:0x1002 auth hmac-sha2-256 enc aes\"\\n' --send-after '# ' --send 'echo $a $b authkey file ak:ak enckey file ek:ek >>ipsec.conf\\n'"

# N8.0b: `smoke-esp`'s second load, after the first tunnel's pings. Each VM adds two inner
# networks (lo2: 10.78.x.1, lo3: 10.79.x.1) and a second address on vio1 (192.168.77.11 on A,
# .12 on B), writes ipsec2.conf and loads it on top of the first: an `ah` flow and SA pair
# (SPIs 0x1003:0x1004, hmac-sha2-256, ah_output and ah_input in tunnel mode) between the link
# addresses, and an `esp` flow and SA pair with `udpencap port 4500` (0x1005:0x1006, ESP in
# UDP: esp_output's encapsulation, udp_input's hand-off to ipsec_common_input) between the
# second addresses, so that it is the only ESP SA towards its peer (gettdbbydst takes the
# first SA of the destination and protocol). `rt N CMD...` runs CMD every second until it
# succeeds, at most N times; `w4` waits so, at most a minute, until the other VM has loaded
# its SAs (one ping gets an answer); `p` then pings twice from the inner address. Each VM
# ends with `ipsecctl -sa -v` (the AH SAs, the udpencap extension) and with a marker for each
# of ESP's UDP encapsulation counters that is not zero (`netstat -s -p esp`: esps_udpencout,
# counted by ipsec_output, and esps_udpencin, by udp_input's hand-off), since both ends
# moving together could otherwise go back to plain ESP and still answer the pings.
esp2_sa := "--send-after '# ' --send 'a=\"ah tunnel from 192.168.77.1 to 192.168.77.2 spi 0x1003:0x1004\"\\n' " + \
    "--send-after '# ' --send 'echo $a auth hmac-sha2-256 authkey file ak:ak >>ipsec2.conf\\n' " + \
    "--send-after '# ' --send 'a=\"esp tunnel from 192.168.77.11 to 192.168.77.12 spi 0x1005:0x1006\"\\n' " + \
    "--send-after '# ' --send 'b=\"auth hmac-sha2-256 enc aes authkey file ak:ak enckey file ek:ek\"\\n' " + \
    "--send-after '# ' --send 'echo $a udpencap port 4500 $b >>ipsec2.conf\\n' " + \
    "--send-after '# ' --send 'ipsecctl -f ipsec2.conf\\n' " + \
    "--send-after '# ' --send 'rt(){ n=$1; shift; i=0; until \"$@\"; do i=$((i+1)); [ $i -ge $n ] && break; sleep 1; done; }\\n' " + \
    "--send-after '# ' --send 'w4(){ rt 60 ping -c 1 -w 1 -I $1 $2 >/dev/null 2>&1; }\\n' " + \
    "--send-after '# ' --send 'p(){ w4 $1 $2; ping -c 2 -I $1 $2; }\\n'"
# N8.0b2: `smoke-esp`'s third load, after the second. Each VM adds two inner addresses (lo4:
# 10.81.x.1, lo5: 10.82.x.1) and a third address on vio1 (192.168.77.21 on A, .22 on B) and
# a pf ruleset: a queue on vio1, `match` rules on enc0 that scrub, log and queue, and on
# enc0 a block for the other side's 10.81 network except what is `tagged dtag`. ipsecctl(8)
# loads the flows only; the SAs between the third addresses are added with `difftest
# pfkey-sa`, with a replay window of 64 and the pf tag `dtag`, which ipsecctl cannot set, so
# the pings between the 10.81 addresses get through only if the decapsulated packets carry
# the tag. A second tunnel, 10.82 inside 10.81 (ipsecctl's manual SAs), is nested in it. Each
# VM pings both, then shows the log on pflog0 (`enclog-12`), the SAs' `replay 64`
# (`replay-64`), the queue's counters (`ipq-9`), the tagged rule and the replay counters.
esp3_a := "--a-send-after '# ' --a-send 'ifconfig lo4 create; ifconfig lo4 inet 10.81.1.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig lo5 create; ifconfig lo5 inet 10.82.1.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.21/32 alias; ifconfig pflog0 create; ifconfig pflog0 up\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"queue rq on vio1 bandwidth 100M max 100M\" >p3\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"queue std parent rq bandwidth 90M default\" >>p3\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"queue ipq parent rq bandwidth 10M\" >>p3\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass\" >>p3\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"match on enc0 scrub (no-df)\" >>p3\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"match log on enc0\" >>p3\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"match out on enc0 set queue ipq\" >>p3\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"block in on enc0 from 10.81.2.0/24\" >>p3\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass in on enc0 from 10.81.2.0/24 tagged dtag keep state\" >>p3\\n' " + \
    "--a-send-after '# ' --a-send 'pfctl -e -f p3\\n' " + \
    "--a-send-after '# ' --a-send 'echo flow esp from 10.81.1.0/24 to 10.81.2.0/24 peer 192.168.77.22 >f3\\n' " + \
    "--a-send-after '# ' --a-send 'echo flow esp from 10.82.1.0/24 to 10.82.2.0/24 peer 10.81.2.1 >>f3\\n' " + \
    "--a-send-after '# ' --a-send 'a=\"esp tunnel from 10.81.1.1 to 10.81.2.1 spi 0x1009:0x100a\"; b=\"authkey file ak:ak\"\\n' " + \
    "--a-send-after '# ' --a-send 'echo $a auth hmac-sha2-256 enc aes $b enckey file ek:ek >>f3; ipsecctl -f f3\\n' " + \
    "--a-send-after '# ' --a-send 'difftest pfkey-sa 192.168.77.21 192.168.77.22 0x1007 64 ak ek dtag\\n' " + \
    "--a-send-after '# ' --a-send 'difftest pfkey-sa 192.168.77.22 192.168.77.21 0x1008 64 ak ek dtag\\n' " + \
    "--a-send-after '# ' --a-send 'tcpdump -n -e -l -i pflog0 -c 1 >pl3 2>/dev/null &\\n' " + \
    "--a-send-after '# ' --a-send 'w4 10.81.1.1 10.81.2.1; ping -c 3 -I 10.81.1.1 10.81.2.1\\n' " + \
    "--a-send-after '# ' --a-send 'w4 10.82.1.1 10.82.2.1; ping -c 2 -I 10.82.1.1 10.82.2.1\\n' " + \
    "--a-send-after '# ' --a-send 'cat pl3; grep -q \"on enc0\" pl3 && echo enclog-$((6+6))\\n' " + \
    "--a-send-after '# ' --a-send 'ipsecctl -sa -v | grep -c \"replay 64\"; ipsecctl -sa -v | grep -q \"replay 64\" && echo replay-$((8*8))\\n' " + \
    "--a-send-after '# ' --a-send 'pfctl -sq -v | grep -A1 \"^queue ipq\" >qq; grep -Eq \"pkts: *[1-9]\" qq && echo ipq-$((3*3))\\n' " + \
    "--a-send-after '# ' --a-send 'pfctl -vsr | grep -A3 tagged; netstat -s -p esp | grep -i replay; echo esp-end-$((2*9))\\n'"
esp3_b := "--b-send-after '# ' --b-send 'ifconfig lo4 create; ifconfig lo4 inet 10.81.2.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig lo5 create; ifconfig lo5 inet 10.82.2.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.22/32 alias; ifconfig pflog0 create; ifconfig pflog0 up\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"queue rq on vio1 bandwidth 100M max 100M\" >p3\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"queue std parent rq bandwidth 90M default\" >>p3\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"queue ipq parent rq bandwidth 10M\" >>p3\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass\" >>p3\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"match on enc0 scrub (no-df)\" >>p3\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"match log on enc0\" >>p3\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"match out on enc0 set queue ipq\" >>p3\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"block in on enc0 from 10.81.1.0/24\" >>p3\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass in on enc0 from 10.81.1.0/24 tagged dtag keep state\" >>p3\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -e -f p3\\n' " + \
    "--b-send-after '# ' --b-send 'echo flow esp from 10.81.2.0/24 to 10.81.1.0/24 peer 192.168.77.21 >f3\\n' " + \
    "--b-send-after '# ' --b-send 'echo flow esp from 10.82.2.0/24 to 10.82.1.0/24 peer 10.81.1.1 >>f3\\n' " + \
    "--b-send-after '# ' --b-send 'a=\"esp tunnel from 10.81.1.1 to 10.81.2.1 spi 0x1009:0x100a\"; b=\"authkey file ak:ak\"\\n' " + \
    "--b-send-after '# ' --b-send 'echo $a auth hmac-sha2-256 enc aes $b enckey file ek:ek >>f3; ipsecctl -f f3\\n' " + \
    "--b-send-after '# ' --b-send 'difftest pfkey-sa 192.168.77.21 192.168.77.22 0x1007 64 ak ek dtag\\n' " + \
    "--b-send-after '# ' --b-send 'difftest pfkey-sa 192.168.77.22 192.168.77.21 0x1008 64 ak ek dtag\\n' " + \
    "--b-send-after '# ' --b-send 'tcpdump -n -e -l -i pflog0 -c 1 >pl3 2>/dev/null &\\n' " + \
    "--b-send-after '# ' --b-send 'w4 10.81.2.1 10.81.1.1; ping -c 3 -I 10.81.2.1 10.81.1.1\\n' " + \
    "--b-send-after '# ' --b-send 'w4 10.82.2.1 10.82.1.1; ping -c 2 -I 10.82.2.1 10.82.1.1\\n' " + \
    "--b-send-after '# ' --b-send 'cat pl3; grep -q \"on enc0\" pl3 && echo enclog-$((6+6))\\n' " + \
    "--b-send-after '# ' --b-send 'ipsecctl -sa -v | grep -c \"replay 64\"; ipsecctl -sa -v | grep -q \"replay 64\" && echo replay-$((8*8))\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -sq -v | grep -A1 \"^queue ipq\" >qq; grep -Eq \"pkts: *[1-9]\" qq && echo ipq-$((3*3))\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -vsr | grep -A3 tagged; netstat -s -p esp | grep -i replay; echo esp-end-$((2*9))\\n'"
esp3_expect := "--a-expect 'bytes from 10.81.2.1' --a-expect 'bytes from 10.82.2.1' " + \
    "--b-expect 'bytes from 10.81.1.1' --b-expect 'bytes from 10.82.1.1' " + \
    "--both-expect 'pfkey-sa 0x1007: 0' --both-expect 'pfkey-sa 0x1008: 0' " + \
    "--both-expect 'replay-64' --both-expect 'enclog-12' --both-expect 'ipq-9' --both-expect 'esp-end-18'"

# The marker steps of `esp2_*`, the same on both VMs.
esp2_count := "--send-after '# ' --send 'netstat -s -p esp >/tmp/es; grep UDP /tmp/es\\n' " + \
    "--send-after '# ' --send 'grep -Eq \"[1-9][0-9]* output UDP encap\" /tmp/es && echo udpenc-out-$((4+5))\\n' " + \
    "--send-after '# ' --send 'grep -Eq \"[1-9][0-9]* input UDP encap\" /tmp/es && echo udpenc-in-$((5+5))\\n'"
esp2_a := "--a-send-after '# ' --a-send 'ifconfig lo2 create; ifconfig lo2 inet 10.78.1.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig lo3 create; ifconfig lo3 inet 10.79.1.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.11/32 alias\\n' " + \
    "--a-send-after '# ' --a-send 'echo flow ah from 10.78.1.0/24 to 10.78.2.0/24 peer 192.168.77.2 >ipsec2.conf\\n' " + \
    "--a-send-after '# ' --a-send 'echo flow esp from 10.79.1.0/24 to 10.79.2.0/24 peer 192.168.77.12 >>ipsec2.conf\\n' " + \
    replace(replace(esp2_sa, "--send-after", "--a-send-after"), "--send ", "--a-send ") + \
    " --a-send-after '# ' --a-send 'p 10.78.1.1 10.78.2.1\\n' --a-send-after '# ' --a-send 'p 10.79.1.1 10.79.2.1\\n' " + \
    "--a-send-after '# ' --a-send 'ipsecctl -sa -v\\n' " + \
    replace(replace(esp2_count, "--send-after", "--a-send-after"), "--send ", "--a-send ")
esp2_b := "--b-send-after '# ' --b-send 'ifconfig lo2 create; ifconfig lo2 inet 10.78.2.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig lo3 create; ifconfig lo3 inet 10.79.2.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.12/32 alias\\n' " + \
    "--b-send-after '# ' --b-send 'echo flow ah from 10.78.2.0/24 to 10.78.1.0/24 peer 192.168.77.1 >ipsec2.conf\\n' " + \
    "--b-send-after '# ' --b-send 'echo flow esp from 10.79.2.0/24 to 10.79.1.0/24 peer 192.168.77.11 >>ipsec2.conf\\n' " + \
    replace(replace(esp2_sa, "--send-after", "--b-send-after"), "--send ", "--b-send ") + \
    " --b-send-after '# ' --b-send 'p 10.78.2.1 10.78.1.1\\n' --b-send-after '# ' --b-send 'p 10.79.2.1 10.79.1.1\\n' " + \
    "--b-send-after '# ' --b-send 'ipsecctl -sa -v\\n' " + \
    replace(replace(esp2_count, "--send-after", "--b-send-after"), "--send ", "--b-send ")
esp2_expect := "--a-expect 'bytes from 10.78.2.1' --a-expect 'bytes from 10.79.2.1' " + \
    "--b-expect 'bytes from 10.78.1.1' --b-expect 'bytes from 10.79.1.1' " + \
    "--both-expect 'ah tunnel from 192.168.77.1 to 192.168.77.2 spi 0x00001003 auth hmac-sha2-256' " + \
    "--both-expect 'ah tunnel from 192.168.77.2 to 192.168.77.1 spi 0x00001004 auth hmac-sha2-256' " + \
    "--both-expect 'esp tunnel from 192.168.77.11 to 192.168.77.12 spi 0x00001005 auth hmac-sha2-256 enc aes' " + \
    "--both-expect 'udpencap: udpencap port 4500' --both-expect 'udpenc-out-9' --both-expect 'udpenc-in-10'"

# M9+: `smoke-esp` with IPComp. Each VM enables net.inet.ipcomp.enable and loads an `ipcomp`
# flow between the inner networks with a bundle (ipsec.conf(5), `bundle`) of an IPComp SA in
# tunnel mode (CPI 0x2001 from 192.168.77.1 to .2, 0x2002 back, `comp deflate`) and an ESP SA
# in transport mode (smoke-esp's SPIs and keys): a packet is tunnelled (ipip_output),
# compressed (ipcomp_output through cryptosoft's deflate) and then encrypted (esp_output);
# the other VM decrypts, decompresses and decapsulates it. The pings to the inner addresses
# carry 1000 bytes, above comp_algo_deflate's 90-byte minimum and compressible (ping(8)
# fills them with a byte ramp). Each VM ends with `ipsecctl -sa`, which lists the IPComp SAs.
# Part of `smoke`.
smoke-ipcomp: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-ipcomp: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke2 {{reject}} {{smp}} --arch amd64 --image tree \
        {{esp_both}} {{ipcomp_both}} {{ipcomp_a}} {{ipcomp_b}} \
        --a-expect "bytes from 192.168.77.2" --a-expect "1008 bytes from 10.77.2.1" \
        --a-expect "ipcomp tunnel from 192.168.77.2 to 192.168.77.1 spi 0x00002002 comp deflate" \
        --b-expect "bytes from 192.168.77.1" --b-expect "1008 bytes from 10.77.1.1" \
        --b-expect "ipcomp tunnel from 192.168.77.1 to 192.168.77.2 spi 0x00002001 comp deflate"
    {{xtask}} smoke2 {{reject}} {{smp}} --arch arm64 --image tree \
        {{esp_both}} {{ipcomp_both}} {{ipcomp_a}} {{ipcomp_b}} \
        --a-expect "bytes from 192.168.77.2" --a-expect "1008 bytes from 10.77.2.1" \
        --a-expect "ipcomp tunnel from 192.168.77.2 to 192.168.77.1 spi 0x00002002 comp deflate" \
        --b-expect "bytes from 192.168.77.1" --b-expect "1008 bytes from 10.77.1.1" \
        --b-expect "ipcomp tunnel from 192.168.77.1 to 192.168.77.2 spi 0x00002001 comp deflate"

# `smoke-ipcomp`'s sends: IPComp on, then each VM's addresses, its ipcomp flow, the SA
# bundle (ipcomp_sa), ipsecctl -f, the pings and the SAs. Short lines, as for esp_sa.
ipcomp_both := "--both-send-after '# ' --both-send 'sysctl net.inet.ipcomp.enable=1\\n'"
ipcomp_a := "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.1/24\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig lo1 create; ifconfig lo1 inet 10.77.1.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'echo flow ipcomp from 10.77.1.0/24 to 10.77.2.0/24 peer 192.168.77.2 >ipsec.conf\\n' " + \
    replace(replace(ipcomp_sa, "--send-after", "--a-send-after"), "--send ", "--a-send ") + \
    " --a-send-after '# ' --a-send 'ipsecctl -f ipsec.conf\\n' --a-send-after '# ' --a-send 'ping -c 2 192.168.77.2\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 3 -s 1000 -I 10.77.1.1 10.77.2.1\\n' --a-send-after '# ' --a-send 'ipsecctl -sa\\n'"
ipcomp_b := "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.2/24\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig lo1 create; ifconfig lo1 inet 10.77.2.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'echo flow ipcomp from 10.77.2.0/24 to 10.77.1.0/24 peer 192.168.77.1 >ipsec.conf\\n' " + \
    replace(replace(ipcomp_sa, "--send-after", "--b-send-after"), "--send ", "--b-send ") + \
    " --b-send-after '# ' --b-send 'ipsecctl -f ipsec.conf\\n' --b-send-after '# ' --b-send 'ping -c 2 192.168.77.1\\n' " + \
    "--b-send-after '# ' --b-send 'ping -c 3 -s 1000 -I 10.77.2.1 10.77.1.1\\n' --b-send-after '# ' --b-send 'ipsecctl -sa\\n'"
ipcomp_sa := "--send-after '# ' --send 'c=\"ipcomp tunnel from 192.168.77.1 to 192.168.77.2\"\\n' --send-after '# ' --send 'echo $c spi 0x2001:0x2002 comp deflate bundle x >>ipsec.conf\\n' " + \
    "--send-after '# ' --send 'a=\"esp transport from 192.168.77.1 to 192.168.77.2\"\\n' --send-after '# ' --send 'b=\"spi 0x1001:0x1002 auth hmac-sha2-256 enc aes\"\\n' " + \
    "--send-after '# ' --send 'echo $a $b authkey file ak:ak enckey file ek:ek bundle x >>ipsec.conf\\n'"

# M9+: TCP between the two VMs of `smoke-link`, with OpenBSD's nc(1), three ways: directly on
# vio1, through wg0 (`smoke-wg`'s interfaces and keys) and through the ESP tunnel
# (`smoke-esp`'s flows, SAs and inner addresses on lo1). B listens with `nc -l` on one address
# and port per path, one after the other; A's `t` sends a line with `nc -N` (shut down after
# stdin's EOF) and retries every second until B's listener takes it (`-w 5` bounds a connect
# that gets no answer while wg handshakes). B's nc prints the line and exits on A's FIN.
# The markers are built with `$((3+4))`, so that the typed commands do not match them. First
# B lists a listening TCP socket with fstat(1) (kern.file's tcbtable and tcpcb fields). Last,
# TCP MD5 signatures (N8.0b, `tcpmd5_sa`). Part of `smoke`.
smoke-tcp: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-tcp: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke2 {{reject}} {{smp}} --arch amd64 --image tree --show-transcripts --timeout 300 \
        {{esp_both}} {{tcp_a}} {{tcp_b}} {{tcp_expect}} {{tcpmd5_a}} {{tcpmd5_b}} {{tcpmd5_expect}} {{tcpsyn_a}} {{tcpsyn_b}}
    {{xtask}} smoke2 {{reject}} {{smp}} --arch arm64 --image tree --show-transcripts --timeout 300 \
        {{esp_both}} {{tcp_a}} {{tcp_b}} {{tcp_expect}} {{tcpmd5_a}} {{tcpmd5_b}} {{tcpmd5_expect}} {{tcpsyn_a}} {{tcpsyn_b}}

# `smoke-tcp`'s sends after `esp_both` (the login and the ESP keys): each VM's vio1, wg0, lo1
# and ipsec.conf (`esp_sa`), then the transfers.
tcp_a := "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.1/24 up\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig wg0 create wgport 51820 wgkey dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig wg0 wgpeer 3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08= wgendpoint 192.168.77.2 51820 wgaip 10.77.0.2/32\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig wg0 inet 10.77.0.1/24 up\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig lo1 create; ifconfig lo1 inet 10.77.1.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'echo flow esp from 10.77.1.0/24 to 10.77.2.0/24 peer 192.168.77.2 >ipsec.conf\\n' " + \
    replace(replace(esp_sa, "--send-after", "--a-send-after"), "--send ", "--a-send ") + \
    " --a-send-after '# ' --a-send 'ipsecctl -f ipsec.conf\\n' " + \
    "--a-send-after '# ' --a-send 't(){ until echo tcp-$1-$((3+4)) | nc -N -w 5 $4 $2 $3; do sleep 1; done; }\\n' " + \
    "--a-send-after '# ' --a-send 't direct 192.168.77.2 7001\\n' " + \
    "--a-send-after '# ' --a-send 't wg 10.77.0.2 7002\\n' " + \
    "--a-send-after '# ' --a-send 't esp 10.77.2.1 7003 \"-s 10.77.1.1\"\\n' " + \
    "--a-send-after '# ' --a-send 'echo tcp-sent-$((4+4))\\n'"
tcp_b := "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.2/24 up\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig wg0 create wgport 51820 wgkey XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os=\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig wg0 wgpeer hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo= wgendpoint 192.168.77.1 51820 wgaip 10.77.0.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig wg0 inet 10.77.0.2/24 up\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig lo1 create; ifconfig lo1 inet 10.77.2.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'echo flow esp from 10.77.2.0/24 to 10.77.1.0/24 peer 192.168.77.1 >ipsec.conf\\n' " + \
    replace(replace(esp_sa, "--send-after", "--b-send-after"), "--send ", "--b-send ") + \
    " --b-send-after '# ' --b-send 'ipsecctl -f ipsec.conf\\n' " + \
    "--b-send-after '# ' --b-send 'nc -l 192.168.77.2 7009 </dev/null & sleep 1; fstat -p $!; kill $!\\n' " + \
    "--b-send-after '# ' --b-send 'nc -l 192.168.77.2 7001\\n' " + \
    "--b-send-after '# ' --b-send 'nc -l 10.77.0.2 7002\\n' " + \
    "--b-send-after '# ' --b-send 'nc -l 10.77.2.1 7003\\n'"
tcp_expect := "--b-expect 'internet stream tcp' --b-expect '192.168.77.2:7009' --b-expect 'tcp-direct-7' --b-expect 'tcp-wg-7' --b-expect 'tcp-esp-7' --a-expect 'tcp-sent-8'"

# N8.0b: TCP MD5 signatures (tcp(4) TCP_MD5SIG, RFC 2385) after the three transfers. Each
# VM loads a `tcpmd5` SA pair with ipsecctl(8) (SPI 0x1101 from 192.168.77.1 to .2, 0x1102
# back, the key file ak). B then listens with `nc -S` on two ports, 7005 in the background
# first, then 7004; A sends a line with `nc -S` to 7004 through `t` (tcp_output signs,
# tcp_input checks the signature against the SA), then an unsigned connect to 7005, which
# B's tcp_input drops (a signing listener takes only signed segments while an SA for the
# peer exists), so A's connect times out (`-v` prints why) and the line never reaches B
# (`--reject`).
tcpmd5_sa := "--send-after '# ' --send 'a=\"tcpmd5 from 192.168.77.1 to 192.168.77.2 spi 0x1101:0x1102\"\\n' " + \
    "--send-after '# ' --send 'echo $a authkey file ak:ak >md5.conf; ipsecctl -f md5.conf\\n'"
tcpmd5_a := replace(replace(tcpmd5_sa, "--send-after", "--a-send-after"), "--send ", "--a-send ") + \
    " --a-send-after '# ' --a-send 't md5 192.168.77.2 7004 -S\\n' " + \
    "--a-send-after '# ' --a-send 'echo tcp-nosig-$((3+4)) | nc -vNw5 192.168.77.2 7005 || echo md5-unsigned-$((5+5))\\n'"
tcpmd5_b := replace(replace(tcpmd5_sa, "--send-after", "--b-send-after"), "--send ", "--b-send ") + \
    " --b-send-after '# ' --b-send 'nc -S -l 192.168.77.2 7005 </dev/null & nc -S -l 192.168.77.2 7004\\n'"
tcpmd5_expect := "--b-expect 'tcp-md5-7' --a-expect 'port 7005 (tcp) failed: Operation timed out' " + \
    "--a-expect 'md5-unsigned-10' --reject 'tcp-nosig-7'"

# N8.0b: pf(4)'s `synproxy state` (pf_synproxy), which acts on inbound SYNs only, so it needs
# a second host. After the MD5 steps B enables pf with `set skip on lo`, `pass` and `block
# return` for port 7006 on vio1, starts its listener on 7006 in the background, waits until
# netstat shows it listening, and only then loads the same ruleset with the synproxy rule in
# place of the block: so A, which sends a line to 7006 every second for at most 30 tries
# (`rt N CMD...`: CMD retried until it succeeds, at most N times), is refused until pf can
# hand the connection to a listener, and never completes a handshake with pf alone while no
# one listens. pf completes A's handshake itself, then replays it to B's listener; B prints
# the line, waits for the listener and checks that pf's synproxy counter moved. The
# listener's pid is kept in `lp`: `rt` sets n and i, which ksh's functions share.
# The skip is OpenBSD's default pf.conf's and is needed: the replayed SYN to a local listener
# crosses lo0, and filtered there it comes in matching the synproxy state in that state's own
# direction, where pf_synproxy's PROXY_DST case takes only an ACK and drops it.
tcpsyn_rt := "--send-after '# ' --send 'rt(){ n=$1; shift; i=0; until \"$@\"; do i=$((i+1)); [ $i -ge $n ] && break; sleep 1; done; }\\n'"
tcpsyn_a := replace(replace(tcpsyn_rt, "--send-after", "--a-send-after"), "--send ", "--a-send ") + \
    " --a-send-after '# ' --a-send 'sy(){ echo pf-syn-$((7+7)) | nc -N -w 5 192.168.77.2 7006; }\\n' " + \
    "--a-send-after '# ' --a-send 'rt 30 sy\\n'"
tcpsyn_b := replace(replace(tcpsyn_rt, "--send-after", "--b-send-after"), "--send ", "--b-send ") + \
    " --b-send-after '# ' --b-send 'cd /tmp; echo set skip on lo >sb.conf; echo pass >>sb.conf; cp sb.conf sp.conf\\n' " + \
    "--b-send-after '# ' --b-send 'r=\"proto tcp to port 7006\"; echo block return in on vio1 $r >>sb.conf\\n' " + \
    "--b-send-after '# ' --b-send 'echo pass in on vio1 $r synproxy state >>sp.conf; pfctl -e -f sb.conf\\n' " + \
    "--b-send-after '# ' --b-send 'nc -l 192.168.77.2 7006 </dev/null & lp=$!\\n' " + \
    "--b-send-after '# ' --b-send 'l(){ netstat -an | grep -q \"192.168.77.2.7006 .*LISTEN\"; }; rt 30 l\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -f sp.conf; wait $lp\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -ss; pfctl -si | grep -q \"synproxy  *[1-9]\" && echo synproxy-used-$((7+8))\\n' " + \
    "--b-expect 'pf-syn-14' --b-expect 'synproxy-used-15'"

# M11d: the network on the softnet task queues of the MULTIPROCESSOR kernel. Both VMs of
# `smoke-link` boot the MP kernel with `-smp 4` (`smp4`, whatever `ncpu` says). softnet_init makes
# NET_TASKQ (8) softnet queues and softnet_percpu keeps one per CPU, min(8, ncpus) = 4 (net/if.c),
# so ps(1) `-k` (the kern.proc sysctl) lists softnet0..softnet3 (`softnets-4`), each on the CPU it
# last ran on; each interface's work goes to the queue of its index (net_tq), so vio1, wg0 and lo0
# are served by different threads. Then the representative subset of the two-VM smokes: a ping
# across the link (`smoke-link`), a ping through wg0 (`smoke-wg`) and a TCP line with nc(1)
# directly and through wg0 (`smoke-tcp`). A then creates lo3..lo5 (the interface index map grows
# past its first 8 slots; the old map is freed by smr_call) and destroys lo3 (if_idxmap_remove's
# smr_barrier). The transcripts are printed. Last, one VM per arch boots with `-smp 8` and keeps
# all eight softnets (`softnets-8`). Part of `smoke`.
smoke-net-mp: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-net-mp: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke2 {{reject}} {{smp4}} --arch amd64 --image tree --timeout 300 --show-transcripts \
        {{divert_both}} {{netmp_a}} {{netmp_b}} {{netmp_expect}}
    {{xtask}} smoke2 {{reject}} {{smp4}} --arch arm64 --image tree --timeout 300 --show-transcripts \
        {{divert_both}} {{netmp_a}} {{netmp_b}} {{netmp_expect}}
    {{xtask}} smoke {{reject}} --arch amd64 --image tree --smp 8 --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send '{{netmp_count}}' --expect "bsd: 8 processors" --expect "softnets-8"
    {{xtask}} smoke {{reject}} --arch arm64 --image tree --smp 8 --expect-root --until-seen \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send '{{netmp_count}}' --expect "bsd: 8 processors" --expect "softnets-8"

# `smoke-net-mp`'s sends and expectations (the login is `divert_both`; wg0's keys are
# `smoke-wg`'s, the TCP helper `t` is `smoke-tcp`'s). `netmp_count` counts the softnet
# threads ps(1) lists, in ksh (the ramdisk has no grep).
netmp_count := "n=0;for c in $(ps -axko comm);do [[ $c = softnet? ]]&&((n++));done;echo softnets-$n\\n"
netmp_a := "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.1/24 up\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig wg0 create wgport 51820 wgkey dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig wg0 wgpeer 3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08= wgendpoint 192.168.77.2 51820 wgaip 10.77.0.2/32\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig wg0 inet 10.77.0.1/24 up\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 5 192.168.77.2\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 10 10.77.0.2\\n' " + \
    "--a-send-after '# ' --a-send 't(){ until echo tcp-$1-$((3+4)) | nc -N -w 5 $2 $3; do sleep 1; done; }\\n' " + \
    "--a-send-after '# ' --a-send 't direct 192.168.77.2 7001\\n' " + \
    "--a-send-after '# ' --a-send 't wg 10.77.0.2 7002\\n' " + \
    "--a-send-after '# ' --a-send 'for i in 3 4 5; do ifconfig lo$i create; done; ifconfig lo5\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig lo3 destroy && echo if-destroyed-$((3+3))\\n' " + \
    "--a-send-after '# ' --a-send 'ps -axk -o pid,cpuid,comm\\n' --a-send-after '# ' --a-send '" + netmp_count + "' " + \
    "--a-send-after '# ' --a-send 'echo tcp-sent-$((4+4))\\n'"
netmp_b := "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.2/24 up\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig wg0 create wgport 51820 wgkey XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os=\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig wg0 wgpeer hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo= wgendpoint 192.168.77.1 51820 wgaip 10.77.0.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig wg0 inet 10.77.0.2/24 up\\n' " + \
    "--b-send-after '# ' --b-send 'ping -c 5 192.168.77.1\\n' " + \
    "--b-send-after '# ' --b-send 'nc -l 192.168.77.2 7001\\n' " + \
    "--b-send-after '# ' --b-send 'nc -l 10.77.0.2 7002\\n' " + \
    "--b-send-after '# ' --b-send 'ps -axk -o pid,cpuid,comm\\n' --b-send-after '# ' --b-send '" + netmp_count + "'"
netmp_expect := "--both-expect 'bsd: 4 processors' --both-expect softnets-4 " + \
    "--a-expect 'bytes from 192.168.77.2: icmp_seq=' --b-expect 'bytes from 192.168.77.1: icmp_seq=' " + \
    "--a-expect 'bytes from 10.77.0.2: icmp_seq=' " + \
    "--b-expect 'tcp-direct-7' --b-expect 'tcp-wg-7' --a-expect 'if-destroyed-6' --a-expect 'tcp-sent-8'"

# M11e: a network stress between the two VMs of `smoke-link`, both on the MULTIPROCESSOR
# kernel (`{{smp}}`): each VM runs a tcpbench(1) server in the background and a
# client of the other's with four connections for 15 seconds (retried every second until the
# other server is up), so TCP runs both ways over eight connections at once. Each client
# prints the per-second `Conn:   4 Mbps:` lines and the summary; the echoed markers follow.
# Part of `smoke`.
smoke-tcpbench: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-tcpbench: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke2 {{reject}} {{smp}} --arch amd64 --image tree --timeout 300 {{tcpbench_steps}}
    {{xtask}} smoke2 {{reject}} {{smp}} --arch arm64 --image tree --timeout 300 {{tcpbench_steps}}

# `smoke-tcpbench`'s session.
tcpbench_steps := "--both-send-after 'login:' --both-send 'root\\n' --both-send-after 'Password:' --both-send 'emibsd\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.1/24 up\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.2/24 up\\n' " + \
    "--both-send-after '# ' --both-send 'tcpbench -s >/dev/null 2>&1 &\\n' " + \
    "--a-send-after '# ' --a-send 'until tcpbench -n 4 -t 15 192.168.77.2; do sleep 1; done; echo bench-a-$((5+5))\\n' " + \
    "--b-send-after '# ' --b-send 'until tcpbench -n 4 -t 15 192.168.77.1; do sleep 1; done; echo bench-b-$((5+5))\\n' " + \
    "--a-expect 'Conn:   4 Mbps:' --a-expect '--- 192.168.77.2 tcpbench statistics ---' " + \
    "--a-expect 'bytes sent over' --a-expect 'bandwidth min/avg/max/std-dev = ' --a-expect 'bench-a-10' " + \
    "--b-expect 'Conn:   4 Mbps:' --b-expect '--- 192.168.77.1 tcpbench statistics ---' " + \
    "--b-expect 'bytes sent over' --b-expect 'bandwidth min/avg/max/std-dev = ' --b-expect 'bench-b-10'"

# M9+: pf's divert-to between the two VMs of `smoke-link`. B gives lo0 its 127.0.0.1 (as
# netstart(8) would), loads a rule that diverts TCP to its port 80 arriving on vio1 to
# 127.0.0.1 port 8080 (pf.conf(5), `divert-to`) and listens there with `nc -l`; nothing
# listens on port 80. A writes a line to B's port 80 with
# `nc -N`, retrying every second until B's listener is up: pf_test marks the packet
# PF_DIVERT and tcp_input finds the listener through in_pcblookup_listen's divert lookup.
# Part of `smoke`.
smoke-divert: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-divert: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke2 {{reject}} {{smp}} --arch amd64 --image tree \
        {{divert_both}} {{divert_a}} {{divert_b}} {{divert_expect}}
    {{xtask}} smoke2 {{reject}} {{smp}} --arch arm64 --image tree \
        {{divert_both}} {{divert_a}} {{divert_b}} {{divert_expect}}

# `smoke-divert`'s sends and expectations.
divert_both := "--both-send-after 'login:' --both-send 'root\\n' --both-send-after 'Password:' --both-send 'emibsd\\n'"
divert_a := "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.1/24 up\\n' " + \
    "--a-send-after '# ' --a-send 'until echo divert-$((3+4)) | nc -N -w 5 192.168.77.2 80; do sleep 1; done\\n' " + \
    "--a-send-after '# ' --a-send 'echo divert-sent-$((4+4))\\n'"
divert_b := "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.2/24 up; ifconfig lo0 inet 127.0.0.1/8\\n' " + \
    "--b-send-after '# ' --b-send 'r=\"pass in on vio1 inet proto tcp to port 80\"\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"$r divert-to 127.0.0.1 port 8080\" | pfctl -e -f -\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -sr\\n' " + \
    "--b-send-after '# ' --b-send 'nc -l 127.0.0.1 8080\\n'"
divert_expect := "--b-expect 'proto tcp from any to any port = 80' --b-expect 'divert-7' --a-expect 'divert-sent-8'"

# M9+: tcpdump(8) between the two VMs of `smoke-link`. A sends a TCP SYN to B's ports 7001
# and 7002 every second with `nc -z` (nothing listens; B answers with a reset). B captures
# one SYN to 7001 on vio1 (`tcpdump -n -l -c 1 -i vio1`), then loads a pf rule that blocks
# and logs TCP to 7002 and shows one packet it dropped on pflog0 (`tcpdump -n -e -ttt -i
# pflog0 -c 1`: the rule number and `block`). tcpdump runs privilege-separated: the
# unprivileged half is chrooted to /var/empty as _tcpdump. Part of `smoke`.
smoke-tcpdump: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-tcpdump: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke2 {{reject}} {{smp}} --arch amd64 --image tree --timeout 300 \
        {{tcpdump_both}} {{tcpdump_a}} {{tcpdump_b}} {{tcpdump_expect}}
    {{xtask}} smoke2 {{reject}} {{smp}} --arch arm64 --image tree --timeout 300 \
        {{tcpdump_both}} {{tcpdump_a}} {{tcpdump_b}} {{tcpdump_expect}}

# `smoke-tcpdump`'s sends and expectations.
tcpdump_both := "--both-send-after 'login:' --both-send 'root\\n' --both-send-after 'Password:' --both-send 'emibsd\\n'"
tcpdump_a := "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.1/24 up\\n' " + \
    "--a-send-after '# ' --a-send 'p(){ nc -z -w 1 192.168.77.2 $1; }\\n' " + \
    "--a-send-after '# ' --a-send 'i=0; while [ $i -lt 30 ]; do p 7001; p 7002; sleep 1; i=$((i+1)); done\\n' " + \
    "--a-send-after '# ' --a-send 'echo syn-done-$((4+4))\\n'"
tcpdump_b := "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.2/24 up\\n' " + \
    "--b-send-after '# ' --b-send 'tcpdump -n -l -c 1 -i vio1 tcp and port 7001\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig pflog0 create; ifconfig pflog0 up\\n' " + \
    "--b-send-after '# ' --b-send 'r=\"block log quick on vio1 proto tcp to port 7002\"\\n' " + \
    "--b-send-after '# ' --b-send 'echo $r | pfctl -e -f -\\n' " + \
    "--b-send-after '# ' --b-send 'tcpdump -n -e -ttt -i pflog0 -c 1\\n' " + \
    "--b-send-after '# ' --b-send 'echo pflog-done-$((5+5))\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass out log (user) proto tcp to port 7003\" >/tmp/u; pfctl -f /tmp/u\\n' " + \
    "--b-send-after '# ' --b-send 'tcpdump -n -e -v -l -ttt -i pflog0 -c 1 >/tmp/u2 2>/dev/null & t=$!; sleep 2\\n' " + \
    "--b-send-after '# ' --b-send 'j=0; while [ $j -lt 5 ]; do nc -z -w 1 192.168.77.1 7003; sleep 1; j=$((j+1)); done\\n' " + \
    "--b-send-after '# ' --b-send 'kill $t 2>/dev/null; wait $t; cat /tmp/u2\\n'"
tcpdump_expect := "--a-expect 'syn-done-8' --b-expect '192.168.77.2.7001: S ' --b-expect 'block in on vio1: 192.168.77.1.' --b-expect 'pflog-done-10' --b-expect 'out on vio1: [uid 0, pid '"

# N7.8d: vlan(4) and svlan(4) between the two VMs of `smoke-link`. Each VM brings vio1 up and
# makes two interfaces on it, vlan0 (802.1Q tag 5, 192.168.78.0/24) and svlan0 (802.1ad tag 6,
# 192.168.79.0/24), and pings the other on both, also with 2000 data bytes (fragments of
# vlan0's MTU of 1500, each a tagged frame of 1518 bytes that vio1's VLAN_MTU lets through).
# A first starts tcpdump(8) on vio1 for one frame of tag 5 (the tag injected on transmit and
# shown as `802.1Q vid 5 pri 3`, llprio's priority), then shows both interfaces (`encap:`),
# the cloners (`ifconfig -C`) and vio1's VLAN capabilities, sends B a TCP line over vlan0 with
# nc(1) (`smoke-tcp`'s retry loop) and destroys vlan0 while it runs. The markers are built with
# `$((3+4))`, so that the typed commands do not match them. Part of `smoke`.
smoke-vlan: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-vlan: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke2 {{reject}} {{smp}} --arch amd64 --image tree --timeout 300 \
        {{tcpdump_both}} {{vlan_a}} {{vlan_b}} {{vlan_expect}} \
        --a-expect "vio1 at virtio1: 1 queue, address 52:54:00:bb:00:01" \
        --b-expect "vio1 at virtio1: 1 queue, address 52:54:00:bb:00:02"
    {{xtask}} smoke2 {{reject}} {{smp}} --arch arm64 --image tree --timeout 300 \
        {{tcpdump_both}} {{vlan_a}} {{vlan_b}} {{vlan_expect}} \
        --a-expect "vio1 at virtio30: 1 queue, address 52:54:00:bb:00:01" \
        --b-expect "vio1 at virtio30: 1 queue, address 52:54:00:bb:00:02"

# `smoke-vlan`'s sends (after `tcpdump_both`'s login) and expectations.
vlan_a := "--a-send-after '# ' --a-send 'ifconfig vio1 up\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vlan0 create; ifconfig vlan0 vnetid 5 parent vio1 192.168.78.1 netmask 255.255.255.0 up\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig svlan0 create; ifconfig svlan0 vnetid 6 parent vio1 192.168.79.1 netmask 255.255.255.0 up\\n' " + \
    "--a-send-after '# ' --a-send 'tcpdump -l -c 1 -eni vio1 vlan 5 & sleep 2\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 10 192.168.78.2\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 3 -s 2000 192.168.78.2\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 3 192.168.79.2\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 3 -s 2000 192.168.79.2\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vlan0; ifconfig svlan0\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig -C\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vio1 hwfeatures\\n' " + \
    "--a-send-after '# ' --a-send 'until echo vlan-tcp-$((3+4)) | nc -N -w 5 192.168.78.2 7011; do sleep 1; done\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vlan0 destroy && echo vlan-destroyed-$((3+4))\\n'"
vlan_b := "--b-send-after '# ' --b-send 'ifconfig vio1 up\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig vlan0 create; ifconfig vlan0 vnetid 5 parent vio1 192.168.78.2 netmask 255.255.255.0 up\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig svlan0 create; ifconfig svlan0 vnetid 6 parent vio1 192.168.79.2 netmask 255.255.255.0 up\\n' " + \
    "--b-send-after '# ' --b-send 'ping -c 10 192.168.78.1\\n' " + \
    "--b-send-after '# ' --b-send 'ping -c 3 -s 2000 192.168.78.1\\n' " + \
    "--b-send-after '# ' --b-send 'ping -c 3 -s 2000 192.168.79.1\\n' " + \
    "--b-send-after '# ' --b-send 'nc -l 192.168.78.2 7011\\n'"
vlan_expect := "--a-expect 'bytes from 192.168.78.2: icmp_seq=' --a-expect 'bytes from 192.168.79.2: icmp_seq=' " + \
    "--b-expect 'bytes from 192.168.78.1: icmp_seq=' --b-expect 'bytes from 192.168.79.1: icmp_seq=' " + \
    "--a-expect '3 packets transmitted, 3 packets received' --b-expect '3 packets transmitted, 3 packets received' " + \
    "--a-expect '802.1Q vid 5 pri 3' " + \
    "--a-expect 'encap: vnetid 5 parent vio1 txprio packet rxprio outer' " + \
    "--a-expect 'encap: vnetid 6 parent vio1 txprio packet rxprio outer' " + \
    "--a-expect 'enc lo pflog pflow pfsync svlan vlan wg' --a-expect 'VLAN_MTU,VLAN_HWOFFLOAD' " + \
    "--b-expect 'vlan-tcp-7' --a-expect 'vlan-destroyed-7'"

# M10a: the persistent disk. Boot 1 (`--disk-fresh`, a zeroed 64 MiB image) finds sd0 on
# vioblk(4)'s scsibus, runs fdisk(8), disklabel(8)'s automatic layout and newfs(8) on it,
# writes a file on sd0a and unmounts it; boot 2 runs on the same image: fsck(8) -n must find
# the file system clean (by its clean flag, then forced with -f) and the file must read back.
# fdisk's MBR template (`-f`) is the blank disk's own first sector: amd64's fdisk otherwise
# reads boot(8)'s /usr/mdec/mbr, which comes with M14. Part of `smoke`.
smoke-disk: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-disk: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --disk-fresh {{disk_make}} --expect 'vioblk0 at virtio1' {{disk_scsi_amd64}}
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        {{disk_check}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --disk-fresh {{disk_make}} --expect 'vioblk0 at virtio29' {{disk_scsi_arm64}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        {{disk_check}}

# `smoke-disk`'s two boots.
disk_login := "--send-after 'login:' --send 'root\\n' --send-after 'Password:' --send 'emibsd\\n'"
disk_make := disk_login + " " + \
    "--send-after '# ' --send 'fdisk -iy -f /dev/rsd0c sd0 && fdisk -f /dev/rsd0c sd0\\n' " + \
    "--send-after '# ' --send 'disklabel -w -A sd0 && disklabel sd0\\n' " + \
    "--send-after '# ' --send 'newfs sd0a\\n' " + \
    "--send-after '# ' --send 'mount /dev/sd0a /mnt && echo m10a-persistent-$((40+2)) >/mnt/m10a.txt && umount /mnt && echo disk-written-$((40+2))\\n' " + \
    "--expect 'scsibus0 at vioblk0' --expect 'sd0 at scsibus0 targ 0 lun 0: <VirtIO, Block Device, >' " + \
    "--expect 'sd0: 64MB, 512 bytes/sector, 131072 sectors' --expect '*3: A6' " + \
    "--expect 'boundstart: 64' --expect '131008               64  4.2BSD' " + \
    "--expect '/dev/rsd0a: ' --expect 'disk-written-42'"
disk_check := disk_login + " " + \
    "--send-after '# ' --send 'fsck -n /dev/sd0a; echo fsck-rc=$?\\n' " + \
    "--send-after '# ' --send 'fsck -fn /dev/sd0a; echo fsck-f-rc=$?\\n' " + \
    "--send-after '# ' --send 'mount -r /dev/sd0a /mnt && cat /mnt/m10a.txt\\n' " + \
    "--expect 'sd0 at scsibus0 targ 0 lun 0' --expect '** /dev/rsd0a (NO WRITE)' " + \
    "--expect '** File system is clean; not checking' --expect 'fsck-rc=0' " + \
    "--expect '** Phase 5 - Check Cyl groups' --expect 'fsck-f-rc=0' --expect 'm10a-persistent-42' " + \
    "--reject 'UNEXPECTED' --reject 'FILE SYSTEM WAS MODIFIED'"
# N7.4.0 (U105), the first boot: the boot's whole scsibus and sd attach lines are pinned (sd1's
# size line is not: it follows the tree image's size), and scsi(8) sends an INQUIRY to sd0
# through SCIOCCOMMAND (scsi_ioctl's passthrough, vioblk's emulated reply): scsi(8) prints vendor, product and revision each
# followed by one blank, so the line ends in two (the revision is empty), as OpenBSD 8.0's does
# on the same QEMU (`diff-openbsd probe`). `scsibus2 at softraid0` is one below OpenBSD's:
# vscsi(4) is not ported (arm64 conf.rs), while OpenBSD's GENERIC configures vscsi0 and its
# scsibus first; the pin moves by one when vscsi arrives (PLAN-N7 TD4). amd64's boot disk is on the
# AHCI controller, after the virtio one, and its softraid0 is two below OpenBSD's: amd64's GENERIC
# has mpath(4) too, which attaches first and moves every scsibus by one.
disk_scsi_arm64 := "--expect 'scsibus0 at vioblk0: 1 targets' " + \
    "--expect 'scsibus1 at vioblk1: 1 targets' " + \
    "--expect 'sd1 at scsibus1 targ 0 lun 0: <VirtIO, Block Device, >' " + \
    "--expect 'scsibus2 at softraid0: 256 targets' " + \
    disk_inquiry
disk_scsi_amd64 := "--expect 'scsibus0 at vioblk0: 1 targets' " + \
    "--expect 'scsibus1 at ahci0: 32 targets' " + \
    "--expect 'sd1 at scsibus1 targ 0 lun 0: <ATA, QEMU HARDDISK, 2.5+>' " + \
    "--expect 'scsibus2 at softraid0: 256 targets' " + \
    disk_inquiry
disk_inquiry := "--send-after 'disk-written-42' --send 'scsi -f /dev/rsd0c -c \"12 0 0 0 64 0\" -i 0x64 \"s8 z8 z16 z4\"; echo scsi-rc-$?\\n' " + \
    "--expect 'VirtIO Block Device  ' --expect 'scsi-rc-0'"

# M10b: the UFS options, on sd0a. Boot 1 (`--disk-fresh`) makes the file system as
# `smoke-disk` does, mounts it through its fstab(5) line (`userquota`), runs quotacheck(8) and
# quotaon(8), gives `daemon` a 50/100 KB block quota with edquota(8) (the "editor" copies a
# prepared file over edquota's), and has su(1) write a 220 KB file as `daemon`: the write
# must fail with EDQUOT, and repquota(8) and quota(1) show the user over the soft limit
# (`+-`). Boot 2 reuses the disk: quotas come back on with the usage kept, a directory of
# 5,000 entries gets hashed (`vfs.ffs.dirhash_mem` > 0) and every name looks up, and
# mount_mfs(8) mounts a memory file system on which a file reads back. Part of `smoke`.
smoke-ufsopts: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-ufsopts: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --disk-fresh {{ufsopts_quota}}
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        {{ufsopts_dirhash_mfs}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --disk-fresh {{ufsopts_quota}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        {{ufsopts_dirhash_mfs}}

# `smoke-ufsopts`'s two boots.
ufsopts_quota := disk_login + " " + \
    "--send-after '# ' --send 'fdisk -iy -f /dev/rsd0c sd0 && disklabel -w -A sd0 && newfs -q sd0a && echo newfs-$((40+2))\\n' " + \
    "--send-after 'newfs-42' --send 'mount /mnt && mkdir /mnt/q && chown daemon /mnt/q && quotacheck -u /mnt && quotaon -v -u /mnt\\n' " + \
    "--send-after 'quotas turned on' --send 'print \"Quotas for user daemon:\" >/tmp/q; print \"/mnt: KBytes in use: 2, limits (soft = 50, hard = 100)\" >>/tmp/q\\n' " + \
    "--send-after '# ' --send 'print \"inodes in use: 1, limits (soft = 0, hard = 0)\" >>/tmp/q; EDITOR=\"cat /tmp/q >\" edquota -u daemon && echo edquota-$((40+2))\\n' " + \
    "--send-after 'edquota-42' --send 'su -s /bin/ksh daemon -c \"cat /sbin/newfs >/mnt/q/big\"; echo su-rc-$?\\n' " + \
    "--send-after '# ' --send 'repquota /mnt; quota -u daemon\\n' " + \
    "--send-after '# ' --send 'quotaoff -v -u /mnt && umount /mnt && echo quota-done-$((40+2))\\n' " + \
    "--expect '/mnt: user quotas turned on' --expect 'edquota-42' " + \
    "--expect '/mnt: warning, user disk quota exceeded' --expect '/mnt: write failed, user disk limit reached' --expect 'cat: stdout: Disk quota exceeded' --expect 'su-rc-1' " + \
    "--expect 'User            used    soft    hard  grace' --expect 'daemon    +-      98      50     100  7days' --reject 'cannot change current allocation' " + \
    "--expect 'Disk quotas for user daemon (uid 1):' --expect '/mnt      98*      50     100   7days' " + \
    "--expect '/mnt: user quotas turned off' --expect 'quota-done-42'"
ufsopts_dirhash_mfs := disk_login + " " + \
    "--send-after '# ' --send 'mount /mnt && quotaon -v -u /mnt && repquota /mnt\\n' " + \
    "--send-after '# ' --send 'mkdir /mnt/d && i=0 && while [ $i -lt 5000 ]; do : >/mnt/d/f$i; i=$((i+1)); done; echo made-$i\\n' " + \
    "--send-after 'made-5000' --send 'n=0; i=0; while [ $i -lt 5000 ]; do [ -f /mnt/d/f$i ] && n=$((n+1)); i=$((i+1)); done; echo found-$n\\n' " + \
    "--send-after '# ' --send 'sysctl vfs.ffs.dirhash_mem; [ $(sysctl -n vfs.ffs.dirhash_mem) -gt 0 ] && echo dirhash-used-$((40+2))\\n' " + \
    "--send-after '# ' --send 'mkdir -p /mfs && mount_mfs -s 8m swap /mfs && echo m10b-mfs-$((40+2)) >/mfs/f && cat /mfs/f && df /mfs\\n' " + \
    "--send-after '# ' --send 'umount /mfs && quotaoff -u /mnt && umount /mnt && echo ufsopts-done-$((40+2))\\n' " + \
    "--expect '/mnt: user quotas turned on' --expect 'daemon    +-      98      50     100' " + \
    "--expect 'made-5000' --expect 'found-5000' --expect 'vfs.ffs.dirhash_mem=' --expect 'dirhash-used-42' " + \
    "--expect 'm10b-mfs-42' --expect 'mfs:' --expect 'ufsopts-done-42'"

# M10f: softraid(4) over four persistent vioblk disks (`--disks 4`). Boot 1 (`--disk-fresh`)
# gives sd0..sd3 an MBR and four 14 MB RAID partitions each (disklabel(8)'s `-T` table of
# `raid` lines: a, b, d, e), then creates one volume per discipline: RAID 0, 1, 5, concat,
# RAID 1C and CRYPTO with bioctl(8) (the last two keyed from a root-owned passphrase file with
# `-p`), and RAID 6 with our own sr6create (tools/sr6create: bioctl refuses `-c 6`,
# "unsupported RAID level"); it puts an ffs on each and writes a file naming it. Then the
# CRYPTO volume's passphrase is changed (`bioctl -P`, N8.3; with `-p` the old and the new one
# are the same file's, so the KDF's salt, the mask key and the masked keys on the disk change
# and boot 2 unlocks the volume with what the change wrote). Boot 2
# reuses the disks: the kernel assembles the five unencrypted volumes at boot
# (sr_boot_assembly); a wrong passphrase is refused and makes no volume (`wrong-0`: `v CRYPTO`
# finds none, N8.3); `-p` unlocks the two encrypted ones, every file reads back, and the
# first volume's sensor reads online (`hw.sensors.softraid0.drive0`). Boot 3 runs with sd3
# missing (`--disks 3`): the RAID 1 volume (sd2a, sd3a) and the RAID 6 volume (sd0d..sd3d)
# are assembled degraded and their files still read; no chunk may come up under another
# chunk's metadata (`roaming device`). Then the CONCAT volume is deleted (`bioctl -d`) and
# the degraded RAID 1 rebuilt onto its freed chunk sd0e (`bioctl -R`, 14 MB), waited for
# until its volume line reads Online (200 s at most, so the boot's limit is 300), and its file
# read back (`wr`, not `r`: ksh(1) predefines `r` as an alias of `fc -s`, so `r() {..}` is a
# syntax error and a bare `r` runs the previous command again). Then sd2a, the RAID 1's other
# chunk, is taken offline (`bioctl -O`) and the file read once more, from sd0e alone, so the
# rebuild's copy is what is read. Last (N8.3) the RAID 1C volume is unlocked from sd2e, the one
# chunk left of its two: degraded, and its file still reads. `v LEVEL` prints the sd unit
# and status of the volume of that level (bioctl's volume line: name and number, status,
# size, unit, level, then a rebuild's percentage or the cache mode). The boot disk is the one after
# the set's (sd4, and sd3 in boot 3), so the scripts find the volumes in `hw.disknames`. The
# command lines stay short (helper functions): arm64's console drops input past about 128
# bytes (`pluart0: ... ibuf overflows`). The disks are a set of their own (`--disk-set
# softraid`): RAID metadata left on the default disk would have softraid assemble volumes, with
# threads of their own, in every later boot (the kthread self-test counts threads). Part of
# `smoke`.
smoke-softraid: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-softraid: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp4}} --arch amd64 --image tree --expect-root --until-seen \
        --disks 4 --disk-set softraid --disk-fresh {{softraid_make}}
    {{xtask}} smoke {{reject}} {{smp4}} --arch amd64 --image tree --expect-root --until-seen \
        --disks 4 --disk-set softraid {{softraid_check}}
    {{xtask}} smoke {{reject}} {{smp4}} --arch amd64 --image tree --expect-root --until-seen \
        --disks 3 --disk-set softraid {{softraid_degraded}}
    {{xtask}} smoke {{reject}} {{smp4}} --arch arm64 --image tree --expect-root --until-seen \
        --disks 4 --disk-set softraid --disk-fresh {{softraid_make}}
    {{xtask}} smoke {{reject}} {{smp4}} --arch arm64 --image tree --expect-root --until-seen \
        --disks 4 --disk-set softraid {{softraid_check}}
    {{xtask}} smoke {{reject}} {{smp4}} --arch arm64 --image tree --expect-root --until-seen \
        --disks 3 --disk-set softraid {{softraid_degraded}}

# `smoke-softraid`'s three boots. `sr_pass` writes the passphrase file (the root is
# a fresh copy at every boot); `sr_cat` mounts every disk's `a` partition read-only and prints its
# file (the RAID chunks and the boot disk, which is the root, do not mount, silently); `sr_v` defines
# `v LEVEL` (above) for boots 2 and 3. `sr_mk` defines
# `mk name bioctl-args...`: create the volume, label it, newfs, write m10f.txt; `m6` is the
# same through sr6create, for RAID 6 on the four `d` partitions. `f` zeroes the volume's first
# megabyte first, as bioctl(8) and softraid(4) say to: a new CRYPTO or RAID 1C volume reads as
# random data, and `fdisk -i -f /dev/rsdNc` takes its own sector 0 as the MBR template (there
# is no /usr/mdec/mbr in the ramdisk), so a random partition 0 of type A6 became the OpenBSD
# partition, bounds far past the end, and `disklabel -A` failed. Boot 1 rejects
# `disklabels not read: ` with its space, i.e. setroot naming a disk whose label is unread.
# The bare header, with no disk after it, is setroot counting wakeups: it sleeps once per disk
# still pending, at most five times, and each finished label read wakes it early, so when five
# reads end during its wait (arm64 has five vioblk disks; seen with the host loaded by parallel
# smokes) it prints the header over an empty list, as OpenBSD's subr_disk.c does.
sr_pass := "--send-after '# ' --send 'print emibsd-m10f-passphrase >/etc/m10f.pass\\n' " + \
    "--send-after '# ' --send 'chmod 600 /etc/m10f.pass && echo pass-$((40+2))\\n' "
sr_cat := "--send-after '# ' --send 'c() { mount -r /dev/$1a /mnt 2>/dev/null && echo \"$1: $(cat /mnt/m10f.txt)\" && umount /mnt; }\\n' " + \
    "--send-after '# ' --send 'sr_cat() { IFS=,; for e in $(sysctl -n hw.disknames); do c ${e%%:*}; done; IFS=\" \"; echo cat-done-$((40+2)); }\\n' "
sr_v := "--send-after '# ' --send 'v() { bioctl softraid0 | while read a b c d e f g; do [ \"$f\" = $1 ] && echo $e $c; done; }\\n' "
sr_mk := "--send-after '# ' --send 'h() { echo m10f-$1-$((40+2)) >/mnt/m10f.txt && umount /mnt; }\\n' " + \
    "--send-after '# ' --send 'g() { newfs -q $1a && mount /dev/$1a /mnt && h $2 && echo made-$2-$((40+2)); }\\n' " + \
    "--send-after '# ' --send 'f() { dd if=/dev/zero of=/dev/r$1c bs=1m count=1 2>/dev/null && fdisk -iy -f /dev/r$1c $1 >/dev/null && disklabel -w -A $1 && g $1 $2; }\\n' " + \
    "--send-after '# ' --send 'mk() { n=$1; shift; o=$(bioctl \"$@\" softraid0) && echo \"$o\" && f ${o##* } $n; }\\n' " + \
    "--send-after '# ' --send 'm6() { o=$(sr6create \"$@\" softraid0) && echo \"$o\" && f ${o##* } raid6; }\\n' "
softraid_make := disk_login + " " + sr_pass + \
    "--send-after '# ' --send 'for i in 1 2 3 4; do echo raid 14M; done >/tmp/t\\n' " + \
    "--send-after '# ' --send 'l() { fdisk -iy -f /dev/r$1c $1 >/dev/null && disklabel -w -A -T /tmp/t $1; }\\n' " + \
    "--send-after '# ' --send 'for d in sd0 sd1 sd2 sd3; do l $d || echo label-fail$((0))ed-$d; done\\n' " + \
    "--send-after '# ' --send 'disklabel sd3; echo labels-$((40+2))\\n' " + sr_mk + \
    "--send-after '# ' --send 'mk raid0 -c 0 -l /dev/sd0a,/dev/sd1a\\n' " + \
    "--send-after 'made-raid0-42' --send 'mk raid1 -c 1 -l /dev/sd2a,/dev/sd3a\\n' " + \
    "--send-after 'made-raid1-42' --send 'mk raid5 -c 5 -l /dev/sd0b,/dev/sd1b,/dev/sd2b\\n' " + \
    "--send-after 'made-raid5-42' --send 'mk concat -c c -l /dev/sd0e,/dev/sd1e\\n' " + \
    "--send-after 'made-concat-42' --send 'm6 -l /dev/sd0d,/dev/sd1d,/dev/sd2d,/dev/sd3d\\n' " + \
    "--send-after 'made-raid6-42' --send 'mk raid1c -c 1C -r 16 -p /etc/m10f.pass -l /dev/sd2e,/dev/sd3e\\n' " + \
    "--send-after 'made-raid1c-42' --send 'mk crypto -c C -r 16 -p /etc/m10f.pass -l /dev/sd3b\\n' " + \
    "--send-after 'made-crypto-42' --send 'bioctl -P -r 16 -p /etc/m10f.pass ${o##* } && echo rekey-$((40+2))\\n' " + \
    "--send-after 'rekey-42' --send 'bioctl softraid0; echo bioctl-$((40+2))\\n' " + \
    sr_keydisk + \
    "--expect 'sd3 at scsibus3 targ 0 lun 0: <VirtIO, Block Device, >' --expect 'softraid0 at root' " + \
    "--expect 'pass-42' --expect 'labels-42' --expect '  a:            28672' --expect 'RAID' " + \
    "--expect 'softraid0: RAID 0 volume attached as sd' --expect 'softraid0: RAID 1 volume attached as sd' " + \
    "--expect 'softraid0: RAID 5 volume attached as sd' --expect 'softraid0: RAID 6 volume attached as sd' " + \
    "--expect 'softraid0: CONCAT volume attached as sd' " + \
    "--expect 'softraid0: RAID 1C volume attached as sd' --expect 'softraid0: CRYPTO volume attached as sd' " + \
    "--expect 'made-raid0-42' --expect 'made-raid1-42' --expect 'made-raid5-42' --expect 'made-raid6-42' --expect 'made-concat-42' " + \
    "--expect 'made-raid1c-42' --expect 'made-crypto-42' --expect 'rekey-42' --expect 'bioctl-42' " + \
    "--reject 'label-fail0ed-' --reject 'disklabels not read: '"
# N8.0b: boot 1 ends with a CRYPTO volume keyed by a key disk (bioctl(8) `-k`, softraid(4)
# "key disk"), on two vnd(4) disks over files in a tmpfs(5), so nothing of it survives into
# boots 2 and 3: vnd0 (4 MB, one 1 MB RAID partition) is the key disk, vnd1 (20 MB, one 14 MB
# RAID partition) the chunk. `mk keydisk` creates the volume (sr_crypto_create_key_disk) and
# writes its file; the volume is detached (`bioctl -d`), attached again with the key disk
# alone (sr_crypto_read_key_disk unmasks the key) and its file read back.
sr_keydisk := "--send-after 'bioctl-42' --send 'mkdir /kd; mount_tmpfs tmpfs /kd\\n' " + \
    "--send-after '# ' --send 'kv(){ dd if=/dev/zero of=/kd/$1 bs=1m count=$2 2>/dev/null && vnconfig $1 /kd/$1; }\\n' " + \
    "--send-after '# ' --send 'kl(){ echo raid $2 >/tmp/k$1 && fdisk -iy -f /dev/r$1c $1 >/dev/null && disklabel -w -A -T /tmp/k$1 $1; }\\n' " + \
    "--send-after '# ' --send 'kv vnd0 4 && kl vnd0 1M && kv vnd1 20 && kl vnd1 14M && echo kd-disks-$((40+2))\\n' " + \
    "--send-after 'kd-disks-42' --send 'mk keydisk -c C -k /dev/vnd0a -l /dev/vnd1a\\n' " + \
    "--send-after 'made-keydisk-42' --send 's=${o##* }; bioctl -d $s && echo kd-det-$((40+2))\\n' " + \
    "--send-after 'kd-det-42' --send 'o=$(bioctl -c C -k /dev/vnd0a -l /dev/vnd1a softraid0) && echo \"$o\"; s=${o##* }\\n' " + \
    "--send-after '# ' --send 'mount -r /dev/${s}a /mnt && echo \"kd: $(cat /mnt/m10f.txt)\" && umount /mnt\\n' " + \
    "--expect 'kd-disks-42' --expect 'made-keydisk-42' --expect 'kd-det-42' --expect 'kd: m10f-keydisk-42' "
softraid_check := disk_login + " " + sr_pass + sr_cat + sr_v + \
    "--send-after '# ' --send 'bioctl softraid0; sr_cat\\n' " + \
    "--send-after 'cat-done-42' --send 'umask 077; print not-the-passphrase >/etc/no.pass\\n' " + \
    "--send-after '# ' --send 'bioctl -c C -p /etc/no.pass -l /dev/sd3b softraid0\\n' " + \
    "--send-after '# ' --send 'set -- $(v CRYPTO); echo wrong-$#-$((40+2))\\n' " + \
    "--send-after 'wrong-0-42' --send 'bioctl -c 1C -p /etc/m10f.pass -l /dev/sd2e,/dev/sd3e softraid0\\n' " + \
    "--send-after '# ' --send 'bioctl -c C -p /etc/m10f.pass -l /dev/sd3b softraid0\\n' " + \
    "--send-after '# ' --send 'sr_cat; echo unlocked-$((40+2))\\n' " + \
    "--send-after 'unlocked-42' --send 'sysctl hw.sensors.softraid0\\n' " + \
    "--expect ': m10f-raid0-42' --expect ': m10f-raid1-42' --expect ': m10f-raid5-42' " + \
    "--expect ': m10f-raid6-42' --expect ': m10f-concat-42' --expect ': m10f-raid1c-42' --expect ': m10f-crypto-42' " + \
    "--expect 'softraid0: RAID 1C volume attached as sd' --expect 'softraid0: CRYPTO volume attached as sd' " + \
    "--expect 'softraid0: incorrect key or passphrase' --expect 'wrong-0-42' " + \
    "--expect 'unlocked-42' --expect 'hw.sensors.softraid0.drive0=online'"
softraid_degraded := disk_login + " --timeout 300 " + sr_pass + sr_cat + sr_v + \
    "--send-after '# ' --send 'bioctl softraid0; sr_cat\\n' " + \
    "--send-after 'cat-done-42' --send 'c2() { mount -r /dev/$1a /mnt && echo \"$2: $(cat /mnt/m10f.txt)\" && umount /mnt; }\\n' " + \
    "--send-after '# ' --send 'w1() { set -- $(v RAID1); [ \"$2\" = Online ]; }\\n' " + \
    "--send-after '# ' --send 'wr() { i=0; until w1 || [ $i -ge 200 ]; do i=$((i+1)); sleep 1; done; }\\n' " + \
    "--send-after '# ' --send 'set -- $(v CONCAT); bioctl -d $1 && echo del-$((40+2))\\n' " + \
    "--send-after 'del-42' --send 'set -- $(v RAID1); bioctl -R /dev/sd0e $1 && echo rb-$((40+2))\\n' " + \
    "--send-after 'rb-42' --send 'wr; set -- $(v RAID1); echo r1-$2-$((40+2)); c2 $1 rebuilt\\n' " + \
    "--send-after 'rebuilt: m10f-raid1-42' --send 'set -- $(v RAID1); bioctl -O /dev/sd2a $1 && echo off-$((40+2))\\n' " + \
    "--send-after 'off-42' --send 'set -- $(v RAID1); c2 $1 sd0e-alone\\n' " + \
    "--send-after 'sd0e-alone: m10f-raid1-42' --send 'bioctl -c 1C -p /etc/m10f.pass -l /dev/sd2e softraid0\\n' " + \
    "--send-after '# ' --send 'set -- $(v RAID1C); echo 1c-$2-$((40+2)); c2 $1 1c-alone\\n' " + \
    "--expect 'trying to bring up' --expect 'Degraded' --expect ': m10f-raid1-42' --expect ': m10f-raid6-42' --expect 'cat-done-42' " + \
    "--expect 'del-42' --expect 'rb-42' --expect 'r1-Online-42' --expect 'rebuilt: m10f-raid1-42' " + \
    "--expect 'off-42' --expect 'sd0e-alone: m10f-raid1-42' " + \
    "--expect 'softraid0: RAID 1C volume attached as sd' " + \
    "--expect '1c-Degraded-42' --expect '1c-alone: m10f-raid1c-42' " + \
    "--reject 'roaming device'"

# M9+: IPv6 between the two VMs of `smoke-link` (option INET6, sys/netinet6). Bringing lo0
# up gives it ::1 (if_up calls in6_ifattach for the default loopback); vio1 gets fd00:77::1
# on A and fd00:77::2 on B, and in6_ifattach its EUI-64 link-local address (B's MAC
# 52:54:00:bb:00:02 makes fe80::5054:ff:febb:2). A pings B's global and link-local addresses
# with ping6 (OpenBSD's ping, linked as ping6), B pings A's global one. ndp(8) is not in the
# reference clone. Then an ESP tunnel over IPv6 (N8.0b, `esp6_sa`). Part of `smoke`.
smoke-inet6: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-inet6: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke2 {{reject}} {{smp}} --arch amd64 --image tree --show-transcripts {{inet6_sends}} {{inet6_expects}} \
        {{esp6_a}} {{esp6_b}} {{esp6_expects}}
    {{xtask}} smoke2 {{reject}} {{smp}} --arch arm64 --image tree --show-transcripts {{inet6_sends}} {{inet6_expects}} \
        {{esp6_a}} {{esp6_b}} {{esp6_expects}}

# `smoke-inet6`'s sends and expectations.
inet6_sends := "--both-send-after login: --both-send 'root\\n' --both-send-after Password: --both-send 'emibsd\\n' " + \
    "--both-send-after '# ' --both-send 'ifconfig lo0 inet 127.0.0.1/8 up\\n' --both-send-after '# ' --both-send 'ifconfig lo0\\n' " + \
    "--both-send-after '# ' --both-send 'w6(){ i=0; until ping6 -c 1 -w 1 $1 >/dev/null 2>&1; do i=$((i+1)); [ $i -ge 60 ] && break; sleep 1; done; }\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vio1 inet6 fd00:77::1/64 up\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig vio1 inet6 fd00:77::2/64 up\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vio1\\n' --b-send-after '# ' --b-send 'ifconfig vio1\\n' " + \
    "--a-send-after '# ' --a-send 'w6 fd00:77::2; ping6 -c 3 fd00:77::2\\n' " + \
    "--a-send-after '# ' --a-send 'w6 fe80::5054:ff:febb:2%vio1; ping6 -c 3 fe80::5054:ff:febb:2%vio1\\n' " + \
    "--b-send-after '# ' --b-send 'w6 fd00:77::1; ping6 -c 3 fd00:77::1\\n'"
inet6_expects := "--a-expect 'inet6 ::1 prefixlen 128' --b-expect 'inet6 ::1 prefixlen 128' " + \
    "--a-expect 'inet6 fe80::5054:ff:febb:1%vio1 prefixlen 64' --b-expect 'inet6 fe80::5054:ff:febb:2%vio1 prefixlen 64' " + \
    "--a-expect 'inet6 fd00:77::1 prefixlen 64' --b-expect 'inet6 fd00:77::2 prefixlen 64' " + \
    "--a-expect 'bytes from fd00:77::2: icmp_seq=' --a-expect 'bytes from fe80::5054:ff:febb:2%vio1: icmp_seq=' " + \
    "--b-expect 'bytes from fd00:77::1: icmp_seq='"

# N8.0b: an ESP tunnel over IPv6 after the pings. Each VM writes `smoke-esp`'s keys, puts
# fd00:78::1 (A) or fd00:78::2 (B) on lo1, and loads a flow between the two inner addresses
# through the other's fd00:77:: address with an SA pair (SPI 0x1201 from fd00:77::1 to ::2,
# 0x1202 back, hmac-sha2-256 and aes): the echoes go through ip6_output's IPsec leg
# (ip6_output_ipsec_lookup, ipsp_process_packet, esp_output with an IPv6 outer header) and
# come back through ipsec_common_input over IPv6. `w6s` waits, at most a minute, for the
# other VM's SAs (`rt N CMD...` retries CMD every second, at most N times); then three
# pings, and the SAs' byte counters must have moved (`ipsecctl -sa -v`, lifetime_cur).
esp6_keys := "--send-after '# ' --send 'cd /tmp; umask 077\\n' " + \
    "--send-after '# ' --send 'k=0123456789abcdef; echo $k$k$k$k >ak; e=fedcba9876543210; echo $e$e >ek\\n'"
esp6_sa := "--send-after '# ' --send 'a=\"esp tunnel from fd00:77::1 to fd00:77::2 spi 0x1201:0x1202\"\\n' " + \
    "--send-after '# ' --send 'b=\"auth hmac-sha2-256 enc aes authkey file ak:ak enckey file ek:ek\"\\n' " + \
    "--send-after '# ' --send 'echo $a $b >>ipsec.conf; ipsecctl -f ipsec.conf\\n' " + \
    "--send-after '# ' --send 'rt(){ n=$1; shift; i=0; until \"$@\"; do i=$((i+1)); [ $i -ge $n ] && break; sleep 1; done; }\\n' " + \
    "--send-after '# ' --send 'w6s(){ rt 60 ping6 -c 1 -w 1 -I $1 $2 >/dev/null 2>&1; }\\n' " + \
    "--send-after '# ' --send 'c6(){ case $(ipsecctl -sa -v) in *bytes?[1-9]*) echo esp6-counted-$((6+6));; esac; }\\n'"
esp6_a := replace(replace(esp6_keys, "--send-after", "--a-send-after"), "--send ", "--a-send ") + \
    " --a-send-after '# ' --a-send 'ifconfig lo1 create; ifconfig lo1 inet6 fd00:78::1/128 up\\n' " + \
    "--a-send-after '# ' --a-send 'echo flow esp from fd00:78::1 to fd00:78::2 peer fd00:77::2 >ipsec.conf\\n' " + \
    replace(replace(esp6_sa, "--send-after", "--a-send-after"), "--send ", "--a-send ") + \
    " --a-send-after '# ' --a-send 'w6s fd00:78::1 fd00:78::2; ping6 -c 3 -I fd00:78::1 fd00:78::2\\n' " + \
    "--a-send-after '# ' --a-send 'ipsecctl -sa -v; c6\\n'"
esp6_b := replace(replace(esp6_keys, "--send-after", "--b-send-after"), "--send ", "--b-send ") + \
    " --b-send-after '# ' --b-send 'ifconfig lo1 create; ifconfig lo1 inet6 fd00:78::2/128 up\\n' " + \
    "--b-send-after '# ' --b-send 'echo flow esp from fd00:78::2 to fd00:78::1 peer fd00:77::1 >ipsec.conf\\n' " + \
    replace(replace(esp6_sa, "--send-after", "--b-send-after"), "--send ", "--b-send ") + \
    " --b-send-after '# ' --b-send 'w6s fd00:78::2 fd00:78::1; ping6 -c 3 -I fd00:78::2 fd00:78::1\\n' " + \
    "--b-send-after '# ' --b-send 'ipsecctl -sa -v; c6\\n'"
esp6_expects := "--a-expect 'bytes from fd00:78::2: icmp_seq=' --b-expect 'bytes from fd00:78::1: icmp_seq=' " + \
    "--both-expect 'esp tunnel from fd00:77::1 to fd00:77::2 spi 0x00001201 auth hmac-sha2-256 enc aes' " + \
    "--both-expect 'esp tunnel from fd00:77::2 to fd00:77::1 spi 0x00001202 auth hmac-sha2-256 enc aes' " + \
    "--both-expect 'esp6-counted-12'"

# M10c: the memory and removable file systems. Logs in as `smoke-login` does, mounts a
# tmpfs(5) on /tmp and writes to it; attaches the ramdisk's test images (`/root/images`,
# made on the host by makefs(8) and hdiutil: tools/xtask/src/userland/images.rs) to vnd(4)
# with vnconfig(8) and mounts each, FAT with mount_msdos(8), ISO 9660 with mount_cd9660(8)
# and UDF with mount_udf(8), reading its known file back; then newfs_msdos(8) formats a vnd
# over an empty file on the tmpfs and fsck_msdos(8) -n must pass it. `$((40+2))` keeps the
# echoed command lines from matching. Part of `smoke`.
smoke-fs: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-fs: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen {{fs_steps}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen {{fs_steps}}

# `smoke-fs`'s session.
fs_steps := disk_login + " " + \
    "--send-after '# ' --send 'mount_tmpfs tmpfs /tmp && echo m10c-tmpfs-$((40+2)) >/tmp/t.txt && cat /tmp/t.txt && mount\\n' " + \
    "--send-after 'm10c-tmpfs-42' --send 'vnconfig vnd0 /root/images/fat.img && mount_msdos /dev/vnd0c /mnt && cat /mnt/m10c-fat.txt && umount /mnt\\n' " + \
    "--send-after 'm10c-fat-42' --send 'vnconfig vnd1 /root/images/cd.iso && mount_cd9660 /dev/vnd1c /mnt && cat /mnt/m10c-iso.txt && umount /mnt\\n' " + \
    "--send-after 'm10c-iso-42' --send 'vnconfig vnd2 /root/images/udf.img && mount_udf /dev/vnd2c /mnt && cat /mnt/m10c-udf.txt && umount /mnt\\n' " + \
    "--send-after 'm10c-udf-42' --send 'dd if=/dev/zero of=/tmp/new.img bs=64k count=64 && vnconfig vnd3 /tmp/new.img && newfs_msdos /dev/rvnd3c\\n' " + \
    "--send-after '# ' --send 'fsck_msdos -n /dev/rvnd3c; echo fsck-msdos-rc=$?\\n' " + \
    "--send-after 'fsck-msdos-rc=' --send 'vnconfig -l\\n' " + \
    "--expect 'tmpfs on /tmp type tmpfs' --expect 'm10c-tmpfs-42' --expect 'm10c-fat-42' " + \
    "--expect 'm10c-iso-42' --expect 'm10c-udf-42' --expect '** Phase 1 - Read and Compare FATs' " + \
    "--expect 'fsck-msdos-rc=0' --expect 'vnd3: covering /tmp/new.img'"

# M13: cd(4) on vioscsi(4). The ISO `smoke-fs` mounts through vnd (the ramdisk's
# /root/images/cd.iso, made by makefs) is also given to QEMU as a `scsi-cd` drive on a virtio
# SCSI adapter (`--scsi-cd`, `tools/xtask/src/hwopts.rs`: virtio-scsi-pci on amd64,
# virtio-scsi-device on arm64, read-only, `media=cdrom`). The kernel must attach vioscsi0, its
# scsibus and cd0 (`cd0 at scsibus... targ 0 lun 0: <QEMU, QEMU CD-ROM, ...>`), mount_cd9660(8)
# must mount /dev/cd0c (the block device: cdopen, cd_get_parms, the fabricated label, READ(10)
# through cdstart and vioscsi_scsi_cmd) and read the known file back. `$((40+2))` keeps the
# echoed command line from matching. Part of `smoke`.
smoke-cd: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-cd: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --scsi-cd target/userland/amd64/ramdisk-root/root/images/cd.iso {{cd_steps}} {{cd_amd64}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --scsi-cd target/userland/arm64/ramdisk-root/root/images/cd.iso {{cd_steps}} {{cd_arm64}}

# `smoke-cd`'s session.
cd_steps := disk_login + " " + \
    "--send-after '# ' --send 'mount_cd9660 /dev/cd0c /mnt && cat /mnt/m10c-iso.txt && umount /mnt\\n' " + \
    "--expect 'vioscsi0 at virtio' --expect ' at vioscsi0: 255 targets' --expect 'cd0 at scsibus' " + \
    "--expect ' targ 0 lun 0: <QEMU, QEMU CD-ROM' " + \
    "--expect 'm10c-iso-42'"
# N7.4.0 (U105): the boot's whole scsibus, cd and sd attach lines pinned (sd1's size follows the
# tree image and is not), and cdio(1) `info` on cd0: GET CONFIGURATION through SCIOCCOMMAND (mmc.c's media check), then
# CDIOREADTOCHEADER and CDIOREADTOCENTRYS. OpenBSD 8.0 on the same QEMU (`diff-openbsd probe
# --scsi-cd`) prints the same cd0 line and the same table. `scsibus3 at softraid0` is one
# below OpenBSD's: vscsi(4) is not ported (arm64 conf.rs), while OpenBSD's GENERIC configures
# vscsi0 and its scsibus first; the pin moves by one when vscsi arrives (PLAN-N7 TD4).
# N7.4c.0 (U129): vioscsi's own attach line. On amd64 PCI attaches by device number: the virtio
# disk (dev 3), the SCSI adapter (dev 4), then the AHCI controller with the boot disk (dev 31).
cd_arm64 := "--expect 'vioscsi0 at virtio28: qsize 256' " + \
    "--expect 'scsibus0 at vioscsi0: 255 targets' " + \
    "--expect 'cd0 at scsibus0 targ 0 lun 0: <QEMU, QEMU CD-ROM, 2.5+> removable' " + \
    "--expect 'scsibus1 at vioblk0: 1 targets' " + \
    "--expect 'sd0 at scsibus1 targ 0 lun 0: <VirtIO, Block Device, >' " + \
    "--expect 'sd0: 64MB, 512 bytes/sector, 131072 sectors' " + \
    "--expect 'scsibus2 at vioblk1: 1 targets' " + \
    "--expect 'sd1 at scsibus2 targ 0 lun 0: <VirtIO, Block Device, >' " + \
    "--expect 'scsibus3 at softraid0: 256 targets' " + \
    cd_info
cd_amd64 := "--expect 'vioscsi0 at virtio2: qsize 256' " + \
    "--expect 'scsibus0 at vioblk0: 1 targets' " + \
    "--expect 'sd0 at scsibus0 targ 0 lun 0: <VirtIO, Block Device, >' " + \
    "--expect 'sd0: 64MB, 512 bytes/sector, 131072 sectors' " + \
    "--expect 'scsibus1 at vioscsi0: 255 targets' " + \
    "--expect 'cd0 at scsibus1 targ 0 lun 0: <QEMU, QEMU CD-ROM, 2.5+> removable' " + \
    "--expect 'scsibus2 at ahci0: 32 targets' " + \
    "--expect 'sd1 at scsibus2 targ 0 lun 0: <ATA, QEMU HARDDISK, 2.5+>' " + \
    "--expect 'scsibus3 at softraid0: 256 targets' " + \
    cd_info
cd_info := "--send-after 'm10c-iso-42' --send 'cdio -f cd0 info; echo cdio-rc-$?\\n' " + \
    "--expect 'Starting track = 1, ending track = 1, TOC size = 18 bytes' " + \
    "--expect 'track     start  duration   block  length   type' " + \
    "--expect '    1   0:02.00   0:02.23       0     173   data' " + \
    "--expect '  170   0:04.23         -     173       -      -' --expect 'cdio-rc-0'"

# M10e: NFS between the two VMs of `smoke-link`. A exports /export to B with OpenBSD's
# portmap(8), mountd(8) and nfsd(8) (UDP and TCP); B lists the export with showmount(8),
# mounts it with mount_nfs(8) over UDP and then over TCP (`-T`; mount(8) shows each), reads
# A's file and writes one file per mount, which A then reads from its own disk. B retries showmount until A's
# daemons answer. N6.7a5 (D-8), on the TCP mount: a symbolic link read back, a 256 KiB
# write, a rename, the removal of an open file (its silly rename gone at the close), then a
# version 2 mount over UDP. N6.7b4 (D-15), the server's export list: a second export line,
# `/export2` (an msdosfs on a vnd of the ramdisk's FAT image, a file system of its own, since
# the options are per file system and address) `-ro -maproot=root -network 192.168.77.0
# -mask 255.255.255.0`, which showmount lists; B reads it and a write is refused (EROFS: root
# kept as root, so msdosfs's lookup grants the directory's write access and the export's
# read-only flag answers, as the C's order does; squashed to nobody, the lookup's EACCES
# comes first); then A
# kills its nfsds (the last one out makes the server's tables again) and starts them again,
# and B mounts and reads /export from the new ones. The markers are built with `$((..))`, so that the typed commands do not
# match them; the commands are short, since a long line can overflow arm64's pluart input
# buffer under load. Part of `smoke`.
smoke-nfs: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-nfs: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke2 {{reject}} {{smp}} --arch amd64 --image tree --timeout 400 \
        {{nfs_both}} {{nfs_a}} {{nfs_b}} {{nfs_expect}}
    {{xtask}} smoke2 {{reject}} {{smp}} --arch arm64 --image tree --timeout 400 \
        {{nfs_both}} {{nfs_a}} {{nfs_b}} {{nfs_expect}}

# `smoke-nfs`'s sends and expectations.
nfs_both := "--both-send-after 'login:' --both-send 'root\\n' --both-send-after 'Password:' --both-send 'emibsd\\n' " + \
    "--both-send-after '# ' --both-send 'ifconfig lo0 inet 127.0.0.1/8 up\\n'"
nfs_a := "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.1/24 up\\n' " + \
    "--a-send-after '# ' --a-send 'mkdir -p /export\\n' " + \
    "--a-send-after '# ' --a-send 'echo nfs-a-$((3+4)) >/export/a.txt\\n' " + \
    "--a-send-after '# ' --a-send 'vnconfig vnd0 /root/images/fat.img; mkdir -p /export2\\n' " + \
    "--a-send-after '# ' --a-send 'mount_msdos /dev/vnd0c /export2 && echo nfs-fat-$((3+3))\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"/export -maproot=root 192.168.77.2\" >/etc/exports\\n' " + \
    "--a-send-after '# ' --a-send 'n=\"-network 192.168.77.0 -mask 255.255.255.0\"\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"/export2 -ro -maproot=root $n\" >>/etc/exports\\n' " + \
    "--a-send-after '# ' --a-send 'portmap; sleep 1; mountd; nfsd -tu -n 4\\n' " + \
    "--a-send-after '# ' --a-send 'sleep 1; echo nfs-up-$((2+3))\\n' " + \
    "--a-send-after '# ' --a-send 'cd /export; until [ -f b-tcp.txt ]; do sleep 1; done\\n' " + \
    "--a-send-after '# ' --a-send 'sleep 1; cat b-udp.txt b-tcp.txt\\n' " + \
    "--a-send-after '# ' --a-send 'until [ -f b-wait.txt ]; do sleep 1; done\\n' " + \
    "--a-send-after '# ' --a-send 'ps -axo pid= -o comm= >/tmp/p\\n' " + \
    "--a-send-after '# ' --a-send 'while read p c; do [ $c = nfsd ] && kill $p; done </tmp/p\\n' " + \
    "--a-send-after '# ' --a-send 'sleep 3; echo nfsd-left-$(ps -axo comm= | grep -c nfsd)\\n' " + \
    "--a-send-after '# ' --a-send 'nfsd -tu -n 4; sleep 1; echo r >r.txt; echo nfs-restart-$((9+9))\\n'"
nfs_b := "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.2/24 up\\n' " + \
    "--b-send-after '# ' --b-send 'until showmount -e 192.168.77.1; do sleep 2; done\\n' " + \
    "--b-send-after '# ' --b-send 'mount_nfs 192.168.77.1:/export /mnt && mount\\n' " + \
    "--b-send-after '# ' --b-send 'cat /mnt/a.txt\\n' " + \
    "--b-send-after '# ' --b-send 'echo nfs-udp-$((4+4)) >/mnt/b-udp.txt\\n' " + \
    "--b-send-after '# ' --b-send 'umount /mnt\\n' " + \
    "--b-send-after '# ' --b-send 'mount_nfs -T 192.168.77.1:/export /mnt && mount\\n' " + \
    "--b-send-after '# ' --b-send 'cat /mnt/a.txt /mnt/b-udp.txt\\n' " + \
    "--b-send-after '# ' --b-send 'echo nfs-tcp-$((5+4)) >/mnt/b-tcp.txt\\n' " + \
    "--b-send-after '# ' --b-send 'cd /mnt; ln -s a.txt l; ls -l l\\n' " + \
    "--b-send-after '# ' --b-send '[ \"$(cat l)\" = nfs-a-7 ] && echo nfs-ln-$((5+6))\\n' " + \
    "--b-send-after '# ' --b-send 'dd if=/dev/zero of=big bs=64k count=4\\n' " + \
    "--b-send-after '# ' --b-send 'echo nfs-big-$(($(wc -c <big)))\\n' " + \
    "--b-send-after '# ' --b-send 'mv big big2 && [ ! -e big ] && echo nfs-mv-$((6+6))\\n' " + \
    "--b-send-after '# ' --b-send 'exec 3<big2; rm big2\\n' " + \
    "--b-send-after '# ' --b-send 'echo nfs-open-$(($(wc -c <&3))); exec 3<&-\\n' " + \
    "--b-send-after '# ' --b-send 'sleep 1; set -- .nfs*; [ ! -e \"$1\" ] && echo nfs-silly-$((7+6))\\n' " + \
    "--b-send-after '# ' --b-send 'cd /; umount /mnt && echo nfs-done-$((6+4))\\n' " + \
    "--b-send-after '# ' --b-send 'mount_nfs -2 192.168.77.1:/export /mnt && mount\\n' " + \
    "--b-send-after '# ' --b-send 'cat /mnt/b-tcp.txt; umount /mnt && echo nfs-v2-$((7+7))\\n' " + \
    "--b-send-after '# ' --b-send 'mount_nfs 192.168.77.1:/export2 /mnt && cat /mnt/m10c-fat.txt\\n' " + \
    "--b-send-after '# ' --b-send 'echo w >/mnt/w.txt || echo nfs-ro-$((8+8))\\n' " + \
    "--b-send-after '# ' --b-send 'umount /mnt; mount_nfs 192.168.77.1:/export /mnt\\n' " + \
    "--b-send-after '# ' --b-send 'echo w >/mnt/b-wait.txt; umount /mnt\\n' " + \
    "--b-send-after '# ' --b-send 'm(){ mount_nfs 192.168.77.1:$1 /mnt; }\\n' " + \
    "--b-send-after '# ' --b-send 'until m /export && [ -f /mnt/r.txt ]; do umount /mnt; sleep 2; done\\n' " + \
    "--b-send-after '# ' --b-send 'cat /mnt/a.txt; umount /mnt && echo nfs-again-$((8+9))\\n'"
nfs_expect := "--a-expect 'nfs-fat-6' --a-expect 'nfs-up-5' --a-expect 'nfs-udp-8' --a-expect 'nfs-tcp-9' " + \
    "--a-expect 'nfsd-left-0' --a-expect 'nfs-restart-18' " + \
    "--b-expect 'Exports list on 192.168.77.1:' --b-expect '/export                            192.168.77.2' " + \
    "--b-expect '/export2                           192.168.77.0' " + \
    "--b-expect 'nfs-a-7' --b-expect '192.168.77.1:/export on /mnt type nfs (v3, udp' " + \
    "--b-expect '192.168.77.1:/export on /mnt type nfs (v3, tcp' " + \
    "--b-expect ' l -> a.txt' --b-expect 'nfs-ln-11' --b-expect 'nfs-big-262144' " + \
    "--b-expect 'nfs-mv-12' --b-expect 'nfs-open-262144' --b-expect 'nfs-silly-13' " + \
    "--b-expect 'nfs-done-10' --b-expect '192.168.77.1:/export on /mnt type nfs (v2, udp' " + \
    "--b-expect 'nfs-v2-14' --b-expect 'm10c-fat-42' --b-expect 'Read-only file system' " + \
    "--b-expect 'nfs-ro-16' --b-expect 'nfs-again-17'"

# M10d: ext2fs (sys/ufs/ext2fs) on a disk set of its own (`--disk-set ext2fs`, so smoke-disk's
# sd0 is left alone). Boot 1 (`--disk-fresh`) gives sd0 an MBR and disklabel(8)'s automatic
# layout as smoke-disk does, retypes partition a from 4.2BSD to ext2fs (newfs_ext2fs(8)
# insists on it): the label is printed, rewritten by a ksh function `t` and restored with
# `disklabel -R`; then newfs_ext2fs, mount(8) -t ext2fs, a file, a directory of 30 files,
# umount. The file system is 114690 sectors, seven whole block groups of 8192 1 KB blocks
# (`-s`), not the whole partition: OpenBSD's fsck_ext2fs tests `testbmap(d)` before
# `d >= e2fs_bcount` (reference/openbsd-src/sbin/fsck_ext2fs/pass5.c:151), so with a partial
# last group it reads up to 4 bytes past its block map; on the whole 131008-sector partition
# that map is 8188 bytes, which OpenBSD's malloc gives two whole pages, and the read faults on
# the next page (SIGSEGV after "Phase 5", seen here; whole groups pass). Boot 2 reuses the
# disk: fsck_ext2fs(8) -n must skip it as clean and -fn must run its five phases without a
# question, both with status 0, and the files read back after a read-only mount. Then, on
# this machine, `cargo xtask e2fsck` checks the same disk image with e2fsprogs (Homebrew's
# keg-only formula, docs/SETUP.md): `e2fsck -fn` must exit 0 and debugfs must read both files
# back (tools/xtask/src/e2fs.rs). Part of `smoke`.
smoke-ext2fs: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-ext2fs: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --disk-set ext2fs --disk-fresh {{ext2_make}}
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --disk-set ext2fs {{ext2_check}}
    {{xtask}} e2fsck --arch amd64 --disk-set ext2fs {{ext2_host}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --disk-set ext2fs --disk-fresh {{ext2_make}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --disk-set ext2fs {{ext2_check}}
    {{xtask}} e2fsck --arch arm64 --disk-set ext2fs {{ext2_host}}

# `smoke-ext2fs`'s two boots and its host check.
ext2_make := disk_login + " " + \
    "--send-after '# ' --send 'fdisk -iy -f /dev/rsd0c sd0 >/dev/null && disklabel -w -A sd0 && echo label-$((40+2))\\n' " + \
    "--send-after 'label-42' --send 't() { while IFS= read -r l; do case $l in *4.2BSD*) l=\"${l%%4.2BSD*}ext2fs\";; esac; print -r -- \"$l\"; done; }\\n' " + \
    "--send-after '# ' --send 'disklabel sd0 | t >/tmp/l && disklabel -R sd0 /tmp/l && disklabel sd0 && echo relabel-$((40+2))\\n' " + \
    "--send-after 'relabel-42' --send 'newfs_ext2fs -s 114690 sd0a && echo newfs-$((40+2))\\n' " + \
    "--send-after 'newfs-42' --send 'mount -t ext2fs /dev/sd0a /mnt && mount && echo m10d-ext2-$((40+2)) >/mnt/m10d-ext2.txt\\n' " + \
    "--send-after '# ' --send 'mkdir /mnt/d && i=0 && while [ $i -lt 30 ]; do echo f$i >/mnt/d/f$i; i=$((i+1)); done\\n' " + \
    "--send-after '# ' --send 'echo m10d-ext2-sub-$((40+2)) >/mnt/d/sub.txt && ls /mnt && cat /mnt/d/f29 /mnt/m10d-ext2.txt\\n' " + \
    "--send-after '# ' --send 'umount /mnt && echo ext2-written-$((40+2))\\n' " + \
    "--expect 'sd0 at scsibus0 targ 0 lun 0: <VirtIO, Block Device, >' --expect 'label-42' " + \
    "--expect '131008               64  ext2fs' --expect 'relabel-42' " + \
    "--expect '/dev/rsd0a: 56.0MB (114690 sectors) block size 1024, fragment size 1024' " + \
    "--expect 'super-block backups (for fsck_ext2fs -b #) at:' --expect 'newfs-42' " + \
    "--expect '/dev/sd0a on /mnt type ext2fs (local)' --expect 'lost+found' --expect 'f29' --expect 'm10d-ext2-42' " + \
    "--expect 'ext2-written-42' --reject 'partition type is not'"
ext2_check := disk_login + " " + \
    "--send-after '# ' --send 'fsck_ext2fs -n /dev/rsd0a; echo fsck-rc=$?\\n' " + \
    "--send-after 'fsck-rc=' --send 'fsck_ext2fs -fn /dev/rsd0a; echo fsck-f-rc=$?\\n' " + \
    "--send-after 'fsck-f-rc=' --send 'mount -r -t ext2fs /dev/sd0a /mnt && cat /mnt/m10d-ext2.txt /mnt/d/sub.txt\\n' " + \
    "--send-after '# ' --send 'set -- /mnt/d/*; echo files-$#; umount /mnt && echo ext2-read-$((40+2))\\n' " + \
    "--expect 'sd0 at scsibus0 targ 0 lun 0' --expect '** /dev/rsd0a (NO WRITE)' " + \
    "--expect '** File system is clean; not checking' --expect 'fsck-rc=0' " + \
    "--expect '** Phase 5 - Check Cyl groups' --expect '35 files, ' --expect 'fsck-f-rc=0' " + \
    "--expect 'm10d-ext2-42' --expect 'm10d-ext2-sub-42' --expect 'files-31' --expect 'ext2-read-42' " + \
    "--reject 'UNEXPECTED' --reject 'FILE SYSTEM WAS MODIFIED' --reject '? no'"
ext2_host := "--cat /m10d-ext2.txt=m10d-ext2-42 --cat /d/sub.txt=m10d-ext2-sub-42 --cat /d/f29=f29"

# M13a: nvme(4), with the root on it. The boot disk is a namespace of an NVMe controller on the PCI
# bus (`--boot-on nvme`): a per-run efiboot image of the staged tree with `nvme_duid` in its label
# (`--root tree --duid`, the fstab's root by that DUID), so efiboot loads /bsd from it and passes
# its DUID, and setroot mounts the root from the disk whose label has it. The controller interrupts
# by MSI-X (`: msix`). The session logs in, `mount` shows the root, bioctl(8) asks nvme0 (its bio(4)
# ioctls), a file is written on the root and read back, raw I/O at the disk's free end (`raw_end`)
# reads back what it wrote and `vmstat -i` counts nvme0's interrupts. amd64: q35's slot 3, after the
# NIC and before the virtio-blk disk, so the namespace is sd0. arm64: the controller is the first
# device on `virt`'s PCI bus (pciecam, device tree; pci0 dev 1) and interrupts through the GICv2m
# frame (ampintcmsi); the virtio-mmio disks attach before the PCI bus, so the persistent disk is sd0
# and the namespace sd1 (scsibus1). Part of `smoke`.
nvme_duid := "4e564d45524f4f54"

# Raw I/O on `<disk>`, which has a mounted file system: 512 KB written and 4 MB read, then one sector
# that names `<mark>` written and read back. It writes only to the disk's last 512 KB, so whatever the
# size of the file system none of its files is under it: on a boot disk they are the end of the EFI
# system partition, on `nvme-root`'s they are past the file system, and xtask refuses to make either
# with anything there (`RAW_END`, tools/xtask/src/efiboot.rs). `k` is where that starts, in blocks of
# 64 KB, from the label's `total sectors: N`; `s` is the sector.
raw_end := "--send-after '# ' --send 'disklabel <disk> | while read a b c; do [ \"$b\" = sectors: ] && echo $((c/128-8)) >/tmp/k; done\\n' " + \
    "--send-after '# ' --send 'k=$(cat /tmp/k); s=$((k*128+9))\\n' " + \
    "--send-after '# ' --send 'dd if=/dev/zero of=/dev/r<disk>c bs=64k seek=$k count=8 && dd if=/dev/r<disk>c of=/dev/null bs=64k count=64\\n' " + \
    "--send-after '# ' --send 'echo <mark>-raw-$((40+2)) | dd of=/dev/r<disk>c bs=512 seek=$s conv=sync 2>/dev/null; dd if=/dev/r<disk>c bs=512 skip=$s count=1 2>/dev/null\\n'"
nvme_raw_amd64 := replace(replace(raw_end, '<disk>', 'sd0'), '<mark>', 'm13a')
nvme_raw_arm64 := replace(replace(raw_end, '<disk>', 'sd1'), '<mark>', 'm13a')
smmu_raw := replace(replace(raw_end, '<disk>', 'sd1'), '<mark>', 'm16f')

smoke-nvme: (build-amd64 "--features qemu") build-init-amd64 (build-arm64 "--features qemu") build-init-arm64 efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-nvme: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root tree --duid {{nvme_duid}} --expect-root \
        --boot-on nvme --until-seen \
        {{disk_login}} \
        --send-after '# ' --send 'mount\n' \
        --send-after '# ' --send 'bioctl nvme0\n' \
        --send-after '# ' --send 'echo m13a-nvme-$((40+2)) >/m13a.txt && cat /m13a.txt\n' \
        {{nvme_raw_amd64}} \
        --send-after '# ' --send 'vmstat -i\n' \
        --expect "nvme0 at pci0 dev 3 function 0 vendor 0x1b36 product 0x0010 rev 0x02: msix, NVMe 1.4" \
        --expect "NVMe 1.4" --expect "nvme0: QEMU NVMe Ctrl, firmware " --expect "serial EMIBSD0001" \
        --expect "scsibus0 at nvme0: 257 targets, initiator 0" \
        --expect "sd0 at scsibus0 targ 1 lun 0: <NVMe, QEMU NVMe Ctrl, " \
        --expect "vioblk0 at virtio1" --expect "sd1 at scsibus1 targ 0 lun 0: <VirtIO, Block Device, >" \
        --expect "root on sd0a ({{nvme_duid}}.a) swap on sd0b dump on sd0b" \
        --expect "rc: multi-user" --expect "/dev/sd0a on / type ffs (local)" \
        --expect "nvme0: NVMe 1.4, NVM I/O command set, Enabled, Ready" --expect "nvme0 0 Online" \
        --expect "Namespace 1" --expect "m13a-nvme-42" --expect "524288 bytes transferred" \
        --expect "4194304 bytes transferred" --expect "m13a-raw-42" --expect "/nvme0" \
        --reject "mount -uw / failed"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root tree --duid {{nvme_duid}} --expect-root \
        --boot-on nvme --until-seen \
        {{disk_login}} \
        --send-after '# ' --send 'mount\n' \
        --send-after '# ' --send 'bioctl nvme0\n' \
        --send-after '# ' --send 'echo m13a-nvme-$((40+2)) >/m13a.txt && cat /m13a.txt\n' \
        {{nvme_raw_arm64}} \
        --send-after '# ' --send 'vmstat -i\n' \
        --expect "nvme0 at pci0 dev 1 function 0 vendor 0x1b36 product 0x0010 rev 0x02: msix, NVMe 1.4" \
        --expect "nvme0: QEMU NVMe Ctrl, firmware " --expect "serial EMIBSD0001" \
        --expect "scsibus1 at nvme0: 257 targets, initiator 0" \
        --expect "sd1 at scsibus1 targ 1 lun 0: <NVMe, QEMU NVMe Ctrl, " \
        --expect "root on sd1a ({{nvme_duid}}.a) swap on sd1b dump on sd1b" \
        --expect "rc: multi-user" --expect "/dev/sd1a on / type ffs (local)" \
        --expect "nvme0: NVMe 1.4, NVM I/O command set, Enabled, Ready" --expect "nvme0 0 Online" \
        --expect "Namespace 1" --expect "m13a-nvme-42" --expect "524288 bytes transferred" \
        --expect "4194304 bytes transferred" --expect "m13a-raw-42" --expect "/nvme0" \
        --reject "mount -uw / failed"

# M13: ahci(4) and atascsi. The disk `cargo xtask nvme-root` writes (laid out as OpenBSD installs
# one: an MBR with the OpenBSD partition, a disklabel whose DUID is `ahci_duid`, the userland's ffs
# in `a`; tools/xtask/src/hwopts.rs) is a data disk on an AHCI controller (`--ahci`). The boot is
# efiboot's from the shared tree image, the root by its DUID. The session mounts the disk's `a`
# (sd2) on /mnt: a file is written there and read back, a large file goes through the buffer cache
# (NCQ, several commands on the chip), raw I/O past the file system (`raw_end`) reads back what it
# wrote, and `vmstat -i` counts the controller's interrupts (MSI). amd64: the disk goes on the second port of
# q35's built-in controller (`ide.1`), whose first port has the boot image: PCI is probed by device
# number, so the virtio-blk disk (dev 3) is sd0 and the controller (dev 31) gives sd1 (the boot
# image, targ 0) and sd2 (targ 1). So the root is on AHCI too, and the session writes and reads the
# same two files there. arm64 (M13, the milestone's exit criterion): `virt` has no AHCI controller of
# its own, so `--ahci` adds an ich9-ahci as the first device on its PCI bus (pciecam, device tree;
# pci0 dev 1) with the disk on port 0; it interrupts by MSI through the GICv2m frame (ampintcmsi).
# The virtio-mmio disks attach before the PCI bus, so the persistent disk is sd0 and the boot image,
# with the root, sd1: EDK2 maps no disk on ich9-ahci and the kernel has no `root device:` prompt for
# `boot -a` (setroot's RB_ASKNAME dialogue is LZ's gap, `unported: setroot: RB_ASKNAME prompts
# (getsn)`, sys/kernel/dev/disk.rs), so no root of arm64's is on AHCI. Part of `smoke`.
ahci_duid := "41484349524f4f54"
ahci_raw := replace(replace(raw_end, '<disk>', 'sd2'), '<mark>', 'm13-ahci')

smoke-ahci: (build-amd64 "--features qemu") build-init-amd64 (build-arm64 "--features qemu") build-init-arm64 efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}}{{ if has_amd64 == "true" { " -a -f target/userland/amd64/ramdisk.ffs" } else { "" } }}{{ if has_arm64 == "true" { " -a -f target/userland/arm64/ramdisk.ffs" } else { "" } }} || \
        { echo "smoke-ahci: no userland (ramdisk.ffs, which nvme-root copies onto the AHCI disk, or the staged root and makefs); run just userland first"; exit 1; }
    {{no_amd64}}{{xtask}} nvme-root --arch amd64 --duid {{ahci_duid}} --out ahci-amd64.img --root-dev sd2a
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root \
        --ahci ahci-amd64.img --until-seen \
        {{disk_login}} \
        --send-after '# ' --send 'mount /dev/sd2a /mnt && mount\n' \
        --send-after '# ' --send 'echo m13-ahci-$((40+2)) >/mnt/m13ahci.txt && cat /mnt/m13ahci.txt\n' \
        --send-after '# ' --send 'dd if=/dev/zero of=/mnt/big bs=64k count=128 && dd if=/mnt/big of=/dev/null bs=64k && rm /mnt/big && echo mnt-big-$((40+2))\n' \
        --send-after '# ' --send 'echo m13-root-$((40+2)) >/m13root.txt && cat /m13root.txt\n' \
        --send-after '# ' --send 'dd if=/dev/zero of=/big bs=64k count=128 && dd if=/big of=/dev/null bs=64k && rm /big && echo root-big-$((40+2))\n' \
        {{ahci_raw}} \
        --send-after '# ' --send 'vmstat -i\n' \
        --expect "ahci0 at pci0 dev 31 function 2 vendor 0x8086 product 0x2922 rev 0x02: msi" \
        --expect ", AHCI 1.0" --expect "ahci0: port 0: 1.5Gb/s" --expect "ahci0: port 1: 1.5Gb/s" \
        --expect "vioblk0 at virtio1" --expect "sd0 at scsibus0 targ 0 lun 0: <VirtIO, Block Device, >" \
        --expect "scsibus1 at ahci0: 32 targets" \
        --expect "sd1 at scsibus1 targ 0 lun 0: <ATA, QEMU HARDDISK, 2.5+> t10.ATA_QEMU_HARDDISK_QM00001_" \
        --expect "sd2 at scsibus1 targ 1 lun 0: <ATA, QEMU HARDDISK, 2.5+> t10.ATA_QEMU_HARDDISK_QM00003_" \
        --expect "sd2: " \
        --expect "root on sd1a (454649424f4f5430.a) swap on sd1b dump on sd1b" \
        --expect "rc: multi-user" --expect "/dev/sd1a on / type ffs (local)" \
        --expect "/dev/sd2a on /mnt type ffs (local)" --expect "m13-root-42" --expect "root-big-42" \
        --expect "m13-ahci-42" --expect "mnt-big-42" --expect "8388608 bytes transferred" \
        --expect "524288 bytes transferred" --expect "4194304 bytes transferred" \
        --expect "m13-ahci-raw-42" --expect "/ahci0" --reject "mount -uw / failed"
    {{xtask}} nvme-root --arch arm64 --duid {{ahci_duid}} --out ahci-arm64.img --root-dev sd2a
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root \
        --ahci ahci-arm64.img --until-seen \
        {{disk_login}} \
        --send-after '# ' --send 'mount /dev/sd2a /mnt && mount\n' \
        --send-after '# ' --send 'echo m13-ahci-$((40+2)) >/mnt/m13ahci.txt && cat /mnt/m13ahci.txt\n' \
        --send-after '# ' --send 'dd if=/dev/zero of=/mnt/big bs=64k count=128 && dd if=/mnt/big of=/dev/null bs=64k && rm /mnt/big && echo mnt-big-$((40+2))\n' \
        {{ahci_raw}} \
        --send-after '# ' --send 'vmstat -i\n' \
        --expect "ahci0 at pci0 dev 1 function 0 vendor 0x8086 product 0x2922 rev 0x02: msi" \
        --expect ", AHCI 1.0" --expect "ahci0: port 0: 1.5Gb/s" \
        --expect "scsibus2 at ahci0: 32 targets" \
        --expect "sd2 at scsibus2 targ 0 lun 0: <ATA, QEMU HARDDISK, 2.5+> t10.ATA_QEMU_HARDDISK_QM00001_" \
        --expect "rc: multi-user" --expect "/dev/sd2a on /mnt type ffs (local)" \
        --expect "m13-ahci-42" --expect "mnt-big-42" --expect "8388608 bytes transferred" \
        --expect "524288 bytes transferred" --expect "4194304 bytes transferred" \
        --expect "m13-ahci-raw-42" --expect "/ahci0" --reject "mount -uw / failed"

# M16f: smmu(4). arm64 only. `virt,iommu=smmuv3` (`--iommu smmuv3`, hwopts.rs) puts QEMU's
# SMMUv3 in front of the PCIe bus; its device-tree node attaches smmu0 at mainbus0 before
# pciecam, and pciecam's `iommu-map` hands every PCI function the DMA tag of its stream's
# domain. The NVMe root disk of `smoke-nvme` (its own per-run efiboot image with `smmu_duid`,
# booted from the namespace, `--boot-on nvme`, sd1) is mounted
# through it: with the SMMU enabled, DMA that bypasses the stream's domain aborts (checked
# once by handing the PCI functions their untranslated tags: nvme0 could not even identify
# and smmu0 printed `smmu0: event 0x800000010 ...` for stream 8), so a root mounted
# from nvme0, a file written and read back and raw dd through the namespace (`raw_end`) show the
# NVMe DMA (queues, PRP lists, data, and the MSI-X doorbell loaded into the function's tag) going
# through the SMMU's page tables; `--reject 'smmu0: '` fails the run on any event, global
# error or command queue error. The second boot is `virt,acpi=on` with the SMMUv3 in the
# IORT: at the pin smmu_acpi matches only SMMUv2 nodes, so no smmu attaches, the SMMU stays
# disabled (bypass) and the virtio PCI disk must still work. Part of `smoke`.
smmu_duid := "534d4d55524f4f54"

smoke-smmu: (build-arm64 "--features qemu") build-init-arm64 efiboot-arm64 efiboot-images-arm64
    @test -x target/userland/arm64/host/bin/makefs -a -f target/userland/arm64/ramdisk-root/etc/fstab || \
        { echo "smoke-smmu: no staged root or makefs; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root tree --duid {{smmu_duid}} --expect-root \
        --iommu smmuv3 --boot-on nvme --until-seen \
        {{disk_login}} \
        --send-after '# ' --send 'mount\n' \
        --send-after '# ' --send 'echo m16f-smmu-$((40+2)) >/m16f.txt && cat /m16f.txt\n' \
        {{smmu_raw}} \
        --send-after '# ' --send 'vmstat -i\n' \
        --expect "smmu0 at mainbus0" \
        --expect "nvme0 at pci0 dev 1 function 0 vendor 0x1b36 product 0x0010 rev 0x02: msix, NVMe 1.4" \
        --expect "scsibus1 at nvme0: 257 targets, initiator 0" \
        --expect "sd1 at scsibus1 targ 1 lun 0: <NVMe, QEMU NVMe Ctrl, " \
        --expect "root on sd1a ({{smmu_duid}}.a) swap on sd1b dump on sd1b" \
        --expect "rc: multi-user" --expect "/dev/sd1a on / type ffs (local)" \
        --expect "m16f-smmu-42" --expect "524288 bytes transferred" \
        --expect "4194304 bytes transferred" --expect "m16f-raw-42" --expect "/nvme0" \
        --reject "smmu0: " --reject "mount -uw / failed"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --boot-manual --acpi --iommu smmuv3 --until-seen \
        --send-after 'boot> ' --send 'boot\n' \
        {{disk_login}} \
        --send-after '# ' --send 'mount\n' \
        --send-after '/ type ffs' --send 'echo m16f-acpi-$((40+2)) >/m16f.txt && cat /m16f.txt\n' \
        --expect "acpi0: tables DSDT FACP APIC PPTT GTDT MCFG SPCR DBG2 IORT" \
        --expect "acpiiort0 at acpi0" --expect "acpipci0 at acpi0 PCI0" \
        --expect "sd0 at scsibus0 targ 0 lun 0: <VirtIO, Block Device, >" \
        --expect "root on sd0a (454649424f4f5430.a) swap on sd0b dump on sd0b" \
        --expect "rc: multi-user" --expect "/dev/sd0a on / type ffs (local)" \
        --expect "m16f-acpi-42" --reject "smmu0"

# M16a: vmwpvs(4) on QEMU's VMware paravirtual SCSI adapter (`--pvscsi`, tools/xtask/src/storage.rs:
# the adapter after every other device, with a fresh zeroed 64 MiB `scsi-hd` at target 0), amd64
# only (GENERIC has `vmwpvs* at pci?` on amd64 alone). QEMU's pvscsi does not implement the
# configuration command (VMWPVS_CMD_CONFIG): the page header keeps the INVPARAM/CHECK status the
# driver preloads, so attach stops at "get configuration failed" before any ring or scsibus exists,
# exactly as OpenBSD 8.0 does on the same machine (`cargo xtask diff-openbsd --arch amd64 --pvscsi
# FILE probe`: 'vmwpvs0 at pci0 dev 4 function 0 "VMware PVSCSI" rev 0x02: msi', 'vmwpvs0: get
# configuration failed'). The system then comes up multi-user. Part of `smoke`.
smoke-vmwpvs: (build-amd64 "--features qemu")
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-vmwpvs: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --expect-ramdisk --until-seen \
        --pvscsi pvscsi-amd64.img \
        --expect "vmwpvs0 at pci0 dev " --expect "vendor 0x15ad product 0x07c0 rev 0x02: msi" \
        --expect "vmwpvs0: get configuration failed" --expect "rc: multi-user" \
        --reject "at vmwpvs0"

# M13: siop(4) on QEMU's LSI 53C895A (`--lsi`, `tools/xtask/src/hwopts.rs`: the adapter
# after every other device, a fresh zeroed 64 MiB `scsi-hd` at target 0 and, with
# `--lsi-cd`, the ramdisk's ISO as a `scsi-cd` at target 1). The kernel must attach siop0
# on q35's PCI bus (INTx, which since M13 goes through the I/O APIC pin acpiprt finds:
# `apic 0 int N`; the SCRIPTS in the chip's 8 KB of on-board RAM), its scsibus
# (16 targets, initiator 7), the disk as sd1 (vioblk's persistent disk is sd0) and the
# CD-ROM as cd0. The session runs fdisk(8), disklabel(8) and newfs(8) on sd1, writes a
# file and a copy of /bin/ksh, unmounts, mounts read-only and reads both back (cmp(1)),
# reads 1 MiB raw with dd(1), writes and reads back one raw sector near the end of the
# disk (once the file system is done with), and mounts the ISO with mount_cd9660(8). amd64
# only: arm64's GENERIC has no siop. Part of `smoke`.
smoke-siop: (build-amd64 "--features qemu")
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-siop: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --expect-ramdisk --until-seen \
        --lsi lsi-amd64.img --lsi-cd target/userland/amd64/ramdisk-root/root/images/cd.iso \
        {{disk_login}} \
        --send-after '# ' --send 'fdisk -iy -f /dev/rsd1c sd1 && fdisk -f /dev/rsd1c sd1\n' \
        --send-after '# ' --send 'disklabel -w -A sd1 && disklabel sd1\n' \
        --send-after '# ' --send 'newfs sd1a\n' \
        --send-after '# ' --send 'mount /dev/sd1a /mnt && echo m13-siop-$((40+2)) >/mnt/siop.txt && cp /bin/ksh /mnt/ksh && umount /mnt && echo siop-written-$((40+2))\n' \
        --send-after '# ' --send 'mount -r /dev/sd1a /mnt && cat /mnt/siop.txt && cmp /bin/ksh /mnt/ksh && echo siop-cmp-$((40+2)) && umount /mnt\n' \
        --send-after '# ' --send 'dd if=/dev/rsd1c of=/dev/null bs=64k count=16\n' \
        --send-after '# ' --send 'echo m13-raw-$((40+2)) | dd of=/dev/rsd1c bs=512 seek=131000 conv=sync 2>/dev/null; dd if=/dev/rsd1c bs=512 skip=131000 count=1 2>/dev/null\n' \
        --send-after '# ' --send 'mount_cd9660 /dev/cd0c /mnt && cat /mnt/m10c-iso.txt && umount /mnt\n' \
        --expect "siop0 at pci0 dev " --expect "vendor 0x1000 product 0x0012 rev 0x00: apic 0 int " \
        --expect "using 8K of on-board RAM" \
        --expect "scsibus1 at siop0: 16 targets, initiator 7" \
        --expect "sd1 at scsibus1 targ 0 lun 0: <QEMU, QEMU HARDDISK, " \
        --expect "sd1: 64MB, 512 bytes/sector, 131072 sectors" \
        --expect "cd0 at scsibus1 targ 1 lun 0: <QEMU, QEMU CD-ROM, " \
        --expect '*3: A6' --expect '/dev/rsd1a: ' --expect "siop-written-42" --expect "m13-siop-42" \
        --expect "siop-cmp-42" --expect "1048576 bytes transferred" --expect "m13-raw-42" \
        --expect "m10c-iso-42"

# M16a: pciide(4) and wd(4) on the `pc` machine's PIIX3 IDE controller (`--machine pc --ide`,
# tools/xtask/src/storage.rs: a fresh zeroed 64 MiB `ide-hd`, primary master), amd64 only (arm64
# GENERIC has no pciide). OpenBSD 8.0 on the same QEMU: `pciide0 at pci0 dev 1 function 1 "Intel
# 82371SB IDE" rev 0x00: DMA, channel 0 wired to compatibility, channel 1 wired to
# compatibility`, `wd0 at pciide0 channel 0 drive 0: <QEMU HARDDISK>`, `wd0: 16-sector PIO,
# LBA48, 64MB, 131072 sectors`, `wd0(pciide0:0:0): using PIO mode 4, DMA mode 2`, `pciide0:
# channel 1 ignored (disabled)`. The session runs fdisk(8), disklabel(8) and newfs(8) on wd0,
# writes a file and a copy of /bin/ksh, unmounts, mounts read-only and reads both back (cmp(1)),
# and reads 1 MiB raw with dd(1): bus master DMA through the compatibility IRQ 14. Part of
# `smoke`.
smoke-wd: (build-amd64 "--features qemu")
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-wd: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --machine pc --kernel target/{{amd64}}/debug/bsd --expect-ramdisk --until-seen \
        --ide wd-amd64.img \
        {{disk_login}} \
        --send-after '# ' --send 'fdisk -iy -f /dev/rwd0c wd0 && fdisk -f /dev/rwd0c wd0\n' \
        --send-after '# ' --send 'disklabel -w -A wd0 && disklabel wd0\n' \
        --send-after '# ' --send 'newfs wd0a\n' \
        --send-after '# ' --send 'mount /dev/wd0a /mnt && echo m16a-wd-$((40+2)) >/mnt/wd.txt && cp /bin/ksh /mnt/ksh && umount /mnt && echo wd-written-$((40+2))\n' \
        --send-after '# ' --send 'mount -r /dev/wd0a /mnt && cat /mnt/wd.txt && cmp /bin/ksh /mnt/ksh && echo wd-cmp-$((40+2)) && umount /mnt\n' \
        --send-after '# ' --send 'dd if=/dev/rwd0c of=/dev/null bs=64k count=16\n' \
        --reject "bus-master DMA error" --reject "lost interrupt" \
        --expect "pciide0 at pci0 dev 1 function 1 vendor 0x8086 product 0x7010 rev 0x00: DMA, channel 0 wired to compatibility, channel 1 wired to compatibility" \
        --expect "wd0 at pciide0 channel 0 drive 0: <QEMU HARDDISK>" \
        --expect "wd0: 16-sector PIO, LBA48, 64MB, 131072 sectors" \
        --expect "wd0(pciide0:0:0): using PIO mode 4, DMA mode 2" \
        --expect "pciide0: channel 1 ignored (disabled)" \
        --expect '/dev/rwd0a: ' --expect "wd-written-42" --expect "m16a-wd-42" --expect "wd-cmp-42" \
        --expect "1048576 bytes transferred"

# N10.6.5: wdc(4) at isa(4) and wd(4), amd64 only, with no DMA: the `pc` machine's IDE controller again, by
# the ports and the interrupt that the PC/AT gave its first channel, which GENERIC has disabled (`wdc0 at
# isa? disable port 0x1f0 irq 14`) and a user enables at `boot -c`. The disk gets an MBR, a label and a file
# system; a file and a copy of /bin/ksh are written, read back once the file system is mounted again and
# compared; fsck(8) finds it sound, and 1 MiB is read raw. The lines of the attachment are wdc.c's and
# wd.c's, for a controller that sets no modes. Part of `smoke`.
smoke-wd-isa: (build-amd64 "--features qemu") efiboot-images-amd64
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-wd-isa: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --machine pc --image tree --expect-root --until-seen \
        --ide wd-isa-amd64.img --boot-flags -c \
        --send-after 'UKC> ' --send 'enable wdc0\n' --send-after 'UKC> ' --send 'quit\n' \
        {{disk_login}} \
        --send-after '# ' --send 'sysctl hw.disknames\n' \
        --send-after '# ' --send 'fdisk -iy -f /dev/rwd0c wd0 && fdisk -f /dev/rwd0c wd0\n' \
        --send-after '# ' --send 'disklabel -w -A wd0 && disklabel wd0\n' \
        --send-after '# ' --send 'newfs wd0a\n' \
        --send-after '# ' --send 'mount /dev/wd0a /mnt && echo n10-wd-$((40+2)) >/mnt/wd.txt && cp /bin/ksh /mnt/ksh && umount /mnt && echo wd-written-$((40+2))\n' \
        --send-after '# ' --send 'mount -r /dev/wd0a /mnt && cat /mnt/wd.txt && cmp /bin/ksh /mnt/ksh && echo wd-cmp-$((40+2)) && umount /mnt\n' \
        --send-after '# ' --send 'fsck -fn /dev/wd0a; echo wd-fsck-rc=$?\n' \
        --send-after '# ' --send 'dd if=/dev/rwd0c of=/dev/null bs=64k count=16\n' \
        --reject "device timeout" --reject "couldn't map registers" --reject "retrying" --reject "FILE SYSTEM WAS MODIFIED" \
        --expect "wdc0 enabled" \
        --expect "wdc0 at isa0 port 0x1f0/8 irq 14" \
        --expect "wd0 at wdc0 channel 0 drive 0: <QEMU HARDDISK>" \
        --expect "wd0: 16-sector PIO, LBA48, 64MB, 131072 sectors" \
        --expect "wd0(wdc0:0:0): using BIOS timings" \
        --expect "hw.disknames=" --expect "wd0:" \
        --expect '/dev/rwd0a: ' --expect "wd-written-42" --expect "n10-wd-42" --expect "wd-cmp-42" \
        --expect "wd-fsck-rc=0" --expect "1048576 bytes transferred"

# M16a: isadma(4), fdc(4) and fd(4) on QEMU's ISA floppy controller (`--floppy`,
# tools/xtask/src/storage.rs: an `isa-fdc` on q35's LPC bus with a 1.44 MB drive B holding a
# FAT12 image with M16A-FD.TXT), amd64 only (arm64 GENERIC has no ISA bus). OpenBSD 8.0 on the
# same QEMU: `isadma0 at isa0`, `fdc0 at isa0 port 0x3f0/6 irq 6 drq 2`, `fd0 at fdc0 drive 1:
# 1.44MB 80 cyl, 2 head, 18 sec`; mount_msdos(8) of /dev/fd0c lists and reads the note; a raw
# read of 10 x 18 KB fails with `fd0c: hard error reading fsbn 32 of 0-35 (st0 21<seek_cmplt>
# st1 0 st2 0 cyl 1 head 0 sec 1)` and dd's Input/output error, as there (an external bug:
# QEMU's fdc sets SEEK END when a read ends a cylinder). Drive 0's probe fails on QEMU, so the
# drive is drive 1. Part of `smoke`.
smoke-fd: (build-amd64 "--features qemu")
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-fd: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --expect-ramdisk --until-seen \
        --floppy fd-amd64.img \
        {{disk_login}} \
        --send-after '# ' --send 'mount_msdos /dev/fd0c /mnt && ls -l /mnt && cat /mnt/* && umount /mnt && echo fd-read-$((40+2))\n' \
        --send-after '# ' --send 'dd if=/dev/rfd0c of=/dev/null bs=18k count=10; echo fd-dd-$((40+2))\n' \
        --expect "isadma0 at isa0" \
        --expect "fdc0 at isa0 port 0x3f0/6 irq 6 drq 2" \
        --expect "fd0 at fdc0 drive 1: 1.44MB 80 cyl, 2 head, 18 sec" \
        --expect "-rw-r--r--  1 root  wheel  11 Jan  1  1970 M16A-FD.TXT" \
        --expect "m16a-fd-42" --expect "fd-read-42" \
        --expect "fd0c: hard error reading fsbn 32 of 0-35 (st0 21<seek_cmplt> st1 0 st2 0 cyl 1 head 0 sec 1)" \
        --expect "dd: /dev/rfd0c: Input/output error" --expect "0+0 records in" \
        --expect "fd-dd-42"

# M16a: mpi(4) on QEMU's LSI SAS1068 (`--mptsas`, `tools/xtask/src/storage.rs`: the adapter
# after every other device and a fresh zeroed 64 MiB `scsi-hd` at target 0), both archs.
# The kernel must attach mpi0 on the PCI bus with MSI (OpenBSD 8.0 on the same QEMU:
# `mpi0 at pci0 dev 4 function 0 "Symbios Logic SAS1068" rev 0x00: msi`, `mpi0: QEMU MPT
# Fusion, firmware 1.50.146.0`, `scsibusN at mpi0: 8 targets`, `sdM at scsibusN targ 0 lun 0:
# <QEMU, QEMU HARDDISK, 2.5+>`, `sdM: 64MB, 512 bytes/sector, 131072 sectors, thin`). The
# session runs fdisk(8), disklabel(8) and newfs(8) on the disk, writes a file and a copy of
# /bin/ksh, unmounts, mounts read-only and reads both back (cmp(1)), and reads 1 MiB raw with
# dd(1). amd64: mpi0 at pci0 dev 4, scsibus1, sd1 (vioblk's disk is sd0); arm64 (`virt`, the
# virtio-mmio disks attach first): mpi0 at pci0 dev 1, scsibus2, sd2. Part of `smoke`.
smoke-mpi: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-mpi: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --mptsas mpi-amd64.img \
        {{disk_login}} \
        --send-after '# ' --send 'fdisk -iy -f /dev/rsd1c sd1 && fdisk -f /dev/rsd1c sd1\n' \
        --send-after '# ' --send 'disklabel -w -A sd1 && disklabel sd1\n' \
        --send-after '# ' --send 'newfs sd1a\n' \
        --send-after '# ' --send 'mount /dev/sd1a /mnt && echo m16a-mpi-$((40+2)) >/mnt/mpi.txt && cp /bin/ksh /mnt/ksh && umount /mnt && echo mpi-written-$((40+2))\n' \
        --send-after '# ' --send 'mount -r /dev/sd1a /mnt && cat /mnt/mpi.txt && cmp /bin/ksh /mnt/ksh && echo mpi-cmp-$((40+2)) && umount /mnt\n' \
        --send-after '# ' --send 'dd if=/dev/rsd1c of=/dev/null bs=64k count=16\n' \
        --expect "mpi0 at pci0 dev 4 function 0 vendor 0x1000 product 0x0054 rev 0x00: msi" \
        --expect "mpi0: QEMU MPT Fusion, firmware 1.50.146.0" \
        --expect "scsibus1 at mpi0: 8 targets" \
        --expect "sd1 at scsibus1 targ 0 lun 0: <QEMU, QEMU HARDDISK, 2.5+>" \
        --expect "sd1: 64MB, 512 bytes/sector, 131072 sectors, thin" \
        --expect '*3: A6' --expect '/dev/rsd1a: ' --expect "mpi-written-42" --expect "m16a-mpi-42" \
        --expect "mpi-cmp-42" --expect "1048576 bytes transferred"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --mptsas mpi-arm64.img \
        {{disk_login}} \
        --send-after '# ' --send 'fdisk -iy -f /dev/rsd2c sd2 && fdisk -f /dev/rsd2c sd2\n' \
        --send-after '# ' --send 'disklabel -w -A sd2 && disklabel sd2\n' \
        --send-after '# ' --send 'newfs sd2a\n' \
        --send-after '# ' --send 'mount /dev/sd2a /mnt && echo m16a-mpi-$((40+2)) >/mnt/mpi.txt && cp /bin/ksh /mnt/ksh && umount /mnt && echo mpi-written-$((40+2))\n' \
        --send-after '# ' --send 'mount -r /dev/sd2a /mnt && cat /mnt/mpi.txt && cmp /bin/ksh /mnt/ksh && echo mpi-cmp-$((40+2)) && umount /mnt\n' \
        --send-after '# ' --send 'dd if=/dev/rsd2c of=/dev/null bs=64k count=16\n' \
        --expect "mpi0 at pci0 dev 1 function 0 vendor 0x1000 product 0x0054 rev 0x00: msi" \
        --expect "mpi0: QEMU MPT Fusion, firmware 1.50.146.0" \
        --expect "scsibus2 at mpi0: 8 targets" \
        --expect "sd2 at scsibus2 targ 0 lun 0: <QEMU, QEMU HARDDISK, 2.5+>" \
        --expect "sd2: 64MB, 512 bytes/sector, 131072 sectors, thin" \
        --expect '*3: A6' --expect '/dev/rsd2a: ' --expect "mpi-written-42" --expect "m16a-mpi-42" \
        --expect "mpi-cmp-42" --expect "1048576 bytes transferred"

# M16a: sdhc(4) and the sdmmc(4) stack on QEMU's SD host controller (`--sdhci`,
# `tools/xtask/src/storage.rs`: `sdhci-pci` after every other device with a fresh zeroed
# 64 MiB `sd-card`), both archs. The kernel must attach sdhc0 on the PCI bus (OpenBSD 8.0 on
# the same QEMU: `sdhc0 at pci0 dev 4 function 0 "Red Hat SD/MMC" rev 0x00: apic 0 int 20`
# on amd64, `: irq` on arm64, `sdhc0: SDHC 2.00, 52 MHz base clock`, `sdmmc0 at sdhc0:
# 4-bit, sd high-speed, mmc high-speed, dma`, `scsibusN at sdmmc0: 2 targets, initiator 0`,
# `sdM at scsibusN targ 1 lun 0: <SD/MMC, QEMU!, 0001> removable`, `sdM: 64MB, 512
# bytes/sector, 131072 sectors`); the card is found by sdmmc0's task thread, which the root
# mount waits for (config_pending). The session runs fdisk(8), disklabel(8) and newfs(8) on
# the card, writes a file and a copy of /bin/ksh, unmounts, mounts read-only and reads both
# back (cmp(1)), and reads 1 MiB raw with dd(1). amd64: scsibus2, sd2 (the card attaches from
# sdmmc0's thread, after vioblk's sd0 and ahci's sd1, the boot disk); arm64: scsibus2, sd2
# (`virt`'s virtio-mmio disks attach first). N7.7d: arm64 boots once more with the same
# controller's ADMA2 masked out of its capabilities (`--sdhci-pio`, `capareg`), so sdhc(4)
# moves every block through its buffer data port: the same session and lines, but sdmmc0
# attaches without `dma` (rejected). Part of `smoke`.
smoke-sdmmc: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-sdmmc: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --sdhci sdhc-amd64.img \
        {{disk_login}} \
        --send-after '# ' --send 'fdisk -iy -f /dev/rsd2c sd2 && fdisk -f /dev/rsd2c sd2\n' \
        --send-after '# ' --send 'disklabel -w -A sd2 && disklabel sd2\n' \
        --send-after '# ' --send 'newfs sd2a\n' \
        --send-after '# ' --send 'mount /dev/sd2a /mnt && echo m16a-sdmmc-$((40+2)) >/mnt/sd.txt && cp /bin/ksh /mnt/ksh && umount /mnt && echo sdmmc-written-$((40+2))\n' \
        --send-after '# ' --send 'mount -r /dev/sd2a /mnt && cat /mnt/sd.txt && cmp /bin/ksh /mnt/ksh && echo sdmmc-cmp-$((40+2)) && umount /mnt\n' \
        --send-after '# ' --send 'dd if=/dev/rsd2c of=/dev/null bs=64k count=16\n' \
        --expect "sdhc0 at pci0 dev 4 function 0 vendor 0x1b36 product 0x0007 rev 0x00: apic 0 int " \
        --expect "sdhc0: SDHC 2.00, 52 MHz base clock" \
        --expect "sdmmc0 at sdhc0: 4-bit, sd high-speed, mmc high-speed, dma" \
        --expect "scsibus2 at sdmmc0: 2 targets, initiator 0" \
        --expect "sd2 at scsibus2 targ 1 lun 0: <SD/MMC, QEMU!, 0001> removable" \
        --expect "sd2: 64MB, 512 bytes/sector, 131072 sectors" \
        --expect '*3: A6' --expect '/dev/rsd2a: ' --expect "sdmmc-written-42" --expect "m16a-sdmmc-42" \
        --expect "sdmmc-cmp-42" --expect "1048576 bytes transferred"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --sdhci sdhc-arm64.img \
        {{disk_login}} \
        --send-after '# ' --send 'fdisk -iy -f /dev/rsd2c sd2 && fdisk -f /dev/rsd2c sd2\n' \
        --send-after '# ' --send 'disklabel -w -A sd2 && disklabel sd2\n' \
        --send-after '# ' --send 'newfs sd2a\n' \
        --send-after '# ' --send 'mount /dev/sd2a /mnt && echo m16a-sdmmc-$((40+2)) >/mnt/sd.txt && cp /bin/ksh /mnt/ksh && umount /mnt && echo sdmmc-written-$((40+2))\n' \
        --send-after '# ' --send 'mount -r /dev/sd2a /mnt && cat /mnt/sd.txt && cmp /bin/ksh /mnt/ksh && echo sdmmc-cmp-$((40+2)) && umount /mnt\n' \
        --send-after '# ' --send 'dd if=/dev/rsd2c of=/dev/null bs=64k count=16\n' \
        --expect "sdhc0 at pci0 dev 1 function 0 vendor 0x1b36 product 0x0007 rev 0x00: irq" \
        --expect "sdhc0: SDHC 2.00, 52 MHz base clock" \
        --expect "sdmmc0 at sdhc0: 4-bit, sd high-speed, mmc high-speed, dma" \
        --expect "scsibus2 at sdmmc0: 2 targets, initiator 0" \
        --expect "sd2 at scsibus2 targ 1 lun 0: <SD/MMC, QEMU!, 0001> removable" \
        --expect "sd2: 64MB, 512 bytes/sector, 131072 sectors" \
        --expect '*3: A6' --expect '/dev/rsd2a: ' --expect "sdmmc-written-42" --expect "m16a-sdmmc-42" \
        --expect "sdmmc-cmp-42" --expect "1048576 bytes transferred"
    {{xtask}} smoke {{reject}} --reject "sdmmc0 at sdhc0: 4-bit, sd high-speed, mmc high-speed, dma" {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --sdhci-pio sdhc-pio-arm64.img \
        {{disk_login}} \
        --send-after '# ' --send 'fdisk -iy -f /dev/rsd2c sd2 && fdisk -f /dev/rsd2c sd2\n' \
        --send-after '# ' --send 'disklabel -w -A sd2 && disklabel sd2\n' \
        --send-after '# ' --send 'newfs sd2a\n' \
        --send-after '# ' --send 'mount /dev/sd2a /mnt && echo m16a-sdmmc-$((40+2)) >/mnt/sd.txt && cp /bin/ksh /mnt/ksh && umount /mnt && echo sdmmc-written-$((40+2))\n' \
        --send-after '# ' --send 'mount -r /dev/sd2a /mnt && cat /mnt/sd.txt && cmp /bin/ksh /mnt/ksh && echo sdmmc-cmp-$((40+2)) && umount /mnt\n' \
        --send-after '# ' --send 'dd if=/dev/rsd2c of=/dev/null bs=64k count=16\n' \
        --expect "sdhc0 at pci0 dev 1 function 0 vendor 0x1b36 product 0x0007 rev 0x00: irq" \
        --expect "sdhc0: SDHC 2.00, 52 MHz base clock" \
        --expect "sdmmc0 at sdhc0: 4-bit, sd high-speed, mmc high-speed" \
        --expect "scsibus2 at sdmmc0: 2 targets, initiator 0" \
        --expect "sd2 at scsibus2 targ 1 lun 0: <SD/MMC, QEMU!, 0001> removable" \
        --expect "sd2: 64MB, 512 bytes/sector, 131072 sectors" \
        --expect '*3: A6' --expect '/dev/rsd2a: ' --expect "sdmmc-written-42" --expect "m16a-sdmmc-42" \
        --expect "sdmmc-cmp-42" --expect "1048576 bytes transferred"

# M13: em(4), the exit criterion's "em(4) on e1000e answers the M7+ ping". `--nic e1000e`
# (`tools/xtask/src/hwopts.rs`) puts QEMU's 82574L on the user network in vio0's place, so
# em0 is the only Ethernet interface: the kernel's boot self-test gives it 10.0.2.15/24 and
# the default route (its own ping goes out before the PHY has negotiated the link, which a
# real NIC takes time to do, so it is not expected), then, logged in, ifconfig(8) shows em0
# up, with its address and an active link, and ping(8) gets the gateway's reply. Both archs
# (arm64: on `virt`'s PCIe bus, MSI through the GICv2m frame). amd64 also boots the
# 82540EM (`--nic e1000`: INTx through the I/O APIC, the I/O BAR, 32-bit DMA) and pings
# through it. QEMU's 82576 (`--nic igb`) is `smoke-igb`'s. Part of `smoke`.
smoke-em: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-em: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --nic e1000e {{em_session}} {{em_ping}} \
        --expect "vendor 0x8086 product 0x10d3 rev 0x00: msi, address 52:54:00:12:34:56"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --nic e1000e {{em_session}} {{em_ping}} \
        --expect "vendor 0x8086 product 0x10d3 rev 0x00: msi, address 52:54:00:12:34:56"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --nic e1000 {{em_session}} {{em_ping}} \
        --expect "vendor 0x8086 product 0x100e rev 0x03: apic 0 int "

# M16c: em(4) on QEMU's 82576 (`--nic igb`), both archs, in vio0's place on the user network.
# em0 attaches with MSI, the kernel's self-test gives it 10.0.2.15/24 and, logged in,
# ifconfig(8) shows an active link, but nothing is received: ping(8) gets no reply (the
# kernel's self-test's ping neither). OpenBSD 8.0 does the same on the
# same QEMU setup (`cargo xtask diff-openbsd --arch A --nic igb probe`: `em0 at pci0 dev 2
# function 0 "Intel 82576" rev 0x01: msi`, `status: active`, `3 packets transmitted, 0 packets
# received, 100.0% packet loss`, netstat's Ipkts 0), so the smoke asserts that behaviour (the
# user's standing rule: faithful, "behaves as OpenBSD 8.0"). Probably QEMU's igb model writes back
# advanced receive descriptors only while em(4) programs legacy ones (SRRCTL's DESCTYPE 0);
# not checked against QEMU's source. Part of `smoke`.
smoke-igb: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-igb: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --nic igb {{igb_session}} \
        --expect "vendor 0x8086 product 0x10c9 rev 0x01: msi, address 52:54:00:12:34:56"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --nic igb {{igb_session}} \
        --expect "vendor 0x8086 product 0x10c9 rev 0x01: msi, address 52:54:00:12:34:56"

# `smoke-igb`'s session: `em_session` and the ping that gets no reply.
igb_session := em_session + " --expect 'PING 10.0.2.2 (10.0.2.2): 56 data bytes' " + \
    "--expect '1 packets transmitted, 0 packets received, 100.0% packet loss'"

# `smoke-em`'s login and commands, the expectations every em(4) boot shares, and the ping's.
em_session := "--send-after 'login:' --send 'root\\n' --send-after 'Password:' --send 'emibsd\\n' " + \
    "--send-after '# ' --send 'ifconfig em0\\n' --send-after '# ' --send 'ping -c 1 10.0.2.2\\n' " + \
    "--expect 'em0 at pci0 dev ' --expect 'rc: multi-user' --expect 'em0: flags=' " + \
    "--expect 'status: active' --expect 'inet 10.0.2.15 netmask 0xffffff00'"
em_ping := "--expect 'PING 10.0.2.2 (10.0.2.2): 56 data bytes' " + \
    "--expect '1 packets transmitted, 1 packets received, 0.0% packet loss'"

# M16c: dc(4) on QEMU's DEC 21143 (`--nic tulip`, PCI 1011:0019 revision 0), amd64 only (dc* at
# pci? is in amd64's GENERIC alone), in vio0's place on the user network. dc0 attaches with the
# I/O APIC's interrupt and the address from its SROM, and lxtphy(4) takes the LXT970 that mii(4)
# finds at address 1. The kernel's self-test gives dc0 10.0.2.15/24; bringing it up, dc_setcfg
# cannot get QEMU's transmitter to report idle (`dc0: failed to force tx to idle state`), and,
# logged in, ifconfig(8) shows autoselected 100baseTX full duplex with an active link, but
# nothing is received: ping(8) gets no reply (a watchdog timeout, two more tx idle messages;
# the ramdisk has no netstat(8)). OpenBSD 8.0 does the same on the same QEMU setup (`cargo
# xtask diff-openbsd --arch amd64 --nic tulip probe`: `dc0 at pci0 dev 2 function 0 "DEC 21142/3" rev 0x00: apic 0 int 22, address
# 52:54:00:12:34:56`, `lxtphy0 at dc0 phy 1: LXT970, rev. 0`, the tx idle message, a watchdog
# timeout, `status: active`, 100.0% packet loss, Ipkts 0), so the smoke asserts that behaviour
# (the user's standing rule: faithful, "behaves as OpenBSD 8.0"). Part of `smoke`.
smoke-dc: (build-amd64 "--features qemu")
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-dc: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --expect-ramdisk --until-seen \
        --nic tulip {{dc_session}}

# `smoke-dc`'s login and commands and its expectations.
dc_session := "--send-after 'login:' --send 'root\\n' --send-after 'Password:' --send 'emibsd\\n' " + \
    "--send-after '# ' --send 'ifconfig dc0\\n' --send-after '# ' --send 'ping -c 1 10.0.2.2\\n' " + \
    "--expect 'dc0 at pci0 dev 2 function 0 vendor 0x1011 product 0x0019 rev 0x00: apic 0 int ' " + \
    "--expect ', address 52:54:00:12:34:56' --expect 'lxtphy0 at dc0 phy 1: LXT970, rev. 0' " + \
    "--expect 'dc0: failed to force tx to idle state' --expect 'rc: multi-user' " + \
    "--expect 'dc0: flags=' --expect 'media: Ethernet autoselect (100baseTX full-duplex)' " + \
    "--expect 'status: active' --expect 'inet 10.0.2.15 netmask 0xffffff00' " + \
    "--expect 'PING 10.0.2.2 (10.0.2.2): 56 data bytes' " + \
    "--expect '1 packets transmitted, 0 packets received, 100.0% packet loss'"

# M13: re(4) on QEMU's Realtek 8139C+ (`--nic rtl8139`, PCI 10ec:8139 revision 0x20, which
# re_pci_probe takes and rl_pci_match leaves to it), in vio0's place on the user network. re0
# attaches with the PHY that mii(4) finds at address 0 (the 8139C+ has no PHY ID registers, so
# rlphy(4) takes it, at its "RTL internal PHY" priority); the kernel's self-test gives re0
# 10.0.2.15/24, and, logged in, ifconfig(8) shows its media and an active link (SIOCGIFMEDIA
# through ifmedia_ioctl and the PHY's status) and ping(8) gets the gateway's reply. Both
# archs, with INTx (the 8139C+ has no MSI): the I/O APIC on amd64, the GIC through the PCIe
# node's interrupt-map on arm64 (`irq`). Part of `smoke`.
smoke-re: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-re: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --nic rtl8139 {{re_session}} {{em_ping}} \
        --expect "vendor 0x10ec product 0x8139 rev 0x20: RTL8139C+ (0x7480), apic 0 int "
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --nic rtl8139 {{re_session}} {{em_ping}} \
        --expect "vendor 0x10ec product 0x8139 rev 0x20: RTL8139C+ (0x7480), irq, address 52:54:00:12:34:56"

# M16c: pcn(4) on QEMU's AMD PCnet (`--nic pcnet`, PCI 1022:2000 revision 0x10, an Am79c970A) in
# vio0's place on the user network, amd64 only (GENERIC has `pcn* at pci?` on amd64 alone). As on
# OpenBSD 8.0 on the same machine (`cargo xtask diff-openbsd probe --nic pcnet`): the chip has no
# MII, so no PHY attaches and its media is the chip's own ifmedia (`autoselect`, no link status);
# QEMU's address PROM (reached through the memory BAR) reads 0xff, so the station address is
# ff:ff:ff:ff:ff:ff, which ether_ifattach replaces by a random one (ether_fakeaddr); pcn(4) does
# not set IFXF_MBUF_64BIT, so mbuf_dma_64bit_enable prints "restrict all mbufs to low memory". The
# kernel's self-test gives pcn0 10.0.2.15/24; logged in, ifconfig(8) shows its flags, its media
# and the address, and ping(8) gets the gateway's reply. Part of `smoke`.
smoke-pcn: (build-amd64 "--features qemu")
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-pcn: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --expect-ramdisk --until-seen \
        --nic pcnet {{pcn_session}} {{em_ping}}

# `smoke-pcn`'s login and commands and its expectations.
pcn_session := "--send-after 'login:' --send 'root\\n' --send-after 'Password:' --send 'emibsd\\n' " + \
    "--send-after '# ' --send 'ifconfig pcn0\\n' --send-after '# ' --send 'ping -c 1 10.0.2.2\\n' " + \
    "--expect 'pcn0 at pci0 dev ' " + \
    "--expect 'vendor 0x1022 product 0x2000 rev 0x10, Am79c970A, rev 0: apic 0 int ' " + \
    "--expect 'pcn0: restrict all mbufs to low memory' --expect 'rc: multi-user' " + \
    "--expect 'pcn0: flags=' --expect 'media: Ethernet autoselect (autoselect)' " + \
    "--expect 'inet 10.0.2.15 netmask 0xffffff00'"

# M16c: ne(4) on QEMU's ne2k_pci (`--nic ne2k_pci`, PCI 10ec:8029, a Realtek 8029), in vio0's place on
# the user network, amd64 only (GENERIC has `ne* at pci?` on amd64 alone). As on OpenBSD 8.0 on the same
# machine (`cargo xtask diff-openbsd probe --nic ne2k_pci`): ne0 takes the board's address from its
# PROM (52:54:00:12:34:56), its media is read from the 8029's CONFIG2/CONFIG3 pages (10baseT full
# duplex) and ne(4) does not set IFXF_MBUF_64BIT, so mbuf_dma_64bit_enable prints "restrict all mbufs
# to low memory". The kernel's self-test gives ne0 10.0.2.15/24; logged in, ifconfig(8) shows its
# flags, media and address, and ping(8) gets the gateway's reply. Part of `smoke`.
smoke-ne: (build-amd64 "--features qemu")
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-ne: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --expect-ramdisk --until-seen \
        --nic ne2k_pci {{ne_session}} {{em_ping}}

# `smoke-ne`'s login and commands and its expectations.
ne_session := "--send-after 'login:' --send 'root\\n' --send-after 'Password:' --send 'emibsd\\n' " + \
    "--send-after '# ' --send 'ifconfig ne0\\n' --send-after '# ' --send 'ping -c 1 10.0.2.2\\n' " + \
    "--expect 'ne0 at pci0 dev ' --expect 'rev 0x00: apic 0 int ' --expect 'address 52:54:00:12:34:56' " + \
    "--expect 'ne0: restrict all mbufs to low memory' --expect 'rc: multi-user' " + \
    "--expect 'ne0: flags=' --expect 'media: Ethernet 10baseT full-duplex' " + \
    "--expect 'inet 10.0.2.15 netmask 0xffffff00'"

# M16c: fxp(4) on QEMU's Intel 82559ER (`--nic i82559er`, PCI 8086:1209 revision 0x09, the
# i82559S of if_fxp_pci.c), in vio0's place on the user network, amd64 only (fxp is in amd64's
# GENERIC alone). fxp0 attaches with the i82555 PHY mii(4) finds at address 1 (inphy(4)); the
# kernel's self-test gives it 10.0.2.15/24; logged in, ifconfig(8) shows the 10baseT half-duplex
# media QEMU's model reports and an active link, and ping(8) gets the gateway's reply: the
# lines of OpenBSD 8.0 on the same QEMU (`diff-openbsd probe --nic i82559er`). The ramdisk
# has no /etc/firmware (distrib/amd64/ramdisk_cd/list names none, as bsd.rd), so
# fxp_load_ucode prints `fxp0: error 2, could not read firmware fxp-d101s` and the chip runs
# without the receive bundling microcode, as on bsd.rd. Part of `smoke`.
smoke-fxp: (build-amd64 "--features qemu")
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-fxp: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --expect-ramdisk --until-seen \
        --nic i82559er {{fxp_session}} {{em_ping}} \
        --expect 'fxp0 at pci0 dev 2 function 0 vendor 0x8086 product 0x1209 rev 0x09, i82559S: apic 0 int 22, address 52:54:00:12:34:56'

# `smoke-fxp`'s login and commands and the lines every fxp(4) boot shares.
fxp_session := "--send-after 'login:' --send 'root\\n' --send-after 'Password:' --send 'emibsd\\n' " + \
    "--send-after '# ' --send 'ifconfig fxp0\\n' --send-after '# ' --send 'ping -c 1 10.0.2.2\\n' " + \
    "--expect 'address 52:54:00:12:34:56' " + \
    "--expect 'inphy0 at fxp0 phy 1: i82555, rev. 4' --expect 'rc: multi-user' " + \
    "--expect 'fxp0: flags=' --expect 'media: Ethernet autoselect (10baseT half-duplex)' " + \
    "--expect 'status: active' --expect 'inet 10.0.2.15 netmask 0xffffff00'"

# M13: vmx(4) on QEMU's VMware VMXNET3 (`--nic vmxnet3`, PCI 15ad:07b0, revision 1), in vio0's
# place on the user network. QEMU reports the interrupt type AUTO and offers 25 MSI-X vectors, so
# vmx0 takes vector 0 for the device's events and, through intrmap(9), one vector per queue on the
# CPU the map picks: 4 queues on `smp4`'s four CPUs (min(24 spare vectors, 8, ncpus), a power of
# two). The kernel's self-test gives vmx0 10.0.2.15/24 (after the application processors boot, so
# intr_barrier can reach the queues' CPUs); logged in, ifconfig(8) shows an active link and
# ping(8) gets the gateway's reply, which QEMU (one receive queue) delivers on queue 0, and
# vmstat(8) counts queue 0's vector. Both archs: MSI-X through the local APICs on amd64, through
# the GICv2m frames (`ampintcmsi`) on arm64. Part of `smoke`.
smoke-vmx: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-vmx: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp4}} --arch amd64 --image tree --expect-root --until-seen \
        --nic vmxnet3 {{vmx_session}} {{vmx_queues4}} {{em_ping}}
    {{xtask}} smoke {{reject}} {{smp4}} --arch arm64 --image tree --expect-root --until-seen \
        --nic vmxnet3 {{vmx_session}} {{vmx_queues4}} {{em_ping}}
    {{xtask}} smoke {{reject}} --smp 1 --arch arm64 --image tree --expect-root --until-seen \
        --nic vmxnet3 {{vmx_session}} {{vmx_queue1}} {{em_ping}}

# `smoke-vmx`'s login and commands and the expectations both archs share. N7.8c (U294): a
# third boot, arm64 on one CPU, takes the one-queue path (the interrupt map's one queue and
# its vector beside the event's); `vmx_queues4` and `vmx_queue1` are each boot's attach line.
vmx_queues4 := "--expect 'vendor 0x15ad product 0x07b0 rev 0x01: msix, 4 queues, address 52:54:00:12:34:56'"
vmx_queue1 := "--expect 'vendor 0x15ad product 0x07b0 rev 0x01: msix, 1 queue, address 52:54:00:12:34:56'"
vmx_session := "--send-after 'login:' --send 'root\\n' --send-after 'Password:' --send 'emibsd\\n' " + \
    "--send-after '# ' --send 'ifconfig vmx0\\n' --send-after '# ' --send 'ping -c 1 10.0.2.2\\n' " + \
    "--send-after 'packet loss' --send 'vmstat -i\\n' " + \
    "--expect 'vmx0 at pci0 dev ' " + \
    "--expect 'selftest: ping 10.0.2.2: echo reply received' --expect 'rc: multi-user' " + \
    "--expect 'vmx0: flags=' --expect 'media: Ethernet autoselect' --expect 'status: active' " + \
    "--expect 'inet 10.0.2.15 netmask 0xffffff00' --expect '/vmx0:0 '"

# `smoke-re`'s login and commands and the expectations both archs share.
re_session := "--send-after 'login:' --send 'root\\n' --send-after 'Password:' --send 'emibsd\\n' " + \
    "--send-after '# ' --send 'ifconfig re0\\n' --send-after '# ' --send 'ping -c 1 10.0.2.2\\n' " + \
    "--expect 're0 at pci0 dev ' --expect 'address 52:54:00:12:34:56' " + \
    "--expect 'rlphy0 at re0 phy 0: RTL internal PHY' --expect 'rc: multi-user' " + \
    "--expect 're0: flags=' --expect 'media: Ethernet autoselect (100baseTX full-duplex)' " + \
    "--expect 'status: active' --expect 'inet 10.0.2.15 netmask 0xffffff00'"

# M14: OpenBSD's efiboot boots the disk, typed at. Both machines boot their shared tree image
# (`--image tree --boot-manual`: the session types at `boot> `), written as OpenBSD installs one
# (tools/xtask/src/efiboot.rs): an MBR with the OpenBSD partition (its disklabel, DUID EFIBOOT0,
# `a` an ffs made by OpenBSD's makefs holding the root that `just userland` stages, with /bsd, the
# MP smoke kernel without its debug sections, /etc/boot.conf, /etc/random.seed, and an fstab whose
# root is that DUID's `a`) and the EFI system partition holding BOOTX64.EFI or BOOTAA64.EFI. EDK2
# starts efiboot from the ESP; it prints its banner, probes the console, the memory and the disks
# (efiboot's own names, in EFI block I/O order: the boot disk is hd0, with its label; OVMF
# connects no other disk), runs boot.conf (`set timeout 0`, an echo) and prompts. The smoke lists
# the ffs (`ls /`, `ls /etc`), prints the memory map (`machine memory`) and the disks, and boots:
# loadfile reads the kernel's segments and symbols through ufs and cread (`...]=0x<size>`),
# run_loadfile moves it to its physical address and enters its 32-bit `start` at 0x1000000 (M14
# track A2): the kernel takes its memory map (`real mem = `, which no other source gives it),
# console, DUID and EFI tables from boot(8)'s bootarg list, starts the application processors
# itself (INIT/SIPI, from the MADT), finds its root by the DUID (sd1a: the boot image is on q35's
# AHCI port after the virtio disk), runs rc to login, and the root login sees `ncpu` CPUs and / on
# the disk. arm64 (M14 track A3): the same disk with BOOTAA64.EFI; EDK2 AArch64 on `virt,acpi=off`
# hands efiboot its device tree (the C's first choice; efiacpi builds one from the ACPI tables
# only without it), efiboot loads /bsd into its 64 MB block and enters locore0.S's _start with the
# tree (x2): the kernel builds its bootstrap tables, takes /chosen's bootargs, DUID, UEFI memory
# map and system table (getbootinfo), starts the other processors by PSCI CPU_ON
# (cpu_hatch_secondary) and finds its root by the DUID (sd1a: the boot image is the virtio disk
# after the blank one). M16d: boot(8) fills the kernel's PT_OPENBSD_RANDOMIZE segment from
# /etc/random.seed (RB_GOODRANDOM), so random_start (kernel::dev::rnd, N7.13) says "random: good
# seed from bootblocks" and not "warning: no entropy supplied by boot loader" (an unfilled
# __guard_local). `machine dtb` is arm64's machine command (it has no `machine memory`). Part of
# `smoke`.
smoke-efiboot: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-amd64 efiboot-arm64 efiboot-images-amd64 efiboot-images-arm64
    @{{no_amd64}}test -x target/userland/amd64/host/bin/makefs -a -f target/userland/amd64/ramdisk-root/etc/fstab || \
        { echo "smoke-efiboot: no makefs or staged root; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --boot-manual --until-seen \
        --send-after 'boot> ' --send 'ls /\n' \
        --send-after 'boot> ' --send 'ls /etc\n' \
        --send-after 'boot> ' --send 'machine memory\n' \
        --send-after 'boot> ' --send 'machine diskinfo\n' \
        --send-after 'boot> ' --send 'boot\n' \
        {{disk_login}} \
        --send-after '# ' --send 'sysctl hw.ncpu\n' \
        --send-after 'hw.ncpu=' --send 'mount\n' \
        --expect ">> EmiBSD/amd64 BOOTX64 3.71" --expect "probing: pc0" --expect "disk: hd0" \
        --expect "efiboot: boot.conf read" --expect "boot> " \
        --expect "drwxr-xr-x 0,0" --expect "-r-xr-xr-x 0,0" --expect "-rw-r--r-- 0,0" \
        --expect "Region 0: type 1 at 0x0 for " --expect "Total free memory: " \
        --expect "BlkSiz" \
        --expect "booting hd0a:/bsd: " --expect "]=0x" --expect "entry point at 0x1000000" \
        --expect "bsd: booted on amd64 by boot(8) efiboot" --expect "real mem = " \
        --expect "abi: 331 syscalls, 206 native" \
        --expect "bsd: {{ncpu}} processors, boot processor apid 0" --expect "EmiBSD 8.0 (GENERIC) #" \
        --expect "random: good seed from bootblocks" --reject "warning: no entropy supplied by boot loader" \
        --expect "cpu0 at mainbus0: apid 0 (boot processor)" \
        --expect "cpu1 at mainbus0: apid 1 (application processor)" \
        --expect "cpu{{aps}} at mainbus0: apid {{aps}} (application processor)" \
        --expect "x86_ipi_selftest: X86_IPI_NOP taken by {{aps}} cpus, tlb shootdowns acknowledged" \
        --expect "root on sd1a (454649424f4f5430.a) swap on sd1b dump on sd1b" \
        --expect "rc: multi-user" --expect "login:" --expect "hw.ncpu={{ncpu}}" \
        --expect "/dev/sd1a on / type ffs (local)"
    @test -x target/userland/arm64/host/bin/makefs -a -f target/userland/arm64/ramdisk-root/etc/fstab || \
        { echo "smoke-efiboot: no arm64 makefs or staged root; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --boot-manual --until-seen \
        --send-after 'boot> ' --send 'ls /\n' \
        --send-after 'boot> ' --send 'machine dtb\n' \
        --send-after 'boot> ' --send 'boot\n' \
        {{disk_login}} \
        --send-after '# ' --send 'sysctl hw.ncpu\n' \
        --send-after 'hw.ncpu=' --send 'mount\n' \
        --expect ">> EmiBSD/arm64 BOOTAA64 1.26" --expect "efiboot: boot.conf read" --expect "boot> " \
        --expect "-r-xr-xr-x 0,0" --expect "booting sd0a:/bsd: " --expect "]=0x" \
        --expect "bsd: booted on arm64 by boot(8) efiboot" --expect "bsd: boot(8) bootarg protocol, " \
        --expect "abi: 331 syscalls, 206 native" \
        --expect "bsd: {{ncpu}} processors, boot processor hwid 0x0" --expect "EmiBSD 8.0 (GENERIC) #" --expect "Arica" \
        --expect "random: good seed from bootblocks" --reject "warning: no entropy supplied by boot loader" \
        --expect "cpu0 at mainbus0 mpidr 0: ARM Cortex-A72" --expect "cpu{{aps}} at mainbus0 mpidr {{aps}}: ARM Cortex-A72" \
        --expect "cpu: {{aps}} of {{aps}} application processors running" \
        --expect "root on sd1a (454649424f4f5430.a) swap on sd1b dump on sd1b" \
        --expect "rc: multi-user" --expect "login:" --expect "hw.ncpu={{ncpu}}" \
        --expect "/dev/sd1a on / type ffs (local)"

# M14: arm64 on ACPI (sys/arch/arm64/arm64/acpi_machdep.c, dev/acpi/acpimcfg.c,
# arch/arm64/dev/acpipci.c and acpiiort.c, dev/acpi/pluart_acpi.c). QEMU `virt,acpi=on` (`--acpi`,
# hwopts.rs) with the efiboot disk and the NIC as PCI virtio functions: EDK2 hands efiboot the
# ACPI tables and no device tree, so efiboot's efiacpi builds the tree from them (the GIC, the
# timer, PSCI, the CPUs and an `openbsd,acpi-5.0` node naming the RSDP), and the kernel attaches
# acpi0 there: acpimcfg maps the ECAM window, acpipci0 the PCI host bridge (`_CRS` windows, MSI
# through the GICv2m frame), pluart0 at acpi0 becomes the console by the SPCR, and the root is
# found on the PCI disk by its DUID. The root login sees `ncpu` CPUs and pings the host through
# vio0 (virtio-net-pci, MSI-X). arm64 only: amd64 boots on ACPI in every smoke already. N7.3b:
# a second boot with `--vio-mq` (`mq=on`): the device offers VIRTIO_NET_F_MQ, so vio(4) takes
# its multiqueue path (intrmap, the configuration, control and queue pair vectors it
# establishes itself: virtio_pci prints `msix`, not `msix per-VQ`); QEMU's user network has
# one pair, so the line still says `1 queue`, and the pair count goes over the control queue
# before the root pings the host. N7.14c: acpige0, the Generic Event Device (ACPI0013) on
# SPI 9, attaches as OpenBSD 8.0's on the same machine (`diff-openbsd --acpi probe`). Part
# of `smoke`.
smoke-acpi: (build-arm64 "--features qemu") efiboot-arm64 efiboot-images-arm64
    @test -x target/userland/arm64/host/bin/makefs -a -f target/userland/arm64/ramdisk-root/etc/fstab || \
        { echo "smoke-acpi: no arm64 makefs or staged root; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --boot-manual --acpi --until-seen \
        --send-after 'boot> ' --send 'boot\n' \
        {{disk_login}} \
        --send-after '# ' --send 'sysctl hw.ncpu\n' \
        --send-after 'hw.ncpu=' --send 'mount\n' \
        --send-after '/ type ffs' --send 'ping -c 1 10.0.2.2\n' \
        --expect ">> EmiBSD/arm64 BOOTAA64 1.26" --expect "efiboot: boot.conf read" \
        --expect "booting sd0a:/bsd: " --expect "FACP APIC PPTT GTDT MCFG SPCR DBG2 IORT" \
        --expect "bsd: booted on arm64 by boot(8) efiboot" --expect "bsd: {{ncpu}} processors, boot processor hwid 0x0" \
        --expect "mainbus0 at root: ACPI" --expect "{{gic_acpi_attach}}" \
        --expect "{{gic_msi_attach}}" --expect "agtimer0 at mainbus0: 62500 kHz" \
        --expect "acpi0 at mainbus0: ACPI 6.3" --expect "acpi0: tables DSDT FACP APIC PPTT GTDT MCFG SPCR DBG2 IORT" \
        --expect "acpimcfg0 at acpi0" --expect "acpimcfg0: addr 0x4010000000, bus 0-255" \
        --expect "acpiiort0 at acpi0" \
        --expect "pluart0 at acpi0 COM0 addr 0x9000000/0x1000 irq 33" --expect "pluart0: console" \
        --expect "acpipci0 at acpi0 PCI0" --expect "pci0 at acpipci0" \
        --expect "acpige0 at acpi0 irq 41" --reject '"ACPI0013" at acpi0 not configured' \
        --expect "virtio0 at pci0 dev 1 function 0 vendor 0x1af4 product 0x1001" \
        --expect "sd0 at scsibus0 targ 0 lun 0: <VirtIO, Block Device, >" \
        --expect "vio0 at virtio1: 1 queue, address 52:54:00:12:34:56" --expect "virtio1: msix per-VQ" \
        --expect "root on sd0a (454649424f4f5430.a) swap on sd0b dump on sd0b" \
        --expect "cpu: {{aps}} of {{aps}} application processors running" \
        --expect "selftest: ping 10.0.2.2: echo reply received" \
        --expect "rc: multi-user" --expect "(tty00)" --expect "login:" --expect "hw.ncpu={{ncpu}}" \
        --expect "/dev/sd0a on / type ffs (local)" \
        --expect "1 packets transmitted, 1 packets received, 0.0% packet loss"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --boot-manual --acpi --vio-mq \
        --until-seen \
        --send-after 'boot> ' --send 'boot\n' \
        {{disk_login}} \
        --send-after '# ' --send 'ping -c 1 10.0.2.2\n' \
        --expect "pci0 at acpipci0" \
        --expect "vio0 at virtio1: 1 queue, address 52:54:00:12:34:56" --expect "virtio1: msix" \
        --reject "virtio1: msix per-VQ" --reject "ctrl queue timeout" \
        --expect "rc: multi-user" --expect "login:" \
        --expect "1 packets transmitted, 1 packets received, 0.0% packet loss"

# M16f: agintc(4), the GICv3 (arch/arm64/dev/agintc.c), on `virt,gic-version=3` (`--gic 3`,
# whatever `gic` says), three boots on `ncpu` processors. The device tree's self-test boot:
# agintc0 finds one redistributor per CPU, takes SGI 0 for the IPIs (` ipi 0`), its ITS
# attaches below it (agintcmsi0), every application processor hatches, sees the TLB
# shootdown and takes an `ARM_IPI_NOP` through ICC_SGI1R, and each CPU runs its own clock
# interrupts (a PPI at its redistributor). Then `smoke-nvme`'s arm64 boot: the NVMe root on
# `virt`'s PCI bus interrupts by MSI-X through the ITS (the pcie node's `msi-map`: MAPD,
# MAPTI, an LPI from 8192, which `vmstat -i` counts) and the session logs in and does I/O.
# Then ACPI's (`--acpi`, booted by efiboot, whose efiacpi builds the GIC, its redistributors
# and the ITS from the MADT): the disk and the NIC are virtio-pci functions with one MSI-X
# vector per queue through the ITS (the IORT names it by its `openbsd,gic-its-id`), the
# root on the PCI disk logs in and pings the host. Part of `smoke`.
smoke-gicv3: (build-arm64 "--features qemu") build-init-arm64 efiboot-arm64 efiboot-images-arm64
    @test -x target/userland/arm64/host/bin/makefs -a -f target/userland/arm64/ramdisk-root/etc/fstab || \
        { echo "smoke-gicv3: no arm64 userland; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --gic 3 --arch arm64 --image init \
        --expect "bsd: {{ncpu}} processors" \
        --expect "agintc0 at mainbus0 shift 4:4 nirq 288 nredist {{ncpu}} ipi 0" \
        --expect "agintcmsi0 at agintc0" --expect "cpu{{aps}} at mainbus0 mpidr {{aps}}: ARM Cortex-A72" \
        --expect "cpu: {{aps}} of {{aps}} application processors running, tlb shootdown seen by {{aps}}, ipi nop seen by {{aps}}" \
        --expect "selftest: {{ncpu}} cpus running" \
        --expect "selftest: clockintr on {{ncpu}} cpus ok, uptime monotonic on each" \
        --expect "selftest: ping 10.0.2.2: echo reply received" \
        --expect "init exited with status 0 (signal 0)" --reject "ampintc0" --reject "unported: cpu_idcache"
    {{xtask}} smoke {{reject}} {{smp}} --gic 3 --arch arm64 --kernel target/{{arm64}}/debug/bsd --root tree --duid {{nvme_duid}} --expect-root \
        --boot-on nvme --until-seen \
        {{disk_login}} \
        --send-after '# ' --send 'sysctl hw.ncpu\n' \
        --send-after 'hw.ncpu=' --send 'echo m16f-its-$((40+2)) >/m16f.txt && cat /m16f.txt\n' \
        --send-after '# ' --send 'dd if=/dev/rsd1c of=/dev/null bs=64k count=64\n' \
        --send-after '# ' --send 'vmstat -i\n' \
        --expect "agintc0 at mainbus0 shift 4:4 nirq 288 nredist {{ncpu}} ipi 0" \
        --expect "agintcmsi0 at agintc0" \
        --expect "nvme0 at pci0 dev 1 function 0 vendor 0x1b36 product 0x0010 rev 0x02: msix, NVMe 1.4" \
        --expect "root on sd1a ({{nvme_duid}}.a) swap on sd1b dump on sd1b" \
        --expect "rc: multi-user" --expect "login:" --expect "hw.ncpu={{ncpu}}" --expect "m16f-its-42" \
        --expect "4194304 bytes transferred" --expect "irq8192/nvme0" \
        --reject "mount -uw / failed" --reject "command queue timeout"
    {{xtask}} smoke {{reject}} {{smp}} --gic 3 --arch arm64 --image tree --boot-manual --acpi --until-seen \
        --send-after 'boot> ' --send 'boot\n' \
        {{disk_login}} \
        --send-after '# ' --send 'sysctl hw.ncpu\n' \
        --send-after 'hw.ncpu=' --send 'ping -c 1 10.0.2.2\n' \
        --send-after 'packet loss' --send 'vmstat -i\n' \
        --expect "bsd: booted on arm64 by boot(8) efiboot" --expect "mainbus0 at root: ACPI" \
        --expect "agintc0 at mainbus0 shift 4:4 nirq 288 nredist {{ncpu}} ipi 0" \
        --expect "agintcmsi0 at agintc0" --expect "acpipci0 at acpi0 PCI0" \
        --expect "virtio0 at pci0 dev 1 function 0 vendor 0x1af4 product 0x1001" \
        --expect "vio0 at virtio1: 1 queue, address 52:54:00:12:34:56" --expect "virtio1: msix per-VQ" \
        --expect "cpu: {{aps}} of {{aps}} application processors running, tlb shootdown seen by {{aps}}, ipi nop seen by {{aps}}" \
        --expect "rc: multi-user" --expect "login:" --expect "hw.ncpu={{ncpu}}" \
        --expect "1 packets transmitted, 1 packets received, 0.0% packet loss" --expect "irq8193/vioblk0:" --expect "irq8195/vio0:1" \
        --reject "command queue timeout"

# M13: power off and reset through ACPI (dev/acpi/acpi.c, arch/amd64/amd64/acpi_machdep.c).
# acpi0 at bios0 takes q35 over from the firmware. The first boot logs in and runs `halt -p`
# (reboot(8)'s halt link: RB_HALT | RB_POWERDOWN), which goes down through acpi_powerdown:
# _PTS(5), then \_S5_'s SLP_TYP with SLP_EN in PM1a_CNT, and QEMU powers the machine off and
# exits with status 0 (`--status 0`). A reset also ends QEMU with 0 under -no-reboot, so the
# run rejects `rebooting...`, which boot(9) prints before every reset, and the halt message
# and the S5 panic. The second boot runs QEMU without -no-reboot (`--reboot`, hwopts.rs):
# `reboot` resets through cpu_reset's cpuresetfn, acpi_reset (the FADT's reset register,
# 0xcf9 on q35), the firmware boots the kernel again, and the second session runs a command.
# arm64 does the same through psci(4) (dev/fdt/psci.c, `psci0 at mainbus0`): `halt -p` is
# PSCI SYSTEM_OFF (powerdownfn = psci_powerdown) and `reboot` is SYSTEM_RESET
# (cpuresetfn = psci_reset), on the device tree and (N7.boot9, P64) under `--acpi`, where
# acpi(4) sets PCI_DOPM, so the devices' power-down (config_suspend_all(DVACT_POWERDOWN))
# also puts the virtio PCI functions in their lowest power state first. Every arm64 run
# rejects "can't update clock chip time": boot(9) writes the time to efi0's clock on the way
# down (resettodr). The last arm64 boot (N7.boot9, P72) is single user: ddb's `boot crash`
# (RB_NOSYNC | RB_DUMP, then a reset, which ends QEMU with 0 under -no-reboot) reaches
# dumpsys, which on arm64 writes no memory, as the C's (cpu_dump_mempagecnt is 0):
# "dump to dev M,m not possible" for the root disk's swap partition. ddb is handed to CPU1
# first (`machine ddbcpu 1`; "Invalid cpu 1" when the trigger already landed there), so the
# way down always runs on a secondary CPU with CPU0 frozen, and vio0 stays up (the qemu
# selftest's ping): if_downall's vio_stop takes intr_barrier's sched_barrier to CPU0, which
# returns at once in ddb (U26, kernel::sched's deviation). The run must end well within the
# 68.7 s the 32-bit counter takes to wrap with CPU0 frozen, or `uptime went backwards` is
# seen. Part of `smoke`.
smoke-power: (build-amd64 "--features qemu") (build-arm64 "--features qemu") build-init-amd64 build-init-arm64 efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-power: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --status 0 \
        {{disk_login}} --send-after '# ' --send 'sysctl machdep.lidaction machdep.pwraction machdep.tscfreq\n' \
        --send-after '# ' --send 'halt -p\n' \
        --expect "acpi0 at bios0: ACPI 3.0" --expect "acpi0: sleep states S3 S4 S5" \
        --expect "rc: multi-user" --expect "machdep.lidaction=1" --expect "machdep.pwraction=1" \
        --expect "machdep.tscfreq=" --expect "halt -p" \
        --reject "sysctl: Function not implemented" --reject "rebooting..." --reject "The operating system has halted" \
        --reject "acpi S5 transition did not happen"
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --reboot --until-seen \
        {{disk_login}} --send-after '# ' --send 'reboot\n' \
        --send-after 'login:' --send 'root\n' --send-after 'Password:' --send 'emibsd\n' \
        --send-after '# ' --send 'echo m13-power-$((40+2))\n' \
        --expect "acpi0 at bios0: ACPI 3.0" --expect "rebooting..." --expect "m13-power-42" \
        --reject "The operating system has halted"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --status 0 \
        {{disk_login}} --send-after '# ' --send 'halt -p\n' \
        --expect "psci0 at mainbus0: PSCI 1." --expect "rc: multi-user" --expect "halt -p" \
        --expect "Attempting to power down..." \
        --reject "rebooting..." --reject "The operating system has halted" \
        --reject "can't update clock chip time"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --reboot --until-seen \
        {{disk_login}} --send-after '# ' --send 'reboot\n' \
        --send-after 'login:' --send 'root\n' --send-after 'Password:' --send 'emibsd\n' \
        --send-after '# ' --send 'echo m13-power-$((40+2))\n' \
        --expect "psci0 at mainbus0: PSCI 1." --expect "rebooting..." --expect "m13-power-42" \
        --reject "The operating system has halted" --reject "can't update clock chip time"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --acpi --status 0 \
        {{disk_login}} --send-after '# ' --send 'halt -p\n' \
        --expect "psci0 at mainbus0: PSCI 1." --expect "acpi0 at mainbus0" --expect "rc: multi-user" \
        --expect "halt -p" --expect "Attempting to power down..." \
        --reject "rebooting..." --reject "The operating system has halted" \
        --reject "can't update clock chip time"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --acpi --reboot --until-seen \
        {{disk_login}} --send-after '# ' --send 'reboot\n' \
        --send-after 'login:' --send 'root\n' --send-after 'Password:' --send 'emibsd\n' \
        --send-after '# ' --send 'echo m13-power-$((40+2))\n' \
        --expect "psci0 at mainbus0: PSCI 1." --expect "acpi0 at mainbus0" --expect "rebooting..." \
        --expect "m13-power-42" \
        --reject "The operating system has halted" --reject "can't update clock chip time"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --boot-flags -s --expect-root --status 0 \
        --send-after "RETURN for sh:" --send '\n' \
        --send-after "# " --send 'sysctl ddb.console=1\n' \
        --send-after "ddb.console: 0 -> 1" --send 'sysctl ddb.trigger=1\n' \
        --send-after "ddb{" --send 'machine ddbcpu 1\n' \
        --send-after "ddb{1}> " --send 'boot crash\n' \
        --expect "ddb.console: 0 -> 1" --expect "dump to dev " --expect " not possible" \
        --expect "rebooting..." \
        --reject "unported: dumpsys" --reject "The operating system has halted"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --boot-flags -s --expect-root --status 0 \
        --send-after "RETURN for sh:" --send '\n' \
        --send-after "# " --send 'sysctl ddb.console=1\n' \
        --send-after "ddb.console: 0 -> 1" --send '{break}' \
        --send-after "ddb{" --send 'continue\n' \
        --send-after "continue" --send '\n' \
        --send-after "# " --send 'reboot\n' \
        --expect "ddb.console: 0 -> 1" --expect "Stopped at" --expect "rebooting..." \
        --reject "The operating system has halted"

# M16f: QEMU's power key on arm64 `virt` (dev/fdt/plgpio.c, gpiokeys.c, dev/ofw/ofw_gpio.c).
# The key is the `gpio-keys` node on the PL061: plgpio(4) registers the controller, gpiokeys(4)
# attaches the key ("GPIO Key Poweroff"). plgpio has no interrupts, so gpiokeys polls the key
# once a second through gpiokeys_update_key, which acts only on a lid switch: QEMU's
# `system_powerdown` (sent on the monitor, `--monitor`, hwopts.rs) changes nothing, and the
# session goes on. That is what OpenBSD 8.0 does on the same machine (`cargo xtask
# diff-openbsd --arch arm64 powerbtn`: plgpio0 and gpiokeys0 attach, the console stays silent
# and the VM still runs a minute later), so the port keeps it (the user's option A of
# 2026-10-08). arm64 only (amd64's power button is ACPI's). Part of `smoke`.
smoke-powerbtn: (build-arm64 "--features qemu") build-init-arm64 efiboot-images-arm64
    @test -x target/userland/arm64/host/bin/makefs -a -f target/userland/arm64/ramdisk-root/etc/fstab || \
        { echo "smoke-powerbtn: no staged root; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        {{disk_login}} --send-after '# ' --send 'echo m16f-armed-$((40+1))\n' \
        --monitor-after 'm16f-armed-41' --monitor 'system_powerdown' \
        --send-after 'm16f-armed-41' --send 'sleep 5; echo m16f-still-up-$((40+2))\n' \
        --expect "plgpio0 at mainbus0" --expect 'gpiokeys0 at mainbus0: "GPIO Key Poweroff"' \
        --expect "rc: multi-user" --expect "m16f-armed-41" --expect "m16f-still-up-42" \
        --reject "syncing disks" --reject "Attempting to power down" --reject "The operating system has halted"

# N2.4 (decision 22; linked into the image since decision 47): the ABI. The boot glue hands
# it the kernel's table before main(), it registers its system call handler and the glue
# prints the handler's line (the table's size and its Native entries), and every system call
# goes through it: single user from the image's root, a command that execs, opens and reads, then
# the shell's own answer through a pipe. Part of `smoke`.
smoke-abi: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-abi: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --boot-flags -s --expect-root --until-seen {{abi_steps}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --boot-flags -s --expect-root --until-seen {{abi_steps}}

# `smoke-abi`'s expectations and session.
abi_steps := "--expect 'abi: 331 syscalls, 206 native' " + \
    "--send-after 'RETURN for sh:' --send '\\n' " + \
    "--send-after '# ' --send 'ls / >/dev/null && echo abi-ok-$((40+2))\\n' " + \
    "--expect 'abi-ok-42' " + \
    "--send-after 'abi-ok-42' --send 'echo abi-pipe-$((40+3)) | cat\\n' " + \
    "--expect 'abi-pipe-43'"

# N3.4e: the vnode pager under two CPUs (`tools/mmapstress`): a MAP_SHARED file of 16 pages, the
# parent dirtying and msync(MS_SYNC)ing it (the pager's multi-page cluster window, the object's
# lock let go across VOP_WRITE) while its child madvise(MADV_DONTNEED)s and reads it back in a
# loop; on tmpfs, then on the FFS root. Each round checks both resident set sizes are
# not negative; the mapping and the file must hold the last round's pattern. MP, `{{smp}}`.
# Then its `limits` mode under a small `ulimit -d` and `-l`: each way around RLIMIT_DATA and
# RLIMIT_MEMLOCK (OPENBSD_BUGS, rows 1006, 1007 and 1035 to 1037) must be ENOMEM. Then its
# `forks` mode: shared memory that three forks copy (row 1043), which panicked at the second.
# Then its `vnlock` mode on the FFS root: crossed reads, writes and appends between two mapped
# files, a read against a rename of both, and msync(2) against ftruncate(2) (OPENBSD_BUGS,
# rows 1004, 1028 and 1050), any of which hung its processes for ever.
# Then its `flush` mode there: what is past RLIMIT_FSIZE is kept by the munmap(2) after an msync(2)
# that could not write it, and an msync(2) over a hole is ENOMEM (rows 1098 and 1092).
# Then its `update` mode, on the root itself: `mount -ur` is refused while a file is mapped to be
# written, though its descriptor is closed, is done by force with what was stored in the file, and
# is accepted when that mapping is gone (row 1281).
# Then a boot of its own with 256 MB for its `memhog` mode, which fills the memory with pages of
# files, 340 MB of clean ones and then more dirty ones than are left free, and has the page daemon
# take them back (rows 1081 to 1083): before it the kernel hung there or panicked. That boot then
# runs its `full` mode, on the root's file system with no room left: msync(2) must say what it
# cannot write and lose nothing (row 1065), and a process that writes to more pages of a sparse
# file than there is memory for must get a SIGBUS while the machine goes on (row 1086).
# Last a boot of its own, 256 MB too, for its `leave` mode: a process writes to a mapped file and
# exits, and the memory is needed at once. The exit writes the pages, so the page daemon finds none
# whose write would have it wait for itself (row 1095, withdrawn).
smoke-mmap: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ if has_amd64 == "true" { "-f target/userland/amd64/root/usr/bin/mmapstress" } else { "" } }}{{both_archs_a}}{{ if has_arm64 == "true" { "-f target/userland/arm64/root/usr/bin/mmapstress" } else { "" } }} || \
        { echo "smoke-mmap: no mmapstress in target/userland; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --boot-flags -s --expect-root --until-seen {{mmap_steps}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --boot-flags -s --expect-root --until-seen {{mmap_steps}}
    {{xtask}} smoke {{reject}} {{smp}} --memory 256M --arch amd64 --image tree --boot-flags -s --expect-root --until-seen {{memhog_steps}}
    {{xtask}} smoke {{reject}} {{smp}} --memory 256M --arch arm64 --image tree --boot-flags -s --expect-root --until-seen {{memhog_steps}}
    {{xtask}} smoke {{reject}} {{smp}} --memory 256M --arch amd64 --image tree --boot-flags -s --expect-root --until-seen {{leave_steps}}
    {{xtask}} smoke {{reject}} {{smp}} --memory 256M --arch arm64 --image tree --boot-flags -s --expect-root --until-seen {{leave_steps}}

# `smoke-mmap`'s session and the panics it must not see (hal's byte views and pmap removal).
mmap_steps := "--reject 'panic:' --reject 'a page in a byte view' --reject 'lost its mapping' " + \
    "--reject 'no PTE for the mapping' --reject 'mmapstress: FAILED' " + \
    "--send-after 'RETURN for sh:' --send '\\n' " + \
    "--send-after '# ' --send 'mount_tmpfs tmpfs /tmp && mmapstress /tmp/m 1000 && echo mmap-tmpfs-$((40+2))\\n' " + \
    "--send-after 'mmap-tmpfs-42' --send 'mount -uw / && mmapstress /root/m 1000 && rm /root/m && echo mmap-ffs-$((40+2))\\n' " + \
    "--send-after 'mmap-ffs-42' --send '(ulimit -d 65536; ulimit -l 4096; mmapstress limits /tmp/l) && echo mmap-limits-$((40+2))\\n' " + \
    "--send-after 'mmap-limits-42' --send 'mmapstress forks && echo mmap-forks-$((40+2))\\n' " + \
    "--send-after 'mmap-forks-42' --send 'mmapstress vnlock /root 200 && echo mmap-vnlock-$((40+2))\\n' " + \
    "--send-after 'mmap-vnlock-42' --send 'mmapstress flush /root/m && echo mmap-flush-$((40+2))\\n' " + \
    "--send-after 'mmap-flush-42' --send 'mmapstress update /root/m / && echo mmap-update-$((40+2))\\n' " + \
    "--expect 'mmapstress: ok /tmp/m rounds=1000' --expect 'mmap-tmpfs-42' " + \
    "--expect 'mmapstress: ok /root/m rounds=1000' --expect 'mmap-ffs-42' " + \
    "--expect 'mmapstress: ok limits' --expect 'mmap-limits-42' " + \
    "--expect 'mmapstress: ok forks' --expect 'mmap-forks-42' " + \
    "--expect 'mmapstress: vnlock ok' --expect 'mmap-vnlock-42' " + \
    "--expect 'mmapstress: flush ok' --expect 'mmap-flush-42' " + \
    "--expect 'on /: Device busy' --expect 'mmapstress: update ok' --expect 'mmap-update-42'"

# The session of `smoke-mmap`'s second boot; the `ls` after it starts a program afresh.
memhog_steps := "--reject 'panic:' --reject 'mmapstress: FAILED' --reject 'deadlock detected' " + \
    "--send-after 'RETURN for sh:' --send '\\n' " + \
    "--send-after '# ' --send 'mount -uw / && time mmapstress memhog /root && ls /root/ && echo memhog-$((40+2))\\n' " + \
    "--send-after 'memhog-42' --send 'time mmapstress full /root && ls /root/ && echo full-$((40+2))\\n' " + \
    "--expect 'mmapstress: memhog read' --expect 'mmapstress: memhog ok' --expect 'memhog-42' " + \
    "--expect 'mmapstress: full msync ok' --expect 'mmapstress: full SIGBUS after' " + \
    "--expect 'mmapstress: full ok' --expect 'full-42'"

# The session of its third boot.
leave_steps := "--reject 'panic:' --reject 'mmapstress: FAILED' " + \
    "--send-after 'RETURN for sh:' --send '\\n' " + \
    "--send-after '# ' --send 'mount -uw / && time mmapstress leave /root && ls /root/ && echo leave-$((40+2))\\n' " + \
    "--expect 'mmapstress: leave ok' --expect 'leave-42'"

# The hardening slice between N8 and N9: rename(2) against other processes' calls on the same
# names (`tools/renamerace`, OPENBSD_BUGS rows 1016, 1017, 1019, 1032 and 1059), three
# processes and 2,000 rounds of each of its five races, on a tmpfs and on an ffs made on a vnd(4) over a file
# of that tmpfs. The program checks the tree after each race; fsck(8) -fn checks the ffs at the
# end. A kernel that gets a race wrong panics or hangs, so the limit is what fails the second
# kind. MP, `{{smp}}`.
smoke-rename: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ if has_amd64 == "true" { "-f target/userland/amd64/root/usr/bin/renamerace" } else { "" } }}{{both_archs_a}}{{ if has_arm64 == "true" { "-f target/userland/arm64/root/usr/bin/renamerace" } else { "" } }} || \
        { echo "smoke-rename: no renamerace in target/userland; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen --timeout 400 {{rename_steps}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen --timeout 400 {{rename_steps}}

# `smoke-rename`'s session. As in smoke-softraid, `fdisk -f` takes the zeroed disk's own first
# sector as the boot record: there is no /usr/mdec/mbr in the ramdisk.
rename_steps := disk_login + " --reject 'panic:' --reject 'renamerace: FAILED' --reject 'lost dir entry' " + \
    "--send-after '# ' --send 'mount_tmpfs tmpfs /tmp && mkdir /tmp/r && renamerace /tmp/r 2000 && echo rename-tmpfs-$((40+2))\\n' " + \
    "--send-after 'rename-tmpfs-42' --send 'dd if=/dev/zero of=/tmp/r.img bs=64k count=256 && vnconfig vnd0 /tmp/r.img && echo vnd-$((40+2))\\n' " + \
    "--send-after 'vnd-42' --send 'fdisk -iy -f /dev/rvnd0c vnd0 >/dev/null && disklabel -w -A vnd0 && newfs -q vnd0a && echo newfs-$((40+2))\\n' " + \
    "--send-after 'newfs-42' --send 'mount /dev/vnd0a /mnt && renamerace /mnt 2000 && ls -R /mnt && umount /mnt && echo rename-ffs-$((40+2))\\n' " + \
    "--send-after 'rename-ffs-42' --send 'fsck -fn /dev/vnd0a; echo fsck-f-rc=$?\\n' " + \
    "--expect 'renamerace: dotdot' --expect 'renamerace: ok /tmp/r rounds=2000' --expect 'rename-tmpfs-42' " + \
    "--expect 'renamerace: ok /mnt rounds=2000' --expect 'rename-ffs-42' " + \
    "--expect '** Phase 5 - Check Cyl groups' --expect 'fsck-f-rc=0' " + \
    "--reject 'UNEXPECTED' --reject 'FILE SYSTEM WAS MODIFIED'"

# M13: the date comes from the RTC. Each arch boots single user from the ramdisk (`-s`) and
# ksh(1) compares `date +%s` right after boot with the host's clock ({host-ms}, hwopts.rs):
# within 60 s. amd64's time is the mc146818 (`inittodr`, arch/amd64/isa/clock.c); arm64's is
# efi0's GetTime (EDK2 disables the pl031 node, plrtc(4) does not attach). Part of `smoke`.
smoke-rtc: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-rtc: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --boot-flags -s --expect-root --until-seen {{rtc_steps}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --boot-flags -s --expect-root --until-seen {{rtc_steps}}

# `smoke-rtc`'s session.
rtc_steps := "--send-after 'RETURN for sh:' --send '\\n' " + \
    "--send-after '# ' --send 'h={host-ms}; g=$(date +%s); d=$((g - h/1000)); echo \"rtc: guest $g, host $((h/1000)), diff $d\"\\n' " + \
    "--send-after '# ' --send '[ ${d#-} -le 60 ] && echo rtc-ok-$((40+2))\\n' " + \
    "--expect 'rtc: guest ' --expect 'rtc-ok-42'"

# M13 (acpitimer, acpihpet): the clock keeps the host's rate. Each arch boots single user
# from the ramdisk (`-s`) and ksh(1) reads date(1) beside the host's clock before and after
# `sleep 45` (xtask replaces `{host-ms}` by the host's time in milliseconds as the line goes
# out, tools/xtask/src/hwopts.rs; the two reading lines have the same length, so their
# serial delays cancel); the guest's elapsed seconds must be within 2 of the host's. Before
# acpitimer/acpihpet, amd64's TSC was measured against the i8254 and, under load, read
# 1.2-1.3 GHz for ~1.0, so the clock ran 20-30 % slow. amd64 also expects acpitimer0,
# acpihpet0 and the TSC's calibration line (`tsc: calibrated against acpihpet0: <N> Hz`, or,
# when every round is disturbed, the failure line: the TSC then keeps quality -1000, as in
# OpenBSD, and acpihpet0 is the timecounter). `sysctl kern.timecounter` is printed. Run it
# while the host is busy (`just smoke` does) to see the load case. N10.6.13 brings acpicpu(4) to
# amd64 and with it one more line here, `acpicpu0 at acpi0: C1(@1 halt!)` (dev/acpi/acpicpu_x86.c):
# QEMU's CPUs are ACPI0007 devices with no _CST or _PSS, so each keeps the C1 `hlt` fallback, and
# every CPU's idle loop runs acpicpu_idle (the 45 s sleep is mostly idle time). Part of `smoke`.
smoke-clock: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-clock: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --boot-flags -s --expect-root --until-seen \
        --expect "acpitimer0 at acpi0: 3579545 Hz, 24 bits" --expect "acpihpet0 at acpi0: 100000000 Hz" \
        --expect-any "tsc: calibrated against |tsc: calibration against " {{clock_steps}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --boot-flags -s --expect-root --until-seen \
        {{clock_steps}}

# `smoke-clock`'s session.
clock_steps := "--send-after 'RETURN for sh:' --send '\\n' " + \
    "--send-after '# ' --send 'h0={host-ms}; g0=$(date +%s)\\n' " + \
    "--send-after '# ' --send 'sleep 45; echo clock-slept-$((40+2))\\n' " + \
    "--send-after 'clock-slept-42' --send 'h1={host-ms}; g1=$(date +%s)\\n' " + \
    "--send-after '# ' --send 'd=$((g1-g0)); e=$(((h1-h0+500)/1000)); echo \"clock: guest $d s, host $e s\"\\n' " + \
    "--send-after '# ' --send '[ $((d-e)) -le 2 -a $((e-d)) -le 2 ] && echo clock-ok-$((40+2))\\n' " + \
    "--send-after '# ' --send 'sysctl kern.timecounter\\n' " + \
    "--send-after '# ' --send 'sysctl machdep\\n' " + \
    "--expect 'clock: guest ' --expect 'clock-ok-42' --expect 'kern.timecounter.choice=' " + \
    "--expect 'machdep.lidaction=' --reject 'sysctl: Function not implemented'"

# M10d: FUSE (sys/miscfs/fuse).Our own read-only file system, tools/fusehello (linked to
# OpenBSD's libfuse, which opens /dev/fuse0 and mounts fusefs), is mounted on /fuse; mount(8)
# must list it as `fuse`, its two files read back through the daemon (hello.txt and
# sub/deep.txt), ls(1) lists both directories, a write is refused, and after umount(8) the
# mount is gone. Both archs. Part of `smoke`.
smoke-fuse: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-fuse: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen {{fuse_steps}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen {{fuse_steps}}

# `smoke-fuse`'s session.
fuse_steps := disk_login + " " + \
    "--send-after '# ' --send 'mkdir -p /fuse && fusehello /fuse && mount && echo fuse-up-$((40+2))\\n' " + \
    "--send-after 'fuse-up-42' --send 'cat /fuse/hello.txt /fuse/sub/deep.txt\\n' " + \
    "--send-after '# ' --send 'ls -l /fuse /fuse/sub\\n' " + \
    "--send-after '# ' --send '(echo x >/fuse/new.txt) || echo fuse-ro-$((40+2))\\n' " + \
    "--send-after '# ' --send 'umount /fuse && echo fuse-umount-$((40+2))\\n' " + \
    "--send-after 'fuse-umount-42' --send 'case \"$(mount)\" in *fuse*) echo still;; *) echo fuse-gone-$((40+2));; esac\\n' " + \
    "--expect 'on /fuse type fuse' --expect 'fuse-up-42' --expect 'm10d-fuse-42' --expect 'm10d-fuse-sub-42' " + \
    "--expect 'hello.txt' --expect 'deep.txt' --expect 'fuse-ro-42' --expect 'fuse-umount-42' --expect 'fuse-gone-42'"

# LZ 7f3d210b570c (lz-sync): __thrsleep(2) and __thrwakeup(2), kernel::sched::thrsleep. tools/thrtest, a
# static program linked with libpthread, calls them directly and checks what they return: EINVAL
# for ident 0 and a bad timespec, ESRCH, a time already passed (the lock still freed) and a real
# timeout, the abort word, sleepers woken one at a time and the ident -1 broadcast. Its second
# half, 300 rounds of four threads that create and join threads while they share one FILE lock,
# is a libpthread stress test: being static it holds no `_rthread_dl_lock` (the one compiled
# caller of __thrsleep at the pin, shared librthread only), and FILE locks and the pthread
# mutexes are futex(2)'s, so that half does not reach these calls. Last, as root, three races of
# 100 rounds each (OPENBSD_BUGS): forkdrop, a fork(2) against another thread's setresuid(2)
# (1022), execdrop, an execve(2) against the same (1027), and execpledge, an execve(2) against a
# pledge(2) that drops "exec" (1044). A child or a program that knows the call returned, or that
# starts after it is in force, must not be root, or must not run. Each race says in how many rounds
# the calls met and fails under 6 of 100, so a pass has looked: measured on 2026-12-23 on two CPUs,
# 40 to 53 for forkdrop, 90 to 94 for the others, none wrong. With the sys/kernel of 54165d9b1,
# before the fixes, `thrtest 3 10` met in 4, 8 and 9 rounds and 4, 8 and 7 were wrong; the whole
# recipe ends there in the panic of row 1027, `chgproccnt: procs < 0`. Before those races, 100 rounds
# of stophold (1362 to 1365): SIGSTOP, SIGCONT and SIGKILL to a process of two threads, of which one
# keeps stopping the other for an execve(2) that fails, or both keep falling asleep. The sender must
# be told of a stop, and one SIGKILL must end the process. MP, `{{smp}}`; LZ's
# `--timeout 400`. Part of `smoke`.
smoke-thrsleep: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ if has_amd64 == "true" { "-f target/userland/amd64/root/usr/bin/thrtest" } else { "" } }}{{both_archs_a}}{{ if has_arm64 == "true" { "-f target/userland/arm64/root/usr/bin/thrtest" } else { "" } }} || \
        { echo "smoke-thrsleep: no thrtest in target/userland; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --timeout 400 --expect-root --until-seen {{thrsleep_steps}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --timeout 400 --expect-root --until-seen {{thrsleep_steps}}

# `smoke-thrsleep`'s session.
thrsleep_steps := disk_login + " " + \
    "--send-after '# ' --send 'thrtest 300 && echo thrtest-done-$((40+2))\\n' " + \
    "--expect 'thrtest: thrsleep ident 0 EINVAL ok' --expect 'thrtest: thrwakeup no sleeper ESRCH ok' " + \
    "--expect 'thrtest: thrsleep past EWOULDBLOCK ok' --expect 'thrtest: thrsleep timeout slept ok' " + \
    "--expect 'thrtest: thrsleep abort EINTR ok' --expect 'thrtest: thrsleep woken 0 ok' " + \
    "--expect 'thrtest: thrwakeup n=1 each ok' --expect 'thrtest: thrwakeup -1 broadcast ok' " + \
    "--expect 'thrtest: 300 rounds' --expect 'thrtest: stress 300 rounds ok' " + \
    "--expect 'thrtest: stophold 100 rounds ok' " + \
    "--expect 'thrtest: forkdrop met ok' --expect 'thrtest: forkdrop 100 rounds ok' --expect 'thrtest: execdrop met ok' --expect 'thrtest: execdrop 100 rounds ok' " + \
    "--expect 'thrtest: execpledge met ok' --expect 'thrtest: execpledge 100 rounds ok' --expect 'thrtest: all ok' " + \
    "--expect 'thrtest-done-42' --reject 'Bad system call' --reject ' FAILED: '"

# What one user may take of the kernel's memory (OPENBSD_BUGS, rows 1012 and 1014).
# tools/limits, run by root, forks children of an ordinary user id: one makes knotes until
# kevent(2) answers ENOMEM at 16 for each of kern.maxfiles (a tracked fork there gives
# NOTE_TRACKERR), another writes socketpairs until ENOBUFS at half of the mbuf memory, and a
# third streams to a listener of another user until the same, at no cost to that user; while
# each is at its limit root and another user still make a knote and pass data, and afterwards so
# does the first user. kern.maxfiles is lowered first: 16,000 knotes, not 112,480. Row 1011 (the
# multicast options) has host tests alone: minutes of joins. MP, `{{smp}}`. Part of `smoke`.
smoke-limits: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ if has_amd64 == "true" { "-f target/userland/amd64/root/usr/bin/limits" } else { "" } }}{{both_archs_a}}{{ if has_arm64 == "true" { "-f target/userland/arm64/root/usr/bin/limits" } else { "" } }} || \
        { echo "smoke-limits: no limits in target/userland; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --timeout 400 --expect-root --until-seen {{limits_steps_amd64}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --timeout 400 --expect-root --until-seen {{limits_steps}}

# `smoke-limits`'s session.
limits_steps := disk_login + " " + \
    "--send-after '# ' --send 'sysctl kern.maxfiles=1000 && limits && echo limits-done-$((40+2))\\n' " + \
    "--expect 'limits: knotes ENOMEM past 16 per file ok' " + \
    "--expect 'limits: sockets ENOBUFS past half the mbufs ok' " + \
    "--expect 'limits: streams counted for who sends ok' --expect 'limits: ok' " + \
    "--expect 'limits-done-42' --reject 'limits: FAILED'"
# On amd64 kern.maxclusters too is lowered, from NMBCLUSTERS, 256 K there, to arm64's 64 K: half
# of the first is 256 MB of the machine's 512, and more than the program's hundred pairs hold.
limits_steps_amd64 := replace(limits_steps, "kern.maxfiles=1000", "kern.maxfiles=1000 kern.maxclusters=65536")

# M10d: NTFS, read-only, amd64 only (OpenBSD builds ntfs and mount_ntfs(8) for alpha, amd64 and
# i386). The ramdisk's /root/images/ntfs.img (an NTFS volume made on this machine by
# `cargo xtask ntfs-image`, tools/xtask/src/ntfsgen.rs) is attached to vnd(4) and mounted with
# mount_ntfs(8); ls(1) lists the root, the small file (resident in its MFT record) reads back,
# and so do the 500 lines of the big one (non-resident, three clusters). Part of `smoke`.
smoke-ntfs: (build-amd64 "--features qemu")
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-ntfs: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --expect-ramdisk --until-seen {{ntfs_steps}}

# `smoke-ntfs`'s session.
ntfs_steps := disk_login + " " + \
    "--send-after '# ' --send 'vnconfig vnd0 /root/images/ntfs.img && mount_ntfs /dev/vnd0c /mnt && mount\\n' " + \
    "--send-after '# ' --send 'ls /mnt; cat /mnt/m10d-ntfs.txt\\n' " + \
    "--send-after '# ' --send 'n=0; while read l; do x=$l; n=$((n+1)); done </mnt/m10d-ntfs-big.txt; echo \"lines $n $x\"\\n' " + \
    "--send-after '# ' --send 'umount /mnt && vnconfig -u vnd0 && echo ntfs-done-$((40+2))\\n' " + \
    "--expect '/dev/vnd0c on /mnt type ntfs (local, read-only)' --expect 'm10d-ntfs-42' " + \
    "--expect 'lines 500 m10d-ntfs-big-line-0499' --expect 'ntfs-done-42'"

# M11a: the MULTIPROCESSOR kernel on four processors (`smp4`), per arch: every CPU attaches
# and runs (`selftest: 4 cpus running`, the IPI and TLB shootdown check of each machine), the
# default boot's init stand-in passes on it, `selftest=kthread` ping-pongs across two CPUs and
# `selftest=mpstress` hammers the pools (with their per-CPU caches) and uvm_pmemrange from a
# thread pegged to each CPU; since M11e a third phase has each pegged thread, without the
# kernel lock, fault pageable kernel memory in through the trap path and a shared
# copy-on-write anonymous map through uvm_fault, check, unmap and remap it (the page queues,
# amaps, pmap locks, per-CPU page caches and TLB shootdowns on four CPUs). M11b (MP timekeeping), in the default boots: amd64 runs tsc.c's
# synchronisation test against each application processor and prints a line per AP whatever
# the verdict (`tsc: cpu0/cpuN: sync test passed`, `... failed` or `... not run`; QEMU's TCG
# passes it), and on both archs every CPU dispatches its own clock interrupts with an uptime
# that never goes back on it (`selftest: clockintr on 4 cpus ok`, plus the `uptime went
# backwards` reject) and the init stand-in's time checks pass. Since M13 the amd64 processors
# come from ACPI's MADT (`acpimadt0`, which attaches them and `ioapic0`), no longer from the
# bootloader's list, and a `selftest=vio` boot whose virtio-net offers multiqueue
# (`--vio-mq`: `mq=on`; QEMU's user network has one queue pair) takes vio(4)'s intrmap(9)
# path: the configuration, control and queue-pair interrupts on their own MSI-X vectors,
# which the driver establishes itself (`virtio0: msix`, not virtio_pci's `msix per-VQ`),
# and the frame still comes back through the queue's interrupt. Part of `smoke`.
smoke-mp: (build-amd64 "--features qemu") (build-arm64 "--features qemu") build-init-amd64 build-init-arm64 efiboot-images-amd64 efiboot-images-arm64
    {{xtask}} smoke {{reject}} {{smp4}} --arch amd64 --image init --expect-root {{plain_amd64}} \
        --expect "bsd: 4 processors" \
        --expect "cpu3 at mainbus0: apid 3 (application processor)" \
        --expect "x86_ipi_selftest: X86_IPI_NOP taken by 3 cpus, tlb shootdowns acknowledged" \
        --expect "tsc: cpu0/cpu1: sync test" --expect "tsc: cpu0/cpu2: sync test" \
        --expect "tsc: cpu0/cpu3: sync test" \
        --expect "selftest: 4 cpus running" \
        --expect "selftest: clockintr on 4 cpus ok, uptime monotonic on each"
    {{xtask}} smoke {{reject}} {{smp4}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest kthread \
        --expect "selftest: 4 cpus running" --expect "selftest: kthread ping-pong ok" --expect ", across cpu"
    {{xtask}} smoke {{reject}} {{smp4}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init --selftest mpstress \
        --expect "selftest: mpstress pool ok (4 cpus" \
        --expect "selftest: mpstress pmemrange ok (4 cpus" --expect "selftest: mpstress uvm ok (4 cpus"
    {{xtask}} smoke {{reject}} {{smp4}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root init \
        --vio-mq --selftest vio --reject "virtio0: msix per-VQ" \
        --expect "vio0 at virtio0: 1 queue, address 52:54:00:12:34:56" --expect "virtio0: msix" \
        --expect "selftest: vio up ok" --expect "selftest: vio rx ok"
    {{xtask}} smoke {{reject}} {{smp4}} --arch arm64 --image init \
        --expect "bsd: 4 processors" --expect "cpu0 at mainbus0 mpidr 0: ARM Cortex-A72" \
        --expect "cpu3 at mainbus0 mpidr 3: ARM Cortex-A72" \
        --expect "cpu: 3 of 3 application processors running, tlb shootdown seen by 3, ipi nop seen by 3" \
        --expect "selftest: 4 cpus running" --expect "init: processes ok" \
        --expect "selftest: clockintr on 4 cpus ok, uptime monotonic on each" \
        --expect "init: time ok" --expect "init: uptime monotonic ok" \
        --expect "init exited with status 0 (signal 0)"
    {{xtask}} smoke {{reject}} {{smp4}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --selftest kthread \
        --expect "selftest: kthread ping-pong ok" --expect ", across cpu"
    {{xtask}} smoke {{reject}} {{smp4}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root init --selftest mpstress \
        --expect "selftest: mpstress pool ok (4 cpus" \
        --expect "selftest: mpstress pmemrange ok (4 cpus" --expect "selftest: mpstress uvm ok (4 cpus"

# M11c: ddb(4) on the MULTIPROCESSOR kernel with `ncpu` processors (`{{smp}}`), per arch, from
# the staged tree's image booted `-ds`. `-d` stops at `ddb{0}> ` before the application processors
# exist and, after the empty line the `-d` smokes type first (arm64's early PL011), `continue`
# goes on; in the single-user shell `sysctl ddb.console=1` and
# `sysctl ddb.trigger=1` enter ddb with every CPU running, the OpenBSD way. The CPU that runs
# sysctl(8) varies, so `machine ddbcpu V` (`ddbmp_via1`: 2 on four CPUs, 0 on two; a CPU
# asked to switch to itself says `Invalid cpu` and stays) then `machine ddbcpu 1` always ends
# in a switch to CPU 1, where `machine cpuinfo` shows the others stopped. After `continue` a
# second trigger, `ddbcpu <last>` (3 or 1), `ddbcpu 0` and `cpuinfo` show CPU 1 stopped again
# (it resumed and took the new IPI), and after the second `continue` the shell answers. Needs
# `just userland`. Part of `smoke`.
smoke-ddbmp: (build-amd64 "--features qemu") (build-arm64 "--features qemu") build-init-amd64 build-init-arm64 efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-ddbmp: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --boot-flags -ds \
        --expect-root --until-seen \
        --send-after "ddb{0}> " --send '\n' --send-after "ddb{0}> " --send 'continue\n' \
        --send-after "RETURN for sh:" --send '\n' \
        --send-after "# " --send 'sysctl ddb.console=1\n' \
        --send-after "ddb.console: 0 -> 1" --send 'sysctl ddb.trigger=1\n' \
        --send-after "ddb{" --send 'machine ddbcpu {{ddbmp_via1}}\n' \
        --send-after "{{ddbmp_via1_prompt}}" --send 'machine ddbcpu 1\n' \
        --send-after "ddb{1}> " --send 'machine cpuinfo\n' \
        --send-after "ddb{1}> " --send 'continue\n' \
        --send-after "# " --send 'sysctl ddb.trigger=1\n' \
        --send-after "ddb{" --send 'machine ddbcpu {{aps}}\n' \
        --send-after "{{ddbmp_last_prompt}}" --send 'machine ddbcpu 0\n' \
        --send-after "ddb{0}> " --send 'machine cpuinfo\n' \
        --send-after "ddb{0}> " --send 'continue\n' \
        --send-after "# " --send 'echo cpus-$((2+2))-resumed\n' \
        --expect "bsd: {{ncpu}} processors" --expect "Stopped at" \
        --expect "    0: stopped" --expect "*   1: ddb" {{ddbmp_others}} \
        --expect "*   0: ddb" --expect "    1: stopped" \
        --expect "cpus-4-resumed"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --boot-flags -ds \
        --expect-root --until-seen \
        --send-after "ddb{0}> " --send '\n' --send-after "ddb{0}> " --send 'continue\n' \
        --send-after "RETURN for sh:" --send '\n' \
        --send-after "# " --send 'sysctl ddb.console=1\n' \
        --send-after "ddb.console: 0 -> 1" --send 'sysctl ddb.trigger=1\n' \
        --send-after "ddb{" --send 'machine ddbcpu {{ddbmp_via1}}\n' \
        --send-after "{{ddbmp_via1_prompt}}" --send 'machine ddbcpu 1\n' \
        --send-after "ddb{1}> " --send 'machine cpuinfo\n' \
        --send-after "ddb{1}> " --send 'continue\n' \
        --send-after "# " --send 'sysctl ddb.trigger=1\n' \
        --send-after "ddb{" --send 'machine ddbcpu {{aps}}\n' \
        --send-after "{{ddbmp_last_prompt}}" --send 'machine ddbcpu 0\n' \
        --send-after "ddb{0}> " --send 'machine cpuinfo\n' \
        --send-after "ddb{0}> " --send 'continue\n' \
        --send-after "# " --send 'echo cpus-$((2+2))-resumed\n' \
        --expect "bsd: {{ncpu}} processors" --expect "Stopped at" \
        --expect "    0: stopped" --expect "*   1: ddb" {{ddbmp_others}} \
        --expect "*   0: ddb" --expect "    1: stopped" \
        --expect "cpus-4-resumed"

# `smoke-ddbmp`'s CPU-count dependent parts: the CPU the first trigger goes through on its way
# to CPU 1, and the lines CPU 1's `machine cpuinfo` shows for CPUs 2 and 3 on four processors.
# `probe-ddbmp-openbsd` (not in `smokes`, not in ci): smoke-ddbmp's ddb sequence on the
# diff-openbsd snapshot booted single user (`-s`, as smoke-ddbmp does: securelevel is not above 0, so
# ddb.* are writable; real OpenBSD 8.0 arm64, cortex-a72, device tree, `-smp 2`), to see
# whether OpenBSD itself hangs at `machine ddbcpu 0` as EmiBSD's smoke-ddbmp did. ddb polls the
# serial console, so each text is typed at its prompt (`probe --send-after`). `sysctl
# ddb.console=1` runs once (`--sh`), then `ddbmp_rounds` rounds of: trigger, `ddbcpu 0` then
# `ddbcpu 1` (the smoke's two hops), `cpuinfo`, `continue`, trigger, `ddbcpu 1` then `ddbcpu 0`
# (the step that hung), `cpuinfo`, `continue`. A step over `step` seconds is a hang: the prompt
# and the console tail are printed and xtask exits 3. Each run boots its own clone of the
# snapshot's disk, so several can run at once under their own `EMIBSD_RUN_DIR`.
# `just probe-ddbmp-openbsd [rounds] [step]`.
probe-ddbmp-openbsd rounds="3" step="120":
    {{xtask}} diff-openbsd --arch arm64 --smp 2 probe \
        --boot-flags -s --sh 'sysctl kern.securelevel; sysctl ddb.console=1; uname -a' --repeat {{rounds}} --step-timeout {{step}} \
        --send-after "# " --send 'sysctl ddb.trigger=1\n' \
        --send-after "ddb{" --send 'machine ddbcpu 0\n' \
        --send-after "ddb{0}> " --send 'machine ddbcpu 1\n' \
        --send-after "ddb{1}> " --send 'machine cpuinfo\n' \
        --send-after "ddb{1}> " --send 'continue\n' \
        --send-after "# " --send 'sysctl ddb.trigger=1\n' \
        --send-after "ddb{" --send 'machine ddbcpu 1\n' \
        --send-after "ddb{1}> " --send 'machine ddbcpu 0\n' \
        --send-after "ddb{0}> " --send 'machine cpuinfo\n' \
        --send-after "ddb{0}> " --send 'continue\n' \
        --expect "ddb.console: 0 -> 1" --expect "Stopped at" \
        --expect "    0: stopped" --expect "*   1: ddb" \
        --expect "*   0: ddb" --expect "    1: stopped"

ddbmp_via1 := if ncpu == "4" { "2" } else { "0" }
ddbmp_via1_prompt := "ddb{" + ddbmp_via1 + "}> "
ddbmp_last_prompt := "ddb{" + aps + "}> "
ddbmp_others := if ncpu == "4" { "--expect '    2: stopped' --expect '    3: stopped'" } else { "" }

# M11e: the one single-processor boot `smoke` keeps (the user's decision of 2026-10-03), per
# arch, to catch a dependency on a second processor: since decision 40 (2026-10-17) it boots
# the one kernel built, the MULTIPROCESSOR `bsd` every smoke boots, on one processor
# (`--smp 1`), and the init stand-in passes. Until then it booted a kernel
# built without the feature (`bsd.up`, made by a `build-up` recipe), which is no longer
# maintained. Since M13 amd64's processor comes from the MADT as the boot processor (`apid 0
# (boot processor)`, as OpenBSD's `bsd.sp` prints it), no longer as the `(uniprocessor)`
# mainbus attached without tables. Part of `smoke`.
smoke-up: (build-amd64 "--features qemu") (build-arm64 "--features qemu") build-init-amd64 build-init-arm64 efiboot-images-amd64 efiboot-images-arm64
    {{xtask}} smoke {{reject}} --arch amd64 --image init --expect-root --smp 1 {{plain_amd64}} \
        --expect "selftest: 1 cpus running" --expect "selftest: clockintr on 1 cpus ok, uptime monotonic on each"
    {{xtask}} smoke {{reject}} --arch arm64 --image init --smp 1 \
        --expect "bsd: booted on arm64" --expect "cpu0 at mainbus0 mpidr 0: ARM Cortex-A72" \
        --expect "selftest: malloc/pool stress ok" --expect "init: processes ok" \
        --expect "init: tcp ok" --expect "init: uptime monotonic ok" \
        --expect "init exited with status 0 (signal 0)"

# M12: audio. Logs in as `smoke-login` does, shows audio(4)'s parameters with audioctl(8)
# and the mixer with mixerctl(8), plays `/root/tone.wav` with aucat(1) (through
# `/dev/audio0`: no sndiod(8) runs), and `--expect-tone` checks that QEMU's `-audiodev wav`
# file holds the tone (a tenth of a second of samples above 1000, devices.rs). Intel HD
# Audio (azalia(4): `intel-hda` with an `hda-output` codec) on both architectures, AC97
# (auich(4): `AC97`) on amd64, the only GENERIC with auich, which waits for its driver
# (N10.6.10). Part of `smoke`.
smoke-audio: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-audio: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --audio hda --expect-tone {{audio_play}} \
        --expect 'azalia0 at pci0 dev 4 function 0 vendor 0x8086 product 0x2668' \
        --expect 'audio0 at azalia0' --expect 'name=azalia0' --expect 'outputs.master=126,126'
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --audio hda --expect-tone {{audio_play}} \
        --expect 'azalia0 at pci0 dev 1 function 0 vendor 0x8086 product 0x2668' \
        --expect 'audio0 at azalia0' --expect 'name=azalia0' --expect 'outputs.master=126,126'
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --expect-ramdisk --until-seen \
        --audio ac97 --expect-tone {{audio_play}} \
        --expect 'auich0 at pci0 dev 4 function 0 vendor 0x8086 product 0x2415' \
        --expect 'ac97: codec id 0x83847600 (SigmaTel STAC9700)' \
        --expect 'audio0 at auich0' --expect 'name=auich0' --expect 'outputs.master=255,255'

# M16d: eap(4) on QEMU's `ES1370` (`--audio es1370`, devices.rs), amd64 (the only GENERIC with
# eap). As `smoke-audio`: audioctl(8) and mixerctl(8) show the device and the AK4531 mixer
# eap_attach sets up (master at VOL_0DB, 200, as OpenBSD 8.0 shows on the same machine),
# aucat(1) plays `/root/tone.wav` through /dev/audio0 (DAC2's DMA and block interrupts), and
# `--expect-tone` finds the tone in QEMU's `wav` file. The chip's MIDI UART attaches as midi0
# (midi(4)); QEMU's ES1370 has no device behind it, so nothing is played through it. Part of
# `smoke`.
smoke-eap: (build-amd64 "--features qemu")
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-eap: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --expect-ramdisk --until-seen \
        --audio es1370 --expect-tone {{audio_play}} \
        --expect 'eap0 at pci0 dev 4 function 0 vendor 0x1274 product 0x5000 rev 0x00' \
        --expect 'audio0 at eap0' --expect 'midi0 at eap0: <AudioPCI MIDI UART>' \
        --expect 'name=eap0' --expect 'outputs.master=200,200' --expect 'inputs.mic.preamp=off' \
        --expect 'record.source=mic' --expect 'inputs.source=mic,cd,line,fmsynth,aux,dac'

# M16d: lpt(4), amd64 (the only GENERIC with lpt). QEMU's first parallel port (`--parallel
# lpt.txt`, hwopts.rs: `-parallel file:`, the `isa-parallel` at 0x378, IRQ 7) is GENERIC's
# `lpt0 at isa? port 0x378 irq 7`: lpt_isa_probe's walking-bit tests on the data port pass and
# lpt0 attaches. After login the shell writes a line to /dev/lpt0: lptopen primes the printer
# and waits for it to be ready, lptwrite pushes the bytes through lptintr (the interrupt and
# the quarter-second tick), each strobed onto the port, and `--expect-parallel` finds the line
# in QEMU's file, as OpenBSD 8.0 writes it on the same machine. Then another line to /dev/lpa0,
# the same port without its interrupt (minor 128), whose bytes the processor sends by asking the
# printer itself (N10.6.4): the file holds both. Part of `smoke`.
lpt_session := 'echo lpt-hello-$((40+2)) > /dev/lpt0; echo lpt-rc-$?; echo lpa-hello-$((40+2)) > /dev/lpa0; echo lpa-rc-$?\n'
smoke-lpt: (build-amd64 "--features qemu") efiboot-images-amd64
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-lpt: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --parallel lpt.txt --expect-parallel 'lpt-hello-42' --expect-parallel 'lpa-hello-42' \
        {{disk_login}} --send-after '# ' --send '{{lpt_session}}' \
        --expect 'lpt0 at isa0 port 0x378/4 irq 7' --expect 'lpt-rc-0' --expect 'lpa-rc-0'

# M16d: pcppi(4) and spkr(4), amd64 (the only GENERIC with them). QEMU's PC speaker is heard
# through the `wav` backend (`--pcspk`, devices.rs: `-machine pcspk-audiodev`). `smoke-bell`: the
# shell writes BEL to /dev/ttyC0 (ksh's `print`; the ramdisk has no printf(1)); wsdisplay's bell goes to the keyboard on its mux, pckbd(4),
# whose bell pcppi hooked up (pcppi_kbd_bell): counter 2 of the i8254 at the bell's pitch, gated
# to the speaker for its period (400 Hz, 100 ms), and `--expect-tone` finds it in the file, as
# OpenBSD 8.0 does on the same machine (diff-openbsd probe: 8170 loud samples). It needs
# wsdisplay0. `smoke-spkr` needs no display:
# spkr(4) plays a scale written to /dev/speaker (`cdefgab`), each note pcppi_bell slept through.
# QEMU's `wav` backend writes through a 16 kB stdio buffer and the smoke kills QEMU once the
# lines are seen, so the shell rings the bell ten times, 0.2 s apart, to have more than a buffer
# of it in the file. Both are part of `smoke`.
bell_session := 'for i in 1 2 3 4 5 6 7 8 9 10; do print -n "\\a" > /dev/ttyC0; sleep 0.2; done; sleep 1; echo bell-$((40+2))\n'
spkr_session := 'echo cdefgab > /dev/speaker; echo spkr-rc-$?; sleep 1; echo spkr-$((40+2))\n'
smoke-bell: (build-amd64 "--features qemu") efiboot-images-amd64
    @{{no_amd64}}test -x target/userland/amd64/host/bin/makefs -a -f target/userland/amd64/ramdisk-root/etc/fstab || \
        { echo "smoke-bell: no staged root; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --pcspk --expect-tone {{disk_login}} --send-after '# ' --send '{{bell_session}}' \
        --expect 'pcppi0 at isa0 port 0x61' --expect 'spkr0 at pcppi0' --expect 'bell-42'

smoke-spkr: (build-amd64 "--features qemu") efiboot-images-amd64
    @{{no_amd64}}test -x target/userland/amd64/host/bin/makefs -a -f target/userland/amd64/ramdisk-root/etc/fstab || \
        { echo "smoke-spkr: no staged root; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --pcspk --expect-tone {{disk_login}} --send-after '# ' --send '{{spkr_session}}' \
        --expect 'pcppi0 at isa0 port 0x61' --expect 'spkr0 at pcppi0' --expect 'spkr-rc-0' --expect 'spkr-42'

# `smoke-audio`'s session: the parameters and the mixer, then the tone, then audio(4)'s own
# mixer entry written (`AUDIO_MIXER_WRITE`, the superuser's `record.enable`, whatever the
# hardware) and `kern.audio` read (N7.12a).
audio_play := disk_login + " " + \
    "--send-after '# ' --send 'audioctl -f /dev/audioctl0; mixerctl -f /dev/audioctl0\\n' " + \
    "--send-after '# ' --send 'aucat -i /root/tone.wav && echo tone-$((40+2))\\n' " + \
    "--send-after '# ' --send 'mixerctl -f /dev/audioctl0 record.enable=on; sysctl kern.audio\\n' " + \
    "--expect 'rate=48000' --expect 'encoding=s16le' --expect 'tone-42' " + \
    "--expect 'record.enable: sysctl -> on' --expect 'kern.audio.record=0' " + \
    "--expect 'kern.audio.kbdcontrol=1'"

# `smoke-audio`'s tones, played live on the Mac's speakers through QEMU's `coreaudio`
# backend (`--speakers`, devices.rs) instead of being recorded: azalia(4) on amd64 and arm64.
# The third, AC97's on amd64, waits for auich(4) (N10.6.10): its boot is not run, and the
# recipe says so. Checked by ear, so not part of `smoke`. Each boot waits a second
# after aucat(1) so the host's buffer drains before the run stops.
play-audio: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "play-audio: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --audio hda --speakers {{audio_live}} --expect 'audio0 at azalia0'
    {{xtask}} smoke {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --audio hda --speakers {{audio_live}} --expect 'audio0 at azalia0'
    @{{no_amd64}}echo "play-audio: amd64's AC97 tone is not played, auich(4) is missing (N10.6.10)"

# `play-audio`'s session: the tone, then a second for the host's buffer.
audio_live := disk_login + " " + \
    "--send-after '# ' --send 'aucat -i /root/tone.wav && sleep 1 && echo tone-$((40+2))\\n' " + \
    "--expect 'tone-42'"

# M12: USB. QEMU's `qemu-xhci` with a `usb-storage` stick and a `usb-kbd` (`--usb`,
# devices.rs): xhci(4), uhub(4), uhidev(4) and ukbd(4) for the keyboard, umass(4) below a
# scsibus, the stick as sd2 on both archs: on amd64 vioblk is sd0 and the boot image on q35's
# AHCI sd1 (M13; the hub is explored after autoconf, so the stick comes after ahci's disks),
# on arm64 the boot disk is sd1. Logs in as `smoke-login` does,
# mounts the stick's FAT partition with mount_msdos(8) (`i`, spoofed from its MBR), reads
# the note and checks the 1 MiB file's cksum(1) (made on the host, devices.rs), copies it,
# remounts and compares the copy. xhci interrupts by MSI-X on both archs (amd64 since M13's
# acpipci enables MSI on its bus). Part of `smoke`.
smoke-usb: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-usb: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --usb {{disk_login}} {{usb_raw}} {{replace(usb_session, "SD", "sd2")}} {{usb_check}} {{xhci_amd64}} \
        --expect 'sd2 at scsibus2 targ 1 lun 0: <QEMU, QEMU HARDDISK, 2.5+>'
    {{xtask}} fsck-msdos --arch amd64
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --usb {{disk_login}} {{usb_raw}} {{replace(usb_session, "SD", "sd2")}} {{usb_check}} {{xhci_arm64}} \
        --expect 'sd2 at scsibus2 targ 1 lun 0: <QEMU, QEMU HARDDISK, 2.5+>'
    {{xtask}} fsck-msdos --arch arm64

# N7.10c (P1): the stick's raw device read and written in place before the mount, physio
# both ways in 64 KB transfers (the data an adapter has only as an address); on amd64 too
# since N10.5.4.
usb_raw := "--send-after '# ' --send 'dd if=/dev/rsd2c of=/dev/rsd2c bs=64k count=16\\n' " + \
    "--expect '16+0 records out'"

# `smoke-usb`'s session on the stick's disk `SD` (replaced per arch).
usb_session := "--send-after '# ' --send 'mount_msdos /dev/SDi /mnt && cat /mnt/M12USB.TXT && " + \
    "cksum /mnt/BIG.BIN && cp /mnt/BIG.BIN /mnt/COPY.BIN && umount /mnt && " + \
    "mount_msdos /dev/SDi /mnt && cmp /mnt/BIG.BIN /mnt/COPY.BIN && echo usb-$((40+2))\\n'"

# N7.10a.0 (U115): arm64's whole xhci(4), usb(4) and root uhub(4) attach lines, pinned from
# today's boots before USB's core moves into the kernel (N7.10a), for every recipe on a
# `qemu-xhci` (smoke-usb, -ugen, -kbd, -mouse). amd64's are the same, its slot apart (N10.5.4):
# q35 puts the controller after its host bridge, its display, vio0 and the root disk.
xhci_arm64 := "--expect 'xhci0 at pci0 dev 1 function 0 vendor 0x1b36 product 0x000d rev 0x01: msix, xHCI 1.0' " + \
    "--expect 'usb0 at xhci0: USB revision 3.0' " + \
    "--expect 'uhub0 at usb0 configuration 1 interface 0 \"vendor 0x1b36 xHCI root hub\" rev 3.00/1.00 addr 1'"
xhci_amd64 := replace(xhci_arm64, "pci0 dev 1", "pci0 dev 4")

# `smoke-usb`'s expectations, both archs.
usb_check := "--expect 'usb0 at xhci0: USB revision 3.0' --expect 'uhub0 at usb0' " + \
    "--expect 'umass0 at uhub0 port 1 configuration 1 interface 0 \"QEMU QEMU USB HARDDRIVE\"' " + \
    "--expect 'umass0: using SCSI over Bulk-Only' " + \
    "--expect 'uhidev0 at uhub0 port 6 configuration 1 interface 0 \"QEMU QEMU USB Keyboard\"' " + \
    "--expect 'ukbd0 at uhidev0' " + \
    "--expect 'emibsd m12: hello from a usb stick' --expect '4071711340 1048576 /mnt/BIG.BIN' " + \
    "--expect 'usb-42'"

# M16b: ehci(4). The M12 stick alone on QEMU's `usb-ehci` (an ICH4 EHCI function, 8086:24cd,
# `--usb-hc ehci`, devices.rs: a full speed usb-kbd does not fit on an EHCI with no companion
# controller). The faithful port behaves as OpenBSD 8.0 does on the same QEMU setup, which
# `cargo xtask diff-openbsd --arch A probe --usb-hc ehci` showed (the user's rule: faithful,
# the criterion restated as "behaves as OpenBSD 8.0"; M16b):
# - amd64: ehci0, usb0 and uhub0 attach, but ehci_init raises INTx (a port change) while cold,
#   with the I/O APIC pin still masked and edge-triggered (ioapic_addroute leaves it to
#   ioapic_enable, as in the C); QEMU's I/O APIC drops the masked edge and the level never
#   falls, so no interrupt is delivered: "uhub0: device problem, disabling port 1", no umass,
#   and mount_msdos(8) finds no device. OpenBSD 8.0 prints the same lines (and, built with
#   DIAGNOSTIC, "ehci_sync_hc: tsleep() = 35"), has no ehci0 line in `vmstat -i`, and its
#   mount_msdos says "Device not configured".
# - arm64: ehci_pci_attach's EOWRITE2(EHCI_USBINTR, 0) is a 16-bit write QEMU's EHCI
#   operational registers refuse (4-byte accesses only), a synchronous external abort:
#   "panic: uvm_fault failed: ... esr 96000050 far ...028" right after the ehci0 attach line,
#   as OpenBSD 8.0 does ("generic_space_write_2() at ehci_pci_attach+0x104"). The smoke
#   asserts that panic as `smoke-diag`'s trap selftest does (`--status 35`).
smoke-ehci: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-ehci: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --usb-hc ehci --reject 'umass0' {{disk_login}} \
        --send-after '# ' --send 'mount_msdos /dev/sd2i /mnt || echo no-stick-$((40+2))\n' \
        --expect 'ehci0 at pci0 dev 4 function 0 vendor 0x8086 product 0x24cd rev 0x10: apic 0 int 23' \
        --expect 'usb0 at ehci0: USB revision 2.0' \
        --expect 'uhub0 at usb0 configuration 1 interface 0 "vendor 0x8086 EHCI root hub" rev 2.00/1.00 addr 1' \
        --expect 'uhub0: device problem, disabling port 1' \
        --expect 'mount_msdos: /dev/sd2i on /mnt: Device not configured' --expect 'no-stick-42'
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image init --status 35 \
        --usb-hc ehci \
        --expect 'ehci0 at pci0 dev 1 function 0 vendor 0x8086 product 0x24cd rev 0x10panic: uvm_fault failed:' \
        --expect 'esr 96000050 far ' --expect 'Starting stack trace...' \
        --expect 'The operating system has halted.'

# M16b: uhci(4). The M12 stick and keyboard on QEMU's `piix3-usb-uhci` (a PIIX3 UHCI function,
# 8086:7020, `--usb-hc uhci`, devices.rs), INTx on both archs: uhci0 at pci, usb0 (USB 1.0),
# the stick as umass0 on root port 1, the keyboard behind the hub QEMU adds on port 2 (its two
# root ports run short), and smoke-usb's session (mount, note, BIG.BIN's cksum, copy, remount,
# cmp). OpenBSD 8.0 attaches and mounts the same way on both archs (`cargo xtask diff-openbsd
# --arch A probe --usb-hc uhci`). Part of `smoke`.
smoke-uhci: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-uhci: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --usb-hc uhci {{disk_login}} {{replace(usb_session, "SD", "sd2")}} {{uhci_check}} \
        --expect 'uhci0 at pci0 dev 4 function 0 vendor 0x8086 product 0x7020 rev 0x01: apic 0 int 23' --reject 'splassert: ' \
        --expect 'sd2 at scsibus2 targ 1 lun 0: <QEMU, QEMU HARDDISK, 2.5+>'
    {{xtask}} fsck-msdos --arch amd64
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --usb-hc uhci {{disk_login}} {{replace(usb_session, "SD", "sd2")}} {{uhci_check}} \
        --expect 'uhci0 at pci0 dev 1 function 0 vendor 0x8086 product 0x7020 rev 0x01: irq' \
        --expect 'sd2 at scsibus2 targ 1 lun 0: <QEMU, QEMU HARDDISK, 2.5+>'
    {{xtask}} fsck-msdos --arch arm64

# `smoke-uhci`'s expectations, both archs.
uhci_check := "--expect 'usb0 at uhci0: USB revision 1.0' " + \
    "--expect 'uhub0 at usb0 configuration 1 interface 0 \"vendor 0x8086 UHCI root hub\" rev 1.00/1.00 addr 1' " + \
    "--expect 'umass0 at uhub0 port 1 configuration 1 interface 0 \"QEMU QEMU USB HARDDRIVE\"' " + \
    "--expect 'umass0: using SCSI over Bulk-Only' " + \
    "--expect 'uhidev0 at uhub1 port 1 configuration 1 interface 0 \"QEMU QEMU USB Keyboard\"' " + \
    "--expect 'ukbd0 at uhidev0' " + \
    "--expect 'emibsd m12: hello from a usb stick' --expect '4071711340 1048576 /mnt/BIG.BIN' " + \
    "--expect 'usb-42'"

# M16b: ohci(4). The M12 stick and keyboard on QEMU's `pci-ohci` (an Apple Intrepid/KeyLargo
# OHCI function, 106b:003f, three full speed ports; `--usb-hc ohci`, devices.rs) instead of
# `qemu-xhci`: ohci_pci attaches with INTx (amd64: acpiprt's routing; the root hub's change
# interrupt comes after cold, so ehci's lost cold INTx does not happen), defers ohci_init
# (config_defer), usb0 and uhub0 come up at USB 1.0, umass(4) and ukbd(4) attach below the
# root hub, the stick is sd2 on both archs. The session mounts the stick, reads the note and
# checks the 1 MiB file's cksum(1) (`smoke-usb`'s first half). Writing to it fails, on both
# archs, exactly as OpenBSD 8.0 does on the same QEMU setup (`cargo xtask diff-openbsd --arch A
# probe --usb-hc ohci`, the user's rule: faithful, assert OpenBSD 8.0's behaviour; M16b): the
# first bulk OUT data of cp(1) makes QEMU's OHCI raise UnrecoverableError ("ohci0:
# unrecoverable error, controller halted", "ohci0: blocking intrs 0x10"), sd2 and umass0
# detach and cp fails with EIO. Part of `smoke`.
smoke-ohci: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-ohci: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --usb-hc ohci {{disk_login}} {{ohci_session}} {{ohci_check}} \
        --expect 'ohci0 at pci0 dev 4 function 0 vendor 0x106b product 0x003f rev 0x00: apic 0 int 20, version 1.0'
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --usb-hc ohci {{disk_login}} {{ohci_session}} {{ohci_check}} \
        --expect 'ohci0 at pci0 dev 1 function 0 vendor 0x106b product 0x003f rev 0x00: irq, version 1.0'

# `smoke-ohci`'s session: `usb_session`'s mount, read and cksum, then the copy that fails.
ohci_session := "--send-after '# ' --send 'mount_msdos /dev/sd2i /mnt && cat /mnt/M12USB.TXT && " + \
    "cksum /mnt/BIG.BIN && { cp /mnt/BIG.BIN /mnt/COPY.BIN || echo no-copy-$((40+2)); }\\n'"

# `smoke-ohci`'s expectations, both archs.
ohci_check := "--expect 'usb0 at ohci0: USB revision 1.0' " + \
    "--expect 'uhub0 at usb0 configuration 1 interface 0 \"vendor 0x106b OHCI root hub\" rev 1.00/1.00 addr 1' " + \
    "--expect 'umass0 at uhub0 port 1 configuration 1 interface 0 \"QEMU QEMU USB HARDDRIVE\" rev 2.00/0.00 addr 2' " + \
    "--expect 'umass0: using SCSI over Bulk-Only' " + \
    "--expect 'sd2 at scsibus2 targ 1 lun 0: <QEMU, QEMU HARDDISK, 2.5+>' " + \
    "--expect 'uhidev0 at uhub0 port 2 configuration 1 interface 0 \"QEMU QEMU USB Keyboard\" rev 2.00/0.00 addr 3' " + \
    "--expect 'ukbd0 at uhidev0' " + \
    "--expect 'emibsd m12: hello from a usb stick' --expect '4071711340 1048576 /mnt/BIG.BIN' " + \
    "--expect 'ohci0: unrecoverable error, controller halted' --expect 'ohci0: blocking intrs 0x10' " + \
    "--expect 'no-copy-42'"

# M13: com(4) over puc(4), amd64 only: arm64's GENERIC has no puc(4). QEMU's `pci-serial`
# (1b36:0002, a 16550 behind PCI, `--pci-serial`, hwopts.rs) is a file chardev: puc*
# attaches (`ports: 16 com`: puc_print_ports counts the card's empty port slots as com, in
# the C too) and com* below it takes the card's interrupt (INTx, acpiprt's routing) as
# `com4` (com0 to com3 are the ISA lines, `/dev/cua04` is in the ramdisk). The session logs
# in and writes a line to it, and `--expect-pci-serial` checks that the line reached the
# host file. Part of `smoke`.
smoke-puc: (build-amd64 "--features qemu") efiboot-images-amd64
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-puc: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --until-seen \
        --pci-serial puc-amd64.txt --expect-pci-serial 'm13-puc-42' {{disk_login}} \
        --send-after '# ' --send 'echo m13-puc-$((40+2)) >/dev/cua04 && echo puc-sent-$((40+2))\n' \
        --expect 'puc0 at pci0 dev 4 function 0 vendor 0x1b36 product 0x0002 rev 0x01: ports: 16 com' \
        --expect 'com4 at puc0 port 0 apic 0 int 20: ns16550a, 16 byte fifo' --expect 'puc-sent-42'

# M13: the frame buffer, both archs. The firmware's GOP (amd64: q35's standard VGA; arm64:
# `-device ramfb`, `--fb`, hwopts.rs) reaches the kernel through the boot loader: efifb0
# attaches at mainbus0 on amd64 (at N10.6),
# simplefb0 on arm64 (at the `/chosen/framebuffer` node efiboot's efi_framebuffer writes), each
# with rasops on top and wsdisplay0 on it (a plain display: the serial line stays the
# console, as in OpenBSD with a serial console). `selftest=fb` draws "EmiBSD M13" through a
# screen's emulops, as wsdisplay does, and prints the text's box; `--screenshot-after` takes a
# QEMU `screendump` then and checks that the box holds exactly the glyphs' pixels in the
# text's colour and nothing but the background otherwise. Part of `smoke`.
fb_check := "--screenshot-after 'selftest: fb text at' --expect-ramdisk --until-seen " + \
    "--expect 'selftest: fb text at' --expect 'selftest: fb drew'"
smoke-fb: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-fb: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root tree --selftest fb {{replace(fb_check, "--expect-ramdisk", "--expect-root")}} \
        --expect 'efifb0 at mainbus0: 2048x2048, 32bpp' \
        --expect 'wsdisplay0 at efifb0 mux 1' --expect "selftest: fb drew 'EmiBSD M13' on efifb0"
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root tree --selftest fb {{replace(fb_check, "--expect-ramdisk", "--expect-root")}} \
        --expect 'simplefb0 at mainbus0: 800x600, 32bpp' \
        --expect 'wsdisplay0 at simplefb0 mux 1' --expect "selftest: fb drew 'EmiBSD M13' on simplefb0"

# M13: wsdisplay(4), both archs. Booted with the frame buffer (`--fb` through
# `--screenshot-after`), wsdisplay0 attaches at efifb0 (amd64) or simplefb0 (arm64) with its six
# vt100 screens (WSDISPLAY_DEFAULTSCREENS=6), the serial line staying the console;
# `selftest=wscons` prints where the screens' character grid lies. After login the shell
# writes a line to /dev/ttyC0, screen 0's tty (the cdevsw 12 entry points, the line discipline,
# wsdisplaystart and the vt100 emulation drawing through rasops); `--screen-text` then checks
# the QEMU screendump for that text in the grid's first row. N7.9ac0 (U82): then wsfontload(8)
# loads `/root/font8x16.fnt` (spleen 8x16's glyphs as a raw 256-glyph file, made by
# `userland/ramdisk.rs`) through /dev/ttyCcfg (WSDISPLAYIO_LDFONT: wsdisplay's bounds, then
# rasops_load_font's metrics check) and lists the fonts (`-l`, WSDISPLAYIO_LSFONT): the four
# built-in Spleen fonts and the loaded one, index 4, 256 characters. wsfontload takes a raw file's
# glyph size from the screen's font, so amd64's screen is set to arm64's size (`--gop`), where that is
# 8x16. Part of `smoke`.
wscons_line := 'x=wrote; echo hello wscons > /dev/ttyC0 && echo wscons-$x\n'
wscons_font := 'wsfontload -N test8x16 /root/font8x16.fnt; echo ldfont-rc-$?; wsfontload -l; echo font-done-$((6*7))\n'
smoke-wscons: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-wscons: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root tree --selftest wscons --gop 800x600 \
        --screenshot-after 'wscons-wrote' --screen-text '0:0:hello wscons' --expect-root --until-seen \
        --expect 'efifb0 at mainbus0: 800x600, 32bpp' --expect 'wsdisplay0 at efifb0 mux 1' \
        --expect 'wsdisplay0: screen 0-5 added (std, vt100 emulation)' --expect 'selftest: wscons grid' \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send '{{wscons_line}}' --expect 'wscons-wrote' \
        --send-after 'wscons-wrote' --send '{{wscons_font}}' --expect 'ldfont-rc-0' \
        --expect ' # Name                             Encoding  W  H    Chars' \
        --expect ' 0 Spleen 8x16                           iso  8 16      224' \
        --expect ' 4 test8x16                              iso  8 16      256' --expect 'font-done-42'
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root tree --selftest wscons \
        --screenshot-after 'wscons-wrote' --screen-text '0:0:hello wscons' --expect-root --until-seen \
        --expect 'simplefb0 at mainbus0: 800x600, 32bpp' --expect 'wsdisplay0 at simplefb0 mux 1' \
        --expect 'wsdisplay0: screen 0-5 added (std, vt100 emulation)' --expect 'selftest: wscons grid' \
        --send-after "login:" --send 'root\n' --send-after "Password:" --send 'emibsd\n' \
        --send-after "# " --send '{{wscons_line}}' --expect 'wscons-wrote' \
        --send-after 'wscons-wrote' --send '{{wscons_font}}' --expect 'ldfont-rc-0' \
        --expect ' # Name                             Encoding  W  H    Chars' \
        --expect ' 0 Spleen 8x16                           iso  8 16      224' \
        --expect ' 4 test8x16                              iso  8 16      256' --expect 'font-done-42'

# N7.9ac0 (U81): the frame buffer as the console, arm64. At boot(8)'s prompt `set tty fb0`
# points /chosen's stdout-path at efiboot's simple-framebuffer node (QEMU's ramfb, 800x600),
# so the kernel says nothing on the serial line (no `bsd: booted` line may reach it) and the
# PL011 is no tty (`pluart_init_cons` does not take com's major): the screen is read instead
# (`--screen-expect`, hwopts.rs: each 8x16 cell matched against the kernel's Spleen glyphs,
# once a second). simplefb_init_cons draws from consinit on, write-only (RI_WRONLY, into
# its backing store, so the `root on` line is on the screen before the takeover);
# simplefb_attach takes the console over with that store, wsdisplay0 attaches as the console
# with screens 1-5 beside it, and /etc/rc's line comes through /dev/console, the vcons
# screen. Part of `smoke`.
# N7.10b (F5): the second boot types on the console keyboard. With `--usb`, QEMU's `usb-kbd`
# on `qemu-xhci`; simplefb_init_cons calls ukbd_cnattach, so ukbd0's wskbd0 attaches as the
# console keyboard (the kernel's hidkbd, ukbd and wskbd since N7.10b; USB attaches before
# simplefb0 here, so wsdisplay0's line ends `, using wskbd0`, as OpenBSD prints it in that
# order, and wskbd0's has no `, using wsdisplay0`). `boot -s`
# brings init's single-user prompt to /dev/console, the display; once the screen shows it
# (`--sendkey-after` reads the screen with `--screen-expect`, hwopts.rs), Return and a line
# for sh(1) are typed with shifted keys (`$`, `(`, `+`, `)`, the US layout), and the shell's
# answer, which the typed line does not contain, must reach the screen.
# N10.6.2: amd64's first boot is a PC's with no serial console: nothing says `set tty com0`
# (`--screen-console`), so boot(8) and the kernel use the screen, and the tree's getty is on ttyC0.
# The serial port may say nothing of ddb or of a login (`--reject`): those texts come from the
# screen, and the keys go to the PS/2 keyboard. `boot -d` stops in ddb at the end of init_x86_64,
# before any device attaches: what it prints goes through the early mapping, and `c` is read by
# polling. The keyboard is attached after that, and the release of that Return is lost with it: another
# key has to be pressed (Shift) before pckbd(4) takes Return again, or it counts as a repeat of the
# first, as in OpenBSD. In single user (`-s`) dmesg(8) shows again what the boot scrolled past between two
# pictures, and `ddb.console` is set while the securelevel is 0. After `exit`, root logs in on ttyC0,
# by then a screen of efifb0's own mapping, and `ddb.trigger` prints ddb's prompt in the middle of a
# program's system call; after `c` the shell answers. boot(8) takes the largest mode that the firmware
# has, 2048x2048, which smoke-fb boots with; here it is told one (`--gop`), so that each width's font is
# read: 12x24 at 1280x800, and 8x16 at 800x600 in the second boot. What is expected of the serial port
# is the loader's last line, which the firmware puts there too.
fbcons_sysctl := "s y s c t l spc d d b dot"
fbcons_dmesg := "d m e s g shift-backslash e g r e p spc apostrophe b d 0 shift-backslash f b 0 shift-backslash y 0 apostrophe semicolon"
fbcons_amd64 := "--sendkey-after 'ddb{0}>' --sendkeys 'c ret' " + \
    "--sendkey-after 'RETURN for sh:' --sendkeys 'shift ret' " + \
    "--sendkey-after '#' --sendkeys '" + fbcons_dmesg + " " + fbcons_sysctl + " c o n s o l e equal 1 ret' " + \
    "--sendkey-after 'ddb.console: 0 -> 1' --sendkeys 'e x i t ret' " + \
    "--sendkey-after 'login:' --sendkeys 'r o o t ret' --sendkey-after 'Password:' --sendkeys 'e m i b s d ret' " + \
    "--sendkey-after 'Welcome to EmiBSD 8.0' --sendkeys 'ret ret " + fbcons_sysctl + " t r i g g e r equal 1 ret' " + \
    "--sendkey-after 'ddb{' --sendkeys 'c ret' --sendkey-after 'ddb.trigger: 0 -> 1' --sendkeys '" + fbcons_keys + "'"
fbcons_silent := "--reject 'bsd: booted' --reject 'ddb{' --reject 'login:' --reject 'Password:'"
fbcons_keys := "ret e c h o spc f b k b d shift-4 shift-9 shift-9 4 0 shift-equal 2 shift-0 shift-0 ret"
smoke-fbcons: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-amd64 efiboot-images-arm64
    @{{no_amd64}}test -x target/userland/amd64/host/bin/makefs -a -f target/userland/amd64/ramdisk-root/etc/fstab || \
        { echo "smoke-fbcons: no staged root; run just userland first"; exit 1; }
    @test -x target/userland/arm64/host/bin/makefs -a -f target/userland/arm64/ramdisk-root/etc/fstab || \
        { echo "smoke-fbcons: no staged root; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root tree --screen-console --gop 1280x800 --boot-flags -ds --until-seen \
        --expect 'entry point at 0x1000000' {{fbcons_silent}} {{fbcons_amd64}} \
        --screen-expect 'Stopped at' --screen-expect 'ddb{0}>' \
        --screen-expect 'efifb0 at mainbus0: 1280x800, 32bpp' \
        --screen-expect 'wskbd0 at pckbd0: console keyboard' \
        --screen-expect 'wsdisplay0 at efifb0 mux 1: console (std, vt100 emulation), using wskbd0' \
        --screen-expect 'wsdisplay0: screen 1-5 added (std, vt100 emulation)' \
        --screen-expect 'root on sd1a (454649424f4f5430.a) swap on sd1b dump on sd1b' \
        --screen-expect '(ttyC0)' --screen-expect 'ddb.trigger: 0 -> 1' --screen-expect 'fbkbd42'
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --root tree --screen-console --selftest wscons --gop 800x600 --until-seen \
        --expect 'entry point at 0x1000000' {{fbcons_silent}} \
        --screen-expect 'efifb0 at mainbus0: 800x600, 32bpp' \
        --screen-expect 'wsdisplay0 at efifb0 mux 1: console (std, vt100 emulation), using wskbd0' \
        --screen-expect 'cw=8 ch=16 cols=100 rows=37 on efifb0' --screen-expect '(ttyC0)' --screen-expect 'login:'
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root tree --selftest wscons --boot-manual --until-seen \
        --send-after 'boot> ' --send 'set tty fb0\n' --send-after 'boot> ' --send 'boot\n' \
        --expect 'switching console to fb0' --expect 'booting sd0a:/bsd' --reject 'bsd: booted' \
        --screen-expect 'root on sd1a (454649424f4f5430.a) swap on sd1b dump on sd1b' \
        --screen-expect 'simplefb0 at mainbus0: 800x600, 32bpp' \
        --screen-expect 'wsdisplay0 at simplefb0 mux 1: console (std, vt100 emulation)' \
        --screen-expect 'wsdisplay0: screen 1-5 added (std, vt100 emulation)' \
        --screen-expect 'selftest: wscons grid x=0 y=0 cw=8 ch=16 cols=100 rows=37 on simplefb0' \
        --screen-expect 'rc: multi-user'
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root tree --boot-manual --usb --until-seen \
        --send-after 'boot> ' --send 'set tty fb0\n' --send-after 'boot> ' --send 'boot -s\n' \
        --expect 'switching console to fb0' --expect 'booting sd0a:/bsd' --reject 'bsd: booted' \
        --screen-expect 'wskbd0 at ukbd0: console keyboard' \
        --screen-expect 'Enter pathname of shell or RETURN for sh:' \
        --sendkey-after 'Enter pathname of shell or RETURN for sh:' --sendkeys '{{fbcons_keys}}' \
        --screen-expect 'fbkbd42'

# N10.6.2: a PC without a display (`--no-vga`): the firmware has no screen, so efifb(4) has nothing to
# attach to, and the serial port is the console, as `set tty com0` says. What the kernel said is read
# back from dmesg(8) too, each line marked here. Without that line of boot.conf such a machine has no
# console: it comes up, and init(8) then waits for a /dev/console that it cannot open (ENXIO), as
# OpenBSD's, so there is no login for a recipe to see. Part of `smoke`.
noscreen_dmesg := 'dmesg | sed s/^/msg:/; echo noscreen-$((40+2))\n'
smoke-noscreen: (build-amd64 "--features qemu") efiboot-images-amd64
    @{{no_amd64}}test -x target/userland/amd64/host/bin/makefs -a -f target/userland/amd64/ramdisk-root/etc/fstab || \
        { echo "smoke-noscreen: no staged root; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root --no-vga --until-seen \
        {{disk_login}} --send-after '# ' --send '{{noscreen_dmesg}}' \
        --expect 'bsd: booted' --expect 'msg:mainbus0 at root' --expect 'msg:root on sd1a' --expect 'noscreen-42' \
        --reject 'efifb0 at' --reject 'wsdisplay0 at' --reject 'panic:'

# M13: vga(4) (vga0 at isa?, vga* at pci?, wsdisplay0 at vga? console 1), amd64 only: arm64
# GENERIC has no vga. QEMU's q35 brings its std VGA (PCI 1234:1111) by default, and OVMF has set
# it to a graphics mode for the GOP, so its legacy text memory at 0xb8000 reads back 0xffff and
# vga_common_probe fails at both buses: the VGA stays "not configured" and efifb0 takes the
# display, exactly as in an OpenBSD 8.0 snapshot's dmesg on the same machine (`just
# diff-openbsd`: '"Bochs VGA" rev 0x02 at pci0 dev 1 function 0 not configured', no vga line).
# The probe maps the legacy window, which Limine's direct map leaves out (bus_space.rs's
# isa_hole_mapped); a regression there panics this boot.
smoke-vga: (build-amd64 "--features qemu")
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-vga: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --expect-ramdisk --until-seen \
        --reject 'vga0 at' --reject 'vga1 at' --reject 'wsdisplay at vga' --reject 'unported: vga_post_init' \
        --expect 'vendor 0x1234 product 0x1111 (class display subclass VGA, rev 0x02) at pci0 dev 1 function 0 not configured' \
        --expect 'isa0 at mainbus0' --expect 'com0 at acpi0 COM1 addr 0x3f8/0x8 irq 4: ns16550a, 16 byte fifo' \
        --expect 'efifb0 at mainbus0: 2048x2048, 32bpp' --expect 'wsdisplay0 at efifb0 mux 1' \
        --expect 'wsdisplay0: screen 0-5 added (std, vt100 emulation)' --expect 'login:'

# M13: the keyboard half of wscons, both archs. Booted with the frame buffer (`--fb`) and
# M12's `qemu-xhci` with its `usb-kbd` (`--usb`): ukbd0 offers a wskbd child, `wskbd0 at
# ukbd0 mux 1` joins mux 1, the one wsdisplay0 reads, and connects to wsdisplay0 (the serial
# line stays the console, so the USB keyboard is not the console keyboard, as in OpenBSD).
# After login the shell opens /dev/ttyC0, screen 0's tty, prints a trigger and reads a line
# from it; QEMU's monitor then types `h`, `i` and Return on the USB keyboard (`--sendkey-after`,
# hwopts.rs): ukbd, hidkbd, wskbd_input, wskbd_translate (the US keymap of ukbdmap.rs),
# wsdisplay_kbdinput and the tty's line discipline bring "hi" to the reader, which echoes it
# on the serial line. Then dd(1) reads two events from /dev/wskbd0 (which takes the keyboard
# out of the mux into event mode, wsevent.c) while `a` is typed: a key down and a key up,
# 48 bytes. On amd64 (M16d) the PS/2 keyboard attaches first, wskbd0 at pckbd0, so the USB
# keyboard is wskbd1 (WSKBD below), as on OpenBSD 8.0 with the same devices (diff-openbsd
# probe). Part of `smoke`.
kbd_tty := 'exec 3</dev/ttyC0; echo kbd-ready-$((40+2)); read line <&3; echo "kbd-got-[$line]"\n'
kbd_ev := '(sleep 2; echo ev-ready-$((40+2))) & n=$(dd if=/dev/WSKBD bs=24 count=2 2>/dev/null | wc -c); echo ev-bytes-$((n))\n'
kbd_check := "--fb --usb --expect-ramdisk --until-seen " + \
    "--sendkey-after 'kbd-ready-42' --sendkeys 'h i ret' --sendkey-after 'ev-ready-42' --sendkeys 'a' " + \
    disk_login + " --send-after '# ' --send '" + kbd_tty + "' --send-after 'kbd-got-[hi]' --send '" + kbd_ev + "' " + \
    "--expect 'ukbd0 at uhidev0' --expect 'WSKBD at ukbd0 mux 1' " + \
    "--expect 'WSKBD: connecting to wsdisplay0' --expect 'kbd-got-[hi]' " + \
    "--expect 'WSKBD: disconnecting from wsdisplay0' --expect 'ev-bytes-48'"
smoke-kbd: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-kbd: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree {{replace(replace(kbd_check, "WSKBD", "wskbd1"), "--expect-ramdisk", "--expect-root")}} \
        --expect 'wskbd0 at pckbd0 mux 1' --expect 'wsdisplay0 at efifb0 mux 1'
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree {{replace(replace(kbd_check, "WSKBD", "wskbd0"), "--expect-ramdisk", "--expect-root")}} \
        --expect 'wsdisplay0 at simplefb0 mux 1' {{xhci_arm64}}

# M16d: pckbc(4), pckbd(4) and pms(4), amd64 only (arm64's GENERIC has no pckbc). q35 always has the
# i8042: pckbc0 attaches at isa0 (as on OpenBSD 8.0, which has `pckbc* at acpi?` too but takes
# the isa line on q35), pckbd0 on its keyboard slot answers the reset, gets XT translation from
# the controller and offers wskbd0 on mux 1. Without `--usb` QEMU's `sendkey` goes to the PS/2
# keyboard. `smoke-pckbc` needs no display: after login dd(1) reads two events from
# /dev/wskbd0 while `a` is typed. pms0 on the aux slot finds QEMU's PS/2 mouse an IntelliMouse
# and offers wsmouse0 on mux 0; dd(1) reads two events from /dev/wsmouse0 while QEMU's monitor
# moves it (`mouse_move 5 3`: the PS/2 mouse is the machine's only one, #2 in `info mice`).
# `smoke-pckbc-tty`: wskbd0 connects to wsdisplay0 and the shell reads a line from /dev/ttyC0
# while `h`, `i` and Return are typed (pckbcintr, pckbd_input, wskbd_input and the US layout of
# wskbdmap_mfii.rs bring "hi" to the reader), then an open of /dev/wskbd0 disconnects it. The lines are the ones OpenBSD 8.0 prints on the same machine
# (diff-openbsd probe, M16d). Each also opens and closes /dev/wskbd0 a hundred times while keys
# are typed: the open asks the keyboard to go on and waits for its answer, whichever processor
# has the shell and whichever has the keyboard's interrupt, so not one open may fail. Typed keys
# may be on their way when the opens are over, so the shell then reads events until F12 went down and
# up (its code, 88, is an X; the code is in the event's second word), which is typed after all of
# them and once the shell listens. The next step opens the device before `a` is typed. Both are part
# of `smoke`.
pckbc_opens := 'echo opens-go-$((40+2)); i=0; f=0; while [ $i -lt 100 ]; do sleep 0.05 </dev/wskbd0 || f=$((f+1)); i=$((i+1)); done; echo opens-failed-$f-of-$i\n'
pckbc_keys := "--sendkey-after 'opens-go-42' " + \
    "--sendkeys 'a shift-b c d shift-e f g shift-h i j shift-k l m shift-n o p shift-q r s t' " + \
    "--expect 'opens-failed-0-of-100' --reject 'pckbd_enable: command error' "
pckbc_last := 'n=0; exec 4</dev/wskbd0; echo last-ready-$((40+2)); while [ $n -lt 2 ]; do dd bs=24 count=1 <&4 2>/dev/null | dd bs=1 count=8 2>/dev/null | grep -q X && n=$((n+1)); done; exec 4<&-; echo last-key-$((40+2))\n'
pckbc_ev := 'exec 4</dev/wskbd0; echo ev-ready-$((40+2)); n=$(dd bs=24 count=2 <&4 2>/dev/null | wc -c); exec 4<&-; echo ev-bytes-$((n))\n'
pckbc_mouse := '(sleep 2; echo pms-ready-$((40+2))) & n=$(dd if=/dev/wsmouse0 bs=24 count=2 2>/dev/null | wc -c); echo mouse-bytes-$((n))\n'
pckbc_devs := "--expect 'pckbc0 at isa0 port 0x60/5 irq 1 irq 12' --expect 'pckbd0 at pckbc0 (kbd slot)' " + \
    "--expect 'wskbd0 at pckbd0 mux 1' --expect 'pms0 at pckbc0 (aux slot)' " + \
    "--expect 'wsmouse0 at pms0 mux 0' "
pckbc_events := "--until-seen " + pckbc_keys + "--sendkey-after 'last-ready-42' --sendkeys 'f12' " + \
    "--sendkey-after 'ev-ready-42' --sendkeys 'a' " + \
    disk_login + " --send-after '# ' --send '" + pckbc_opens + "' " + \
    "--send-after 'opens-failed-0-of-100' --send '" + pckbc_last + "' " + \
    "--send-after 'last-key-42' --send '" + pckbc_ev + "' " + \
    "--send-after 'ev-bytes-48' --send '" + pckbc_mouse + "' " + \
    "--monitor-after 'pms-ready-42' --monitor 'mouse_move 5 3' " + pckbc_devs + \
    "--expect 'ev-bytes-48' --expect 'mouse-bytes-48'"
pckbc_tty := "--until-seen --sendkey-after 'kbd-ready-42' --sendkeys 'h i ret' " + pckbc_keys + \
    "--sendkey-after 'last-ready-42' --sendkeys 'f12' " + \
    "--sendkey-after 'ev-ready-42' --sendkeys 'a' " + \
    disk_login + " --send-after '# ' --send '" + kbd_tty + "' " + \
    "--send-after 'kbd-got-[hi]' --send '" + pckbc_opens + "' " + \
    "--send-after 'opens-failed-0-of-100' --send '" + pckbc_last + "' " + \
    "--send-after 'last-key-42' --send '" + pckbc_ev + "' " + \
    pckbc_devs + "--expect 'wskbd0: connecting to wsdisplay0' " + \
    "--expect 'kbd-got-[hi]' --expect 'wskbd0: disconnecting from wsdisplay0' --expect 'ev-bytes-48'"
smoke-pckbc: (build-amd64 "--features qemu") efiboot-images-amd64
    @{{no_amd64}}test -x target/userland/amd64/host/bin/makefs -a -f target/userland/amd64/ramdisk-root/etc/fstab || \
        { echo "smoke-pckbc: no staged root; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root {{pckbc_events}}

smoke-pckbc-tty: (build-amd64 "--features qemu") efiboot-images-amd64
    @{{no_amd64}}test -x target/userland/amd64/host/bin/makefs -a -f target/userland/amd64/ramdisk-root/etc/fstab || \
        { echo "smoke-pckbc-tty: no staged root; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree --expect-root {{pckbc_tty}}

# M16b: USB pointers, both archs. QEMU's `usb-mouse`, `usb-tablet` and `usb-wacom-tablet` on a
# `qemu-xhci` (`--usb-mouse --usb-tablet --usb-wacom-tablet`, devices.rs): uhidev(4) takes each,
# ums(4) attaches to all three (`uwacom(4)` matches only the four Wacom products of its table,
# not QEMU's PenPartner, product 0x0000) and offers a wsmouse child on mux 0. After login the
# shell reads two events (dd(1), 24 bytes each) from the three USB pointers' wsmouse at once, and
# QEMU's monitor (`--monitor-after`, hwopts.rs) injects the pointer events: `mouse_set N` picks
# the device `info mice` numbers N, `mouse_move` moves the relative usb-mouse (a delta and the
# sync event), `mouse_button` presses and releases the tablet's button (QEMU's monitor cannot
# move an absolute device: the button is the event; the report becomes a button down and a
# sync event). The PenPartner sends its reports without the report ID byte its descriptor
# declares (QEMU's HID mode), so the first byte (the buttons) selects the report ID: with the
# left button down it is 1, ums2's, and the move that follows makes it a report of three
# bytes. ums2's wsmouse gets its two events from those. The monitor's numbering follows the
# machine: on amd64 the PS/2 mouse is #2 and the HID ones #3, #4 and #5; arm64 has #1, #2
# and #3. The PenPartner's other report IDs (2, 3 and 99, vendor collections) are left to
# uhid(4), which attaches to each (`uhid0` to `uhid2`).
mouse_dd := 'for i in MICELIST; do (n=$(dd if=/dev/wsmouse$i bs=24 count=2 2>/dev/null | wc -c); echo mouse$i-bytes-$((n))) & done; sleep 2; echo mouse-ready-$((40+2))\n'
mouse_check := "--usb-mouse --usb-tablet --usb-wacom-tablet --expect-ramdisk --until-seen " + \
    disk_login + " --send-after '# ' --send '" + mouse_dd + "' " + \
    "--monitor-after 'mouse-ready-42' --monitor 'info mice' " + \
    "--monitor-after 'mouse-ready-42' --monitor 'mouse_set MOUSE' --monitor-after 'mouse-ready-42' --monitor 'mouse_move 5 3' " + \
    "--monitor-after 'mouse-ready-42' --monitor 'mouse_set TABLET' --monitor-after 'mouse-ready-42' --monitor 'mouse_button 1' --monitor-after 'mouse-ready-42' --monitor 'mouse_button 0' " + \
    "--monitor-after 'mouse-ready-42' --monitor 'mouse_set WACOM' --monitor-after 'mouse-ready-42' --monitor 'mouse_button 1' --monitor-after 'mouse-ready-42' --monitor 'mouse_move 5 3' --monitor-after 'mouse-ready-42' --monitor 'mouse_button 0' " + \
    "--expect 'ums0 at uhidev0: 5 buttons, Z dir' --expect 'wsmouseWSMN0 at ums0 mux 0' " + \
    "--expect 'ums1 at uhidev1: 5 buttons, Z dir' --expect 'wsmouseWSMN1 at ums1 mux 0' " + \
    "--expect 'ums2 at uhidev2 reportid 1: 3 buttons, Z dir' --expect 'wsmouseWSMN2 at ums2 mux 0' " + \
    "--expect 'uhid0 at uhidev2 reportid 2: input=7, output=0, feature=1' " + \
    "--expect 'uhid1 at uhidev2 reportid 3: input=0, output=0, feature=1' " + \
    "--expect 'uhid2 at uhidev2 reportid 99: input=7, output=0, feature=0' " + \
    "--expect 'mouseWSMN0-bytes-48' --expect 'mouseWSMN1-bytes-48' --expect 'mouseWSMN2-bytes-48'"
# N8.0b2: then, once the per-unit reads are over (`wait`), one read of the mux, /dev/wsmouse
# (wsmux(4) 0, which holds every mouse), with a second move of the USB mouse (`mux-bytes-24`).
mouse_mux := "--send-after '# ' --send 'wait; (n=$(dd if=/dev/wsmouse bs=24 count=1 2>/dev/null | wc -c); echo mux-bytes-$((n))) & sleep 2; echo mux-ready-$((41+2))\\n' " + \
    "--monitor-after 'mux-ready-43' --monitor 'mouse_set MOUSE' --monitor-after 'mux-ready-43' --monitor 'mouse_move 7 4' " + \
    "--expect 'mux-bytes-24'"
# The units: on amd64 (M16d) pms0 takes wsmouse0, so the USB pointers are wsmouse1 to 3, as on
# OpenBSD 8.0 with the same devices (diff-openbsd probe E); arm64 has no PS/2 mouse.
mouse_amd64 := replace(replace(replace(replace(replace(replace(replace(mouse_check, "MOUSE", "3"), "TABLET", "4"), "WACOM", "5"), "MICELIST", "1 2 3"), "WSMN0", "1"), "WSMN1", "2"), "WSMN2", "3")
mouse_arm64 := replace(replace(replace(replace(replace(replace(replace(mouse_check, "MOUSE", "1"), "TABLET", "2"), "WACOM", "3"), "MICELIST", "0 1 2"), "WSMN0", "0"), "WSMN1", "1"), "WSMN2", "2")
smoke-mouse: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-mouse: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree {{replace(mouse_amd64, "--expect-ramdisk", "--expect-root")}} {{replace(mouse_mux, "MOUSE", "3")}} \
        {{xhci_amd64}} --expect 'wsmouse0 at pms0 mux 0'
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree {{replace(mouse_arm64, "--expect-ramdisk", "--expect-root")}} {{replace(mouse_mux, "MOUSE", "1")}} \
        {{xhci_arm64}}

# M16b: ugen(4), both archs. QEMU's `usb-ccid` smart card reader (`--usb-ccid`, devices.rs) on a
# `qemu-xhci`: no driver takes a CCID interface (class 0x0b), so usbd_probe_and_attach offers the
# device to the generic fallback and ugen0 attaches. After login `usbdevs -v` (usbdevs(8), over
# /dev/usb0's USB_DEVICEINFO) lists the reader with `driver: ugen0`; reading /dev/ugen0.00 (the
# control endpoint) fails with ENODEV, as ugen_do_read says; and a CCID PC_to_RDR_GetSlotStatus
# message (10 bytes: type 0x65, zeros) written to the bulk-out endpoint (/dev/ugen0.03) brings
# the RDR_to_PC_SlotStatus (10 bytes) back from the bulk-in one (/dev/ugen0.02): ugenopen,
# ugen_do_write, ugen_do_read, the synchronous bulk transfers (dd reads exactly 10 bytes: a
# shorter transfer than asked is an error without USB_SET_SHORT_XFER, as in the C). The `ugen_clear_iface_eps:
# clear endpoints failed!` lines are QEMU stalling CLEAR_FEATURE(ENDPOINT_HALT) on the CCID
# interface, which ugenopen sends before it opens a pipe (the C prints them too). Part of `smoke`.
ugen_session := 'usbdevs -v; dd if=/dev/ugen0.00 count=1 2>&1; echo -n "\\0145\\0\\0\\0\\0\\0\\0\\0\\0\\0" > /dev/ugen0.03; n=$(dd if=/dev/ugen0.02 bs=10 count=1 2>/dev/null | wc -c); echo ccid-$((n)); echo ugen-$((40+2))\n'
ugen_check := "--usb-ccid --expect-ramdisk --until-seen " + disk_login + " --send-after '# ' --send '" + ugen_session + "' " + \
    "--expect 'ugen0 at uhub0 port 5 \"QEMU QEMU USB CCID\" rev 1.10/0.00 addr 2' " + \
    "--expect 'addr 02: 08e6:4433 QEMU, QEMU USB CCID' --expect 'driver: ugen0' " + \
    "--expect 'dd: /dev/ugen0.00: Operation not supported by device' --expect 'ccid-10' --expect 'ugen-42'"
# N7.10a.0 (U115): `usbdevs -v`'s controller line and root hub entry on a `qemu-xhci`, pinned
# from arm64's boot as usbdevs(8) prints them (its indented lines from after their leading tab
# and space); amd64's since N10.5.4, the same.
usbdevs_root := "--expect 'Controller /dev/usb0:' " + \
    "--expect 'addr 01: 1b36:0000 vendor 0x1b36, xHCI root hub' " + \
    "--expect 'super speed, self powered, config 1, rev 1.00' --expect 'driver: uhub0'"
smoke-ugen: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-ugen: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree {{replace(ugen_check, "--expect-ramdisk", "--expect-root")}} \
        {{xhci_amd64}} {{usbdevs_root}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree {{replace(ugen_check, "--expect-ramdisk", "--expect-root")}} \
        {{xhci_arm64}} {{usbdevs_root}}

# M16b: cdce(4), both archs. QEMU's `usb-net` (`--usb-net`, devices.rs) on a `qemu-xhci`, as the
# user network's NIC in vio0's place. It offers two configurations, RNDIS first and CDC Ethernet
# second; usbd_probe_and_attach tries each configuration in turn (nothing takes the RNDIS one:
# urndis(4) is not in this tree), and cdce0 attaches to the second, with the address the
# Ethernet descriptor's string gives. After login ifconfig(8) gives cdce0 10.0.2.15/24 (the
# kernel's self-test configures vio0 only), brings it up (SIOCSIFADDR runs cdce_init: the
# interrupt pipe, the bulk pipes, the receive transfer) and ping(8) gets the gateway's reply
# through cdce_start/cdce_txeof and cdce_rxeof. Part of `smoke`.
cdce_session := "--send-after '# ' --send 'ifconfig cdce0 inet 10.0.2.15 netmask 255.255.255.0 up && ifconfig cdce0\\n' " + \
    "--send-after '# ' --send 'ping -c 1 10.0.2.2\\n'"
cdce_check := "--usb-net --expect-ramdisk --until-seen " + disk_login + " " + cdce_session + " " + \
    "--expect 'cdce0 at uhub0 port 5 configuration 1 interface 0 \"QEMU RNDIS/QEMU USB Network Device\" rev 2.00/0.00 addr 2' " + \
    "--expect 'cdce0: address 52:54:00:12:34:56' --expect 'cdce0: flags=' " + \
    "--expect 'inet 10.0.2.15 netmask 0xffffff00' " + em_ping
smoke-cdce: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-cdce: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree {{replace(cdce_check, "--expect-ramdisk", "--expect-root")}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree {{replace(cdce_check, "--expect-ramdisk", "--expect-root")}}

# M16b: uftdi(4) and ucom(4), both archs. QEMU's `usb-serial` (`--usb-serial`, devices.rs), an
# FTDI FT232 (bcdDevice 0x0400: the 8U232AM family) at full speed on a `qemu-xhci`, whose
# chardev is a file: what the guest writes goes to the file, and what it reads comes from a
# line the harness writes to the chardev's socket (`--usb-serial-send`). uftdi0 attaches to the device
# in configuration 1 and ucom0 to it. After login the session opens /dev/cuaU0 (the call-out
# node: it needs no carrier) on a descriptor it keeps, which brings the ucom pipes up
# (ucom_do_open, uftdi_open: reset, 9600 baud, RTS/CTS), writes a line to it (ucomstart,
# uftdi_write, the bulk-out transfer) and reads one back (ucomreadcb, uftdi_read, the line
# discipline), and `--expect-usb-serial` checks that the written line reached the host file.
# Part of `smoke`.
ucom_session := 'exec 3<>/dev/cuaU0; echo m16b-guest-to-host-$((40+2)) >&3; echo ucom-ready-$((40+2)); read -r l <&3; echo ucom-got-$l; echo ucom-$((40+2))\n'
ucom_check := "--usb-serial usb-serial.txt --usb-serial-send-after 'ucom-ready-42' --usb-serial-send 'host-to-guest\\n' --expect-usb-serial 'm16b-guest-to-host-42' " + \
    "--expect-ramdisk --until-seen " + disk_login + " --send-after '# ' --send '" + ucom_session + "' " + \
    "--expect 'uftdi0 at uhub0 port 5 configuration 1 interface 0 \"QEMU QEMU USB SERIAL\" rev 2.00/4.00 addr 2' --expect 'ucom0 at uftdi0 portno 1: usb0.0.00005.0' " + \
    "--expect 'ucom-got-host-to-guest' --expect 'ucom-42'"
smoke-ucom: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-ucom: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree {{replace(ucom_check, "--expect-ramdisk", "--expect-root")}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree {{replace(ucom_check, "--expect-ramdisk", "--expect-root")}}

# M16b: uaudio(4). QEMU's `usb-audio` (a UAC 1.0 full-speed speaker: a USB-streaming input
# terminal, a feature unit with mute and volume, a speaker; 16-bit stereo at 48 kHz on an
# isochronous OUT endpoint) on the qemu-xhci bus (`--audio usb`, devices.rs) attaches as
# uaudio0, which parses its descriptors into the `outputs.dac` controls, and audio0 attaches
# below it. Then `smoke-audio`'s session: audioctl(8) and mixerctl(8) on /dev/audioctl0 and
# aucat(1) playing /root/tone.wav through /dev/audio0, over xhci(4)'s isochronous transfers,
# with `--expect-tone` checking QEMU's `wav` file holds the tone. Both archs. Part of `smoke`.
smoke-uaudio: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-uaudio: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree {{replace(uaudio_check, "--expect-ramdisk", "--expect-root")}}
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree {{replace(uaudio_check, "--expect-ramdisk", "--expect-root")}}

# `smoke-uaudio`'s expectations, the same on both archs.
uaudio_check := "--expect-ramdisk --until-seen --audio usb --expect-tone " + audio_play + " " + \
    "--expect 'uaudio0 at uhub0 port 5 configuration 1 interface 1 \"QEMU QEMU USB Audio\" rev 1.00/0.00 addr 2' " + \
    "--expect 'uaudio0: class v1, full-speed, sync, channels: 2 play, 0 rec, 3 ctls' " + \
    "--expect 'audio0 at uaudio0' --expect 'name=USB Audio' " + \
    "--expect 'outputs.dac=240,240' --expect 'outputs.dac_mute=off'"
# M16e: UKC (`boot -c`, kern/subr_userconf.c), both archs. The kernel boots with `-c`
# (RB_CONFIG), so cpu_startup stops at the `UKC>` prompt before autoconfiguration; the session
# finds vio(4)'s cfdata entry, disables it and quits. It starts with an empty line, as
# smoke-ddb does: QEMU's PL011 with its FIFO off (pluartcnattach, as in C) takes a whole burst
# of input into its one-byte holding register before the first poll, so the first line sent
# reads back as its last byte repeated. The boot goes on to `login:` without
# vio0 (its attach line never appears, `--reject`), and `ifconfig vio0` after logging in
# finds no such interface. Part of `smoke`.
ukc_check := "--boot-flags -c --expect-root --until-seen " + \
    "--send-after 'UKC> ' --send '\\n' " + \
    "--send-after 'UKC> ' --send 'find vio\\n' --send-after 'UKC> ' --send 'disable vio\\n' " + \
    "--send-after 'UKC> ' --send 'quit\\n' " + disk_login + " " + \
    "--send-after '# ' --send 'ifconfig vio0 || echo ukc-$((40+2))\\n' " + \
    "--expect 'User Kernel Config' --expect 'vio* disabled' --expect 'Continuing...' " + \
    "--expect 'rc: multi-user' --expect 'ukc-42' --reject 'vio0 at virtio'"

smoke-ukc: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-ukc: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree {{ukc_check}} \
        --expect '  4 vio* at virtio* flags 0x0'
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree {{ukc_check}} \
        --expect '  4 vio* at virtio*|virtio* flags 0x0'

# M16e: ppb(4), both archs. `--pci-bridges` (hwopts.rs) puts a virtio-blk disk behind a PCI
# Express root port (`pcie-root-port`, QEMU's 1b36:000c) and another in slot 1 of a
# conventional `pci-bridge` (1b36:0001), both on the root bus; the firmware numbers their
# secondary buses. ppb0 and ppb1 attach with `pci1` and `pci2` behind them (the root port has
# a slot, so its hot-plug interrupt is established: INTx on amd64, where QEMU's root port has
# MSI-X but no MSI; `irq` on arm64's pciecam), and vioblk(4) attaches on each. The session
# labels both disks, makes a file system on each, writes a file and reads it back from a
# read-only mount. The disks are sd1 and sd2 on amd64 (sd0 is the persistent disk at pci0)
# and sd2 and sd3 on arm64 (the virtio-mmio disks come first). Part of `smoke`.
ppb_io_head := "--pci-bridges --expect-ramdisk --until-seen " + disk_login + " " + \
    "--send-after '# ' --send 'for d in "
ppb_io_tail := "; do fdisk -iy -f /dev/r${d}c $d >/dev/null && disklabel -w -A $d && " + \
    "newfs ${d}a >/dev/null 2>&1 && mount /dev/${d}a /mnt && echo ppb-$d-$((40+2)) >/mnt/f && " + \
    "umount /mnt && mount -r /dev/${d}a /mnt && cat /mnt/f && umount /mnt; done\\n' " + \
    "--expect 'pci1 at ppb0 bus 1' --expect 'pci2 at ppb1 bus 2' " + \
    "--reject 'not configured by system firmware'"

smoke-ppb: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-ppb: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree \
        {{replace(ppb_io_head, "--expect-ramdisk", "--expect-root")}}sd1 sd2{{ppb_io_tail}} \
        --expect 'ppb0 at pci0 dev 4 function 0 vendor 0x1b36 product 0x000c rev 0x00: apic 0 int 20' \
        --expect 'virtio2 at pci1 dev 0 function 0 vendor 0x1af4 product 0x1042 rev 0x01' \
        --expect 'ppb1 at pci0 dev 5 function 0 vendor 0x1b36 product 0x0001 rev 0x00' \
        --expect 'virtio3 at pci2 dev 1 function 0 vendor 0x1af4 product 0x1001 rev 0x00' \
        --expect 'sd1 at scsibus1 targ 0 lun 0' --expect 'sd2 at scsibus2 targ 0 lun 0' \
        --expect 'ppb-sd1-42' --expect 'ppb-sd2-42'
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree \
        {{replace(ppb_io_head, "--expect-ramdisk", "--expect-root")}}sd2 sd3{{ppb_io_tail}} \
        --expect 'ppb0 at pci0 dev 1 function 0 vendor 0x1b36 product 0x000c rev 0x00: irq' \
        --expect 'virtio32 at pci1 dev 0 function 0 vendor 0x1af4 product 0x1042 rev 0x01' \
        --expect 'ppb1 at pci0 dev 2 function 0 vendor 0x1b36 product 0x0001 rev 0x00' \
        --expect 'virtio33 at pci2 dev 1 function 0 vendor 0x1af4 product 0x1001 rev 0x00' \
        --expect 'sd2 at scsibus2 targ 0 lun 0' --expect 'sd3 at scsibus3 targ 0 lun 0' \
        --expect 'ppb-sd2-42' --expect 'ppb-sd3-42'

# M16e: acpidmar(4), amd64 only (GENERIC has `acpidmar0 at acpi? disable`, arm64 none). The
# kernel boots with `-c`, and at `UKC> ` acpidmar is enabled the OpenBSD way (`enable
# acpidmar`, `quit`). QEMU's q35 then has a DMA remapping unit (`--iommu`, hwopts.rs): first
# intel-iommu (VT-d: acpidmar0 takes the DMAR table, maps its DRHD, pre-creates a domain for
# each device of its scope, maps the ISA bridge's first 16 MB 1:1 and turns translation on at
# the first DMA load), then amd-iommu with dma-remap=on (AMD-Vi: the IVRS table, the unit's own
# PCI MSI, the shared device table). The root is the NVMe disk of `smoke-nvme`, made afresh
# for each run; every PCI device, the NVMe controller and the virtio devices (iommu_platform)
# included, does its DMA through I/O virtual addresses the IOMMU translates, so the mount, a
# file written and read back and 8 MB through the file system prove the remapping. Part of
# `smoke`.
dmar_check := "--ramdisk none --expect-ramdisk --nvme nvme-amd64.img " + \
    "--cmdline 'bootduid=" + nvme_duid + " -c' --until-seen " + \
    "--send-after 'UKC> ' --send 'enable acpidmar\\n' --send-after 'UKC> ' --send 'quit\\n' " + \
    disk_login + " " + \
    "--send-after '# ' --send 'mount\\n' " + \
    "--send-after '# ' --send 'echo dmar-$((40+2)) >/dmar.txt && cat /dmar.txt\\n' " + \
    "--send-after '# ' --send 'dd if=/dev/zero of=/big bs=64k count=128 && dd if=/big of=/dev/null bs=64k && rm /big\\n' " + \
    "--expect 'User Kernel Config' --expect 'acpidmar0 enabled' --expect 'Continuing...' " + \
    "--expect 'dmar: 0000:00:1f.0 mapping ISA' " + \
    "--expect 'nvme0: QEMU NVMe Ctrl, firmware ' " + \
    "--expect 'root on sd0a (" + nvme_duid + ".a) swap on sd0b dump on sd0b' " + \
    "--expect 'rc: multi-user' --expect '/dev/sd0a on / type ffs (local)' " + \
    "--expect 'dmar-42' --expect '8388608 bytes transferred' " + \
    "--reject 'IOMMU Error' --reject 'iommu init failed' --reject 'no domain' " + \
    "--reject 'mount -uw / failed'"

smoke-dmar: (build-amd64 "--features qemu") build-init-amd64
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-dmar: no ramdisk image; run just userland first"; exit 1; }
    {{no_amd64}}{{xtask}} nvme-root --arch amd64 --duid {{nvme_duid}}
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --iommu intel {{dmar_check}} \
        --expect 'acpidmar0 at acpi0: hardware width: 48, intr_remap:1 x2apic_opt_out:0' \
        --expect 'DRHD: segment:0000 base:00000000fed90000 flags:00' \
        --expect '0000:00:03.0 iommu:1 did:fffc' --expect '  map: 0000:00:1f.0 iommu:1 did:fffa' \
        --expect 'nvme0 at pci0 dev 3 function 0 vendor 0x1b36 product 0x0010 rev 0x02: msix, NVMe 1.4'
    {{no_amd64}}{{xtask}} nvme-root --arch amd64 --duid {{nvme_duid}}
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --iommu amd {{dmar_check}} \
        --expect 'acpidmar0 at acpi0: AMD iommu1 at 0xfed80000' --expect 'amd iommu intr: 0x' \
        --expect 'vendor 0x1022 product 0x1419 (class system subclass IOMMU, rev 0x00) at pci0 dev 2 function 0 not configured' \
        --expect 'nvme0 at pci0 dev 4 function 0 vendor 0x1b36 product 0x0010 rev 0x02: msix, NVMe 1.4'

# M16e: the iic(4) bus and its scan, amd64 only (arm64's GENERIC has no SMBus controller). Two
# runs. On q35, ichiic(4) matches the ICH9 SMBus (00:1f.3), whose host controller EDK2 leaves
# disabled (a BIOS enables it): the attach prints `SMBus disabled` and stops, as the C does and
# as OpenBSD 8.0 does on the same machine (`cargo xtask diff-openbsd probe`: 'ichiic0 at pci0
# dev 31 function 3 "Intel 82801I SMBus" rev 0x02: SMBus disabled'), so no iic0 there. On
# `--machine pc` (hwopts.rs; i440fx, the boot image on an ich9-ahci), piixpm(4) attaches to the
# PIIX4 power management function (00:01.3), interrupt 9 (the SCI), and iic0 below it, whose
# scan gets an acknowledgement from the eight SPD EEPROMs QEMU puts on the SMBus (0x50 to
# 0x57); QEMU's are blank (register 2, the memory type, reads 0), so iic_probe_eeprom names
# none and, as in OpenBSD, nothing is printed for them; nothing else answers. A timeout or a
# failed abort of a transfer would print a line (`exec: op`, `abort failed`) and fails the run.
# Part of `smoke`.
smoke-iic: (build-amd64 "--features qemu")
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-iic: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --expect-ramdisk --until-seen \
        {{disk_login}} --send-after '# ' --send 'echo iic-$((40+2))\n' \
        --reject 'iic0 at ichiic0' \
        --expect 'ichiic0 at pci0 dev 31 function 3 vendor 0x8086 product 0x2930 rev 0x02: SMBus disabled' \
        --expect 'iic-42'
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --machine pc --kernel target/{{amd64}}/debug/bsd --expect-ramdisk --until-seen \
        {{disk_login}} --send-after '# ' --send 'echo iic-$((40+2))\n' \
        --reject 'SMBus disabled' --reject 'abort failed' --reject ': exec: op' \
        --expect 'piixpm0 at pci0 dev 1 function 3 vendor 0x8086 product 0x7113 rev 0x03: apic 0 int 9' \
        --expect 'iic0 at piixpm0' --expect 'iic-42'

# M16e: ipmi(4), amd64 (aarch64 QEMU has no IPMI device). `--ipmi` (hwopts.rs) adds QEMU's
# simulated BMC behind a KCS interface (`isa-ipmi-kcs`), which QEMU's DSDT describes as an
# `IPI0001` device and its SMBIOS as an IPMI device information record (type 38). GENERIC has
# `ipmi0 at acpi? disable` and `ipmi0 at mainbus? disable`, so the kernel boots with `-c` and
# UKC enables both, as an OpenBSD user would. The run checks that EmiBSD does what OpenBSD 8.0
# does on the same machine (`cargo xtask diff-openbsd --ipmi --ukc 'enable ipmi' probe`):
# ipmi0 attaches at acpi0 (bios0's acpi0 comes before mainbus's ipmi probe) at `_CRS`'s
# `_MAX`, 0xca3, where QEMU's range `IO(Decode16, 0xca2, 0xca3, 1, 2)` puts the data
# register, so every command fails and the sensor thread gives up ("no SDRs IPMI disabled":
# no hw.sensors.ipmi0); mainbus's probe finds the SMBIOS record (bios.c, which also sets
# hw.vendor and hw.product), but the one ipmi0 is taken ("ipmi at mainbus0 not configured"). `kern.watchdog.period=30` is still accepted
# (ipmi_watchdog's commands fail, it says "watchdog enabled"), as there. The KCS, SDR and
# watchdog logic itself is checked by ipmi.rs's host tests on a simulated BMC. Part of `smoke`.
ipmi_check := "--ipmi --cmdline '-c' --expect-ramdisk --until-seen " + \
    "--send-after 'UKC> ' --send '\\n' " + \
    "--send-after 'UKC> ' --send 'enable ipmi\\n' --send-after 'UKC> ' --send 'quit\\n' " + \
    disk_login + " --send-after '# ' --send 'sysctl hw.vendor hw.product; sysctl hw.sensors.ipmi0; " + \
    "sysctl kern.watchdog.period=30 && sysctl kern.watchdog && echo ipmi-$((40+2))\\n' " + \
    "--expect 'ipmi0 enabled' " + \
    "--expect 'ipmi0 at acpi0: version 2.0 interface KCS iobase 0xca3/2 spacing 1' " + \
    "--expect 'ipmi at mainbus0 not configured' " + \
    "--expect 'hw.vendor=QEMU' --expect 'hw.product=Standard PC (Q35 + ICH9, 2009)' " + \
    "--expect 'ipmi0: get header fails' --expect 'ipmi0: no SDRs IPMI disabled' " + \
    "--expect 'sysctl: hw.sensors.ipmi0: sensor device not found: ipmi0' " + \
    "--expect 'ipmi0: watchdog enabled' --expect 'kern.watchdog.period: 0 -> 30' " + \
    "--expect 'kern.watchdog.period=30' --expect 'ipmi-42' " + \
    "--reject 'hw.sensors.ipmi0.temp0'"

smoke-ipmi: (build-amd64 "--features qemu")
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-ipmi: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd {{ipmi_check}}

# M16e: tpm(4), amd64 only (arm64's GENERIC has no tpm). `--tpm tis|crb` (hwopts.rs) starts a
# swtpm of the run's own (docs/SETUP.md) and puts QEMU's tpm-tis, then tpm-crb, on q35 with it
# as the backend: a MSFT0101 device at 0xfed40000 and a TPM2 table naming the interface. tpm0
# attaches through the TIS FIFO, then through the Command Response Buffer (the C never reads
# TPM_ID there, hence device 0). `selftest=tpm` (dev/acpi/tpm.rs) then sends TPM2_SelfTest
# through the driver's own write and read functions, the path tpm_suspend uses, and prints the
# response header: rc 0x0 comes from swtpm (QEMU answers TPM_RC_FAILURE when its backend fails).
# swtpm is stopped after each run (`pgrep swtpm` finds none). Part of `smoke`.
tpm_check := "--cmdline 'selftest=tpm' --expect-ramdisk --until-seen " + \
    "--expect 'selftest: tpm: tpm0: TPM2_SelfTest answered 10 bytes, rc 0x0' " + \
    "--reject 'TPM2_SelfTest failed' --reject 'tpm0: command failed' --reject 'not enabled'"

smoke-tpm: (build-amd64 "--features qemu") build-init-amd64
    @{{no_amd64}}test -f target/userland/amd64/ramdisk.ffs || \
        { echo "smoke-tpm: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --tpm tis {{tpm_check}} \
        --expect 'tpm0 at acpi0 TPM_ 2.0 (TIS) addr 0xfed40000/0x5000, device 0x00011014 rev 0x1'
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --tpm crb {{tpm_check}} \
        --expect 'tpm0 at acpi0 TPM_ 2.0 (CRB) addr 0xfed40000/0x1000, device 0x00000000 rev 0x0'

# M16d: viornd(4) and viomb(4), both archs: QEMU's virtio entropy device and memory balloon
# (`--virtio-rng --balloon`, hwopts.rs; virtio-*-pci on amd64, virtio-mmio on arm64, found
# there before the disks, so the virtioN numbers differ per arch). viornd asks for 16 bytes one
# tick after its attach and gets one interrupt (as OpenBSD 8.0: `irq69/viornd0:1 1` on amd64;
# the next request is 15 << 5 s away); its words go to enqueue_randomness, rnd(4)'s entropy
# input ring (kernel::dev::rnd; OpenBSD shows no count of them to userland); the shell reads 8 KB of
# /dev/random (rnd(4)'s randomread, past 2048 bytes from a ChaCha20 context of its own). The
# balloon is driven from QEMU's monitor (`--monitor-after`): `balloon 384` of the smokes'
# 512 MB, then `balloon 512`; ten seconds after each,
# hw.sensors.viomb0 shows what OpenBSD 8.0 shows on the same machine (the C's sensors lag the
# last 1 MB request: 128 MB desired, 127 MB current; then 0 and 1 MB), and `vmstat -s`'s
# pages free drop by the 32768 pages the balloon took and come back. The drop is measured
# within one request (256 pages, 1 MB) of 32768: at least 32512, as the deflate step's
# 32512, and below 33024, so a balloon that takes too much (a request sent twice, the C's
# race viomb's U29 guards against) fails too. The free count moves by more than the balloon
# in ten seconds (the pool GC, the shell's first exec of sleep(1)): on EmiBSD f0-f1 ran
# 32772..32884 over about 100 boots, and OpenBSD 8.0 on the same machine (diff-openbsd probe,
# `balloon 896` of 1 GB, the same 32768 pages) gave 32748..32780, so the old `-ge 32768`
# failed 3 of 4 on OpenBSD and twice in full `just smoke` runs here (2026-12-19). N7.3a (P41): arm64
# boots a second time with `--acpi`, where both devices are virtio-*-pci behind virtio_pci (its
# MSI-X vectors named after the child, `irq89/viornd0:1`): the expectations of that boot are
# a run of the base, b6fd024c. N7.3d (F6): arm64 boots a third time with every virtio-mmio
# device modern (`--virtio-mmio-modern`, QEMU's `virtio-mmio.force-legacy=false`), so
# virtio_mmio takes its version 2 path (virtio 1.0's negotiation, OPENBSD_BUGS rows 371
# and 372) for the disk, vio0, viornd and viomb alike; its lines are the legacy boot's,
# since the attach prints nothing of the version. Part of `smoke`.
virtio_check := "--virtio-rng --balloon --expect-ramdisk --until-seen " + disk_login + " " + \
    "--send-after '# ' --send 'pf() { vmstat -s | while read n a b; do [ $a$b = pagesfree ] && echo $n; done; }; " + \
    "f0=$(pf); echo m16d-inflate-$((40+1))\\n' " + \
    "--monitor-after 'm16d-inflate-41' --monitor 'balloon 384' " + \
    "--send-after 'm16d-inflate-41' --send 'sleep 10; f1=$(pf); " + \
    "echo inflated: $(sysctl -n hw.sensors.viomb0.raw0) / $(sysctl -n hw.sensors.viomb0.raw1); " + \
    "[ $((f0-f1)) -ge 32512 ] && [ $((f0-f1)) -lt 33024 ] && echo m16d-took-$((32000+768)); " + \
    "echo m16d-deflate-$((40+2))\\n' " + \
    "--monitor-after 'm16d-deflate-42' --monitor 'balloon 512' " + \
    "--send-after 'm16d-deflate-42' --send 'sleep 10; f2=$(pf); " + \
    "echo deflated: $(sysctl -n hw.sensors.viomb0.raw0) / $(sysctl -n hw.sensors.viomb0.raw1); " + \
    "[ $((f2-f1)) -ge 32512 ] && echo m16d-gave-$((32000+512)); " + \
    "dd if=/dev/random of=/dev/null bs=4096 count=2; " + \
    "vmstat -i | while read n t r; do echo intr $n $t; done; echo m16d-done-$((40+3))\\n' " + \
    "--expect 'inflated: 134217728 (desired) / 133169152 (current)' --expect 'm16d-took-32768' " + \
    "--expect 'deflated: 0 (desired) / 1048576 (current)' --expect 'm16d-gave-32512' " + \
    "--expect '2+0 records in' --expect 'm16d-done-43'"

smoke-virtio: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-virtio: no ramdisk image; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --image tree {{replace(virtio_check, "--expect-ramdisk", "--expect-root")}} \
        --expect 'viornd0 at virtio2' --expect 'virtio2: msix per-VQ' \
        --expect 'viomb0 at virtio3' --expect 'virtio3: msix shared' --expect 'intr irq69/viornd0:1 1'
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree {{replace(virtio_check, "--expect-ramdisk", "--expect-root")}} \
        --expect 'virtio27 at mainbus0: Virtio Memory Balloon Device' --expect 'viomb0 at virtio27' \
        --expect 'virtio28 at mainbus0: Virtio Entropy Device' --expect 'viornd0 at virtio28' \
        --expect 'intr irq76/virtio28 1'
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --virtio-mmio-modern {{replace(virtio_check, "--expect-ramdisk", "--expect-root")}} \
        --expect 'virtio27 at mainbus0: Virtio Memory Balloon Device' --expect 'viomb0 at virtio27' \
        --expect 'virtio28 at mainbus0: Virtio Entropy Device' --expect 'viornd0 at virtio28' \
        --expect 'intr irq76/virtio28 1'
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --acpi {{replace(virtio_check, "--expect-ramdisk", "--expect-root")}} \
        --expect 'virtio3 at pci0 dev 4 function 0 vendor 0x1af4 product 0x1005 rev 0x00' --expect 'viornd0 at virtio3' \
        --expect 'virtio3: msix per-VQ' --expect 'intr irq89/viornd0:1 1' \
        --expect 'virtio4 at pci0 dev 5 function 0 vendor 0x1af4 product 0x1002 rev 0x00' --expect 'viomb0 at virtio4' \
        --expect 'virtio4: msix shared'

# M16d: viogpu(4), arm64 only (amd64's GENERIC has it commented out). QEMU's virtio-gpu-pci
# (`--virtio-gpu`; the virtio-mmio GPU is legacy, which viogpu refuses as OpenBSD 8.0 does) is
# the only display: `--screenshot-after` adds no ramfb with it, so there is no simplefb, as on
# OpenBSD 8.0. viogpu takes the console as the C does (`wsdisplay_cnattach`), so the kernel's
# later messages go to the screen and the shell reads them from dmesg(8); the console device
# is then ttyC0, and the login stays on the serial line because /etc/ttys runs getty on tty00
# (pluart0). The shell clears screen 0 of
# /dev/ttyC0 and writes a line at its top, as the OpenBSD 8.0 probe did; `--screen-text` finds
# it in QEMU's screendump of the GPU's scanout. viogpu copies the frame buffer to the host on
# a 10 ms timeout (`viogpu_refresh_timeout`), so the marker the screendump waits for is printed
# a second after the write, past many refreshes (N6.8: on four CPUs the dump once caught the
# line drawn up to its tenth cell). Part of `smoke`.
viogpu_line := 'dmesg | grep -e viogpu -e wsdisplay0 -e selftest..wscons; x=wrote; print "\033[2J\033[HVIOGPU-TEXT-42" > /dev/ttyC0 && sleep 1 && echo viogpu-$x\n'
smoke-viogpu: (build-arm64 "--features qemu") efiboot-images-arm64
    @test -x target/userland/arm64/host/bin/makefs -a -f target/userland/arm64/ramdisk-root/etc/fstab || \
        { echo "smoke-viogpu: no staged root; run just userland first"; exit 1; }
    {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/debug/bsd --root tree --selftest wscons --virtio-gpu \
        --screenshot-after 'viogpu-wrote' --screen-text '0:0:VIOGPU-TEXT-42' --until-seen --expect 'rc: multi-user' \
        {{disk_login}} --send-after "# " --send '{{viogpu_line}}' \
        --expect ': 1280x800, 32bpp' --expect 'wsdisplay0 at viogpu0 mux 1: console (std, vt100 emulation)' \
        --expect 'wsdisplay0: screen 1-5 added (std, vt100 emulation)' --expect 'viogpu-wrote' \
        --expect 'viogpu0 at virtio32virtio32: msix per-VQ' --expect 'selftest: wscons grid x=0 y=0 cw=12 ch=24 cols=106 rows=33 on viogpu0'

# annotate a stack trace (paste it on stdin) with the debug kernel's symbols
symbolize arch:
    {{xtask}} symbolize --arch {{arch}}

# --- userland (M8) ---------------------------------------------------------------

# Cross-compile OpenBSD's libc, init(8), ksh(1), cat(1), echo(1), ls(1) and uname(1), unmodified,
# and makefs(8) for the host, from the reference sources into target/userland/<arch> (with the
# ffs ramdisk image) with DevTools' clang and lld (`EMIBSD_LLVM_BIN`; docs/SETUP.md, "Userland
# toolchain"). Slow and tool-dependent, so not part of `ci`. For the architectures of `archs`
# only (the user's decision of 2026-11-07: amd64's waits for N10, as its kernel does).
userland:
    {{ if has_amd64 == "true" { "" } else { "echo 'userland: amd64 SKIPPED (decision 44)' # " } }}{{for_amd64}}{{xtask}} userland --arch amd64
    {{xtask}} userland --arch arm64

# --- toolchain (DevTools T3, the user's decision of 2026-10-31) -----------------------------

# The EmiBSD toolchains that DevTools releases (github.com/EmiBSD/DevTools), macOS arm64 host,
# one tarball per target architecture since DevTools' D-0008 (2026-11-02): fetched by tag, never
# "latest", checked against the pinned sha256 before unpacking, and used in place, unmodified,
# from `toolchain_dir` (outside every repository, so `cargo clean` never removes it). The arm64
# Rust's bin/ is what every recipe runs (`devtools_rust_bin_arm64`, top of this file; no rustup
# link since decision 49), the amd64 one what a command for amd64 does (`for_amd64`, there);
# each LLVM's bin/ is that arch's `EMIBSD_LLVM_BIN` (ld.lld, llvm-objcopy, clang). A directory
# already unpacked is left as it is. Needs `gh` (logged in) and `zstd` (docs/SETUP.md, "DevTools
# toolchain").
toolchain_dir := env_var_or_default("EMIBSD_TOOLCHAINS", env_var("HOME") + "/devel/emibsd/toolchains")
devtools_llvm := "llvm-23.1.4+emibsd.7"
devtools_rust := "rust-1.99.1+emibsd.6"
devtools_llvm_sha256_arm64 := "317ecf91c61fc67d8e6ebcdc401f40eb5236414b38b08bffb43229e52bca117f"
devtools_rust_sha256_arm64 := "d8c2eea3392e926cdff657a2350fd8771e456076825fc83bbfc77dfee82dc5d7"
devtools_llvm_sha256_amd64 := "7590776479331045e581494988df9945fc1ae2d2b0b8ccc020374a2cb3725060"
devtools_rust_sha256_amd64 := "7f705ae8589b63b89270ded8ad293086dc3643387e40086c41e3384e43f4342d"

# A bare cargo with DevTools' toolchain (its PATH, RUSTC and the kernel's linker as every
# recipe has them): `just cargo check -p kernel --tests`, `just cargo xtask lz check`.
cargo *args:
    cargo {{args}}

# The same with amd64's toolchain: `just cargo-amd64 check -p hal --target
# x86_64-emibsd-none-softfloat`.
cargo-amd64 *args:
    {{for_amd64}}cargo {{args}}

# The directory of DevTools' cargo and rustc, for a script that needs the path itself
# (`.claude/hooks/pre-commit-check.sh`, `/progress`).
rust-bin:
    @echo {{devtools_rust_bin_arm64}}

toolchain:
    #!/bin/zsh
    set -eu
    dir="{{toolchain_dir}}"
    mkdir -p "$dir"
    fetch() {
        local name="$1-aarch64-apple-darwin-$2" sha="$3"
        if [ -d "$dir/$name" ]; then echo "toolchain: $name already unpacked"; return; fi
        local tmp; tmp=$(mktemp -d "$dir/.fetch.XXXXXX")
        gh release download "$1" --repo EmiBSD/DevTools --pattern "$name.tar.zst" --dir "$tmp"
        local got; got=$(shasum -a 256 "$tmp/$name.tar.zst" | cut -d' ' -f1)
        if [ "$got" != "$sha" ]; then
            echo "toolchain: $name.tar.zst has sha256 $got, the pin says $sha"
            unlink "$tmp/$name.tar.zst"; rmdir "$tmp"; exit 1
        fi
        zstd -dcq "$tmp/$name.tar.zst" | tar -xf - -C "$tmp"
        unlink "$tmp/$name.tar.zst"
        [ -d "$tmp/$name" ] || { echo "toolchain: $name.tar.zst does not unpack into $name/"; exit 1; }
        mv "$tmp/$name" "$dir/$name"
        rmdir "$tmp"
        echo "toolchain: $name unpacked, sha256 $got"
    }
    fetch "{{devtools_llvm}}" arm64 "{{devtools_llvm_sha256_arm64}}"
    fetch "{{devtools_rust}}" arm64 "{{devtools_rust_sha256_arm64}}"
    fetch "{{devtools_llvm}}" amd64 "{{devtools_llvm_sha256_amd64}}"
    fetch "{{devtools_rust}}" amd64 "{{devtools_rust_sha256_amd64}}"
    for arch in arm64 amd64; do
        rust="$dir/{{devtools_rust}}-aarch64-apple-darwin-$arch/bin"
        echo "toolchain: $arch rustc is $("$rust/rustc" --version) in $rust"
        llvm="$dir/{{devtools_llvm}}-aarch64-apple-darwin-$arch/bin"
        echo "toolchain: $arch EMIBSD_LLVM_BIN=$llvm ($("$llvm/ld.lld" --version))"
    done

# DevTools' T1 and T2 proof (its README's milestones): a C hello, a C++ hello and a static Rust
# hello, and the C one linked dynamically, built with the toolchains `just toolchain` installed
# (unmodified, in `toolchain_dir`) for `<cpu>-emibsd-emibsd` against the Kernel's own userland
# sysroot (`target/userland/<arch>/sysroot`, the one DevTools built its runtimes against), put
# in /usr/bin of a copy of the userland ramdisk (`cargo xtask devtools-hello`,
# tools/xtask/src/devtools.rs), and run from ksh(1) in a single-user boot of the MP kernel;
# each prints one line the session expects, and its exit status must be 0. Not in `smokes`:
# it needs `just toolchain` (a download, the user's) and builds the programs and their
# ramdisk in its body (arm64 boots that ramdisk's tree, `ramdisk-root` beside it, as the root
# of a per-run efiboot image, `--root tree=DIR`, single user by `boot -s`). Without the toolchain it prints `smoke-devtools: <arch> SKIPPED (no
# DevTools toolchain ...)` and passes; amd64 is `SKIPPED (decision 44)` until N10. Needs
# `just userland`.
smoke-devtools: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-arm64
    #!/bin/zsh
    set -eu
    hello() {
        local arch=$1 kernel=$2
        local llvm="{{toolchain_dir}}/{{devtools_llvm}}-aarch64-apple-darwin-$arch"
        local rust="{{toolchain_dir}}/{{devtools_rust}}-aarch64-apple-darwin-$arch"
        if [ ! -f "$llvm/MANIFEST" ] || [ ! -f "$rust/MANIFEST" ]; then
            echo "smoke-devtools: $arch SKIPPED (no DevTools toolchain: $llvm or $rust is missing; just toolchain installs them)"
            return 0
        fi
        {{xtask}} devtools-hello --arch $arch --llvm "$llvm" --rust "$rust"
        if [ $arch = arm64 ]; then
            # The tree devtools-hello staged, the root of a per-run efiboot image.
            local tree="${EMIBSD_RUN_DIR:-target}/devtools/$arch"
            {{xtask}} smoke {{reject}} {{smp}} --arch $arch --kernel $kernel \
                --root "tree=$tree/ramdisk-root" --owners "$tree/owners.txt" --boot-flags -s --expect-root --until-seen \
                {{devtools_steps}}
            return 0
        fi
        {{xtask}} smoke {{reject}} {{smp}} --arch $arch --kernel $kernel \
            --ramdisk "${EMIBSD_RUN_DIR:-target}/devtools/$arch/ramdisk.ffs" --cmdline "-s" --expect-ramdisk --until-seen \
            {{devtools_steps}}
    }
    hello amd64 target/{{amd64}}/debug/bsd
    hello arm64 target/{{arm64}}/debug/bsd

# `smoke-devtools`'s session: each program, then its exit status (`$?`, so the typed line never
# holds what is expected); the lines are tools/xtask/src/devtools.rs's `EXPECTED`.
devtools_steps := "--reject 'panic:' " + \
    "--send-after 'RETURN for sh:' --send '\\n' " + \
    "--send-after '# ' --send '/usr/bin/hello-c from-c; echo c-rc-$?\\n' " + \
    "--send-after 'c-rc-0' --send '/usr/bin/hello-cxx; echo cxx-rc-$?\\n' " + \
    "--send-after 'cxx-rc-0' --send '/usr/bin/hello-rust x; echo rust-rc-$?\\n' " + \
    "--send-after 'rust-rc-0' --send '/usr/bin/hello-c-dyn dynamic; echo dyn-rc-$?\\n' " + \
    "--expect 'devtools: C hello, argv[1]=from-c' --expect 'c-rc-0' " + \
    "--expect 'devtools: C++ hello, thrown and caught' --expect 'cxx-rc-0' " + \
    "--expect 'devtools: Rust hello on emibsd (2 args, panic caught: true)' --expect 'rust-rc-0' " + \
    "--expect 'devtools: C hello, argv[1]=dynamic' --expect 'dyn-rc-0'"

# T3b: DevTools' native toolchains (clang, lld, ar, rustc, built FOR EmiBSD) proved under the
# kernel, as DevTools asked on 2026-11-09 (the user's OK of 2026-11-11). `cargo xtask
# devtools-native` checks each tarball against its pin below, lays its usr/ over a copy of
# `comp`'s staging root (the base: libc, crt, ld.so, the headers), LLVM's then Rust's, and
# makes `target/devtools-native/arm64/native.ffs`; the smoke boots it as sd0 (the disk set
# `native`), mounts it on /mnt, gives it /dev/null, /dev/zero and /dev/urandom, and in a
# chroot(8) into it compiles and runs a C hello (cc), a C++ one with an exception thrown and
# caught through iostreams (c++), archives an object (ar rc, ar t) and compiles and runs a
# Rust hello (rustc); then the rest of the Rust toolchain on a crate `cargo new` makes there
# (DevTools' request of 2026-11-11): `cargo build --offline` and the program run, `cargo
# clippy`, `cargo fmt -- --check` and `rustdoc` (its index.html must exist). cargo loads the
# base's libssl.so and libcrypto.so (userland/shlib.rs). arm64 only (decision 44). Not in
# `smokes`: it needs `just comp` and
# DevTools' tarballs in `devtools_native_dist` (pinned to llvm-23.1.4+emibsd.7 and
# rust-1.99.1+emibsd.6 since 2026-11-16, the first pair whose Rust emits BTI landing pads
# and whose native tools share libLLVM.so.23.1; the proofs of 2026-11-11 and -12 ran on
# +emibsd.5/+emibsd.6 and earlier snapshots). 2 GiB of guest memory for rustc, and ten
# times the usual time limits: the compilers run under TCG. Every console line stays under
# arm64's 128-byte limit.
devtools_native_dist := env_var_or_default("DEVTOOLS_DIST", env_var("HOME") + "/devel/emibsd/DevTools/dist")
devtools_native_llvm := "llvm-23.1.4+emibsd.7-aarch64-emibsd-emibsd8.0-arm64.tar.zst"
devtools_native_llvm_sha256 := "54f8012f532fe30a71b7a2e5e52a6277b0ea4ee12023d365901c678d93019f23"
devtools_native_rust := "rust-1.99.1+emibsd.6-aarch64-emibsd-emibsd-arm64.tar.zst"
devtools_native_rust_sha256 := "ee363bada622e5020ebe79ace6ca7f42d9d97d6108618068df14e71a10e3cafe"

smoke-devtools-native: (build-arm64 "--features qemu") efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-devtools-native: no ramdisk image; run just userland first"; exit 1; }
    @test -d target/comp/arm64/root/usr/lib || \
        { echo "smoke-devtools-native: no comp root; run just comp first"; exit 1; }
    {{xtask}} devtools-native --arch arm64 \
        --llvm "{{devtools_native_dist}}/{{devtools_native_llvm}}" --llvm-sha256 {{devtools_native_llvm_sha256}} \
        --rust "{{devtools_native_dist}}/{{devtools_native_rust}}" --rust-sha256 {{devtools_native_rust_sha256}}
    mkdir -p "${EMIBSD_RUN_DIR:-target}" && rm -f "${EMIBSD_RUN_DIR:-target}/disk-arm64-native.img" && \
        cp -c target/devtools-native/arm64/native.ffs "${EMIBSD_RUN_DIR:-target}/disk-arm64-native.img"
    EMIBSD_TIMEOUT_SCALE=10 {{xtask}} smoke {{reject}} {{smp}} --memory 2G --arch arm64 --image tree \
        --expect-root --until-seen --disk-set native {{native_script}}

# `smoke-devtools-native`'s session: each step's marker is printed by the guest (`$?`,
# `$((40+2))`, `$x`), never typed, so an echoed command line cannot satisfy an expectation.
# The first two steps print the chroot's `cc --version` and `rustc --version`: DevTools'
# clang 23.1.4 and Rust 1.99.1, never the comp set's OpenBSD clang 22.1.6 (rejected).
# A step whose status is not 0 fails the run (`-rc-<digit>` rejected). xtask judges the
# rejected lines when the run ends, so such a run still waits out its time limit for the
# markers that cannot come.
native_script := disk_login + " --reject 'panic:' --reject 'clang version 22.1.6' " + \
    "--reject '-rc-1' --reject '-rc-2' --reject '-rc-3' --reject '-rc-4' --reject '-rc-5' " + \
    "--reject '-rc-6' --reject '-rc-7' --reject '-rc-8' --reject '-rc-9' " + \
    "--send-after '# ' --send 'mount /dev/sd0a /mnt && echo nat-mnt-$((40+2))\\n' " + \
    "--send-after 'nat-mnt-42' --send 'mkdir -p /mnt/dev && cp -Rp /dev/null /dev/zero /dev/urandom /mnt/dev/ && echo nat-dev-$((40+2))\\n' " + \
    "--send-after 'nat-dev-42' --send '/usr/sbin/chroot /mnt /usr/bin/cc --version; echo ccv-rc-$?\\n' " + \
    "--send-after 'ccv-rc-0' --send '/usr/sbin/chroot /mnt /usr/bin/rustc --version; echo rsv-rc-$?\\n' " + \
    "--send-after 'rsv-rc-0' --send 'print -r \"#include <stdio.h>\" >/mnt/tmp/h.c\\n' " + \
    "--send-after '# ' --send 'print -r \"int main(void){char s[]={104,45,111,107,0};puts(s);return 0;}\" >>/mnt/tmp/h.c\\n' " + \
    "--send-after '# ' --send '/usr/sbin/chroot /mnt /usr/bin/cc -o /tmp/h /tmp/h.c; echo cc-rc-$?\\n' " + \
    "--send-after 'cc-rc-0' --send '/usr/sbin/chroot /mnt /tmp/h\\n' " + \
    "--send-after 'h-ok' --send 'print -r \"#include <iostream>\" >/mnt/tmp/x.cpp\\n' " + \
    "--send-after '# ' --send 'print -r \"#include <stdexcept>\" >>/mnt/tmp/x.cpp\\n' " + \
    "--send-after '# ' --send 'print -r \"using namespace std;int main(){try{throw runtime_error(string(1,char(120)));}\" >>/mnt/tmp/x.cpp\\n' " + \
    "--send-after '# ' --send 'print -r \"catch(exception&e){cout<<e.what()<<char(45)<<char(111)<<char(107)<<endl;}}\" >>/mnt/tmp/x.cpp\\n' " + \
    "--send-after '# ' --send '/usr/sbin/chroot /mnt /usr/bin/c++ -o /tmp/x /tmp/x.cpp; echo cxx-rc-$?\\n' " + \
    "--send-after 'cxx-rc-0' --send '/usr/sbin/chroot /mnt /tmp/x\\n' " + \
    "--send-after 'x-ok' --send '/usr/sbin/chroot /mnt /usr/bin/cc -c -o /tmp/h.o /tmp/h.c; echo obj-rc-$?\\n' " + \
    "--send-after 'obj-rc-0' --send '/usr/sbin/chroot /mnt /usr/bin/ar rc /tmp/a.a /tmp/h.o; echo ar-rc-$?\\n' " + \
    "--send-after 'ar-rc-0' --send 'x=$(/usr/sbin/chroot /mnt /usr/bin/ar t /tmp/a.a); echo ar-t-$x\\n' " + \
    "--send-after 'ar-t-h.o' --send 'print -r \"use std::io::Write;fn main(){std::io::stdout().write_all(&[114,45,111,107,10]).unwrap();}\" >/mnt/tmp/r.rs\\n' " + \
    "--send-after '# ' --send '/usr/sbin/chroot /mnt /usr/bin/rustc -o /tmp/r /tmp/r.rs; echo rs-rc-$?\\n' " + \
    "--send-after 'rs-rc-0' --send '/usr/sbin/chroot /mnt /tmp/r\\n' " + \
    "--send-after 'r-ok' --send 'export HOME=/tmp CARGO_HOME=/tmp/cg; M=--manifest-path=/tmp/c/Cargo.toml; echo nat-env-$((40+2))\\n' " + \
    "--send-after 'nat-env-42' --send '/usr/sbin/chroot /mnt /usr/bin/cargo --version; echo cgv-rc-$?\\n' " + \
    "--send-after 'cgv-rc-0' --send '/usr/sbin/chroot /mnt /usr/bin/cargo new --offline --vcs none /tmp/c; echo cgn-rc-$?\\n' " + \
    "--send-after 'cgn-rc-0' --send '/usr/sbin/chroot /mnt /usr/bin/cargo build --offline $M; echo cgb-rc-$?\\n' " + \
    "--send-after 'cgb-rc-0' --send '/usr/sbin/chroot /mnt /tmp/c/target/debug/c; echo cgr-rc-$?\\n' " + \
    "--send-after 'cgr-rc-0' --send '/usr/sbin/chroot /mnt /usr/bin/cargo clippy --offline $M; echo clp-rc-$?\\n' " + \
    "--send-after 'clp-rc-0' --send '/usr/sbin/chroot /mnt /usr/bin/cargo fmt $M -- --check; echo fmt-rc-$?\\n' " + \
    "--send-after 'fmt-rc-0' --send '/usr/sbin/chroot /mnt /usr/bin/rustdoc -o /tmp/doc /tmp/c/src/main.rs; echo doc-rc-$?\\n' " + \
    "--send-after 'doc-rc-0' --send 'test -f /mnt/tmp/doc/main/index.html && echo doc-html-$((40+2))\\n' " + \
    "--expect 'nat-mnt-42' --expect 'nat-dev-42' --expect 'clang version 23.1.4' --expect 'ccv-rc-0' " + \
    "--expect 'rustc 1.99.1' --expect 'rsv-rc-0' --expect 'cc-rc-0' --expect 'h-ok' --expect 'cxx-rc-0' --expect 'x-ok' " + \
    "--expect 'obj-rc-0' --expect 'ar-rc-0' --expect 'ar-t-h.o' --expect 'rs-rc-0' --expect 'r-ok' " + \
    "--expect 'nat-env-42' --expect 'cargo 1.99.1' --expect 'cgv-rc-0' --expect 'cgn-rc-0' --expect 'cgb-rc-0' " + \
    "--expect 'Hello, world!' --expect 'cgr-rc-0' --expect 'clp-rc-0' --expect 'fmt-rc-0' --expect 'doc-rc-0' --expect 'doc-html-42'"

# M12+: the same scenarios on EmiBSD and on a real OpenBSD VM, compared step by step
# (`cargo xtask diff-openbsd`, tools/xtask/src/diffopenbsd.rs; the scenarios and the expected
# differences are in tools/xtask/diff-openbsd/). The first run downloads the OpenBSD snapshot
# recorded in tools/xtask/openbsd-snapshot.toml and installs it with autoinstall(8) into
# target/openbsd/ (once per arch, kept); later runs boot it with `-snapshot` beside the smokes'
# MP kernel. Its files go to target/diff-openbsd unless EMIBSD_RUN_DIR says otherwise. Needs
# `just userland`. Beside `ci`, not in it (timings in docs/ARCHITECTURE.md, "diff-openbsd").
diff-openbsd: (build-amd64 "--features qemu") (build-arm64 "--features qemu") build-init-amd64 build-init-arm64 efiboot-arm64
    @test {{ if has_amd64 == "true" { "-f target/userland/amd64/root/usr/bin/difftest" } else { "" } }}{{both_archs_a}}{{ if has_arm64 == "true" { "-f target/userland/arm64/root/usr/bin/difftest" } else { "" } }} || \
        { echo "diff-openbsd: no difftest in target/userland; run just userland first"; exit 1; }
    EMIBSD_RUN_DIR=${EMIBSD_RUN_DIR:-target/diff-openbsd} {{xtask}} diff-openbsd {{smp4}}

# -- interop-openbsd: generated block --
# N8.7 (U8): pfsync(4), IPsec and wg(4) against a real OpenBSD. VM A is EmiBSD, VM B the
# snapshot `cargo xtask diff-openbsd` installed (target/openbsd/, never fetched or installed
# here: `smoke2 --b-openbsd`), on the private link of `smoke2`; its disk is opened with
# -snapshot, so nothing a run does to it survives. Beside `ci` like `diff-openbsd`, not in
# `smokes`: run it at each close and before a commit in pfsync, IPsec or wg.
interop-openbsd: interop-pfsync interop-esp interop-wg

# The OpenBSD disk of each architecture that `archs` names, as `ramdisks` checks the userland.
openbsd_disks := (if has_amd64 == "true" { "-f target/openbsd/amd64/installed" } else { "" }) + both_archs_a + (if has_arm64 == "true" { "-f target/openbsd/arm64/installed" } else { "" })

# Each VM in turn owns states and sends them to the other: inserts, the clearing of a state by
# its owner, bulk updates both ways, the replay counters of SAs both ways, and the peer's
# discard counters at zero. Two markers are what this kernel does and OpenBSD 8.0 does not
# (rows 769 and 748 of OPENBSD_BUGS): a state of a `no-sync` rule is not in our bulk
# update (`o-nosync-absent-17`), and B's copy of our SA's replay counter is 16384 ahead
# (`o-rpl-ahead-19`). Not staged, and left to the host tests: a bulk update cut half way, a
# race at `down` (rows 742 and 768), 2^32 packets (row 758) and `defer`.
interop-pfsync: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "interop-pfsync: no ramdisk image; run just userland first"; exit 1; }
    @test {{openbsd_disks}} || \
        { echo "interop-pfsync: no OpenBSD disk; run just diff-openbsd first"; exit 1; }
    @mkdir -p "${EMIBSD_RUN_DIR:-target/interop}"
    EMIBSD_RUN_DIR="${EMIBSD_RUN_DIR:-target/interop}" {{xtask}} smoke2 {{reject}} --reject 'panic:' {{smp}} \
        --arch amd64 --image tree --b-openbsd --show-transcripts --timeout 600 \
        {{pfsync_both}} {{interop_pfsync}} \
        {{interop_pfsync_expect}}
    EMIBSD_RUN_DIR="${EMIBSD_RUN_DIR:-target/interop}" {{xtask}} smoke2 {{reject}} --reject 'panic:' {{smp}} \
        --arch arm64 --image tree --b-openbsd --show-transcripts --timeout 600 \
        {{pfsync_both}} {{interop_pfsync}} \
        {{interop_pfsync_expect}}

# AES-CBC with HMAC-SHA2-256, AH, ESP in UDP, AES-GCM and ChaCha20-Poly1305 both ways, then
# extended sequence numbers with `difftest pfkey-sa` (our difftest, sent to B over the
# link). The last SA pair is row 759's: neither end accepts the other's packets
# (`r759-refused-24`), the accepted cost of decision 67.
interop-esp: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "interop-esp: no ramdisk image; run just userland first"; exit 1; }
    @test {{openbsd_disks}} || \
        { echo "interop-esp: no OpenBSD disk; run just diff-openbsd first"; exit 1; }
    @mkdir -p "${EMIBSD_RUN_DIR:-target/interop}"
    EMIBSD_RUN_DIR="${EMIBSD_RUN_DIR:-target/interop}" {{xtask}} smoke2 {{reject}} --reject 'panic:' {{smp}} \
        --arch amd64 --image tree --b-openbsd --show-transcripts --timeout 600 \
        {{pfsync_both}} {{interop_esp1}} {{esp2_a}} {{esp2_b}} {{interop_esp3}} \
        {{esp2_expect}} {{interop_esp_expect}}
    EMIBSD_RUN_DIR="${EMIBSD_RUN_DIR:-target/interop}" {{xtask}} smoke2 {{reject}} --reject 'panic:' {{smp}} \
        --arch arm64 --image tree --b-openbsd --show-transcripts --timeout 600 \
        {{pfsync_both}} {{interop_esp1}} {{esp2_a}} {{esp2_b}} {{interop_esp3}} \
        {{esp2_expect}} {{interop_esp_expect}}

# A wg(4) handshake begun by each end.
# The second wait looks for `[l]ast handshake`: typed that way it does not hold the line that
# `last handshake: ` expects, so only ifconfig(8)'s own answer satisfies it.
interop-wg: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-amd64 efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "interop-wg: no ramdisk image; run just userland first"; exit 1; }
    @test {{openbsd_disks}} || \
        { echo "interop-wg: no OpenBSD disk; run just diff-openbsd first"; exit 1; }
    @mkdir -p "${EMIBSD_RUN_DIR:-target/interop}"
    EMIBSD_RUN_DIR="${EMIBSD_RUN_DIR:-target/interop}" {{xtask}} smoke2 {{reject}} --reject 'panic:' {{smp}} \
        --arch amd64 --image tree --b-openbsd --show-transcripts --timeout 600 \
        {{pfsync_both}} {{interop_wg}} \
        {{interop_wg_expect}}
    EMIBSD_RUN_DIR="${EMIBSD_RUN_DIR:-target/interop}" {{xtask}} smoke2 {{reject}} --reject 'panic:' {{smp}} \
        --arch arm64 --image tree --b-openbsd --show-transcripts --timeout 600 \
        {{pfsync_both}} {{interop_wg}} \
        {{interop_wg_expect}}

# The recipes' sends and expectations.
interop_pfsync := "--b-send-after '# ' --b-send 'COLUMNS=250\\n' " + \
    "--b-send-after '# ' --b-send 'route add default 10.0.2.2\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.1/24 up\\n' " + \
    "--a-send-after '# ' --a-send 'hr(){ nc -l 7996 </dev/null >/tmp/h; }\\n' " + \
    "--a-send-after '# ' --a-send 'tl(){ until echo go | nc -N -w 3 $1 7996; do sleep 1; done 2>/dev/null; }\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.2/24 up\\n' " + \
    "--b-send-after '# ' --b-send 'hr(){ nc -l 7996 </dev/null >/tmp/h; }\\n' " + \
    "--b-send-after '# ' --b-send 'tl(){ until echo go | nc -N -w 3 $1 7996; do sleep 1; done 2>/dev/null; }\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig pfsync0 create syncdev vio1 up\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig pfsync0 create syncdev vio1 up\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass quick on vio1 proto pfsync keep state (no-sync)\" >/tmp/k.conf\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass keep state\" >>/tmp/k.conf\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass out on vio1 proto udp to port 9 keep state (no-sync)\" >>/tmp/k.conf\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass quick on vio1 proto pfsync keep state (no-sync)\" >/tmp/n.conf\\n' " + \
    "--a-send-after '# ' --a-send 'echo \"pass no state\" >>/tmp/n.conf\\n' " + \
    "--a-send-after '# ' --a-send 'V(){ pfctl -ss; netstat -s -p pfsync; }\\n' " + \
    "--a-send-after '# ' --a-send 'w(){ i=0; until pfctl -ss | grep -q \"$1\"; do i=$((i+1)); [ $i = 60 ] && V; sleep 1; done; }\\n' " + \
    "--a-send-after '# ' --a-send 'g(){ while pfctl -ss | grep -q \"$1\"; do sleep 1; done; }\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass quick on vio1 proto pfsync keep state (no-sync)\" >/tmp/k.conf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass keep state\" >>/tmp/k.conf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass out on vio1 proto udp to port 9 keep state (no-sync)\" >>/tmp/k.conf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass quick on vio1 proto pfsync keep state (no-sync)\" >/tmp/n.conf\\n' " + \
    "--b-send-after '# ' --b-send 'echo \"pass no state\" >>/tmp/n.conf\\n' " + \
    "--b-send-after '# ' --b-send 'V(){ pfctl -ss; netstat -s -p pfsync; }\\n' " + \
    "--b-send-after '# ' --b-send 'w(){ i=0; until pfctl -ss | grep -q \"$1\"; do i=$((i+1)); [ $i = 60 ] && V; sleep 1; done; }\\n' " + \
    "--b-send-after '# ' --b-send 'g(){ while pfctl -ss | grep -q \"$1\"; do sleep 1; done; }\\n' " + \
    "--a-send-after '# ' --a-send 'cd /tmp; umask 077\\n' " + \
    "--b-send-after '# ' --b-send 'cd /tmp; umask 077\\n' " + \
    "--a-send-after '# ' --a-send 'pfctl -e -f k.conf\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -e -f n.conf\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 3 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'w \"icmp 192.168.77.1:\" && pfctl -ss && echo o-got-state-$((7+7))\\n' " + \
    "--b-send-after '# ' --b-send 'nc -l 7001 >l1 </dev/null &\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'nc 192.168.77.2 7001 </dev/null >/dev/null &\\n' " + \
    "--b-send-after '# ' --b-send 'w \":7001\"\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'pfctl -F states\\n' " + \
    "--b-send-after '# ' --b-send 'g \":7001\" && echo o-cleared-$((1+2))\\n' " + \
    "--a-send-after '# ' --a-send 'pfctl -f n.conf\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -f k.conf\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--b-send-after '# ' --b-send 'ping -c 3 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'w \"icmp 192.168.77.2:\" && pfctl -ss && echo e-got-state-$((7+8))\\n' " + \
    "--a-send-after '# ' --a-send 'nc -l 7002 >l2 </dev/null &\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--b-send-after '# ' --b-send 'nc 192.168.77.1 7002 </dev/null >/dev/null &\\n' " + \
    "--a-send-after '# ' --a-send 'w \":7002\"\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -F states\\n' " + \
    "--a-send-after '# ' --a-send 'g \":7002\" && echo e-cleared-$((2+2))\\n' " + \
    "--a-send-after '# ' --a-send 'pfctl -f k.conf\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -f n.conf\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--b-send-after '# ' --b-send 'nc -l 7003 >l3 </dev/null &\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'nc 192.168.77.2 7003 </dev/null >/dev/null &\\n' " + \
    "--a-send-after '# ' --a-send 'echo x | nc -u -w 1 192.168.77.2 9\\n' " + \
    "--a-send-after '# ' --a-send 'pfctl -ss | grep -q \"udp.*:9 \" && echo e-has-nosync-$((8+8))\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig pfsync0 down; pfctl -F states; ifconfig pfsync0 up\\n' " + \
    "--b-send-after '# ' --b-send 'w \":7003\" && echo o-bulk-got-$((8+8))\\n' " + \
    "--b-send-after '# ' --b-send 'sleep 3; pfctl -ss | grep -q \"udp.*:9 \" || echo o-nosync-absent-$((8+9))\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -F states; pfctl -f k.conf\\n' " + \
    "--a-send-after '# ' --a-send 'pfctl -F states; pfctl -f n.conf\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'nc -l 7004 >l4 </dev/null &\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--b-send-after '# ' --b-send 'nc 192.168.77.1 7004 </dev/null >/dev/null &\\n' " + \
    "--b-send-after '# ' --b-send 'echo x | nc -u -w 1 192.168.77.1 9\\n' " + \
    "--b-send-after '# ' --b-send 'pfctl -ss | grep -q \"udp.*:9 \" && echo b-has-nosync-$((8+8))\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig pfsync0 down; pfctl -F states; ifconfig pfsync0 up\\n' " + \
    "--a-send-after '# ' --a-send 'w \":7004\" && echo e-bulk-got-$((9+9))\\n' " + \
    "--a-send-after '# ' --a-send 'sleep 3; pfctl -ss | grep \"udp.*:9 \"; echo e-nosync-shown-$((9+9))\\n' " + \
    "--a-send-after '# ' --a-send 'k=0123456789abcdef; echo $k$k$k$k >ak; e=fedcba9876543210; echo $e$e >ek\\n' " + \
    "--b-send-after '# ' --b-send 'k=0123456789abcdef; echo $k$k$k$k >ak; e=fedcba9876543210; echo $e$e >ek\\n' " + \
    "--a-send-after '# ' --a-send 'a=\"esp tunnel from 192.168.77.1 to 192.168.77.9 spi 0x1003:0x1004\"\\n' " + \
    "--a-send-after '# ' --a-send 'b=\"auth hmac-sha2-256 enc aes authkey file ak:ak enckey file ek:ek\"\\n' " + \
    "--a-send-after '# ' --a-send 'echo $a $b >>tdb.conf\\n' " + \
    "--b-send-after '# ' --b-send 'a=\"esp tunnel from 192.168.77.1 to 192.168.77.9 spi 0x1003:0x1004\"\\n' " + \
    "--b-send-after '# ' --b-send 'b=\"auth hmac-sha2-256 enc aes authkey file ak:ak enckey file ek:ek\"\\n' " + \
    "--b-send-after '# ' --b-send 'echo $a $b >>tdb.conf\\n' " + \
    "--a-send-after '# ' --a-send 'a=\"esp tunnel from 192.168.77.2 to 192.168.77.8 spi 0x1005:0x1006\"\\n' " + \
    "--a-send-after '# ' --a-send 'b=\"auth hmac-sha2-256 enc aes authkey file ak:ak enckey file ek:ek\"\\n' " + \
    "--a-send-after '# ' --a-send 'echo $a $b >>tdb.conf\\n' " + \
    "--b-send-after '# ' --b-send 'a=\"esp tunnel from 192.168.77.2 to 192.168.77.8 spi 0x1005:0x1006\"\\n' " + \
    "--b-send-after '# ' --b-send 'b=\"auth hmac-sha2-256 enc aes authkey file ak:ak enckey file ek:ek\"\\n' " + \
    "--b-send-after '# ' --b-send 'echo $a $b >>tdb.conf\\n' " + \
    "--a-send-after '# ' --a-send 'ipsecctl -f tdb.conf\\n' " + \
    "--b-send-after '# ' --b-send 'ipsecctl -f tdb.conf\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig lo1 create; ifconfig lo1 inet 10.77.1.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'echo flow esp from 10.77.1.0/24 to 10.77.9.0/24 peer 192.168.77.9 >f.conf\\n' " + \
    "--a-send-after '# ' --a-send 'ipsecctl -f f.conf; ping -c 5 -w 1 -I 10.77.1.1 10.77.9.1\\n' " + \
    "--a-send-after '# ' --a-send 'ipsecctl -sa -v\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--b-send-after '# ' --b-send 'u(){ ipsecctl -sa -v | sed -n \"/spi $1 /,/replay:/p\" | grep -q \"rpl $2\"; }\\n' " + \
    "--b-send-after '# ' --b-send 'rp(){ i=0; until u \"$@\"; do i=$((i+1)); [ $i = 60 ] && ipsecctl -sa -v; sleep 1; done; }\\n' " + \
    "--b-send-after '# ' --b-send 'rp 0x00001003 \"163[89][0-9]\" && echo o-rpl-ahead-$((9+10))\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig lo1 create; ifconfig lo1 inet 10.77.2.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'echo flow esp from 10.77.2.0/24 to 10.77.8.0/24 peer 192.168.77.8 >f.conf\\n' " + \
    "--b-send-after '# ' --b-send 'ipsecctl -f f.conf; ping -c 5 -w 1 -I 10.77.2.1 10.77.8.1\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'u(){ ipsecctl -sa -v | sed -n \"/spi $1 /,/replay:/p\" | grep -q \"rpl $2\"; }\\n' " + \
    "--a-send-after '# ' --a-send 'rp(){ i=0; until u \"$@\"; do i=$((i+1)); [ $i = 60 ] && ipsecctl -sa -v; sleep 1; done; }\\n' " + \
    "--a-send-after '# ' --a-send 'rp 0x00001005 \"[5-9]\" && echo e-tdb-synced-$((10+10))\\n' " + \
    "--a-send-after '# ' --a-send 'z(){ grep -q \"[^0-9]0 $1\" ns; }\\n' " + \
    "--a-send-after '# ' --a-send 'y(){ z \"packets discarded for $1\"; }\\n' " + \
    "--a-send-after '# ' --a-send 'netstat -s -p pfsync >ns; cat ns\\n' " + \
    "--b-send-after '# ' --b-send 'z(){ grep -q \"[^0-9]0 $1\" ns; }\\n' " + \
    "--b-send-after '# ' --b-send 'y(){ z \"packets discarded for $1\"; }\\n' " + \
    "--b-send-after '# ' --b-send 'netstat -s -p pfsync >ns; cat ns\\n' " + \
    "--b-send-after '# ' --b-send 'y \"bad version\" && y \"bad action\" && echo b-wire1-$((1+1))\\n' " + \
    "--b-send-after '# ' --b-send 'y \"short packet\" && z \"packets shorter than header\" && echo b-wire2-$((1+1))\\n' " + \
    "--b-send-after '# ' --b-send 'z \"states discarded for bad values\" && echo o-wire-clean-$((10+11))\\n' " + \
    "--a-send-after '# ' --a-send 'y \"bad version\" && y \"bad action\" && echo a-wire1-$((1+1))\\n' " + \
    "--a-send-after '# ' --a-send 'y \"short packet\" && z \"packets shorter than header\" && echo a-wire2-$((1+1))\\n' " + \
    "--a-send-after '# ' --a-send 'echo e-wire-clean-$((11+11))\\n'"
interop_pfsync_expect := "--a-expect 'all icmp 192.168.77.2:' --a-expect 'e-got-state-15' --a-expect 'e-cleared-4' --a-expect 'e-has-nosync-16' --a-expect 'e-bulk-got-18' --a-expect 'e-tdb-synced-20' --a-expect 'a-wire1-2' --a-expect 'a-wire2-2' --a-expect 'e-wire-clean-22' --b-expect 'all icmp 192.168.77.1:' --b-expect 'o-got-state-14' --b-expect 'o-cleared-3' --b-expect 'b-has-nosync-16' --b-expect 'o-bulk-got-16' --b-expect 'o-nosync-absent-17' --b-expect 'o-rpl-ahead-19' --b-expect 'b-wire1-2' --b-expect 'b-wire2-2' --b-expect 'o-wire-clean-21'"
interop_esp1 := "--b-send-after '# ' --b-send 'COLUMNS=250\\n' " + \
    "--b-send-after '# ' --b-send 'route add default 10.0.2.2\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.1/24 up\\n' " + \
    "--a-send-after '# ' --a-send 'hr(){ nc -l 7996 </dev/null >/tmp/h; }\\n' " + \
    "--a-send-after '# ' --a-send 'tl(){ until echo go | nc -N -w 3 $1 7996; do sleep 1; done 2>/dev/null; }\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.2/24 up\\n' " + \
    "--b-send-after '# ' --b-send 'hr(){ nc -l 7996 </dev/null >/tmp/h; }\\n' " + \
    "--b-send-after '# ' --b-send 'tl(){ until echo go | nc -N -w 3 $1 7996; do sleep 1; done 2>/dev/null; }\\n' " + \
    "--a-send-after '# ' --a-send 'cd /tmp; umask 077\\n' " + \
    "--a-send-after '# ' --a-send 'k=0123456789abcdef; echo $k$k$k$k >ak; e=fedcba9876543210; echo $e$e >ek\\n' " + \
    "--b-send-after '# ' --b-send 'cd /tmp; umask 077\\n' " + \
    "--b-send-after '# ' --b-send 'k=0123456789abcdef; echo $k$k$k$k >ak; e=fedcba9876543210; echo $e$e >ek\\n' " + \
    "--b-send-after '# ' --b-send 'echo pass >b.conf; pfctl -f b.conf\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig lo1 create; ifconfig lo1 inet 10.77.1.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'echo flow esp from 10.77.1.0/24 to 10.77.2.0/24 peer 192.168.77.2 >ipsec.conf\\n' " + \
    "--a-send-after '# ' --a-send 'a=\"esp tunnel from 192.168.77.1 to 192.168.77.2\"\\n' " + \
    "--a-send-after '# ' --a-send 'b=\"spi 0x1001:0x1002 auth hmac-sha2-256 enc aes\"\\n' " + \
    "--a-send-after '# ' --a-send 'echo $a $b authkey file ak:ak enckey file ek:ek >>ipsec.conf\\n' " + \
    "--a-send-after '# ' --a-send 'ipsecctl -f ipsec.conf\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig lo1 create; ifconfig lo1 inet 10.77.2.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'echo flow esp from 10.77.2.0/24 to 10.77.1.0/24 peer 192.168.77.1 >ipsec.conf\\n' " + \
    "--b-send-after '# ' --b-send 'a=\"esp tunnel from 192.168.77.1 to 192.168.77.2\"\\n' " + \
    "--b-send-after '# ' --b-send 'b=\"spi 0x1001:0x1002 auth hmac-sha2-256 enc aes\"\\n' " + \
    "--b-send-after '# ' --b-send 'echo $a $b authkey file ak:ak enckey file ek:ek >>ipsec.conf\\n' " + \
    "--b-send-after '# ' --b-send 'ipsecctl -f ipsec.conf\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 3 -I 10.77.1.1 10.77.2.1\\n' " + \
    "--a-send-after '# ' --a-send 'ipsecctl -sa -v\\n' " + \
    "--b-send-after '# ' --b-send 'ping -c 3 -I 10.77.2.1 10.77.1.1\\n' " + \
    "--b-send-after '# ' --b-send 'ipsecctl -sa -v\\n'"
interop_esp3 := "--a-send-after '# ' --a-send 's=00112233; echo $k$k$s >gk; echo $k$k$k$k$s >ck\\n' " + \
    "--b-send-after '# ' --b-send 's=00112233; echo $k$k$s >gk; echo $k$k$k$k$s >ck\\n' " + \
    "--a-send-after '# ' --a-send 'rt(){ n=$1; shift; i=0; until \"$@\"; do i=$((i+1)); [ $i -ge $n ] && break; sleep 1; done; }\\n' " + \
    "--a-send-after '# ' --a-send 'w4(){ rt 60 ping -c 1 -w 1 -I $1 $2 >/dev/null 2>&1; }\\n' " + \
    "--a-send-after '# ' --a-send 'p(){ w4 $1 $2; ping -c 2 -I $1 $2; }\\n' " + \
    "--b-send-after '# ' --b-send 'rt(){ n=$1; shift; i=0; until \"$@\"; do i=$((i+1)); [ $i -ge $n ] && break; sleep 1; done; }\\n' " + \
    "--b-send-after '# ' --b-send 'w4(){ rt 60 ping -c 1 -w 1 -I $1 $2 >/dev/null 2>&1; }\\n' " + \
    "--b-send-after '# ' --b-send 'p(){ w4 $1 $2; ping -c 2 -I $1 $2; }\\n' " + \
    "--b-send-after '# ' --b-send 'mkdir -p /usr/local/bin; d=/usr/local/bin/difftest; nc -l 7999 </dev/null >$d; chmod 755 $d\\n' " + \
    "--b-send-after '# ' --b-send 'echo dt-got-$((3+3))\\n' " + \
    "--a-send-after '# ' --a-send 'until nc -N 192.168.77.2 7999 </usr/bin/difftest; do sleep 1; done\\n' " + \
    "--a-send-after '# ' --a-send 'echo dt-sent-$((3+4))\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig lo6 create; ifconfig lo6 inet 10.83.1.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.31/32 alias\\n' " + \
    "--a-send-after '# ' --a-send 'echo flow esp from 10.83.1.0/24 to 10.83.2.0/24 peer 192.168.77.32 >>ipsec3.conf\\n' " + \
    "--a-send-after '# ' --a-send 'difftest pfkey-sa 192.168.77.31 192.168.77.32 0x1011 64 ak gk - none aes-gcm -\\n' " + \
    "--a-send-after '# ' --a-send 'difftest pfkey-sa 192.168.77.32 192.168.77.31 0x1012 64 ak gk - none aes-gcm -\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig lo7 create; ifconfig lo7 inet 10.84.1.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.41/32 alias\\n' " + \
    "--a-send-after '# ' --a-send 'echo flow esp from 10.84.1.0/24 to 10.84.2.0/24 peer 192.168.77.42 >>ipsec3.conf\\n' " + \
    "--a-send-after '# ' --a-send 'difftest pfkey-sa 192.168.77.41 192.168.77.42 0x1013 64 ak ck - none chacha20-poly1305 -\\n' " + \
    "--a-send-after '# ' --a-send 'difftest pfkey-sa 192.168.77.42 192.168.77.41 0x1014 64 ak ck - none chacha20-poly1305 -\\n' " + \
    "--a-send-after '# ' --a-send 'ipsecctl -f ipsec3.conf\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig lo6 create; ifconfig lo6 inet 10.83.2.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.32/32 alias\\n' " + \
    "--b-send-after '# ' --b-send 'echo flow esp from 10.83.2.0/24 to 10.83.1.0/24 peer 192.168.77.31 >>ipsec3.conf\\n' " + \
    "--b-send-after '# ' --b-send 'difftest pfkey-sa 192.168.77.31 192.168.77.32 0x1011 64 ak gk - none aes-gcm -\\n' " + \
    "--b-send-after '# ' --b-send 'difftest pfkey-sa 192.168.77.32 192.168.77.31 0x1012 64 ak gk - none aes-gcm -\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig lo7 create; ifconfig lo7 inet 10.84.2.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.42/32 alias\\n' " + \
    "--b-send-after '# ' --b-send 'echo flow esp from 10.84.2.0/24 to 10.84.1.0/24 peer 192.168.77.41 >>ipsec3.conf\\n' " + \
    "--b-send-after '# ' --b-send 'difftest pfkey-sa 192.168.77.41 192.168.77.42 0x1013 64 ak ck - none chacha20-poly1305 -\\n' " + \
    "--b-send-after '# ' --b-send 'difftest pfkey-sa 192.168.77.42 192.168.77.41 0x1014 64 ak ck - none chacha20-poly1305 -\\n' " + \
    "--b-send-after '# ' --b-send 'ipsecctl -f ipsec3.conf\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'p 10.83.1.1 10.83.2.1\\n' " + \
    "--b-send-after '# ' --b-send 'p 10.83.2.1 10.83.1.1\\n' " + \
    "--a-send-after '# ' --a-send 'p 10.84.1.1 10.84.2.1\\n' " + \
    "--b-send-after '# ' --b-send 'p 10.84.2.1 10.84.1.1\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'rm ipsec3.conf\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig lo8 create; ifconfig lo8 inet 10.85.1.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.51/32 alias\\n' " + \
    "--a-send-after '# ' --a-send 'echo flow esp from 10.85.1.0/24 to 10.85.2.0/24 peer 192.168.77.52 >>ipsec3.conf\\n' " + \
    "--a-send-after '# ' --a-send 'difftest pfkey-sa 192.168.77.51 192.168.77.52 0x1015 64 ak ek - sha2-256 aes esn\\n' " + \
    "--a-send-after '# ' --a-send 'difftest pfkey-sa 192.168.77.52 192.168.77.51 0x1016 64 ak ek - sha2-256 aes esn\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig lo9 create; ifconfig lo9 inet 10.86.1.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.61/32 alias\\n' " + \
    "--a-send-after '# ' --a-send 'echo flow esp from 10.86.1.0/24 to 10.86.2.0/24 peer 192.168.77.62 >>ipsec3.conf\\n' " + \
    "--a-send-after '# ' --a-send 'difftest pfkey-sa 192.168.77.61 192.168.77.62 0x1019 64 ak gk - none aes-gcm esn\\n' " + \
    "--a-send-after '# ' --a-send 'difftest pfkey-sa 192.168.77.62 192.168.77.61 0x101a 64 ak gk - none aes-gcm esn\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig lo10 create; ifconfig lo10 inet 10.87.1.1/32\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.71/32 alias\\n' " + \
    "--a-send-after '# ' --a-send 'echo flow esp from 10.87.1.0/24 to 10.87.2.0/24 peer 192.168.77.72 >>ipsec3.conf\\n' " + \
    "--a-send-after '# ' --a-send 'difftest pfkey-sa 192.168.77.71 192.168.77.72 0x1017 64 ak gk - none aes-gmac esn\\n' " + \
    "--a-send-after '# ' --a-send 'difftest pfkey-sa 192.168.77.72 192.168.77.71 0x1018 64 ak gk - none aes-gmac esn\\n' " + \
    "--a-send-after '# ' --a-send 'ipsecctl -f ipsec3.conf\\n' " + \
    "--a-send-after '# ' --a-send 'netstat -s -p esp >es; grep verif es\\n' " + \
    "--b-send-after '# ' --b-send 'rm ipsec3.conf\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig lo8 create; ifconfig lo8 inet 10.85.2.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.52/32 alias\\n' " + \
    "--b-send-after '# ' --b-send 'echo flow esp from 10.85.2.0/24 to 10.85.1.0/24 peer 192.168.77.51 >>ipsec3.conf\\n' " + \
    "--b-send-after '# ' --b-send 'difftest pfkey-sa 192.168.77.51 192.168.77.52 0x1015 64 ak ek - sha2-256 aes esn\\n' " + \
    "--b-send-after '# ' --b-send 'difftest pfkey-sa 192.168.77.52 192.168.77.51 0x1016 64 ak ek - sha2-256 aes esn\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig lo9 create; ifconfig lo9 inet 10.86.2.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.62/32 alias\\n' " + \
    "--b-send-after '# ' --b-send 'echo flow esp from 10.86.2.0/24 to 10.86.1.0/24 peer 192.168.77.61 >>ipsec3.conf\\n' " + \
    "--b-send-after '# ' --b-send 'difftest pfkey-sa 192.168.77.61 192.168.77.62 0x1019 64 ak gk - none aes-gcm esn\\n' " + \
    "--b-send-after '# ' --b-send 'difftest pfkey-sa 192.168.77.62 192.168.77.61 0x101a 64 ak gk - none aes-gcm esn\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig lo10 create; ifconfig lo10 inet 10.87.2.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.72/32 alias\\n' " + \
    "--b-send-after '# ' --b-send 'echo flow esp from 10.87.2.0/24 to 10.87.1.0/24 peer 192.168.77.71 >>ipsec3.conf\\n' " + \
    "--b-send-after '# ' --b-send 'difftest pfkey-sa 192.168.77.71 192.168.77.72 0x1017 64 ak gk - none aes-gmac esn\\n' " + \
    "--b-send-after '# ' --b-send 'difftest pfkey-sa 192.168.77.72 192.168.77.71 0x1018 64 ak gk - none aes-gmac esn\\n' " + \
    "--b-send-after '# ' --b-send 'ipsecctl -f ipsec3.conf\\n' " + \
    "--b-send-after '# ' --b-send 'netstat -s -p esp >es; grep verif es\\n' " + \
    "--a-send-after '# ' --a-send 'grep -q \"[^0-9]0 packets that failed verification\" es && echo verif0-$((1+1))\\n' " + \
    "--b-send-after '# ' --b-send 'grep -q \"[^0-9]0 packets that failed verification\" es && echo verif0-$((1+1))\\n' " + \
    "--a-send-after '# ' --a-send 'p 10.85.1.1 10.85.2.1\\n' " + \
    "--b-send-after '# ' --b-send 'p 10.85.2.1 10.85.1.1\\n' " + \
    "--a-send-after '# ' --a-send 'p 10.86.1.1 10.86.2.1\\n' " + \
    "--b-send-after '# ' --b-send 'p 10.86.2.1 10.86.1.1\\n' " + \
    "--a-send-after '# ' --a-send '[ $(ipsecctl -sa -v | grep -c esn) -ge 4 ] && echo esn-ok-$((11+12))\\n' " + \
    "--b-send-after '# ' --b-send '[ $(ipsecctl -sa -v | grep -c esn) -ge 4 ] && echo esn-ok-$((11+12))\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 3 -w 3 -I 10.87.1.1 10.87.2.1 >p5; cat p5\\n' " + \
    "--b-send-after '# ' --b-send 'ping -c 3 -w 3 -I 10.87.2.1 10.87.1.1 >p5; cat p5\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'grep -q \" 0 packets received\" p5 && echo r759-lost-$((12+11))\\n' " + \
    "--a-send-after '# ' --a-send 'netstat -s -p esp >es; grep verif es\\n' " + \
    "--a-send-after '# ' --a-send 'grep -Eq \"[^0-9][1-9][0-9]* packets? that failed verification\" es && echo r759-refused-$((12+12))\\n' " + \
    "--b-send-after '# ' --b-send 'grep -q \" 0 packets received\" p5 && echo r759-lost-$((12+11))\\n' " + \
    "--b-send-after '# ' --b-send 'netstat -s -p esp >es; grep verif es\\n' " + \
    "--b-send-after '# ' --b-send 'grep -Eq \"[^0-9][1-9][0-9]* packets? that failed verification\" es && echo r759-refused-$((12+12))\\n'"
interop_esp_expect := "--a-expect 'bytes from 10.77.2.1' --a-expect 'bytes from 10.83.2.1' --a-expect 'bytes from 10.84.2.1' --a-expect 'bytes from 10.85.2.1' --a-expect 'bytes from 10.86.2.1' --a-expect 'dt-sent-7' --b-expect 'bytes from 10.77.1.1' --b-expect 'bytes from 10.83.1.1' --b-expect 'bytes from 10.84.1.1' --b-expect 'bytes from 10.85.1.1' --b-expect 'bytes from 10.86.1.1' --b-expect 'dt-got-6' --both-expect 'pfkey-sa 0x1011: 0' --both-expect 'pfkey-sa 0x1012: 0' --both-expect 'pfkey-sa 0x1013: 0' --both-expect 'pfkey-sa 0x1014: 0' --both-expect 'pfkey-sa 0x1015: 0' --both-expect 'pfkey-sa 0x1019: 0' --both-expect 'pfkey-sa 0x101a: 0' --both-expect 'pfkey-sa 0x1017: 0' --both-expect 'pfkey-sa 0x1018: 0' --both-expect 'verif0-2' --both-expect 'esn-ok-23' --both-expect 'r759-lost-23' --both-expect 'r759-refused-24'"
interop_wg := "--b-send-after '# ' --b-send 'COLUMNS=250\\n' " + \
    "--b-send-after '# ' --b-send 'route add default 10.0.2.2\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig vio1 inet 192.168.77.1/24 up\\n' " + \
    "--a-send-after '# ' --a-send 'hr(){ nc -l 7996 </dev/null >/tmp/h; }\\n' " + \
    "--a-send-after '# ' --a-send 'tl(){ until echo go | nc -N -w 3 $1 7996; do sleep 1; done 2>/dev/null; }\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig vio1 inet 192.168.77.2/24 up\\n' " + \
    "--b-send-after '# ' --b-send 'hr(){ nc -l 7996 </dev/null >/tmp/h; }\\n' " + \
    "--b-send-after '# ' --b-send 'tl(){ until echo go | nc -N -w 3 $1 7996; do sleep 1; done 2>/dev/null; }\\n' " + \
    "--b-send-after '# ' --b-send 'echo pass >/tmp/b.conf; pfctl -f /tmp/b.conf\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig wg0 create wgport 51820 wgkey dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\\n' " + \
    "--a-send-after '# ' --a-send 'p=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig wg0 wgpeer $p wgendpoint 192.168.77.2 51820 wgaip 10.77.0.2/32\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig wg0 inet 10.77.0.1/24 up\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig wg0 create wgport 51820 wgkey XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os=\\n' " + \
    "--b-send-after '# ' --b-send 'p=hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig wg0 wgpeer $p wgendpoint 192.168.77.1 51820 wgaip 10.77.0.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig wg0 inet 10.77.0.2/24 up\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'ping -c 5 10.77.0.2\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig wg0\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--b-send-after '# ' --b-send 'ping -c 5 10.77.0.1\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig wg0\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig wg0 destroy\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig wg0 destroy\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig wg0 create wgport 51820 wgkey XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os=\\n' " + \
    "--b-send-after '# ' --b-send 'p=hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig wg0 wgpeer $p wgendpoint 192.168.77.1 51820 wgaip 10.77.0.1/32\\n' " + \
    "--b-send-after '# ' --b-send 'ifconfig wg0 inet 10.77.0.2/24 up\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig wg0 create wgport 51820 wgkey dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\\n' " + \
    "--a-send-after '# ' --a-send 'p=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig wg0 wgpeer $p wgendpoint 192.168.77.2 51820 wgaip 10.77.0.2/32\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig wg0 inet 10.77.0.1/24 up\\n' " + \
    "--b-send-after '# ' --b-send 'tl 192.168.77.1\\n' " + \
    "--a-send-after '# ' --a-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--a-send-after '# ' --a-send 'ifconfig wg0 | grep -c handshake\\n' " + \
    "--a-send-after '# ' --a-send 'tl 192.168.77.2\\n' " + \
    "--b-send-after '# ' --b-send 'hr\\n' " + \
    "--b-send-after '# ' --b-send 'ping -c 5 10.77.0.1\\n' " + \
    "--a-send-after '# ' --a-send 'until ifconfig wg0 | grep -q \"[l]ast handshake: \"; do sleep 1; done; echo wg-resp-$((12+13))\\n'"
interop_wg_expect := "--a-expect 'bytes from 10.77.0.2: icmp_seq=' --a-expect 'wg-resp-25' --b-expect 'bytes from 10.77.0.1: icmp_seq=' --both-expect 'last handshake: '"
# -- interop-openbsd: end --

# N3: EmiBSD's performance against OpenBSD 8.0 (`cargo xtask bench`, tools/xtask/src/bench.rs):
# the smokes' MP kernel on an efiboot image of the staged tree (since the removal of Limine,
# 2026-11-26: `boot` typed at its `boot> `, the root on the image; before it, Limine and the
# ramdisk) and `diff-openbsd`'s installed snapshot, booted one after the
# other on the same emulated machine (`-smp 4`, the same memory and devices), ten runs each:
# the boot to `login:`, tools/bench's ns per op (page faults, fork, fork+exec, pipe round trips,
# a cold 256 MiB read from the scratch disk; a warm-up pass discarded per boot) and tcpbench(1)
# between two VMs (a warm-up run discarded); per side the worst sample left out, the medians, the
# spread and the ratio EmiBSD / OpenBSD, which is refused when a spread exceeds 15 %. The
# report goes to target/bench/<arch>/report.toml unless EMIBSD_RUN_DIR says otherwise; `cargo
# xtask bench compare BEFORE AFTER` gives the `Bench:` lines of a milestone close. Needs
# `just userland` and the installed snapshot (`just diff-openbsd` once). Beside `ci`, not in it,
# and run under the machine lock with nothing else on the Mac (docs/ARCHITECTURE.md, "bench").
bench: (build-amd64 "--features qemu") (build-arm64 "--features qemu") build-init-amd64 build-init-arm64 efiboot-arm64
    @test {{ if has_amd64 == "true" { "-f target/userland/amd64/root/usr/bin/bench" } else { "" } }}{{both_archs_a}}{{ if has_arm64 == "true" { "-f target/userland/arm64/root/usr/bin/bench" } else { "" } }} || \
        { echo "bench: no bench in target/userland; run just userland first"; exit 1; }
    EMIBSD_RUN_DIR=${EMIBSD_RUN_DIR:-target/bench} {{xtask}} bench {{smp4}}

# Decision 42: `bench` with the kernel alone in the release profile (Cargo.toml's
# `[profile.release]`: LTO, one codegen unit, symbols kept), a diagnostic beside the debug
# baseline, never in its place: `cargo xtask bench --profile release` boots
# target/<triple>/release/bsd (the ABI linked in) on the image of `bench`'s staged tree (debug
# userland), so only the kernel changes profile; the report records `profile = "release"`.
# Reports go to target/bench-release/<arch>/ unless EMIBSD_RUN_DIR says otherwise; ARGS go to
# `cargo xtask bench` (`--arch amd64`, ...). Under the machine lock, as `bench`.
build-release-amd64 features="":
    {{ if has_amd64 == "true" { "" } else { "echo 'build-release-amd64: amd64 SKIPPED (decision 44)' # " } }}{{for_amd64}}cargo build -p entry --release --target {{amd64}} {{features}}

build-release-arm64 features="":
    cargo build -p entry --release --target {{arm64}} {{features}}

bench-release *args: (build-release-amd64 "--features qemu") (build-release-arm64 "--features qemu") build-init-amd64 build-init-arm64 efiboot-arm64
    @test {{ if has_amd64 == "true" { "-f target/userland/amd64/root/usr/bin/bench" } else { "" } }}{{both_archs_a}}{{ if has_arm64 == "true" { "-f target/userland/arm64/root/usr/bin/bench" } else { "" } }} || \
        { echo "bench-release: no bench in target/userland; run just userland first"; exit 1; }
    EMIBSD_RUN_DIR=${EMIBSD_RUN_DIR:-target/bench-release} {{xtask}} bench {{smp4}} --profile release {{args}}

# --- the comp set (M14) --------------------------------------------------------------

# Job count of `comp`: about half the Mac's cores by default (other builds share it).
comp_jobs := env("COMP_JOBS", "6")

# OpenBSD's compiler for EmiBSD: clang, lld, libc++, libc++abi, libpthread and LLVM's tools
# from gnu/llvm (Apache-2.0 WITH LLVM-exception, compiled unmodified) by OpenBSD's own build
# glue (gnu/usr.bin/clang, gnu/lib/libcxx, gnu/lib/libcxxabi, gnu/lib/libclang_rt), into
# target/comp/<arch> (root/ the staging root, comp.ffs its disk image; userland/comp.rs and
# docs/ARCHITECTURE.md, "The comp set"). Needs `just userland`. Not part of `ci`: a first
# build compiles about 2,850 C++ files per arch (30 min for arm64 with 5 jobs, measured while
# other builds kept the Mac at a load average near 30), plus about 200 for the macOS build
# tools, once (under a minute); a run with nothing changed takes 15 to 20 s per arch. For the
# architectures of `archs` only, as `userland` (the user's decision of 2026-11-07).
# COMP_JOBS=N overrides the job count.
comp:
    {{ if has_amd64 == "true" { "" } else { "echo 'comp: amd64 SKIPPED (decision 44)' # " } }}{{for_amd64}}{{xtask}} comp --arch amd64 --jobs {{comp_jobs}}
    {{xtask}} comp --arch arm64 --jobs {{comp_jobs}}

# M14: the compiler inside EmiBSD, without the installer. Boots the smokes' kernel (arm64: the
# shared efiboot image of the staged tree, `--image tree`) with the
# comp set's disk (`target/comp/<arch>/comp.ffs`, copied to the persistent disk set `comp`,
# so sd0), mounts it on /mnt and runs `/mnt/usr/bin/clang --version`, then compiles a hello
# world with `cc --sysroot=/mnt -static` (clang, lld, crt0, libc.a and the headers all from
# the disk) and runs it. Then the plain dynamic link, as on an installed system: chroot(8)
# into the disk, `cc -o /tmp/d /tmp/h.c` (a dynamic PIE: /usr/libexec/ld.so and
# libc.so.M.m, userland/shlib.rs), run in the chroot, and ldd(1) of it from the ramdisk
# (whose own /usr/libexec/ld.so and /usr/lib/libc.so.M.m serve it). The C has no double quotes
# (the string is a char array) to keep the shell quoting simple; every line stays under
# arm64's 128-byte console limit. Not in `smokes`: it needs `just comp`, which is not part of
# `ci`. Time limits are five times the usual (`EMIBSD_TIMEOUT_SCALE`): clang runs under TCG.
smoke-cc: (build-amd64 "--features qemu") (build-arm64 "--features qemu") efiboot-images-arm64
    @test {{ramdisks}} || \
        { echo "smoke-cc: no ramdisk image; run just userland first"; exit 1; }
    @test {{ if has_amd64 == "true" { "-f target/comp/amd64/comp.ffs" } else { "" } }}{{both_archs_a}}{{ if has_arm64 == "true" { "-f target/comp/arm64/comp.ffs" } else { "" } }} || \
        { echo "smoke-cc: no comp image; run just comp first"; exit 1; }
    {{no_amd64}}cp target/comp/amd64/comp.ffs target/disk-amd64-comp.img
    EMIBSD_TIMEOUT_SCALE=5 {{xtask}} smoke {{reject}} {{smp}} --arch amd64 --kernel target/{{amd64}}/debug/bsd --expect-ramdisk --until-seen \
        --disk-set comp {{cc_script}} --expect 'Target: amd64-unknown-openbsd8.0'
    cp target/comp/arm64/comp.ffs target/disk-arm64-comp.img
    EMIBSD_TIMEOUT_SCALE=5 {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --image tree --expect-root --until-seen \
        --disk-set comp {{cc_script}} --expect 'Target: aarch64-unknown-openbsd8.0'

# `smoke-cc`'s session.
cc_script := disk_login + " " + \
    "--send-after '# ' --send 'mount /dev/sd0a /mnt && echo cc-mnt-$((40+2))\\n' " + \
    "--send-after 'cc-mnt-42' --send '/mnt/usr/bin/clang --version\\n' " + \
    "--send-after 'InstalledDir' --send 'print -r \"#include <stdio.h>\" >/tmp/h.c\\n' " + \
    "--send-after '# ' --send 'print -r \"int main(void){char s[]={99,99,45,111,107,0};\" >>/tmp/h.c\\n' " + \
    "--send-after '# ' --send 'print -r \"puts(s);return 0;}\" >>/tmp/h.c\\n' " + \
    "--send-after '# ' --send '/mnt/usr/bin/cc --sysroot=/mnt -static -o /tmp/h /tmp/h.c; echo cc-rc-$?\\n' " + \
    "--send-after 'cc-rc-0' --send '/tmp/h\\n' " + \
    "--send-after 'cc-ok' --send 'cp /tmp/h.c /mnt/tmp/h.c && echo cc-cp-$((40+2))\\n' " + \
    "--send-after 'cc-cp-42' --send '/usr/sbin/chroot /mnt /usr/bin/cc -o /tmp/d /tmp/h.c; echo dyn-rc-$?\\n' " + \
    "--send-after 'dyn-rc-0' --send 'x=$(/usr/sbin/chroot /mnt /tmp/d); echo dyn-$x\\n' " + \
    "--send-after 'dyn-cc-ok' --send '/usr/bin/ldd /mnt/tmp/d\\n' " + \
    "--expect 'cc-mnt-42' --expect 'OpenBSD clang version 22.1.6' --expect 'cc-rc-0' --expect 'cc-ok' " + \
    "--expect 'dyn-rc-0' --expect 'dyn-cc-ok' --expect '/usr/lib/libc.so.' --expect '/usr/libexec/ld.so'"

# --- quality -----------------------------------------------------------------

# host unit tests (libkern, libz, sysdefs, crypto, xtask's own; hal, the
# kernel and abi over the host double, sys/hal/arch/host), built MULTIPROCESSOR as every kernel is
# (decision 40); the kernel with the options the image's default features forward to it (QUOTA,
# UFS_DIRHASH, FFS2, MFS), so the modules they gate are tested
test:
    cargo test -p libkern -p libz -p sysdefs -p crypto -p xtask
    cargo test -p hal -p kernel -p abi --features hal/kmemstats,kernel/ffs,kernel/quota,kernel/ufs_dirhash,kernel/ffs2,kernel/mfs,kernel/ext2fs,kernel/msdosfs,kernel/cd9660,kernel/udf,kernel/tmpfs,kernel/fuse,kernel/nfsclient,kernel/nfsserver,kernel/boot_config,kernel/wsdisplay_compat_rawkbd,kernel/wsdisplay_compat_usl
    cargo test -p hal --features diagnostic,kmemstats
    cargo test -p crypto --features diagnostic
    # The kernel's own checks (`option DIAGNOSTIC`) with every option of the line above (row 1079
    # showed only so), and the kernel without the test doubles' feature.
    cargo test -p kernel --lib --features hal/kmemstats,kernel/diagnostic,kernel/ffs,kernel/quota,kernel/ufs_dirhash,kernel/ffs2,kernel/mfs,kernel/ext2fs,kernel/msdosfs,kernel/cd9660,kernel/udf,kernel/tmpfs,kernel/fuse,kernel/nfsclient,kernel/nfsserver,kernel/boot_config,kernel/wsdisplay_compat_rawkbd,kernel/wsdisplay_compat_usl
    # The kernel with none of those options: the modules that they change (no image is built so).
    cargo test -p kernel --lib -- fs:: netinet::if_ether:: vm::aobj:: dev::disk dev::vnd:: dev::rd:: dev::wscons:: dev::hid::
    # The boot self-tests that need no machine: `kernel::selftest` is feature `qemu`'s.
    cargo test -p kernel --features qemu --lib -- selftest::
    cargo test -p libsa -p loader -p efi
    cargo test -p efiboot-arm64

# tests that cross-check constants against the C reference tree
test-ref:
    OPENBSD_SRC={{justfile_directory()}}/reference/openbsd-src cargo test -p libkern -p libz -p sysdefs -p crypto -p hal -p kernel -- --ignored
    OPENBSD_SRC={{justfile_directory()}}/reference/openbsd-src cargo test -p efiboot-arm64 -- --ignored

# bare targets with `--features qemu`: a superset of the plain build, which `just build` covers;
# Every build is the MULTIPROCESSOR kernel (a default feature since decision 40).
clippy:
    {{ if has_amd64 == "true" { "" } else { "echo 'clippy: amd64 SKIPPED (decision 44)' # " } }}{{for_amd64}}cargo clippy -p entry --target {{amd64}} --features qemu -- -D warnings
    cargo clippy -p entry --target {{arm64}} --features qemu -- -D warnings
    {{no_amd64}}{{for_amd64}}cargo clippy -p init --target {{amd64}} -- -D warnings
    cargo clippy -p init --target {{arm64}} -- -D warnings
    cargo clippy -p libkern -p libz -p crypto -p hal -p entry -p xtask -- -D warnings
    cargo clippy -p hal --features diagnostic -- -D warnings
    cargo clippy -p crypto --features diagnostic -- -D warnings
    cargo clippy -p libsa -p loader -p efi -- -D warnings
    cargo clippy -p libsa -p loader -p efi --target {{arm64}} -- -D warnings
    {{no_amd64}}{{for_amd64}}cargo clippy -p efiboot-amd64 --target {{amd64}} -- -D warnings
    cargo clippy -p efiboot-arm64 --target {{arm64}} -- -D warnings
    cargo clippy -p hal -p kernel -p abi -- -D warnings

fmt:
    cargo fmt --all -- --check

# the lineage of every module against LandingZone (lineage.toml, lz/PINNED.md; .claude/rules/lineage.md)
check-lineage:
    {{xtask}} lz check

# no LandingZone commit after the pin without a record in lz-sync.toml (.claude/rules/lz-sync.md)
check-drift:
    {{xtask}} lz drift --strict

# no subsystem over its unsafe budget (unsafe-budget.toml; .claude/rules/unsafe-budget.md)
check-unsafe:
    {{xtask}} unsafe-report --check

# the rules of the hal crate: no pub unsafe fn, a SAFETY comment on every block, no static mut,
# the count under hal_ceiling (docs/ZERO_UNSAFE.md 0.2; cargo xtask hal-check)
check-hal:
    {{xtask}} hal-check

# sys/abi/ holds no logic: no loop, branches only on nr or Ok/Err/Some/None, at most one kernel
# call and 40 lines per fn, no state (decision 25), and names kernel only through kernel::api
# and hal only through hal::syscall's types, sysdefs freely (R6, decisions 47, 52 and 56;
# cargo xtask abi-check)
check-abi:
    {{xtask}} abi-check

# the crate entry (decisions 56 and 58, the user's lock): no assembly, nothing names it but the
# image, one exported function and no other unsafe, no state, the class match closed, abi,
# kernel and hal only through their doors (cargo xtask entry-check, docs/ENTRY.md section 5)
check-entry:
    {{xtask}} entry-check

# Regenerate the system call tables from reference/.../syscalls.master (sys/lib/sysdefs/proc/syscall.rs,
# sys/kernel/syscall/{flags,names}.rs). Rerun after porting a system call. `--check` also compares the
# parameters of every function of kernel::api (sys/kernel/api/) with the master file's arguments.
gen-syscalls:
    {{xtask}} gen-syscalls

check-syscalls:
    {{xtask}} gen-syscalls --check

# Regenerate sys/lib/sysdefs/check/{arm64,amd64}.rs: the pin's C headers' values and layouts, asked
# of DevTools' clang, once per machine, for every name a `c_abi!` block of sysdefs binds, each
# asserted in every build of sysdefs for its machine
# (docs/ARCHITECTURE.md, "sysdefs against the C headers"). Rerun after changing a binding, a bound
# module's items or the OpenBSD pin; then a build evaluates them.
abi-headers:
    {{xtask}} abi-headers --arch arm64
    {{xtask}} abi-headers --arch amd64

# the same, writing nothing: those files are what the headers say; names the modules not bound yet
check-headers:
    {{xtask}} abi-headers --arch arm64 --check
    {{xtask}} abi-headers --arch amd64 --check

# the LandingZone commits after the pin and the native modules they touch (no fetch)
drift:
    {{xtask}} lz drift --security --functions

# docs/SYNC.md step 1: fetch LandingZone, then the commits to triage, security first, with the
# native modules and items each one touches
lz-sync:
    {{xtask}} lz drift --fetch --security --functions

# --- the install media (M14c) ---------------------------------------------------------

# `rd0`'s image size in sectors: the ramdisk of `bsd.rd` is built into the kernel
# (`EMIBSD_MINIROOTSIZE`, feature `miniroot`: sys/hal/mem/rdimage.rs, OpenBSD's `option MINIROOTSIZE`)
# and `cargo xtask miniroot` pads its image to exactly this (userland/miniroot.rs,
# `MINIROOT_SECTORS`: change both).
miniroot_sectors := "65536"

# The kernels the install media uses, each in a target directory of its own so the other
# builds are not redone: `bsd.rd`'s (the MULTIPROCESSOR kernel with the ramdisk compiled in,
# `rdsetroot` puts the miniroot in later) and `bsd`'s, the kernel the sets install (the same
# `--features qemu` kernel the smokes boot, MULTIPROCESSOR as every build). docs/ARCHITECTURE.md,
# "The install media". `smoke-build` builds them, so `smoke` and `ci` keep them compiling.
build-bsdrd: build-bsdrd-amd64 build-bsdrd-arm64

build-bsdrd-amd64:
    {{ if has_amd64 == "true" { "" } else { "echo 'build-bsdrd-amd64: amd64 SKIPPED (decision 44)' # " } }}EMIBSD_MINIROOTSIZE={{miniroot_sectors}} {{for_amd64}}cargo build -p entry --target {{amd64}} --features qemu,miniroot --target-dir target/bsdrd

build-bsdrd-arm64:
    EMIBSD_MINIROOTSIZE={{miniroot_sectors}} cargo build -p entry --target {{arm64}} --features qemu,miniroot --target-dir target/bsdrd

# The install media of one arch: the miniroot, `bsd.rd` and the signed sets, in
# target/install/<arch> (`cargo xtask install-media`). Needs `just userland` and `just comp`.
install-media-amd64: build-bsdrd-amd64 (build-amd64 "--features qemu") efiboot-amd64
    @{{ if has_amd64 == "true" { "" } else { "echo 'install-media-amd64: amd64 SKIPPED (decision 44)' # " } }}test -f target/comp/amd64/comp.ffs || { echo "install-media: no comp build; run just comp first"; exit 1; }
    {{no_amd64}}{{xtask}} install-media --arch amd64 --rd-kernel target/bsdrd/{{amd64}}/debug/bsd --bsd target/{{amd64}}/debug/bsd

install-media-arm64: build-bsdrd-arm64 (build-arm64 "--features qemu") efiboot-arm64
    @test -f target/comp/arm64/comp.ffs || { echo "install-media: no comp build; run just comp first"; exit 1; }
    {{xtask}} install-media --arch arm64 --rd-kernel target/bsdrd/{{arm64}}/debug/bsd --bsd target/{{arm64}}/debug/bsd

# M14c: OpenBSD's installer installs EmiBSD. Per arch (`cargo xtask install`,
# tools/xtask/src/install.rs): boots `bsd.rd` by our efiboot (BOOTX64.EFI, BOOTAA64.EFI),
# from a disk laid out as OpenBSD's miniroot image, with a fresh 3 GiB disk (`sd0`), whose
# ramdisk holds `/auto_install.conf`; `install.sub`, unmodified, starts autoinstall(8) by
# itself, partitions the disk (amd64: GPT with an EFI system partition; arm64: MBR with a FAT
# boot partition; then `disklabel -T`), newfs, fetches `bsd`, `bsd.mp`, `base80.tgz` and `comp80.tgz`
# over HTTP from this machine, checks `SHA256.sig` with signify(1) against the test key in its
# `/etc/signify`, extracts them, makes the device nodes, runs installboot(8) and says
# `CONGRATULATIONS!`; then a second boot of the plain `bsd.rd` mounts the new disk and lists
# `/bsd`, `/usr/bin/cc`, `/etc/rc`, `/usr/libexec/ld.so`, the EFI system partition and runs
# `fsck_ffs -n`. Not in `smokes`: about 3.5 minutes on amd64 once the media are made (the
# installer alone 2.5 to 3, most of it extracting the sets under TCG), and making the media
# takes minutes more (docs/ARCHITECTURE.md). Needs `just userland` and `just comp`.
smoke-install: smoke-install-amd64 smoke-install-arm64 smoke-install-arm64-acpi

smoke-install-amd64: install-media-amd64
    EMIBSD_RUN_DIR=${EMIBSD_RUN_DIR:-target/smoke/smoke-install} EMIBSD_TIMEOUT_SCALE=${EMIBSD_TIMEOUT_SCALE:-5} {{xtask}} install {{smp}} --arch amd64 --rd-kernel target/bsdrd/{{amd64}}/debug/bsd

smoke-install-arm64: install-media-arm64
    EMIBSD_RUN_DIR=${EMIBSD_RUN_DIR:-target/smoke/smoke-install} EMIBSD_TIMEOUT_SCALE=${EMIBSD_TIMEOUT_SCALE:-5} {{xtask}} install {{smp}} --arch arm64 --rd-kernel target/bsdrd/{{arm64}}/debug/bsd

# The last step of M14's criterion: the disk `smoke-install-<arch>` installed, booted through
# the loader installboot(8) put on it (efiboot, from /usr/mdec) to `login:`
# on a fresh VM with OpenBSD's /etc/rc, then `cc hello.c && ./a.out` there prints
# `hello from cc 42`. About a minute on amd64; not in `smokes`, because it needs the disk
# `smoke-install-<arch>` made.
smoke-install-boot-amd64:
    EMIBSD_RUN_DIR=${EMIBSD_RUN_DIR:-target/smoke/smoke-install} EMIBSD_TIMEOUT_SCALE=${EMIBSD_TIMEOUT_SCALE:-5} {{xtask}} install-boot {{smp}} --arch amd64

smoke-install-boot-arm64:
    EMIBSD_RUN_DIR=${EMIBSD_RUN_DIR:-target/smoke/smoke-install} EMIBSD_TIMEOUT_SCALE=${EMIBSD_TIMEOUT_SCALE:-5} {{xtask}} install-boot {{smp}} --arch arm64

# The same two arm64 runs on `virt,acpi=on` (`--acpi`, as `smoke-acpi`): the installer's VM,
# the check boot and the installed system's VM get ACPI tables and no device tree, the disks
# and vio0 on the PCI bus. The media's disk is then `sd0` and the fresh disk `sd1` (install.rs,
# `target_sd`). Own run directory (`target/smoke/smoke-install-acpi`) and logs
# (`target/install/arm64/acpi/`), so the acpi=off disk and logs stay; the two arm64 install runs
# share the miniroot's staging and run one after the other. Not in `smokes`: the install about
# 2.5 minutes once the media are made (the installer 2.5, 3.5 with the media), the boot half a
# minute (2026-10-08).
smoke-install-arm64-acpi: install-media-arm64
    EMIBSD_RUN_DIR=${EMIBSD_RUN_DIR:-target/smoke/smoke-install-acpi} EMIBSD_TIMEOUT_SCALE=${EMIBSD_TIMEOUT_SCALE:-5} {{xtask}} install {{smp}} --arch arm64 --acpi --rd-kernel target/bsdrd/{{arm64}}/debug/bsd

smoke-install-boot-arm64-acpi:
    EMIBSD_RUN_DIR=${EMIBSD_RUN_DIR:-target/smoke/smoke-install-acpi} EMIBSD_TIMEOUT_SCALE=${EMIBSD_TIMEOUT_SCALE:-5} {{xtask}} install-boot {{smp}} --arch arm64 --acpi

# --- the release images (M16g) -----------------------------------------------------------

# The images `distrib/` makes from the install media (tools/xtask/src/distrib.rs, iso9660.rs;
# docs/ARCHITECTURE.md, "The release images"), in target/install/<arch>: `install80.img`, the
# install kernel, efiboot and the sets on one disk image for a USB stick, laid out as
# `distrib/<arch>/iso/Makefile` lays it out (MBR, boot partition with efiboot, FFS1 `a` with
# `8.0/<arch>/`), needs the install media (`just userland`, `just comp`); `cd80.iso`, amd64's
# boot-only CD (`distrib/amd64/ramdisk_cd/Makefile`: `8.0/amd64/bsd.rd`, `etc/boot.conf`, an
# El Torito catalogue whose EFI image holds efiboot), needs only `bsd.rd` and so no comp build:
# `cd-iso` makes the miniroot and `bsd.rd` itself, as `install-media` does.
install-img-amd64: install-media-amd64
    {{ if has_amd64 == "true" { "" } else { "echo 'install-img-amd64: amd64 SKIPPED (decision 44)' # " } }}{{xtask}} install-img --arch amd64

install-img-arm64: install-media-arm64
    {{xtask}} install-img --arch arm64

cd-iso-amd64: build-bsdrd-amd64 efiboot-amd64
    @{{ if has_amd64 == "true" { "" } else { "echo 'cd-iso-amd64: amd64 SKIPPED (decision 44)' # " } }}test -x target/userland/amd64/host/bin/makefs || { echo "cd-iso: no makefs; run just userland first"; exit 1; }
    {{no_amd64}}{{xtask}} cd-iso --arch amd64 --rd-kernel target/bsdrd/{{amd64}}/debug/bsd

# M16g's criterion, per arch: `install80.img` attached as a USB stick (its own qemu-xhci,
# `bootindex=0`, QEMU writes to an overlay) and a fresh 2304 MB disk; the firmware boots
# efiboot from the stick, efiboot `/8.0/<arch>/bsd.rd` (amd64 by `boot.conf`'s `set image`,
# after `set tty com0` at its prompt), and OpenBSD's installer, unmodified, is answered over
# the serial console as a person answers it, with no response file, no network and no HTTP
# server: `disk` as the location of the sets, `sd1` partition `a`, `8.0/<arch>`, and yes to
# going on without `SHA256.sig` (the image has none, as OpenBSD's). It says `CONGRATULATIONS!`
# and reboots; the installed disk then boots to `login:` and compiles a program
# (`install-boot`'s check). About two minutes on amd64, four on arm64; not in `smokes`, part
# of `ci-full`. Needs `just userland` and `just comp`.
smoke-install80: smoke-install80-amd64 smoke-install80-arm64

smoke-install80-amd64: install-img-amd64
    EMIBSD_RUN_DIR=${EMIBSD_RUN_DIR:-target/smoke/smoke-install80} EMIBSD_TIMEOUT_SCALE=${EMIBSD_TIMEOUT_SCALE:-5} {{xtask}} install80 {{smp}} --arch amd64

smoke-install80-arm64: install-img-arm64
    EMIBSD_RUN_DIR=${EMIBSD_RUN_DIR:-target/smoke/smoke-install80} EMIBSD_TIMEOUT_SCALE=${EMIBSD_TIMEOUT_SCALE:-5} {{xtask}} install80 {{smp}} --arch arm64

# M16g: `cd80.iso` as q35's CD-ROM (`ide-cd` on AHCI's first port, `bootindex=0`): OVMF boots
# the El Torito EFI image, efiboot finds the CD (`cd0`), reads `etc/boot.conf` from it by
# libsa's cd9660 and loads `/8.0/amd64/bsd.rd`; the kernel attaches the drive (`cd0 at
# scsibus1`, ahci's ATAPI) and the installer asks its first question. A shell then mounts the
# CD with mount_cd9660(8) (its Rock Ridge names) and reads `etc/boot.conf`. amd64 only, as
# M16g's cd80.iso. The ISO is made by `smoke-build` (`cd-iso-amd64`). Part of `smoke`.
smoke-cd80:
    @{{no_amd64}}test -f target/install/amd64/cd80.iso || { echo "smoke-cd80: no cd80.iso; run just cd-iso-amd64"; exit 1; }
    {{xtask}} cd80 {{smp}} --arch amd64

# The gate of every commit and every slice merge: no QEMU, minutes. The smokes, `check-drift`
# and `diff-openbsd` run in `ci` at the milestone close (the user's decision of 2026-10-16:
# tests at the end of the milestone, not of each slice; .claude/rules/testing.md).
check: fmt clippy test build check-lineage check-unsafe check-hal check-abi check-entry check-syscalls check-headers

ci: fmt clippy test build smoke check-lineage check-drift check-unsafe check-hal check-abi check-entry check-syscalls check-headers

# `ci` with every `{{smp}}` recipe on four processors (`EMIBSD_NCPU=4`), not only the `smp4`
# group: four CPUs make the MP races likelier. Then the installer end to end on both archs, also
# on four processors (the user's decision of 2026-10-07): the install media made afresh from the
# tree, `smoke-install-<arch>` and `smoke-install-boot-<arch>` for amd64, arm64 and arm64 on
# ACPI, and (M16g) `smoke-install80-<arch>`, the install from `install80.img` as a USB stick,
# so every milestone close regenerates and checks the installer. Needs `just userland` and
# `just comp`. Mandatory before a milestone is marked met; its result goes in the milestone's
# closing commit (.claude/rules/testing.md). `just jobs=N ci-full` passes N on.
ci-full:
    EMIBSD_NCPU=4 {{quote(just_executable())}} jobs={{jobs}} ci
    EMIBSD_NCPU=4 {{quote(just_executable())}} {{ if has_amd64 == "true" { "smoke-install-amd64 smoke-install-boot-amd64 " } else { "" } }}\
        smoke-install-arm64 smoke-install-boot-arm64 smoke-install-arm64-acpi smoke-install-boot-arm64-acpi \
        {{ if has_amd64 == "true" { "smoke-install80-amd64 " } else { "" } }}smoke-install80-arm64

# --- the kernel's release artifact (the user's decision of 2026-11-05) ----------------------

# What EmiBSD/OS assembles with Userland's sets into the install ISO and the USB stick image:
# one `kernel-<tag>-<arch>.tar.zst` per arch, `<tag>` = `<YYYYMMDD>-<8-hex>` (the build's UTC
# date and the commit), the name OS's tools/manifest.py fetches (`<name>-<tag>-<arch>`). It
# unpacks into `kernel-<tag>-<arch>/`, whose `SHA256` (OpenBSD's format) covers every file:
# - `bsd.mp`: the release-profile MULTIPROCESSOR kernel (LTO, symbols kept), without the
#   `qemu` feature (the user's decision of 2026-11-06, after OS's install found `halt` ending
#   in QEMU's semihosting exit, which traps on a machine started without
#   `-semihosting-config`): `halt` waits for a key and init's exit panics, as OpenBSD's; the
#   only kernel (decision 40), under the one name the installer will ask for (the user's
#   decision of 2026-11-05: no `bsd`; the installer installs `bsd.mp` as `/bsd`);
# - `bsd.RAMDISK`: the same with the ramdisk compiled in and empty (feature `miniroot`,
#   `rd_root_size` = `miniroot_sectors` sectors), which `cargo xtask rdsetroot` fills with a
#   miniroot to make `bsd.rd`; both carry the ABI, linked in (decision 47);
# - `BOOTAA64.EFI`, as `just build` makes it;
# - `MANUAL.toml`: the kernel's interface inventory for Userland's manual pages, generated
#   by `cargo xtask manual` from the tree and from the serial log of the boot check below
#   (drivers configured and attached on QEMU's virt, syscalls native and absent, the
#   pages whose text is not true here);
# - `include/`: the C headers of the ABI, as OpenBSD's include/Makefile installs them from
#   sys/ (`cargo xtask include`: the pin's text, `arm64/` with `machine` linked to it); only
#   sys/syscall.h gets a tail, a `_NOSYS_<name> <number>` line per call this kernel lacks;
# - `kabi/`: sysdefs' own source without its tests, a Rust crate with no dependency
#   (`cargo xtask kabi`; a copy of it is checked for arm64 before packing);
# - `BUILDINFO`: the commit, the OpenBSD pin, the dates, the toolchain, the profiles, the
#   ramdisk's size, what MANUAL.toml, include/ and kabi/ are, and the counts of
#   `abi-headers --check` (run before the boot check) with the definitions that differ from the headers on
#   purpose.
# Built from a commit, never a working tree (`dist-clean-tree`); the release kernel boots once,
# from a per-run efiboot image with the init stand-in as /sbin/init (`--root init`, so the
# check needs `just userland`'s makefs; until the removal of Limine, 2026-11-26, a Limine
# module),
# before anything is packed (the user-mode lines of `smoke-boot` up to init's last check,
# then init's death panic, which is what a kernel without `qemu` answers to the test init's
# exit: QEMU is stopped once it is seen; the exit status is not read, since init's inet check
# needs the address vio0 only gets from `qemu`'s selftest, so it is 15 here). Files are
# dated SOURCE_DATE_EPOCH and owned by root:wheel, and BUILDINFO holds no clock time, only
# the tag's UTC day, so the same commit packs the same tar that day. The main
# session publishes it as a GitHub pre-release tagged `<tag>` (git-commits.md, Releases).
# A release names a neutral builder in the kernel's version string (`kern.version`, the boot
# banner's second line): `build@emibsd:/usr/src/sys`, as OpenBSD's releases name their build
# host, instead of the maintainer's login, machine and home (the user's decision of
# 2026-11-15); `_dist-arm64` builds with that identity.
dist-arm64:
    USER=build EMIBSD_BUILD_HOST=emibsd EMIBSD_BUILD_DIR=/usr/src/sys {{ just_executable() }} --justfile {{ justfile() }} _dist-arm64

_dist-arm64: dist-clean-tree _makefs-arm64 build-release-arm64 build-init-arm64 efiboot-arm64
    #!/usr/bin/env zsh
    set -eu
    setopt pipefail
    EMIBSD_MINIROOTSIZE={{miniroot_sectors}} cargo build -p entry --release --target {{arm64}} --features miniroot --target-dir target/bsdrd
    rm -rf target/smoke/dist
    mkdir -p target/smoke/dist
    {{xtask}} abi-headers --arch arm64 --check | tee target/smoke/dist/abi.log
    {{xtask}} abi-headers --arch amd64 --check # kabi/ carries its file too
    EMIBSD_RUN_DIR=target/smoke/dist {{xtask}} smoke {{reject}} {{smp}} --arch arm64 --kernel target/{{arm64}}/release/bsd --root init --expect-root --until-seen \
        --expect "bsd: booted on arm64" --expect "abi: 331 syscalls, 206 native" --expect "EmiBSD 8.0 (GENERIC) #" \
        --expect "Arica" --expect "init: hello from user mode" --expect "init: EmiBSD 8.0" --expect "init: processes ok" \
        --expect "init: unveil ok" --expect "panic: init died (signal 0, exit " | tee target/smoke/dist/boot.log
    rdsize=$({{xtask}} rdsetroot -s target/bsdrd/{{arm64}}/release/bsd)
    [[ "$rdsize" == "$(( {{miniroot_sectors}} * 512 ))" ]] || { echo "dist: rd_root_size is $rdsize, not {{miniroot_sectors}} sectors" >&2; exit 1; }
    commit=$(git rev-parse HEAD)
    day=$(date -u +%Y%m%d)
    tag="$day-${commit[1,8]}"
    name="kernel-$tag-arm64"
    out=target/dist/arm64
    rm -rf "$out/$name" "$out/$name.tar.zst" "$out/$name.tar.zst.sha256"
    mkdir -p "$out/$name"
    cp target/{{arm64}}/release/bsd "$out/$name/bsd.mp"
    cp target/bsdrd/{{arm64}}/release/bsd "$out/$name/bsd.RAMDISK"
    cp target/efiboot/arm64/BOOTAA64.EFI "$out/$name/BOOTAA64.EFI"
    {{xtask}} manual --arch arm64 --boot-log target/smoke/dist/boot.log --out "$out/$name/MANUAL.toml"
    {{xtask}} include --arch arm64 --out "$out/$name/include"
    {{xtask}} kabi --out "$out/$name/kabi"
    # A copy is checked: cargo writes a Cargo.lock beside the manifest.
    cp -R "$out/$name/kabi" target/smoke/dist/kabi
    cargo check --manifest-path target/smoke/dist/kabi/Cargo.toml --target {{arm64}} --target-dir target/smoke/dist/kabi-target
    abi_counts=$(sed -n 's/^abi-headers: arm64: //p' target/smoke/dist/abi.log)
    abi_differs=$(sed -n 's/^  \(.*\): differs: \([^:]*\):.*/\1: \2/p' target/smoke/dist/abi.log)
    [[ -n "$abi_counts" ]] || { echo "dist: no counts in abi-headers' output" >&2; exit 1; }
    {
        print "EmiBSD kernel $tag arm64"
        print "Commit: $commit"
        print "Built: ${day[1,4]}-${day[5,6]}-${day[7,8]} (UTC day, the tag's)"
        print "Source date: $(date -u -r $SOURCE_DATE_EPOCH +%Y-%m-%dT%H:%M:%SZ) (SOURCE_DATE_EPOCH $SOURCE_DATE_EPOCH)"
        print "Build number: $EMIBSD_BUILD"
        print "Toolchain: $(rustc -V)"
        print "LandingZone: $(sed -n 's/^Commit: //p' lz/PINNED.md)"
        print "OpenBSD: $(sed -n 's/^Commit: //p' reference/PINNED.md)"
        print "bsd.mp: release profile (LTO, symbols kept), features default (no qemu), the ABI (crate abi) linked in"
        print "bsd.RAMDISK: release profile, features default + miniroot (no qemu), rd_root_size $rdsize ($(( rdsize / 512 )) sectors), empty: cargo xtask rdsetroot fills it"
        print "BOOTAA64.EFI: dev profile, as just build makes it"
        print "MANUAL.toml: the interface inventory (drivers, syscalls, pages), cargo xtask manual, from the tree and the boot check's serial log"
        print "include/: the OpenBSD pin's C headers as include/Makefile installs them from sys/ (arm64/ and machine -> arm64), cargo xtask include; _KERNEL sections kept; sys/syscall.h ends with a _NOSYS_<name> line for each call this kernel answers with SIGSYS"
        print "kabi/: the kernel's sysdefs crate, its own source without the tests, no dependency (cargo xtask kabi); it builds for {{arm64}}, and its check/arm64.rs asserts the headers' values and layouts"
        print "abi-headers: $abi_counts; $(print -r -- "$abi_differs" | grep -c .) differences on purpose: ${(j:; :)${(f)abi_differs}}"
    } > "$out/$name/BUILDINFO"
    stamp=$(TZ=UTC date -r $SOURCE_DATE_EPOCH +%Y%m%d%H%M.%S)
    (cd "$out/$name" && { shasum -a 256 --tag BOOTAA64.EFI BUILDINFO MANUAL.toml bsd.RAMDISK bsd.mp; \
            find include kabi -type f | LC_ALL=C sort | xargs shasum -a 256 --tag; } > SHA256 \
        && chmod 644 BOOTAA64.EFI BUILDINFO MANUAL.toml SHA256 bsd.RAMDISK bsd.mp \
        && find include kabi -type d -exec chmod 755 '{}' + && find include kabi -type f -exec chmod 644 '{}' + \
        && TZ=UTC touch -t $stamp . BOOTAA64.EFI BUILDINFO MANUAL.toml SHA256 bsd.RAMDISK bsd.mp \
        && TZ=UTC find include kabi -exec touch -h -t $stamp '{}' +)
    members="$out/$name.members"
    { print -l "$name" "$name/SHA256" "$name/BUILDINFO" "$name/BOOTAA64.EFI" "$name/MANUAL.toml" "$name/bsd.RAMDISK" "$name/bsd.mp"; \
        (cd "$out" && find "$name/include" "$name/kabi" | LC_ALL=C sort); } > "$members"
    (cd "$out" && COPYFILE_DISABLE=1 tar -n --format ustar --uid 0 --gid 0 --uname root --gname wheel --no-xattrs --no-mac-metadata \
        -cf - -T "$name.members" \
        | zstd -19 -q -o "$name.tar.zst" && shasum -a 256 "$name.tar.zst" > "$name.tar.zst.sha256")
    rm -f "$members"
    rm -rf target/smoke/dist
    echo "dist: $out/$name.tar.zst"
    cat "$out/$name.tar.zst.sha256"

# A dist artifact is built from a commit: no build input may differ from HEAD.
dist-clean-tree:
    @test -z "$(git status --porcelain --untracked-files=no -- sys tools Cargo.toml Cargo.lock justfile rust-toolchain.toml .cargo)" || \
        { echo "dist: uncommitted changes to the build's inputs; commit them first" >&2; git status --short -- sys tools Cargo.toml Cargo.lock justfile rust-toolchain.toml .cargo >&2; exit 1; }
