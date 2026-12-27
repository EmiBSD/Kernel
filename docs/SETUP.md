# Setup (macOS, Apple Silicon)

Verified 2026-10-02 on Darwin 25.6 with Homebrew. Linux users: `rustup`, `qemu`, `just`
from your distribution; the rest is identical.

## The compiler is EmiBSD's own (decision 49)

The kernel is built with the toolchain DevTools releases (github.com/EmiBSD/DevTools): its
build of stable Rust and its LLVM, never rustup's official toolchain and never Homebrew's
`rust` formula (the user's decision of 2026-11-11). rustup is not used either: the justfile
puts the pinned release's `bin/` first on `PATH` and names its `rustc` (`RUSTC`), so every
recipe runs DevTools' `cargo`, `rustc`, clippy and rustfmt straight from
`~/devel/emibsd/toolchains`; a bare cargo is `just cargo <args>`. `rust-toolchain.toml` is a
tripwire only (a rustup proxy run by mistake resolves `emibsd`, never an official toolchain).
Steps 1 to 4 below are from before the switch and are no longer needed for the kernel.

## Steps

1. Remove Homebrew rust. Nothing else depends on it (`brew uses --installed rust` is empty):
   ```sh
   brew uninstall rust
   ```
2. Install the tools:
   ```sh
   brew install rustup qemu just
   brew install x86_64-elf-gdb aarch64-elf-gdb   # optional, for `just gdb-*` later
   ```
3. Put rustup and cargo on `PATH`. Add to `~/.zshrc`, then open a new shell:
   ```sh
   export PATH="$HOME/.cargo/bin:$(brew --prefix rustup)/bin:$PATH"
   ```
4. Install a default toolchain once:
   ```sh
   rustup default stable
   ```
5. In the repository, `just toolchain` fetches DevTools' pinned releases, checks their sha256
   and unpacks them into `~/devel/emibsd/toolchains` ("DevTools toolchain" below). Until it
   has run, every recipe fails (no `cargo` there): nothing falls back to another compiler.

## Verify

```sh
just rust-bin                      # ~/devel/emibsd/toolchains/rust-<pin>-aarch64-apple-darwin-arm64/bin
just cargo --version               # cargo <version> (EmiBSD DevTools)
ls "$(brew --prefix qemu)/share/qemu/"edk2-{x86_64,aarch64}-code.fd
just cargo check && just test      # host build of every crate
just cargo check -p entry --target aarch64-emibsd-none-softfloat --features qemu
just smoke                         # after milestone M0
```

## Editor

`rust-analyzer.toml` at the root configures rust-analyzer for the editor and for Claude
Code's LSP plugin alike (the user's decision of 2026-11-01): the tree is analysed as
`just build` builds it, arm64 (`aarch64-emibsd-none-softfloat`) with `--features qemu`, and
`checkOnSave` is off, so no `cargo check` runs on a save (decision 23: develop first, compile
later; nothing runs while `/tmp/emibsd/ci.lock` exists). What is left is the index and
rust-analyzer's own diagnostics; the host side (`sys/hal/arch/host`, the tests) is out of that
view, and `just clippy` checks every target regardless. The server was the toolchain's
component (`rustup component add rust-analyzer`) while the kernel was built with rustup's
toolchain; DevTools' Rust carries no `rust-analyzer` (asked of DevTools on 2026-11-11, the
user's decision), so since decision 49 the plugin has no server here until one ships. Claude
Code reaches it through the `rust-analyzer-lsp` plugin of `claude-plugins-official`
(`claude plugin install rust-analyzer-lsp@claude-plugins-official`, user scope; a session
started after the install sees it). Measured on 2026-11-01 with `rust-analyzer analysis-stats`
over the whole workspace (33 crates): the index in 6 s, the inference of every body in 158 s,
4.6 GB peak; the live server infers on demand, so that is the ceiling, not the steady state.

## What `just` expects

- `qemu-system-x86_64`, `qemu-system-aarch64` on `PATH`.
- EDK2 firmware located via `brew --prefix qemu` at runtime by `xtask` (no hardcoded paths).
  The `limine` formula is no longer needed (decision 57); `brew uninstall limine` is yours
  to run whenever you like, nothing looks for it.
- `EMIBSD_ARCHS` (decision 44): the archs built and booted, `arm64` by default; an amd64 boot
  is logged `SKIPPED (decision 44)`, never counted as a pass.
- From N10, `EMIBSD_ARCHS=amd64,arm64 just <recipe>` (or `just archs=amd64,arm64 <recipe>`)
  brings the amd64 recipes back as they are.

## Userland toolchain (M8)

`just userland` (`cargo xtask userland --arch amd64|arm64`) cross-compiles OpenBSD's own C,
unmodified, from `reference/openbsd-src`: `/usr/include`, `lib/csu`, `libc.a`, `libutil.a`,
`libm.a`, `libkvm.a`, `init(8)`, `ksh(1)`, `cat(1)`, `echo(1)`, `ls(1)`, `uname(1)`, `mount(8)`, `getty(8)`,
`login(1)`, `login_passwd(8)`, `ifconfig(8)`, `ping(8)` (and `ping6`), `route(8)`, `pfctl(8)`,
`ipsecctl(8)`, `ps(1)`, `df(1)`, `fstat(1)` and `vmstat(8)` among others, and the ffs ramdisk image `ramdisk.ffs` (made by
OpenBSD's makefs(8) and pwd_mkdb(8), built for the Mac with the same clang, as are rpcgen(1),
yacc(1), which `pfctl` and `ipsecctl`'s `parse.y` need, and lex(1) for `.l` sources, whose own
`scan.l` the Mac's `/usr/bin/lex` makes since the tree has no `initscan.c`), into
`target/userland/<arch>/`. It is not part of
`just ci`. Since 2026-11-12 (the user's decision of 2026-11-11, replacing the Apple clang and
swiftly LLD 17 approved on 2026-10-03) its tools are DevTools' LLVM, the release `just
toolchain` installs, and nothing else is installed for it:

| Tool | Default | Override | Use |
|---|---|---|---|
| DevTools' clang 23 | `$EMIBSD_LLVM_BIN/clang` | `$EMIBSD_CC` | compiles for `aarch64-unknown-openbsd` (`x86_64-unknown-openbsd` at N10), and, told the Mac's triple and SDK, builds `rpcgen`, `yacc`, `lex`, makefs and the comp set's build tools for the Mac |
| DevTools' lld 23 | `$EMIBSD_LLVM_BIN/ld.lld` | `$EMIBSD_LLVM_BIN` (the directory; the justfile exports the pinned release's `bin/`) | links static PIE executables and the shared libraries; `ld64.lld` links the Mac's build tools |
| `llvm-ar`, `llvm-ranlib`, `llvm-objcopy`, `llvm-objdump` | `$EMIBSD_LLVM_BIN/` | `$EMIBSD_LLVM_BIN` | archives, `install -s`, verification |

Without `$EMIBSD_LLVM_BIN` the build stops; it never looks for another compiler. The Mac's
build tools need the macOS SDK (`xcrun --show-sdk-path`, or `$SDKROOT`): its headers and
libc++. `/bin/sh`, `sed` and `/usr/bin/cpp` (Apple's, run by `rpcgen`) are still the system's.

The OpenBSD sources come from `$OPENBSD_SRC` if set (absolute, or relative to the repository),
else `reference/openbsd-src`, else, from a git worktree, the main checkout's
`reference/openbsd-src`. They are never written to.

Output: `sysroot/usr/{include,lib}` (what OpenBSD installs in `/usr/include` and `/usr/lib`),
`obj/` (objects, per source directory), `root/{bin,sbin}` (the executables, stripped, with
ksh's `rksh` and `sh` links, `/usr/libexec/auth/login_passwd`), `host/` (`rpcgen`, `yacc`, `lex`, `makefs`,
`pwd_mkdb`, `emibsd-bcrypt`) and `licences.txt` (the licence family of
every OpenBSD file compiled or included). The build is incremental (`.d` files and the
recorded command line of every object).

### tcpdump

`lib/libpcap` is built with the other libraries (its `scanner.l` through the host-built lex)
and `usr.sbin/tcpdump` linked `-static` into `/usr/sbin`; tcpdump's Makefile reads `iapp.h`
from `usr.sbin/hostapd`, in the sparse clone since 2026-10-04. Its privsep half chroots to
`/var/empty` as `_tcpdump` (uid and gid 76, the lines of the clone's `etc/master.passwd` and
`etc/group`).

### The test image's login

The ramdisk is a test image, not a secure system: root's password is **`emibsd`**, and the
`/etc/passwd` family is in the repository's sources (`tools/xtask/src/userland/ramdisk.rs`),
so it is public. The password is hashed with OpenBSD's own `bcrypt.c` (`$2b$`, 8 rounds, what
`encrypt(1)` gives by default) and a **fixed salt** (`EmiBSD-test-salt`,
`tools/xtask/src/userland/passwd.rs`) so that `just userland` makes the same hash every time.
`pwd.db` and `spwd.db` are made by OpenBSD's own `pwd_mkdb -p`, built for the Mac, over OpenBSD's own
`lib/libc/db`. A plain boot of the image goes multi-user (`/etc/rc`, then `getty` on `tty00` and
`login:`); `-s` on the kernel command line goes single-user (`just smoke-shell`).

`libcompiler_rt` (`gnu/lib/libcompiler_rt` over `gnu/llvm/compiler-rt`, Apache-2.0 WITH
LLVM-exception, in the sparse clone since 2026-10-03) is built and linked on both archs: arm64's
`printf` `%La` (`gdtoa/hdtoa.c`) multiplies a 128-bit `long double`, which needs `__multf3`.

M9+ adds LibreSSL (`libcrypto`, `libssl`, `libtls`), `libcurses` and `libedit`, and `ftp(1)`
and `nc(1)`. Two more of the Mac's own tools take part, nothing installed: `/usr/bin/perl`
runs libcrypto's perlasm generators (amd64's assembly) and `objects.pl`, and `/usr/bin/awk`
and `sort` run libcurses's table scripts. libcurses's `make_keys` and `make_hash` are built
for the Mac with the same clang and run during the build.

### The test CA

The first `just userland` also makes a **test CA** with the Mac's `/usr/bin/openssl` (macOS's
LibreSSL 3.3.6; `$EMIBSD_OPENSSL` overrides it) in `target/userland/test-ca/`, shared by both
archs (`tools/xtask/src/userland/testca.rs`). It is a test fixture: nothing in it is secret.

| File | What |
|---|---|
| `ca.key`, `ca.pem` | the CA, `O=EmiBSD, CN=EmiBSD test CA`, serial 1 |
| `server.key`, `server.pem` | `CN=emibsd-host`, `subjectAltName=DNS:emibsd-host`, signed by the CA, serial 2 |
| `untrusted.key`, `untrusted.pem` | the same names, self-signed, serial 3: a client must refuse it |
| `openssl.cnf` | the extensions (`CA:TRUE` for the CA, `serverAuth` for the servers) |

Keys are ECDSA P-256 and every certificate is valid for ten years from the day it was made.
The CA is kept: it is made again only when one of its files is missing
(`rm -r target/userland/test-ca` and `just userland` make a new one, with new random keys, so
the image changes too). `ca.pem` is copied into the ramdisk as `/etc/ssl/emibsd-test-ca.pem`;
the guest's clock must be within the validity (it comes from the RTC: the Mac's date).

The test servers are the Mac's `openssl s_server`, run by `cargo xtask smoke` and `smoke2` for
the length of the run with `--https-server DIR:PORT:MODE` (`tools/xtask/src/https.rs`): in
`DIR` (relative to the repository), listening on `PORT`, as `trusted` (`-WWW`: `GET /f`
answers the file `DIR/f`; `server.pem`), `untrusted` (`-WWW` with `untrusted.pem`) or `echo`
(`server.pem`; what the client sends comes back). The guest reaches them as
`emibsd-host:PORT`: on QEMU's user network 10.0.2.2 is the Mac, and slirp turns a connection
to it into one to the Mac's 127.0.0.1, so no port forwarding is configured. `just smoke-https`
uses ports 8443 (trusted), 8444 (echo) and 8445 (untrusted); they must be free.
`cargo test -p xtask -- --ignored servers_answer` checks the three modes against
`openssl s_client` on the Mac alone.

## DevTools toolchain (T3)

`just toolchain` installs the EmiBSD toolchains that DevTools releases
(github.com/EmiBSD/DevTools; the user's decision of 2026-10-31): `llvm-23.1.4+emibsd.6` (since
2026-11-07 its lld also maps `.emibsd.*` sections to the `PT_OPENBSD_*` segments; since
2026-11-08 every link through `<triple>-clang` passes `--undefined-version` and
`--ignore-function-address-equality`, as the system's libraries are linked; since
+emibsd.4 the target's libc++.so.13.0 and libc++abi.so.10.0 carry the system's sonames and the
unwinder lives inside libc++abi, with no libunwind) and `rust-1.99.1+emibsd.5` (its std links
c++abi alone for the unwinder; since +emibsd.4 `std::env::current_exe` no longer panics on
EmiBSD, which cargo needs to run there; since +emibsd.5 `--version` names the patch level and
`rust-analyzer` is in `bin/`; it moves with the LLVM),
pinned by tag and sha256 in the
justfile, fetched with `gh release download` (never "latest"), checked before unpacking, and unpacked unmodified into
`~/devel/emibsd/toolchains` (`EMIBSD_TOOLCHAINS` overrides it). Since DevTools' D-0008
(2026-11-02) each release has one tarball per target architecture, `-arm64` and `-amd64`, and
the recipe fetches both pairs. The arm64 Rust's `bin/` is what the recipes run; a command for
amd64 runs the amd64 one's (the justfile's `for_amd64`, since N10.0: only that release has a
`core` for amd64's targets; `just cargo-amd64 <args>` is a bare cargo with it); each LLVM's `bin/`
(`ld.lld`, `llvm-objcopy`, clang) is that arch's `EMIBSD_LLVM_BIN`. The kernel targets are
`aarch64-emibsd-none-softfloat` and `x86_64-emibsd-none-softfloat` (upstream's bare-metal targets
with the vendor `emibsd`); `aarch64-unknown-none-softfloat` is no longer shipped. Needs `gh`,
logged in, and `zstd` (Homebrew). Since decision 49 (2026-11-11) the kernel is built with
them, run straight from that directory with no rustup: the justfile's `arm64` is
`aarch64-emibsd-none-softfloat`, the linker is the arm64 LLVM's `ld.lld`
(`CARGO_TARGET_AARCH64_EMIBSD_NONE_SOFTFLOAT_LINKER`, exported by the justfile, as amd64's
`CARGO_TARGET_X86_64_EMIBSD_NONE_SOFTFLOAT_LINKER` is: DevTools' Rust has no `rust-lld`) and efiboot's `llvm-objcopy` is the same LLVM's. A pin bump (`just
toolchain` fetches the new release) is its own commit. The justfile's `amd64` is
`x86_64-emibsd-none-softfloat` since N10.0.

`just smoke-devtools` proves the arm64 artifacts (DevTools' T1 and T2): it builds a C, a C++ and
a static Rust hello (and the C one dynamic) with them against `target/userland/arm64/sysroot`,
adds them to a copy of the ramdisk (`cargo xtask devtools-hello`) and runs them under the
kernel. Without the toolchain it prints `SKIPPED`; it needs `just userland` and is not in
`smokes`.

## e2fsprogs (M10d)

`just smoke-ext2fs` checks the ext2 file system the guest made with OpenBSD's
`newfs_ext2fs(8)` a second time, on the Mac, with an independent implementation: e2fsprogs'
`e2fsck -fn` must find it clean (exit status 0) and `debugfs -R 'cat PATH'` must read the guest's
files back (`cargo xtask e2fsck`, `tools/xtask/src/e2fs.rs`). Install it once (the user did on
2026-10-04):

```sh
brew install e2fsprogs
```

The formula is keg-only (macOS has no ext2 of its own, but Homebrew keeps it off `PATH`), so
xtask never looks in `PATH` or a fixed directory: it runs `brew --prefix e2fsprogs` and uses
`<prefix>/sbin/e2fsck` and `<prefix>/sbin/debugfs`. When the formula is missing, the command
fails with an `xtask: e2fsprogs not found ...` line naming it. Both tools only read the disk
image (`target/disk-<arch>-ext2fs.img`): e2fsck runs with `-n`, and they reach the ext2
partition through e2fsprogs' `image?offset=BYTES` syntax, the offset found from the image's
MBR and OpenBSD disklabel, so nothing is copied or written.

## fsck_msdos (N5.7c3)

`just smoke-usb` and `just smoke-uhci` check the USB stick's FAT32 file system after the guest
wrote it (`cp` through the kernel's msdosfs) with macOS's own `fsck_msdos -n`, which must exit
0 (`cargo xtask fsck-msdos`, `tools/xtask/src/devices.rs`). Nothing is installed: xtask finds
`fsck_msdos` in `PATH` (`/sbin` on macOS) and fails with an `xtask: fsck_msdos not found ...`
line when it is not there. The tool takes no offset, so the partition is copied out of the
stick (`<image>.usb`) into `<image>.usb.fat` beside it in the run directory, which a clean
check removes; `-n` writes nothing. The run directory is `target/smoke/<recipe>/` under
`smoke-all` (`EMIBSD_RUN_DIR`) and `target/` otherwise: a plain `just smoke-usb` leaves the
stick at `target/emibsd-arm64.usb`, and a check that fails keeps its copy at
`target/emibsd-arm64.usb.fat` to look at.

## swtpm (M16e)

`just smoke-tpm` checks tpm(4) against a TPM 2.0 that QEMU emulates (`tpm-tis`, `tpm-crb`) with
`swtpm` as its backend: the software TPM that implements the TPM's commands, which QEMU reaches
over a Unix socket (`-tpmdev emulator`). Without it QEMU's TPM devices have nothing behind
their registers. Installed with the user's OK on 2026-10-08:

```sh
brew install swtpm
```

xtask finds `swtpm` in `PATH`, or under `brew --prefix swtpm`; when it is missing, `--tpm`
fails with an `xtask: swtpm not found ...` line naming the formula. Each run starts its own
`swtpm socket --tpm2` with a fresh state directory and its control socket in the run directory,
and stops it when the run ends, also on failure or timeout (`tools/xtask/src/hwopts.rs`); swtpm
also exits by itself when QEMU closes its control connection, so `pgrep swtpm` finds nothing
after a run. Only `just smoke-tpm` needs it.

## NTFS check (M10d)

`just userland` for amd64 makes `/root/images/ntfs.img` with our own generator and checks it
with macOS's own read-only NTFS driver, nothing installed: `/usr/bin/hdiutil attach -imagekey
diskimage-class=CRawDiskImage -nomount`, then `/usr/sbin/diskutil mount readOnly -mountPoint`
(macOS 26 has no `mount_ntfs` for `/sbin/mount -t ntfs`, which is tried first), as the user,
no `sudo`. The image is always unmounted and detached afterwards. A Mac without
`/System/Library/Filesystems/ntfs.fs` fails with an `xtask: ... not found` line; set
`EMIBSD_NTFS_CHECK=0` there to skip the check (a warning is printed). `cargo xtask ntfs-image
OUT --check` and `cargo test -p xtask -- --ignored macos_` run the same check alone.

## Two VMs (M9b, M9c)

`cargo xtask smoke2 --arch amd64|arm64 --kernel K ...` boots two VMs of one arch at once, for
the WireGuard and IPsec tunnels. Same tools as `smoke`; nothing new to install. Each VM has
`vio0` on QEMU's user-mode network (as in `smoke`) and `vio1` on a private link to the other
VM: QEMU's `dgram` netdev, a pair of UDP sockets on `127.0.0.1` (free ports picked per run).
The MACs are distinct: A has `52:54:00:aa:00:01` (vio0) and `52:54:00:bb:00:01` (vio1), B has
`...:02`. Each VM has its own image (`target/emibsd-<arch>-a.img`, `-b`) and EDK2 variable
store (`target/edk2-<arch>-a-vars.fd`, `-b`), rebuilt on every run.

Scripts are per VM, with the `smoke --until-seen` semantics (each `send` waits for its trigger
line, after the previous send): `--a-send-after L --a-send T`, `--a-expect L`, and the same
with `--b-`; `--both-*` lines are put in front of each VM's own. The run passes when both VMs
are done (a VM that is done stays up for the other one); a VM that is not done after
`--timeout SECS` (default 180) fails it and both transcripts are printed
(`--show-transcripts` prints them always). `just smoke-link` boots two VMs per arch, logs in as
root on both, gives `vio1` the addresses `192.168.77.1` and `.2` and pings across the link.
`just smoke-wg` builds a `wg0` tunnel on top (`10.77.0.1`/`.2`, RFC 7748's keys) with
`ifconfig(8)` and pings through it. Both need `just userland` first and are part of
`just smoke`. An ESP tunnel (M9c) uses the same outer addresses, with `ipsecctl -f` over a
file `echo`ed into place as further `--a-send`/`--b-send` pairs.

With `--b-openbsd`, VM B is the OpenBSD snapshot of `diff-openbsd` (`target/openbsd/<arch>/`,
installed by a `just diff-openbsd` run; `smoke2` fetches and installs nothing), booted under
`-snapshot` on the same link and driven by the same `--b-` and `--both-` scripts.
