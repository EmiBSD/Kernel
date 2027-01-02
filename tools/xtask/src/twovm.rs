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
//! `xtask smoke2`: two VMs of the same arch, booted concurrently on a private link: two
//! EmiBSD ones, or with `--b-openbsd` an EmiBSD one (A) and a real OpenBSD one (B).
//!
//! M9b (WireGuard) and M9c (IPsec ESP) need a tunnel between two machines. Each VM keeps its
//! `vio0` on QEMU's user-mode network and gets a second virtio-net NIC, `vio1`, on a link that
//! only the two of them share (`boot::VmLink`: a pair of localhost UDP sockets, QEMU's `dgram`
//! netdev). Both VMs boot one efiboot image (`--image` or `--kernel K --root ...`,
//! `efiboot.rs`), which each attaches with `snapshot=on` and neither writes, and each has its
//! own EDK2 variable store and persistent disks (`-a` / `-b` file suffixes), so the two QEMUs
//! never write to the same file; each types its boot line at its `boot> `.
//!
//! Each VM runs its own script, the same `send-after`/`send`/`expect` machinery as `smoke
//! --until-seen`:
//!
//! ```text
//! cargo xtask smoke2 --arch A (--image tree|init | --kernel K --root ...) [--timeout SECS] [--show-transcripts]
//!     [--b-openbsd]
//!     [--both-send-after L --both-send T]... [--both-expect L]...
//!     [--a-send-after L --a-send T]... [--a-expect L]...
//!     [--b-send-after L --b-send T]... [--b-expect L]... [--reject L]...
//! ```
//!
//! The `--both-*` lines are put in front of each VM's own (a shared login, then one command per
//! VM). The run passes once both VMs have sent everything and seen everything they expect; a
//! VM that is done keeps running until the other one is, since the other may still be talking
//! to it. A VM that is not done after the timeout, or whose QEMU exits early, fails the run;
//! both transcripts are printed then. A `--reject` line in either transcript fails the run too.
//!
//! `--b-openbsd` boots, as VM B, the OpenBSD snapshot `just diff-openbsd` installed
//! (`diffopenbsd.rs`, under `-snapshot`, so nothing done to it is kept), on the same link and
//! with the same script syntax; its efiboot boots by itself, so nothing is typed at it and
//! `--expect-root` is asked of A alone. It never fetches or installs anything.

use std::net::UdpSocket;
use std::path::Path;
use std::process::{Child, ChildStdin, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::boot::{self, Arch, VmLink};
use crate::{Result, flags, optional_flag};

/// What one VM does: the sends, in order, and the lines it must show.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Script {
    /// `(after this line, send this text)`; each trigger is looked for only after the
    /// previous text was sent.
    sends: Vec<(String, String)>,
    /// Serial lines that must appear, anywhere in the transcript.
    expects: Vec<String>,
    /// How many of `sends` went out.
    next_send: usize,
    /// Where in the transcript the next trigger is looked for.
    search_from: usize,
}

impl Script {
    /// A script that has sent nothing yet.
    pub fn new(sends: Vec<(String, String)>, expects: Vec<String>) -> Self {
        Self {
            sends,
            expects,
            next_send: 0,
            search_from: 0,
        }
    }

    /// Looks at the transcript so far; returns the text to send now, if the next trigger line
    /// has appeared. At most one text per call, as in `smoke`.
    pub fn step(&mut self, transcript: &[u8]) -> Option<String> {
        let (after, text) = self.sends.get(self.next_send)?;
        let from = self.search_from.min(transcript.len());
        let seen = String::from_utf8_lossy(&transcript[from..]).contains(after.as_str());
        if !seen {
            return None;
        }
        let text = text.clone();
        self.search_from = transcript.len();
        self.next_send += 1;
        Some(text)
    }

    /// The expected lines not in the transcript.
    pub fn missing(&self, transcript: &[u8]) -> Vec<&str> {
        let s = String::from_utf8_lossy(transcript);
        self.expects
            .iter()
            .map(String::as_str)
            .filter(|e| !s.contains(e))
            .collect()
    }

    /// Whether every text was sent and every expected line seen.
    pub fn done(&self, transcript: &[u8]) -> bool {
        self.next_send == self.sends.len() && self.missing(transcript).is_empty()
    }

    /// The trigger the script waits for, if it has sends left (for the failure report).
    pub fn waiting_for(&self) -> Option<&str> {
        self.sends.get(self.next_send).map(|(a, _)| a.as_str())
    }
}

/// The scripts of both VMs and the run's options, as the command line gave them.
#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    /// VM A's script.
    pub a: Script,
    /// VM B's script.
    pub b: Script,
    /// Per-VM time limit.
    pub timeout: Duration,
    /// Print both transcripts on success too.
    pub show_transcripts: bool,
    /// `--reject`: lines that fail the run if either VM prints them.
    pub rejects: Vec<String>,
    /// `--disk-fresh`: delete and recreate both persistent disks before booting.
    pub disk_fresh: bool,
    /// `--disks N`: persistent disks per VM (1 to `boot::MAX_DISKS`).
    pub disks: usize,
    /// `--b-openbsd`: VM B is the installed OpenBSD snapshot.
    pub b_openbsd: bool,
}

impl Plan {
    /// Expects `line` (`--expect-root`'s) of each VM that boots our image.
    fn expect_root(&mut self, line: &str) {
        self.a.expects.push(line.to_string());
        if !self.b_openbsd {
            self.b.expects.push(line.to_string());
        }
    }
}

/// The `--<who>-send-after`/`--<who>-send` pairs and `--<who>-expect` lines, with the
/// `--both-*` ones first.
fn script_for(args: &[&str], who: &str) -> Result<Script> {
    let mut sends: Vec<(String, String)> = Vec::new();
    let mut expects: Vec<String> = Vec::new();
    for prefix in ["both", who] {
        let afters = flags(args, &format!("--{prefix}-send-after"));
        let texts = flags(args, &format!("--{prefix}-send"));
        if afters.len() != texts.len() {
            return Err(format!("--{prefix}-send-after and --{prefix}-send go together").into());
        }
        sends.extend(
            afters
                .iter()
                .zip(&texts)
                .map(|(a, t)| ((*a).to_string(), t.replace("\\n", "\n"))),
        );
        expects.extend(
            flags(args, &format!("--{prefix}-expect"))
                .into_iter()
                .map(str::to_string),
        );
    }
    Ok(Script::new(sends, expects))
}

/// Parses the scripts and options of `smoke2` out of `args`.
pub fn parse_plan(args: &[&str]) -> Result<Plan> {
    let timeout = match optional_flag(args, "--timeout") {
        Some(s) => Duration::from_secs(
            s.parse::<u64>()
                .map_err(|e| format!("--timeout {s}: {e}"))?,
        ),
        None => boot::SMOKE_TIMEOUT,
    };
    let b_openbsd = args.contains(&"--b-openbsd");
    if let Some(disk) = args
        .iter()
        .find(|a| b_openbsd && matches!(**a, "--disks" | "--disk-fresh"))
    {
        return Err(format!("{disk} and --b-openbsd exclude each other").into());
    }
    Ok(Plan {
        a: script_for(args, "a")?,
        b: script_for(args, "b")?,
        timeout,
        show_transcripts: args.contains(&"--show-transcripts"),
        rejects: flags(args, "--reject")
            .into_iter()
            .map(str::to_string)
            .collect(),
        disk_fresh: args.contains(&"--disk-fresh"),
        disks: crate::disks_flag(args)?,
        b_openbsd,
    })
}

/// Two distinct free UDP ports on localhost (bound and released: QEMU binds them next).
pub(crate) fn free_udp_ports() -> Result<(u16, u16)> {
    let one = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("udp bind: {e}"))?;
    let two = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("udp bind: {e}"))?;
    let port = |s: &UdpSocket| s.local_addr().map(|a| a.port());
    Ok((
        port(&one).map_err(|e| format!("udp port: {e}"))?,
        port(&two).map_err(|e| format!("udp port: {e}"))?,
    ))
}

/// The link of VM `index` (0 = A, 1 = B) given the two ports: its own MACs, its port first.
pub(crate) fn vm_link(index: usize, ports: (u16, u16)) -> VmLink {
    let (tag, local_port, remote_port) = if index == 0 {
        ("a", ports.0, ports.1)
    } else {
        ("b", ports.1, ports.0)
    };
    VmLink {
        tag,
        user_mac: format!("52:54:00:aa:00:0{}", index + 1),
        link_mac: format!("52:54:00:bb:00:0{}", index + 1),
        local_port,
        remote_port,
    }
}

/// One running QEMU and what it printed.
struct Vm {
    tag: &'static str,
    child: Child,
    stdin: Option<ChildStdin>,
    transcript: Arc<Mutex<Vec<u8>>>,
    out_reader: Option<JoinHandle<()>>,
    err_reader: Option<JoinHandle<Vec<u8>>>,
    script: Script,
    /// Seconds into the run when the script was satisfied.
    done_at: Option<f32>,
    /// The QEMU exit status, if it exited before the script was satisfied.
    exited: Option<Option<i32>>,
    /// An efiboot boot's: types the boot line at each `boot> ` (`efiboot.rs`).
    typist: Option<crate::efiboot::BootTypist>,
}

impl Vm {
    fn snapshot(&self) -> Vec<u8> {
        self.transcript
            .lock()
            .map(|t| t.clone())
            .unwrap_or_default()
    }

    fn report(&self, serial: &str, diagnostics: &str) {
        println!("----- serial transcript (vm {}) -----", self.tag);
        print!("{serial}");
        if !serial.ends_with('\n') {
            println!();
        }
        if !diagnostics.trim().is_empty() {
            println!("----- qemu stderr (vm {}) -----", self.tag);
            print!("{diagnostics}");
        }
    }
}

/// Boots two VMs of `arch` from `boot`'s efiboot image (VM B from the OpenBSD snapshot
/// with `--b-openbsd`) and runs `plan` on them.
pub(crate) fn smoke2(boot: &Boot<'_>, mut plan: Plan) -> Result<()> {
    // `--expect-root`: both VMs find their root by the image's DUID.
    if let Some(line) = boot.efiboot.expect_root.as_ref() {
        plan.expect_root(line);
    }
    let arch = boot.arch;
    if plan.b_openbsd {
        crate::diffopenbsd::installed(boot.root, arch)
            .map_err(|e| format!("--b-openbsd: {e}; run `just diff-openbsd` first"))?;
    }
    let mut attempt = 1;
    loop {
        let ports = free_udp_ports()?;
        match run(boot, &plan, ports, attempt == LINK_ATTEMPTS)? {
            Outcome::Done => return Ok(()),
            Outcome::LinkPortTaken => {
                println!(
                    "xtask: smoke2 {}: a link port ({} or {}) was taken before QEMU bound it; \
                     booting again on two new ports",
                    arch.name(),
                    ports.0,
                    ports.1
                );
                attempt += 1;
            }
        }
    }
}

/// The `--reject` lines that end a run as soon as either VM prints one: the machine that did
/// is gone, and the other would wait for it until the time limit; `pools-EMPTY` is
/// `smoke-pfstress`'s broken capture, which leaves nothing further to learn from the run.
const FATAL: [&str; 3] = ["panic:", "splassert:", "pools-EMPTY"];

/// How long a run goes on after a [`FATAL`] line, for the console to print the rest.
const TRACE_GRACE: Duration = Duration::from_secs(10);

/// The [`FATAL`] lines of `rejects` that `serial` holds.
fn fatal<'a>(serial: &str, rejects: &[&'a str]) -> Vec<&'a str> {
    let fatal: Vec<&str> = rejects
        .iter()
        .copied()
        .filter(|r| FATAL.contains(r))
        .collect();
    boot::rejected(serial, &fatal)
}

/// How many times [`smoke2`] boots its two VMs when QEMU finds a link port taken.
/// [`free_udp_ports`] releases the ports it found before QEMU binds them, so another process
/// (another `smoke2` of `smoke-all`, or any program asking for an ephemeral port) may take one
/// in between; QEMU then exits at once with `Address already in use`.
const LINK_ATTEMPTS: u32 = 3;

/// What QEMU prints when a `dgram` netdev cannot bind its local port.
const PORT_TAKEN: &str = "Address already in use";

/// The boot arguments of a [`smoke2`] run, the same for every attempt.
pub(crate) struct Boot<'a> {
    pub root: &'a Path,
    pub arch: Arch,
    /// `--image` or `--kernel K --root ...` (`efiboot.rs`): one efiboot image both VMs
    /// attach with `snapshot=on`, and the line each types at its `boot> `.
    pub efiboot: &'a crate::efiboot::EfiBoot,
}

/// How one attempt of [`smoke2`] ended, when it did not fail.
enum Outcome {
    /// Both scripts were done: the run passed.
    Done,
    /// A VM's QEMU could not bind its link port; the run is to be tried again.
    LinkPortTaken,
}

/// One attempt of [`smoke2`] on the link `ports`. Unless it is the `last` attempt, a failure
/// caused by a taken link port is [`Outcome::LinkPortTaken`] instead of an error.
fn run(boot: &Boot<'_>, plan: &Plan, ports: (u16, u16), last: bool) -> Result<Outcome> {
    let Boot {
        root,
        arch,
        efiboot,
    } = *boot;
    let started = Instant::now();
    let limit = boot::time_limit(plan.timeout);
    let mut vms: Vec<Vm> = Vec::new();
    for (index, script) in [plan.a.clone(), plan.b.clone()].into_iter().enumerate() {
        let link = vm_link(index, ports);
        let openbsd = index == 1 && plan.b_openbsd;
        let command = if openbsd {
            crate::diffopenbsd::openbsd_qemu(root, arch, &crate::diffopenbsd::Boot::Interop(&link))
        } else {
            boot::qemu_command(
                root,
                arch,
                &efiboot.image,
                "stdio",
                Some(&link),
                &boot::Disks {
                    fresh: plan.disk_fresh,
                    count: plan.disks,
                    set: None,
                },
            )
        };
        let mut cmd = match command {
            Ok(cmd) => cmd,
            Err(e) => {
                kill_all(&mut vms);
                return Err(e);
            }
        };
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        println!("xtask: vm {}: {}", link.tag, boot::command_line(&cmd));
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                kill_all(&mut vms);
                return Err(boot::spawn_error(arch, &e).into());
            }
        };
        let stdout = child.stdout.take().ok_or("qemu stdout is not a pipe")?;
        let stderr = child.stderr.take().ok_or("qemu stderr is not a pipe")?;
        let transcript: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let out_reader = {
            let transcript = Arc::clone(&transcript);
            thread::spawn(move || boot::slurp_into(stdout, &transcript))
        };
        let err_reader = thread::spawn(move || boot::slurp(stderr));
        vms.push(Vm {
            tag: link.tag,
            stdin: child.stdin.take(),
            child,
            transcript,
            out_reader: Some(out_reader),
            err_reader: Some(err_reader),
            script,
            done_at: None,
            exited: None,
            typist: efiboot
                .boot_line
                .as_deref()
                .filter(|_| !openbsd)
                .map(|line| crate::efiboot::BootTypist::new(arch, line).with_gop(efiboot.gop)),
        });
    }

    // Poll both VMs until both are done, one failed or the time is up.
    let mut failure: Option<String> = None;
    let mut heartbeat = boot::Heartbeat::new();
    let rejects: Vec<&str> = plan.rejects.iter().map(String::as_str).collect();
    let mut died: Option<(Instant, String)> = None;
    loop {
        let bytes: usize = vms
            .iter()
            .map(|v| v.transcript.lock().map(|t| t.len()).unwrap_or(0))
            .sum();
        heartbeat.tick(&format!("{} a+b", arch.name()), bytes);
        for vm in &mut vms {
            if vm.done_at.is_some() {
                continue;
            }
            let t = vm.snapshot();
            if let (Some(typist), Some(stdin)) = (vm.typist.as_mut(), vm.stdin.as_mut())
                && let Some(text) = typist.poll(&t, Instant::now())
            {
                match boot::send_paced(stdin, &text) {
                    Ok(()) if !text.ends_with('\n') => {}
                    Ok(()) => println!(
                        "xtask: vm {}: typed {:?} at {:?} after {:.1}s",
                        vm.tag,
                        typist.line(),
                        crate::efiboot::BOOT_PROMPT,
                        started.elapsed().as_secs_f32()
                    ),
                    Err(e) => {
                        failure =
                            Some(format!("vm {}: writing to the serial console: {e}", vm.tag));
                    }
                }
            }
            if let Some(why) = vm.typist.as_ref().and_then(|t| t.refused()) {
                failure = Some(format!("vm {}: {why}", vm.tag));
            }
            if let (Some(text), Some(stdin)) = (vm.script.step(&t), vm.stdin.as_mut()) {
                let sent = boot::send_paced(stdin, &text);
                if let Err(e) = sent {
                    failure = Some(format!("vm {}: writing to the serial console: {e}", vm.tag));
                }
                println!(
                    "xtask: vm {}: sent {text:?} after {:.1}s",
                    vm.tag,
                    started.elapsed().as_secs_f32()
                );
            }
            if vm.script.done(&t) {
                vm.done_at = Some(started.elapsed().as_secs_f32());
            } else if let Ok(Some(status)) = vm.child.try_wait() {
                vm.exited = Some(status.code());
                failure = Some(format!(
                    "vm {}: qemu exited with status {:?} before its script was done",
                    vm.tag,
                    status.code()
                ));
            }
        }
        if died.is_none() {
            died = vms.iter().find_map(|vm| {
                let seen = fatal(&String::from_utf8_lossy(&vm.snapshot()), &rejects);
                (!seen.is_empty()).then(|| {
                    let lines = seen.join(" | ");
                    let what = format!("vm {}: REJECTED line(s) seen: {lines}", vm.tag);
                    (Instant::now(), what)
                })
            });
        }
        if died
            .as_ref()
            .is_some_and(|(at, _)| at.elapsed() >= TRACE_GRACE)
        {
            break;
        }
        if failure.is_some() || vms.iter().all(|v| v.done_at.is_some()) {
            break;
        }
        if started.elapsed() > limit {
            let late: Vec<String> = vms
                .iter()
                .filter(|v| v.done_at.is_none())
                .map(|v| v.tag.to_string())
                .collect();
            failure = Some(format!(
                "vm {}: timed out after {:.0}s",
                late.join(" and vm "),
                started.elapsed().as_secs_f32()
            ));
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }

    kill_all(&mut vms);
    let elapsed = started.elapsed().as_secs_f32();
    // The line that killed a machine says more than what followed from it.
    if let Some((_, what)) = died {
        failure = Some(what);
    }
    let mut outputs: Vec<(String, String)> = Vec::new();
    for vm in &mut vms {
        drop(vm.stdin.take());
        if let Some(r) = vm.out_reader.take() {
            r.join().ok();
        }
        let diagnostics = vm
            .err_reader
            .take()
            .and_then(|r| r.join().ok())
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let serial = String::from_utf8_lossy(&vm.snapshot()).into_owned();
        let seen = boot::rejected(&serial, &rejects);
        if !seen.is_empty() && failure.is_none() {
            failure = Some(format!(
                "vm {}: REJECTED line(s) seen: {}",
                vm.tag,
                seen.join(" | ")
            ));
        }
        outputs.push((serial, diagnostics));
    }
    if failure.is_some() && !last && outputs.iter().any(|(_, d)| d.contains(PORT_TAKEN)) {
        for (vm, (serial, diagnostics)) in vms.iter().zip(&outputs) {
            vm.report(serial, diagnostics);
        }
        return Ok(Outcome::LinkPortTaken);
    }
    let mut summary: Vec<String> = Vec::new();
    for (vm, (serial, diagnostics)) in vms.iter().zip(&outputs) {
        let t = serial.as_bytes();
        let missing = vm.script.missing(t);
        if failure.is_some() || plan.show_transcripts {
            vm.report(serial, diagnostics);
        }
        summary.push(match vm.done_at {
            Some(at) => format!("vm {}: done at {at:.1}s", vm.tag),
            None => format!(
                "vm {}: NOT done; waiting for {:?}, NOT seen: {}",
                vm.tag,
                vm.script.waiting_for().unwrap_or("(nothing)"),
                if missing.is_empty() {
                    "(nothing)".to_string()
                } else {
                    missing.join(" | ")
                }
            ),
        });
    }
    println!("-----");
    match failure {
        None => {
            println!(
                "smoke2 {}: ok in {elapsed:.1}s ({})",
                arch.name(),
                summary.join("; ")
            );
            Ok(Outcome::Done)
        }
        Some(why) => Err(format!("smoke2 {}: {why}; {}", arch.name(), summary.join("; ")).into()),
    }
}

fn kill_all(vms: &mut [Vm]) {
    for vm in vms {
        let _ = vm.child.kill();
        let _ = vm.child.wait();
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    fn script(sends: &[(&str, &str)], expects: &[&str]) -> Script {
        Script::new(
            sends
                .iter()
                .map(|(a, t)| ((*a).to_string(), (*t).to_string()))
                .collect(),
            expects.iter().map(|e| (*e).to_string()).collect(),
        )
    }

    #[test]
    fn script_sends_each_text_after_its_trigger_in_order() {
        let mut s = script(&[("login:", "root\n"), ("Password:", "pw\n")], &["# "]);
        assert_eq!(s.step(b"booting\n"), None);
        assert_eq!(s.step(b"booting\nlogin:"), Some("root\n".to_string()));
        // The first trigger is behind us: it does not satisfy the second pair.
        assert_eq!(s.step(b"booting\nlogin:"), None);
        assert_eq!(s.waiting_for(), Some("Password:"));
        assert_eq!(
            s.step(b"booting\nlogin: root\nPassword:"),
            Some("pw\n".to_string())
        );
        assert_eq!(s.waiting_for(), None);
        assert!(!s.done(b"login: root\nPassword:"));
        assert!(s.done(b"login: root\nPassword:\n# "));
    }

    #[test]
    fn script_trigger_must_come_after_the_previous_send() {
        let mut s = script(&[("# ", "a\n"), ("# ", "b\n")], &[]);
        assert_eq!(s.step(b"# "), Some("a\n".to_string()));
        // The same prompt again would be the old one.
        assert_eq!(s.step(b"# "), None);
        assert_eq!(s.step(b"# a\n# "), Some("b\n".to_string()));
    }

    #[test]
    fn script_without_sends_is_done_when_the_lines_are_seen() {
        let s = script(&[], &["one", "two"]);
        assert_eq!(s.missing(b"one"), vec!["two"]);
        assert!(!s.done(b"one"));
        assert!(s.done(b"two\none"));
        assert!(script(&[], &[]).done(b""));
    }

    #[test]
    fn script_search_offset_survives_a_shorter_transcript() {
        let mut s = script(&[("a", "1"), ("b", "2")], &[]);
        assert_eq!(s.step(b"xxxa"), Some("1".to_string()));
        assert_eq!(s.step(b""), None);
    }

    #[test]
    fn plan_puts_the_shared_lines_first_and_unescapes_newlines() {
        let args = [
            "--arch",
            "amd64",
            "--a-send-after",
            "# ",
            "--a-send",
            "ifconfig vio1 inet 192.168.77.1/24\\n",
            "--both-send-after",
            "login:",
            "--both-send",
            "root\\n",
            "--both-expect",
            "rc: multi-user",
            "--b-expect",
            "vio1:",
        ];
        let plan = parse_plan(&args).unwrap();
        assert_eq!(
            plan.a,
            script(
                &[
                    ("login:", "root\n"),
                    ("# ", "ifconfig vio1 inet 192.168.77.1/24\n")
                ],
                &["rc: multi-user"]
            )
        );
        assert_eq!(
            plan.b,
            script(&[("login:", "root\n")], &["rc: multi-user", "vio1:"])
        );
        assert_eq!(plan.timeout, boot::SMOKE_TIMEOUT);
        assert!(!plan.show_transcripts);
    }

    #[test]
    fn plan_reads_timeout_and_transcript_flags() {
        let plan = parse_plan(&["--timeout", "42", "--show-transcripts"]).unwrap();
        assert_eq!(plan.timeout, Duration::from_secs(42));
        assert!(plan.show_transcripts);
        assert!(parse_plan(&["--timeout", "soon"]).is_err());
    }

    #[test]
    fn plan_reads_reject_lines() {
        let plan = parse_plan(&[
            "--reject",
            "uptime went backwards",
            "--a-expect",
            "x",
            "--reject",
            "panic:",
        ])
        .unwrap();
        assert_eq!(plan.rejects, vec!["uptime went backwards", "panic:"]);
        assert!(parse_plan(&[]).unwrap().rejects.is_empty());
    }

    #[test]
    fn plan_takes_the_disk_count() {
        assert_eq!(parse_plan(&[]).unwrap().disks, 1);
        assert_eq!(parse_plan(&["--disks", "3"]).unwrap().disks, 3);
        assert!(parse_plan(&["--disks", "9"]).is_err());
    }

    #[test]
    fn plan_rejects_unpaired_sends() {
        assert!(parse_plan(&["--a-send-after", "x"]).is_err());
        assert!(parse_plan(&["--b-send", "x"]).is_err());
        assert!(parse_plan(&["--both-send-after", "x"]).is_err());
    }

    #[test]
    fn links_are_mirrored_and_macs_distinct() {
        let a = vm_link(0, (1111, 2222));
        let b = vm_link(1, (1111, 2222));
        assert_eq!((a.tag, b.tag), ("a", "b"));
        assert_eq!((a.local_port, a.remote_port), (1111, 2222));
        assert_eq!((b.local_port, b.remote_port), (2222, 1111));
        let macs = [&a.user_mac, &a.link_mac, &b.user_mac, &b.link_mac];
        for (i, x) in macs.iter().enumerate() {
            for y in &macs[i + 1..] {
                assert_ne!(x, y);
            }
        }
        // A unicast, locally assigned QEMU-prefix MAC.
        assert!(a.link_mac.starts_with("52:54:00:"));
    }

    #[test]
    fn netdev_is_a_dgram_pair_on_localhost() {
        let a = vm_link(0, (1111, 2222));
        assert_eq!(
            a.netdev(),
            "dgram,id=n1,local.type=inet,local.host=127.0.0.1,local.port=1111,\
             remote.type=inet,remote.host=127.0.0.1,remote.port=2222"
        );
    }

    #[test]
    fn fatal_lines_are_the_rejected_ones_that_kill_a_machine() {
        let rejects = [
            "uptime went backwards",
            "panic:",
            "splassert:",
            "pools-EMPTY",
        ];
        for (serial, want) in [
            ("boot\nok\n", vec![]),
            ("uptime went backwards by 1 ns\n", vec![]),
            ("x\npanic: attempt to add with overflow\n", vec!["panic:"]),
            ("splassert: yield: want 0 have 4\n", vec!["splassert:"]),
            ("pools-EMPTY\n", vec!["pools-EMPTY"]),
        ] {
            assert_eq!(fatal(serial, &rejects), want, "{serial}");
        }
        assert!(fatal("panic: x\n", &[]).is_empty());
    }

    #[test]
    fn free_ports_are_distinct() {
        let (x, y) = free_udp_ports().unwrap();
        assert_ne!(x, y);
        assert_ne!(x, 0);
    }

    #[test]
    fn plan_takes_b_openbsd_and_then_asks_the_root_line_of_a_alone() {
        let plan = parse_plan(&["--arch", "arm64"]).unwrap();
        assert!(!plan.b_openbsd);
        for (args, b_expects) in [
            (&["--arch", "arm64"][..], vec!["swap on"]),
            (&["--arch", "arm64", "--b-openbsd"][..], vec![]),
        ] {
            let mut plan = parse_plan(args).unwrap();
            assert_eq!(plan.b_openbsd, args.contains(&"--b-openbsd"));
            plan.expect_root("swap on");
            assert_eq!(plan.a.missing(b""), vec!["swap on"]);
            assert_eq!(plan.b.missing(b""), b_expects);
        }
        for disk in [&["--disk-fresh"][..], &["--disks", "2"][..]] {
            assert!(parse_plan(disk).is_ok());
            assert!(parse_plan(&[disk, &["--b-openbsd"]].concat()).is_err());
        }
    }
}
/* </TESTS> */
