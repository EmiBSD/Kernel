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
//! `xtask smoke-all`: the justfile's smoke recipes, several at a time.
//!
//! ```text
//! cargo xtask smoke-all [-j N] [--just PATH] RECIPE...
//! ```
//!
//! `just smoke` builds every kernel the recipes boot first, once and serially (`smoke-build`),
//! then hands the recipe names to this command, which runs `just --no-deps RECIPE` for each,
//! `N` (default 4) at a time. `--no-deps` keeps the recipes from rebuilding while others boot
//! the kernels they would overwrite. Each recipe runs exactly as `just RECIPE` would, with its
//! own expectations; what changes is where its files are and how long its boots may take:
//!
//! - `EMIBSD_RUN_DIR=target/smoke/RECIPE` (`boot::run_dir`): the recipe's boot images, EDK2
//!   variable stores and persistent disks live there, so two recipes never write the same
//!   file. The persistent disks stay between runs, as `target/disk-*.img` do.
//! - `EMIBSD_TIMEOUT_SCALE` (`boot::time_limit`): with more than two recipes at a time every
//!   time limit is multiplied (by `N / 2`, rounded up), since the VMs share the host's cores.
//! - The recipe's output goes to `target/smoke/RECIPE/log`; one line per recipe is printed
//!   when it ends, and the whole log of every failed recipe once all have ended. The command
//!   fails if any recipe failed.
//! - A watchdog outside the recipe (the user's decision of 2026-10-09): every limit above
//!   lives inside the recipe's own xtask process, so a process that hangs before it gets
//!   there (an `xtask smoke` was once frozen in macOS's dynamic loader, `_dyld_start`, for
//!   2 h 30 min, before `main` and so before QEMU) is stopped by nothing. `smoke-all` polls
//!   each recipe once a second and stops it when it outlives its limit, the sum of its boots'
//!   limits (`just --dry-run`: 180 s per `xtask smoke`, a `smoke2`'s `--timeout`) times the
//!   scale, plus [`LIMIT_MARGIN`]; or when its log has not grown for [`QUIET_LIMIT`] (a
//!   waiting boot prints `boot::Heartbeat`'s line once a minute, so a still log means a hung
//!   process). Stopping kills the recipe's whole process tree (`just`, its shell, `cargo`,
//!   xtask, QEMU, swtpm) with SIGKILL, appends the cause to the log, and reports the recipe as
//!   `TIMEOUT`, a failure, while the others go on.
//!
//! - `EMIBSD_XTASK` ([`XTASK_ENV`]): the recipes run xtask as `{{xtask}}` (the justfile),
//!   which is `cargo xtask` alone and, under `smoke-all`, a copy of this very binary made once
//!   in `target/smoke/bin/` before any recipe starts ([`private_xtask`]). `cargo xtask`
//!   deletes and rewrites `target/debug/xtask` on every run, even when nothing is rebuilt, and
//!   macOS's syspolicyd checks each exec of an ad-hoc signed binary by its path, after the
//!   exec: when one recipe's `cargo` replaced the file while another's had just exec'd it,
//!   syspolicyd found it gone and Gatekeeper killed the new process (`Terminating process due
//!   to Gatekeeper rejection`, signal 9: smoke-efiboot, 2026-11-06), or read it half-written
//!   and crashed (SIGSEGV in `Security::Universal::architecture()`), and the exec it was
//!   checking then waited in `_dyld_start` forever (smoke-wg's still log, 2026-11-05). The
//!   copy is never rewritten while the recipes run.
//!
//! The rest of what runs at once was made per run before: `smoke2`'s link ports are free
//! ports asked of the system (and asked again if QEMU finds one taken), its VMs have their
//! own `-a`/`-b` files. The HTTPS test servers' ports are fixed, but only `smoke-https` uses
//! them. Recipes start longest first, by the time each took last (`target/smoke/RECIPE/seconds`),
//! so a long one does not start last.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::Result;
use crate::{boot, waiting};

/// Recipes run at once unless `-j` says otherwise.
pub const DEFAULT_JOBS: usize = 4;

/// The most recipes `-j` may run at once.
pub const MAX_JOBS: usize = 32;

/// Added to a recipe's summed boot limits before the watchdog stops it: what runs between
/// the boots (`cargo` starting xtask, disk images, `nvme-root`, `e2fsck`).
const LIMIT_MARGIN: Duration = Duration::from_secs(300);

/// A recipe whose log has not grown for this long is stopped (the user's figure).
const QUIET_LIMIT: Duration = Duration::from_secs(600);

/// The environment variable that hands the recipes the xtask binary to run (the justfile's
/// `xtask` variable; the module documentation says why).
pub const XTASK_ENV: &str = "EMIBSD_XTASK";

/// A recipe's boot limits when `just --dry-run` shows none (it failed, or the recipe boots
/// through something else): one hour, before the scale.
const UNKNOWN_BOOTS: Duration = Duration::from_secs(3600);

/// `smoke-all`'s arguments: `-j N`, `--just PATH` and the recipe names, in any order.
#[derive(Debug, PartialEq, Eq)]
pub struct Args<'a> {
    pub jobs: usize,
    pub just: &'a str,
    pub recipes: Vec<&'a str>,
}

/// Parses `smoke-all`'s arguments (after the subcommand's name).
pub fn parse_args<'a>(args: &[&'a str]) -> Result<Args<'a>> {
    let mut parsed = Args {
        jobs: DEFAULT_JOBS,
        just: "just",
        recipes: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(&a) = it.next() {
        match a {
            "-j" | "--jobs" => {
                let v = it.next().ok_or("smoke-all: -j needs a number")?;
                parsed.jobs = match v.parse::<usize>() {
                    Ok(n) if (1..=MAX_JOBS).contains(&n) => n,
                    _ => {
                        return Err(format!(
                            "smoke-all: -j {v}: expected a number from 1 to {MAX_JOBS}"
                        )
                        .into());
                    }
                };
            }
            "--just" => parsed.just = it.next().ok_or("smoke-all: --just needs a path")?,
            flag if flag.starts_with('-') => {
                return Err(format!("smoke-all: unknown flag {flag}").into());
            }
            recipe => parsed.recipes.push(recipe),
        }
    }
    Ok(parsed)
}

/// How one recipe ended.
struct Finished {
    recipe: String,
    ok: bool,
    /// Stopped by the watchdog (`why` says which limit).
    timeout: bool,
    /// Boots that were booted again after a known firmware bug (`boot::FIRMWARE_FLAKES`).
    retries: usize,
    /// Boots logged `SKIPPED (decision 44)` (`boot::SKIPPED_LINE`): an amd64 boot while
    /// `$EMIBSD_ARCHS` leaves amd64 out.
    skipped: usize,
    /// Boots that wait for the step of N10 that converts the recipe to amd64 (`waiting`).
    waiting: usize,
    /// Boots of amd64 whose time counter is the TSC, and those that said why it is not.
    tsc: (usize, usize),
    /// Boots that ran and passed (their `smoke A: ok in` / `smoke2 A: ok in` line).
    ran: usize,
    seconds: f32,
    log: PathBuf,
    why: String,
}

impl Finished {
    /// A recipe that passed without one boot running: every boot of it was skipped.
    fn all_skipped(&self) -> bool {
        self.ok && self.skipped + self.waiting > 0 && self.ran == 0
    }
}

/// `(skipped, waiting, ran)` boots in a recipe's `log`: the `<who>: <arch> SKIPPED (decision 44)`
/// lines of `boot::skip_disabled`, the `<who>: amd64 SKIPPED (N10....)` lines of `waiting::skip`
/// and the `smoke <arch>: ok in` / `smoke2 <arch>: ok in` lines of a boot that passed.
fn boot_counts(log: &str) -> (usize, usize, usize) {
    let mut skipped = 0;
    let mut waiting = 0;
    let mut ran = 0;
    for line in log.lines() {
        if line.contains(boot::SKIPPED_LINE) {
            skipped += 1;
        } else if line.contains(": amd64 SKIPPED (N10.") {
            waiting += 1;
        } else if (line.starts_with("smoke ") || line.starts_with("smoke2 "))
            && line.contains(": ok in ")
        {
            ran += 1;
        }
    }
    (skipped, waiting, ran)
}

/// The boots in a recipe's `log` whose time counter is amd64's TSC, and those that could not measure it
/// (`selftest::time::clocks_agree`). Only what a console says counts: a boot's command has the same
/// texts in its `--expect`. A boot with no counter to measure it against (`Untried`) is neither.
fn tsc_counts(log: &str) -> (usize, usize) {
    let mut counts = (0, 0);
    for line in log.lines().map(str::trim_start) {
        if line.starts_with("selftest: time counter tsc of ") {
            counts.0 += 1;
        } else if line.starts_with("selftest: tsc not chosen: ") && !line.contains("Untried") {
            counts.1 += 1;
        }
    }
    counts
}

/// Whether the TSC was measured in none of the boots that tried. A busy host spoils the measurement of a
/// boot, which passes then (`--expect-any`); one that never works must not. Every boot of the list that
/// prints either line counts, so a list with one or two of them can fail here by chance on a busy Mac.
fn never_measured((chosen, not): (usize, usize)) -> bool {
    chosen == 0 && not > 0
}

/// Runs `recipes` with `just` (`just_bin`), `jobs` at a time; see the module documentation.
pub fn smoke_all(root: &Path, jobs: usize, just_bin: &str, recipes: &[&str]) -> Result<()> {
    if recipes.is_empty() {
        return Err("smoke-all: no recipes given".into());
    }
    let base = root.join("target").join("smoke");
    let xtask = private_xtask(&base)?;
    let scale = timeout_scale(jobs);
    let queue: VecDeque<String> = order(&base, recipes).into_iter().collect();
    let total = queue.len();
    println!(
        "smoke-all: {total} recipes, {jobs} at a time, time limits x{scale}; logs in {}/<recipe>/log",
        base.display()
    );
    let queue = Arc::new(Mutex::new(queue));
    let (tx, rx) = mpsc::channel::<Finished>();
    let started = Instant::now();
    let mut workers = Vec::new();
    for _ in 0..jobs.min(total) {
        let queue = Arc::clone(&queue);
        let tx = tx.clone();
        let root = root.to_path_buf();
        let base = base.clone();
        let just_bin = just_bin.to_string();
        let xtask = xtask.clone();
        workers.push(thread::spawn(move || {
            loop {
                let next = queue.lock().ok().and_then(|mut q| q.pop_front());
                let Some(recipe) = next else {
                    break;
                };
                let limit = recipe_limit(&root, &just_bin, &xtask, &recipe, scale);
                let done = run_recipe(&root, &base, &just_bin, &xtask, &recipe, scale, limit);
                if tx.send(done).is_err() {
                    break;
                }
            }
        }));
    }
    drop(tx);

    let mut failed: Vec<Finished> = Vec::new();
    let mut count = 0;
    let mut retried: Vec<String> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut boots_skipped = 0;
    let mut steps: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut tsc = (0, 0);
    for done in rx {
        count += 1;
        tsc = (tsc.0 + done.tsc.0, tsc.1 + done.tsc.1);
        if done.retries > 0 {
            retried.push(format!("{} ({})", done.recipe, done.retries));
        }
        boots_skipped += done.skipped;
        if let Some(step) = waiting::step_of(&done.recipe).filter(|_| done.waiting > 0) {
            *steps.entry(step).or_default() += done.waiting;
        }
        if done.all_skipped() {
            skipped.push(done.recipe.clone());
        }
        println!(
            "smoke-all: [{count:>2}/{total}] {} {:<16} {:>6.1}s{}{}{}",
            if done.all_skipped() {
                "SKIPPED"
            } else if done.ok {
                "ok  "
            } else if done.timeout {
                "TIMEOUT"
            } else {
                "FAIL"
            },
            done.recipe,
            done.seconds,
            if done.ok {
                String::new()
            } else {
                format!("  ({})", done.why)
            },
            if done.retries > 0 {
                format!("  [{} firmware retry]", done.retries)
            } else {
                String::new()
            },
            if done.skipped + done.waiting > 0 {
                format!("  [{} skipped]", done.skipped + done.waiting)
            } else {
                String::new()
            }
        );
        if !done.ok {
            failed.push(done);
        }
    }
    for w in workers {
        let _ = w.join();
    }
    let elapsed = started.elapsed().as_secs();
    for f in &failed {
        println!();
        println!("===== {} FAILED: {} =====", f.recipe, f.log.display());
        match fs::read(&f.log) {
            Ok(bytes) => print!("{}", String::from_utf8_lossy(&bytes)),
            Err(e) => println!("(cannot read the log: {e})"),
        }
        println!("===== end of {} =====", f.recipe);
    }
    if !retried.is_empty() {
        println!(
            "smoke-all: booted again after a known firmware bug (docs/EXTERNAL_BUGS.md): {}",
            retried.join(" ")
        );
    }
    if tsc != (0, 0) {
        println!(
            "smoke-all: amd64's time counter was the TSC in {} boot(s), and in {} it was not measured{}",
            tsc.0,
            tsc.1,
            if never_measured(tsc) {
                ": FAILED, none measured it"
            } else {
                ""
            }
        );
    }
    let names: Vec<&str> = failed.iter().map(|f| f.recipe.as_str()).collect();
    println!(
        "{}",
        summary_line(
            total,
            failed.len(),
            &skipped,
            boots_skipped,
            &steps,
            elapsed,
            &names
        )
    );
    if failed.is_empty() && never_measured(tsc) {
        Err("smoke-all: no boot of amd64 measured its TSC".into())
    } else if failed.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "smoke-all: {} recipe(s) failed: {}",
            failed.len(),
            names.join(" ")
        )
        .into())
    }
}

/// Copies the running xtask (`target/debug/xtask`, which no recipe has run yet) to
/// `base/bin/xtask`, the binary the recipes run through [`XTASK_ENV`]: written under a
/// temporary name and renamed into place, so the path never names a partial file.
fn private_xtask(base: &Path) -> Result<PathBuf> {
    let me = std::env::current_exe().map_err(|e| format!("smoke-all: this xtask's path: {e}"))?;
    let dir = base.join("bin");
    fs::create_dir_all(&dir).map_err(|e| format!("smoke-all: {}: {e}", dir.display()))?;
    let tmp = dir.join(format!("xtask.{}", std::process::id()));
    let dest = dir.join("xtask");
    fs::copy(&me, &tmp)
        .map_err(|e| format!("smoke-all: {} -> {}: {e}", me.display(), tmp.display()))?;
    fs::rename(&tmp, &dest).map_err(|e| format!("smoke-all: {}: {e}", dest.display()))?;
    Ok(dest)
}

/// The closing line: as ever when no boot was skipped; with skips (decision 44) the recipes
/// that booted nothing are counted apart, never as passed, and named like the failed ones; the
/// boots of `steps` wait each for its step of N10, which is named with their count.
fn summary_line(
    total: usize,
    failed: usize,
    skipped: &[String],
    boots_skipped: usize,
    steps: &BTreeMap<&'static str, usize>,
    elapsed: u64,
    failed_names: &[&str],
) -> String {
    let waiting: usize = steps.values().sum();
    let mut line = if boots_skipped + waiting == 0 {
        format!(
            "smoke-all: {} of {total} passed in {}m{:02}s",
            total - failed,
            elapsed / 60,
            elapsed % 60
        )
    } else {
        format!(
            "smoke-all: {} of {total} passed, {} skipped{}, {} boot(s) skipped in {}m{:02}s",
            total - failed - skipped.len(),
            skipped.len(),
            if waiting == 0 { " (decision 44)" } else { "" },
            boots_skipped + waiting,
            elapsed / 60,
            elapsed % 60
        )
    };
    if !skipped.is_empty() {
        line += &format!("; SKIPPED: {}", skipped.join(" "));
    }
    if waiting > 0 {
        let mut waits: Vec<String> = waiting::steps()
            .filter_map(|(s, _)| steps.get(s).map(|n| format!("{s} {n}")))
            .collect();
        if boots_skipped > 0 {
            waits.push(format!("decision 44 {boots_skipped}"));
        }
        line += &format!("; boots that wait: {}", waits.join(", "));
    }
    if !failed_names.is_empty() {
        line += &format!("; FAILED: {}", failed_names.join(" "));
    }
    line
}

/// The time-limit factor for `jobs` recipes at a time: 1 up to two, then `jobs / 2` rounded
/// up (2 for the default 4), at most 10.
fn timeout_scale(jobs: usize) -> usize {
    jobs.div_ceil(2).clamp(1, 10)
}

/// `recipes` longest first, by the seconds each took last time; recipes never timed come
/// first, in the given order (they may be long). Duplicates are dropped.
fn order(base: &Path, recipes: &[&str]) -> Vec<String> {
    let mut seen: Vec<&str> = Vec::new();
    for r in recipes {
        if !seen.contains(r) {
            seen.push(r);
        }
    }
    let last = |r: &str| -> Option<f32> {
        fs::read_to_string(base.join(r).join("seconds"))
            .ok()
            .and_then(|s| s.trim().parse::<f32>().ok())
    };
    let mut timed: Vec<(String, Option<f32>)> =
        seen.iter().map(|r| (r.to_string(), last(r))).collect();
    sort_longest_first(&mut timed);
    timed.into_iter().map(|(r, _)| r).collect()
}

/// Untimed entries first (stable), then by time, longest first.
fn sort_longest_first(v: &mut [(String, Option<f32>)]) {
    v.sort_by(|a, b| match (a.1, b.1) {
        (None, None) => std::cmp::Ordering::Equal,
        (None, Some(_)) => std::cmp::Ordering::Less,
        (Some(_), None) => std::cmp::Ordering::Greater,
        (Some(x), Some(y)) => y.total_cmp(&x),
    });
}

/// The watchdog's limit for `recipe`: its boots' limits from `just --dry-run`
/// ([`boot_limits`]) times `scale`, plus [`LIMIT_MARGIN`].
fn recipe_limit(root: &Path, just_bin: &str, xtask: &Path, recipe: &str, scale: usize) -> Duration {
    let shown = Command::new(just_bin)
        .args(["--no-deps", "--dry-run", recipe])
        .current_dir(root)
        .env(XTASK_ENV, xtask)
        .stdin(Stdio::null())
        .output();
    let boots = match shown {
        Ok(o) if o.status.success() => {
            // `just` prints the commands of a dry run on stderr.
            let text = String::from_utf8_lossy(&o.stderr).into_owned()
                + &String::from_utf8_lossy(&o.stdout);
            boot_limits(&text)
        }
        _ => None,
    };
    boots.unwrap_or(UNKNOWN_BOOTS) * u32::try_from(scale).unwrap_or(10) + LIMIT_MARGIN
}

/// (A skipped boot is counted too, since `just --dry-run` cannot know `$EMIBSD_ARCHS` per
/// line: the limit is larger than needed, which is harmless.)
///
/// The sum of the time limits of the boots in a recipe's commands: its `--timeout` (or
/// `boot::SMOKE_TIMEOUT`) for each `xtask smoke` and each `xtask smoke2`, xtask
/// being `cargo xtask` or the path of the binary, quoted or not ([`XTASK_ENV`]). `None` when
/// there is no boot.
fn boot_limits(commands: &str) -> Option<Duration> {
    let mut sum = Duration::ZERO;
    let mut boots = 0;
    for line in commands.lines() {
        let mut words = line.split_whitespace();
        if words
            .by_ref()
            .skip_while(|w| !is_xtask(w))
            .nth(1)
            .filter(|c| *c == "smoke" || *c == "smoke2")
            .is_none()
        {
            continue;
        }
        let mut limit = boot::SMOKE_TIMEOUT;
        let mut rest = words;
        while let Some(w) = rest.next() {
            if w == "--timeout"
                && let Some(s) = rest.next().and_then(|v| v.parse::<u64>().ok())
            {
                limit = Duration::from_secs(s);
            }
        }
        sum += limit;
        boots += 1;
    }
    (boots > 0).then_some(sum)
}

/// `cargo xtask`'s second word, or the path of an xtask binary (`'/k/target/smoke/bin/xtask'`).
fn is_xtask(word: &str) -> bool {
    let word = word.trim_matches('\'');
    word == "xtask" || word.ends_with("/xtask")
}

/// Why the watchdog stops a recipe that has run `elapsed` with a log still for `quiet`, if
/// it does.
fn watchdog(elapsed: Duration, quiet: Duration, limit: Duration) -> Option<String> {
    if elapsed > limit {
        Some(format!(
            "over its limit of {}s (its boots' limits x the scale, + {}s)",
            limit.as_secs(),
            LIMIT_MARGIN.as_secs()
        ))
    } else if quiet >= QUIET_LIMIT {
        Some(format!("its log has not grown for {}s", quiet.as_secs()))
    } else {
        None
    }
}

/// `root` and every process below it in `table` (pid, parent pid pairs), parents first.
fn descendants(table: &[(u32, u32)], root: u32) -> Vec<u32> {
    let mut found = vec![root];
    let mut i = 0;
    while i < found.len() {
        let parent = found[i];
        for &(pid, ppid) in table {
            if ppid == parent && !found.contains(&pid) {
                found.push(pid);
            }
        }
        i += 1;
    }
    found
}

/// SIGKILLs `root` and its whole process tree, read from `ps` once, parents first, so none
/// of them starts another process meanwhile. A tree, not a process group: a recipe in a
/// group of its own would no longer get the terminal's Ctrl-C. Returns what `ps` said of
/// those processes just before (state, CPU, wait channel, command), for the log: where a
/// hung recipe was stuck. The listing is one `ps` of every process, cut down here to the
/// tree's lines: macOS's `ps -p` takes a list of pids, OpenBSD's (so EmiBSD's) only one.
fn kill_tree(root: u32) -> String {
    let table: Vec<(u32, u32)> = Command::new("ps")
        .args(["-axo", "pid=,ppid="])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter_map(|l| {
                    let mut w = l.split_whitespace();
                    Some((w.next()?.parse().ok()?, w.next()?.parse().ok()?))
                })
                .collect()
        })
        .unwrap_or_default();
    let pids: Vec<String> = descendants(&table, root)
        .iter()
        .map(u32::to_string)
        .collect();
    let listing = Command::new("ps")
        .args(["-axo", "pid,ppid,etime,%cpu,state,wchan,command"])
        .output()
        .map(|o| tree_lines(&String::from_utf8_lossy(&o.stdout), &pids))
        .unwrap_or_default();
    let _ = Command::new("kill")
        .arg("-KILL")
        .args(&pids)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    listing
}

/// The header of a `ps` listing whose first column is the pid, and its lines for `pids`.
fn tree_lines(ps: &str, pids: &[String]) -> String {
    let mut out = String::new();
    for (n, line) in ps.lines().enumerate() {
        let pid = line.split_whitespace().next().unwrap_or("");
        if n == 0 || pids.iter().any(|p| p == pid) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Runs `just --no-deps recipe` with its own run directory and log, under the watchdog
/// (`limit`, [`QUIET_LIMIT`]); never fails itself, the result says how the recipe ended.
fn run_recipe(
    root: &Path,
    base: &Path,
    just_bin: &str,
    xtask: &Path,
    recipe: &str,
    scale: usize,
    limit: Duration,
) -> Finished {
    let dir = base.join(recipe);
    let log = dir.join("log");
    let started = Instant::now();
    let finish = |ok: bool, why: String| Finished {
        recipe: recipe.to_string(),
        ok,
        timeout: false,
        retries: 0,
        skipped: 0,
        waiting: 0,
        tsc: (0, 0),
        ran: 0,
        seconds: started.elapsed().as_secs_f32(),
        log: log.clone(),
        why,
    };
    if let Err(e) = fs::create_dir_all(&dir) {
        return finish(false, format!("{}: {e}", dir.display()));
    }
    let mut out = match File::create(&log) {
        Ok(f) => f,
        Err(e) => return finish(false, format!("{}: {e}", log.display())),
    };
    let _ = writeln!(
        out,
        "smoke-all: watchdog: {recipe} stops after {}s, or {}s without output",
        limit.as_secs(),
        QUIET_LIMIT.as_secs()
    );
    let err = match out.try_clone() {
        Ok(f) => f,
        Err(e) => return finish(false, format!("{}: {e}", log.display())),
    };
    let spawned = Command::new(just_bin)
        .args(["--no-deps", recipe])
        .current_dir(root)
        .env(boot::RUN_DIR_ENV, &dir)
        .env(boot::TIMEOUT_SCALE_ENV, scale.to_string())
        .env(XTASK_ENV, xtask)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn();
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => return finish(false, format!("{just_bin}: {e}")),
    };
    let mut size = 0;
    let mut grew = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Ok(s),
            Ok(None) => {}
            Err(e) => break Err(e),
        }
        let now = fs::metadata(&log).map(|m| m.len()).unwrap_or(0);
        if now != size {
            size = now;
            grew = Instant::now();
        }
        if let Some(why) = watchdog(started.elapsed(), grew.elapsed(), limit) {
            let listing = kill_tree(child.id());
            let _ = child.wait();
            if let Ok(mut f) = OpenOptions::new().append(true).open(&log) {
                let _ = writeln!(
                    f,
                    "\nsmoke-all: watchdog: {recipe} {why}; killed its process tree:\n{listing}"
                );
            }
            let mut done = finish(false, why);
            done.timeout = true;
            return done;
        }
        thread::sleep(Duration::from_secs(1));
    };
    let mut done = match status {
        Ok(s) if s.success() => finish(true, String::new()),
        Ok(s) => finish(false, format!("just exited with {s}")),
        Err(e) => finish(false, format!("{just_bin}: {e}")),
    };
    let text = fs::read_to_string(&log).unwrap_or_default();
    done.retries = text.matches(boot::FIRMWARE_RETRY_MARKER).count();
    (done.skipped, done.waiting, done.ran) = boot_counts(&text);
    done.tsc = tsc_counts(&text);
    if done.ok {
        let _ = fs::write(dir.join("seconds"), format!("{:.1}\n", done.seconds));
        remove_boot_files(&dir);
    }
    done
}

/// Removes what a passed recipe's boots rebuild anyway (boot images, EDK2 variable stores),
/// keeping the persistent disks and the log. A failed recipe keeps everything.
fn remove_boot_files(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        let boot_image = name.starts_with("emibsd-") && name.ends_with(".img");
        let vars = name.starts_with("edk2-") && name.ends_with("-vars.fd");
        if boot_image || vars {
            let _ = fs::remove_file(e.path());
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skipped_and_passed_boots_are_counted_from_the_log() {
        let skip = "smoke: amd64 SKIPPED (decision 44): EMIBSD_ARCHS=unset\n";
        let ok = "smoke arm64: ok in 12.0s (3 expected line(s) seen, exit status 33)\n";
        let ok2 = "smoke2 arm64: ok in 40.0s (x)\n";
        let wait = "smoke2: amd64 SKIPPED (N10.6.9): that step converts this recipe\n";
        assert_eq!(boot_counts(""), (0, 0, 0));
        assert_eq!(boot_counts(&format!("{skip}xtask: q\n{ok}")), (1, 0, 1));
        assert_eq!(boot_counts(skip), (1, 0, 0));
        assert_eq!(boot_counts(&format!("{ok}{ok2}")), (0, 0, 2));
        assert_eq!(boot_counts(&format!("{wait}{wait}{ok}")), (0, 2, 1));
        assert_eq!(
            boot_counts("smoke2: amd64 SKIPPED (decision 44): x\n"),
            (1, 0, 0)
        );
    }

    fn fin(ok: bool, skipped: usize, waiting: usize, ran: usize) -> Finished {
        Finished {
            recipe: "r".into(),
            ok,
            timeout: false,
            retries: 0,
            skipped,
            waiting,
            tsc: (0, 0),
            ran,
            seconds: 0.0,
            log: PathBuf::new(),
            why: String::new(),
        }
    }

    #[test]
    fn a_tsc_that_no_boot_measures_is_a_failure() {
        let good = "  selftest: time counter tsc of 1000000000 Hz, quality 2000\n";
        let bad = "  selftest: time counter acpihpet0 of 100000000 Hz, quality 1000\n\
                   \x20 selftest: tsc not chosen: no measurement had more than 0 good rounds of 3\n";
        assert_eq!(tsc_counts(&format!("{good}{bad}{good}")), (2, 1));
        assert!(never_measured(tsc_counts(bad)));
        assert!(!never_measured(tsc_counts(&format!("{bad}{bad}{good}"))));
        // arm64's boots, or none.
        assert!(!never_measured(tsc_counts("")));
        // The console's own carriage return, the command of the boot, and a boot without ACPI.
        let console = "  \rselftest: time counter tsc of 999990001 Hz, quality 2000\r\n";
        assert_eq!(tsc_counts(console), (1, 0));
        let command = "xtask smoke --expect 'selftest: time counter tsc of ' \
                       --expect-any 'selftest: tsc not chosen: '\n";
        assert_eq!(tsc_counts(command), (0, 0));
        assert!(never_measured(tsc_counts(&format!("{command}{bad}"))));
        assert_eq!(tsc_counts("  selftest: tsc not chosen: Untried\n"), (0, 0));
    }

    #[test]
    fn a_recipe_is_skipped_only_when_nothing_booted() {
        assert!(!fin(true, 1, 0, 1).all_skipped());
        assert!(!fin(true, 0, 1, 1).all_skipped());
        assert!(fin(true, 2, 0, 0).all_skipped());
        assert!(fin(true, 0, 1, 0).all_skipped());
        assert!(!fin(true, 0, 0, 0).all_skipped());
        assert!(!fin(false, 1, 1, 0).all_skipped());
    }

    #[test]
    fn the_summary_counts_skips_apart_and_is_as_before_without() {
        let none = BTreeMap::new();
        assert_eq!(
            summary_line(5, 1, &[], 0, &none, 125, &["a"]),
            "smoke-all: 4 of 5 passed in 2m05s; FAILED: a"
        );
        assert_eq!(
            summary_line(5, 0, &[], 0, &none, 60, &[]),
            "smoke-all: 5 of 5 passed in 1m00s"
        );
        let s = vec!["smoke-x".to_string()];
        assert_eq!(
            summary_line(5, 0, &s, 3, &none, 60, &[]),
            "smoke-all: 4 of 5 passed, 1 skipped (decision 44), 3 boot(s) skipped in 1m00s; \
             SKIPPED: smoke-x"
        );
        // One skipped and one passed boot in a recipe: it passes, 1 boot skipped.
        assert_eq!(
            summary_line(2, 0, &[], 1, &none, 5, &[]),
            "smoke-all: 2 of 2 passed, 0 skipped (decision 44), 1 boot(s) skipped in 0m05s"
        );
        // Boots that wait are counted by their step, in the order of the steps.
        let steps = BTreeMap::from([("N10.6.10", 1), ("N10.6.9", 2), ("N10.6.6", 1)]);
        assert_eq!(
            summary_line(5, 0, &s, 0, &steps, 60, &[]),
            "smoke-all: 4 of 5 passed, 1 skipped, 4 boot(s) skipped in 1m00s; SKIPPED: smoke-x; \
             boots that wait: N10.6.6 1, N10.6.9 2, N10.6.10 1"
        );
        assert_eq!(
            summary_line(3, 0, &[], 2, &BTreeMap::from([("N10.6.6", 1)]), 5, &[]),
            "smoke-all: 3 of 3 passed, 0 skipped, 3 boot(s) skipped in 0m05s; \
             boots that wait: N10.6.6 1, decision 44 2"
        );
    }

    #[test]
    fn args_take_jobs_just_and_recipes_in_any_order() {
        let a = parse_args(&["smoke-a", "-j", "6", "smoke-b", "--just", "/x/just"]).unwrap();
        assert_eq!(
            a,
            Args {
                jobs: 6,
                just: "/x/just",
                recipes: vec!["smoke-a", "smoke-b"],
            }
        );
        let d = parse_args(&["smoke-a"]).unwrap();
        assert_eq!((d.jobs, d.just), (DEFAULT_JOBS, "just"));
        assert!(parse_args(&["-j", "0", "smoke-a"]).is_err());
        assert!(parse_args(&["-j", "x"]).is_err());
        assert!(parse_args(&["-j"]).is_err());
        assert!(parse_args(&["--bogus", "smoke-a"]).is_err());
    }

    #[test]
    fn boot_limits_add_up_the_recipes_boots() {
        let cmds = "test -f target/userland/amd64/ramdisk.ffs || exit 1\n\
            cargo xtask smoke --arch amd64 --send 'x --timeout 9\\n'\n\
            cargo xtask nvme-root --arch amd64 target/x.img\n\
            cargo xtask smoke2 --arch arm64 --timeout 400 --both-expect ok\n\
            cargo xtask smoke2 --arch amd64\n";
        // 180 (a smoke's --timeout-like text is not smoke2's flag) + 400 + 180.
        assert_eq!(boot_limits(cmds), Some(Duration::from_secs(760)));
        assert_eq!(boot_limits("cargo xtask smoke-all -j 4 smoke-a\n"), None);
        // Under smoke-all the recipes run the private copy, by its quoted path.
        let copy = "'/k/target/smoke/bin/xtask' smoke --arch arm64\n\
            /k/target/smoke/bin/xtask smoke2 --arch arm64 --timeout 400\n\
            '/k/target/smoke/bin/xtask' efiboot-image --arch arm64\n";
        assert_eq!(boot_limits(copy), Some(Duration::from_secs(580)));
        assert_eq!(boot_limits("'/k/bin/notxtask' smoke --arch arm64\n"), None);
        assert_eq!(boot_limits("echo nothing\n"), None);
    }

    #[test]
    fn watchdog_stops_on_the_limit_or_a_still_log() {
        let s = Duration::from_secs;
        assert_eq!(watchdog(s(100), s(30), s(500)), None);
        assert_eq!(watchdog(s(500), s(599), s(500)), None);
        let over = watchdog(s(501), s(0), s(500)).unwrap();
        assert!(over.starts_with("over its limit of 500s"), "{over}");
        let quiet = watchdog(s(700), s(600), s(9000)).unwrap();
        assert_eq!(quiet, "its log has not grown for 600s");
    }

    #[test]
    fn the_tree_is_the_root_and_everything_below_it_parents_first() {
        // just 10 -> sh 11 -> cargo 12 -> xtask 13 -> qemu 14; 20 is a stranger.
        let table = [
            (14, 13),
            (11, 10),
            (20, 1),
            (13, 12),
            (12, 11),
            (15, 13),
            (10, 1),
        ];
        assert_eq!(descendants(&table, 10), [10, 11, 12, 13, 14, 15]);
        assert_eq!(descendants(&table, 13), [13, 14, 15]);
        assert_eq!(descendants(&table, 99), [99]);
    }

    #[test]
    fn the_listing_keeps_the_header_and_the_trees_lines() {
        let ps = "  PID  PPID COMMAND\n   10     1 just\n   11    10 sh\n  110     1 other\n";
        assert_eq!(
            tree_lines(ps, &["10".to_string(), "11".to_string()]),
            "  PID  PPID COMMAND\n   10     1 just\n   11    10 sh\n"
        );
        assert_eq!(tree_lines(ps, &[]), "  PID  PPID COMMAND\n");
    }

    #[test]
    fn a_hung_recipe_is_killed_whole_and_reported_as_a_timeout() {
        // A stand-in `just`: a shell whose child sleeps without a word, as the frozen xtask did.
        let dir = std::env::temp_dir().join(format!("xtask-smokeall-wd-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let just = dir.join("fake-just");
        fs::write(
            &just,
            "#!/bin/sh\necho started\nsleep 300 &\necho $! > \"$EMIBSD_RUN_DIR/child\"\nwait\n",
        )
        .unwrap();
        Command::new("chmod").arg("+x").arg(&just).status().unwrap();
        let done = run_recipe(
            &dir,
            &dir,
            just.to_str().unwrap(),
            Path::new("/nonexistent/xtask"),
            "smoke-hang",
            1,
            Duration::from_secs(2),
        );
        assert!(!done.ok && done.timeout, "{}", done.why);
        assert!(done.why.starts_with("over its limit of 2s"), "{}", done.why);
        let log = fs::read_to_string(dir.join("smoke-hang/log")).unwrap();
        assert!(
            log.contains("smoke-all: watchdog: smoke-hang over its limit"),
            "{log}"
        );
        // What the tree was doing when it was killed: the sleeping grandchild among it.
        assert!(log.contains("sleep 300"), "{log}");
        // The sleeping grandchild went with it. Killed, it has a pid until launchd, its parent
        // by then, takes its status: on a loaded machine that is a moment later.
        let child = fs::read_to_string(dir.join("smoke-hang/child")).unwrap();
        let alive = || {
            Command::new("kill")
                .args(["-0", child.trim()])
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        };
        let end = Instant::now() + Duration::from_secs(10);
        while alive() {
            assert!(Instant::now() < end, "pid {} still alive", child.trim());
            thread::sleep(Duration::from_millis(20));
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn scale_grows_with_jobs() {
        let got: Vec<usize> = [1, 2, 3, 4, 8, 32]
            .iter()
            .map(|&j| timeout_scale(j))
            .collect();
        assert_eq!(got, [1, 1, 2, 2, 4, 10]);
    }

    #[test]
    fn untimed_first_then_longest_first() {
        let mut v = vec![
            ("a".to_string(), Some(10.0)),
            ("b".to_string(), None),
            ("c".to_string(), Some(90.0)),
            ("d".to_string(), None),
            ("e".to_string(), Some(30.0)),
        ];
        sort_longest_first(&mut v);
        let names: Vec<&str> = v.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["b", "d", "c", "e", "a"]);
    }

    #[test]
    fn order_reads_last_times_and_drops_duplicates() {
        let base = std::env::temp_dir().join(format!("xtask-smokeall-{}", std::process::id()));
        fs::create_dir_all(base.join("slow")).unwrap();
        fs::create_dir_all(base.join("fast")).unwrap();
        fs::write(base.join("slow/seconds"), "120.5\n").unwrap();
        fs::write(base.join("fast/seconds"), "8.0\n").unwrap();
        let got = order(&base, &["fast", "new", "slow", "fast"]);
        assert_eq!(got, ["new", "slow", "fast"]);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn only_boot_files_are_removed() {
        let dir = std::env::temp_dir().join(format!("xtask-smokeall-rm-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for f in [
            "emibsd-amd64.img",
            "emibsd-arm64-a.img",
            "edk2-arm64-b-vars.fd",
            "disk-amd64.img",
            "log",
        ] {
            fs::write(dir.join(f), "x").unwrap();
        }
        remove_boot_files(&dir);
        let mut left: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, ["disk-amd64.img", "log"]);
        fs::remove_dir_all(&dir).unwrap();
    }
}
/* </TESTS> */
