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
//! The amd64 halves of the smokes that no step has brought to amd64 yet. Their commands are the old
//! boot loader's: they name a kernel and no efiboot image, which `efiboot::boot_args` refuses. Under
//! `smoke-all` such a command of a recipe in [`STEPS`] is skipped and says which step converts it
//! (`smoke: amd64 SKIPPED (N10.5.3): ...`); `smoke-all` counts it apart and never as passed. The same
//! command of any other recipe is refused as ever.
//!
//! The step that converts a recipe takes its name off [`STEPS`]; the tests hold the two together. The one
//! that converts `smoke-cd80` also takes the command `cd80` off [`is_old`], which has no form to tell.

use std::path::Path;

use crate::boot::{self, Arch};
use crate::{Result, optional_flag};

/// The steps of N10 to come (`docs/ROADMAP.md`), each with the smokes that it converts, without their
/// `smoke-`.
const STEPS: &str = "\
N10.5.2 disk ufsopts fs cd softraid nvme ahci efiboot nfs ext2fs fuse rename
N10.5.3 net route link wg pf ipsec esp pfsync pfx pfstress ipcomp https tcp divert tcpdump vlan \
    inet6 tcpbench net-mp
N10.5.4 mpi sdmmc em igb re vmx audio usb ppb virtio mouse ugen ehci uaudio uhci ohci cdce ucom
N10.5.6 cd80
N10.6.1 pckbc bell
N10.6.2 fb wscons kbd
N10.6.4 puc lpt
N10.6.6 wd
N10.6.7 siop vmwpvs
N10.6.8 fxp dc
N10.6.9 pcn ne
N10.6.10 eap
N10.6.11 iic
N10.6.12 fd
N10.6.13 ipmi tpm
N10.6.14 dmar
N10.6.15 vga
N10.6.18 ntfs
";

/// The steps in their order, each with its smokes.
pub fn steps() -> impl Iterator<Item = (&'static str, &'static str)> {
    STEPS.lines().filter_map(|l| l.split_once(' '))
}

/// The step that brings `recipe` to amd64, if it waits for one.
pub fn step_of(recipe: &str) -> Option<&'static str> {
    let name = recipe.strip_prefix("smoke-")?;
    let (step, _) = steps().find(|(_, names)| names.split(' ').any(|n| n == name))?;
    Some(step)
}

/// The boot of a waiting recipe is the old loader's: `smoke` and `smoke2` without an efiboot image,
/// and `cd80`, whose installer is a step of its own. The others are what goes with such a boot.
fn is_old(command: &str, args: &[&str]) -> bool {
    match command {
        "smoke" | "smoke2" => ["--image", "--root"]
            .iter()
            .all(|o| optional_flag(args, o).is_none()),
        "cd80" | "efiboot-disk" | "nvme-root" | "e2fsck" | "fsck-msdos" => true,
        _ => false,
    }
}

/// Whether `command`, run by a recipe of `smoke-all`, waits for a step; it has said so then. A boot
/// that decision 44 leaves out says that instead (`boot::skip_disabled`).
pub fn skip(command: &str, args: &[&str]) -> Result<bool> {
    let amd64 = optional_flag(args, "--arch") == Some(Arch::Amd64.name());
    if !amd64 || !is_old(command, args) || !boot::arch_enabled(Arch::Amd64)? {
        return Ok(false);
    }
    let dir = std::env::var_os(boot::RUN_DIR_ENV).unwrap_or_default();
    let recipe = Path::new(&dir).file_name().and_then(|n| n.to_str());
    let Some(step) = recipe.and_then(step_of) else {
        return Ok(false);
    };
    if matches!(command, "smoke" | "smoke2" | "cd80") {
        println!("{command}: amd64 SKIPPED ({step}): that step converts this recipe");
    } else {
        println!("{command}: amd64: its boot waits for {step}");
    }
    Ok(true)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// The commands of `recipe`'s body in the justfile, each on one line.
    fn commands(just: &str, recipe: &str) -> Vec<String> {
        let mut lines = just.lines();
        lines
            .find(|l| {
                l.strip_prefix(recipe)
                    .is_some_and(|rest| rest.starts_with([':', ' ']) && !rest.contains(":="))
            })
            .unwrap_or_else(|| panic!("no recipe {recipe}"));
        lines
            .take_while(|l| l.starts_with("    "))
            .collect::<Vec<_>>()
            .join("\n")
            .replace("\\\n", " ")
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// Whether one of them is a boot of amd64 in the old form.
    fn has_old_boot(just: &str, recipe: &str) -> bool {
        commands(just, recipe).iter().any(|c| {
            let words: Vec<&str> = c.split_whitespace().collect();
            let Some(at) = words.iter().position(|w| w.ends_with("{{xtask}}")) else {
                return false;
            };
            matches!(words[at + 1], "smoke" | "smoke2" | "cd80")
                && optional_flag(&words, "--arch") == Some("amd64")
                && is_old(words[at + 1], &words)
        })
    }

    #[test]
    fn a_recipe_waits_for_a_step_exactly_while_its_amd64_boot_is_the_old_one() {
        let just = include_str!("../../../justfile");
        let smokes = just.split("\nsmokes := ").nth(1).expect("smokes");
        let smokes = smokes.split("\n\n").next().unwrap_or_default();
        let smokes: Vec<&str> = smokes
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .filter(|w| w.starts_with("smoke-"))
            .collect();
        assert!(smokes.len() > 80, "{smokes:?}");
        for recipe in &smokes {
            assert_eq!(
                has_old_boot(just, recipe),
                step_of(recipe).is_some(),
                "{recipe}: STEPS and the recipe's amd64 command disagree"
            );
        }
        let mut waiting: Vec<String> = steps()
            .flat_map(|(_, names)| names.split(' '))
            .map(|n| format!("smoke-{n}"))
            .collect();
        for r in &waiting {
            assert!(smokes.contains(&r.as_str()), "{r}: no such smoke");
        }
        waiting.sort_unstable();
        assert!(waiting.windows(2).all(|w| w[0] != w[1]), "{waiting:?}");
    }

    #[test]
    fn only_a_boot_without_an_image_is_old() {
        let old = ["--arch", "amd64", "--kernel", "k", "--expect-ramdisk"];
        assert!(is_old("smoke", &old) && is_old("smoke2", &old));
        assert!(!is_old("smoke", &["--image", "tree"]));
        assert!(!is_old("smoke2", &["--kernel", "k", "--root", "init"]));
        assert!(is_old("nvme-root", &[]) && !is_old("efiboot-image", &[]));
    }

    /// The recipe is `smoke-all`'s to say; without it, and on arm64, nothing is skipped.
    #[test]
    fn a_step_is_the_recipes() {
        assert_eq!(step_of("smoke-wg"), Some("N10.5.3"));
        assert_eq!(step_of("smoke-boot"), None);
        assert!(!skip("smoke", &["--arch", "arm64", "--kernel", "k"]).unwrap());
    }
}
/* </TESTS> */
