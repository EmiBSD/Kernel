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

/*
 * Copyright (c) 2022 Jonathan Gray <jsg@openbsd.org>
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
//! What an amd64 processor says of its caches, in the boot's words.
//!
//! Upstream: sys/arch/amd64/amd64/cacheinfo.c @ 3ce1f3f79392
//!
//! ## Redesign
//! - The C asks `cpuid` and prints as it goes; here both are arguments, the processor
//!   ([`Processor`]) and the text's writer, so that a test has any processor it likes.
//! - A set's associativity is one function for the two level 1 caches ([`l1_ways`]) and a table for
//!   the second level's codes.
//!
//! ## Deviations
//! - An application processor's lines, which the C prints where they differ from the processor's
//!   before it, are N10.4.15's.

use core::fmt::{self, Write};

use super::identcpu::{CpuidWords, Identity, Processor, Vendor};
use super::specialreg::{CPUIDECX_TOPEXT, MISC_ENABLE_LIMIT_CPUID_MAXVAL};

/// `MAX_CACHE_LEAF`: the levels asked for.
const MAX_CACHE_LEAF: u32 = 10;

/// The associativity of a level 1 cache: a number, and two that are words.
fn l1_ways(w: &mut dyn Write, ways: u32) -> fmt::Result {
    match ways {
        0x00 => Ok(()), // reserved
        0x01 => w.write_str("direct-mapped"),
        0xff => w.write_str("fully associative"),
        _ => write!(w, "{ways}-way"),
    }
}

/// `amd64_print_l1_cacheinfo(ci)`: the data cache and the instructions', from leaf 0x80000005.
fn amd64_l1(w: &mut dyn Write, name: &str, cpu: &dyn Processor, id: &Identity) -> fmt::Result {
    if id.pnfeatset < 0x8000_0005 {
        return Ok(());
    }
    let CpuidWords { ecx, edx, .. } = cpu.cpuid(0x8000_0005, 0);
    if ecx == 0 {
        return Ok(());
    }
    write!(w, "{name}: ")?;
    for (cache, end) in [(ecx, " D-cache, "), (edx, " I-cache\n")] {
        // KB, bytes, ways
        let (total, line, ways) = (cache >> 24, cache & 0xff, cache >> 16 & 0xff);
        write!(w, "{total}KB {line}b/line ")?;
        l1_ways(w, ways)?;
        w.write_str(end)?;
    }
    Ok(())
}

/// `amd64_print_l2_cacheinfo(ci)`: the second level, from leaf 0x80000006.
fn amd64_l2(w: &mut dyn Write, name: &str, cpu: &dyn Processor, id: &Identity) -> fmt::Result {
    /// The associativity by its code; the reserved ones are nothing, and so is 7, which says that
    /// leaf 4's second level has it.
    const WAYS: [&str; 16] = [
        "disabled",
        "direct-mapped",
        "2-way",
        "",
        "4-way",
        "",
        "8-way",
        "",
        "16-way",
        "",
        "32-way",
        "",
        "64-way",
        "96-way",
        "128-way",
        "fully associative",
    ];
    if id.pnfeatset < 0x8000_0006 {
        return Ok(());
    }
    let CpuidWords { ecx, .. } = cpu.cpuid(0x8000_0006, 0);
    if ecx == 0 {
        return Ok(());
    }
    // KB, bytes, the code
    let (total, line, ways) = (ecx >> 16, ecx & 0xff, ecx >> 12 & 0x0f);
    write!(w, "{name}: ")?;
    if total < 1024 {
        write!(w, "{total}KB ")?;
    } else {
        write!(w, "{}MB ", total >> 10)?;
    }
    writeln!(w, "{line}b/line {} L2 cache", WAYS[ways as usize])
}

/// `intel_print_one_cache(ci, leaf, eax, ebx, ecx)`: one cache of leaf 4's kind; `false` at the end
/// of the list.
fn intel_one(w: &mut dyn Write, name: &str, leaf: u32, c: CpuidWords) -> Result<bool, fmt::Error> {
    let kind = c.eax & 0x1f;
    if kind == 0 {
        return Ok(false);
    }
    let level = c.eax >> 5 & 7;
    let ways = (c.ebx >> 22) + 1;
    let line = (c.ebx & 0xfff) + 1;
    let partitions = (c.ebx >> 12 & 0x3ff) + 1;
    let sets = c.ecx.wrapping_add(1);
    let total = (ways * line).wrapping_mul(partitions).wrapping_mul(sets);

    if leaf == 0 {
        write!(w, "{name}: ")?;
    } else {
        w.write_str(", ")?;
    }
    if total < 1024 * 1024 {
        write!(w, "{}KB ", total >> 10)?;
    } else {
        write!(w, "{}MB ", total >> 20)?;
    }
    write!(w, "{line}b/line {ways}-way ")?;
    if level == 1 {
        let letter = match kind {
            1 => "D",
            2 => "I",
            3 => "U",
            _ => "",
        };
        write!(w, "{letter}-cache")?;
    } else {
        write!(w, "L{level} cache")?;
    }
    Ok(true)
}

/// `intel_print_cacheinfo(ci, fn)`: the list that leaf `code` has, a cache in each of its own.
fn intel(w: &mut dyn Write, name: &str, cpu: &dyn Processor, code: u32) -> fmt::Result {
    for leaf in 0..MAX_CACHE_LEAF {
        if !intel_one(w, name, leaf, cpu.cpuid(code, leaf))? {
            break;
        }
    }
    w.write_str("\n")
}

/// `x86_print_cacheinfo(ci)`: by the way this processor tells of them.
pub fn x86_print_cacheinfo(
    w: &mut dyn Write,
    name: &str,
    cpu: &dyn Processor,
    id: &Identity,
) -> fmt::Result {
    if id.vendor == Vendor::Intel
        && let Some(msr) = cpu.misc_enable()
        && msr & MISC_ENABLE_LIMIT_CPUID_MAXVAL == 0
    {
        return intel(w, name, cpu, 4);
    }
    if id.vendor == Vendor::Amd && id.efeature_ecx & CPUIDECX_TOPEXT != 0 {
        return intel(w, name, cpu, 0x8000_001d);
    }
    // 0x80000005 / 0x80000006
    amd64_l1(w, name, cpu, id)?;
    amd64_l2(w, name, cpu, id)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::format;
    use std::string::String;

    use super::super::identcpu::tests::Fake;
    use super::*;

    fn lines(cpu: &Fake, id: &Identity) -> String {
        let mut s = String::new();
        x86_print_cacheinfo(&mut s, "cpu0", cpu, id).unwrap();
        s
    }

    /// The emulator's processor, whose lines a boot of OpenBSD has.
    #[test]
    fn amds_first_leaves() {
        let mut id = Identity {
            vendor: Vendor::Amd,
            pnfeatset: 0x8000_000a,
            ..Identity::default()
        };
        let mut cpu = Fake::default();
        cpu.leaf(0x8000_0005, 0, [0, 0, 0x4002_0140, 0x4002_0140]);
        cpu.leaf(0x8000_0006, 0, [0, 0, 0x0200_8140, 0]);
        assert_eq!(
            lines(&cpu, &id),
            "cpu0: 64KB 64b/line 2-way D-cache, 64KB 64b/line 2-way I-cache\n\
             cpu0: 512KB 64b/line 16-way L2 cache\n"
        );
        // Every associativity, the reserved ones without a word.
        cpu.leaf(0x8000_0005, 0, [0; 4]);
        for (code, ways) in [
            (0, "disabled"),
            (1, "direct-mapped"),
            (2, "2-way"),
            (3, ""),
            (4, "4-way"),
            (5, ""),
            (6, "8-way"),
            (7, ""),
            (9, ""),
            (0xa, "32-way"),
            (0xc, "64-way"),
            (0xd, "96-way"),
            (0xe, "128-way"),
            (0xf, "fully associative"),
        ] {
            cpu.leaf(0x8000_0006, 0, [0, 0, 0x0800_0040 | code << 12, 0]);
            assert_eq!(
                lines(&cpu, &id),
                format!("cpu0: 2MB 64b/line {ways} L2 cache\n")
            );
        }
        cpu.leaf(0x8000_0006, 0, [0; 4]);
        cpu.leaf(0x8000_0005, 0, [0, 0, 0x08ff_0120, 0x0801_0120]);
        assert_eq!(
            lines(&cpu, &id),
            "cpu0: 8KB 32b/line fully associative D-cache, 8KB 32b/line direct-mapped I-cache\n"
        );
        // A processor without the leaves says nothing.
        id.pnfeatset = 0x8000_0004;
        assert_eq!(lines(&cpu, &id), "");
    }

    /// The list of leaf 4, and of AMD's 0x8000001d, which ends at the first empty one.
    #[test]
    fn the_list_of_caches() {
        let mut id = Identity {
            vendor: Vendor::Intel,
            pnfeatset: 0x8000_0008,
            ..Identity::default()
        };
        let mut cpu = Fake::default();
        cpu.misc_enable = Some(1);
        for code in [4, 0x8000_001d] {
            cpu.leaf(code, 0, [0x0400_4121, 0x01c0_003f, 63, 0]);
            cpu.leaf(code, 1, [0x0400_4122, 0x01c0_003f, 63, 0]);
            cpu.leaf(code, 2, [0x0400_4143, 0x01c0_003f, 511, 0]);
            cpu.leaf(code, 3, [0x0400_4163, 0x03c0_003f, 12287, 0]);
        }
        let list = "cpu0: 32KB 64b/line 8-way D-cache, 32KB 64b/line 8-way I-cache, \
                    256KB 64b/line 8-way L2 cache, 12MB 64b/line 16-way L3 cache\n";
        assert_eq!(lines(&cpu, &id), list);
        // One with its leaves limited, or without the register that says so, is asked AMD's way.
        for limited in [Some(MISC_ENABLE_LIMIT_CPUID_MAXVAL), None] {
            cpu.misc_enable = limited;
            assert_eq!(lines(&cpu, &id), "");
        }
        id.vendor = Vendor::Amd;
        id.efeature_ecx = CPUIDECX_TOPEXT;
        assert_eq!(lines(&cpu, &id), list);
        // A size that does not fit wraps; ten caches and no more.
        for leaf in 0..12 {
            cpu.leaf(0x8000_001d, leaf, [0x21, u32::MAX, u32::MAX, 0]);
        }
        assert_eq!(lines(&cpu, &id).matches("D-cache").count(), 10);
    }
}
/* </TESTS> */
