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
 * Copyright (c) 2017 Mike Belopuhov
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
//! `<net/fq_codel.h>`: what userland sees of the flow queue CoDel scheduler: `struct
//! fqcodel_stats`, the image `DIOCGETQSTATS` copies out for a root queue with `flows` and no
//! bandwidth (`pfctl -sq -v`, `systat queues`), and the packet counter it embeds.
//!
//! Upstream: sys/net/fq_codel.h @ 3ce1f3f79392
//! Upstream: sys/net/fq_codel.c @ 3ce1f3f79392
//! LZ: sys/net/fq_codel.rs@e8249449d905
//!
//! ## Redesign
//! - N8.5d: the header's data written here for the kernel's fq_codel
//!   (`kernel::net::fq_codel`), whose statistics are a value of this type.
//! - The structures are `abi_pod!`: the listed fields are proved at compile time to tile each
//!   one. Every size and offset is checked below against the literals of the C header on LP64.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

crate::c_abi! {
    after "sys/types.h";
    struct fqcodel_pktcntr = FqcodelPktcntr;
    struct fqcodel_stats = FqcodelStats;
}

/// `struct fqcodel_pktcntr`: compatible with `hfsc_pktcntr`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct FqcodelPktcntr {
    /// `packets`.
    pub packets: u64,
    /// `bytes`.
    pub bytes: u64,
}

crate::abi_pod!(FqcodelPktcntr {
    packets: u64,
    bytes: u64,
});

/// `struct fqcodel_stats`: what `DIOCGETQSTATS` copies out for a flow queue (`pfctl -vsq`).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct FqcodelStats {
    /// `xmit_cnt`.
    pub xmit_cnt: FqcodelPktcntr,
    /// `drop_cnt`.
    pub drop_cnt: FqcodelPktcntr,

    /// `qlength`.
    pub qlength: u32,
    /// `qlimit`.
    pub qlimit: u32,

    /// `flows`.
    pub flows: u32,
    /// `_unused`: padding.
    pub _unused: u32,

    /// `target`.
    pub target: u32,
    /// `interval`.
    pub interval: u32,

    // the values below are used to calculate standard deviation
    /// `delaysum`: sum of delays, us.
    pub delaysum: u64,
    /// `delaysumsq`: sum of squared delays, us.
    pub delaysumsq: u64,
}

crate::abi_pod!(FqcodelStats {
    xmit_cnt: FqcodelPktcntr,
    drop_cnt: FqcodelPktcntr,
    qlength: u32,
    qlimit: u32,
    flows: u32,
    _unused: u32,
    target: u32,
    interval: u32,
    delaysum: u64,
    delaysumsq: u64,
});

const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<FqcodelPktcntr>() == 16 && align_of::<FqcodelPktcntr>() == 8);
    assert!(offset_of!(FqcodelPktcntr, packets) == 0);
    assert!(offset_of!(FqcodelPktcntr, bytes) == 8);

    assert!(size_of::<FqcodelStats>() == 72 && align_of::<FqcodelStats>() == 8);
    assert!(offset_of!(FqcodelStats, xmit_cnt) == 0);
    assert!(offset_of!(FqcodelStats, drop_cnt) == 16);
    assert!(offset_of!(FqcodelStats, qlength) == 32);
    assert!(offset_of!(FqcodelStats, qlimit) == 36);
    assert!(offset_of!(FqcodelStats, flows) == 40);
    assert!(offset_of!(FqcodelStats, _unused) == 44);
    assert!(offset_of!(FqcodelStats, target) == 48);
    assert!(offset_of!(FqcodelStats, interval) == 52);
    assert!(offset_of!(FqcodelStats, delaysum) == 56);
    assert!(offset_of!(FqcodelStats, delaysumsq) == 64);
};
/* </CODE> */
