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
 * Copyright (c) 2012-2013 Henning Brauer <henning@openbsd.org>
 * Copyright (c) 1997-1999 Carnegie Mellon University. All Rights Reserved.
 *
 * Permission to use, copy, modify, and distribute this software and
 * its documentation is hereby granted (including for commercial or
 * for-profit use), provided that both the copyright notice and this
 * permission notice appear in all copies of the software, derivative
 * works, or modified versions, and any portions thereof.
 *
 * THIS SOFTWARE IS EXPERIMENTAL AND IS KNOWN TO HAVE BUGS, SOME OF
 * WHICH MAY HAVE SERIOUS CONSEQUENCES.  CARNEGIE MELLON PROVIDES THIS
 * SOFTWARE IN ITS ``AS IS'' CONDITION, AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED.  IN NO EVENT SHALL CARNEGIE MELLON UNIVERSITY BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
 * USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 *
 * Carnegie Mellon encourages (but does not require) users of this
 * software to return any improvements or extensions that they make,
 * and to grant Carnegie Mellon the rights to redistribute these
 * changes without encumbrance.
 */
/* </LICENSES> */

/* <CODE> */
//! `<net/hfsc.h>`: what userland sees of the hierarchical fair service curve scheduler: `struct
//! hfsc_class_stats`, the image `DIOCGETQSTATS` copies out for a queue with a bandwidth
//! (`pfctl -sq -v`, `systat queues`), with the service curve and the packet counter it embeds,
//! and the header's constants.
//!
//! Upstream: sys/net/hfsc.h @ 3ce1f3f79392
//! Upstream: sys/net/hfsc.c @ 3ce1f3f79392
//! LZ: sys/net/hfsc.rs@e8249449d905
//!
//! ## Redesign
//! - N8.5d: the header's data written here for the kernel's hfsc (`kernel::net::hfsc`), whose
//!   statistics are a value of this type.
//! - The structures are `abi_pod!`: the listed fields are proved at compile time to tile each
//!   one, so the holes the C compiler leaves are named members, zero in a zeroed image. Every
//!   size and offset is checked below against the literals of the C header on LP64.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

// hfsc class flags

crate::c_abi! {
    after "sys/types.h";
    struct hfsc_pktcntr = HfscPktcntr;
    struct hfsc_sc = HfscSc;
    struct hfsc_class_stats = HfscClassStats;
    kernel HFSC_DEFAULT_QLIMIT;
}

/// `HFSC_DEFAULTCLASS`: the default class.
pub const HFSC_DEFAULTCLASS: i32 = 0x1000;

// special class handles
/// `HFSC_ROOT_CLASS`.
pub const HFSC_ROOT_CLASS: u32 = 0x10000;
/// `HFSC_DEFAULT_CLASSES`: the initial size of the class table.
pub const HFSC_DEFAULT_CLASSES: u32 = 64;
/// `HFSC_MAX_CLASSES`.
pub const HFSC_MAX_CLASSES: u32 = 65535;

// service curve types
/// `HFSC_REALTIMESC`.
pub const HFSC_REALTIMESC: i32 = 1;
/// `HFSC_LINKSHARINGSC`.
pub const HFSC_LINKSHARINGSC: i32 = 2;
/// `HFSC_UPPERLIMITSC`.
pub const HFSC_UPPERLIMITSC: i32 = 4;
/// `HFSC_DEFAULTSC`.
pub const HFSC_DEFAULTSC: i32 = HFSC_REALTIMESC | HFSC_LINKSHARINGSC;
/// `HFSC_DEFAULT_QLIMIT`: a class's queue limit when `pf.conf` gives none.
pub const HFSC_DEFAULT_QLIMIT: i32 = 50;

/// `struct hfsc_pktcntr`: a packet and byte counter.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct HfscPktcntr {
    /// `packets`.
    pub packets: u64,
    /// `bytes`.
    pub bytes: u64,
}

crate::abi_pod!(HfscPktcntr {
    packets: u64,
    bytes: u64,
});

/// `struct hfsc_sc`: a service curve as pf and pfctl give it.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct HfscSc {
    /// `m1`: slope of the first segment in bits/sec.
    pub m1: u64,
    /// `m2`: slope of the second segment in bits/sec.
    pub m2: u64,
    /// `d`: the x-projection of the first segment in msec.
    pub d: u32,
    /// The hole the C compiler leaves before the next 8-byte member.
    _pad: u32,
}

impl HfscSc {
    /// A curve of slopes `m1` (for `d` msec) then `m2`.
    pub const fn new(m1: u64, d: u32, m2: u64) -> Self {
        Self { m1, m2, d, _pad: 0 }
    }
}

crate::abi_pod!(HfscSc {
    m1: u64,
    m2: u64,
    d: u32,
    _pad: u32,
});

/// `struct hfsc_class_stats`: what `DIOCGETQSTATS` copies out for an HFSC queue (`pfctl -vsq`).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct HfscClassStats {
    /// `xmit_cnt`.
    pub xmit_cnt: HfscPktcntr,
    /// `drop_cnt`.
    pub drop_cnt: HfscPktcntr,

    /// `qlength`.
    pub qlength: u32,
    /// `qlimit`.
    pub qlimit: u32,
    /// `period`.
    pub period: u32,

    /// `class_id`.
    pub class_id: u32,
    /// `class_handle`.
    pub class_handle: u32,
    /// The hole before `rsc`.
    _pad0: u32,
    /// `rsc`.
    pub rsc: HfscSc,
    /// `fsc`.
    pub fsc: HfscSc,
    /// `usc`: upper limit service curve.
    pub usc: HfscSc,

    /// `total`: total work in bytes.
    pub total: u64,
    /// `cumul`: cumulative work in bytes done by real-time criteria.
    pub cumul: u64,
    /// `d`: deadline.
    pub d: u64,
    /// `e`: eligible time.
    pub e: u64,
    /// `vt`: virtual time.
    pub vt: u64,
    /// `f`: fit time for upper-limit.
    pub f: u64,

    // info helpful for debugging
    /// `initvt`: init virtual time.
    pub initvt: u64,
    /// `vtoff`: `cl_vt_ipoff`.
    pub vtoff: u64,
    /// `cvtmax`: `cl_maxvt`.
    pub cvtmax: u64,
    /// `myf`: `cl_myf`.
    pub myf: u64,
    /// `cfmin`: `cl_mincf`.
    pub cfmin: u64,
    /// `cvtmin`: `cl_mincvt`.
    pub cvtmin: u64,
    /// `myfadj`: `cl_myfadj`.
    pub myfadj: u64,
    /// `vtadj`: `cl_vtadj`.
    pub vtadj: u64,
    /// `cur_time`.
    pub cur_time: u64,
    /// `machclk_freq`.
    pub machclk_freq: u32,

    /// `vtperiod`: vt period sequence no.
    pub vtperiod: u32,
    /// `parentperiod`: parent's vt period seqno.
    pub parentperiod: u32,
    /// `nactive`: number of active children.
    pub nactive: i32,

    // red and rio related info
    /// `qtype`.
    pub qtype: i32,
    // struct redstats red[3]; (commented out in the C)
    /// The tail padding to the 8-byte alignment.
    _pad1: u32,
}

crate::abi_pod!(HfscClassStats {
    xmit_cnt: HfscPktcntr,
    drop_cnt: HfscPktcntr,
    qlength: u32,
    qlimit: u32,
    period: u32,
    class_id: u32,
    class_handle: u32,
    _pad0: u32,
    rsc: HfscSc,
    fsc: HfscSc,
    usc: HfscSc,
    total: u64,
    cumul: u64,
    d: u64,
    e: u64,
    vt: u64,
    f: u64,
    initvt: u64,
    vtoff: u64,
    cvtmax: u64,
    myf: u64,
    cfmin: u64,
    cvtmin: u64,
    myfadj: u64,
    vtadj: u64,
    cur_time: u64,
    machclk_freq: u32,
    vtperiod: u32,
    parentperiod: u32,
    nactive: i32,
    qtype: i32,
    _pad1: u32,
});

const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<HfscPktcntr>() == 16 && align_of::<HfscPktcntr>() == 8);
    assert!(offset_of!(HfscPktcntr, packets) == 0);
    assert!(offset_of!(HfscPktcntr, bytes) == 8);

    assert!(size_of::<HfscSc>() == 24 && align_of::<HfscSc>() == 8);
    assert!(offset_of!(HfscSc, m1) == 0);
    assert!(offset_of!(HfscSc, m2) == 8);
    assert!(offset_of!(HfscSc, d) == 16);

    assert!(size_of::<HfscClassStats>() == 272 && align_of::<HfscClassStats>() == 8);
    assert!(offset_of!(HfscClassStats, xmit_cnt) == 0);
    assert!(offset_of!(HfscClassStats, drop_cnt) == 16);
    assert!(offset_of!(HfscClassStats, qlength) == 32);
    assert!(offset_of!(HfscClassStats, qlimit) == 36);
    assert!(offset_of!(HfscClassStats, period) == 40);
    assert!(offset_of!(HfscClassStats, class_id) == 44);
    assert!(offset_of!(HfscClassStats, class_handle) == 48);
    assert!(offset_of!(HfscClassStats, rsc) == 56);
    assert!(offset_of!(HfscClassStats, fsc) == 80);
    assert!(offset_of!(HfscClassStats, usc) == 104);
    assert!(offset_of!(HfscClassStats, total) == 128);
    assert!(offset_of!(HfscClassStats, cumul) == 136);
    assert!(offset_of!(HfscClassStats, d) == 144);
    assert!(offset_of!(HfscClassStats, e) == 152);
    assert!(offset_of!(HfscClassStats, vt) == 160);
    assert!(offset_of!(HfscClassStats, f) == 168);
    assert!(offset_of!(HfscClassStats, initvt) == 176);
    assert!(offset_of!(HfscClassStats, vtoff) == 184);
    assert!(offset_of!(HfscClassStats, cvtmax) == 192);
    assert!(offset_of!(HfscClassStats, myf) == 200);
    assert!(offset_of!(HfscClassStats, cfmin) == 208);
    assert!(offset_of!(HfscClassStats, cvtmin) == 216);
    assert!(offset_of!(HfscClassStats, myfadj) == 224);
    assert!(offset_of!(HfscClassStats, vtadj) == 232);
    assert!(offset_of!(HfscClassStats, cur_time) == 240);
    assert!(offset_of!(HfscClassStats, machclk_freq) == 248);
    assert!(offset_of!(HfscClassStats, vtperiod) == 252);
    assert!(offset_of!(HfscClassStats, parentperiod) == 256);
    assert!(offset_of!(HfscClassStats, nactive) == 260);
    assert!(offset_of!(HfscClassStats, qtype) == 264);
};
/* </CODE> */
