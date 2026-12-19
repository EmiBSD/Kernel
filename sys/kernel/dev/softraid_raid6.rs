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
 * Copyright (c) 2009 Marco Peereboom <marco@peereboom.us>
 * Copyright (c) 2009 Jordan Hargrave <jordan@openbsd.org>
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
//! RAID 6, a discipline of softraid(4): a volume of `n` chunks keeps its data in strips of
//! `ssd_strip_size` bytes (`MAXPHYS`) dealt over `n - 2` chunks per row, and two parity
//! strips per row on chunks that rotate: P, the XOR of the row's data strips, and Q, the
//! sum in GF(2^8) (polynomial 0x11D) of each data strip of chunk `i` times `g^i`
//! (`gf_pow[i]`, `g = 2`). A read of a strip on a missing chunk is rebuilt from the row
//! (any two chunks may be missing); a write reads the old data, P and Q in a second work
//! unit that runs before it and writes the new data, P and Q. RAID 6 has no rebuild of its
//! own and does not claim `SR_CAP_REBUILD`. The parity machinery (the reads folded into a
//! block, the second unit, the copy of rebuilt bytes into the transfer) is RAID 5's
//! (`crate::dev::softraid_raid5`).
//!
//! Upstream: sys/dev/softraid_raid6.c @ 3ce1f3f79392
//! LZ: sys/dev/softraid_raid6.rs@e8249449d905
//!
//! ## Deviations
//! - The C's `return (1)` and `sr_raid6_addio`'s `-1` are `Err(Errno::EIO)`;
//!   `sr_raid6_create` and `sr_raid6_init` keep their `EINVAL`.
//! - A transfer's range for collisions starts at its first strip's row: the C sets
//!   `swu_blk_start` while it is 0, so a transfer that crosses from row 0 into row 1 was
//!   given row 1's start (as RAID 5's; docs/OPENBSD_BUGS.md).
//! - `sr_raid_recreate_wu` of a write's second unit (`SR_WUF_DISCIPLINE`) no longer
//!   dereferences its NULL `swu_xs` in `sr_validate_io`: the read unit is rebuilt by the
//!   write after it; an offline volume still fails ("could not requeue I/O").
//! - A write re-run by `sr_raid_recreate_wu` keeps its place in the collision chain (RAID
//!   5's [`sr_parity_reads`] and [`sr_parity_schedule`]): the C queued it on `sd_wu_defq` a
//!   second time and chained a new read unit behind the failed unit, a loop (bug 4 of the
//!   brief; docs/OPENBSD_BUGS.md).
//! - Nothing leaks on an error path (bug 5 of the brief): the C's "XXX - can leak
//!   pbuf/qbuf on error" (`sr_raid6_rw`), "XXX - can leak data and ccb on failure"
//!   (`sr_raid6_addio` when `gf_premul` fails) and the `struct sr_raid6_opaque` of a failed
//!   read that `sr_raid6_intr` frees only on success: the blocks are owned by their ccbs or
//!   dropped with the plan, the opaque is a value of its ccb.
//! - `gf_map`, the C's global per-factor tables allocated on first use (`gf_premul`,
//!   `M_NOWAIT`, which fails a strip, and installed with no lock), is a 256-byte table
//!   made on the stack by each [`sr_raid6_xorq`] call; nothing fails and nothing is shared.
//!   `gf_pow` and `gf_log` are built at compile time, the C's loop, read-only.
//! - `gf_inv(0)` and `gf_mul(0, 0)` index outside the C's tables (`gf_pow[-257]`,
//!   `gf_pow[1024]`) and give 0 here; no caller passes them (the factors are powers of `g`
//!   or sums of distinct ones).
//! - `sr_raid6_xorp` is RAID 5's [`sr_raid5_xor`] (the same 32-bit loop); both work on byte
//!   slices, `len & !3` bytes, as the C's words.
//! - A transfer whose data the kernel holds only as an address it has not mapped is refused
//!   (`EIO`), as RAID 5's.
//! - `DNPRINTF` calls are left out (`SR_DEBUG` is not configured).
//! - A write's P and Q are planned per row (RAID 5's [`ParityPlan`], docs/OPENBSD_BUGS.md):
//!   the C gives each strip its own P and Q writes, made from the old P and Q and its own
//!   change, so the strips of one row that overlap on the P and Q chunks (a strip smaller
//!   than the transfer, never one `sr_raid6_create` makes) each wrote a P and Q with only
//!   their own change, and the last one won. Here they share one P and one Q block, into
//!   which each strip's old data folds at its place; with `MAXPHYS` strips every plan is
//!   one strip, the C's I/O. A strip that does not end on a block (`SCIOCCOMMAND`'s
//!   transfer of a length that is not whole blocks) keeps its own plan, as the C.
//!
//! ## Redesign
//! - LZ's discipline was a `struct sr_discipline` filled by `sr_raid6_discipline_init`,
//!   the loop body `sr_raid6_strip` generic over a `Raid6Io` trait of `Raid6Buf` pointer
//!   views (an `unsafe` constructor), the opaque a zeroed `malloc` (an `unsafe impl
//!   SrZeroed`) and `GF_MAP` a table of `AtomicPtr`s installed by compare-and-swap. Here
//!   RAID 6 is [`Raid6`], an implementer of [`SrDiscipline`] holding the strip shift; a read
//!   names its targets by the ccb that owns them (`XorTo`, with `gn` for Q), and the
//!   interrupt folds under the state's lock into memory the lock guards (U208); the new
//!   data's P and Q blocks are made with the lock left, the transfer taken out of its unit
//!   meanwhile.
//! - A degraded read (any strip whose data chunk is missing) reads every strip into owned
//!   blocks folded into an accumulator its first read ccb holds, copied into the transfer
//!   once the unit is done (RAID 5's [`sr_parity_copyout`]): one copy more than the C,
//!   which XORs into `xs->data` at `splbio` (N12's row with RAID 5's). Its "regenerating"
//!   lines are printed once the plan is built and the lock left; the C prints them as it
//!   plans.
//! - A cost above the C's, N12's: [`sr_raid6_xorq`] makes its factor's 256-entry table at
//!   each call, so at each Q read's completion under the state's lock, where the C's
//!   `gf_premul` makes each factor's once for the system's life.
//! - The strip map is [`Raid6Geom`], the failures of a strip [`raid6_fail`], the volume's
//!   state a pure function ([`raid6_vol_state`]); the chunk state machine and its
//!   transition table are RAID 5's (`sr_raid5_set_chunk_state`), the volume's transition
//!   table RAID 1's ([`raid1_vol_transition_ok`]), which the C repeats.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::mem;
use core::sync::atomic::{AtomicU32, Ordering};

use hal::mem::malloc::MArray;
use sysdefs::base::errno::Errno;
use sysdefs::dev::biovar::{
    BIOC_SDHOTSPARE, BIOC_SDOFFLINE, BIOC_SDONLINE, BIOC_SDREBUILD, BIOC_SDSCRUB, BIOC_SVDEGRADED,
    BIOC_SVOFFLINE, BIOC_SVONLINE, BIOC_SVREBUILD, BIOC_SVSCRUB, BiocCreateraid,
};
use sysdefs::dev::softraidvar::SrMetadata;

use crate::assert::kpanic;
use crate::base::prf::{Str, printf};
use crate::dev::scsi::scsiconf::{SCSI_DATA_IN, SCSI_DATA_OUT, SCSI_NOSLEEP, XS_NOERROR};
use crate::dev::softraid::{
    sr_block_get, sr_chunk_states, sr_error, sr_schedule_wu, sr_scsi_wu_get, sr_scsi_wu_put,
    sr_validate_io, sr_validate_stripsize,
};
use crate::dev::softraid_raid1::raid1_vol_transition_ok;
use crate::dev::softraid_raid5::{
    Guard, ParityPlan, Strip, StripWalk, fold_read, no_opaque, parity_volume_size, plan_data,
    sr_parity_addio, sr_parity_copyout, sr_parity_failed, sr_parity_intr, sr_parity_reads,
    sr_parity_schedule, sr_raid5_set_chunk_state,
};
use crate::dev::softraidvar::{
    CcbData, CcbId, CcbOpaque, Discipline, DisciplineKind, Printed, SR_CAP_AUTO_ASSEMBLE,
    SR_CAP_REDUNDANT, SR_CAP_SYSTEM_DISK, SR_CCBF_FREEBUF, SR_MAX_STATES, SR_MD_RAID6,
    SR_RAID6_NOWU, SR_WU_REQUEUE, SR_WUF_DISCIPLINE, ScState, SdRef, SdState, SrDiscipline, WuId,
    WuXs, XferInfo, XorOpaque, XorTo,
};
use crate::fs::buf::MAXPHYS;

/// No chunk of the strip's row is missing.
const SR_NOFAIL: i32 = 0x00;
/// The strip's data chunk is missing.
const SR_FAILX: i32 = 1 << 0;
/// Another data chunk of the row is missing.
const SR_FAILY: i32 = 1 << 1;
/// The row's P chunk is missing.
const SR_FAILP: i32 = 1 << 2;
/// The row's Q chunk is missing.
const SR_FAILQ: i32 = 1 << 3;

/// The GF(2^8) tables of polynomial 0x11D (`gf_pow`, `gf_log`), as `gf_init` builds them.
struct GfTables {
    /// `gf_pow`: `g^i` for `i` in `0..=510` (a 2N table, to avoid using % in multiply);
    /// zero from 511 on, which `gf_log[0] == 512` reaches for a zero factor.
    pow: [u8; 768],
    /// `gf_log`: `log_g(a)`; `gf_log[1]` is 255 (the loop's last turn) and `gf_log[0]` 512.
    log: [u16; 256],
}

/// RAID 6's geometry: the strip shift and the data chunks of a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Raid6Geom {
    /// `sr6_strip_bits`.
    pub(crate) strip_bits: u32,
    /// `no_chunk`: `ssd_chunk_no - 2`.
    pub(crate) no_chunk: i64,
}

impl Raid6Geom {
    /// The data chunk, the P chunk and the Q chunk of strip `strip_no`: Q starts on the last
    /// chunk and moves left one chunk per row, P just left of it (the last chunk when Q is
    /// the first); the data fills the others left to right.
    pub(crate) fn chunks(&self, strip_no: i64) -> (usize, usize, usize) {
        let n = self.no_chunk;
        // map disk offset to parity/data drive
        let mut chunk = strip_no % n;
        let qchunk = (n + 1) - (strip_no / n) % (n + 2);
        let pchunk = if qchunk == 0 { n + 1 } else { qchunk - 1 };
        if chunk >= pchunk {
            chunk += 1;
        }
        if chunk >= qchunk {
            chunk += 1;
        }
        (chunk as usize, pchunk as usize, qchunk as usize)
    }
}

/// A "regenerating" line of a degraded read, printed once the lock is left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Regen {
    /// `"Disk %llx offline, regenerating Dx+P\n"`.
    DxP(usize),
    /// `"Disk %llx & %llx offline, regenerating Dx+Dy\n"`.
    DxDy(usize, usize),
    /// `"Disk %llx offline, regenerating Dx%s\n"`, `" single"` or `"+Q"`.
    Dx(usize, bool),
}

impl Regen {
    /// The line printed.
    fn print(self) {
        match self {
            Self::DxP(x) => printf(format_args!("Disk {x:x} offline, regenerating Dx+P\n")),
            Self::DxDy(x, y) => printf(format_args!(
                "Disk {x:x} & {y:x} offline, regenerating Dx+Dy\n"
            )),
            Self::Dx(x, q) => printf(format_args!(
                "Disk {x:x} offline, regenerating Dx{}\n",
                if q { "+Q" } else { " single" }
            )),
        }
    }
}

/// RAID 6's functions and state (`mdd_raid6`).
pub struct Raid6 {
    /// `sr6_strip_bits`: the strip size's shift, set by create or assemble before the volume
    /// takes I/O.
    strip_bits: AtomicU32,
}

impl Raid6 {
    /// `sr_raid6_init`: the strip shift and the ccb budget from the metadata `md`.
    ///
    /// # Errors
    ///
    /// `EINVAL`: the strip size is not a power of two multiple of `DEV_BSIZE`.
    fn init(&self, sd: &Discipline, ss: &mut ScState, md: &SrMetadata) -> Result<(), Errno> {
        let i = md.ssdi();
        // Initialise runtime values.
        let Some(bits) = sr_validate_stripsize(i.ssd_strip_size) else {
            sr_error(ss, format_args!("invalid strip size"));
            return Err(Errno::EINVAL);
        };
        self.strip_bits.store(bits, Ordering::Relaxed);
        // only if stripsize <= MAXPHYS
        sd.set_max_ccb_per_wu(i.ssd_chunk_no.saturating_mul(2).max(6));
        Ok(())
    }

    /// The geometry of a volume of `chunk_no` chunks (`None`: fewer than one data chunk).
    fn geom(&self, chunk_no: u32) -> Option<Raid6Geom> {
        let no_chunk = i64::from(chunk_no) - 2;
        (no_chunk >= 1).then(|| Raid6Geom {
            strip_bits: self.strip_bits.load(Ordering::Relaxed),
            no_chunk,
        })
    }

    /// The ccbs of a client read of `x` (its data at kernel address `data`) into unit `w`,
    /// then the unit scheduled. A strip on a working data chunk is one read; one on a
    /// missing chunk is regenerated as the failures of its row allow (from Q and the other
    /// data, from P and Q, or from P), the whole transfer then going through the
    /// accumulator.
    #[allow(
        clippy::too_many_arguments,
        reason = "sr_raid6_rw's locals, with the state's section of the lock"
    )]
    fn read(
        sd: &SdRef,
        mut st: Guard<'_>,
        w: WuId,
        g: Raid6Geom,
        walk: StripWalk,
        x: XferInfo,
        data: usize,
    ) -> Result<(), Errno> {
        let n = st.io.chunk_no as usize;
        let degraded = {
            let mut v = walk.clone();
            v.any(|s| raid6_fail(&st, g, s.no).0 & SR_FAILX != 0)
        };
        let mut regen = Vec::new();
        let mut holder = None;
        for s in walk {
            let (chunk, pchunk, qchunk) = g.chunks(s.no);
            let (fail, fchunk) = raid6_fail(&st, g, s.no);
            let mut fold = |st: &mut SdState, i: usize, p: bool, q: Option<u8>| {
                fold_read(sd, st, w, i, &s, &mut holder, x.datalen, p, q)
            };
            let done = if fail & SR_FAILX == 0 {
                if degraded {
                    fold(&mut st, chunk, true, None)
                } else {
                    // drive is good. issue single read request
                    data.checked_add(s.off)
                        .and_then(|a| {
                            sr_parity_addio(
                                sd,
                                &mut st,
                                w,
                                chunk,
                                s.lba,
                                s.len,
                                Some(CcbData::Addr(a)),
                                x.flags,
                                0,
                                no_opaque,
                            )
                        })
                        .map(drop)
                }
            } else if fail & SR_FAILP != 0 {
                // Dx, P failed
                regen.push(Regen::DxP(chunk));
                let gxinv = gf_inv(gf_g(chunk));
                // Calculate: Dx = (Q^Dz*gz)*inv(gx)
                fold(&mut st, qchunk, false, Some(gxinv)).and_then(|()| {
                    // Read Dz * gz * inv(gx)
                    (0..n)
                        .filter(|&i| i != qchunk && i != pchunk && i != chunk)
                        .try_for_each(|i| fold(&mut st, i, false, Some(gf_mul(gf_g(i), gxinv))))
                })
            } else if let (true, Some(fchunk)) = (fail & SR_FAILY != 0, fchunk) {
                // Dx, Dy failed
                regen.push(Regen::DxDy(chunk, fchunk));
                let gxinv = gf_inv(gf_g(chunk) ^ gf_g(fchunk));
                let pxinv = gf_mul(gf_g(fchunk), gxinv);
                // read Q * inv(gx + gy), then P * gy * inv(gx + gy)
                fold(&mut st, qchunk, false, Some(gxinv))
                    .and_then(|()| fold(&mut st, pchunk, false, Some(pxinv)))
                    .and_then(|()| {
                        // read Dz * (gz + gy) * inv(gx + gy)
                        (0..n)
                            .filter(|&i| i != qchunk && i != pchunk && i != chunk && i != fchunk)
                            .try_for_each(|i| {
                                fold(&mut st, i, false, Some(pxinv ^ gf_mul(gf_g(i), gxinv)))
                            })
                    })
            } else {
                // Two cases: single disk (Dx) or (Dx+Q): Dx = Dz ^ P (same as RAID5)
                regen.push(Regen::Dx(chunk, fail & SR_FAILQ != 0));
                (0..n)
                    .filter(|&i| i != chunk && i != qchunk)
                    .try_for_each(|i| fold(&mut st, i, true, None))
            };
            if done.is_none() {
                drop(st);
                regen.into_iter().for_each(Regen::print);
                return Err(Errno::EIO);
            }
        }
        sr_schedule_wu(sd, st, w);
        regen.into_iter().for_each(Regen::print);
        Ok(())
    }

    /// The ccbs of a client write of `x` (its data at kernel address `data`, its transfer
    /// `xs` taken out of unit `w` by the caller, the lock left): per strip the new P (`P =
    /// Dn`) and Q (`Q = gn * Dn`) blocks made with the lock left, then in one section the
    /// reads of the old data, P and Q into the second unit, the writes of the new data, P and
    /// Q into `w`, and the collision decided ([`sr_parity_schedule`]). A strip whose data,
    /// P or Q chunk is missing fails the write ("XXX handle writes to failed/offline
    /// disk?").
    #[allow(
        clippy::too_many_arguments,
        reason = "sr_raid6_rw's locals, the transfer out of its unit"
    )]
    fn write(
        sd: &SdRef,
        w: WuId,
        g: Raid6Geom,
        walk: StripWalk,
        x: XferInfo,
        data: usize,
        xs: WuXs,
        requeue: bool,
    ) -> Result<(), Errno> {
        let fresh = sr_scsi_wu_get(sd, SCSI_NOSLEEP);
        if fresh.is_none() && !requeue {
            printf(format_args!("{}: can't get wu_r", sd.sc().xname()));
            sd.state.lock().unit(w).xs = xs;
            return Err(Errno::EIO);
        }
        let (strips, plans) = walk.plans();
        let mut bufs = pq_blocks(&xs, g, &strips, &plans);
        let mut st = sd.state.lock();
        st.unit(w).xs = xs;
        let rd = sr_parity_reads(&mut st, w, requeue, fresh);
        let built = raid6_build_write(sd, &mut st, w, rd.r, g, &strips, &plans, &mut bufs, x, data);
        if built.is_none() {
            drop(st);
            // wu is unwound by sr_wu_put
            if let Some(r) = fresh {
                sr_scsi_wu_put(sd, r);
            }
            return Err(Errno::EIO);
        }
        sr_parity_schedule(sd, st, w, rd);
        Ok(())
    }
}

/// The GF(2^8) tables, built at compile time.
static GF: GfTables = gf_init();

/// `sr_raid6_discipline_init`: RAID 6's functions and words.
pub fn sr_raid6_discipline_init() -> DisciplineKind {
    DisciplineKind {
        dis: Box::new(Raid6 {
            strip_bits: AtomicU32::new(0),
        }),
        name: "RAID 6",
        r#type: SR_MD_RAID6,
        capabilities: SR_CAP_SYSTEM_DISK | SR_CAP_AUTO_ASSEMBLE | SR_CAP_REDUNDANT,
        max_wu: SR_RAID6_NOWU,
    }
}

/// The volume state the chunk states `states` of an `nd`-chunk RAID 6 volume give; `None`
/// for a combination that cannot happen.
fn raid6_vol_state(states: &[usize; SR_MAX_STATES], nd: usize) -> Option<i32> {
    let online = states[BIOC_SDONLINE as usize];
    if online == nd {
        Some(BIOC_SVONLINE)
    } else if online + 2 < nd {
        Some(BIOC_SVOFFLINE)
    } else if states[BIOC_SDSCRUB as usize] != 0 {
        Some(BIOC_SVSCRUB)
    } else if states[BIOC_SDREBUILD as usize] != 0 {
        Some(BIOC_SVREBUILD)
    } else if online < nd {
        Some(BIOC_SVDEGRADED)
    } else {
        None
    }
}

/// `sr_raid6_set_vol_state`: the volume's state from its chunks' (`panic(9)` on a
/// combination or a transition the state machine forbids).
pub fn sr_raid6_set_vol_state(sd: &Discipline, st: &mut SdState) {
    let old_state = st.vol_status;
    let nd = st.io.chunk_no as usize;
    let states = sr_chunk_states(sd, st);
    let Some(new_state) = raid6_vol_state(&states, nd) else {
        printf(format_args!("old_state = {old_state}, "));
        for i in 0..nd {
            printf(format_args!("{} = {}, ", i, st.io.status(i)));
        }
        kpanic(format_args!("invalid new_state"));
    };
    if !raid1_vol_transition_ok(old_state, new_state) {
        kpanic(format_args!(
            "{}: {}: invalid volume state transition {} -> {}",
            sd.sc().xname(),
            Str(&st.io.devname),
            old_state,
            new_state
        ));
    }
    st.vol_status = new_state;
}

/// The failures of the row of strip `strip_no` (`SR_FAIL*`) and the last other data chunk
/// missing (`fchunk`): a chunk offline, in rebuild or a hot spare is missing.
fn raid6_fail(st: &SdState, g: Raid6Geom, strip_no: i64) -> (i32, Option<usize>) {
    let (chunk, pchunk, qchunk) = g.chunks(strip_no);
    let mut fail = SR_NOFAIL;
    let mut fchunk = None;
    // Get disk-fail flags
    for i in 0..st.io.chunk_no as usize {
        if !matches!(
            st.io.status(i),
            BIOC_SDOFFLINE | BIOC_SDREBUILD | BIOC_SDHOTSPARE
        ) {
            continue;
        }
        if i == qchunk {
            fail |= SR_FAILQ;
        } else if i == pchunk {
            fail |= SR_FAILP;
        } else if i == chunk {
            fail |= SR_FAILX;
        } else {
            // dual data-disk failure
            fail |= SR_FAILY;
            fchunk = Some(i);
        }
    }
    (fail, fchunk)
}

/// The new P and Q blocks of a write, per parity plan of `plans`: `P = Dn`, its strips' new
/// data copied from transfer `xs` with no lock held (XORed at their places), and `Q = gn *
/// Dn`, each strip's data times its chunk's factor; `None` for a plan whose blocks could
/// not be had (no memory, data the kernel cannot read), which fails the write.
fn pq_blocks(
    xs: &WuXs,
    g: Raid6Geom,
    strips: &[Strip],
    plans: &[ParityPlan],
) -> Vec<Option<(MArray<u8>, MArray<u8>)>> {
    plans
        .iter()
        .map(|pl| {
            let mut q = sr_block_get(pl.len)?;
            let mut lost = false;
            // Calculate P = Dn; Q = gn * Dn (a plan of more strips: each strip's)
            let p = plan_data(xs, strips, pl, |at, s, d| match q.get_mut(at..) {
                Some(q) => sr_raid6_xorq(q, d, gf_g(g.chunks(s.no).0)),
                None => lost = true,
            })?;
            if let [s] = pl.of(strips) {
                sr_raid6_xorq(&mut q, &p, gf_g(g.chunks(s.no).0));
            }
            (!lost).then_some((p, q))
        })
        .collect()
}

/// A read folded into the write's P block (`p`) and, for the old data, into its Q block
/// with factor `gn`, from byte `at` of the blocks.
fn pq_into(p: CcbId, q: Option<(CcbId, u8)>, at: usize) -> CcbOpaque {
    CcbOpaque::Xor(XorOpaque {
        p: Some(XorTo::Data(p)),
        q: q.map(|(c, _)| XorTo::Data(c)),
        gn: q.map_or(0, |(_, gn)| gn),
        at,
        acc: None,
    })
}

/// `sr_raid6_rw`'s write for each parity plan of `plans` (a plan per strip in the C): the
/// new P and Q of plan `k` (from `bufs`) written over the plan's range with the reads that
/// make them folded in (each strip's old data into both at its place, the old P into P,
/// the old Q into Q) onto the second unit `r`, then the new data of each strip. `None`: a
/// strip's data, P or Q chunk is missing, or no memory or ccb. A plan of one strip is the
/// C's I/O.
#[allow(
    clippy::too_many_arguments,
    reason = "sr_raid6_rw's locals, with the state's section of the lock"
)]
fn raid6_build_write(
    sd: &Discipline,
    st: &mut SdState,
    w: WuId,
    r: Option<WuId>,
    g: Raid6Geom,
    strips: &[Strip],
    plans: &[ParityPlan],
    bufs: &mut [Option<(MArray<u8>, MArray<u8>)>],
    x: XferInfo,
    data: usize,
) -> Option<()> {
    for (k, pl) in plans.iter().enumerate() {
        let mine = pl.of(strips);
        // XXX handle writes to failed/offline disk?
        if mine
            .iter()
            .any(|s| raid6_fail(st, g, s.no).0 & (SR_FAILX | SR_FAILQ | SR_FAILP) != 0)
        {
            return None;
        }
        let (_, pchunk, qchunk) = g.chunks(mine.first()?.no);
        let (pbuf, qbuf) = bufs.get_mut(k)?.take()?;
        let r = r?;
        // write new xor-parity, then new q-parity (their reads fold into them first)
        let wp = sr_parity_addio(
            sd,
            st,
            w,
            pchunk,
            pl.lba,
            pl.len,
            Some(CcbData::Owned(pbuf)),
            x.flags,
            SR_CCBF_FREEBUF,
            no_opaque,
        )?;
        let wq = sr_parity_addio(
            sd,
            st,
            w,
            qchunk,
            pl.lba,
            pl.len,
            Some(CcbData::Owned(qbuf)),
            x.flags,
            SR_CCBF_FREEBUF,
            no_opaque,
        )?;
        let read = |st: &mut SdState, i: usize, lba, len, o: CcbOpaque| {
            sr_parity_addio(sd, st, r, i, lba, len, None, SCSI_DATA_IN, 0, |_| o)
        };
        for s in mine {
            let (chunk, _, _) = g.chunks(s.no);
            // Read old data: P ^= Dn' ; Q ^= (gn * Dn')
            let o = pq_into(wp, Some((wq, gf_g(chunk))), pl.at(s));
            read(st, chunk, s.lba, s.len, o)?;
        }
        // Read old xor-parity: P ^= P'
        read(st, pchunk, pl.lba, pl.len, pq_into(wp, None, 0))?;
        // Read old q-parity: Q ^= Q'
        read(st, qchunk, pl.lba, pl.len, pq_into(wq, None, 0))?;
        // write new data
        for s in mine {
            let (chunk, _, _) = g.chunks(s.no);
            let a = data.checked_add(s.off)?;
            sr_parity_addio(
                sd,
                st,
                w,
                chunk,
                s.lba,
                s.len,
                Some(CcbData::Addr(a)),
                x.flags,
                0,
                no_opaque,
            )?;
        }
    }
    Some(())
}

/// `sr_raid6_xorq`: `q ^= gn * d` in GF(2^8) over the shorter, `len & !3` bytes as the C's
/// 32-bit loop; the factor's multiplication table (`gf_premul`'s `gf_map[gn]`) is made for
/// the call.
pub(crate) fn sr_raid6_xorq(q: &mut [u8], d: &[u8], gn: u8) {
    let mut map = [0u8; 256];
    for (i, m) in (0..=255u8).zip(map.iter_mut()) {
        *m = gf_mul(i, gn);
    }
    let len = q.len().min(d.len()) & !3;
    for (x, y) in q.iter_mut().zip(d).take(len) {
        *x ^= map[usize::from(*y)];
    }
}

/// `gf_init`: the GF(2^8) log and power tables of polynomial 0x11D.
const fn gf_init() -> GfTables {
    let mut pow = [0u8; 768];
    let mut log = [0u16; 256];
    let mut p: u8 = 1;
    let mut i = 0;
    // use 2N pow table to avoid using % in multiply
    while i < 256 {
        log[p as usize] = i as u16;
        pow[i] = p;
        pow[i + 255] = p;
        p = (p << 1) ^ if p & 0x80 != 0 { 0x1d } else { 0 };
        i += 1;
    }
    log[0] = 512;
    GfTables { pow, log }
}

/// `gf_pow[i]`: chunk `i`'s factor `g^i` (0 past the table, where the C reads past it).
fn gf_g(i: usize) -> u8 {
    GF.pow.get(i).copied().unwrap_or(0)
}

/// `gf_inv`: the inverse of `a` in GF(2^8) (0 for 0, which the C reads before its table).
fn gf_inv(a: u8) -> u8 {
    255usize
        .checked_sub(usize::from(GF.log[usize::from(a)]))
        .map_or(0, gf_g)
}

/// `gf_mul`: `a * b` in GF(2^8) (0 for `0 * 0`, which the C reads past its table).
fn gf_mul(a: u8, b: u8) -> u8 {
    gf_g(usize::from(GF.log[usize::from(a)]) + usize::from(GF.log[usize::from(b)]))
}

impl SrDiscipline for Raid6 {
    /// `sr_raid6_create`: a new volume's strip size (`MAXPHYS`) and size, then
    /// `sr_raid6_init`.
    fn create(
        &self,
        sd: &SdRef,
        ss: &mut ScState,
        _bc: &mut BiocCreateraid,
        no_chunk: usize,
        coerced_size: i64,
    ) -> Result<(), Errno> {
        if no_chunk < 4 {
            sr_error(
                ss,
                format_args!("{} requires four or more chunks", sd.name()),
            );
            return Err(Errno::EINVAL);
        }
        let mut m = sd.meta.write();
        let i = m.md.ssdi_mut();
        // XXX add variable strip size later even though MAXPHYS is really the clever
        // value, users like to tinker with that type of stuff.
        i.ssd_strip_size = MAXPHYS as u32;
        i.ssd_size = parity_volume_size(coerced_size, MAXPHYS as u32, no_chunk - 2);
        self.init(sd, ss, &m.md)
    }

    /// `sr_raid6_assemble`: `sr_raid6_init` of the volume read from its chunks.
    fn assemble(
        &self,
        sd: &SdRef,
        ss: &mut ScState,
        _bc: &mut BiocCreateraid,
        _no_chunk: usize,
        _data: Option<&[u8]>,
    ) -> Result<(), Errno> {
        self.init(sd, ss, &sd.meta.read().md)
    }

    /// `sr_raid6_openings`: two work units per I/O.
    fn openings(&self, sd: &SdRef) -> Option<i32> {
        Some((sd.max_wu() >> 1) as i32)
    }

    /// `sr_raid6_set_chunk_state`: RAID 5's, which the C repeats.
    fn set_chunk_state(&self, sd: &Discipline, st: &mut SdState, c: usize, new_state: i32) {
        sr_raid5_set_chunk_state(sd, st, c, new_state);
    }

    /// `sr_raid6_set_vol_state`.
    fn set_vol_state(&self, sd: &Discipline, st: &mut SdState) {
        sr_raid6_set_vol_state(sd, st);
    }

    /// `sr_raid6_rw`: the transfer checked, cut into strips, and each strip read (from its
    /// chunk, or regenerated) or written with its P and Q; then the unit (or its reads)
    /// scheduled. The unit is unwound by its put on an error. A unit without a transfer is
    /// a write's reads given back by `sr_raid_recreate_wu`, rebuilt by the write after it.
    fn scsi_rw(&self, sd: &SdRef, wu: WuId) -> Result<(), Errno> {
        let mut st = sd.state.lock();
        if st.unit(wu).xs.is_none() {
            // The C's sr_validate_io fails an offline volume before it looks at the
            // transfer, which is all it can do here too.
            if st.vol_status == BIOC_SVOFFLINE {
                return Err(Errno::EIO);
            }
            if st.unit(wu).flags & SR_WUF_DISCIPLINE == 0 {
                drop(st);
                kpanic(format_args!(
                    "{}: sr_raid6_rw: wu {} has no transfer",
                    sd.sc().xname(),
                    wu.0
                ));
            }
            return Ok(());
        }
        // blkno and scsi error will be handled by sr_validate_io
        let blkno = match sr_validate_io(sd, &mut st, wu, "sr_raid6_rw") {
            Ok(b) => b,
            Err(inv) => {
                drop(st);
                inv.report(sd);
                return Err(Errno::EIO);
            }
        };
        let Some((x, data)) = st.xfer(wu).and_then(|x| Some((x, x.data_addr()?))) else {
            return Err(Errno::EIO);
        };
        let Some(g) = self.geom(st.io.chunk_no) else {
            return Err(Errno::EIO);
        };
        let Some(walk) = StripWalk::new(g.strip_bits, g.no_chunk, blkno, x.datalen) else {
            return Err(Errno::EIO);
        };
        let Some((blk_start, blk_end)) = walk.rows() else {
            return Err(Errno::EIO);
        };
        let u = st.unit(wu);
        u.blk_start = blk_start;
        u.blk_end = blk_end;
        if x.flags & SCSI_DATA_IN != 0 {
            return Self::read(sd, st, wu, g, walk, x, data);
        }
        if x.flags & SCSI_DATA_OUT == 0 {
            return Err(Errno::EIO);
        }
        let requeue = u.state == SR_WU_REQUEUE;
        let xs = mem::replace(&mut u.xs, WuXs::None);
        drop(st);
        Self::write(sd, wu, g, walk, x, data, xs, requeue)
    }

    /// `sr_raid6_intr`: the old data folded into P and, times its chunk's factor, into Q.
    fn scsi_intr(&self, sd: &Discipline, st: &mut SdState, ccb: CcbId) -> Printed {
        sr_parity_intr(sd, st, ccb, sr_raid6_xorq)
    }

    /// `sr_raid6_wu_done`: the discipline's own units are fine ("XXX - we have no way of
    /// propagating errors..."); a client unit is when one of its I/Os succeeded ("XXX -
    /// This is insufficient for RAID 6"), a degraded read's bytes then copied into the
    /// transfer; else RAID 5's [`sr_parity_failed`].
    fn scsi_wu_done<'a>(&self, sd: &'a SdRef, mut st: Guard<'a>, wu: WuId) -> Option<Guard<'a>> {
        let u = st.unit(wu);
        if u.flags & SR_WUF_DISCIPLINE != 0 {
            return Some(st);
        }
        if u.ios_succeeded > 0 {
            u.xs.set_error(XS_NOERROR);
            return Some(sr_parity_copyout(sd, st, wu));
        }
        sr_parity_failed(sd, st, wu)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec;
    use std::vec::Vec;

    use hal::user::zeroed;
    use sysdefs::dev::biovar::BIOC_SVBUILDING;

    use super::*;
    use crate::dev::softraid::sr_wu_put;
    use crate::dev::softraid::testsr::{Rng, disc, last_msg, status};
    use crate::dev::softraid_raid5::sr_raid5_xor;
    use crate::dev::softraid_raid5::testpar::{Array, bytes, done};
    use crate::dev::softraidvar::{SR_CAP_REBUILD, WuQueue};
    use crate::testutil::printf_count_here;

    /// `MAXPHYS`: a strip.
    const STRIP: usize = MAXPHYS;
    /// The chunks' size in the arrays: four strips.
    const BLOCKS: i64 = 4 * (MAXPHYS as i64) / 512;

    fn array(n: usize) -> Array {
        Array::new(sr_raid6_discipline_init(), &vec![BIOC_SDONLINE; n], BLOCKS)
    }

    /// `a * b` in GF(2^8) mod 0x11D, the long way (shift and add).
    fn gf_mul_slow(mut a: u8, mut b: u8) -> u8 {
        let mut r = 0;
        while b != 0 {
            if b & 1 != 0 {
                r ^= a;
            }
            let hi = a & 0x80 != 0;
            a <<= 1;
            if hi {
                a ^= 0x1d;
            }
            b >>= 1;
        }
        r
    }

    /// Every row's P is the XOR of its data strips and its Q the sum of `g^i` times each.
    fn assert_pq(a: &Array) {
        assert_pq_strips(a, STRIP);
    }

    /// [`assert_pq`] for strips of `strip` bytes.
    fn assert_pq_strips(a: &Array, strip: usize) {
        let n = a.disk.len();
        let g = Raid6Geom {
            strip_bits: strip.trailing_zeros(),
            no_chunk: n as i64 - 2,
        };
        for row in 0..(BLOCKS as usize * 512 / strip) {
            let (_, p, q) = g.chunks(row as i64 * g.no_chunk);
            for off in row * strip..(row + 1) * strip {
                let (mut ps, mut qs) = (0u8, 0u8);
                for (i, d) in a.disk.iter().enumerate().filter(|&(i, _)| i != p && i != q) {
                    ps ^= d[off];
                    qs ^= gf_mul_slow(d[off], gf_g(i));
                }
                assert_eq!(a.disk[p][off], ps, "P of row {row}, byte {off}");
                assert_eq!(a.disk[q][off], qs, "Q of row {row}, byte {off}");
            }
        }
    }

    #[test]
    fn gf_tables_are_the_c_s() {
        assert_eq!((GF.log[0], GF.log[1], GF.log[2]), (512, 255, 1));
        assert_eq!((GF.pow[0], GF.pow[1], GF.pow[8]), (1, 2, 0x1d));
        assert_eq!((GF.pow[255], GF.pow[510]), (1, 1), "the 2N table");
        assert!(GF.pow[511..].iter().all(|&b| b == 0));
        let mut seen = [false; 256];
        for &p in &GF.pow[..255] {
            assert!(!seen[usize::from(p)], "{p} twice");
            seen[usize::from(p)] = true;
        }
        assert!(!seen[0], "g generates the 255 units");
    }

    #[test]
    fn gf_mul_and_inv_are_the_field_s() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(gf_mul(a, b), gf_mul_slow(a, b), "{a} * {b}");
            }
        }
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "inv({a})");
        }
        // Where the C reads outside its tables: 0 here.
        assert_eq!((gf_inv(0), gf_mul(0, 0)), (0, 0));
        assert_eq!((gf_g(767), gf_g(768), gf_g(usize::MAX)), (0, 0, 0));
    }

    #[test]
    fn xorq_multiplies_in_words() {
        let d: Vec<u8> = (0..7u8).map(|i| i * 37 + 1).collect();
        let mut q = vec![0x55u8; 7];
        sr_raid6_xorq(&mut q, &d, 3);
        for i in 0..4 {
            assert_eq!(q[i], 0x55 ^ gf_mul_slow(d[i], 3), "byte {i}");
        }
        assert_eq!(q[4..], [0x55; 3], "7 & !3 = 4 bytes: the C's one word");
        // A factor of 1 is the P sum, RAID 5's XOR (sr_raid6_xorp).
        let d = bytes(5, 64);
        let (mut x, mut y) = (bytes(6, 64), bytes(6, 64));
        sr_raid6_xorq(&mut x, &d, 1);
        sr_raid5_xor(&mut y, &d);
        assert_eq!(x, y);
        // A factor of 0 changes nothing.
        sr_raid6_xorq(&mut x, &d, 0);
        assert_eq!(x, y);
    }

    #[test]
    fn strip_map_rotates_p_and_q() {
        // 4 chunks, 2 data: Q starts on the last chunk and moves left, P left of it.
        let g = Raid6Geom {
            strip_bits: 16,
            no_chunk: 2,
        };
        let map: Vec<_> = (0..10).map(|s| g.chunks(s)).collect();
        assert_eq!(
            map,
            [
                (0, 2, 3),
                (1, 2, 3),
                (0, 1, 2),
                (3, 1, 2),
                (2, 0, 1),
                (3, 0, 1),
                (1, 3, 0),
                (2, 3, 0),
                (0, 2, 3),
                (1, 2, 3)
            ]
        );
        // Any width: each row's data chunks, P and Q are the chunks, once each.
        for n in 4..10usize {
            let g = Raid6Geom {
                strip_bits: 16,
                no_chunk: n as i64 - 2,
            };
            for row in 0..(3 * n as i64) {
                let mut seen = vec![false; n];
                let mut pq = None;
                for k in 0..g.no_chunk {
                    let (c, p, q) = g.chunks(row * g.no_chunk + k);
                    assert!(!seen[c], "chunk {c} twice in row {row}");
                    seen[c] = true;
                    assert_eq!(*pq.get_or_insert((p, q)), (p, q), "one P and Q per row");
                }
                let (p, q) = pq.expect("a row");
                assert!(p != q && !seen[p] && !seen[q]);
                seen[p] = true;
                seen[q] = true;
                assert!(seen.iter().all(|&s| s));
            }
        }
    }

    #[test]
    fn volume_size_create_and_words() {
        let (sd, _) = disc(sr_raid6_discipline_init(), &[(BIOC_SDONLINE, 1000); 4]);
        let mut ss = status();
        assert_eq!(sd.dis.create(&sd, &mut ss, &mut zeroed(), 4, 1000), Ok(()));
        {
            let m = sd.meta.read();
            assert_eq!({ m.md.ssdi().ssd_strip_size }, MAXPHYS as u32);
            assert_eq!(
                { m.md.ssdi().ssd_size },
                896 * 2,
                "(chunks - 2) whole strips"
            );
        }
        assert_eq!(sd.max_ccb_per_wu(), 8, "2 * chunks");
        assert_eq!(sd.dis.openings(&sd), Some(8), "16 >> 1: two units per I/O");
        assert_eq!(
            sd.dis.create(&sd, &mut ss, &mut zeroed(), 3, 1000),
            Err(Errno::EINVAL)
        );
        assert_eq!(last_msg(&ss), "RAID 6 requires four or more chunks");

        // An assembled volume: the strip checked, at least six ccbs.
        let (sd, _) = disc(sr_raid6_discipline_init(), &[(BIOC_SDONLINE, 1000); 2]);
        sd.meta.write().md.ssdi_mut().ssd_strip_size = 1000;
        assert_eq!(
            sd.dis.assemble(&sd, &mut ss, &mut zeroed(), 2, None),
            Err(Errno::EINVAL)
        );
        assert_eq!(last_msg(&ss), "invalid strip size");
        sd.meta.write().md.ssdi_mut().ssd_strip_size = 4096;
        assert_eq!(
            sd.dis.assemble(&sd, &mut ss, &mut zeroed(), 2, None),
            Ok(())
        );
        assert_eq!(sd.max_ccb_per_wu(), 6);

        assert_eq!(sd.name(), "RAID 6");
        assert_eq!(sd.r#type(), SR_MD_RAID6);
        assert_eq!(
            sd.capabilities(),
            SR_CAP_SYSTEM_DISK | SR_CAP_AUTO_ASSEMBLE | SR_CAP_REDUNDANT
        );
        assert_eq!(sd.capabilities() & SR_CAP_REBUILD, 0, "no rebuild");
        assert_eq!(sd.max_wu(), SR_RAID6_NOWU);
    }

    #[test]
    fn volume_state_from_chunks() {
        let st = |on, off, scrub, reb| {
            let mut s = [0usize; SR_MAX_STATES];
            s[BIOC_SDONLINE as usize] = on;
            s[BIOC_SDOFFLINE as usize] = off;
            s[BIOC_SDSCRUB as usize] = scrub;
            s[BIOC_SDREBUILD as usize] = reb;
            s
        };
        assert_eq!(raid6_vol_state(&st(5, 0, 0, 0), 5), Some(BIOC_SVONLINE));
        assert_eq!(raid6_vol_state(&st(4, 1, 0, 0), 5), Some(BIOC_SVDEGRADED));
        assert_eq!(raid6_vol_state(&st(3, 2, 0, 0), 5), Some(BIOC_SVDEGRADED));
        assert_eq!(raid6_vol_state(&st(2, 3, 0, 0), 5), Some(BIOC_SVOFFLINE));
        assert_eq!(raid6_vol_state(&st(3, 1, 0, 1), 5), Some(BIOC_SVREBUILD));
        assert_eq!(raid6_vol_state(&st(3, 0, 1, 1), 5), Some(BIOC_SVSCRUB));
        assert_eq!(raid6_vol_state(&st(2, 1, 1, 1), 5), Some(BIOC_SVOFFLINE));
        let mut s = st(4, 0, 0, 0);
        s[BIOC_SDHOTSPARE as usize] = 1;
        assert_eq!(raid6_vol_state(&s, 5), Some(BIOC_SVDEGRADED));
        // The transitions are RAID 1's table, which the C repeats.
        assert!(raid1_vol_transition_ok(BIOC_SVBUILDING, BIOC_SVONLINE));
        assert!(!raid1_vol_transition_ok(BIOC_SVOFFLINE, BIOC_SVONLINE));
    }

    #[test]
    fn chunk_states_run_raid5_s_machine() {
        let a = array(4);
        let sd = &a.sd;
        let mut st = sd.state.lock();
        sd.dis.set_chunk_state(sd, &mut st, 1, BIOC_SDOFFLINE);
        assert_eq!(st.vol_status, BIOC_SVDEGRADED);
        assert!(st.must_flush && st.take_kicks().meta_save);
        sd.dis.set_chunk_state(sd, &mut st, 2, BIOC_SDOFFLINE);
        assert_eq!(
            st.vol_status, BIOC_SVDEGRADED,
            "two chunks down: still degraded"
        );
        sd.dis.set_chunk_state(sd, &mut st, 0, BIOC_SDOFFLINE);
        assert_eq!(st.vol_status, BIOC_SVOFFLINE);
    }

    #[test]
    fn writes_keep_p_and_q_and_read_back() {
        let mut a = array(5);
        let size = a.size();
        assert_eq!(size, 3 * 4 * STRIP);
        let mut model = vec![0u8; size];
        let mut rng = Rng(0x6e6);
        for i in 0..24 {
            let len = (1 + rng.below(STRIP as u64 / 512) as usize) * 512;
            let off = rng.below(((size - len) / 512) as u64) as usize * 512;
            let data = bytes(i, len);
            a.write(off, &data);
            model[off..off + len].copy_from_slice(&data);
        }
        assert_pq(&a);
        for off in (0..size).step_by(STRIP) {
            assert_eq!(
                a.read(off, STRIP),
                model[off..off + STRIP],
                "strip at {off}"
            );
        }
        let off = STRIP * 5 - 1536;
        assert_eq!(a.read(off, 4096), model[off..off + 4096]);
    }

    #[test]
    fn writes_over_strips_of_one_row_keep_p_and_q() {
        // docs/OPENBSD_BUGS.md, row 344, RAID 6's half: 4 KB strips, so a transfer's strips
        // share rows and overlap on their P and Q chunks; each strip's P and Q made alone
        // leave only the last strip's change in them.
        let mut a = array(5);
        a.restripe(4096);
        let size = a.size();
        let mut model = vec![0u8; size];
        let data = bytes(1, 3 * 4096);
        a.write(2048, &data);
        model[2048..2048 + data.len()].copy_from_slice(&data);
        assert_pq_strips(&a, 4096);
        let mut rng = Rng(0x6344);
        for i in 0..16 {
            let len = (1 + rng.below(32 * 1024 / 512) as usize) * 512;
            let off = rng.below(((size - len) / 512) as u64) as usize * 512;
            let data = bytes(10 + i, len);
            a.write(off, &data);
            model[off..off + len].copy_from_slice(&data);
            assert_pq_strips(&a, 4096);
        }
        for off in (0..size).step_by(STRIP) {
            assert_eq!(a.read(off, STRIP), model[off..off + STRIP], "at {off}");
        }
    }

    #[test]
    fn writes_over_strips_of_one_row_with_a_data_chunk_gone_keep_p_and_q() {
        // Row 344 with another data chunk failed (FAILY): 4 KB strips over 5 chunks, row 0's
        // data on 0, 1, 2, P on 3, Q on 4. Chunk 2 gone, transfers over chunks 0 and 1 of
        // row 0, the first two of them one plan of two strips: P and Q are made from the old
        // P and Q and the old data of the strips, chunk 2 neither read nor written, and stay
        // right for it.
        let mut a = array(5);
        a.restripe(4096);
        let size = a.size();
        let mut model = bytes(41, size);
        for off in (0..size).step_by(STRIP) {
            a.write(off, &model[off..off + STRIP]);
        }
        a.set(2, BIOC_SDOFFLINE);
        a.fail[2] = true;
        let transfers = [(1024, 5 * 1024), (0, 8192), (512, 4096), (3584, 1024)];
        for (i, &(off, len)) in transfers.iter().enumerate() {
            let walk = StripWalk::new(12, 3, (off / 512) as i64, len).expect("a walk");
            let (_, plans) = walk.plans();
            if i < 2 {
                assert_eq!(
                    (plans.len(), plans[0].strips.len()),
                    (1, 2),
                    "one plan of two"
                );
            }
            let data = bytes(42 + i as u64, len);
            a.write(off, &data);
            model[off..off + len].copy_from_slice(&data);
        }
        a.fail[2] = false;
        a.set(2, BIOC_SDONLINE);
        assert_pq_strips(&a, 4096);
        for off in (0..size).step_by(STRIP) {
            assert_eq!(a.read(off, STRIP), model[off..off + STRIP], "at {off}");
        }
    }

    #[test]
    fn any_one_or_two_missing_chunks_are_regenerated() {
        let n = 5;
        let mut a = array(n);
        let size = a.size();
        let model = bytes(9, size);
        for off in (0..size).step_by(STRIP) {
            a.write(off, &model[off..off + STRIP]);
        }
        assert_pq(&a);
        let mut rng = Rng(0xbeef);
        let mut sets: Vec<Vec<usize>> = (0..n).map(|x| vec![x]).collect();
        for x in 0..n {
            for y in x + 1..n {
                sets.push(vec![x, y]);
            }
        }
        for gone in sets {
            let good: Vec<_> = gone
                .iter()
                .map(|&c| {
                    a.set(c, BIOC_SDOFFLINE);
                    a.fail[c] = true;
                    (
                        c,
                        core::mem::replace(&mut a.disk[c], bytes(99, BLOCKS as usize * 512)),
                    )
                })
                .collect();
            assert_eq!(a.sd.state.lock().vol_status, BIOC_SVDEGRADED);
            for _ in 0..8 {
                let len = (1 + rng.below(STRIP as u64 / 512) as usize) * 512;
                let off = rng.below(((size - len) / 512) as u64) as usize * 512;
                assert_eq!(
                    a.read(off, len),
                    model[off..off + len],
                    "{gone:?} gone, {off}+{len}"
                );
            }
            for off in (0..size).step_by(STRIP) {
                assert_eq!(
                    a.read(off, STRIP),
                    model[off..off + STRIP],
                    "{gone:?}, strip {off}"
                );
            }
            for (c, d) in good {
                a.fail[c] = false;
                a.disk[c] = d;
                a.set(c, BIOC_SDONLINE);
            }
        }
    }

    #[test]
    fn the_regenerating_lines_name_the_case() {
        // 5 chunks, row 0: data on 0, 1, 2, P on 3, Q on 4; strip 0 is on chunk 0.
        let mut a = array(5);
        let model = bytes(12, STRIP);
        a.write(0, &model);
        for (gone, line) in [
            (vec![0], "Disk 0 offline, regenerating Dx single\n"),
            (vec![0, 4], "Disk 0 offline, regenerating Dx+Q\n"),
            (vec![0, 3], "Disk 0 offline, regenerating Dx+P\n"),
            (vec![0, 2], "Disk 0 & 2 offline, regenerating Dx+Dy\n"),
        ] {
            for &c in &gone {
                a.set(c, BIOC_SDOFFLINE);
                a.fail[c] = true;
            }
            let before = printf_count_here(line);
            assert_eq!(a.read(0, 4096), model[..4096], "{gone:?}");
            assert_eq!(printf_count_here(line), before + 1, "{line}");
            for &c in &gone {
                a.fail[c] = false;
                a.set(c, BIOC_SDONLINE);
            }
        }
        // A read of strip 1 (chunk 1) with only chunk 0 gone reads straight: no line.
        a.set(0, BIOC_SDOFFLINE);
        let before = printf_count_here("regenerating");
        let (e, _) = a.io(true, (STRIP / 512) as u32, &[0; 512]).expect("queued");
        assert_eq!(e, XS_NOERROR);
        assert_eq!(printf_count_here("regenerating"), before);
    }

    #[test]
    fn writes_need_their_data_p_and_q_chunks() {
        // Row 0 of 5 chunks: data 0, 1, 2, P 3, Q 4. Strip 0 is on chunk 0.
        for c in [0, 3, 4] {
            let mut a = array(5);
            a.set(c, BIOC_SDOFFLINE);
            assert_eq!(a.io(false, 0, &[1; 512]), Err(Errno::EIO), "chunk {c} gone");
            assert!(done().is_empty());
            let st = a.sd.state.lock();
            assert_eq!(st.wu_freeq.len(), st.wu.len(), "the read unit given back");
            assert_eq!(st.ccb_freeq.len(), st.ccb.len(), "every ccb given back");
        }
        // Another data chunk gone (FAILY): the write goes on, and P and Q stay right for
        // the chunk's own bytes.
        let mut a = array(5);
        let model = bytes(13, a.size());
        for off in (0..model.len()).step_by(STRIP) {
            a.write(off, &model[off..off + STRIP]);
        }
        a.set(1, BIOC_SDOFFLINE);
        a.fail[1] = true;
        a.write(512, &[7; 1024]);
        a.fail[1] = false;
        a.set(1, BIOC_SDONLINE);
        assert_pq(&a);
        let mut want = model[..4096].to_vec();
        want[512..1536].fill(7);
        assert_eq!(a.read(0, 4096), want);
    }

    #[test]
    fn a_write_waits_behind_its_reads() {
        let mut a = array(4);
        let w = a.unit(false, 8, &[3; 1024]);
        assert_eq!(a.sd.dis.scsi_rw(&a.sd, w), Ok(()));
        {
            let mut st = a.sd.state.lock();
            let s = &*st;
            let r = s
                .wu_pendq
                .iter(&s.wu)
                .next()
                .map(WuId)
                .expect("the reads pending");
            // Row 0 of 4 chunks: data 0, 1, P 2, Q 3; strip 0 on chunk 0.
            let reads: Vec<_> = s.wu[r.0]
                .ccbs
                .iter(&s.ccb)
                .map(|c| s.ccb[c].target)
                .collect();
            assert_eq!(reads, [0, 2, 3], "old data, old P, old Q");
            let writes: Vec<_> = s.wu[w.0]
                .ccbs
                .iter(&s.ccb)
                .map(|c| s.ccb[c].target)
                .collect();
            assert_eq!(writes, [2, 3, 0], "new P, new Q, new data");
            let u = st.unit(w);
            assert_eq!((u.on(), u.blk_start, u.blk_end), (WuQueue::Def, 0, 255));
            assert_eq!(st.unit(r).collider, Some(w));
        }
        a.run();
        sr_wu_put(&a.sd, w);
        assert_eq!(done().len(), 1);
        assert_pq(&a);
        let st = a.sd.state.lock();
        assert_eq!(st.wu_freeq.len(), st.wu.len());
    }

    #[test]
    fn a_failed_read_is_retried_degraded() {
        let mut a = array(4);
        let model = bytes(14, a.size());
        for off in (0..model.len()).step_by(STRIP) {
            a.write(off, &model[off..off + STRIP]);
        }
        a.fail[0] = true;
        let line = "sd9: retrying read on block 0\n";
        let before = printf_count_here(line);
        assert_eq!(a.read(0, 4096), model[..4096]);
        assert_eq!(printf_count_here(line), before + 1);
        assert_eq!(a.sd.state.lock().io.status(0), BIOC_SDOFFLINE);
        assert_eq!(a.sd.state.lock().vol_status, BIOC_SVDEGRADED);
    }

    #[test]
    fn an_offline_volume_and_a_lone_read_unit() {
        let mut a = array(5);
        for c in 0..3 {
            a.set(c, BIOC_SDOFFLINE);
        }
        assert_eq!(a.sd.state.lock().vol_status, BIOC_SVOFFLINE);
        assert_eq!(a.io(true, 0, &[0; 512]), Err(Errno::EIO));
        assert_eq!(a.io(false, 0, &[0; 512]), Err(Errno::EIO));

        // sr_raid_recreate_wu of a write's reads unit: rebuilt by the write after it; on
        // an offline volume it fails as the C's would.
        let a = array(4);
        let r = crate::dev::softraid::sr_wu_get(&a.sd).expect("a unit");
        {
            let mut st = a.sd.state.lock();
            let u = st.unit(r);
            u.flags = SR_WUF_DISCIPLINE;
            u.state = SR_WU_REQUEUE;
        }
        assert_eq!(a.sd.dis.scsi_rw(&a.sd, r), Ok(()));
        assert_eq!(a.sd.state.lock().unit(r).io_count, 0);
        a.sd.state.lock().vol_status = BIOC_SVOFFLINE;
        assert_eq!(a.sd.dis.scsi_rw(&a.sd, r), Err(Errno::EIO));
        sr_wu_put(&a.sd, r);
    }
}
/* </TESTS> */
