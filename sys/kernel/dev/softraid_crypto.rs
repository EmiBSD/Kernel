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
 * Copyright (c) 2007 Marco Peereboom <marco@peereboom.us>
 * Copyright (c) 2008 Hans-Joerg Hoexer <hshoexer@openbsd.org>
 * Copyright (c) 2008 Damien Miller <djm@mindrot.org>
 * Copyright (c) 2009 Joel Sing <jsing@openbsd.org>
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
//! `softraid_crypto.c`: the CRYPTO discipline of softraid(4). A volume of one chunk whose
//! data is encrypted sector by sector with AES-XTS through crypto(9), the sector number being
//! the XTS tweak. The data keys (`scr_key`, one per 2^30 sectors) are made at creation from
//! random bytes and kept in the volume's optional metadata (`struct sr_meta_crypto`)
//! encrypted with the mask key (AES-256 ECB), together with an HMAC-SHA1 of the plain keys
//! under `SHA1(mask key)` that tells a right mask key from a wrong one. The mask key comes
//! from userland (bioctl(8) derives it from a passphrase, and the KDF hint it needs for that
//! is kept in the metadata too) or from a key disk, a chunk of its own whose optional
//! metadata holds it.
//!
//! Upstream: sys/dev/softraid_crypto.c @ 3ce1f3f79392
//! LZ: sys/dev/softraid_crypto.rs@e8249449d905
//!
//! The discipline is an implementer of [`crate::dev::softraidvar::SrDiscipline`], which
//! `sr_discipline_init` (`softraid.rs`) makes for level `'C'`. Its `struct sr_crypto`
//! is [`SrCrypto`]: the keys, the mask key and the key disk behind a sleeping lock taken
//! after the volume's metadata's (whose optional items hold `scr_meta`), and
//! the sessions with the key the requests name ([`CryptoIo`]) made once by
//! `sr_crypto_alloc_resources` and lent to every work unit, so the I/O path, which may run
//! at interrupt level, takes no lock of its own. A work unit's `struct sr_crypto_wu` beyond
//! the unit is its extension ([`CryptoWu`]: `cr_dmabuf` and the request).
//!
//! Writes are encrypted from the transfer's bytes into the unit's `MAXPHYS` buffer, which
//! the ccb then writes; reads are decrypted in place when the unit is done
//! ([`sr_crypto_done`], the discipline's `sd_scsi_done`). RAID 1C (`softraid_raid1c.rs`)
//! reuses the functions that take a `struct sr_crypto`
//! (`*_internal`, [`sr_crypto_write_prepare`], ...).
//!
//! ## Deviations
//! - `struct sr_crypto_wu` is the unit's extension [`CryptoWu`]: `cr_dmabuf` and the
//!   request with its preallocated descriptors (`cr_crp`), kept from one I/O to the next, as
//!   in the C. Its `struct uio` and `struct iovec` are what each call lends beside the
//!   request ([`CrpData`]), with the request's key (`crd_key`); the keys, the algorithm and
//!   the sessions are the volume's [`CryptoIo`], which the units share.
//! - `crd_key` is the data key of the request's own key block, the one its session was made
//!   with; the C lends `scr_key[0]` whatever the block (`docs/OPENBSD_BUGS.md` row 817).
//!   crypto(9) reads it only to make a lost session again, and softraid forgets the session
//!   it gets, here as in the C: the next request names the lost one again, so that every
//!   later transfer of that key block fails until the volume is brought up again (row 870,
//!   kept: no driver of this port loses a session). A block no key covers is an error
//!   (`scr_sid[keyndx]` past the keys in use in the C).
//! - The number of keys is counted in 64 bits from the volume's size, and a size that gives
//!   more than there are, or fewer than none, is `EFBIG`; the C keeps the count in a `u_int`,
//!   which only a corrupt volume's size can overflow.
//! - A request that crosses a key boundary (a multiple of 2^30 blocks, 512 GiB) goes whole
//!   through the session of its first block, as the C's `XXX` says it does: kept, since
//!   splitting it would write other bytes to the disk than OpenBSD (row 816).
//! - A write's bytes are encrypted with the unit's transfer and extension taken out of the
//!   unit (one section of the volume's state lock), no lock held, then put back (a second
//!   section) before the ccb is queued: one section more than a read's, which takes one; the
//!   C takes no lock there (`KERNEL_LOCK`). A read whose transfer's bytes are known only by
//!   address (not a slice) is decrypted through the unit's buffer and copied back, and the
//!   buffer is wiped at once (one `explicit_bzero` of the transfer's length the C does not
//!   do, since it decrypts in place): no plain text stays in it.
//! - A write that cannot be encrypted wipes the unit's buffer, which holds its plain text (the
//!   C leaves it there until the unit's next write), and every unit's buffer is wiped before
//!   it is freed (the C frees it as it is).
//! - `sr_crypto_rw` and `sr_raid1c_rw`: when encrypting a write fails, the C completes the
//!   transfer (`sr_scsi_done`), still queues the write of the buffer, and returns the error,
//!   so that `sr_scsi_cmd` completes the transfer a second time. Here the error return
//!   alone fails the transfer (once, `XS_DRIVER_STUFFUP` in `sr_scsi_cmd`) and nothing is
//!   written.
//! - Hooks return `Result<(), Errno>`; the C's bare 1 is `Err(EPERM)` where it reaches
//!   userland (`BIOCDISCIPLINE`, as the C's 1 does; LZ answered `EIO` there, closed at N7.7f
//!   part D) and `Err(EIO)` inside. `sr_crypto_encrypt` and `sr_crypto_decrypt` return
//!   `Err(EIO)` for the C's 1 (key setup failed) and `Err(EINVAL)` for its -1 (unknown
//!   algorithm); their callers test for `EINVAL` where the C tests `== -1`.
//! - `dma_alloc(MAXPHYS)` for `cr_dmabuf` is `malloc(9)` (`kern/dma_alloc.c` is not
//!   ported; both archs' `bus_dma` reach any kernel memory); its failure is `ENOMEM`.
//! - A KDF hint longer than the 140-byte union it is copied from (`genkdf.len` up to 256 is
//!   accepted) copies only the union: the C reads past the structure.
//! - `sr_crypto_set_key`'s boot key (`data`) is a slice; one shorter than the mask key is
//!   `EINVAL` (the C copies 32 bytes from the pointer).
//! - `sr_crypto_create_key_disk` saves the key disk's metadata as a volume of its own (an
//!   `SdMeta` of one chunk, `softraid.rs`'s `sr_meta_save_chunks`, whose fake discipline has no
//!   sync, as the C's zeroed `fakesd`), and zeroes the optional item that holds the mask key,
//!   then frees it (the C frees the item's header and leaks the buffer with the key:
//!   `docs/OPENBSD_BUGS.md` row 397). The mask key it makes is this volume's (`mdd_crypto`,
//!   RAID 1C's `sr1c_crypto`), as the C's `mdd_crypto` argument.
//! - `sr_crypto_read_key_disk` zeroes the key disk's optional items and its metadata area
//!   before they are freed (the C frees them as they are, the mask key with them:
//!   `docs/OPENBSD_BUGS.md` row 396). For the original key disk format (mask key in an
//!   `SR_OPT_CRYPTO` item) it reads where the C reads: `omh + sizeof(struct
//!   sr_meta_opt_hdr)` is pointer arithmetic on a `struct sr_meta_opt_hdr *`, so `24 * 24`
//!   bytes into the item, not 24. The bytes are kept on-disk compatible with OpenBSD's.
//! - `sr_crypto_free_resources_internal` forgets `key_disk` after zeroing it (the C leaves
//!   the pointer dangling). The units' buffers and descriptors go with the units
//!   (`sr_wu_free`), after the sessions, as in the C's order.
//! - `scr_meta` is looked up in the volume's optional metadata each time a path in thread
//!   context needs it (the last `SR_OPT_CRYPTO` item, the one the C's handler leaves it
//!   pointing at), where the C keeps a pointer to the item: the items are the metadata's,
//!   behind its lock, and their list changes under the volume (installboot(8) inserts its
//!   item at the head). A walk of a few items per ioctl, create or bring-up; the I/O path
//!   never reads it.
//! - A missing crypto metadata item (`scr_meta`), which the C dereferences as NULL in
//!   `sr_crypto_get_kdf`, `sr_crypto_decrypt_key`, `sr_crypto_change_maskkey`,
//!   `sr_crypto_alloc_resources_internal` and `sr_crypto_ioctl_internal`, makes them fail;
//!   an `SR_OPT_CRYPTO` item shorter than `struct sr_meta_crypto` is not taken, where the C
//!   reads and writes past it (`docs/OPENBSD_BUGS.md` row 395), so its volume is refused.
//! - The check HMAC is compared in constant time (`timingsafe_bcmp(3)`) by
//!   `sr_crypto_decrypt_key` and `sr_crypto_change_maskkey`, where the C calls `memcmp`
//!   (`docs/OPENBSD_BUGS.md` row 810: a hardening, no attack on the C is known).
//! - The rijndael, SHA1 and HMAC contexts are wiped by their own `Drop` (the C's
//!   `explicit_bzero` of each).
//! - `DNPRINTF` calls and `sr_crypto_dumpkeys` (`SR_DEBUG0`) are not configured; the
//!   `DNPRINTF`s are comments. `HIBERNATE` (`lib/libsa/aes_xts.h`, softraid.c's
//!   `sr_hibernate_io`) is not configured.
//!
//! ## Redesign
//! - LZ's discipline was a set of free functions over `bsd`'s `&'static SrDiscipline`, its
//!   `mdd_crypto` a struct of `Cell`s in the discipline's union (`mds`), its keys read and
//!   wiped through a view of `Cell<u8>` (`key_cells`, `cells_bzero`, one `unsafe` each), its
//!   crypto work unit (`SrCryptoWuReq`) a zeroed raw allocation whose descriptors were a
//!   pointer and a capacity parked in cells (`crp_take`, `crp_put`). N7.7f part D makes it
//!   an implementer of the kernel's `SrDiscipline` ([`Crypto`]: `create`, `assemble`,
//!   `alloc_resources`, `free_resources`, `ioctl_handler`, `meta_opt_handler`, `scsi_rw`,
//!   `scsi_done`, `key_disk`, `hotplug`), so the C's function table is the trait and RAID 1C
//!   shares the `*_internal` functions over its own [`SrCrypto`].
//! - Ownership: `struct sr_crypto` is [`SrCrypto`], whose keys, mask key, key disk and I/O
//!   half are one [`CryptoState`] inside an `Rwlocked` taken after the volume's metadata
//!   lock; the keys are wiped when the resources are freed ([`CryptoState::release`]) and
//!   again by `Drop`. The I/O half ([`CryptoIo`]: algorithm, key length, sessions, a copy of
//!   the keys in use, which the requests name) is made once by `alloc_resources` and shared by
//!   the units through a counted handle, so the I/O path takes no lock of its own. A work
//!   unit's `struct sr_crypto_wu` is its extension ([`CryptoWu`]: buffer, request,
//!   the handle, the read's block).
//! - `sr_crypto_prepare` is split: [`sr_crypto_write_prepare`] (the transfer encrypted
//!   into the unit's buffer, with the unit's transfer and extension taken out of the lock
//!   for the cipher), [`sr_crypto_read_prepare`] (the block a read's decryption starts at)
//!   and [`sr_crypto_request`] (the request itself over a slice, `crypto_invoke` passed in);
//!   `sr_crypto_done_internal` is [`sr_crypto_done`], the discipline's `sd_scsi_done`,
//!   given the unit's transfer and extension taken out in its section of the lock.
//!   `ccb_write_crypted` is the address [`sr_crypto_dev_rw`] gives the write's ccb.
//! - The user structures (`struct sr_crypto_kdfinfo`, `struct sr_crypto_kdfpair`) are
//!   `sysdefs`'s `AbiPod`s, copied in and out whole and wiped through their bytes (LZ's
//!   `kdfinfo_from_bytes`, `kdfinfo_to_bytes`, `kdfinfo_bzero`, `kdfpair_from_bytes` and
//!   `KdfPair` go); the discipline ioctl's decoding is [`sr_crypto_ioctl_cmd`], over the
//!   volume's hint and a re-keying closure, whose every failure is the C's `EPERM`.
//! - `unsafe`: LZ's 34 are gone. The last (N7.7f part D's `descs_put`, which gave the
//!   descriptors' vector back at the lifetime the unit keeps) went when crypto(9)'s requests
//!   stopped borrowing (N8.2): the unit owns its request, and the buffer and the key are lent
//!   to the call.
//! - N8.3: the module is the kernel's, beside the other disciplines: `sr_discipline_init`
//!   makes it by name, and the factory `bsd` registered for it, with its bridge,
//!   is gone. It is generic over the process glue ([`Crypto`]`<G>`), as softraid's
//!   core is, and so are the functions that open, read or write a device: a key disk is
//!   opened, labelled and closed through `vop_open`, softraid's `sr_getlabel` (the one
//!   `DIOCGDINFO` of `sr_hotspare` and the chunks' probe) and `vop_close` with the thread
//!   `G` lends. The user's structures are copied in place through `hal`'s `UserPtr`, never
//!   returned by value.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::any::Any;
use core::marker::PhantomData;
use core::mem::{self, offset_of};

use hal::mem::explicit_bzero;
use hal::mem::malloc::{M_CANFAIL, M_WAITOK, MArc, MArray};
use hal::mem::pod;
use hal::mem::pool::PoolBox;
use hal::random::arc4random_buf;
use hal::sync::mutex::MutexedGuard;
use hal::sync::rwlock::Rwlocked;
use hal::user::{AbiBytes, UserPtr, zeroed};
use libkern::mem::timingsafe_bcmp::timingsafe_bcmp;
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Daddr, Dev};
use sysdefs::dev::biovar::{
    BIOC_SCNOAUTOASSEMBLE, BIOC_SDINVALID, BIOC_SDOFFLINE, BIOC_SDONLINE, BIOC_SOIN,
    BIOC_SOINOUT_FAILED, BIOC_SOINOUT_OK, BIOC_SOOUT, BiocCreateraid, BiocDiscipline,
};
use sysdefs::dev::disklabel::{FS_RAID, diskpart};
use sysdefs::dev::softraidvar::{
    SR_CRYPTO_KDFHINTBYTES, SR_CRYPTO_KEY_BLKSHIFT, SR_CRYPTO_KEYBYTES, SR_CRYPTO_MAXKEYBYTES,
    SR_CRYPTO_MAXKEYS, SR_CRYPTO_MAXSIZE, SR_CRYPTOA_AES_XTS_128, SR_CRYPTOA_AES_XTS_256,
    SR_CRYPTOC_HMAC_SHA1, SR_CRYPTOF_KDFHINT, SR_CRYPTOF_KEY, SR_CRYPTOKDF_HINT, SR_CRYPTOKDF_KEY,
    SR_CRYPTOM_AES_ECB_256, SR_IOCTL_CHANGE_PASSPHRASE, SR_IOCTL_GET_KDFHINT, SR_KEYDISK_LEVEL,
    SR_KEYDISK_VOLID, SR_MAGIC, SR_META_DIRTY, SR_META_VERSION, SR_OPT_CRYPTO, SR_OPT_KEYDISK,
    SrCryptoChkHmacSha1, SrCryptoKdfinfo, SrCryptoKdfpair, SrCryptoPbkdf, SrMetaCrypto,
    SrMetaKeydisk, SrMetaOptHdr, SrMetadata, SrUuid,
};
use sysdefs::file::fcntl::{FREAD, FWRITE};

use crate::base::prf::{Str, printf, snprintf};
use crate::crypto::criov::Ciov;
use crate::crypto::crypto::{crypto_freesession, crypto_getreq, crypto_invoke, crypto_newsession};
use crate::crypto::cryptodev::{
    CRD_F_ENCRYPT, CRD_F_IV_EXPLICIT, CRD_F_IV_PRESENT, CRYPTO_AES_XTS, CRYPTO_F_IOV, CrpData,
    CrpKey, CryptoBuf, Cryptoini, Cryptop, RIJNDAEL128_BLOCK_LEN,
};
use crate::dev::disk::DiskRef;
use crate::dev::scsi::scsiconf::{
    SCSI_DATA_IN, SCSI_DATA_OUT, ScsiXfer, XS_DRIVER_STUFFUP, XS_NOERROR,
};
use crate::dev::softraid::{
    M_DEVBUF, sr_ccb_alloc, sr_ccb_free, sr_ccb_rw, sr_checksum, sr_chunk_in_use, sr_error,
    sr_getlabel, sr_hotplug_register, sr_hotplug_unregister, sr_meta_getdevname,
    sr_meta_native_read, sr_meta_native_write, sr_meta_opt_load, sr_meta_save, sr_meta_save_chunks,
    sr_meta_validate, sr_schedule_wu, sr_scsi_done, sr_softc, sr_validate_io, sr_wu_alloc,
    sr_wu_enqueue_ccb, sr_wu_free, sr_wu_set_ext,
};
use crate::dev::softraidvar::{
    CcbData, CcbOpaque, Chunk, Discipline, DisciplineKind, KeyDisk, SR_CAP_AUTO_ASSEMBLE,
    SR_CAP_SYSTEM_DISK, SR_CRYPTO_NOWU, SR_MD_CRYPTO, SR_META_AREA, ScState, ScsiDoneFn, SdMeta,
    SdRef, SdState, SrDiscipline, SrMetaArea, WuId, WuXs, XferInfo,
};
use crate::fs::bio::NODEV;
use crate::fs::buf::MAXPHYS;
use crate::fs::subr::{bdevvp, vput};
use crate::fs::vnode::Vnode;
use crate::fs::vops::{Cred, vop_close, vop_open};
use crate::proc::ProcGlue;
use ::crypto::cipher::rijndael::{AES_MAXKEYBYTES, RijndaelCtx};
use ::crypto::hash::sha1::{SHA1_DIGEST_LENGTH, Sha1Ctx};
use ::crypto::mac::hmac::HmacSha1Ctx;
use sysdefs::base::param::DEV_BSHIFT;
use sysdefs::base::param::DEV_BSIZE;

/// The number of descriptors a request of `MAXPHYS` bytes needs (one per sector).
const SR_CRYPTO_NDESC: usize = MAXPHYS >> DEV_BSHIFT;

/// `SR_CRYPTO_DMABUF_SIZE`: the size of a unit's buffer (`cr_dmabuf`).
const SR_CRYPTO_DMABUF_SIZE: usize = MAXPHYS;

/// The size of the key arrays (`sizeof(mdd_crypto->scr_key)`, `scm_key`).
const SR_CRYPTO_KEYSZ: usize = SR_CRYPTO_MAXKEYS * SR_CRYPTO_KEYBYTES;

/// The size of `struct sr_crypto_kdfinfo` in user space.
const KDFINFO_SIZE: usize = size_of::<SrCryptoKdfinfo>();

/// The size of the KDF hint union of `struct sr_crypto_kdfinfo` (`&kdfinfo->genkdf`).
const KDFHINT_UNION_SIZE: usize = size_of::<SrCryptoPbkdf>();

/// The size of `struct sr_crypto_kdfpair` in user space.
const KDFPAIR_SIZE: usize = size_of::<SrCryptoKdfpair>();

/// `struct sr_crypto`: a volume's keys. RAID 1C embeds one (`sr1c_crypto`).
pub(crate) struct SrCrypto {
    /// Everything but the I/O path's, read and written in thread context; taken after the
    /// volume's metadata lock when both are held.
    state: Rwlocked<CryptoState>,
}

/// What [`SrCrypto`]'s lock holds.
pub(crate) struct CryptoState {
    /// `scr_key`: the data keys in the clear while the volume is up.
    key: [[u8; SR_CRYPTO_KEYBYTES]; SR_CRYPTO_MAXKEYS],
    /// `scr_maskkey`.
    maskkey: [u8; SR_CRYPTO_MAXKEYBYTES],
    /// `key_disk`.
    key_disk: Option<Chunk>,
    /// `scr_alg`, `scr_klen`, `scr_sid` and `scr_key` as the I/O path reads them, from
    /// `sr_crypto_alloc_resources` to `sr_crypto_free_resources`.
    io: Option<MArc<CryptoIo>>,
}

impl CryptoState {
    /// Nothing known yet (`M_ZERO`, every `scr_sid` -1).
    fn new() -> Self {
        Self {
            key: [[0; SR_CRYPTO_KEYBYTES]; SR_CRYPTO_MAXKEYS],
            maskkey: [0; SR_CRYPTO_MAXKEYBYTES],
            key_disk: None,
            io: None,
        }
    }

    /// `sr_crypto_free_resources` and `sr_discipline_free`'s `explicit_bzero` of the keys,
    /// its next step: the data keys and the mask key wiped now, under the state's lock, so a
    /// handle on the volume that outlives its teardown (a task queued on `systq`) keeps no
    /// key in the clear. The key disk and the I/O half are taken for the caller to free.
    fn release(&mut self) -> (Option<Chunk>, Option<MArc<CryptoIo>>) {
        explicit_bzero(self.key.as_flattened_mut());
        explicit_bzero(&mut self.maskkey);
        (self.key_disk.take(), self.io.take())
    }
}

impl Drop for CryptoState {
    /// `sr_discipline_free`'s `explicit_bzero` of the discipline's specific part, for a
    /// state never released ([`CryptoState::release`] wiped a released one already).
    fn drop(&mut self) {
        explicit_bzero(self.key.as_flattened_mut());
        explicit_bzero(&mut self.maskkey);
    }
}

/// The volume's sessions as its requests name them: made once the sessions exist and
/// shared by every work unit, never changed afterwards.
pub(crate) struct CryptoIo {
    /// `scr_alg`.
    alg: i32,
    /// `scr_klen`.
    klen: i32,
    /// `scr_sid`: one session per 2^`SR_CRYPTO_KEY_BLKSHIFT` blocks (`u64::MAX`: none).
    sid: [u64; SR_CRYPTO_MAXKEYS],
    /// The keys in use of `scr_key`, `SR_CRYPTO_KEYBYTES` each, session `i`'s the `i`th: what
    /// a request names (`crd_key`). The ciphers run from the session's own schedule: crypto(9)
    /// reads this key only to make a lost session again (see the deviations).
    keys: MArray<u8>,
}

impl CryptoIo {
    /// The session and the key of the 2^`SR_CRYPTO_KEY_BLKSHIFT` blocks `blkno` is among;
    /// `None` for a block no key covers.
    fn session(&self, blkno: Daddr) -> Option<(u64, &[u8])> {
        let keyndx = usize::try_from(blkno >> SR_CRYPTO_KEY_BLKSHIFT).ok()?;
        let key = self.keys.as_chunks::<SR_CRYPTO_KEYBYTES>().0.get(keyndx)?;
        Some((*self.sid.get(keyndx)?, key))
    }
}

impl Drop for CryptoIo {
    /// The keys are zeroed before they are freed.
    fn drop(&mut self) {
        explicit_bzero(&mut self.keys);
    }
}

/// `struct sr_crypto_wu` beyond the unit: a work unit's extension
/// ([`crate::dev::softraidvar::Workunit::ext`]).
pub(crate) struct CryptoWu {
    /// `cr_dmabuf`: a write's encrypted copy of the transfer, which its ccbs write (and an
    /// address-only read's bounce, wiped after the copy back).
    dmabuf: MArray<u8>,
    /// `cr_crp`: the unit's request, with a descriptor per sector of `MAXPHYS`
    /// (`crypto_getreq(MAXPHYS >> DEV_BSHIFT)`).
    crp: PoolBox<Cryptop>,
    /// The volume's sessions and keys.
    io: MArc<CryptoIo>,
    /// `swu_blk_start` of the unit's current I/O, for its decryption when done.
    blkno: Daddr,
}

impl Drop for CryptoWu {
    /// The buffer is zeroed before it is freed.
    fn drop(&mut self) {
        explicit_bzero(&mut self.dmabuf);
    }
}

/// The CRYPTO discipline (`mdd_crypto`), over the process glue `G` of the vnodes its key disk
/// and its metadata's save go through (the trait's methods, called through `dyn`, cannot be
/// generic).
pub(crate) struct Crypto<G: ProcGlue> {
    /// `mdd_crypto`.
    crypto: SrCrypto,
    /// `G`.
    glue: PhantomData<fn() -> G>,
}

impl SrCrypto {
    /// `M_ZERO`: no metadata item, no keys, no key disk, no sessions.
    pub(crate) fn new() -> Self {
        Self {
            state: Rwlocked::new("srcrypto", CryptoState::new()),
        }
    }

    /// The key disk `sr_ioctl_vol` and `sr_ioctl_disk` report.
    pub(crate) fn key_disk(&self) -> Option<KeyDisk> {
        self.state.read().key_disk.as_ref().map(|k| {
            let i = k.meta.scmi();
            KeyDisk {
                status: k.meta.scm_status as i32,
                size: i.scm_size,
                devname: i.scm_devname,
            }
        })
    }
}

impl Default for SrCrypto {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether the optional item `om` is a crypto item [`sr_crypto_meta_opt_handler_internal`]
/// takes: of type `SR_OPT_CRYPTO` and as long as `struct sr_meta_crypto`.
fn is_crypto_item(om: &[u8]) -> bool {
    pod::at::<SrMetaOptHdr>(om, 0).is_some_and(|h| h.som_type == SR_OPT_CRYPTO)
        && om.len() >= size_of::<SrMetaCrypto>()
}

/// `scr_meta`: the crypto item of the optional metadata `m` (the last, as the C's handler
/// leaves the pointer at the last it is given), in place; `None` when there is none.
fn scr_meta(m: &mut SdMeta) -> Option<&mut SrMetaCrypto> {
    let om = m.opt.iter_mut().rev().find(|om| is_crypto_item(om))?;
    pod::view_mut::<SrMetaCrypto>(om, 0)
}

/// [`scr_meta`], read.
fn scr_meta_ref(m: &SdMeta) -> Option<&SrMetaCrypto> {
    let om = m.opt.iter().rev().find(|om| is_crypto_item(om))?;
    pod::view::<SrMetaCrypto>(om, 0)
}

/// `sr_crypto_discipline_init`: CRYPTO's functions and words.
pub(crate) fn sr_crypto_discipline_init<G: ProcGlue>() -> DisciplineKind {
    DisciplineKind {
        dis: Box::new(Crypto::<G> {
            crypto: SrCrypto::new(),
            glue: PhantomData,
        }),
        name: "CRYPTO",
        r#type: SR_MD_CRYPTO,
        capabilities: SR_CAP_SYSTEM_DISK | SR_CAP_AUTO_ASSEMBLE,
        max_wu: SR_CRYPTO_NOWU,
    }
}

/// `sr_crypto_create`: sets up a new CRYPTO volume of exactly one chunk of `coerced_size`
/// blocks, its crypto metadata and keys.
pub(crate) fn sr_crypto_create<G: ProcGlue>(
    sd: &SdRef,
    ss: &mut ScState,
    crypto: &SrCrypto,
    bc: &mut BiocCreateraid,
    no_chunk: usize,
    coerced_size: i64,
) -> Result<(), Errno> {
    if no_chunk != 1 {
        sr_error(ss, format_args!("{} requires exactly one chunk", sd.name()));
        return Err(Errno::EINVAL);
    }

    sd.meta.write().md.ssdi_mut().ssd_size = coerced_size;

    sr_crypto_meta_create::<G>(sd, ss, crypto, bc)?;

    sd.set_max_ccb_per_wu(no_chunk as u32);
    Ok(())
}

/// `sr_crypto_meta_create`: adds the crypto optional metadata to a new volume, gets the mask
/// key (from userland, or a new key disk), and makes and masks the data keys.
pub(crate) fn sr_crypto_meta_create<G: ProcGlue>(
    sd: &SdRef,
    ss: &mut ScState,
    crypto: &SrCrypto,
    bc: &mut BiocCreateraid,
) -> Result<(), Errno> {
    {
        let mut m = sd.meta.write();
        let size = m.md.ssdi().ssd_size;
        if size as u64 > SR_CRYPTO_MAXSIZE {
            drop(m);
            sr_error(
                ss,
                format_args!(
                    "{} exceeds maximum size ({} > {})",
                    sd.name(),
                    size,
                    SR_CRYPTO_MAXSIZE
                ),
            );
            return Err(Errno::EINVAL);
        }

        // Create crypto optional metadata.
        let len = size_of::<SrMetaCrypto>();
        let Some(mut omi) = MArray::new(M_DEVBUF, M_WAITOK, len, |_| 0u8) else {
            return Err(Errno::ENOMEM);
        };
        let som = SrMetaOptHdr {
            som_type: SR_OPT_CRYPTO,
            som_length: len as u32,
            som_checksum: [0; 16],
        };
        let _ = pod::put(&mut omi, 0, &som);
        // SLIST_INSERT_HEAD: the item is the list's first.
        m.opt.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
        m.opt.insert(0, omi);
        let ssdi = m.md.ssdi_mut();
        ssdi.ssd_opt_no = ssdi.ssd_opt_no.wrapping_add(1);

        crypto.state.write().key_disk = None;
    }

    if bc.bc_key_disk != NODEV {
        // Create a key disk.
        {
            let mut m = sd.meta.write();
            let mut st = crypto.state.write();
            sr_crypto_get_kdf(bc, &mut st, scr_meta(&mut m))?;
        }
        let Some(key_disk) = sr_crypto_create_key_disk::<G>(sd, ss, crypto, bc.bc_key_disk) else {
            return Err(Errno::EINVAL);
        };
        crypto.state.write().key_disk = Some(key_disk);
        // sd_capabilities |= SR_CAP_AUTO_ASSEMBLE: CRYPTO's and RAID 1C's have it already.
    } else if bc.bc_opaque_flags & BIOC_SOOUT != 0 {
        // No hint available yet.
        bc.bc_opaque_status = BIOC_SOINOUT_FAILED;
        return Err(Errno::EAGAIN);
    } else {
        let mut m = sd.meta.write();
        let mut st = crypto.state.write();
        sr_crypto_get_kdf(bc, &mut st, scr_meta(&mut m))?;
    }

    // Passphrase volumes cannot be automatically assembled.
    if bc.bc_flags & BIOC_SCNOAUTOASSEMBLE == 0 && bc.bc_key_disk == NODEV {
        return Err(Errno::EINVAL);
    }

    let mut m = sd.meta.write();
    let mut st = crypto.state.write();
    if let Some(meta) = scr_meta(&mut m) {
        let _ = sr_crypto_create_keys(&mut st, meta);
    }

    Ok(())
}

/// `sr_crypto_set_key`: gets the mask key of an existing volume: the boot loader's `data`,
/// the key disk, or userland (which first asks for the KDF hint: `EAGAIN`).
pub(crate) fn sr_crypto_set_key<G: ProcGlue>(
    sd: &SdRef,
    ss: &mut ScState,
    crypto: &SrCrypto,
    bc: &mut BiocCreateraid,
    data: Option<&[u8]>,
) -> Result<(), Errno> {
    crypto.state.write().key_disk = None;

    // Crypto optional metadata must already exist...
    if scr_meta_ref(&sd.meta.read()).is_none() {
        return Err(Errno::EINVAL);
    }

    if let Some(data) = data {
        // Kernel already has mask key.
        let Some(key) = data.get(..SR_CRYPTO_MAXKEYBYTES) else {
            return Err(Errno::EINVAL);
        };
        crypto.state.write().maskkey.copy_from_slice(key);
    } else if bc.bc_key_disk != NODEV {
        // Read the mask key from the key disk.
        let Some(key_disk) = sr_crypto_read_key_disk::<G>(sd, ss, crypto, bc.bc_key_disk) else {
            return Err(Errno::EINVAL);
        };
        crypto.state.write().key_disk = Some(key_disk);
    } else if bc.bc_opaque_flags & BIOC_SOOUT != 0 {
        // provide userland with kdf hint
        if bc.bc_opaque == 0 {
            return Err(Errno::EINVAL);
        }

        let Some(hint) = scr_meta_ref(&sd.meta.read()).map(|meta| meta.scm_kdfhint) else {
            return Err(Errno::EINVAL);
        };
        let Some(hint) = hint.get(..bc.bc_opaque_size as usize) else {
            return Err(Errno::EINVAL);
        };

        if UserPtr::<u8>::new(bc.bc_opaque)
            .copyout_slice(hint)
            .is_err()
        {
            return Err(Errno::EINVAL);
        }

        // we're done
        bc.bc_opaque_status = BIOC_SOINOUT_OK;
        return Err(Errno::EAGAIN);
    } else if bc.bc_opaque_flags & BIOC_SOIN != 0 {
        // get kdf with maskkey from userland
        let mut m = sd.meta.write();
        let mut st = crypto.state.write();
        sr_crypto_get_kdf(bc, &mut st, scr_meta(&mut m))?;
    } else {
        return Err(Errno::EINVAL);
    }

    Ok(())
}

/// `sr_crypto_assemble`: brings up an existing volume once its mask key is known.
pub(crate) fn sr_crypto_assemble<G: ProcGlue>(
    sd: &SdRef,
    ss: &mut ScState,
    crypto: &SrCrypto,
    bc: &mut BiocCreateraid,
    data: Option<&[u8]>,
) -> Result<(), Errno> {
    sr_crypto_set_key::<G>(sd, ss, crypto, bc, data)?;

    let chunk_no = sd.meta.read().md.ssdi().ssd_chunk_no;
    sd.set_max_ccb_per_wu(chunk_no);
    Ok(())
}

/// The request `sr_crypto_prepare` makes over `buf`, a run of whole sectors starting at
/// sector `blkno`: one AES-XTS descriptor per sector, the sector number (in the machine's
/// byte order, as the C's `memcpy` of a `daddr_t`) as its explicit IV, the session of the
/// key that covers `blkno`, and that key. `invoke` is called on it (the caller's
/// `crypto_invoke`). `ENOMEM` when the unit's descriptors are too few (none are allocated
/// here), `EINVAL` when no key covers `blkno`.
fn sr_crypto_request(
    io: &CryptoIo,
    crp: &mut Cryptop,
    buf: &mut [u8],
    blkno: Daddr,
    encrypt: bool,
    invoke: impl FnOnce(&mut Cryptop, &mut CrpData<'_>) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let datalen = buf.len();
    let n = datalen >> DEV_BSHIFT;

    let flags = (if encrypt { CRD_F_ENCRYPT } else { 0 }) | CRD_F_IV_PRESENT | CRD_F_IV_EXPLICIT;

    // We preallocated enough crypto descs for up to MAXPHYS of I/O. Since there may be less
    // than that we need to tweak the amount of crypto desc structures to be just long enough
    // for our needs.
    if crp.crp_ndescalloc() < n {
        return Err(Errno::ENOMEM);
    }
    crp.set_ndesc(n);

    // Select crypto session based on block number.
    //
    // XXX - this does not handle the case where the read/write spans across a different key
    // blocks (e.g. 0.5TB boundary): see the deviations.
    let Some((sid, key)) = io.session(blkno) else {
        return Err(Errno::EINVAL);
    };
    crp.crp_sid = sid;
    crp.crp_ilen = datalen as i32;
    crp.crp_alloctype = M_DEVBUF;
    crp.crp_flags = CRYPTO_F_IOV;

    for (i, crd) in crp.desc_mut().iter_mut().enumerate() {
        crd.crd_skip = (i << DEV_BSHIFT) as i32;
        crd.crd_len = DEV_BSIZE as i32;
        crd.crd_inject = 0;
        crd.crd_flags = flags;
        crd.crd_alg = io.alg;
        crd.crd_klen = io.klen;
        crd.crd_key = CrpKey::First;
        let b = blkno + i as Daddr;
        crd.crd_iv_mut()[..size_of::<Daddr>()].copy_from_slice(&b.to_ne_bytes());
    }

    let mut iov = [buf];
    let mut d = CrpData {
        buf: CryptoBuf::Iov(Ciov::new(&mut iov)),
        mac: None,
        keys: [key, &[]],
    };
    invoke(crp, &mut d)
}

/// A write's `sr_crypto_prepare` and `crypto_invoke`: `datalen` bytes of the transfer
/// (`read`, the transfer's `data_read`) copied into the unit's buffer and encrypted there
/// from block `blkno`; the buffer's address (the ccbs' data). A failure leaves no plain text
/// in the buffer.
fn sr_crypto_encrypt_wu(
    cw: &mut CryptoWu,
    datalen: usize,
    blkno: Daddr,
    read: impl FnOnce(&mut [u8]) -> Result<(), Errno>,
    invoke: impl FnOnce(&mut Cryptop, &mut CrpData<'_>) -> Result<(), Errno>,
) -> Result<usize, Errno> {
    cw.blkno = blkno;
    let CryptoWu {
        dmabuf, crp, io, ..
    } = cw;
    let Some(buf) = dmabuf.get_mut(..datalen) else {
        return Err(Errno::ENOMEM);
    };
    let rv = read(buf).and_then(|()| sr_crypto_request(io, crp, buf, blkno, true, invoke));
    if rv.is_err() {
        explicit_bzero(buf);
    }
    rv.map(|()| dmabuf.as_ptr().addr())
}

/// `sr_crypto_prepare` and `crypto_invoke` of a write, for CRYPTO's and RAID 1C's
/// `sd_scsi_rw`: unit `w`'s transfer and extension are taken out of the unit in the
/// caller's section of the state's lock (`st`, after `sr_validate_io`), the transfer's bytes
/// copied into the unit's buffer and encrypted there with no lock held (crypto(9) may take
/// long), and both put back in a second section, whose guard comes back with the encrypted
/// buffer's address or the error.
pub(crate) fn sr_crypto_write_prepare<'a>(
    sd: &'a Discipline,
    mut st: MutexedGuard<'a, SdState>,
    w: WuId,
    blkno: Daddr,
) -> (MutexedGuard<'a, SdState>, Result<usize, Errno>) {
    let u = st.unit(w);
    let xs = mem::replace(&mut u.xs, WuXs::None);
    let mut ext = u.ext.take();
    drop(st);

    // DNPRINTF(SR_D_DIS, "%s: sr_crypto_prepare wu %p encrypt %d\n")
    let cw = ext.as_mut().and_then(|e| e.downcast_mut::<CryptoWu>());
    let rv = match (&xs, cw) {
        (WuXs::Scsi(x), Some(cw)) => {
            let datalen = x.datalen;
            sr_crypto_encrypt_wu(cw, datalen, blkno, |b| x.data_read(0, b), crypto_invoke)
        }
        _ => Err(Errno::ENOMEM),
    };

    let mut st = sd.state.lock();
    let u = st.unit(w);
    u.xs = xs;
    u.ext = ext;
    (st, rv)
}

/// A read's half of `sr_crypto_prepare`: the block its decryption starts at, kept in unit
/// `w`'s extension for [`sr_crypto_done`] (in the caller's section of the state's lock).
pub(crate) fn sr_crypto_read_prepare(st: &mut SdState, w: WuId, blkno: Daddr) {
    if let Some(cw) = st
        .unit(w)
        .ext
        .as_mut()
        .and_then(|e| e.downcast_mut::<CryptoWu>())
    {
        cw.blkno = blkno;
    }
}

/// `sr_crypto_get_kdf`: copies in userland's `struct sr_crypto_kdfinfo` (`bc_opaque`): its
/// KDF hint goes to the metadata `meta` (the volume's crypto item), its mask key to
/// `scr_maskkey`. The caller holds the metadata's and the crypto state's locks.
pub(crate) fn sr_crypto_get_kdf(
    bc: &mut BiocCreateraid,
    st: &mut CryptoState,
    meta: Option<&mut SrMetaCrypto>,
) -> Result<(), Errno> {
    if bc.bc_opaque_flags & BIOC_SOIN == 0 {
        return Err(Errno::EINVAL);
    }
    if bc.bc_opaque == 0 {
        return Err(Errno::EINVAL);
    }
    if bc.bc_opaque_size as usize != KDFINFO_SIZE {
        return Err(Errno::EINVAL);
    }

    let mut kdfinfo: SrCryptoKdfinfo = zeroed();
    let rv = 'out: {
        // In place: the mask key is never returned by value.
        let uaddr = UserPtr::<u8>::new(bc.bc_opaque);
        if uaddr.copyin_slice(kdfinfo.as_bytes_mut()).is_err() {
            break 'out Err(Errno::EINVAL);
        }

        if kdfinfo.len != bc.bc_opaque_size {
            break 'out Err(Errno::EINVAL);
        }

        // copy KDF hint to disk meta data
        if kdfinfo.flags & SR_CRYPTOKDF_HINT != 0 {
            let Some(meta) = meta else {
                break 'out Err(Errno::EINVAL);
            };
            if SR_CRYPTO_KDFHINTBYTES < kdfinfo.genkdf().len as usize {
                break 'out Err(Errno::EINVAL);
            }
            kdfhint_copy(meta, &kdfinfo, kdfinfo.genkdf().len as usize);
        }

        // copy mask key to run-time meta data
        if kdfinfo.flags & SR_CRYPTOKDF_KEY != 0 {
            // sizeof(scr_maskkey) == sizeof(kdfinfo->maskkey)
            st.maskkey = kdfinfo.maskkey;
        }

        bc.bc_opaque_status = BIOC_SOINOUT_OK;
        Ok(())
    };

    explicit_bzero(kdfinfo.as_bytes_mut());

    rv
}

/// Copies each 16-byte block of `src` to the same block of `dst` and runs `f` on it there (ECB).
fn ecb_blocks(src: &[u8], dst: &mut [u8], f: impl Fn(&mut [u8; RIJNDAEL128_BLOCK_LEN])) {
    for (s, d) in src
        .as_chunks::<RIJNDAEL128_BLOCK_LEN>()
        .0
        .iter()
        .zip(dst.as_chunks_mut::<RIJNDAEL128_BLOCK_LEN>().0)
    {
        d.copy_from_slice(s);
        f(d);
    }
}

/// `sr_crypto_encrypt`: encrypts the plain text `p` into `c` (as long as `p`) under the
/// 256-bit `key` with `alg` (`SR_CRYPTOM_AES_ECB_256`). `Err(EIO)` is the C's 1 (bad key),
/// `Err(EINVAL)` its -1 (unknown algorithm). The key schedule is wiped when dropped.
pub(crate) fn sr_crypto_encrypt(p: &[u8], c: &mut [u8], key: &[u8], alg: u32) -> Result<(), Errno> {
    let mut ctx = RijndaelCtx::default();

    match alg {
        SR_CRYPTOM_AES_ECB_256 => {
            let Some(key) = key.get(..AES_MAXKEYBYTES) else {
                return Err(Errno::EIO);
            };
            if ctx.set_key_enc_only(key).is_err() {
                return Err(Errno::EIO);
            }
            ecb_blocks(p, c, |blk| ctx.encrypt(blk));
            Ok(())
        }
        _ => {
            // DNPRINTF(SR_D_DIS, "%s: unsupported encryption algorithm %d\n")
            Err(Errno::EINVAL)
        }
    }
}

/// `sr_crypto_decrypt`: decrypts `c` into `p`; see [`sr_crypto_encrypt`].
pub(crate) fn sr_crypto_decrypt(c: &[u8], p: &mut [u8], key: &[u8], alg: u32) -> Result<(), Errno> {
    let mut ctx = RijndaelCtx::default();

    match alg {
        SR_CRYPTOM_AES_ECB_256 => {
            let Some(key) = key.get(..AES_MAXKEYBYTES) else {
                return Err(Errno::EIO);
            };
            if ctx.set_key(key).is_err() {
                return Err(Errno::EIO);
            }
            ecb_blocks(c, p, |blk| ctx.decrypt(blk));
            Ok(())
        }
        _ => {
            // DNPRINTF(SR_D_DIS, "%s: unsupported encryption algorithm %d\n")
            Err(Errno::EINVAL)
        }
    }
}

/// `sr_crypto_calculate_check_hmac_sha1`: `HMAC-SHA1_k(key)` with `k = SHA1(maskkey)`, the
/// check that tells whether the data keys were decrypted with the right mask key. The
/// contexts are wiped when dropped.
pub(crate) fn sr_crypto_calculate_check_hmac_sha1(
    maskkey: &[u8],
    key: &[u8],
    check_digest: &mut [u8; SHA1_DIGEST_LENGTH],
) {
    let mut shactx = Sha1Ctx::new();

    // k = SHA1(mask_key)
    shactx.update(maskkey);
    let mut check_key = [0u8; SHA1_DIGEST_LENGTH];
    shactx.finalize(&mut check_key);

    // mac = HMAC_SHA1_k(unencrypted key)
    let mut hmacctx = HmacSha1Ctx::default();
    hmacctx.init(&check_key);
    hmacctx.update(key);
    hmacctx.finalize(check_digest);

    explicit_bzero(&mut check_key);
}

/// `sr_crypto_decrypt_key`: decrypts the data keys from the metadata `meta` with the mask
/// key and checks them against the stored HMAC; the mask key is forgotten either way.
pub(crate) fn sr_crypto_decrypt_key(
    st: &mut CryptoState,
    meta: Option<&SrMetaCrypto>,
) -> Result<(), Errno> {
    let mut check_digest = [0u8; SHA1_DIGEST_LENGTH];

    // DNPRINTF(SR_D_DIS, "%s: sr_crypto_decrypt_key\n")

    let rv = 'out: {
        let Some(meta) = meta else {
            break 'out Err(Errno::EIO);
        };
        if meta.scm_check_alg != SR_CRYPTOC_HMAC_SHA1 {
            break 'out Err(Errno::EIO);
        }

        if sr_crypto_decrypt(
            meta.scm_key.as_flattened(),
            st.key.as_flattened_mut(),
            &st.maskkey,
            meta.scm_mask_alg,
        ) == Err(Errno::EINVAL)
        {
            break 'out Err(Errno::EIO);
        }

        // Check that the key decrypted properly.
        sr_crypto_calculate_check_hmac_sha1(&st.maskkey, st.key.as_flattened(), &mut check_digest);
        if timingsafe_bcmp(&meta.chk_hmac_sha1().sch_mac, &check_digest) {
            explicit_bzero(st.key.as_flattened_mut());
            break 'out Err(Errno::EIO);
        }

        Ok(()) // Success
    };

    // we don't need the mask key anymore
    explicit_bzero(&mut st.maskkey);
    explicit_bzero(&mut check_digest);

    rv
}

/// `sr_crypto_create_keys`: makes random data keys (AES-XTS-256), stores them masked with
/// the mask key (AES-256 ECB) and their HMAC check in the metadata `meta`, and forgets them.
pub(crate) fn sr_crypto_create_keys(
    st: &mut CryptoState,
    meta: &mut SrMetaCrypto,
) -> Result<(), Errno> {
    // DNPRINTF(SR_D_DIS, "%s: sr_crypto_create_keys\n")

    if AES_MAXKEYBYTES < SR_CRYPTO_MAXKEYBYTES {
        return Err(Errno::EIO);
    }

    // XXX allow user to specify
    meta.scm_alg = SR_CRYPTOA_AES_XTS_256;

    // generate crypto keys
    arc4random_buf(st.key.as_flattened_mut());

    // Mask the disk keys.
    meta.scm_mask_alg = SR_CRYPTOM_AES_ECB_256;
    let alg = meta.scm_mask_alg;
    let _ = sr_crypto_encrypt(
        st.key.as_flattened(),
        meta.scm_key.as_flattened_mut(),
        &st.maskkey,
        alg,
    );

    // Prepare key decryption check code.
    meta.scm_check_alg = SR_CRYPTOC_HMAC_SHA1;
    let mut chk = SrCryptoChkHmacSha1::default();
    sr_crypto_calculate_check_hmac_sha1(&st.maskkey, st.key.as_flattened(), &mut chk.sch_mac);
    meta.set_chk_hmac_sha1(&chk);

    // Erase the plaintext disk keys
    explicit_bzero(st.key.as_flattened_mut());

    meta.scm_flags = SR_CRYPTOF_KEY | SR_CRYPTOF_KDFHINT;

    Ok(())
}

/// `sr_crypto_change_maskkey`: re-masks the data keys in the metadata `meta` with the mask
/// key of `kdfinfo2` once the one of `kdfinfo1` is shown right (`EPERM` otherwise), and
/// stores the new KDF hint. Both mask keys are forgotten. The caller holds the metadata's
/// lock and the crypto state's (`st`, whose plain keys the new check is made over).
pub(crate) fn sr_crypto_change_maskkey(
    ss: &mut ScState,
    st: &CryptoState,
    meta: Option<&mut SrMetaCrypto>,
    kdfinfo1: &mut SrCryptoKdfinfo,
    kdfinfo2: &mut SrCryptoKdfinfo,
) -> Result<(), Errno> {
    let mut check_digest = [0u8; SHA1_DIGEST_LENGTH];
    let mut p: Option<MArray<u8>> = None;

    // DNPRINTF(SR_D_DIS, "%s: sr_crypto_change_maskkey\n")

    let rv = 'out: {
        let Some(meta) = meta else {
            break 'out Err(Errno::EIO);
        };
        if meta.scm_check_alg != SR_CRYPTOC_HMAC_SHA1 {
            break 'out Err(Errno::EIO);
        }

        let Some(pb) = MArray::new(M_DEVBUF, M_WAITOK | M_CANFAIL, SR_CRYPTO_KEYSZ, |_| 0u8) else {
            break 'out Err(Errno::EIO);
        };
        let pk = p.insert(pb);

        let alg = meta.scm_mask_alg;
        if sr_crypto_decrypt(
            meta.scm_key.as_flattened(),
            &mut pk[..],
            &kdfinfo1.maskkey,
            alg,
        ) == Err(Errno::EINVAL)
        {
            break 'out Err(Errno::EIO);
        }

        sr_crypto_calculate_check_hmac_sha1(&kdfinfo1.maskkey, &pk[..], &mut check_digest);
        if timingsafe_bcmp(&meta.chk_hmac_sha1().sch_mac, &check_digest) {
            sr_error(ss, format_args!("incorrect key or passphrase"));
            break 'out Err(Errno::EPERM);
        }

        // Copy new KDF hint to metadata, if supplied.
        if kdfinfo2.flags & SR_CRYPTOKDF_HINT != 0 {
            let len = kdfinfo2.genkdf().len as usize;
            if len > SR_CRYPTO_KDFHINTBYTES {
                break 'out Err(Errno::EIO);
            }
            explicit_bzero(&mut meta.scm_kdfhint);
            kdfhint_copy(meta, kdfinfo2, len);
        }

        // Mask the disk keys.
        if sr_crypto_encrypt(
            &pk[..],
            meta.scm_key.as_flattened_mut(),
            &kdfinfo2.maskkey,
            alg,
        ) == Err(Errno::EINVAL)
        {
            break 'out Err(Errno::EIO);
        }

        // Prepare key decryption check code.
        meta.scm_check_alg = SR_CRYPTOC_HMAC_SHA1;
        sr_crypto_calculate_check_hmac_sha1(
            &kdfinfo2.maskkey,
            st.key.as_flattened(),
            &mut check_digest,
        );

        // Copy new encrypted key and HMAC to metadata.
        meta.set_chk_hmac_sha1(&SrCryptoChkHmacSha1 {
            sch_mac: check_digest,
        });

        Ok(()) // Success
    };

    if let Some(mut pb) = p {
        explicit_bzero(&mut pb);
    }

    explicit_bzero(&mut check_digest);
    explicit_bzero(&mut kdfinfo1.maskkey);
    explicit_bzero(&mut kdfinfo2.maskkey);

    rv
}

/// `sr_crypto_create_key_disk`: writes a key disk on `dev` (a `RAID` partition not in use):
/// metadata of a one-chunk `KEYDISK` volume with the volume's UUID, whose optional metadata
/// holds a new random mask key, also kept in `scr_maskkey`. Returns the key disk's chunk.
pub(crate) fn sr_crypto_create_key_disk<G: ProcGlue>(
    sd: &SdRef,
    ss: &mut ScState,
    crypto: &SrCrypto,
    dev: Dev,
) -> Option<Chunk> {
    // Create a metadata structure on the key disk and store keying material in the optional
    // metadata.

    let devname = sr_meta_getdevname(dev);

    // Make sure chunk is not already in use.
    let c = sr_chunk_in_use(ss, &sr_softc(sd.sc()).hs_lock.read(), dev);
    if c != BIOC_SDINVALID && c != BIOC_SDOFFLINE {
        sr_error(ss, format_args!("{} is already in use", Str(&devname)));
        return None;
    }

    // Open device.
    let vn = key_disk_open::<G>(ss, dev, &devname, FREAD | FWRITE)?;

    let key_disk = 'done: {
        // Get partition details.
        if !key_disk_is_raid(ss, vn, dev, &devname) {
            break 'done None;
        }

        // Create and populate chunk metadata.
        let mut key_disk = Chunk::new(dev);
        strlcpy(&mut key_disk.devname, &devname);
        key_disk.size = 0;

        let (level, uuid) = {
            let m = sd.meta.read();
            (m.md.ssdi().ssd_level, m.md.ssdi().ssd_uuid)
        };
        {
            let i = key_disk.meta.scmi_mut();
            i.scm_volid = level;
            i.scm_chunk_id = 0;
            i.scm_size = 0;
            i.scm_coerced_size = 0;
            strlcpy(&mut i.scm_devname, &devname);
            i.scm_uuid = uuid;
        }
        key_disk.meta.scm_checksum = sr_checksum(key_disk.meta.scmi().as_bytes());

        key_disk.meta.scm_status = BIOC_SDONLINE as u32;

        // Create and populate our own discipline and metadata.
        let (key_disk, saved) = key_disk_save::<G>(sd, crypto, key_disk, uuid);
        if !saved {
            sr_error(
                ss,
                format_args!("could not save metadata to {}", Str(&devname)),
            );
            // fail: the chunk is freed
            break 'done None;
        }

        Some(key_disk)
    };

    // keep `open = 1' to close dev
    key_disk_close(vn, FREAD | FWRITE);

    key_disk
}

/// The part of `sr_crypto_create_key_disk` that builds the fake one-chunk `KEYDISK`
/// volume (the volume's `uuid`), generates the mask key into its optional metadata and
/// saves it: the chunk back, and whether the save succeeded.
fn key_disk_save<G: ProcGlue>(
    sd: &SdRef,
    crypto: &SrCrypto,
    key_disk: Chunk,
    uuid: SrUuid,
) -> (Chunk, bool) {
    let mut m = SdMeta::new();
    {
        let i = m.md.ssdi_mut();
        i.ssd_magic = SR_MAGIC;
        i.ssd_version = SR_META_VERSION;
        i.ssd_vol_flags = 0;
        i.ssd_uuid = uuid;
        i.ssd_chunk_no = 1;
        i.ssd_volid = SR_KEYDISK_VOLID;
        i.ssd_level = SR_KEYDISK_LEVEL;
        i.ssd_size = 0;
        strlcpy(&mut i.ssd_vendor, b"OPENBSD");
        strlcpy(&mut i.ssd_product, b"SR KEYDISK");
        let _ = snprintf(&mut i.ssd_revision, format_args!("{SR_META_VERSION:03}"));
    }
    m.md.ssd_ondisk = 0;

    // Add chunk to volume.
    if m.chunks.try_reserve(1).is_err() || m.opt.try_reserve(1).is_err() {
        return (key_disk, false);
    }
    m.chunks.push(key_disk);

    // Generate mask key, and copy it to the optional metadata area.
    let len = size_of::<SrMetaKeydisk>();
    let item = MArray::new(M_DEVBUF, M_WAITOK, len, |_| 0u8);
    let mut saved = false;
    if let Some(mut omi) = item {
        if let Some(skm) = pod::view_mut::<SrMetaKeydisk>(&mut omi, 0) {
            let mut st = crypto.state.write();
            arc4random_buf(&mut st.maskkey);
            skm.skm_hdr = SrMetaOptHdr {
                som_type: SR_OPT_KEYDISK,
                som_length: len as u32,
                som_checksum: [0; 16],
            };
            skm.skm_maskkey = st.maskkey;
        }
        m.opt.push(omi);
        let ssdi = m.md.ssdi_mut();
        ssdi.ssd_opt_no = ssdi.ssd_opt_no.wrapping_add(1);

        // Save metadata (the fake discipline has no sync: `sr_meta_save_chunks` alone).
        let sc = sd.sc();
        saved = sr_meta_save_chunks(
            sc,
            &mut m,
            SR_META_DIRTY,
            &mut |dev, area| sr_meta_native_write::<G>(sc, dev, area),
            &mut |_| {},
        )
        .is_ok();

        for omi in &mut m.opt {
            explicit_bzero(omi);
        }
    }

    match m.chunks.pop() {
        Some(key_disk) => (key_disk, saved),
        None => (Chunk::new(NODEV), false),
    }
}

/// `bdevvp` and `VOP_OPEN` of a key disk; errors are reported as the C does.
fn key_disk_open<G: ProcGlue>(
    ss: &mut ScState,
    dev: Dev,
    devname: &[u8],
    mode: i32,
) -> Option<&'static Vnode<G>> {
    let Ok(Some(vn)) = bdevvp::<G>(dev) else {
        sr_error(ss, format_args!("cannot open key disk {}", Str(devname)));
        return None;
    };
    // Every caller runs in a thread (an ioctl's, or the boot assembly's).
    let opened =
        G::with_curproc(|p| p.is_some_and(|p| vop_open(vn, mode, Cred::NOCRED, p).is_ok()));
    if !opened {
        // DNPRINTF(SR_D_META, "%s: %s cannot open %s\n", DEVNAME(sc), devname)
        vput(vn);
        return None;
    }
    Some(vn)
}

/// `VOP_CLOSE` and `vput` of a key disk opened by [`key_disk_open`] with the same `mode`.
fn key_disk_close<G: ProcGlue>(vn: &'static Vnode<G>, mode: i32) {
    let _ = G::with_curproc(|p| vop_close(vn, mode, Cred::NOCRED, p));
    vput(vn);
}

/// Whether the key disk's partition is of type `RAID` (its disklabel, `sr_getlabel`).
fn key_disk_is_raid<G: ProcGlue>(
    ss: &mut ScState,
    vn: &'static Vnode<G>,
    dev: Dev,
    devname: &[u8],
) -> bool {
    let Some(label) = G::with_curproc(|p| p.and_then(|p| sr_getlabel(vn, p))) else {
        // DNPRINTF(SR_D_META, "%s: ioctl failed\n", DEVNAME(sc))
        return false;
    };
    let part = diskpart(dev) as usize;
    let fstype = label.d_partitions.get(part).map_or(0, |pp| pp.p_fstype);
    if fstype != FS_RAID {
        sr_error(
            ss,
            format_args!("{} partition not of type RAID ({})", Str(devname), fstype),
        );
        return false;
    }
    true
}

/// Where the C reads an original-format key disk's mask key in its `SR_OPT_CRYPTO` item:
/// `omh + sizeof(struct sr_meta_opt_hdr)` on a `struct sr_meta_opt_hdr *` (see the
/// deviations).
const OLD_KEYDISK_MASKKEY_OFFSET: usize = size_of::<SrMetaOptHdr>() * size_of::<SrMetaOptHdr>();

/// `sr_crypto_read_key_disk`: reads the key disk on `dev` and loads its mask key into
/// `scr_maskkey`. Returns the key disk's chunk.
pub(crate) fn sr_crypto_read_key_disk<G: ProcGlue>(
    sd: &SdRef,
    ss: &mut ScState,
    crypto: &SrCrypto,
    dev: Dev,
) -> Option<Chunk> {
    let mut som: Vec<MArray<u8>> = Vec::new();

    // Load a key disk and load keying material into memory.

    let devname = sr_meta_getdevname(dev);

    // Make sure chunk is not already in use.
    let c = sr_chunk_in_use(ss, &sr_softc(sd.sc()).hs_lock.read(), dev);
    if c != BIOC_SDINVALID && c != BIOC_SDOFFLINE {
        sr_error(ss, format_args!("{} is already in use", Str(&devname)));
        return None;
    }

    // Open device.
    let vn = key_disk_open::<G>(ss, dev, &devname, FREAD)?;

    let mut sm: Option<MArray<u8>> = None;
    let key_disk = 'done: {
        // Get partition details.
        if !key_disk_is_raid(ss, vn, dev, &devname) {
            break 'done None;
        }

        // Read and validate key disk metadata.
        let Some(area) = MArray::new(M_DEVBUF, M_WAITOK, SR_META_AREA, |_| 0u8) else {
            break 'done None;
        };
        let area = sm.insert(area);
        if sr_meta_native_read::<G>(sd.sc(), dev, area).is_err() {
            sr_error(
                ss,
                format_args!("native bootprobe could not read native metadata"),
            );
            break 'done None;
        }

        let Some(hdr) = pod::view_mut::<SrMetadata>(area, 0) else {
            break 'done None;
        };
        if sr_meta_validate(ss, dev, hdr).is_err() {
            // DNPRINTF(SR_D_META, "%s: invalid metadata\n", DEVNAME(sc))
            break 'done None;
        }

        // Make sure this is a key disk.
        if hdr.ssdi().ssd_level != SR_KEYDISK_LEVEL {
            sr_error(ss, format_args!("{} is not a key disk", Str(&devname)));
            break 'done None;
        }

        // Construct key disk chunk.
        let mut key_disk = Chunk::new(dev);
        key_disk.size = 0;
        if let Ok(cm) = SrMetaArea::new(area).and_then(|a| a.chunk_at(0)) {
            key_disk.meta = *cm;
        }

        // Read mask key from optional metadata.
        let _ = sr_meta_opt_load(sd.sc(), area, &mut som);
        let mut st = crypto.state.write();
        for omi in &som {
            let Some(omh) = pod::at::<SrMetaOptHdr>(omi, 0) else {
                continue;
            };
            if omh.som_type == SR_OPT_KEYDISK {
                if let Some(skm) = pod::view::<SrMetaKeydisk>(omi, 0) {
                    st.maskkey = skm.skm_maskkey;
                }
            } else if omh.som_type == SR_OPT_CRYPTO {
                // Original keydisk format with key in crypto area.
                let off = OLD_KEYDISK_MASKKEY_OFFSET;
                if let Some(src) = omi.get(off..off + SR_CRYPTO_MAXKEYBYTES) {
                    st.maskkey.copy_from_slice(src);
                }
            }
        }

        // keep `open = 1' to close dev
        Some(key_disk)
    };

    for mut omi in som {
        explicit_bzero(&mut omi);
    }
    if let Some(mut area) = sm {
        explicit_bzero(&mut area);
    }

    key_disk_close(vn, FREAD);

    key_disk
}

/// `sr_crypto_free_sessions`: frees the crypto(9) sessions `sid` names and forgets them.
pub(crate) fn sr_crypto_free_sessions(sid: &mut [u64; SR_CRYPTO_MAXKEYS]) {
    for s in sid {
        if *s != u64::MAX {
            let _ = crypto_freesession(*s);
            *s = u64::MAX;
        }
    }
}

/// The data keys a volume of `size` blocks uses, one per 2^`SR_CRYPTO_KEY_BLKSHIFT` blocks;
/// `None` for more than there are, or for a size below zero that gives fewer than none
/// (a corrupt volume's).
fn sr_crypto_num_keys(size: i64) -> Option<usize> {
    let n = (size.checked_sub(1)? >> SR_CRYPTO_KEY_BLKSHIFT) + 1;
    usize::try_from(n).ok().filter(|&n| n <= SR_CRYPTO_MAXKEYS)
}

/// `sr_crypto_alloc_resources_internal`: the work units with their buffers and crypto
/// requests, the ccbs, the data keys (decrypted with the mask key: `EPERM` when it is
/// wrong) and one crypto(9) session per key in use.
pub(crate) fn sr_crypto_alloc_resources_internal(
    sd: &SdRef,
    ss: &mut ScState,
    crypto: &SrCrypto,
) -> Result<(), Errno> {
    // DNPRINTF(SR_D_DIS, "%s: sr_crypto_alloc_resources\n")

    let (scm_alg, size) = {
        let m = sd.meta.read();
        (
            scr_meta_ref(&m).map(|meta| meta.scm_alg),
            m.md.ssdi().ssd_size,
        )
    };
    let alg = CRYPTO_AES_XTS;
    let klen = match scm_alg {
        Some(SR_CRYPTOA_AES_XTS_128) => 256,
        Some(SR_CRYPTOA_AES_XTS_256) => 512,
        _ => {
            sr_error(ss, format_args!("unknown crypto algorithm"));
            return Err(Errno::EINVAL);
        }
    };

    // Every scr_sid is -1 until the sessions below exist.

    if sr_wu_alloc(sd).is_err() {
        sr_error(ss, format_args!("unable to allocate work units"));
        return Err(Errno::ENOMEM);
    }
    if sr_ccb_alloc(sd).is_err() {
        sr_error(ss, format_args!("unable to allocate CCBs"));
        return Err(Errno::ENOMEM);
    }
    let decrypted = {
        let m = sd.meta.read();
        let mut st = crypto.state.write();
        sr_crypto_decrypt_key(&mut st, scr_meta_ref(&m))
    };
    if decrypted.is_err() {
        sr_error(ss, format_args!("incorrect key or passphrase"));
        return Err(Errno::EPERM);
    }

    // For each work unit allocate the uio, iovec and crypto structures. These have to be
    // allocated now because during runtime we cannot fail an allocation without failing the
    // I/O (which can cause real problems).
    let units = sd.state.lock().wu.len();
    let mut bufs: Vec<(MArray<u8>, PoolBox<Cryptop>)> = Vec::new();
    bufs.try_reserve_exact(units).map_err(|_| Errno::ENOMEM)?;
    for _ in 0..units {
        let Some(dmabuf) = MArray::new(M_DEVBUF, M_WAITOK, SR_CRYPTO_DMABUF_SIZE, |_| 0u8) else {
            return Err(Errno::ENOMEM);
        };
        let Some(crp) = crypto_getreq(SR_CRYPTO_NDESC as i32) else {
            return Err(Errno::ENOMEM);
        };
        bufs.push((dmabuf, crp));
    }
    let mut exts: Vec<Box<dyn Any + Send>> = Vec::new();
    exts.try_reserve_exact(units).map_err(|_| Errno::ENOMEM)?;

    // Allocate a session for every 2^SR_CRYPTO_KEY_BLKSHIFT blocks.
    let num_keys = sr_crypto_num_keys(size).ok_or(Errno::EFBIG)?;
    let mut sid = [u64::MAX; SR_CRYPTO_MAXKEYS];
    let st = crypto.state.read();
    for (i, key) in st.key.iter().enumerate().take(num_keys) {
        let Ok(s) = crypto_newsession(&[Cryptoini::new(alg, klen, key)], 0) else {
            drop(st);
            sr_crypto_free_sessions(&mut sid);
            return Err(Errno::EINVAL);
        };
        sid[i] = s;
    }
    let plain = st.key.as_flattened();
    let len = num_keys * SR_CRYPTO_KEYBYTES;
    let keys = MArray::new(M_DEVBUF, M_WAITOK, len, |i| plain[i]);
    drop(st);
    let io = keys.and_then(|keys| {
        MArc::new(
            M_DEVBUF,
            M_WAITOK,
            CryptoIo {
                alg,
                klen,
                sid,
                keys,
            },
        )
    });
    let Some(io) = io else {
        sr_crypto_free_sessions(&mut sid);
        return Err(Errno::ENOMEM);
    };

    for (dmabuf, crp) in bufs {
        exts.push(Box::new(CryptoWu {
            dmabuf,
            crp,
            io: io.clone(),
            blkno: 0,
        }));
    }
    {
        let mut st = sd.state.lock();
        for (u, e) in st.wu.iter_mut().zip(exts) {
            u.ext = Some(e);
        }
    }
    crypto.state.write().io = Some(io);

    sr_hotplug_register(sd);

    Ok(())
}

/// `sr_crypto_free_resources_internal`: the key disk, the sessions, the work units with
/// their buffers and requests, and the ccbs.
pub(crate) fn sr_crypto_free_resources_internal(sd: &SdRef, crypto: &SrCrypto) {
    // DNPRINTF(SR_D_DIS, "%s: sr_crypto_free_resources\n")

    let (key_disk, io) = crypto.state.write().release();
    if let Some(mut key_disk) = key_disk {
        chunk_bzero(&mut key_disk);
    }

    sr_hotplug_unregister(sd);

    if let Some(io) = io {
        let mut sid = io.sid;
        sr_crypto_free_sessions(&mut sid);
    }

    // The units' buffers and requests are freed with the units.
    sr_wu_free(sd);
    sr_ccb_free(sd);
}

/// `sr_crypto_ioctl_internal`: the discipline ioctls of bioctl(8): `SR_IOCTL_GET_KDFHINT`
/// (copy the KDF hint out) and `SR_IOCTL_CHANGE_PASSPHRASE` (re-mask the keys and save the
/// metadata), for the volume `sd` ([`sr_crypto_ioctl_cmd`] over its hint and its re-keying).
///
/// # Errors
///
/// `EPERM`, the C's `rv = 1`, for every failure, as bioctl(8) sees it from the C.
pub(crate) fn sr_crypto_ioctl_internal<G: ProcGlue>(
    sd: &SdRef,
    ss: &mut ScState,
    crypto: &SrCrypto,
    bd: &mut BiocDiscipline,
) -> Result<(), Errno> {
    let hint = scr_meta_ref(&sd.meta.read()).map(|meta| meta.scm_kdfhint);
    sr_crypto_ioctl_cmd(bd, hint.as_ref(), |kdfinfo1, kdfinfo2| {
        let mut m = sd.meta.write();
        {
            let st = crypto.state.read();
            sr_crypto_change_maskkey(ss, &st, scr_meta(&mut m), kdfinfo1, kdfinfo2)?;
        }

        // Save metadata to disk.
        sr_meta_save::<G>(sd, &mut m, SR_META_DIRTY)
    })
}

/// The body of `sr_crypto_ioctl_internal` over the volume's KDF hint (`None` when it has no
/// crypto item) and `rekey`, which re-masks the keys with the two `kdfinfo`s copied in and
/// saves the metadata. The C starts from `rv = 1` and sets 0 only where a command succeeds,
/// so every failure (an unknown command, a NULL or oversized argument, a failed copy, a
/// wrong old passphrase, a failed save, whose own C value is 1 too) reaches userland as
/// `EPERM`; the copies of the user's structures are wiped on every return.
fn sr_crypto_ioctl_cmd(
    bd: &BiocDiscipline,
    hint: Option<&[u8; SR_CRYPTO_KDFHINTBYTES]>,
    rekey: impl FnOnce(&mut SrCryptoKdfinfo, &mut SrCryptoKdfinfo) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let mut kdfpair: SrCryptoKdfpair = zeroed();
    let mut kdfinfo1: SrCryptoKdfinfo = zeroed();
    let mut kdfinfo2: SrCryptoKdfinfo = zeroed();

    // DNPRINTF(SR_D_IOCTL, "%s: sr_crypto_ioctl %u\n")

    let rv = 'bad: {
        let Some(hint) = hint else {
            break 'bad Err(Errno::EPERM);
        };
        match bd.bd_cmd {
            SR_IOCTL_GET_KDFHINT => {
                // Get KDF hint for userland.
                let size = SR_CRYPTO_KDFHINTBYTES;
                if bd.bd_data == 0 || bd.bd_size as usize > size {
                    break 'bad Err(Errno::EPERM);
                }
                let uaddr = UserPtr::<u8>::new(bd.bd_data);
                if uaddr.copyout_slice(&hint[..bd.bd_size as usize]).is_err() {
                    break 'bad Err(Errno::EPERM);
                }

                Ok(())
            }

            SR_IOCTL_CHANGE_PASSPHRASE => {
                // Attempt to change passphrase.

                let size = KDFPAIR_SIZE;
                if bd.bd_data == 0 || bd.bd_size as usize > size {
                    break 'bad Err(Errno::EPERM);
                }
                let uaddr = UserPtr::<u8>::new(bd.bd_data);
                if uaddr.copyin_slice(kdfpair.as_bytes_mut()).is_err() {
                    break 'bad Err(Errno::EPERM);
                }

                let size = KDFINFO_SIZE;
                if kdfpair.kdfinfo1 == 0 || kdfpair.kdfsize1 as usize > size {
                    break 'bad Err(Errno::EPERM);
                }
                let uaddr = UserPtr::<u8>::new(kdfpair.kdfinfo1);
                if uaddr.copyin_slice(kdfinfo1.as_bytes_mut()).is_err() {
                    break 'bad Err(Errno::EPERM);
                }

                if kdfpair.kdfinfo2 == 0 || kdfpair.kdfsize2 as usize > size {
                    break 'bad Err(Errno::EPERM);
                }
                let uaddr = UserPtr::<u8>::new(kdfpair.kdfinfo2);
                if uaddr.copyin_slice(kdfinfo2.as_bytes_mut()).is_err() {
                    break 'bad Err(Errno::EPERM);
                }

                // The new mask key, then the metadata saved to disk.
                rekey(&mut kdfinfo1, &mut kdfinfo2).map_err(|_| Errno::EPERM)
            }

            _ => Err(Errno::EPERM),
        }
    };

    explicit_bzero(kdfpair.as_bytes_mut());
    explicit_bzero(kdfinfo1.as_bytes_mut());
    explicit_bzero(kdfinfo2.as_bytes_mut());

    rv
}

/// `sr_crypto_meta_opt_handler_internal`: whether the optional item `om` is the volume's
/// crypto metadata (`scr_meta`, an `SR_OPT_CRYPTO` item), which [`scr_meta`] finds again
/// among the metadata's items; any other is left to the generic handler (`false`).
pub(crate) fn sr_crypto_meta_opt_handler_internal(om: &[u8]) -> bool {
    is_crypto_item(om)
}

/// `sr_crypto_rw`: a write is encrypted into the work unit's buffer, which one ccb then
/// writes; a read is one ccb into the transfer's buffer, decrypted by [`sr_crypto_done`].
pub(crate) fn sr_crypto_rw(sd: &SdRef, w: WuId) -> Result<(), Errno> {
    // DNPRINTF(SR_D_DIS, "%s: sr_crypto_rw wu %p\n")

    let mut st = sd.state.lock();
    let blkno = match sr_validate_io(sd, &mut st, w, "sr_crypto_rw") {
        Ok(b) => b,
        Err(inv) => {
            drop(st);
            inv.report(sd);
            return Err(Errno::EIO);
        }
    };
    let Some(x) = st.xfer(w) else {
        return Err(Errno::EIO);
    };

    if x.flags & SCSI_DATA_OUT != 0 {
        let (st, rv) = sr_crypto_write_prepare(sd, st, w, blkno);

        // DNPRINTF(SR_D_INTR, "%s: sr_crypto_rw: wu %p xs: %p\n")

        let Ok(data) = rv else {
            // fail io (once: see the deviations)
            return Err(Errno::EIO);
        };
        sr_crypto_dev_rw(sd, st, w, &x, blkno, data)
    } else {
        sr_crypto_read_prepare(&mut st, w, blkno);
        let Some(data) = x.data_addr() else {
            return Err(Errno::EIO);
        };
        sr_crypto_dev_rw(sd, st, w, &x, blkno, data)
    }
}

/// `sr_crypto_dev_rw`: the one ccb of the transfer `x` on chunk 0 from block `blkno`,
/// moving the bytes at `data` (a read's transfer, a write's encrypted buffer); then the unit
/// is scheduled, in the caller's section of the state's lock.
pub(crate) fn sr_crypto_dev_rw(
    sd: &SdRef,
    mut st: MutexedGuard<'_, SdState>,
    w: WuId,
    x: &XferInfo,
    blkno: Daddr,
    data: usize,
) -> Result<(), Errno> {
    let ccb = sr_ccb_rw(
        sd,
        &mut st,
        0,
        blkno,
        x.datalen as i64,
        CcbData::Addr(data),
        x.flags,
        0,
    );
    let Some(ccb) = ccb else {
        // should never happen but handle more gracefully
        let devname = st.io.devname;
        drop(st);
        printf(format_args!(
            "{}: {}: too many ccbs queued\n",
            sd.sc().xname(),
            Str(&devname)
        ));
        return Err(Errno::EINVAL);
    };
    if x.flags & SCSI_DATA_IN == 0 {
        // The write's buffer is the unit's (`ccb_opaque = crwu`).
        st.ccb_mut(ccb).opaque = CcbOpaque::Word(w.0);
    }
    sr_wu_enqueue_ccb(sd, &mut st, w, ccb);
    sr_schedule_wu(sd, st, w);

    Ok(())
}

/// A successful read's `sr_crypto_prepare` and `crypto_invoke`: the transfer's bytes
/// decrypted in place when they are a slice, else through the unit's buffer, which is wiped
/// once the plain text is back in the transfer (the C decrypts in place and never leaves
/// plain text in `cr_dmabuf`).
fn sr_crypto_decrypt_xfer(cw: &mut CryptoWu, xs: &mut ScsiXfer) -> Result<(), Errno> {
    let n = xs.datalen;
    let CryptoWu {
        dmabuf,
        crp,
        io,
        blkno,
    } = cw;
    if let Some(data) = xs.data_slice_mut().and_then(|s| s.get_mut(..n)) {
        return sr_crypto_request(io, crp, data, *blkno, false, crypto_invoke);
    }
    let Some(buf) = dmabuf.get_mut(..n) else {
        return Err(Errno::ENOMEM);
    };
    let rv = xs
        .data_read(0, buf)
        .and_then(|()| sr_crypto_request(io, crp, buf, *blkno, false, crypto_invoke))
        .and_then(|()| xs.data_write(0, buf));
    explicit_bzero(buf);
    rv
}

/// `sr_crypto_done`, CRYPTO's and RAID 1C's `sd_scsi_done`: a successful read is decrypted
/// in place; then the extension goes back into unit `w` and the transfer is completed (one
/// section of the state's lock, the C's `splbio` around `sr_scsi_done`). A unit without the
/// midlayer's transfer (RAID 1C's rebuild) is left to its owner.
pub(crate) fn sr_crypto_done(sd: &SdRef, w: WuId, xs: WuXs, mut ext: Option<Box<dyn Any + Send>>) {
    let WuXs::Scsi(mut xs) = xs else {
        // RAID 1C
        if ext.is_some() {
            sr_wu_set_ext(sd, w, ext);
        }
        return;
    };

    // If this was a successful read, initiate decryption of the data.
    if xs.flags & SCSI_DATA_IN != 0 && xs.error == XS_NOERROR {
        // DNPRINTF(SR_D_INTR, "%s: sr_crypto_done: crypto_invoke %p\n")
        let rv = match ext.as_mut().and_then(|e| e.downcast_mut::<CryptoWu>()) {
            Some(cw) => sr_crypto_decrypt_xfer(cw, &mut xs),
            None => Err(Errno::ENOMEM),
        };

        // DNPRINTF(SR_D_INTR, "%s: sr_crypto_done: wu %p xs: %p\n")

        if rv.is_err() {
            xs.error = XS_DRIVER_STUFFUP;
        }
    }

    sr_wu_set_ext(sd, w, ext);
    sr_scsi_done(sd, xs);
}

/// `sr_crypto_hotplug`: disk attach and detach while the volume is up; nothing to do but the
/// debug print.
pub(crate) fn sr_crypto_hotplug(_sd: &SdRef, _dk: &DiskRef, _action: i32) {
    // DNPRINTF(SR_D_MISC, "%s: sr_crypto_hotplug: %s %d\n", DEVNAME(sd->sd_sc),
    //     diskp->dk_name, action)
}

/// `memcpy(scm_kdfhint, &kdfinfo->genkdf, len)`: at most the hint union is copied (see the
/// deviations).
fn kdfhint_copy(meta: &mut SrMetaCrypto, kdfinfo: &SrCryptoKdfinfo, len: usize) {
    let raw = kdfinfo.as_bytes();
    let off = offset_of!(SrCryptoKdfinfo, _kdfhint);
    let n = len.min(KDFHINT_UNION_SIZE).min(SR_CRYPTO_KDFHINTBYTES);
    meta.scm_kdfhint[..n].copy_from_slice(&raw[off..off + n]);
}

/// `explicit_bzero` of a key disk chunk before it is freed.
fn chunk_bzero(c: &mut Chunk) {
    explicit_bzero(c.meta.as_bytes_mut());
    explicit_bzero(&mut c.devname);
    explicit_bzero(&mut c.duid);
    c.dev = 0;
    c.vn = None;
    c.meta_ondisk = false;
    c.size = 0;
    c.secsize = 0;
}

impl<G: ProcGlue> SrDiscipline for Crypto<G> {
    /// `sr_crypto_create`.
    fn create(
        &self,
        sd: &SdRef,
        ss: &mut ScState,
        bc: &mut BiocCreateraid,
        no_chunk: usize,
        coerced_size: i64,
    ) -> Result<(), Errno> {
        sr_crypto_create::<G>(sd, ss, &self.crypto, bc, no_chunk, coerced_size)
    }

    /// `sr_crypto_assemble`.
    fn assemble(
        &self,
        sd: &SdRef,
        ss: &mut ScState,
        bc: &mut BiocCreateraid,
        _no_chunk: usize,
        data: Option<&[u8]>,
    ) -> Result<(), Errno> {
        sr_crypto_assemble::<G>(sd, ss, &self.crypto, bc, data)
    }

    /// `sr_crypto_alloc_resources`.
    fn alloc_resources(&self, sd: &SdRef, ss: &mut ScState) -> Result<(), Errno> {
        sr_crypto_alloc_resources_internal(sd, ss, &self.crypto)
    }

    /// `sr_crypto_free_resources`.
    fn free_resources(&self, sd: &SdRef) {
        sr_crypto_free_resources_internal(sd, &self.crypto);
    }

    /// `sr_crypto_ioctl`.
    fn ioctl_handler(
        &self,
        sd: &SdRef,
        ss: &mut ScState,
        bd: &mut BiocDiscipline,
    ) -> Result<(), Errno> {
        sr_crypto_ioctl_internal::<G>(sd, ss, &self.crypto, bd)
    }

    /// `sr_crypto_meta_opt_handler`.
    fn meta_opt_handler(&self, _sd: &SdRef, om: &[u8]) -> bool {
        sr_crypto_meta_opt_handler_internal(om)
    }

    /// `sr_crypto_rw`.
    fn scsi_rw(&self, sd: &SdRef, wu: WuId) -> Result<(), Errno> {
        sr_crypto_rw(sd, wu)
    }

    /// `sr_crypto_done`.
    fn scsi_done(&self) -> Option<ScsiDoneFn> {
        Some(sr_crypto_done)
    }

    /// `mdd_crypto.key_disk`.
    fn key_disk(&self) -> Option<KeyDisk> {
        self.crypto.key_disk()
    }

    /// `sr_crypto_hotplug`.
    fn hotplug(&self, sd: &SdRef, dk: &DiskRef, action: i32) {
        sr_crypto_hotplug(sd, dk, action);
    }
}

const _: () = {
    // The user structures are copied as the C lays them out.
    assert!(KDFINFO_SIZE == 180);
    assert!(KDFHINT_UNION_SIZE == 140);
    assert!(offset_of!(SrCryptoKdfinfo, _kdfhint) == 40);
    assert!(KDFPAIR_SIZE == 4 * size_of::<usize>());
    // The mask key fits the key schedule (`AES_MAXKEYBYTES`).
    assert!(AES_MAXKEYBYTES >= SR_CRYPTO_MAXKEYBYTES);
    // A request of MAXPHYS bytes fits the work unit's buffer.
    assert!(SR_CRYPTO_DMABUF_SIZE >= MAXPHYS);
    // `sizeof(scr_key)`.
    assert!(SR_CRYPTO_KEYSZ == 2048);
};

/// The test volumes of CRYPTO and RAID 1C: created with a mask key from user memory over
/// in-memory chunks, their transfers sent through the discipline and completed as the
/// interrupt and the done task complete them; and an AES-XTS of the tests' own.
#[cfg(test)]
pub(crate) mod testcrypto {
    use alloc::vec::Vec;
    use core::cell::RefCell;
    use std::vec;

    use hal::mem::malloc::{M_WAITOK, MArray};
    use hal::sync::klock::{kernel_lock, kernel_unlock};
    use hal::user::{AbiBytes, UserPtr, zeroed};
    use sysdefs::base::errno::Errno;
    use sysdefs::base::types::Daddr;
    use sysdefs::dev::biovar::{BIOC_SCNOAUTOASSEMBLE, BIOC_SOIN, BIOC_SVONLINE, BiocCreateraid};
    use sysdefs::dev::softraidvar::{SR_CRYPTOKDF_KEY, SrCryptoKdfinfo};

    use super::{CryptoWu, KDFINFO_SIZE, M_DEVBUF, NODEV, RijndaelCtx, scr_meta_ref};
    use crate::crypto::crypto::crypto_test_reset;
    use crate::crypto::cryptosoft::swcr_init;
    use crate::dev::scsi::scsi_all::ScsiGeneric;
    use crate::dev::scsi::scsi_base::tests::fake_link;
    use crate::dev::scsi::scsi_base::{scsi_xs_get, scsi_xs_put};
    use crate::dev::scsi::scsi_disk::{READ_10, WRITE_10};
    use crate::dev::scsi::scsiconf::{
        Done, LinkRef, SCSI_DATA_IN, SCSI_DATA_OUT, SCSI_NOSLEEP, XS_NOERROR, XsBox, XsData,
    };
    use crate::dev::softraid::testsr::{ChunkDouble, Started, disc_on, run_done, sr_node, status};
    use crate::dev::softraid::{sr_io_init, sr_iopool_init, sr_wu_get, sr_wu_put};
    use crate::dev::softraidvar::{
        CcbBuf, CcbId, DisciplineKind, SR_WU_INPROGRESS, SdRef, WuId, WuXs,
    };
    use crate::fs::buf::B_ERROR;
    use crate::testutil::{USER_BASE, crypto_serial};

    /// Where these tests lay the ioctls' user structures out, a range of the test process's
    /// user memory no other test writes (each of them holds the memory lock): two
    /// `struct sr_crypto_kdfinfo`, a `struct sr_crypto_kdfpair` and a hint.
    pub(crate) const UKDF1: usize = USER_BASE + 0x3_7000;
    /// The second `struct sr_crypto_kdfinfo`.
    pub(crate) const UKDF2: usize = USER_BASE + 0x3_7100;
    /// The `struct sr_crypto_kdfpair`.
    pub(crate) const UPAIR: usize = USER_BASE + 0x3_7200;
    /// The hint.
    pub(crate) const UHINT: usize = USER_BASE + 0x3_7300;

    /// The mask key the test volumes are created with.
    pub(crate) const MASK_A: [u8; 32] = [0xa5; 32];
    /// Another mask key.
    pub(crate) const MASK_B: [u8; 32] = [0x3c; 32];

    /// The chunks' first data block (`ssd_data_blkno` of the volumes `disc_on` makes).
    const DATA: i64 = 16;

    std::thread_local! {
        /// The transfers completed on this thread: their error and bytes.
        static DONE: RefCell<Vec<(i32, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
    }

    /// `bytes` at user address `at`.
    pub(crate) fn put_user(at: usize, bytes: &[u8]) {
        UserPtr::<u8>::new(at)
            .copyout_slice(bytes)
            .expect("user memory");
    }

    /// A `struct sr_crypto_kdfinfo` of `flags` and `maskkey`, its `len` right.
    pub(crate) fn kdfinfo(flags: u32, maskkey: [u8; 32]) -> SrCryptoKdfinfo {
        let mut k: SrCryptoKdfinfo = zeroed();
        k.len = KDFINFO_SIZE as u32;
        k.flags = flags;
        k.maskkey = maskkey;
        k
    }

    /// A `bioc_createraid` handing `kdf` in (`BIOC_SOIN`) from user memory.
    pub(crate) fn createraid_in(kdf: &SrCryptoKdfinfo) -> BiocCreateraid {
        put_user(UKDF1, kdf.as_bytes());
        let mut bc: BiocCreateraid = zeroed();
        bc.bc_key_disk = NODEV;
        bc.bc_opaque_flags = BIOC_SOIN;
        bc.bc_opaque_size = KDFINFO_SIZE as u32;
        bc.bc_opaque = UKDF1;
        bc
    }

    /// The creation of a volume with a passphrase, as bioctl(8) asks for it.
    pub(crate) fn createraid_passphrase(maskkey: [u8; 32]) -> BiocCreateraid {
        let mut bc = createraid_in(&kdfinfo(SR_CRYPTOKDF_KEY, maskkey));
        bc.bc_flags = BIOC_SCNOAUTOASSEMBLE;
        bc
    }

    /// `f` over crypto(9) with the software driver as its one driver, under the kernel lock,
    /// as softraid reaches it (`scsi_xs_exec`, the volume's task queue).
    pub(crate) fn with_crypto<R>(f: impl FnOnce() -> R) -> R {
        let _s = crypto_serial();
        crypto_test_reset();
        kernel_lock();
        swcr_init();
        let r = f();
        kernel_unlock();
        r
    }

    /// AES-XTS (IEEE 1619) of the whole sectors `buf` from sector `blkno` under the 512-bit
    /// `key` (the data half, then the tweak half): written over the block cipher alone, it
    /// shares nothing with crypto(9)'s transforms, which it checks.
    pub(crate) fn xts(key: &[u8], blkno: Daddr, buf: &mut [u8], encrypt: bool) {
        let mut data = RijndaelCtx::default();
        let mut tweak = RijndaelCtx::default();
        data.set_key(&key[..32]).expect("a key");
        tweak.set_key(&key[32..64]).expect("a key");
        for (i, sector) in buf.as_chunks_mut::<512>().0.iter_mut().enumerate() {
            let mut t = [0u8; 16];
            t[..8].copy_from_slice(&(blkno + i as Daddr).to_le_bytes());
            tweak.encrypt(&mut t);
            for b in sector.as_chunks_mut::<16>().0 {
                let xor = |b: &mut [u8; 16]| b.iter_mut().zip(t).for_each(|(b, t)| *b ^= t);
                xor(b);
                if encrypt {
                    data.encrypt(b);
                } else {
                    data.decrypt(b);
                }
                xor(b);
                // The tweak times alpha in GF(2^128).
                let n = u128::from_le_bytes(t);
                t = ((n << 1) ^ if n >> 127 == 1 { 0x87 } else { 0 }).to_le_bytes();
            }
        }
    }

    /// A transfer's `done`: its error and bytes recorded, the transfer put.
    fn capture(xs: XsBox) {
        let bytes = match &xs.data {
            XsData::Owned(a) => a.to_vec(),
            _ => Vec::new(),
        };
        DONE.with(|d| d.borrow_mut().push((xs.error, bytes)));
        scsi_xs_put(xs);
    }

    /// The transfers completed on this thread since the last call.
    pub(crate) fn done() -> Vec<(i32, Vec<u8>)> {
        DONE.with(|d| core::mem::take(&mut *d.borrow_mut()))
    }

    /// A volume that is up, and its chunks' bytes.
    pub(crate) struct Volume {
        /// The volume.
        pub(crate) sd: SdRef,
        /// Its chunks' block device.
        pub(crate) dbl: &'static ChunkDouble,
        /// Each chunk's data area.
        pub(crate) disk: Vec<Vec<u8>>,
        /// The chunks whose I/O fails (`B_ERROR`).
        pub(crate) fail: Vec<bool>,
        /// The link the transfers come from.
        link: LinkRef,
    }

    impl Volume {
        /// A volume of discipline `kind` over chunks in `states`, `blocks` blocks each,
        /// created with the mask key [`MASK_A`] and brought up as `sr_ioctl_createraid`
        /// brings it up; zeroed chunks. The caller holds the memory lock and is in
        /// [`with_crypto`].
        pub(crate) fn new(kind: DisciplineKind, states: &[i32], blocks: i64) -> Self {
            let chunks: Vec<(i32, i64)> = states.iter().map(|&s| (s, blocks)).collect();
            let (sd, dbl) = disc_on(sr_node(), kind, &chunks);
            let mut ss = status();
            let mut bc = createraid_passphrase(MASK_A);
            sd.dis
                .create(&sd, &mut ss, &mut bc, states.len(), blocks)
                .expect("created");
            sr_io_init(&sd);
            sd.dis.alloc_resources(&sd, &mut ss).expect("resources");
            {
                let mut st = sd.state.lock();
                st.vol_status = BIOC_SVONLINE;
                sd.dis.set_vol_state(&sd, &mut st);
                let _ = st.take_kicks();
            }
            sr_iopool_init(&sd);
            let (_, link) = fake_link(b"fkcry0", 0);
            let size = usize::try_from(blocks * 512).expect("small");
            Self {
                sd,
                dbl,
                disk: vec![vec![0; size]; states.len()],
                fail: vec![false; states.len()],
                link,
            }
        }

        /// The first crypto session of the unit `w`'s extension.
        pub(crate) fn sid(&self, w: WuId) -> u64 {
            let mut st = self.sd.state.lock();
            let cw = st.unit(w).ext.as_ref().expect("an extension");
            cw.downcast_ref::<CryptoWu>().expect("CRYPTO's").io.sid[0]
        }

        /// The volume's data keys, unmasked here from its metadata with [`MASK_A`].
        pub(crate) fn data_keys(&self) -> Vec<u8> {
            let m = self.sd.meta.read();
            let masked = scr_meta_ref(&m).expect("a crypto item").scm_key;
            let mut keys = masked.as_flattened().to_vec();
            let mut ctx = RijndaelCtx::default();
            ctx.set_key(&MASK_A).expect("a key");
            for b in keys.as_chunks_mut::<16>().0 {
                ctx.decrypt(b);
            }
            keys
        }

        /// A 10-byte READ of `bytes.len()` bytes (`read`) or a WRITE of `bytes` at volume
        /// block `lba` given to the discipline as `sr_scsi_cmd` gives it; one it refuses is
        /// unwound, as `sr_scsi_cmd`'s caller would.
        pub(crate) fn send(&self, read: bool, lba: u32, bytes: &[u8]) -> Result<WuId, Errno> {
            let mut xs = scsi_xs_get(&self.link, SCSI_NOSLEEP).expect("an opening");
            xs.flags = if read { SCSI_DATA_IN } else { SCSI_DATA_OUT };
            let mut cmd = ScsiGeneric {
                opcode: if read { READ_10 } else { WRITE_10 },
                ..Default::default()
            };
            cmd.bytes[1..5].copy_from_slice(&lba.to_be_bytes());
            xs.cmd = cmd;
            xs.cmdlen = 10;
            xs.data = XsData::Owned(
                MArray::new(M_DEVBUF, M_WAITOK, bytes.len(), |i| bytes[i]).expect("memory"),
            );
            xs.datalen = bytes.len();
            xs.done = Done::Call(capture);
            let w = sr_wu_get(&self.sd).expect("a free unit");
            {
                let mut st = self.sd.state.lock();
                let u = st.unit(w);
                u.xs = WuXs::Scsi(xs);
                u.state = SR_WU_INPROGRESS;
            }
            if let Err(e) = self.sd.dis.scsi_rw(&self.sd, w) {
                let xs = core::mem::replace(&mut self.sd.state.lock().unit(w).xs, WuXs::None);
                if let WuXs::Scsi(xs) = xs {
                    scsi_xs_put(xs);
                }
                sr_wu_put(&self.sd, w);
                return Err(e);
            }
            Ok(w)
        }

        /// A transfer ([`Volume::send`]) run to its end: its error and bytes; `Err` when the
        /// discipline refused it.
        pub(crate) fn io(
            &mut self,
            read: bool,
            lba: u32,
            bytes: &[u8],
        ) -> Result<(i32, Vec<u8>), Errno> {
            let w = self.send(read, lba, bytes)?;
            self.run();
            sr_wu_put(&self.sd, w);
            let mut d = done();
            assert_eq!(d.len(), 1, "the transfer done once");
            Ok(d.remove(0))
        }

        /// `len` bytes read at block `lba`, which must succeed.
        pub(crate) fn read(&mut self, lba: u32, len: usize) -> Vec<u8> {
            let (e, b) = self.io(true, lba, &vec![0; len]).expect("read");
            assert_eq!(e, XS_NOERROR, "read at {lba}");
            b
        }

        /// `data` written at block `lba`, which must succeed.
        pub(crate) fn write(&mut self, lba: u32, data: &[u8]) {
            let (e, _) = self.io(false, lba, data).expect("write");
            assert_eq!(e, XS_NOERROR, "write at {lba}");
        }

        /// Every I/O started is answered, and what completes is done, until none is left.
        pub(crate) fn run(&mut self) {
            loop {
                let started = self.dbl.take();
                if started.is_empty() {
                    return;
                }
                for s in started {
                    self.answer(s);
                }
            }
        }

        /// The chunk's answer to one buffer: a read's bytes put into the transfer, a write's
        /// taken from the unit's encrypted buffer (nothing else may be written), a failing
        /// chunk's `B_ERROR`; then the ccb's interrupt and the done task.
        pub(crate) fn answer(&mut self, s: Started) {
            let dev = usize::try_from(s.dev).expect("a chunk");
            let off = usize::try_from((s.blkno - DATA) * 512).expect("in the data area");
            let len = usize::try_from(s.bcount).expect("a count");
            let bytes = &mut self.disk[dev][off..off + len];
            let mut st = self.sd.state.lock();
            let c = st
                .ccb
                .iter()
                .position(|x| {
                    matches!(x.buf, CcbBuf::InFlight)
                        && x.target == s.dev
                        && x.data.addr() == s.addr
                })
                .map(CcbId)
                .expect("the ccb in flight");
            let w = st.ccb_mut(c).wu.expect("a unit");
            let u = st.unit(w);
            if self.fail[dev] {
                let b = s.tok.buf();
                b.set_error(Some(Errno::EIO));
                b.set(B_ERROR);
            } else if s.read {
                let WuXs::Scsi(x) = &mut u.xs else {
                    panic!("a read without a transfer");
                };
                assert_eq!(
                    x.data_kva().map(|d| d.0),
                    Some(s.addr),
                    "the transfer's own"
                );
                x.data_write(0, bytes).expect("writable");
            } else {
                let cw = u.ext.as_ref().and_then(|e| e.downcast_ref::<CryptoWu>());
                let cw = cw.expect("CRYPTO's extension");
                assert_eq!(cw.dmabuf.as_ptr().addr(), s.addr, "the encrypted buffer");
                bytes.copy_from_slice(&cw.dmabuf[..len]);
            }
            st.ccb_mut(c).buf = CcbBuf::Parked(s.tok);
            let _ = self.sd.dis.scsi_intr(&self.sd, &mut st, c);
            let _ = st.take_kicks();
            drop(st);
            run_done(&self.sd);
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Tests of the CRYPTO discipline's key handling (the mask cipher, the HMAC check, key
    // creation, unlocking and re-masking, the user structures) and of its I/O path through
    // crypto(9) and the software driver, against references computed outside this tree
    // (FIPS-197, Python's `hmac`, an IEEE 1619 XTS built on openssl(1)'s AES). They run on
    // the free functions over the state they take (`CryptoState`, a `struct sr_meta_crypto`,
    // the sessions).

    use super::*;

    extern crate std;
    use std::vec;
    use std::vec::Vec;

    use sysdefs::dev::softraidvar::{SR_CRYPTOKDFT_BCRYPT_PBKDF, SR_CRYPTOKDFT_KEYDISK};

    use core::cell::{Cell, RefCell};
    use std::sync::MutexGuard;

    use sysdefs::base::types::makedev;
    use sysdefs::dev::disklabel::Disklabel;
    use sysdefs::dev::dkio::DIOCGDINFO;
    use sysdefs::dev::softraidvar::{SR_META_OFFSET, SrMetaChunk};

    use super::testcrypto::{
        MASK_A, MASK_B, UHINT, UKDF1, UKDF2, UPAIR, Volume, createraid_in, createraid_passphrase,
        done, kdfinfo, put_user, with_crypto, xts,
    };
    use crate::dev::device::DevRef;
    use crate::dev::softraid::testsr::{Rng, disc_on, last_msg, sr_node};
    use crate::dev::softraid::{sr_io_init, sr_wu_put};
    use crate::fs::bio::biodone;
    use crate::fs::buf::{B_READ, BUFPL, BufRef};
    use crate::fs::testfs::{TestGlue, set_bdev_ioctl, set_bdev_strategy, setup, test_thread};
    use crate::testutil::{USER_BASE, USER_LEN, user_bytes};

    /// A sector's bytes (`DEV_BSIZE`).
    const SECTOR: usize = DEV_BSIZE;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn sha1(b: &[u8]) -> [u8; SHA1_DIGEST_LENGTH] {
        let mut ctx = Sha1Ctx::new();
        ctx.update(b);
        let mut digest = [0; SHA1_DIGEST_LENGTH];
        ctx.finalize(&mut digest);
        digest
    }

    /// A crypto metadata item as `sr_crypto_meta_create` makes it: zeroed.
    fn meta() -> SrMetaCrypto {
        zeroed()
    }

    #[test]
    fn mask_cipher_is_aes256_ecb() {
        // FIPS-197 appendix C.3
        let key: Vec<u8> = (0..32).collect();
        let p = hex("00112233445566778899aabbccddeeff");
        let mut c = [0u8; 16];
        sr_crypto_encrypt(&p, &mut c, &key, SR_CRYPTOM_AES_ECB_256).unwrap();
        assert_eq!(c.to_vec(), hex("8ea2b7ca516745bfeafc49904b496089"));

        let mut back = [0u8; 16];
        sr_crypto_decrypt(&c, &mut back, &key, SR_CRYPTOM_AES_ECB_256).unwrap();
        assert_eq!(back.to_vec(), p);

        // each 16-byte block on its own (ECB)
        let p2 = p.repeat(2);
        let mut c2 = [0u8; 32];
        sr_crypto_encrypt(&p2, &mut c2, &key, SR_CRYPTOM_AES_ECB_256).unwrap();
        assert_eq!(c2[16..].to_vec(), hex("8ea2b7ca516745bfeafc49904b496089"));

        // the C's -1, and its 1 for a key that cannot be set up
        assert_eq!(sr_crypto_encrypt(&p, &mut c, &key, 7), Err(Errno::EINVAL));
        let mut p3 = [0u8; 16];
        assert_eq!(sr_crypto_decrypt(&c, &mut p3, &key, 0), Err(Errno::EINVAL));
        assert_eq!(
            sr_crypto_encrypt(&p, &mut c, &key[..16], SR_CRYPTOM_AES_ECB_256),
            Err(Errno::EIO)
        );
    }

    #[test]
    fn check_is_hmac_sha1_keyed_with_sha1_of_the_mask_key() {
        // hmac.new(sha1(bytes(range(32))).digest(), key, sha1) in Python
        let maskkey: Vec<u8> = (0..32).collect();
        let key: Vec<u8> = (0..SR_CRYPTO_KEYSZ).map(|i| (i * 7 + 3) as u8).collect();
        let mut digest = [0u8; SHA1_DIGEST_LENGTH];
        sr_crypto_calculate_check_hmac_sha1(&maskkey, &key, &mut digest);
        assert_eq!(
            digest.to_vec(),
            hex("f6bb212fe6c7735143942ccd3448af16c3a324c0")
        );
    }

    #[test]
    fn created_keys_unlock_with_the_mask_key_only() {
        let _g = setup();
        let mut st = CryptoState::new();
        let mut meta = meta();

        st.maskkey = MASK_A;
        sr_crypto_create_keys(&mut st, &mut meta).unwrap();
        assert_eq!({ meta.scm_alg }, SR_CRYPTOA_AES_XTS_256);
        assert_eq!({ meta.scm_mask_alg }, SR_CRYPTOM_AES_ECB_256);
        assert_eq!({ meta.scm_check_alg }, SR_CRYPTOC_HMAC_SHA1);
        assert_eq!({ meta.scm_flags }, SR_CRYPTOF_KEY | SR_CRYPTOF_KDFHINT);
        // the plain keys are gone; the masked ones are on the metadata
        assert!(st.key.as_flattened().iter().all(|&b| b == 0));
        assert!(meta.scm_key.as_flattened().iter().any(|&b| b != 0));

        // unlock: the keys decrypt, check, and the mask key is forgotten
        sr_crypto_decrypt_key(&mut st, Some(&meta)).unwrap();
        assert_eq!(st.maskkey, [0; 32]);
        let plain = st.key.as_flattened().to_vec();
        assert!(plain.iter().any(|&b| b != 0));
        // they are the masked keys under AES-256-ECB
        let mut again = vec![0u8; SR_CRYPTO_KEYSZ];
        sr_crypto_encrypt(&plain, &mut again, &MASK_A, SR_CRYPTOM_AES_ECB_256).unwrap();
        assert_eq!(again, meta.scm_key.as_flattened());
        // and the stored check is their HMAC
        let mut digest = [0u8; SHA1_DIGEST_LENGTH];
        sr_crypto_calculate_check_hmac_sha1(&MASK_A, &plain, &mut digest);
        assert_eq!(meta.chk_hmac_sha1().sch_mac, digest);

        // a wrong mask key fails the check and leaves no key behind
        st.maskkey = MASK_B;
        assert_eq!(sr_crypto_decrypt_key(&mut st, Some(&meta)), Err(Errno::EIO));
        assert!(st.key.as_flattened().iter().all(|&b| b == 0));
        assert_eq!(st.maskkey, [0; 32]);

        // the check algorithm must be known, and the item must exist
        meta.scm_check_alg = 0;
        st.maskkey = MASK_A;
        assert_eq!(sr_crypto_decrypt_key(&mut st, Some(&meta)), Err(Errno::EIO));
        st.maskkey = MASK_A;
        assert_eq!(sr_crypto_decrypt_key(&mut st, None), Err(Errno::EIO));
        assert_eq!(st.maskkey, [0; 32]);
    }

    /// Every byte of the stored check counts, the first and the last as the others, in the
    /// unlock and in the re-keying; the right check passes both.
    #[test]
    fn one_wrong_byte_of_the_check_refuses_the_mask_key() {
        let _g = setup();
        let mut ss = ScState::new();
        let mut st = CryptoState::new();
        let mut meta = meta();
        st.maskkey = MASK_A;
        sr_crypto_create_keys(&mut st, &mut meta).unwrap();
        let good = meta.chk_hmac_sha1();
        let masked = meta.scm_key;

        for i in 0..SHA1_DIGEST_LENGTH {
            let mut bad = good;
            bad.sch_mac[i] ^= 1 << (i % 8);
            meta.set_chk_hmac_sha1(&bad);

            st.maskkey = MASK_A;
            assert_eq!(
                sr_crypto_decrypt_key(&mut st, Some(&meta)),
                Err(Errno::EIO),
                "byte {i}"
            );
            assert!(st.key.as_flattened().iter().all(|&b| b == 0));
            assert_eq!(st.maskkey, [0; 32]);

            let mut k1 = kdfinfo(0, MASK_A);
            let mut k2 = kdfinfo(0, MASK_B);
            assert_eq!(
                sr_crypto_change_maskkey(&mut ss, &st, Some(&mut meta), &mut k1, &mut k2),
                Err(Errno::EPERM),
                "byte {i}"
            );
            assert_eq!(meta.scm_key, masked, "nothing re-masked");
        }

        meta.set_chk_hmac_sha1(&good);
        st.maskkey = MASK_A;
        sr_crypto_decrypt_key(&mut st, Some(&meta)).unwrap();
        let mut k1 = kdfinfo(0, MASK_A);
        let mut k2 = kdfinfo(0, MASK_B);
        sr_crypto_change_maskkey(&mut ss, &st, Some(&mut meta), &mut k1, &mut k2).unwrap();
        assert_ne!(meta.scm_key, masked);
    }

    #[test]
    fn change_maskkey_rewraps_the_same_keys() {
        let _g = setup();
        let mut ss = ScState::new();
        let mut st = CryptoState::new();
        let mut meta = meta();

        st.maskkey = MASK_A;
        sr_crypto_create_keys(&mut st, &mut meta).unwrap();
        st.maskkey = MASK_A;
        sr_crypto_decrypt_key(&mut st, Some(&meta)).unwrap();
        let plain = st.key.as_flattened().to_vec();

        let mut k1 = kdfinfo(0, MASK_A);
        let mut k2 = kdfinfo(SR_CRYPTOKDF_KEY | SR_CRYPTOKDF_HINT, MASK_B);
        k2._kdfhint.generic.len = size_of::<SrCryptoPbkdf>() as u32;
        k2._kdfhint.generic.r#type = SR_CRYPTOKDFT_BCRYPT_PBKDF;
        k2._kdfhint.rounds = 16;
        k2._kdfhint.salt = [0x77; 128];
        let hint = k2.as_bytes()[40..180].to_vec();
        sr_crypto_change_maskkey(&mut ss, &st, Some(&mut meta), &mut k1, &mut k2).unwrap();
        assert_eq!(k1.maskkey, [0; 32]);
        assert_eq!(k2.maskkey, [0; 32]);
        assert_eq!(&meta.scm_kdfhint[..140], &hint[..]);
        assert!(meta.scm_kdfhint[140..].iter().all(|&b| b == 0));

        // the new mask key unlocks the same keys, the old one no more
        st.maskkey = MASK_B;
        sr_crypto_decrypt_key(&mut st, Some(&meta)).unwrap();
        assert_eq!(st.key.as_flattened(), &plain[..]);
        st.maskkey = MASK_A;
        assert_eq!(sr_crypto_decrypt_key(&mut st, Some(&meta)), Err(Errno::EIO));

        // a wrong old mask key is EPERM, said to bioctl, and changes nothing
        st.maskkey = MASK_B;
        sr_crypto_decrypt_key(&mut st, Some(&meta)).unwrap();
        let masked = meta.scm_key;
        let mut k1 = kdfinfo(0, MASK_A);
        let mut k2 = kdfinfo(0, [1; 32]);
        assert_eq!(
            sr_crypto_change_maskkey(&mut ss, &st, Some(&mut meta), &mut k1, &mut k2),
            Err(Errno::EPERM)
        );
        assert_eq!(meta.scm_key, masked);
        assert_eq!((k1.maskkey, k2.maskkey), ([0; 32], [0; 32]));

        // a hint longer than the metadata's is EIO; no item is EIO
        let mut k1 = kdfinfo(0, MASK_B);
        let mut k2 = kdfinfo(SR_CRYPTOKDF_HINT, MASK_A);
        k2._kdfhint.generic.len = SR_CRYPTO_KDFHINTBYTES as u32 + 1;
        assert_eq!(
            sr_crypto_change_maskkey(&mut ss, &st, Some(&mut meta), &mut k1, &mut k2),
            Err(Errno::EIO)
        );
        assert_eq!(meta.scm_key, masked);
        let mut k1 = kdfinfo(0, MASK_B);
        let mut k2 = kdfinfo(0, MASK_A);
        assert_eq!(
            sr_crypto_change_maskkey(&mut ss, &st, None, &mut k1, &mut k2),
            Err(Errno::EIO)
        );
        assert_eq!((k1.maskkey, k2.maskkey), ([0; 32], [0; 32]));
    }

    #[test]
    fn kdfinfo_is_the_cs_layout() {
        let raw: [u8; KDFINFO_SIZE] = core::array::from_fn(|i| (i * 31 + 5) as u8);
        let mut k: SrCryptoKdfinfo = zeroed();
        k.as_bytes_mut().copy_from_slice(&raw);
        assert_eq!(k.len, u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]));
        assert_eq!(&k.maskkey[..], &raw[8..40]);
        assert_eq!(k._kdfhint.salt[127], raw[179]);
        explicit_bzero(k.as_bytes_mut());
        assert_eq!(k.as_bytes(), &[0; KDFINFO_SIZE][..]);

        let mut pair: SrCryptoKdfpair = zeroed();
        let b = pair.as_bytes_mut();
        b[..8].copy_from_slice(&0x1000usize.to_ne_bytes());
        b[8..12].copy_from_slice(&180u32.to_ne_bytes());
        b[16..24].copy_from_slice(&0x2000usize.to_ne_bytes());
        b[24..28].copy_from_slice(&176u32.to_ne_bytes());
        assert_eq!(
            (pair.kdfinfo1, pair.kdfsize1, pair.kdfinfo2, pair.kdfsize2),
            (0x1000, 180, 0x2000, 176)
        );
    }

    #[test]
    fn a_hint_copies_at_most_the_union() {
        let mut m = meta();
        let mut k = kdfinfo(SR_CRYPTOKDF_HINT, MASK_A);
        k._kdfhint.salt = [0x42; 128];
        // the C would read 256 - 140 bytes past the structure
        kdfhint_copy(&mut m, &k, SR_CRYPTO_KDFHINTBYTES);
        assert_eq!(&m.scm_kdfhint[..140], &k.as_bytes()[40..180]);
        assert!(m.scm_kdfhint[140..].iter().all(|&b| b == 0));
        let mut m = meta();
        kdfhint_copy(&mut m, &k, 8);
        assert_eq!(&m.scm_kdfhint[..8], &k.as_bytes()[40..48]);
        assert!(m.scm_kdfhint[8..].iter().all(|&b| b == 0));
    }

    #[test]
    fn get_kdf_takes_the_hint_and_the_mask_key() {
        let _g = setup();
        let mut st = CryptoState::new();
        let mut m = meta();

        let mut k = kdfinfo(SR_CRYPTOKDF_KEY | SR_CRYPTOKDF_HINT, MASK_B);
        k._kdfhint.generic.len = 8;
        k._kdfhint.generic.r#type = SR_CRYPTOKDFT_KEYDISK;
        let mut bc = createraid_in(&k);
        sr_crypto_get_kdf(&mut bc, &mut st, Some(&mut m)).unwrap();
        assert_eq!(bc.bc_opaque_status, BIOC_SOINOUT_OK);
        assert_eq!(st.maskkey, MASK_B);
        assert_eq!(&m.scm_kdfhint[..8], &k.as_bytes()[40..48]);

        // a hint without the item to hold it
        let mut bc = createraid_in(&k);
        assert_eq!(
            sr_crypto_get_kdf(&mut bc, &mut st, None),
            Err(Errno::EINVAL)
        );

        // an address that is not the user's
        let mut bc = createraid_in(&k);
        bc.bc_opaque = USER_BASE + USER_LEN - 8;
        assert_eq!(
            sr_crypto_get_kdf(&mut bc, &mut st, Some(&mut m)),
            Err(Errno::EINVAL)
        );

        // the length inside must match, and the size, and the direction
        k.len = 4;
        let mut bc = createraid_in(&k);
        assert_eq!(
            sr_crypto_get_kdf(&mut bc, &mut st, Some(&mut m)),
            Err(Errno::EINVAL)
        );
        bc.bc_opaque_size = 4;
        assert_eq!(
            sr_crypto_get_kdf(&mut bc, &mut st, Some(&mut m)),
            Err(Errno::EINVAL)
        );
        bc.bc_opaque_flags = BIOC_SOOUT;
        assert_eq!(
            sr_crypto_get_kdf(&mut bc, &mut st, Some(&mut m)),
            Err(Errno::EINVAL)
        );
        bc.bc_opaque_flags = BIOC_SOIN;
        bc.bc_opaque_size = KDFINFO_SIZE as u32;
        bc.bc_opaque = 0;
        assert_eq!(
            sr_crypto_get_kdf(&mut bc, &mut st, Some(&mut m)),
            Err(Errno::EINVAL)
        );
    }

    /// Every failure of the discipline ioctl is the C's `rv = 1`, `EPERM` to bioctl(8): a
    /// NULL or oversized argument, a volume without its crypto item, an unknown command, and
    /// a re-keying that fails (a wrong old passphrase, a save that fails).
    #[test]
    fn a_failed_discipline_ioctl_is_eperm() {
        let _g = setup();
        let never = |_: &mut SrCryptoKdfinfo, _: &mut SrCryptoKdfinfo| -> Result<(), Errno> {
            panic!("no re-keying for this command")
        };
        let hint: [u8; SR_CRYPTO_KDFHINTBYTES] = core::array::from_fn(|i| (i + 1) as u8);
        put_user(UHINT, &[0; SR_CRYPTO_KDFHINTBYTES]);
        let mut bd: BiocDiscipline = zeroed();

        // the hint copied out, as many bytes as asked
        bd.bd_cmd = SR_IOCTL_GET_KDFHINT;
        bd.bd_data = UHINT;
        bd.bd_size = 16;
        assert_eq!(sr_crypto_ioctl_cmd(&bd, Some(&hint), never), Ok(()));
        let out = user_bytes(UHINT, SR_CRYPTO_KDFHINTBYTES).unwrap();
        assert_eq!(out[..16], hint[..16]);
        assert!(out[16..].iter().all(|&b| b == 0));
        bd.bd_size = SR_CRYPTO_KDFHINTBYTES as u32 + 1;
        assert_eq!(
            sr_crypto_ioctl_cmd(&bd, Some(&hint), never),
            Err(Errno::EPERM)
        );
        bd.bd_size = 16;
        bd.bd_data = 0;
        assert_eq!(
            sr_crypto_ioctl_cmd(&bd, Some(&hint), never),
            Err(Errno::EPERM)
        );
        bd.bd_data = USER_BASE + USER_LEN - 8;
        assert_eq!(
            sr_crypto_ioctl_cmd(&bd, Some(&hint), never),
            Err(Errno::EPERM)
        );
        bd.bd_data = UHINT;
        assert_eq!(sr_crypto_ioctl_cmd(&bd, None, never), Err(Errno::EPERM));
        bd.bd_cmd = 0x77;
        assert_eq!(
            sr_crypto_ioctl_cmd(&bd, Some(&hint), never),
            Err(Errno::EPERM)
        );

        // the passphrase changed: both kdfinfos reach the re-keying, whose failure is EPERM
        put_user(UKDF1, kdfinfo(SR_CRYPTOKDF_KEY, MASK_A).as_bytes());
        let k2 = kdfinfo(SR_CRYPTOKDF_KEY | SR_CRYPTOKDF_HINT, MASK_B);
        put_user(UKDF2, k2.as_bytes());
        let mut pair: SrCryptoKdfpair = zeroed();
        pair.kdfinfo1 = UKDF1;
        pair.kdfsize1 = KDFINFO_SIZE as u32;
        pair.kdfinfo2 = UKDF2;
        pair.kdfsize2 = KDFINFO_SIZE as u32;
        put_user(UPAIR, pair.as_bytes());
        bd.bd_cmd = SR_IOCTL_CHANGE_PASSPHRASE;
        bd.bd_data = UPAIR;
        bd.bd_size = KDFPAIR_SIZE as u32;
        let mut seen = None;
        let rv = sr_crypto_ioctl_cmd(&bd, Some(&hint), |a, b| {
            seen = Some((a.maskkey, b.maskkey));
            Ok(())
        });
        assert_eq!(rv, Ok(()));
        assert_eq!(seen, Some((MASK_A, MASK_B)));
        for e in [Errno::EPERM, Errno::EIO, Errno::EINVAL] {
            let rv = sr_crypto_ioctl_cmd(&bd, Some(&hint), |_, _| Err(e));
            assert_eq!(rv, Err(Errno::EPERM));
        }
        bd.bd_size = KDFPAIR_SIZE as u32 + 1;
        assert_eq!(
            sr_crypto_ioctl_cmd(&bd, Some(&hint), never),
            Err(Errno::EPERM)
        );
        bd.bd_size = KDFPAIR_SIZE as u32;
        pair.kdfsize2 = KDFINFO_SIZE as u32 + 1;
        put_user(UPAIR, pair.as_bytes());
        assert_eq!(
            sr_crypto_ioctl_cmd(&bd, Some(&hint), never),
            Err(Errno::EPERM)
        );
        pair.kdfsize2 = KDFINFO_SIZE as u32;
        pair.kdfinfo1 = 0;
        put_user(UPAIR, pair.as_bytes());
        assert_eq!(
            sr_crypto_ioctl_cmd(&bd, Some(&hint), never),
            Err(Errno::EPERM)
        );
        bd.bd_data = 0;
        assert_eq!(
            sr_crypto_ioctl_cmd(&bd, Some(&hint), never),
            Err(Errno::EPERM)
        );
    }

    /// An optional item of `type_` and `len` bytes, its header set.
    fn item(type_: u32, len: usize) -> MArray<u8> {
        let mut b = MArray::new(M_DEVBUF, M_WAITOK, len, |_| 0u8).unwrap();
        let h = SrMetaOptHdr {
            som_type: type_,
            som_length: len as u32,
            som_checksum: [0; 16],
        };
        assert!(pod::put(&mut b, 0, &h));
        b
    }

    #[test]
    fn meta_opt_handler_takes_only_a_whole_crypto_item() {
        let _g = setup();
        let kd = item(SR_OPT_KEYDISK, size_of::<SrMetaKeydisk>());
        assert!(!sr_crypto_meta_opt_handler_internal(&kd));
        // too short to be one
        let short = item(SR_OPT_CRYPTO, 64);
        assert!(!sr_crypto_meta_opt_handler_internal(&short));
        let cr = item(SR_OPT_CRYPTO, size_of::<SrMetaCrypto>());
        assert!(sr_crypto_meta_opt_handler_internal(&cr));
    }

    #[test]
    fn the_crypto_item_is_found_among_the_items() {
        let _g = setup();
        let mut m = SdMeta::new();
        assert!(scr_meta_ref(&m).is_none());
        m.opt.push(item(SR_OPT_KEYDISK, size_of::<SrMetaCrypto>()));
        m.opt.push(item(SR_OPT_CRYPTO, 64));
        assert!(scr_meta(&mut m).is_none(), "neither is one");
        m.opt
            .insert(0, item(SR_OPT_CRYPTO, size_of::<SrMetaCrypto>()));
        scr_meta(&mut m).unwrap().scm_alg = SR_CRYPTOA_AES_XTS_128;
        // an item installboot(8) puts at the head moves it, and it is found all the same
        m.opt.insert(0, item(0x6f, 100));
        let meta = scr_meta_ref(&m).unwrap();
        assert_eq!({ meta.scm_hdr.som_type }, SR_OPT_CRYPTO);
        assert_eq!({ meta.scm_alg }, SR_CRYPTOA_AES_XTS_128);
        assert_eq!(
            { pod::view::<SrMetaCrypto>(&m.opt[1], 0).unwrap().scm_alg },
            SR_CRYPTOA_AES_XTS_128
        );
    }

    #[test]
    fn discipline_init_names_crypto() {
        let k = sr_crypto_discipline_init::<TestGlue>();
        assert_eq!(k.r#type, SR_MD_CRYPTO);
        assert_eq!(k.name, "CRYPTO");
        assert_eq!(k.max_wu, SR_CRYPTO_NOWU);
        assert_eq!(k.capabilities, SR_CAP_SYSTEM_DISK | SR_CAP_AUTO_ASSEMBLE);
        assert!(k.dis.scsi_done().is_some());
        assert!(k.dis.key_disk().is_none());
    }

    #[test]
    fn a_key_disk_is_reported_from_its_chunk() {
        let _g = setup();
        let crypto = SrCrypto::new();
        let mut c = Chunk::new(0x0402);
        c.meta.scm_status = BIOC_SDONLINE as u32;
        c.meta.scmi_mut().scm_size = 77;
        strlcpy(&mut c.meta.scmi_mut().scm_devname, b"sd2d");
        crypto.state.write().key_disk = Some(c);
        let kd = crypto.key_disk().unwrap();
        assert_eq!((kd.status, kd.size), (BIOC_SDONLINE, 77));
        assert_eq!(&kd.devname[..5], b"sd2d\0");

        // freed: wiped and forgotten
        let mut c = crypto.state.write().key_disk.take().unwrap();
        strlcpy(&mut c.devname, b"sd2d");
        chunk_bzero(&mut c);
        assert!(c.meta.as_bytes().iter().all(|&b| b == 0));
        assert!(c.devname.iter().all(|&b| b == 0));
        assert!(crypto.key_disk().is_none());
    }

    /// `sr_crypto_free_resources` wipes the keys at once: a volume still held after its
    /// teardown keeps none in the clear (the C's `sr_discipline_free` bzeroes them next).
    #[test]
    fn free_resources_wipes_the_keys_while_the_volume_is_held() {
        let _g = setup();
        let crypto = SrCrypto::new();
        {
            let mut st = crypto.state.write();
            st.key[0] = [0x5a; SR_CRYPTO_KEYBYTES];
            st.key[SR_CRYPTO_MAXKEYS - 1] = [0xa5; SR_CRYPTO_KEYBYTES];
            st.maskkey = [0x33; SR_CRYPTO_MAXKEYBYTES];
            st.key_disk = Some(Chunk::new(0x0402));
        }
        let (key_disk, io) = crypto.state.write().release();
        assert!(key_disk.is_some() && io.is_none());
        // `crypto` is still alive: what it holds is wiped, not only what it drops
        let st = crypto.state.read();
        assert!(st.key.as_flattened().iter().all(|&b| b == 0));
        assert!(st.maskkey.iter().all(|&b| b == 0));
        assert!(st.key_disk.is_none() && st.io.is_none());
    }

    /// The XTS key of the reference (`bytes(i * 3 + 1)`), its plain text (`bytes(i * 13 + 7)`)
    /// over two sectors, and the reference ciphertext of those two sectors at blocks 5 and 6
    /// (`d3-tools/xts.py`: IEEE 1619 with openssl's AES-256-ECB): its SHA1 and the first 16
    /// bytes of each sector.
    const XTS_SHA1: &str = "9cada410012f6ea3ce8a2e1fe999ca41b84ba6af";
    const XTS_SECTOR0: &str = "ad119307df6b51ba05c466c1c852bc37";
    const XTS_SECTOR1: &str = "4a526b9a9942f899614c13628e586b2c";

    fn xts_plain() -> Vec<u8> {
        (0..1024).map(|i| (i * 13 + 7) as u8).collect()
    }

    /// The sessions of a volume with the reference key as data key 0 (one software session),
    /// and a work unit's extension as `sr_crypto_alloc_resources` makes it.
    fn xts_unit() -> CryptoWu {
        xts_unit_with(&core::array::from_fn(|i| (i * 3 + 1) as u8))
    }

    /// [`xts_unit`] with `key` as data key 0 (the data half, then the tweak half).
    fn xts_unit_with(key: &[u8; 64]) -> CryptoWu {
        xts_unit_keys(core::slice::from_ref(key))
    }

    /// [`xts_unit`] with `keys` as the first data keys, a session each.
    fn xts_unit_keys(keys: &[[u8; 64]]) -> CryptoWu {
        let mut sid = [u64::MAX; SR_CRYPTO_MAXKEYS];
        for (s, key) in sid.iter_mut().zip(keys) {
            *s = crypto_newsession(&[Cryptoini::new(CRYPTO_AES_XTS, 512, key)], 0).unwrap();
        }
        let flat = keys.as_flattened();
        let io = MArc::new(
            M_DEVBUF,
            M_WAITOK,
            CryptoIo {
                alg: CRYPTO_AES_XTS,
                klen: 512,
                sid,
                keys: MArray::new(M_DEVBUF, M_WAITOK, flat.len(), |i| flat[i]).unwrap(),
            },
        )
        .unwrap();
        CryptoWu {
            dmabuf: MArray::new(M_DEVBUF, M_WAITOK, SR_CRYPTO_DMABUF_SIZE, |_| 0u8).unwrap(),
            crp: crypto_getreq(SR_CRYPTO_NDESC as i32).unwrap(),
            io,
            blkno: 0,
        }
    }

    #[test]
    fn sectors_are_aes_xts_with_the_block_number_as_tweak() {
        let _g = setup();
        with_crypto(|| {
            let mut cw = xts_unit();
            let io = cw.io.clone();

            let plain = xts_plain();
            let mut buf = plain.clone();
            sr_crypto_request(&io, &mut cw.crp, &mut buf, 5, true, crypto_invoke).unwrap();
            assert_eq!(sha1(&buf).to_vec(), hex(XTS_SHA1));
            assert_eq!(buf[..16].to_vec(), hex(XTS_SECTOR0));
            assert_eq!(buf[512..528].to_vec(), hex(XTS_SECTOR1));

            // the same plain text at another block is another ciphertext
            let mut other = plain.clone();
            sr_crypto_request(&io, &mut cw.crp, &mut other, 6, true, crypto_invoke).unwrap();
            assert_ne!(other, buf);

            sr_crypto_request(&io, &mut cw.crp, &mut buf, 5, false, crypto_invoke).unwrap();
            assert_eq!(buf, plain);

            // a request shorter than the unit's keeps its descriptors
            assert_eq!(cw.crp.crp_ndesc(), 2);
            assert_eq!(cw.crp.crp_ndescalloc(), SR_CRYPTO_NDESC);

            // the request looks as the C's does
            let mut seen = Vec::new();
            sr_crypto_request(&io, &mut cw.crp, &mut buf, 0x1234, true, |crp, data| {
                seen.push((crp.crp_ndesc(), crp.crp_ilen, crp.crp_flags, crp.crp_sid));
                for (i, d) in crp.desc().iter().enumerate() {
                    let mut iv = [0u8; 8];
                    iv.copy_from_slice(&d.crd_iv()[..8]);
                    assert_eq!(Daddr::from_ne_bytes(iv), 0x1234 + i as Daddr);
                    assert_eq!(d.crd_skip, (i * SECTOR) as i32);
                    assert_eq!(d.crd_len, DEV_BSIZE as i32);
                    assert_eq!(
                        d.crd_flags,
                        CRD_F_ENCRYPT | CRD_F_IV_PRESENT | CRD_F_IV_EXPLICIT
                    );
                    assert_eq!(d.crd_alg, CRYPTO_AES_XTS);
                    assert_eq!(d.crd_klen, 512);
                    assert_eq!(d.crd_key, CrpKey::First);
                }
                assert_eq!(data.keys[0], &io.keys[..]);
                Ok(())
            })
            .unwrap();
            assert_eq!(seen, vec![(2, 1024, CRYPTO_F_IOV, io.sid[0])]);
            assert_eq!(cw.crp.crp_ndescalloc(), SR_CRYPTO_NDESC);

            // a block past the first 2^30 is the next key's (none here): crypto(9) is not
            // asked, and the bytes stay as they are
            let past = 1 << SR_CRYPTO_KEY_BLKSHIFT;
            for blkno in [past, past << 5, Daddr::MAX, -1] {
                let r = sr_crypto_request(&io, &mut cw.crp, &mut buf, blkno, true, |_, _| {
                    panic!("no session")
                });
                assert_eq!(r, Err(Errno::EINVAL), "block {blkno}");
            }

            // a unit with fewer descriptors than the request's sectors cannot run it, and
            // allocates none
            let mut few = crypto_getreq(1).unwrap();
            let mut three = vec![0u8; 3 * SECTOR];
            assert_eq!(
                sr_crypto_request(&io, &mut few, &mut three, 5, true, crypto_invoke),
                Err(Errno::ENOMEM)
            );
            assert_eq!(few.crp_ndescalloc(), 2);
            assert!(three.iter().all(|&b| b == 0));
        });
    }

    /// Key `i` of the tests of several keys.
    fn data_key(i: usize) -> [u8; 64] {
        core::array::from_fn(|b| (b * 5 + i * 41 + 9) as u8)
    }

    /// Each request names the session of its key block and that session's own key (the C's
    /// `scr_key[0]` for every one, row 817), up to the last block of the last key; the one
    /// that crosses into the next key block is its first block's (row 816). A volume whose
    /// session is lost stays without it, as the C's (row 870).
    #[test]
    fn a_request_names_the_key_of_its_block() {
        let _g = setup();
        with_crypto(|| {
            let keys: [[u8; 64]; 3] = core::array::from_fn(data_key);
            let mut cw = xts_unit_keys(&keys);
            let io = cw.io.clone();
            let block = 1i64 << SR_CRYPTO_KEY_BLKSHIFT;
            let mut buf = vec![0u8; 2 * SECTOR];
            for (blkno, k) in [
                (0, 0),
                (block - 2, 0),
                (block - 1, 0),
                (block, 1),
                (2 * block - 1, 1),
                (2 * block, 2),
                (3 * block - 2, 2),
            ] {
                let r = sr_crypto_request(&io, &mut cw.crp, &mut buf, blkno, true, |crp, d| {
                    assert_eq!(crp.crp_sid, io.sid[k], "block {blkno}");
                    assert_eq!(d.keys[0], &keys[k][..], "block {blkno}");
                    Ok(())
                });
                assert_eq!(r, Ok(()));
            }
            let r = sr_crypto_request(&io, &mut cw.crp, &mut buf, 3 * block, true, |_, _| {
                panic!("no fourth key")
            });
            assert_eq!(r, Err(Errno::EINVAL));

            // A session lost (none of a driver's): `crypto_invoke` makes a new one from the
            // request's own key, puts it in the request and answers `EAGAIN`. softraid does
            // not send the request again nor keep the session, so the next request names the
            // lost one and fails over another new one.
            let plain = xts_plain();
            let mut want = plain.clone();
            sr_crypto_request(&io, &mut cw.crp, &mut want, 2 * block, true, crypto_invoke).unwrap();
            let mut lost = CryptoIo {
                alg: io.alg,
                klen: io.klen,
                sid: [u64::MAX; SR_CRYPTO_MAXKEYS],
                keys: MArray::new(M_DEVBUF, M_WAITOK, io.keys.len(), |i| io.keys[i]).unwrap(),
            };
            let mut got = plain.clone();
            let r = sr_crypto_request(&lost, &mut cw.crp, &mut got, 2 * block, true, crypto_invoke);
            assert_eq!((r, got == plain), (Err(Errno::EAGAIN), true));
            let first = cw.crp.crp_sid;
            assert_ne!(first, u64::MAX, "a new session");
            let r = sr_crypto_request(&lost, &mut cw.crp, &mut got, 2 * block, true, crypto_invoke);
            assert_eq!((r, got == plain), (Err(Errno::EAGAIN), true));
            assert_ne!(cw.crp.crp_sid, first, "another");

            // The key it named is the right one all the same. Only this test puts the new
            // session where the volume keeps its own (nothing outside the tests does): the
            // request sent again then gives the bytes the lost one gave.
            lost.sid[2] = cw.crp.crp_sid;
            sr_crypto_request(&lost, &mut cw.crp, &mut got, 2 * block, true, crypto_invoke)
                .unwrap();
            assert_eq!(got, want);
        });
    }

    /// The request over seeded random transfers (length, block, direction, key block): one
    /// descriptor a sector, each sector's place and length, its block number as the explicit
    /// IV, the session and the key of the first block.
    #[test]
    fn requests_over_random_transfers() {
        let _g = setup();
        with_crypto(|| {
            let keys: [[u8; 64]; 4] = core::array::from_fn(data_key);
            let mut cw = xts_unit_keys(&keys);
            let io = cw.io.clone();
            let mut rng = Rng(0x5eed_c0de_1234_5678);
            let mut buf = vec![0u8; MAXPHYS];
            for round in 0..2_000 {
                let n = 1 + rng.below(SR_CRYPTO_NDESC as u64) as usize;
                let k = rng.below(4) as usize;
                let off = match rng.below(4) {
                    // near the end of the key block, some across it
                    0 => (1 << SR_CRYPTO_KEY_BLKSHIFT) - 1 - rng.below(200) as i64,
                    _ => rng.below(1 << SR_CRYPTO_KEY_BLKSHIFT) as i64,
                };
                let blkno = ((k as i64) << SR_CRYPTO_KEY_BLKSHIFT) + off;
                let encrypt = rng.below(2) == 1;
                let len = n * SECTOR;
                let r = sr_crypto_request(
                    &io,
                    &mut cw.crp,
                    &mut buf[..len],
                    blkno,
                    encrypt,
                    |crp, d| {
                        assert_eq!((crp.crp_ndesc(), crp.crp_ilen as usize), (n, len));
                        assert_eq!(crp.crp_sid, io.sid[k], "round {round}: block {blkno}");
                        assert_eq!(d.keys[0], &keys[k][..]);
                        let enc = if encrypt { CRD_F_ENCRYPT } else { 0 };
                        for (i, c) in crp.desc().iter().enumerate() {
                            assert_eq!(c.crd_skip as usize, i * SECTOR);
                            assert_eq!(c.crd_len as usize, SECTOR);
                            assert_eq!(c.crd_flags, enc | CRD_F_IV_PRESENT | CRD_F_IV_EXPLICIT);
                            let iv: [u8; 8] = c.crd_iv()[..8].try_into().unwrap();
                            assert_eq!(Daddr::from_ne_bytes(iv), blkno + i as i64);
                        }
                        Ok(())
                    },
                );
                assert_eq!(r, Ok(()));
                assert_eq!(cw.crp.crp_ndescalloc(), SR_CRYPTO_NDESC);
            }
        });
    }

    /// IEEE 1619 (IEEE P1619/D16, annex B) XTS-AES-256 vector 10: Key1 (data), Key2
    /// (tweak), data unit sequence number 0xff, the plain text bytes 0 to 255 twice (one
    /// 512-byte data unit, one sector) and its ciphertext.
    const XTS_V10_KEY: &str = concat!(
        "2718281828459045235360287471352662497757247093699959574966967627",
        "3141592653589793238462643383279502884197169399375105820974944592",
    );
    const XTS_V10_CTX: &str = concat!(
        "1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b",
        "5d31e276f8fe4a8d66b317f9ac683f44680a86ac35adfc3345befecb4bb188fd",
        "5776926c49a3095eb108fd1098baec70aaa66999a72a82f27d848b21d4a741b0",
        "c5cd4d5fff9dac89aeba122961d03a757123e9870f8acf1000020887891429ca",
        "2a3e7a7d7df7b10355165c8b9a6d0a7de8b062c4500dc4cd120c0f7418dae3d0",
        "b5781c34803fa75421c790dfe1de1834f280d7667b327f6c8cd7557e12ac3a0f",
        "93ec05c52e0493ef31a12d3d9260f79a289d6a379bc70c50841473d1a8cc81ec",
        "583e9645e07b8d9670655ba5bbcfecc6dc3966380ad8fecb17b6ba02469a020a",
        "84e18e8f84252070c13e9f1f289be54fbc481457778f616015e1327a02b140f1",
        "505eb309326d68378f8374595c849d84f4c333ec4423885143cb47bd71c5edae",
        "9be69a2ffeceb1bec9de244fbe15992b11b77c040f12bd8f6a975a44a0f90c29",
        "a9abc3d4d893927284c58754cce294529f8614dcd2aba991925fedc4ae74ffac",
        "6e333b93eb4aff0479da9a410e4450e0dd7ae4c6e2910900575da401fc07059f",
        "645e8b7e9bfdef33943054ff84011493c27b3429eaedb4ed5376441a77ed4385",
        "1ad77f16f541dfd269d50d6a5f14fb0aab1cbb4c1550be97f7ab4066193c4caa",
        "773dad38014bd2092fa755c824bb5e54c4f36ffda9fcea70b9c6e693e148c151",
    );

    /// A sector at block 0xff is the standard's data unit 0xff: the block number is the
    /// tweak, little-endian, as `aes_xts_reinit` takes the IV.
    #[test]
    fn a_sector_is_ieee_1619_vector_10() {
        let _g = setup();
        with_crypto(|| {
            let key: [u8; 64] = hex(XTS_V10_KEY).try_into().unwrap();
            let mut cw = xts_unit_with(&key);
            let io = cw.io.clone();

            let plain: Vec<u8> = (0..SECTOR).map(|i| i as u8).collect();
            let mut buf = plain.clone();
            sr_crypto_request(&io, &mut cw.crp, &mut buf, 0xff, true, crypto_invoke).unwrap();
            assert_eq!(buf, hex(XTS_V10_CTX));
            sr_crypto_request(&io, &mut cw.crp, &mut buf, 0xff, false, crypto_invoke).unwrap();
            assert_eq!(buf, plain);
        });
    }

    #[test]
    fn a_write_is_encrypted_into_the_units_buffer() {
        let _g = setup();
        with_crypto(|| {
            let mut cw = xts_unit();

            // the transfer's bytes are read into the buffer and encrypted there
            let plain = xts_plain();
            let addr = sr_crypto_encrypt_wu(
                &mut cw,
                1024,
                5,
                |b| {
                    b.copy_from_slice(&plain);
                    Ok(())
                },
                crypto_invoke,
            )
            .unwrap();
            assert_eq!(addr, cw.dmabuf.as_ptr().addr());
            assert_eq!(cw.blkno, 5);
            assert_eq!(sha1(&cw.dmabuf[..1024]).to_vec(), hex(XTS_SHA1));

            // a transfer larger than the buffer is not even read
            assert_eq!(
                sr_crypto_encrypt_wu(&mut cw, MAXPHYS + 1, 5, |_| Ok(()), crypto_invoke),
                Err(Errno::ENOMEM)
            );
            assert_eq!(sha1(&cw.dmabuf[..1024]).to_vec(), hex(XTS_SHA1));
        });
    }

    /// A write that fails before it is encrypted (its bytes read only in part, no key for its
    /// block, a request crypto(9) refuses) leaves none of its plain text in the unit's buffer.
    #[test]
    fn a_write_that_fails_leaves_no_plain_text() {
        let _g = setup();
        with_crypto(|| {
            let mut cw = xts_unit();
            let clear = |cw: &CryptoWu| cw.dmabuf[..1024].iter().all(|&b| b == 0);
            let read = |b: &mut [u8]| {
                b.copy_from_slice(&xts_plain());
                Ok(())
            };

            let r = sr_crypto_encrypt_wu(
                &mut cw,
                1024,
                5,
                |b| {
                    b[..512].copy_from_slice(&xts_plain()[..512]);
                    Err(Errno::EFAULT)
                },
                |_, _| panic!("nothing to encrypt"),
            );
            assert_eq!((r, clear(&cw)), (Err(Errno::EFAULT), true));

            let past = 1 << SR_CRYPTO_KEY_BLKSHIFT;
            let r = sr_crypto_encrypt_wu(&mut cw, 1024, past, read, crypto_invoke);
            assert_eq!((r, clear(&cw)), (Err(Errno::EINVAL), true));

            crypto_freesession(cw.io.sid[0]).unwrap();
            let r = sr_crypto_encrypt_wu(&mut cw, 1024, 5, read, crypto_invoke);
            assert!(r.is_err() && clear(&cw), "{r:?}");
        });
    }

    /// The tests' own XTS is the standard's (vector 10), both ways, so what it checks below
    /// is checked against IEEE 1619.
    #[test]
    fn the_reference_xts_is_ieee_1619() {
        let _g = setup();
        let plain: Vec<u8> = (0..SECTOR).map(|i| i as u8).collect();
        let mut buf = plain.clone();
        xts(&hex(XTS_V10_KEY), 0xff, &mut buf, true);
        assert_eq!(buf, hex(XTS_V10_CTX));
        xts(&hex(XTS_V10_KEY), 0xff, &mut buf, false);
        assert_eq!(buf, plain);
    }

    /// `n` deterministic bytes.
    fn stream(r: &mut Rng, n: usize) -> Vec<u8> {
        (0..n).map(|_| r.next() as u8).collect()
    }

    /// Transfers through the whole discipline: what reaches the chunk is each sector's
    /// AES-XTS under the volume's first data key with the volume's block as the tweak (not
    /// the chunk's), and a read gives the plain text back; the transfer's own bytes are left
    /// in the clear for its owner, as the C's.
    #[test]
    fn what_reaches_the_chunk_is_xts_of_the_volumes_blocks() {
        const BLOCKS: usize = 400;
        let _g = setup();
        with_crypto(|| {
            let kind = sr_crypto_discipline_init::<TestGlue>();
            let mut v = Volume::new(kind, &[BIOC_SDONLINE], BLOCKS as i64);
            let keys = v.data_keys();
            assert!(keys.iter().any(|&b| b != 0));

            let mut shadow = vec![0u8; BLOCKS * SECTOR];
            // the volume begins as its owner's zeroes
            for (i, c) in shadow.chunks(64 * SECTOR).enumerate() {
                v.write((i * 64) as u32, c);
            }
            let mut r = Rng(0x0123_4567_89ab_cdef);
            for round in 0..200 {
                let n = 1 + r.below(40) as usize;
                let at = r.below((BLOCKS - n) as u64) as usize;
                let range = at * SECTOR..(at + n) * SECTOR;
                if r.below(2) == 0 {
                    let data = stream(&mut r, n * SECTOR);
                    let (e, back) = v.io(false, at as u32, &data).unwrap();
                    assert_eq!((e, &back), (XS_NOERROR, &data), "round {round}");
                    shadow[range.clone()].copy_from_slice(&data);
                    let mut cipher = data;
                    xts(&keys, at as Daddr, &mut cipher, true);
                    assert_eq!(v.disk[0][range], cipher[..], "round {round}");
                } else {
                    assert_eq!(
                        v.read(at as u32, n * SECTOR),
                        shadow[range],
                        "round {round}"
                    );
                }
            }
            let mut whole = v.disk[0].clone();
            xts(&keys, 0, &mut whole, false);
            assert_eq!(whole, shadow);

            // every unit has its buffer and request back
            let st = v.sd.state.lock();
            assert_eq!((st.wu_pending, st.wu_freeq.len()), (0, st.wu.len()));
            assert!(st.wu.iter().all(|u| u.ext.is_some()));
        });
    }

    /// Several transfers at once, answered in another order: each unit encrypts into its own
    /// buffer and decrypts from its own block.
    #[test]
    fn units_in_flight_do_not_share_their_buffers() {
        let _g = setup();
        with_crypto(|| {
            let kind = sr_crypto_discipline_init::<TestGlue>();
            let mut v = Volume::new(kind, &[BIOC_SDONLINE], 64);
            let keys = v.data_keys();
            let mut r = Rng(77);
            let data: Vec<Vec<u8>> = (0..4).map(|_| stream(&mut r, 4 * SECTOR)).collect();
            let ws: Vec<WuId> = (0..4)
                .map(|i| v.send(false, i as u32 * 8, &data[i]).unwrap())
                .collect();
            let mut started = v.dbl.take();
            assert_eq!(started.len(), 4);
            started.reverse();
            for s in started {
                v.answer(s);
            }
            for w in ws {
                sr_wu_put(&v.sd, w);
            }
            assert_eq!(done().len(), 4);
            for (i, d) in data.iter().enumerate() {
                let mut c = d.clone();
                xts(&keys, i as Daddr * 8, &mut c, true);
                let at = i * 8 * SECTOR;
                assert_eq!(v.disk[0][at..at + c.len()], c[..], "transfer {i}");
            }
            let ws: Vec<WuId> = (0..4)
                .map(|i| v.send(true, i * 8, &[0; 4 * SECTOR]).unwrap())
                .collect();
            let mut started = v.dbl.take();
            started.reverse();
            for s in started {
                v.answer(s);
            }
            for w in ws {
                sr_wu_put(&v.sd, w);
            }
            let back: Vec<Vec<u8>> = done().into_iter().map(|d| d.1).rev().collect();
            assert_eq!(back, data);
        });
    }

    /// The unit's request and buffer hold a transfer of `MAXPHYS`, a descriptor a sector and
    /// none to spare (row 491); one of a sector more is refused before anything is written.
    #[test]
    fn a_maxphys_transfer_fits_the_units_request() {
        let _g = setup();
        with_crypto(|| {
            let kind = sr_crypto_discipline_init::<TestGlue>();
            let mut v = Volume::new(kind, &[BIOC_SDONLINE], 300);
            let keys = v.data_keys();
            let data = stream(&mut Rng(5), MAXPHYS);
            v.write(3, &data);
            let mut cipher = data.clone();
            xts(&keys, 3, &mut cipher, true);
            assert_eq!(v.disk[0][3 * SECTOR..3 * SECTOR + MAXPHYS], cipher[..]);
            assert_eq!(v.read(3, MAXPHYS), data);

            let w = v.send(false, 0, &data).unwrap();
            {
                let mut st = v.sd.state.lock();
                let cw = st.unit(w).ext.as_ref().unwrap();
                let cw = cw.downcast_ref::<CryptoWu>().unwrap();
                assert_eq!(SR_CRYPTO_NDESC, 128);
                assert_eq!(cw.crp.crp_ndesc(), SR_CRYPTO_NDESC);
                assert_eq!(cw.crp.crp_ndescalloc(), SR_CRYPTO_NDESC);
            }
            v.run();
            sr_wu_put(&v.sd, w);
            let _ = done();

            let before = v.disk[0].clone();
            assert_eq!(
                v.io(false, 0, &vec![1; MAXPHYS + SECTOR]),
                Err(Errno::EIO),
                "a sector too many"
            );
            assert!(v.dbl.take().is_empty() && done().is_empty());
            assert_eq!(v.disk[0], before);
        });
    }

    /// A write whose encryption fails (its session is gone from the driver) is refused by its
    /// return alone: nothing is started, so the unit's buffer never reaches the chunk, and
    /// the transfer is not completed here for `sr_scsi_cmd` to complete it again (the C does
    /// both, row 812). A read that cannot be decrypted fails.
    #[test]
    fn a_write_that_cannot_be_encrypted_writes_nothing() {
        let _g = setup();
        with_crypto(|| {
            let kind = sr_crypto_discipline_init::<TestGlue>();
            let mut v = Volume::new(kind, &[BIOC_SDONLINE], 64);
            let sid = {
                let mut st = v.sd.state.lock();
                let cw = st.unit(WuId(0)).ext.as_ref().unwrap();
                cw.downcast_ref::<CryptoWu>().unwrap().io.sid[0]
            };
            crypto_freesession(sid).unwrap();
            assert_eq!(v.send(false, 0, &[9; SECTOR]).err(), Some(Errno::EIO));
            assert!(v.dbl.take().is_empty(), "nothing written");
            assert!(done().is_empty(), "not completed twice");
            {
                let st = v.sd.state.lock();
                assert_eq!((st.wu_pending, st.wu_freeq.len()), (0, st.wu.len()));
                assert!(st.wu.iter().all(|u| u.ext.is_some()));
                for u in st.wu.iter() {
                    let cw = u.ext.as_ref().unwrap().downcast_ref::<CryptoWu>().unwrap();
                    assert!(cw.dmabuf.iter().all(|&b| b == 0), "no plain text left");
                }
            }
            let (e, _) = v.io(true, 0, &[0; SECTOR]).unwrap();
            assert_eq!(e, XS_DRIVER_STUFFUP);
        });
    }

    /// Whether `crypto` holds a key: a data key, or the mask key.
    fn keys_held(crypto: &SrCrypto) -> (bool, bool) {
        let st = crypto.state.read();
        (
            st.key.as_flattened().iter().any(|&b| b != 0),
            st.maskkey.iter().any(|&b| b != 0),
        )
    }

    /// The keys a volume of each size uses. A size no volume has gives none: more keys than
    /// there are, and what a corrupt chunk may say of itself, down to the least `i64`, whose
    /// `size - 1` does not exist (the C's `u_int` makes a large number of a negative count).
    #[test]
    fn a_corrupt_size_has_no_number_of_keys() {
        let block = 1i64 << SR_CRYPTO_KEY_BLKSHIFT;
        for (size, keys) in [
            (1, Some(1)),
            (block, Some(1)),
            (block + 1, Some(2)),
            (32 * block, Some(SR_CRYPTO_MAXKEYS)),
            (32 * block + 1, None),
            (i64::MAX, None),
            // as the C: a volume without a block has no key
            (0, Some(0)),
            (1 - block, Some(0)),
            (-block, None),
            (i64::MIN + 1, None),
            (i64::MIN, None),
        ] {
            assert_eq!(sr_crypto_num_keys(size), keys, "{size} blocks");
        }

        // the volume is refused, and its keys go with it
        let _g = setup();
        with_crypto(|| {
            for size in [i64::MIN, -2 * block, 32 * block + 1] {
                let (sd, crypto, mut ss) = bare_volume();
                let mut bc = createraid_passphrase(MASK_A);
                sr_crypto_create::<TestGlue>(&sd, &mut ss, &crypto, &mut bc, 1, 64).unwrap();
                sd.meta.write().md.ssdi_mut().ssd_size = size;
                assert_eq!(
                    sr_crypto_alloc_resources_internal(&sd, &mut ss, &crypto),
                    Err(Errno::EFBIG),
                    "{size} blocks"
                );
                assert!(crypto.state.read().io.is_none(), "no session");
                sr_crypto_free_resources_internal(&sd, &crypto);
                assert_eq!(keys_held(&crypto), (false, false));
            }
        });
    }

    /// The keys through a volume's life: the mask key is gone as soon as the data keys are
    /// unlocked, a wrong one leaves neither, and every end (the volume's, a refused
    /// passphrase's, a refused creation's) leaves none in the volume, which others may hold.
    #[test]
    fn every_teardown_wipes_the_keys() {
        let _g = setup();
        with_crypto(|| {
            let make = || {
                let kind = sr_crypto_discipline_init::<TestGlue>();
                let (sd, _) = disc_on(sr_node(), kind, &[(BIOC_SDONLINE, 64)]);
                (sd, SrCrypto::new(), ScState::new())
            };

            // up and down
            let (sd, crypto, mut ss) = make();
            let mut bc = createraid_passphrase(MASK_A);
            sr_crypto_create::<TestGlue>(&sd, &mut ss, &crypto, &mut bc, 1, 64).unwrap();
            assert_eq!(
                keys_held(&crypto),
                (false, true),
                "to unlock what it masked"
            );
            sr_io_init(&sd);
            sr_crypto_alloc_resources_internal(&sd, &mut ss, &crypto).unwrap();
            assert_eq!(keys_held(&crypto), (true, false));
            let sid = crypto.state.read().io.as_ref().unwrap().sid;
            assert_ne!(sid[0], u64::MAX);
            assert!(sid[1..].iter().all(|&s| s == u64::MAX), "one key block");
            sr_crypto_free_resources_internal(&sd, &crypto);
            assert_eq!(keys_held(&crypto), (false, false));
            assert!(crypto.state.read().io.is_none());
            assert!(crypto_freesession(sid[0]).is_err(), "the session is freed");
            assert_eq!(sd.state.lock().wu.len(), 0, "the units and their buffers");
            // again: nothing left to free
            sr_crypto_free_resources_internal(&sd, &crypto);

            // the same volume with a wrong passphrase
            let mut bc = createraid_passphrase(MASK_B);
            sr_crypto_assemble::<TestGlue>(&sd, &mut ss, &crypto, &mut bc, None).unwrap();
            assert_eq!(
                sr_crypto_alloc_resources_internal(&sd, &mut ss, &crypto),
                Err(Errno::EPERM)
            );
            assert_eq!(last_msg(&ss), "incorrect key or passphrase");
            assert_eq!(keys_held(&crypto), (false, false));
            assert!(crypto.state.read().io.is_none(), "no session");
            sr_crypto_free_resources_internal(&sd, &crypto);
            // and with the right one
            let mut bc = createraid_passphrase(MASK_A);
            sr_crypto_assemble::<TestGlue>(&sd, &mut ss, &crypto, &mut bc, None).unwrap();
            sr_crypto_alloc_resources_internal(&sd, &mut ss, &crypto).unwrap();
            assert_eq!(keys_held(&crypto), (true, false));
            sr_crypto_free_resources_internal(&sd, &crypto);
            assert_eq!(keys_held(&crypto), (false, false));

            // a creation refused after it took the mask key
            let (sd, crypto, mut ss) = make();
            let mut bc = createraid_passphrase(MASK_A);
            bc.bc_flags = 0;
            assert_eq!(
                sr_crypto_create::<TestGlue>(&sd, &mut ss, &crypto, &mut bc, 1, 64),
                Err(Errno::EINVAL),
                "a passphrase volume that would assemble by itself"
            );
            sr_crypto_free_resources_internal(&sd, &crypto);
            assert_eq!(keys_held(&crypto), (false, false));
        });
    }

    /// The key disk of the tests: partition `d` of a disk of major 2.
    const KEY_DEV: Dev = makedev(2, 3);

    std::thread_local! {
        /// The key disk's blocks, up to the end of its metadata area.
        static KEYDISK: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        /// Its partition's type.
        static FSTYPE: Cell<u8> = const { Cell::new(FS_RAID) };
    }

    /// The key disk's `d_strategy`.
    fn kd_strategy(mut t: BufRef) {
        let at = t.buf().blkno() as usize * SECTOR;
        let range = at..at + t.buf().bcount() as usize;
        KEYDISK.with(|d| {
            let mut d = d.borrow_mut();
            if t.buf().isset(B_READ) {
                t.data_write(0, &d[range]).unwrap();
            } else {
                t.data_read(0, &mut d[range]).unwrap();
            }
        });
        biodone(t);
    }

    /// The key disk's `d_ioctl`: its label.
    fn kd_ioctl(dev: Dev, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
        assert_eq!((dev, cmd), (KEY_DEV, DIOCGDINFO));
        let mut lp = Disklabel::zeroed();
        lp.d_partitions[diskpart(dev) as usize].p_fstype = FSTYPE.with(Cell::get);
        assert!(pod::put(data, 0, &lp));
        Ok(())
    }

    /// The byte the key disk's metadata area begins at.
    const AREA: usize = SR_META_OFFSET as usize * SECTOR;

    /// A blank key disk in a `RAID` partition, and a thread to open it.
    fn with_key_disk() -> MutexGuard<'static, ()> {
        let (g, _p) = test_thread();
        let _ = BUFPL.init(hal::cpu::intr::IPL_BIO, 0, "bufpl");
        KEYDISK.with(|d| *d.borrow_mut() = vec![0; AREA + SR_META_AREA]);
        FSTYPE.with(|f| f.set(FS_RAID));
        set_bdev_strategy(Some(kd_strategy));
        set_bdev_ioctl(Some(kd_ioctl));
        g
    }

    /// The key disk's metadata area.
    fn kd_area() -> Vec<u8> {
        KEYDISK.with(|d| d.borrow()[AREA..].to_vec())
    }

    /// A CRYPTO volume of one chunk without metadata of its own yet, on a softraid's node.
    fn bare_volume() -> (SdRef, SrCrypto, ScState) {
        let kind = sr_crypto_discipline_init::<TestGlue>();
        let (sd, _) = disc_on(sr_node(), kind, &[(BIOC_SDONLINE, 256)]);
        (sd, SrCrypto::new(), ScState::new())
    }

    /// `bioctl -k`: the key disk is written with a new mask key, the volume comes up with it,
    /// and later the key disk alone unlocks the same data keys.
    #[test]
    fn a_key_disk_unlocks_its_volume() {
        let _g = with_key_disk();
        with_crypto(|| {
            let (sd, crypto, mut ss) = bare_volume();
            let mut k = kdfinfo(SR_CRYPTOKDF_HINT, [0; 32]);
            k._kdfhint.generic.len = 8;
            k._kdfhint.generic.r#type = SR_CRYPTOKDFT_KEYDISK;
            let mut bc = createraid_in(&k);
            bc.bc_key_disk = KEY_DEV;
            sr_crypto_create::<TestGlue>(&sd, &mut ss, &crypto, &mut bc, 1, 256).unwrap();
            let mask = crypto.state.read().maskkey;
            assert_ne!(mask, [0; 32]);
            assert_eq!(crypto.key_disk().unwrap().status, BIOC_SDONLINE);

            // what is on the disk: a KEYDISK volume of one chunk, whose one item is the key
            let mut area = kd_area();
            let mut som = Vec::new();
            sr_meta_opt_load(sd.sc(), &area, &mut som).unwrap();
            assert_eq!(som.len(), 1);
            let skm = pod::view::<SrMetaKeydisk>(&som[0], 0).unwrap();
            assert_eq!({ skm.skm_hdr.som_type }, SR_OPT_KEYDISK);
            assert_eq!(skm.skm_maskkey, mask);
            let hdr = pod::view_mut::<SrMetadata>(&mut area, 0).unwrap();
            assert_eq!({ hdr.ssdi().ssd_level }, SR_KEYDISK_LEVEL);
            assert_eq!({ hdr.ssdi().ssd_volid }, SR_KEYDISK_VOLID);
            assert_eq!(hdr.ssdi().ssd_uuid, sd.meta.read().md.ssdi().ssd_uuid);
            sr_meta_validate(&mut ss, KEY_DEV, hdr).unwrap();

            sr_io_init(&sd);
            sr_crypto_alloc_resources_internal(&sd, &mut ss, &crypto).unwrap();
            assert_eq!(keys_held(&crypto), (true, false));
            let keys = crypto.state.read().key;

            // the volume assembled again, by its key disk
            let again = SrCrypto::new();
            let mut bc: BiocCreateraid = zeroed();
            bc.bc_key_disk = KEY_DEV;
            sr_crypto_assemble::<TestGlue>(&sd, &mut ss, &again, &mut bc, None).unwrap();
            assert_eq!(again.state.read().maskkey, mask);
            let kd = again.state.write().key_disk.take().unwrap();
            assert_eq!(kd.dev, KEY_DEV);
            assert_eq!(
                kd.meta.scmi().scm_uuid,
                sd.meta.read().md.ssdi().ssd_uuid,
                "the chunk as it is on the disk"
            );
            {
                let m = sd.meta.read();
                let mut st = again.state.write();
                sr_crypto_decrypt_key(&mut st, scr_meta_ref(&m)).unwrap();
                assert_eq!(st.key, keys);
            }

            sr_crypto_free_resources_internal(&sd, &crypto);
            assert_eq!(keys_held(&crypto), (false, false));
            assert!(crypto.key_disk().is_none());
        });
    }

    /// A key disk with `level` in its header and `item` as its one optional item, written as
    /// `sr_crypto_create_key_disk` writes its own.
    fn write_key_disk(sc: &DevRef, level: u32, item: MArray<u8>) {
        let mut m = SdMeta::new();
        let i = m.md.ssdi_mut();
        i.ssd_magic = SR_MAGIC;
        i.ssd_version = SR_META_VERSION;
        i.ssd_chunk_no = 1;
        i.ssd_volid = SR_KEYDISK_VOLID;
        i.ssd_level = level;
        i.ssd_opt_no = 1;
        let mut c = Chunk::new(KEY_DEV);
        c.meta.scm_status = BIOC_SDONLINE as u32;
        m.chunks.push(c);
        m.opt.push(item);
        sr_meta_save_chunks(
            sc,
            &mut m,
            SR_META_DIRTY,
            &mut |dev, area| sr_meta_native_write::<TestGlue>(sc, dev, area),
            &mut |_| panic!("the key disk is written"),
        )
        .unwrap();
    }

    /// A whole `SR_OPT_KEYDISK` item that holds `key`.
    fn keydisk_item(key: [u8; 32]) -> MArray<u8> {
        let mut om = item(SR_OPT_KEYDISK, size_of::<SrMetaKeydisk>());
        pod::view_mut::<SrMetaKeydisk>(&mut om, 0)
            .unwrap()
            .skm_maskkey = key;
        om
    }

    /// The key disk read into a state whose mask key is [`MASK_B`]: whether it was taken for a
    /// key disk, the mask key after it and the last message.
    fn read_key_disk() -> (bool, [u8; 32], std::string::String) {
        let (sd, crypto, mut ss) = bare_volume();
        crypto.state.write().maskkey = MASK_B;
        let kd = sr_crypto_read_key_disk::<TestGlue>(&sd, &mut ss, &crypto, KEY_DEV);
        let msg = if ss.status.bs_msg_count == 0 {
            std::string::String::new()
        } else {
            last_msg(&ss)
        };
        (kd.is_some(), crypto.state.read().maskkey, msg)
    }

    /// Whatever the disk named as key disk holds, the mask key is only ever a whole key
    /// disk's: anything else is refused with the C's message.
    #[test]
    fn a_disk_that_is_no_key_disk_gives_no_key() {
        let _g = with_key_disk();
        let node = sr_node();
        let refused = |why: &str| {
            let (taken, mask, msg) = read_key_disk();
            assert!(!taken, "{why}");
            assert_eq!(mask, MASK_B, "{why}");
            assert!(msg.contains(why), "{msg:?} for {why}");
        };

        refused("not valid softraid metadata");

        // the good one, for the changes below
        write_key_disk(&node, SR_KEYDISK_LEVEL, keydisk_item(MASK_A));
        assert_eq!(read_key_disk(), (true, MASK_A, std::string::String::new()));
        let good = KEYDISK.with(|d| d.borrow().clone());

        // another partition type
        FSTYPE.with(|f| f.set(7));
        refused("partition not of type RAID (7)");
        FSTYPE.with(|f| f.set(FS_RAID));

        // every byte of the header's invariant part is under its checksum (the first is the
        // magic's)
        for at in [8, 20, 60] {
            KEYDISK.with(|d| d.borrow_mut()[AREA + at] ^= 1);
            refused("invalid metadata checksum");
            KEYDISK.with(|d| d.borrow_mut().clone_from(&good));
        }

        // a volume's chunk, of any level but the key disks'
        for level in [0, 1, 5, u32::from(SR_MD_CRYPTO), SR_KEYDISK_LEVEL - 1] {
            write_key_disk(&node, level, keydisk_item(MASK_A));
            refused("is not a key disk");
        }

        // a hot spare, or a volume's chunk that is in use
        KEYDISK.with(|d| d.borrow_mut().clone_from(&good));
        let (sd, crypto, mut ss) = bare_volume();
        let mut spare = Chunk::new(KEY_DEV);
        spare.meta.scm_status = BIOC_SDONLINE as u32;
        sr_softc(sd.sc()).hs_lock.write().list.push(spare);
        crypto.state.write().maskkey = MASK_B;
        assert!(sr_crypto_read_key_disk::<TestGlue>(&sd, &mut ss, &crypto, KEY_DEV).is_none());
        assert!(last_msg(&ss).contains("is already in use"));
        assert_eq!(crypto.state.read().maskkey, MASK_B);
        // nor is it written over
        assert!(sr_crypto_create_key_disk::<TestGlue>(&sd, &mut ss, &crypto, KEY_DEV).is_none());
        assert_eq!(crypto.state.read().maskkey, MASK_B);
        KEYDISK.with(|d| assert!(*d.borrow() == good));

        // an item whose checksum is wrong is not loaded (the C panics)
        KEYDISK.with(|d| {
            let opt = AREA + size_of::<SrMetadata>() + size_of::<SrMetaChunk>();
            d.borrow_mut()[opt + size_of::<SrMetaOptHdr>()] ^= 1;
        });
        assert_eq!(read_key_disk().1, MASK_B);
    }

    /// An item too short to hold the mask key is not read past its end (row 814): neither the
    /// key disk's own item nor the original format's, whose key is read 576 bytes into it, as
    /// the C does (row 815).
    #[test]
    fn a_short_key_disk_item_leaves_the_mask_key() {
        let _g = with_key_disk();
        let node = sr_node();
        let hdr = size_of::<SrMetaOptHdr>();
        for len in [hdr, hdr + 1, size_of::<SrMetaKeydisk>() - 1] {
            let mut om = item(SR_OPT_KEYDISK, len);
            om[hdr..].fill(0x77);
            write_key_disk(&node, SR_KEYDISK_LEVEL, om);
            let (taken, mask, _) = read_key_disk();
            assert!(taken && mask == MASK_B, "{len} bytes");
        }

        let end = OLD_KEYDISK_MASKKEY_OFFSET + SR_CRYPTO_MAXKEYBYTES;
        for len in [hdr, OLD_KEYDISK_MASKKEY_OFFSET, end - 1] {
            let mut om = item(SR_OPT_CRYPTO, len);
            om[hdr..].fill(0x77);
            write_key_disk(&node, SR_KEYDISK_LEVEL, om);
            let (taken, mask, _) = read_key_disk();
            assert!(taken && mask == MASK_B, "{len} bytes");
        }
        let mut om = item(SR_OPT_CRYPTO, size_of::<SrMetaCrypto>());
        om[OLD_KEYDISK_MASKKEY_OFFSET..end].copy_from_slice(&MASK_A);
        write_key_disk(&node, SR_KEYDISK_LEVEL, om);
        assert_eq!(read_key_disk().1, MASK_A);
    }

    #[test]
    fn free_sessions_forgets_them() {
        let _g = setup();
        with_crypto(|| {
            let cw = xts_unit();
            let mut sid = cw.io.sid;
            assert_ne!(sid[0], u64::MAX);
            sr_crypto_free_sessions(&mut sid);
            assert!(sid.iter().all(|&s| s == u64::MAX));
            // a second free finds none
            sr_crypto_free_sessions(&mut sid);
            assert!(sid.iter().all(|&s| s == u64::MAX));
        });
    }

    #[test]
    fn old_keydisk_offset_is_the_cs_pointer_arithmetic() {
        // `omh + sizeof(struct sr_meta_opt_hdr)` with `omh` a `struct sr_meta_opt_hdr *`
        assert_eq!(size_of::<SrMetaOptHdr>(), 24);
        assert_eq!(OLD_KEYDISK_MASKKEY_OFFSET, 576);
        assert!(OLD_KEYDISK_MASKKEY_OFFSET + SR_CRYPTO_MAXKEYBYTES <= size_of::<SrMetaCrypto>());
    }

    /// A volume whose metadata holds no crypto item gets no sessions (OPENBSD_BUGS row 818:
    /// the C follows a NULL `scr_meta`). The other four places of the row have their absent
    /// item in `created_keys_unlock_with_the_mask_key_only`,
    /// `change_maskkey_rewraps_the_same_keys`, `get_kdf_takes_the_hint_and_the_mask_key` and
    /// `a_failed_discipline_ioctl_is_eperm`.
    #[test]
    fn a_volume_without_a_crypto_item_gets_no_sessions() {
        let _g = setup();
        with_crypto(|| {
            let (sd, crypto, mut ss) = bare_volume();
            assert_eq!(
                sr_crypto_alloc_resources_internal(&sd, &mut ss, &crypto),
                Err(Errno::EINVAL)
            );
            assert!(crypto.state.read().io.is_none(), "no session");
            sr_crypto_free_resources_internal(&sd, &crypto);
        });
    }
}
/* </TESTS> */
