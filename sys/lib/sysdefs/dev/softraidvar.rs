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
 * Copyright (c) 2006 Marco Peereboom <marco@peereboom.us>
 * Copyright (c) 2008 Chris Kuethe <ckuethe@openbsd.org>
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
//! `<dev/softraidvar.h>`'s data shapes that leave the kernel: softraid(4)'s on-disk metadata
//! (`struct sr_metadata`, the `struct sr_meta_chunk`s that follow it and the optional
//! metadata items: crypto, boot, key disk), read by OpenBSD's boot loaders, installboot(8)
//! and other kernels, and the crypto discipline's key-derivation structures bioctl(8) passes
//! through `bc_opaque` and `bd_data`. The kernel's work units, ccbs, chunks and disciplines
//! stay with the kernel.
//!
//! Upstream: sys/dev/softraidvar.h @ 3ce1f3f79392
//! LZ: sys/dev/softraidvar.rs@e8249449d905
//!
//! ## Deviations
//! - `union { generic; pbkdf; } _kdfhint` of `struct sr_crypto_kdfinfo` is its larger
//!   member, [`SrCryptoPbkdf`], whose first member is the generic hint; the C's `genkdf` and
//!   `pbkdf` shorthands are methods. The union `_scm_chk` of `struct sr_meta_crypto` is its 64
//!   bytes, with the `chk_hmac_sha1` accessors.
//! - The C's member-alias macros `ssdi` and `scmi` are methods over `_sdd_invariant` and
//!   `_scm_invariant`.
//! - `struct sr_crypto_kdfpair`'s two `struct sr_crypto_kdfinfo *` are `usize` user addresses,
//!   its holes the named `_pad0`, `_pad1`.
//! - [`SrMetaInvariant`] and [`SrMetaChunkInvariant`] have alignment 1; the C's
//!   `struct sr_meta_invariant` and `struct sr_meta_chunk_invariant` are not `__packed`
//!   themselves and have alignment 8. They only ever sit at offset 0 of the packed
//!   `sr_metadata` and `sr_meta_chunk`, so no byte moves, and `ssdi()` and `scmi()` can
//!   borrow them there.
//!
//! ## Redesign
//! - N7.7f: the on-disk and key-derivation structures are `sysdefs`' (decision 54). LZ's were
//!   `#[repr(C)]` structures of alignment-1 cells (`PackedCell<T>`, `Cell<[u8; N]>`) behind
//!   the `unsafe trait SrMetaView` and its casts of a cell slice; here the C's `__packed` ones
//!   are `#[repr(C, packed)]` structures of plain integers and byte arrays, alignment 1,
//!   [`crate::abi_pod!`]: a reader views them in place over a metadata area at any offset
//!   with `hal::mem::pod::view`, with no `unsafe`, and reads and writes a member at a time by
//!   value. Sizes and offsets are pinned by table tests against the C compiler's. `bsd`'s
//!   `dev/softraidvar.rs` keeps LZ's cell views until softraid moves (N7.7f part D).
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

use crate::base::types::Daddr;

crate::c_abi! {
    kernel SR_OPT_KEYDISK, SR_CRYPTOA_AES_XTS_128, SR_CRYPTOA_AES_XTS_256, SR_CRYPTOF_INVALID, SR_CRYPTOF_KEY, SR_CRYPTOF_KDFHINT, SR_CRYPTOM_AES_ECB_256, SR_CRYPTOC_HMAC_SHA1, SR_MAX_BOOT_DISKS, SR_OLD_META_OPT_SIZE, SR_OLD_META_OPT_OFFSET, SR_OLD_META_OPT_MD5;
    kernel MD5_DIGEST_LENGTH, SR_META_V3_SIZE, SR_META_V3_OFFSET, SR_META_V3_DATA_OFFSET, SR_META_F_NATIVE, SR_META_F_INVALID, SR_HEADER_SIZE, SR_DATA_OFFSET, SR_HOTSPARE_LEVEL, SR_HOTSPARE_VOLID, SR_KEYDISK_LEVEL, SR_KEYDISK_VOLID, SR_UUID_MAX, SR_MAGIC, SR_META_DIRTY, SR_OPT_INVALID, SR_OPT_CRYPTO, SR_OPT_BOOT;
    kernel after "sys/types.h", "sys/queue.h", "sys/stdarg.h", "sys/device.h", "sys/uio.h", "sys/time.h", "sys/sensors.h";
    after "sys/types.h";
    struct sr_crypto_genkdf = SrCryptoGenkdf;
    struct sr_crypto_pbkdf = SrCryptoPbkdf;
    struct sr_crypto_kdfinfo = SrCryptoKdfinfo;
    struct sr_crypto_kdfpair = SrCryptoKdfpair;
    kernel struct sr_uuid = SrUuid;
    kernel struct sr_meta_invariant = SrMetaInvariant;
    kernel struct sr_metadata = SrMetadata;
    kernel struct sr_meta_chunk_invariant = SrMetaChunkInvariant;
    kernel struct sr_meta_chunk = SrMetaChunk;
    kernel struct sr_crypto_chk_hmac_sha1 = SrCryptoChkHmacSha1;
    kernel struct sr_meta_opt_hdr = SrMetaOptHdr;
    kernel struct sr_meta_crypto = SrMetaCrypto;
    kernel struct sr_meta_boot = SrMetaBoot;
    kernel struct sr_meta_keydisk = SrMetaKeydisk;
    differs align SrMetaInvariant "packed here, borrowed inside the packed sr_metadata; the C's alone is 8";
    differs align SrMetaChunkInvariant "packed here, borrowed inside the packed sr_meta_chunk; the C's alone is 8";
}

/// `MD5_DIGEST_LENGTH` (`<crypto/md5.h>`): the size of the checksums the metadata carries.
pub const MD5_DIGEST_LENGTH: usize = 16;

/// `SR_META_VERSION`: bump when sr_metadata changes.
pub const SR_META_VERSION: u32 = 6;
/// `SR_META_SIZE`: blocks of metadata saved at a chunk's beginning.
pub const SR_META_SIZE: usize = 64;
/// `SR_META_OFFSET`: skip 8192 bytes at a chunk's beginning.
pub const SR_META_OFFSET: Daddr = 16;

/// `SR_BOOT_OFFSET`.
pub const SR_BOOT_OFFSET: Daddr = SR_META_OFFSET + SR_META_SIZE as Daddr;
/// `SR_BOOT_LOADER_SIZE`: size of boot loader storage.
pub const SR_BOOT_LOADER_SIZE: usize = 320;
/// `SR_BOOT_LOADER_OFFSET`.
pub const SR_BOOT_LOADER_OFFSET: Daddr = SR_BOOT_OFFSET;
/// `SR_BOOT_BLOCKS_SIZE`: size of boot block storage.
pub const SR_BOOT_BLOCKS_SIZE: usize = 128;
/// `SR_BOOT_BLOCKS_OFFSET`.
pub const SR_BOOT_BLOCKS_OFFSET: Daddr = SR_BOOT_LOADER_OFFSET + SR_BOOT_LOADER_SIZE as Daddr;
/// `SR_BOOT_SIZE`.
pub const SR_BOOT_SIZE: usize = SR_BOOT_LOADER_SIZE + SR_BOOT_BLOCKS_SIZE;

/// `SR_CRYPTO_MAXKEYBYTES`: max bytes in a key (AES-XTS-256).
pub const SR_CRYPTO_MAXKEYBYTES: usize = 32;
/// `SR_CRYPTO_MAXKEYS`: max keys per volume.
pub const SR_CRYPTO_MAXKEYS: usize = 32;
/// `SR_CRYPTO_KEYBITS`: AES-XTS with 2 * 256 bit keys.
pub const SR_CRYPTO_KEYBITS: usize = 512;
/// `SR_CRYPTO_KEYBYTES`.
pub const SR_CRYPTO_KEYBYTES: usize = SR_CRYPTO_KEYBITS >> 3;
/// `SR_CRYPTO_KDFHINTBYTES`: size of opaque KDF hint.
pub const SR_CRYPTO_KDFHINTBYTES: usize = 256;
/// `SR_CRYPTO_CHECKBYTES`: size of generic key chksum struct.
pub const SR_CRYPTO_CHECKBYTES: usize = 64;
/// `SR_CRYPTO_KEY_BLKSHIFT`: 0.5TB per key.
pub const SR_CRYPTO_KEY_BLKSHIFT: u32 = 30;
/// `SR_CRYPTO_KEY_BLKSIZE`.
pub const SR_CRYPTO_KEY_BLKSIZE: u64 = 1u64 << SR_CRYPTO_KEY_BLKSHIFT;
/// `SR_CRYPTO_MAXSIZE`.
pub const SR_CRYPTO_MAXSIZE: u64 = SR_CRYPTO_KEY_BLKSIZE * SR_CRYPTO_MAXKEYS as u64;

/// `SR_CRYPTOKDFT_INVALID`.
pub const SR_CRYPTOKDFT_INVALID: u32 = 0;
/// `SR_CRYPTOKDFT_PKCS5_PBKDF2`.
pub const SR_CRYPTOKDFT_PKCS5_PBKDF2: u32 = 1;
/// `SR_CRYPTOKDFT_KEYDISK`.
pub const SR_CRYPTOKDFT_KEYDISK: u32 = 2;
/// `SR_CRYPTOKDFT_BCRYPT_PBKDF`.
pub const SR_CRYPTOKDFT_BCRYPT_PBKDF: u32 = 3;

/// `struct sr_crypto_genkdf`: a generic hint for the KDF performed in userland, not
/// interpreted by the kernel.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SrCryptoGenkdf {
    /// `len`.
    pub len: u32,
    /// `type`: `SR_CRYPTOKDFT_*`.
    pub r#type: u32,
}

crate::abi_pod!(SrCryptoGenkdf {
    len: u32,
    r#type: u32,
});

/// `struct sr_crypto_pbkdf`: a hint for a PBKDF performed in userland, not interpreted by
/// the kernel.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SrCryptoPbkdf {
    /// `generic`.
    pub generic: SrCryptoGenkdf,
    /// `rounds`.
    pub rounds: u32,
    /// `salt`.
    pub salt: [u8; 128],
}

crate::abi_pod!(SrCryptoPbkdf {
    generic: SrCryptoGenkdf,
    rounds: u32,
    salt: [u8; 128],
});

/// `SR_CRYPTOKDF_INVALID`.
pub const SR_CRYPTOKDF_INVALID: u32 = 0;
/// `SR_CRYPTOKDF_KEY`.
pub const SR_CRYPTOKDF_KEY: u32 = 1 << 0;
/// `SR_CRYPTOKDF_HINT`.
pub const SR_CRYPTOKDF_HINT: u32 = 1 << 1;

/// `struct sr_crypto_kdfinfo`: copies masking keys and KDF hints from and to userland. The
/// embedded hint structures are not interpreted by the kernel.
///
/// Key material: no `Debug` and no equality, so no copy is printed or compared by
/// accident (N8 wipes the copies).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SrCryptoKdfinfo {
    /// `len`.
    pub len: u32,
    /// `flags`: `SR_CRYPTOKDF_*`.
    pub flags: u32,
    /// `maskkey`.
    pub maskkey: [u8; SR_CRYPTO_MAXKEYBYTES],
    /// `_kdfhint`: the union of `generic` and `pbkdf`, as its larger member (the generic hint
    /// is that member's first).
    pub _kdfhint: SrCryptoPbkdf,
}

crate::abi_pod!(SrCryptoKdfinfo {
    len: u32,
    flags: u32,
    maskkey: [u8; SR_CRYPTO_MAXKEYBYTES],
    _kdfhint: SrCryptoPbkdf,
});

impl SrCryptoKdfinfo {
    /// `genkdf` (`_kdfhint.generic`).
    #[allow(clippy::used_underscore_binding, reason = "the C's member name")]
    #[inline]
    pub fn genkdf(&self) -> &SrCryptoGenkdf {
        &self._kdfhint.generic
    }

    /// `pbkdf` (`_kdfhint.pbkdf`).
    #[allow(clippy::used_underscore_binding, reason = "the C's member name")]
    #[inline]
    pub fn pbkdf(&self) -> &SrCryptoPbkdf {
        &self._kdfhint
    }
}

/// `SR_IOCTL_GET_KDFHINT`: get KDF hint.
pub const SR_IOCTL_GET_KDFHINT: u32 = 0x01;
/// `SR_IOCTL_CHANGE_PASSPHRASE`: change passphrase.
pub const SR_IOCTL_CHANGE_PASSPHRASE: u32 = 0x02;

/// `struct sr_crypto_kdfpair`: the old and the new key-derivation information of
/// `SR_IOCTL_CHANGE_PASSPHRASE`, at user addresses.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SrCryptoKdfpair {
    /// `kdfinfo1`: a user address.
    pub kdfinfo1: usize,
    /// `kdfsize1`.
    pub kdfsize1: u32,
    /// The C compiler's padding before `kdfinfo2`.
    pub _pad0: [u8; 4],
    /// `kdfinfo2`: a user address.
    pub kdfinfo2: usize,
    /// `kdfsize2`.
    pub kdfsize2: u32,
    /// The C compiler's padding at the end.
    pub _pad1: [u8; 4],
}

crate::abi_pod!(SrCryptoKdfpair {
    kdfinfo1: usize,
    kdfsize1: u32,
    _pad0: [u8; 4],
    kdfinfo2: usize,
    kdfsize2: u32,
    _pad1: [u8; 4],
});

/// `SR_META_V3_SIZE`.
pub const SR_META_V3_SIZE: usize = 64;
/// `SR_META_V3_OFFSET`.
pub const SR_META_V3_OFFSET: Daddr = 16;
/// `SR_META_V3_DATA_OFFSET`.
pub const SR_META_V3_DATA_OFFSET: Daddr = SR_META_V3_OFFSET + SR_META_V3_SIZE as Daddr;

/// `SR_META_F_NATIVE`: native metadata format.
pub const SR_META_F_NATIVE: i32 = 0;
/// `SR_META_F_INVALID`.
pub const SR_META_F_INVALID: i32 = -1;

/// `SR_HEADER_SIZE`.
pub const SR_HEADER_SIZE: usize = SR_META_SIZE + SR_BOOT_SIZE;
/// `SR_DATA_OFFSET`.
pub const SR_DATA_OFFSET: Daddr = SR_META_OFFSET + SR_HEADER_SIZE as Daddr;

/// `SR_HOTSPARE_LEVEL`.
pub const SR_HOTSPARE_LEVEL: u32 = 0xffff_ffff;
/// `SR_HOTSPARE_VOLID`.
pub const SR_HOTSPARE_VOLID: u32 = 0xffff_ffff;
/// `SR_KEYDISK_LEVEL`.
pub const SR_KEYDISK_LEVEL: u32 = 0xffff_fffe;
/// `SR_KEYDISK_VOLID`.
pub const SR_KEYDISK_VOLID: u32 = 0xffff_fffe;

/// `SR_UUID_MAX`.
pub const SR_UUID_MAX: usize = 16;

/// `struct sr_uuid`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SrUuid {
    /// `sui_id`.
    pub sui_id: [u8; SR_UUID_MAX],
}

crate::abi_pod!(SrUuid {
    sui_id: [u8; SR_UUID_MAX],
});

/// `SR_MAGIC`.
pub const SR_MAGIC: u64 = 0x4d41_5243_6372_616d;

/// `struct sr_meta_invariant`: the part of the metadata its checksum covers (the C: do not
/// change the order of `ssd_magic` and `ssd_version`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct SrMetaInvariant {
    /// `ssd_magic`: magic id.
    pub ssd_magic: u64,
    /// `ssd_version`: meta data version.
    pub ssd_version: u32,
    /// `ssd_vol_flags`: volume specific flags.
    pub ssd_vol_flags: u32,
    /// `ssd_uuid`: unique identifier.
    pub ssd_uuid: SrUuid,
    /// `ssd_chunk_no`: number of chunks.
    pub ssd_chunk_no: u32,
    /// `ssd_chunk_id`: chunk identifier.
    pub ssd_chunk_id: u32,
    /// `ssd_opt_no`: nr of optional md elements.
    pub ssd_opt_no: u32,
    /// `ssd_secsize`.
    pub ssd_secsize: u32,
    /// `ssd_volid`: volume id.
    pub ssd_volid: u32,
    /// `ssd_level`: raid level.
    pub ssd_level: u32,
    /// `ssd_size`: virt disk size in blocks.
    pub ssd_size: i64,
    /// `ssd_vendor`: scsi vendor.
    pub ssd_vendor: [u8; 8],
    /// `ssd_product`: scsi product.
    pub ssd_product: [u8; 16],
    /// `ssd_revision`: scsi revision.
    pub ssd_revision: [u8; 4],
    /// `ssd_strip_size`: strip size (optional volume member).
    pub ssd_strip_size: u32,
}

crate::abi_pod!(SrMetaInvariant {
    ssd_magic: u64,
    ssd_version: u32,
    ssd_vol_flags: u32,
    ssd_uuid: SrUuid,
    ssd_chunk_no: u32,
    ssd_chunk_id: u32,
    ssd_opt_no: u32,
    ssd_secsize: u32,
    ssd_volid: u32,
    ssd_level: u32,
    ssd_size: i64,
    ssd_vendor: [u8; 8],
    ssd_product: [u8; 16],
    ssd_revision: [u8; 4],
    ssd_strip_size: u32,
});

/// `SR_META_DIRTY`.
pub const SR_META_DIRTY: u32 = 0x1;

/// `struct sr_metadata`: the volume metadata at `SR_META_OFFSET` of every chunk, followed on
/// disk by `ssd_chunk_no` [`SrMetaChunk`]s and `ssd_opt_no` optional metadata items.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct SrMetadata {
    /// `_sdd_invariant` (`ssdi`).
    pub _sdd_invariant: SrMetaInvariant,
    /// `ssd_checksum`: MD5 of invariant metadata.
    pub ssd_checksum: [u8; MD5_DIGEST_LENGTH],
    /// `ssd_devname`: /dev/XXXXX.
    pub ssd_devname: [u8; 32],
    /// `ssd_meta_flags`: `SR_META_DIRTY`.
    pub ssd_meta_flags: u32,
    /// `ssd_data_blkno`.
    pub ssd_data_blkno: u32,
    /// `ssd_ondisk`: on disk version counter.
    pub ssd_ondisk: u64,
    /// `ssd_rebuild`: last block of rebuild.
    pub ssd_rebuild: i64,
}

crate::abi_pod!(SrMetadata {
    _sdd_invariant: SrMetaInvariant,
    ssd_checksum: [u8; MD5_DIGEST_LENGTH],
    ssd_devname: [u8; 32],
    ssd_meta_flags: u32,
    ssd_data_blkno: u32,
    ssd_ondisk: u64,
    ssd_rebuild: i64,
});

impl SrMetadata {
    /// `ssdi` (`_sdd_invariant`).
    #[allow(clippy::used_underscore_binding, reason = "the C's member name")]
    #[inline]
    pub fn ssdi(&self) -> &SrMetaInvariant {
        &self._sdd_invariant
    }

    /// `ssdi` (`_sdd_invariant`), to change.
    #[allow(clippy::used_underscore_binding, reason = "the C's member name")]
    #[inline]
    pub fn ssdi_mut(&mut self) -> &mut SrMetaInvariant {
        &mut self._sdd_invariant
    }
}

/// `struct sr_meta_chunk_invariant`.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct SrMetaChunkInvariant {
    /// `scm_volid`: vd we belong to.
    pub scm_volid: u32,
    /// `scm_chunk_id`: chunk id.
    pub scm_chunk_id: u32,
    /// `scm_devname`: /dev/XXXXX.
    pub scm_devname: [u8; 32],
    /// `scm_size`: size of partition in blocks.
    pub scm_size: i64,
    /// `scm_coerced_size`: coerced sz of part in blk.
    pub scm_coerced_size: i64,
    /// `scm_uuid`: unique identifier.
    pub scm_uuid: SrUuid,
}

crate::abi_pod!(SrMetaChunkInvariant {
    scm_volid: u32,
    scm_chunk_id: u32,
    scm_devname: [u8; 32],
    scm_size: i64,
    scm_coerced_size: i64,
    scm_uuid: SrUuid,
});

/// `struct sr_meta_chunk`: one chunk's metadata.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct SrMetaChunk {
    /// `_scm_invariant` (`scmi`).
    pub _scm_invariant: SrMetaChunkInvariant,
    /// `scm_checksum`: MD5 of invariant chunk metadata.
    pub scm_checksum: [u8; MD5_DIGEST_LENGTH],
    /// `scm_status`: use bio `bioc_disk` status.
    pub scm_status: u32,
}

crate::abi_pod!(SrMetaChunk {
    _scm_invariant: SrMetaChunkInvariant,
    scm_checksum: [u8; MD5_DIGEST_LENGTH],
    scm_status: u32,
});

impl SrMetaChunk {
    /// `scmi` (`_scm_invariant`).
    #[allow(clippy::used_underscore_binding, reason = "the C's member name")]
    #[inline]
    pub fn scmi(&self) -> &SrMetaChunkInvariant {
        &self._scm_invariant
    }

    /// `scmi` (`_scm_invariant`), to change.
    #[allow(clippy::used_underscore_binding, reason = "the C's member name")]
    #[inline]
    pub fn scmi_mut(&mut self) -> &mut SrMetaChunkInvariant {
        &mut self._scm_invariant
    }
}

/// `struct sr_crypto_chk_hmac_sha1`: check that `HMAC-SHA1_k(decrypted scm_key) ==
/// sch_mac`, where `k = SHA1(masking key)`.
///
/// Key material: no `Debug` and no equality, so no copy is printed or compared by
/// accident (N8 wipes the copies).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SrCryptoChkHmacSha1 {
    /// `sch_mac`.
    pub sch_mac: [u8; 20],
}

crate::abi_pod!(SrCryptoChkHmacSha1 { sch_mac: [u8; 20] });

/// `SR_OPT_INVALID`.
pub const SR_OPT_INVALID: u32 = 0x00;
/// `SR_OPT_CRYPTO`.
pub const SR_OPT_CRYPTO: u32 = 0x01;
/// `SR_OPT_BOOT`.
pub const SR_OPT_BOOT: u32 = 0x02;
/// `SR_OPT_KEYDISK`.
pub const SR_OPT_KEYDISK: u32 = 0x03;

/// `struct sr_meta_opt_hdr`: the header of every optional metadata item.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct SrMetaOptHdr {
    /// `som_type`: optional metadata type.
    pub som_type: u32,
    /// `som_length`: optional metadata length.
    pub som_length: u32,
    /// `som_checksum`.
    pub som_checksum: [u8; MD5_DIGEST_LENGTH],
}

crate::abi_pod!(SrMetaOptHdr {
    som_type: u32,
    som_length: u32,
    som_checksum: [u8; MD5_DIGEST_LENGTH],
});

/// `SR_CRYPTOA_AES_XTS_128`.
pub const SR_CRYPTOA_AES_XTS_128: u32 = 1;
/// `SR_CRYPTOA_AES_XTS_256`.
pub const SR_CRYPTOA_AES_XTS_256: u32 = 2;
/// `SR_CRYPTOF_INVALID`.
pub const SR_CRYPTOF_INVALID: u32 = 0;
/// `SR_CRYPTOF_KEY`.
pub const SR_CRYPTOF_KEY: u32 = 1 << 0;
/// `SR_CRYPTOF_KDFHINT`.
pub const SR_CRYPTOF_KDFHINT: u32 = 1 << 1;
/// `SR_CRYPTOM_AES_ECB_256`.
pub const SR_CRYPTOM_AES_ECB_256: u32 = 1;
/// `SR_CRYPTOC_HMAC_SHA1`.
pub const SR_CRYPTOC_HMAC_SHA1: u32 = 1;

/// `struct sr_meta_crypto`: the crypto discipline's optional metadata.
///
/// Key material: no `Debug` and no equality, so no copy is printed or compared by
/// accident (N8 wipes the copies).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct SrMetaCrypto {
    /// `scm_hdr`.
    pub scm_hdr: SrMetaOptHdr,
    /// `scm_alg`: vol crypto algorithm (`SR_CRYPTOA_*`).
    pub scm_alg: u32,
    /// `scm_flags`: key & kdfhint valid (`SR_CRYPTOF_*`).
    pub scm_flags: u32,
    /// `scm_mask_alg`: disk key masking crypt alg (`SR_CRYPTOM_*`).
    pub scm_mask_alg: u32,
    /// `scm_pad1`.
    pub scm_pad1: u32,
    /// `scm_reserved`.
    pub scm_reserved: [u8; 64],
    /// `scm_key`: symmetric keys used for disk encryption.
    pub scm_key: [[u8; SR_CRYPTO_KEYBYTES]; SR_CRYPTO_MAXKEYS],
    /// `scm_kdfhint`: hint to kdf algorithm (opaque to kernel).
    pub scm_kdfhint: [u8; SR_CRYPTO_KDFHINTBYTES],
    /// `scm_check_alg`: key chksum algorithm (`SR_CRYPTOC_*`).
    pub scm_check_alg: u32,
    /// `scm_pad2`.
    pub scm_pad2: u32,
    /// `_scm_chk`: the union of `chk_hmac_sha1` and `chk_reserved2[64]`, as its bytes.
    pub _scm_chk: [u8; SR_CRYPTO_CHECKBYTES],
}

crate::abi_pod!(SrMetaCrypto {
    scm_hdr: SrMetaOptHdr,
    scm_alg: u32,
    scm_flags: u32,
    scm_mask_alg: u32,
    scm_pad1: u32,
    scm_reserved: [u8; 64],
    scm_key: [[u8; SR_CRYPTO_KEYBYTES]; SR_CRYPTO_MAXKEYS],
    scm_kdfhint: [u8; SR_CRYPTO_KDFHINTBYTES],
    scm_check_alg: u32,
    scm_pad2: u32,
    _scm_chk: [u8; SR_CRYPTO_CHECKBYTES],
});

impl SrMetaCrypto {
    /// `chk_hmac_sha1` (`_scm_chk.chk_hmac_sha1`), read.
    #[allow(clippy::used_underscore_binding, reason = "the C's member name")]
    #[inline]
    pub fn chk_hmac_sha1(&self) -> SrCryptoChkHmacSha1 {
        let mut c = SrCryptoChkHmacSha1::default();
        c.sch_mac.copy_from_slice(&self._scm_chk[..20]);
        c
    }

    /// `chk_hmac_sha1` (`_scm_chk.chk_hmac_sha1`), written; the union's other bytes are
    /// left as they are.
    #[allow(clippy::used_underscore_binding, reason = "the C's member name")]
    #[inline]
    pub fn set_chk_hmac_sha1(&mut self, c: &SrCryptoChkHmacSha1) {
        self._scm_chk[..20].copy_from_slice(&c.sch_mac);
    }
}

/// `SR_MAX_BOOT_DISKS`.
pub const SR_MAX_BOOT_DISKS: usize = 16;

/// `struct sr_meta_boot`: the boot optional metadata (installboot(8)'s).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct SrMetaBoot {
    /// `sbm_hdr`.
    pub sbm_hdr: SrMetaOptHdr,
    /// `sbm_bootblk_size`.
    pub sbm_bootblk_size: u32,
    /// `sbm_bootldr_size`.
    pub sbm_bootldr_size: u32,
    /// `sbm_root_duid`.
    pub sbm_root_duid: [u8; 8],
    /// `sbm_boot_duid`.
    pub sbm_boot_duid: [[u8; 8]; SR_MAX_BOOT_DISKS],
}

crate::abi_pod!(SrMetaBoot {
    sbm_hdr: SrMetaOptHdr,
    sbm_bootblk_size: u32,
    sbm_bootldr_size: u32,
    sbm_root_duid: [u8; 8],
    sbm_boot_duid: [[u8; 8]; SR_MAX_BOOT_DISKS],
});

/// `struct sr_meta_keydisk`: the key disk's optional metadata.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct SrMetaKeydisk {
    /// `skm_hdr`.
    pub skm_hdr: SrMetaOptHdr,
    /// `skm_maskkey`.
    pub skm_maskkey: [u8; SR_CRYPTO_MAXKEYBYTES],
}

crate::abi_pod!(SrMetaKeydisk {
    skm_hdr: SrMetaOptHdr,
    skm_maskkey: [u8; SR_CRYPTO_MAXKEYBYTES],
});

/// `SR_OLD_META_OPT_SIZE`: an old fixed-length optional metadata item.
pub const SR_OLD_META_OPT_SIZE: usize = 2480;
/// `SR_OLD_META_OPT_OFFSET`: where an old item's body starts (after its type and length).
pub const SR_OLD_META_OPT_OFFSET: usize = 8;
/// `SR_OLD_META_OPT_MD5`: where an old item's checksum is.
pub const SR_OLD_META_OPT_MD5: usize = SR_OLD_META_OPT_SIZE - MD5_DIGEST_LENGTH;
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};

    use super::*;

    #[test]
    fn layouts_match_the_c() {
        // (what, ours, the C compiler's for aarch64-unknown-openbsd, LP64; the alignments of
        // the two invariant structures are ours alone, see Deviations)
        let table: &[(&str, usize, usize)] = &[
            ("sizeof(struct sr_uuid)", size_of::<SrUuid>(), 16),
            (
                "sizeof(struct sr_meta_invariant)",
                size_of::<SrMetaInvariant>(),
                96,
            ),
            (
                "alignof(struct sr_meta_invariant)",
                align_of::<SrMetaInvariant>(),
                1,
            ),
            ("ssd_uuid", offset_of!(SrMetaInvariant, ssd_uuid), 16),
            (
                "ssd_chunk_no",
                offset_of!(SrMetaInvariant, ssd_chunk_no),
                32,
            ),
            ("ssd_opt_no", offset_of!(SrMetaInvariant, ssd_opt_no), 40),
            ("ssd_level", offset_of!(SrMetaInvariant, ssd_level), 52),
            ("ssd_size", offset_of!(SrMetaInvariant, ssd_size), 56),
            ("ssd_vendor", offset_of!(SrMetaInvariant, ssd_vendor), 64),
            (
                "ssd_strip_size",
                offset_of!(SrMetaInvariant, ssd_strip_size),
                92,
            ),
            ("sizeof(struct sr_metadata)", size_of::<SrMetadata>(), 168),
            ("alignof(struct sr_metadata)", align_of::<SrMetadata>(), 1),
            ("ssd_checksum", offset_of!(SrMetadata, ssd_checksum), 96),
            ("ssd_devname", offset_of!(SrMetadata, ssd_devname), 112),
            (
                "ssd_meta_flags",
                offset_of!(SrMetadata, ssd_meta_flags),
                144,
            ),
            (
                "ssd_data_blkno",
                offset_of!(SrMetadata, ssd_data_blkno),
                148,
            ),
            ("ssd_ondisk", offset_of!(SrMetadata, ssd_ondisk), 152),
            ("ssd_rebuild", offset_of!(SrMetadata, ssd_rebuild), 160),
            (
                "sizeof(struct sr_meta_chunk_invariant)",
                size_of::<SrMetaChunkInvariant>(),
                72,
            ),
            ("scm_size", offset_of!(SrMetaChunkInvariant, scm_size), 40),
            ("scm_uuid", offset_of!(SrMetaChunkInvariant, scm_uuid), 56),
            ("sizeof(struct sr_meta_chunk)", size_of::<SrMetaChunk>(), 92),
            (
                "alignof(struct sr_meta_chunk)",
                align_of::<SrMetaChunk>(),
                1,
            ),
            ("scm_checksum", offset_of!(SrMetaChunk, scm_checksum), 72),
            ("scm_status", offset_of!(SrMetaChunk, scm_status), 88),
            (
                "sizeof(struct sr_meta_opt_hdr)",
                size_of::<SrMetaOptHdr>(),
                24,
            ),
            (
                "alignof(struct sr_meta_opt_hdr)",
                align_of::<SrMetaOptHdr>(),
                1,
            ),
            (
                "sizeof(struct sr_meta_crypto)",
                size_of::<SrMetaCrypto>(),
                2480,
            ),
            ("scm_reserved", offset_of!(SrMetaCrypto, scm_reserved), 40),
            ("scm_key", offset_of!(SrMetaCrypto, scm_key), 104),
            ("scm_kdfhint", offset_of!(SrMetaCrypto, scm_kdfhint), 2152),
            (
                "scm_check_alg",
                offset_of!(SrMetaCrypto, scm_check_alg),
                2408,
            ),
            ("_scm_chk", offset_of!(SrMetaCrypto, _scm_chk), 2416),
            ("sizeof(struct sr_meta_boot)", size_of::<SrMetaBoot>(), 168),
            ("sbm_root_duid", offset_of!(SrMetaBoot, sbm_root_duid), 32),
            ("sbm_boot_duid", offset_of!(SrMetaBoot, sbm_boot_duid), 40),
            (
                "sizeof(struct sr_meta_keydisk)",
                size_of::<SrMetaKeydisk>(),
                56,
            ),
            (
                "sizeof(struct sr_crypto_chk_hmac_sha1)",
                size_of::<SrCryptoChkHmacSha1>(),
                20,
            ),
            (
                "sizeof(struct sr_crypto_genkdf)",
                size_of::<SrCryptoGenkdf>(),
                8,
            ),
            (
                "sizeof(struct sr_crypto_pbkdf)",
                size_of::<SrCryptoPbkdf>(),
                140,
            ),
            (
                "sizeof(struct sr_crypto_kdfinfo)",
                size_of::<SrCryptoKdfinfo>(),
                180,
            ),
            (
                "alignof(struct sr_crypto_kdfinfo)",
                align_of::<SrCryptoKdfinfo>(),
                4,
            ),
            ("maskkey", offset_of!(SrCryptoKdfinfo, maskkey), 8),
            ("_kdfhint", offset_of!(SrCryptoKdfinfo, _kdfhint), 40),
            (
                "sizeof(struct sr_crypto_kdfpair)",
                size_of::<SrCryptoKdfpair>(),
                32,
            ),
            ("kdfsize1", offset_of!(SrCryptoKdfpair, kdfsize1), 8),
            ("kdfinfo2", offset_of!(SrCryptoKdfpair, kdfinfo2), 16),
            ("kdfsize2", offset_of!(SrCryptoKdfpair, kdfsize2), 24),
            (
                "SR_OLD_META_OPT_SIZE",
                SR_OLD_META_OPT_SIZE,
                size_of::<SrMetaCrypto>(),
            ),
            ("SR_OLD_META_OPT_MD5", SR_OLD_META_OPT_MD5, 2464),
        ];
        for &(what, ours, c) in table {
            assert_eq!(ours, c, "{what}");
        }
    }

    #[test]
    fn offsets_and_sizes_follow_the_c_arithmetic() {
        assert_eq!(SR_BOOT_OFFSET, 80);
        assert_eq!(SR_BOOT_BLOCKS_OFFSET, 400);
        assert_eq!(SR_BOOT_SIZE, 448);
        assert_eq!(SR_HEADER_SIZE, 512);
        assert_eq!(SR_DATA_OFFSET, 528);
        assert_eq!(SR_META_V3_DATA_OFFSET, 80);
        assert_eq!(SR_CRYPTO_KEYBYTES, 64);
        assert_eq!(SR_CRYPTO_MAXSIZE, 1u64 << 35);
        // `ssd_magic` reads "marcCRAM" in the machine's (little-endian) byte order.
        assert_eq!(&SR_MAGIC.to_le_bytes(), b"marcCRAM");
    }

    #[test]
    fn union_members_alias() {
        let mut k = SrCryptoKdfinfo {
            len: 0,
            flags: 0,
            maskkey: [0; SR_CRYPTO_MAXKEYBYTES],
            _kdfhint: SrCryptoPbkdf {
                generic: SrCryptoGenkdf::default(),
                rounds: 0,
                salt: [0; 128],
            },
        };
        k._kdfhint.generic.r#type = SR_CRYPTOKDFT_BCRYPT_PBKDF;
        assert_eq!(k.genkdf().r#type, SR_CRYPTOKDFT_BCRYPT_PBKDF);
        assert_eq!(k.pbkdf().generic.r#type, SR_CRYPTOKDFT_BCRYPT_PBKDF);

        let mut chk = [0u8; SR_CRYPTO_CHECKBYTES];
        chk[19] = 0xaa;
        chk[20] = 0xbb;
        let mut c = SrMetaCrypto {
            scm_hdr: SrMetaOptHdr {
                som_type: SR_OPT_CRYPTO,
                som_length: 2480,
                som_checksum: [0; MD5_DIGEST_LENGTH],
            },
            scm_alg: 0,
            scm_flags: 0,
            scm_mask_alg: 0,
            scm_pad1: 0,
            scm_reserved: [0; 64],
            scm_key: [[0; SR_CRYPTO_KEYBYTES]; SR_CRYPTO_MAXKEYS],
            scm_kdfhint: [0; SR_CRYPTO_KDFHINTBYTES],
            scm_check_alg: 0,
            scm_pad2: 0,
            _scm_chk: chk,
        };
        assert_eq!(c.chk_hmac_sha1().sch_mac[19], 0xaa);
        let mac = SrCryptoChkHmacSha1 { sch_mac: [7; 20] };
        c.set_chk_hmac_sha1(&mac);
        assert_eq!(c.chk_hmac_sha1().sch_mac, mac.sch_mac);
        // The union's bytes past the HMAC's 20 are left alone.
        let rest = c._scm_chk;
        assert_eq!(rest[20], 0xbb);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/softraidvar.h");
        let _ = crate::reftest::assert_defines!(defs;
            SR_META_VERSION, SR_META_SIZE, SR_META_OFFSET, SR_BOOT_OFFSET, SR_BOOT_LOADER_SIZE,
            SR_BOOT_LOADER_OFFSET, SR_BOOT_BLOCKS_SIZE, SR_BOOT_BLOCKS_OFFSET, SR_BOOT_SIZE,
            SR_CRYPTO_MAXKEYBYTES, SR_CRYPTO_MAXKEYS, SR_CRYPTO_KEYBITS, SR_CRYPTO_KDFHINTBYTES,
            SR_CRYPTO_CHECKBYTES, SR_CRYPTO_KEY_BLKSHIFT,
            SR_CRYPTOKDFT_INVALID, SR_CRYPTOKDFT_PKCS5_PBKDF2, SR_CRYPTOKDFT_KEYDISK,
            SR_CRYPTOKDFT_BCRYPT_PBKDF, SR_CRYPTOKDF_INVALID, SR_CRYPTOKDF_KEY, SR_CRYPTOKDF_HINT,
            SR_IOCTL_GET_KDFHINT, SR_IOCTL_CHANGE_PASSPHRASE,
            SR_META_V3_SIZE, SR_META_V3_OFFSET, SR_META_V3_DATA_OFFSET,
            SR_META_F_NATIVE, SR_META_F_INVALID, SR_HEADER_SIZE, SR_DATA_OFFSET,
            SR_HOTSPARE_LEVEL, SR_HOTSPARE_VOLID, SR_KEYDISK_LEVEL, SR_KEYDISK_VOLID,
            SR_UUID_MAX, SR_MAGIC, SR_META_DIRTY, SR_OPT_INVALID, SR_OPT_CRYPTO, SR_OPT_BOOT,
            SR_OPT_KEYDISK, SR_CRYPTOA_AES_XTS_128, SR_CRYPTOA_AES_XTS_256, SR_CRYPTOF_INVALID,
            SR_CRYPTOF_KEY, SR_CRYPTOF_KDFHINT, SR_CRYPTOM_AES_ECB_256, SR_CRYPTOC_HMAC_SHA1,
            SR_MAX_BOOT_DISKS, SR_OLD_META_OPT_SIZE, SR_OLD_META_OPT_OFFSET,
        );
    }
}
/* </TESTS> */
