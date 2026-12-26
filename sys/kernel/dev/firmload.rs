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
 * Copyright (c) 2004 Theo de Raadt <deraadt@openbsd.org>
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
//! `dev/firmload.c` in the kernel: `loadfirmware(9)`, which reads a firmware file for a
//! driver from `/etc/firmware`.
//!
//! Upstream: sys/dev/firmload.c @ 3ce1f3f79392
//! LZ: sys/dev/firmload.rs@e8249449d905
//!
//! The file is looked up as the kernel (`KERNELPATH`, `NOFOLLOW`, `PLEDGE_RPATH`) from the
//! root, must be a regular file of at least one byte and at most [`FIRMWARE_MAX`], and is read
//! whole into an `M_DEVBUF` block the caller owns. Without a root vnode in use the call fails
//! with `EIO`, which is what a driver that attaches before the root is mounted sees (fxp(4)'s
//! `fxp_init` runs later, when the interface is configured). Its one caller in the tree,
//! fxp(4), is amd64's and `bsd`'s (frozen until N10, decision 44).
//!
//! ## Deviations
//! - `RAMDISK_HOOKS` (bsd.rd's `option`; the retry under `/mnt/etc/firmware` for a ramdisk
//!   that has mounted the disk being installed) is not configured in this kernel, as
//!   everywhere else (`vga_pci`): the `#ifdef RAMDISK_HOOKS` block is not compiled (LZ's).
//! - With no current process (none on a CPU's idle loop, and in the host tests) the call
//!   fails with `EIO`; the C takes `curproc` unchecked and hands it to `NDINIT` and
//!   `VOP_GETATTR`, which would follow a null pointer there (LZ's). On a running kernel a
//!   driver's `loadfirmware` is called from a process, so no driver sees the difference.
//!
//! ## Redesign
//! - `loadfirmware(name, &buf, &buflen)`'s two out-parameters and errno (LZ: a
//!   `Result<(NonNull<u8>, usize), Errno>` the caller frees with `free(9)`) -> the block
//!   itself, `Result<MArray<u8>, Errno>`: it is freed when dropped, with its length. The
//!   block is zero-filled before the read (an `MArray` initialises its elements; `hal` has no
//!   uninitialised byte block), one pass over at most `FIRMWARE_MAX` bytes the C does not
//!   make, once per firmware load (a driver's init, never a hot path; N12's list).
//! - Generic over the process glue for `curproc`, `rootvp` and the vnode calls; the path is an
//!   `M_TEMP` block of `MAXPATHLEN` bytes, as the C's (LZ: one `unsafe` to view it).

use hal::mem::malloc::{M_NOWAIT, MArray};
use sysdefs::base::errno::Errno;
use sysdefs::base::malloc::M_TEMP;
use sysdefs::base::param::MAXPATHLEN;
use sysdefs::file::uio::Iovec;
use sysdefs::proc::pledge::PLEDGE_RPATH;

use crate::dev::device::{FIRMWARE_MAX, M_DEVBUF};
use crate::file::uio::Uio;
use crate::fs::init::rootvp;
use crate::fs::lookup::{namei, ndinit};
use crate::fs::namei::{KERNELPATH, LOCKLEAF, LOOKUP, NOFOLLOW, NiDirp};
use crate::fs::subr::{vcount, vput};
use crate::fs::vnode::{VREG, Vattr, Vnode, Vtype};
use crate::fs::vops::{Cred, vop_getattr, vop_read};
use crate::proc::{ProcGlue, Thread};

/// The directory firmware files live in.
const FIRMWARE_DIR: &[u8] = b"/etc/firmware/";

/// `loadfirmware(name, &buf, &buflen)`: reads `/etc/firmware/<name>` whole into an
/// `M_DEVBUF` block.
///
/// # Errors
///
/// `EIO` before the root is mounted (or with no current process), `ENOMEM`,
/// `ENAMETOOLONG`, `namei`'s and the vnode operations' errors, `EINVAL` for a file that is
/// not regular or is empty, `E2BIG` for one over [`FIRMWARE_MAX`].
pub fn loadfirmware<G: ProcGlue>(name: &[u8]) -> Result<MArray<u8>, Errno> {
    if rootvp::<G>().is_none_or(|rv| vcount(rv) == 0) {
        return Err(Errno::EIO);
    }

    G::with_curproc(|p| match p {
        Some(p) => loadfirmware_at(p, FIRMWARE_DIR, name),
        None => Err(Errno::EIO),
    })
}

/// [`loadfirmware`] for the thread `p` of the file `name` in the directory `dir` (its path
/// with the trailing slash): the path, the lookup, the checks and the read.
fn loadfirmware_at<G: ProcGlue>(
    p: &Thread<G>,
    dir: &[u8],
    name: &[u8],
) -> Result<MArray<u8>, Errno> {
    let Some(mut path) = MArray::new(M_TEMP, M_NOWAIT, MAXPATHLEN, |_| 0u8) else {
        return Err(Errno::ENOMEM);
    };
    let len = firmware_path(&mut path, dir, name)?;

    let mut nid = ndinit(
        LOOKUP,
        NOFOLLOW | LOCKLEAF | KERNELPATH,
        NiDirp::Sys(&path[..len]),
        p,
    );
    nid.ni_pledge = PLEDGE_RPATH;
    namei(&mut nid)?;
    let Some(vp) = nid.ni_vp else {
        return Err(Errno::ENOENT);
    };
    let read = loadfirmware_read(p, vp);
    vput(vp);
    read
}

/// `snprintf(path, MAXPATHLEN, "%s%s", dir, name)`: the path's length, or `ENAMETOOLONG`
/// when it does not fit with its NUL. `name` ends at its first NUL, as a C string.
fn firmware_path(path: &mut [u8], dir: &[u8], name: &[u8]) -> Result<usize, Errno> {
    let name = name.split(|&c| c == 0).next().unwrap_or_default();
    let len = dir.len() + name.len();
    if len >= path.len() {
        return Err(Errno::ENAMETOOLONG);
    }
    path[..dir.len()].copy_from_slice(dir);
    path[dir.len()..len].copy_from_slice(name);
    path[len] = 0;
    Ok(len)
}

/// The size to read of a file of type `vtype` and `va_size` bytes: `EINVAL` when it is not
/// regular or is empty, `E2BIG` over [`FIRMWARE_MAX`].
fn firmware_size(vtype: Vtype, va_size: u64) -> Result<usize, Errno> {
    if vtype != VREG || va_size == 0 {
        return Err(Errno::EINVAL);
    }
    match usize::try_from(va_size) {
        Ok(size) if size <= FIRMWARE_MAX => Ok(size),
        _ => Err(Errno::E2BIG),
    }
}

/// The checks and the read of the firmware file `vp` (locked): the block of its size.
fn loadfirmware_read<G: ProcGlue>(
    p: &Thread<G>,
    vp: &'static Vnode<G>,
) -> Result<MArray<u8>, Errno> {
    let mut va = Vattr::new();
    vop_getattr(vp, &mut va, Cred::real(p.ucred()), p)?;
    let size = firmware_size(vp.vtype(), va.va_size)?;
    let Some(mut buf) = MArray::new(M_DEVBUF, M_NOWAIT, size, |_| 0u8) else {
        return Err(Errno::ENOMEM);
    };

    let mut iov = [Iovec::new()];
    let mut uio = Uio::kernel_read(&mut iov, &mut buf, Some(p));
    vop_read(vp, &mut uio, 0, Cred::real(p.ucred()))?;
    Ok(buf)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The lookup and the read over the kernel's test file system (`fs::testfs`: a fixed tree
    // of regular files of 512 bytes of 'x' as far as its read goes, directories, a symbolic
    // link), from its root instead of `/etc/firmware/`; the path and the size checks
    // table-driven.

    use super::*;
    use crate::fs::init::set_rootvp;
    use crate::fs::subr::{bdevvp, vrele};
    use crate::fs::testfs::{self, TestGlue};
    use crate::fs::vnode::{VDIR, VLNK};
    use sysdefs::base::types::makedev;

    #[test]
    fn the_path_fits_with_its_nul_or_is_too_long() {
        let mut path = [0xffu8; 32];
        assert_eq!(
            firmware_path(&mut path, b"/etc/firmware/", b"fxp-d101a"),
            Ok(23)
        );
        assert_eq!(&path[..24], b"/etc/firmware/fxp-d101a\0");
        assert_eq!(
            firmware_path(&mut path, b"/etc/firmware/", b"ab\0cd"),
            Ok(16)
        );
        assert_eq!(&path[..17], b"/etc/firmware/ab\0");
        // 14 + 17 = 31 bytes and the NUL fit in 32; one more does not.
        assert_eq!(
            firmware_path(&mut path, b"/etc/firmware/", &[b'n'; 17]),
            Ok(31)
        );
        assert_eq!(
            firmware_path(&mut path, b"/etc/firmware/", &[b'n'; 18]),
            Err(Errno::ENAMETOOLONG)
        );
    }

    #[test]
    fn only_a_regular_file_of_one_byte_to_firmware_max_is_read() {
        for (vtype, size, want) in [
            (VREG, 0, Err(Errno::EINVAL)),
            (VREG, 1, Ok(1)),
            (VREG, FIRMWARE_MAX as u64, Ok(FIRMWARE_MAX)),
            (VREG, FIRMWARE_MAX as u64 + 1, Err(Errno::E2BIG)),
            (VREG, u64::MAX, Err(Errno::E2BIG)),
            (VDIR, 512, Err(Errno::EINVAL)),
            (VLNK, 512, Err(Errno::EINVAL)),
        ] {
            assert_eq!(firmware_size(vtype, size), want, "{vtype:?} {size}");
        }
    }

    #[test]
    fn a_file_is_read_whole_and_the_rest_refused() {
        let (_g, p) = testfs::test_thread();
        crate::testutil::set_copy_kernel(true);
        let buf = loadfirmware_at(p, b"/", b"f").unwrap();
        assert_eq!(buf.len(), 512);
        assert!(buf[..64].iter().all(|&c| c == b'x'));
        crate::testutil::set_copy_kernel(false);
        // A directory, a symbolic link (not followed) and a missing file.
        assert_eq!(loadfirmware_at(p, b"/", b"a").err(), Some(Errno::EINVAL));
        assert_eq!(loadfirmware_at(p, b"/", b"lnk").err(), Some(Errno::EINVAL));
        assert_eq!(loadfirmware_at(p, b"/", b"zz").err(), Some(Errno::ENOENT));
        // Nothing left locked or held.
        assert!(!testfs::any_locked());
        // No root device yet: EIO before any lookup. With one in use, the lookup of
        // `/etc/firmware/f`, which testfs's tree has not; released, EIO again.
        assert_eq!(loadfirmware::<TestGlue>(b"f").err(), Some(Errno::EIO));
        let rv = bdevvp::<TestGlue>(makedev(2, 24)).unwrap().unwrap();
        set_rootvp(Some(rv));
        assert_eq!(loadfirmware::<TestGlue>(b"f").err(), Some(Errno::ENOENT));
        vrele(rv);
        assert_eq!(loadfirmware::<TestGlue>(b"f").err(), Some(Errno::EIO));
        set_rootvp::<TestGlue>(None);
    }
}
/* </TESTS> */
