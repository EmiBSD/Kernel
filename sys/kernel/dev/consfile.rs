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
//! The console as an open file: a stand-in, not OpenBSD code, until `/dev/console` exists.
//!
//! In OpenBSD the first process gets its descriptors 0, 1 and 2 from `init(8)`, which opens
//! `/dev/console` (`setctty`, `login_tty`): a vnode of the console character device, whose
//! `cdevsw` entry (`cnopen`, `cnread`, `cnwrite`, `cnioctl` in `dev/cons.c`) forwards to the
//! tty of the console driver. A process 1 that does not open it (the smokes' own `init`)
//! still needs the three, so `start_init` calls [`consfile_attach`] first: one `struct file`
//! of type [`DTYPE_CONSFILE`] installed at descriptors 0, 1 and 2 of process 1 through the
//! real descriptor table (`falloc`, `fdinsert`, `fdalloc`), whose operations are what
//! `vn_read`, `vn_write`, `vn_ioctl` and `vn_close` would do for that vnode: they call the
//! console device's entry points (`cnopen`, `cnread`, `cnwrite`, `cnioctl`, `cnclose`), so
//! the console's line discipline applies (echo, erase and kill, `^C` to the foreground
//! process group, `ONLCR`) and the descriptors are a tty (`TIOCGETA`, `TIOCSCTTY`).
//!
//! What the stand-in does, compared with a `/dev/console` vnode:
//! - read/write: `cnread`/`cnwrite` with `IO_NDELAY` when the file is non-blocking, as
//!   `vn_read`/`vn_write` pass it; no offset (a character device has none).
//! - ioctl: `FIONBIO` and `FIOASYNC` are `vn_ioctl`'s for any file; the rest goes to
//!   `cnioctl`. `TIOCSCTTY` makes the console the controlling terminal as `ttioctl` does,
//!   but no vnode is recorded in the session (`s_ttyvp`), so `/dev/tty` cannot reach it.
//! - stat: a character device, mode `0600`, `st_rdev` the console's device number.
//! - close: `cnclose` on the last reference.
//! - kqueue: `cnkqfilter`, the console tty's `ttkqfilter`.
//! - seek: `ESPIPE`.
//!
//! When the console device cannot be opened (no console attached as a tty), the stand-in
//! falls back to the polled console it was before the tty layer: writes go to `cnputc`, a
//! read is a line from `cngetc` with echo, and the termios ioctls answer `ENOTTY`.
//!
//! Each operation runs under the kernel lock, as the `vn_*` operations of a `/dev/console`
//! vnode do (M11e: read(2) and write(2) are `SY_NOLOCK`; without it two processes writing
//! to the console interleave their characters).
//!
//! It goes away when every `init` opens `/dev/console`.

use core::sync::atomic::{AtomicBool, Ordering};

use hal::sync::klock::{kernel_lock, kernel_unlock};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Dev, makedev};
use sysdefs::file::fcntl::{FNONBLOCK, FREAD, FWRITE};
use sysdefs::file::filio::{FIOASYNC, FIONBIO};
use sysdefs::file::stat::{S_IFCHR, S_IRUSR, S_IWUSR, Stat};

use super::cons::{
    CONSMAJOR, cn_tab, cnclose, cngetc, cnioctl, cnkqfilter, cnopen, cnpollc, cnputc, cnread,
    cnwrite,
};
use crate::file::descrip::{falloc, fdalloc, fdexpand, fdinsert, fdplock};
use crate::file::event::Knote;
use crate::file::uio::{Uio, uiomove, ureadc};
use crate::file::{File, FileGlue, FileOps};
use crate::fs::bio::NODEV;
use crate::fs::vnode::IO_NDELAY;
use crate::proc::{ProcGlue, Thread};

/// The descriptor type of the console stand-in: outside OpenBSD's `DTYPE_*` range, so no
/// code that switches on a real type mistakes it for one.
pub const DTYPE_CONSFILE: i32 = 127;

/// How much a polled write moves from user space at a time.
const CONSFILE_CHUNK: usize = 256;

/// `/dev/console`'s device number (`makedev(CONSMAJOR, 0)`).
const CONSDEV: Dev = makedev(CONSMAJOR, 0);

/// Whether `cnopen` succeeded: the stand-in goes through the console's tty.
static CONSFILE_TTY: AtomicBool = AtomicBool::new(false);

/// The stand-in's operations: a byte of its own, so that the table's address is no other's.
pub struct ConsFileOps {
    _id: u8,
}

/// The stand-in's `f_ops`.
pub static CONSFILEOPS: ConsFileOps = ConsFileOps { _id: 5 };

impl<F: FileGlue> FileOps<F> for ConsFileOps {
    /// Reads from the console's tty; without one, a polled line with echo.
    fn read(&self, fp: &File<F>, uio: &mut Uio<'_, F::Proc>, _fflags: i32) -> Result<(), Errno> {
        vn_locked(|| {
            if CONSFILE_TTY.load(Ordering::Relaxed) {
                cnread(CONSDEV, uio, ioflag(fp))
            } else {
                polled_read(uio)
            }
        })
    }

    /// Writes to the console's tty; without one, every byte to `cnputc`.
    fn write(&self, fp: &File<F>, uio: &mut Uio<'_, F::Proc>, _fflags: i32) -> Result<(), Errno> {
        vn_locked(|| {
            if CONSFILE_TTY.load(Ordering::Relaxed) {
                cnwrite(CONSDEV, uio, ioflag(fp))
            } else {
                polled_write(uio)
            }
        })
    }

    /// `FIONBIO` and `FIOASYNC` are the file's; the rest is the console device's.
    fn ioctl(
        &self,
        fp: &File<F>,
        com: u64,
        data: &mut [u8],
        p: &Thread<F::Proc>,
    ) -> Result<(), Errno> {
        match com {
            FIONBIO | FIOASYNC => Ok(()),
            _ if CONSFILE_TTY.load(Ordering::Relaxed) => {
                vn_locked(|| cnioctl(CONSDEV, com, data, fp.flag(), p))
            }
            _ => Err(Errno::ENOTTY),
        }
    }

    /// The console device's kqueue filter.
    fn kqfilter(&self, _fp: &File<F>, kn: &Knote<F::Proc>) -> Result<(), Errno> {
        vn_locked(|| cnkqfilter(CONSDEV, kn))
    }

    /// A character device owned by root, mode 0600.
    fn stat(&self, _fp: &File<F>, st: &mut Stat, _p: &Thread<F::Proc>) -> Result<(), Errno> {
        *st = Stat {
            st_mode: S_IFCHR | S_IRUSR | S_IWUSR,
            st_rdev: cn_tab().map_or(0, |cp| cp.cn_dev.get()),
            st_nlink: 1,
            ..Stat::default()
        };
        Ok(())
    }

    /// The last reference closes the console device.
    fn close(&self, fp: &File<F>, p: Option<&Thread<F::Proc>>) -> Result<(), Errno> {
        if CONSFILE_TTY.swap(false, Ordering::Relaxed) {
            return vn_locked(|| cnclose(CONSDEV, fp.flag(), S_IFCHR as i32, p));
        }
        Ok(())
    }
}

/// `IO_NDELAY` for a non-blocking file, as `vn_read`/`vn_write` compute it.
fn ioflag<F: FileGlue>(fp: &File<F>) -> i32 {
    if fp.flag() & FNONBLOCK != 0 {
        IO_NDELAY
    } else {
        0
    }
}

/// Runs `f` under the kernel lock, as the `vn_*` file operations the stand-in replaces run
/// the vnode's (`vn_read`, `vn_write`, `vn_ioctl`, `vn_kqfilter`, `vn_closefile`).
fn vn_locked<T>(f: impl FnOnce() -> T) -> T {
    kernel_lock();
    let r = f();
    kernel_unlock();
    r
}

/// A line of the polled console, echoed; end of file without a console.
fn polled_read<G: ProcGlue>(uio: &mut Uio<'_, G>) -> Result<(), Errno> {
    if cn_tab().is_none() {
        return Ok(());
    }
    cnpollc(true);
    let mut error = Ok(());
    while uio.uio_resid > 0 {
        let mut c = cngetc();
        if c == i32::from(b'\r') {
            c = i32::from(b'\n');
        }
        cnputc(c);
        error = ureadc(c as u8, uio);
        if error.is_err() || c == i32::from(b'\n') {
            break;
        }
    }
    cnpollc(false);
    error
}

/// Every byte to the polled console.
fn polled_write<G: ProcGlue>(uio: &mut Uio<'_, G>) -> Result<(), Errno> {
    let mut chunk = [0u8; CONSFILE_CHUNK];
    while uio.uio_resid > 0 {
        let n = uio.uio_resid.min(CONSFILE_CHUNK);
        uiomove(&mut chunk[..n], uio)?;
        for &c in &chunk[..n] {
            cnputc(i32::from(c));
        }
    }
    Ok(())
}

/// Installs the console stand-in at descriptors 0, 1 and 2 of `p`'s (empty) table: one file
/// open for reading and writing, as `init(8)`'s `open(_PATH_CONSOLE, O_RDWR)` and
/// `login_tty`'s `dup2`s would leave it, with the console device opened (`cnopen`).
///
/// # Errors
///
/// `falloc`'s and `fdalloc`'s; the descriptors made before the one that failed stay.
pub fn consfile_attach<G: ProcGlue>(p: &Thread<G>) -> Result<(), Errno>
where
    <G::FileGlue as FileGlue>::Data: Default,
{
    let opened = cnopen(CONSDEV, FREAD | FWRITE, S_IFCHR as i32, p).is_ok()
        && cn_tab().is_some_and(|cp| cp.cn_dev.get() != NODEV);
    CONSFILE_TTY.store(opened, Ordering::Relaxed);

    let mut g = fdplock(p.fd());
    let (fp, fd) = falloc(p, &mut g)?;
    fp.f_flag.store((FREAD | FWRITE) as u32, Ordering::SeqCst);
    fp.install(DTYPE_CONSFILE, &CONSFILEOPS, Default::default());
    fdinsert(&mut g, fd, 0, &fp);

    let mut error = Ok(());
    for want in fd + 1..=2 {
        let new = loop {
            match fdalloc(p, &mut g, want) {
                Err(Errno::ENOSPC) => {
                    if let Err(e) = fdexpand(p, &mut g) {
                        break Err(e);
                    }
                }
                r => break r,
            }
        };
        match new {
            Ok(new) => fdinsert(&mut g, new, 0, &fp),
            Err(e) => {
                error = Err(e);
                break;
            }
        }
    }
    drop(g);

    let _ = fp.frele(Some(p));
    error
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The three descriptors on one file, and the operations with no console, with the polled
    // console (one that is no tty: `cnopen` answers `ENXIO`) and through the console's device
    // (the switch's double). Every test holds `cons_test_lock`, which also serialises
    // CONSFILE_TTY and the user bytes at [`AT`].

    use core::cell::RefCell;
    use std::boxed::Box;
    use std::sync::Mutex;
    use std::thread_local;
    use std::vec::Vec;

    use hal::sync::klock::depth;
    use hal::user::UserPtr;

    use super::super::cons::{
        CN_LOWPRI, ConsDev, ConsReg, cn_entry, cn_register, cn_select, cons_test_lock,
    };
    use super::*;
    use crate::file::descrip::{fd_getfile, fdrelease};
    use crate::file::event::tests::{Kg, setup};
    use crate::file::uio::{Iovec, UioRw, UioSeg};
    use crate::testutil::{USER_BASE, user_bytes};

    type Kf = <Kg as ProcGlue>::FileGlue;

    /// The user bytes of these tests.
    const AT: usize = USER_BASE + 0x3_fc00;

    /// The console's device in these tests: major 201, which no other test's has.
    const DEV: Dev = makedev(201, 1);

    thread_local! {
        /// What is typed at the polled console, and what was printed at it.
        static TYPED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        static PRINTED: RefCell<Vec<i32>> = const { RefCell::new(Vec::new()) };
    }

    struct Polled;

    impl ConsDev for Polled {
        fn getc(&self, _dev: Dev) -> i32 {
            TYPED.with(|t| i32::from(t.borrow_mut().remove(0)))
        }
        fn putc(&self, _dev: Dev, c: i32) {
            PRINTED.with(|p| p.borrow_mut().push(c));
        }
    }

    static POLLED: Polled = Polled;
    static POLLED_CN: ConsReg = ConsReg::new();

    /// Selects the console of these tests on the device `dev`.
    fn select(dev: Dev) {
        let id = cn_register(&POLLED_CN, &POLLED, CN_LOWPRI);
        cn_select(id);
        cn_entry(id).cn_dev.set(dev);
    }

    fn printed() -> Vec<u8> {
        PRINTED.with(|p| p.borrow_mut().drain(..).map(|c| c as u8).collect())
    }

    /// A call the console's device saw: what, its device, the `ioflag`, the kernel lock held.
    type Call = (&'static str, Dev, i32, bool);

    /// The device switch's double, every character row of it.
    struct Row {
        seen: Mutex<Vec<Call>>,
    }

    impl Row {
        fn saw(&self, what: &'static str, dev: Dev, flag: i32) {
            self.seen
                .lock()
                .unwrap()
                .push((what, dev, flag, depth() > 1));
        }
        fn take(&self) -> Vec<Call> {
            core::mem::take(&mut *self.seen.lock().unwrap())
        }
    }

    impl crate::dev::conf::CharDevice<Kg> for Row {
        fn open(&self, dev: Dev, flag: i32, _: i32, _: &Thread<Kg>) -> Result<(), Errno> {
            self.saw("open", dev, flag);
            Ok(())
        }
        fn close(&self, dev: Dev, flag: i32, _: i32, _: Option<&Thread<Kg>>) -> Result<(), Errno> {
            self.saw("close", dev, flag);
            Ok(())
        }
        fn read(&self, dev: Dev, _: &mut Uio<'_, Kg>, flag: i32) -> Result<(), Errno> {
            self.saw("read", dev, flag);
            Ok(())
        }
        fn write(&self, dev: Dev, _: &mut Uio<'_, Kg>, flag: i32) -> Result<(), Errno> {
            self.saw("write", dev, flag);
            Ok(())
        }
        fn ioctl(
            &self,
            dev: Dev,
            _: u64,
            _: &mut [u8],
            flag: i32,
            _: &Thread<Kg>,
        ) -> Result<(), Errno> {
            self.saw("ioctl", dev, flag);
            Ok(())
        }
        fn kqfilter(&self, _: Dev, _: &Knote<Kg>) -> Result<(), Errno> {
            Err(Errno::EOPNOTSUPP)
        }
    }

    impl crate::fs::spec::Devsw<Kg> for Row {
        fn nchrdev(&self) -> u32 {
            256
        }
        fn nblkdev(&self) -> u32 {
            0
        }
        fn cdev(&self, _maj: u32) -> &dyn crate::dev::conf::CharDevice<Kg> {
            self
        }
        fn bdev(&self, _maj: u32) -> &dyn crate::dev::conf::BlockDevice<Kg> {
            &crate::dev::conf::NotDef
        }
        fn chrtoblk(&self, _dev: Dev) -> Dev {
            NODEV
        }
        fn iskmemdev(&self, _dev: Dev) -> bool {
            false
        }
        fn iszerodev(&self, _dev: Dev) -> bool {
            false
        }
        fn getnulldev(&self) -> Dev {
            NODEV
        }
    }

    /// `f` with a uio of `len` user bytes at [`AT`]; what was left of it.
    fn with_uio(
        rw: UioRw,
        len: usize,
        f: impl FnOnce(&mut Uio<'_, Kg>) -> Result<(), Errno>,
    ) -> (Result<(), Errno>, usize) {
        let mut iov = [Iovec::default()];
        iov[0].iov_base = core::ptr::without_provenance_mut(AT);
        iov[0].iov_len = len;
        let mut uio = Uio {
            uio_iov: &mut iov,
            uio_offset: 0,
            uio_resid: len,
            uio_segflg: UioSeg::UIO_USERSPACE,
            uio_rw: rw,
            uio_procp: None,
        };
        let r = f(&mut uio);
        (r, uio.uio_resid)
    }

    /// Closes the three descriptors: the file's last reference goes with them.
    fn close_all(p: &Thread<Kg>) {
        for fd in 0..3 {
            assert_eq!(fdrelease(p, fdplock(p.fd()), fd), Ok(()));
        }
    }

    /// With no console: descriptors 0, 1 and 2 are one file of the stand-in's type and
    /// operations, open for reading and writing; a read is the end of the file, an ioctl but
    /// the file's own two `ENOTTY`, a seek `ESPIPE`.
    #[test]
    fn three_descriptors_share_one_file() {
        let _t = cons_test_lock();
        let p = setup(7411);
        assert_eq!(consfile_attach::<Kg>(p), Ok(()));
        let fp = fd_getfile::<Kf>(p.fd(), 0).unwrap();
        for fd in 1..3 {
            assert_eq!(fd_getfile::<Kf>(p.fd(), fd).unwrap().addr(), fp.addr());
        }
        assert!(fd_getfile::<Kf>(p.fd(), 3).is_none());
        // The three slots and this test's.
        assert_eq!(fp.count(), 4);
        assert_eq!(fp.f_type(), DTYPE_CONSFILE);
        assert!(fp.has_ops::<ConsFileOps>());
        assert_eq!(fp.flag() & (FREAD | FWRITE), FREAD | FWRITE);

        let ops = fp.ops();
        let (r, resid) = with_uio(UioRw::UIO_READ, 8, |uio| ops.read(&fp, uio, 0));
        assert_eq!((r, resid), (Ok(()), 8));
        assert_eq!(ops.ioctl(&fp, FIONBIO, &mut [0; 4], p), Ok(()));
        assert_eq!(ops.ioctl(&fp, FIOASYNC, &mut [0; 4], p), Ok(()));
        assert_eq!(ops.ioctl(&fp, 0, &mut [], p), Err(Errno::ENOTTY));
        assert_eq!(ops.seek(&fp, &mut 0, 0, p), Err(Errno::ESPIPE));
        let mut st = Stat::default();
        assert_eq!(ops.stat(&fp, &mut st, p), Ok(()));
        assert_eq!(st.st_mode, S_IFCHR | 0o600);
        assert_eq!((st.st_nlink, st.st_rdev), (1, 0));

        close_all(p);
        assert_eq!(fp.count(), 1);
        assert_eq!(fp.frele(Some(p)), Ok(()));
    }

    /// A console that is no tty (`cnopen`'s `ENXIO`): a write goes to `cnputc` whole, past
    /// one chunk; a read is one echoed line, its `\r` a `\n`.
    #[test]
    fn a_console_that_is_no_tty_is_polled() {
        let _t = cons_test_lock();
        select(NODEV);
        let p = setup(7412);
        assert_eq!(consfile_attach::<Kg>(p), Ok(()));
        let fp = fd_getfile::<Kf>(p.fd(), 1).unwrap();
        let ops = fp.ops();
        printed();

        let long: Vec<u8> = (0..CONSFILE_CHUNK + 10)
            .map(|i| b'a' + (i % 26) as u8)
            .collect();
        UserPtr::<u8>::new(AT).copyout_slice(&long).unwrap();
        let (r, resid) = with_uio(UioRw::UIO_WRITE, long.len(), |uio| ops.write(&fp, uio, 0));
        assert_eq!((r, resid), (Ok(()), 0));
        assert_eq!(printed(), long);

        TYPED.with(|t| *t.borrow_mut() = b"ls\rmore".to_vec());
        let (r, resid) = with_uio(UioRw::UIO_READ, 16, |uio| ops.read(&fp, uio, 0));
        assert_eq!((r, resid), (Ok(()), 13));
        assert_eq!(user_bytes(AT, 3).unwrap(), b"ls\n");
        // The echo: `cnputc` follows the newline with a carriage return.
        assert_eq!(printed(), b"ls\n\r");
        assert_eq!(ops.ioctl(&fp, 0, &mut [], p), Err(Errno::ENOTTY));

        assert_eq!(fp.frele(Some(p)), Ok(()));
        close_all(p);
    }

    /// A console that is a tty: the attach opens the console's device, the operations reach it
    /// under the kernel lock (`IO_NDELAY` for a non-blocking file), and the last descriptor's
    /// close closes it, once.
    #[test]
    fn a_console_that_is_a_tty_goes_through_its_device() {
        let _t = cons_test_lock();
        select(DEV);
        let p = setup(7413);
        crate::fs::init::vfsinit::<Kg>(&[], 64);
        let row: &'static Row = Box::leak(Box::new(Row {
            seen: Mutex::new(Vec::new()),
        }));
        assert!(crate::fs::spec::register_devsw::<Kg>(row));
        assert_eq!(consfile_attach::<Kg>(p), Ok(()));
        let opened = row.take();
        assert_eq!(opened.len(), 1);
        assert_eq!(
            (opened[0].0, opened[0].1, opened[0].2),
            ("open", DEV, FREAD | FWRITE)
        );

        let fp = fd_getfile::<Kf>(p.fd(), 2).unwrap();
        let ops = fp.ops();
        let _ = with_uio(UioRw::UIO_READ, 1, |uio| ops.read(&fp, uio, 0));
        fp.f_flag.fetch_or(FNONBLOCK as u32, Ordering::SeqCst);
        let _ = with_uio(UioRw::UIO_WRITE, 1, |uio| ops.write(&fp, uio, 0));
        assert_eq!(ops.ioctl(&fp, FIONBIO, &mut [0; 4], p), Ok(()));
        assert_eq!(ops.ioctl(&fp, 0, &mut [], p), Ok(()));
        let flag = fp.flag();
        assert_eq!(
            row.take(),
            [
                ("read", DEV, 0, true),
                ("write", DEV, IO_NDELAY, true),
                ("ioctl", DEV, flag, true),
            ]
        );
        let mut st = Stat::default();
        assert_eq!(ops.stat(&fp, &mut st, p), Ok(()));
        assert_eq!(st.st_rdev, DEV);

        assert_eq!(fp.frele(Some(p)), Ok(()));
        for fd in 0..2 {
            assert_eq!(fdrelease(p, fdplock(p.fd()), fd), Ok(()));
        }
        assert_eq!(row.take(), []);
        assert_eq!(fdrelease(p, fdplock(p.fd()), 2), Ok(()));
        assert_eq!(row.take(), [("close", DEV, flag, true)]);
        assert!(!CONSFILE_TTY.load(Ordering::Relaxed));
    }
}
/* </TESTS> */
