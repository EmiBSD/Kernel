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
//! What stops a printer of raw memory (`show mbuf`, `show socket`, `show route`), which reads an
//! address the operator typed through `hal::mem::peek::Peek`: a read that faults, or the
//! operator's `q`, after which the writer refuses. So a printer that writes a line at each step
//! of a list ends even if the list links to itself; one that does not bounds its walk
//! (`m_print_packet`'s count of a chain).

use core::fmt;

use hal::cpu::trap::Faulted;

/// Why a printer of raw memory stopped before its end.
#[derive(Debug)]
pub enum Stopped {
    /// A read faulted.
    Fault(Faulted),
    /// The writer refused: the operator has seen enough.
    Fmt,
}

impl From<Faulted> for Stopped {
    fn from(fault: Faulted) -> Self {
        Self::Fault(fault)
    }
}

impl From<fmt::Error> for Stopped {
    fn from(_: fmt::Error) -> Self {
        Self::Fmt
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use hal::mem::peek::Peek;

    use super::*;
    use crate::file::uio::{Uio, uiomove};
    use sysdefs::file::uio::Iovec;
    use sysdefs::file::uio::{UioRw::UIO_WRITE, UioSeg::UIO_SYSSPACE};

    crate::test_file_glue!(Pf, Pg);
    crate::test_proc_glue!(Pg, Pf);

    /// The word at `addr` of this process: read as `uiomove` reads a kernel buffer.
    fn word(addr: usize) -> Result<u64, Faulted> {
        let mut b = [0; 8];
        let mut iov = [Iovec {
            iov_base: core::ptr::with_exposed_provenance_mut(addr),
            iov_len: b.len(),
        }];
        let mut uio = Uio {
            uio_resid: b.len(),
            uio_iov: &mut iov,
            uio_offset: 0,
            uio_segflg: UIO_SYSSPACE,
            uio_rw: UIO_WRITE,
            uio_procp: None,
        };
        assert_eq!(uiomove::<Pg>(&mut b, &mut uio), Ok(()));
        Ok(u64::from_ne_bytes(b))
    }

    /// Runs `print` over this process's own memory, which is where a test's objects are.
    pub(crate) fn peek_host<R>(print: impl FnOnce(&Peek<'_>) -> R) -> R {
        crate::testutil::install();
        print(&Peek::new(&word))
    }

    /// The operator's `q` and a fault stop a printer with `?`, each as what it is.
    #[test]
    fn a_printer_stops_for_either_reason() {
        fn print(p: &Peek<'_>, w: &mut dyn fmt::Write) -> Result<(), Stopped> {
            writeln!(w, "{}", p.u8(0x1000, 0)?)?;
            Ok(())
        }
        struct Quit;
        impl fmt::Write for Quit {
            fn write_str(&mut self, _: &str) -> fmt::Result {
                Err(fmt::Error)
            }
        }
        let fault = Faulted {
            cause: hal::cpu::trap::FaultCause::Abort,
            esr: 0,
            far: 0x1000,
            elr: 0,
        };
        let mut out = std::string::String::new();
        let r = print(&Peek::new(&|_| Err(fault)), &mut out);
        assert!(matches!(r, Err(Stopped::Fault(f)) if f == fault));
        assert!(out.is_empty());
        assert!(matches!(
            print(&Peek::new(&|_| Ok(0)), &mut Quit),
            Err(Stopped::Fmt)
        ));
    }
}
/* </TESTS> */
