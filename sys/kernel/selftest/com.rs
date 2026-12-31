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
//! The check of amd64's serial port as programs have it (`selftest=com`): `/dev/cons` opened
//! through the device switch, a line that `smoke` types read back from the tty, and a line longer
//! than the UART's FIFO written to it, with the interrupts that each took by com0's own counter.
//! No wait is for ever.
//!
//! ## Deviations
//! - None: OpenBSD has no such file.

use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Dev, major, makedev};
use sysdefs::dev::tty::TS_BUSY;
use sysdefs::file::fcntl::{FNONBLOCK, FREAD, FWRITE};
use sysdefs::file::stat::S_IFCHR;
use sysdefs::file::uio::Iovec;

use crate::base::prf::printf;
use crate::dev::cons::cn_tab;
use crate::dev::evcount::evcount_named;
use crate::file::uio::Uio;
use crate::fs::spec::devsw;
use crate::fs::vnode::IO_NDELAY;
use crate::kern::{Kern, PROC0};
use crate::time::clock::delay;

/// `/dev/cons`, whose major is 0 in every machine's table.
const CONS: Dev = makedev(0, 0);
/// The FIFO of the UART that the emulator has.
const FIFO: usize = 16;

/// The interrupts that com0 took.
fn interrupts() -> u64 {
    evcount_named(b"com0")
}

/// Waits `ms` milliseconds at most for `done`; whether it was.
fn within(ms: u32, mut done: impl FnMut() -> bool) -> bool {
    (0..ms * 10).any(|_| {
        delay(100);
        done()
    })
}

/// How many interrupts the line that came and the line that went took, or what went wrong.
fn check() -> Result<(u64, u64), &'static str> {
    let sw = devsw::<Kern>();
    let cons = sw.cdev(major(CONS));
    let flags = FREAD | FWRITE | FNONBLOCK;
    cons.open(CONS, flags, S_IFCHR as i32, &PROC0)
        .map_err(|_| "/dev/cons does not open")?;
    let dev = cn_tab().ok_or("no console")?.cn_dev.get();
    let tty = sw
        .cdev(major(dev))
        .tty(dev)
        .ok_or("the console has no tty")?;
    let quiet = || !tty.t_state_isset(TS_BUSY) && tty.t_outq.c_cc.get() == 0;

    printf(format_args!("selftest: com: type a line\n"));
    let before = interrupts();
    let mut line = [0u8; 64];
    let mut len = 0;
    let mut wrong = None;
    let came = within(20_000, || {
        let mut iov = [Iovec::default()];
        let mut uio = Uio::<Kern>::kernel_read(&mut iov, &mut line[len..], None);
        let resid = uio.uio_resid;
        match cons.read(CONS, &mut uio, IO_NDELAY) {
            Ok(()) | Err(Errno::EWOULDBLOCK) => len += resid - uio.uio_resid,
            Err(_) => wrong = Some("a read of the console"),
        }
        wrong.is_some() || len == line.len() || line[..len].contains(&b'\n')
    });
    if let Some(why) = wrong {
        return Err(why);
    }
    // The echo is out before the count is taken.
    if !came || !within(1000, quiet) {
        return Err("no line came");
    }
    let took_in = interrupts() - before;
    if took_in == 0 {
        return Err("a line without an interrupt");
    }

    let text = b"selftest: com: this line has more characters than the UART takes at once: ";
    let mut out = [0u8; 160];
    let total = text.len() + len;
    out[..text.len()].copy_from_slice(text);
    out[text.len()..total].copy_from_slice(&line[..len]);
    let before = interrupts();
    let mut iov = [Iovec::default()];
    let mut uio = Uio::<Kern>::kernel_write(&mut iov, &out[..total], None);
    cons.write(CONS, &mut uio, 0)
        .map_err(|_| "a write to the console")?;
    if uio.uio_resid != 0 || !within(1000, quiet) {
        return Err("a line that does not go out");
    }
    let took_out = interrupts() - before;
    if took_out < total.div_ceil(FIFO) as u64 {
        return Err("a line that its interrupts did not send");
    }
    cons.close(CONS, flags, S_IFCHR as i32, Some(&PROC0))
        .map_err(|_| "a close of the console")?;
    Ok((took_in, took_out))
}

/// The check, from `main` once the clocks run; prints its line.
pub fn com_check() -> bool {
    match check() {
        Ok((came, went)) => {
            printf(format_args!(
                "selftest: com ok: {came} interrupts for the line that came, {went} for the one that went\n"
            ));
            true
        }
        Err(why) => {
            printf(format_args!("selftest: com FAILED: {why}\n"));
            false
        }
    }
}
/* </CODE> */
