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
 * Copyright (c) 2014 Patrick Wildt <patrick@blueri.se>
 * Copyright (c) 2005 Dale Rahn <drahn@dalerahn.com>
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
//! `pluart(4)` in the kernel: the ARM PrimeCell PL011 UART, `dev/ic/pluart.c` with the
//! declarations of `<dev/ic/pluartvar.h>`.
//!
//! Upstream: sys/dev/ic/pluart.c @ 3ce1f3f79392
//! Upstream: sys/dev/ic/pluartvar.h @ 3ce1f3f79392
//! LZ: sys/dev/ic/pluart.rs@e8249449d905
//!
//! Two halves, as in the C. The console ([`pluartcnattach`], [`pluartcngetc`],
//! [`pluartcnputc`], [`pluartcnpollc`]) touches only its own mapping, at `splhigh()`, with no
//! lock and no softc: it works from the first `printf` after `consinit`, from `panic(9)`, from
//! ddb on any CPU and under any lock. The port ([`Pluart`]) attaches later
//! (`kernel::dev::fdt::pluart_fdt`, `kernel::dev::acpi::pluart_acpi`); its first open gives it
//! a tty, fed by the receive interrupt ([`Pluart::intr`]) through a ring its soft interrupt
//! drains into the line discipline, and drained by the tty's start ([`TtyDriver::start`]).
//!
//! Locking, as the C's: the port's words are written under the kernel lock (the interrupt and
//! the soft interrupt are not `MPSAFE`, so their dispatch takes it; read, write and ioctl come
//! through the vnode layer, which takes it) and, where the C raises `spltty()`, inside
//! `splraise(IPL_TTY)`'s guard over the same statements. They are relaxed atomic words on
//! those two premises, the kernel tty's own rule (`kernel::tty`'s locking paragraph): a broken
//! premise loses characters, never memory safety (every ring index is bounds-checked). No
//! lock is held across the line discipline's `rint` and `start`, `wakeup` or the debugger's
//! entry, which may come back into the port (`start` -> `ttstart` -> [`TtyDriver::start`]).
//!
//! ## Deviations
//! - `pluartclose`, `pluart_param` and `pluart_start` answer for a unit that is not there
//!   (`ENXIO`, nothing) where the C dereferences NULL (LZ's): `param` and `start` reach the
//!   port through the tty itself, so only the device entry points look the unit up.
//! - A `reg` shorter than `UART_PID2 + 4` leaves the revision 0 (": rev 0, 16 byte fifo")
//!   where the C reads past its mapping.
//! - `sc_ucr1` .. `sc_ucr4`, `sc_fifolen` (never written by the C) and the `#if 0` IMXUART code
//!   are not members: their uses in the C are comments, kept as comments; `pluartcnpollc` is
//!   empty, as the C's.
//! - Fixed (C and LZ, U53; the note to LandingZone): `UART_DR_DATA(x)` is `(x) & 0xff`, the PL011's
//!   8-bit data field, where `pluart.c:45` masks `0xf`; the soft interrupt's `c & 0xff`
//!   (`:547`) is it, and [`pluartcngetc`] returns the 8 data bits where the C (`:882`)
//!   returns the whole register, its error flags (bits 8 to 11) as part of the character.
//! - Fixed (C and LZ; the user's decision of 2026-11-29, "si corregir"): `pluartopen`
//!   stores `tp->t_dev = dev` (`pluart.c:579`) before any of its exits, so in the C an open
//!   that fails leaves the tty renamed after the device it asked for. The failing exits are
//!   four: an open while the tty is busy, `TS_XCLUDE` without the superuser (`:641-642`) or
//!   `cua00` while it is open (`:646-649`), both `EBUSY`; a non-blocking `tty00` open while
//!   `cua00` is in use (`:658`, `EBUSY`); and a blocking `tty00` open whose wait for the cua
//!   or the carrier a signal interrupts (`:676`). Renamed, an open `tty00` shows as `cua00`
//!   (or an open `cua00` as `tty00`) in `kern.ttys` and `pstat -t`, `ddb.trigger` answers
//!   `ENODEV` for the console (its `cn_dev == t_dev` test, `db_usrreq.c:82`), and the
//!   console buffer's copy of the tty's output stops (`tty.c:1805`). Here `t_dev` is stored
//!   in the first open's block (the tty is not open: its first name, as the C's) and again
//!   right before `l_open`, on the success path only: no failing exit renames the tty, and
//!   the effects above are gone (the note to LandingZone). One state differs while nothing
//!   fails: while a blocking `tty00` open sleeps for an open `cua00` (`:665`), its `t_dev`
//!   stays `cua00`'s where the C's is already `tty00`'s, so `kern.ttys` names the tty after
//!   the device that holds it during the wait, and after the waiting open once it succeeds.
//! - Fixed (C and LZ): the baud rate divisor `4 * sc_clkfreq / ospeed` is computed in `int`
//!   (`pluart.c:376`): undefined above a 536,870,911 Hz clock in the C, a `dev` panic in LZ;
//!   [`baud_divisor`] computes it in 64 bits and keeps the C's two masks.
//! - `pluart_intr` reads `UART_MIS` into a 16-bit word and `DR` with `bus_space_read_2`
//!   (`:248`, `:268`): here both are 32-bit accesses (an SBSA UART allows only those), each
//!   masked to the C's 16 bits, so the values the driver sees are the C's.
//! - A `reg` (or an ACPI window) shorter than `UART_SPACE` is refused by the mapping
//!   (`kernel::vm::km::map_device`'s `EINVAL` for a block shorter than its layout: the FDT
//!   attachment's `panic`, the ACPI one's ": can't map registers"), where the C maps it and
//!   reads past it.
//!
//! ## Redesign
//! - `struct pluart_softc` (LZ: a `#[repr(C)]` softc of `Cell`s with the device first, the tty
//!   a `Cell<*const Tty>`, the interrupt a `*mut c_void`, the tag and handle `Cell`s, one
//!   `unsafe impl Softc`) -> [`Pluart`], the port: leaked once ([`MBox::leak`]; the C never
//!   frees its softc, `ca_detach` is NULL), its registers the mapping itself ([`Mmio<Pl011>`]),
//!   its set-once members `OnceStatic`s (the tty of the first open, the soft interrupt, the
//!   interrupt, its own counted handle), its C-unlocked words relaxed atomics (above). The
//!   device's softc ([`PluartDev`]) only names the port.
//! - The port is the tty's [`TtyDriver`] (`t_oproc = pluart_start`, `t_param =
//!   pluart_param`): the tty calls it with the port in hand, where the C indexes
//!   `pluart_cd.cd_devs[DEVUNIT(tp->t_dev)]` at each call (`:300`, `:410`); LZ's eleven
//!   `unsafe` (the softc from a `void *` in the interrupt, the soft interrupt and the timeout,
//!   the tty pointer at each entry, the softc lookup) are gone.
//! - `pluart_cd.cd_devs[unit]` (`pluart_sc`) -> [`pluart_sc`] over the one unit table
//!   both attachments share ([`PLUART_UNITS`]): the node of `DEVUNIT(dev)`, its softc
//!   ([`PluartDev`]) and the port it names, set once by the attach. N7.14b (U92, the user's F3
//!   of 2026-12-19): the lookup takes autoconf's lock (an `IPL_NONE` mutex) at each open,
//!   close, read, write, ioctl and `d_tty`, all process context, where the C indexes
//!   `cd_devs` unlocked; the chain of ports N7.3c walked by unit (`PluartDriver`, its set-once
//!   links) is gone with the hand-written `DriverOps`: the attachments are two typed
//!   `Driver`s, `PluartFdt` (`kernel::dev::fdt::pluart_fdt`) and `PluartAcpi`
//!   (`kernel::dev::acpi::pluart_acpi`), as the C's `pluart_fdt_ca` and `pluart_acpi_ca`.
//! - The interrupt, the soft interrupt and the two timeouts hold the port's counted handle
//!   ([`AnyArc`] of a [`PortRef`]), named back by its type (`IntrHandler::Shared`,
//!   `hal::cpu::softintr::establish_shared`, `Timeout::set_shared`): the C's `void *` softc.
//! - The console's tag and handle (LZ: two `StaticCell`s and three `unsafe`, the console
//!   mapped through `bsd`'s `bus_space_map` on the boot glue's identity block and mapped again
//!   at `pmap_init` by `pluartcn_remap`, which the C does not have) -> one `OnceStatic` of the
//!   mapping, made by the kernel map's token from `pmap_bootstrap` on
//!   (`kernel::vm::km::map_device`, the C's `pmap_bootstrap_bs_map`): never remapped.
//!   The KLUDGE (`cdevsw[maj] = pluartdev`) is the switch's serial slot
//!   (`kernel::dev::conf::SerialSlot`), given [`PluartRow`] by the console half
//!   (`kernel::dev::fdt::pluart_fdt::pluart_init_cons`); the receive interrupt's way into ddb goes through
//!   `kernel::ddb::trap::console_break`.
//! - N7.9b1: `struct consdev pluartcons` is [`PLUARTCONS`], the kernel console table's
//!   [`ConsDev`] over [`pluartcngetc`], [`pluartcnputc`] and [`pluartcnpollc`]
//!   (`kernel::dev::cons`); the attach writes `cn_tab->cn_dev` itself, its row found by
//!   the slot's type ([`chr_major_of`]): a port is the console only once its console half
//!   took the slot (N7.3c's `hal::cons::attached_unit` is gone).
//! - N8.8b: `pluartdev` (`cdev_tty_init(3, pluart)`) is [`PluartRow`], a row of the kernel's
//!   roles (`kernel::dev::conf::CharDevice`); its `d_tty` answers a counted handle.
//! - The receive interrupt's ring step is a function of its own ([`Pluart::rx_push`]) and the
//!   divisor one too ([`baud_divisor`]), so each is host-tested.

use core::marker::PhantomData;
use core::pin::Pin;
use core::ptr;
use core::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU8, AtomicU16, AtomicU32, AtomicUsize, Ordering,
};

use hal::cpu::intr::{IPL_HIGH, IPL_TTY, InIrq, splraise};
use hal::cpu::softintr::{SoftHandle, establish_shared};
use hal::dev::mmio::{DevCache, Mmio, Reg, RegBlock};
use hal::mem::malloc::{M_NOWAIT, MArc, MBox};
use hal::mem::pool::{AnyArc, PoolArc};
use hal::sync::once::OnceStatic;
use hal::sync::sleep::PCATCH;
use sysdefs::base::errno::Errno;
use sysdefs::base::syslog::LOG_WARNING;
use sysdefs::base::types::{Dev, Paddr, makedev, minor};
use sysdefs::dev::termios::{
    B38400, CLOCAL, CRTSCTS, CS5, CS6, CSIZE, MDMBUF, TIOCCBRK, TIOCCDTR, TIOCGFLAGS, TIOCMBIC,
    TIOCMBIS, TIOCMGET, TIOCMSET, TIOCSBRK, TIOCSDTR, TIOCSFLAGS, TTYDEF_CFLAG, TTYDEF_IFLAG,
    TTYDEF_LFLAG, TTYDEF_OFLAG, Tcflag, Termios,
};
use sysdefs::dev::tty::{
    TS_BUSY, TS_CARR_ON, TS_FLUSH, TS_ISOPEN, TS_TIMEOUT, TS_TTSTOP, TS_WOPEN, TS_XCLUDE, TTIPRI,
    TTOPRI,
};
use sysdefs::file::fcntl::O_NONBLOCK;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::ddb::trap::console_break;
use crate::dev::conf::{CharDevice, DevKind, SerialSlot};
use crate::dev::cons::{ConsDev, ConsReg};
use crate::dev::device::{M_DEVBUF, UnitTable};
use crate::dev::machine::intr::IntrHandle;
use crate::file::event::Knote;
use crate::file::uio::{Uio, UioMove};
use crate::fs::spec::{chr_major_of, try_devsw};
use crate::proc::{ProcGlue, Thread, suser};
use crate::time::clock::delay;
use crate::time::timeout::{KCLOCK_NONE, Timeout};
use crate::tty::{
    TTOPEN, Tty, TtyDriver, TtyRef, linesw, ttioctl, ttkqfilter_row, ttsetwater, ttwakeupwr,
    ttychars, ttyclose, ttymalloc, ttysleep,
};

/// `pluartdev`, `cdev_tty_init(3/*XXX NUART */ ,pluart)`: pluart(4)'s row of the device switch,
/// which the console installs over com(4)'s.
pub struct PluartRow<G>(PhantomData<fn() -> G>);

impl<G> PluartRow<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// The PL011's registers (`UART_SPACE`, the window the console maps).
pub struct Pl011;

impl RegBlock for Pl011 {
    const SIZE: usize = UART_SPACE;
}

/// `UART_DR`: data register.
pub const UART_DR: Reg<Pl011, u32> = Reg::new(0x00);
/// `UART_DR_DATA(x)`: the data bits of a `DR` read, the PL011's eight (the C masks four; see
/// the deviations).
pub const fn uart_dr_data(x: u32) -> u32 {
    x & 0xff
}
/// Framing error.
pub const UART_DR_FE: u32 = 1 << 8;
/// Parity error.
pub const UART_DR_PE: u32 = 1 << 9;
/// Break error.
pub const UART_DR_BE: u32 = 1 << 10;
/// Overrun error.
pub const UART_DR_OE: u32 = 1 << 11;
/// `UART_RSR`: receive status register.
pub const UART_RSR: Reg<Pl011, u32> = Reg::new(0x04);
/// Framing error.
pub const UART_RSR_FE: u32 = 1 << 0;
/// Parity error.
pub const UART_RSR_PE: u32 = 1 << 1;
/// Break error.
pub const UART_RSR_BE: u32 = 1 << 2;
/// Overrun error.
pub const UART_RSR_OE: u32 = 1 << 3;
/// `UART_ECR`: error clear register (the same offset, written).
pub const UART_ECR: Reg<Pl011, u32> = Reg::new(0x04);
/// Framing error.
pub const UART_ECR_FE: u32 = 1 << 0;
/// Parity error.
pub const UART_ECR_PE: u32 = 1 << 1;
/// Break error.
pub const UART_ECR_BE: u32 = 1 << 2;
/// Overrun error.
pub const UART_ECR_OE: u32 = 1 << 3;
/// `UART_FR`: flag register.
pub const UART_FR: Reg<Pl011, u32> = Reg::new(0x18);
/// Clear to send.
pub const UART_FR_CTS: u32 = 1 << 0;
/// Data set ready.
pub const UART_FR_DSR: u32 = 1 << 1;
/// Data carrier detect.
pub const UART_FR_DCD: u32 = 1 << 2;
/// UART busy.
pub const UART_FR_BUSY: u32 = 1 << 3;
/// Receive FIFO empty.
pub const UART_FR_RXFE: u32 = 1 << 4;
/// Transmit FIFO full.
pub const UART_FR_TXFF: u32 = 1 << 5;
/// Receive FIFO full.
pub const UART_FR_RXFF: u32 = 1 << 6;
/// Transmit FIFO empty.
pub const UART_FR_TXFE: u32 = 1 << 7;
/// Ring indicator.
pub const UART_FR_RI: u32 = 1 << 8;
/// `UART_ILPR`: IrDA low-power counter register.
pub const UART_ILPR: Reg<Pl011, u32> = Reg::new(0x20);
/// `UART_ILPR_ILPDVSR`: IrDA low-power divisor.
pub const fn uart_ilpr_ilpdvsr(x: u32) -> u32 {
    x & 0xf
}
/// `UART_IBRD`: integer baud rate register.
pub const UART_IBRD: Reg<Pl011, u32> = Reg::new(0x24);
/// `UART_IBRD_DIVINT(x)`: integer baud rate divisor.
pub const fn uart_ibrd_divint(x: u32) -> u32 {
    x & 0xffff
}
/// `UART_FBRD`: fractional baud rate register.
pub const UART_FBRD: Reg<Pl011, u32> = Reg::new(0x28);
/// `UART_FBRD_DIVFRAC(x)`: fractional baud rate divisor.
pub const fn uart_fbrd_divfrac(x: u32) -> u32 {
    x & 0x3f
}
/// `UART_LCR_H`: line control register.
pub const UART_LCR_H: Reg<Pl011, u32> = Reg::new(0x2c);
/// Send break.
pub const UART_LCR_H_BRK: u32 = 1 << 0;
/// Parity enable.
pub const UART_LCR_H_PEN: u32 = 1 << 1;
/// Even parity select.
pub const UART_LCR_H_EPS: u32 = 1 << 2;
/// Two stop bits select.
pub const UART_LCR_H_STP2: u32 = 1 << 3;
/// Enable FIFOs.
pub const UART_LCR_H_FEN: u32 = 1 << 4;
/// Word length: 5 bits.
pub const UART_LCR_H_WLEN5: u32 = 0x0 << 5;
/// Word length: 6 bits.
pub const UART_LCR_H_WLEN6: u32 = 0x1 << 5;
/// Word length: 7 bits.
pub const UART_LCR_H_WLEN7: u32 = 0x2 << 5;
/// Word length: 8 bits.
pub const UART_LCR_H_WLEN8: u32 = 0x3 << 5;
/// Stick parity select.
pub const UART_LCR_H_SPS: u32 = 1 << 7;
/// `UART_CR`: control register.
pub const UART_CR: Reg<Pl011, u32> = Reg::new(0x30);
/// UART enable.
pub const UART_CR_UARTEN: u32 = 1 << 0;
/// SIR enable.
pub const UART_CR_SIREN: u32 = 1 << 1;
/// IrDA SIR low power mode.
pub const UART_CR_SIRLP: u32 = 1 << 2;
/// Loop back enable.
pub const UART_CR_LBE: u32 = 1 << 7;
/// Transmit enable.
pub const UART_CR_TXE: u32 = 1 << 8;
/// Receive enable.
pub const UART_CR_RXE: u32 = 1 << 9;
/// Data transmit enable.
pub const UART_CR_DTR: u32 = 1 << 10;
/// Request to send.
pub const UART_CR_RTS: u32 = 1 << 11;
/// Out 1.
pub const UART_CR_OUT1: u32 = 1 << 12;
/// Out 2.
pub const UART_CR_OUT2: u32 = 1 << 13;
/// CTS hardware flow control enable.
pub const UART_CR_CTSE: u32 = 1 << 14;
/// RTS hardware flow control enable.
pub const UART_CR_RTSE: u32 = 1 << 15;
/// `UART_IFLS`: interrupt FIFO level select register.
pub const UART_IFLS: Reg<Pl011, u32> = Reg::new(0x34);
/// RX level in bits [5:3].
pub const UART_IFLS_RX_SHIFT: u32 = 3;
/// TX level in bits [2:0].
pub const UART_IFLS_TX_SHIFT: u32 = 0;
/// FIFO 1/8 full.
pub const UART_IFLS_1_8: u32 = 0;
/// FIFO 1/4 full.
pub const UART_IFLS_1_4: u32 = 1;
/// FIFO 1/2 full.
pub const UART_IFLS_1_2: u32 = 2;
/// FIFO 3/4 full.
pub const UART_IFLS_3_4: u32 = 3;
/// FIFO 7/8 full.
pub const UART_IFLS_7_8: u32 = 4;
/// `UART_IMSC`: interrupt mask set/clear register.
pub const UART_IMSC: Reg<Pl011, u32> = Reg::new(0x38);
/// Ring indicator modem interrupt mask.
pub const UART_IMSC_RIMIM: u32 = 1 << 0;
/// CTS modem interrupt mask.
pub const UART_IMSC_CTSMIM: u32 = 1 << 1;
/// DCD modem interrupt mask.
pub const UART_IMSC_DCDMIM: u32 = 1 << 2;
/// DSR modem interrupt mask.
pub const UART_IMSC_DSRMIM: u32 = 1 << 3;
/// Receive interrupt mask.
pub const UART_IMSC_RXIM: u32 = 1 << 4;
/// Transmit interrupt mask.
pub const UART_IMSC_TXIM: u32 = 1 << 5;
/// Receive timeout interrupt mask.
pub const UART_IMSC_RTIM: u32 = 1 << 6;
/// Framing error interrupt mask.
pub const UART_IMSC_FEIM: u32 = 1 << 7;
/// Parity error interrupt mask.
pub const UART_IMSC_PEIM: u32 = 1 << 8;
/// Break error interrupt mask.
pub const UART_IMSC_BEIM: u32 = 1 << 9;
/// Overrun error interrupt mask.
pub const UART_IMSC_OEIM: u32 = 1 << 10;
/// `UART_RIS`: raw interrupt status register.
pub const UART_RIS: Reg<Pl011, u32> = Reg::new(0x3c);
/// `UART_MIS`: masked interrupt status register.
pub const UART_MIS: Reg<Pl011, u32> = Reg::new(0x40);
/// `UART_ICR`: interrupt clear register.
pub const UART_ICR: Reg<Pl011, u32> = Reg::new(0x44);
/// `UART_DMACR`: DMA control register.
pub const UART_DMACR: Reg<Pl011, u32> = Reg::new(0x48);
/// `UART_PID0`: peripheral identification register 0 (past `UART_SPACE`: read only where the
/// node's `reg` covers it).
pub const UART_PID0: usize = 0xfe0;
/// `UART_PID1`: peripheral identification register 1.
pub const UART_PID1: usize = 0xfe4;
/// `UART_PID2`: peripheral identification register 2.
pub const UART_PID2: usize = 0xfe8;
/// `UART_PID2_REV(x)`: the revision field of PID2.
pub const fn uart_pid2_rev(x: u32) -> u32 {
    (x & 0xf0) >> 4
}
/// `UART_PID3`: peripheral identification register 3.
pub const UART_PID3: usize = 0xfec;
/// `UART_SPACE`: the size of the register window.
pub const UART_SPACE: usize = 0x100;

/// `UART_FIFO_SIZE`: the FIFO's depth.
pub const UART_FIFO_SIZE: usize = 16;
/// `UART_FIFO_SIZE_R3`: the FIFO's depth from revision 3 on.
pub const UART_FIFO_SIZE_R3: usize = 32;

/// `COM_HW_NOIEN`: never enable the interrupt gate (`sc_hwflags`, unused by the PL011).
pub const COM_HW_NOIEN: u8 = 0x01;
/// `COM_HW_FIFO`: the FIFO works (unused by the PL011).
pub const COM_HW_FIFO: u8 = 0x02;
/// `COM_HW_SIR`: infrared (SIR) port (unused by the PL011).
pub const COM_HW_SIR: u8 = 0x20;
/// `COM_HW_CONSOLE`: this port is the console ([`Pluart::is_console`]).
pub const COM_HW_CONSOLE: u8 = 0x40;
/// `COM_HW_SBSA`: an SBSA generic UART, no FIFO level control ([`Hw::sbsa`]).
pub const COM_HW_SBSA: u8 = 0x80;

/// `COM_SW_SOFTCAR`: soft carrier, ignore DCD (`sc_swflags`).
pub const COM_SW_SOFTCAR: u8 = 0x01;
/// `COM_SW_CLOCAL`: local line, `CLOCAL` by default.
pub const COM_SW_CLOCAL: u8 = 0x02;
/// `COM_SW_CRTSCTS`: hardware flow control by default.
pub const COM_SW_CRTSCTS: u8 = 0x04;
/// `COM_SW_MDMBUF`: DTR/DCD flow control by default.
pub const COM_SW_MDMBUF: u8 = 0x08;
/// `COM_SW_PPS`: pulse-per-second input.
pub const COM_SW_PPS: u8 = 0x10;

/// `UART_IBUFSIZE`: one input ring buffer's characters.
pub const UART_IBUFSIZE: usize = 128;
/// `UART_IHIGHWATER`: the fill level at which input flow control would start (its uses are
/// the C's commented IMXUART lines).
pub const UART_IHIGHWATER: usize = 100;

/// `DEVUNIT(x)`.
pub const fn devunit(x: Dev) -> i32 {
    (minor(x) & 0x7f) as i32
}

/// `DEVCUA(x)`.
pub const fn devcua(x: Dev) -> bool {
    minor(x) & 0x80 != 0
}

/// What the attachment found out about the chip: `COM_HW_SBSA`, `sc_hwrev` (0: read `PID2`
/// at attach) and `sc_clkfreq` (0: unknown, the divisor is never programmed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hw {
    /// `ISSET(sc_hwflags, COM_HW_SBSA)`.
    pub sbsa: bool,
    /// `sc_hwrev` as the attachment read it (`arm,primecell-periphid`), 0 when it did not.
    pub hwrev: u8,
    /// `sc_clkfreq`: the UART clock, in Hz.
    pub clkfreq: u32,
}

/// The device's softc: the attachment's port, once attached (the state is the port's).
pub struct PluartDev<G: ProcGlue> {
    /// The port.
    pub port: OnceStatic<&'static Pluart<G>>,
}

/// What the interrupt, the soft interrupt and the timeouts are given (the C's `void *` softc):
/// the port, named back by its type.
pub struct PortRef<G: ProcGlue>(pub &'static Pluart<G>);

/// `struct pluart_softc`: one PL011 port, leaked once by its attachment (the C never frees
/// it: no detach).
pub struct Pluart<G: ProcGlue> {
    /// `sc_iot`, `sc_ioh`: the registers.
    regs: Mmio<Pl011>,
    /// `dv_xname`, NUL-padded.
    xname: [u8; 16],
    /// `dv_unit`.
    unit: i32,
    /// What the attachment found.
    hw: Hw,
    /// The port's own counted handle (a [`PortRef`]), cloned for the interrupt, the soft
    /// interrupt and the timeouts: the port holds itself, the C's never-freed softc.
    me: OnceStatic<AnyArc>,
    /// `sc_tty`: the first open's.
    tty: OnceStatic<TtyRef<G>>,
    /// `sc_si`.
    si: OnceStatic<SoftHandle>,
    /// `sc_irq`.
    irq: OnceStatic<IntrHandle>,
    /// `sc_diag_tmo`.
    diag_tmo: Timeout,
    /// `sc_dtr_tmo`.
    dtr_tmo: Timeout,
    /// `ISSET(sc_hwflags, COM_HW_CONSOLE)`.
    console: AtomicBool,
    /// `sc_hwrev`.
    hwrev: AtomicU8,
    /// `sc_swflags` (nothing sets them: `TIOCSFLAGS` only checks the privilege, as the C).
    swflags: AtomicU8,
    /// `sc_imsc`: the interrupt mask's shadow.
    imsc: AtomicU32,
    /// `sc_halt`: `param` waiting for the transmitter.
    halt: AtomicI32,
    /// `sc_initialize`.
    initialize: AtomicU8,
    /// `sc_cua`.
    cua: AtomicBool,
    /// `sc_overflows`.
    overflows: AtomicI32,
    /// `sc_floods`.
    floods: AtomicI32,
    /// `sc_errors`.
    errors: AtomicI32,
    /// `sc_ibuf`: which of `ibufs` is being filled (0 or 1).
    ibuf: AtomicUsize,
    /// `sc_ibufp - sc_ibuf`: the characters in it.
    ibufp: AtomicUsize,
    /// `sc_ibufs`: the two input ring buffers.
    ibufs: [[AtomicU16; UART_IBUFSIZE]; 2],
}

impl<G: ProcGlue> Pluart<G> {
    /// The port of unit `unit` named `xname` over `regs`, leaked; its registers untouched.
    /// The attachment names it in its device's softc ([`PluartDev`]), where [`pluart_sc`]
    /// finds it.
    pub fn new(xname: &[u8; 16], unit: i32, regs: Mmio<Pl011>, hw: Hw) -> &'static Self {
        let Some(port) = MBox::new(
            M_DEVBUF,
            M_NOWAIT,
            Pluart {
                regs,
                xname: *xname,
                unit,
                hw,
                me: OnceStatic::new(),
                tty: OnceStatic::new(),
                si: OnceStatic::new(),
                irq: OnceStatic::new(),
                diag_tmo: Timeout::unset(),
                dtr_tmo: Timeout::unset(),
                console: AtomicBool::new(false),
                hwrev: AtomicU8::new(hw.hwrev),
                swflags: AtomicU8::new(0),
                imsc: AtomicU32::new(0),
                halt: AtomicI32::new(0),
                initialize: AtomicU8::new(0),
                cua: AtomicBool::new(false),
                overflows: AtomicI32::new(0),
                floods: AtomicI32::new(0),
                errors: AtomicI32::new(0),
                ibuf: AtomicUsize::new(0),
                ibufp: AtomicUsize::new(0),
                ibufs: [const { [const { AtomicU16::new(0) }; UART_IBUFSIZE] }; 2],
            },
        ) else {
            kpanic(format_args!(
                "config_make_softc: allocation for device softc failed"
            ));
        };
        let port: &'static Self = MBox::leak(port);
        let Some(me) = MArc::new(M_DEVBUF, M_NOWAIT, PortRef(port)) else {
            kpanic(format_args!(
                "config_make_softc: allocation for device softc failed"
            ));
        };
        let _ = port.me.set(MArc::erase(me));
        port
    }

    /// `dv_xname`.
    pub fn xname(&'static self) -> &'static str {
        let len = self
            .xname
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(self.xname.len());
        core::str::from_utf8(&self.xname[..len]).unwrap_or("pluart")
    }

    /// `dv_unit`.
    pub fn unit(&self) -> i32 {
        self.unit
    }

    /// `ISSET(sc_hwflags, COM_HW_CONSOLE)`.
    pub fn is_console(&self) -> bool {
        self.console.load(Ordering::Relaxed)
    }

    /// The registers (the attachment's, for its own reads).
    pub fn regs(&self) -> &Mmio<Pl011> {
        &self.regs
    }

    /// `sc_tty`, once the first open made it.
    pub fn tty(&'static self) -> Option<&'static Tty<G>> {
        self.tty.get().map(|t| &**t)
    }

    /// The port's own counted handle, for the attachment's interrupt (`IntrHandler::Shared`).
    pub fn handle(&self) -> &AnyArc {
        match self.me.get() {
            Some(me) => me,
            None => kpanic(format_args!("pluart: a port without its handle")),
        }
    }

    /// `sc->sc_irq = ...`: the attachment's interrupt, kept for the port's life.
    pub fn set_irq(&self, ih: IntrHandle) {
        let _ = self.irq.set(ih);
    }

    /// `pluart_attach_common`: what every attachment shares, in the C's order: the FIFO line,
    /// the console's device number and line, the timers and the soft interrupt, the
    /// transmitter drained, the FIFO levels, the receive interrupts unmasked, the FIFO on.
    pub fn attach_common(&'static self, console: bool) {
        if !self.hw.sbsa && self.hwrev.load(Ordering::Relaxed) == 0 {
            // A window too short for PID2 keeps 0 (the deviations).
            if self.regs.len() >= UART_PID2 + 4 {
                let rev = uart_pid2_rev(self.regs.read_at::<u32>(UART_PID2));
                self.hwrev.store(rev as u8, Ordering::Relaxed);
            }
        }
        let fifolen = if self.hw.sbsa {
            // An SBSA UART claims PL011 r1p5, so revision 3 and 32 FIFO entries, but its
            // UARTIFLS levels may not be programmable: the driver cannot know how many
            // entries a level interrupt leaves, and runs it without the FIFO.
            printf(format_args!("\n"));
            0
        } else {
            let hwrev = self.hwrev.load(Ordering::Relaxed);
            let fifolen = if hwrev < 3 {
                UART_FIFO_SIZE
            } else {
                UART_FIFO_SIZE_R3
            };
            printf(format_args!(": rev {hwrev}, {fifolen} byte fifo\n"));
            fifolen
        };

        if console {
            // Locate the major number (the device switch's slot our console half took, its
            // `nchrdev` when it has none, as the C's loop leaves it).
            if let Some(cn) = crate::dev::cons::cn_tab()
                && let Some(sw) = try_devsw::<G>()
            {
                let maj = chr_major_of::<G, SerialSlot<G>>().unwrap_or_else(|| sw.nchrdev());
                cn.cn_dev.set(makedev(maj, self.unit as u32));
            }
            printf(format_args!("{}: console\n", self.xname()));
            self.console.store(true, Ordering::Relaxed);
        }

        let me = self.handle();
        self.diag_tmo
            .set_shared(pluart_diag::<G>, me.clone(), KCLOCK_NONE, 0);
        self.dtr_tmo
            .set_shared(pluart_raisedtr::<G>, me.clone(), KCLOCK_NONE, 0);
        match establish_shared(IPL_TTY, pluart_softint::<G>, me.clone()) {
            Some(si) => {
                let _ = self.si.set(si);
            }
            None => kpanic(format_args!(
                "{}: can't establish soft interrupt.",
                self.xname()
            )),
        }

        // Flush transmit before enabling FIFO.
        while self.regs.read(UART_FR) & UART_FR_TXFE == 0 {
            delay(100);
        }

        if fifolen > 0 {
            self.regs.write(
                UART_IFLS,
                (UART_IFLS_3_4 << UART_IFLS_RX_SHIFT) | (UART_IFLS_1_4 << UART_IFLS_TX_SHIFT),
            );
        }
        let imsc = UART_IMSC_RXIM | UART_IMSC_RTIM;
        self.imsc.store(imsc, Ordering::Relaxed);
        self.regs.write(UART_IMSC, imsc);
        self.regs.write(UART_ICR, 0x7ff);

        let lcr = self.regs.read(UART_LCR_H);
        let lcr = if fifolen > 0 {
            lcr | UART_LCR_H_FEN
        } else {
            lcr & !UART_LCR_H_FEN
        };
        self.regs.write(UART_LCR_H, lcr);
    }

    /// `pluart_intr`: the hard interrupt: restart output when the transmitter wants more, and
    /// buffer what arrived for the soft interrupt. Nonzero when it was the port's.
    pub fn intr(&'static self) -> i32 {
        let is = self.regs.read(UART_MIS) & 0xffff;
        self.regs.write(UART_ICR, is & !UART_IMSC_TXIM);

        let Some(tp) = self.tty() else {
            return 0;
        };

        if is & (UART_IMSC_RXIM | UART_IMSC_RTIM | UART_IMSC_TXIM) == 0 {
            return 0;
        }

        if is & UART_IMSC_TXIM != 0 && tp.t_state_isset(TS_BUSY) {
            tp.t_state_clr(TS_BUSY | TS_FLUSH);
            if self.halt.load(Ordering::Relaxed) > 0 {
                hal::sync::sleep::wakeup(ptr::from_ref(&tp.t_outq));
            }
            let _ = linesw(tp).start(tp);
        }

        while self.regs.read(UART_FR) & UART_FR_RXFE == 0 {
            match self.rx_push(self.regs.read(UART_DR)) {
                // DDB
                RxStep::Break => console_break(),
                RxStep::Flooded { first: true } => {
                    let _ = Pin::static_ref(&self.diag_tmo).add_sec(60);
                }
                RxStep::Stored | RxStep::Flooded { first: false } => {}
            }
            // p == sc_ibufhigh && CRTSCTS: XXX, the C's IMXUART_CR3_DSR lines are comments.
            // XXX - msr stuff ?
        }

        if let Some(si) = self.si.get() {
            si.schedule();
        }

        1
    }

    /// One `DR` word read by the interrupt into the ring being filled: a BREAK on the
    /// console's line is the debugger's (nothing stored; elsewhere a NUL), a full ring counts
    /// a flood. The C's `bus_space_read_2`: the word's low 16 bits.
    pub fn rx_push(&self, dr: u32) -> RxStep {
        let mut c = (dr & 0xffff) as u16;
        if u32::from(c) & UART_DR_BE != 0 {
            if self.is_console() {
                return RxStep::Break;
            }
            c = 0;
        }
        let p = self.ibufp.load(Ordering::Relaxed);
        if p >= UART_IBUFSIZE {
            self.floods.fetch_add(1, Ordering::Relaxed);
            let first = self.errors.fetch_add(1, Ordering::Relaxed) == 0;
            return RxStep::Flooded { first };
        }
        let buf = self.ibuf.load(Ordering::Relaxed) & 1;
        self.ibufs[buf][p].store(c, Ordering::Relaxed);
        self.ibufp.store(p + 1, Ordering::Relaxed);
        RxStep::Stored
    }

    /// `pluart_softint`: hand what the interrupt buffered to the line discipline: the ring
    /// swapped at `spltty()`, its characters given to `l_rint` with the level dropped.
    fn softint(&'static self) {
        if self.ibufp.load(Ordering::Relaxed) == 0 {
            return;
        }

        let tp = self.tty();
        let s = splraise(IPL_TTY);

        let ibuf = self.ibuf.load(Ordering::Relaxed) & 1;
        let ibufend = self.ibufp.load(Ordering::Relaxed).min(UART_IBUFSIZE);

        let Some(tp) = tp.filter(|tp| ibufend != 0 && tp.t_state_isset(TS_ISOPEN)) else {
            drop(s);
            return;
        };

        self.ibuf.store(1 - ibuf, Ordering::Relaxed);
        self.ibufp.store(0, Ordering::Relaxed);

        // #if 0: the CRTSCTS IMXUART_CR3_DSR toggle.

        drop(s);

        for cell in &self.ibufs[ibuf][..ibufend] {
            // The overrun and error bits (IMXUART_RX_*) are comments in the C.
            let err = 0;
            let c = uart_dr_data(u32::from(cell.load(Ordering::Relaxed))) as i32 | err;
            linesw(tp).rint(c, tp);
        }
    }

    /// `pluart_diag`: the `sc_diag_tmo` timeout: report the overflows of the last minute.
    fn diag(&'static self) {
        let s = splraise(IPL_TTY);
        self.errors.store(0, Ordering::Relaxed);
        let overflows = self.overflows.swap(0, Ordering::Relaxed);
        let floods = self.floods.swap(0, Ordering::Relaxed);
        drop(s);
        hal::prf::log(
            LOG_WARNING,
            format_args!(
                "{}: {} silo overflow{}, {} ibuf overflow{}\n",
                self.xname(),
                overflows,
                if overflows == 1 { "" } else { "s" },
                floods,
                if floods == 1 { "" } else { "s" }
            ),
        );
    }
}

/// What one received `DR` word did to the input ring ([`Pluart::rx_push`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxStep {
    /// A BREAK on the console's line: the debugger's way in (`ddb.console`), nothing stored.
    Break,
    /// Stored.
    Stored,
    /// The ring was full (`sc_floods`); `first` when it is the first error since the last
    /// report (`sc_errors++ == 0`), which arms the report.
    Flooded {
        /// The first error since the last report.
        first: bool,
    },
}

/// The unit table of `pluart_cd`, both attachments' (`PluartFdt`, `PluartAcpi`).
pub static PLUART_UNITS: UnitTable = UnitTable::new();

/// `pluartdefaultrate`: the speed a port opens at.
pub static PLUARTDEFAULTRATE: AtomicI32 = AtomicI32::new(B38400 as i32);
/// `pluartconsrate`: the console's speed.
pub static PLUARTCONSRATE: AtomicI32 = AtomicI32::new(B38400 as i32);
/// `pluartconsiot`, `pluartconsioh`: the console's registers, once [`pluartcnattach`] mapped
/// them.
static CONS: OnceStatic<Mmio<Pl011>> = OnceStatic::new();
/// `pluartconsaddr`: the console's physical address.
pub static PLUARTCONSADDR: AtomicUsize = AtomicUsize::new(0);
/// `pluartconscflag`: the console's `c_cflag`.
pub static PLUARTCONSCFLAG: AtomicU32 = AtomicU32::new(TTYDEF_CFLAG);
/// The device tree node [`pluartcnattach`] was given (machdep's `stdout_node`, as the
/// attachment compares it).
static PLUARTCONSNODE: AtomicI32 = AtomicI32::new(0);

impl<G: ProcGlue> TtyDriver<G> for Pluart<G> {
    /// `pluart_start`: fill the transmit FIFO from the output queue and enable its interrupt,
    /// or disable it when there is nothing to send.
    fn start(&self, tp: &Tty<G>) {
        let _s = splraise(IPL_TTY);
        if tp.t_state_isset(TS_BUSY) {
            return;
        }
        let stopped = tp.t_state_isset(TS_TIMEOUT | TS_TTSTOP) || {
            ttwakeupwr(tp);
            tp.t_outq.c_cc.get() == 0
        };
        if stopped {
            // Disable transmit interrupt.
            let imsc = self.imsc.load(Ordering::Relaxed);
            if imsc & UART_IMSC_TXIM != 0 {
                self.imsc.store(imsc & !UART_IMSC_TXIM, Ordering::Relaxed);
                self.regs.write(UART_IMSC, imsc & !UART_IMSC_TXIM);
            }
            return;
        }
        tp.t_state_set(TS_BUSY);

        // Enable transmit interrupt.
        let imsc = self.imsc.load(Ordering::Relaxed);
        if imsc & UART_IMSC_TXIM == 0 {
            self.imsc.store(imsc | UART_IMSC_TXIM, Ordering::Relaxed);
            self.regs.write(UART_IMSC, imsc | UART_IMSC_TXIM);
        }

        while tp.t_outq.c_cc.get() > 0 {
            if self.regs.read(UART_FR) & UART_FR_TXFF != 0 {
                break;
            }
            self.regs.write(UART_DR, tp.t_outq.getc() as u32);
        }
    }

    /// `pluart_param`: check `t`, reprogram the divisor when the speed changes and the clock
    /// is known (after the transmitter drained), and copy `t` to the tty.
    fn param(&self, tp: &Tty<G>, t: &Termios) -> Result<(), Errno> {
        let ospeed = t.c_ospeed;

        if t.c_ospeed < 0 || (t.c_ispeed != 0 && t.c_ispeed != t.c_ospeed) {
            return Err(Errno::EINVAL);
        }

        match t.c_cflag & CSIZE {
            CS5 | CS6 => return Err(Errno::EINVAL),
            // CS7, CS8: CLR/SET(sc->sc_ucr2, IMXUART_CR2_WS), comments in the C.
            _ => {}
        }

        // PARENB, STOPB - XXX; ospeed == 0: lower dtr (nothing in the C).

        if self.hw.clkfreq != 0 && ospeed != 0 && ospeed != tp.t_ospeed() {
            while tp.t_state_isset(TS_BUSY) {
                self.halt.fetch_add(1, Ordering::Relaxed);
                let error = ttysleep(
                    tp,
                    ptr::from_ref(&tp.t_outq).cast(),
                    TTOPRI | PCATCH,
                    "pluartprm",
                );
                self.halt.fetch_sub(1, Ordering::Relaxed);
                if let Err(e) = error {
                    self.start(tp);
                    return Err(e);
                }
            }

            // Writes to IBRD and FBRD are made effective first when LCR_H is written.
            let lcr = self.regs.read(UART_LCR_H);

            // The UART must be disabled while changing the baud rate.
            let cr = self.regs.read(UART_CR);
            self.regs.write(UART_CR, cr & !UART_CR_UARTEN);

            let (ibrd, fbrd) = baud_divisor(self.hw.clkfreq, ospeed);
            self.regs.write(UART_IBRD, ibrd);
            self.regs.write(UART_FBRD, fbrd);
            // Commit baud rate change.
            self.regs.write(UART_LCR_H, lcr);
            // Enable UART.
            self.regs.write(UART_CR, cr);
        }

        // setup fifo; when not using CRTSCTS, RTS follows DTR (comments in the C).

        // and copy to tty
        tp.set_t_ispeed(t.c_ispeed);
        tp.set_t_ospeed(t.c_ospeed);
        tp.set_t_cflag(t.c_cflag);

        // If DCD is off and MDMBUF is changed, ask the tty layer if we should stop the
        // device. XXX

        self.start(tp);

        Ok(())
    }
}

/// The divisor of `clkfreq` for `ospeed` bit/s, as `(UART_IBRD, UART_FBRD)`. The baud rate
/// divisor is expressed relative to the UART clock frequency, IBRD the quotient in 16 bits
/// and FBRD the remainder in 6 bits. The PL011 specification gives `uartclk / (16 *
/// baudrate)`; scaled by the precision 64 (2^6), the upper 16 bits of the result are the
/// quotient and the lower 6 the remainder: `64 * uartclk / (16 * baudrate) = 4 * uartclk /
/// baudrate`, computed in 64 bits (the C's `int` overflows above 536,870,911 Hz: the
/// deviations). `ospeed` is positive (the caller's check).
pub fn baud_divisor(clkfreq: u32, ospeed: i32) -> (u32, u32) {
    let div = 4 * u64::from(clkfreq) / u64::from(ospeed.max(1).unsigned_abs());
    (
        uart_ibrd_divint((div >> 6) as u32),
        uart_fbrd_divfrac(div as u32),
    )
}

/// The port behind a handler's argument, `None` for another type's.
fn port_of<G: ProcGlue>(arg: &AnyArc) -> Option<&'static Pluart<G>> {
    arg.downcast_ref::<PortRef<G>>().map(|p| p.0)
}

/// `pluart_intr` as the interrupt's handler (`IntrHandler::Shared`, the FDT attachment's).
pub fn pluart_intr<G: ProcGlue>(arg: &AnyArc, _irq: &InIrq) -> i32 {
    port_of::<G>(arg).map_or(0, Pluart::intr)
}

/// `pluart_softint` as the soft interrupt's handler.
fn pluart_softint<G: ProcGlue>(arg: &AnyArc) {
    if let Some(p) = port_of::<G>(arg) {
        p.softint();
    }
}

/// `pluart_diag` as the `sc_diag_tmo` timeout's function.
fn pluart_diag<G: ProcGlue>(arg: &AnyArc) {
    if let Some(p) = port_of::<G>(arg) {
        p.diag();
    }
}

/// `pluart_raisedtr`: the `sc_dtr_tmo` timeout (its body is comments in the C:
/// `SET(sc->sc_ucr3, IMXUART_CR3_DSR)` and its write).
fn pluart_raisedtr<G: ProcGlue>(_arg: &AnyArc) {}

/// `pluartopen`: open a port; the first open gives it a tty, its termios (the console's rate
/// and `c_cflag` for the console, 38400 otherwise) and the line's parameters.
pub fn pluartopen<G: ProcGlue>(
    dev: Dev,
    flag: i32,
    _mode: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let Some(sc) = pluart_sc::<G>(dev) else {
        return Err(Errno::ENXIO);
    };

    let s = splraise(IPL_TTY);
    if sc.tty.get().is_none() {
        let _ = sc.tty.set(ttymalloc::<G>(0));
    }
    let Some(tp) = sc.tty() else {
        kpanic(format_args!("pluartopen: no tty"));
    };
    drop(s);

    // tp->t_oproc = pluart_start; tp->t_param = pluart_param.
    tp.set_driver(sc);

    let s = if !tp.t_state_isset(TS_ISOPEN) {
        // The first open names the tty, which `ttymalloc` put on the tty list (`kern.ttys`)
        // with no name; the C's `t_dev = dev` before every exit below renames an open tty
        // when one fails (fixed: the deviations).
        tp.t_dev.set(dev);
        tp.t_state_set(TS_WOPEN);
        ttychars(tp);
        tp.set_t_iflag(TTYDEF_IFLAG);
        tp.set_t_oflag(TTYDEF_OFLAG);

        let console = sc.is_console();
        let mut cflag = if console {
            PLUARTCONSCFLAG.load(Ordering::Relaxed)
        } else {
            TTYDEF_CFLAG
        };
        let swflags = sc.swflags.load(Ordering::Relaxed);
        if swflags & COM_SW_CLOCAL != 0 {
            cflag |= CLOCAL;
        }
        if swflags & COM_SW_CRTSCTS != 0 {
            cflag |= CRTSCTS;
        }
        if swflags & COM_SW_MDMBUF != 0 {
            cflag |= MDMBUF;
        }
        tp.set_t_cflag(cflag);
        tp.set_t_lflag(TTYDEF_LFLAG);
        let rate = if console {
            PLUARTCONSRATE.load(Ordering::Relaxed)
        } else {
            PLUARTDEFAULTRATE.load(Ordering::Relaxed)
        };
        tp.set_t_ispeed(rate);
        tp.set_t_ospeed(rate);

        let s = splraise(IPL_TTY);

        sc.initialize.store(1, Ordering::Relaxed);
        let _ = sc.param(tp, &tp.termios());
        ttsetwater(tp);
        sc.ibuf.store(0, Ordering::Relaxed);
        sc.ibufp.store(0, Ordering::Relaxed);

        // #if 0: the IMXUART_UCR* setup.

        tp.t_state_set(TS_CARR_ON); // XXX
        s
    } else if tp.t_state_isset(TS_XCLUDE) && suser(p).is_err() {
        return Err(Errno::EBUSY);
    } else {
        splraise(IPL_TTY)
    };

    if devcua(dev) {
        if tp.t_state_isset(TS_ISOPEN) {
            return Err(Errno::EBUSY);
        }
        sc.cua.store(true, Ordering::Relaxed);
    } else if flag & O_NONBLOCK != 0 {
        // tty (not cua) device; opening it non-blocking while the cua is busy.
        if sc.cua.load(Ordering::Relaxed) {
            return Err(Errno::EBUSY);
        }
    } else {
        // tty (not cua) device; wait for carrier if necessary
        while sc.cua.load(Ordering::Relaxed)
            || (tp.t_cflag() & CLOCAL == 0 && !tp.t_state_isset(TS_CARR_ON))
        {
            tp.t_state_set(TS_WOPEN);
            let error = ttysleep(
                tp,
                ptr::from_ref(&tp.t_rawq).cast(),
                TTIPRI | PCATCH,
                TTOPEN,
            );
            // If TS_WOPEN has been reset, that means the cua device has been closed. We don't
            // want to fail in that case, so just go around again.
            if let Err(e) = error
                && tp.t_state_isset(TS_WOPEN)
            {
                tp.t_state_clr(TS_WOPEN);
                return Err(e);
            }
        }
    }
    drop(s);
    // The open succeeds: the tty is this device's (the deviations).
    tp.t_dev.set(dev);
    linesw(tp).open(dev, tp, p)
}

/// `pluartclose`.
pub fn pluartclose<G: ProcGlue>(
    dev: Dev,
    flag: i32,
    _mode: i32,
    p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    let Some(sc) = pluart_sc::<G>(dev) else {
        return Err(Errno::ENXIO);
    };
    let Some(tp) = sc.tty() else {
        return Ok(());
    };

    // XXX This is for cons.c.
    if !tp.t_state_isset(TS_ISOPEN) {
        return Ok(());
    }

    let _ = linesw(tp).close(tp, flag, p);
    let s = splraise(IPL_TTY);
    if tp.t_state_isset(TS_WOPEN) {
        // tty device is waiting for carrier; drop dtr then re-raise
        let _ = Pin::static_ref(&sc.dtr_tmo).add_sec(2);
    }
    tp.t_state_clr(TS_BUSY | TS_FLUSH);

    sc.cua.store(false, Ordering::Relaxed);
    drop(s);
    let _ = ttyclose(tp);

    Ok(())
}

/// `pluartread`.
pub fn pluartread<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, flag: i32) -> Result<(), Errno> {
    let Some(tp) = pluarttty::<G>(dev) else {
        return Err(Errno::ENODEV);
    };

    linesw(tp).read(tp, uio, flag)
}

/// `pluartwrite`.
pub fn pluartwrite<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, flag: i32) -> Result<(), Errno> {
    let Some(tp) = pluarttty::<G>(dev) else {
        return Err(Errno::ENODEV);
    };

    linesw(tp).write(tp, uio, flag)
}

/// `pluartioctl`: the line discipline's and the terminal's ioctls, then the modem ioctls,
/// accepted and ignored; `TIOCSFLAGS` needs the privilege (`EPERM`), the rest are `ENOTTY`.
pub fn pluartioctl<G: ProcGlue>(
    dev: Dev,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let Some(sc) = pluart_sc::<G>(dev) else {
        return Err(Errno::ENODEV);
    };
    let Some(tp) = sc.tty() else {
        return Err(Errno::ENXIO);
    };

    if linesw(tp).ioctl(tp, cmd, data, flag, p)? {
        return Ok(());
    }

    if ttioctl(tp, cmd, data, flag, p)? {
        return Ok(());
    }

    match cmd {
        TIOCSBRK | TIOCCBRK | TIOCSDTR | TIOCCDTR | TIOCMSET | TIOCMBIS | TIOCMBIC | TIOCMGET
        | TIOCGFLAGS => {}
        TIOCSFLAGS => {
            if suser(p).is_err() {
                return Err(Errno::EPERM);
            }
        }
        _ => return Err(Errno::ENOTTY),
    }

    Ok(())
}

/// `pluartstop`: nothing to stop.
pub fn pluartstop<G: ProcGlue>(_tp: &Tty<G>, _flag: i32) -> Result<(), Errno> {
    Ok(())
}

/// `pluarttty`: the tty of the port `dev` names, once opened.
pub fn pluarttty<G: ProcGlue>(dev: Dev) -> Option<&'static Tty<G>> {
    pluart_sc::<G>(dev)?.tty()
}

impl<G: ProcGlue> CharDevice<G> for PluartRow<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        pluartopen(dev, oflags, devtype, p)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        pluartclose(dev, fflag, devtype, p)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        pluartread::<G>(dev, uio, ioflag)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        pluartwrite::<G>(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        pluartioctl(dev, cmd, data, fflag, p)
    }

    fn stop(&self, tp: &Tty<G>, rw: i32) -> Result<(), Errno> {
        pluartstop(tp, rw)
    }

    fn tty(&self, dev: Dev) -> Option<TtyRef<G>> {
        pluarttty(dev).and_then(PoolArc::from_ref)
    }

    fn kind(&self) -> DevKind {
        DevKind::Tty
    }

    /// `ttkqfilter`.
    fn kqfilter(&self, dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        ttkqfilter_row(self, dev, kn)
    }
}

/// `pluart_sc(dev)`: the port of `DEVUNIT(dev)`, `None` past the units, for an empty slot or
/// a device whose attach made no port (no registers, no interrupt). Process context only: the
/// unit table is read under autoconf's lock (`IPL_NONE`), where the C indexes `cd_devs`.
pub fn pluart_sc<G: ProcGlue>(dev: Dev) -> Option<&'static Pluart<G>> {
    let dv = PLUART_UNITS.get(devunit(dev))?;
    dv.softc()
        .downcast_ref::<PluartDev<G>>()
        .and_then(|sc| sc.port.get().copied())
}

// serial console

/// `pluartcnattach`'s half of the console in the kernel: the PL011 at `pa` (its node `node`)
/// mapped (`ENOMEM` when it cannot be: the device window full, or `EBUSY` for a second
/// console), its FIFO disabled, the rate and `c_cflag` recorded. Making [`PLUARTCONS`] the
/// console (`cn_tab`, its device number) and com's switch row (the KLUDGE) are the caller's
/// (`kernel::dev::fdt::pluart_fdt::pluart_init_cons`).
pub fn pluartcnattach(node: i32, pa: Paddr, rate: i32, cflag: Tcflag) -> Result<(), Errno> {
    if CONS.get().is_some() {
        return Err(Errno::EBUSY);
    }
    let regs = crate::vm::km::map_device::<Pl011>(pa, UART_SPACE, DevCache::Device)
        .map_err(|_| Errno::ENOMEM)?;

    // Disable FIFO.
    regs.write(UART_LCR_H, regs.read(UART_LCR_H) & !UART_LCR_H_FEN);

    if CONS.set(regs).is_err() {
        return Err(Errno::EBUSY);
    }
    PLUARTCONSNODE.store(node, Ordering::Relaxed);
    PLUARTCONSADDR.store(pa.as_usize(), Ordering::Relaxed);
    PLUARTCONSCFLAG.store(cflag, Ordering::Relaxed);
    PLUARTCONSRATE.store(rate, Ordering::Relaxed);

    Ok(())
}

/// The console's device tree node, 0 before [`pluartcnattach`] (the attachment's
/// `stdout_node == faa->fa_node`).
pub fn cons_node() -> i32 {
    PLUARTCONSNODE.load(Ordering::Relaxed)
}

/// `pluartcngetc`: waits for a character and returns its data bits (the deviations); 0
/// before the console is attached.
pub fn pluartcngetc() -> i32 {
    let Some(regs) = CONS.get() else {
        return 0;
    };
    let _s = splraise(IPL_HIGH);
    while regs.read(UART_FR) & UART_FR_RXFE != 0 {
        core::hint::spin_loop();
    }
    uart_dr_data(regs.read(UART_DR)) as i32
}

/// `pluartcnputc`: sends one character, waiting for room in the transmit FIFO.
pub fn pluartcnputc(c: i32) {
    let Some(regs) = CONS.get() else {
        return;
    };
    let _s = splraise(IPL_HIGH);
    while regs.read(UART_FR) & UART_FR_TXFF != 0 {
        core::hint::spin_loop();
    }
    regs.write(UART_DR, u32::from(c as u8));
}

/// `pluartcnpollc`: nothing to switch; the console is always polled.
pub fn pluartcnpollc(_on: bool) {}

/// `pluartcons`'s routines: the console table's view of the console half
/// (`pluartcnprobe` and `pluartcninit` are the C's empty ones, the trait's defaults).
pub struct PluartCons;

/// `pluartcons`: the console device `pluart_init_cons` registers and selects.
pub static PLUARTCONS: PluartCons = PluartCons;

/// `pluartcons`'s entry in the console table.
pub static PLUARTCN: ConsReg = ConsReg::new();

impl ConsDev for PluartCons {
    fn getc(&self, _dev: Dev) -> i32 {
        pluartcngetc()
    }

    fn putc(&self, _dev: Dev, c: i32) {
        pluartcnputc(c);
    }

    fn pollc(&self, _dev: Dev, on: bool) {
        pluartcnpollc(on);
    }
}

/// The tests' hold on [`cons_node`]: the console's node is process-wide.
#[cfg(test)]
pub(crate) static CONS_NODE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The console's node set by a test (under [`CONS_NODE_LOCK`]), as `pluartcnattach` would.
#[cfg(test)]
pub(crate) fn cons_node_test_set(node: i32) {
    PLUARTCONSNODE.store(node, Ordering::Relaxed);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The PL011 is a page of host memory mapped with `km::map_device` (plrtc's tests): a
    // register reads back what was last written, so a test writes the "hardware's" flags
    // itself (`FR`, `MIS`, `PID2`) and reads the driver's writes back. The ttys are the
    // kernel's over the event tests' glue (`Kg`, as the pty tests).

    use std::boxed::Box;
    use std::sync::MutexGuard;

    use sysdefs::base::types::makedev;

    use super::*;
    use crate::dev::autoconf::{TREE, autoconf_test_reset, config_attach_by_hand};
    use crate::dev::device::{
        Aux, Bus, ConfigRow, DV_TTY, DevRef, Devclass, Driver, DriverOps, Ident, Match, Typed,
    };
    use crate::file::event::tests::{Kg, T, setup, thread_of};
    use crate::fs::vnode::IO_NDELAY;
    use crate::testutil;
    use sysdefs::dev::termios::{B115200, TTYDEF_CFLAG};
    use sysdefs::file::uio::Iovec;

    const PAGE: usize = 4096;

    /// A bus that hands its child the port to name (an attachment's `Pluart::new`, made by
    /// the test), or none (an attach that made no port).
    struct Ports;

    impl Bus for Ports {
        type Args = Option<&'static Pluart<Kg>>;
        const MISS: &'static str = "not a test port";
    }

    /// pluart(4) attached by hand at the tests' units, in the one unit table
    /// ([`PLUART_UNITS`]) the attachments share; its attach names the port in the softc, as
    /// theirs does.
    struct ByHand;

    impl Driver for ByHand {
        const NAME: &'static [u8] = b"pluart";
        const CLASS: Devclass = DV_TTY;
        type Bus = Ports;
        type Softc = PluartDev<Kg>;

        fn units() -> &'static UnitTable {
            &PLUART_UNITS
        }
        fn softc(_id: &Ident<'_>) -> PluartDev<Kg> {
            PluartDev {
                port: OnceStatic::new(),
            }
        }
        fn probe(_parent: Option<&DevRef>, _m: &Match, _port: &Option<&'static Pluart<Kg>>) -> i32 {
            1
        }
        fn attach(
            _parent: Option<&DevRef>,
            _dev: &DevRef,
            sc: &PluartDev<Kg>,
            port: &Option<&'static Pluart<Kg>>,
        ) {
            if let Some(port) = port {
                let _ = sc.port.set(port);
            }
        }
    }

    static BY_HAND: Typed<ByHand> = Typed::NEW;

    /// The fake `cfdata` row of [`BY_HAND`].
    struct Row;

    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &BY_HAND
        }
        fn parents(&self) -> &'static [i16] {
            &[]
        }
        fn starunit1(&self) -> i16 {
            0
        }
        fn unit(&self) -> i16 {
            0
        }
        fn set_unit(&self, _unit: i16) {}
        fn fstate(&self) -> i16 {
            0
        }
        fn set_fstate(&self, _fstate: i16) {}
    }

    static ROW: Row = Row;

    fn device_frame() -> Paddr {
        #[repr(C, align(4096))]
        struct DevPage([u8; PAGE]);
        let p = Box::into_raw(Box::new(DevPage([0; PAGE])));
        Paddr::new(p.expose_provenance())
    }

    /// Fresh memory, no device in the tree and no pluart unit: an earlier test's nodes and
    /// unit array are its memory, forgotten (testing.md).
    fn memory() -> MutexGuard<'static, ()> {
        let g = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        autoconf_test_reset();
        PLUART_UNITS.forget(&mut TREE.lock());
        g
    }

    fn regs() -> Mmio<Pl011> {
        crate::vm::km::map_device(device_frame(), PAGE, DevCache::Device).unwrap()
    }

    fn name(s: &str) -> [u8; 16] {
        let mut n = [0u8; 16];
        n[..s.len()].copy_from_slice(s.as_bytes());
        n
    }

    /// A port of `unit` over a fresh page, the transmitter empty (`FR.TXFE`), its device
    /// attached at that unit.
    fn port(unit: i32, hw: Hw) -> &'static Pluart<Kg> {
        let r = regs();
        r.write(UART_FR, UART_FR_TXFE);
        let p = Pluart::new(&name(&std::format!("pluartt{unit}")), unit, r, hw);
        let _dv = config_attach_by_hand(&ROW, unit, &Aux::Typed(&Some(p)));
        p
    }

    fn tty_dev(unit: i32) -> Dev {
        makedev(8, unit as u32)
    }

    fn cua_dev(unit: i32) -> Dev {
        makedev(8, 0x80 | unit as u32)
    }

    #[test]
    fn field_helpers() {
        // The data field is 8 bits (the C's 0xf: the deviations).
        assert_eq!(uart_dr_data(0x5ff), 0xff);
        assert_eq!(uart_dr_data(UART_DR_BE | 0x41), 0x41);
        assert_eq!(uart_ibrd_divint(0x12345), 0x2345);
        assert_eq!(uart_fbrd_divfrac(0x7f), 0x3f);
        assert_eq!(uart_pid2_rev(0x34), 3);
        assert_eq!(uart_ilpr_ilpdvsr(0xff), 0xf);
        assert_eq!(UART_LCR_H_WLEN8, 0x60);
        assert_eq!(UART_SPACE, Pl011::SIZE);
        assert_eq!(
            (devunit(makedev(8, 0x83)), devcua(makedev(8, 0x83))),
            (3, true)
        );
        assert_eq!((devunit(makedev(8, 3)), devcua(makedev(8, 3))), (3, false));
    }

    #[test]
    fn the_divisor_keeps_the_cs_masks_and_never_overflows() {
        // (clock, speed, IBRD, FBRD): 4 * clock / speed, its bits [21:6] and [5:0].
        let table: [(u32, i32, u32, u32); 6] = [
            (24_000_000, 115_200, 13, 1),
            (24_000_000, 9600, 156, 16),
            (48_000_000, 115_200, 26, 2),
            (3_686_400, 38400, 6, 0),
            // Above 536,870,911 Hz the C's int overflows; 4 * u32::MAX / 115200 = 149130.
            (u32::MAX, 115_200, 2330, 10),
            // A quotient past 22 bits: the masks keep the low ones, as the C's.
            (u32::MAX, 1, 0xffff, 0x3c),
        ];
        for (clk, speed, ibrd, fbrd) in table {
            assert_eq!(
                baud_divisor(clk, speed),
                (ibrd, fbrd),
                "{clk} Hz at {speed}"
            );
        }
    }

    #[test]
    fn the_unit_table_finds_each_port_and_answers_enxio_for_a_missing_one() {
        let _g = memory();
        let a = port(20, Hw::default());
        let b = port(21, Hw::default());
        // A node whose attach made no port (the attachments' early returns).
        let _empty = config_attach_by_hand(&ROW, 23, &Aux::Typed(&None::<&'static Pluart<Kg>>));
        assert!(ptr::eq(pluart_sc::<Kg>(tty_dev(20)).unwrap(), a));
        assert!(ptr::eq(pluart_sc::<Kg>(cua_dev(21)).unwrap(), b));
        // An empty slot, a node without a port, past the units.
        for unit in [22, 23, 24] {
            assert!(pluart_sc::<Kg>(tty_dev(unit)).is_none(), "unit {unit}");
        }
        let p: T = setup(4201);
        for unit in [22, 23] {
            assert_eq!(pluartopen(tty_dev(unit), 0, 0, p), Err(Errno::ENXIO));
            assert_eq!(pluartclose(tty_dev(unit), 0, 0, Some(p)), Err(Errno::ENXIO));
            let mut word = [0u8; 4];
            assert_eq!(
                pluartioctl(tty_dev(unit), TIOCMGET, &mut word, 0, p),
                Err(Errno::ENODEV)
            );
        }
        // Attached, not opened: no tty yet.
        assert!(pluarttty::<Kg>(tty_dev(20)).is_none());
    }

    #[test]
    fn the_ring_stores_floods_and_breaks() {
        let _g = memory();
        let sc = port(23, Hw::default());
        assert_eq!(sc.rx_push(0x41), RxStep::Stored);
        // The C's 16-bit read: the word's high half is not the character's.
        assert_eq!(sc.rx_push(0x1_0042), RxStep::Stored);
        assert_eq!(sc.ibufs[0][1].load(Ordering::Relaxed), 0x42);
        // A BREAK off the console is a NUL.
        assert_eq!(sc.rx_push(UART_DR_BE), RxStep::Stored);
        assert_eq!(sc.ibufs[0][2].load(Ordering::Relaxed), 0);
        for _ in 3..UART_IBUFSIZE {
            assert_eq!(sc.rx_push(0x61), RxStep::Stored);
        }
        // Full: the first flood arms the report, the next do not.
        assert_eq!(sc.rx_push(0x62), RxStep::Flooded { first: true });
        assert_eq!(sc.rx_push(0x62), RxStep::Flooded { first: false });
        assert_eq!(sc.floods.load(Ordering::Relaxed), 2);
        assert_eq!(sc.errors.load(Ordering::Relaxed), 2);
        // On the console a BREAK is the debugger's, before the ring is looked at.
        sc.console.store(true, Ordering::Relaxed);
        assert_eq!(sc.rx_push(UART_DR_BE | 0x41), RxStep::Break);
        assert_eq!(sc.floods.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn param_programs_the_divisor_once_the_transmitter_drained() {
        let _g = memory();
        let _p = setup(4206);
        let sc = port(
            30,
            Hw {
                clkfreq: 24_000_000,
                ..Hw::default()
            },
        );
        let _ = sc.tty.set(ttymalloc::<Kg>(0));
        let tp = sc.tty().unwrap();
        tp.set_t_ospeed(B115200 as i32);
        let cr = UART_CR_UARTEN | UART_CR_TXE | UART_CR_RXE;
        sc.regs.write(UART_CR, cr);
        sc.regs.write(UART_LCR_H, UART_LCR_H_WLEN8 | UART_LCR_H_FEN);
        let mut t = tp.termios();
        t.c_cflag = TTYDEF_CFLAG;
        t.c_ispeed = 0;
        t.c_ospeed = 9600;

        // The transmitter is busy: `param` sleeps on the output queue (`sc_halt` counted)
        // until the transmit interrupt's wakeup, as the C's "pluartprm".
        tp.t_state_set(TS_BUSY);
        let waker = std::thread::spawn(move || {
            while sc.halt.load(Ordering::Relaxed) == 0 {
                std::thread::yield_now();
            }
            tp.t_state_clr(TS_BUSY);
            // `param` counts `sc_halt` before its sleep is set up: a wakeup in between would
            // be lost, so wake until it is back from the sleep.
            while sc.halt.load(Ordering::Relaxed) != 0 {
                hal::sync::sleep::wakeup(ptr::from_ref(&tp.t_outq));
                std::thread::yield_now();
            }
        });
        assert_eq!(sc.param(tp, &t), Ok(()));
        waker.join().unwrap();
        assert_eq!(sc.halt.load(Ordering::Relaxed), 0);

        // 4 * 24 MHz / 9600 = 10000: IBRD 156, FBRD 16; LCR_H written back (the commit) and
        // the UART enabled again with the control word it had.
        assert_eq!(sc.regs.read(UART_IBRD), 156);
        assert_eq!(sc.regs.read(UART_FBRD), 16);
        assert_eq!(sc.regs.read(UART_LCR_H), UART_LCR_H_WLEN8 | UART_LCR_H_FEN);
        assert_eq!(sc.regs.read(UART_CR), cr);
        assert_eq!(tp.t_ospeed(), 9600);

        // The same speed again: nothing reprogrammed; CS5 and a split speed refused.
        sc.regs.write(UART_IBRD, 0);
        assert_eq!(sc.param(tp, &t), Ok(()));
        assert_eq!(sc.regs.read(UART_IBRD), 0);
        let mut bad = t;
        bad.c_cflag = (bad.c_cflag & !CSIZE) | CS5;
        assert_eq!(sc.param(tp, &bad), Err(Errno::EINVAL));
        let mut split = t;
        split.c_ispeed = 4800;
        assert_eq!(sc.param(tp, &split), Err(Errno::EINVAL));

        // No clock known: the speed is copied, the divisor never touched.
        let noclk = port(31, Hw::default());
        noclk.regs.write(UART_IBRD, 7);
        assert_eq!(noclk.param(tp, &t), Ok(()));
        assert_eq!(noclk.regs.read(UART_IBRD), 7);
    }

    #[test]
    fn attach_common_programs_the_fifo_and_the_receive_interrupts() {
        let _g = memory();
        // Attached as the console: it writes the selected entry's `cn_dev`.
        let _c = crate::dev::cons::cons_test_lock();
        let rev1 = port(
            32,
            Hw {
                hwrev: 1,
                ..Hw::default()
            },
        );
        rev1.attach_common(false);
        assert!(testutil::printf_count(": rev 1, 16 byte fifo\n") >= 1);
        assert_eq!(
            rev1.regs.read(UART_IFLS),
            (UART_IFLS_3_4 << UART_IFLS_RX_SHIFT) | UART_IFLS_1_4
        );
        let sc = port(24, Hw::default());
        sc.regs.write_at::<u32>(UART_PID2, 0x34);
        sc.regs.write(UART_LCR_H, UART_LCR_H_WLEN8);
        sc.attach_common(true);
        assert_eq!(sc.hwrev.load(Ordering::Relaxed), 3);
        assert!(testutil::printf_count(": rev 3, 32 byte fifo\n") >= 1);
        assert!(testutil::printf_count("pluartt24: console\n") >= 1);
        assert!(sc.is_console());
        assert_eq!(
            sc.regs.read(UART_IFLS),
            (UART_IFLS_3_4 << UART_IFLS_RX_SHIFT) | UART_IFLS_1_4
        );
        assert_eq!(sc.regs.read(UART_IMSC), UART_IMSC_RXIM | UART_IMSC_RTIM);
        assert_eq!(sc.regs.read(UART_ICR), 0x7ff);
        assert_eq!(sc.regs.read(UART_LCR_H), UART_LCR_H_WLEN8 | UART_LCR_H_FEN);
        assert!(sc.si.get().is_some());

        // An SBSA UART: no FIFO, no PID2 read, the FIFO bit cleared.
        let sbsa = port(
            25,
            Hw {
                sbsa: true,
                ..Hw::default()
            },
        );
        sbsa.regs.write_at::<u32>(UART_PID2, 0x34);
        sbsa.regs
            .write(UART_LCR_H, UART_LCR_H_WLEN8 | UART_LCR_H_FEN);
        sbsa.attach_common(false);
        assert_eq!(sbsa.hwrev.load(Ordering::Relaxed), 0);
        assert!(!sbsa.is_console());
        assert_eq!(sbsa.regs.read(UART_IFLS), 0);
        assert_eq!(sbsa.regs.read(UART_LCR_H), UART_LCR_H_WLEN8);
    }

    #[test]
    fn the_interrupt_clears_and_answers_zero_without_a_tty() {
        let _g = memory();
        let sc = port(26, Hw::default());
        sc.regs.write(UART_MIS, UART_IMSC_RXIM | UART_IMSC_TXIM);
        assert_eq!(sc.intr(), 0);
        // ICR gets the status but the transmit bit.
        assert_eq!(sc.regs.read(UART_ICR), UART_IMSC_RXIM);
    }

    #[test]
    fn the_soft_interrupt_hands_the_ring_to_the_line_discipline_in_order() {
        let _g = memory();
        let _p = setup(4202);
        let sc = port(27, Hw::default());
        let _ = sc.tty.set(ttymalloc::<Kg>(0));
        let tp = sc.tty().unwrap();
        // CREAD (else the line discipline drops input), no ICANON: raw input.
        tp.set_t_cflag(TTYDEF_CFLAG);
        // Not open: the ring stays.
        assert_eq!(sc.rx_push(u32::from(b'h')), RxStep::Stored);
        sc.softint();
        assert_eq!(sc.ibufp.load(Ordering::Relaxed), 1);
        tp.t_state_set(TS_ISOPEN);
        assert_eq!(sc.rx_push(u32::from(b'i')), RxStep::Stored);
        sc.softint();
        // The ring swapped and emptied; raw input (no ICANON): both characters queued.
        assert_eq!(sc.ibuf.load(Ordering::Relaxed), 1);
        assert_eq!(sc.ibufp.load(Ordering::Relaxed), 0);
        assert_eq!(tp.t_rawq.c_cc.get(), 2);
        assert_eq!(tp.t_rawq.getc(), i32::from(b'h'));
        assert_eq!(tp.t_rawq.getc(), i32::from(b'i'));
    }

    #[test]
    fn opens_set_the_termios_and_a_refused_open_keeps_the_ttys_name() {
        let _g = memory();
        let p = setup(4203);
        let sc = port(28, Hw::default());
        assert_eq!(pluartopen(tty_dev(28), 0, 0, p), Ok(()));
        let tp = pluarttty::<Kg>(tty_dev(28)).unwrap();
        assert!(tp.t_state_isset(TS_ISOPEN | TS_CARR_ON));
        assert_eq!(tp.t_ospeed(), B38400 as i32);
        assert_eq!(tp.t_cflag(), TTYDEF_CFLAG);
        assert_eq!(tp.t_dev.get(), tty_dev(28));

        // The cua while the tty is open: EBUSY, and the tty keeps its name (the C's slip at
        // pluart.c:579, fixed: the deviations).
        assert_eq!(pluartopen(cua_dev(28), 0, 0, p), Err(Errno::EBUSY));
        assert_eq!(tp.t_dev.get(), tty_dev(28));
        assert!(!sc.cua.load(Ordering::Relaxed));

        // TS_XCLUDE: only the superuser opens it again.
        tp.t_state_set(TS_XCLUDE);
        let user = thread_of(4204);
        let mut ids = crate::proc::cred::Ucred::new();
        ids.cr_uid.set(1000);
        drop(
            user.process()
                .set_ucred(crate::proc::cred::CredRef::new(ids)),
        );
        drop(user.set_cred(user.process().ucred()));
        assert_eq!(pluartopen(tty_dev(28), 0, 0, user), Err(Errno::EBUSY));
        assert_eq!(tp.t_dev.get(), tty_dev(28));
        tp.t_state_clr(TS_XCLUDE);

        // The ioctls: the modem ones accepted and ignored, TIOCSFLAGS the superuser's.
        let mut word = [0u8; 4];
        assert_eq!(pluartioctl(tty_dev(28), TIOCMGET, &mut word, 0, p), Ok(()));
        assert_eq!(
            pluartioctl(tty_dev(28), TIOCSFLAGS, &mut word, 0, p),
            Ok(())
        );
        assert_eq!(
            pluartioctl(tty_dev(28), TIOCSFLAGS, &mut word, 0, user),
            Err(Errno::EPERM)
        );
        assert_eq!(
            pluartioctl(tty_dev(28), 0x2000_7a00, &mut word, 0, p),
            Err(Errno::ENOTTY)
        );

        assert_eq!(pluartclose(tty_dev(28), 0, 0, Some(p)), Ok(()));
        assert!(!tp.t_state_isset(TS_ISOPEN));

        // The cua alone, then the tty non-blocking while the cua is busy: EBUSY.
        assert_eq!(pluartopen(cua_dev(28), 0, 0, p), Ok(()));
        assert_eq!(tp.t_dev.get(), cua_dev(28));
        assert_eq!(pluartopen(tty_dev(28), O_NONBLOCK, 0, p), Err(Errno::EBUSY));
        assert_eq!(
            tp.t_dev.get(),
            cua_dev(28),
            "a refused tty open renames nothing"
        );
        assert_eq!(pluartclose(cua_dev(28), 0, 0, Some(p)), Ok(()));
    }

    /// pluart(4)'s row of the switch: the tty it answers is the port's, counted; no tty, no
    /// filter (`ENXIO`); the console port's attach finds the major of the slot the row took.
    #[test]
    fn the_row_answers_a_counted_tty_and_the_console_finds_its_major() {
        let _g = memory();
        let _c = crate::dev::cons::cons_test_lock();
        let p = setup(4206);
        static ROW8: PluartRow<Kg> = PluartRow::NEW;
        static SLOT: SerialSlot<Kg> = SerialSlot::new(&crate::dev::conf::NotDef);
        assert!(SLOT.take(&ROW8));
        crate::fs::spec::DevSwitch::<Kg>::register_rows(&[(8, &SLOT)]);
        let row: &dyn CharDevice<Kg> = &ROW8;
        assert_eq!(row.kind(), DevKind::Tty);

        let sc = port(30, Hw::default());
        assert!(row.tty(tty_dev(30)).is_none(), "not opened yet");
        let _ = crate::file::event::kqueue_init::<Kg>();
        let kq = crate::file::event::kqueue_alloc::<Kg>(p.process().fd_ref()).unwrap();
        let hold = crate::file::event::test_knote(&kq, 1);
        assert_eq!(row.kqfilter(tty_dev(30), hold.kn()), Err(Errno::ENXIO));
        crate::file::event::test_knote_drop(&kq, hold);

        assert_eq!(row.open(tty_dev(30), 0, 0, p), Ok(()));
        let tp = row.tty(tty_dev(30)).unwrap();
        assert!(ptr::eq(&*tp, sc.tty().unwrap()));
        let count = PoolArc::count(&tp);
        drop(row.tty(cua_dev(30)).unwrap());
        assert_eq!(PoolArc::count(&tp), count);
        assert_eq!(row.stop(&tp, 0), Ok(()));
        // `d_ioctl`, `d_read` and `d_write` of an open port are the driver's, not the
        // default's ENODEV.
        let mut lines = [0u8; 4];
        assert_eq!(row.ioctl(tty_dev(30), TIOCMGET, &mut lines, 0, p), Ok(()));
        let mut iov = [Iovec::default()];
        let mut uio = Uio::<Kg>::kernel_read(&mut iov, &mut [], None);
        assert_eq!(
            row.read(tty_dev(30), &mut uio, IO_NDELAY),
            Err(Errno::EAGAIN)
        );
        let mut iov = [Iovec::default()];
        let mut uio = Uio::<Kg>::kernel_write(&mut iov, &[], None);
        assert_eq!(row.write(tty_dev(30), &mut uio, IO_NDELAY), Ok(()));
        assert_eq!(row.close(tty_dev(30), 0, 0, Some(p)), Ok(()));

        let id = crate::dev::cons::cn_register(&PLUARTCN, &PLUARTCONS, 0);
        crate::dev::cons::cn_select(id);
        port(31, Hw::default()).attach_common(true);
        let cn = crate::dev::cons::cn_entry(id);
        assert_eq!(cn.cn_dev.get(), tty_dev(31));
        cn.cn_dev.set(sysdefs::base::param::NODEV);
    }

    #[test]
    fn the_console_is_polled_from_its_own_mapping() {
        let _g = memory();
        let _c = CONS_NODE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let p = setup(4205);
        let frame = device_frame();
        assert_eq!(cons_node(), 0);
        assert_eq!(pluartcngetc(), 0, "before the console is attached");
        assert_eq!(
            pluartcnattach(77, frame, B115200 as i32, TTYDEF_CFLAG),
            Ok(())
        );
        assert_eq!(
            pluartcnattach(77, frame, B115200 as i32, TTYDEF_CFLAG),
            Err(Errno::EBUSY)
        );
        assert_eq!(cons_node(), 77);
        let cons = CONS.get().unwrap();
        // The FIFO is off; a character with its error bits reads as its data bits.
        assert_eq!(cons.read(UART_LCR_H) & UART_LCR_H_FEN, 0);
        cons.write(UART_DR, UART_DR_FE | 0x5a);
        assert_eq!(pluartcngetc(), 0x5a);
        pluartcnputc(0x1_41);
        assert_eq!(cons.read(UART_DR), 0x41);

        // A console port opens at the console's rate and c_cflag.
        let sc = port(29, Hw::default());
        sc.console.store(true, Ordering::Relaxed);
        assert_eq!(pluartopen(tty_dev(29), 0, 0, p), Ok(()));
        let tp = sc.tty().unwrap();
        assert_eq!(tp.t_ospeed(), B115200 as i32);
        assert_eq!(tp.t_cflag(), TTYDEF_CFLAG);
        assert_eq!(pluartclose(tty_dev(29), 0, 0, Some(p)), Ok(()));
    }
}
/* </TESTS> */
