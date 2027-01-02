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
 * Copyright (c) 1998
 *	Matthias Drochner.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! pckbc(4), the PC's keyboard controller (i8042): two slots, the keyboard's and the mouse's (aux),
//! behind one data port and one status and command port.
//!
//! Upstream: sys/dev/ic/pckbc.c @ 3ce1f3f79392
//! Upstream: sys/dev/ic/pckbcvar.h @ 3ce1f3f79392
//! LZ: sys/dev/ic/pckbc.rs@e8249449d905
//! LZ: sys/dev/ic/pckbcvar.rs@e8249449d905
//!
//! The controller's attachment (`kernel::dev::isa::pckbc_isa`) maps the ports and calls
//! [`Pckbc::attach`], which asks what is on each slot. A device's driver gets the controller and its
//! slot as its arguments ([`PckbcAttachArgs`]), and talks with its device in one of two ways: a
//! command whose answer is polled for, wherever the interrupt is ([`Pckbc::poll_cmd`],
//! autoconfiguration's and an open's), or one that waits its turn in the slot's queue and is
//! answered from the interrupt ([`Pckbc::enqueue_cmd`]). What the device says on its own goes to
//! the driver's [`PckbcInput`].
//!
//! ## Deviations
//! - `PCKBC_CANT_TRANSLATE` and the two scan code sets behind it are sparc64's, so
//!   [`Pckbc::xt_translation`] has no table to answer with.
//! - Every loop that a device could keep going by talking is bounded: the interrupt's and the clean
//!   up's ([`BURST`]), and a polled command answered with anything but an answer ([`LOST_MAX`],
//!   `EIO`, or `ENXIO` when a self test's result is among it) (OPENBSD_BUGS 1830).
//! - An asynchronous command keeps its timeout when another one, before it in a queue, is answered
//!   (OPENBSD_BUGS 1831).
//! - A synchronous command whose answer comes as its second runs out has it (OPENBSD_BUGS 1832).
//! - A command for a slot with no device is `ENXIO`.
//! - A polled command has its slot to itself until it is over, and so have the questions to the
//!   controller about its translation and its reset: the interrupt leaves that slot's bytes to it, the
//!   commands queued before it are answered first, those queued meanwhile go after it, and another
//!   processor's waits. What either device says on its own meanwhile is its driver's
//!   (OPENBSD_BUGS 1843).
//! - The commands that were queued before a polled one have a second ([`SETTLE_MS`]) to be answered
//!   when it begins, and are thrown away then, with the line of the timeout. One that is queued
//!   during it has its second from then on, as always. But if one that was there before is never
//!   answered, what an input handler queued behind it is thrown away with it, as by the timeout.
//! - A byte that is left when a polled command is over answers no command that was queued meanwhile:
//!   it is the driver's.
//! - A controller whose status does not tell its own answers from the keyboard's gives its command
//!   byte as one of the keyboard's. So on one that does not translate, a key that arrives just before
//!   the answer is taken for it.
//! - A polled command's byte is sent again after something that is no answer only if none follows
//!   within [`ANSWER_MS`].
//! - While a slot is polled (the console's, from ddb and the boot's questions) a command for it is run
//!   at once and polled for, and the queue is left as it is, whoever waits in it. An answer that a
//!   poll finds is recorded and nobody is woken: whoever waits finds it done when its second is over.
//! - In ddb or after a panic a byte left when the polling ends waits for the poll timeout: the
//!   drivers' locks may be of a processor that is stopped. At any other time it is read at once.
//! - A console controller that did not become the console keeps its ports, and the attachment takes
//!   them over.
//!
//! ## Redesign
//! - The tag (`pckbc_tag_t`, `struct pckbc_internal`) is a [`Pckbc`] that lives for ever, and its
//!   functions are its methods. `struct pckbc_softc` holds which one is the device's.
//! - `inputhandler[]`, `inputarg[]` and `subname[]` are a [`PckbcInput`] for each slot, set once. A
//!   slot whose device nobody drives has none, and what it says is dropped.
//! - The queues and every conversation of more than one access are behind one mutex at `IPL_TTY`, the
//!   C's `spltty()`: the interrupt takes it for each byte, a polled command for each byte that it
//!   sends and each look at the status. It is never held over a wait for the device, over a call of a
//!   driver, or while a command sleeps.
//! - Who has a slot's answers is decided under that mutex: a polled command holds a [`Turn`] of the
//!   slot, apart from the polling of ddb and the console, which a command neither starts nor ends.
//! - Whoever polls does not wait for ever for that mutex, whose holder may be a processor that ddb
//!   stopped: it goes on without it, and without touching the queue.
//! - A slot's descriptors are an array and its two `TAILQ`s the order of the queued ones and an owner
//!   for each ([`Owner`]).

use alloc::boxed::Box;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use hal::cpu::intr::{IPL_TTY, InIrq, splraise};
use hal::dev::mmio::Untyped;
use hal::dev::regs::BusRegs;
use hal::mem::malloc::{M_WAITOK, MArc, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::once::OnceStatic;
use hal::sync::sleep::wakeup;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::autoconf::config_found_sm;
use crate::dev::device::{Aux, Bus, DevRef, M_DEVBUF, Match, QUIET, UnitTable};
use crate::dev::ic::i8042reg::{
    K_LDCMDBYTE, K_RDCMDBYTE, KBC_AUXDISABLE, KBC_AUXECHO, KBC_AUXENABLE, KBC_AUXWRITE,
    KBC_KBDDISABLE, KBC_KBDENABLE, KBC_SELFTEST, KBDATAP, KBS_AUXDATA, KBS_DIB, KBS_IBF, KC8_CPU,
    KC8_KENABLE, KC8_MENABLE, KC8_TRANS,
};
use crate::dev::pio;
use crate::dev::usb::ukbd::ukbd_cnattach;
use crate::dev::wscons::wskbd::wskbd_cndetach;
use crate::time::clock::delay;
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// `KBC_DEVCMD_ACK`: the device took the byte.
const KBC_DEVCMD_ACK: u8 = 0xfa;
/// `KBC_DEVCMD_RESEND`: the device wants it again.
const KBC_DEVCMD_RESEND: u8 = 0xfe;
/// `KBC_DEVCMD_BAT_DONE`: the device's self test passed.
const KBC_DEVCMD_BAT_DONE: u8 = 0xaa;
/// `KBC_DEVCMD_BAT_FAIL`: it failed.
const KBC_DEVCMD_BAT_FAIL: u8 = 0xfc;

/// `PCKBC_NEED_AUXWRITE`: need the auxwrite command to find aux.
pub const PCKBC_NEED_AUXWRITE: i32 = 0x0001;
/// `PCKBCF_FORCE_KEYBOARD_PRESENT`: the row's flag for a controller with no keyboard to be found.
pub const PCKBCF_FORCE_KEYBOARD_PRESENT: i32 = 0x0001;
/// `PCKBCCF_SLOT`: the locator that names a slot.
const PCKBCCF_SLOT: usize = 0;
/// `PCKBCCF_SLOT_DEFAULT`: any slot.
const PCKBCCF_SLOT_DEFAULT: i64 = -1;

/// `PCKBC_NSLOTS`.
pub const PCKBC_NSLOTS: usize = 2;
/// `NCMD`: how many commands a slot can have on their way.
const NCMD: usize = 5;
/// How many bytes one interrupt, or one clean up, reads at most: far more than the devices can say
/// while it runs.
const BURST: usize = 256;
/// How many bytes that are no answer a polled command puts up with.
const LOST_MAX: u32 = 100;
/// How often whoever polls asks for the queues' mutex, 10 microseconds apart, before it goes on
/// without it.
const TRIES: u32 = 100;
/// How many milliseconds a polled command waits for what was on its way before it: a command's second.
const SETTLE_MS: u32 = 1000;
/// How many milliseconds a device has for its answer once it said something else: it owes one 20 after
/// the byte.
const ANSWER_MS: u32 = 25;
/// How many milliseconds a polled command waits for the one that has its slot, before its panic: only
/// an input handler that polls one inside another finds the slot taken, and it waits for itself
/// ([`Pckbc::turn`]).
const TURN_MS: u32 = if cfg!(test) { 100 } else { 60_000 };

/// [`hal::cpu::past_caring`]. A host test says it of its own thread, since the kernel's word is every
/// test's.
fn past_caring() -> bool {
    #[cfg(test)]
    if testkbc::in_ddb() {
        return true;
    }
    hal::cpu::past_caring()
}

/// `pckbc_slot_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PckbcSlot {
    /// `PCKBC_KBD_SLOT`.
    Kbd = 0,
    /// `PCKBC_AUX_SLOT`.
    Aux = 1,
}

impl PckbcSlot {
    /// `pckbc_slot_names[]`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Kbd => "kbd",
            Self::Aux => "aux",
        }
    }
}

/// What a slot's driver does with the bytes that its device says on its own (`pckbc_inputfcn`).
pub trait PckbcInput: Send + Sync {
    /// One byte, at `IPL_TTY` with the kernel lock held and no lock of the controller's. It may queue a
    /// command ([`Pckbc::enqueue_cmd`]) and never polls one: the byte may come in the middle of a
    /// polled command, whose end that one would wait for.
    fn input(&self, data: u8);
}

/// The controller's two ports.
struct Ports {
    /// `t_ioh_d`: the data port.
    data: BusRegs<Untyped>,
    /// `t_ioh_c`: the status and command port.
    cmd: BusRegs<Untyped>,
}

impl Ports {
    /// The two ports of the controller at `addr`, the second `cmd_offset` after the first.
    fn map(addr: u16, cmd_offset: usize) -> Result<Self, Errno> {
        let data = pio::map(u64::from(addr) + KBDATAP as u64, 1)?;
        match pio::map(u64::from(addr) + cmd_offset as u64, 1) {
            Ok(cmd) => Ok(Self {
                data: BusRegs::Port(data),
                cmd: BusRegs::Port(cmd),
            }),
            Err(e) => {
                pio::unmap(data);
                Err(e)
            }
        }
    }

    /// Gives them back.
    fn unmap(self) {
        for r in [self.cmd, self.data] {
            if let BusRegs::Port(io) = r {
                pio::unmap(io);
            }
        }
    }

    /// The status register (`KBS_*`).
    fn status(&self) -> u8 {
        self.cmd.read_at(0)
    }

    /// The byte that the status says is there, `KBD_DELAY` after it said so.
    fn take(&self) -> u8 {
        delay(8);
        self.data.read_at(0)
    }

    /// `pckbc_wait_output`: whether the controller took what it was told before.
    fn wait_output(&self) -> bool {
        for _ in 0..100_000 {
            if self.status() & KBS_IBF == 0 {
                delay(8);
                return true;
            }
        }
        false
    }

    /// `pckbc_send_cmd`: the command `val` for the controller; whether it went.
    fn send_cmd(&self, val: u8) -> bool {
        let ready = self.wait_output();
        if ready {
            self.cmd.write_at(0, val);
        }
        ready
    }

    /// The byte `val` at the data port, once it is free; whether it went.
    fn send_data(&self, val: u8) -> bool {
        let ready = self.wait_output();
        if ready {
            self.data.write_at(0, val);
        }
        ready
    }

    /// `pckbc_send_devcmd`: the byte `val` for the device on `slot`; whether it went.
    fn send_devcmd(&self, slot: PckbcSlot, val: u8) -> bool {
        (slot == PckbcSlot::Kbd || self.send_cmd(KBC_AUXWRITE)) && self.send_data(val)
    }

    /// One look of `pckbc_poll_data1`: `slot`'s byte, if there is one. The other slot's is lost.
    /// `checkaux` says that the status tells them apart.
    fn look(&self, slot: PckbcSlot, checkaux: bool) -> Option<u8> {
        let stat = self.status();
        if stat & KBS_DIB == 0 {
            return None;
        }
        let c = self.take();
        let aux = stat & KBS_AUXDATA != 0;
        let ours = match slot {
            PckbcSlot::Aux => checkaux && aux,
            PckbcSlot::Kbd => !aux,
        };
        ours.then_some(c)
    }

    /// `pckbc_poll_data1`, before there is a [`Pckbc`]: the keyboard slot's next byte, waited for
    /// about 100 milliseconds.
    fn poll_data1(&self) -> Option<u8> {
        for _ in 0..100 {
            if let Some(c) = self.look(PckbcSlot::Kbd, false) {
                return Some(c);
            }
            delay(1000);
        }
        None
    }

    /// The probe's question: the controller emptied and told to test itself (`KBC_SELFTEST`), which a
    /// good one answers with 0x55. What another one says is printed.
    fn selftest(&self) -> bool {
        // flush KBC
        let _ = self.poll_data1();
        if !self.send_cmd(KBC_SELFTEST) {
            return false;
        }
        let res = self.poll_data1();
        if res != Some(0x55) {
            printf(format_args!(
                "kbc selftest: {:x}\n",
                res.map_or(-1, i32::from)
            ));
            return false;
        }
        true
    }
}

/// Whose a command's descriptor is (`KBC_CMDFLAG_SYNC`, and the free queue).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    /// Nobody's (`freequeue`).
    Free,
    /// The queue's: it is free again once it is answered.
    Async,
    /// A sleeper's, who frees it once awake.
    Sync,
}

/// `struct pckbc_devcmd`: one command for a device.
#[derive(Clone, Copy, Debug)]
struct DevCmd {
    /// `cmd[]`: what to say.
    cmd: [u8; 4],
    /// `cmdlen`.
    cmdlen: u8,
    /// `cmdidx`: how much of it the device took.
    cmdidx: u8,
    /// `retries`: how often it asked for a byte again.
    retries: u8,
    /// `response[]`: what it answers.
    response: [u8; 4],
    /// `responselen`.
    responselen: u8,
    /// `responseidx`: how much came.
    responseidx: u8,
    /// `status`.
    status: Result<(), Errno>,
    /// Whose it is.
    owner: Owner,
    /// Whether the device had its last word on it.
    done: bool,
}

/// What a polled command is told, and how a queued one goes on after an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Next {
    /// The byte is no answer.
    NotOurs,
    /// The next byte, or the same one again.
    Send,
    /// More is to come from the device.
    Wait,
    /// It is over, well or not (`status`).
    Done,
}

impl DevCmd {
    /// A descriptor that is nobody's.
    const FREE: Self = Self {
        cmd: [0; 4],
        cmdlen: 0,
        cmdidx: 0,
        retries: 0,
        response: [0; 4],
        responselen: 0,
        responseidx: 0,
        status: Ok(()),
        owner: Owner::Free,
        done: false,
    };

    /// The command `cmd`, which the device answers with `responselen` bytes. `EINVAL` when either is
    /// more than four.
    fn new(cmd: &[u8], responselen: usize, owner: Owner) -> Result<Self, Errno> {
        let mut c = Self::FREE;
        if responselen > c.response.len() {
            return Err(Errno::EINVAL);
        }
        c.cmd
            .get_mut(..cmd.len())
            .ok_or(Errno::EINVAL)?
            .copy_from_slice(cmd);
        c.cmdlen = cmd.len() as u8;
        c.responselen = responselen as u8;
        c.owner = owner;
        Ok(c)
    }

    /// The byte of the command that is to be sent; none once the device took them all.
    fn next_byte(&self) -> Option<u8> {
        let all = &self.cmd[..usize::from(self.cmdlen).min(self.cmd.len())];
        all.get(usize::from(self.cmdidx)).copied()
    }

    /// The byte `data` of its answer kept.
    fn take(&mut self, data: u8) {
        if let Some(r) = self.response.get_mut(usize::from(self.responseidx)) {
            *r = data;
        }
        self.responseidx += 1;
    }

    /// Whether the device still owes a part of its answer.
    fn owes(&self) -> bool {
        self.responseidx < self.responselen
    }

    /// The first half of `pckbc_cmdresponse`: what `data` means for this command.
    fn answered(&mut self, data: u8) -> Next {
        if self.next_byte().is_some() {
            match data {
                KBC_DEVCMD_RESEND if self.retries < 5 => {
                    // try again last command
                    self.retries += 1;
                    return Next::Send;
                }
                KBC_DEVCMD_RESEND => self.status = Err(Errno::ENXIO),
                KBC_DEVCMD_ACK => {
                    self.cmdidx += 1;
                    if self.next_byte().is_some() {
                        return Next::Send;
                    }
                    if self.owes() {
                        return Next::Wait;
                    }
                }
                _ => return Next::NotOurs,
            }
        } else if self.owes() {
            self.take(data);
            if self.owes() {
                return Next::Wait;
            }
        } else {
            return Next::NotOurs;
        }
        self.done = true;
        Next::Done
    }

    /// The answer copied out, if `resp` has room for it.
    fn answer(&self, resp: &mut [u8]) {
        for (r, &v) in resp.iter_mut().zip(&self.response) {
            *r = v;
        }
    }
}

/// The queue of one slot (`struct pckbc_slotdata`).
struct SlotQueue {
    /// `cmds[]`.
    cmds: [DevCmd; NCMD],
    /// `cmdqueue`: which of them are on their way, the first `len`.
    order: [u8; NCMD],
    /// How many.
    len: u8,
}

impl SlotQueue {
    /// Nothing on its way.
    const EMPTY: Self = Self {
        cmds: [DevCmd::FREE; NCMD],
        order: [0; NCMD],
        len: 0,
    };

    /// `TAILQ_FIRST(&q->cmdqueue)`: the one that is being answered.
    fn first(&self) -> Option<usize> {
        (self.len > 0).then(|| usize::from(self.order[0]))
    }

    /// `cmd` in a free descriptor, the last of the queue; which one. `ENOMEM` when there is none.
    fn push(&mut self, cmd: DevCmd) -> Result<usize, Errno> {
        let i = self.cmds.iter().position(|c| c.owner == Owner::Free);
        let i = i.ok_or(Errno::ENOMEM)?;
        self.cmds[i] = cmd;
        // A queued descriptor is not free, so there is room for one that is.
        self.order[usize::from(self.len)] = i as u8;
        self.len += 1;
        Ok(i)
    }

    /// The descriptor `i` off the queue, if it was on it; one that is the queue's is free.
    fn remove(&mut self, i: usize) {
        let queued = &self.order[..usize::from(self.len)];
        if let Some(at) = queued.iter().position(|&o| usize::from(o) == i) {
            self.order.copy_within(at + 1.., at);
            self.len -= 1;
        }
        if self.cmds[i].owner == Owner::Async {
            self.cmds[i].owner = Owner::Free;
        }
    }

    /// `pckbc_cleanqueue`: every command thrown away. A sleeper frees its own.
    fn clean(&mut self) {
        while let Some(i) = self.first() {
            self.remove(i);
        }
    }

    /// Whether a command that nobody waits for is on its way.
    fn has_async(&self) -> bool {
        self.cmds.iter().any(|c| c.owner == Owner::Async)
    }
}

/// Both slots' queues, behind the controller's mutex.
struct Queues([SlotQueue; PCKBC_NSLOTS]);

/// What there is about a slot beside its queue.
struct Slot {
    /// Whether it has a queue (`t_slotdata[slot] != NULL`): a device, or one that is ignored.
    active: AtomicBool,
    /// `polling`: don't read data port in interrupt handler.
    polling: AtomicBool,
    /// Whether a polled command has the slot ([`Turn`]): what its device says is that command's.
    /// Written under the queues' mutex, under which the interrupt asks.
    commanded: AtomicBool,
    /// `inputhandler[slot]` with its argument.
    handler: OnceStatic<Box<dyn PckbcInput>>,
}

impl Slot {
    /// One with no device yet.
    const fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
            polling: AtomicBool::new(false),
            commanded: AtomicBool::new(false),
            handler: OnceStatic::new(),
        }
    }
}

/// `struct pckbc_internal`: a controller, for as long as the kernel runs.
pub struct Pckbc {
    /// `t_ioh_d`, `t_ioh_c`.
    ports: Ports,
    /// `t_addr`.
    addr: u16,
    /// `t_flags`: `PCKBC_NEED_AUXWRITE`.
    flags: i32,
    /// `t_cmdbyte`: shadow.
    cmdbyte: AtomicU8,
    /// `t_haveaux`: controller has an aux port.
    haveaux: AtomicBool,
    /// `t_slotdata[]` but for the queues, and the softc's handlers.
    slots: [Slot; PCKBC_NSLOTS],
    /// `t_sc->sc_dv.dv_xname`, once it is a device's.
    xname: OnceStatic<[u8; 16]>,
    /// `t_cleanup`: a queued command that nobody waits for was not answered.
    cleanup: OnceStatic<MBox<Timeout>>,
    /// `t_poll`: the interrupt's work each second, whatever the interrupt does.
    poll: OnceStatic<MBox<Timeout>>,
    /// The commands on their way.
    queues: Mutexed<Queues>,
}

/// A slot while a polled command has it: nobody else reads what its device says, whatever processor the
/// interrupt is on. Dropped, what is left in the controller is read, and then the commands that were
/// queued meanwhile go.
struct Turn<'a> {
    t: &'a Pckbc,
    slot: PckbcSlot,
    /// Whether a queued command was on its way when it began: one that is queued later is not sent.
    behind: bool,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let Self { t, slot, .. } = *self;
        // A late answer is to this command and not to a queued one, none of which is sent before the
        // controller is found empty. With that, and under the same lock, the slot is the interrupt's.
        // There would be no other interrupt for a byte that stayed.
        for n in 0..=BURST {
            let mut q = t.step();
            let Some((from, data, told)) = q
                .as_mut()
                .filter(|_| n < BURST && !past_caring() && t.poll.is_set())
                .and_then(|q| t.left(slot, q))
            else {
                t.slot(slot).commanded.store(false, Ordering::Relaxed);
                if let Some(q) = q.as_mut()
                    && !past_caring()
                {
                    t.start(q, slot);
                }
                break;
            };
            drop(q);
            t.hand(told.then_some((from, data)));
        }
    }
}

/// The controller as the argument of its interrupts and its timeouts.
struct PckbcRef(&'static Pckbc);

/// `pckbc_consdata`: the console keyboard's controller, once `pckbc_cnattach` found one.
static PCKBC_CONS: OnceStatic<Pckbc> = OnceStatic::new();
/// `pckbc_console`: whether the console's keyboard is on it.
static PCKBC_CONSOLE: AtomicBool = AtomicBool::new(false);
/// `pckbc_console_attached`: whether a device took it.
static PCKBC_CONSOLE_ATTACHED: AtomicBool = AtomicBool::new(false);

/// `pckbc_cd.cd_devs`.
pub static PCKBC_UNITS: UnitTable = UnitTable::new();

/// `struct pckbc_softc`.
pub struct PckbcSoftc {
    /// `id`: its controller, once attached.
    id: OnceStatic<&'static Pckbc>,
}

impl PckbcSoftc {
    /// A softc before the attach.
    #[allow(clippy::new_without_default)] // the C's zeroed softc, made by autoconfiguration alone
    pub const fn new() -> Self {
        Self {
            id: OnceStatic::new(),
        }
    }

    /// `sc->id`.
    pub fn id(&self) -> Option<&'static Pckbc> {
        self.id.get().copied()
    }
}

/// `struct pckbc_attach_args`: what the controller offers a slot's driver.
pub struct PckbcAttachArgs {
    /// `pa_tag`.
    pub tag: &'static Pckbc,
    /// `pa_slot`.
    pub slot: PckbcSlot,
}

/// pckbc, as its children's bus.
pub struct PckbcBus;

impl Bus for PckbcBus {
    type Args = PckbcAttachArgs;
    const MISS: &'static str = "not at pckbc";
}

/// `pckbc_submatch_locators`: whether the row `m` is for the slot that is offered.
fn pckbc_submatch_locators(m: &Match, aux: &Aux<'_>) -> bool {
    let slot = m.row().loc(PCKBCCF_SLOT).unwrap_or(PCKBCCF_SLOT_DEFAULT);
    aux.downcast_ref::<PckbcAttachArgs>()
        .is_some_and(|pa| slot == PCKBCCF_SLOT_DEFAULT || slot == pa.slot as i64)
}

/// `pckbcprint`.
fn pckbcprint(aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    if let (None, Some(pa)) = (pnp, aux.downcast_ref::<PckbcAttachArgs>()) {
        printf(format_args!(" ({} slot)", pa.slot.name()));
    }
    QUIET
}

impl Pckbc {
    /// The controller behind `ports`, at `addr`, none of whose slots has a device yet. Its command
    /// byte is `KC8_CPU`: enable ports.
    fn new(ports: Ports, addr: u16, flags: i32) -> Self {
        Self {
            ports,
            addr,
            flags,
            cmdbyte: AtomicU8::new(KC8_CPU),
            haveaux: AtomicBool::new(false),
            slots: [const { Slot::new() }; PCKBC_NSLOTS],
            xname: OnceStatic::new(),
            cleanup: OnceStatic::new(),
            poll: OnceStatic::new(),
            queues: Mutexed::new(IPL_TTY, Queues([SlotQueue::EMPTY; PCKBC_NSLOTS])),
        }
    }

    /// Whether the controller at `addr`, its command port `cmd_offset` further, is one: the console's
    /// is; any other has to pass its self test.
    pub fn probe(addr: u16, cmd_offset: usize) -> bool {
        if let Some(cons) = pckbc_is_console(addr) {
            return PCKBC_CONSOLE.load(Ordering::Relaxed) || cons.ports.selftest();
        }
        let Ok(ports) = Ports::map(addr, cmd_offset) else {
            return false;
        };
        let ok = ports.selftest();
        ports.unmap();
        ok
    }

    /// The controller at `addr` for the device that attaches: the one that was looked at for the
    /// console, or a new one. `None` without its ports or memory.
    pub fn claim(addr: u16, cmd_offset: usize) -> Option<&'static Self> {
        if let Some(cons) = pckbc_is_console(addr) {
            PCKBC_CONSOLE_ATTACHED.store(true, Ordering::Relaxed);
            // t->t_cmdbyte was initialized by cnattach
            if !PCKBC_CONSOLE.load(Ordering::Relaxed) {
                cons.cmdbyte.store(KC8_CPU, Ordering::Relaxed);
            }
            return Some(cons);
        }
        let t = Self::new(Ports::map(addr, cmd_offset).ok()?, addr, 0);
        MBox::new(M_DEVBUF, M_WAITOK, t).map(|t| -> &'static Self { MBox::leak(t) })
    }

    /// `slot`'s part.
    fn slot(&self, slot: PckbcSlot) -> &Slot {
        &self.slots[slot as usize]
    }

    /// Whether `slot` has a queue.
    fn active(&self, slot: PckbcSlot) -> bool {
        self.slot(slot).active.load(Ordering::Acquire)
    }

    /// Whether whoever polls gets `slot`'s bytes.
    fn polling(&self, slot: PckbcSlot) -> bool {
        self.slot(slot).polling.load(Ordering::Relaxed)
    }

    /// Whether a polled command has `slot`.
    fn commanded(&self, slot: PckbcSlot) -> bool {
        self.slot(slot).commanded.load(Ordering::Relaxed)
    }

    /// `t_haveaux`.
    fn haveaux(&self) -> bool {
        self.haveaux.load(Ordering::Relaxed)
    }

    /// The controller is `dev` from now on.
    pub fn name(&self, dev: &DevRef) {
        let _ = self.xname.set(*dev.xname_bytes());
    }

    /// The device's name, for its interrupts.
    pub fn xname(&'static self) -> &'static str {
        let name = self.xname.get().map_or(&[][..], |n| &n[..]);
        let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        core::str::from_utf8(&name[..len]).unwrap_or("pckbc")
    }

    /// The controller for one step of a conversation that is polled for. `None`, after a millisecond,
    /// when a slot is polled, or in ddb or after a panic, and another processor does not let go: it is
    /// stopped.
    fn step(&self) -> Option<MutexedGuard<'_, Queues>> {
        #[cfg(test)]
        testkbc::between_steps();
        if !(self.polling(PckbcSlot::Kbd) || self.polling(PckbcSlot::Aux) || past_caring()) {
            return Some(self.queues.lock());
        }
        for _ in 0..TRIES {
            if let Some(q) = self.queues.lock_if_free() {
                return Some(q);
            }
            delay(10);
        }
        None
    }

    /// `slot` for a polled command, after another processor's. `None` for a slot that somebody polls
    /// already, who has all its bytes. `panic(9)` when the other command does not end: every caller
    /// but one has the kernel lock and no command sleeps, so it is this one that it waits for, from
    /// the slot's [`PckbcInput`]. The one is `boot -c`'s last [`Pckbc::set_poll`], where there is one
    /// processor and no driver.
    fn turn(&self, slot: PckbcSlot) -> Option<Turn<'_>> {
        if self.polling(slot) {
            return None;
        }
        for _ in 0..TURN_MS {
            {
                let q = self.step();
                // The other processor may be one that is stopped.
                if !self.commanded(slot) || past_caring() {
                    self.slot(slot).commanded.store(true, Ordering::Relaxed);
                    return Some(Turn {
                        t: self,
                        slot,
                        behind: q.is_some_and(|q| q.0[slot as usize].len > 0),
                    });
                }
            }
            delay(1000);
        }
        // Who has the slot is waiting for this one.
        kpanic(format_args!(
            "pckbc: the {} slot's input handler polled a command",
            slot.name()
        ));
    }

    /// What was on its way when `turn` began: the bytes that are there go where the interrupt would
    /// send them, and the queued commands are answered. Those that are not within their second are
    /// thrown away.
    fn settle(&self, turn: &Turn<'_>) {
        let (slot, mut behind) = (turn.slot, turn.behind);
        // The queue is left as it is, whoever waits in it.
        if past_caring() {
            return;
        }
        let (mut quiet, mut bytes) = (0, 0);
        while quiet < SETTLE_MS && bytes < BURST {
            let said = {
                let Some(mut q) = self.step() else {
                    return;
                };
                let stat = self.ports.status();
                let from = self.sender(stat);
                let said = if stat & KBS_DIB != 0 && (from == slot || !self.polled(from)) {
                    let data = self.ports.take();
                    // What a handler queued since is not sent yet: no byte of `slot`'s answers it.
                    let told = if from == slot && !behind {
                        self.active(slot)
                    } else {
                        !self.sort(&mut q, from, data)
                    };
                    Some(told.then_some((from, data)))
                } else {
                    None
                };
                behind &= q.0[slot as usize].len > 0;
                if said.is_none() && !behind {
                    return;
                }
                said
            };
            if let Some(input) = said {
                bytes += 1;
                self.hand(input);
            } else {
                quiet += 1;
                delay(1000);
            }
        }
        if !behind {
            return;
        }
        let late = self.step().is_some_and(|mut q| {
            let q = &mut q.0[slot as usize];
            let late = q.has_async();
            q.clean();
            late
        });
        if late {
            printf(format_args!("pckbc: command timeout\n"));
        }
    }

    /// A byte that is left when `slot`'s command is over, if there is one that nobody polls for: whose
    /// it is, and whether its driver is to be told. One of `slot`'s is no queued command's answer.
    fn left(&self, slot: PckbcSlot, q: &mut Queues) -> Option<(PckbcSlot, u8, bool)> {
        let stat = self.ports.status();
        let from = self.sender(stat);
        let others = if from == slot {
            self.polling(slot)
        } else {
            self.polled(from)
        };
        if stat & KBS_DIB == 0 || others {
            return None;
        }
        let data = self.ports.take();
        let told = if from == slot {
            self.active(slot)
        } else {
            !self.sort(q, from, data)
        };
        Some((from, data, told))
    }

    /// Whose the byte is that the status `stat` tells of.
    fn sender(&self, stat: u8) -> PckbcSlot {
        if self.haveaux() && stat & KBS_AUXDATA != 0 {
            PckbcSlot::Aux
        } else {
            PckbcSlot::Kbd
        }
    }

    /// Whether `slot`'s bytes are those of somebody who polls for them.
    fn polled(&self, slot: PckbcSlot) -> bool {
        self.commanded(slot) || self.active(slot) && self.polling(slot)
    }

    /// The byte `data` of `slot`'s, as the interrupt takes it: dropped when there is no device, or the
    /// answer to the command on its way. Whether it was one of those: any other is for the driver, by
    /// [`Self::hand`], once the queues are let go.
    fn sort(&self, q: &mut Queues, slot: PckbcSlot, data: u8) -> bool {
        // XXX do something for live insertion?
        !self.active(slot) || self.cmdresponse(q, slot, data, true)
    }

    /// A byte for its slot's driver, if it has one.
    fn hand(&self, input: Option<(PckbcSlot, u8)>) {
        if let Some((slot, data)) = input
            && let Some(h) = self.slot(slot).handler.get()
        {
            let _s = splraise(IPL_TTY);
            h.input(data);
        }
    }

    /// `pckbc_poll_data1`: `slot`'s next byte, polled for about 100 milliseconds.
    fn poll_data1(&self, slot: PckbcSlot, checkaux: bool) -> Option<u8> {
        self.poll_ms(slot, checkaux, 100)
    }

    /// `slot`'s next byte, polled for about `ms` milliseconds. One of the other slot's goes where the
    /// interrupt would send it.
    fn poll_ms(&self, slot: PckbcSlot, checkaux: bool, ms: u32) -> Option<u8> {
        for _ in 0..ms {
            match self.look(slot, checkaux) {
                Ok(c) => return Some(c),
                Err(other) => self.hand(other),
            }
            delay(1000);
        }
        None
    }

    /// One look of [`Self::poll_ms`]: `slot`'s byte, or else what the other slot's driver is to be
    /// told. The other slot's byte stays there for somebody who polls for it. It is lost when the
    /// status does not tell them apart (`checkaux`), or where its driver cannot be told: before the
    /// attachment, in ddb, and when it is the console that polls.
    fn look(&self, slot: PckbcSlot, checkaux: bool) -> Result<u8, Option<(PckbcSlot, u8)>> {
        let q = self.step();
        let stat = self.ports.status();
        if stat & KBS_DIB == 0 {
            return Err(None);
        }
        let from = self.sender(stat);
        let told = checkaux && self.haveaux() && from != slot && self.poll.is_set();
        let told = told && !self.polling(slot) && !self.polling(from) && !past_caring();
        if told && self.commanded(from) {
            return Err(None);
        }
        if !told {
            return self.ports.look(slot, checkaux).ok_or(None);
        }
        let data = self.ports.take();
        let input = q.is_some_and(|mut q| !self.sort(&mut q, from, data));
        Err(input.then_some((from, data)))
    }

    /// `pckbc_get8042cmd`: get the current command byte.
    fn get8042cmd(&self) -> bool {
        let sent = {
            let _q = self.step();
            self.ports.send_cmd(K_RDCMDBYTE)
        };
        let Some(data) = sent
            .then(|| self.poll_data1(PckbcSlot::Kbd, self.haveaux()))
            .flatten()
        else {
            return false;
        };
        self.cmdbyte.store(data, Ordering::Relaxed);
        true
    }

    /// `pckbc_put8042cmd`: pass command byte to keyboard controller (8042).
    fn put8042cmd(&self) -> bool {
        let _q = self.step();
        self.ports.send_cmd(K_LDCMDBYTE)
            && self.ports.send_data(self.cmdbyte.load(Ordering::Relaxed))
    }

    /// `pckbc_flush`: a byte that `slot` had to say, dropped.
    pub fn flush(&self, slot: PckbcSlot) {
        let _ = self.poll_data1(slot, self.haveaux());
    }

    /// `pckbc_poll_data`: `slot`'s next byte, for whoever polls; one that answers a command on its way
    /// is that command's and not returned.
    pub fn poll_data(&self, slot: PckbcSlot) -> Option<u8> {
        for _ in 0..100 {
            {
                let q = self.step();
                if let Some(c) = self.ports.look(slot, self.haveaux()) {
                    // we jumped into a running command - try to deliver the response
                    let taken = q.is_some_and(|mut q| self.cmdresponse(&mut q, slot, c, false));
                    return (!taken).then_some(c);
                }
            }
            delay(1000);
        }
        None
    }

    /// `pckbc_xt_translation`: set scancode translation on; whether the controller has it.
    pub fn xt_translation(&self) -> bool {
        if self.cmdbyte.load(Ordering::Relaxed) & KC8_TRANS != 0 {
            return true;
        }
        self.cmdbyte.fetch_or(KC8_TRANS, Ordering::Relaxed);
        let turn = self.turn(PckbcSlot::Kbd);
        if let Some(turn) = &turn {
            self.settle(turn);
        }
        // read back to be sure
        self.put8042cmd()
            && self.get8042cmd()
            && self.cmdbyte.load(Ordering::Relaxed) & KC8_TRANS != 0
    }

    /// `pckbc_slot_enable`.
    pub fn slot_enable(&self, slot: PckbcSlot, on: bool) {
        // pckbc_portcmd[]
        let cmd = match (slot, on) {
            (PckbcSlot::Kbd, true) => KBC_KBDENABLE,
            (PckbcSlot::Kbd, false) => KBC_KBDDISABLE,
            (PckbcSlot::Aux, true) => KBC_AUXENABLE,
            (PckbcSlot::Aux, false) => KBC_AUXDISABLE,
        };
        let sent = {
            let _q = self.step();
            self.ports.send_cmd(cmd)
        };
        if !sent {
            printf(format_args!(
                "pckbc_slot_enable({}) failed\n",
                i32::from(on)
            ));
        }

        if slot == PckbcSlot::Kbd {
            if on {
                self.poll_later();
            } else if let Some(t) = self.poll.get() {
                let _ = t.del();
            }
        }
    }

    /// `timeout_add_sec(&t->t_poll, 1)`.
    fn poll_later(&self) {
        if let Some(t) = self.poll.get() {
            let _ = t.as_pin().add_sec(1);
        }
    }

    /// `pckbc_set_poll`: whether `slot`'s bytes are read by whoever polls for them.
    pub fn set_poll(&self, slot: PckbcSlot, on: bool) {
        self.slot(slot).polling.store(on, Ordering::Relaxed);
        if !on {
            self.after_polling(past_caring());
        }
    }

    /// Polling is over: what an attached controller still has to say is read, since a byte in it holds
    /// up the interrupt line and there would be no other interrupt. `past_caring`, it is the poll
    /// timeout's.
    fn after_polling(&self, past_caring: bool) {
        // Its timeouts are made with the attachment.
        if !past_caring && self.poll.is_set() {
            let _ = self.service();
        }
    }

    /// `pckbc_poll_cmd1`: pass command to device, poll for ACK and data. What is no answer is
    /// `slot`'s driver's if the command has the slot (`turn`), and lost if not.
    fn poll_cmd1(&self, slot: PckbcSlot, cmd: &mut DevCmd, slow: bool, turn: bool) {
        // One second, or ten.
        let wait = |tries: u32| (0..tries).find_map(|_| self.poll_data1(slot, self.haveaux()));
        let mut lost = 0;

        while let Some(byte) = cmd.next_byte() {
            let sent = {
                let _q = self.step();
                self.ports.send_devcmd(slot, byte)
            };
            if !sent {
                printf(format_args!("pckbc_cmd: send error\n"));
                cmd.status = Err(Errno::EIO);
                return;
            }
            let mut got = wait(10);
            // A key that was on its way comes before the answer, which is still to come: the byte is
            // sent again only if it does not.
            let (mut other, mut bat) = (false, false);
            while let Some(c) = got
                && !matches!(c, KBC_DEVCMD_ACK | KBC_DEVCMD_RESEND)
            {
                // Some legacy free PCs keep returning Basic Assurance Test (BAT) instead of
                // something usable, so fail gracefully: there is no keyboard.
                bat |= matches!(c, KBC_DEVCMD_BAT_DONE | KBC_DEVCMD_BAT_FAIL);
                if lost >= LOST_MAX {
                    cmd.status = Err(if bat { Errno::ENXIO } else { Errno::EIO });
                    return;
                }
                lost += 1;
                other = true;
                if turn && self.active(slot) && !past_caring() {
                    self.hand(Some((slot, c)));
                }
                got = self.poll_ms(slot, self.haveaux(), ANSWER_MS);
            }
            match got {
                Some(KBC_DEVCMD_ACK) => cmd.cmdidx += 1,
                None if !other => {
                    cmd.status = Err(Errno::EIO);
                    return;
                }
                None if !bat => {}
                _ => {
                    if cmd.retries >= 5 {
                        cmd.status = Err(Errno::ENXIO);
                        return;
                    }
                    cmd.retries += 1;
                }
            }
        }

        while cmd.owes() {
            let Some(c) = wait(if slow { 100 } else { 10 }) else {
                cmd.status = Err(Errno::ETIMEDOUT);
                return;
            };
            cmd.take(c);
        }
    }

    /// `pckbc_poll_cmd`: the command `cmd` for `slot`'s device, polled for its answer, which fills
    /// `resp`. For use in autoconfiguration. `slow` gives the answer ten seconds and not one.
    /// `EINVAL` when either is more than four bytes; `EIO` when the device does not take the command,
    /// `ENXIO` when it keeps asking for it again or saying that it was reset, `ETIMEDOUT` when the answer does not come.
    pub fn poll_cmd(
        &self,
        slot: PckbcSlot,
        cmd: &[u8],
        resp: &mut [u8],
        slow: bool,
    ) -> Result<(), Errno> {
        let mut nc = DevCmd::new(cmd, resp.len(), Owner::Sync)?;
        {
            let turn = self.turn(slot);
            if let Some(turn) = &turn {
                self.settle(turn);
            }
            self.poll_cmd1(slot, &mut nc, slow, turn.is_some());
        }
        nc.status?;
        nc.answer(resp);
        Ok(())
    }

    /// The hard half of `pckbc_cleanup`: every command thrown away, and what the devices still had to
    /// say, but to a polled command. Clean queues and data port. XXX could be less invasive.
    fn clean(&self, q: &mut Queues) {
        q.0.iter_mut().for_each(SlotQueue::clean);
        for _ in 0..BURST {
            let stat = self.ports.status();
            if stat & KBS_DIB == 0 || self.commanded(self.sender(stat)) {
                break;
            }
            let _ = self.ports.take();
        }
        // reset KBC?
    }

    /// `pckbc_cleanup`: the timeout of the commands that nobody waits for.
    fn cleanup(&self) {
        let late = {
            let mut q = self.queues.lock();
            // A poll may have had the answer.
            let late = q.0.iter().any(|q| q.len > 0);
            if late {
                self.clean(&mut q);
            }
            late
        };
        if late {
            printf(format_args!("pckbc: command timeout\n"));
        }
    }

    /// `pckbc_stop`: stop the keyboard controller when we are going to suspend.
    pub fn stop(&self) {
        if let Some(t) = self.poll.get() {
            let _ = t.del();
        }
        self.queues.lock().0.iter_mut().for_each(SlotQueue::clean);
        if let Some(t) = self.cleanup.get() {
            let _ = t.del();
        }
    }

    /// `pckbc_reset`: reset the keyboard controller in a violent fashion; normally done after
    /// suspend/resume when we do not trust the machine.
    pub fn reset(&self) {
        let turn = self.turn(PckbcSlot::Kbd);
        let _ = self.poll_data1(PckbcSlot::Kbd, false);
        // KBC selftest
        let sent = {
            let _q = self.step();
            self.ports.send_cmd(KBC_SELFTEST)
        };
        if !sent {
            return;
        }
        let _ = self.poll_data1(PckbcSlot::Kbd, false);
        let _ = self.put8042cmd();
        drop(turn);
        let _ = self.service();
    }

    /// `pckbc_start`: the first command of `slot`'s queue sent, its next byte. Pass command to device
    /// during normal operation.
    fn start(&self, q: &mut Queues, slot: PckbcSlot) {
        let q = &q.0[slot as usize];
        if let Some(byte) = q.first().and_then(|i| q.cmds[i].next_byte())
            && !self.ports.send_devcmd(slot, byte)
        {
            printf(format_args!("pckbc_start: send error\n"));
            // XXX what now?
        }
    }

    /// `pckbc_cmdresponse`: handle command responses coming in asynchronously; whether `data` was the
    /// answer to a command of `slot`'s. Who waits for it is woken, and the timeouts are told, with
    /// `wake`: not from a poll, which may be ddb's.
    fn cmdresponse(&self, q: &mut Queues, slot: PckbcSlot, data: u8, wake: bool) -> bool {
        let sq = &mut q.0[slot as usize];
        let Some(i) = sq.first() else {
            return false;
        };
        match sq.cmds[i].answered(data) {
            Next::NotOurs => return false,
            Next::Wait => return true,
            Next::Send => {}
            Next::Done => {
                let sync = sq.cmds[i].owner == Owner::Sync;
                sq.remove(i);
                if wake && sync {
                    wakeup(ptr::from_ref(&sq.cmds[i]));
                } else if wake && let Some(t) = self.cleanup.get() {
                    // The next one that nobody waits for has its own second.
                    let _ = if q.0.iter().any(SlotQueue::has_async) {
                        t.as_pin().add_sec(1)
                    } else {
                        t.del()
                    };
                }
            }
        }
        self.start(q, slot);
        true
    }

    /// `pckbc_enqueue_cmd`: put command into the device's command queue. With `sync` it sleeps for the
    /// answer, a second at most, which fills `resp`; without, nobody hears of it. `EINVAL` when the
    /// command or its answer is more than four bytes, `ENXIO` for a slot with no device or one that
    /// keeps asking for the command again, `ENOMEM` when five are on their way, `EWOULDBLOCK` when the
    /// second is over.
    pub fn enqueue_cmd(
        &self,
        slot: PckbcSlot,
        cmd: &[u8],
        resp: &mut [u8],
        sync: bool,
    ) -> Result<(), Errno> {
        let mut nc = DevCmd::new(
            cmd,
            resp.len(),
            if sync { Owner::Sync } else { Owner::Async },
        )?;
        if !self.active(slot) {
            return Err(Errno::ENXIO);
        }

        if self.polling(slot) {
            self.poll_cmd1(slot, &mut nc, false, false);
            if nc.status.is_err() {
                printf(format_args!("pckbc_start: command error\n"));
            }
            nc.answer(resp);
            return if sync { nc.status } else { Ok(()) };
        }

        let mut q = self.queues.lock();
        let s = slot as usize;
        // A polled command sends it when it is over.
        let idle = q.0[s].len == 0 && !self.commanded(slot);
        let i = q.0[s].push(nc)?;
        if idle {
            self.start(&mut q, slot);
        }
        if !sync {
            if let Some(t) = self.cleanup.get() {
                let _ = t.as_pin().add_sec(1);
            }
            return Ok(());
        }

        let ident = ptr::from_ref(&q.0[s].cmds[i]);
        let slept = q.sleep_nsec(ident, 0, "kbccmd", 1_000_000_000);
        let c = q.0[s].cmds[i];
        let res = match slept {
            Err(e) if !c.done => {
                self.clean(&mut q);
                Err(e)
            }
            _ => c.status,
        };
        // Under certain circumstances, such as during suspend, the sleep is none and the command is
        // left on the queue.
        q.0[s].remove(i);
        q.0[s].cmds[i].owner = Owner::Free;
        drop(q);
        if slept.is_err() && !c.done {
            printf(format_args!("pckbc: command timeout\n"));
        }
        c.answer(resp);
        res
    }

    /// `pckbc_set_inputhandler`: `handler` gets what `slot`'s device says from now on. `panic(9)` for
    /// a second one.
    pub fn set_inputhandler(&self, slot: PckbcSlot, handler: Box<dyn PckbcInput>) {
        if self.slot(slot).handler.set(handler).is_err() {
            kpanic(format_args!(
                "pckbc_set_inputhandler: the {} slot has one",
                slot.name()
            ));
        }
        if PCKBC_CONSOLE.load(Ordering::Relaxed) && slot == PckbcSlot::Kbd {
            self.poll_later();
        }
    }

    /// `pckbc_poll`: the poll timeout.
    fn poll(&self) {
        let _ = self.service();
        self.poll_later();
    }

    /// `pckbcintr_internal`: what the devices have to say, byte by byte, each for the command on its
    /// way or for the slot's driver. Whether there was any.
    fn service(&self) -> bool {
        let _s = splraise(IPL_TTY);
        // reschedule timeout further into the idle times
        if self.poll.get().is_some_and(|t| t.pending()) {
            self.poll_later();
        }

        let mut served = false;
        for _ in 0..BURST {
            let input = {
                let mut q = self.queues.lock();
                let stat = self.ports.status();
                if stat & KBS_DIB == 0 {
                    break;
                }
                served = true;

                let slot = self.sender(stat);
                if self.polled(slot) {
                    break; // who polls will get it
                }
                let data = self.ports.take();
                (!self.sort(&mut q, slot, data)).then_some((slot, data))
            };
            self.hand(input);
        }
        served
    }

    /// `pckbc_attach_slot`: whether `slot` is in use from now on. `force` attaches the first driver
    /// whose row is for it, without asking it.
    fn attach_slot(&'static self, dev: &DevRef, slot: PckbcSlot, force: bool) -> bool {
        let pa = PckbcAttachArgs { tag: self, slot };
        // `pckbc_submatch`, or `pckbc_submatch_locators` alone.
        let submatch = |parent: Option<&DevRef>, m: &Match, aux: &Aux<'_>| {
            if !pckbc_submatch_locators(m, aux) {
                0
            } else if force {
                1
            } else {
                m.row().driver().probe(parent, m, aux)
            }
        };
        let found =
            config_found_sm(dev, &Aux::Typed(&pa), Some(&pckbcprint), Some(&submatch)).is_some();

        // Some machines don't handle disabling the aux slot completely and still generate data when
        // the mouse is moved: with no driver, what it says is discarded.
        let used = found || slot == PckbcSlot::Aux;
        if used {
            self.slot(slot).active.store(true, Ordering::Release);
        }
        used
    }

    /// The question whether there is an aux port, and its answer: 0x5a, a random value, for the
    /// controller to send back as the mouse's. `Err` when it does not take it.
    fn aux_echo(&self) -> Result<Option<u8>, &'static str> {
        {
            let _q = self.step();
            if !self.ports.send_cmd(KBC_AUXECHO) {
                return Err("kbc: aux echo error 1\n");
            }
            if !self.ports.send_data(0x5a) {
                return Err("kbc: aux echo error 2\n");
            }
        }
        let res = self.poll_data1(PckbcSlot::Aux, true);
        if res.is_some() || self.flags & PCKBC_NEED_AUXWRITE == 0 {
            return Ok(res);
        }

        // The following code is necessary to find the aux port on the oqo-1 machine, among others.
        // However it confuses old (non-ps/2) keyboard controllers (at least UMC880x again).
        {
            let _q = self.step();
            if !self.ports.send_devcmd(PckbcSlot::Aux, 0x5a) {
                return Err("");
            }
        }
        Ok(self.poll_data1(PckbcSlot::Aux, true))
    }

    /// `pckbc_attach`: the device `dev`, whose softc is `sc` and whose row has `flags`, is this
    /// controller: its slots are asked for what is on them.
    pub fn attach(&'static self, dev: &DevRef, sc: &PckbcSoftc, flags: i32) {
        let _ = sc.id.set(self);
        self.make_timeouts();

        // flush
        let _ = self.poll_data1(PckbcSlot::Kbd, false);

        let force = flags & PCKBCF_FORCE_KEYBOARD_PRESENT != 0;
        // set initial cmd byte
        if !self.put8042cmd() {
            if force {
                printf(format_args!("kbc: cmd word write error\n"));
            } else {
                pckbc_release_console();
            }
            return;
        }

        // XXX Don't check the keyboard port. There are broken keyboard controllers which don't pass
        // the test but work normally otherwise.
        let mut cmdbits = 0;
        let haskbd = self.attach_slot(dev, PckbcSlot::Kbd, false);
        if haskbd {
            cmdbits |= KC8_KENABLE;
        }

        // Check aux port ok. Avoid KBC_AUXTEST because it hangs some older controllers (eg
        // UMC880?).
        match self.aux_echo() {
            Err(why) => printf(format_args!("{why}")),
            Ok(res) => {
                if res.is_some() {
                    // In most cases, the 0x5a gets echoed. Some old controllers (Gateway 2000 circa
                    // 1993) return 0xfe here. We are satisfied if there is anything in the aux
                    // output buffer.
                    self.haveaux.store(true, Ordering::Relaxed);
                    if self.attach_slot(dev, PckbcSlot::Aux, false) {
                        cmdbits |= KC8_MENABLE;
                    }
                }
                if !haskbd && !force {
                    if !self.haveaux() {
                        pckbc_release_console();
                    } else if self.attach_slot(dev, PckbcSlot::Kbd, true) {
                        cmdbits |= KC8_KENABLE;
                    }
                }
            }
        }

        // enable needed interrupts
        self.cmdbyte.fetch_or(cmdbits, Ordering::Relaxed);
        if !self.put8042cmd() {
            printf(format_args!("kbc: cmd word write error\n"));
        }
    }

    /// `timeout_set` of `t_cleanup` and `t_poll`.
    fn make_timeouts(&'static self) {
        type Handler = fn(&AnyArc);
        for (slot, func) in [
            (&self.cleanup, pckbc_cleanup as Handler),
            (&self.poll, pckbc_poll),
        ] {
            let to = MBox::new(M_DEVBUF, M_WAITOK, Timeout::unset());
            let (Some(to), Some(me)) = (to, self.handle()) else {
                kpanic(format_args!("pckbc_attach: no memory"));
            };
            to.set_shared(func, me, KCLOCK_NONE, 0);
            let _ = slot.set(to);
        }
    }

    /// The controller as the argument of [`pckbcintr`]; `None` without memory.
    pub fn handle(&'static self) -> Option<AnyArc> {
        MArc::new(M_DEVBUF, M_WAITOK, PckbcRef(self)).map(MArc::erase)
    }
}

/// `pckbc_is_console`: the controller that was looked at for the console, if it is at `addr` and no
/// device's yet.
fn pckbc_is_console(addr: u16) -> Option<&'static Pckbc> {
    PCKBC_CONS
        .get()
        .filter(|t| t.addr == addr && !PCKBC_CONSOLE_ATTACHED.load(Ordering::Relaxed))
}

/// `pckbcintr`: the interrupt of either slot, as an attachment establishes it with
/// [`Pckbc::handle`].
pub fn pckbcintr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    arg.downcast_ref::<PckbcRef>()
        .map_or(0, |t| i32::from(t.0.service()))
}

/// `pckbc_cleanup`, as the timeout's function.
fn pckbc_cleanup(arg: &AnyArc) {
    if let Some(t) = arg.downcast_ref::<PckbcRef>() {
        t.0.cleanup();
    }
}

/// `pckbc_poll`, as the timeout's function.
fn pckbc_poll(arg: &AnyArc) {
    if let Some(t) = arg.downcast_ref::<PckbcRef>() {
        t.0.poll();
    }
}

/// `pckbc_release_console`: no keyboard is present, so if it was the console's, the console asks USB
/// for one (`wscn_input_init(1)`).
///
/// We might be on a legacy-free PC where the PS/2 emulated keyboard was elected as console, but went
/// away as soon as the USB controller drivers attached. Not when a mouse attached, which would mean
/// this is a real PS/2 controller after all.
pub fn pckbc_release_console() {
    if PCKBC_CONSOLE.swap(false, Ordering::Relaxed) {
        wskbd_cndetach();
        ukbd_cnattach();
    }
}

/// `pckbc_cnattach`: the controller at `addr`, its command port `cmd_offset` further, is the
/// console keyboard's, if there is one: `kbd` (`pckbd_cnattach`) says so. `ENXIO` when its ports
/// cannot be had, `EIO` when it does not listen, `kbd`'s error otherwise.
///
/// amd64's `wscn_input_init(0)` calls it, when the console is the screen.
pub fn pckbc_cnattach(
    addr: u16,
    cmd_offset: usize,
    flags: i32,
    kbd: impl FnOnce(&'static Pckbc) -> Result<(), Errno>,
) -> Result<(), Errno> {
    if !PCKBC_CONS.is_set() {
        let ports = Ports::map(addr, cmd_offset).map_err(|_| Errno::ENXIO)?;
        let _ = PCKBC_CONS.set(Pckbc::new(ports, addr, flags));
    }
    let t = PCKBC_CONS.get().ok_or(Errno::ENXIO)?;

    // flush
    let _ = t.poll_data1(PckbcSlot::Kbd, false);

    // init cmd byte, enable ports
    t.cmdbyte.store(KC8_CPU, Ordering::Relaxed);
    if !t.put8042cmd() {
        printf(format_args!("kbc: cmd word write error\n"));
        return Err(Errno::EIO);
    }
    kbd(t)?;

    t.slot(PckbcSlot::Kbd).active.store(true, Ordering::Release);
    PCKBC_CONSOLE.store(true, Ordering::Relaxed);
    Ok(())
}

/// Host tests: no controller is the console's.
#[cfg(test)]
pub(crate) fn pckbc_test_reset() {
    PCKBC_CONSOLE.store(false, Ordering::Relaxed);
}
/* </CODE> */

/* <TESTS> */
/// A keyboard controller for the tests of the drivers behind it: what an i8042 does with what it is
/// told at its two ports, and two devices that answer as the test says.
#[cfg(test)]
pub(crate) mod testkbc {
    use core::cell::{Cell, RefCell, RefMut};
    use core::sync::atomic::AtomicU16;
    use std::collections::VecDeque;
    use std::rc::Rc;
    use std::sync::{MutexGuard, PoisonError};
    use std::vec;
    use std::vec::Vec;

    use hal::dev::pio::{TestDevice, port_test_device, port_test_reset};

    use super::*;
    use crate::dev::autoconf::config_rootfound;
    use crate::dev::autoconf::tests::root_install;
    use crate::dev::device::{DV_DULL, Devclass, Driver, Ident, Root, Typed};
    use crate::dev::pio::pio_test_reset;
    use crate::testutil;

    /// Where the tests' controller is.
    pub(crate) const ADDR: u16 = 0x60;
    /// Its command port's offset.
    const CMDP: usize = 4;

    /// What the next byte at the data port is.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Data {
        /// The keyboard's.
        Kbd,
        /// `K_LDCMDBYTE`'s argument.
        CmdByte,
        /// `KBC_AUXECHO`'s.
        Echo,
        /// `KBC_AUXWRITE`'s: the mouse's.
        Aux,
    }

    /// What a device answers to a byte.
    pub(crate) type Answer = Box<dyn FnMut(PckbcSlot, u8) -> Vec<u8>>;

    /// Where the controller of the running test is: [`ADDR`], but for the one of the console's.
    static AT: AtomicU16 = AtomicU16::new(ADDR);

    /// `pckbc0 at root`, whose controller is the tests'.
    struct AtRoot;
    static AT_ROOT: Typed<AtRoot> = Typed::NEW;
    impl Driver for AtRoot {
        const NAME: &'static [u8] = b"pckbc";
        const CLASS: Devclass = DV_DULL;
        type Bus = Root;
        type Softc = PckbcSoftc;
        fn units() -> &'static UnitTable {
            &PCKBC_UNITS
        }
        fn softc(_id: &Ident<'_>) -> PckbcSoftc {
            PckbcSoftc::new()
        }
        fn probe(_parent: Option<&DevRef>, _m: &Match, _args: &()) -> i32 {
            1
        }
        fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &PckbcSoftc, _args: &()) {
            let t = Pckbc::claim(AT.load(Ordering::Relaxed), CMDP).expect("the ports");
            t.name(dev);
            t.attach(dev, sc, 0);
        }
    }

    /// The controller and its devices.
    pub(crate) struct Kbc {
        /// Its data port.
        at: u16,
        /// The bytes for the CPU to read, each with whether it is the mouse's.
        pub(crate) out: VecDeque<(bool, u8)>,
        /// The command byte.
        pub(crate) cmdbyte: u8,
        /// Whether it echoes to the aux port.
        pub(crate) aux: bool,
        /// Whether it takes what it is told: a dead one never does.
        pub(crate) listens: bool,
        /// Whether translation can be turned on.
        pub(crate) translates: bool,
        /// What each device was told, in order.
        pub(crate) said: Vec<(PckbcSlot, u8)>,
        /// Every command of the controller's.
        pub(crate) told: Vec<u8>,
        /// What the devices answer.
        pub(crate) answer: Answer,
        /// Bytes that come one by one, each as soon as the one before is read: a device that never
        /// stops.
        pub(crate) babble: Option<(bool, u8)>,
        next: Data,
    }

    impl Kbc {
        fn answer(&mut self, slot: PckbcSlot, v: u8) {
            self.said.push((slot, v));
            for b in (self.answer)(slot, v) {
                self.out.push_back((slot == PckbcSlot::Aux, b));
            }
        }

        /// `bytes` said by the device on `slot` on its own.
        pub(crate) fn say(&mut self, slot: PckbcSlot, bytes: &[u8]) {
            let aux = slot == PckbcSlot::Aux;
            self.out.extend(bytes.iter().map(|&b| (aux, b)));
        }

        /// What `slot`'s device was told since the last question.
        pub(crate) fn heard(&mut self, slot: PckbcSlot) -> Vec<u8> {
            let mut mine = Vec::new();
            self.said.retain(|&(s, b)| {
                if s == slot {
                    mine.push(b);
                }
                s != slot
            });
            mine
        }
    }

    impl TestDevice for Kbc {
        fn read(&mut self, port: u16) -> u8 {
            let next = self.out.front().copied().or(self.babble);
            if port == self.at {
                let _ = self.out.pop_front();
                return next.map_or(0, |n| n.1);
            }
            let full = if self.listens { 0 } else { KBS_IBF };
            full | match next {
                Some((true, _)) => KBS_DIB | KBS_AUXDATA,
                Some((false, _)) => KBS_DIB,
                None => 0,
            }
        }

        fn write(&mut self, port: u16, v: u8) {
            assert!(self.listens, "written with its buffer full");
            if port != self.at {
                self.told.push(v);
                self.next = match v {
                    K_LDCMDBYTE => Data::CmdByte,
                    KBC_AUXECHO => Data::Echo,
                    KBC_AUXWRITE => Data::Aux,
                    _ => Data::Kbd,
                };
                match v {
                    K_RDCMDBYTE => self.out.push_back((false, self.cmdbyte)),
                    KBC_SELFTEST => self.out.push_back((false, 0x55)),
                    _ => {}
                }
                return;
            }
            match core::mem::replace(&mut self.next, Data::Kbd) {
                Data::Kbd => self.answer(PckbcSlot::Kbd, v),
                Data::Aux if self.aux => self.answer(PckbcSlot::Aux, v),
                Data::CmdByte if self.translates => self.cmdbyte = v,
                Data::CmdByte => self.cmdbyte = v & !KC8_TRANS,
                Data::Echo if self.aux => self.out.push_back((true, v)),
                Data::Echo | Data::Aux => {}
            }
        }
    }

    /// The tests' machine: a controller at [`ADDR`], and the locks of the wheel and the memory, in
    /// that order.
    pub(crate) struct Machine {
        kbc: Rc<RefCell<Kbc>>,
        /// The controller's timeouts are on the wheel while it lives.
        made: RefCell<Vec<&'static Pckbc>>,
        _mem: MutexGuard<'static, ()>,
        _wheel: MutexGuard<'static, ()>,
    }

    impl Machine {
        /// One whose devices take every byte.
        pub(crate) fn new() -> Self {
            Self::with(|wheel| {
                let mem = testutil::pages_install(4 << 20);
                (wheel, mem)
            })
        }

        /// One whose memory `mem` makes, given the wheel's lock.
        pub(crate) fn with(
            mem: impl FnOnce(
                MutexGuard<'static, ()>,
            ) -> (MutexGuard<'static, ()>, MutexGuard<'static, ()>),
        ) -> Self {
            let wheel = crate::time::timeout::tests::LOCK
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            testutil::install();
            let (wheel, mem) = mem(wheel);
            pio_test_reset();
            port_test_reset();
            pckbc_test_reset();
            AT.store(ADDR, Ordering::Relaxed);
            let kbc = Rc::new(RefCell::new(Kbc {
                at: ADDR,
                out: VecDeque::new(),
                cmdbyte: 0,
                aux: true,
                listens: true,
                translates: true,
                said: Vec::new(),
                told: Vec::new(),
                answer: Box::new(|_, _| vec![KBC_DEVCMD_ACK]),
                babble: None,
                next: Data::Kbd,
            }));
            let m = Self {
                kbc,
                made: RefCell::new(Vec::new()),
                _mem: mem,
                _wheel: wheel,
            };
            m.answers_at(ADDR);
            m
        }

        /// The controller answers at `addr` from now on.
        pub(crate) fn answers_at(&self, addr: u16) {
            port_test_reset();
            AT.store(addr, Ordering::Relaxed);
            self.kbc().at = addr;
            for port in [addr, addr + CMDP as u16] {
                port_test_device(port..port + 1, self.kbc.clone());
            }
        }

        /// One with `pckbc0 at root` in its table, the first row, which nothing has attached yet.
        pub(crate) fn root() -> Self {
            let m = Self::with(|wheel| {
                let mem = testutil::memory();
                root_install(&AT_ROOT);
                (wheel, mem)
            });
            PCKBC_UNITS.forget(&mut crate::dev::autoconf::TREE.lock());
            m
        }

        /// `pckbc0` attached, with whatever the table has for its slots.
        pub(crate) fn attach(&self) -> (DevRef, &'static Pckbc) {
            let args = crate::dev::device::Aux::Typed(&());
            let dev = config_rootfound(b"pckbc", &args).expect("pckbc0");
            let sc = dev.softc().downcast_ref::<PckbcSoftc>().expect("softc");
            let t = sc.id().expect("attached");
            assert_eq!(t.xname(), "pckbc0");
            self.keep(t);
            (dev, t)
        }

        /// The controller's side.
        pub(crate) fn kbc(&self) -> RefMut<'_, Kbc> {
            self.kbc.borrow_mut()
        }

        /// The controller, to be moved into a hook.
        pub(crate) fn shared(&self) -> Rc<RefCell<Kbc>> {
            self.kbc.clone()
        }

        /// `t`'s timeouts are taken off the wheel at the end.
        pub(crate) fn keep(&self, t: &'static Pckbc) {
            self.made.borrow_mut().push(t);
        }

        /// The kernel's side, with both slots in use, as after an attach.
        pub(crate) fn pckbc(&self) -> &'static Pckbc {
            let t = Pckbc::claim(ADDR, CMDP).expect("the ports");
            t.make_timeouts();
            t.haveaux.store(true, Ordering::Relaxed);
            for s in &t.slots {
                s.active.store(true, Ordering::Relaxed);
            }
            self.keep(t);
            t
        }

        /// The interrupt, for as long as there is something to say.
        pub(crate) fn interrupt(&self, t: &'static Pckbc) {
            while !self.kbc.borrow().out.is_empty() && t.service() {}
        }
    }

    std::thread_local! {
        /// What happens between the steps of whoever polls.
        static BETWEEN: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
        /// Whether this thread is in ddb, for the controller.
        static IN_DDB: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn in_ddb() -> bool {
        IN_DDB.get()
    }

    /// The thread is in ddb from now on, or no longer.
    pub(crate) fn set_in_ddb(on: bool) {
        IN_DDB.set(on);
    }

    /// The queues are free: what another processor, or the interrupt, does before the next step.
    pub(crate) fn between_steps() {
        // Its own steps have nothing between them.
        let f = BETWEEN.with(|b| b.borrow_mut().take());
        if let Some(mut f) = f {
            f();
            BETWEEN.with(|b| *b.borrow_mut() = Some(f));
        }
    }

    /// `f` between any two steps from now on, told how many there were.
    pub(crate) fn at_steps(mut f: impl FnMut(usize) + 'static) {
        let n = Cell::new(0);
        let f: Box<dyn FnMut()> = Box::new(move || f(n.replace(n.get() + 1)));
        BETWEEN.with(|b| *b.borrow_mut() = Some(f));
    }

    /// Nothing happens between them any more.
    pub(crate) fn no_steps() {
        BETWEEN.with(|b| *b.borrow_mut() = None);
    }

    /// The interrupt, once.
    pub(crate) fn service(t: &'static Pckbc) -> bool {
        t.service()
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            testutil::on_sleep(None);
            no_steps();
            set_in_ddb(false);
            for t in self.made.borrow().iter() {
                t.stop();
            }
            port_test_reset();
        }
    }
}

#[cfg(test)]
mod tests {
    // The command queues, the polled commands and the interrupt over a scripted controller
    // (`testkbc`), and the attach over autoconfiguration's fake machine.

    use std::rc::Rc;
    use std::sync::{Arc, Mutex};
    use std::vec::Vec;
    use std::{assert_eq, vec};

    use super::testkbc::{ADDR, Machine, at_steps, no_steps, set_in_ddb};
    use super::*;
    use crate::dev::autoconf::tests::{add_row, row_loc};
    use crate::dev::device::{DV_DULL, Devclass, Driver, FSTATE_STAR, Ident, Typed};
    use crate::testutil::{self, printf_count_here};

    /// A driver's side: it keeps what it is told.
    #[derive(Clone, Default)]
    struct Ear(Arc<Mutex<Vec<u8>>>);
    impl PckbcInput for Ear {
        fn input(&self, data: u8) {
            self.0.lock().unwrap().push(data);
        }
    }
    impl Ear {
        fn heard(&self) -> Vec<u8> {
            core::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    fn free(t: &Pckbc, slot: PckbcSlot) -> usize {
        let q = t.queues.lock();
        let q = &q.0[slot as usize];
        q.cmds.iter().filter(|c| c.owner == Owner::Free).count()
    }

    fn queued(t: &Pckbc, slot: PckbcSlot) -> usize {
        usize::from(t.queues.lock().0[slot as usize].len)
    }

    fn cleanup_pending(t: &Pckbc) -> bool {
        t.cleanup.get().is_some_and(|t| t.pending())
    }

    use PckbcSlot::{Aux, Kbd};

    #[test]
    fn what_an_answer_means_for_a_command() {
        const ACK: u8 = KBC_DEVCMD_ACK;
        const RESEND: u8 = KBC_DEVCMD_RESEND;
        let new = |cmd: &[u8], n| DevCmd::new(cmd, n, Owner::Async).unwrap();

        // Two bytes, no answer: KBC_MODEIND and its argument.
        let mut c = new(&[0xed, 0x02], 0);
        assert_eq!(c.next_byte(), Some(0xed));
        assert_eq!(c.answered(0x1c), Next::NotOurs);
        assert_eq!((c.answered(ACK), c.next_byte()), (Next::Send, Some(0x02)));
        assert_eq!((c.answered(ACK), c.next_byte()), (Next::Done, None));
        assert!(c.done && c.status.is_ok());
        assert_eq!(c.answered(ACK), Next::NotOurs);

        // One byte, two of answer, asked for again five times.
        let mut c = new(&[0xf2], 2);
        for _ in 0..5 {
            assert_eq!(
                (c.answered(RESEND), c.next_byte()),
                (Next::Send, Some(0xf2))
            );
        }
        assert_eq!(c.answered(ACK), Next::Wait);
        // An answer may be any byte, an ACK's too.
        assert_eq!(c.answered(RESEND), Next::Wait);
        assert_eq!(c.answered(0x83), Next::Done);
        let mut resp = [0; 2];
        c.answer(&mut resp);
        assert_eq!((resp, c.status), ([RESEND, 0x83], Ok(())));

        // The sixth time is one too many.
        let mut c = new(&[0xf4], 0);
        for _ in 0..5 {
            assert_eq!(c.answered(RESEND), Next::Send);
        }
        assert_eq!(c.answered(RESEND), Next::Done);
        assert_eq!(c.status, Err(Errno::ENXIO));

        for (cmd, resp) in [(&[0u8; 5][..], 0), (&[1], 5), (&[0; 300], 0)] {
            assert_eq!(
                DevCmd::new(cmd, resp, Owner::Sync).map(|_| ()),
                Err(Errno::EINVAL)
            );
        }
    }

    #[test]
    fn a_command_that_nobody_waits_for_goes_byte_by_byte() {
        let m = Machine::new();
        let t = m.pckbc();
        let ear = Ear::default();
        t.set_inputhandler(Kbd, Box::new(ear.clone()));

        assert_eq!(t.enqueue_cmd(Kbd, &[0xed, 0x02], &mut [], false), Ok(()));
        assert_eq!(m.kbc().heard(Kbd), [0xed]);
        assert_eq!((queued(t, Kbd), free(t, Kbd)), (1, NCMD - 1));
        assert!(cleanup_pending(t));
        // A key beside the answer is the driver's.
        m.kbc().say(Kbd, &[0x1c]);
        m.interrupt(t);
        assert_eq!(m.kbc().heard(Kbd), [0x02]);
        assert_eq!(ear.heard(), [0x1c]);
        assert_eq!((queued(t, Kbd), free(t, Kbd)), (0, NCMD));
        assert!(!cleanup_pending(t));

        // The answer of one that owes some is dropped with it.
        m.kbc().answer = Box::new(|_, _| vec![0xfa, 0xab, 0x83]);
        assert_eq!(t.enqueue_cmd(Kbd, &[0xf2], &mut [0; 2], false), Ok(()));
        m.interrupt(t);
        assert_eq!((queued(t, Kbd), ear.heard()), (0, vec![]));
    }

    #[test]
    fn each_slot_has_its_queue_and_its_driver() {
        let m = Machine::new();
        let t = m.pckbc();
        let (kbd, aux) = (Ear::default(), Ear::default());
        t.set_inputhandler(Kbd, Box::new(kbd.clone()));
        t.set_inputhandler(Aux, Box::new(aux.clone()));

        assert_eq!(t.enqueue_cmd(Kbd, &[0xf4], &mut [], false), Ok(()));
        assert_eq!(t.enqueue_cmd(Aux, &[0xe8, 3], &mut [], false), Ok(()));
        m.interrupt(t);
        assert_eq!(
            m.kbc().said,
            [(Kbd, 0xf4), (Aux, 0xe8), (Aux, 3)],
            "each to its device"
        );
        m.kbc().say(Aux, &[0x08, 1, 2]);
        m.kbc().say(Kbd, &[0x1e]);
        m.kbc().say(Aux, &[0x09]);
        m.interrupt(t);
        assert_eq!(kbd.heard(), [0x1e]);
        assert_eq!(aux.heard(), [0x08, 1, 2, 0x09]);

        // A controller with no aux port says so of nothing: all is the keyboard's.
        t.haveaux.store(false, Ordering::Relaxed);
        m.kbc().say(Aux, &[0x55]);
        m.interrupt(t);
        assert_eq!((kbd.heard(), aux.heard()), (vec![0x55], vec![]));
    }

    #[test]
    fn a_slot_with_no_device_is_read_and_ignored() {
        let m = Machine::new();
        let t = m.pckbc();
        let ear = Ear::default();
        t.set_inputhandler(Kbd, Box::new(ear.clone()));
        t.slot(Aux).active.store(false, Ordering::Relaxed);
        m.kbc().say(Aux, &[1, 2, 3]);
        m.kbc().say(Kbd, &[4]);
        assert!(t.service());
        assert!(m.kbc().out.is_empty());
        assert_eq!(ear.heard(), [4]);
        assert!(!t.service());
        assert_eq!(
            t.enqueue_cmd(Aux, &[0xf4], &mut [], false),
            Err(Errno::ENXIO)
        );
        // One in use with no driver, the same.
        t.slot(Aux).active.store(true, Ordering::Relaxed);
        m.kbc().say(Aux, &[1, 2, 3]);
        m.interrupt(t);
        assert_eq!(ear.heard(), []);
    }

    #[test]
    fn a_sleeper_has_its_answer() {
        let m = Machine::new();
        let t = m.pckbc();
        let kbc = m.shared();
        m.kbc().answer = Box::new(|_, v| {
            if v == 0xf2 {
                vec![0xfa, 0xab, 0x83]
            } else {
                vec![0xfe]
            }
        });
        testutil::on_sleep(Some(Box::new(move || {
            while !kbc.borrow().out.is_empty() && t.service() {}
        })));
        let mut id = [0; 2];
        assert_eq!(t.enqueue_cmd(Kbd, &[0xf2], &mut id, true), Ok(()));
        assert_eq!(id, [0xab, 0x83]);
        assert_eq!(
            t.enqueue_cmd(Kbd, &[0xf4], &mut [], true),
            Err(Errno::ENXIO)
        );
        assert_eq!((queued(t, Kbd), free(t, Kbd)), (0, NCMD));
    }

    #[test]
    fn a_sleeper_whose_device_is_silent_gives_up() {
        let m = Machine::new();
        let t = m.pckbc();
        m.kbc().answer = Box::new(|_, _| vec![]);
        let said = printf_count_here("pckbc: command timeout\n");
        assert_eq!(
            t.enqueue_cmd(Kbd, &[0xf4], &mut [], true),
            Err(Errno::EWOULDBLOCK)
        );
        assert_eq!(printf_count_here("pckbc: command timeout\n"), said + 1);
        assert_eq!((queued(t, Kbd), free(t, Kbd)), (0, NCMD));
    }

    #[test]
    fn the_answer_that_a_poll_found_is_the_sleepers() {
        let m = Machine::new();
        let t = m.pckbc();
        // Polled while it sleeps, as ddb does: nobody wakes it, and its second runs out.
        testutil::on_sleep(Some(Box::new(move || {
            t.set_poll(Kbd, true);
            assert_eq!(t.poll_data(Kbd), None);
            t.set_poll(Kbd, false);
        })));
        let said = printf_count_here("pckbc: command timeout\n");
        assert_eq!(t.enqueue_cmd(Kbd, &[0xf4], &mut [], true), Ok(()));
        assert_eq!(printf_count_here("pckbc: command timeout\n"), said);
        assert_eq!((queued(t, Kbd), free(t, Kbd)), (0, NCMD));
    }

    #[test]
    fn a_sleep_that_is_none_leaves_no_command_behind() {
        let m = Machine::new();
        let t = m.pckbc();
        testutil::set_cold(true);
        assert_eq!(t.enqueue_cmd(Kbd, &[0xf4], &mut [], true), Ok(()));
        testutil::set_cold(false);
        assert_eq!((queued(t, Kbd), free(t, Kbd)), (0, NCMD));
    }

    #[test]
    fn a_queue_has_room_for_five_and_is_cleaned() {
        let m = Machine::new();
        let t = m.pckbc();
        m.kbc().answer = Box::new(|_, _| vec![]);
        for _ in 0..NCMD {
            assert_eq!(t.enqueue_cmd(Kbd, &[0xf4], &mut [], false), Ok(()));
        }
        assert_eq!(
            t.enqueue_cmd(Kbd, &[0xf4], &mut [], false),
            Err(Errno::ENOMEM)
        );
        // The first alone went out.
        assert_eq!(m.kbc().heard(Kbd), [0xf4]);
        m.kbc().say(Kbd, &[1, 2, 3]);
        let said = printf_count_here("pckbc: command timeout\n");
        t.cleanup();
        assert_eq!((queued(t, Kbd), free(t, Kbd)), (0, NCMD));
        assert!(m.kbc().out.is_empty(), "and the data port");
        assert_eq!(printf_count_here("pckbc: command timeout\n"), said + 1);
        // Nothing on its way: nothing is late.
        t.cleanup();
        assert_eq!(printf_count_here("pckbc: command timeout\n"), said + 1);
    }

    #[test]
    fn the_next_command_keeps_its_timeout() {
        let m = Machine::new();
        let t = m.pckbc();
        let silent = Rc::new(core::cell::Cell::new(false));
        let quiet = silent.clone();
        m.kbc().answer = Box::new(move |slot, _| {
            if quiet.get() && slot == Aux {
                vec![]
            } else {
                vec![0xfa]
            }
        });
        silent.set(true);
        for slot in [Kbd, Aux] {
            assert_eq!(t.enqueue_cmd(slot, &[0xf4], &mut [], false), Ok(()));
        }
        m.interrupt(t);
        assert_eq!((queued(t, Kbd), queued(t, Aux)), (0, 1));
        assert!(cleanup_pending(t));
        t.cleanup();
        assert_eq!(free(t, Aux), NCMD);
    }

    #[test]
    fn a_polled_command() {
        let m = Machine::new();
        let t = m.pckbc();
        // Every case: what the device answers each byte with, and what comes of it.
        type Case = (&'static [u8], &'static [u8], usize, Result<Vec<u8>, Errno>);
        let cases: [Case; 6] = [
            (&[0xf4], &[0xfa], 0, Ok(vec![])),
            (&[0xf2], &[0xfa, 0xab, 0x83], 2, Ok(vec![0xab, 0x83])),
            (&[0xf2], &[0xfa, 0xab], 2, Err(Errno::ETIMEDOUT)),
            (&[0xf4], &[0xfe], 0, Err(Errno::ENXIO)),
            (&[0xf4], &[0xaa], 0, Err(Errno::ENXIO)),
            (&[0xf4], &[], 0, Err(Errno::EIO)),
        ];
        for (cmd, answer, n, want) in cases {
            for slot in [Kbd, Aux] {
                m.kbc().answer = Box::new(|_, _| answer.to_vec());
                let mut resp = vec![0; n];
                let got = t.poll_cmd(slot, cmd, &mut resp, false).map(|()| resp);
                assert_eq!(got, want, "{cmd:x?} {answer:x?}");
                m.kbc().out.clear();
            }
        }
        assert_eq!(t.poll_cmd(Kbd, &[1; 5], &mut [], false), Err(Errno::EINVAL));
        assert_eq!(
            t.poll_cmd(Kbd, &[1], &mut [0; 5], false),
            Err(Errno::EINVAL)
        );

        // One that says something else for ever.
        m.kbc().answer = Box::new(|_, _| vec![0x1c]);
        let _ = m.kbc().heard(Kbd);
        assert_eq!(t.poll_cmd(Kbd, &[0xf4], &mut [], false), Err(Errno::EIO));
        assert_eq!(m.kbc().heard(Kbd).len(), LOST_MAX as usize + 1);
        // The other slot's bytes, which has no driver, are lost, and are no answer.
        m.kbc().out.clear();
        m.kbc().say(Aux, &[0xfa, 1, 2]);
        m.kbc().answer = Box::new(|_, _| vec![0xfa]);
        assert_eq!(t.poll_cmd(Kbd, &[0xf4], &mut [], false), Ok(()));
        assert!(m.kbc().out.is_empty());

        // A dead controller.
        m.kbc().listens = false;
        let said = printf_count_here("pckbc_cmd: send error\n");
        assert_eq!(t.poll_cmd(Kbd, &[0xf4], &mut [], false), Err(Errno::EIO));
        assert_eq!(printf_count_here("pckbc_cmd: send error\n"), said + 1);
    }

    /// The machine, its controller and who drives its slots.
    fn driven() -> (Machine, &'static Pckbc, [Ear; 2]) {
        let m = Machine::new();
        let t = m.pckbc();
        let ears = [Ear::default(), Ear::default()];
        for (slot, ear) in [Kbd, Aux].into_iter().zip(&ears) {
            t.set_inputhandler(slot, Box::new(ear.clone()));
        }
        m.kbc().answer = Box::new(|_, v| match v {
            0xf2 => vec![0xfa, 0xab, 0x83],
            _ => vec![0xfa],
        });
        (m, t, ears)
    }

    /// The commands of the tests: one with an answer, and one with an argument.
    fn commands(t: &Pckbc, slot: PckbcSlot) {
        let mut id = [0; 2];
        assert_eq!(t.poll_cmd(slot, &[0xf2], &mut id, false), Ok(()));
        assert_eq!(id, [0xab, 0x83]);
        assert_eq!(t.poll_cmd(slot, &[0xed, 2], &mut [], false), Ok(()));
    }

    /// More steps than [`commands`] has.
    const STEPS: usize = 40;

    #[test]
    fn a_polled_command_has_its_answer_wherever_the_interrupt_comes() {
        let (m, t, ears) = driven();
        for slot in [Kbd, Aux] {
            for at in 0..STEPS {
                // Once, and from then on.
                for once in [true, false] {
                    at_steps(move |n| {
                        if n == at || !once && n > at {
                            let _ = t.service();
                        }
                    });
                    commands(t, slot);
                    no_steps();
                    assert_eq!(m.kbc().heard(slot), [0xf2, 0xed, 2], "{slot:?} {at}");
                    assert!(ears.iter().all(|e| e.heard().is_empty()), "{slot:?} {at}");
                    assert!(!t.commanded(slot));
                }
            }
        }
        // It is the interrupt's again.
        m.kbc().say(Kbd, &[0x1e]);
        assert!(t.service());
        assert_eq!(ears[0].heard(), [0x1e]);
    }

    #[test]
    fn what_either_device_says_during_a_command_is_its_drivers() {
        let (m, t, ears) = driven();
        for slot in [Kbd, Aux] {
            for at in 0..STEPS {
                for interrupt in [true, false] {
                    let kbc = m.shared();
                    let said = Rc::new(core::cell::Cell::new(false));
                    let now = said.clone();
                    at_steps(move |n| {
                        if n == at {
                            now.set(true);
                            kbc.borrow_mut().say(Aux, &[0x08, 1, 2]);
                            kbc.borrow_mut().say(Kbd, &[0x1e, 0x9e]);
                        }
                        if interrupt {
                            let _ = t.service();
                        }
                    });
                    commands(t, slot);
                    no_steps();
                    assert_eq!(m.kbc().heard(slot), [0xf2, 0xed, 2], "{slot:?} {at}");
                    if !said.get() {
                        // The commands were over before.
                        assert!(at > 10);
                        break;
                    }
                    assert!(m.kbc().out.is_empty(), "nothing holds up the line");
                    assert_eq!(ears[0].heard(), [0x1e, 0x9e], "{slot:?} {at}");
                    assert_eq!(ears[1].heard(), [0x08, 1, 2], "{slot:?} {at}");
                }
            }
        }
    }

    #[test]
    fn nothing_waits_for_an_interrupt_that_came_once() {
        let (m, t, ears) = driven();
        for (slot, other) in [(Kbd, Aux), (Aux, Kbd)] {
            // A device's command, and a probe's.
            for active in [true, false] {
                t.slot(slot).active.store(active, Ordering::Relaxed);
                // Whose byte is at the head.
                for mine_first in [true, false] {
                    for at in 0..STEPS {
                        let kbc = m.shared();
                        let said = Rc::new(core::cell::Cell::new(false));
                        let now = said.clone();
                        at_steps(move |n| {
                            if n == at {
                                now.set(true);
                                let mut from = [(slot, 0x1e), (other, 0x2e)];
                                if !mine_first {
                                    from.reverse();
                                }
                                for (from, b) in from {
                                    kbc.borrow_mut().say(from, &[b]);
                                }
                                // The one edge, and no other comes.
                                let _ = t.service();
                            }
                        });
                        commands(t, slot);
                        no_steps();
                        if !said.get() {
                            assert!(at > 10);
                            break;
                        }
                        let what = std::format!("{slot:?} {active} {mine_first} {at}");
                        assert!(m.kbc().out.is_empty(), "left behind: {what}");
                        let mine: &[u8] = if active { &[0x1e] } else { &[] };
                        assert_eq!(ears[slot as usize].heard(), mine, "{what}");
                        assert_eq!(ears[other as usize].heard(), [0x2e], "{what}");
                        let _ = m.kbc().heard(slot);
                    }
                }
                t.slot(slot).active.store(true, Ordering::Relaxed);
            }
        }
    }

    #[test]
    fn a_key_before_the_answer_does_not_ask_twice() {
        let (m, t, ears) = driven();
        // Key codes, one of them the self test's byte, then the answer.
        m.kbc().answer = Box::new(|_, _| vec![0x1e, 0xaa, 0xfa]);
        assert_eq!(t.poll_cmd(Kbd, &[0xed, 2], &mut [], false), Ok(()));
        assert_eq!(m.kbc().heard(Kbd), [0xed, 2]);
        assert_eq!(ears[0].heard(), [0x1e, 0xaa, 0x1e, 0xaa]);
        // With no answer behind it, it is asked again.
        let mut first = true;
        m.kbc().answer = Box::new(move |_, _| {
            vec![if core::mem::take(&mut first) {
                0x1e
            } else {
                0xfa
            }]
        });
        assert_eq!(t.poll_cmd(Kbd, &[0xf4], &mut [], false), Ok(()));
        assert_eq!(m.kbc().heard(Kbd), [0xf4, 0xf4]);
    }

    #[test]
    fn a_polled_command_waits_for_the_queued_ones() {
        let (m, t, ears) = driven();
        assert_eq!(t.enqueue_cmd(Kbd, &[0xed, 1], &mut [], false), Ok(()));
        assert_eq!(t.enqueue_cmd(Aux, &[0xe8, 3], &mut [], false), Ok(()));
        commands(t, Kbd);
        assert_eq!(m.kbc().heard(Kbd), [0xed, 1, 0xf2, 0xed, 2]);
        assert_eq!(m.kbc().heard(Aux), [0xe8, 3]);
        assert_eq!((queued(t, Kbd), queued(t, Aux)), (0, 0));
        assert!(!cleanup_pending(t));

        // A sleeper's.
        testutil::on_sleep(Some(Box::new(move || commands(t, Kbd))));
        let mut id = [0; 2];
        assert_eq!(t.enqueue_cmd(Kbd, &[0xf2], &mut id, true), Ok(()));
        assert_eq!(id, [0xab, 0x83]);
        testutil::on_sleep(None);
        assert_eq!(m.kbc().heard(Kbd), [0xf2, 0xf2, 0xed, 2]);

        // One that is never answered has its second, and no more.
        m.kbc().answer = Box::new(|_, v| if v == 0xf3 { vec![] } else { vec![0xfa] });
        assert_eq!(t.enqueue_cmd(Kbd, &[0xf3], &mut [], false), Ok(()));
        let said = printf_count_here("pckbc: command timeout\n");
        assert_eq!(t.poll_cmd(Kbd, &[0xf4], &mut [], false), Ok(()));
        assert_eq!(printf_count_here("pckbc: command timeout\n"), said + 1);
        assert_eq!((queued(t, Kbd), free(t, Kbd)), (0, NCMD));
        assert!(ears.iter().all(|e| e.heard().is_empty()));
    }

    #[test]
    fn a_command_queued_during_a_polled_one_goes_after_it() {
        let (m, t, ears) = driven();
        let asked = printf_count_here("pckbc: command timeout\n");
        for at in 0..STEPS {
            let said = Rc::new(core::cell::Cell::new(false));
            let now = said.clone();
            at_steps(move |n| {
                if n == at {
                    now.set(true);
                    assert_eq!(t.enqueue_cmd(Kbd, &[0xf3, 7], &mut [], false), Ok(()));
                }
                let _ = t.service();
            });
            assert_eq!(t.poll_cmd(Kbd, &[0xed, 2], &mut [], false), Ok(()));
            no_steps();
            if !said.get() {
                // The command was over before.
                assert!(at > 5);
                break;
            }
            m.interrupt(t);
            let heard = m.kbc().heard(Kbd);
            assert!(
                heard == [0xed, 2, 0xf3, 7] || heard == [0xf3, 7, 0xed, 2],
                "{at}: {heard:x?}"
            );
            assert_eq!((queued(t, Kbd), free(t, Kbd)), (0, NCMD));
        }
        assert_eq!(printf_count_here("pckbc: command timeout\n"), asked);
        assert!(ears.iter().all(|e| e.heard().is_empty()));
    }

    #[test]
    fn a_timeout_leaves_a_polled_command_its_answer() {
        let (m, t, _ears) = driven();
        for at in 0..STEPS {
            at_steps(move |n| {
                if n == at {
                    // The mouse's, which is silent.
                    t.queues.lock().0[Aux as usize]
                        .push(DevCmd::new(&[0xf4], 0, Owner::Async).unwrap())
                        .unwrap();
                    t.cleanup();
                }
            });
            commands(t, Kbd);
            no_steps();
            let _ = m.kbc().heard(Kbd);
        }
    }

    #[test]
    fn a_slot_that_is_polled_stays_polled() {
        let (m, t, ears) = driven();
        t.set_poll(Kbd, true);
        commands(t, Kbd);
        commands(t, Aux);
        assert!(t.polling(Kbd) && !t.commanded(Kbd) && !t.commanded(Aux));
        m.kbc().say(Kbd, &[0x1e]);
        assert!(t.service());
        assert_eq!(t.poll_data(Kbd), Some(0x1e), "the interrupt left it");
        // And one that the console begins to poll meanwhile.
        t.set_poll(Kbd, false);
        at_steps(move |n| {
            if n == 3 {
                t.set_poll(Kbd, true);
            }
        });
        commands(t, Kbd);
        no_steps();
        assert!(t.polling(Kbd) && !t.commanded(Kbd));
        assert_eq!(ears[0].heard(), []);
    }

    #[test]
    fn polled_commands_take_turns() {
        let (m, t, ears) = driven();
        // Another processor's for the keyboard, over after ten steps.
        let mut other = vec![t.turn(Kbd)];
        let kbc = m.shared();
        at_steps(move |n| {
            if n < 10 {
                assert!(kbc.borrow().said.is_empty(), "not before it");
            } else {
                other.clear();
            }
        });
        commands(t, Kbd);
        no_steps();
        assert_eq!(m.kbc().heard(Kbd), [0xf2, 0xed, 2]);

        // One for the mouse does not wait, and leaves the keyboard's answer where it is.
        let other = t.turn(Kbd);
        m.kbc().say(Kbd, &[0xfa]);
        let kbc = m.shared();
        at_steps(move |n| {
            if n == 20 {
                assert_eq!(kbc.borrow().out.front(), Some(&(false, 0xfa)));
                assert_eq!(t.look(Kbd, true), Ok(0xfa));
            }
        });
        commands(t, Aux);
        no_steps();
        drop(other);
        assert!(ears.iter().all(|e| e.heard().is_empty()));
    }

    /// A driver that has a command of its own for each byte but an ACK.
    struct Asks(&'static Pckbc, Ear);
    impl PckbcInput for Asks {
        fn input(&self, data: u8) {
            if data != 0xfa {
                assert_eq!(self.0.enqueue_cmd(Kbd, &[0xf3, 7], &mut [], false), Ok(()));
            }
            self.1.input(data);
        }
    }

    #[test]
    fn a_handler_s_command_goes_after_the_polled_one() {
        let m = Machine::new();
        let t = m.pckbc();
        let ear = Ear::default();
        t.set_inputhandler(Kbd, Box::new(Asks(t, ear.clone())));
        // The key is there before the command, or comes before its answer.
        m.kbc().say(Kbd, &[0x1e]);
        assert_eq!(t.poll_cmd(Kbd, &[0xed, 2], &mut [], false), Ok(()));
        m.interrupt(t);
        assert_eq!(m.kbc().heard(Kbd), [0xed, 2, 0xf3, 7]);
        let mut first = true;
        m.kbc().answer = Box::new(move |_, _| {
            if core::mem::take(&mut first) {
                vec![0x1e, 0xfa]
            } else {
                vec![0xfa]
            }
        });
        assert_eq!(t.poll_cmd(Kbd, &[0xed, 2], &mut [], false), Ok(()));
        m.interrupt(t);
        assert_eq!(m.kbc().heard(Kbd), [0xed, 2, 0xf3, 7]);
        assert_eq!(ear.heard(), [0x1e, 0x1e]);
        assert_eq!((queued(t, Kbd), free(t, Kbd)), (0, NCMD));
    }

    #[test]
    fn an_early_ack_is_not_a_handler_s_command_s() {
        let m = Machine::new();
        let t = m.pckbc();
        let ear = Ear::default();
        t.set_inputhandler(Kbd, Box::new(Asks(t, ear.clone())));
        // The queued one is asked for once more by the device.
        let mut first = true;
        m.kbc().answer = Box::new(move |_, v| {
            vec![if v == 0xf3 && core::mem::take(&mut first) {
                0xfe
            } else {
                0xfa
            }]
        });
        let asked = printf_count_here("pckbc: command timeout\n");
        // The key queues a command, and the ACK behind it came before that was sent.
        m.kbc().say(Kbd, &[0x3a, 0xfa]);
        assert_eq!(t.poll_cmd(Kbd, &[0xed, 2], &mut [], false), Ok(()));
        m.interrupt(t);
        assert_eq!(m.kbc().heard(Kbd), [0xed, 2, 0xf3, 0xf3, 7]);
        assert_eq!(ear.heard(), [0x3a, 0xfa]);
        assert_eq!((queued(t, Kbd), free(t, Kbd)), (0, NCMD));
        assert_eq!(printf_count_here("pckbc: command timeout\n"), asked);
    }

    #[test]
    fn the_controller_s_own_answers_are_not_keys() {
        let (m, t, ears) = driven();
        for at in 0..STEPS {
            at_steps(move |n| {
                if n >= at {
                    let _ = t.service();
                }
            });
            t.cmdbyte.store(KC8_CPU, Ordering::Relaxed);
            assert!(t.xt_translation(), "{at}");
            m.kbc().cmdbyte = 0;
            t.reset();
            no_steps();
            assert_eq!(m.kbc().cmdbyte, KC8_CPU | KC8_TRANS);
            assert!(ears.iter().all(|e| e.heard().is_empty()), "{at}");
        }
    }

    #[test]
    fn the_console_polls() {
        let m = Machine::new();
        let t = m.pckbc();
        let ear = Ear::default();
        t.set_inputhandler(Kbd, Box::new(ear.clone()));
        t.set_poll(Kbd, true);
        m.kbc().say(Kbd, &[0x1e, 0x9e]);
        // The interrupt leaves them; the mouse's still come through it.
        assert!(t.service());
        assert_eq!(ear.heard(), []);
        assert_eq!(
            (t.poll_data(Kbd), t.poll_data(Kbd)),
            (Some(0x1e), Some(0x9e))
        );
        assert_eq!(t.poll_data(Kbd), None);

        // A command goes at once, whatever the queue has.
        m.kbc().answer = Box::new(|_, _| vec![]);
        t.set_poll(Kbd, false);
        assert_eq!(t.enqueue_cmd(Kbd, &[0xf4], &mut [], false), Ok(()));
        t.set_poll(Kbd, true);
        m.kbc().answer = Box::new(|_, _| vec![0xfa]);
        assert_eq!(t.enqueue_cmd(Kbd, &[0xed, 1], &mut [], true), Ok(()));
        assert_eq!(m.kbc().heard(Kbd), [0xf4, 0xed, 1]);
        assert_eq!(queued(t, Kbd), 1);
        // One that nobody waits for has no error to give.
        m.kbc().answer = Box::new(|_, _| vec![]);
        assert_eq!(t.enqueue_cmd(Kbd, &[0xed, 1], &mut [], false), Ok(()));
        assert_eq!(
            t.enqueue_cmd(Kbd, &[0xed, 1], &mut [], true),
            Err(Errno::EIO)
        );
    }

    #[test]
    fn a_byte_left_when_polling_ends() {
        let m = Machine::new();
        let t = m.pckbc();
        let ear = Ear::default();
        t.set_inputhandler(Kbd, Box::new(ear.clone()));
        t.set_poll(Kbd, true);
        m.kbc().say(Kbd, &[0x1e, 0x9e]);
        t.set_poll(Kbd, false);
        assert_eq!(ear.heard(), [0x1e, 0x9e], "it would hold up the line");

        // The end of ddb's polling leaves it where it is, and the timeout takes it.
        m.kbc().say(Kbd, &[0x30]);
        t.after_polling(true);
        assert_eq!((ear.heard(), m.kbc().out.len()), (vec![], 1));
        t.poll();
        assert_eq!((ear.heard(), m.kbc().out.len()), (vec![0x30], 0));
        assert!(t.poll.get().unwrap().pending(), "and is back in a second");
    }

    #[test]
    fn a_console_that_is_not_attached_is_only_polled() {
        let m = Machine::new();
        let t = Pckbc::claim(ADDR, 4).expect("the ports");
        t.slot(Kbd).active.store(true, Ordering::Relaxed);
        t.set_poll(Kbd, true);
        m.kbc().say(Kbd, &[0x30]);
        t.set_poll(Kbd, false);
        assert_eq!(m.kbc().out.len(), 1, "the interrupt's is the attachment's");
    }

    #[test]
    fn who_polls_goes_on_without_the_lock() {
        let m = Machine::new();
        let t = m.pckbc();
        m.kbc().answer = Box::new(|_, _| vec![]);
        assert_eq!(t.enqueue_cmd(Kbd, &[0xf4], &mut [], false), Ok(()));
        t.set_poll(Kbd, true);
        // This processor stopped with the queues locked, ddb runs, and a key comes.
        let q = t.queues.lock();
        m.kbc().say(Kbd, &[0xfa]);
        assert_eq!(t.poll_data(Kbd), Some(0xfa), "not the queue's to take");
        m.kbc().answer = Box::new(|_, _| vec![0xfa]);
        assert_eq!(t.enqueue_cmd(Kbd, &[0xed, 0], &mut [], false), Ok(()));
        assert_eq!(q.0[0].len, 1);
        drop(q);
        assert_eq!(m.kbc().heard(Kbd), [0xf4, 0xed, 0]);
    }

    #[test]
    fn a_device_that_never_stops_does_not_keep_the_cpu() {
        let m = Machine::new();
        let t = m.pckbc();
        let ear = Ear::default();
        t.set_inputhandler(Aux, Box::new(ear.clone()));
        m.kbc().babble = Some((true, 0x42));
        assert!(t.service());
        assert_eq!(ear.heard().len(), BURST);
        assert_eq!(t.enqueue_cmd(Kbd, &[0xf4], &mut [], false), Ok(()));
        t.cleanup();
    }

    #[test]
    fn a_self_test_for_ever_is_no_keyboard() {
        for byte in [KBC_DEVCMD_BAT_DONE, KBC_DEVCMD_BAT_FAIL] {
            for active in [true, false] {
                let m = Machine::new();
                let t = m.pckbc();
                t.slot(Kbd).active.store(active, Ordering::Relaxed);
                m.kbc().answer = Box::new(|_, _| vec![]);
                m.kbc().babble = Some((false, byte));
                let got = t.poll_cmd(Kbd, &[0xff], &mut [0], true);
                assert_eq!(got, Err(Errno::ENXIO), "{byte:#x} {active}");
                assert!(!t.commanded(Kbd));
            }
        }
    }

    #[test]
    fn ddb_waits_for_no_lock() {
        let (m, t, ears) = driven();
        assert_eq!(t.enqueue_cmd(Aux, &[0xf4], &mut [], false), Ok(()));
        assert_eq!(t.enqueue_cmd(Kbd, &[0xf3, 7], &mut [], false), Ok(()));
        m.kbc().out.clear();
        let _ = m.kbc().heard(Kbd);
        // A processor stopped with the queues locked, and neither slot is polled.
        set_in_ddb(true);
        let q = t.queues.lock();
        commands(t, Kbd);
        assert!(!t.commanded(Kbd));
        assert_eq!((q.0[0].len, q.0[1].len), (1, 1), "the queues as they were");
        drop(q);
        // And with them free.
        commands(t, Kbd);
        assert_eq!((queued(t, Kbd), queued(t, Aux)), (1, 1));
        assert_eq!(m.kbc().heard(Kbd), [0xf2, 0xed, 2, 0xf2, 0xed, 2]);
        // A command that a stopped processor was polling for ends with the next one.
        let other = t.turn(Kbd);
        commands(t, Kbd);
        drop(other);
        set_in_ddb(false);
        assert!(!t.commanded(Kbd));
        assert!(ears.iter().all(|e| e.heard().is_empty()));
    }

    #[test]
    fn a_late_answer_is_not_the_next_command_s() {
        let (m, t, ears) = driven();
        // How many steps a command has that is never answered.
        m.kbc().answer = Box::new(|_, _| vec![]);
        let steps = Rc::new(core::cell::Cell::new(0));
        let n = steps.clone();
        at_steps(move |at| n.set(at));
        assert_eq!(t.poll_cmd(Kbd, &[0xf4], &mut [], false), Err(Errno::EIO));
        no_steps();
        let _ = m.kbc().heard(Kbd);

        let mut late = 0;
        for interrupt in [false, true] {
            for at in steps.get() - 3..=steps.get() {
                // The queued one is asked for once more by the device.
                let mut first = true;
                m.kbc().answer = Box::new(move |_, v| match v {
                    0xf4 => vec![],
                    0xf3 if core::mem::take(&mut first) => vec![0xfe],
                    _ => vec![0xfa],
                });
                let kbc = m.shared();
                at_steps(move |n| {
                    if n == 3 {
                        assert_eq!(t.enqueue_cmd(Kbd, &[0xf3, 7], &mut [], false), Ok(()));
                    }
                    if n == at {
                        kbc.borrow_mut().say(Kbd, &[0xfa]);
                    }
                    if interrupt {
                        let _ = t.service();
                    }
                });
                let got = t.poll_cmd(Kbd, &[0xf4], &mut [], false);
                no_steps();
                m.interrupt(t);
                let heard = ears[0].heard();
                if got.is_err() {
                    late += 1;
                    assert_eq!(heard, [0xfa], "the driver's: {at}");
                }
                assert_eq!(m.kbc().heard(Kbd), [0xf4, 0xf3, 0xf3, 7], "{at}");
                assert_eq!((queued(t, Kbd), free(t, Kbd)), (0, NCMD));
            }
        }
        assert!(late > 0);
    }

    /// A driver that polls where it may not.
    struct Polls(&'static Pckbc);
    impl PckbcInput for Polls {
        fn input(&self, _data: u8) {
            let _ = self.0.poll_cmd(Kbd, &[0xf4], &mut [], false);
        }
    }

    #[test]
    fn an_input_handler_that_polls_is_found() {
        let m = Machine::new();
        let t = m.pckbc();
        t.set_inputhandler(Kbd, Box::new(Polls(t)));
        m.kbc().say(Kbd, &[0x1e]);
        let polled = std::panic::AssertUnwindSafe(|| t.poll_cmd(Kbd, &[0xf4], &mut [], false));
        let why = std::panic::catch_unwind(polled).expect_err("it waits for itself");
        let why = why.downcast_ref::<std::string::String>().cloned();
        let why = why.unwrap_or_default();
        assert!(
            why.contains("the kbd slot's input handler polled a command"),
            "{why}"
        );
        assert!(!t.commanded(Kbd));
    }

    #[test]
    fn the_command_byte_and_translation() {
        let m = Machine::new();
        let t = m.pckbc();
        assert!(t.xt_translation());
        assert_eq!(m.kbc().cmdbyte, KC8_CPU | KC8_TRANS);
        m.kbc().told.clear();
        assert!(t.xt_translation());
        assert_eq!(m.kbc().told, [], "on already");

        // One that has none.
        t.cmdbyte.store(KC8_CPU, Ordering::Relaxed);
        m.kbc().translates = false;
        assert!(!t.xt_translation());

        for (slot, on, cmd) in [
            (Kbd, true, KBC_KBDENABLE),
            (Kbd, false, KBC_KBDDISABLE),
            (Aux, true, KBC_AUXENABLE),
            (Aux, false, KBC_AUXDISABLE),
        ] {
            m.kbc().told.clear();
            t.slot_enable(slot, on);
            assert_eq!(m.kbc().told, [cmd]);
            let polled = t.poll.get().is_some_and(|t| t.pending());
            assert_eq!(polled, slot == Kbd && on, "each second while it is on");
        }
    }

    #[test]
    fn suspend_and_resume() {
        let m = Machine::new();
        let t = m.pckbc();
        t.slot_enable(Kbd, true);
        m.kbc().answer = Box::new(|_, _| vec![]);
        assert_eq!(t.enqueue_cmd(Kbd, &[0xf4], &mut [], false), Ok(()));
        t.stop();
        assert_eq!(queued(t, Kbd), 0);
        assert!(!cleanup_pending(t) && !t.poll.get().unwrap().pending());
        m.kbc().told.clear();
        m.kbc().cmdbyte = 0;
        t.reset();
        assert_eq!(m.kbc().told, [KBC_SELFTEST, K_LDCMDBYTE]);
        assert_eq!(m.kbc().cmdbyte, KC8_CPU);
        assert!(m.kbc().out.is_empty());
    }

    /// A device on a slot: whether its probe finds it is what the controller answers to 0xf2.
    struct Child;
    static CHILD: Typed<Child> = Typed::NEW;
    static CHILD_UNITS: UnitTable = UnitTable::new();
    impl Driver for Child {
        const NAME: &'static [u8] = b"kbcchild";
        const CLASS: Devclass = DV_DULL;
        type Bus = PckbcBus;
        type Softc = OnceStatic<PckbcSlot>;
        fn units() -> &'static UnitTable {
            &CHILD_UNITS
        }
        fn softc(_id: &Ident<'_>) -> OnceStatic<PckbcSlot> {
            OnceStatic::new()
        }
        fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PckbcAttachArgs) -> i32 {
            i32::from(pa.tag.poll_cmd(pa.slot, &[0xf2], &mut [0], false).is_ok())
        }
        fn attach(
            _parent: Option<&DevRef>,
            _dev: &DevRef,
            sc: &OnceStatic<PckbcSlot>,
            pa: &PckbcAttachArgs,
        ) {
            printf(format_args!("\n"));
            let _ = sc.set(pa.slot);
        }
    }

    /// `pckbc0` with a `kbcchild*` row for `slot`, over devices for the slots `there`: the machine,
    /// the controller and which slots have a child.
    fn attached(
        slot: &'static [i64],
        there: &'static [PckbcSlot],
        aux: bool,
    ) -> (Machine, &'static Pckbc, Vec<PckbcSlot>) {
        let m = Machine::root();
        CHILD_UNITS.forget(&mut crate::dev::autoconf::TREE.lock());
        add_row(row_loc(&CHILD, &[0], slot, 0, FSTATE_STAR, 0));
        m.kbc().aux = aux;
        m.kbc().answer = Box::new(move |s, _| {
            if there.contains(&s) {
                vec![0xfa, 0]
            } else {
                vec![]
            }
        });
        let (_, t) = m.attach();
        let found = (0..2)
            .filter_map(|i| CHILD_UNITS.get(i))
            .filter_map(|d| {
                let slot = d.softc().downcast_ref::<OnceStatic<PckbcSlot>>()?;
                slot.get().copied()
            })
            .collect();
        (m, t, found)
    }

    #[test]
    fn a_controller_finds_what_is_on_its_slots() {
        let (m, t, found) = attached(&[-1], &[Kbd, Aux], true);
        assert_eq!(found, [Kbd, Aux]);
        assert!(t.haveaux() && t.active(Kbd) && t.active(Aux));
        assert_eq!(m.kbc().cmdbyte, KC8_CPU | KC8_KENABLE | KC8_MENABLE);
    }

    #[test]
    fn a_controller_with_no_mouse_ignores_the_aux_slot() {
        let (m, t, found) = attached(&[-1], &[Kbd], true);
        assert_eq!(found, [Kbd]);
        // It is enabled all the same, for what it says to be read.
        assert!(t.active(Aux));
        assert_eq!(m.kbc().cmdbyte, KC8_CPU | KC8_KENABLE | KC8_MENABLE);
    }

    #[test]
    fn a_mouse_alone_means_a_keyboard_that_is_not_plugged_in() {
        let (m, t, found) = attached(&[-1], &[Aux], true);
        assert_eq!(found, [Aux, Kbd], "the keyboard without its probe");
        assert!(t.active(Kbd));
        assert_eq!(m.kbc().cmdbyte, KC8_CPU | KC8_KENABLE | KC8_MENABLE);
    }

    #[test]
    fn a_controller_with_neither() {
        let (m, t, found) = attached(&[-1], &[], false);
        assert_eq!(found, []);
        assert!(!t.haveaux() && !t.active(Kbd) && !t.active(Aux));
        assert_eq!(m.kbc().cmdbyte, KC8_CPU);
    }

    #[test]
    fn a_row_may_name_its_slot() {
        let (_m, _t, found) = attached(&[1], &[Kbd, Aux], true);
        assert_eq!(found, [Aux]);
    }

    #[test]
    fn a_probe_asks_for_the_self_test() {
        let m = Machine::new();
        m.kbc().out.push_back((false, 0x7f)); // what was there before
        assert!(Pckbc::probe(ADDR, 4));
        // Its ports are free again.
        m.kbc().listens = false;
        assert!(!Pckbc::probe(ADDR, 4));
        // Nothing there: a bus reads all ones.
        let said = printf_count_here("kbc selftest: ");
        hal::dev::pio::port_test_reset();
        assert!(!Pckbc::probe(ADDR, 4));
        // All ones is a full buffer, so nothing was sent and nothing said.
        assert_eq!(printf_count_here("kbc selftest: "), said);
    }
}
/* </TESTS> */
