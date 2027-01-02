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

/*-
 * Copyright (c) 1994 Charles M. Hannum.
 * Copyright (c) 1992, 1993 Erik Forsberg.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *
 * THIS SOFTWARE IS PROVIDED BY ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.  IN
 * NO EVENT SHALL I BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! pms(4): the PS/2 mouse and the touchpads on pckbc(4)'s aux slot, which feed wsmouse(4).
//!
//! Upstream: sys/dev/pckbc/pms.c @ 3ce1f3f79392
//! LZ: sys/dev/pckbc/pms.rs@e8249449d905
//!
//! The probe resets the device and wants `AA 00` back. The attach has the slot's bytes from then on,
//! attaches a wsmouse and asks the device for each protocol that is more than a mouse's
//! ([`Pms::protocol_lookup`]): a knock, commands that a plain mouse takes for nothing, to which the
//! right touchpad answers in its own way. The first that answers wins; the plain mouse is what is
//! left. A touchpad with a trackpoint gets a second wsmouse for it. The device is off until a wsmouse
//! is open ([`Pms::change_state`]), and every time that it goes on it is reset and its protocol
//! enabled again. A byte is put in the packet when it fits there; a whole packet is decoded into a
//! [`Report`], which the wsmouse then gets. `AA 00` among the bytes is a touchpad that lost its power:
//! 100 ms later a task turns it off and on again.
//!
//! QEMU's mouse answers the IntelliMouse knock, so `pms0` runs that protocol there: four bytes, with a
//! wheel. No touchpad's knock is answered there; they are proved by the host tests alone, against
//! what the C reads.
//!
//! ## Deviations
//! What ours does, with the rows of `OPENBSD_BUGS`:
//! - The parity table of an Elantech version 1 is the same for as long as the machine runs (1836).
//! - An Elantech touchpad known as one version is not enabled as another (1837).
//! - The read back of an Elantech's register is asked again when a command of it fails, five times in
//!   all, and only an answer that came is judged (1838).
//! - The wsmouse learns what a touchpad's surface is once the touchpad is accepted, not on the way
//!   (1839).
//! - A report for a second wsmouse that is not there goes nowhere (1840).
//! - The reset that a touchpad announces leaves both its wsmouses open (1841).
//! - `synaptics_softc.mode` and `elantech_softc.width`, which nothing reads, are not kept, and
//!   `SYNAPTICS_SCALE` with them.
//! - Without memory for its state the driver says `no memory` and does not attach; the touchpads' own
//!   states are part of it, so their `not enough memory` is gone.
//! - `mouse_has_softbtn` is acpi(4)'s on every machine: only one with ISA has a pms.
//! - The messages of `DEBUG` are not there, as in GENERIC; those of `DIAGNOSTIC` follow that feature.
//!
//! ## Redesign
//! - The typed [`Driver`] over pckbc's bus. The softc holds the core that the attach makes, counted:
//!   the slot's handler, the wsmouses' operations, the timeout and the task each have a handle to it.
//!   No pms ever detaches.
//! - What the interrupt works on is one value behind one mutex at `IPL_TTY`, [`Input`]: the state, the
//!   packet, the protocol and what each touchpad's decoder remembers. A byte is taken with it held and
//!   makes a [`Report`]; the report is given to wsmouse with it released, since wsmouse wakes a
//!   reader and signals its owner under locks of its own.
//! - The protocols are a closed `enum` and not a table of functions: the packet's size, the knock, the
//!   check of a byte and the decoder are each one `match`. A touchpad's half is a module of its own,
//!   `pms_synaptics`, `pms_alps` and `pms_elantech`: its commands, which sleep or poll, and its
//!   decoder, which is pure and which the tests drive with bytes alone.
//! - `sc_state_lock` stays, for the changes of state that sleep; `sc_dev_enable`, which the C writes
//!   under it and the interrupt reads, is the mutex's.

use alloc::boxed::Box;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, Ordering};

use hal::cpu::intr::IPL_TTY;
use hal::mem::malloc::{M_WAITOK, MArc, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::Rwlocked;
use hal::user::{pod_from_bytes, pod_to_bytes};
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::dev::wscons::io::{
    WSMOUSE_COMPAT, WSMOUSE_NATIVE, WSMOUSE_TYPE_PS2, WSMOUSEIO_GCALIBCOORDS, WSMOUSEIO_GTYPE,
    WSMOUSEIO_SETMODE, WSMOUSEIO_SRES, WsmouseCalibcoords, WsmouseParam,
};

use crate::base::prf::printf;
use crate::base::task::{SYSTQ, Task, task_add};
use crate::dev::autoconf::{config_activate_children, config_found_sm};
use crate::dev::device::{
    Aux, DV_DULL, DVACT_QUIESCE, DVACT_WAKEUP, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match,
    UnitTable,
};
use crate::dev::ic::pckbc::{Pckbc, PckbcAttachArgs, PckbcBus, PckbcInput, PckbcSlot};
use crate::dev::pckbc::pms_alps::Alps;
use crate::dev::pckbc::pms_elantech::{Elantech, Version};
use crate::dev::pckbc::pms_synaptics::Synaptics;
use crate::dev::pckbc::pmsreg::{
    ELANTECH_MAX_FINGERS, PMS_DEV_DISABLE, PMS_DEV_ENABLE, PMS_INTELLI_ID, PMS_INTELLI_MAGIC1,
    PMS_INTELLI_MAGIC2, PMS_INTELLI_MAGIC3, PMS_PS2_BUTTONSMASK, PMS_PS2_XNEG, PMS_PS2_YNEG,
    PMS_RESET, PMS_RSTDONE, PMS_SEND_DEV_ID, PMS_SEND_DEV_STATUS, PMS_SET_RES, PMS_SET_SAMPLE,
    PMS_SET_SCALE11, PMS_SET_SCALE21,
};
use crate::dev::wscons::wsmouse::{
    WSMOUSE_DEFAULT_PRESSURE, WSMOUSE_MT_PRESSURE, WSMOUSE_MT_REL_X, WSMOUSE_MT_REL_Y,
    WSMOUSE_TOUCH_WIDTH, WsMouse, WsMouseArgs, Wsmousehw, wsmouse_configure, wsmouse_frame,
    wsmouse_get_hw, wsmouse_input_frame, wsmouse_set_hw, wsmouse_set_mode, wsmouse_touch_frame,
    wsmousedevprint,
};
use crate::proc::ProcGlue;
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// `WSMOUSE_BUTTON(x)`: wsmouse's bit of button `x`, the first being 1.
pub(super) const fn button(x: u32) -> u32 {
    1 << (x - 1)
}

/// `butmap`: the buttons of a packet's low three bits: left, right, middle.
pub(super) fn butmap(bits: u8) -> u32 {
    [(1, 1), (2, 3), (4, 2)].iter().fold(
        0,
        |b, &(bit, x)| if bits & bit != 0 { b | button(x) } else { b },
    )
}

/// The buttons and the motion of a PS/2 packet: a status byte with the signs, X and Y.
pub(super) fn ps2_motion(status: u8, x: u8, y: u8) -> (u32, i32, i32) {
    let delta = |neg: u8, v: u8| i32::from(v) - if status & neg != 0 { 256 } else { 0 };
    (
        butmap(status & PMS_PS2_BUTTONSMASK),
        delta(PMS_PS2_XNEG, x),
        delta(PMS_PS2_YNEG, y),
    )
}

/// The longest packet of any protocol.
const PACKET_MAX: usize = 6;
/// `packet`.
pub(super) type Packet = [u8; PACKET_MAX];

/// `struct pms_protocol`: what the device speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// `PMS_STANDARD`: generic PS/2 mouse.
    Standard,
    /// `PMS_SYNAPTICS`: Synaptics touchpad.
    Synaptics,
    /// `PMS_ALPS`: ALPS touchpad.
    Alps,
    /// `PMS_ELANTECH_V1` to `V4`: Elantech touchpad.
    Elantech(Version),
    /// `PMS_INTELLI`: Microsoft IntelliMouse.
    Intelli,
}

/// `pms_protocols` but for the plain mouse, in the order in which they are asked for.
const PMS_PROTOCOLS: [Protocol; 7] = [
    Protocol::Synaptics,
    Protocol::Alps,
    Protocol::Elantech(Version::V1),
    Protocol::Elantech(Version::V2),
    Protocol::Elantech(Version::V3),
    Protocol::Elantech(Version::V4),
    Protocol::Intelli,
];

impl Protocol {
    /// `packetsize`.
    fn packetsize(self) -> usize {
        match self {
            Self::Standard => 3,
            Self::Intelli | Self::Elantech(Version::V1) => 4,
            Self::Synaptics | Self::Alps | Self::Elantech(_) => 6,
        }
    }

    /// `enable`: whether the device speaks the protocol, which it is then set up for.
    fn enable<G: ProcGlue>(self, sc: &Pms) -> bool {
        match self {
            Self::Standard => return true,
            // The special sequence to enable the third button and the roller.
            Self::Intelli => return sc.enable_intelli().is_ok(),
            Self::Synaptics => Synaptics::enable::<G>(sc),
            Self::Alps => Alps::enable::<G>(sc),
            Self::Elantech(v) => Elantech::enable::<G>(sc, v),
        }
        .inspect_err(|_| {
            let _ = sc.reset();
        })
        .is_ok()
    }

    /// `disable`.
    fn disable(self, sc: &Pms) {
        if self == Self::Synaptics {
            Synaptics::disable(sc);
        }
    }
}

/// `sc_state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// `PMS_STATE_DISABLED`.
    Disabled,
    /// `PMS_STATE_ENABLED`.
    Enabled,
    /// `PMS_STATE_SUSPENDED`.
    Suspended,
}

/// One of the device's two wsmouses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Who {
    /// `PMS_DEV_PRIMARY`: the mouse, or the pad.
    Primary = 0x01,
    /// `PMS_DEV_SECONDARY`: the pad's trackpoint.
    Secondary = 0x02,
}

/// `sc_dev_enable`: the wsmouses that are open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Open(u8);

impl Open {
    /// `sc_dev_enable & dev`.
    pub(super) fn has(self, who: Who) -> bool {
        self.0 & who as u8 != 0
    }

    /// Both, for the decoders' tests.
    #[cfg(test)]
    pub(super) const BOTH: Self = Self(3);
    /// One, for the decoders' tests.
    #[cfg(test)]
    pub(super) const fn only(who: Who) -> Self {
        Self(who as u8)
    }
}

/// `sc_rststate`: how much of a reset's announcement was heard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rst {
    /// None.
    Quiet = 0,
    /// `PMS_RST_COMMENCE`: `PMS_RSTDONE`.
    Commence = 0x01,
    /// `PMS_RST_ANNOUNCED`: all of it.
    Announced = 0x02,
}

/// What a packet says, for the wsmouses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Report {
    /// `WSMOUSE_INPUT`.
    Motion {
        /// Whose.
        who: Who,
        /// The buttons down.
        buttons: u32,
        /// How far, X, Y and the wheel.
        d: [i32; 3],
    },
    /// The trackpoint's buttons alone, which are wired to the pad.
    Buttons(u32),
    /// `WSMOUSE_TOUCH`: the pad, with the finger's width where it is known.
    Touch {
        /// The buttons down.
        buttons: u32,
        /// X, Y and the pressure.
        at: [i32; 3],
        /// The contacts.
        contacts: i32,
        /// `WSMOUSE_TOUCH_WIDTH`.
        width: Option<i32>,
    },
    /// A tap, which an ALPS pad tells after the finger is gone.
    Tap {
        /// The buttons down.
        buttons: u32,
        /// Where, X and Y, and how hard.
        at: [i32; 3],
        /// Whether the finger has to be lifted for it: a drag starts.
        up: bool,
        /// The touch that comes after it.
        then: Option<[i32; 3]>,
    },
    /// The fingers of a pad with slots.
    Fingers(Fingers),
    /// A packet of an Elantech pad that is none of the known, by its type.
    Unknown(u8),
}

/// What a packet of an Elantech version 4 says of its fingers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Fingers {
    /// The buttons down.
    pub(super) buttons: u32,
    /// The slots that are empty now, a bit each.
    pub(super) gone: u32,
    /// A slot with X, Y and the pressure.
    pub(super) contact: Option<(i32, [i32; 3])>,
    /// Slots with how far they moved, X and Y.
    pub(super) moved: [Option<(i32, [i32; 2])>; 2],
}

/// What the interrupt works on.
struct Input {
    /// `sc_state`.
    state: State,
    /// `sc_dev_enable`.
    open: Open,
    /// `sc_rststate`.
    rst: Rst,
    /// `protocol`.
    protocol: Protocol,
    /// `inputstate`: where the next byte goes.
    at: usize,
    /// `packet`.
    packet: Packet,
    /// `synaptics`: once the pad is known to be one, it is for good.
    synaptics: Option<Synaptics>,
    /// `alps`.
    alps: Option<Alps>,
    /// `elantech`.
    elantech: Option<Elantech>,
}

/// What a byte leaves to do once the input's lock is released.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Said {
    /// It completes the announcement of a reset.
    announced: bool,
    what: What,
}

/// What became of a byte.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum What {
    /// It is in the packet, or it was not expected.
    #[default]
    Kept,
    /// It does not go where the packet has got to.
    OutOfSync {
        at: usize,
        size: usize,
        packet: Packet,
    },
    /// It completes a packet.
    Whole(Option<Report>),
}

impl Input {
    /// The input of a device that is off.
    fn new() -> Self {
        Self {
            state: State::Disabled,
            open: Open(0),
            rst: Rst::Quiet,
            protocol: Protocol::Standard,
            at: 0,
            packet: [0; PACKET_MAX],
            synaptics: None,
            alps: None,
            elantech: None,
        }
    }

    /// `pmsinput`, but for what it tells others.
    fn byte(&mut self, data: u8) -> Said {
        if self.state != State::Enabled {
            // Interrupts are not expected. Discard the byte.
            return Said::default();
        }
        let (at, size) = (self.at, self.protocol.packetsize());
        let fits = self.packet.get_mut(at).map(|b| *b = data).is_some();
        let announced = self.reset_detect(data);

        let what = if !fits || !self.sync(data) {
            self.at = 0;
            What::OutOfSync {
                at,
                size,
                packet: self.packet,
            }
        } else {
            self.at += 1;
            if self.at < size {
                What::Kept
            } else {
                self.at = 0;
                What::Whole(self.decode())
            }
        };
        Said { announced, what }
    }

    /// `pms_reset_detect`: detect reset announcement ([0xaa, 0x0]); whether `data` completes it. The
    /// sequence will be sent as input on rare occasions when the touchpad was reset due to a power
    /// failure.
    fn reset_detect(&mut self, data: u8) -> bool {
        self.rst = match (self.rst, data) {
            (Rst::Commence, 0) => Rst::Announced,
            (_, PMS_RSTDONE) => Rst::Commence,
            _ => Rst::Quiet,
        };
        self.rst == Rst::Announced
    }

    /// Whether the device that announced its reset has said nothing else since, and is still on.
    fn reset_stands(&self) -> bool {
        self.rst == Rst::Announced && self.state != State::Disabled
    }

    /// `sync`: whether `data` can be the packet's byte `at`, where it already is.
    fn sync(&mut self, data: u8) -> bool {
        let Self { at, packet, .. } = self;
        match self.protocol {
            // `pms_sync_mouse`.
            Protocol::Standard => *at != 0 || data & 0xc0 == 0,
            Protocol::Intelli => *at != 0 || data & 0x08 != 0,
            Protocol::Synaptics => self.synaptics.is_some_and(|s| s.sync(*at, data)),
            Protocol::Alps => self.alps.is_some_and(|a| a.sync(at, *packet, data)),
            Protocol::Elantech(_) => self
                .elantech
                .as_mut()
                .is_some_and(|e| e.sync(*at, *packet, data)),
        }
    }

    /// `proc`: what the whole packet says; `None` for nothing that a wsmouse is told.
    fn decode(&mut self) -> Option<Report> {
        let (p, open) = (self.packet, self.open);
        match self.protocol {
            // `pms_proc_mouse`.
            Protocol::Standard | Protocol::Intelli => {
                let (buttons, dx, dy) = ps2_motion(p[0], p[1], p[2]);
                let wheel = self.protocol == Protocol::Intelli;
                let dz = if wheel {
                    i32::from(p[3].cast_signed())
                } else {
                    0
                };
                Some(Report::Motion {
                    who: Who::Primary,
                    buttons,
                    d: [dx, dy, dz],
                })
            }
            Protocol::Synaptics => self.synaptics.as_mut()?.decode(p, open),
            Protocol::Alps => self.alps.as_mut()?.decode(p, open, &mut self.at),
            Protocol::Elantech(_) => self.elantech.as_mut()?.decode(p, open),
        }
    }
}

/// `struct pms_softc`: what the attach makes.
pub struct Pms {
    /// `sc_dev`.
    dev: DevRef,
    /// `sc_kbctag`.
    tag: &'static Pckbc,
    /// `sc_state_lock`.
    state_lock: Rwlocked<()>,
    /// `poll`: whether the device is asked by polling (autoconfiguration, suspend).
    poll: AtomicBool,
    input: Mutexed<Input>,
    /// `sc_rsttask`.
    rsttask: MBox<Task>,
    /// `sc_rsttimo`.
    rsttimo: MBox<Timeout>,
    /// `sc_wsmousedev`.
    wsmousedev: OnceStatic<DevRef>,
    /// `sc_sec_wsmousedev`.
    sec_wsmousedev: OnceStatic<DevRef>,
}

/// pms's softc: the device, once the attach made it.
pub struct PmsSoftc {
    core: OnceStatic<MArc<Pms>>,
}

/// `pms_cd`, `pms_ca`.
pub struct PmsDriver<G: ProcGlue>(PhantomData<fn() -> G>);

/// `pmsinput` and its argument.
struct PmsHandler<G: ProcGlue>(MArc<Pms>, PhantomData<fn() -> G>);

/// `pms_accessops` and `pms_sec_accessops`, on the device.
struct PmsOps<G: ProcGlue>(Option<MArc<Pms>>, Who, PhantomData<fn() -> G>);

/// `pms_cd.cd_devs`.
pub static PMS_UNITS: UnitTable = UnitTable::new();

impl<G: ProcGlue> Driver for PmsDriver<G> {
    const NAME: &'static [u8] = b"pms";
    const CLASS: Devclass = DV_DULL;
    type Bus = PckbcBus;
    type Softc = PmsSoftc;

    fn units() -> &'static UnitTable {
        &PMS_UNITS
    }

    fn softc(_id: &Ident<'_>) -> PmsSoftc {
        PmsSoftc {
            core: OnceStatic::new(),
        }
    }

    fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PckbcAttachArgs) -> i32 {
        i32::from(pmsprobe(pa))
    }

    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &PmsSoftc, pa: &PckbcAttachArgs) {
        pmsattach::<G>(dev, sc, pa);
    }

    /// `pmsactivate`.
    fn activate(dev: &DevRef, sc: &PmsSoftc, act: i32) -> Option<Result<(), Errno>> {
        let Some(sc) = sc.core.get() else {
            return Some(config_activate_children(dev, act));
        };
        let state = sc.input.lock().state;
        match act {
            DVACT_QUIESCE => {
                let rv = config_activate_children(dev, act);
                if state == State::Enabled {
                    let _ = sc.change_state::<G>(State::Suspended, None);
                }
                Some(rv)
            }
            DVACT_WAKEUP => {
                if state == State::Suspended {
                    let _ = sc.change_state::<G>(State::Enabled, None);
                }
                Some(config_activate_children(dev, act))
            }
            _ => Some(config_activate_children(dev, act)),
        }
    }
}

/// `pmsprobe`: whether there is a device on the aux slot that says that it was reset.
fn pmsprobe(pa: &PckbcAttachArgs) -> bool {
    if pa.slot != PckbcSlot::Aux {
        return false;
    }

    // Flush any garbage.
    pa.tag.flush(pa.slot);

    // Reset the device.
    let mut resp = [0; 2];
    let res = pa.tag.poll_cmd(pa.slot, &[PMS_RESET], &mut resp, true);
    res.is_ok() && resp == [PMS_RSTDONE, 0]
}

/// `pmsattach`.
fn pmsattach<G: ProcGlue>(dev: &DevRef, sc: &PmsSoftc, pa: &PckbcAttachArgs) {
    let Some(core) = Pms::new(dev, pa.tag) else {
        printf(format_args!(": no memory\n"));
        return;
    };
    core.rsttask
        .set_shared(pms_reset_task::<G>, MArc::erase(core.clone()));
    core.rsttimo
        .set_shared(pms_reset_timo, MArc::erase(core.clone()), KCLOCK_NONE, 0);
    let _ = sc.core.set(core.clone());

    pa.tag.set_inputhandler(
        PckbcSlot::Aux,
        Box::new(PmsHandler::<G>(core.clone(), PhantomData)),
    );

    printf(format_args!("\n"));

    // Attach the wsmouse, saving a handle to it. Without one nothing ever turns the device on.
    core.attach_wsmouse(Who::Primary, pms_accessops::<G>);

    // See if the device understands an extended (touchpad) protocol.
    core.protocol_lookup::<G>();

    // No interrupts until enabled.
    let _ = core.change_state::<G>(State::Disabled, None);
}

/// `pms_accessops` for the wsmouse that is the child of the pms `parent`.
fn pms_accessops<G: ProcGlue>(parent: &DevRef) -> Box<dyn WsMouse> {
    Box::new(PmsOps::<G>(core_of(parent), Who::Primary, PhantomData))
}

/// `pms_sec_accessops`, for its trackpoint's.
fn pms_sec_accessops<G: ProcGlue>(parent: &DevRef) -> Box<dyn WsMouse> {
    Box::new(PmsOps::<G>(core_of(parent), Who::Secondary, PhantomData))
}

/// The device behind the node `dev`.
fn core_of(dev: &DevRef) -> Option<MArc<Pms>> {
    dev.softc()
        .downcast_ref::<PmsSoftc>()
        .and_then(|sc| sc.core.get().cloned())
}

/// The commands.
impl Pms {
    /// `DEVNAME(sc)`.
    pub(super) fn name(&self) -> &str {
        self.dev.xname()
    }

    /// `pms_cmd`: `cmd` for the device, whose answer fills `resp`.
    pub(super) fn cmd(&self, cmd: &[u8], resp: &mut [u8]) -> Result<(), Errno> {
        if self.poll.load(Ordering::Relaxed) {
            self.tag.poll_cmd(PckbcSlot::Aux, cmd, resp, true)
        } else {
            self.tag.enqueue_cmd(PckbcSlot::Aux, cmd, resp, true)
        }
    }

    /// `pms_spec_cmd`: the low byte of `cmd` as a touchpad hears it, two bits at a time, each a
    /// resolution.
    pub(super) fn spec_cmd(&self, cmd: i32) -> Result<(), Errno> {
        self.set_scaling(1)?;
        [6, 4, 2, 0]
            .into_iter()
            .try_for_each(|shift| self.set_resolution((cmd >> shift & 0x03) as u8))
    }

    /// `pms_get_devid`.
    fn get_devid(&self) -> Result<u8, Errno> {
        let mut resp = [0];
        self.cmd(&[PMS_SEND_DEV_ID], &mut resp)?;
        Ok(resp[0])
    }

    /// `pms_get_status`.
    pub(super) fn get_status(&self) -> Result<[u8; 3], Errno> {
        let mut resp = [0; 3];
        self.cmd(&[PMS_SEND_DEV_STATUS], &mut resp)?;
        Ok(resp)
    }

    /// `pms_set_rate`.
    pub(super) fn set_rate(&self, value: u8) -> Result<(), Errno> {
        self.cmd(&[PMS_SET_SAMPLE, value], &mut [])
    }

    /// `pms_set_resolution`.
    pub(super) fn set_resolution(&self, value: u8) -> Result<(), Errno> {
        self.cmd(&[PMS_SET_RES, value], &mut [])
    }

    /// `pms_set_scaling`: 2 for 2:1, else 1:1.
    pub(super) fn set_scaling(&self, scale: i32) -> Result<(), Errno> {
        let cmd = if scale == 2 {
            PMS_SET_SCALE21
        } else {
            PMS_SET_SCALE11
        };
        self.cmd(&[cmd], &mut [])
    }

    /// `pms_reset`.
    pub(super) fn reset(&self) -> Result<(), Errno> {
        self.cmd(&[PMS_RESET], &mut [0; 2])
    }

    /// `pms_dev_enable`.
    pub(super) fn dev_enable(&self) -> Result<(), Errno> {
        self.cmd(&[PMS_DEV_ENABLE], &mut [])
            .inspect_err(|_| printf(format_args!("{}: enable error\n", self.name())))
    }

    /// `pms_dev_disable`.
    pub(super) fn dev_disable(&self) -> Result<(), Errno> {
        self.cmd(&[PMS_DEV_DISABLE], &mut [])
            .inspect_err(|_| printf(format_args!("{}: disable error\n", self.name())))
    }

    /// `pms_enable_intelli`.
    fn enable_intelli(&self) -> Result<(), Errno> {
        self.set_rate(PMS_INTELLI_MAGIC1)?;
        self.set_rate(PMS_INTELLI_MAGIC2)?;
        self.set_rate(PMS_INTELLI_MAGIC3)?;
        wanted(self.get_devid()? == PMS_INTELLI_ID)
    }
}

/// An answer that is not the one of the device that was asked for.
pub(super) fn wanted(it_is: bool) -> Result<(), Errno> {
    if it_is { Ok(()) } else { Err(Errno::ENXIO) }
}

/// The wsmouses and the state.
impl Pms {
    /// The device `dev` on the controller `tag`, off; `None` without memory. Apart from the attach,
    /// under which the wsmouse and the touchpad's questions run: this frame has it by value.
    #[inline(never)]
    fn new(dev: &DevRef, tag: &'static Pckbc) -> Option<MArc<Self>> {
        let rsttask = MBox::new(M_DEVBUF, M_WAITOK, Task::unset())?;
        let rsttimo = MBox::new(M_DEVBUF, M_WAITOK, Timeout::unset())?;
        let sc = Self {
            dev: dev.clone(),
            tag,
            state_lock: Rwlocked::new("pmsst", ()),
            poll: AtomicBool::new(true),
            input: Mutexed::new(IPL_TTY, Input::new()),
            rsttask,
            rsttimo,
            wsmousedev: OnceStatic::new(),
            sec_wsmousedev: OnceStatic::new(),
        };
        MArc::new(M_DEVBUF, M_WAITOK, sc)
    }

    /// The wsmouse `who`, if it attached.
    fn wsmouse(&self, who: Who) -> Option<&DevRef> {
        match who {
            Who::Primary => self.wsmousedev.get(),
            Who::Secondary => self.sec_wsmousedev.get(),
        }
    }

    /// `config_found(self, &a, wsmousedevprint)` for the wsmouse `who`, once.
    fn attach_wsmouse(&self, who: Who, ops: fn(&DevRef) -> Box<dyn WsMouse>) {
        if self.wsmouse(who).is_some() {
            return;
        }
        let a = WsMouseArgs { ops };
        if let Some(d) = config_found_sm(&self.dev, &Aux::Typed(&a), Some(&wsmousedevprint), None) {
            let _ = match who {
                Who::Primary => self.wsmousedev.set(d),
                Who::Secondary => self.sec_wsmousedev.set(d),
            };
        }
    }

    /// The wsmouse of the pad's trackpoint.
    pub(super) fn attach_trackpoint<G: ProcGlue>(&self) {
        self.attach_wsmouse(Who::Secondary, pms_sec_accessops::<G>);
    }

    /// `wsmouse_get_hw` and `wsmouse_configure`: the pad is `hw`.
    pub(super) fn configure<G: ProcGlue>(
        &self,
        hw: Wsmousehw,
        params: Option<&[WsmouseParam]>,
    ) -> Result<(), Errno> {
        let dev = self.wsmousedev.get().ok_or(Errno::ENXIO)?;
        wsmouse_set_hw::<G, _>(dev, |h| *h = hw);
        wsmouse_configure::<G>(dev, params)
    }

    /// The pads that the device is known to be, for `f`, under the input's lock.
    pub(super) fn pads<R>(
        &self,
        f: impl FnOnce(&mut Option<Synaptics>, &mut Option<Alps>, &mut Option<Elantech>) -> R,
    ) -> R {
        let i = &mut *self.input.lock();
        f(&mut i.synaptics, &mut i.alps, &mut i.elantech)
    }

    /// `pms_protocol_lookup`: the device speaks the first protocol that it answers to, or is a plain
    /// mouse.
    fn protocol_lookup<G: ProcGlue>(&self) {
        self.input.lock().protocol = Protocol::Standard;
        for p in PMS_PROTOCOLS {
            let _ = self.reset();
            if p.enable::<G>(self) {
                self.input.lock().protocol = p;
                break;
            }
        }
    }

    /// `pms_change_state`: the device goes to `new`, for the wsmouse `who`, or for neither. It stays
    /// on for as long as one of them is open. `EBUSY` for one that is open already.
    fn change_state<G: ProcGlue>(&self, new: State, who: Option<Who>) -> Result<(), Errno> {
        let protocol = {
            let i = &mut *self.input.lock();
            if let Some(who) = who {
                if new == State::Enabled {
                    if i.open.has(who) {
                        return Err(Errno::EBUSY);
                    }
                    i.open.0 |= who as u8;
                    if i.state == State::Enabled {
                        return Ok(());
                    }
                } else if new == State::Disabled {
                    i.open.0 &= !(who as u8);
                    if i.open.0 != 0 {
                        return Ok(());
                    }
                }
            }
            if new == State::Enabled {
                i.at = 0;
                i.rst = Rst::Quiet;
            }
            i.protocol
        };

        if new == State::Enabled {
            self.tag.slot_enable(PckbcSlot::Aux, true);
            if self.poll.load(Ordering::Relaxed) {
                self.tag.flush(PckbcSlot::Aux);
            }
            let _ = self.reset();
            if !protocol.enable::<G>(self) {
                self.protocol_lookup::<G>();
            }
            let _ = self.dev_enable();
        } else {
            let _ = self.dev_disable();
            protocol.disable(self);
            self.tag.slot_enable(PckbcSlot::Aux, false);
        }

        self.input.lock().state = new;
        self.poll.store(new == State::Suspended, Ordering::Relaxed);
        Ok(())
    }

    /// What `r` says, said to its wsmouse. The input's lock is not held.
    fn report<G: ProcGlue>(&self, r: Report) {
        let who = match r {
            Report::Motion { who, .. } => who,
            Report::Buttons(_) => Who::Secondary,
            Report::Unknown(ty) => {
                printf(format_args!(
                    "{}: unknown packet type {ty:#x}\n",
                    self.name()
                ));
                return;
            }
            Report::Touch { .. } | Report::Tap { .. } | Report::Fingers(_) => Who::Primary,
        };
        let Some(dev) = self.wsmouse(who) else {
            return;
        };
        match r {
            Report::Motion {
                buttons,
                d: [dx, dy, dz],
                ..
            } => wsmouse_input_frame::<G>(dev, buttons, dx, dy, dz, 0),
            Report::Buttons(buttons) => wsmouse_frame::<G>(dev, |i| i.buttons(buttons)),
            Report::Touch {
                buttons,
                at: [x, y, z],
                contacts,
                width,
            } => wsmouse_frame::<G>(dev, |i| {
                if let Some(width) = width {
                    i.set(WSMOUSE_TOUCH_WIDTH, width, 0);
                }
                i.buttons(buttons);
                i.position(x, y);
                i.touch(z, contacts);
            }),
            Report::Tap {
                buttons,
                at: [x, y, z],
                up,
                then,
            } => {
                wsmouse_touch_frame::<G>(dev, buttons, x, y, z, 0);
                if up {
                    wsmouse_touch_frame::<G>(dev, buttons, x, y, 0, 0);
                }
                if let Some([x, y, z]) = then {
                    wsmouse_touch_frame::<G>(dev, buttons, x, y, z, 0);
                }
            }
            Report::Fingers(f) => wsmouse_frame::<G>(dev, |i| {
                for id in (0..ELANTECH_MAX_FINGERS).filter(|id| f.gone >> id & 1 != 0) {
                    i.mtstate(id, 0, 0, 0);
                }
                if let Some((id, [x, y, z])) = f.contact {
                    i.mtstate(id, x, y, z);
                }
                for (id, [x, y]) in f.moved.into_iter().flatten() {
                    i.set(WSMOUSE_MT_REL_X, x, id);
                    i.set(WSMOUSE_MT_REL_Y, y, id);
                    i.set(WSMOUSE_MT_PRESSURE, WSMOUSE_DEFAULT_PRESSURE, id);
                }
                i.buttons(f.buttons);
            }),
            Report::Unknown(_) => {}
        }
    }
}

impl<G: ProcGlue> PckbcInput for PmsHandler<G> {
    /// `pmsinput`.
    fn input(&self, data: u8) {
        let sc = &self.0;
        let said = sc.input.lock().byte(data);
        if said.announced {
            let _ = sc.rsttimo.as_pin().add_msec(100);
        }
        match said.what {
            What::Whole(Some(r)) => sc.report::<G>(r),
            What::OutOfSync { at, size, packet } => out_of_sync(sc, at, &packet[..size]),
            What::Kept | What::Whole(None) => {}
        }
    }
}

/// `DIAGNOSTIC`'s word on a byte that is dropped, with `pms_print_packet`.
fn out_of_sync(sc: &Pms, state: usize, packet: &[u8]) {
    if !cfg!(feature = "diagnostic") {
        return;
    }
    printf(format_args!(
        "{}: not in sync yet, discard input (state = {state},",
        sc.name()
    ));
    for (i, b) in packet.iter().enumerate() {
        let here = if i == state { " |" } else { "" };
        printf(format_args!(" {b:02x}{here}"));
    }
    printf(format_args!(")\n"));
}

/// `pms_reset_timo`: the task, unless the reset was a false positive or the device is off already.
fn pms_reset_timo(arg: &AnyArc) {
    let Some(sc) = arg.downcast_ref::<Pms>() else {
        return;
    };
    if sc.input.lock().reset_stands() {
        task_add(&SYSTQ, sc.rsttask.as_pin());
    }
}

/// `pms_reset_task`: the device, off and on again.
fn pms_reset_task<G: ProcGlue>(arg: &AnyArc) {
    let Some(sc) = arg.downcast_ref::<Pms>() else {
        return;
    };
    if cfg!(feature = "diagnostic") {
        let state = sc.input.lock().rst as i32;
        printf(format_args!(
            "{}: device reset (state = {state})\n",
            sc.name()
        ));
    }

    let _state = sc.state_lock.write();
    let sec = sc
        .wsmouse(Who::Secondary)
        .is_some()
        .then_some(Who::Secondary);
    for who in sec.into_iter().chain([Who::Primary]) {
        let _ = sc.change_state::<G>(State::Disabled, Some(who));
    }
    for who in [Who::Primary].into_iter().chain(sec) {
        let _ = sc.change_state::<G>(State::Enabled, Some(who));
    }
}

/// `v` as an ioctl's answer.
fn answer<T: AbiPod>(data: &mut [u8], v: &T) -> Result<bool, Errno> {
    if pod_to_bytes(v, data) {
        Ok(true)
    } else {
        Err(Errno::EINVAL)
    }
}

/// An ioctl's argument.
fn arg(data: &[u8]) -> Result<i32, Errno> {
    pod_from_bytes(data).ok_or(Errno::EINVAL)
}

/// `pms_ioctl_mouse`; `false` for one that is not this driver's.
fn pms_ioctl_mouse(sc: &Pms, cmd: u64, data: &mut [u8]) -> Result<bool, Errno> {
    match cmd {
        WSMOUSEIO_GTYPE => answer(data, &WSMOUSE_TYPE_PS2),
        WSMOUSEIO_SRES => {
            // Valid values are {0,1,2,3}.
            let res = (arg(data)?.saturating_sub(12) / 25).clamp(0, 3);
            if sc.set_resolution(res as u8).is_err() {
                printf(format_args!("{}: SET_RES command error\n", sc.name()));
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// `pms_ioctl_synaptics`, `pms_ioctl_alps`, `pms_ioctl_elantech`: they differ in the type, which the
/// wsmouse was told with the rest.
fn pms_ioctl_pad<G: ProcGlue>(sc: &Pms, cmd: u64, data: &mut [u8]) -> Result<bool, Errno> {
    let Some(dev) = sc.wsmousedev.get() else {
        return Ok(false);
    };
    match cmd {
        WSMOUSEIO_GTYPE => answer(data, &wsmouse_get_hw::<G>(dev).type_),
        WSMOUSEIO_GCALIBCOORDS => {
            let hw = wsmouse_get_hw::<G>(dev);
            if data.len() < size_of::<WsmouseCalibcoords>() {
                return Err(Errno::EINVAL);
            }
            // `minx`, `miny`, `maxx`, `maxy`, `swapxy`, `resx` and `resy`, its first seven, in place:
            // the samples after them are the caller's, and too many for the stack.
            let own = [
                hw.x_min, hw.y_min, hw.x_max, hw.y_max, 0, hw.h_res, hw.v_res,
            ];
            for (to, v) in data.as_chunks_mut().0.iter_mut().zip(own) {
                *to = v.to_ne_bytes();
            }
            Ok(true)
        }
        WSMOUSEIO_SETMODE => match arg(data)? {
            mode if mode == WSMOUSE_COMPAT || mode == WSMOUSE_NATIVE => {
                wsmouse_set_mode::<G>(dev, mode);
                Ok(true)
            }
            _ => Err(Errno::EINVAL),
        },
        _ => Ok(false),
    }
}

impl<G: ProcGlue> WsMouse for PmsOps<G> {
    /// `pms_enable`, `pms_sec_enable`.
    fn enable(&self) -> Result<(), Errno> {
        let sc = self.0.as_ref().ok_or(Errno::EIO)?;
        let _state = sc.state_lock.write();
        sc.change_state::<G>(State::Enabled, Some(self.1))
    }

    /// `pms_ioctl`, `pms_sec_ioctl`.
    fn ioctl(&self, cmd: u64, data: &mut [u8], _flag: i32) -> Result<bool, Errno> {
        let Some(sc) = &self.0 else {
            return Ok(false);
        };
        if self.1 == Who::Secondary {
            return match cmd {
                WSMOUSEIO_GTYPE => answer(data, &WSMOUSE_TYPE_PS2),
                _ => Ok(false),
            };
        }
        let protocol = sc.input.lock().protocol;
        match protocol {
            Protocol::Standard | Protocol::Intelli => pms_ioctl_mouse(sc, cmd, data),
            _ => pms_ioctl_pad::<G>(sc, cmd, data),
        }
    }

    /// `pms_disable`, `pms_sec_disable`.
    fn disable(&self) {
        if let Some(sc) = &self.0 {
            let _state = sc.state_lock.write();
            let _ = sc.change_state::<G>(State::Disabled, Some(self.1));
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // The packets of the plain mice, a reset's announcement, and the driver with its wsmouses over
    // pckbc's scripted controller (`testkbc`), where `device` is a mouse or a touchpad. The touchpads'
    // modules have their own packets and their own knocks, over the same.

    use std::vec::Vec;
    use std::{assert_eq, vec};

    use sysdefs::dev::wscons::io::{
        WSCONS_EVENT_MOUSE_DELTA_X, WSCONS_EVENT_MOUSE_DELTA_Y, WSCONS_EVENT_MOUSE_DELTA_Z,
        WSCONS_EVENT_MOUSE_DOWN, WSCONS_EVENT_MOUSE_UP, WSCONS_EVENT_SYNC,
    };

    use super::*;
    use crate::dev::autoconf::tests::{add_row, row_loc};
    use crate::dev::device::{FSTATE_STAR, Typed};
    use crate::dev::ic::pckbc::testkbc::{Answer, Machine, service};
    use crate::dev::pckbc::pmsreg::ELANTECH_PS2_CUSTOM_COMMAND;
    use crate::dev::wscons::wsmouse::tests::read_all;
    use crate::dev::wscons::wsmouse::{WsmouseDriver, WsmouseSoftc, wsmousedoopen};
    use crate::file::event::tests::Kg;
    use crate::testutil::{self, printf_count_here};
    use PckbcSlot::Aux as MOUSE;

    static PMS: Typed<PmsDriver<Kg>> = Typed::NEW;
    static WSMOUSE: Typed<WsmouseDriver<Kg>> = Typed::NEW;

    const ACK: u8 = 0xfa;

    /// What the commands before a `PMS_SEND_DEV_STATUS` make of it.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum Ask {
        /// Three times 1:1.
        Scale11,
        /// Three times 2:1.
        Scale21,
        /// The low byte of a special command, four resolutions.
        Query(u8),
        /// The last byte of an Elantech's own commands.
        Custom(u8),
        /// A plain mouse's.
        Status,
    }

    fn ask(said: &[u8]) -> Ask {
        const R: u8 = PMS_SET_RES;
        match *said {
            [.., PMS_SET_SCALE11, PMS_SET_SCALE11, PMS_SET_SCALE11] => Ask::Scale11,
            [.., PMS_SET_SCALE21, PMS_SET_SCALE21, PMS_SET_SCALE21] => Ask::Scale21,
            [.., R, a, R, b, R, c, R, d] => Ask::Query(a << 6 | b << 4 | c << 2 | d),
            [.., ELANTECH_PS2_CUSTOM_COMMAND, a] => Ask::Custom(a),
            _ => Ask::Status,
        }
    }

    /// A device whose id is `id` once it was knocked for a wheel, and whose status `status` says.
    pub(crate) fn device(id: u8, mut status: impl FnMut(Ask) -> [u8; 3] + 'static) -> Answer {
        let mut said: Vec<u8> = Vec::new();
        let mut has_arg = false;
        Box::new(move |slot, b| {
            if slot != MOUSE {
                return vec![ACK];
            }
            if core::mem::take(&mut has_arg) {
                said.push(b);
                return vec![ACK];
            }
            match b {
                PMS_RESET => {
                    said.clear();
                    return vec![ACK, PMS_RSTDONE, 0];
                }
                PMS_SEND_DEV_ID => {
                    let knocked = said.ends_with(&[0xf3, 200, 0xf3, 100, 0xf3, 80]);
                    return vec![ACK, if knocked { id } else { 0 }];
                }
                PMS_SEND_DEV_STATUS => {
                    let [x, y, z] = status(ask(&said));
                    said.clear();
                    return vec![ACK, x, y, z];
                }
                PMS_SET_RES | PMS_SET_SAMPLE | ELANTECH_PS2_CUSTOM_COMMAND => has_arg = true,
                _ => {}
            }
            said.push(b);
            vec![ACK]
        })
    }

    /// A plain mouse's status.
    fn plain(_: Ask) -> [u8; 3] {
        [0, 2, 100]
    }

    /// A machine with `pms* at pckbc?` and `wsmouse* at pms?` whose device answers with `answer`.
    pub(crate) struct Mice {
        pub(crate) m: Machine,
        pub(crate) t: &'static Pckbc,
        pub(crate) sc: MArc<Pms>,
    }

    impl Mice {
        pub(crate) fn new(answer: Answer) -> Self {
            let m = Machine::root();
            {
                let w = &mut crate::dev::autoconf::TREE.lock();
                PMS_UNITS.forget(w);
                <WsmouseDriver<Kg> as Driver>::units().forget(w);
            }
            add_row(row_loc(&PMS, &[0], &[1], 0, FSTATE_STAR, 0));
            add_row(row_loc(&WSMOUSE, &[1], &[-1], 0, FSTATE_STAR, 0));
            m.kbc().answer = answer;
            let (_dev, t) = m.attach();
            let kbc = m.shared();
            testutil::on_sleep(Some(Box::new(move || {
                while !kbc.borrow().out.is_empty() && service(t) {}
            })));
            let sc = core_of(&PMS_UNITS.get(0).expect("pms0")).expect("attached");
            Self { m, t, sc }
        }

        pub(crate) fn protocol(&self) -> Protocol {
            self.sc.input.lock().protocol
        }

        fn state(&self) -> State {
            self.sc.input.lock().state
        }

        /// The device behind a wsmouse's operations.
        fn ops(&self, who: Who) -> PmsOps<Kg> {
            PmsOps(Some(self.sc.clone()), who, PhantomData)
        }

        /// The wsmouse `who`, opened.
        pub(in crate::dev::pckbc) fn open(&self, who: Who) -> MArc<WsmouseSoftc<Kg>> {
            let dev = self.sc.wsmouse(who).expect("a wsmouse");
            let ws = dev
                .softc()
                .clone()
                .downcast_arc::<WsmouseSoftc<Kg>>()
                .expect("softc");
            let evar = ws.sc_base.me_evar();
            evar.wsevent_init().expect("wsevent");
            wsmousedoopen(&ws, evar).expect("open");
            ws
        }

        /// The device says `bytes`.
        pub(crate) fn say(&self, bytes: &[u8]) {
            self.m.kbc().say(MOUSE, bytes);
            self.m.interrupt(self.t);
        }

        /// What the device was told since the last question.
        pub(crate) fn heard(&self) -> Vec<u8> {
            self.m.kbc().heard(MOUSE)
        }

        pub(crate) fn ioctl(&self, cmd: u64, data: &mut [u8]) -> Result<bool, Errno> {
            self.ops(Who::Primary).ioctl(cmd, data, 0)
        }

        pub(crate) fn hw(&self) -> Wsmousehw {
            wsmouse_get_hw::<Kg>(self.sc.wsmousedev.get().expect("wsmouse0"))
        }
    }

    /// The type and value of the events that `ws` has.
    pub(crate) fn events(ws: &WsmouseSoftc<Kg>) -> Vec<(u32, i32)> {
        read_all(ws.sc_base.me_evar())
            .iter()
            .map(|e| (e.type_, e.value))
            .filter(|e| e.0 != WSCONS_EVENT_SYNC)
            .collect()
    }

    /// An input that is on, with whichever pad it is.
    pub(in crate::dev::pckbc) fn feed(
        protocol: Protocol,
        pads: (Option<Synaptics>, Option<Alps>, Option<Elantech>),
        bytes: impl IntoIterator<Item = u8>,
    ) -> Vec<Option<Report>> {
        let mut i = Input {
            state: State::Enabled,
            open: Open::BOTH,
            protocol,
            synaptics: pads.0,
            alps: pads.1,
            elantech: pads.2,
            ..Input::new()
        };
        bytes
            .into_iter()
            .filter_map(|b| {
                let said = i.byte(b);
                assert!(i.at < protocol.packetsize());
                match said.what {
                    What::Whole(r) => Some(r),
                    _ => None,
                }
            })
            .collect()
    }

    /// Bytes that mean nothing.
    pub(crate) fn noise(seed: u32) -> impl Iterator<Item = u8> {
        let mut x = seed | 1;
        core::iter::repeat_with(move || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 11) as u8
        })
        .take(40_000)
    }

    fn motion(buttons: u32, d: [i32; 3]) -> Option<Report> {
        Some(Report::Motion {
            who: Who::Primary,
            buttons,
            d,
        })
    }

    #[test]
    fn the_buttons_of_three_bits() {
        let want = [0, 0b001, 0b100, 0b101, 0b010, 0b011, 0b110, 0b111];
        for (bits, want) in want.into_iter().enumerate() {
            assert_eq!(butmap(bits as u8), want, "{bits}");
        }
        assert_eq!(button(13), 1 << 12);
    }

    #[test]
    fn mouse_packets() {
        use Protocol::{Intelli, Standard};
        for (protocol, bytes, want) in [
            // Left, 5 right, 5 down.
            (
                Standard,
                &[0x29, 0x05, 0xfb][..],
                vec![motion(1, [5, -5, 0])],
            ),
            // Middle and right, to the left.
            (Standard, &[0x1e, 0xff, 0x01], vec![motion(6, [-1, 1, 0])]),
            // The ends of a byte with the sign, and a sign with 0.
            (
                Standard,
                &[0x30, 0x00, 0x80],
                vec![motion(0, [-256, -128, 0])],
            ),
            // An overflow bit is no first byte; the packet starts with the next.
            (
                Standard,
                &[0x48, 0x88, 0x08, 0xff, 0xc0],
                vec![motion(0, [255, 192, 0])],
            ),
            (Standard, &[0x08, 0x01], vec![]),
            (
                Intelli,
                &[0x0a, 0x10, 0x00, 0xff],
                vec![motion(4, [16, 0, -1])],
            ),
            // Bit 3 has to be there, and is asked of the first byte alone.
            (
                Intelli,
                &[0x02, 0xc8, 0x00, 0x00, 0x7f],
                vec![motion(0, [0, 0, 127])],
            ),
        ] {
            let got = feed(protocol, (None, None, None), bytes.iter().copied());
            assert_eq!(got, want, "{protocol:?} {bytes:x?}");
        }
    }

    #[test]
    fn a_pad_that_is_not_known_has_no_packets() {
        for p in PMS_PROTOCOLS
            .into_iter()
            .filter(|p| *p != Protocol::Intelli)
        {
            assert_eq!(feed(p, (None, None, None), noise(7)), [], "{p:?}");
        }
        for p in [Protocol::Standard, Protocol::Intelli] {
            assert!(!feed(p, (None, None, None), noise(9)).is_empty());
        }
    }

    #[test]
    fn a_device_that_is_off_says_nothing() {
        for state in [State::Disabled, State::Suspended] {
            let mut i = Input {
                state,
                ..Input::new()
            };
            for b in [0xaa, 0, 8, 1, 1] {
                assert_eq!(i.byte(b), Said::default());
            }
            assert_eq!((i.at, i.rst, i.packet), (0, Rst::Quiet, [0; 6]));
        }
    }

    #[test]
    fn the_announcement_of_a_reset() {
        let mut i = Input::new();
        for (data, want) in [
            (0x12, Rst::Quiet),
            (0x00, Rst::Quiet),
            (0xaa, Rst::Commence),
            (0xaa, Rst::Commence),
            (0x01, Rst::Quiet),
            (0xaa, Rst::Commence),
            (0x00, Rst::Announced),
            // The next byte starts over.
            (0x00, Rst::Quiet),
            (0xaa, Rst::Commence),
            (0x00, Rst::Announced),
            (0xaa, Rst::Commence),
        ] {
            assert_eq!(i.reset_detect(data), want == Rst::Announced);
            assert_eq!(i.rst, want, "after {data:#x}");
        }
    }

    #[test]
    fn the_probe_wants_a_device_that_was_reset() {
        let m = Machine::new();
        let tag = m.pckbc();
        let probe = |slot, answer: &'static [u8]| {
            m.kbc().out.clear();
            m.kbc().answer = Box::new(move |_, _| answer.to_vec());
            pmsprobe(&PckbcAttachArgs { tag, slot })
        };
        assert!(probe(MOUSE, &[ACK, 0xaa, 0]));
        assert!(!probe(PckbcSlot::Kbd, &[ACK, 0xaa, 0]));
        assert!(!probe(MOUSE, &[ACK, 0xaa, 3]));
        assert!(!probe(MOUSE, &[ACK, 0xfc, 0]));
        // One that is not there asks for the byte again, for ever.
        assert!(!probe(MOUSE, &[0xfe]));
    }

    #[test]
    fn a_wheel_mouse_from_the_attach_to_the_close() {
        let p = Mice::new(device(PMS_INTELLI_ID, plain));
        assert_eq!(
            (p.protocol(), p.state()),
            (Protocol::Intelli, State::Disabled)
        );
        assert!(!p.sc.poll.load(Ordering::Relaxed));
        // The probe's reset, then a knock for each protocol after a reset of its own, the wheel's
        // last, and off.
        let heard = p.heard();
        assert_eq!(heard[..3], [PMS_RESET, PMS_RESET, PMS_SET_RES]);
        assert_eq!(
            heard[heard.len() - 9..],
            [
                PMS_RESET,
                0xf3,
                200,
                0xf3,
                100,
                0xf3,
                80,
                PMS_SEND_DEV_ID,
                PMS_DEV_DISABLE
            ]
        );
        // Off, what it says is lost.
        p.say(&[0x09, 1, 1, 0]);

        let ws = p.open(Who::Primary);
        assert_eq!(p.state(), State::Enabled);
        assert_eq!(
            p.heard(),
            [
                PMS_RESET,
                0xf3,
                200,
                0xf3,
                100,
                0xf3,
                80,
                PMS_SEND_DEV_ID,
                PMS_DEV_ENABLE
            ]
        );
        assert_eq!(events(&ws), []);
        p.say(&[0x29, 5, 0xfb, 0xff, 0x08, 0, 0, 0]);
        assert_eq!(
            events(&ws),
            [
                (WSCONS_EVENT_MOUSE_DOWN, 0),
                (WSCONS_EVENT_MOUSE_DELTA_X, 5),
                (WSCONS_EVENT_MOUSE_DELTA_Y, -5),
                (WSCONS_EVENT_MOUSE_DELTA_Z, -1),
                (WSCONS_EVENT_MOUSE_UP, 0),
            ]
        );

        assert_eq!(p.ops(Who::Primary).enable(), Err(Errno::EBUSY));
        p.ops(Who::Primary).disable();
        assert_eq!(p.state(), State::Disabled);
        assert_eq!(p.heard(), [PMS_DEV_DISABLE]);
    }

    #[test]
    fn a_plain_mouse_and_its_ioctls() {
        let p = Mice::new(device(0, plain));
        assert_eq!(p.protocol(), Protocol::Standard);
        let ws = p.open(Who::Primary);
        assert_eq!(p.protocol(), Protocol::Standard);
        p.say(&[0x09, 1, 0]);
        assert_eq!(
            events(&ws),
            [
                (WSCONS_EVENT_MOUSE_DOWN, 0),
                (WSCONS_EVENT_MOUSE_DELTA_X, 1)
            ]
        );

        let mut arg = [0; 4];
        assert_eq!(p.ioctl(WSMOUSEIO_GTYPE, &mut arg), Ok(true));
        assert_eq!(u32::from_ne_bytes(arg), WSMOUSE_TYPE_PS2);
        assert_eq!(p.ioctl(WSMOUSEIO_SETMODE, &mut arg), Ok(false));
        p.heard();
        for (dpi, res) in [
            (0, 0),
            (i32::MIN, 0),
            (36, 0),
            (37, 1),
            (62, 2),
            (87, 3),
            (i32::MAX, 3),
        ] {
            assert_eq!(
                p.ioctl(WSMOUSEIO_SRES, &mut i32::to_ne_bytes(dpi)),
                Ok(true)
            );
            assert_eq!(p.heard(), [PMS_SET_RES, res], "{dpi}");
        }
        assert_eq!(p.ioctl(WSMOUSEIO_SRES, &mut [0; 2]), Err(Errno::EINVAL));

        // The trackpoint's wsmouse is a mouse, whatever the pad is.
        let sec = p.ops(Who::Secondary);
        assert_eq!(sec.ioctl(WSMOUSEIO_GTYPE, &mut arg, 0), Ok(true));
        assert_eq!(sec.ioctl(WSMOUSEIO_SRES, &mut arg, 0), Ok(false));
        let none = PmsOps::<Kg>(None, Who::Primary, PhantomData);
        assert_eq!(none.enable(), Err(Errno::EIO));
        assert_eq!(none.ioctl(WSMOUSEIO_GTYPE, &mut arg, 0), Ok(false));
    }

    #[test]
    fn a_reset_that_is_announced_is_a_new_start() {
        let p = Mice::new(device(PMS_INTELLI_ID, plain));
        let _ws = p.open(Who::Primary);
        p.heard();
        let timo = &p.sc.rsttimo;
        let stands = || p.sc.input.lock().reset_stands();
        p.say(&[PMS_RSTDONE]);
        assert!(!timo.pending());
        p.say(&[0]);
        assert!(timo.pending());
        assert!(stands());

        // A false positive: more came.
        p.say(&[8]);
        assert!(!stands());

        // The task runs here, not on its queue: that thread has no keyboard controller.
        p.say(&[PMS_RSTDONE, 0]);
        assert!(stands());
        pms_reset_task::<Kg>(&MArc::erase(p.sc.clone()));
        assert_eq!(p.state(), State::Enabled);
        assert_eq!(p.sc.input.lock().open, Open::only(Who::Primary));
        assert_eq!(
            p.heard(),
            [
                PMS_DEV_DISABLE,
                PMS_RESET,
                0xf3,
                200,
                0xf3,
                100,
                0xf3,
                80,
                PMS_SEND_DEV_ID,
                PMS_DEV_ENABLE
            ]
        );
        let _ = timo.del();

        // One that is off by then is left alone.
        p.say(&[PMS_RSTDONE, 0]);
        let _ = timo.del();
        p.ops(Who::Primary).disable();
        assert!(!stands());
    }

    #[test]
    fn suspended_and_awake_again() {
        let p = Mice::new(device(PMS_INTELLI_ID, plain));
        let dev = PMS_UNITS.get(0).expect("pms0");
        let sc = dev.softc().downcast_ref::<PmsSoftc>().expect("softc");
        let act = |act| <PmsDriver<Kg> as Driver>::activate(&dev, sc, act);
        // One that nobody has open is not touched.
        p.heard();
        assert_eq!(act(DVACT_QUIESCE), Some(Ok(())));
        assert_eq!(act(DVACT_WAKEUP), Some(Ok(())));
        assert_eq!((p.state(), p.heard()), (State::Disabled, vec![]));

        let _ws = p.open(Who::Primary);
        p.heard();
        assert_eq!(act(DVACT_QUIESCE), Some(Ok(())));
        assert_eq!(p.state(), State::Suspended);
        assert_eq!(p.heard(), [PMS_DEV_DISABLE]);
        assert!(p.sc.poll.load(Ordering::Relaxed), "polled until it wakes");
        assert_eq!(act(DVACT_WAKEUP), Some(Ok(())));
        assert_eq!(p.state(), State::Enabled);
        assert!(!p.sc.poll.load(Ordering::Relaxed));
        assert_eq!(p.sc.input.lock().open, Open::only(Who::Primary));
    }

    #[test]
    fn a_device_that_stops_answering_is_a_plain_mouse() {
        let p = Mice::new(device(PMS_INTELLI_ID, plain));
        p.m.kbc().answer = Box::new(|_, _| vec![0xfe]);
        let said = printf_count_here("pms0: enable error\n");
        assert_eq!(p.ops(Who::Primary).enable(), Ok(()));
        assert_eq!(p.protocol(), Protocol::Standard);
        assert!(printf_count_here("pms0: enable error\n") > said);
    }
}
/* </TESTS> */
