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
 * Copyright (c) 2015, 2016 Ulf Brosziewski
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
//! `<dev/wscons/wsmouseinput.h>`: wsmouse input processing, the private header of
//! `wsmouse.c` and `wstpad.c`.
//!
//! Upstream: sys/dev/wscons/wsmouseinput.h @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wsmouseinput.rs@e8249449d905
//!
//! A [`WsmouseInput`] is the input state of one mouse: the button states (`btn`, and the
//! touchpad's soft buttons `sbtn`), the motion (deltas and the absolute position), the
//! single-touch state, the multitouch slots, the filters that the parameters of
//! `WSMOUSEIO_SETPARAMS` set, the hardware description and the touchpad state of
//! `wstpad.rs`. A driver's reports change it, and each `wsmouse_input_sync` converts what
//! changed (the `sync` masks) into events, through an [`EvqAccess`] to the event queue.
//!
//! ## Deviations
//! - The function-like macros are functions: `FOREACHBIT` is the iterator [`foreachbit`]
//!   over a snapshot of the bits (every C loop body changes only bits it has passed, or
//!   none), `DELTA_X_EV` .. `ABS_Y_EV` take the input, `MATRIX_SIZE` is in bytes as in C,
//!   `IS_TOUCHPAD` and `LOGTIME` are `is_touchpad` and `logtime`.
//! - The prototypes belong to `wsmouse.c` and `wstpad.c`; they are in `wsmouse.rs` and
//!   `wstpad.rs`.
//!
//! ## Redesign
//! - `struct mt_state`'s `slots` and `matrix`, one `malloc`ed block in the C (and in LZ,
//!   two raw pointers sliced by `unsafe` code), are two [`MArray`]s, made and freed
//!   together by `wsmouse_mt_init` and `free_mt_slots`: [`MtState::slots`],
//!   [`MtState::slots_mut`] and [`MtState::tracking`] lend them as slices, the last one
//!   both at once (a split borrow where LZ cut one block in two). Two allocations where
//!   the C makes one, at configuration time only.
//! - `tp` is the touchpad state with its tap timeout, a [`Tpad`] (`wstpad_configure`
//!   installs it), owned by the input: `wstpad.rs` takes it out of the input for the length
//!   of a call that needs both (`Option::take`, then puts it back), where LZ made a second
//!   `&mut` from a raw pointer (`tp_of`).
//! - `evar` (the C's `struct wseventvar **`, LZ's pointer to the softc's `me_evp` cell)
//!   is no member any more: the queue is lent beside the input, under the same lock, by
//!   `wsmouse.rs` (the softc's input cell), and an [`EvqAccess`] holds the ring's guard and
//!   the frame ([`WsBatch`]) instead of the queue and a put index. `dv` (LZ's device for
//!   `DEVNAME`) is `name`, the device's name, copied in when the softc is made.

use hal::mem::malloc::MArray;
use sysdefs::dev::wscons::io::{
    WSCONS_EVENT_HSCROLL, WSCONS_EVENT_MOUSE_ABSOLUTE_X, WSCONS_EVENT_MOUSE_ABSOLUTE_Y,
    WSCONS_EVENT_MOUSE_DELTA_W, WSCONS_EVENT_MOUSE_DELTA_X, WSCONS_EVENT_MOUSE_DELTA_Y,
    WSCONS_EVENT_MOUSE_DELTA_Z, WSCONS_EVENT_MOUSE_DOWN, WSCONS_EVENT_MOUSE_UP, WSCONS_EVENT_SYNC,
    WSCONS_EVENT_TOUCH_CONTACTS, WSCONS_EVENT_TOUCH_PRESSURE, WSCONS_EVENT_VSCROLL,
};
use sysdefs::time::_time::Timespec;

use crate::dev::wscons::wsevent::WsBatch;
use crate::dev::wscons::wsmouse::{WSMOUSEHW_CLICKPAD, WSMOUSEHW_TOUCHPAD, Wsmousehw};
use crate::dev::wscons::wstpad::Tpad;

/// `struct position`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Position {
    /// `x`.
    pub x: i32,
    /// `y`.
    pub y: i32,
    /// `dx`: unfiltered coordinate deltas.
    pub dx: i32,
    /// `dy`.
    pub dy: i32,
    /// `acc_dx`: delta sums used for filtering.
    pub acc_dx: i32,
    /// `acc_dy`.
    pub acc_dy: i32,
}

/// `struct btn_state`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BtnState {
    /// `buttons`.
    pub buttons: u32,
    /// `sync`: the buttons that changed.
    pub sync: u32,
}

/// `struct motion_state`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MotionState {
    /// `dx`: mouse input, or filtered deltas.
    pub dx: i32,
    /// `dy`.
    pub dy: i32,
    /// `dz`.
    pub dz: i32,
    /// `dw`.
    pub dw: i32,
    /// `pos`.
    pub pos: Position,
    /// `sync`: `SYNC_*`.
    pub sync: u32,
}

/// `SYNC_DELTAS`.
pub const SYNC_DELTAS: u32 = 1 << 0;
/// `SYNC_X`.
pub const SYNC_X: u32 = 1 << 1;
/// `SYNC_Y`.
pub const SYNC_Y: u32 = 1 << 2;
/// `SYNC_POSITION`.
pub const SYNC_POSITION: u32 = SYNC_X | SYNC_Y;

/// `struct touch_state`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TouchState {
    /// `pressure`.
    pub pressure: i32,
    /// `contacts`.
    pub contacts: i32,
    /// `width`.
    pub width: i32,
    /// `sync`: `SYNC_PRESSURE`, `SYNC_CONTACTS`, `SYNC_TOUCH_WIDTH`.
    pub sync: u32,
    /// `min_pressure`.
    pub min_pressure: i32,
    /// `prev_contacts`.
    pub prev_contacts: i32,
}

/// `SYNC_PRESSURE`.
pub const SYNC_PRESSURE: u32 = 1 << 0;
/// `SYNC_CONTACTS`.
pub const SYNC_CONTACTS: u32 = 1 << 1;
/// `SYNC_TOUCH_WIDTH`.
pub const SYNC_TOUCH_WIDTH: u32 = 1 << 2;

/// `struct mt_slot`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MtSlot {
    /// `pos`.
    pub pos: Position,
    /// `pressure`.
    pub pressure: i32,
    /// `id`: tracking ID.
    pub id: i32,
}

/// `MTS_TOUCH`.
pub const MTS_TOUCH: usize = 0;
/// `MTS_X`.
pub const MTS_X: usize = 1;
/// `MTS_Y`.
pub const MTS_Y: usize = 2;
/// `MTS_PRESSURE`.
pub const MTS_PRESSURE: usize = 3;

/// `MTS_SIZE`.
pub const MTS_SIZE: usize = 4;

/// `struct mt_state`.
#[derive(Default)]
pub struct MtState {
    /// `touches`: the set of slots with active touches.
    pub touches: u32,
    /// `frame`: the set of slots with unsynchronized state.
    pub frame: u32,
    /// `num_slots`.
    pub num_slots: i32,
    /// `slots`: `num_slots` slots, made by `wsmouse_mt_init`.
    pub slots: Option<MArray<MtSlot>>,
    /// `sync`: the sets of changes per slot axis.
    pub sync: [u32; MTS_SIZE],
    /// `num_touches`.
    pub num_touches: i32,
    /// `ptr`: pointer control.
    pub ptr: u32,
    /// `ptr_cycle`.
    pub ptr_cycle: u32,
    /// `prev_ptr`.
    pub prev_ptr: u32,
    /// `ptr_mask`.
    pub ptr_mask: u32,
    /// `matrix`: the tracking matrix and its work space, `matrix_size(num_slots)` bytes,
    /// made with the slots when tracking is on.
    pub matrix: Option<MArray<i32>>,
}

impl MtState {
    /// `mt->slots[0 .. num_slots]`.
    pub fn slots(&self) -> &[MtSlot] {
        self.slots.as_deref().unwrap_or(&[])
    }

    /// `mt->slots[0 .. num_slots]`, to change.
    pub fn slots_mut(&mut self) -> &mut [MtSlot] {
        self.slots.as_deref_mut().unwrap_or(&mut [])
    }

    /// The slots and the tracking matrix together, `None` without tracking.
    pub fn tracking(&mut self) -> Option<(&[MtSlot], &mut [i32])> {
        let slots = self.slots.as_deref()?;
        let matrix = self.matrix.as_deref_mut()?;
        Some((slots, matrix))
    }
}

/// `struct axis_filter`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AxisFilter {
    /// `scale`: a scale factor in [*.12] fixed-point format.
    pub scale: i32,
    /// `rmdr`.
    pub rmdr: i32,
    /// `inv`: invert coordinates.
    pub inv: i32,
    /// `hysteresis`: hysteresis limit.
    pub hysteresis: i32,
    /// `avg`: weighted delta average.
    pub avg: i32,
    /// `avg_rmdr`.
    pub avg_rmdr: i32,
    /// `mag_scale`: a [*.12] coefficient for "magnitudes", used for deceleration.
    pub mag_scale: i32,
    /// `dclr_rmdr`.
    pub dclr_rmdr: i32,
    /// `dmax`: ignore deltas that are greater than this limit.
    pub dmax: i32,
}

/// `struct interval`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Interval {
    /// `avg`: average update interval in nanoseconds.
    pub avg: i64,
    /// `sum`.
    pub sum: i64,
    /// `samples`.
    pub samples: i32,
    /// `ts`.
    pub ts: Timespec,
    /// `track`.
    pub track: i32,
}

/// The `filter` member of `struct wsmouseinput`: parameters and state of various input
/// filters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputFilter {
    /// `h`.
    pub h: AxisFilter,
    /// `v`.
    pub v: AxisFilter,
    /// `dclr`: deceleration threshold.
    pub dclr: i32,
    /// `mag`: weighted average of delta magnitudes.
    pub mag: i32,
    /// `mode`: hysteresis type, smoothing factor.
    pub mode: u32,
    /// `ratio`: X/Y ratio.
    pub ratio: i32,
    /// `swapxy`.
    pub swapxy: i32,
    /// `tracking_maxdist`.
    pub tracking_maxdist: i32,
    /// `pressure_lo`.
    pub pressure_lo: i32,
    /// `pressure_hi`.
    pub pressure_hi: i32,
}

/// `struct wsmouseinput`.
#[derive(Default)]
pub struct WsmouseInput {
    /// `flags`: `TPAD_COMPAT_MODE`, ... .
    pub flags: u32,
    /// `btn`.
    pub btn: BtnState,
    /// `sbtn`: softbuttons.
    pub sbtn: BtnState,
    /// `motion`.
    pub motion: MotionState,
    /// `touch`.
    pub touch: TouchState,
    /// `mt`.
    pub mt: MtState,
    /// `filter`: parameters and state of various input filters.
    pub filter: InputFilter,
    /// `hw`.
    pub hw: Wsmousehw,
    /// `intv`.
    pub intv: Interval,
    /// `tp`: the touchpad state, made by `wstpad_configure`.
    pub tp: Option<Tpad>,
    /// The mouse's `dv_xname`, NUL-terminated, for `DEVNAME`.
    pub name: [u8; 16],
}

impl WsmouseInput {
    /// The input of the mouse named `name` (`dv_xname`), as the zeroed member of a softc.
    pub fn new(name: [u8; 16]) -> Self {
        Self {
            name,
            ..Self::default()
        }
    }
}

/// `TPAD_COMPAT_MODE` (`wsmouseinput.flags`).
pub const TPAD_COMPAT_MODE: u32 = 1 << 0;
/// `TPAD_NATIVE_MODE`.
pub const TPAD_NATIVE_MODE: u32 = 1 << 1;
/// `MT_TRACKING`.
pub const MT_TRACKING: u32 = 1 << 2;
/// `REVERSE_SCROLLING`.
pub const REVERSE_SCROLLING: u32 = 1 << 3;
/// `RESYNC`.
pub const RESYNC: u32 = 1 << 16;
/// `TRACK_INTERVAL`.
pub const TRACK_INTERVAL: u32 = 1 << 17;
/// `CONFIGURED`.
pub const CONFIGURED: u32 = 1 << 18;
/// `LOG_INPUT`.
pub const LOG_INPUT: u32 = 1 << 19;
/// `LOG_EVENTS`.
pub const LOG_EVENTS: u32 = 1 << 20;

/// `SMOOTHING_MASK` (`filter.mode`, bit 0-2: smoothing factor, bit 3-n: unused).
pub const SMOOTHING_MASK: u32 = 7;
/// `FILTER_MODE_DEFAULT`.
pub const FILTER_MODE_DEFAULT: u32 = 0;

/// `struct evq_access`: the events of one `wsmouse_input_sync` (or of one tap timeout),
/// written behind `ws_put` under the ring's guard and published together.
pub struct EvqAccess<'a> {
    /// `evar` and `put`: the frame in the queue's ring, its guard held.
    pub batch: WsBatch<'a>,
    /// `ts`: the time stamp of every event.
    pub ts: Timespec,
    /// `result`: `EVQ_RESULT_*`.
    pub result: i32,
}

/// `EVQ_RESULT_OVERFLOW`.
pub const EVQ_RESULT_OVERFLOW: i32 = -1;
/// `EVQ_RESULT_NONE`.
pub const EVQ_RESULT_NONE: i32 = 0;
/// `EVQ_RESULT_SUCCESS`.
pub const EVQ_RESULT_SUCCESS: i32 = 1;

/// The bit positions of a mask, lowest first.
pub struct Bits(u32);

impl Iterator for Bits {
    type Item = i32;

    fn next(&mut self) -> Option<i32> {
        if self.0 == 0 {
            return None;
        }
        let i = self.0.trailing_zeros();
        self.0 &= self.0 - 1;
        Some(i as i32)
    }
}

/// `FOREACHBIT(v, i)`: the set bits of `v`, lowest first.
pub fn foreachbit(v: u32) -> Bits {
    Bits(v)
}

/// `ffs(v)`: the position of the lowest set bit, counting from 1; 0 for 0.
pub fn ffs(v: u32) -> i32 {
    if v == 0 {
        0
    } else {
        v.trailing_zeros() as i32 + 1
    }
}

/// `DELTA_X_EV(input)`.
pub fn delta_x_ev(input: &WsmouseInput) -> u32 {
    if input.filter.swapxy != 0 {
        WSCONS_EVENT_MOUSE_DELTA_Y
    } else {
        WSCONS_EVENT_MOUSE_DELTA_X
    }
}

/// `DELTA_Y_EV(input)`.
pub fn delta_y_ev(input: &WsmouseInput) -> u32 {
    if input.filter.swapxy != 0 {
        WSCONS_EVENT_MOUSE_DELTA_X
    } else {
        WSCONS_EVENT_MOUSE_DELTA_Y
    }
}

/// `ABS_X_EV(input)`.
pub fn abs_x_ev(input: &WsmouseInput) -> u32 {
    if input.filter.swapxy != 0 {
        WSCONS_EVENT_MOUSE_ABSOLUTE_Y
    } else {
        WSCONS_EVENT_MOUSE_ABSOLUTE_X
    }
}

/// `ABS_Y_EV(input)`.
pub fn abs_y_ev(input: &WsmouseInput) -> u32 {
    if input.filter.swapxy != 0 {
        WSCONS_EVENT_MOUSE_ABSOLUTE_X
    } else {
        WSCONS_EVENT_MOUSE_ABSOLUTE_Y
    }
}

/// `DELTA_Z_EV`.
pub const DELTA_Z_EV: u32 = WSCONS_EVENT_MOUSE_DELTA_Z;
/// `DELTA_W_EV`.
pub const DELTA_W_EV: u32 = WSCONS_EVENT_MOUSE_DELTA_W;
/// `VSCROLL_EV`.
pub const VSCROLL_EV: u32 = WSCONS_EVENT_VSCROLL;
/// `HSCROLL_EV`.
pub const HSCROLL_EV: u32 = WSCONS_EVENT_HSCROLL;
/// `ABS_Z_EV`.
pub const ABS_Z_EV: u32 = WSCONS_EVENT_TOUCH_PRESSURE;
/// `ABS_W_EV`.
pub const ABS_W_EV: u32 = WSCONS_EVENT_TOUCH_CONTACTS;
/// `BTN_DOWN_EV`.
pub const BTN_DOWN_EV: u32 = WSCONS_EVENT_MOUSE_DOWN;
/// `BTN_UP_EV`.
pub const BTN_UP_EV: u32 = WSCONS_EVENT_MOUSE_UP;
/// `SYNC_EV`.
pub const SYNC_EV: u32 = WSCONS_EVENT_SYNC;

/// `MATRIX_SIZE(slots)`: matrix size + buffer size for `wsmouse_matching`, in bytes.
pub const fn matrix_size(slots: usize) -> usize {
    (slots + 6) * slots * size_of::<i32>()
}

/// `IS_TOUCHPAD(input)`.
pub fn is_touchpad(input: &WsmouseInput) -> bool {
    input.hw.hw_type == WSMOUSEHW_TOUCHPAD || input.hw.hw_type == WSMOUSEHW_CLICKPAD
}

/// `LOGTIME(tsp)`: extract a four-digit millisecond value from a timespec.
pub fn logtime(ts: &Timespec) -> i32 {
    ((ts.tv_sec % 10) * 1000 + ts.tv_nsec / 1_000_000) as i32
}

/// `DEVNAME(input)`: the mouse's name.
pub fn devname(input: &WsmouseInput) -> &str {
    let n = input
        .name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(input.name.len());
    core::str::from_utf8(&input.name[..n]).unwrap_or("wsmouse?")
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use hal::mem::malloc::M_WAITOK;

    use super::*;
    use crate::dev::device::M_DEVBUF;

    #[test]
    fn bits_ffs_and_matrix_size() {
        assert_eq!(
            foreachbit(0b1010_0101).collect::<std::vec::Vec<_>>(),
            [0, 2, 5, 7]
        );
        assert_eq!(foreachbit(1 << 31).collect::<std::vec::Vec<_>>(), [31]);
        assert_eq!(foreachbit(0).count(), 0);
        assert_eq!((ffs(0), ffs(1), ffs(0b1000)), (0, 1, 4));
        assert_eq!(matrix_size(10), 640);
        let ts = Timespec {
            tv_sec: 1234,
            tv_nsec: 567_890_123,
        };
        assert_eq!(logtime(&ts), 4567);
        let input = WsmouseInput::new(*b"wsmouse3\0\0\0\0\0\0\0\0");
        assert_eq!(devname(&input), "wsmouse3");
    }

    #[test]
    fn the_slots_and_the_matrix_are_lent_together() {
        crate::testutil::install();
        let mut mt = MtState::default();
        assert!(mt.slots().is_empty() && mt.tracking().is_none());
        mt.slots = MArray::new(M_DEVBUF, M_WAITOK, 3, |_| MtSlot::default());
        mt.matrix = MArray::new(M_DEVBUF, M_WAITOK, matrix_size(3) / size_of::<i32>(), |_| 0);
        mt.slots_mut()[2].id = 7;
        let (slots, matrix) = mt.tracking().unwrap();
        assert_eq!((slots.len(), slots[2].id, matrix.len()), (3, 7, 27));
    }

    /// The constants against `<dev/wscons/wsmouseinput.h>`.
    #[test]
    #[ignore = "needs OPENBSD_SRC"]
    fn constants_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/wscons/wsmouseinput.h");
        let _ = crate::reftest::assert_defines!(defs;
            SYNC_DELTAS, SYNC_X, SYNC_Y, SYNC_POSITION, SYNC_PRESSURE, SYNC_CONTACTS,
            SYNC_TOUCH_WIDTH, MTS_TOUCH, MTS_X, MTS_Y, MTS_PRESSURE, MTS_SIZE,
            TPAD_COMPAT_MODE, TPAD_NATIVE_MODE, MT_TRACKING, REVERSE_SCROLLING, RESYNC,
            TRACK_INTERVAL, CONFIGURED, LOG_INPUT, LOG_EVENTS, SMOOTHING_MASK,
            FILTER_MODE_DEFAULT, EVQ_RESULT_OVERFLOW, EVQ_RESULT_NONE, EVQ_RESULT_SUCCESS,
        );
    }
}
/* </TESTS> */
