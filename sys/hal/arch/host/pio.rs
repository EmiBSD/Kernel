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
//! The host double of the CPU's I/O ports (`hal::dev::pio`): a port space per test thread, each
//! port a byte that holds what was last written to it, and the log of what was written. A port
//! nobody wrote reads all ones, as a bus with no device does. A test may put a device of its own
//! at a range of ports ([`port_test_device`]), for a driver that holds a conversation with one.

// The host double alone links std outside the tests (rust-kernel.md: the host doubles).
extern crate std;

use core::cell::RefCell;
use core::ops::Range;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::vec::Vec;

/// A device that a test puts at some ports: what it answers, and what it does with what it is told.
/// It is asked with no borrow of the port space held.
pub trait TestDevice {
    /// A byte read at `port`.
    fn read(&mut self, port: u16) -> u8;
    /// The byte `v` written at `port`.
    fn write(&mut self, port: u16, v: u8);
}

/// A device and the ports it is at.
type Placed = (Range<u16>, Rc<RefCell<dyn TestDevice>>);

/// A thread's ports.
struct Ports {
    /// The byte at each port that has one.
    bytes: BTreeMap<u16, u8>,
    /// Every write, in order: the port and the value.
    log: Vec<(u16, u32)>,
    /// The devices that the test put there.
    devices: Vec<Placed>,
}

std::thread_local! {
    /// The calling thread's port space.
    static PORTS: RefCell<Ports> = const {
        RefCell::new(Ports { bytes: BTreeMap::new(), log: Vec::new(), devices: Vec::new() })
    };
}

/// The calling thread's ports as before any access.
pub fn port_test_reset() {
    PORTS.with_borrow_mut(|p| {
        p.bytes.clear();
        p.log.clear();
        p.devices.clear();
    });
}

/// Puts `dev` at `ports` for the calling thread, until [`port_test_reset`]: it gets each byte that is
/// read or written there. The writes are logged as any other.
pub fn port_test_device(ports: Range<u16>, dev: Rc<RefCell<dyn TestDevice>>) {
    PORTS.with_borrow_mut(|p| p.devices.push((ports, dev)));
}

/// The device at `port`, if the test put one there.
fn device_at(port: u16) -> Option<Rc<RefCell<dyn TestDevice>>> {
    PORTS.with_borrow(|p| {
        let (_, dev) = p.devices.iter().find(|(at, _)| at.contains(&port))?;
        Some(dev.clone())
    })
}

/// A byte as the CPU reads it at `port`.
fn load(port: u16) -> u8 {
    match device_at(port) {
        Some(dev) => dev.borrow_mut().read(port),
        None => peek(port),
    }
}

/// A byte as the CPU writes it at `port`.
fn store(port: u16, v: u8) {
    match device_at(port) {
        Some(dev) => dev.borrow_mut().write(port, v),
        None => poke(port, v),
    }
}

/// The byte at `port`, for a test to read what a driver wrote.
pub fn peek(port: u16) -> u8 {
    PORTS.with_borrow(|p| p.bytes.get(&port).copied().unwrap_or(0xff))
}

/// Sets the byte at `port`, for a test to say what the device answers. Not logged.
pub fn poke(port: u16, v: u8) {
    PORTS.with_borrow_mut(|p| p.bytes.insert(port, v));
}

/// What the calling thread wrote so far: the port and the value of each access, in order.
pub fn written() -> Vec<(u16, u32)> {
    PORTS.with_borrow(|p| p.log.clone())
}

/// The little-endian word at `port`, one byte per port.
fn read<const N: usize>(port: u16) -> [u8; N] {
    core::array::from_fn(|i| load(port.wrapping_add(i as u16)))
}

/// A write of the little-endian `bytes` at `port`, logged as `v`.
fn write(port: u16, v: u32, bytes: &[u8]) {
    for (p, &b) in (0..=u16::MAX).map(|i| port.wrapping_add(i)).zip(bytes) {
        store(p, b);
    }
    PORTS.with_borrow_mut(|p| p.log.push((port, v)));
}

/// `inb`.
pub(crate) fn inb(port: u16) -> u8 {
    load(port)
}

/// `inw`.
pub(crate) fn inw(port: u16) -> u16 {
    u16::from_le_bytes(read(port))
}

/// `inl`.
pub(crate) fn inl(port: u16) -> u32 {
    u32::from_le_bytes(read(port))
}

/// `insb`: `buf.len()` reads of `port`.
pub(crate) fn insb(port: u16, buf: &mut [u8]) {
    buf.fill_with(|| inb(port));
}

/// `insw`: `buf.len()` reads of `port`.
pub(crate) fn insw(port: u16, buf: &mut [u16]) {
    buf.fill_with(|| inw(port));
}

/// `insl`: `buf.len()` reads of `port`.
pub(crate) fn insl(port: u16, buf: &mut [u32]) {
    buf.fill_with(|| inl(port));
}

/// `outb`.
pub(crate) fn outb(port: u16, v: u8) {
    write(port, v.into(), &[v]);
}

/// `outw`.
pub(crate) fn outw(port: u16, v: u16) {
    write(port, v.into(), &v.to_le_bytes());
}

/// `outl`.
pub(crate) fn outl(port: u16, v: u32) {
    write(port, v, &v.to_le_bytes());
}

/// `outsb`: each byte of `buf` written to `port`, in order.
pub(crate) fn outsb(port: u16, buf: &[u8]) {
    for &v in buf {
        outb(port, v);
    }
}

/// `outsw`: each word of `buf` written to `port`, in order.
pub(crate) fn outsw(port: u16, buf: &[u16]) {
    for &v in buf {
        outw(port, v);
    }
}

/// `outsl`: each word of `buf` written to `port`, in order.
pub(crate) fn outsl(port: u16, buf: &[u32]) {
    for &v in buf {
        outl(port, v);
    }
}
/* </CODE> */
