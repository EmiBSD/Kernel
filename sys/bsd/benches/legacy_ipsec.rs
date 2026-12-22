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
//! Host microbenchmarks of ESP and crypto(9)'s requests (decision 43; U16, N8.0c): what
//! `esp_output`, `esp_input` and `crypto_getreq` cost over bsd's IPsec, the crypto
//! framework's software driver (`cryptosoft`), bsd's pool(9), malloc(9) and mbufs on host
//! memory and the kernel crate's doubles. Never part of a kernel image; it measures and
//! changes nothing. These rows are N8's "before": the lane that moves IPsec and crypto(9) out
//! of `bsd` deletes this file and writes the same op names over the kernel's shape in
//! `sys/kernel/benches/`.
//!
//! `cargo bench -p bsd --bench legacy_ipsec` (release: the `bench` profile) or with
//! `--profile dev`. Arguments: `list`; the names of the benches to run (all by default).
//!
//! The world is the boot's order (`init_main`): the page system and malloc(9), `mbinit`,
//! `procinit`, the timeout wheel, `ifinit` (which registers IPsec's hooks with the kernel's
//! network code) and the softnets, the routing tables, then under the kernel lock the
//! pseudo-device `loop`, `crypto_init`, `swcr_init` and `domaininit` (whose `ip_init` runs
//! `ipsec_init`, which makes the SA database). One interface, `bench0`, a driver of
//! this file (`NetDriver`: it takes every address request and drops what it is given to
//! send, as a NIC whose ring is always free), is attached and given 10.0.2.15/24 with
//! `SIOCAIFADDR`, so `ip_output` reaches it through the connected route. Two SAs are set up
//! as `SADB_ADD` sets them up (`tdb_alloc`, `tdb_init`, `puttdb`), AES-256-GCM (a 32-byte key
//! and the 4-byte salt), SPI 0x1234, replay window 64, transport mode: one outbound
//! (10.0.2.15 -> 10.0.2.1) and one inbound with the same keys. The ESP rows run under the
//! shared net lock, taken once around them, as a softnet thread holds it across a batch of
//! packets (input) and the sending path across its `ip_output` (output): its transitions
//! are not in the ops.
//!
//! What an op is, and its cost against the C:
//! - `esp.out`: `esp_output(m, tdb, 20, 9)` of one 1,400-byte IPv4 UDP datagram, the call
//!   `ipsp_process_packet` makes for transport mode (`hlen`, the IP header; `off`,
//!   `offsetof(struct ip, ip_p)`): the ESP header, padding and trailer, the request
//!   (`crypto_getreq(2)`), the software driver's AES-GCM over the packet and its tag,
//!   `crypto_freereq`, then `ipsp_process_done` and `ip_output` to `bench0`, which drops it.
//!   The packet is made per op from a template (`m_clget` of a cluster, `m_copyback`), inside
//!   the timed loop: the kernel's version of this row must keep it there. The C
//!   (`ip_esp.c`): one `crypto_getreq` (a `pool_get`), the transform in place in the mbuf's
//!   cluster, no copy of the payload; `ipsp_process_packet`'s policy checks are not in the
//!   op.
//! - `esp.in`: `esp_input(&mut m, tdb, 20, 9, None)` of a packet `esp.out`'s SA encrypted,
//!   as `ipsec_common_input` calls the transform once it found the SA: the replay check,
//!   the request, AES-GCM's decryption and tag check, the replay window's commit, the trailer
//!   and header taken off. Not in the op, what `ipsec_common_input` does before the transform
//!   (`ipsec_input.c:208-362`): the input counters, the length check (at least two 32-bit
//!   words past the IP header), reading the SPI and the destination, the SA lookup
//!   (`gettdb`), the refusals of an SA marked `TDBF_INVALID`, of a UDP-encapsulation
//!   mismatch either way and of an SA with no transform (`tdb_xform`), the kernel lock and
//!   the first-use timeouts.
//!   The replay window is never reset: before each repetition's timed loop, as many packets
//!   as it has ops are encrypted by the outbound SA (captured by `bench0` instead of dropped),
//!   so the sequence number advances by one per op, as on a live SA. The packet is made per
//!   op from its bytes (`m_clget`, `m_copyback`) inside the timed loop, and freed after.
//! - `crypto.getreq-2`: `crypto_getreq(2)` then `crypto_freereq` of the request, what ESP
//!   asks per packet. The C: one `pool_get` and one `pool_put`, no `malloc`
//!   (`crypto.c:460-481`); here the descriptors are a `Vec` (`crypto.rs`'s deviation), one
//!   heap allocation and one free per op. On the host that `Vec` uses `std`'s allocator (the
//!   kernel's `GlobalAlloc` over malloc(9) is built for the kernel image only,
//!   `sys/bsd/kern/rust_alloc.rs:72-74`), so the row's allocation is the host's, not
//!   malloc(9)'s.
//! - `ipsec.gettdb` (N8.6b1): `gettdb` of one of 1,024 SAs between two hosts, and `tdb_unref`,
//!   under the shared net lock: the hash, the bucket's walk, the reference. The kernel's row
//!   of the same name is `sys/kernel/benches/net.rs`'s.
//! - `ipsec.spd-lookup` (N8.6b2): `ipsp_spd_lookup` of an outgoing 28-byte IPv4 packet of UDP
//!   whose flow, of type require and one of 64 on the SPD, has its SA cached, and `tdb_unref`,
//!   under the shared net lock: the headers read, the tree's match, `ipo_tdb_mtx` twice, the
//!   cached SA's checks, the reference. The kernel's row has the same name.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::hint::black_box;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use std::vec::Vec;

use bsd::crypto::crypto::{crypto_freereq, crypto_getreq, crypto_init};
use bsd::crypto::cryptosoft::swcr_init;
use bsd::kern::kern_malloc::kmeminit;
use bsd::kern::kern_timeout::timeout_startup;
use bsd::kern::proc_glue::{BsdProcGlue, procinit};
use bsd::kern::uipc_domain::domaininit;
use bsd::kern::uipc_mbuf::{m_clget, m_copyback, m_freem, mbinit};
use bsd::kern::vm_bsd::{uvm_page_init, uvm_page_physload};
use bsd::machine::Machine;
use bsd::machine::cons::consinit;
use bsd::machine::pmap::Pmap;
use bsd::net::if_::{ifinit, softnet_init};
use bsd::net::rtable::rtable_init;
use bsd::netinet::ip_esp::{esp_input, esp_output};
use bsd::netinet::ip_ipsp::{
    IPSEC_IN_USE, IpsecInit, IpsecPolicy, SockaddrUnion, Tdb, XF_ESP, gettdb, puttdb, tdb_alloc,
    tdb_init, tdb_unref,
};
use bsd::netinet::ip_spd::{ipsp_spd_lookup, spd_table_add, spd_table_mut};
use bsd::sys::ioctl::ioctl_ret;
use bsd::sys::mbuf::M_DONTWAIT;
use bsd::sys::param::{PAGE_MASK, PAGE_SIZE};
use bsd::sys::systm::{
    PHYSMEM, kernel_lock, kernel_unlock, net_lock, net_lock_shared, net_unlock, net_unlock_shared,
};
use bsd::sys::types::Vaddr;
use hal::vm::param::atop;
use hal::vm::uvmexp::UVMEXP;
use kernel::net::if_::{if_alloc_sadl, if_attach, if_counters_alloc};
use kernel::net::if_loop::loopattach;
use kernel::net::if_var::{Ifnet, NetDriver};
use kernel::net::mbuf::{MbufBox, m_copydata};
use kernel::net::proto::SockaddrView;
use kernel::net::route::Rtentry;
use kernel::netinet::in_::in_ioctl;
use sysdefs::base::errno::Errno;
use sysdefs::net::if_::{IFF_RUNNING, IFF_UP, IFNAMSIZ, IFT_OTHER};
use sysdefs::net::pfkeyv2::SADB_X_EALG_AESGCM16;
use sysdefs::net::socket::PF_KEY;
use sysdefs::net::sockio::SIOCAIFADDR;
use sysdefs::netinet::in_::{IPPROTO_ESP, IPPROTO_UDP, InAddr, SockaddrIn};
use sysdefs::netinet::in_var::InAliasreq;
use sysdefs::netinet::ip_ipsp::{
    IPSP_DIRECTION_OUT, IPSP_IPSEC_REQUIRE, SENT_IP4, SENT_LEN, SockaddrEncap,
};

/// Ops per measurement of the rows but ESP's.
const OPS: usize = 1_000_000;

/// Ops per measurement of the ESP rows (each a few microseconds), and the packets encrypted
/// ahead of each repetition of `esp.in`.
const OPS_ESP: usize = 10_000;

/// Repetitions per bench.
const REPS: usize = 7;

/// The host memory loaded as the physical memory.
const BLOCK_BYTES: usize = 32 << 20;

/// The datagram's length, IP header included.
const PKT_LEN: usize = 1400;

/// Our address on `bench0`.
const OURS: [u8; 4] = [10, 0, 2, 15];

/// The peer of the SAs, on `bench0`'s network.
const PEER: [u8; 4] = [10, 0, 2, 1];

/// The SAs' AES-256 key and 4-byte salt (`ii_enckey` of `SADB_X_EALG_AESGCM16`).
const ENCKEY: [u8; 36] = [
    0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
    0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
    0xca, 0xfe, 0xba, 0xbe,
];

thread_local! {
    /// What `bench0` sends while `esp.in` prepares its packets: their bytes, in order;
    /// `None` while `bench0` drops what it is given.
    static WIRE: RefCell<Option<Vec<Vec<u8>>>> = const { RefCell::new(None) };
}

/// `bench0`'s driver: every address request taken, every packet dropped (or captured into
/// [`WIRE`]), as a NIC whose transmit ring is always free.
struct BenchIf;

impl NetDriver for BenchIf {
    fn ioctl(&self, _ifp: &'static Ifnet, _cmd: u64, _data: &mut [u8]) -> Result<(), Errno> {
        Ok(())
    }

    fn rtrequest(
        &self,
        _ifp: &'static Ifnet,
        _req: u8,
        _rt: Option<&Rtentry>,
        _net: &hal::sync::netlock::NetHeld<'_>,
    ) {
    }

    fn output(
        &self,
        _ifp: &'static Ifnet,
        m: MbufBox,
        _dst: SockaddrView<'_>,
        _rt: Option<&Rtentry>,
    ) -> Result<(), Errno> {
        WIRE.with_borrow_mut(|w| {
            if let Some(w) = w {
                let mut b = std::vec![0u8; m.m_pkthdr().len.get() as usize];
                m_copydata(&m, 0, &mut b);
                w.push(b);
            }
        });
        drop(m);
        Ok(())
    }
}

/// `bench0`'s driver.
static BENCH_IF: BenchIf = BenchIf;

/// ns per op of `REPS` repetitions of `f` (which returns the time of `ops` ops): min, median,
/// max.
fn measure(ops: usize, mut f: impl FnMut() -> Duration) -> (f64, f64, f64) {
    black_box(f());
    let mut v: Vec<f64> = (0..REPS)
        .map(|_| f().as_nanos() as f64 / ops as f64)
        .collect();
    v.sort_by(f64::total_cmp);
    (v[0], v[v.len() / 2], v[v.len() - 1])
}

/// Stops the run with `why`.
fn fail(why: &str) -> ! {
    eprintln!("legacy_ipsec: {why}");
    std::process::exit(1);
}

/// A block of host memory as the physical memory, the page system and `kmeminit`, as bsd's
/// host tests bring them up (`setup_real_memory`), once for the process.
fn host_memory() {
    kernel::testutil::install();
    UVMEXP.pagesize.store(PAGE_SIZE as i32, Ordering::Relaxed);
    kernel::vm::page::uvm_setpagesize();
    let block: &'static mut [u8] = std::vec![0u8; BLOCK_BYTES + PAGE_SIZE].leak();
    let base = (block.as_ptr() as usize + PAGE_MASK) & !PAGE_MASK;
    let (start, end) = (atop(base), atop(base + BLOCK_BYTES));
    uvm_page_physload(start, end, start, end, 0);
    PHYSMEM.store(end - start, Ordering::Relaxed);
    let (mut s, mut e) = (Vaddr::new(0), Vaddr::new(0));
    uvm_page_init(&mut s, &mut e);
    <Machine as Pmap>::pmap_bootstrap_lazy();
    kmeminit();
    consinit();
}

/// A `sockaddr_in` for `a`.
fn sin(a: [u8; 4]) -> SockaddrIn {
    SockaddrIn {
        sin_len: size_of::<SockaddrIn>() as u8,
        sin_family: bsd::sys::socket::AF_INET,
        sin_addr: InAddr {
            s_addr: u32::from_ne_bytes(a),
        },
        ..SockaddrIn::default()
    }
}

/// The network, IPsec and crypto(9) in `init_main`'s order (the module's doc); `bench0` at
/// 10.0.2.15/24.
fn network() -> &'static Ifnet {
    kernel::sched::sched_init_cpu::<BsdProcGlue>(hal::cpu::cpu_number());
    timeout_startup();
    mbinit();
    procinit();
    ifinit();
    softnet_init();
    rtable_init();
    kernel::net::route::route_init();
    // The pseudo-devices, crypto(9) and the protocols under the kernel lock, as `init_main`
    // holds it then; `domaininit` runs `ip_init`, whose `ipsec_init` makes the SA database.
    kernel_lock();
    loopattach(1);
    crypto_init();
    swcr_init();
    domaininit();

    let ifp: &'static Ifnet = Box::leak(Box::new(Ifnet::new()));
    let mut name = [0u8; IFNAMSIZ];
    name[..6].copy_from_slice(b"bench0");
    ifp.if_xname.set(name);
    ifp.if_mtu.set(1500);
    ifp.if_flags.set(IFF_UP | IFF_RUNNING);
    ifp.if_type.set(IFT_OTHER);
    if ifp.if_driver.set(&BENCH_IF).is_err() {
        fail("bench0 has a driver already");
    }
    if_counters_alloc(ifp);
    if_attach(ifp);
    // Its link-level address, as every driver's attach makes one (`ether_ifattach`,
    // `loop_clone_create`): the local route's gateway.
    if_alloc_sadl(ifp);

    let ifra = InAliasreq {
        ifra_name: name,
        ifra_addr: sin(OURS),
        ifra_mask: sin([255, 255, 255, 0]),
        ..InAliasreq::default()
    };
    let mut data = std::vec![0u8; size_of::<InAliasreq>()];
    ioctl_ret(&mut data, &ifra);
    let r = in_ioctl(SIOCAIFADDR, &mut data, Some(ifp), true);
    kernel_unlock();
    if let Err(e) = r {
        fail(&std::format!("SIOCAIFADDR: {e:?}"));
    }
    ifp
}

/// An ESP SA `src -> dst`, AES-256-GCM, as `SADB_ADD` sets one up and puts it in the tables.
fn esp_sa(src: [u8; 4], dst: [u8; 4]) -> &'static Tdb {
    let t = tdb_alloc(0);
    t.tdb_spi.set(0x1234u32.to_be());
    t.tdb_sproto.set(IPPROTO_ESP as u8);
    t.tdb_src.set(SockaddrUnion::from_sin(&sin(src)));
    t.tdb_dst.set(SockaddrUnion::from_sin(&sin(dst)));
    t.tdb_wnd.set(64);
    let mut ii = IpsecInit {
        ii_encalg: SADB_X_EALG_AESGCM16,
        ii_enckey: &ENCKEY,
        ii_enckeylen: ENCKEY.len() as u16,
        ..IpsecInit::default()
    };
    if let Err(e) = tdb_init(t, XF_ESP, &mut ii) {
        fail(&std::format!("tdb_init: {e:?}"));
    }
    puttdb(t);
    t
}

/// The one's-complement sum of `b` as 16-bit big-endian words, folded.
fn csum(b: &[u8]) -> u16 {
    let mut sum: u32 = b
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// A `PKT_LEN`-byte IPv4 UDP datagram from us to the peer (no UDP checksum, as UDP allows).
fn datagram() -> Vec<u8> {
    let mut p = std::vec![0u8; PKT_LEN];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(PKT_LEN as u16).to_be_bytes());
    p[8] = 64;
    p[9] = IPPROTO_UDP as u8;
    p[12..16].copy_from_slice(&OURS);
    p[16..20].copy_from_slice(&PEER);
    let sum = !csum(&p[..20]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p[20..22].copy_from_slice(&4500u16.to_be_bytes());
    p[22..24].copy_from_slice(&4500u16.to_be_bytes());
    p[24..26].copy_from_slice(&((PKT_LEN - 20) as u16).to_be_bytes());
    for (i, b) in p[28..].iter_mut().enumerate() {
        *b = i as u8;
    }
    p
}

/// A packet header mbuf with a cluster holding `bytes`, as a driver's receive makes one.
fn packet(bytes: &[u8]) -> &'static bsd::sys::mbuf::Mbuf {
    let Some(m) = m_clget(None, M_DONTWAIT, bytes.len() as u32) else {
        fail("no cluster");
    };
    if m_copyback(m, 0, bytes, M_DONTWAIT).is_err() {
        fail("m_copyback");
    }
    m
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let names = [
        "esp.out",
        "esp.in",
        "crypto.getreq-2",
        "ipsec.gettdb",
        "ipsec.spd-lookup",
    ];
    if args.first().map(String::as_str) == Some("list") {
        for n in names {
            println!("{n}");
        }
        return;
    }
    let wanted = |n: &str| args.is_empty() || args.iter().any(|a| a == n);

    host_memory();
    let bench0 = network();
    // A received packet names the interface it came in on (`ph_ifidx`).
    let received = |bytes: &[u8]| {
        let m = packet(bytes);
        m.m_pkthdr().ph_ifidx.set(bench0.if_index.get());
        m
    };
    let out = esp_sa(OURS, PEER);
    let inb = esp_sa(PEER, OURS);
    let plain = datagram();

    // ESP runs under the shared net lock, which a softnet thread (input) or the sending
    // socket's path (output) holds across its packets: taken once here, for every ESP op.
    // The kernel lock too: crypto(9) asserts it, and `ip_output_ipsec_send` and
    // `ipsec_common_input` take it around the transform.
    net_lock_shared();
    kernel_lock();

    // One packet each way first: the SAs and the path work, and the wire packet is ESP.
    WIRE.set(Some(Vec::new()));
    if let Err(e) = esp_output(packet(&plain), out, 20, 9) {
        fail(&std::format!("esp_output: {e:?}"));
    }
    let wire = WIRE.take().unwrap_or_default();
    let Some(first) = wire.first() else {
        fail("bench0 sent nothing");
    };
    if first[9] != IPPROTO_ESP as u8 || first.windows(16).any(|w| w == &plain[100..116]) {
        fail("the packet on the wire is not ESP");
    }
    let mut mp = Some(received(first));
    let prot = esp_input(&mut mp, inb, 20, 9, None);
    match mp {
        Some(m) if prot == IPPROTO_UDP => {
            let mut back = std::vec![0u8; m.m_pkthdr().len.get() as usize];
            m_copydata(m, 0, &mut back);
            if back[20..] != plain[20..] {
                fail("esp_input gave back another datagram");
            }
            m_freem(m);
        }
        _ => fail(&std::format!("esp_input: protocol {prot}")),
    }

    println!("# bench min median max ns/op, spread (max-min)/median, reps {REPS}");
    let report = |name: &str, (min, med, max): (f64, f64, f64)| {
        println!(
            "{:<30} {:>12.1} {:>12.1} {:>12.1} {:>6.1}%",
            name,
            min,
            med,
            max,
            (max - min) / med * 100.0
        );
    };

    if wanted(names[0]) {
        let mut failed = 0usize;
        let r = measure(OPS_ESP, || {
            let t = Instant::now();
            for _ in 0..OPS_ESP {
                failed += usize::from(esp_output(packet(black_box(&plain)), out, 20, 9).is_err());
            }
            t.elapsed()
        });
        if failed != 0 {
            fail(&std::format!("{failed} esp_output calls failed"));
        }
        report(names[0], r);
    }

    if wanted(names[1]) {
        let mut failed = 0usize;
        let r = measure(OPS_ESP, || {
            WIRE.set(Some(Vec::with_capacity(OPS_ESP)));
            for _ in 0..OPS_ESP {
                if esp_output(packet(&plain), out, 20, 9).is_err() {
                    fail("esp_output while preparing esp.in");
                }
            }
            let wire = WIRE.take().unwrap_or_default();
            if wire.len() != OPS_ESP {
                fail("bench0 did not send every packet");
            }
            let t = Instant::now();
            for w in &wire {
                let mut mp = Some(received(black_box(w)));
                let prot = esp_input(&mut mp, inb, 20, 9, None);
                failed += usize::from(prot != IPPROTO_UDP);
                m_freem(mp);
            }
            t.elapsed()
        });
        if failed != 0 {
            fail(&std::format!("{failed} esp_input calls failed"));
        }
        report(names[1], r);
    }

    kernel_unlock();
    net_unlock_shared();

    if wanted(names[2]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                crypto_freereq(black_box(crypto_getreq(black_box(2))));
            }
            t.elapsed()
        });
        report(names[2], r);
    }

    if wanted(names[3]) {
        const SAS: u32 = 1024;
        for i in 0..SAS {
            let t = tdb_alloc(0);
            t.tdb_spi.set((0x1_0000 + i).to_be());
            t.tdb_sproto.set(IPPROTO_ESP as u8);
            t.tdb_src.set(SockaddrUnion::from_sin(&sin(PEER)));
            t.tdb_dst.set(SockaddrUnion::from_sin(&sin(OURS)));
            puttdb(t);
        }
        let dst = SockaddrUnion::from_sin(&sin(OURS));
        let mut found = 0usize;
        net_lock_shared();
        let r = measure(OPS, || {
            let t = Instant::now();
            for i in 0..OPS as u32 {
                let spi = (0x1_0000 + i % SAS).to_be();
                let tdb = gettdb(0, black_box(spi), black_box(&dst), IPPROTO_ESP as u8);
                found += usize::from(tdb.is_some());
                tdb_unref(tdb);
            }
            t.elapsed()
        });
        net_unlock_shared();
        if found != OPS * (REPS + 1) {
            fail("gettdb missed an SA");
        }
        report(names[3], r);
    }

    if wanted(names[4]) {
        const FLOWS: u8 = 64;
        net_lock();
        if spd_table_add(0).is_none() {
            fail("no SPD");
        }
        // 10.1.<i>.0/24 to 10.2.<i>.0/24, through `out`.
        for i in 0..FLOWS {
            let sen = |direction, src: [u8; 4], dst: [u8; 4]| {
                let mut sen = SockaddrEncap::new();
                sen.set_sen_len(SENT_LEN as u8);
                sen.set_sen_family(PF_KEY);
                sen.set_sen_type(SENT_IP4);
                sen.set_sen_direction(direction);
                sen.set_sen_ip_src(sin(src).sin_addr);
                sen.set_sen_ip_dst(sin(dst).sin_addr);
                sen
            };
            let ipo: &'static IpsecPolicy = Box::leak(Box::new(IpsecPolicy::new()));
            ipo.ipo_addr
                .set(sen(IPSP_DIRECTION_OUT, [10, 1, i, 0], [10, 2, i, 0]));
            ipo.ipo_mask
                .set(sen(0xff, [255, 255, 255, 0], [255, 255, 255, 0]));
            ipo.ipo_dst.set(SockaddrUnion::from_sin(&sin(PEER)));
            ipo.ipo_type.set(IPSP_IPSEC_REQUIRE);
            ipo.ipo_sproto.set(IPPROTO_ESP as u8);
            let added = spd_table_mut(0).is_some_and(|rnh| {
                rnh.add(&ipo.ipo_addr_key(), Some(&ipo.ipo_mask_key()), ipo)
                    .is_ok()
            });
            if !added {
                fail("no flow");
            }
            IPSEC_IN_USE.fetch_add(1, Ordering::Relaxed);
        }
        net_unlock();
        let mut ip = [0u8; 28];
        (ip[0], ip[3], ip[8], ip[9]) = (0x45, 28, 64, IPPROTO_UDP as u8);
        ip[12..16].copy_from_slice(&[10, 1, 7, 1]);
        ip[16..20].copy_from_slice(&[10, 2, 7, 1]);
        let m = packet(&ip);
        // The last SA was added a second ago (the host's uptime does not pass by itself): the
        // search the first packet makes is good for the others.
        kernel::time::tc::TIME_UPTIME.fetch_add(1, Ordering::Relaxed);
        let mut found = 0usize;
        net_lock_shared();
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let mut tdb = None;
                let v = ipsp_spd_lookup(
                    black_box(m),
                    i32::from(bsd::sys::socket::AF_INET),
                    20,
                    IPSP_DIRECTION_OUT,
                    None,
                    None,
                    Some(&mut tdb),
                    None,
                );
                found += usize::from(v.is_ok() && tdb.is_some());
                tdb_unref(tdb);
            }
            t.elapsed()
        });
        net_unlock_shared();
        if found != OPS * (REPS + 1) {
            fail("ipsp_spd_lookup found no SA");
        }
        report(names[4], r);
    }
}
/* </CODE> */
