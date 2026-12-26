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
//! Host microbenchmarks of the network stack's runtime in `hal` (decision 43 with U10, N6.0):
//! the net lock, the pool items, the byte views of the protocol headers and the owned lists the network
//! slices (N6.1-N6.7) build on, over the kernel's host doubles (`kernel::testutil`, feature
//! `doubles`), a recycling pool backend (vm.rs's: the doubles' pool hands out a fresh page
//! per item) and, since N6.3b2, a recycling `malloc(9)` by size class (the doubles' takes
//! fresh zeroed pages per block: the routing rows' addresses would time the host's
//! allocator). `sys/benches/net.rs` (N6.0's first commit to its last) timed the net lock's and
//! `smr(9)`'s rows on LZ's shape by the same names; their numbers are in N6.0's commits. Never part of a kernel image; it measures and changes nothing.
//!
//! `cargo bench -p kernel --features doubles --bench net` (release: the `bench` profile) or
//! with `--profile dev`. Arguments: `list`; the names of the benches to run (all by default).
//!
//! What an op is:
//! - `netlock.write`: the net lock's write witness taken and dropped
//!   (`hal::sync::netlock::NETLOCK.write()`), a free lock, the one running thread.
//! - `netlock.read`: its read witness taken and dropped (`NET_LOCK_SHARED()` and
//!   `NET_UNLOCK_SHARED()`'s work).
//! - `netlock.paired`: `hal::sync::netlock::lock()` and `unlock()`, the C's `NET_LOCK()` and
//!   `NET_UNLOCK()` (the witness forgotten, then resumed and dropped).
//! - `smr.read`: a read section opened and closed (`hal::sync::smr::read()` and its drop: the
//!   depth's load and store each way).
//! - `smr.load`: `SmrPtr::load` of a published object inside one read section.
//! - `smr.defer`: `hal::sync::smr::defer_link` of an idle `'static` link on a CPU that is not idle
//!   (`smr_call`): claimed and queued on the CPU's list at `splhigh`; between rounds,
//!   untimed, the links are dispatched, collected, run (a call that does nothing) and made
//!   idle again (`smr_init`).
//! - `pool.get_put`: a `BoxPool` item of an mbuf's size (256 bytes) taken and dropped (put
//!   back), on the recycling backend.
//! - `pool.get_put.sourced`: the same, from a pool made with a page source
//!   (`BoxPool::init_with_source`, the mbuf clusters' shape): the source is asked only when
//!   the pool grows, so an op costs what `pool.get_put` does.
//! - `pod.copy`: an IPv4 header (20 bytes, an `abi_pod!` image) copied out of a packet's
//!   bytes at offset 16, one field changed, written back: the C's `m_copydata` and
//!   `m_copyback` of a header.
//! - `pod.view`: the same two fields changed in place through `hal::mem::pod::view_mut` (the C's
//!   `mtod(m, struct ip *)`): the bounds and alignment checks, no copy.
//! - `slist.push_tail`: one element pushed at the tail of an `OwnedSlist` (`ml_enqueue`,
//!   `sbappend`'s tail: the link of the last element through the tail word); the list
//!   drained between rounds, untimed.
//! - `slist.concat`: a list of two elements joined at the tail of another (`ml_enlist`,
//!   `m_cat`'s chain), 1,000 in a row; the lists made again between rounds, untimed.
//! - `list.push`: one element pushed at the tail of an `OwnedList` (`TAILQ_INSERT_TAIL`); the
//!   list drained between rounds, untimed.
//! - The socket layer's rows (N6.2a, decision 43 with U10), over the doubles' thread (its
//!   descriptor table, user memory and credentials), the mbufs and the UNIX domain, the
//!   data copied from and to kernel buffers (`UIO_SYSSPACE` through hal's kcopy,
//!   `testutil::set_copy_kernel`, as bsd's uiomove copies them in the "before" rows):
//!   - `sockbuf.append.drop`: a 100-byte mbuf got, appended to a stream buffer
//!     (`sbappendstream` under the buffer's mutex) and dropped from it (`sbdrop`, a second
//!     mutex section): the TCP input and ack paths' buffer work.
//!   - `soreceive.4k`: `soreceive` of 4 KiB from a UNIX stream socket whose peer sent them
//!     (the send untimed).
//!   - `soreceive.peek.4k`: `soreceive` with `MSG_PEEK` of the 4 KiB a UNIX stream socket
//!     holds (sent once, untimed; a peek takes nothing): the walk down the record.
//!   - `soreceive.peek.1`: the same peek of one byte: `soreceive`'s work around the copy
//!     (`sblock`, the mutex sections, the record taken out and put back, the cursor),
//!     the 4 KiB copy left out.
//!   - `sockbuf.record.out.in`: the receive buffer's first record (those 4 KiB) taken out
//!     and put back under one mutex section (`take_first_record`, `put_back_record`).
//!   - `unix.socketpair.send.recv.64`: `sosend` of 64 bytes on one end of a UNIX stream
//!     pair and `soreceive` of them on the other.
//!   - `solock.unlock.unix`: `solock` and its drop on a UNIX socket (`so_lock`'s write
//!     witness).
//!   - `socket.create.close.unix`: `socreate` of a UNIX stream socket and `soclose` (the
//!     socket and its control block taken from and given back to their pools).
//!   - `sockbuf.append.drop.user`, `unix.socketpair.send.recv.64.user`,
//!     `socket.create.close.unix.user`: the same rows on sockets counted for a user (row 1014
//!     of docs/OPENBSD_BUGS.md), as every one an ordinary program makes; the "before" of each
//!     is the row without `.user`.
//! - The interface layer's rows (N6.3a, decision 43 with U10), over an interface attached by
//!   `if_attach` (a `kernel::net::if_::test_ifnet_fresh`: listed, its index, its queues) whose
//!   driver hands every packet it is given back to the rows (a thread-local stash: no
//!   packet is allocated or freed inside an op), `IFXF_CLONED` set (no `enqueue_randomness`,
//!   whose host doubles differ between the shapes), `IFF_RUNNING` and `if_txmit` 1 (the start
//!   at once, not deferred to a softnet task no thread serves); every run prints where the
//!   interface and the packets lie (`# placement`):
//!   - `if_get.put`: `if_get` of the interface's index and `if_put` (the SMR read section,
//!     the map's two loads, the reference taken and released).
//!   - `if_get_smr`: an SMR read section opened, `if_get_smr`, closed.
//!   - `ifq.enq.deq`: one packet `ifq_enqueue`d on the send queue (priq) and `ifq_dequeue`d.
//!   - `ifq.hfsc.enq.deq`, `ifq.hfsc.fq.enq.deq`, `ifq.fqcodel.enq.deq` (N8.5d): the same with
//!     pf's conditioners on the queue, the packet's pf queue id a leaf's: HFSC over a root
//!     queue and two link-share leaves; the same tree, the leaf with a flow queue of 64 flows;
//!     FQ-CoDel of 64 flows alone. The queue is empty before each op, so each makes its class
//!     and flow active and passive again. Their "before" is `bsd`'s `legacy_ifq`,
//!     run at 30409e148 (it went with `bsd`'s disciplines at N8.7).
//!   - `ifiq.input.8`: `ifiq_input` of a list of 8 packets (the input queue's mutex, the
//!     counters, the list joined, the softnet task added), the list taken back under the
//!     mutex (`ifiq_test_take`) into the stash; an op is the 8 packets.
//!   - `if_input_process.8`: `if_input_process` of 8 packets: the shared net lock, the
//!     driver's input per packet, the netstack's lists walked empty.
//!   - `ifq.serialize`: `ifq_serialize` of a task that does nothing on an idle queue (the
//!     serializer's mutex twice, the task linked, unlinked and run).
//!   - `if_counters.pkt`: `counters_pkt` of a 60-byte packet on the interface's counters.
//!   - `ifa_ifwithaddr.8x2`: `ifa_ifwithaddr` of the last of 16 addresses (8 listed
//!     interfaces of 2 `AF_INET` addresses each), under the net lock's write witness, as
//!     0adb606a measured it; since N6.5e with the reader of the net cells the walk takes per
//!     call (on a write holding, a relaxed read-modify-write pair), so its before and after
//!     compare the same holding.
//!   - `ifa_ifwithaddr.8x2.shared`: the same walk under a shared holding, as the input and
//!     output paths hold the lock (N6.5e; no before: a new row).
//!   - `ifaddr.walk.1`, `ifaddr.walk.8`: a reader of the net cells made under a shared
//!     holding and an interface's list of 1 or 8 addresses walked whole (`TAILQ_FOREACH`,
//!     each address's family read: the arm), N6.5e's chain of counted handles.
//!   - `ifaddr.add_del.8`: `ifa_add` of a ninth address at the tail of a list of 8 and its
//!     `ifa_del` (the writer, the O(n) walks, the predecessor's clone: D-4), under the write
//!     witness; no allocation (the record is the bench's).
//!   - `if_enqueue_ifq.mq`: `if_enqueue_ifq` on an interface of 4 send queues, the flow id
//!     picking the third, whose start the driver runs and empties at once.
//!   - `in_hasmulti.8`: `in_hasmulti` of the oldest of 8 groups an interface joined (the
//!     list walked whole, the newest first), per multicast datagram on input and on a looped
//!     back output: the read witness of `if_maddrlock`, the list's set-once cell and the chain's
//!     cells of N6.5e's 5e2 (no before: a new row).
//! - The routing rows (N6.3b2, decision 43 with U10), over a table of four IPv4 routes on one
//!   listed interface (`10.0.2.15/24`): the connected `10.0.2.0/24`, `10.1.0.0/24` and
//!   `10.2.0.0/24` through `10.0.2.2`, and the default route through `10.0.2.2` (the "before"
//!   rows build the same table with LZ's functions); every lookup under the read witness of the
//!   net lock where the C holds it:
//!   - `rtable.match.4`: `rtable_match` of `10.2.0.77` (no source), the route's handle dropped
//!     (`rtfree`).
//!   - `rtable.lookup`: `rtable_lookup` of `10.1.0.0/24` exactly (`RTP_ANY`), its handle dropped.
//!   - `rtalloc.cached`: `Route::mpath4` of `10.2.0.77` on a cache that holds its route
//!     (`route_mpath`'s hit: `rtisvalid`, the generation, the destination compared).
//!   - `rt_hash.mpath`: `rt_hash` of `10.2.0.0/24` (made `RTF_MPATH` for the row) with a source.
//!   - `rtrequest.add.delete`: `rtrequest(RTM_ADD)` of `10.9.0.0/24` through `10.0.2.2` and
//!     `rtrequest_delete` of it, under the write witness, beside a `10.9.1.0/24` that stays (so
//!     a delete frees the node and not the ART's tables, which LZ's side would leave to a gc
//!     task no thread runs there); the releases the deletes defer run every 64 ops, untimed
//!     (the grace periods of a CPU alone, as `smr.defer`'s rounds).
//!   - `rt_ifa.read`: a reader of the net cells made under the shared holding and a route's
//!     `rt_ifa` read (its Internet record's address), as `ip_output` reads the source
//!     address per packet (N6.5e).
//!   - `route.ref.unref` and `route.isvalid`, the attribution rows of the five: a counted
//!     handle taken from a lent route and dropped (`PoolArc::try_from_ref`, the C's `rtref`
//!     and `rtfree`), and `rtisvalid` of the gateway route `10.2.0.0/24` (its next hop read
//!     through `rt_gwroute`'s cell).
//! - bpf(4)'s rows (N6.3c1, decision 73), the same ops as the "before" rows on LZ's shape (a
//!   scratch `#[ignore]` test of `bsd` at the base): two interfaces attached to bpf on
//!   Ethernet, one with no listener, one with a descriptor opened by `bpfopen` on the doubles'
//!   thread, a 2 MiB buffer and its interface set; a 64-byte packet in one mbuf:
//!   - `bpf.mtap.none`: a driver's tap of the interface no descriptor listens on (the word's
//!     test, nothing tapped).
//!   - `bpf.mtap.1`: the tap of the listened interface, the read filter a one-instruction
//!     program that keeps the whole packet: the record captured into the store buffer; the
//!     buffer flushed between rounds (`BIOCFLUSH`), untimed, so no packet is dropped.
//!   - `bpf.mtap.1.reject`: the same tap, the filter a program that rejects.
//!   - `bpf.filter.dns`: `_bpf_lfilter` of `tcpdump -d 'ip and udp and dst port 53'` over a
//!     42-byte Ethernet, IPv4 and UDP frame to port 53 in one mbuf (the accepting path,
//!     ten instructions).
//!   - `bpf.validate.512`: `bpf_validate` of a 512-instruction program (loads, ALU, forward
//!     jumps, stores, a return last).
//! - The IPv4 rows (N6.4a; the same ops as `bsd`'s through its paths at the slice's base,
//!   LZ's functions, in a scratch test of the commit's measurement):
//!   - `in.cksum.1500`: `in_cksum` of a 1500-byte packet in one cluster.
//!   - `in4.cksum.40`: `in4_cksum` of a 40-byte TCP segment (a 20-byte header after a 20-byte
//!     IP header), the pseudo header included.
//!   - `ip.output.lo`: `ip_output` of a 64-byte UDP packet to 127.0.0.1 (lo0's address,
//!     configured by `in_ioctl`) through the caller's cached route to lo0's driver, the header
//!     completed, its sum by the interface (lo's `IFCAP_CSUM_IPv4`), the packet taken back off
//!     lo0's input queue for the next op.
//! - The ARP rows (N6.4b; "before" = `bsd`'s `arpresolve` through `BsdNetLegs`'s leg at the
//!   slice's base, decision 82's block and its park/unpark pair included, in a scratch test;
//!   measured at the N6.4 close, decision 50): an Ethernet interface with 10.0.2.15/24
//!   (`in_ioctl`), 10.0.2.2 resolved by its reply (`in_arpinput`), 10.0.2.99 cloned and never
//!   answered:
//!   - `arp.resolve.hit`: `arpresolve` of a 46-byte packet to 10.0.2.2 through its entry (the
//!     route's `rt_expire`, the gateway's `sdl_alen`, family and address read once under its
//!     cell, the 6-byte copy), the packet back for the next op.
//!   - `arp.resolve.miss` (control): `arpresolve` of a fresh packet to 10.0.2.99 (`arp_mtx`,
//!     the record lent by the route's tagged word, the hold queue's push dropping the oldest
//!     past `LA_HOLD_QUEUE`), the packet's `m_gethdr` included.
//!   - `ether.output.inet` (N6.3c2's row above) now reaches the kernel's `arpresolve`
//!     (its multicast arm) with no `Inet` leg and no park/unpark: re-measured at the close.
//! - The pcb rows (N6.4c1; "before" = `bsd`'s `in_pcblookup`, `in_pcbref`/`in_pcbunref` and
//!   `sotoinpcb` over LZ's `Inpcb` at the slice's base, in a scratch test; measured at the
//!   N6.4 close, decision 50): 1,024 datagram sockets of an `AF_INET` test domain over the
//!   doubles' thread, each with a control block in one table that `in_pcballoc` grew from 16
//!   buckets at the load factor (to 2,048 past 768 pcbs), each bound and connected to its own
//!   quadruple (10.0.x.y, a port of its own, to 10.1.0.1:53):
//!   - `inpcb.lookup.hash`: `in_pcblookup` of the 513th pcb's quadruple (`in_pcbhash`'s
//!     SipHash, the table mutex once, the chain walked, the answer counted), the answer's
//!     handle dropped (the C's `in_pcbunref` of the lookup's reference).
//!   - `inpcb.ref.unref`: a counted handle to a pcb taken and dropped (`PoolArc`'s clone and
//!     drop: the C's `in_pcbref` and `in_pcbunref`, `refcnt_take` and `refcnt_rele`).
//!   - `inpcb.sotoinpcb`: the kernel's half of `bsd`'s `sotoinpcb`: the socket's family
//!     checked and its `so_pcb` word loaded (`Socket::legacy_pcb`, an acquire load; `bsd`
//!     adds the address's cast). D-10's typed slot (N6.6) replaces it with a `ReadMostly`
//!     read and a `match`; the C's is one load.
//! - The SYN cache row (N6.6a2; "before" = `bsd`'s SYN cache over LZ's shape, the row
//!   `bsd.syncache.add.reset` of N6.6a0's scratch harness; measured at the N6 close, decision
//!   50): one listener of the kernel's TCP (a control block on a socket of the pcb rows'
//!   domain, its socket lock held for the run as `syn_cache_add`'s caller holds it):
//!   - `syncache.add.lookup`: an entry made (`syn_cache_alloc`: the "syncache" item, the
//!     listener's handle), its timer set (`syn_cache_timer_set`, before the mutex since
//!     N6.6a4, as `syn_cache_add`), inserted (`syn_cache_insert`: the hash, the bucket and
//!     cache limits, the timer added, the two lists), found (`syn_cache_lookup`, its handle)
//!     and removed (`syn_cache_rm`: the lists' handle adopted, the timer deleted and cleared)
//!     under one `syn_cache_mtx` hold, the handles dropped after it (the entry freed: the C's
//!     last `syn_cache_put`).
//! - The TCP output rows (N6.6a3; "before" = `bsd`'s TCP over LZ's shape, the rows
//!   `bsd.tcp.output.segment` and `bsd.tcp.timer.arm.disarm` of N6.6a0's scratch harness;
//!   measured at the N6 close, decision 50): one established connection of the kernel's TCP
//!   from 127.0.0.1:7000 to 127.0.0.1:80 over lo0 (a control block on a socket of the pcb
//!   rows' domain, its buffers 16 KB, its template, the segment size from lo0's MTU), its
//!   socket lock held for the run under the shared net lock, as a callout holds it:
//!   - `tcp.output.segment`: `tcp_output` of 100 bytes the send buffer holds (the send
//!     decision, the header mbuf, the template, the copy out of the send buffer under its
//!     mutex, the retransmit timer armed, `tcp_update_sndspace`, `ip_output` through the
//!     route cache's loan to lo0's input queue) and the segment taken off lo0's queue; the
//!     append before it and the peer's ACK after it (the data dropped, `snd_una` at
//!     `snd_max`, the retransmit timer stopped) are outside the timing. The "before" row
//!     times `tcp_send`'s append and drains an Ethernet interface instead of lo0's queue.
//!   - `tcp.timer.arm.disarm`: `TCP_TIMER_ARM` and `TCP_TIMER_DISARM` of the keep alive
//!     timer (the flag, `timeout_add_msec` and `timeout_del` under the wheel's lock; no count
//!     of the pcb, D-11, where the C takes `in_pcbref` and gives it back).
//!   - `tcp.usr.send.lo` (N6.6a5; "before" = the same scratch harness's
//!     `bsd.tcp.output.segment`, which timed `tcp_send`'s append with the output): the user
//!     request `tcp_send` of 100 bytes, the socket's lock the run's holding as `sosend`'s
//!     (the pcb's counted handle, the lock opened in parts, the append under the send
//!     buffer's mutex, `tcp_output` to lo0's queue), and the segment taken off the queue; the
//!     peer's ACK outside the timing, as above.
//! - The UDP rows (N6.6b0; "before" = `bsd`'s UDP over LZ's shape, the rows `bsd.udp.*` of a
//!   scratch harness run at the close from a worktree of the base, as 6a0's; measured at the
//!   N6 close, decision 50): lo0 with 127.0.0.1/8, sockets of the kernel's UDP entry
//!   (`UdpProtocol`, attached through `UdpUsrreqs`), 36 bytes of data (64-byte packets):
//!   - `udp.send.connected.lo`: the user request `udp_send` on a socket of 127.0.0.1:7000
//!     connected to 127.0.0.1:9, its lock the run's holding as `sosend`'s (the pcb borrowed
//!     from the socket's locked slot, the header written, the options and route loans, the
//!     multicast options copied, `ip_output` to lo0's queue), and the datagram taken off the
//!     queue; the user's mbuf made outside the timing.
//!   - `udp.send.unconnected.lo`: the same by address (`in_nam2sin`, `in_pcbselsrc`).
//!   - `udp.input.deliver`: `udp_input` of a datagram to 127.0.0.1:7001 (its checksum the
//!     interface's) under the shared net lock: the lookup's handle, the IPsec leg, the append
//!     with the sender's address under the receive buffer's mutex; the packet made and the
//!     buffer flushed outside the timing.
//!   - `udp.input.mcast.2`: the same broadcast, to two sockets sharing the port
//!     (`SO_REUSEPORT`): the walk, a copy for the first, the packet for the second.
//!   - `udp6.send.lo` is not written yet (the IPv6 rows' ::1 set-up with a UDP socket: N6.8).
//! - The raw IP and divert rows (N6.6b1; "before" = `bsd`'s raw IP and divert over LZ's shape
//!   at the slice's base 7a698928: the rows `bsd.rip.send`, `bsd.rip.input.2`,
//!   `bsd.rip6.input.filter`, `bsd.divert.packet` and `bsd.divert.output.in` of a scratch
//!   harness never committed, kept in the main checkout's
//!   `target/scratch-backup/n6.6b1-bench-before/` (`splice.py` adds it to a worktree of the
//!   base's `sys/netinet/ip_divert.rs` and `sys/netinet6/raw_ip6.rs` tests; its header says
//!   how each row differs from these), run from that worktree; measured at the N6 close,
//!   decision 50): lo0 with
//!   127.0.0.1/8, the glue's `inetsw[]` the IPv4 input rows' (a UDP entry that takes its
//!   packet into the stash), sockets of the kernel's raw entries (`RipProtocol`,
//!   `Rip6Protocol`, `DivertProtocol`, attached through their requests by a privileged
//!   process), 64-byte packets:
//!   - `rip.send`: the user request `rip_send` of 44 bytes on a raw ICMP socket, to
//!     127.0.0.1 by address, its lock the run's holding as `sosend`'s (the pcb borrowed from
//!     the slot, the header written, `in_pcbselsrc`, the options and route loans, `ip_output`
//!     to lo0's queue), and the datagram taken off the queue; the user's mbuf made outside
//!     the timing.
//!   - `rip.input.2`: `rip_input` of a protocol 253 packet to two raw sockets of that
//!     protocol under the shared net lock: the walk (one step and a count pair per pcb), a
//!     copy for the first, the packet for the second, each appended with the sender's
//!     address; the receive buffers flushed outside the timing.
//!   - `rip6.input.filter`: `rip6_input` of an ICMPv6 echo reply (::1 to ::1) to a raw
//!     ICMPv6 socket whose filter (`rip6_attach`'s pass-all) lets it through: the walk, the
//!     filter's two loads, the append.
//!   - `divert.packet`: `divert_packet` of an inbound packet (pf's `PF_IN`, lo0's index) to
//!     the divert socket bound to port 7002, under the shared net lock: the first pcb of the
//!     port, the receiving interface's first IPv4 address, the append.
//!   - `divert.output.in`: the user request `divert_send` of a UDP packet to 127.0.0.1:
//!     `rip_chkhdr`, the `RTF_LOCAL` route, both checksums recomputed, `ipv4_input` to the
//!     stash's UDP entry; the packet made outside the timing and the delivered one freed
//!     after it.
//! - The IPv4 input rows (N6.4c2; "before" = `bsd`'s `ipv4_input`, `ipintr` and `ip_reass`
//!   over LZ's shape at the slice's base, in a scratch test; measured at the N6.4 close,
//!   decision 50): lo0 with 127.0.0.1/8 (`in_ioctl`), the glue's `inetsw[]` a UDP entry with
//!   `PR_MPINPUT`, a TCP entry without it and the raw wildcard, each taking its packet into
//!   the stash; the net lock held for the run, the softnet's stack (`Netstack`) lent:
//!   - `ip.input.deliver`: `ipv4_input` of a 64-byte UDP packet to 127.0.0.1 (`ipv4_check`,
//!     its header's sum checked once and `M_IPV4_CSUM_IN_OK` kept after, as from an
//!     interface that verified it; `in_ouraddr` through the stack's cached route; `ip_ours`,
//!     `ip_fragcheck` and `ip_deliver` reaching the entry in place), the packet back from the
//!     stash for the next op.
//!   - `ip.input.enqueue`: the same of a TCP packet: `ip_deliver` queues it on `ipintrq`
//!     (`ip_ours_enqueue`, `niq_enqueue`) and `ipintr` delivers it, the C's path to a
//!     transport that needs the exclusive net lock.
//!   - `ip.reass.2` (control): a 56-byte UDP datagram in two fragments, each `m_devget` per
//!     op, through `ipv4_input`: the first queued (`IPQ`'s mutex, an `ipq` and an `ipqe` from
//!     their pools), the second completing it (the chain joined, the header rewritten, the
//!     records freed) and the datagram delivered, then freed.
//! - IPsec's rows (N8.6b1), whose "before" were `sys/bsd/benches/legacy_ipsec.rs`'s, deleted
//!   with `bsd`'s IPsec at N8.7 (the commit before it has them):
//!   - `ipsec.gettdb`: `gettdb` of one of 1,024 SAs between two hosts and its handle's drop,
//!     under the shared net lock (its reader made once, as a packet's is): `tdb_sadb_mtx`,
//!     the hash, the bucket's walk, the reference.
//!   - `ipsec.spd-lookup` (N8.6b2): `ipsp_spd_lookup` of an outgoing 28-byte IPv4 packet of
//!     UDP whose flow, of type require and one of 64 on the SPD, has its SA cached, under the
//!     same reader, and the SA's handle's drop: the headers read, the tree's match,
//!     `ipo_tdb_mtx`, the cached SA's checks, the reference.
//!   - `esp.out` (N8.6c1c, whole since N8.6d): ESP's transform (`EspXform`'s `output`) of a
//!     1,400-byte IPv4 UDP datagram on an SA of AES-256-GCM, window 64, transport mode, then
//!     `ipsp_process_done` and `ip_output` to an interface that drops it, the "before"'s op:
//!     the ESP header, padding and trailer, the request of two descriptors and the software
//!     driver's encryption of the packet in its cluster; the outer length, the packet's
//!     record of the SA; the route and the header's checksum. The packet is made per op from
//!     a template (`m_clget`, `m_copyback`) inside the timed loop, as in the "before". The
//!     net lock's reader and the kernel lock are held around the loop. `ip_output` finds no
//!     IPsec registered here, where the "before"'s asks its own whether it is in use.
//!   - `esp.in` (N8.6c1c): the transform's `input` of a packet `esp.out`'s SA sealed: the
//!     window, the request, the decryption and the tag's check, the window's commit, the
//!     trailer and the header taken off. As many packets as a repetition has ops are sealed
//!     before it, untimed, so the numbers advance by one an op; each is made from its bytes
//!     inside the loop and dropped after. The "before" ends as this one does but for
//!     `ipsec_common_input_cb`, which fixes the IP header's length and tags the packet.
//!   - `crypto.getreq-2` (N8.6d): `crypto_getreq(2)` and `crypto_freereq` of the request, what
//!     ESP asks for each packet: one item of the `cryptop` pool, whose two descriptors are in
//!     it, as in the C.
//! - The IPv6 address rows (N6.5a; "before" = `bsd`'s `in6_ifawithscope` over LZ's records at
//!   the slice's base, in a scratch test; written at N6.5a, run at the N6.5 close, decision
//!   50): an Ethernet interface with a link-local and a global address (the kernel's records,
//!   linked as `in6_update_ifa` links them), the net lock held for the run:
//!   - `in6.selectsrc`: `in6_ifawithscope` of a global destination on that interface, the
//!     address walk of `in6_selectsrc`'s route path (`In6Ifaddr::of` of each address, its
//!     words read once) and RFC 6724's rules down to the longest match.
//! - The ND rows (N6.5b; "before" = `bsd`'s `nd6_resolve` through `BsdNetLegs`'s leg at the
//!   slice's base, decision 82's second block and its park/unpark pair included, in a scratch
//!   test; written at N6.5b, run at the N6.5 close, decision 50): an Ethernet interface with
//!   fd00:77::1/64 (`in6_ioctl`), fd00:77::2 cloned and resolved by its solicited
//!   advertisement (`nd6_na_cache`), fd00:77::99 cloned and never answered (its first
//!   packet's solicitation sent before the rows):
//!   - `nd6.resolve.hit`: `nd6_resolve` of a 46-byte packet to fd00:77::2 through its entry
//!     (the gateway's family, `sdl_alen` and address read once under its cell, `nd6_mtx` for
//!     the record and its move to the list's head, the 6-byte copy), the packet back for the
//!     next op.
//!   - `nd6.resolve.miss` (control): `nd6_resolve` of a fresh packet to fd00:77::99
//!     (`nd6_mtx`, the record lent by the route's tagged word, the hold queue's push dropping
//!     the oldest past `LN_HOLD_QUEUE`), the packet's `m_gethdr` included.
//! - The IPv6 output row (N6.5c; "before" = `bsd`'s `ip6_output` at the slice's base, LZ's
//!   function over the parked packet, in a scratch test; written at N6.5c, run at the N6.5
//!   close, decision 50): lo0 with ::1/128 (`in6_ioctl`), the net lock held for the run:
//!   - `ip6.output.lo`: `ip6_output` of a 64-byte UDP packet from ::1 to ::1 through the
//!     caller's cached route to lo0's driver (`in6_selectroute`'s cache hit, the header's
//!     `ip6_load` and `ip6_store`, the checksum's flags, `if_output_tso`), the options the
//!     view of a default `Ip6Pktopts` built per op (the transports' sticky options: D-10's
//!     nine-word copy, docs/SCAFFOLDING.md's `Ip6OutOpts` row), the packet taken back off
//!     lo0's input queue for the next op.
//! - The IPv6 input rows (N6.5d; "before" = `bsd`'s `ipv6_input`, LZ's input path over the
//!   parked packet with `bsd`'s `inet6sw[]` and `ip6_protox[]`, and `frag6_input` at the
//!   sub-slice's base, in a scratch test; written at N6.5d, run at the N6.5 close, decision
//!   50): lo0 with ::1/128 (`in6_ioctl`), the glue's `inet6sw[]` a UDP entry with
//!   `PR_MPINPUT` and the raw wildcard `ip6_init` wants (`ip6_protox[]` filled by
//!   `ip6_init`), each taking its packet into the stash; the net lock held for the run, the
//!   softnet's stack (`Netstack`) lent:
//!   - `ip6.input.deliver`: `ipv6_input` of a 64-byte UDP packet from ::1 to ::1
//!     (`ipv6_check`'s header read and checks, the local route through the stack's cache,
//!     `ip6_ours`, `ip6_hbhchcheck`'s length check, `ip_deliver`'s
//!     `inet6sw[ip6_protox[nxt]]` and the entry's `&dyn` call), the packet back from the
//!     stash for the next op.
//!   - `frag6.reass.2` (control): a 56-byte UDP datagram in two fragments, each `m_devget`
//!     per op, through `ipv6_input` and the table's fragment entry (`frag6_input`): the first
//!     queued (`FRAG6`'s mutex, an `ip6q` and an `ip6af` from their pools), the second
//!     completing it (the fragments joined by the list's splice, the header rewritten, the
//!     records freed) and the datagram delivered, then freed.
//! - WireGuard's transport data path (N8.4a; "before" = N8.0c's `sys/bsd/benches/legacy_wg.rs`
//!   over `bsd`'s Noise, deleted with it: the same names, world and op counts), what
//!   `wg_encap` and `wg_decap` ask of Noise per packet. Two peers in memory, Alice (the
//!   initiator) and Bob, with fixed private keys and a fixed pre-shared key; the handshake's
//!   four messages, both sessions begun, and one packet that confirms Bob's. The uptime is wound
//!   past `REJECT_INTERVAL` once, so the key pairs stay younger than `REKEY_AFTER_TIME`:
//!   - `wg.encap`: `noise_remote_encrypt(alice, ..)` of a 1,400-byte packet padded to 1,408, in
//!     place with its tag: the key pairs' mutex, the checks of age and counters, the send
//!     counter and ChaCha20-Poly1305 with the pair's own key, as the C (`bsd` copied the key
//!     out of its cell and wiped the copy per packet, so a gain against "before" is partly that).
//!   - `wg.decap`: `noise_remote_decrypt(bob, ..)` of such a packet: the key pair by index under
//!     the mutex, the decryption and the tag, the replay window (in the C and in "before" under
//!     a second mutex). Before each repetition's timed loop Alice encrypts as many packets as it
//!     has ops, so the nonce advances by one per op; the copy into the buffer decrypted in
//!     place is timed.

#![forbid(unsafe_code)]
// The proof that an mbuf is `Send` runs through all of pf's objects (sys/kernel/lib.rs).
#![recursion_limit = "256"]

use std::boxed::Box;
use std::hint::black_box;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use std::vec::Vec;

use hal::cpu::intr::IPL_SOFTNET;
use hal::ds::owned::{OwnedEntry, OwnedList, OwnedSlist, SlistLink};
use hal::mem::pool::{
    ArcSlot, BoxPool, PR_NOWAIT, PR_WAITOK, PageSource, PoolBackend, PoolBox, PoolHome, RawPool,
    TypedPool,
};
use hal::sync::netlock::{self, NETLOCK};
use hal::sync::rwlock::RawRwlock;
use hal::sync::smr::{self, CpuWalk, SmrLink, SmrLinked, SmrPtr};
use kernel::file::uio::{Iovec, Uio, UioRw, UioSeg};
use kernel::net::domain::Domain;
use kernel::net::mbuf::{
    M_COPYALL, M_DONTWAIT, MT_DATA, MbufBox, PACKET_TAG_DLT, PACKET_TAG_GRE, m_adj, m_copydata,
    m_copym, m_dup_pkthdr, m_get, m_gethdr, m_pullup, mbinit, mclget, mclgetl,
};
use kernel::net::mbuf2::{m_tag_find, m_tag_get, m_tag_prepend};
use kernel::net::pf::link::{PfInp, pf_mbuf_link_inpcb, pf_mbuf_link_state_key};
use kernel::net::pf::pfvar::pf_pools_init;
use kernel::net::pf::pfvar_priv::{PF_STATE_KEY_PL, PfStateKey, PfStateKeyRef};
use kernel::net::unix::Unix;
use kernel::net::wg_noise;
use kernel::testutil;

/// Ops per repetition.
const OPS: usize = 100_000;

/// Elements per round of the list benches.
const ELEMS: usize = 1000;

/// Repetitions per bench.
const REPS: usize = 7;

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

// ---------------------------------------------------------------------------------------
// A pool backend that recycles its items (vm.rs's), registered before the doubles.

/// A page of the host.
const PAGE: usize = 4096;

/// A free list of items of one size, as addresses (the provenance exposed when they were
/// carved or given back).
struct FreeList {
    stride: usize,
    free: Mutex<Vec<usize>>,
    /// Where the slabs come from: the host (`fresh`), or a pool's page source (a page of
    /// `PAGE` bytes at a time).
    source: Option<&'static dyn PageSource>,
}

impl FreeList {
    const fn new(stride: usize, source: Option<&'static dyn PageSource>) -> Self {
        Self {
            stride,
            free: Mutex::new(Vec::new()),
            source,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Vec<usize>> {
        self.free
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// An item: one given back, or a fresh slab carved into items.
    fn get(&self) -> Option<NonNull<u8>> {
        let mut free = self.lock();
        if free.is_empty() {
            if let Some(src) = self.source {
                let page = src.alloc(PAGE, true, true)?.as_ptr();
                for i in 0..(PAGE / self.stride).max(1) {
                    free.push(page.wrapping_add(i * self.stride).expose_provenance());
                }
                return NonNull::new(std::ptr::with_exposed_provenance_mut::<u8>(free.pop()?));
            }
            let per = (64 * 1024 / self.stride).max(1);
            let mut rest: &'static mut [u8] = fresh(per * self.stride);
            while rest.len() >= self.stride {
                let (item, tail) = rest.split_at_mut(self.stride);
                free.push(
                    NonNull::from(item)
                        .cast::<u8>()
                        .as_ptr()
                        .expose_provenance(),
                );
                rest = tail;
            }
        }
        let addr = free.pop()?;
        NonNull::new(std::ptr::with_exposed_provenance_mut::<u8>(addr))
    }

    fn put(&self, item: NonNull<u8>) {
        self.lock().push(item.as_ptr().expose_provenance());
    }
}

/// `len` bytes of fresh, zeroed, page-aligned memory, leaked.
fn fresh(len: usize) -> &'static mut [u8] {
    // A byte block one page longer, cut at its first page boundary.
    let block: &'static mut [u8] = vec![0u8; len + PAGE].leak();
    let skip = block.as_ptr().addr().next_multiple_of(PAGE) - block.as_ptr().addr();
    let (_, tail) = block.split_at_mut(skip);
    let (run, _) = tail.split_at_mut(len);
    run
}

/// One pool of the recycling double.
struct BenchPool {
    items: FreeList,
    size: usize,
    nout: AtomicU64,
}

impl RawPool for BenchPool {
    fn get(&self, _flags: i32) -> Option<(NonNull<u8>, usize)> {
        let p = self.items.get()?;
        self.nout.fetch_add(1, Ordering::Relaxed);
        Some((p, self.size))
    }

    fn put(&self, item: NonNull<u8>) {
        self.nout.fetch_sub(1, Ordering::Relaxed);
        self.items.put(item);
    }

    fn nout(&self) -> u64 {
        self.nout.load(Ordering::Relaxed)
    }

    fn size(&self) -> usize {
        self.size
    }

    fn set_hiwat(&self, _n: u32) {}

    fn cache_init(&self) {}
}

/// The recycling pool backend.
struct BenchPools;

impl PoolBackend for BenchPools {
    fn create(
        &self,
        size: usize,
        align: usize,
        _ipl: i32,
        _flags: i32,
        _wchan: &'static str,
    ) -> Option<&'static dyn RawPool> {
        if align > PAGE {
            return None;
        }
        let size = size.max(1);
        let stride = size.next_multiple_of(align.max(16));
        Some(Box::leak(Box::new(BenchPool {
            items: FreeList::new(stride, None),
            size,
            nout: AtomicU64::new(0),
        })))
    }

    /// A pool carving its items from `source`'s pages (`pool_init` with an allocator).
    fn create_with(
        &self,
        size: usize,
        align: usize,
        _ipl: i32,
        _flags: i32,
        _wchan: &'static str,
        source: &'static dyn PageSource,
    ) -> Option<&'static dyn RawPool> {
        if align > PAGE {
            return None;
        }
        let size = size.max(1);
        let stride = size.next_multiple_of(align.max(16));
        Some(Box::leak(Box::new(BenchPool {
            items: FreeList::new(stride, Some(source)),
            size,
            nout: AtomicU64::new(0),
        })))
    }
}

/// The smallest and the largest size class of [`BenchMalloc`] (`malloc(9)`'s buckets: 16
/// bytes to 64 KiB, by powers of two).
const MALLOC_MIN: usize = 16;
/// See [`MALLOC_MIN`].
const MALLOC_CLASSES: usize = 13;

/// A `malloc(9)` double that recycles its blocks, by size class (`kmembuckets`): the
/// doubles' `malloc` takes fresh zeroed pages for every block and never reuses one, which an
/// op that allocates (the routing rows' addresses) would time instead of the code.
/// Registered before the doubles; blocks above the largest class are fresh host memory.
struct BenchMalloc {
    classes: [FreeList; MALLOC_CLASSES],
}

/// The size class of a block of `size` bytes, and its size.
fn malloc_class(size: usize) -> Option<(usize, usize)> {
    let sz = size.max(MALLOC_MIN).next_power_of_two();
    let i = (sz.trailing_zeros() - MALLOC_MIN.trailing_zeros()) as usize;
    (i < MALLOC_CLASSES).then_some((i, sz))
}

impl hal::mem::malloc::Malloc for BenchMalloc {
    fn malloc(&self, size: usize, _ty: i32, _flags: i32) -> Option<(NonNull<u8>, usize)> {
        match malloc_class(size) {
            Some((i, sz)) => Some((self.classes[i].get()?, sz)),
            None => Some((NonNull::from(fresh(size)).cast::<u8>(), size)),
        }
    }

    fn free(&self, ptr: NonNull<u8>, _ty: i32, size: usize) {
        if let Some((i, _)) = malloc_class(size) {
            self.classes[i].put(ptr);
        }
    }
}

/// The one [`BenchMalloc`].
static BENCH_MALLOC: BenchMalloc = BenchMalloc {
    classes: [
        FreeList::new(16, None),
        FreeList::new(32, None),
        FreeList::new(64, None),
        FreeList::new(128, None),
        FreeList::new(256, None),
        FreeList::new(512, None),
        FreeList::new(1024, None),
        FreeList::new(2048, None),
        FreeList::new(4096, None),
        FreeList::new(8192, None),
        FreeList::new(16384, None),
        FreeList::new(32768, None),
        FreeList::new(65536, None),
    ],
};

/// The page source of `pool.get_put.sourced`: host pages, counted (the mbuf clusters'
/// `m_pool_allocator` charges each against its limit).
struct BenchSource {
    pages: AtomicU64,
}

impl PageSource for BenchSource {
    fn alloc(&self, len: usize, _aligned: bool, _wait: bool) -> Option<NonNull<u8>> {
        self.pages.fetch_add(1, Ordering::Relaxed);
        Some(NonNull::from(fresh(len)).cast::<u8>())
    }

    fn free(&self, _page: NonNull<u8>, _len: usize, _aligned: bool) {
        self.pages.fetch_sub(1, Ordering::Relaxed);
    }

    fn sizes(&self) -> usize {
        PAGE | 1
    }
}

static BENCH_SOURCE: BenchSource = BenchSource {
    pages: AtomicU64::new(0),
};

static BENCH_POOLS: BenchPools = BenchPools;

// ---------------------------------------------------------------------------------------
// The items.

/// An mbuf's size (`MSIZE`).
const MSIZE: usize = 256;

/// The pool of `pool.get_put`: items of an mbuf's size.
static MBUFS: BoxPool<[u8; MSIZE]> = BoxPool::new();

/// The pool of `pool.get_put.sourced`: the same items, their pages from a source.
static SOURCED: BoxPool<[u8; MSIZE]> = BoxPool::new();

/// `struct ip` (netinet/ip.h): 20 bytes, its two 4-bit fields as one byte.
#[derive(Clone, Copy)]
#[repr(C)]
struct Ip {
    ip_vhl: u8,
    ip_tos: u8,
    ip_len: u16,
    ip_id: u16,
    ip_off: u16,
    ip_ttl: u8,
    ip_p: u8,
    ip_sum: u16,
    ip_src: u32,
    ip_dst: u32,
}
sysdefs::abi_pod!(Ip {
    ip_vhl: u8,
    ip_tos: u8,
    ip_len: u16,
    ip_id: u16,
    ip_off: u16,
    ip_ttl: u8,
    ip_p: u8,
    ip_sum: u16,
    ip_src: u32,
    ip_dst: u32
});

/// Where the header starts in the packet's bytes (an aligned offset: the C's `ETHER_ALIGN`
/// puts the IP header on a 4-byte boundary).
const IP_OFF: usize = 16;

/// An element of `list.push`.
struct ListElem {
    link: OwnedEntry<ListElem>,
    _payload: [u64; 4],
}

hal::owned_adapter!(
    /// `TAILQ_HEAD(, ListElem)`, in insertion order (every key equal: a push is a tail insert).
    ByList: ListElem, link, |_, _| core::cmp::Ordering::Equal
);

/// The pool of `list.push`'s elements.
static LIST_ELEMS: BoxPool<ListElem> = BoxPool::new();

/// An element of the `slist.*` benches (an mbuf's link and the rest of its header).
struct SlElem {
    next: SlistLink<SlElem>,
    _payload: [u64; 4],
}

hal::slist_adapter!(
    /// `m_next`'s chain.
    SlChain: SlElem, next
);

/// The pool of the `slist.*` benches' elements.
static SL_ELEMS: BoxPool<SlElem> = BoxPool::new();

impl hal::mem::pool::Pooled for SlElem {
    const POOL: &'static BoxPool<Self> = &SL_ELEMS;
}

/// A fresh `slist.*` element.
fn slelem() -> PoolBox<SlElem> {
    need(
        SL_ELEMS.get(PR_WAITOK, || SlElem {
            next: SlistLink::new(),
            _payload: [0; 4],
        }),
        "no element",
    )
}

/// An object `smr.load` reads.
struct SmrObj {
    link: SmrLink,
    value: u64,
}

/// The pool of `smr.load`'s object.
static SMR_OBJS: BoxPool<SmrObj> = BoxPool::new();

impl SmrLinked for SmrObj {
    const POOL: &'static BoxPool<SmrObj> = &SMR_OBJS;
    fn smr_link(&self) -> &SmrLink {
        &self.link
    }
}

/// The writers' lock of `smr.load`'s pointer.
static BENCH_LOCK: RawRwlock = RawRwlock::new("benchsmr");

/// The pointer `smr.load` reads.
static PUBLISHED: SmrPtr<SmrObj> = SmrPtr::new_static(&BENCH_LOCK);

/// The deferred function of `smr.defer`'s links.
fn noop(_arg: *mut core::ffi::c_void) {}

/// The bench's grace periods: no CPU but the bench's own.
struct NoOtherCpu;

impl CpuWalk for NoOtherCpu {
    fn running(&self, _n: usize) -> bool {
        false
    }
    fn peg(&self, _n: usize) {}
    fn unpeg(&self) {}
}

fn need<T>(v: Option<T>, what: &str) -> T {
    v.unwrap_or_else(|| {
        eprintln!("net: {what}");
        std::process::exit(1)
    })
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let _ = hal::bridges::register_pool_backend(&BENCH_POOLS);
    let _ = hal::bridges::register_malloc(&BENCH_MALLOC);
    testutil::install();

    let names = [
        "netlock.write",
        "netlock.read",
        "netlock.paired",
        "smr.read",
        "smr.load",
        "smr.defer",
        "pool.get_put",
        "pool.get_put.sourced",
        "pod.copy",
        "pod.view",
        "slist.push_tail",
        "slist.concat",
        "list.push",
    ];
    let names: Vec<&str> = names
        .iter()
        .chain(MBUF_ROWS.iter())
        .chain(SOCKET_ROWS.iter())
        .chain(IF_ROWS.iter())
        .chain(ROUTE_ROWS.iter())
        .chain(BPF_ROWS.iter())
        .chain(ETHER_ROWS.iter())
        .chain(INET_ROWS.iter())
        .chain(ARP_ROWS.iter())
        .chain(INPCB_ROWS.iter())
        .chain(SYNCACHE_ROWS.iter())
        .chain(TCP_ROWS.iter())
        .chain(UDP_ROWS.iter())
        .chain(RAW_ROWS.iter())
        .chain(INET6_ROWS.iter())
        .chain(ND6_ROWS.iter())
        .chain(INET6_OUTPUT_ROWS.iter())
        .chain(INET6_INPUT_ROWS.iter())
        .chain(RADIX_ROWS.iter())
        .chain(IPSEC_ROWS.iter())
        .chain(WG_ROWS.iter())
        .copied()
        .collect();
    if args.first().map(String::as_str) == Some("list") {
        for n in names {
            println!("{n}");
        }
        return;
    }
    let wanted = |n: &str| args.is_empty() || args.iter().any(|a| a == n);

    if MBUFS.init(0, PR_WAITOK, "mbufpl").is_err()
        || LIST_ELEMS.init(0, PR_WAITOK, "benchlst").is_err()
        || SL_ELEMS.init(0, PR_WAITOK, "benchsl").is_err()
        || SMR_OBJS.init(0, PR_WAITOK, "benchsmr").is_err()
        || SOURCED
            .init_with_source(0, PR_WAITOK, "mclpl", &BENCH_SOURCE)
            .is_err()
    {
        eprintln!("net: a pool could not be made");
        std::process::exit(1);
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
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                drop(black_box(NETLOCK.write()));
            }
            t.elapsed()
        });
        report(names[0], r);
    }
    if wanted(names[1]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                drop(black_box(NETLOCK.read()));
            }
            t.elapsed()
        });
        report(names[1], r);
    }
    if wanted(names[2]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                netlock::lock();
                netlock::unlock();
            }
            t.elapsed()
        });
        report(names[2], r);
    }
    if wanted(names[3]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                drop(black_box(smr::read()));
            }
            t.elapsed()
        });
        report(names[3], r);
    }
    if wanted(names[4]) {
        let mut w = BENCH_LOCK.write();
        let old = PUBLISHED.store(
            &mut w,
            Some(need(
                SMR_OBJS.get(PR_WAITOK, || SmrObj {
                    link: SmrLink::new(),
                    value: 7,
                }),
                "no object",
            )),
        );
        drop(w);
        drop(old);
        let r = measure(OPS, || {
            let g = smr::read();
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(PUBLISHED.load(black_box(&g)).map(|o| o.value));
            }
            let d = t.elapsed();
            drop(g);
            d
        });
        report(names[4], r);
    }
    if wanted(names[5]) {
        let links: &'static [SmrLink] = Box::leak(
            (0..ELEMS)
                .map(|_| SmrLink::new())
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
        let rounds = OPS / ELEMS;
        let r = measure(rounds * ELEMS, || {
            let mut d = Duration::ZERO;
            for _ in 0..rounds {
                let t = Instant::now();
                for l in links {
                    smr::defer_link(black_box(l), noop, std::ptr::null_mut());
                }
                d += t.elapsed();
                // Dispatched, collected, run and made idle again, untimed.
                smr::idle();
                let _ = smr::collect().run(&NoOtherCpu);
                for l in links {
                    l.init();
                }
            }
            d
        });
        report(names[5], r);
    }
    if wanted(names[6]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let b = need(MBUFS.get(PR_WAITOK, || [0; MSIZE]), "no mbuf");
                drop(black_box(b));
            }
            t.elapsed()
        });
        report(names[6], r);
    }
    if wanted(names[7]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let b = need(SOURCED.get(PR_WAITOK, || [0; MSIZE]), "no sourced item");
                drop(black_box(b));
            }
            t.elapsed()
        });
        report(names[7], r);
    }
    if wanted(names[8]) {
        let mut pkt = vec![0u8; 128];
        let r = measure(OPS, || {
            let t = Instant::now();
            for i in 0..OPS {
                let mut ip: Ip = need(hal::mem::pod::at(black_box(&pkt), IP_OFF), "short packet");
                ip.ip_ttl = ip.ip_ttl.wrapping_sub(1);
                ip.ip_id = i as u16;
                if !hal::mem::pod::put(black_box(&mut pkt), IP_OFF, &ip) {
                    eprintln!("net: short packet");
                    std::process::exit(1);
                }
            }
            t.elapsed()
        });
        report(names[8], r);
    }
    if wanted(names[9]) {
        let mut pkt = vec![0u8; 128];
        let r = measure(OPS, || {
            let t = Instant::now();
            for i in 0..OPS {
                let ip: &mut Ip = need(
                    hal::mem::pod::view_mut(black_box(&mut pkt), IP_OFF),
                    "short or misaligned packet",
                );
                ip.ip_ttl = ip.ip_ttl.wrapping_sub(1);
                ip.ip_id = i as u16;
            }
            t.elapsed()
        });
        report(names[9], r);
    }
    if wanted(names[10]) {
        let mut boxes: Vec<PoolBox<SlElem>> = (0..ELEMS).map(|_| slelem()).collect();
        let mut list = OwnedSlist::<SlChain>::new();
        let rounds = OPS / ELEMS;
        let r = measure(rounds * ELEMS, || {
            let mut d = Duration::ZERO;
            for _ in 0..rounds {
                let t = Instant::now();
                for b in boxes.drain(..) {
                    list.push_tail(black_box(b));
                }
                d += t.elapsed();
                while let Some(b) = list.pop_head() {
                    boxes.push(b);
                }
            }
            d
        });
        report(names[10], r);
    }
    if wanted(names[11]) {
        let mut lists: Vec<OwnedSlist<SlChain>> = (0..ELEMS)
            .map(|_| {
                let mut l = OwnedSlist::new();
                l.push_tail(slelem());
                l.push_tail(slelem());
                l
            })
            .collect();
        let mut big = OwnedSlist::<SlChain>::new();
        let rounds = OPS / ELEMS;
        let r = measure(rounds * ELEMS, || {
            let mut d = Duration::ZERO;
            for _ in 0..rounds {
                let t = Instant::now();
                for l in &mut lists {
                    big.concat(black_box(l));
                }
                d += t.elapsed();
                for l in &mut lists {
                    for _ in 0..2 {
                        l.push_tail(need(big.pop_head(), "an element"));
                    }
                }
            }
            d
        });
        report(names[11], r);
    }
    if wanted(names[12]) {
        let mut boxes: Vec<PoolBox<ListElem>> = (0..ELEMS)
            .map(|_| {
                need(
                    LIST_ELEMS.get(PR_WAITOK, || ListElem {
                        link: OwnedEntry::new(),
                        _payload: [0; 4],
                    }),
                    "no element",
                )
            })
            .collect();
        let mut list = OwnedList::<ByList>::new();
        let rounds = OPS / ELEMS;
        let r = measure(rounds * ELEMS, || {
            let mut d = Duration::ZERO;
            for _ in 0..rounds {
                let t = Instant::now();
                for b in boxes.drain(..) {
                    list.push(black_box(b));
                }
                d += t.elapsed();
                while let Some(b) = list.pop() {
                    boxes.push(b);
                }
            }
            d
        });
        report(names[12], r);
    }
    mbuf_rows(&wanted, &report);
    socket_rows(&wanted, &report);
    if_rows(&wanted, &report);
    route_rows(&wanted, &report);
    bpf_rows(&wanted, &report);
    ether_rows(&wanted, &report);
    inet_rows(&wanted, &report);
    ip_input_rows(&wanted, &report);
    arp_rows(&wanted, &report);
    inpcb_rows(&wanted, &report);
    syncache_rows(&wanted, &report);
    tcp_rows(&wanted, &report);
    udp_rows(&wanted, &report);
    raw_rows(&wanted, &report);
    inet6_rows(&wanted, &report);
    nd6_rows(&wanted, &report);
    inet6_output_rows(&wanted, &report);
    inet6_input_rows(&wanted, &report);
    radix_rows(&wanted, &report);
    ipsec_rows(&wanted, &report);
    wg_rows(&wanted, &report);
    // Last: it registers a pf, which stays for the process.
    mbuf_pf_rows(&wanted, &report);
}

/// The mbuf's rows (N6.1, decision 43), the same ops as the before rows on LZ's shape.
const MBUF_ROWS: [&str; 13] = [
    "mbuf.get.free",
    "mbuf.gethdr.cluster.free",
    "mbuf.copym.share",
    "mbuf.copydata.1500",
    "mbuf.adj",
    "mbuf.mtod",
    "mbuf.header.view",
    "mbuf.header.copy",
    "mbuf.pullup.40",
    "mbuf.tag.find",
    "mbuf.data",
    "mbuf.copym.share.deep",
    "mbuf.adj.restore",
];

/// The bench's `nmbclust`.
static BENCH_NMBCLUST: core::sync::atomic::AtomicI64 =
    core::sync::atomic::AtomicI64::new(256 * 1024);

/// A 1500-byte packet in one cluster, its data `off` bytes in.
fn cluster_packet(off: usize) -> MbufBox {
    let mut m = need(m_gethdr(M_DONTWAIT, MT_DATA), "no mbuf");
    if !mclgetl(&mut m, M_DONTWAIT, 1500 + off as u32) {
        eprintln!("net: no cluster");
        std::process::exit(1);
    }
    m.set_data_off(off);
    m.m_len().set(1500);
    m.m_pkthdr().len.set(1500);
    if let Some(d) = m.data_mut() {
        for (i, b) in d.iter_mut().enumerate() {
            *b = (i * 7 + 3) as u8;
        }
    }
    m
}

fn mbuf_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    if !MBUF_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    // The pools' pages are the kernel's (MbufPages over km_alloc): the page system and the
    // kernel maps of the tests, held for the run.
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();
    mbinit(&BENCH_NMBCLUST);

    if wanted(MBUF_ROWS[0]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let m = need(m_get(M_DONTWAIT, MT_DATA), "no mbuf");
                drop(black_box(m));
            }
            t.elapsed()
        });
        report(MBUF_ROWS[0], r);
    }
    if wanted(MBUF_ROWS[1]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let mut m = need(m_gethdr(M_DONTWAIT, MT_DATA), "no mbuf");
                mclget(&mut m, M_DONTWAIT);
                drop(black_box(m));
            }
            t.elapsed()
        });
        report(MBUF_ROWS[1], r);
    }
    let mut p = cluster_packet(0);
    if wanted(MBUF_ROWS[2]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let c = need(
                    m_copym(black_box(&mut p), 0, M_COPYALL, M_DONTWAIT),
                    "no copy",
                );
                drop(c);
            }
            t.elapsed()
        });
        report(MBUF_ROWS[2], r);
    }
    if wanted(MBUF_ROWS[3]) {
        let mut buf = vec![0u8; 1500];
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                m_copydata(black_box(&p), 0, &mut buf);
                black_box(&buf);
            }
            t.elapsed()
        });
        report(MBUF_ROWS[3], r);
    }
    if wanted(MBUF_ROWS[4]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                m_adj(black_box(&p), 14);
                p.set_data_off(p.data_off() - 14);
                p.m_len().set(p.m_len().get() + 14);
                p.m_pkthdr().len.set(p.m_pkthdr().len.get() + 14);
            }
            t.elapsed()
        });
        report(MBUF_ROWS[4], r);
    }
    if wanted(MBUF_ROWS[5]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(black_box(&p).data_raw());
            }
            t.elapsed()
        });
        report(MBUF_ROWS[5], r);
    }
    // ETHER_ALIGN: the IP header 16 bytes into the cluster, aligned for the view.
    let h = cluster_packet(2);
    if wanted(MBUF_ROWS[6]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let ip = need(
                    hal::mem::pod::view::<Ip>(black_box(&h).data(), 14),
                    "misaligned",
                );
                black_box(ip.ip_ttl);
            }
            t.elapsed()
        });
        report(MBUF_ROWS[6], r);
    }
    if wanted(MBUF_ROWS[7]) {
        let mut hdr = [0u8; 20];
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                m_copydata(black_box(&h), 14, &mut hdr);
                black_box(&hdr);
            }
            t.elapsed()
        });
        report(MBUF_ROWS[7], r);
    }
    if wanted(MBUF_ROWS[8]) {
        // A 14-byte header mbuf and a 1486-byte cluster mbuf: m_pullup(40) copies 26 bytes
        // into the first; the offsets put back by hand.
        let mut hd = need(m_gethdr(M_DONTWAIT, MT_DATA), "no mbuf");
        hd.m_len().set(14);
        let mut c = need(m_get(M_DONTWAIT, MT_DATA), "no mbuf");
        mclget(&mut c, M_DONTWAIT);
        c.m_len().set(1486);
        drop(hd.m_next.set(c));
        hd.m_pkthdr().len.set(1500);
        let mut hd = Some(hd);
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let m = need(m_pullup(need(hd.take(), "the packet"), 40), "pulled up");
                m.m_len().set(14);
                if let Some(c) = m.m_next.get() {
                    c.set_data_off(c.data_off() - 26);
                    c.m_len().set(1486);
                }
                hd = Some(black_box(m));
            }
            t.elapsed()
        });
        report(MBUF_ROWS[8], r);
    }
    if wanted(MBUF_ROWS[9]) {
        let mut tp = need(m_gethdr(M_DONTWAIT, MT_DATA), "no mbuf");
        m_tag_prepend(
            &mut tp,
            need(m_tag_get(PACKET_TAG_GRE, 4, M_DONTWAIT), "no tag"),
        );
        m_tag_prepend(
            &mut tp,
            need(m_tag_get(PACKET_TAG_DLT, 4, M_DONTWAIT), "no tag"),
        );
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(m_tag_find(black_box(&tp), PACKET_TAG_GRE, None));
            }
            t.elapsed()
        });
        report(MBUF_ROWS[9], r);
    }
    if wanted(MBUF_ROWS[10]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(black_box(&p).data());
            }
            t.elapsed()
        });
        report(MBUF_ROWS[10], r);
    }
    if wanted(MBUF_ROWS[11]) {
        // Three 500-byte cluster mbufs; 100 bytes copied from offset 1100, in the third: the
        // walk to the offset is what tcp_output's per-segment copy pays.
        let mut deep = cluster_chain(&[500, 500, 500]);
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let c = need(
                    m_copym(black_box(&mut deep), 1100, 100, M_DONTWAIT),
                    "no copy",
                );
                drop(c);
            }
            t.elapsed()
        });
        report(MBUF_ROWS[11], r);
    }
    if wanted(MBUF_ROWS[12]) {
        // `mbuf.adj`'s restore alone: what that row adds to `m_adj` itself.
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let q = black_box(&p);
                q.set_data_off(q.data_off());
                q.m_len().set(q.m_len().get());
                q.m_pkthdr().len.set(q.m_pkthdr().len.get());
            }
            t.elapsed()
        });
        report(MBUF_ROWS[12], r);
    }
}

/// A packet of cluster mbufs of `lens` bytes each, the first with the header (the before
/// rows' `packet` on LZ's shape).
fn cluster_chain(lens: &[u32]) -> MbufBox {
    let mut chain: Vec<MbufBox> = Vec::new();
    for (i, &len) in lens.iter().enumerate() {
        let m = if i == 0 {
            m_gethdr(M_DONTWAIT, MT_DATA)
        } else {
            m_get(M_DONTWAIT, MT_DATA)
        };
        let mut m = need(m, "no mbuf");
        if !mclgetl(&mut m, M_DONTWAIT, len) {
            eprintln!("net: no cluster");
            std::process::exit(1);
        }
        m.m_len().set(len);
        chain.push(m);
    }
    let mut next: Option<MbufBox> = None;
    while let Some(mut m) = chain.pop() {
        if let Some(n) = next.take() {
            drop(m.m_next.set(n));
        }
        next = Some(m);
    }
    let h = need(next, "an mbuf");
    h.m_pkthdr().len.set(lens.iter().sum::<u32>() as i32);
    h
}

/// The socket layer's rows (N6.2a).
const SOCKET_ROWS: [&str; 11] = [
    "sockbuf.append.drop",
    "soreceive.4k",
    "soreceive.peek.4k",
    "unix.socketpair.send.recv.64",
    "solock.unlock.unix",
    "socket.create.close.unix",
    "soreceive.peek.1",
    "sockbuf.record.out.in",
    "sockbuf.append.drop.user",
    "unix.socketpair.send.recv.64.user",
    "socket.create.close.unix.user",
];

/// The user the `.user` rows' sockets are counted for.
const BENCH_UID: u32 = 1000;

/// The glue of the socket rows: the doubles' process and file glues.
type G = kernel::fs::testfs::TestGlue;

/// The socket rows' domains: the UNIX domain alone.
static DOMS: [&dyn Domain<G>; 1] = [&Unix::<G>::NEW];

/// A kernel-space uio over `buf` (`UIO_SYSSPACE`).
fn kuio(iov: &mut [Iovec; 1], rw: UioRw) -> Uio<'_, G> {
    Uio {
        uio_resid: iov[0].iov_len,
        uio_iov: iov,
        uio_offset: 0,
        uio_segflg: UioSeg::UIO_SYSSPACE,
        uio_rw: rw,
        uio_procp: None,
    }
}

/// `sosend` of `buf` on `so`.
fn ksend(so: &kernel::net::socket::Socket<G>, buf: &[u8]) {
    let mut iov = [Iovec {
        iov_base: buf.as_ptr().cast_mut().cast(),
        iov_len: buf.len(),
    }];
    let mut u = kuio(&mut iov, UioRw::UIO_WRITE);
    if kernel::net::socket::sosend(so, None, Some(&mut u), None, None, 0).is_err()
        || u.uio_resid != 0
    {
        eprintln!("net: sosend");
        std::process::exit(1);
    }
}

/// `soreceive` of `buf.len()` bytes from `so`.
fn krecv(so: &kernel::net::socket::Socket<G>, buf: &mut [u8]) {
    krecv_flags(so, buf, 0);
}

/// `soreceive` of `buf.len()` bytes from `so` with `flags`.
fn krecv_flags(so: &kernel::net::socket::Socket<G>, buf: &mut [u8], flags: i32) {
    let mut iov = [Iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    }];
    let mut u = kuio(&mut iov, UioRw::UIO_READ);
    let mut flags = flags;
    if kernel::net::socket::soreceive(so, None, &mut u, None, None, Some(&mut flags), 0).is_err()
        || u.uio_resid != 0
    {
        eprintln!("net: soreceive");
        std::process::exit(1);
    }
}

fn socket_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use kernel::net::socket::{soclose, soconnect2, socreate, socreate_for, solock};
    use sysdefs::net::socket::{AF_UNIX, SOCK_STREAM};
    if !SOCKET_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    // The doubles' thread over the page system and the kernel maps of the tests, the
    // mbufs, the socket pools and the UNIX domain, held for the run.
    let (_g, p) = kernel::fs::testfs::test_thread_cached(64 << 20, 64);
    testutil::kernel_maps_install();
    mbinit(&BENCH_NMBCLUST);
    kernel::net::domain::soinit::<G>();
    kernel::net::domain::domaininit::<G>(&DOMS);
    kernel::net::unix::unp_init::<G>();
    // The data really copied to and from the rows' kernel buffers (hal's kcopy, as bsd's
    // uiomove copies a UIO_SYSSPACE iovec in the "before" rows), not only accounted.
    testutil::set_copy_kernel(true);
    let sock = || {
        need(
            socreate(p, i32::from(AF_UNIX), SOCK_STREAM, 0).ok(),
            "socreate",
        )
    };

    if wanted(SOCKET_ROWS[0]) {
        let sb = kernel::net::sockbuf::Sockbuf::<G>::new();
        if sb.lock().sbreserve(65536).is_err() {
            eprintln!("net: sbreserve");
            std::process::exit(1);
        }
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let m = need(m_get(M_DONTWAIT, MT_DATA), "no mbuf");
                m.m_len().set(100);
                sb.lock().sbappendstream(black_box(m));
                sb.lock().sbdrop(100);
            }
            t.elapsed()
        });
        report(SOCKET_ROWS[0], r);
    }
    let (a, b) = (sock(), sock());
    if soconnect2(&a, &b).is_err() {
        eprintln!("net: soconnect2");
        std::process::exit(1);
    }
    if wanted(SOCKET_ROWS[1]) {
        let out = vec![7u8; 4096];
        let mut inb = vec![0u8; 4096];
        let n = OPS / 16;
        let r = measure(n, || {
            let mut d = Duration::ZERO;
            for _ in 0..n {
                ksend(&a, &out);
                let t = Instant::now();
                krecv(&b, black_box(&mut inb));
                d += t.elapsed();
            }
            d
        });
        report(SOCKET_ROWS[1], r);
    }
    if wanted(SOCKET_ROWS[2]) {
        let out = vec![7u8; 4096];
        // The destination 8-aligned (u64 words), as the "before" row's.
        let mut words = vec![0u64; 512];
        let inb = hal::user::bytes_of_mut(&mut words[..]);
        ksend(&a, &out);
        {
            let g = b.so_rcv.lock();
            let first = g.data().first().map(|m| m.data().as_ptr().addr() % 64);
            println!(
                "# the 4 KiB record: {} mbufs, data at {:?} mod 64, destination at {} mod 64",
                g.data().mbufs().count(),
                first,
                inb.as_ptr().addr() % 64
            );
        }
        let r = measure(OPS / 16, || {
            let t = Instant::now();
            for _ in 0..OPS / 16 {
                krecv_flags(&b, black_box(&mut *inb), sysdefs::net::socket::MSG_PEEK);
            }
            t.elapsed()
        });
        krecv(&b, &mut *inb);
        report(SOCKET_ROWS[2], r);
    }
    if wanted(SOCKET_ROWS[6]) || wanted(SOCKET_ROWS[7]) {
        let out = vec![7u8; 4096];
        ksend(&a, &out);
        println!(
            "# the 4 KiB record: {} mbufs",
            b.so_rcv.lock().data().mbufs().count()
        );
        if wanted(SOCKET_ROWS[6]) {
            let mut one = [0u8; 1];
            let r = measure(OPS / 16, || {
                let t = Instant::now();
                for _ in 0..OPS / 16 {
                    krecv_flags(&b, black_box(&mut one), sysdefs::net::socket::MSG_PEEK);
                }
                t.elapsed()
            });
            report(SOCKET_ROWS[6], r);
        }
        if wanted(SOCKET_ROWS[7]) {
            let r = measure(OPS, || {
                let t = Instant::now();
                for _ in 0..OPS {
                    let mut g = b.so_rcv.lock();
                    let rec = need(g.take_first_record(), "a record");
                    g.put_back_record(black_box(rec));
                }
                t.elapsed()
            });
            report(SOCKET_ROWS[7], r);
        }
        let mut inb = vec![0u8; 4096];
        krecv(&b, &mut inb);
    }
    if wanted(SOCKET_ROWS[3]) {
        let out = [5u8; 64];
        let mut inb = [0u8; 64];
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                ksend(&a, black_box(&out));
                krecv(&b, black_box(&mut inb));
            }
            t.elapsed()
        });
        report(SOCKET_ROWS[3], r);
    }
    if wanted(SOCKET_ROWS[4]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                drop(black_box(solock(&a)));
            }
            t.elapsed()
        });
        report(SOCKET_ROWS[4], r);
    }
    let _ = soclose(&a, 0);
    let _ = soclose(&b, 0);
    if wanted(SOCKET_ROWS[5]) {
        let n = OPS / 16;
        let r = measure(n, || {
            let t = Instant::now();
            for _ in 0..n {
                let so = sock();
                let _ = soclose(black_box(&so), 0);
            }
            t.elapsed()
        });
        report(SOCKET_ROWS[5], r);
    }
    if !SOCKET_ROWS[8..].iter().any(|n| wanted(n)) {
        return;
    }
    // The same of sockets counted for a user, as every one an ordinary program makes.
    let user_sock = || {
        let c = need(kernel::proc::uid_counts::<G>(BENCH_UID), "uid_counts");
        let so = socreate_for(p, i32::from(AF_UNIX), SOCK_STREAM, 0, Some(c));
        need(so.ok(), "socreate_for")
    };
    let (a, b) = (user_sock(), user_sock());
    if soconnect2(&a, &b).is_err() {
        eprintln!("net: soconnect2");
        std::process::exit(1);
    }
    if wanted(SOCKET_ROWS[8]) {
        let sb = &b.so_rcv;
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let m = need(m_get(M_DONTWAIT, MT_DATA), "no mbuf");
                m.m_len().set(100);
                sb.lock().sbappendstream(black_box(m));
                sb.lock().sbdrop(100);
            }
            t.elapsed()
        });
        report(SOCKET_ROWS[8], r);
    }
    if wanted(SOCKET_ROWS[9]) {
        let out = [5u8; 64];
        let mut inb = [0u8; 64];
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                ksend(&a, black_box(&out));
                krecv(&b, black_box(&mut inb));
            }
            t.elapsed()
        });
        report(SOCKET_ROWS[9], r);
    }
    let _ = soclose(&a, 0);
    let _ = soclose(&b, 0);
    if wanted(SOCKET_ROWS[10]) {
        let n = OPS / 16;
        let r = measure(n, || {
            let t = Instant::now();
            for _ in 0..n {
                let so = user_sock();
                let _ = soclose(black_box(&so), 0);
            }
            t.elapsed()
        });
        report(SOCKET_ROWS[10], r);
    }
}
/// The interface layer's rows (N6.3a, decision 43 with U10), the same ops as the "before"
/// rows on LZ's shape (a scratch `#[ignore]` test of `bsd` at the base, over `setup_net`'s
/// zeroed `test_ifnet`).
const IF_ROWS: [&str; 17] = [
    "if_get.put",
    "if_get_smr",
    "ifq.enq.deq",
    "ifiq.input.8",
    "if_input_process.8",
    "ifq.serialize",
    "if_counters.pkt",
    "ifa_ifwithaddr.8x2",
    "if_enqueue_ifq.mq",
    "ifaddr.walk.1",
    "ifaddr.walk.8",
    "ifaddr.add_del.8",
    "ifa_ifwithaddr.8x2.shared",
    "in_hasmulti.8",
    "ifq.hfsc.enq.deq",
    "ifq.hfsc.fq.enq.deq",
    "ifq.fqcodel.enq.deq",
];

std::thread_local! {
    /// The packets [`BenchDriver`] was given, handed out again by the rows: no packet is
    /// freed or allocated inside a timed op.
    static STASH: std::cell::RefCell<Vec<MbufBox>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A packet back into the stash.
fn stash(m: MbufBox) {
    STASH.with(|s| s.borrow_mut().push(m));
}

/// A packet out of the stash.
fn unstash() -> MbufBox {
    need(STASH.with(|s| s.borrow_mut().pop()), "an empty stash")
}

/// The rows' driver: its start takes every packet off the queue it is given and its input
/// takes the packet, both into the stash (a driver's ring and a protocol, at no cost of
/// their own beyond a thread-local push).
struct BenchDriver;

impl kernel::net::if_var::NetDriver for BenchDriver {
    fn ioctl(
        &self,
        _ifp: &'static kernel::net::if_var::Ifnet,
        _cmd: u64,
        _data: &mut [u8],
    ) -> Result<(), sysdefs::base::errno::Errno> {
        Ok(())
    }

    fn qstart(&self, ifq: &'static kernel::net::ifq::Ifqueue) {
        while let Some(m) = kernel::net::ifq::ifq_dequeue(ifq) {
            stash(m);
        }
    }

    fn input(
        &self,
        _ifp: &'static kernel::net::if_var::Ifnet,
        m: MbufBox,
        _ns: Option<&mut kernel::net::if_var::Netstack>,
    ) {
        stash(m);
    }
}

static BENCH_DRIVER: BenchDriver = BenchDriver;

/// `ifq_serialize`'s work for `ifq.serialize`: nothing.
fn serial_noop(_t: &'static (dyn core::any::Any + Send + Sync)) {}

/// The target of `ifq.serialize`'s task.
static SERIAL_TARGET: () = ();

/// Where `what` lies: its address, and its offset in its page (the rows' placement, printed
/// with every run, decision items 23-24).
fn placement<T>(what: &str, p: &T) {
    let a = core::ptr::from_ref(p).addr();
    println!("# placement {what} {a:#x} page+{:#x}", a % PAGE);
}

fn if_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use hal::sync::netlock::NetHeld;
    use kernel::base::task::Task;
    use kernel::net::if_::{
        if_attach, if_attach_queues, if_counters_alloc, if_enqueue_ifq, if_get, if_get_smr,
        if_input_process, if_put, if_test_reset, ifa_add, ifa_del, ifa_ifwithaddr,
        test_ifnet_fresh, test_packet,
    };
    use kernel::net::if_var::{IfCounters, IfaddrRef, counters_pkt};
    use kernel::net::ifq::{ifiq_input, ifiq_test_take, ifq_dequeue, ifq_enqueue, ifq_serialize};
    use kernel::net::mbuf::{M_FLOWID, MbufList, ml_dequeue, ml_enqueue};
    use sysdefs::net::if_::{IFF_RUNNING, IFXF_CLONED};

    if !IF_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    // The pools' pages are the kernel's: the page system and the kernel maps of the tests,
    // held for the run; the mbufs, a fresh index map, no interface listed.
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    if_test_reset();

    // Listed, as the "before" rows' (`if_attach`): the address walk passes it.
    let ifp = test_ifnet_fresh(b"bnch0", &BENCH_DRIVER);
    if_attach(ifp);
    // No `enqueue_randomness` in `if_input_process` (the host doubles of the two shapes'
    // entropy pools differ; the "before" rows set it too).
    ifp.if_xflags.set(ifp.if_xflags.get() | IFXF_CLONED);
    ifp.if_flags.set(ifp.if_flags.get() | IFF_RUNNING);
    // The start runs at once (no transmit mitigation to the softnet task, which no thread
    // serves here).
    ifp.if_txmit.set(1);
    let idx = ifp.if_index.get();
    placement("ifnet", ifp);
    for _ in 0..64 {
        stash(test_packet(3, 60));
    }

    if wanted(IF_ROWS[0]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                if_put(black_box(if_get(black_box(idx))));
            }
            t.elapsed()
        });
        report(IF_ROWS[0], r);
    }
    if wanted(IF_ROWS[1]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let g = smr::read();
                black_box(if_get_smr(black_box(idx), &g));
                drop(g);
            }
            t.elapsed()
        });
        report(IF_ROWS[1], r);
    }
    if wanted(IF_ROWS[2]) {
        let ifq = ifp.if_snd();
        let mut m = Some(unstash());
        if let Some(p) = &m {
            placement("ifq.enq.deq mbuf", &**p);
        }
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let p = need(m.take(), "the packet");
                if ifq_enqueue(ifq, black_box(p)).is_err() {
                    eprintln!("net: ifq_enqueue refused the packet");
                    std::process::exit(1);
                }
                m = ifq_dequeue(ifq);
            }
            t.elapsed()
        });
        stash(need(m, "the packet"));
        report(IF_ROWS[2], r);
    }
    conditioner_rows(ifp, wanted, report);
    if wanted(IF_ROWS[3]) {
        let ifiq = ifp.ifiq(0);
        let n = OPS / 8;
        let r = measure(n, || {
            let t = Instant::now();
            for _ in 0..n {
                let mut ml = MbufList::new();
                for _ in 0..8 {
                    ml_enqueue(&mut ml, unstash());
                }
                black_box(ifiq_input(ifiq, &mut ml));
                let mut back = ifiq_test_take(ifiq);
                while let Some(m) = ml_dequeue(&mut back) {
                    stash(m);
                }
            }
            t.elapsed()
        });
        report(IF_ROWS[3], r);
    }
    if wanted(IF_ROWS[4]) {
        let n = OPS / 8;
        let r = measure(n, || {
            let t = Instant::now();
            for _ in 0..n {
                let mut ml = MbufList::new();
                for _ in 0..8 {
                    ml_enqueue(&mut ml, unstash());
                }
                if_input_process(ifp, &mut ml, 0);
            }
            t.elapsed()
        });
        report(IF_ROWS[4], r);
    }
    if wanted(IF_ROWS[5]) {
        let ifq = ifp.if_snd();
        let task: &'static Task = Box::leak(Box::new(Task::unset()));
        task.set_ref(serial_noop, &SERIAL_TARGET);
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                ifq_serialize(ifq, core::pin::Pin::static_ref(black_box(task)));
            }
            t.elapsed()
        });
        report(IF_ROWS[5], r);
    }
    if wanted(IF_ROWS[6]) {
        if_counters_alloc(ifp);
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                if let Some(c) = black_box(ifp).if_counters.get() {
                    counters_pkt(c, IfCounters::IfcIpackets, IfCounters::IfcIbytes, 60);
                }
            }
            t.elapsed()
        });
        report(IF_ROWS[6], r);
    }
    if wanted(IF_ROWS[7]) || wanted(IF_ROWS[12]) {
        // Eight listed interfaces of two addresses each, 10.i.0.1 and 172.16.i.1; the
        // address looked for is the last one walked (the C's two nested TAILQ walks whole).
        let sin = |a: [u8; 4]| -> std::vec::Vec<u8> {
            let mut sa: sysdefs::net::socket::Sockaddr = hal::user::zeroed();
            sa.sa_len = 16;
            sa.sa_family = sysdefs::net::socket::AF_INET;
            sa.sa_data[2..6].copy_from_slice(&a);
            hal::user::bytes_of(core::slice::from_ref(&sa)).to_vec()
        };
        // Sixteen Internet address records on eight interfaces' lists (each list holding the
        // creation reference), the bench keeping a handle of each.
        let mut addrs: Vec<(&'static kernel::net::if_var::Ifnet, IfaddrRef)> = Vec::new();
        for i in 0..8u8 {
            let lifp = test_ifnet_fresh(format!("bnch1{i}").as_bytes(), &BENCH_DRIVER);
            if_attach(lifp);
            for a in [[10, i, 0, 1], [172, 16, i, 1]] {
                let ifa = kernel::netinet::in_var::test_in_ifaddr(lifp, a, None, None);
                let net = NETLOCK.write();
                ifa_add(lifp, ifa.clone(), &need(NetHeld::of(&net), "the net lock"));
                addrs.push((lifp, ifa));
            }
        }
        let want = sin([172, 16, 7, 1]);
        if let Some((_, last)) = addrs.last() {
            placement("ifa_ifwithaddr last address", &**last);
        }
        // The walk, a reader per call (the C's `NET_ASSERT_LOCKED()`), the address lent for
        // its life; the address found checked once.
        let walk = |held: &NetHeld<'_>| {
            let r = measure(OPS, || {
                let t = Instant::now();
                for _ in 0..OPS {
                    let rd = held.reader();
                    black_box(ifa_ifwithaddr(held, &rd, black_box(&want), 0).is_some());
                }
                t.elapsed()
            });
            if ifa_ifwithaddr(held, &held.reader(), &want, 0)
                .is_none_or(|f| addrs.last().is_none_or(|l| !f.is(&l.1)))
            {
                eprintln!("net: ifa_ifwithaddr found another address");
                std::process::exit(1);
            }
            r
        };
        // `ifa_ifwithaddr.8x2`: under the write witness, the row's holding before N6.5e.
        if wanted(IF_ROWS[7]) {
            let net = NETLOCK.write();
            let r = walk(&need(NetHeld::of(&net), "the net lock's witness"));
            drop(net);
            report(IF_ROWS[7], r);
        }
        // `ifa_ifwithaddr.8x2.shared`: under a shared holding, as the input and output paths
        // hold it.
        if wanted(IF_ROWS[12]) {
            let net = NETLOCK.read();
            let r = walk(&need(NetHeld::of(&net), "the net lock's witness"));
            drop(net);
            report(IF_ROWS[12], r);
        }
        let net = NETLOCK.write();
        let held = need(NetHeld::of(&net), "the net lock's witness");
        for (lifp, ifa) in &addrs {
            drop(ifa_del(lifp, ifa, &held));
        }
        drop(net);
    }
    if wanted(IF_ROWS[8]) {
        // Four send queues; the packet's flow id picks the third (priq_idx), whose start the
        // driver runs at once and empties.
        let mq = test_ifnet_fresh(b"bnch2", &BENCH_DRIVER);
        if_attach(mq);
        mq.if_flags.set(mq.if_flags.get() | IFF_RUNNING);
        mq.if_txmit.set(1);
        if_attach_queues(mq, 4);
        placement("if_enqueue_ifq ifnet", mq);
        let m = unstash();
        m.m_pkthdr().ph_flowid.set(2);
        m.m_pkthdr()
            .csum_flags
            .set(m.m_pkthdr().csum_flags.get() | M_FLOWID);
        stash(m);
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                if if_enqueue_ifq(mq, unstash()).is_err() {
                    eprintln!("net: if_enqueue_ifq refused the packet");
                    std::process::exit(1);
                }
            }
            t.elapsed()
        });
        if !kernel::net::ifq::ifq_empty(mq.ifq(2)) {
            eprintln!("net: if_enqueue_ifq left the packet queued");
            std::process::exit(1);
        }
        report(IF_ROWS[8], r);
    }
    if IF_ROWS[9..12].iter().any(|n| wanted(n)) {
        ifaddr_rows(wanted, report);
    }
    if wanted(IF_ROWS[13]) {
        // Eight local groups (224.0.0.100 to .107: no IGMP report) joined on one interface;
        // the one looked for is the oldest, the last of the walk.
        use kernel::netinet::in_::{in_addmulti, in_delmulti, in_hasmulti};
        let mifp = test_ifnet_fresh(b"bnch3", &BENCH_DRIVER);
        if_attach(mifp);
        let group = |n: u8| sysdefs::netinet::in_::InAddr {
            s_addr: u32::from_ne_bytes([224, 0, 0, 100 + n]),
        };
        let joined: Vec<_> = {
            let net = NETLOCK.write();
            let held = need(NetHeld::of(&net), "the net lock's witness");
            (0..8u8)
                .map(|n| need(in_addmulti(&group(n), mifp, &held), "a membership"))
                .collect()
        };
        let want = group(0);
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(in_hasmulti(black_box(&want), mifp));
            }
            t.elapsed()
        });
        if !in_hasmulti(&want, mifp) {
            eprintln!("net: in_hasmulti did not find its group");
            std::process::exit(1);
        }
        report(IF_ROWS[13], r);
        let net = NETLOCK.write();
        let held = need(NetHeld::of(&net), "the net lock's witness");
        for inm in joined {
            in_delmulti(inm, &held);
        }
    }
    // The packets back to their pool while its pages are still installed.
    STASH.with(|s| s.borrow_mut().clear());
}

/// N8.5d's rows of pf's conditioners on `ifp`'s send queue (`IF_ROWS[14..17]`).
fn conditioner_rows(
    ifp: &'static kernel::net::if_var::Ifnet,
    wanted: &dyn Fn(&str) -> bool,
    report: &dyn Fn(&str, (f64, f64, f64)),
) {
    use hal::sync::klock::{kernel_lock, kernel_unlock};
    use kernel::net::fq_codel::Fqcodel;
    use kernel::net::hfsc::{HfscIf, hfsc_initialize};
    use kernel::net::ifq::{Discipline, ifq_attach, ifq_attach_priq, ifq_dequeue, ifq_enqueue};
    use sysdefs::net::pfvar::{PFQS_DEFAULT, PFQS_FLOWQUEUE, PfQueuespecWire};

    if !IF_ROWS[14..17].iter().any(|n| wanted(n)) {
        return;
    }
    if hfsc_initialize().is_err() {
        eprintln!("net: hfsc_initialize failed");
        std::process::exit(1);
    }
    kernel::time::timeout::startup(100, 10_000, 10_000_000);

    let queue = |qid, parent_qid, ls| {
        let mut q = PfQueuespecWire::zeroed();
        q.qid = qid;
        q.parent_qid = parent_qid;
        q.linkshare.m2.absolute = ls;
        q
    };
    let flows = |mut q: PfQueuespecWire| {
        q.flags |= PFQS_FLOWQUEUE;
        q.flowqueue.flows = 64;
        q
    };
    let hfsc = |leaf: PfQueuespecWire| {
        let mut other = queue(3, 1, 250_000_000);
        other.flags = PFQS_DEFAULT;
        let mut hif = HfscIf::new(ifp);
        for q in [queue(1, 0, 1_000_000_000), leaf, other] {
            need(hif.addqueue(&q, Some(ifp)).ok(), "a queue");
        }
        Discipline::Hfsc(hif)
    };

    let ifq = ifp.if_snd();
    for (n, row) in IF_ROWS.iter().enumerate().skip(14) {
        if !wanted(row) {
            continue;
        }
        let leaf = queue(2, 1, 750_000_000);
        let disc = match n {
            14 => hfsc(leaf),
            15 => hfsc(flows(leaf)),
            _ => {
                let mut fqc = Fqcodel::new();
                let q = flows(queue(1, 0, 0));
                need(fqc.addqueue(&q, Some(ifp)).ok(), "a queue");
                Discipline::FqCodel(fqc)
            }
        };
        ifq_attach(ifq, disc);

        let mut m = Some(unstash());
        if let Some(p) = &m {
            p.m_pkthdr().pf.qid.set(2);
        }
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let p = need(m.take(), "the packet");
                if ifq_enqueue(ifq, black_box(p)).is_err() {
                    eprintln!("net: ifq_enqueue refused the packet");
                    std::process::exit(1);
                }
                m = ifq_dequeue(ifq);
            }
            t.elapsed()
        });
        let m = need(m, "the packet");
        m.m_pkthdr().pf.qid.set(0);
        stash(m);
        report(row, r);

        // Freed with the kernel lock, as pf does.
        kernel_lock();
        ifq_attach_priq(ifq);
        kernel_unlock();
    }
}

/// N6.5e's rows of the interface's address list (`IF_ROWS[9..12]`): the walks and a change of
/// the list, over Internet address records (`malloc(9)` blocks
/// held by counted handles).
fn ifaddr_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use hal::sync::netlock::NetHeld;
    use kernel::net::if_::{if_attach, ifa_add, ifa_del, test_ifnet_fresh};
    use kernel::netinet::in_var::{InIfaddr, test_in_ifaddr};

    // Two interfaces: one of 1 address, one of 8, each list holding its records' creation
    // references; the bench keeps nothing else.
    let one = test_ifnet_fresh(b"bnch5", &BENCH_DRIVER);
    if_attach(one);
    let eight = test_ifnet_fresh(b"bnch4", &BENCH_DRIVER);
    if_attach(eight);
    {
        let w = NETLOCK.write();
        let net = need(NetHeld::of(&w), "the net lock");
        ifa_add(one, test_in_ifaddr(one, [10, 9, 0, 1], None, None), &net);
        for i in 1..=8u8 {
            ifa_add(
                eight,
                test_in_ifaddr(eight, [10, 8, 0, i], None, None),
                &net,
            );
        }
    }
    let walk = |ifp: &kernel::net::if_var::Ifnet, net: &NetHeld<'_>| -> usize {
        let r = net.reader();
        ifp.if_addrlist()
            .iter(&r)
            .filter(|ifa| InIfaddr::of(ifa).is_some())
            .count()
    };
    for (row, ifp, n) in [(IF_ROWS[9], one, 1), (IF_ROWS[10], eight, 8)] {
        if !wanted(row) {
            continue;
        }
        let shared = NETLOCK.read();
        let net = need(NetHeld::of(&shared), "the net lock");
        if walk(ifp, &net) != n {
            eprintln!("net: {row} walked another count");
            std::process::exit(1);
        }
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(walk(black_box(ifp), &net));
            }
            t.elapsed()
        });
        drop(shared);
        report(row, r);
    }
    if wanted(IF_ROWS[11]) {
        let ninth = test_in_ifaddr(eight, [10, 8, 0, 9], None, None);
        let w = NETLOCK.write();
        let net = need(NetHeld::of(&w), "the net lock");
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                ifa_add(eight, ninth.clone(), &net);
                black_box(ifa_del(eight, &ninth, &net));
            }
            t.elapsed()
        });
        if walk(eight, &net) != 8 {
            eprintln!("net: ifaddr.add_del.8 left another count");
            std::process::exit(1);
        }
        drop(net);
        drop(w);
        report(IF_ROWS[11], r);
    }
}

/// The routing rows (N6.3b2, decision 43 with U10), the same ops as the "before" rows on
/// LZ's shape (a scratch `#[ignore]` test of `bsd` at the base, over the same table).
const ROUTE_ROWS: [&str; 8] = [
    "rtable.match.4",
    "rtable.lookup",
    "rtalloc.cached",
    "rt_hash.mpath",
    "rtrequest.add.delete",
    "route.ref.unref",
    "route.isvalid",
    "rt_ifa.read",
];

/// The internet protocols' legs the rows reach (the multipath switches and route cache
/// counters of both families are the kernel's own: IPv4's since N6.4a, IPv6's since N6.5d,
/// `kernel::netinet::ip_var`'s and `kernel::netinet6::ip6_var`'s).
struct BenchInet;

impl kernel::net::if_::Inet for BenchInet {
    fn with_net_held(&self, f: &mut dyn FnMut(&hal::sync::netlock::NetHeld<'_>)) {
        // The rows that reach it (ND's solicitation, ARP's request) hold the net lock
        // detached.
        hal::sync::netlock::lend_detached(|n| f(n));
    }
}

/// The one [`BenchInet`].
static BENCH_INET: BenchInet = BenchInet;

/// A `sockaddr_in` of `a`.
fn sin(a: [u8; 4]) -> [u8; 16] {
    let mut s = [0u8; 16];
    s[0] = 16;
    s[1] = sysdefs::net::socket::AF_INET;
    s[4..8].copy_from_slice(&a);
    s
}

/// The view of a socket address the rows built.
fn sav(b: &[u8]) -> kernel::net::proto::SockaddrView<'_> {
    need(kernel::net::proto::SockaddrView::new(b), "a socket address")
}

/// The routing rows' requests: `dst`/`mask` through `gw` on `ifa` (`route add`'s).
fn route_info<'a>(
    dst: &'a [u8],
    mask: &'a [u8],
    gw: &'a [u8],
    ifa: &'a kernel::net::if_var::IfaddrRef,
) -> kernel::net::route::RtAddrinfo<'a> {
    use sysdefs::net::route::{
        RTAX_DST, RTAX_GATEWAY, RTAX_NETMASK, RTF_GATEWAY, RTF_STATIC, RTF_UP,
    };
    let mut info = kernel::net::route::RtAddrinfo::new();
    info.rti_info[RTAX_DST] = Some(sav(dst));
    info.rti_info[RTAX_NETMASK] = Some(sav(mask));
    info.rti_info[RTAX_GATEWAY] = Some(sav(gw));
    info.rti_ifa = Some(ifa);
    info.rti_flags = RTF_GATEWAY | RTF_STATIC | RTF_UP;
    info
}

fn route_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use hal::sync::netlock::NetHeld;
    use kernel::net::if_::{if_alloc_sadl, if_attach, if_test_reset, ifa_add, test_ifnet_fresh};
    use kernel::net::route::{
        Route, route_init, rt_hash, rt_ifa_add, rtlabel_test_reset, rtrequest, rtrequest_delete,
    };
    use kernel::net::rtable::{
        RtDom, rtable_init_doms, rtable_lookup, rtable_match, rtable_test_reset,
    };
    use sysdefs::net::route::{RTF_CONNECTED, RTF_MPATH, RTM_ADD, RTP_ANY, RTP_STATIC};

    if !ROUTE_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    // The C's `net.inet.ip.multipath` and `net.inet6.ip6.multipath` set, which `rt_hash`
    // reads.
    kernel::netinet::ip_var::IPMULTIPATH.store(1, Ordering::Relaxed);
    kernel::netinet6::ip6_var::IP6_MULTIPATH.store(1, Ordering::Relaxed);
    let _ = kernel::netinet::ip_input::IPV4_INPUT.set(kernel::net::if_::test_proto_count);
    if kernel::net::if_::register_inet(&BENCH_INET).is_err() {
        eprintln!("net: the internet protocols were registered already");
        std::process::exit(1);
    }
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    if_test_reset();
    rtable_test_reset();
    rtlabel_test_reset();
    route_init();
    rtable_init_doms(&[
        RtDom {
            family: sysdefs::net::socket::AF_INET,
            rtoffset: 4,
            maxplen: 32,
            sasize: 16,
        },
        RtDom {
            family: sysdefs::net::socket::AF_INET6,
            rtoffset: 8,
            maxplen: 128,
            sasize: 28,
        },
    ]);

    // One listed interface with 10.0.2.15/24, its link-level address (the connected route's
    // gateway).
    let ifp = test_ifnet_fresh(b"rtb0", &BENCH_DRIVER);
    ifp.if_flags
        .set(ifp.if_flags.get() | sysdefs::net::if_::IFF_UP | sysdefs::net::if_::IFF_BROADCAST);
    if_alloc_sadl(ifp);
    if_attach(ifp);
    let ifa = kernel::netinet::in_var::test_in_ifaddr(
        ifp,
        [10, 0, 2, 15],
        Some([255, 255, 255, 0]),
        None,
    );
    {
        let w = NETLOCK.write();
        ifa_add(ifp, ifa.clone(), &need(NetHeld::of(&w), "the net lock"));
    }
    let ifa = &ifa;

    let mask24 = sin([255, 255, 255, 0]);
    let mask0 = sin([0; 4]);
    let gw = sin([10, 0, 2, 2]);
    let net1 = sin([10, 1, 0, 0]);
    let net2 = sin([10, 2, 0, 0]);
    let net9 = sin([10, 9, 0, 0]);
    let any = sin([0; 4]);
    let host = sin([10, 2, 0, 77]);
    let host_addr = [10, 2, 0, 77];
    {
        let w = NETLOCK.write();
        let net = need(NetHeld::of(&w), "the net lock's witness");
        if rt_ifa_add(ifa, RTF_CONNECTED, sav(&sin([10, 0, 2, 0])), 0, &net).is_err() {
            eprintln!("net: the connected route");
            std::process::exit(1);
        }
        for dst in [&net1, &net2] {
            let mut info = route_info(dst, &mask24, &gw, ifa);
            if rtrequest(RTM_ADD, &mut info, 0, None, 0, &net).is_err() {
                eprintln!("net: a route through 10.0.2.2");
                std::process::exit(1);
            }
        }
        let mut info = route_info(&any, &mask0, &gw, ifa);
        if rtrequest(RTM_ADD, &mut info, 0, None, 0, &net).is_err() {
            eprintln!("net: the default route");
            std::process::exit(1);
        }
    }

    let r_lock = NETLOCK.read();
    let held = need(NetHeld::of(&r_lock), "the net lock's read witness");
    let found = need(rtable_match(0, sav(&host), None), "the route of 10.2.0.77");
    if found.rt_plen() != 24 || !found.dest_view().bytes().starts_with(&net2[..8]) {
        eprintln!("net: 10.2.0.77 matched another route");
        std::process::exit(1);
    }
    placement("rtentry 10.2.0.0/24", &*found);
    if wanted(ROUTE_ROWS[0]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                drop(black_box(rtable_match(0, black_box(sav(&host)), None)));
            }
            t.elapsed()
        });
        report(ROUTE_ROWS[0], r);
    }
    if wanted(ROUTE_ROWS[1]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                drop(black_box(rtable_lookup(
                    0,
                    black_box(sav(&net1)),
                    Some(sav(&mask24)),
                    None,
                    RTP_ANY,
                )));
            }
            t.elapsed()
        });
        report(ROUTE_ROWS[1], r);
    }
    if wanted(ROUTE_ROWS[2]) {
        let mut ro = Route::new();
        if ro.mpath4(host_addr, None, 0, &held).is_none() {
            eprintln!("net: no route to 10.2.0.77");
            std::process::exit(1);
        }
        let hit = kernel::netinet::ip_var::IpstatCounters::IpsRtcachehit as usize;
        let hits = kernel::netinet::ip_var::IPCOUNTERS.read()[hit];
        if ro.mpath4(host_addr, None, 0, &held).is_none()
            || kernel::netinet::ip_var::IPCOUNTERS.read()[hit] != hits + 1
        {
            eprintln!("net: the cache missed 10.2.0.77");
            std::process::exit(1);
        }
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(ro.mpath4(black_box(host_addr), None, 0, &held));
            }
            t.elapsed()
        });
        report(ROUTE_ROWS[2], r);
    }
    if wanted(ROUTE_ROWS[3]) {
        found.rt_flags.set(found.rt_flags.get() | RTF_MPATH);
        let src = [u32::from_ne_bytes([10, 0, 2, 15])];
        if rt_hash(&found, sav(&host), Some(&src)).is_none() {
            eprintln!("net: rt_hash of a multipath route answered none");
            std::process::exit(1);
        }
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(rt_hash(
                    &found,
                    black_box(sav(&host)),
                    Some(black_box(&src)),
                ));
            }
            t.elapsed()
        });
        found.rt_flags.set(found.rt_flags.get() & !RTF_MPATH);
        report(ROUTE_ROWS[3], r);
    }
    if wanted(ROUTE_ROWS[5]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                drop(black_box(hal::mem::pool::PoolArc::try_from_ref(black_box(
                    &*found,
                ))));
            }
            t.elapsed()
        });
        report(ROUTE_ROWS[5], r);
    }
    if wanted(ROUTE_ROWS[6]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(kernel::net::route::rtisvalid(Some(black_box(&*found))));
            }
            t.elapsed()
        });
        report(ROUTE_ROWS[6], r);
    }
    if wanted(ROUTE_ROWS[7]) {
        // N6.5e: a reader of the net cells made under the shared holding and the route's
        // `rt_ifa` read (its Internet record's address), as `ip_output` reads the source
        // address per packet.
        let read = |rt: &kernel::net::route::Rtentry| -> u32 {
            let r = held.reader();
            rt.ifa(&r)
                .and_then(kernel::netinet::in_var::InIfaddr::of)
                .map_or(0, |ia| ia.ia_addr.addr().s_addr)
        };
        if read(&found) != u32::from_ne_bytes([10, 0, 2, 15]) {
            eprintln!("net: rt_ifa.read read another address");
            std::process::exit(1);
        }
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(read(black_box(&*found)));
            }
            t.elapsed()
        });
        report(ROUTE_ROWS[7], r);
    }
    drop(held);
    drop(r_lock);
    if wanted(ROUTE_ROWS[4]) {
        // A sibling that stays: a delete frees the node, never the ART's tables.
        {
            let net91 = sin([10, 9, 1, 0]);
            let w = NETLOCK.write();
            let net = need(NetHeld::of(&w), "the net lock's witness");
            let mut info = route_info(&net91, &mask24, &gw, ifa);
            if rtrequest(RTM_ADD, &mut info, 0, None, 0, &net).is_err() {
                eprintln!("net: the sibling 10.9.1.0/24");
                std::process::exit(1);
            }
        }
        // Fewer ops: each one allocates and frees a route, its addresses and its node.
        const ADD_OPS: usize = 64 * 160;
        let r = measure(ADD_OPS, || {
            let mut spent = Duration::ZERO;
            let mut done = 0;
            while done < ADD_OPS {
                let w = NETLOCK.write();
                let net = need(NetHeld::of(&w), "the net lock's witness");
                let t = Instant::now();
                for _ in 0..64 {
                    let mut info = route_info(&net9, &mask24, &gw, ifa);
                    if rtrequest(RTM_ADD, &mut info, 0, None, 0, &net).is_err() {
                        eprintln!("net: RTM_ADD of 10.9.0.0/24");
                        std::process::exit(1);
                    }
                    let mut del = route_info(&net9, &mask24, &gw, ifa);
                    del.rti_info[sysdefs::net::route::RTAX_GATEWAY] = None;
                    if rtrequest_delete(&mut del, RTP_STATIC, ifp, None, 0, &net).is_err() {
                        eprintln!("net: the delete of 10.9.0.0/24");
                        std::process::exit(1);
                    }
                }
                spent += t.elapsed();
                drop(net);
                drop(w);
                done += 64;
                // The deferred releases, untimed.
                loop {
                    smr::idle();
                    if smr::collect().run(&NoOtherCpu) == 0 {
                        break;
                    }
                }
            }
            spent
        });
        report(ROUTE_ROWS[4], r);
    }
    drop(found);
}

/// bpf(4)'s rows (N6.3c1, decision 73).
const BPF_ROWS: [&str; 5] = [
    "bpf.mtap.none",
    "bpf.mtap.1",
    "bpf.mtap.1.reject",
    "bpf.filter.dns",
    "bpf.validate.512",
];

/// A batch of `bpf.mtap.1`'s captures that a 2 MiB buffer holds (96-byte records).
const BPF_CAPS: usize = 16_384;

/// `tcpdump -d 'ip and udp and dst port 53'` on Ethernet.
const BPF_DNS: [sysdefs::net::bpf::BpfInsn; 11] = {
    use sysdefs::net::bpf::{
        BPF_ABS, BPF_B, BPF_H, BPF_IND, BPF_JEQ, BPF_JMP, BPF_JSET, BPF_K, BPF_LD, BPF_LDX,
        BPF_MSH, BPF_RET, bpf_jump, bpf_stmt,
    };
    [
        bpf_stmt(BPF_LD | BPF_H | BPF_ABS, 12),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, 0x800, 0, 8),
        bpf_stmt(BPF_LD | BPF_B | BPF_ABS, 23),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, 17, 0, 6),
        bpf_stmt(BPF_LD | BPF_H | BPF_ABS, 20),
        bpf_jump(BPF_JMP | BPF_JSET | BPF_K, 0x1fff, 4, 0),
        bpf_stmt(BPF_LDX | BPF_B | BPF_MSH, 14),
        bpf_stmt(BPF_LD | BPF_H | BPF_IND, 16),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, 53, 0, 1),
        bpf_stmt(BPF_RET | BPF_K, 262_144),
        bpf_stmt(BPF_RET | BPF_K, 0),
    ]
};

/// A packet holding `bytes` in one mbuf.
fn bpf_packet(bytes: &[u8]) -> MbufBox {
    let mut m = need(m_gethdr(M_DONTWAIT, MT_DATA), "no mbuf");
    m.m_len().set(bytes.len() as u32);
    m.m_pkthdr().len.set(bytes.len() as i32);
    need(m.data_mut(), "a writable mbuf").copy_from_slice(bytes);
    m
}

fn bpf_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use hal::user::UserPtr;
    use kernel::fs::spec::CLONE_SHIFT;
    use kernel::net::bpf::{BpfPkt, bpf_mtap, bpfattach, bpfclose, bpfioctl, bpfopen};
    use kernel::net::bpf_filter::{_bpf_lfilter, bpf_validate};
    use kernel::net::if_::{if_attach, if_test_reset, test_ifnet_fresh};
    use sysdefs::base::types::makedev;
    use sysdefs::net::bpf::{
        BIOCFLUSH, BIOCGSTATS, BIOCSBLEN, BIOCSETF, BIOCSETIF, BPF_A, BPF_ABS, BPF_ADD, BPF_ALU,
        BPF_DIRECTION_IN, BPF_H, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_MAXBUFSIZE, BPF_RET, BPF_ST,
        BpfInsn, BpfProgram, BpfStat, DLT_EN10MB, bpf_jump, bpf_stmt,
    };
    use sysdefs::netinet::if_ether::ETHER_HDR_LEN;

    if !BPF_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    // The doubles' thread (bpfopen's), the mbufs, a fresh index map; the kernel lock, which
    // the cdev entry points and the attach run under, held for the run.
    let (_g, p) = kernel::fs::testfs::test_thread_cached(64 << 20, 64);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    if_test_reset();
    hal::sync::klock::kernel_lock();

    let quiet = test_ifnet_fresh(b"bnchq0", &BENCH_DRIVER);
    if_attach(quiet);
    bpfattach(&quiet.if_bpf, quiet, DLT_EN10MB, ETHER_HDR_LEN as u32);
    let frame: Vec<u8> = (0u8..64).collect();
    let m = bpf_packet(&frame);
    placement("ifnet", quiet);
    placement("mbuf", &*m);
    // A driver's tap site: the word tested, the tap called when it is set.
    let tap = |ifp: &'static kernel::net::if_var::Ifnet| {
        let w = &black_box(ifp).if_bpf;
        if w.is_set() {
            black_box(bpf_mtap(w, &m, BPF_DIRECTION_IN));
        }
    };

    if wanted(BPF_ROWS[0]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                tap(quiet);
            }
            t.elapsed()
        });
        report(BPF_ROWS[0], r);
    }

    // One listener: a 2 MiB buffer, the interface set, a program at a user address.
    let ifp = test_ifnet_fresh(b"bnch6", &BENCH_DRIVER);
    if_attach(ifp);
    bpfattach(&ifp.if_bpf, ifp, DLT_EN10MB, ETHER_HDR_LEN as u32);
    let dev = makedev(23, 5 << CLONE_SHIFT);
    need(bpfopen::<G>(dev, 0, 0, p).ok(), "bpfopen");
    let ioctl = |cmd: u64, data: &mut [u8]| need(bpfioctl::<G>(dev, cmd, data, 0, p).ok(), "ioctl");
    let mut size = (BPF_MAXBUFSIZE as u32).to_ne_bytes();
    ioctl(BIOCSBLEN, &mut size);
    let mut ifr = [0u8; 32];
    ifr[..5].copy_from_slice(b"bnch6");
    ioctl(BIOCSETIF, &mut ifr);
    let uprog = testutil::USER_BASE + 0x2_8000;
    let setf = |insn: BpfInsn| {
        need(
            UserPtr::<BpfInsn>::new(uprog).copyout_slice(&[insn]).ok(),
            "the program in user memory",
        );
        let prog = BpfProgram {
            bf_len: 1,
            _pad0: 0,
            bf_insns: uprog as u64,
        };
        let mut b = hal::user::bytes_of(core::slice::from_ref(&prog)).to_vec();
        ioctl(BIOCSETF, &mut b);
    };
    setf(bpf_stmt(BPF_RET | BPF_K, u32::MAX));

    if wanted(BPF_ROWS[1]) {
        let r = measure(BPF_CAPS, || {
            ioctl(BIOCFLUSH, &mut []);
            let t = Instant::now();
            for _ in 0..BPF_CAPS {
                tap(ifp);
            }
            t.elapsed()
        });
        report(BPF_ROWS[1], r);
        let mut st = [0u8; core::mem::size_of::<BpfStat>()];
        ioctl(BIOCGSTATS, &mut st);
        let st: BpfStat = need(hal::mem::pod::at(&st, 0), "the statistics");
        if st.bs_drop != 0 {
            eprintln!("net: bpf.mtap.1 dropped {} packets", st.bs_drop);
            std::process::exit(1);
        }
    }
    setf(bpf_stmt(BPF_RET | BPF_K, 0));
    if wanted(BPF_ROWS[2]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                tap(ifp);
            }
            t.elapsed()
        });
        report(BPF_ROWS[2], r);
    }
    need(bpfclose::<G>(dev, 0, 0, None).ok(), "bpfclose");

    if wanted(BPF_ROWS[3]) {
        let mut dns = vec![0u8; 42];
        dns[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        dns[14] = 0x45;
        dns[23] = 17;
        dns[36..38].copy_from_slice(&53u16.to_be_bytes());
        let dm = bpf_packet(&dns);
        let len = dns.len() as u32;
        if _bpf_lfilter(Some(&BPF_DNS), &BpfPkt::mbuf(&dm), len) != 262_144 {
            eprintln!("net: the DNS program rejects its frame");
            std::process::exit(1);
        }
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(_bpf_lfilter(
                    Some(black_box(&BPF_DNS[..])),
                    &BpfPkt::mbuf(&dm),
                    len,
                ));
            }
            t.elapsed()
        });
        report(BPF_ROWS[3], r);
    }

    if wanted(BPF_ROWS[4]) {
        let mut p512: Vec<BpfInsn> = (0..511)
            .map(|i| match i % 4 {
                0 => bpf_stmt(BPF_LD | BPF_H | BPF_ABS, 12),
                1 => bpf_stmt(BPF_ALU | BPF_ADD | BPF_K, 1),
                2 => bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, 7, 0, 0),
                _ => bpf_stmt(BPF_ST, 3),
            })
            .collect();
        p512.push(bpf_stmt(BPF_RET | BPF_A, 0));
        let maxbuf = BPF_MAXBUFSIZE as u32;
        if !bpf_validate(&p512, maxbuf) {
            eprintln!("net: the 512-instruction program is refused");
            std::process::exit(1);
        }
        let vops = OPS / 10;
        let r = measure(vops, || {
            let t = Instant::now();
            for _ in 0..vops {
                black_box(bpf_validate(black_box(&p512), maxbuf));
            }
            t.elapsed()
        });
        report(BPF_ROWS[4], r);
    }
}
/// The link layers' rows (N6.3c2, decision 43): Ethernet's input and output and the
/// loopback's round trip, each through the interface's driver as the stack reaches it; (N7.8d)
/// vlan(4)'s input and transmit over the Ethernet rows' interface as their parent.
const ETHER_ROWS: [&str; 7] = [
    "ether.input",
    "ether.output.hdrcmplt",
    "ether.output.unspec",
    "lo.output.input",
    "ether.output.inet",
    "vlan.input",
    "vlan.tx",
];

/// The Ethernet rows' driver: its output, input and rtrequest are the defaults (the link
/// layer's); its start leaves the packets queued, for the rows to take.
struct EtherBenchDriver;

impl kernel::net::if_var::NetDriver for EtherBenchDriver {
    fn ioctl(
        &self,
        _ifp: &'static kernel::net::if_var::Ifnet,
        _cmd: u64,
        _data: &mut [u8],
    ) -> Result<(), sysdefs::base::errno::Errno> {
        Ok(())
    }

    fn qstart(&self, _ifq: &'static kernel::net::ifq::Ifqueue) {}
}

static ETHER_BENCH_DRIVER: EtherBenchDriver = EtherBenchDriver;

/// A packet of `len` bytes starting `lead` bytes into its mbuf (room for a link header).
fn lead_packet(lead: usize, len: usize) -> MbufBox {
    let m = need(m_gethdr(M_DONTWAIT, MT_DATA), "no mbuf");
    m.set_data_off(lead);
    m.m_len().set(len as u32);
    m.m_pkthdr().len.set(len as i32);
    m
}

/// `m_data -= n` with the lengths, the inverse of `m_adj(m, n)` (a received frame's header
/// shown again for the next op).
fn unadj(m: &kernel::net::mbuf::Mbuf, n: usize) {
    m.set_data_off(m.data_off() - n);
    m.m_len().set(m.m_len().get() + n as u32);
    m.m_pkthdr().len.set(m.m_pkthdr().len.get() + n as i32);
}

fn ether_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use kernel::net::if_::{if_attach, if_test_reset};
    use kernel::net::if_ethersubr::{Arpcom, ether_ifattach};
    use kernel::net::if_loop::{LOOP_CLONER, loop_clone_create};
    use kernel::net::if_var::Netstack;
    use kernel::net::ifq::{ifiq_test_take, ifq_dequeue};
    use kernel::net::mbuf::ml_dequeue;
    use sysdefs::net::ethertypes::ETHERTYPE_IP;
    use sysdefs::net::if_::{
        IFF_BROADCAST, IFF_MULTICAST, IFF_RUNNING, IFF_SIMPLEX, IFNAMSIZ, IFXF_CLONED, IFXF_MPSAFE,
    };
    use sysdefs::net::socket::{AF_UNSPEC, pseudo_AF_HDRCMPLT};

    const OURS: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    const PEER: [u8; 6] = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];

    if !ETHER_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    // The route rows may have registered it first; the same double either way.
    let _ = kernel::net::if_::register_inet(&BENCH_INET);
    // IPv4's entry point (ip_init's, which the rows do not run): the double's protocol.
    let _ = kernel::netinet::ip_input::IPV4_INPUT.set(kernel::net::if_::test_proto_count);
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    if_test_reset();

    let ac: &'static Arpcom = Box::leak(Box::new(Arpcom::new()));
    let ifp: &'static kernel::net::if_var::Ifnet = &ac.ac_if;
    let mut name = [0u8; IFNAMSIZ];
    name[..6].copy_from_slice(b"bnche0");
    ifp.if_xname.set(name);
    if ifp.if_driver.set(&ETHER_BENCH_DRIVER).is_err() {
        eprintln!("net: a fresh interface with a driver");
        std::process::exit(1);
    }
    ifp.if_xflags.set(IFXF_MPSAFE | IFXF_CLONED);
    ifp.if_flags
        .set(IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST | IFF_RUNNING);
    ac.ac_enaddr.set(OURS);
    hal::sync::klock::kernel_lock();
    if_attach(ifp);
    ether_ifattach(ac);
    hal::sync::klock::kernel_unlock();
    let d = need(ifp.if_driver.get().copied(), "the driver");
    placement("arpcom", ac);
    let mut ns = Netstack::new(0);

    if wanted(ETHER_ROWS[0]) {
        // An IPv4 frame to us, 60 bytes, to the protocol's queue of the softnet's stack.
        let mut m = Some(lead_packet(2, 60));
        if let Some(p) = m.as_mut() {
            let data = need(p.data_mut(), "a writable mbuf");
            data[..6].copy_from_slice(&OURS);
            data[6..12].copy_from_slice(&PEER);
            data[12..14].copy_from_slice(&ETHERTYPE_IP.to_be_bytes());
            data[14] = 0x45;
        }
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let p = need(m.take(), "the frame");
                d.input(ifp, black_box(p), Some(&mut ns));
                let q = need(ml_dequeue(&mut ns.ns_proto), "the queued frame");
                unadj(&q, 14);
                m = Some(q);
            }
            t.elapsed()
        });
        report(ETHER_ROWS[0], r);
    }

    for (row, family) in [
        (1, pseudo_AF_HDRCMPLT),
        (2, AF_UNSPEC),
        (4, sysdefs::net::socket::AF_INET),
    ] {
        if !wanted(ETHER_ROWS[row]) {
            continue;
        }
        // The destination's header in sa_data, or (AF_INET) a multicast group that
        // arpresolve maps with no route; a 46-byte packet with room for the header.
        let mut sa = [0u8; 16];
        sa[0] = 16;
        sa[1] = family;
        let mut m = Some(lead_packet(32, 46));
        if family == sysdefs::net::socket::AF_INET {
            sa[4..8].copy_from_slice(&[224, 0, 0, 1]);
            if let Some(p) = m.as_ref() {
                p.m_flags().set(p.flags() | kernel::net::mbuf::M_MCAST);
            }
        } else {
            sa[2..8].copy_from_slice(&PEER);
            sa[8..14].copy_from_slice(&OURS);
            sa[14..16].copy_from_slice(&ETHERTYPE_IP.to_be_bytes());
        }
        let dst = sav(&sa);
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let p = need(m.take(), "the packet");
                if d.output(ifp, black_box(p), dst, None).is_err() {
                    eprintln!("net: ether_output refused the packet");
                    std::process::exit(1);
                }
                let q = need(ifq_dequeue(ifp.if_snd()), "the queued frame");
                m_adj(&q, 14);
                m = Some(q);
            }
            t.elapsed()
        });
        report(ETHER_ROWS[row], r);
    }

    if wanted(ETHER_ROWS[3]) {
        hal::sync::klock::kernel_lock();
        let made = loop_clone_create(&LOOP_CLONER, 0);
        hal::sync::klock::kernel_unlock();
        if made.is_err() {
            eprintln!("net: no lo0");
            std::process::exit(1);
        }
        let lo = need(
            kernel::net::if_::IFNETLIST
                .iter()
                .find(|i| i.if_xname.get()[..4] == *b"lo0\0"),
            "lo0 listed",
        );
        let ld = need(lo.if_driver.get().copied(), "lo0's driver");
        let a = sin([127, 0, 0, 1]);
        let dst = sav(&a);
        let mut m = Some(lead_packet(32, 60));
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let p = need(m.take(), "the packet");
                if ld.output(lo, black_box(p), dst, None).is_err() {
                    eprintln!("net: looutput refused the packet");
                    std::process::exit(1);
                }
                let mut ml = ifiq_test_take(lo.if_rcv());
                let q = need(ml_dequeue(&mut ml), "the looped packet");
                ld.input(lo, q, Some(&mut ns));
                m = Some(need(ml_dequeue(&mut ns.ns_proto), "the protocol's packet"));
            }
            t.elapsed()
        });
        report(ETHER_ROWS[3], r);
    }

    if wanted(ETHER_ROWS[5]) || wanted(ETHER_ROWS[6]) {
        vlan_rows(ifp, d, &mut ns, wanted, report);
    }
}

/// vlan(4)'s rows: `vlan0` at tag 5 over the Ethernet rows' interface `ifp0` (driver `d0`),
/// configured and brought up through `if_ioctl` as `ifconfig vlan0 vnetid 5 parent bnche0
/// up` would. `vlan.input` is a tagged frame through the parent's `ether_input` to the
/// vlan's input list (`vlan_input`, the tag's chain, the strip, `if_vinput`); `vlan.tx` is a
/// frame through the vlan's `enqueue` to the parent's send queue (`vlan_enqueue`,
/// `vlan_transmit`, the software tag's `vlan_inject`, `if_enqueue`). Each op writes the
/// frame's header back (18 or 12 bytes) for the next one.
fn vlan_rows(
    ifp0: &'static kernel::net::if_var::Ifnet,
    d0: &'static dyn kernel::net::if_var::NetDriver,
    ns: &mut kernel::net::if_var::Netstack,
    wanted: &dyn Fn(&str) -> bool,
    report: &dyn Fn(&str, (f64, f64, f64)),
) {
    use kernel::net::if_::{IFNETLIST, if_ioctl};
    use kernel::net::if_var::Cloner;
    use kernel::net::if_vlan::VLAN_CLONER;
    use kernel::net::ifq::ifq_dequeue;
    use kernel::net::mbuf::ml_dequeue;
    use sysdefs::net::ethertypes::{ETHERTYPE_IP, ETHERTYPE_VLAN};
    use sysdefs::net::if_::{IFCAP_VLAN_MTU, IFF_UP, IFNAMSIZ, IfParent, Ifreq};
    use sysdefs::net::sockio::{SIOCSIFFLAGS, SIOCSIFPARENT, SIOCSVNETID};

    const OURS: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    const PEER: [u8; 6] = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
    const TAG: u16 = 5;

    /// A request `T` named `name`, as `ifioctl` hands it to the driver.
    fn named<T: sysdefs::base::pod::AbiPod>(name: &[u8; IFNAMSIZ]) -> T {
        let mut r: T = hal::user::zeroed();
        hal::user::bytes_of_mut(core::slice::from_mut(&mut r))[..IFNAMSIZ].copy_from_slice(name);
        r
    }

    // The parent carries a full-sized tagged frame (the vlan keeps the parent's MTU).
    ifp0.if_capabilities
        .set(ifp0.if_capabilities.get() | IFCAP_VLAN_MTU);
    hal::sync::klock::kernel_lock();
    let made = VLAN_CLONER.create(0);
    hal::sync::klock::kernel_unlock();
    if made.is_err() {
        eprintln!("net: no vlan0");
        std::process::exit(1);
    }
    let vifp = need(
        IFNETLIST
            .iter()
            .find(|i| i.if_xname.get()[..6] == *b"vlan0\0"),
        "vlan0 listed",
    );
    let vd = need(vifp.if_driver.get().copied(), "vlan0's driver");
    let ioctl = |cmd: u64, data: &mut [u8]| {
        hal::sync::klock::kernel_lock();
        hal::sync::netlock::lock();
        let r = if_ioctl(vifp, cmd, data);
        hal::sync::netlock::unlock();
        hal::sync::klock::kernel_unlock();
        if let Err(e) = r {
            eprintln!("net: vlan0 refused the request {cmd:#x}: {e:?}");
            std::process::exit(1);
        }
    };
    let name = vifp.if_xname.get();
    let mut vnetid: Ifreq = named(&name);
    vnetid.set_ifr_vnetid(i64::from(TAG));
    ioctl(
        SIOCSVNETID,
        hal::user::bytes_of_mut(core::slice::from_mut(&mut vnetid)),
    );
    let mut parent: IfParent = named(&name);
    parent.ifp_parent[..6].copy_from_slice(b"bnche0");
    ioctl(
        SIOCSIFPARENT,
        hal::user::bytes_of_mut(core::slice::from_mut(&mut parent)),
    );
    // `ifioctl`'s SIOCSIFFLAGS sets the flag, then asks the driver.
    vifp.if_flags.set(vifp.if_flags.get() | IFF_UP);
    let mut flags: Ifreq = named(&name);
    ioctl(
        SIOCSIFFLAGS,
        hal::user::bytes_of_mut(core::slice::from_mut(&mut flags)),
    );

    if wanted(ETHER_ROWS[5]) {
        // An IPv4 frame to us at tag 5, 64 bytes; the vlan's untagged frame on the input list.
        let mut hdr = [0u8; 18];
        hdr[..6].copy_from_slice(&OURS);
        hdr[6..12].copy_from_slice(&PEER);
        hdr[12..14].copy_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
        hdr[14..16].copy_from_slice(&TAG.to_be_bytes());
        hdr[16..18].copy_from_slice(&ETHERTYPE_IP.to_be_bytes());
        let mut m = Some(lead_packet(2, 64));
        if let Some(p) = m.as_mut() {
            let data = need(p.data_mut(), "a writable mbuf");
            data[..18].copy_from_slice(&hdr);
            data[18] = 0x45;
        }
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let p = need(m.take(), "the frame");
                d0.input(ifp0, black_box(p), Some(&mut *ns));
                let mut q = need(ml_dequeue(&mut ns.ns_input), "the vlan's frame");
                unadj(&q, 4);
                need(q.data_mut(), "a writable mbuf")[..18].copy_from_slice(&hdr);
                m = Some(q);
            }
            t.elapsed()
        });
        report(ETHER_ROWS[5], r);
    }

    if wanted(ETHER_ROWS[6]) {
        // A 60-byte IPv4 frame with room for the tag; the parent's tagged frame on its send
        // queue, its addresses moved back over the tag.
        let mut m = Some(lead_packet(32, 60));
        if let Some(p) = m.as_mut() {
            let data = need(p.data_mut(), "a writable mbuf");
            data[..6].copy_from_slice(&PEER);
            data[6..12].copy_from_slice(&OURS);
            data[12..14].copy_from_slice(&ETHERTYPE_IP.to_be_bytes());
            data[14] = 0x45;
        }
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let p = need(m.take(), "the frame");
                if vd.enqueue(vifp, black_box(p)).is_err() {
                    eprintln!("net: vlan_enqueue refused the frame");
                    std::process::exit(1);
                }
                let mut q = need(ifq_dequeue(ifp0.if_snd()), "the tagged frame");
                need(q.data_mut(), "a writable mbuf").copy_within(0..12, 4);
                m_adj(&q, 4);
                m = Some(q);
            }
            t.elapsed()
        });
        report(ETHER_ROWS[6], r);
    }
}

/// The IPv4 rows (N6.4a).
const INET_ROWS: [&str; 3] = ["in.cksum.1500", "in4.cksum.40", "ip.output.lo"];

fn inet_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use hal::sync::netlock::NetHeld;
    use kernel::net::if_::if_test_reset;
    use kernel::net::if_loop::{LOOP_CLONER, loop_clone_create};
    use kernel::net::ifq::ifiq_test_take;
    use kernel::net::mbuf::{m_devget, ml_dequeue};
    use kernel::net::route::Route;
    use kernel::netinet::in_cksum::in_cksum;
    use kernel::netinet::in4_cksum::in4_cksum;
    use kernel::netinet::ip_output::ip_output;
    use sysdefs::net::sockio::SIOCAIFADDR;

    if !INET_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let _ = kernel::net::if_::register_inet(&BENCH_INET);
    // IPv4's entry point (ip_init's, which the rows do not run): the double's protocol.
    let _ = kernel::netinet::ip_input::IPV4_INPUT.set(kernel::net::if_::test_proto_count);
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    if_test_reset();
    kernel::net::rtable::rtable_test_reset();
    kernel::net::route::rtlabel_test_reset();
    kernel::net::route::route_init();
    kernel::net::rtable::rtable_init_doms(&[kernel::net::rtable::RtDom {
        family: sysdefs::net::socket::AF_INET,
        rtoffset: 4,
        maxplen: 32,
        sasize: 16,
    }]);
    kernel::netinet::ip_id::ip_randomid_init();

    if wanted(INET_ROWS[0]) {
        let bytes: Vec<u8> = (0..1500u32).map(|i| (i * 7 + 3) as u8).collect();
        let m = need(m_devget(&bytes, 0), "a 1500-byte packet");
        // The packet borrowed once, `&Mbuf`, as bsd's row passes its `&'static Mbuf`
        // (`black_box(&m)` of the box would put the handle's load in every op).
        let mr: &kernel::net::mbuf::Mbuf = &m;
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(in_cksum(black_box(mr), 1500));
            }
            t.elapsed()
        });
        report(INET_ROWS[0], r);
    }
    if wanted(INET_ROWS[1]) {
        let mut bytes = [0u8; 40];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&40u16.to_be_bytes());
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&[10, 0, 2, 15]);
        bytes[16..20].copy_from_slice(&[10, 0, 2, 2]);
        bytes[32] = 0x50;
        let m = need(m_devget(&bytes, 0), "a 40-byte segment");
        let mr: &kernel::net::mbuf::Mbuf = &m;
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(in4_cksum(black_box(mr), 6, 20, 20));
            }
            t.elapsed()
        });
        report(INET_ROWS[1], r);
    }
    if wanted(INET_ROWS[2]) {
        hal::sync::klock::kernel_lock();
        let made = loop_clone_create(&LOOP_CLONER, 0);
        hal::sync::klock::kernel_unlock();
        if made.is_err() {
            eprintln!("net: no lo0");
            std::process::exit(1);
        }
        let lo = need(
            kernel::net::if_::IFNETLIST
                .iter()
                .find(|i| i.if_xname.get()[..4] == *b"lo0\0"),
            "lo0 listed",
        );
        // ifconfig lo0 inet 127.0.0.1/8
        let mut req = [0u8; 64];
        req[16..18].copy_from_slice(&[16, 2]);
        req[20..24].copy_from_slice(&[127, 0, 0, 1]);
        req[48..50].copy_from_slice(&[16, 2]);
        req[52..56].copy_from_slice(&[255, 0, 0, 0]);
        if kernel::netinet::in_::in_ioctl(SIOCAIFADDR, &mut req, Some(lo), true).is_err() {
            eprintln!("net: lo0 refused 127.0.0.1");
            std::process::exit(1);
        }
        let mut p = [0u8; 64];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&64u16.to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&[127, 0, 0, 1]);
        p[16..20].copy_from_slice(&[127, 0, 0, 1]);
        let mut m = Some(need(m_devget(&p, 0), "a 64-byte packet"));
        let w = NETLOCK.write();
        let net = need(NetHeld::of(&w), "the net lock");
        let mut ro = Route::new();
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let q = need(m.take(), "the packet");
                if ip_output(black_box(q), None, Some(&mut ro), 0, None, None, 0, &net).is_err() {
                    eprintln!("net: ip_output refused the packet");
                    std::process::exit(1);
                }
                let mut ml = ifiq_test_take(lo.if_rcv());
                m = Some(need(ml_dequeue(&mut ml), "the looped packet"));
            }
            t.elapsed()
        });
        report(INET_ROWS[2], r);
    }
}

/// The IPv4 input rows (N6.4c2).
const IP_INPUT_ROWS: [&str; 3] = ["ip.input.deliver", "ip.input.enqueue", "ip.reass.2"];

/// The input rows' `inetsw[]`: a UDP entry (`PR_MPINPUT`: delivered in place by `ip_ours`
/// under the shared net lock), a TCP entry (without it: queued for `ipintr`) and the raw
/// wildcard `ip_init` wants, each taking its packet into the stash (a transport at no cost
/// of its own beyond a thread-local push).
struct BenchTransport {
    /// `pr_type`.
    ty: i16,
    /// `pr_protocol`.
    proto: i16,
    /// `pr_flags`.
    flags: i16,
    /// An entry of `inet6sw[]` (`inet6domain`'s), else of `inetsw[]`.
    v6: bool,
}

/// The UDP entry.
static BENCH_UDP_IN: BenchTransport = BenchTransport {
    ty: sysdefs::net::socket::SOCK_DGRAM as i16,
    proto: sysdefs::netinet::in_::IPPROTO_UDP as i16,
    flags: kernel::net::proto::PR_ATOMIC
        | kernel::net::proto::PR_ADDR
        | kernel::net::proto::PR_MPINPUT,
    v6: false,
};
/// The TCP entry.
static BENCH_TCP_IN: BenchTransport = BenchTransport {
    ty: sysdefs::net::socket::SOCK_STREAM as i16,
    proto: sysdefs::netinet::in_::IPPROTO_TCP as i16,
    flags: kernel::net::proto::PR_CONNREQUIRED,
    v6: false,
};
/// The raw wildcard.
static BENCH_RAW_IN: BenchTransport = BenchTransport {
    ty: sysdefs::net::socket::SOCK_RAW as i16,
    proto: 0,
    flags: kernel::net::proto::PR_ATOMIC | kernel::net::proto::PR_ADDR,
    v6: false,
};
/// The table.
static BENCH_IP_SW: [&dyn kernel::net::proto::Protocol<G>; 3] =
    [&BENCH_UDP_IN, &BENCH_TCP_IN, &BENCH_RAW_IN];

impl kernel::net::proto::Protocol<G> for BenchTransport {
    fn domain(&self) -> &'static dyn Domain<G> {
        if self.v6 {
            return &kernel::netinet6::in6_proto::Inet6Domain::<G>::NEW;
        }
        &kernel::netinet::in_proto::InetDomain::<G>::NEW
    }
    fn ty(&self) -> i16 {
        self.ty
    }
    fn protocol(&self) -> i16 {
        self.proto
    }
    fn flags(&self) -> i16 {
        self.flags
    }
    fn usrreqs(&self) -> Option<&'static dyn kernel::net::proto::Usrreqs<G>> {
        None
    }
    fn input(
        &self,
        mp: &mut Option<MbufBox>,
        _offp: &mut i32,
        _proto: i32,
        _af: i32,
        _ns: Option<&mut kernel::net::if_var::Netstack>,
        _net: &hal::sync::netlock::NetHeld<'_>,
    ) -> i32 {
        if let Some(m) = mp.take() {
            stash(m);
        }
        sysdefs::netinet::in_::IPPROTO_DONE
    }
}

/// An IPv4 packet of protocol `p` from 127.0.0.1 to 127.0.0.1, `len` bytes in all, `id` its
/// `ip_id` and `off` its `ip_off` (`IP_MF` and the offset in 8-byte units), its header's sum
/// computed.
fn loop_packet(p: u8, id: u16, off: u16, len: u16) -> Vec<u8> {
    let mut b = vec![0u8; usize::from(len)];
    b[0] = 0x45;
    b[2..4].copy_from_slice(&len.to_be_bytes());
    b[4..6].copy_from_slice(&id.to_be_bytes());
    b[6..8].copy_from_slice(&off.to_be_bytes());
    b[8] = 64;
    b[9] = p;
    b[12..16].copy_from_slice(&[127, 0, 0, 1]);
    b[16..20].copy_from_slice(&[127, 0, 0, 1]);
    let mut sum: u32 = b[..20]
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    b[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    b
}

fn ip_input_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use hal::sync::netlock::NetHeld;
    use kernel::net::if_::if_test_reset;
    use kernel::net::if_loop::{LOOP_CLONER, loop_clone_create};
    use kernel::net::if_var::Netstack;
    use kernel::net::mbuf::m_devget;
    use kernel::netinet::ip_input::{ip_init, ipintr, ipv4_input};
    use sysdefs::net::sockio::SIOCAIFADDR;
    use sysdefs::netinet::in_::{IPPROTO_TCP, IPPROTO_UDP};
    use sysdefs::netinet::ip::IP_MF;

    if !IP_INPUT_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let _ = kernel::net::if_::register_inet(&BENCH_INET);
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    if_test_reset();
    kernel::net::rtable::rtable_test_reset();
    kernel::net::route::rtlabel_test_reset();
    kernel::net::route::route_init();
    kernel::net::rtable::rtable_init_doms(&[kernel::net::rtable::RtDom {
        family: sysdefs::net::socket::AF_INET,
        rtoffset: 4,
        maxplen: 32,
        sasize: 16,
    }]);
    // The glue's inetsw[] and ip_init (the pools of the reassembly, ip_protox[]).
    kernel::netinet::in_proto::inetsw_set::<G>(&BENCH_IP_SW);
    ip_init::<G>();

    hal::sync::klock::kernel_lock();
    let made = loop_clone_create(&LOOP_CLONER, 0);
    hal::sync::klock::kernel_unlock();
    if made.is_err() {
        eprintln!("net: no lo0");
        std::process::exit(1);
    }
    let lo = need(
        kernel::net::if_::IFNETLIST
            .iter()
            .find(|i| i.if_xname.get()[..4] == *b"lo0\0"),
        "lo0 listed",
    );
    // ifconfig lo0 inet 127.0.0.1/8
    let mut req = [0u8; 64];
    req[16..18].copy_from_slice(&[16, 2]);
    req[20..24].copy_from_slice(&[127, 0, 0, 1]);
    req[48..50].copy_from_slice(&[16, 2]);
    req[52..56].copy_from_slice(&[255, 0, 0, 0]);
    if kernel::netinet::in_::in_ioctl(SIOCAIFADDR, &mut req, Some(lo), true).is_err() {
        eprintln!("net: lo0 refused 127.0.0.1");
        std::process::exit(1);
    }
    let w = NETLOCK.write();
    let net = need(NetHeld::of(&w), "the net lock");
    let mut ns = Netstack::new(0);

    for (row, p) in [(0, IPPROTO_UDP), (1, IPPROTO_TCP)] {
        if !wanted(IP_INPUT_ROWS[row]) {
            continue;
        }
        let mut m = Some(need(
            m_devget(&loop_packet(p as u8, 1, 0, 64), 0),
            "a 64-byte packet",
        ));
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let q = need(m.take(), "the packet");
                ipv4_input::<G>(lo, black_box(q), Some(&mut ns), &net);
                if row == 1 {
                    ipintr::<G>(&net);
                }
                m = Some(unstash());
            }
            t.elapsed()
        });
        report(IP_INPUT_ROWS[row], r);
    }
    if wanted(IP_INPUT_ROWS[2]) {
        // A 56-byte UDP datagram in two fragments: 32 data bytes with IP_MF, then 24 at 32.
        let first = loop_packet(IPPROTO_UDP as u8, 7, IP_MF, 20 + 32);
        let last = loop_packet(IPPROTO_UDP as u8, 7, 32 / 8, 20 + 24);
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let a = need(m_devget(&first, 0), "the first fragment");
                let b = need(m_devget(&last, 0), "the last fragment");
                ipv4_input::<G>(lo, black_box(a), Some(&mut ns), &net);
                ipv4_input::<G>(lo, black_box(b), Some(&mut ns), &net);
                drop(unstash());
            }
            t.elapsed()
        });
        report(IP_INPUT_ROWS[2], r);
    }
    drop(net);
    drop(w);
}

/// The ARP rows (N6.4b): `arpresolve` of a resolved entry (the C's `rt_expire` test, the
/// gateway's `sdl_alen` and the 6-byte copy; the kernel's `with_gateway` read), and of one
/// being asked for (the packet queued on the record's hold queue under `arp_mtx`, the oldest
/// dropped past `LA_HOLD_QUEUE`: a control row, its packet made per op).
const ARP_ROWS: [&str; 2] = ["arp.resolve.hit", "arp.resolve.miss"];

fn arp_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use hal::sync::netlock::NetHeld;
    use kernel::net::if_::{if_attach, if_test_reset};
    use kernel::net::if_ethersubr::{Arpcom, ether_ifattach};
    use kernel::net::mbuf::m_devget;
    use kernel::net::route::{RT_RESOLVE, rtalloc};
    use kernel::netinet::if_ether::{arpinit, arpresolve, in_arpinput};
    use sysdefs::net::ethertypes::ETHERTYPE_IP;
    use sysdefs::net::if_::{
        IFF_BROADCAST, IFF_MULTICAST, IFF_RUNNING, IFF_SIMPLEX, IFF_UP, IFNAMSIZ, IFXF_CLONED,
        IFXF_MPSAFE,
    };
    use sysdefs::net::if_arp::{ARPHRD_ETHER, ARPOP_REPLY, Arphdr};
    use sysdefs::net::sockio::SIOCAIFADDR;
    use sysdefs::netinet::if_ether::EtherArp;

    const OURS: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x57];
    const PEER: [u8; 6] = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcd];

    if !ARP_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let _ = kernel::net::if_::register_inet(&BENCH_INET);
    // IPv4's entry point (ip_init's, which the rows do not run): the double's protocol.
    let _ = kernel::netinet::ip_input::IPV4_INPUT.set(kernel::net::if_::test_proto_count);
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    if_test_reset();
    kernel::net::rtable::rtable_test_reset();
    kernel::net::route::rtlabel_test_reset();
    kernel::net::route::route_init();
    kernel::net::rtable::rtable_init_doms(&[kernel::net::rtable::RtDom {
        family: sysdefs::net::socket::AF_INET,
        rtoffset: 4,
        maxplen: 32,
        sasize: 16,
    }]);
    kernel::netinet::ip_id::ip_randomid_init();
    kernel::netinet::if_ether::arp_test_reset();
    arpinit::<G>();
    // A route cloned at uptime 0 reads as a permanent entry.
    kernel::time::tc::TIME_UPTIME.fetch_max(1000, Ordering::Relaxed);

    // An Ethernet interface with 10.0.2.15/24 (the ether rows' driver: frames stay queued).
    let ac: &'static Arpcom = Box::leak(Box::new(Arpcom::new()));
    let ifp: &'static kernel::net::if_var::Ifnet = &ac.ac_if;
    let mut name = [0u8; IFNAMSIZ];
    name[..6].copy_from_slice(b"bncha0");
    ifp.if_xname.set(name);
    if ifp.if_driver.set(&ETHER_BENCH_DRIVER).is_err() {
        eprintln!("net: a fresh interface with a driver");
        std::process::exit(1);
    }
    ifp.if_xflags.set(IFXF_MPSAFE | IFXF_CLONED);
    ifp.if_flags
        .set(IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST | IFF_RUNNING | IFF_UP);
    ac.ac_enaddr.set(OURS);
    hal::sync::klock::kernel_lock();
    if_attach(ifp);
    ether_ifattach(ac);
    hal::sync::klock::kernel_unlock();
    let mut req = [0u8; 64];
    req[16..18].copy_from_slice(&[16, sysdefs::net::socket::AF_INET]);
    req[20..24].copy_from_slice(&[10, 0, 2, 15]);
    req[48..50].copy_from_slice(&[16, sysdefs::net::socket::AF_INET]);
    req[52..56].copy_from_slice(&[255, 255, 255, 0]);
    if kernel::netinet::in_::in_ioctl(SIOCAIFADDR, &mut req, Some(ifp), true).is_err() {
        eprintln!("net: bncha0 refused 10.0.2.15");
        std::process::exit(1);
    }

    // 10.0.2.2 resolved by its reply to us; 10.0.2.99 cloned and never answered.
    let ea = EtherArp {
        ea_hdr: Arphdr {
            ar_hrd: ARPHRD_ETHER.to_be(),
            ar_pro: ETHERTYPE_IP.to_be(),
            ar_hln: 6,
            ar_pln: 4,
            ar_op: ARPOP_REPLY.to_be(),
        },
        arp_sha: PEER,
        arp_spa: [10, 0, 2, 2],
        arp_tha: OURS,
        arp_tpa: [10, 0, 2, 15],
    };
    let mut b = [0u8; 28];
    let _ = hal::mem::pod::put(&mut b, 0, &ea);
    let gw = sin([10, 0, 2, 2]);
    let far = sin([10, 0, 2, 99]);
    let (hit, miss) = {
        let w = NETLOCK.write();
        let net = need(NetHeld::of(&w), "the net lock");
        let m = need(m_devget(&b, 0), "a reply");
        m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
        in_arpinput(ifp, m, &net);
        (
            need(rtalloc(sav(&gw), 0, 0, &net), "the resolved entry"),
            need(rtalloc(sav(&far), RT_RESOLVE, 0, &net), "the cloned entry"),
        )
    };

    // `arpresolve`'s callers hold the net lock (`ether_output` under `ip_output`'s
    // `NET_LOCK`): a miss's request reads the route's `rt_ifa` (a net cell since N6.5e)
    // under the proof `BenchInet::with_net_held` lends from it. Taken detached for both rows,
    // outside the timing.
    hal::sync::netlock::lock();
    if wanted(ARP_ROWS[0]) {
        let dst = sav(&gw);
        let mut desten = [0u8; 6];
        let mut m = Some(lead_packet(32, 46));
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let p = need(m.take(), "the packet");
                match arpresolve(ifp, Some(&hit), black_box(p), dst, &mut desten) {
                    Ok(p) => m = Some(p),
                    Err(_) => {
                        eprintln!("net: arpresolve missed a resolved entry");
                        std::process::exit(1);
                    }
                }
            }
            t.elapsed()
        });
        if desten != PEER {
            eprintln!("net: arpresolve answered another address");
            std::process::exit(1);
        }
        report(ARP_ROWS[0], r);
    }
    if wanted(ARP_ROWS[1]) {
        let dst = sav(&far);
        let mut desten = [0u8; 6];
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let p = lead_packet(32, 46);
                if arpresolve(ifp, Some(&miss), black_box(p), dst, &mut desten).is_ok() {
                    eprintln!("net: arpresolve resolved an unanswered entry");
                    std::process::exit(1);
                }
            }
            t.elapsed()
        });
        report(ARP_ROWS[1], r);
    }
    hal::sync::netlock::unlock();
}
const INPCB_ROWS: [&str; 3] = ["inpcb.lookup.hash", "inpcb.ref.unref", "inpcb.sotoinpcb"];

fn inpcb_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use kernel::net::socket::{SoInit, soalloc};
    use kernel::netinet::in_pcb::{
        Inpcbtable, in_init, in_pcballoc, in_pcbinit, in_pcblookup, in_pcbrehash,
    };
    use sysdefs::netinet::in_::InAddr;

    const PCBS: u16 = 1024;

    if !INPCB_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    // The doubles' thread (`curproc`: `in_pcballoc` reads its routing table), the mbufs, the
    // socket pools and the "inpcb" pool, held for the run.
    let (_g, _p) = kernel::fs::testfs::test_thread_cached(64 << 20, 64);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    kernel::net::domain::soinit::<G>();
    in_init::<G>();
    let t: &'static Inpcbtable<G> = Box::leak(Box::new(Inpcbtable::new()));
    in_pcbinit(t, 16);

    let addr = |b: [u8; 4]| InAddr {
        s_addr: u32::from_ne_bytes(b),
    };
    let quad = |i: u16| {
        (
            addr([10, 0, (i >> 8) as u8, i as u8]),
            (1024 + i).to_be(),
            addr([10, 1, 0, 1]),
            53u16.to_be(),
        )
    };
    let mut pcbs = Vec::new();
    for i in 0..PCBS {
        let so = need(
            soalloc(
                &kernel::netinet::in_proto::UdpProtocol::<G>::NEW,
                kernel::net::mbuf::M_WAIT,
                SoInit {
                    so_type: sysdefs::net::socket::SOCK_DGRAM,
                    state: 0,
                    options: 0,
                    linger: 0,
                    timeo: 0,
                    euid: 0,
                    ruid: 0,
                    egid: 0,
                    rgid: 0,
                    cpid: 1,
                },
            ),
            "a socket",
        );
        let inp = need(in_pcballoc(&so, t, kernel::net::mbuf::M_WAIT).ok(), "a pcb");
        let (l, lp, f, fp) = quad(i);
        {
            let mut g = t.lock();
            inp.set_laddr(&g, l);
            inp.set_lport(&g, lp);
            inp.set_faddr(&g, f);
            inp.set_fport(&g, fp);
            in_pcbrehash(&mut g, &inp);
        }
        pcbs.push((so, inp));
    }

    if wanted(INPCB_ROWS[0]) {
        let (l, lp, f, fp) = quad(PCBS / 2);
        let r = measure(OPS, || {
            let t0 = Instant::now();
            for _ in 0..OPS {
                let hit = in_pcblookup(t, black_box(f), fp, black_box(l), lp, 0);
                if hit.is_none() {
                    eprintln!("net: in_pcblookup missed");
                    std::process::exit(1);
                }
                drop(black_box(hit));
            }
            t0.elapsed()
        });
        report(INPCB_ROWS[0], r);
    }
    if wanted(INPCB_ROWS[1]) {
        let inp = &pcbs[0].1;
        let r = measure(OPS, || {
            let t0 = Instant::now();
            for _ in 0..OPS {
                drop(black_box(black_box(inp).clone()));
            }
            t0.elapsed()
        });
        report(INPCB_ROWS[1], r);
    }
    if wanted(INPCB_ROWS[2]) {
        let so = &pcbs[0].0;
        let want = core::ptr::from_ref::<kernel::netinet::in_pcb::Inpcb<G>>(&pcbs[0].1).addr();
        let r = measure(OPS, || {
            let t0 = Instant::now();
            for _ in 0..OPS {
                let so = black_box(so);
                let w = if so.dom_family() == i32::from(sysdefs::net::socket::AF_INET) {
                    so.legacy_pcb()
                } else {
                    0
                };
                if black_box(w) != want {
                    eprintln!("net: so_pcb names another pcb");
                    std::process::exit(1);
                }
            }
            t0.elapsed()
        });
        report(INPCB_ROWS[2], r);
    }
    // The pcbs and sockets stay in the doubles' memory, which the next fixture forgets.
    core::mem::forget(pcbs);
}
const SYNCACHE_ROWS: [&str; 1] = ["syncache.add.lookup"];

fn syncache_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use kernel::net::socket::{SoInit, soalloc};
    use kernel::netinet::in_pcb::{Inpcbtable, in_init, in_pcballoc, in_pcbinit, in_pcbsolock};
    use kernel::netinet::tcp_subr::{tcp_init, tcp_newtcpcb};
    use kernel::netinet::tcp_syncache::{
        syn_cache_alloc, syn_cache_insert, syn_cache_lock, syn_cache_lookup, syn_cache_rm,
        syn_cache_timer_set,
    };
    use kernel::netinet::tcp_var::{ScListener, SynCacheInit};

    if !SYNCACHE_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let (_g, _p) = kernel::fs::testfs::test_thread_cached(64 << 20, 64);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    kernel::net::domain::soinit::<G>();
    in_init::<G>();
    tcp_init::<G>();
    let t: &'static Inpcbtable<G> = Box::leak(Box::new(Inpcbtable::new()));
    in_pcbinit(t, 16);
    let so = need(
        soalloc(
            &kernel::netinet::in_proto::UdpProtocol::<G>::NEW,
            kernel::net::mbuf::M_WAIT,
            SoInit {
                so_type: sysdefs::net::socket::SOCK_DGRAM,
                state: 0,
                options: 0,
                linger: 0,
                timeo: 0,
                euid: 0,
                ruid: 0,
                egid: 0,
                rgid: 0,
                cpid: 1,
            },
        ),
        "a socket",
    );
    let inp = need(in_pcballoc(&so, t, kernel::net::mbuf::M_WAIT).ok(), "a pcb");
    let sa = |a: [u8; 4], port: u16| {
        let mut s = [0u8; 28];
        s[0] = 16;
        s[1] = sysdefs::net::socket::AF_INET;
        s[2..4].copy_from_slice(&port.to_be_bytes());
        s[4..8].copy_from_slice(&a);
        s
    };
    let (src, dst) = (sa([10, 0, 0, 2], 40000), sa([10, 0, 0, 1], 80));

    let w = NETLOCK.read();
    let net = need(hal::sync::netlock::NetHeld::of(&w), "the net lock");
    let mut solocked = need(in_pcbsolock(&inp, &net), "the listener's lock");
    let mut il = need(solocked.inet(), "a kernel protocol's lock");
    let tp = need(
        tcp_newtcpcb(&inp, &mut il, kernel::net::mbuf::M_WAIT),
        "a control block",
    );
    let init = SynCacheInit {
        sc_src: src,
        sc_dst: dst,
        sc_irs: 1,
        sc_iss: 2,
        sc_win: 16384,
        sc_ourmaxseg: 1460,
        sc_request_r_scale: 15,
        ..SynCacheInit::default()
    };

    if wanted(SYNCACHE_ROWS[0]) {
        let r = measure(OPS, || {
            let t0 = Instant::now();
            for _ in 0..OPS {
                let sc = need(
                    syn_cache_alloc(&inp, || (black_box(init), ScListener::default())),
                    "an entry",
                );
                syn_cache_timer_set(&sc);
                let mut tossed = None;
                let mut g = syn_cache_lock::<G>();
                syn_cache_insert(&mut g, &sc, &tp, &mut tossed);
                let hit = syn_cache_lookup(&mut g, black_box(&src), &dst, 0);
                let Some(hit) = hit else {
                    eprintln!("net: syn_cache_lookup missed");
                    std::process::exit(1);
                };
                let removed = syn_cache_rm(&mut g, &hit);
                drop(g);
                drop(black_box((removed, hit, tossed, sc)));
            }
            t0.elapsed()
        });
        report(SYNCACHE_ROWS[0], r);
    }
    // The listener closed and freed; the socket and pcb stay in the doubles' memory, which
    // the next fixture forgets.
    let closed = kernel::netinet::tcp_subr::tcp_close(tp);
    kernel::netinet::tcp_subr::tcp_free(&inp, &mut il.pcb, closed);
    drop(il);
    drop(solocked);
    drop(w);
    core::mem::forget((so, inp));
}
const TCP_ROWS: [&str; 3] = [
    "tcp.output.segment",
    "tcp.timer.arm.disarm",
    "tcp.usr.send.lo",
];

/// The TCP output rows (N6.6a3): see the file's documentation.
fn tcp_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use hal::sync::netlock::NetHeld;
    use kernel::net::if_loop::{LOOP_CLONER, loop_clone_create};
    use kernel::net::ifq::ifiq_test_take;
    use kernel::net::mbuf::{M_WAIT, MT_DATA, m_gethdr, ml_dequeue};
    use kernel::net::socket::{SoInit, soalloc, soreserve};
    use kernel::netinet::in_pcb::{
        Inpcbtable, in_init, in_pcballoc, in_pcbinit, in_pcbrehash, in_pcbsolock,
    };
    use kernel::netinet::tcp_fsm::TCPS_ESTABLISHED;
    use kernel::netinet::tcp_input::tcp_mss;
    use kernel::netinet::tcp_output::tcp_output;
    use kernel::netinet::tcp_subr::{tcp_newtcpcb, tcp_template};
    use kernel::netinet::tcp_timer::{TCPT_KEEP, TCPT_REXMT, tcp_timer_arm, tcp_timer_disarm};
    use kernel::netinet::tcp_usrreq::tcp_send;
    use kernel::netinet::tcp_var::intotcpcb;
    use sysdefs::base::endian::htons;
    use sysdefs::net::sockio::SIOCAIFADDR;
    use sysdefs::netinet::in_::InAddr;

    if !TCP_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let (_g, _p) = kernel::fs::testfs::test_thread_cached(64 << 20, 64);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    let _ = kernel::net::if_::register_inet(&BENCH_INET);
    // IPv4's entry point (ip_init's, which the rows do not run): the double's protocol.
    let _ = kernel::netinet::ip_input::IPV4_INPUT.set(kernel::net::if_::test_proto_count);
    kernel::net::if_::if_test_reset();
    kernel::net::rtable::rtable_test_reset();
    kernel::net::route::rtlabel_test_reset();
    kernel::net::route::route_init();
    kernel::net::rtable::rtable_init_doms(&[kernel::net::rtable::RtDom {
        family: sysdefs::net::socket::AF_INET,
        rtoffset: 4,
        maxplen: 32,
        sasize: 16,
    }]);
    kernel::netinet::ip_id::ip_randomid_init();
    kernel::net::domain::soinit::<G>();
    in_init::<G>();
    kernel::netinet::tcp_subr::tcp_init::<G>();

    // lo0 with 127.0.0.1/8, as the ip.output.lo row makes it.
    hal::sync::klock::kernel_lock();
    let made = loop_clone_create(&LOOP_CLONER, 0);
    hal::sync::klock::kernel_unlock();
    if made.is_err() {
        eprintln!("net: no lo0");
        std::process::exit(1);
    }
    let lo = need(
        kernel::net::if_::IFNETLIST
            .iter()
            .find(|i| i.if_xname.get()[..4] == *b"lo0\0"),
        "lo0 listed",
    );
    let mut req = [0u8; 64];
    req[16..18].copy_from_slice(&[16, 2]);
    req[20..24].copy_from_slice(&[127, 0, 0, 1]);
    req[48..50].copy_from_slice(&[16, 2]);
    req[52..56].copy_from_slice(&[255, 0, 0, 0]);
    if kernel::netinet::in_::in_ioctl(SIOCAIFADDR, &mut req, Some(lo), true).is_err() {
        eprintln!("net: lo0 refused 127.0.0.1");
        std::process::exit(1);
    }

    // A connection 127.0.0.1:7000 -> 127.0.0.1:80 of the kernel's TCP on a socket of the pcb
    // rows' domain, established: its buffers 16 KB, its template, the segment size from lo0.
    let t: &'static Inpcbtable<G> = Box::leak(Box::new(Inpcbtable::new()));
    in_pcbinit(t, 16);
    let so = need(
        soalloc(
            &kernel::netinet::in_proto::UdpProtocol::<G>::NEW,
            M_WAIT,
            SoInit {
                so_type: sysdefs::net::socket::SOCK_STREAM,
                state: 0,
                options: 0,
                linger: 0,
                timeo: 0,
                euid: 0,
                ruid: 0,
                egid: 0,
                rgid: 0,
                cpid: 1,
            },
        ),
        "a socket",
    );
    let inp = need(in_pcballoc(&so, t, M_WAIT).ok(), "a pcb");
    {
        let mut g = t.lock();
        let lh = InAddr {
            s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
        };
        inp.set_laddr(&g, lh);
        inp.set_faddr(&g, lh);
        inp.set_lport(&g, htons(7000));
        inp.set_fport(&g, htons(80));
        in_pcbrehash(&mut g, &inp);
    }
    if soreserve(&so, 16384, 16384).is_err() {
        eprintln!("net: no socket buffers");
        std::process::exit(1);
    }
    let payload = [0x5au8; 100];

    let w = NETLOCK.read();
    let net = need(NetHeld::of(&w), "the net lock");
    let mut solocked = need(in_pcbsolock(&inp, &net), "the socket's lock");
    let mut il = need(solocked.inet(), "a kernel protocol's lock");
    let mut tp = need(tcp_newtcpcb(&inp, &mut il, M_WAIT), "a control block");
    let m = need(tcp_template(&mut tp), "a template");
    tp.st.t_template = Some(m);
    let _ = tcp_mss(&mut tp, 0);
    tp.st.t_state = TCPS_ESTABLISHED;
    tp.st.iss = 1000;
    tp.st.snd_una = 1000;
    tp.st.snd_nxt = 1000;
    tp.st.snd_max = 1000;
    tp.st.snd_up = 1000;
    tp.st.rcv_nxt = 5000;
    tp.st.rcv_adv = 5000 + 16384;
    tp.st.snd_wnd = 65535;
    tp.st.max_sndwnd = 65535;

    if wanted(TCP_ROWS[0]) {
        let r = measure(OPS / 10, || {
            let mut total = Duration::ZERO;
            for _ in 0..OPS / 10 {
                // The data the user's send leaves (outside the timing: the C's row counts
                // tcp_send's append; this one starts at tcp_output).
                let mut d = need(m_gethdr(M_WAIT, MT_DATA), "an mbuf");
                d.m_len().set(payload.len() as u32);
                d.m_pkthdr().len.set(payload.len() as i32);
                need(d.data_mut(), "a writable mbuf").copy_from_slice(&payload);
                so.so_snd.lock().sbappendstream(d);
                let t0 = Instant::now();
                if tcp_output(black_box(&mut tp)).is_err() {
                    eprintln!("net: tcp_output failed");
                    std::process::exit(1);
                }
                let mut ml = ifiq_test_take(lo.if_rcv());
                let seg = need(ml_dequeue(&mut ml), "the looped segment");
                total += t0.elapsed();
                drop(black_box(seg));
                // The peer's ACK, as tcp_input leaves it (outside the timing: the C's ACK is
                // tcp.input.ack's): the data dropped, snd_una at snd_max, the retransmit
                // timer stopped.
                so.so_snd.lock().sbdrop(payload.len() as i32);
                tp.st.snd_una = tp.st.snd_max;
                tcp_timer_disarm(&mut tp, TCPT_REXMT);
            }
            total
        });
        report(TCP_ROWS[0], r);
    }
    if wanted(TCP_ROWS[1]) {
        let r = measure(OPS, || {
            let t0 = Instant::now();
            for _ in 0..OPS {
                tcp_timer_arm(&mut tp, TCPT_KEEP, black_box(75_000));
                tcp_timer_disarm(&mut tp, TCPT_KEEP);
            }
            t0.elapsed()
        });
        report(TCP_ROWS[1], r);
    }
    // tcp_attach's last step, for tcp_send's tcp_sogetpcb: the pcb in the socket's locked slot.
    drop(so.set_pcb_locked(
        &mut il.pcb,
        Some(hal::mem::pool::PoolArc::erase(inp.clone())),
    ));
    drop(il);
    if wanted(TCP_ROWS[2]) {
        let r = measure(OPS / 10, || {
            let mut total = Duration::ZERO;
            for _ in 0..OPS / 10 {
                // The user's data in its mbuf, as sosend hands it over (outside the timing).
                let mut d = need(m_gethdr(M_WAIT, MT_DATA), "an mbuf");
                d.m_len().set(payload.len() as u32);
                d.m_pkthdr().len.set(payload.len() as i32);
                need(d.data_mut(), "a writable mbuf").copy_from_slice(&payload);
                let t0 = Instant::now();
                if tcp_send(&so, &mut solocked, Some(black_box(d)), None).is_err() {
                    eprintln!("net: tcp_send failed");
                    std::process::exit(1);
                }
                let mut ml = ifiq_test_take(lo.if_rcv());
                let seg = need(ml_dequeue(&mut ml), "the looped segment");
                total += t0.elapsed();
                drop(black_box(seg));
                // The peer's ACK, outside the timing, as tcp.output.segment's.
                so.so_snd.lock().sbdrop(payload.len() as i32);
                let mut il = need(solocked.inet(), "a kernel protocol's lock");
                let mut tp = need(intotcpcb(&inp, &mut il), "the control block");
                tp.st.snd_una = tp.st.snd_max;
                tcp_timer_disarm(&mut tp, TCPT_REXMT);
            }
            total
        });
        report(TCP_ROWS[2], r);
    }
    // The connection closed and freed; the socket and pcb stay in the doubles' memory, which
    // the next fixture forgets.
    let mut il = need(solocked.inet(), "a kernel protocol's lock");
    let tp = need(intotcpcb(&inp, &mut il), "the control block");
    let closed = kernel::netinet::tcp_subr::tcp_close(tp);
    kernel::netinet::tcp_subr::tcp_free(&inp, &mut il.pcb, closed);
    drop(il);
    drop(solocked);
    drop(w);
    core::mem::forget((so, inp));
}

const UDP_ROWS: [&str; 4] = [
    "udp.send.connected.lo",
    "udp.send.unconnected.lo",
    "udp.input.deliver",
    "udp.input.mcast.2",
];

/// A kernel UDP socket (`UdpProtocol`'s, attached through its requests).
fn udp_socket() -> kernel::net::socket::SocketRef<G> {
    use kernel::net::mbuf::M_WAIT;
    use kernel::net::socket::{SoInit, soalloc, solock};

    let so = need(
        soalloc(
            &kernel::netinet::in_proto::UdpProtocol::<G>::NEW,
            M_WAIT,
            SoInit {
                so_type: sysdefs::net::socket::SOCK_DGRAM,
                state: 0,
                options: 0,
                linger: 0,
                timeo: 0,
                euid: 0,
                ruid: 0,
                egid: 0,
                rgid: 0,
                cpid: 1,
            },
        ),
        "a socket",
    );
    let mut w = solock(&so);
    if kernel::netinet::udp_usrreq::udp_attach(&so, &mut w, 0, M_WAIT).is_err() {
        eprintln!("net: udp_attach failed");
        std::process::exit(1);
    }
    drop(w);
    so
}

/// A `sockaddr_in` of `a`:`port` in a name mbuf.
fn udp_nam(a: [u8; 4], port: u16) -> MbufBox {
    use kernel::net::mbuf::{M_WAIT, MT_SONAME, m_get};
    let mut m = need(m_get(M_WAIT, MT_SONAME), "an mbuf");
    m.m_len().set(16);
    let b = need(m.data_mut(), "a writable mbuf");
    b[..16].copy_from_slice(&sin(a));
    b[2..4].copy_from_slice(&port.to_be_bytes());
    m
}

/// The UDP rows (N6.6b0): see the file's documentation.
fn udp_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use hal::sync::netlock::NetHeld;
    use kernel::net::if_loop::{LOOP_CLONER, loop_clone_create};
    use kernel::net::ifq::ifiq_test_take;
    use kernel::net::mbuf::{
        M_BCAST, M_UDP_CSUM_IN_OK, M_WAIT, MT_DATA, m_devget, m_gethdr, ml_dequeue,
    };
    use kernel::net::socket::solock;
    use kernel::netinet::udp_usrreq::{udp_bind, udp_connect, udp_input, udp_send};
    use sysdefs::net::sockio::SIOCAIFADDR;
    use sysdefs::netinet::in_::IPPROTO_UDP;

    if !UDP_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let (_g, p) = kernel::fs::testfs::test_thread_cached(64 << 20, 64);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    let _ = kernel::net::if_::register_inet(&BENCH_INET);
    let _ = kernel::netinet::ip_input::IPV4_INPUT.set(kernel::net::if_::test_proto_count);
    kernel::net::if_::if_test_reset();
    kernel::net::rtable::rtable_test_reset();
    kernel::net::route::rtlabel_test_reset();
    kernel::net::route::route_init();
    kernel::net::rtable::rtable_init_doms(&[kernel::net::rtable::RtDom {
        family: sysdefs::net::socket::AF_INET,
        rtoffset: 4,
        maxplen: 32,
        sasize: 16,
    }]);
    kernel::netinet::ip_id::ip_randomid_init();
    kernel::net::domain::soinit::<G>();
    kernel::netinet::in_pcb::in_init::<G>();
    kernel::netinet::udp_usrreq::udp_init::<G>();

    // lo0 with 127.0.0.1/8, as the ip.output.lo row makes it.
    hal::sync::klock::kernel_lock();
    let made = loop_clone_create(&LOOP_CLONER, 0);
    hal::sync::klock::kernel_unlock();
    if made.is_err() {
        eprintln!("net: no lo0");
        std::process::exit(1);
    }
    let lo = need(
        kernel::net::if_::IFNETLIST
            .iter()
            .find(|i| i.if_xname.get()[..4] == *b"lo0\0"),
        "lo0 listed",
    );
    let mut req = [0u8; 64];
    req[16..18].copy_from_slice(&[16, 2]);
    req[20..24].copy_from_slice(&[127, 0, 0, 1]);
    req[48..50].copy_from_slice(&[16, 2]);
    req[52..56].copy_from_slice(&[255, 0, 0, 0]);
    if kernel::netinet::in_::in_ioctl(SIOCAIFADDR, &mut req, Some(lo), true).is_err() {
        eprintln!("net: lo0 refused 127.0.0.1");
        std::process::exit(1);
    }
    let payload = [0x5au8; 36];
    // The user's datagram in its mbuf, as sosend hands it over (outside the timing).
    let data = || {
        let mut d = need(m_gethdr(M_WAIT, MT_DATA), "an mbuf");
        d.m_len().set(payload.len() as u32);
        d.m_pkthdr().len.set(payload.len() as i32);
        need(d.data_mut(), "a writable mbuf").copy_from_slice(&payload);
        d
    };

    // The send rows: a socket of 127.0.0.1, connected to 127.0.0.1:9 for the first, sending
    // to it by address for the second; the looped datagram taken off lo0's queue each time.
    if wanted(UDP_ROWS[0]) || wanted(UDP_ROWS[1]) {
        let so = udp_socket();
        let mut w = solock(&so);
        if udp_bind(&so, &mut w, &udp_nam([127, 0, 0, 1], 7000), p).is_err() {
            eprintln!("net: udp_bind failed");
            std::process::exit(1);
        }
        if wanted(UDP_ROWS[1]) {
            let to = udp_nam([127, 0, 0, 1], 9);
            let r = measure(OPS / 10, || {
                let mut total = Duration::ZERO;
                for _ in 0..OPS / 10 {
                    let d = data();
                    let t0 = Instant::now();
                    if udp_send(&so, &mut w, Some(black_box(d)), Some(&to), None).is_err() {
                        eprintln!("net: udp_send (sendto) failed");
                        std::process::exit(1);
                    }
                    let mut ml = ifiq_test_take(lo.if_rcv());
                    let dg = need(ml_dequeue(&mut ml), "the looped datagram");
                    total += t0.elapsed();
                    drop(black_box(dg));
                }
                total
            });
            report(UDP_ROWS[1], r);
        }
        if wanted(UDP_ROWS[0]) {
            if udp_connect(&so, &mut w, &udp_nam([127, 0, 0, 1], 9)).is_err() {
                eprintln!("net: udp_connect failed");
                std::process::exit(1);
            }
            let r = measure(OPS / 10, || {
                let mut total = Duration::ZERO;
                for _ in 0..OPS / 10 {
                    let d = data();
                    let t0 = Instant::now();
                    if udp_send(&so, &mut w, Some(black_box(d)), None, None).is_err() {
                        eprintln!("net: udp_send failed");
                        std::process::exit(1);
                    }
                    let mut ml = ifiq_test_take(lo.if_rcv());
                    let dg = need(ml_dequeue(&mut ml), "the looped datagram");
                    total += t0.elapsed();
                    drop(black_box(dg));
                }
                total
            });
            report(UDP_ROWS[0], r);
        }
        drop(w);
        core::mem::forget(so);
    }

    // The input rows: a 64-byte datagram 127.0.0.2:6000 -> 127.0.0.1:7001 (its checksum taken
    // as the interface's), to one bound socket, or broadcast to two sharing the port; the
    // receive buffers flushed outside the timing.
    if wanted(UDP_ROWS[2]) || wanted(UDP_ROWS[3]) {
        let mut pkt = [0u8; 64];
        pkt[..20].copy_from_slice(&[
            0x45, 0, 0, 64, 0, 0, 0, 0, 64, 17, 0, 0, 127, 0, 0, 2, 127, 0, 0, 1,
        ]);
        pkt[20..22].copy_from_slice(&6000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&7001u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&44u16.to_be_bytes());
        pkt[26..28].copy_from_slice(&0x1234u16.to_be_bytes());
        let socks: Vec<_> = (0..2)
            .map(|_| {
                let so = udp_socket();
                let mut w = solock(&so);
                so.set_options(&w, sysdefs::net::socket::SO_REUSEPORT, true);
                if udp_bind(&so, &mut w, &udp_nam([0, 0, 0, 0], 7001), p).is_err() {
                    eprintln!("net: udp_bind failed");
                    std::process::exit(1);
                }
                drop(w);
                so
            })
            .collect();
        let rd = NETLOCK.read();
        let net = need(NetHeld::of(&rd), "the net lock");
        for (row, flags) in [(UDP_ROWS[2], 0), (UDP_ROWS[3], M_BCAST)] {
            if !wanted(row) {
                continue;
            }
            let r = measure(OPS / 10, || {
                let mut total = Duration::ZERO;
                for _ in 0..OPS / 10 {
                    let m = need(m_devget(&pkt, 0), "a packet");
                    let ph = m.m_pkthdr();
                    ph.csum_flags.set(ph.csum_flags.get() | M_UDP_CSUM_IN_OK);
                    m.m_flags().set(m.m_flags().get() | flags);
                    let mut mp = Some(m);
                    let mut off = 20;
                    let t0 = Instant::now();
                    let _ =
                        udp_input::<G>(black_box(&mut mp), &mut off, IPPROTO_UDP, 2, None, &net);
                    total += t0.elapsed();
                    for so in &socks {
                        so.so_rcv.lock().sbflush();
                    }
                }
                total
            });
            report(row, r);
        }
        drop(rd);
        core::mem::forget(socks);
    }
}

const RAW_ROWS: [&str; 5] = [
    "rip.send",
    "rip.input.2",
    "rip6.input.filter",
    "divert.packet",
    "divert.output.in",
];

/// A kernel raw socket of `pr` (raw IP's, raw IPv6's or divert's entry), attached with
/// protocol number `proto` through its requests by a privileged process (`SS_PRIV`).
fn raw_socket(
    pr: &'static dyn kernel::net::proto::Protocol<G>,
    proto: i32,
) -> kernel::net::socket::SocketRef<G> {
    use kernel::net::mbuf::M_WAIT;
    use kernel::net::socket::{SoInit, soalloc, solock};

    let so = need(
        soalloc(
            pr,
            M_WAIT,
            SoInit {
                so_type: sysdefs::net::socket::SOCK_RAW,
                state: kernel::net::sockbuf::SS_PRIV,
                options: 0,
                linger: 0,
                timeo: 0,
                euid: 0,
                ruid: 0,
                egid: 0,
                rgid: 0,
                cpid: 1,
            },
        ),
        "a socket",
    );
    let mut w = solock(&so);
    let attached = match pr.usrreqs() {
        Some(u) => u.attach(&so, &mut w, proto, M_WAIT).is_ok(),
        None => false,
    };
    drop(w);
    if !attached {
        eprintln!("net: a raw socket's attach failed");
        std::process::exit(1);
    }
    so
}

/// An IPv6 packet of ICMPv6 type `ty` from ::1 to ::1, `len` bytes in all (the ICMPv6
/// header's checksum left 0: the raw socket of an ICMPv6 row checks none).
fn loop6_icmp(ty: u8, len: u16) -> Vec<u8> {
    let mut b = vec![0u8; usize::from(len)];
    b[0] = 0x60;
    b[4..6].copy_from_slice(&(len - 40).to_be_bytes());
    b[6] = sysdefs::netinet::in_::IPPROTO_ICMPV6 as u8;
    b[7] = 64;
    b[23] = 1;
    b[39] = 1;
    b[40] = ty;
    b
}

/// The raw IP and divert rows (N6.6b1): see the file's documentation.
fn raw_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use hal::sync::netlock::NetHeld;
    use kernel::net::if_loop::{LOOP_CLONER, loop_clone_create};
    use kernel::net::ifq::ifiq_test_take;
    use kernel::net::mbuf::{M_WAIT, MT_DATA, m_devget, m_gethdr, ml_dequeue};
    use kernel::net::socket::solock;
    use kernel::netinet::in_proto::{DivertProtocol, RipProtocol};
    use kernel::netinet::ip_divert::{divert_bind, divert_init, divert_packet, divert_send};
    use kernel::netinet::raw_ip::{rip_init, rip_input, rip_send};
    use kernel::netinet6::in6_proto::Rip6Protocol;
    use kernel::netinet6::raw_ip6::{rip6_init, rip6_input};
    use sysdefs::net::pfvar::PF_IN;
    use sysdefs::net::socket::{AF_INET, AF_INET6};
    use sysdefs::net::sockio::SIOCAIFADDR;
    use sysdefs::netinet::in_::{IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_UDP};

    if !RAW_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let (_g, p) = kernel::fs::testfs::test_thread_cached(64 << 20, 64);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    let _ = kernel::net::if_::register_inet(&BENCH_INET);
    let _ = kernel::netinet::ip_input::IPV4_INPUT.set(kernel::net::if_::test_proto_count);
    kernel::net::if_::if_test_reset();
    kernel::net::rtable::rtable_test_reset();
    kernel::net::route::rtlabel_test_reset();
    kernel::net::route::route_init();
    kernel::net::rtable::rtable_init_doms(&[kernel::net::rtable::RtDom {
        family: AF_INET,
        rtoffset: 4,
        maxplen: 32,
        sasize: 16,
    }]);
    kernel::netinet::ip_id::ip_randomid_init();
    kernel::net::domain::soinit::<G>();
    kernel::netinet::in_pcb::in_init::<G>();
    // The glue's inetsw[] and ip_init, for divert_output's ipv4_input.
    kernel::netinet::in_proto::inetsw_set::<G>(&BENCH_IP_SW);
    kernel::netinet::ip_input::ip_init::<G>();
    rip_init::<G>();
    rip6_init::<G>();
    divert_init::<G>();

    // lo0 with 127.0.0.1/8, as the ip.output.lo row makes it.
    hal::sync::klock::kernel_lock();
    let made = loop_clone_create(&LOOP_CLONER, 0);
    hal::sync::klock::kernel_unlock();
    if made.is_err() {
        eprintln!("net: no lo0");
        std::process::exit(1);
    }
    let lo = need(
        kernel::net::if_::IFNETLIST
            .iter()
            .find(|i| i.if_xname.get()[..4] == *b"lo0\0"),
        "lo0 listed",
    );
    let mut req = [0u8; 64];
    req[16..18].copy_from_slice(&[16, 2]);
    req[20..24].copy_from_slice(&[127, 0, 0, 1]);
    req[48..50].copy_from_slice(&[16, 2]);
    req[52..56].copy_from_slice(&[255, 0, 0, 0]);
    if kernel::netinet::in_::in_ioctl(SIOCAIFADDR, &mut req, Some(lo), true).is_err() {
        eprintln!("net: lo0 refused 127.0.0.1");
        std::process::exit(1);
    }

    // rip.send: a raw ICMP socket sending 44 bytes to 127.0.0.1 by address; the looped
    // datagram taken off lo0's queue each time.
    if wanted(RAW_ROWS[0]) {
        let so = raw_socket(&RipProtocol::<G>::RAW, IPPROTO_ICMP);
        let payload = [0x5au8; 44];
        let data = || {
            let mut d = need(m_gethdr(M_WAIT, MT_DATA), "an mbuf");
            d.m_len().set(payload.len() as u32);
            d.m_pkthdr().len.set(payload.len() as i32);
            need(d.data_mut(), "a writable mbuf").copy_from_slice(&payload);
            d
        };
        let to = udp_nam([127, 0, 0, 1], 0);
        let mut w = solock(&so);
        let r = measure(OPS / 10, || {
            let mut total = Duration::ZERO;
            for _ in 0..OPS / 10 {
                let d = data();
                let t0 = Instant::now();
                if rip_send(&so, &mut w, Some(black_box(d)), Some(&to), None).is_err() {
                    eprintln!("net: rip_send failed");
                    std::process::exit(1);
                }
                let mut ml = ifiq_test_take(lo.if_rcv());
                let dg = need(ml_dequeue(&mut ml), "the looped datagram");
                total += t0.elapsed();
                drop(black_box(dg));
            }
            total
        });
        report(RAW_ROWS[0], r);
        drop(w);
        core::mem::forget(so);
    }

    // The input rows, under the shared net lock (their sockets made before it: an attach
    // takes the exclusive one); the receive buffers flushed outside the timing.
    let socks: Vec<_> = if wanted(RAW_ROWS[1]) {
        (0..2)
            .map(|_| raw_socket(&RipProtocol::<G>::RAW, 253))
            .collect()
    } else {
        Vec::new()
    };
    let icmp6_so = wanted(RAW_ROWS[2]).then(|| raw_socket(&Rip6Protocol::<G>::RAW, IPPROTO_ICMPV6));
    let rd = NETLOCK.read();
    let net = need(NetHeld::of(&rd), "the net lock");
    if wanted(RAW_ROWS[1]) {
        let pkt = loop_packet(253, 1, 0, 64);
        let r = measure(OPS / 10, || {
            let mut total = Duration::ZERO;
            for _ in 0..OPS / 10 {
                let mut mp = Some(need(m_devget(&pkt, 0), "a packet"));
                let mut off = 20;
                let t0 = Instant::now();
                let _ = rip_input::<G>(
                    black_box(&mut mp),
                    &mut off,
                    253,
                    i32::from(AF_INET),
                    None,
                    &net,
                );
                total += t0.elapsed();
                for so in &socks {
                    so.so_rcv.lock().sbflush();
                }
            }
            total
        });
        report(RAW_ROWS[1], r);
    }
    if let Some(so) = &icmp6_so {
        let pkt = loop6_icmp(129, 64);
        let r = measure(OPS / 10, || {
            let mut total = Duration::ZERO;
            for _ in 0..OPS / 10 {
                let mut mp = Some(need(m_devget(&pkt, 0), "a packet"));
                let mut off = 40;
                let t0 = Instant::now();
                let _ = rip6_input::<G>(
                    black_box(&mut mp),
                    &mut off,
                    IPPROTO_ICMPV6,
                    i32::from(AF_INET6),
                    None,
                    &net,
                );
                total += t0.elapsed();
                so.so_rcv.lock().sbflush();
            }
            total
        });
        report(RAW_ROWS[2], r);
    }
    drop(rd);
    core::mem::forget((socks, icmp6_so));

    // The divert rows: one divert socket bound to port 7002.
    if wanted(RAW_ROWS[3]) || wanted(RAW_ROWS[4]) {
        let so = raw_socket(&DivertProtocol::<G>::NEW, 0);
        {
            let mut w = solock(&so);
            if divert_bind(&so, &mut w, &udp_nam([0, 0, 0, 0], 7002), p).is_err() {
                eprintln!("net: divert_bind failed");
                std::process::exit(1);
            }
        }
        let pkt = loop_packet(IPPROTO_UDP as u8, 1, 0, 64);
        if wanted(RAW_ROWS[3]) {
            let rd = NETLOCK.read();
            let net = need(NetHeld::of(&rd), "the net lock");
            let ifidx = lo.if_index.get();
            let r = measure(OPS / 10, || {
                let mut total = Duration::ZERO;
                for _ in 0..OPS / 10 {
                    let m = need(m_devget(&pkt, 0), "a packet");
                    m.m_pkthdr().ph_ifidx.set(ifidx);
                    let t0 = Instant::now();
                    divert_packet::<G>(black_box(m), i32::from(PF_IN), 7002u16.to_be(), &net);
                    total += t0.elapsed();
                    so.so_rcv.lock().sbflush();
                }
                total
            });
            report(RAW_ROWS[3], r);
            drop(rd);
        }
        if wanted(RAW_ROWS[4]) {
            let to = udp_nam([127, 0, 0, 1], 0);
            let mut w = solock(&so);
            let r = measure(OPS / 10, || {
                let mut total = Duration::ZERO;
                for _ in 0..OPS / 10 {
                    let m = need(m_devget(&pkt, 0), "a packet");
                    let t0 = Instant::now();
                    if divert_send(&so, &mut w, Some(black_box(m)), Some(&to), None).is_err() {
                        eprintln!("net: divert_send failed");
                        std::process::exit(1);
                    }
                    total += t0.elapsed();
                    // The delivered packet, out of the UDP entry's stash.
                    STASH.with(|s| s.borrow_mut().clear());
                }
                total
            });
            report(RAW_ROWS[4], r);
            drop(w);
        }
        core::mem::forget(so);
    }
}

const INET6_ROWS: [&str; 1] = ["in6.selectsrc"];

/// The IPv6 address rows (N6.5a): see the file's documentation.
fn inet6_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use hal::sync::netlock::NetHeld;
    use kernel::net::if_::{IFNETLIST, if_test_reset, ifa_add, test_ifnet};
    use kernel::netinet6::in6::in6_ifawithscope;
    use kernel::netinet6::in6_var::in6_ifaddr_alloc;
    use sysdefs::netinet6::in6::{IN6MASK64, In6Addr, SockaddrIn6};
    use sysdefs::netinet6::in6_var::In6Addrlifetime;
    use sysdefs::netinet6::nd6::ND6_INFINITE_LIFETIME;

    if !INET6_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let _ = kernel::net::if_::register_inet(&BENCH_INET);
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    if_test_reset();

    let addr = |b: [u8; 16]| In6Addr { s6_addr: b };
    let (ifp, _) = test_ifnet(b"vio1");
    ifp.if_type.set(sysdefs::net::if_::IFT_ETHER);
    ifp.if_flags
        .set(sysdefs::net::if_::IFF_UP | sysdefs::net::if_::IFF_RUNNING);
    let idx = ifp.if_index.get() as u16;
    let ll = {
        let mut a = addr([
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0, 0xff, 0xfe, 0xbb, 0, 1,
        ]);
        a.set_s6_addr16(1, idx.to_be());
        a
    };
    let global = addr([0xfd, 0, 0, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let dst = addr([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99]);
    let w = NETLOCK.write();
    IFNETLIST.insert_tail(ifp);
    for a in [ll, global] {
        let ia = in6_ifaddr_alloc(ifp, 0);
        ia.ia_addr.set(SockaddrIn6::with_addr(a));
        ia.ia_prefixmask.set(SockaddrIn6::with_addr(IN6MASK64));
        ia.ia6_lifetime.set(In6Addrlifetime {
            ia6t_vltime: ND6_INFINITE_LIFETIME,
            ia6t_pltime: ND6_INFINITE_LIFETIME,
            ..In6Addrlifetime::default()
        });
        ifa_add(
            ifp,
            kernel::net::if_var::IfaddrRef::In6(ia),
            &need(NetHeld::of(&w), "the net lock"),
        );
    }

    if wanted(INET6_ROWS[0]) {
        let held = need(NetHeld::of(&w), "the net lock");
        let chosen = need(
            in6_ifawithscope(ifp, &dst, 0, None, &held.reader()).cloned(),
            "a source",
        );
        if kernel::netinet6::in6_var::ifatoia6(&chosen).ia_addr.addr() != global {
            eprintln!("net: in6_ifawithscope chose the wrong source");
            std::process::exit(1);
        }
        drop(chosen);
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let rd = held.reader();
                black_box(
                    in6_ifawithscope(black_box(ifp), black_box(&dst), 0, None, &rd).is_some(),
                );
            }
            t.elapsed()
        });
        report(INET6_ROWS[0], r);
    }
    drop(w);
}
const ND6_ROWS: [&str; 2] = ["nd6.resolve.hit", "nd6.resolve.miss"];

/// The ND rows (N6.5b): see the file's documentation.
fn nd6_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use hal::sync::netlock::NetHeld;
    use kernel::net::if_::{if_attach, if_test_reset};
    use kernel::net::if_ethersubr::{Arpcom, ether_ifattach};
    use kernel::net::route::{RT_RESOLVE, rtalloc};
    use kernel::netinet6::nd6::{nd6_init, nd6_resolve, nd6_test_reset};
    use kernel::netinet6::nd6_nbr::{dad_test_reset, nd6_na_cache};
    use sysdefs::net::if_::{
        IFF_BROADCAST, IFF_MULTICAST, IFF_RUNNING, IFF_SIMPLEX, IFF_UP, IFNAMSIZ, IFXF_CLONED,
        IFXF_MPSAFE,
    };
    use sysdefs::netinet6::in6::{In6Addr, SockaddrIn6};
    use sysdefs::netinet6::in6_var::In6Aliasreq;
    use sysdefs::netinet6::in6_var::SIOCAIFADDR_IN6;
    use sysdefs::netinet6::nd6::ND6_INFINITE_LIFETIME;

    const OURS: [u8; 6] = [0x52, 0x54, 0x00, 0xbb, 0x00, 0x01];
    const PEER: [u8; 6] = [0x52, 0x54, 0x00, 0xbb, 0x00, 0x02];

    if !ND6_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let _ = kernel::net::if_::register_inet(&BENCH_INET);
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    if_test_reset();
    kernel::net::rtable::rtable_test_reset();
    kernel::net::route::rtlabel_test_reset();
    kernel::net::route::route_init();
    kernel::net::rtable::rtable_init_doms(&[kernel::net::rtable::RtDom {
        family: sysdefs::net::socket::AF_INET6,
        rtoffset: 8,
        maxplen: 128,
        sasize: 28,
    }]);
    nd6_test_reset();
    dad_test_reset();
    nd6_init();
    // A route cloned at uptime 0 reads as a permanent entry.
    kernel::time::tc::TIME_UPTIME.fetch_max(1000, Ordering::Relaxed);

    let addr = |b: [u8; 16]| In6Addr { s6_addr: b };
    let ours = addr([0xfd, 0, 0, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let peer = addr([0xfd, 0, 0, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let silent = addr([0xfd, 0, 0, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99]);

    // An Ethernet interface with fd00:77::1/64 (the ether rows' driver: frames stay queued).
    let ac: &'static Arpcom = Box::leak(Box::new(Arpcom::new()));
    let ifp: &'static kernel::net::if_var::Ifnet = &ac.ac_if;
    let mut name = [0u8; IFNAMSIZ];
    name[..6].copy_from_slice(b"bnchn0");
    ifp.if_xname.set(name);
    if ifp.if_driver.set(&ETHER_BENCH_DRIVER).is_err() {
        eprintln!("net: a fresh interface with a driver");
        std::process::exit(1);
    }
    ifp.if_xflags.set(IFXF_MPSAFE | IFXF_CLONED);
    ifp.if_flags
        .set(IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST | IFF_RUNNING | IFF_UP);
    ac.ac_enaddr.set(OURS);
    hal::sync::klock::kernel_lock();
    if_attach(ifp);
    ether_ifattach(ac);
    hal::sync::klock::kernel_unlock();
    let mut ifra = In6Aliasreq::zeroed();
    ifra.ifra_name = ifp.if_xname.get();
    ifra.ifra_addr = SockaddrIn6::with_addr(ours);
    ifra.ifra_prefixmask = SockaddrIn6::with_addr(sysdefs::netinet6::in6::IN6MASK64);
    ifra.ifra_lifetime.ia6t_vltime = ND6_INFINITE_LIFETIME;
    ifra.ifra_lifetime.ia6t_pltime = ND6_INFINITE_LIFETIME;
    let mut req = [0u8; 128];
    let _ = hal::mem::pod::put(&mut req, 0, &ifra);
    if kernel::netinet6::in6::in6_ioctl(SIOCAIFADDR_IN6, &mut req, Some(ifp), true).is_err() {
        eprintln!("net: bnchn0 refused fd00:77::1/64");
        std::process::exit(1);
    }

    // fd00:77::2 cloned and resolved by its solicited advertisement; fd00:77::99 cloned and
    // never answered (its first packet's solicitation sent here, under the detached holding
    // the bridge lends its proof from).
    let sin6 = |a: In6Addr| -> [u8; 28] {
        let mut b = [0u8; 28];
        let _ = hal::mem::pod::put(&mut b, 0, &SockaddrIn6::with_addr(a));
        b
    };
    let (peer_sa, silent_sa) = (sin6(peer), sin6(silent));
    let (hit, miss) = {
        let w = NETLOCK.write();
        let net = need(NetHeld::of(&w), "the net lock");
        let hit = need(
            rtalloc(sav(&peer_sa), RT_RESOLVE, 0, &net),
            "the neighbor's entry",
        );
        nd6_na_cache(
            ifp,
            &hit,
            Some(&PEER),
            sysdefs::netinet::icmp6::ND_NA_FLAG_SOLICITED
                | sysdefs::netinet::icmp6::ND_NA_FLAG_OVERRIDE,
            false,
            &peer,
            &peer,
            &net,
        );
        (
            hit,
            need(
                rtalloc(sav(&silent_sa), RT_RESOLVE, 0, &net),
                "the silent neighbor's entry",
            ),
        )
    };
    netlock::lock();
    let mut desten = [0u8; 6];
    let _ = nd6_resolve(
        ifp,
        Some(&miss),
        lead_packet(32, 46),
        sav(&silent_sa),
        &mut desten,
    );
    netlock::unlock();

    if wanted(ND6_ROWS[0]) {
        let dst = sav(&peer_sa);
        let mut desten = [0u8; 6];
        let mut m = Some(lead_packet(32, 46));
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let p = need(m.take(), "the packet");
                match nd6_resolve(ifp, Some(&hit), black_box(p), dst, &mut desten) {
                    Ok(p) => m = Some(p),
                    Err(_) => {
                        eprintln!("net: nd6_resolve missed a resolved entry");
                        std::process::exit(1);
                    }
                }
            }
            t.elapsed()
        });
        if desten != PEER {
            eprintln!("net: nd6_resolve answered another address");
            std::process::exit(1);
        }
        report(ND6_ROWS[0], r);
    }
    if wanted(ND6_ROWS[1]) {
        let dst = sav(&silent_sa);
        let mut desten = [0u8; 6];
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let p = lead_packet(32, 46);
                if nd6_resolve(ifp, Some(&miss), black_box(p), dst, &mut desten).is_ok() {
                    eprintln!("net: nd6_resolve resolved an unanswered entry");
                    std::process::exit(1);
                }
            }
            t.elapsed()
        });
        report(ND6_ROWS[1], r);
    }
}
const INET6_OUTPUT_ROWS: [&str; 1] = ["ip6.output.lo"];

/// The IPv6 output row (N6.5c): see the file's documentation.
fn inet6_output_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use hal::sync::netlock::NetHeld;
    use kernel::net::if_::if_test_reset;
    use kernel::net::if_loop::{LOOP_CLONER, loop_clone_create};
    use kernel::net::ifq::ifiq_test_take;
    use kernel::net::mbuf::{m_devget, ml_dequeue};
    use kernel::net::route::Route;
    use kernel::netinet6::ip6_output::ip6_output;
    use kernel::netinet6::ip6_var::Ip6Pktopts;
    use sysdefs::netinet6::in6::{IN6MASK128, In6Addr, SockaddrIn6};
    use sysdefs::netinet6::in6_var::In6Aliasreq;
    use sysdefs::netinet6::in6_var::SIOCAIFADDR_IN6;
    use sysdefs::netinet6::nd6::ND6_INFINITE_LIFETIME;

    if !INET6_OUTPUT_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let _ = kernel::net::if_::register_inet(&BENCH_INET);
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    if_test_reset();
    kernel::net::rtable::rtable_test_reset();
    kernel::net::route::rtlabel_test_reset();
    kernel::net::route::route_init();
    kernel::net::rtable::rtable_init_doms(&[kernel::net::rtable::RtDom {
        family: sysdefs::net::socket::AF_INET6,
        rtoffset: 8,
        maxplen: 128,
        sasize: 28,
    }]);
    kernel::netinet6::nd6::nd6_test_reset();
    kernel::netinet6::nd6_nbr::dad_test_reset();
    kernel::netinet6::nd6::nd6_init();

    if wanted(INET6_OUTPUT_ROWS[0]) {
        hal::sync::klock::kernel_lock();
        let made = loop_clone_create(&LOOP_CLONER, 0);
        hal::sync::klock::kernel_unlock();
        if made.is_err() {
            eprintln!("net: no lo0");
            std::process::exit(1);
        }
        let lo = need(
            kernel::net::if_::IFNETLIST
                .iter()
                .find(|i| i.if_xname.get()[..4] == *b"lo0\0"),
            "lo0 listed",
        );
        // ifconfig lo0 inet6 ::1/128
        let one = In6Addr {
            s6_addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        };
        let mut ifra = In6Aliasreq::zeroed();
        ifra.ifra_name = lo.if_xname.get();
        ifra.ifra_addr = SockaddrIn6::with_addr(one);
        ifra.ifra_prefixmask = SockaddrIn6::with_addr(IN6MASK128);
        ifra.ifra_lifetime.ia6t_vltime = ND6_INFINITE_LIFETIME;
        ifra.ifra_lifetime.ia6t_pltime = ND6_INFINITE_LIFETIME;
        let mut req = [0u8; 128];
        let _ = hal::mem::pod::put(&mut req, 0, &ifra);
        if kernel::netinet6::in6::in6_ioctl(SIOCAIFADDR_IN6, &mut req, Some(lo), true).is_err() {
            eprintln!("net: lo0 refused ::1");
            std::process::exit(1);
        }
        // IPv6 ::1 -> ::1, UDP, 24 bytes of payload (64 in all).
        let mut p = [0u8; 64];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&24u16.to_be_bytes());
        p[6] = 17;
        p[7] = 64;
        p[8..24].copy_from_slice(&one.s6_addr);
        p[24..40].copy_from_slice(&one.s6_addr);
        let mut m = Some(need(m_devget(&p, 0), "a 64-byte packet"));
        let sticky = Ip6Pktopts::new();
        let w = NETLOCK.write();
        let net = need(NetHeld::of(&w), "the net lock");
        let mut ro = Route::new();
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let q = need(m.take(), "the packet");
                let opts = Some(black_box(&sticky).as_opts());
                if ip6_output(black_box(q), opts, Some(&mut ro), 0, None, None, &net).is_err() {
                    eprintln!("net: ip6_output refused the packet");
                    std::process::exit(1);
                }
                let mut ml = ifiq_test_take(lo.if_rcv());
                m = Some(need(ml_dequeue(&mut ml), "the looped packet"));
            }
            t.elapsed()
        });
        report(INET6_OUTPUT_ROWS[0], r);
    }
}

/// The IPv6 input rows (N6.5d).
const INET6_INPUT_ROWS: [&str; 2] = ["ip6.input.deliver", "frag6.reass.2"];

/// The IPv6 input rows' UDP entry (`PR_MPINPUT`: delivered in place by `ip6_ours`).
static BENCH_UDP6_IN: BenchTransport = BenchTransport {
    ty: sysdefs::net::socket::SOCK_DGRAM as i16,
    proto: sysdefs::netinet::in_::IPPROTO_UDP as i16,
    flags: kernel::net::proto::PR_ATOMIC
        | kernel::net::proto::PR_ADDR
        | kernel::net::proto::PR_MPINPUT,
    v6: true,
};
/// Their raw wildcard (`ip6_init`'s raw entry).
static BENCH_RAW6_IN: BenchTransport = BenchTransport {
    ty: sysdefs::net::socket::SOCK_RAW as i16,
    proto: 0,
    flags: kernel::net::proto::PR_ATOMIC
        | kernel::net::proto::PR_ADDR
        | kernel::net::proto::PR_MPINPUT,
    v6: true,
};
/// The rows' `inet6sw[]`: the kernel's fragment entry between the doubles.
static BENCH_IP6_SW: [&dyn kernel::net::proto::Protocol<G>; 3] = [
    &BENCH_UDP6_IN,
    &kernel::netinet6::in6_proto::Frag6Protocol::<G>::NEW,
    &BENCH_RAW6_IN,
];

/// An IPv6 packet from ::1 to ::1 of next header `nxt` whose payload is `rest`.
fn loop6_packet(nxt: u8, rest: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 40];
    b[0] = 0x60;
    b[4..6].copy_from_slice(&(rest.len() as u16).to_be_bytes());
    b[6] = nxt;
    b[7] = 64;
    b[23] = 1;
    b[39] = 1;
    b.extend_from_slice(rest);
    b
}

/// The IPv6 input rows (N6.5d): see the file's documentation.
fn inet6_input_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use hal::sync::netlock::NetHeld;
    use kernel::net::if_::if_test_reset;
    use kernel::net::if_loop::{LOOP_CLONER, loop_clone_create};
    use kernel::net::if_var::Netstack;
    use kernel::net::mbuf::m_devget;
    use kernel::netinet6::ip6_input::{ip6_init, ipv6_input};
    use sysdefs::netinet::in_::{IPPROTO_FRAGMENT, IPPROTO_UDP};
    use sysdefs::netinet6::in6::{IN6MASK128, In6Addr, SockaddrIn6};
    use sysdefs::netinet6::in6_var::In6Aliasreq;
    use sysdefs::netinet6::in6_var::SIOCAIFADDR_IN6;
    use sysdefs::netinet6::nd6::ND6_INFINITE_LIFETIME;

    if !INET6_INPUT_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let _ = kernel::net::if_::register_inet(&BENCH_INET);
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    if_test_reset();
    kernel::net::rtable::rtable_test_reset();
    kernel::net::route::rtlabel_test_reset();
    kernel::net::route::route_init();
    kernel::net::rtable::rtable_init_doms(&[kernel::net::rtable::RtDom {
        family: sysdefs::net::socket::AF_INET6,
        rtoffset: 8,
        maxplen: 128,
        sasize: 28,
    }]);
    kernel::netinet6::nd6::nd6_test_reset();
    kernel::netinet6::nd6_nbr::dad_test_reset();
    kernel::netinet6::frag6::frag6_test_reset();
    kernel::netinet6::ip6_input::ip6_test_reset();
    // The glue's inet6sw[] and ip6_init (ip6_protox[], ND's and reassembly's pools).
    kernel::netinet6::in6_proto::inet6sw_set::<G>(&BENCH_IP6_SW);
    ip6_init::<G>();

    hal::sync::klock::kernel_lock();
    let made = loop_clone_create(&LOOP_CLONER, 0);
    hal::sync::klock::kernel_unlock();
    if made.is_err() {
        eprintln!("net: no lo0");
        std::process::exit(1);
    }
    let lo = need(
        kernel::net::if_::IFNETLIST
            .iter()
            .find(|i| i.if_xname.get()[..4] == *b"lo0\0"),
        "lo0 listed",
    );
    // ifconfig lo0 inet6 ::1/128
    let one = In6Addr {
        s6_addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    };
    let mut ifra = In6Aliasreq::zeroed();
    ifra.ifra_name = lo.if_xname.get();
    ifra.ifra_addr = SockaddrIn6::with_addr(one);
    ifra.ifra_prefixmask = SockaddrIn6::with_addr(IN6MASK128);
    ifra.ifra_lifetime.ia6t_vltime = ND6_INFINITE_LIFETIME;
    ifra.ifra_lifetime.ia6t_pltime = ND6_INFINITE_LIFETIME;
    let mut req = [0u8; 128];
    let _ = hal::mem::pod::put(&mut req, 0, &ifra);
    if kernel::netinet6::in6::in6_ioctl(SIOCAIFADDR_IN6, &mut req, Some(lo), true).is_err() {
        eprintln!("net: lo0 refused ::1");
        std::process::exit(1);
    }
    let w = NETLOCK.write();
    let net = need(NetHeld::of(&w), "the net lock");
    let mut ns = Netstack::new(0);

    if wanted(INET6_INPUT_ROWS[0]) {
        // ::1 -> ::1, UDP, 24 bytes of payload (64 in all).
        let mut m = Some(need(
            m_devget(&loop6_packet(IPPROTO_UDP as u8, &[0; 24]), 0),
            "a 64-byte packet",
        ));
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let q = need(m.take(), "the packet");
                ipv6_input::<G>(lo, black_box(q), Some(&mut ns), &net);
                m = Some(unstash());
            }
            t.elapsed()
        });
        report(INET6_INPUT_ROWS[0], r);
    }
    if wanted(INET6_INPUT_ROWS[1]) {
        // A 56-byte UDP datagram in two fragments of id 7: 32 data bytes with more to come,
        // then 24 at offset 32.
        let frag = |offlg: u16, len: usize| {
            let mut f = vec![IPPROTO_UDP as u8, 0];
            f.extend_from_slice(&offlg.to_be_bytes());
            f.extend_from_slice(&7u32.to_be_bytes());
            f.extend_from_slice(&vec![0u8; len]);
            loop6_packet(IPPROTO_FRAGMENT as u8, &f)
        };
        let first = frag(1, 32);
        let last = frag(32, 24);
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let a = need(m_devget(&first, 0), "the first fragment");
                let b = need(m_devget(&last, 0), "the last fragment");
                ipv6_input::<G>(lo, black_box(a), Some(&mut ns), &net);
                ipv6_input::<G>(lo, black_box(b), Some(&mut ns), &net);
                drop(unstash());
            }
            t.elapsed()
        });
        report(INET6_INPUT_ROWS[1], r);
    }
    drop(net);
    drop(w);
}

/// The radix tree's rows (N6.7b0, D-13: decision 43 at the N6 close), over a tree of pf's key
/// length (28 bytes, `sockaddr_in` keys from the address's offset): `radix.match.host.1k`, a
/// match of one of 1,000 host routes; `radix.match.net.1k`, of an address inside one of 1,000
/// /24s (the chain's normal short cut); `radix.match.miss`, of an address outside all of them
/// (the climb to the top through the annotations); `radix.add.del`, one /24 added to and
/// deleted from the 1,000; `radix.walk.1k`, the walk of 1,000 routes (`first`, `next`);
/// `radix.add.worst.1k` and `radix.add.worst.64k` (N6.7b1, D-13), the slowest single add of
/// host routes while a tree grows from empty to 1,000 and to 65,536 routes (the add that
/// grows the storage), ns per repetition's worst add. The "before" is a scratch harness over
/// `bsd`'s `radix.rs` at the base (rows `bsd.radix.*`), run at the close beside these.
const RADIX_ROWS: [&str; 7] = [
    "radix.match.host.1k",
    "radix.match.net.1k",
    "radix.match.miss",
    "radix.add.del",
    "radix.walk.1k",
    "radix.add.worst.1k",
    "radix.add.worst.64k",
];

fn radix_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use kernel::net::radix::RadixTree;
    use sysdefs::base::malloc::M_RTABLE;

    if !RADIX_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let mask24 = sin([255, 255, 255, 0]);
    let mut hosts: RadixTree<u32, 28> = RadixTree::new(4, M_RTABLE);
    let mut nets: RadixTree<u32, 28> = RadixTree::new(4, M_RTABLE);
    for i in 0..1000u32 {
        let [_, _, a, b] = i.to_be_bytes();
        if hosts.add(&sin([10, a, b, 1]), None, i).is_err()
            || nets.add(&sin([10, a, b, 0]), Some(&mask24), i).is_err()
        {
            eprintln!("net: the radix rows' trees could not be made");
            std::process::exit(1);
        }
    }
    let host = sin([10, 1, 244, 1]);
    let inside = sin([10, 2, 3, 77]);
    let outside = sin([192, 168, 0, 1]);
    if hosts.matches(&host) != Some(&500) || nets.matches(&inside).is_none() {
        eprintln!("net: the radix rows' trees answer wrongly");
        std::process::exit(1);
    }
    if wanted(RADIX_ROWS[0]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(hosts.matches(black_box(&host)));
            }
            t.elapsed()
        });
        report(RADIX_ROWS[0], r);
    }
    if wanted(RADIX_ROWS[1]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(nets.matches(black_box(&inside)));
            }
            t.elapsed()
        });
        report(RADIX_ROWS[1], r);
    }
    if wanted(RADIX_ROWS[2]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(nets.matches(black_box(&outside)));
            }
            t.elapsed()
        });
        report(RADIX_ROWS[2], r);
    }
    if wanted(RADIX_ROWS[3]) {
        let extra = sin([10, 200, 7, 0]);
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let _ = black_box(nets.add(&extra, Some(&mask24), 7));
                black_box(nets.delete(&extra, Some(&mask24)));
            }
            t.elapsed()
        });
        report(RADIX_ROWS[3], r);
    }
    if wanted(RADIX_ROWS[4]) {
        let r = measure(1000, || {
            let t = Instant::now();
            let mut c = hosts.first();
            let mut n = 0u32;
            while let Some(l) = c {
                c = hosts.next(l);
                n += black_box(hosts.get(l).copied().unwrap_or(0));
            }
            black_box(n);
            t.elapsed()
        });
        report(RADIX_ROWS[4], r);
    }
    // The slowest add while a tree of host routes grows to `n`, over REPS fresh trees.
    let worst = |n: u32| -> (f64, f64, f64) {
        let mut v: Vec<f64> = (0..REPS)
            .map(|_| {
                let mut t: RadixTree<u32, 28> = RadixTree::new(4, M_RTABLE);
                let mut w = Duration::ZERO;
                for i in 0..n {
                    let [_, a, b, c] = i.to_be_bytes();
                    let k = sin([10, a, b, c]);
                    let s = Instant::now();
                    let r = t.add(&k, None, i);
                    w = w.max(s.elapsed());
                    if r.is_err() {
                        eprintln!("net: the radix rows' growing tree refused an add");
                        std::process::exit(1);
                    }
                }
                black_box(&t);
                w.as_nanos() as f64
            })
            .collect();
        v.sort_by(f64::total_cmp);
        (v[0], v[v.len() / 2], v[v.len() - 1])
    };
    if wanted(RADIX_ROWS[5]) {
        report(RADIX_ROWS[5], worst(1000));
    }
    if wanted(RADIX_ROWS[6]) {
        report(RADIX_ROWS[6], worst(65_536));
    }
}

/// IPsec's rows (the module's doc).
const IPSEC_ROWS: [&str; 5] = [
    "ipsec.gettdb",
    "ipsec.spd-lookup",
    "esp.out",
    "esp.in",
    "crypto.getreq-2",
];

fn ipsec_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use hal::sync::netlock::NetHeld;
    use kernel::net::mbuf::m_devget;
    use kernel::netinet::ip_ipsp::{IpoN, IpsecPolicy, gettdb, ipsp_init, puttdb, tdb_alloc};
    use kernel::netinet::ip_spd::{
        IPSEC_POLICY_POOL, ipsec_policy_insert, ipsp_spd_lookup, spd_init,
    };
    use sysdefs::net::socket::{AF_INET, PF_KEY};
    use sysdefs::netinet::in_::{IPPROTO_ESP, IPPROTO_UDP, InAddr, SockaddrIn};
    use sysdefs::netinet::ip_ipsp::{
        IPSP_DIRECTION_OUT, IPSP_IPSEC_REQUIRE, SENT_IP4, SENT_LEN, SockaddrEncap, SockaddrUnion,
    };

    /// The SAs on the tables.
    const SAS: u32 = 1024;
    /// The policies on the SPD.
    const FLOWS: u8 = 64;
    /// `IPPROTO_ESP` as an SA names it.
    const ESP: u8 = IPPROTO_ESP as u8;

    if !IPSEC_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let in_addr = |a: [u8; 4]| InAddr {
        s_addr: u32::from_ne_bytes(a),
    };
    let su = |a: [u8; 4]| {
        SockaddrUnion::from_sin(&SockaddrIn {
            sin_len: size_of::<SockaddrIn>() as u8,
            sin_family: AF_INET,
            sin_addr: in_addr(a),
            ..SockaddrIn::default()
        })
    };
    let (src, dst) = (su([10, 0, 2, 1]), su([10, 0, 2, 15]));
    ipsp_init();
    {
        let w = NETLOCK.write();
        let held = need(NetHeld::of(&w), "the net lock");
        let mut net = held.writer();
        for i in 0..SAS {
            let tdb = tdb_alloc(0);
            let n = tdb.n.get_mut(&mut net);
            n.tdb_spi = (0x1_0000 + i).to_be();
            n.tdb_sproto = ESP;
            n.tdb_src = src;
            n.tdb_dst = dst;
            puttdb(&mut net, &tdb);
        }
    }
    if wanted(IPSEC_ROWS[0]) {
        let r = NETLOCK.read();
        let held = need(NetHeld::of(&r), "the net lock");
        let net = held.reader();
        let mut found = 0usize;
        let row = measure(OPS, || {
            let t = Instant::now();
            for i in 0..OPS as u32 {
                let spi = (0x1_0000 + i % SAS).to_be();
                let tdb = gettdb(&net, 0, black_box(spi), black_box(&dst), ESP);
                found += usize::from(tdb.is_some());
            }
            t.elapsed()
        });
        if found != OPS * (REPS + 1) {
            eprintln!("net: gettdb missed an SA");
            std::process::exit(1);
        }
        report(IPSEC_ROWS[0], row);
    }

    if wanted(IPSEC_ROWS[1]) {
        let _g = testutil::pages_install(64 << 20);
        testutil::kernel_maps_install();
        kernel::net::pf::pf_if::pfi_test_reset();
        mbinit(&BENCH_NMBCLUST);
        spd_init();
        {
            let w = NETLOCK.write();
            let held = need(NetHeld::of(&w), "the net lock");
            let mut net = held.writer();
            // 10.1.<i>.0/24 to 10.2.<i>.0/24.
            for i in 0..FLOWS {
                let sen = |direction, src, dst| {
                    let mut sen = SockaddrEncap::new();
                    sen.set_sen_len(SENT_LEN as u8);
                    sen.set_sen_family(PF_KEY);
                    sen.set_sen_type(SENT_IP4);
                    sen.set_sen_direction(direction);
                    sen.set_sen_ip_src(in_addr(src));
                    sen.set_sen_ip_dst(in_addr(dst));
                    sen
                };
                let addr = sen(IPSP_DIRECTION_OUT, [10, 1, i, 0], [10, 2, i, 0]);
                let mask = sen(0xff, [255, 255, 255, 0], [255, 255, 255, 0]);
                let n = IpoN {
                    ipo_src: su([0; 4]),
                    ipo_dst: dst,
                    ipo_flags: 0,
                    ipo_type: IPSP_IPSEC_REQUIRE,
                    ipo_sproto: ESP,
                    ipo_ids: None,
                };
                let ipo =
                    IPSEC_POLICY_POOL.get_homed(PR_WAITOK, || IpsecPolicy::new(addr, mask, 0, n));
                need(
                    ipsec_policy_insert(&mut net, need(ipo, "a policy")).ok(),
                    "a flow",
                );
            }
        }
        let mut ip = [0u8; 28];
        (ip[0], ip[3], ip[8], ip[9]) = (0x45, 28, 64, IPPROTO_UDP as u8);
        ip[12..16].copy_from_slice(&[10, 1, 7, 1]);
        ip[16..20].copy_from_slice(&[10, 2, 7, 1]);
        let m = need(m_devget(&ip, 0), "a packet");

        let r = NETLOCK.read();
        let held = need(NetHeld::of(&r), "the net lock");
        let net = held.reader();
        // The last SA was added a second ago (the host's uptime does not pass by itself): the
        // search the first packet makes is good for the others.
        kernel::time::tc::TIME_UPTIME.fetch_add(1, Ordering::Relaxed);
        let mut found = 0usize;
        let row = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let tdb = ipsp_spd_lookup(
                    &net,
                    black_box(&m),
                    i32::from(AF_INET),
                    20,
                    IPSP_DIRECTION_OUT,
                    None,
                    None,
                    true,
                    None,
                );
                found += usize::from(matches!(tdb, Ok(Some(_))));
            }
            t.elapsed()
        });
        if found != OPS * (REPS + 1) {
            eprintln!("net: ipsp_spd_lookup found no SA");
            std::process::exit(1);
        }
        report(IPSEC_ROWS[1], row);
    }

    if IPSEC_ROWS[2..].iter().any(|n| wanted(n)) {
        esp_rows(src, dst, wanted, report);
    }
}

/// The interface of `esp.out`: it drops what it is given to send, as a NIC whose ring is always
/// free.
struct DropDriver;

impl kernel::net::if_var::NetDriver for DropDriver {
    fn ioctl(
        &self,
        _ifp: &'static kernel::net::if_var::Ifnet,
        _cmd: u64,
        _data: &mut [u8],
    ) -> Result<(), sysdefs::base::errno::Errno> {
        Ok(())
    }

    fn output(
        &self,
        _ifp: &'static kernel::net::if_var::Ifnet,
        m: MbufBox,
        _dst: kernel::net::proto::SockaddrView<'_>,
        _rt: Option<&kernel::net::route::Rtentry>,
    ) -> Result<(), sysdefs::base::errno::Errno> {
        ESP_SENT.with(|n| n.set(n.get() + 1));
        drop(m);
        Ok(())
    }
}

static DROP_DRIVER: DropDriver = DropDriver;

std::thread_local! {
    /// The packets [`DropDriver`] was given.
    static ESP_SENT: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// An interface with 10.0.2.1/24, over [`DropDriver`], alone in fresh routing tables.
fn esp_interface() {
    use kernel::net::if_::{if_alloc_sadl, if_attach, if_test_reset, test_ifnet_fresh};
    use kernel::net::route::{route_init, rtlabel_test_reset};
    use kernel::net::rtable::{RtDom, rtable_init_doms, rtable_test_reset};
    use sysdefs::net::if_::{IFF_RUNNING, IFF_UP};
    use sysdefs::net::sockio::SIOCAIFADDR;

    let _ = kernel::net::if_::register_inet(&BENCH_INET);
    if_test_reset();
    rtable_test_reset();
    rtlabel_test_reset();
    route_init();
    rtable_init_doms(&[RtDom {
        family: sysdefs::net::socket::AF_INET,
        rtoffset: 4,
        maxplen: 32,
        sasize: 16,
    }]);
    kernel::netinet::ip_id::ip_randomid_init();
    let ifp = test_ifnet_fresh(b"esp0", &DROP_DRIVER);
    ifp.if_mtu.set(1500);
    ifp.if_flags.set(IFF_UP | IFF_RUNNING);
    if_attach(ifp);
    if_alloc_sadl(ifp);
    let mut req = [0u8; 64];
    req[16..18].copy_from_slice(&[16, 2]);
    req[20..24].copy_from_slice(&[10, 0, 2, 1]);
    req[48..50].copy_from_slice(&[16, 2]);
    req[52..56].copy_from_slice(&[255, 255, 255, 0]);
    let r = kernel::netinet::in_::in_ioctl(SIOCAIFADDR, &mut req, Some(ifp), true);
    need(r.ok(), "the address of esp0");
}

/// `esp.out`, `esp.in` and `crypto.getreq-2`, on an SA from `src` to `dst`. IPsec's pools and
/// tables are made.
fn esp_rows(
    src: sysdefs::netinet::ip_ipsp::SockaddrUnion,
    dst: sysdefs::netinet::ip_ipsp::SockaddrUnion,
    wanted: &dyn Fn(&str) -> bool,
    report: &dyn Fn(&str, (f64, f64, f64)),
) {
    use hal::sync::klock::{kernel_lock, kernel_unlock};
    use hal::sync::netlock::NetHeld;
    use kernel::crypto::crypto::{crypto_freereq, crypto_getreq, crypto_init};
    use kernel::crypto::cryptosoft::swcr_init;
    use kernel::net::mbuf::{m_clget_hdr, m_copyback, m_copydata};
    use kernel::netinet::ip_esp::EspXform;
    use kernel::netinet::ip_ipsp::{IpsecInit, IpsecXform, tdb_alloc, tdb_init};
    use kernel::netinet::ipsec_output::ipsp_process_done;
    use sysdefs::net::pfkeyv2::SADB_X_EALG_AESGCM16;
    use sysdefs::netinet::in_::{IPPROTO_ESP, IPPROTO_UDP};
    use sysdefs::netinet::ip_ipsp::XF_ESP;

    /// Ops per repetition, and the packets sealed ahead of each one of `esp.in`.
    const OPS: usize = 10_000;
    const PKT_LEN: usize = 1400;

    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    kernel_lock();
    crypto_init();
    swcr_init();
    esp_interface();

    let key: [u8; 36] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ 0x5a);
    let sa = || {
        let tdb = tdb_alloc(0);
        let w = NETLOCK.write();
        let held = need(NetHeld::of(&w), "the net lock");
        let net = &mut held.writer();
        let n = tdb.n.get_mut(net);
        n.tdb_spi = 0x1234u32.to_be();
        n.tdb_sproto = IPPROTO_ESP as u8;
        (n.tdb_src, n.tdb_dst, n.tdb_wnd) = (src, dst, 64);
        let ii = IpsecInit {
            ii_encalg: SADB_X_EALG_AESGCM16,
            ii_enckey: &key,
            ..IpsecInit::default()
        };
        need(tdb_init(net, &tdb, XF_ESP, &ii).ok(), "an SA of ESP");
        tdb
    };
    let (tx, rx) = (sa(), sa());

    let mut plain = std::vec![0u8; PKT_LEN];
    plain[0] = 0x45;
    plain[2..4].copy_from_slice(&(PKT_LEN as u16).to_be_bytes());
    (plain[8], plain[9]) = (64, IPPROTO_UDP as u8);
    plain[12..16].copy_from_slice(&[10, 0, 2, 1]);
    plain[16..20].copy_from_slice(&[10, 0, 2, 15]);
    for (i, b) in plain[28..].iter_mut().enumerate() {
        *b = i as u8;
    }
    let packet = |bytes: &[u8]| {
        let mut m = need(m_clget_hdr(M_DONTWAIT, bytes.len() as u32), "a cluster");
        need(m_copyback(&mut m, 0, bytes, M_DONTWAIT).ok(), "a packet");
        m
    };
    let contents = |m: &MbufBox| {
        let mut b = std::vec![0u8; m.m_pkthdr().len.get() as usize];
        m_copydata(m, 0, &mut b);
        b
    };

    let r = NETLOCK.read();
    let held = need(NetHeld::of(&r), "the net lock");
    let net = held.reader();
    let seal = || EspXform.output(packet(black_box(&plain)), &tx, 20, 9, &net);
    let open = |b: &[u8]| EspXform.input(packet(black_box(b)), &rx, 20, 9, &net);

    // One each way first: what is timed is ESP, and it works.
    let sealed = contents(&need(seal().ok(), "a sealed packet"));
    let hidden = !sealed.windows(16).any(|w| *w == plain[100..116]);
    need(
        (sealed[9] == IPPROTO_ESP as u8 && hidden).then_some(()),
        "the packet is not ESP",
    );
    let back = contents(&need(open(&sealed), "the packet opened"));
    need((back == plain).then_some(()), "another packet came back");

    if wanted(IPSEC_ROWS[2]) {
        let sent = ESP_SENT.get();
        let row = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let done = seal().and_then(|m| ipsp_process_done(m, &tx, held.reader(), &held));
                let _ = black_box(done);
            }
            t.elapsed()
        });
        let all = ESP_SENT.get() - sent == OPS * (REPS + 1);
        need(all.then_some(()), "esp.out did not send every packet");
        report(IPSEC_ROWS[2], row);
    }
    if wanted(IPSEC_ROWS[3]) {
        let mut failed = 0usize;
        let row = measure(OPS, || {
            let wire: Vec<Vec<u8>> = (0..OPS)
                .map(|_| contents(&need(seal().ok(), "a sealed packet")))
                .collect();
            let t = Instant::now();
            for b in &wire {
                failed += usize::from(open(b).is_none());
            }
            t.elapsed()
        });
        need((failed == 0).then_some(()), "esp.in refused a packet");
        report(IPSEC_ROWS[3], row);
    }
    if wanted(IPSEC_ROWS[4]) {
        let row = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                crypto_freereq(black_box(crypto_getreq(black_box(2))));
            }
            t.elapsed()
        });
        need(crypto_getreq(2), "a request");
        report(IPSEC_ROWS[4], row);
    }
    kernel_unlock();
}

/// WireGuard's rows (N8.4a), by the names of `legacy_wg.rs`.
const WG_ROWS: [&str; 2] = ["wg.encap", "wg.decap"];

/// One end of the tunnel: its identity and its remote for the other end.
struct WgEnd {
    local: wg_noise::NoiseLocal,
    remote: wg_noise::NoiseRemote,
}

/// The upcalls: the one peer an end has, and every session index 5, as `WGTEST`'s.
impl wg_noise::NoiseUpcall for &'static WgEnd {
    type Peer = &'static WgEnd;

    fn remote(peer: &Self::Peer) -> &wg_noise::NoiseRemote {
        &peer.remote
    }

    fn local(peer: &Self::Peer) -> &wg_noise::NoiseLocal {
        &peer.local
    }

    fn identity(&self) -> &wg_noise::NoiseLocal {
        &self.local
    }

    fn remote_get(&self, _public: &[u8; wg_noise::NOISE_PUBLIC_KEY_LEN]) -> Option<Self::Peer> {
        Some(self)
    }

    fn index_set(&self, _peer: &Self::Peer) -> u32 {
        5
    }

    fn index_drop(&self, _index: u32) {}
}

/// The uptime wound past twice `REJECT_INTERVAL` (the host's timecounter advances one microsecond
/// per read, the timehands at each `tc_ticktock`), so a first initiation is not a flood.
fn wg_uptime() {
    use kernel::time::tc::{getnanouptime, nanouptime, tc_ticktock};

    for _ in 0..100_000 {
        let now = getnanouptime();
        if now.tv_sec > 0 || now.tv_nsec >= 2 * wg_noise::REJECT_INTERVAL {
            return;
        }
        for _ in 0..1000 {
            black_box(nanouptime());
        }
        tc_ticktock();
    }
    need(None, "the uptime does not advance")
}

/// Alice and Bob, their handshake done and both key pairs confirmed.
fn wg_peers() -> (&'static WgEnd, &'static WgEnd) {
    use wg_noise::{
        NOISE_AUTHTAG_LEN, NOISE_PUBLIC_KEY_LEN, NOISE_SYMMETRIC_KEY_LEN, NOISE_TIMESTAMP_LEN,
        NoiseLocal, NoiseRemote, noise_consume_initiation, noise_consume_response,
        noise_create_initiation, noise_create_response, noise_local_keys,
        noise_local_lock_identity, noise_local_set_private, noise_remote_begin_session,
        noise_remote_init, noise_remote_set_psk,
    };

    let local = |private: u8| {
        let l = NoiseLocal::new();
        let mut public = [0u8; NOISE_PUBLIC_KEY_LEN];
        let set = noise_local_set_private(
            &mut noise_local_lock_identity(&l),
            &[private; NOISE_PUBLIC_KEY_LEN],
        );
        need(set.ok(), "noise_local_set_private");
        need(
            noise_local_keys(&l, Some(&mut public), None).ok(),
            "noise_local_keys",
        );
        (l, public)
    };
    let ((al, apub), (bl, bpub)) = (local(0x41), local(0x42));
    let end = |local, public| -> &'static WgEnd {
        Box::leak(Box::new(WgEnd {
            local,
            remote: NoiseRemote::new(public),
        }))
    };
    let (alice, bob) = (end(al, &bpub), end(bl, &apub));
    for e in [alice, bob] {
        noise_remote_init(&e, &e);
        let psk = noise_remote_set_psk(&e.remote, &[0x50; NOISE_SYMMETRIC_KEY_LEN]);
        need(psk.ok(), "noise_remote_set_psk");
    }

    let mut s_idx = 0u32;
    let mut ue = [0u8; NOISE_PUBLIC_KEY_LEN];
    let mut es = [0u8; NOISE_PUBLIC_KEY_LEN + NOISE_AUTHTAG_LEN];
    let mut ets = [0u8; NOISE_TIMESTAMP_LEN + NOISE_AUTHTAG_LEN];
    need(
        noise_create_initiation(&alice, &alice, &mut s_idx, &mut ue, &mut es, &mut ets).ok(),
        "noise_create_initiation",
    );
    need(
        noise_consume_initiation(&bob, s_idx, &ue, &es, &ets).ok(),
        "noise_consume_initiation",
    );
    let (mut rs_idx, mut rr_idx) = (0u32, 0u32);
    let mut en = [0u8; NOISE_AUTHTAG_LEN];
    need(
        noise_create_response::<&'static WgEnd>(&bob, &mut rs_idx, &mut rr_idx, &mut ue, &mut en)
            .ok(),
        "noise_create_response",
    );
    need(
        noise_consume_response::<&'static WgEnd>(&alice, rs_idx, rr_idx, &ue, &en).ok(),
        "noise_consume_response",
    );
    for e in [alice, bob] {
        need(
            noise_remote_begin_session(&e, &e.remote).ok(),
            "noise_remote_begin_session",
        );
    }

    // Alice's first packet confirms Bob's next key pair, which becomes current.
    let mut buf = [0u8; NOISE_AUTHTAG_LEN];
    let sent = need(
        wg_noise::noise_remote_encrypt(&alice.remote, &mut buf, 0).ok(),
        "the first packet",
    );
    let got = wg_noise::noise_remote_decrypt(&bob, &bob.remote, sent.r_idx, sent.nonce, &mut buf);
    need(
        (got == Ok(wg_noise::NoiseRecv::Confirmed)).then_some(()),
        "the first packet did not confirm Bob's key pair",
    );
    (alice, bob)
}

fn wg_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use wg_noise::{NOISE_AUTHTAG_LEN, noise_remote_decrypt, noise_remote_encrypt};

    /// Ops per repetition: each is more than a microsecond.
    const OPS: usize = 50_000;
    /// The packet before its padding, and after (`WG_PKT_WITH_PADDING`: a multiple of 16).
    const PKT_LEN: usize = 1400;
    const PADDED_LEN: usize = PKT_LEN.next_multiple_of(16);

    if !WG_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    wg_uptime();
    let (alice, bob) = wg_peers();
    let fresh = |b: &mut [u8]| {
        for (i, x) in b[..PKT_LEN].iter_mut().enumerate() {
            *x = i as u8;
        }
    };

    if wanted(WG_ROWS[0]) {
        let mut buf = std::vec![0u8; PADDED_LEN + NOISE_AUTHTAG_LEN];
        fresh(&mut buf);
        let mut failed = 0usize;
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let sent = noise_remote_encrypt(&alice.remote, black_box(&mut buf), PADDED_LEN);
                failed += usize::from(black_box(sent).is_err());
            }
            t.elapsed()
        });
        need((failed == 0).then_some(()), "an encryption failed");
        report(WG_ROWS[0], r);
    }
    if wanted(WG_ROWS[1]) {
        let mut sealed: Vec<(u32, u64, Vec<u8>)> = (0..OPS)
            .map(|_| (0, 0, std::vec![0u8; PADDED_LEN + NOISE_AUTHTAG_LEN]))
            .collect();
        let mut buf = std::vec![0u8; PADDED_LEN + NOISE_AUTHTAG_LEN];
        let mut failed = 0usize;
        let r = measure(OPS, || {
            for (idx, nonce, b) in &mut sealed {
                fresh(b);
                let sent = need(
                    noise_remote_encrypt(&alice.remote, b, PADDED_LEN).ok(),
                    "an encryption failed while preparing wg.decap",
                );
                (*idx, *nonce) = (sent.r_idx, sent.nonce);
            }
            let t = Instant::now();
            for (idx, nonce, b) in &sealed {
                buf.copy_from_slice(b);
                let got =
                    noise_remote_decrypt(&bob, &bob.remote, *idx, *nonce, black_box(&mut buf));
                failed += usize::from(got.is_err());
            }
            t.elapsed()
        });
        need((failed == 0).then_some(()), "a decryption failed");
        report(WG_ROWS[1], r);
    }
}

/// The packet header's two pf words (N8.5g0; `bsd`'s raw words and their row, `mbuf.pf.dup.refs`,
/// went with the `Pf` bridge at N8.7): what every packet pays for them.
/// - `mbuf.pf.gethdr.free`: `m_gethdr` and its free, no reference of pf's in the header.
/// - `mbuf.pf.dup`: an mbuf got, `m_dup_pkthdr` of such a header into it, and its free.
/// - `mbuf.pf.dup.typed`: the same of a header that names a state key and a pcb: two references
///   counted and dropped.
const MBUF_PF_ROWS: [&str; 3] = ["mbuf.pf.gethdr.free", "mbuf.pf.dup", "mbuf.pf.dup.typed"];

/// A pcb of the rows: a pool's item with the key's slot, as the kernel's.
struct BenchInp {
    home: PoolHome<BenchInp>,
    inp_pf_sk: ArcSlot<PfStateKey>,
}

hal::pool_home!(BenchInp, home);

impl PfInp for BenchInp {
    fn inp_pf_sk(&self) -> &ArcSlot<PfStateKey> {
        &self.inp_pf_sk
    }
}

/// The rows' pcbs.
static BENCH_INP_PL: TypedPool<BenchInp> = TypedPool::new();

/// `m_dup_pkthdr` of `from` into an mbuf of its own, freed.
fn dup_pkthdr(from: &MbufBox) {
    let mut to = need(m_get(M_DONTWAIT, MT_DATA), "no mbuf");
    if m_dup_pkthdr(&mut to, black_box(from), M_DONTWAIT).is_err() {
        eprintln!("net: no header copy");
        std::process::exit(1);
    }
    drop(black_box(to));
}

fn mbuf_pf_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    if !MBUF_PF_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();
    kernel::net::pf::pf_if::pfi_test_reset();
    mbinit(&BENCH_NMBCLUST);
    if wanted(MBUF_PF_ROWS[0]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                let m = need(m_gethdr(M_DONTWAIT, MT_DATA), "no mbuf");
                drop(black_box(m));
            }
            t.elapsed()
        });
        report(MBUF_PF_ROWS[0], r);
    }
    let from = need(m_gethdr(M_DONTWAIT, MT_DATA), "no mbuf");
    if wanted(MBUF_PF_ROWS[1]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                dup_pkthdr(&from);
            }
            t.elapsed()
        });
        report(MBUF_PF_ROWS[1], r);
    }
    drop(from);
    if wanted(MBUF_PF_ROWS[2]) {
        need(pf_pools_init().ok(), "no state key pool");
        let from = need(m_gethdr(M_DONTWAIT, MT_DATA), "no mbuf");
        pf_mbuf_link_state_key(&from.m_pkthdr().pf, bench_state_key());
        need(
            BENCH_INP_PL.init_recorded(IPL_SOFTNET, 0, "benchinp").ok(),
            "no pcb pool",
        );
        let inp = need(
            BENCH_INP_PL.get_homed(PR_NOWAIT, || BenchInp {
                home: PoolHome::new(),
                inp_pf_sk: ArcSlot::new(),
            }),
            "no pcb",
        );
        pf_mbuf_link_inpcb(&from.m_pkthdr().pf, &*inp);
        drop(inp);
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                dup_pkthdr(&from);
            }
            t.elapsed()
        });
        report(MBUF_PF_ROWS[2], r);
        drop(from);
        if PF_STATE_KEY_PL.nout() != 0 || BENCH_INP_PL.nout() != 0 {
            eprintln!("net: the typed row's references do not balance");
            std::process::exit(1);
        }
    }
}

/// A state key of its own.
fn bench_state_key() -> PfStateKeyRef {
    need(
        PF_STATE_KEY_PL.get_homed(PR_NOWAIT, || {
            let af = sysdefs::net::socket::AF_INET;
            PfStateKey::new(Default::default(), [1, 2], 0, 0, af, 6)
        }),
        "no state key",
    )
}
/* </CODE> */
