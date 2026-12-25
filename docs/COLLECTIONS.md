# Collections: the cost of every method

The reference for N12 (performance) and for the planner, the redesigner and the reviewer
(the rule of 2026-10-29, `4b57e42b`: every walk at the C's cost, step by step). One row per
method of every collection the `kernel` crate uses, with the OpenBSD macro it stands for and
its order. Taken from the implementations in `sys/hal/` on 2026-10-29 (list.rs, pinlist.rs,
tree.rs, owned.rs, pool.rs, malloc.rs, kmbuf.rs, mapped.rs, slot.rs, percpu.rs, refcnt.rs),
not from their doc comments. `n` is the number of elements in the container; `k` the number
of elements a walk visits before it stops.

Four families of intrusive containers exist, and the difference is who owns the element and
which lock guards the links (`docs/IDIOMS.md`: the rows on the `'static` TAILQ/RBT, the owned map entries, the embedded `struct timeout`, the two-phase run-queue move and the buffer cache queues):

| Family | Element | Lock | Since |
|---|---|---|---|
| `hal::list::List`, `hal::tree::Tree` | `&'static`, never freed (the page array, the pmemranges) | the caller's, unchecked | 2026-10-17 (N3) |
| `hal::owned::OwnedTree`, `OwnedList` (+ `SecondaryTree`, `SecondaryList`, `Member`, `SecondaryRef`) | a `PoolBox` the container owns and gives back | `&mut self` | 2026-10-18 (N3) |
| `hal::pinlist::PinList`, `PinRing` | pinned anywhere, a stack frame included | a witness of one lock, checked at every call | 2026-10-21 (N4) |
| `hal::pinqueue::PinQueue` | pinned anywhere (pf's states: pool items), the same `PinEntry` | two: the ends' (a mutex) and the links' (a rwlock), both checked at every call | 2026-12-21 (N8.5a0) |
| `hal::pintree::PinTree` | pinned anywhere, lent not owned (pf's keys, states, kifs, anchors, tables, sources) | a witness of one lock, checked at every call | 2026-12-21 (N8.5a0) |

Every method of these containers does, besides what the table says, a constant number of
checks: `List`/`Tree` an atomic claim of the entry on insert; `PinList`/`PinRing` one atomic
compare of the lock's identity (`bind`) and one of the element's (`linked_entry`); `Owned*`
one poison load and one identity compare. None of them walks to check.

## `hal::list::List` (TAILQ, `&'static` elements)

| Method | C | Order |
|---|---|---|
| `new` | `TAILQ_HEAD_INITIALIZER` | O(1) |
| `is_empty` | `TAILQ_EMPTY` | O(1) |
| `first`, `last` | `TAILQ_FIRST`, `TAILQ_LAST` | O(1) |
| `next(e)`, `prev(e)` | `TAILQ_NEXT`, `TAILQ_PREV` | O(1) |
| `is_linked(e)` | | O(1) |
| `insert_head`, `insert_tail` | `TAILQ_INSERT_HEAD`, `TAILQ_INSERT_TAIL` | O(1) |
| `insert_before(at, e)`, `insert_after(at, e)` | `TAILQ_INSERT_BEFORE`, `TAILQ_INSERT_AFTER` | O(1) |
| `remove(e)` | `TAILQ_REMOVE` | O(1) |
| `pop_head` | `TAILQ_FIRST` + `TAILQ_REMOVE` | O(1) |
| `concat(other)` | `TAILQ_CONCAT` | O(1) |
| `iter` | `TAILQ_FOREACH_SAFE` | O(1) to make, O(1) a step, O(n) the walk |

## `hal::pinlist::PinList` (TAILQ, pinned elements, one lock)

| Method | C | Order |
|---|---|---|
| `new` | `TAILQ_HEAD_INITIALIZER` | O(1) |
| `is_empty(w)` | `TAILQ_EMPTY` | O(1) |
| `first(w)`, `last(w)`, `first_pinned(w)` | `TAILQ_FIRST`, `TAILQ_LAST` | O(1) |
| `next(w, e)` | `TAILQ_NEXT` | O(1) |
| `prev(w, e)` | `TAILQ_PREV` (`config_detach_children`, a refused suspend's resume walk) | O(1) |
| `iter(w)`, `iter_pinned(w)` | `TAILQ_FOREACH` | O(1) a step, O(n) the walk |
| `insert_head`, `insert_tail` | `TAILQ_INSERT_HEAD`, `TAILQ_INSERT_TAIL` | O(1) |
| `insert_after(w, after, e)` | `TAILQ_INSERT_AFTER` | O(1) |
| `try_insert_tail` | `TAILQ_INSERT_TAIL` if not linked (task_add) | O(1) |
| `step_over(w, e)` | `TAILQ_REMOVE` + `TAILQ_INSERT_AFTER(next)` | O(1) |
| `remove(w, e)` | `TAILQ_REMOVE` | O(1) |
| `remove_first(w)` | `TAILQ_FIRST` + `TAILQ_REMOVE` | O(1) |
| `move_last_to_head(w)` | `TAILQ_LAST` + `TAILQ_REMOVE` + `TAILQ_INSERT_HEAD` (`nd6_rtrequest`'s forced GC) | O(1) |
| `hal::link::TaggedLink::move_b_to_head(w, list)` | `TAILQ_REMOVE` + `TAILQ_INSERT_HEAD` of the record a route's word owns (`nd6_resolve`) | O(1): one load of the word, the two link changes |
| `remove_where(w, pred)` | `TAILQ_FOREACH` until `pred`, `TAILQ_REMOVE` | O(k), O(n) worst: a walk from the head |
| `move_first_to(w, dst)` | `TAILQ_REMOVE` + `TAILQ_INSERT_TAIL(dst)` | O(1) |
| `move_where(w, max, pred, dst)` | `wakeup_n`'s walk | O(k): walks until `max` moved or the end, O(n) worst |
| `move_where_across(w, max, pred, dst, wd)` | `FUTEX_REQUEUE`'s walk | O(k), O(n) worst |
| `concat(w, other)` | `TAILQ_CONCAT` | O(1) |

## `hal::pinlist::PinRing` and `BoundRing` (`struct circq`, timeouts)

| Method | C | Order |
|---|---|---|
| `new` | | O(1) |
| `is_empty(w)`, `first(w)` | `CIRCQ_EMPTY`, `CIRCQ_FIRST` | O(1) |
| `iter(w)` | `CIRCQ_FOREACH` | O(1) a step, O(n) the walk |
| `insert_head`, `insert_tail` | `CIRCQ_INSERT_HEAD`, `CIRCQ_INSERT_TAIL` | O(1) |
| `remove(w, e)` | `CIRCQ_REMOVE` (no list named) | O(1) |
| `remove_first(w)` | `CIRCQ_FIRST` + `CIRCQ_REMOVE` | O(1) |
| `move_first(w, dst)` | `CIRCQ_REMOVE` + `CIRCQ_INSERT_TAIL(dst)` | O(1) |
| `concat(w, other)` | `CIRCQ_CONCAT` | O(1): four pointer writes |
| `bound(w)` | | O(1): the binding checked once for the view |
| `BoundRing::{witness, data_mut, first, remove_first, move_first, concat}` | as above | O(1) each |

## `hal::pinqueue::PinQueue` (`struct pf_state_list`: TAILQ, pinned elements, two locks)

The C's protocol (`pfvar_priv.h`, the comment over `struct pf_state_list`): `pfs_mtx` keeps the
head and tail, `pfs_rwl` the links. A walker takes a snapshot of the ends under the mutex and
walks to the snapshot's tail under the rwlock shared, while inserts go on at the tail; a
removal holds both. Each method does, besides the table, one atomic compare per lock it
binds and, on a removal or a `span_from`, one of the element's queue identity, as `PinList`'s
checks. Beyond the C's pointer writes, `insert_tail` claims the element's identity by one
compare-and-swap (`Acquire`) and `remove` gives it back by one `Release` store, where the C's
`TAILQ_INSERT_TAIL` and `TAILQ_REMOVE` do neither.

| Method | C | Order |
|---|---|---|
| `new` | `TAILQ_HEAD_INITIALIZER` + `mtx_init` + `rw_init` | O(1) |
| `is_empty(ends)` | `TAILQ_EMPTY` under `pfs_mtx` | O(1) |
| `insert_tail(ends, e)` | `pf_state_list_insert`'s `TAILQ_INSERT_TAIL` under `pfs_mtx` | O(1): the C's pointer writes, plus the identity's compare-and-swap; no reference counted (the caller pairs it with its own, below) |
| `span(links, ends)` | `mtx_enter`, `TAILQ_FIRST`, `TAILQ_LAST`, `mtx_leave` (`pf_purge_expired_states`' fresh snapshot, `pfsync_bulk_snd_start`) | O(1) to make: two loads |
| `span_from(links, ends, cur)` | the purge's static `cur` and pfsync's `snd_next` resumed with a fresh tail | O(1): one identity compare, two loads |
| `Span::next` | `TAILQ_NEXT` until `state == tail` | O(1) a step, two plain loads (the entry's `next`, and its `this`, the element it was linked for, checked non-null), where the C's macro is one load; O(k) the walk; no count taken per step, as the C takes none under `pfs_rwl` |
| `Span::tail` | `TAILQ_LAST` of the snapshot (`pfsync_bulk_snd_start`'s `snd_tail`) | O(1): one plain load (the element's `this`); its `next` is not read |
| `remove(links, ends, e)` | `pf_state_list_remove`'s `TAILQ_REMOVE` under `pfs_rwl` written and `pfs_mtx` | O(1): the C's pointer writes, plus the ends' fix when `e` is the head or the tail, the identity check before and the identity's `Release` store after |

The C's `pf_state_ref` at insert and `pf_state_unref` at removal are the caller's: N8.5a keeps
the list's reference as a parked count of the state's `PoolArc` (`PoolArc::park` at insert,
`PoolArc::drop_parked` at removal, one RMW each, the C's pair).

## `hal::pintree::PinTree` (RBT, pinned elements the tree lends, one lock)

On `hal::owned`'s red-black engine (the same `rb_link`, `rb_remove`, `rb_next` as
`OwnedTree`). Each method does, besides the table, one load and compare of the lock's binding,
and each node it visits two loads and a compare (the tree's identity and the entry's owner)
before its links are read, where the C's `RBT_LEFT`/`RBT_RIGHT` read the link alone (as
`OwnedTree`'s `view`).

| Method | C | Order |
|---|---|---|
| `new` | `RBT_INITIALIZER` | O(1) |
| `is_empty(w)` | `RBT_EMPTY` | O(1) |
| `find(w, key)`, `nfind(w, key)` | `RBT_FIND`, `RBT_NFIND` (a key element on the stack, as `pf_find_state`'s) | O(log n) |
| `find_by(w, f)`, `nfind_by(w, f)` (N8.5a) | `RBT_FIND`, `RBT_NFIND` with a key that is not an element (`pf_find_state_byid`'s id and creator): `f(e)` is the key's order against `e` | O(log n), one call of `f` per node; the same descent as `find`, which is written through it; a closure inconsistent with the order loses the lookup, never memory |
| `min(w)` | `RBT_MIN` | O(log n) |
| `next(w, e)` | `RBT_NEXT` | O(log n) worst, O(1) amortised over a walk; never a `find` per step |
| `iter(w)` | `RBT_FOREACH` | O(log n) to make, O(1) amortised a step, O(n) the walk |
| `insert(w, e)` | `RBT_INSERT`: `None`, or the collider lent with the witness shared | O(log n): the search, the C's link and rebalance writes; beyond the C, the entry's within check (address arithmetic and one compare) and one compare-and-swap of its identity (`Acquire`) |
| `remove(w, e)` | `RBT_REMOVE` | O(log n): the C's unlink and rebalance writes, then the entry's clear; beyond the C, the identity check before and its `Release` store after |

No reference is counted: the tree holds none, as the C's `tree_id` holds none; a tree that
keeps its element alive (`pf_statetbl`'s key) parks one in the element's `PoolArc` beside it
(`PoolArc::park` at insert, `PoolArc::drop_parked` at remove, one RMW each, the C's
`pf_state_key_ref`/`unref` pair).

Per new pf state (N8.5a's use of both containers): at most 4 identity compare-and-swaps where
`pf_state_insert` writes plain links (the state list's, the `tree_id` tree's, and the two keys'
trees when both keys are new; 3 when the wire and stack keys are one), and as many `Release`
stores at its removal.

## pf's walks and operations against the C (N8.5a)

The containers above as pf's data model uses them (`sys/kernel/net/pf/`), against
`pf.c`. Measured before N8's close (2026-12-23, release, the best of three runs) against
`sys/bsd/benches/legacy_pf.rs` at 30409e148: `pf.purge.scan-1k` 5,488.6 -> 4,753.0 ns,
`pf.test.state-hit.in` 239.3 -> 157.3, `.out` 243.8 -> 159.1, `pf.test.rules-32` 444.6 -> 477.5
(+7 %, kept: N12's).

| Walk or lookup | C | Here | Order and extra |
|---|---|---|---|
| state list scan (purge, `DIOCGETSTATES`, `DIOCCLRSTATES`, pfsync's bulk) | `TAILQ_NEXT` to the snapshot's tail | `Span::next` (`PinQueue`) | O(1) a step, two loads; no count per state |
| a key's states (`pf_find_state`, `pf_state_key_attach`'s collision test) | `TAILQ_FOREACH` | `OwnedList::iter` | O(1) a step, equal |
| `pf_statetbl` lookup (N8.5e, N8.5g2) | `RBT_FIND` with a key on the stack | `PinTree::find` with a `PfStateKey` made as the key, or `find_by` over a plain key and an order written once with `pf_state_compare_key` (N8.5g2's choice, as `tree_id`'s below) | O(log n); + one witness check; with `find`, + the key's own words initialised (its entry, list, slot and flags: a few stores the C's stack key does not make), which `find_by` does not make |
| a packet's state (`pf_find_state`, N8.5g2) | `RBT_FIND` of the key, or none when the packet's own key names its reverse; `TAILQ_FOREACH` of the key's states to the first of its interface | the same: `find_by` once at most, then the key's list walked with `next` | O(log n) or O(1), then O(states of the key) as the C; one count pair for the state found, the caller's `pf_state_ref` in the C |
| an ICMP message's state (`pf_icmp_state_lookup`, N8.5g2) | one `pf_find_state`, and a second for an ICMPv6 answer that finds none (a multicast query's); for an error, one by the quoted packet's key | the same lookups, in the same order | as `pf_find_state`, once or twice as the C |
| `tree_id` lookup (`pf_find_state_byid`, N8.5g2, N8.5h) | `RBT_FIND` with a `pf_state` on the stack holding only `id` and `creatorid` | `TREE_ID.find_by(w, \|e\| pf_state_id_order(id, creatorid, e))`, the order `pf_state_compare_id` itself is written through | O(log n); + one witness check |
| rule walk, skip jump (N8.5g1) | `TAILQ_NEXT`, `r = r->skip[i].ptr` | `PinList::next`, `ExclGuarded::get` of `skip[i]` | O(1); + one identity compare a step |
| the anchors that `anchor "a/*"` calls (`pf_match_rule`, N8.5g1) | `RB_MIN` of the children, `RB_NEXT` from the one in the frame | `PinTree::min`, `next` from the frame's handle | O(1) amortised a step, equal; + one count pair a child |
| kif, anchor, table, source and limiter trees | `RB_FIND`, `RB_NEXT`, `RBT_*` | `PinTree::find`, `next` | `next` O(log n) worst, O(1) amortised; never a `find` per step |
| anchor by path (`pf_find_anchor`, N8.5b) | `RB_FIND` with a `malloc`ed `struct pf_anchor` as the key (a `strlcpy` of the path) | `PF_ANCHORS.find_by` over the path itself | O(log n); no allocation nor copy; `pf_get_leaf_ruleset` one descent per component missing, as the C |
| kif by name (`pfi_kif_find`, N8.5b) | `RB_FIND` with a key on the stack | `PFI_IFS.find_by` over the name itself | O(log n); no key |
| fingerprint of a SYN (`pf_osfp_find`, N8.5c) | `SLIST_FOREACH` | `OwnedSlist::iter` | O(1) a step; + the list's `OnceStatic` load and one identity compare a call |
| a fingerprint's systems (`pf_osfp_match`, `pf_osfp_add`, `pf_osfp_get`, N8.5c) | `SLIST_FOREACH` | `OwnedSlist::iter` | O(1) a step; `pf_osfp_match` none, the list is lent; the ioctls + one identity compare a fingerprint |
| every kif (`pfi_update_status`, `pfi_get_ifaces`, `pfi_set_flags`, `pfi_xcommit`, N8.5c) | `RB_FOREACH` | `PinTree::iter` | O(1) amortised a step, equal; + one identity compare per kif's cells |
| every kif, some freed (`pfi_clear_flags`, N8.5c) | `RB_FOREACH_SAFE` | `PinTree::next` through a handle to the next | O(1) amortised a step; + one count pair a kif, ioctl path only |
| an interface's groups (`pfi_kif_match` of a rule on a group, N8.5c) | `TAILQ_FOREACH` of `if_groups` | `Ifnet::groups().iter()` | O(1) a step; + two atomic operations a rule that names a group, on the packet path (the snapshot's reader count; N12) |
| a kif's dynamic addresses (`pfi_kif_update`, N8.5c) | `TAILQ_FOREACH` | `PinList::first`, `next` through a handle to the one updated | O(1) a step, equal; + one count pair and one identity compare an address: a change of interfaces, groups or addresses and the rules' ioctls only |
| an interface's groups, each one's dynamic addresses (`pfi_kif_update`, N8.5c) | `TAILQ_FOREACH` of `if_groups`, a call of itself | `Ifnet::groups().snapshot()`, one level | O(1) a step, equal; + one count pair for the list and one for each group's kif, the same paths |
| a group's members (`pfi_table_update`, N8.5c) | `TAILQ_FOREACH` of `ifg_members` | `IfgGroup::members().iter()` | O(1) a step, equal |
| an interface's addresses (`pfi_instance_add`, N8.5c) | `TAILQ_FOREACH` of `if_addrlist` | `if_addrlist().iter` under the net lock's proof | O(1) a step, equal; + one atomic pair an interface (`NetHeld::reader`'s count, under the write lock) and, when the address hook runs it, one more a hook (`with_net_held`, which has the proof its caller did not give): a change of interfaces, groups or addresses and the rules' ioctls only |
| table by name (`pfr_lookup_table`, N8.5b) | `RB_FIND` with a `struct pfr_table` cast to a table | `PFR_KTABLES.find_by` over the request's table itself | O(log n); the caller's handle, one count pair, ioctl paths only |
| address in a table (`pfr_match_addr`, `pfr_kentry_byaddr`, `pfr_update_stats`, N8.5b) | `rn_match` with a key on the stack, no lock | `RadixTree::matches` with a `PfrKey` on the stack under the tree's `Rwlocked`, the entry lent | O(prefix length); + the tree's lock, one shared pair a lookup (the user's decision of 2026-11-24); no count, no allocation |
| entries of a table (`pfr_walktree`: get, mark, enqueue, sweep, `pfr_dynaddr_update`, N8.5b) | `rn_walktree` with a callback | `pfr_entries`, an iterator over `RadixTree::first` and `next` | O(1) amortised a step, O(n) the walk |
| entry by its number (`pfr_kentry_byidx`, each step of `pfr_pool_get` from entry to entry, N8.5b) | `rn_walktree` from the first entry, stopped at the number | the same walk, `nth` | O(n) a step, the C's; under the one shared hold of the call |
| tag table (`tagname2tag`, `tag2tagname`, `tag_unref`) | `TAILQ_FOREACH`, no lock | `OwnedList::iter` under the table's `Mutexed` (5a-D5) | O(n) as the C; + one mutex pair per call, off the packet path |
| `pf_find_state_byid`, `pf_find_state_all` (N8.5e) | `RBT_FIND`, then `TAILQ_FOREACH` of the key's states | `PinTree::find_by` over a plain key, `OwnedList::iter` | equal; + one witness check |
| `pf_statelim_find`, `pf_sourcelim_find`, `pf_source_find` (N8.5e) | `RBT_FIND` with a whole limiter or source on the stack | `PinTree::find_by` over the id or a `PfSourceKey` | O(log n), equal; + one witness check, without the C's stack object |
| `pf_get_src_node`, `PfState::rm_src_node` (N8.5e) | `SLIST_FOREACH` of the state's nodes | `OwnedList::iter` | equal (at most one node of each kind); + one relaxed load a node, its mark |
| `pf_insert_src_node` (N8.5e, a new state of a tracked source) | `RB_FIND` with a node on the stack; new: `RB_INSERT` | `TREE_SRC_TRACKING.find_by` over the rule, kind, family and address; new: `insert`, `park` | O(log n), equal; one count pair for the caller's handle, which the state's item then keeps |
| `pf_calc_skip_steps` (N8.5e, a ruleset's commit) | one `TAILQ` pass, each field's head moved up to the rule that differs | the same pass over `PinList::next` | O(rules) per field, equal; + one count pair per step written (the step keeps its rule) |
| the purge's scan (`pf_purge_expired_states`, N8.5e) | from `pf_purge_states_cur`, `TAILQ_NEXT` a state, the expired ones on a list through a member of every state | `PinQueue::span_from` the cursor (or `span`), `Span::next`, the expired ones' handles in a local array of 64 | O(1) a step, equal; no count for a live state, one per state that ends; + two `PF_PURGE` mutex pairs a call (the cursor taken, and left) |
| a pfsync slice's five queues of states (`pfsync_q_ins`, `pfsync_q_del`, `pfsync_slice_write`, `pfsync_slice_drop`, N8.5j) | `TAILQ_INSERT_TAIL`, `TAILQ_REMOVE`, `TAILQ_FIRST` with `TAILQ_REMOVE` through `sync_list` | `PinList::insert_tail`, `remove`, `first` with `remove` on the same member, under the slice's mutex | O(1) each, equal; + one identity compare a call; the reference parked and adopted is the C's `pf_state_ref` and `pf_state_unref` |
| the states of a pfsync bulk update (`pfsync_bulk_snd_states`, N8.5j) | `TAILQ_NEXT` from `snd_next` to `snd_tail` | `PinQueue::span_from` the kept handle, `Span::next` | O(1) a step, equal; + one `pfs_mtx` pair a packet after the first, and one count pair for the state a packet stops at |
| the states a peer clears (`pfsync_in_clr`, N8.5j) | one snapshot, the walk again for each message | a `PinQueue::span` and its walk for each message | O(n) a message, equal; + one `pfs_mtx` pair for each message after the first |
| the purge of source nodes and of sources (`pf_purge_expired_src_nodes`, `pf_source_purge`, N8.5e) | `RB_NEXT` and `TAILQ_FOREACH_SAFE`, the next one taken before the removal | `PinTree::next`, `PinList::next` through a handle to the next one that goes | equal; + one count pair per one removed, none per one kept |
| the states of a source over its limit (`pf_src_connlimit` with `flush`, N8.5e) | `RBT_FOREACH` of `tree_id`, no lock (OPENBSD_BUGS 651) | `TREE_ID.iter` under `PF_LOCK` and the state lock shared | O(n), equal; + the two locks, once, only for a source over its limit |
| the next address of a pool (`pf_map_addr`, N8.5g1) | `pfr_pool_get` a step over a table (`least-states`: one turn of it), arithmetic over a network | the same calls | equal; + one count pair for the interface of each better address of a `least-states` turn, whose handle is kept |
| the source node a pool remembers (`pf_map_addr_sticky`, N8.5g1) | `RB_FIND` with a node on the stack; once more in `pf_insert_src_node` for a new one | `TREE_SRC_TRACKING.find_by`, the same two | O(log n), equal; one count pair for the caller's handle. The states of a node whose address left the pool: `TREE_ID.iter`, the C's `RBT_FOREACH`, + the state lock, shared, once |
| a free port on an address (`pf_get_sport`, N8.5g1) | `pf_find_state_all` a port, `PF_LOCK` alone; the redirect's address once, after it | `pf_state_key_free` a port, one `PF_STATETBL.find_by` and the states of that key, under one shared hold of the state lock; the redirect's address first, once per source address tried | O(log n) a port, equal; + one pick of the `rdr` pool per source address after the first; + one shared pair of the state lock per address tried (the trees open to their own lock's witness): once for a new translated state |
| the rule of an image's number (`pf_state_import`, N8.5e) | `TAILQ_FOREACH` to the number | `PinList::iter`, `nth` | O(n), equal; the state's own handle of its rule |
| a fragment's datagram (`pf_find_fragment`, N8.5f) | `RB_FIND` of a node on the stack, `RB_FIND` of a datagram on the stack | `PF_FRNODE_TREE.find_by` over a plain key, `fn_tree.find_by` over the id | O(log n) twice, equal; + two witness checks |
| `pf_frent_previous` (N8.5f) | `TAILQ_LAST`, up to 16 entry points, then `TAILQ_NEXT` within one | `PinList::last`, the same entry points, `PinList::next` | O(1) a step, equal: 16 and 64 at most; + one identity compare a step |
| the overlaps of a new fragment, `pf_join_fragment`, `pf_free_fragment` (N8.5f) | `TAILQ_NEXT`, `TAILQ_FIRST`, `TAILQ_REMOVE` | `PinList::next`, `first`, `remove` | O(1) a step, equal; + the entry's parked reference given back |
| `pf_purge_expired_fragments`, `pf_flush_fragments` (N8.5f) | `TAILQ_LAST` while it is old, or until a tenth is free | `PinList::last` | O(1) a step, equal; no search |

| Operation | C | Here | Extra against the C |
|---|---|---|---|
| `pf_state_list_insert` | `pf_state_ref`, `pfs_mtx`, `TAILQ_INSERT_TAIL` | `PoolArc::park`, `PF_STATE_LIST_MTX`, `insert_tail` | the identity's compare-and-swap |
| `pf_state_list_remove` | `rw_assert_wrlock`, `pfs_mtx`, `TAILQ_REMOVE`, `pf_state_unref` | the links' `&mut` witness (a type), `PF_STATE_LIST_MTX`, `remove`, `PoolArc::drop_parked` | the identity check and its `Release` store |
| `pf_state_key_attach`, new key | `RBT_INSERT` (the caller's reference becomes the tree's), `pool_get` of the item, `TAILQ_INSERT_TAIL` or `_HEAD`, `st->key[idx]` | `PinTree::insert`, `PoolArc::park`, `BoxPool::get`, `OwnedList::push` or `insert_before`, `OnceStatic::set` | the identity's compare-and-swap; the slot's set; an if-bound state put at the head goes before the first through a `SecondaryRef` (one count pair: `OwnedList` has no `push_head`, which would be a `hal` piece) |
| `pf_state_key_attach`, collision kept | `pf_state_key_ref(cur)` | `PoolArc::from_ref(cur)` while the tree lends it | none |
| `pf_state_key_detach`, the state's item first on the key's list | `TAILQ_REMOVE`, `pool_put` | `OwnedList::pop`, the box dropped by the caller | none |
| the same, its item not first | `TAILQ_REMOVE` | `SecondaryRef::set` then `OwnedList::take` | one count pair |
| the same, the key's last item | `RBT_REMOVE`, the reverse and pcb unlinks (`pf_inp_mtx`), `pf_state_key_unref` | `PinTree::remove`, `ArcSlot::take`, `PF_INP`, `PoolArc::drop_parked` | the identity's `Release` store |
| `st->key[i]` read | a plain load | `OnceStatic::get` | an acquire load (`ldar` for `ldr`) |
| `sk_reverse` | a load; `atomic_cas_ptr` after a `pf_state_key_ref`, the loser's unref | `ArcSlot::get` (the binding's compare and an acquire load); `set_if_none` after a check of the slot, so a race seen lost costs no count | the binding's compare per access |
| `pf_create_anchor` (N8.5b) | `pool_get`, `RB_INSERT` twice, `refcnt_init` | `get_homed`, `PinTree::insert` twice, `PoolArc::park` | the parent's handle (one add); the caller's handle beside the trees' |
| `pf_find_ruleset`, `pf_get_leaf_ruleset` (N8.5b) | a pointer | a handle (`PoolArc::from_ref`) | one count pair, ioctl paths only |
| `pf_remove_if_empty_ruleset`, a level (N8.5b) | `RB_REMOVE` twice, `pf_anchor_rele` | `PinTree::remove` twice, `PoolArc::drop_parked`, `parent.take()` | the anchor's handle of its parent, given back (one count) |
| `pfi_kif_get` (N8.5b) | `RB_FIND`; new: `malloc`, `RB_INSERT` | `find_by` and `PoolArc::from_ref`; new: `get_homed`, `insert`, `park` | the caller's handle: one count pair, off the packet path |
| `pfi_kif_insert`, the C's `pfi_kif_get` with a `prealloc` (N8.5b) | `RB_FIND`; new: `RB_INSERT` | `insert`, `park`, or `PoolArc::from_ref` of the one there | the same count pair; one descent less for a new name |
| `pf_find_fragment`, found (N8.5f) | `TAILQ_REMOVE`, `TAILQ_INSERT_HEAD` | `PinList::remove`, `insert_head` | two identity stores; one count pair for the caller's handle |
| `pf_frent_insert`, `pf_frent_remove` (N8.5f) | the queue's pointers, `fr_firstoff`, `fr_entries`, `fr_holes` | `PinList::insert_after` or `remove`, `PoolArc::park` or `drop_parked`, the same three | one count pair for the queue's reference, one for the predecessor's handle and, in a fragment that is its entry point's first, one for that |
| a table's work queue, an element on and off (N8.5b) | `SLIST_INSERT_HEAD`, `SLIST_FOREACH` | `PfrQueue::push`, `pop` | a parked reference (one count pair), the identity's compare-and-swap and `Release` store; ioctl and commit paths only |
| `pfr_insert_kentry`, `pfr_remove_limiter_kentry` (N8.5b) | `rn_lookup`, `pool_get`, `rn_addroute`; `rn_lookup`, the queue of one, `rn_delete`, `pool_put` | the same steps, the lookup and the insert under one exclusive hold of the tree; the removal's lookup under a shared one | the tree's lock: one exclusive pair for the insert, a shared and an exclusive one for the removal |
| `pfr_clstats_kentries`, an entry (N8.5b) | `SLIST_FOREACH`, `pool_put` of its counters | `PfrQueue::pop`; its counters cleared in place under its tree's lock | the queue's, and one exclusive lock pair per entry that has counters (the packet path counts under the shared one); ioctl and commit paths only |
| `pfi_kif_ref`, `pfi_kif_unref` (N8.5b) | one `++` or `--` | the same, on a cell of `PF_LOCK` | one identity compare per cell opened; the user's own handle is counted by its owner (the state's and the rule's, made once) |
| `pf_osfp_add` of a new fingerprint (N8.5c) | `pf_osfp_insert`: a walk to the tail, `SLIST_INSERT_AFTER` | `OwnedSlist::push_tail` | none: O(1) where the C is O(n), after the same O(n) search |
| `pf_osfp_flush`, a fingerprint (N8.5c) | `SLIST_REMOVE_HEAD` and a `pool_put` per system, then its own | `pop_head`, the box's drop | none |
| `pf_anchor_setup`, `pf_remove_anchor` (N8.5c) | `malloc` of `MAXPATHLEN`, `refcnt++`; `--refcnt` | slices, a `malloc` only for a relative name under a path; the same count, on a cell of `PF_LOCK` | the handle the rule holds: one count pair, ioctl path only |
| `pfi_dynaddr_setup` (N8.5c) | `pool_get`, `pfi_kif_get`, `pfr_attach_table`, `TAILQ_INSERT_TAIL` | the same steps, the item made last with its kif and table in it; `PoolArc::park` for the list's reference | three count pairs (the record's handles of its kif and table, the list's), the identity's compare-and-swap; ioctl path only |
| `pfi_match_addr` (N8.5c, the packet path) | a count, then `pf_match_addr` or `pfr_match_addr` | the same | one identity compare; the table's as its row says |
| `pfi_address_add` (N8.5c) | a store at `pfi_buffer_cnt`; when full `mallocarray` of the double, `memcpy`, `free` | the same, in a buffer the caller holds | none; `pfi_table_update` moves the buffer's three words out of their cell and back |
| `pfi_attach_ifnet`, `pfi_detach_ifnet` (N8.5c) | one `PF_LOCK` pair, one `malloc` or `free` of the hook's task | the same | the two slots' and the hook's handles of the kif (three count pairs); a detach of what pf does not know takes the lock to see it |
| `ifp->if_pf_kif` (N8.5c) | a load | the net cell's `get` (N8.5g1) | the lock identity's compare |
| `pf_set_protostate` | `atomic_dec_int(&states_halfopen)` | the state's mark taken off (N8.5g1, `docs/OPENBSD_BUGS.md` 930), then the same, if it was on | one load of the mark, and for a state that counted one swap; a new half open TCP state one store |
| an anchor entered and left (`pf_match_rule`, N8.5g1) | a frame of five pointers written and read | the frame moved on and off the stack's cell, with a handle of the rule that calls the anchor | one count pair, and three for the last rule that matched in a ruleset, its anchor and the rule that calls that |
| a `match` rule that matched (N8.5g1) | `pool_get` of the item, `SLIST_INSERT_HEAD` | `BoxPool::get`, `OwnedList::push` | one count pair, the item's handle of its rule |
| a `match` rule that translates (N8.5g1) | `pf_get_transaddr` where the walk stands | the walk left with a handle of the rule and taken up after it (`docs/IDIOMS.md`) | two count pairs and the ruleset's queue found again |
| `pf_test_rule`'s answer (N8.5g1) | four pointers | `PfTestOut`: handles, which pf_test reads after `PF_LOCK` is given back | those of the rule, its anchor and the rule that calls it, moved, not counted again |
| `PfLoc` load or store (`*pd->src`, `*pd->pcksum`; N8.5e) | a load or store through the pointer | the enum's `match`, then the slice's bound | one branch and one compare |
| `pf_state_key_setup` (N8.5e) | `pool_get` of one key, or two; one reference more for a shared one | the same | none |
| `pf_remove_state`, `pf_free_state` (N8.5e) | `RBT_REMOVE` twice, `TAILQ_REMOVE`, `pf_state_unref` | `pf_detach_state`, `TREE_ID.remove`, `pf_state_list_remove` | the rows above; `tree_id` holds no reference on either side |
| a state off its source limiter (`pf_unwire_limiters`, N8.5e) | `RBT_FIND` of the limiter and of the source, `TAILQ_REMOVE` | the same two searches (the source under a handle), `OwnedList::remove` | one count pair for the source's handle |
| `pf_source_used`, `pf_source_rele` at a mark (N8.5e) | `pfr_insert_kentry`, `pfr_remove_limiter_kentry` | the same; at the low mark the list of active limiters first, and two lookups at most in each with the same table for each routing domain it has sources in (N8.5h, decision 69) | none but the table's locks above |
| a translated packet (N8.5e, called by N8.5g1 and N8.5g2) | writes through `mtod` | `PfPdesc::make_writable` once before its first store | one flag test; a copy only when the cluster is shared, where the C writes into the other holder's data |

Transitions (the hot operations, N8.5e and N8.5g2 build them over these): a state hit takes the
state lock shared once and one count pair, as the C; a new state `PF_LOCK` once, the state lock
exclusively once and `pfs_mtx` once, its counts the C's (the trees' references are the caller's,
parked); the purge's scan `pfs_rwl` shared and `pfs_mtx` once per call, plus `PF_PURGE`'s
mutex twice and one count pair for its cursor per call, never per state; the states it ends
under one hold of the three locks a call, as the C.

## IPsec's walks and operations against the C (N8.6b1)

`sys/kernel/netinet/ip_ipsp.rs` against `ip_ipsp.c`. The host row is `ipsec.gettdb`
(`sys/kernel/benches/net.rs`): 38.4 ns at N8's close, release, against 33.2 of `bsd`'s copy at N8.6b2.

| Walk or lookup | C | Here | Order and extra |
|---|---|---|---|
| `gettdb_dir`, `gettdbbysrcdst_dir`, `gettdbbydst`, `gettdbbysrc` | `tdb_sadb_mtx`, one hash, the chain, `tdb_ref` | the same, `PinList::next` a step, `PoolArc::from_ref` before the mutex is left | O(1) a step, equal; + one identity compare a step |
| `tdb_walk` | the tables bucket by bucket onto one list with a reference each, then the callback unlocked | the handles into one array sized by `TDB_COUNT`, then the callback unlocked | O(n), one allocation (the C's list is linked through the TDB) |
| `tdb_walk_srcdst` (`udpencap_ctlinput`, `ipsec_input.c:1012-1023`) | `tdb_snext` under `tdb_sadb_mtx`; `tdb_inext` in it | `PinList::next` under it; `TdbWalk::tdb_inext` in it | O(1) a step, equal; a step of a bundle takes that TDB's mutex, which the C, reading the link bare, does not |
| `ipsp_ids_insert`, `ipsp_ids_lookup` | `RBT_INSERT`, `RBT_FIND` | `PinTree::insert`, `find_by` | O(log n), equal |
| `ipsp_ids_gc` | `LIST_FOREACH_SAFE` in one hold of `ipsec_flows_mtx` | the same, the next taken before the removal | O(n), equal; + one count pair a step |
| `ipsp_spd_lookup`, the policy (N8.6b2) | `rn_match` | `RadixTree::matches`, the policy borrowed from its tree | O(W), W the key's bits, equal; no count |
| `spd_table_walk` (N8.6b2) | `rn_walktree`, the next leaf before the call | `RadixTree::first`, `next`, the next before the call | O(n) the walk, equal; + one count pair a step, the policy the walker may delete |
| `ipsp_pending_acquire`, `ipsec_get_acquire` (N8.6b2) | `TAILQ_FOREACH` under `ipsec_acquire_mtx` | `PinList::iter` under it | O(n), equal |

| Operation | C | Here | Extra against the C |
|---|---|---|---|
| `puttdb` | three hashes, three pushes | the same, the bucket noted in the TDB, `PoolArc::park` | the identity's compare-and-swap |
| `tdb_unlink` | three hashes and a scan of each chain, O(chain) | the noted buckets, `PinList::remove` | none; O(1) for the C's O(chain) |
| `tdb_rehash` | `tdb_hnext`, push | `first`, `remove`, `insert_head` | one count pair an SA |
| arming a timeout | `timeout_add_sec` (the wheel's lock once), `tdb_ref` | `set_shared`, `add_sec` (the wheel's lock twice), the handle | one lock pair of the wheel, when an SA is added or first used only |
| `tdb_firstuse`'s arming (`ipsec_input.c:343-355`) | a test of `tdb_first_use`, then `tdb_mtx` once | a relaxed load, then one compare-and-swap and `tdb_mtx` once | none after the first packet |
| the bundle test of an output | a load of `tdb_onext` | a relaxed load of `bundled` | none without a bundle; with one, `tdb_mtx` once |

The policy database (`sys/kernel/netinet/ip_spd.rs`, N8.6b2) against
`ip_spd.c`. The host row is `ipsec.spd-lookup`, in the same file.

| Operation | C | Here | Extra against the C |
|---|---|---|---|
| `ipsp_spd_lookup`, out, a good SA cached | `rn_match`, `ipo_tdb_mtx` twice, `tdb_ref` | the match, `ipo_tdb_mtx` once, `PoolArc::from_ref` | none; one lock pair less |
| the same, no good SA cached | `ipo_tdb_mtx` three times (twice when nothing was added since), `gettdbbydst` | twice (once), the search | none; one lock pair less. An SA taken out of the cache is given back after the mutex, not in it |
| `ipsp_spd_lookup`, in, through the cached SA | `ipo_tdb_mtx` twice | once | none; one lock pair less |
| the same, through another good SA | three times | once | none; two lock pairs less. A test of the deleted flag |
| the same, in the clear or through an SA that does not serve | twice or three times (one more with a search), `gettdbbysrc` | once (twice), the search | none; one or two lock pairs less |
| `ipsp_spd_lookup`, out, a `BYPASS` socket's packet to the gateway itself | once | once | none, and none less |
| `ipsp_spd_lookup`, a flow of type bypass | `ipo_tdb` read without the mutex | none | none: a flow changed to bypass forgets its SA when it is changed (row 625 of `OPENBSD_BUGS.md`, decision 62) |
| `ipsp_acquire_sa` | `ipsec_acquire_mtx` twice, the wheel's lock once | twice (the search and the insertion in one hold, the number's store in another), the wheel's twice | one lock pair of the wheel an acquire, as an SA's timeouts |
| `ipsec_delete_policy` | `rn_delete`, both mutexes once | the same | none |
| `spd_table_add`, a longer table | one allocation, the pointers copied | one allocation, the trees moved | none |

## `hal::tree::Tree` (RBT, `&'static` elements)

| Method | C | Order |
|---|---|---|
| `new`, `is_empty`, `root` | `RBT_INITIALIZER`, `RBT_EMPTY`, `RBT_ROOT` | O(1) |
| `left(e)`, `right(e)`, `parent(e)`, `is_linked(e)` | `RBT_LEFT`, `RBT_RIGHT`, `RBT_PARENT` | O(1) |
| `min`, `max` | `RBT_MIN`, `RBT_MAX` | O(log n) |
| `next(e)`, `prev(e)` | `RBT_NEXT`, `RBT_PREV` | O(log n) worst a step; O(1) amortized over a full in-order walk |
| `find`, `nfind`, `find_by`, `nfind_by` | `RBT_FIND`, `RBT_NFIND` | O(log n) |
| `iter` | `RBT_FOREACH_SAFE` | O(log n) to make (`min`), O(1) amortized a step, O(n) the walk |
| `insert(e)` | `RBT_INSERT` | O(log n): the search, then recolouring up with at most two rotations |
| `remove(e)` | `RBT_REMOVE` | O(log n): the successor when two children, then the fix-up |

### Note: `next` and `prev` are O(1) only inside a walk

The successor of one element (the C's `_rb_next`, `subr_tree.c`: down to the minimum of the
right subtree, or up to the first ancestor reached from a left child) costs up to the
tree's height, O(log n), when taken alone. Over a full in-order walk (`min`, then `next`
until `None`, which is what `iter` does) every edge of the tree is crossed at most twice,
once down and once up, so n steps cost at most 2(n - 1) moves: O(n) the walk, O(1)
amortized a step. The same holds for `prev` from `max`, and for every RBT of this file
(`Tree`, `OwnedTree`, `SecondaryTree`).

The amortized bound needs the walk to go on from the element it holds. It is lost when the
element is found again at each step: `find(key)` is O(log n) from the root every time, so
`find` + `next` per step is O(n log n) a walk. That was N3's `next_key` in
`sys/kernel/vm/map.rs` (a walk that kept only the entry's key, since a reference could not
outlive the `&mut`), in 13 places, removed by N12.1 (`a3743945`): the walks now hold their
entry through a counted link and call `next(e)`. Restarting a walk from `find` after each
change of the tree, as the C itself does in a few places, has the same cost and is taken
only where the C takes it, as a named decision in the brief. The same applies to a `PinList`
or `OwnedList` walk: `next(e)` is O(1), `remove_where`/`move_where` from the head at each
step is not.

## `hal::owned::OwnedTree` (RBT that owns its `PoolBox` elements; the map's address tree)

| Method | C | Order |
|---|---|---|
| `new`, `is_empty`, `root` | `RBT_INITIALIZER`, `RBT_EMPTY`, `RBT_ROOT` | O(1) |
| `contains(e)` | | O(1): an identity compare, no search |
| `left`, `right`, `parent` | `RBT_LEFT`, `RBT_RIGHT`, `RBT_PARENT` | O(1) |
| `min`, `max` | `RBT_MIN`, `RBT_MAX` | O(log n) |
| `next(e)`, `prev(e)` | `RBT_NEXT`, `RBT_PREV` | O(log n) worst a step; O(1) amortized over a walk (the note under `Tree`) |
| `find`, `nfind`, `find_by`, `nfind_by` | `RBT_FIND`, `RBT_NFIND` | O(log n) |
| `iter` | `RBT_FOREACH` | O(log n) to make, O(1) amortized a step, O(n) the walk |
| `insert(box)`, `insert_get(box)` | `RBT_INSERT` | O(log n); an augmented tree adds the augment walk up the ancestors, O(log n) worst, which stops at the first unchanged summary |
| `take_by(key_vs)` | `RBT_FIND` + `RBT_REMOVE` | O(log n), plus the augment walk when augmented |
| `augment(e)` | `RBT_AUGMENT` | O(log n) worst; O(1) when `e`'s summary does not change; nothing on a tree that is not augmented |
| `drain_into(dead)` | `uvm_map_teardown`'s walk + `RBT_INIT` | O(n), no rebalancing |

## `hal::owned::OwnedList` (TAILQ that owns its `PoolBox` elements; the dead queue, knotes)

| Method | C | Order |
|---|---|---|
| `new`, `is_empty`, `first`, `last` | `TAILQ_*` | O(1) |
| `next(e)`, `prev(e)`, `contains(e)` | `TAILQ_NEXT`, `TAILQ_PREV` | O(1) |
| `iter` | `TAILQ_FOREACH` | O(1) a step, O(n) the walk |
| `push(box)` | `TAILQ_INSERT_TAIL` | O(1) |
| `insert_before(at, box)`, `insert_after(at, box)` | `TAILQ_INSERT_BEFORE`, `TAILQ_INSERT_AFTER` | O(1) |
| `move_to_tail(e)` | `TAILQ_REMOVE` + `TAILQ_INSERT_TAIL` of an element the list keeps (the name cache's LRU) | O(1) |
| `move_before(at, e)`, `move_after(at, e)` | `TAILQ_REMOVE` + `TAILQ_INSERT_BEFORE`, `_AFTER` of an element the list keeps | O(1) |
| `pop()` | `TAILQ_FIRST` + `TAILQ_REMOVE` | O(1) |
| `take(r)` | `TAILQ_REMOVE(e)` by a counted reference, anywhere on the list | O(1), no walk (the stored pointer read from the predecessor's link) |

## `hal::owned::OwnedSlist` (singly-linked, the links own the next element; mbuf chains, packet lists, socket buffers)

| Method | C | Order |
|---|---|---|
| `new`, `is_empty`, `len`, `first` | `MBUF_LIST_INITIALIZER`, `ml_empty`, `ml_len`, `ml_first` | O(1) |
| `last` | `ml_tail`, `sb_mbtail` | O(1) (the tail word) |
| `next(e)` | `m->m_next`, `m->m_nextpkt` | O(1) |
| `iter` | `for (m = first; m != NULL; m = m->m_next)` | O(1) a step, O(n) the walk |
| `push_head(box)` | insert first | O(1) |
| `push_tail(box)` | `ml_enqueue`, `sbappend`'s tail | O(1) |
| `pop_head()` | `ml_dequeue` | O(1) |
| `concat(&mut other)` | `ml_enlist`, `m_cat`'s chain | O(1) |
| `into_head()` | a chain built at its tail handed over whole (`m_copym`'s `np = &n->m_next`), the first element owning the rest | O(1) |
| `cursor_mut()`, `move_next`, `current` | a walk that changes the list where it stands (elements lent shared only) | O(1) a step |
| `split_after()` (cursor) | `m_split`, `sbdrop`'s record cut | O(1) |
| `remove_next()` (cursor) | `m->m_next = n->m_next` | O(1) |
| drop | `m_freem`, `ml_purge` | O(n), one element at a time (no recursion down the links) |

A bare `hal::owned::SlistLink` outside any list (an mbuf's `m_next`, a packet header's
`ph_tags`) is a chain its owner walks and changes itself:

| Method | C | Order |
|---|---|---|
| `get`, `get_mut`, `is_some` | `m->m_next`, `m->m_next != NULL` | O(1) |
| `set(box)` | `m->m_next = n` (the box linked before given back) | O(1) |
| `take()` | `n = m->m_next; m->m_next = NULL` | O(1) |
| drop | the element linked freed with the link (its owner empties a long chain first, one element at a time) | O(1) |

## `hal::owned::SecondaryTree` (a second RBT over owned elements; the free-space trees)

| Method | C | Order |
|---|---|---|
| `new`, `is_empty`, `root`, `contains`, `left`, `right`, `parent` | `RBT_*` | O(1) |
| `min`, `max`, `find_by`, `nfind_by` | `RBT_MIN`, `RBT_MAX`, `RBT_FIND`, `RBT_NFIND` | O(log n) |
| `next(e)`, `prev(e)` | `RBT_NEXT`, `RBT_PREV` | O(log n) worst a step; O(1) amortized over a walk (the note under `Tree`) |
| `iter` | `RBT_FOREACH` | O(log n) to make, O(1) amortized a step, O(n) the walk |
| `insert(e)` | `RBT_INSERT` | O(log n) |
| `remove(e)` | `RBT_REMOVE` | O(log n) |
| `clear()` | `RBT_INIT` of a tree being destroyed | O(n), no rebalancing |

## `hal::owned::SecondaryList` (a second TAILQ over owned or `'static` elements; the buffer cache queues, `bufq`)

| Method | C | Order |
|---|---|---|
| `new`, `is_empty`, `first`, `last`, `next`, `prev`, `contains` | `TAILQ_*` | O(1) |
| `iter` | `TAILQ_FOREACH` | O(1) a step, O(n) the walk |
| `push_head(m)`, `push_tail(m)` | `TAILQ_INSERT_HEAD`, `TAILQ_INSERT_TAIL` | O(1) |
| `insert_before_first(m, before)` | `bufq_simple_nscan`'s walk + `SIMPLEQ_INSERT_AFTER` | O(k), O(n) worst: the C's own walk |
| `remove(e)` | `TAILQ_REMOVE` | O(1) |
| `pop_head()` | `TAILQ_FIRST` + `TAILQ_REMOVE` | O(1) |
| `clear()` | `TAILQ_INIT` of a list being torn down | O(n) |

`Member` (`counted`, `of_static`, `from_ref`, `into_ref`, `get`, `is_counted`, drop) and
`SecondaryRef` (`new`, `get`, `is_some`, `points_to`, `set`, drop): O(1) each, one atomic
count up or down.

## `kernel::net::radix::RadixTree` (`net/radix.c`; the export lists, at N6.7b1 pf's tables and the SPD)

Not a `hal` collection: a kernel module that owns its nodes in index arrays (no `unsafe`),
listed here because its walk is a collection's. `b` is the key's bits from the tree's offset, `c`
the length of a duplicated key chain, `a` the annotations met on the way up. A node access is one
load (the 16-byte hot half in the node array, D-13's layout of N6.7b1; a cold half beside it
holds `rn_p` and `rn_mklist`), a leaf's key one more (its slot's).

| Method | C | Order |
|---|---|---|
| `new`, `is_empty`, `inithead` | `rn_inithead` (`new` allocates nothing; `inithead`, which the first add calls, the roots' first arrays of 8 slots and 8 node pairs) | O(1) |
| `matches(v)` | `rn_match` | O(b) down, O(c) the chain, O(b + a) back up with `rn_search_m` per non-normal annotation: the C's |
| `lookup(v, m)` | `rn_lookup` | `matches` + the mask's normalisation O(K) + O(c) |
| `add(v, m, value)` | `rn_addroute` | O(b) search and insert, O(K) the mask, O(c) the chain, O(a) the annotation list; the add that fills the slots doubles the arrays (8 first), moving every element: O(n) that once, O(1) amortised a route |
| `delete(v, m)` | `rn_delete` | O(b) + O(K) + O(c) + O(a); D-20's repair walks the chain once (O(c): after the route, then before it), the subtree of the annotation's node only when the chain holds fewer of the annotation's routes than its count (a route of another key shares it), and the node's annotation list (O(a)) when the annotation becomes its remaining routes' mask's |
| `remove(leaf)` | `rn_delete` of the leaf's key and mask | O(c) to the chain's head + O(a); no search |
| `first()`, `next(leaf)` | `rn_walktree` | O(1) amortised a route: the C's successor climb, once a chain, plus the climb from a chain's last route to its head (O(c), once a chain); never a search by key |
| `get(leaf)` | the leaf-to-owner cast | O(1): the generation compared |

## `SmrArcWord` chains (`SMR_SLIST`; bpf's descriptor lists, vlan(4)'s tag tables)

Not a container type: a head word (`hal::sync::smr::SmrArcWord<T, H>`) and one next word per
element, each holding one counted reference (`PoolArc` or `MArc`) of the element it names
(`docs/IDIOMS.md`, the `SMR_SLIST_*` row). Readers walk inside an SMR read section with no
lock; writers hold the chain's lock (an `Exclusive` witness) and publish with one atomic swap
a word. Users: `kernel::net::bpf` (`bif_dlist`, N6.3c) and `kernel::net::if_vlan`
(`vlan_tagh[]`/`svlan_tagh[]`, N7.8d). `k` is the chain's length up to the element.

| Method | C | Order |
|---|---|---|
| `SmrArcWord::new` | `SMR_SLIST_HEAD_INITIALIZER` | O(1), `const` |
| `load(&SmrRead)`, then `SmrRef::get` | `SMR_SLIST_FIRST`, `SMR_SLIST_NEXT` | O(1) a step: one `Acquire` load; a walk is O(k) (`vlan_lookup`, the C's `SMR_SLIST_FOREACH` in `vlan_input`) |
| `SmrRef::arc` | `refcnt_take` inside the section | O(1): one atomic increment |
| insert at the head (the new element's next word `store`d with a clone of the head's target, then the head `store`d with the new element) | `SMR_SLIST_INSERT_HEAD_LOCKED` | O(1): two swaps and one atomic increment; the old head's reference retired |
| removal (`store` of the successor's clone into the predecessor's word) | `SMR_SLIST_REMOVE_LOCKED` | O(k) to find the predecessor, as the C's walk; then O(1): one swap, the element's reference retired (one compare-and-swap to park it on its `SmrArcLink`), its own next word left for a reader standing on it |
| `take` | `SMR_PTR_SET_LOCKED(p, NULL)` | O(1): one swap, the old reference retired |
| `restore` | `SMR_PTR_SET_LOCKED` of a reference moved from another word | O(1): no retirement, the count unchanged |
| a retired reference's release | `smr_call` | after a grace period, on the SMR thread: O(1) an element, one decrement and, at the last, the free |

## `Option<MBox<T>>` owned chains (`LIST_HEAD` of `malloc`ed records; pci's `sc_devs`, N7.5a)

A head `Option<MBox<T>>` inside the lock that guards it, each record's `next` the same type:
the chain owns its records, freed one at a time from the front (never through a recursive
drop). The record must be `Unpin` (`MBox`'s `DerefMut`).

| Operation | C | Order |
|---|---|---|
| push at the front (`next = head.take(); head = Some(rec)`) | `LIST_INSERT_HEAD` | O(1) |
| walk (`head.as_deref_mut()`, then `rec.next.as_deref_mut()`) | `LIST_FOREACH` | O(1) a step, O(n) the walk |
| pop the front (`head = rec.next.take()`) | `LIST_FIRST` + `LIST_REMOVE` | O(1) |
| unhook a record by identity (a cursor `&mut Option<MBox<T>>` stepped while the record is not the one; then `*cur = rec.next.take()`; scsibus's `scsi_remove_link`, N7.4a2) | `SLIST_REMOVE` | O(k) to reach the record, as the C's walk to its predecessor; then O(1) |
| snapshot of the records' counted handles (counted once under the lock, an `MArray<Option<H>>` of that length made with the lock dropped, filled under the lock again; scsibus's `scsi_links`, N7.4a2) | `SLIST_FOREACH_SAFE` around work that sleeps | O(n), as the C's walk, plus two passes of the lock, one `malloc(9)` and one count increment per record; a record added between the two passes makes the count again |

## Owned memory: pools, `malloc(9)`, `km_alloc`

Orders of the C's algorithms, which are `hal`'s own for `subr_pool.c` since N9.2 and for
`kern_malloc.c` since N9.3
(`poolcore.rs`, `poolcache.rs`, `kmem.rs`) and wrapped for `uvm_km.c`, not re-measured here.

| Type / method | C | Order |
|---|---|---|
| `TypedPool::get_shared`, `get_homed`, `BoxPool::get`, `get_idle`, `get_linked` | `pool_get` | O(1) amortized: the per-CPU cache or the page's free list; a page grow when empty (`pool_allocator`, O(items per page) to carve it) |
| drop of a `PoolBox`, the last `PoolArc` | `pool_put` | O(1) amortized; a page release when it empties |
| `BoxPool::reclaim`, `cache_flush`, `destroy` (N9.2) | `pool_reclaim`, `pool_cache_destroy`, `pool_destroy` | O(pages idle for a second), each freed with no lock held; O(items the caches hold); both |
| `pool::info`, `cache_info`, `cache_cpus`, `name` (by serial, `kern.pool.*`; N9.2) | `sysctl_dopool`'s `SIMPLEQ_FOREACH` over `pool_head` | O(pools), one hold of `pools`; the CPUs of a cache O(CPUs) |
| `pool::gc_sweep`, `reclaim_all` (N9.2) | `pool_gc_pages`, `pool_reclaim_all` | O(pools) and what each gives back |
| `TypedPool::set_hardlimit`, `BoxPool::set_hardlimit` (N6.6a0) | `pool_sethardlimit` | O(1): the pool's lock pair and one compare with `pr_nout` |
| `PoolArc::from_ref`, `try_from_ref`, `clone`, `count`, `ptr_eq`, `try_last`, `get_mut`, `erase`, `leak`, `as_pin`, `as_ptr` | the refcount | O(1), one atomic |
| `PoolBox::leak`, `as_pin`, `as_ptr`, `ptr_eq` | | O(1) |
| `PoolArc::forget`, `adopt` | a reference parked in a word of legacy memory and taken back (`FREF`/`FRELE` across a unix-domain message) | O(1), one atomic each (`adopt` a compare-and-swap loop) |
| `PoolArc::park(&h)`, `PoolArc::drop_parked(&v)` (N8.5a0) | an index's own reference: `pf_state_ref` + `TAILQ_INSERT_TAIL`, `TAILQ_REMOVE` + `pf_state_unref` (and the keys' `RBT_INSERT`/`RBT_REMOVE`) | O(1). `park` is one atomic add, as the C's `refcnt_take`. `drop_parked` is the homed check (the value's `PoolHome` read and compared with its address, then the pool's flag) and a compare-and-swap loop, where the C's `refcnt_rele` is one atomic decrement; a `forget` of a clone and an `adopt` then a drop would be two read-modify-writes |
| `StaticArena::extend`, `init_arena` | | O(N) once, at init |
| `MBox::new`, `MArray::new` | `malloc(9)` | O(1) amortized: the bucket's free list; `km_alloc` when the bucket is empty (below) |
| drop of an `MBox`/`MArray` | `free(9)` | O(1) |
| `MBox::leak`, `MArray::leak` (N7.11b) | a `malloc(9)` block never freed | O(1): no call, the block stays counted under its type |
| `MArc::new`; drop of the last `MArc` | `malloc(9)`, `free(9)` | as `MBox::new` and its drop, plus one atomic |
| `MArc::clone`, drop of a handle | the refcount | O(1), one atomic |
| `MArc::ptr_eq`, `erase`, `as_pin` | | O(1), no atomic |
| `MArc::count` | `ifa_refcnt` read (ddb, the tests) | O(1), one relaxed load |
| `KmBuf::alloc_wired`, `alloc_pageable` | `km_alloc` | O(pages) plus the kernel map's entry allocation, O(log m) in the map's entries |
| drop of a `KmBuf` | `km_free` | O(pages) + O(log m) |
| `MappedBytes::map_frames`, `kenter_frames`, `map_direct` | `pmap_kenter_pa` per frame | O(frames) |
| `MappedBytes::unmap`, drop | `pmap_kremove` | O(frames) |

## Cells and counters

| Type / method | Order |
|---|---|
| `ReadMostly::read` | O(1): one compare-and-swap; spins while a writer holds it |
| `ReadMostly::update`, `replace` | O(1) plus a spin until the readers leave (it is for tables read often and written rarely: the pin tables, `hw.*` strings) |
| `PerCpu::get`, `cpu` | O(1) |
| `PerCpu::iter`, `Counters::read`, `zero` | O(ncpu) |
| `Refcnt::take`, `rele`, `rele_wake`, `read`, `shared` | O(1); `finalize` sleeps until the count is 0 |
| `OnceStatic::get`, `set`; `Mutexed::lock`; `Rwlocked::read`, `write` | O(1) apart from the wait for the lock |
| `Link::addr` | O(1): one relaxed load (the address printed, nothing followed) |
| `SyncLink::get`, `set`, `replace`, `addr`, `is_none`, `points_to` | O(1): one atomic load, store or swap (`fd_cdir`, `fd_rdir`, `s_ttyvp`) |
| `SaWords::read` (a record's own socket address copied, N6.5e) | O(1): at most four relaxed loads (`SA_READ_MAX` bytes) |
| `Guarded::new_net` (a net cell, N6.5e), its `get`, `get_mut` | O(1): `const` to make; an access is one key compare, as every `Guarded`'s |
| `LoanSlot::update`, `replace`, `take` (a value lent out and put back, never shared: `inp_options`, N6.6a0) | O(1): one compare-and-swap in and one store out (the `ReadMostly` writer's claim), spinning while another user holds it; no readers |
| `ArcSlot::set_if_none`, `get`, `take`, `is_empty` (one word holding a `PoolArc` or nothing: pf's `sk_reverse`, N8.5a0) | O(1), each besides one load and compare of the lock's binding: `set_if_none` one compare-and-swap (`Release`), as the C's `atomic_cas_ptr`, and the handle's reference moved in (no count); `get` one `Acquire` load (an `ldar` on arm64), where the C reads a plain pointer, no count; `take` one swap, the reference moved out as a handle; `is_empty` (N8.5g2) one relaxed load, with no witness and no binding. The slot is two words (the pointer and the binding): 8 bytes more per key than the C's `sk_reverse` pointer |
| The packet header's two pf words, `Cell<Option<PfStateKeyRef>>` and `Cell<Option<ThinArc>>` (`kernel::net::mbuf`'s `PkthdrPf`, N8.5g0; `hal`'s `HandleWord` until N8.7), and `ThinArc` | O(1), plain loads and stores: naming an object is a test and a store, the handle's reference moved in (no count), as the C's store after the caller's `pf_state_key_ref`; the unlink and the header's drop one test of an empty word, as `pf_mbuf_unlink_state_key`'s; a header's copy one count a word, `m_dup_pkthdr`'s, and two stores the C does not make (the handle taken and put back). `ThinArc`'s clone, drop and `widen` add one `Acquire` load of its type's vtable to the `AnyArc`'s; `ThinArc::new` looks its type up among at most four entries (one compare for the first). Measured on the host (N8.5g0, medians of five): a header's copy and free with both words held costs 36.9 ns in release and 50.6 ns in dev (`mbuf.pf.dup.typed`), against 35.6 and 43.6 for the same header with raw words before the slice (`mbuf.pf.dup.refs`): +3.7 % and +16 %, a cost that stays after N8.7 (measured with `HandleWord`). The likely causes, read from the code and not profiled: the copy's two stores and the test of a word it has just emptied, `AnyArc::clone` not inlined across crates, `ThinArc`'s vtable load at the copy and at the drop and its release through a function pointer, and each count's overflow and last-reference tests, which the bench's stand-in for `bsd`'s legs does not make |
| `ExclGuarded::get`, `get_mut` (a `Guarded` of a `Send`-only value, opened by exclusive witnesses only, N6.6a0) | O(1): the key compare of every `Guarded` |
| `IfaList::first`, `IfaList::next`, `IfaList::iter` a step (an interface's addresses, N6.5e) | O(1): the cell's key compare, the handle's arm, one load |
| `IfaList::insert_tail`, `IfaList::remove` (`ifa_add`, `ifa_del`) | O(n): a walk to the last address or to the predecessor, one handle clone and drop for that one's cell (the C's `TAILQ` is O(1); control paths only, D-4) |
| `IfaList::for_each_safe` (`TAILQ_FOREACH_SAFE`) | O(1) a step plus a reader made and two handle clones (the current and the next) per step, so that the body may take the writer |
| `IfmaList::first`, `IfmaList::next`, `IfmaList::iter` a step (an interface's multicast records, N6.5e's 5e2) | O(1): the cell's key compare, the handle's arm, one load; reaching the list (`Ifnet::if_maddrlist`) reads two set-once cells' states, `Ifnet::rt`'s and the list's: two acquire loads where the C reads its head inside the interface (`in_lookupmulti`); `in_hasmulti` shares the first with its lock's, one more than before 5e2 |
| `IfmaList::insert_head`, `IfmaList::pop_head` (`in_addmulti`'s `TAILQ_INSERT_HEAD`, `if_detach`) | O(1), as the C's |
| `IfmaList::remove` (`in_delmulti`'s `TAILQ_REMOVE`, a group's last leave) | O(n): a walk to the predecessor, one handle clone and drop for its cell (the C's `TAILQ` is O(1); control path only, D-4) |
| `NetHeld::reader` and its drop (`NET_ASSERT_LOCKED()`) | O(1): one load of the lock word (`rw_status`, the C's own under `DIAGNOSTIC`); on the write holding one uncontended relaxed compare-and-swap, and one relaxed decrement at the drop; nothing on a read holding |
| `NetHeld::writer` and its drop (`NET_ASSERT_LOCKED_EXCLUSIVE()`) | O(1): one load of the lock word, one uncontended relaxed compare-and-swap; one relaxed store at the drop |
| `SaToken::lend_net` and the drop of its `NetLend` (`bsd`'s `NET_ASSERT_LOCKED()` before a call into the kernel, N6.5e) | O(1): one load of the lock word; on the write holding one uncontended read-modify-write of the lend count, and one at the drop; on a read holding a compare-and-swap of the lock word (the joined share, which every reader writes: contended), and one at the drop (`rw_exit_read`). A pair the C lacks, per `bsd` call; per packet on `bsd`'s TCP/UDP/raw output and divert (until N6.6), pf's route-to and `rtalloc`, IP-in-IP (until N8; wg(4)'s went at N8.4b): the list in `sys/hal/netlock.rs`'s notes |
| A write witness's release (`WriteWitness` drop, sleeps, `unlocked`, `downgrade`) | the lock's own, plus one address compare (the net lock's lend and borrow checks, two relaxed loads, for `NETLOCK` alone) |
| `DetachableRwlock::detach`, `attach` (a witness given up for a detached holding and taken back, N6.6a0), `enter_write_detached`, `exit_write_detached` | O(1): one store (`detach`) or one compare-and-swap (`attach`, the exits) of the detached word, on the lock's line, beside the lock's own enter or exit; `attach` never waits |
| crypto(9)'s driver table (`crypto_get_driverid`, an `MArray` in a `Guarded`, N8.2) | O(n) to find a free row, O(n) more to copy the rows when the table doubles (4 to 128), one `malloc(9)` then, as the C's `mallocarray` and `memcpy`; attach time only. A row by its id is O(1); a new session scans the rows once or twice, O(n), and each candidate's algorithms, as the C |
| the software crypto driver's session table (`swcr_newsession`, an `MArray` in a `Guarded`, N8.2) | O(n) to find a free number, O(n) more to move the sessions when the table doubles (from 32), one `malloc(9)` then, as the C. A request's session by its number is O(1), its entry of an algorithm O(k) over the session's k (at most 3 in the tree), as the C's list |
| enc(4)'s tables (`kernel::net::if_enc`'s `EncTables`, two `MArray`s in a net cell, N8.6c2a) | O(1) to find an interface by its unit or a routing domain's default (`enc_getif`), one indexed load and the net cell's check, as the C; O(n) to make room for a higher number, one `malloc(9)` then, and O(n) over the units for a domain's next default, as the C |
| `Cells::get`, `set` (a rasops screen's character cells, N7.9ac2) | O(1): one relaxed load or store; an index past the array answers `None` or `false`, nothing written |
| `Cells::fill`, `copy_within`, `copy_from` | O(n): one relaxed store a cell (`fill`); one relaxed load and one relaxed store a cell (the copies, ascending or descending by overlap, as `memmove`); the C's `memmove` on arm64 is libkern's byte loop, 16 accesses a cell against 2 here |

## `alloc` in the `kernel` crate (eight sites, test code apart)

| Site | Type | Methods | Order |
|---|---|---|---|
| `thread.rs` `STARTS` | `Vec<Option<Start>>` | `push`, `get`, `get_mut`, `len` | `push` O(1) amortized (a reallocation copies O(n)), the rest O(1) |
| `thread.rs` `DEFERRED` | `VecDeque<Deferred>` | `push_back`, `pop_front` | O(1) amortized / O(1) |
| `tc.rs` | `vec![0u8; n*32]` | `extend_from_slice`, `resize` | O(k) / O(n) |
| `crypto/xform_ipcomp.rs` | `Vec<u8>` | `try_reserve`, `iter`, `iter_mut` | O(n) when it grows |
| `acct.rs` | `Box<dyn AcctSink>` | `acct_open` (an `AcctVnode`, N5.3), `close` | O(1) |
| `sched.rs` | `Box::leak` of a `SchedCpu` | | O(1), once per CPU at boot |
| `dev/usb/uaudio.rs` (N7.10d) | the parsed configuration's arenas and lists, `Vec<UaudioUnit>`, `Vec<UaudioName>`, `Vec<UaudioAlt>`, `Vec<UaudioParams>`, `Vec<UaudioMixent>`, `Vec<UaudioRangesEl>`; `Vec<u8>` for a name template, a ranges request and the attach's copy of the configuration descriptor | `push`, `insert` (the C's sorted insertions), indexing, `iter` | `push` O(1) amortized, `insert` O(n) as the C's walk to the insertion point, indexing O(1), a walk O(1) a step; at attach and in the mixer calls only, never on the streaming path |
| `dev/pci/azalia.rs` (N7.12c) | the codecs and each codec's widgets, mixer items, formats and pins, `Vec<Codec>`, `Vec<Widget>`, `Vec<MixerItem>`, `Vec<AudioFormat>`, `Vec<IoPin>`; a widget's `Vec<NidT>` connection list and the DAC search's converters | `try_reserve_exact` once with the count the C `malloc`s (`M_NOWAIT`: a refusal is the C's `ENOMEM`), then `push` into the reservation; `insert` for the pins sorted by association and sequence; indexing, `iter` | the reservation O(n) once, `push` O(1) with no reallocation, `insert` O(n) as the C's insertion; sized once at the codec's initialization (and the formats at a format change), never on the streaming path or the interrupt |

## `bsd` (legacy, `sys/bsd/sys/queue.rs` and `sys/bsd/sys/tree.rs`)

The C macros' orders, kept 1:1 by LZ: `TAILQ_*`, `LIST_*`, `SIMPLEQ_*`, `STAILQ_*`,
`XSIMPLEQ_*` all O(1) except the walks (`*_FOREACH`, O(n)) and the singly linked removals
that must find the predecessor (`SLIST_REMOVE`, `SIMPLEQ_REMOVE`, `STAILQ_REMOVE`: O(n));
`RB_*`/`RBT_*` O(log n) for find, insert, remove, min, max, O(1) amortized a step for
`NEXT`/`PREV` over a walk; `SPLAY_*` O(log n) amortized. Deleted with the crate at N9.

## How to use this table

- The planner writes each walk's cost per step against the C's in the brief; a search per
  step is a named decision, never the default (`.claude/agents/planner.md`).
- The redesigner's step 6 (`.claude/agents/redesigner.md`): a walk the C makes by pointer
  walks with `iter`, `next(e)` or a cursor, O(1) a step; the C's `RBT_FIND` + `RBT_NEXT`
  is the only place a search per step is right.
- A `hal` collection method whose order changes, or a new method, updates its row in the
  same commit.

## `kernel::base::idxq::IdxQueue` (TAILQ of array elements, by index)

The elements live in an array owned with the queue under one lock (softraid's units and ccbs,
N7.7f; ahci(4)'s free and pending slots, N7.7b, which moved it out of softraidvar, U316); each method is given the array. A double insert or a removal from another queue is
`panic(9)`.

| Method | C | Order |
|---|---|---|
| `new` | `TAILQ_INIT` | O(1) |
| `is_empty`, `len` | `TAILQ_EMPTY` | O(1) |
| `first`, `last` | `TAILQ_FIRST`, `TAILQ_LAST` | O(1) |
| `next(a, i)`, `prev(a, i)` | `TAILQ_NEXT`, `TAILQ_PREV` | O(1) |
| `insert_head`, `insert_tail` | `TAILQ_INSERT_HEAD`, `TAILQ_INSERT_TAIL` | O(1) |
| `remove(a, i)` | `TAILQ_REMOVE` | O(1) |
| `pop_head` | `TAILQ_FIRST` + `TAILQ_REMOVE` | O(1) |
| `iter(a)` | `TAILQ_FOREACH` | O(1) to make, O(1) a step, O(n) the walk |

## `kernel::dev::ic::mpi`'s `Fifo` and free list (SIMPLEQs of array elements, by index)

mpi(4)'s event FIFOs (`Fifo`, over the reply frames' successor array `rcb_next`: the scan
and ack queues, the C's `SIMPLEQ`s of `struct mpi_rcb`) and its free slot list (`free` and
each slot's `next_free`, `sc_ccb_free`, a `SLIST` used as a stack), all inside `st` with
the arrays they thread (N7.7c). A private copy of the shape `IdxQueue` gives softraid; since
`IdxQueue` is `sys/kernel/base/idxq.rs` (U316, N7.7b), these may adopt it.

| Method | C | Order |
|---|---|---|
| `Fifo::push` | `SIMPLEQ_INSERT_TAIL` | O(1) |
| `Fifo::pop` | `SIMPLEQ_FIRST` + `SIMPLEQ_REMOVE_HEAD` | O(1) |
| `Fifo::head.is_some()` | `!SIMPLEQ_EMPTY` | O(1) |
| `mpi_free_slot` (push on `free`, `mpi_put_ccb`'s tail) | `SLIST_INSERT_HEAD` | O(1) |
| `MpiIo::io_get` (pop from `free`, `mpi_get_ccb`) | `SLIST_FIRST` + `SLIST_REMOVE_HEAD` | O(1) |

## `ClassTbl` (`sys/kernel/net/hfsc.rs`: HFSC's classes by slot)

The class table of one interface (`hif_class_tbl`, an `MArray` of `PoolBox`es) with the lists
threaded through it by slot: a parent's children (`cl_children`, `cl_siblings`), its active
children by virtual time (`cl_actc`) and the interface's classes with a deadline by eligible
time (`hif_eligible`), the C's two sorted `TAILQ`s (N8.5d). A step from one class to another
costs what the C's pointer does and one bounds and `None` check of the slot.

| Method | C | Order |
|---|---|---|
| `cl(ix)`, `cl_mut(ix)` | the pointer | O(1) |
| `find(handle)` | `hfsc_clh2cph` | O(1) in the handle's own slot, else O(slots), as the C |
| `next_class(ix)` | `hfsc_nextclass` | O(1) amortized over a walk of the tree |
| `list_iter` | `TAILQ_FOREACH` | O(1) a step |
| `list_insert` | `hfsc_ellist_insert`, `hfsc_actlist_insert` | O(1) at the tail, tried first, else O(n) from the head |
| `list_insert_at`, `list_remove` | `TAILQ_INSERT_BEFORE`/`_TAIL`, `TAILQ_REMOVE` | O(1) |
| `list_move(ix, next)` | `hfsc_ellist_update`, `hfsc_actlist_update` | O(1) to the tail, tried first, else O(n) from the next class on |
| `first_fit` | `hfsc_actlist_firstfit` | O(n) worst |
| `init_vf`, `update_vf` | `hfsc_init_vf`, `hfsc_update_vf` | O(depth), and at each level the list steps above and `update_cfmin`'s O(active children) |

fq_codel's flows (`sys/kernel/net/fq_codel.rs`) are the same shape: an `MArray` of flows with
two queues of them threaded by index (`FlowQ`: `newq`, `oldq`, the C's `SIMPLEQ`s), `insert_tail`
and `remove_head` O(1); an enqueue past the limit looks at every flow for the longest, O(flows), as the C.
