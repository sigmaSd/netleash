//! netleash's traffic counter and limiter, attached as cgroup_skb programs to
//! the root cgroup. Every packet a local socket sends or receives passes
//! through here with the socket's cgroup id, which systemd makes one per app
//! (`app-*.scope`) or service (`*.service`).
//!
//! - `app_stats` counts bytes per cgroup.
//! - `flows` counts bytes per cgroup and remote address, IPv4 and IPv6.
//! - `process_stats` counts bytes per cgroup and process. Two `cgroup_sock`
//!   programs, which run in the calling process when an IPv4 or IPv6 socket
//!   is created or closed, keep `socket_owners` (socket cookie to PID) and
//!   `process_names` up to date; packets of sockets without an owner, such
//!   as ones created before netleash started, count for their cgroup only.
//! - `cgroup_buckets` assigns a cgroup a token bucket per direction; packets
//!   over the bucket's rate are dropped. Buckets [`GLOBAL_DOWN`] and
//!   [`GLOBAL_UP`] limit every app together, except traffic matching the
//!   configured global subnet exclusions.
//!
//! Only traffic on the interface set in `config` is counted or limited.

#![no_std]
#![no_main]
// The BPF target has no 64-bit atomic types in core; its intrinsics compile
// to BPF's atomic instructions.
#![feature(core_intrinsics)]
#![allow(internal_features)]

use aya_ebpf::{
    EbpfContext,
    bindings::{__sk_buff, BPF_NOEXIST},
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_ktime_get_ns,
        generated::{bpf_get_socket_cookie, bpf_skb_cgroup_id},
    },
    macros::{cgroup_skb, cgroup_sock, map},
    maps::{
        Array, HashMap, LruHashMap, LruPerCpuHashMap, PerCpuHashMap,
        lpm_trie::{Key as LpmKey, LpmTrie},
    },
    programs::{SkBuffContext, SockContext},
};
use core::{
    intrinsics::{AtomicOrdering::SeqCst, atomic_cxchg, atomic_xadd},
    ptr::addr_of_mut,
};
use netleash_common::{
    AF_INET, AF_INET6, AppCounters, Bucket, BucketKey, Comm, Config, DIR_DOWN, DIR_UP,
    EXCLUSION_HEADER_BITS, EXCLUSION_KEY_BYTES, FlowCounters, FlowKey, GLOBAL_DOWN, GLOBAL_UP,
    LOOPBACK_IFINDEX, MAX_BUCKETS, MAX_SUBNETS, ProcessKey, exclusion_key,
};

/// Atomically add to a value in a map and return what it held before.
///
/// Sequentially consistent on purpose: LLVM's BPF backend turns a relaxed
/// add into BPF's plain `lock add`, which returns nothing, even when the old
/// value is used, so the token arithmetic would read garbage. With SeqCst it
/// emits `atomic_fetch_add`, as clang does for `__sync_fetch_and_add`. The
/// `every_atomic_add_fetches` test guards this.
#[inline(always)]
unsafe fn fetch_add<T: Copy>(value: *mut T, add: T) -> T {
    // SAFETY: the caller passes a pointer into a map value.
    unsafe { atomic_xadd::<T, T, { SeqCst }>(value, add) }
}

/// Atomically replace `old` with `new`; whether it did.
#[inline(always)]
unsafe fn compare_exchange(value: *mut u64, old: u64, new: u64) -> bool {
    // SAFETY: the caller passes a pointer into a map value.
    unsafe { atomic_cxchg::<u64, { SeqCst }, { SeqCst }>(value, old, new).1 }
}

/// Read a value other CPUs may be updating. BPF has no plain atomic load
/// before ISA v4, and an aligned 64-bit read is never torn anyway.
#[inline(always)]
unsafe fn load(value: *mut u64) -> u64 {
    // SAFETY: the caller passes an aligned pointer into a map value.
    unsafe { core::ptr::read_volatile(value) }
}

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const NS_PER_SEC: u64 = 1_000_000_000;

/// cgroup_skb return values.
const DROP: i32 = 0;
const PASS: i32 = 1;
/// cgroup_sock return value that lets the socket be created.
const ALLOW: i32 = 1;

#[map(name = "config")]
static CONFIG: Array<Config> = Array::with_max_entries(1, 0);

#[map(name = "app_stats")]
static APP_STATS: PerCpuHashMap<u64, AppCounters> = PerCpuHashMap::with_max_entries(16384, 0);

#[map(name = "flows")]
static FLOWS: LruHashMap<FlowKey, FlowCounters> = LruHashMap::with_max_entries(65536, 0);

/// The process that created each open socket, by socket cookie. LRU so
/// that, should a release ever be missed, old entries make room.
#[map(name = "socket_owners")]
static SOCKET_OWNERS: LruHashMap<u64, u32> = LruHashMap::with_max_entries(65536, 0);

/// The thread name that created a process's latest socket, for naming
/// processes that exit before userspace sees them.
#[map(name = "process_names")]
static PROCESS_NAMES: LruHashMap<u32, Comm> = LruHashMap::with_max_entries(16384, 0);

#[map(name = "process_stats")]
static PROCESS_STATS: LruPerCpuHashMap<ProcessKey, AppCounters> =
    LruPerCpuHashMap::with_max_entries(16384, 0);

#[map(name = "cgroup_buckets")]
static CGROUP_BUCKETS: HashMap<BucketKey, u32> = HashMap::with_max_entries(16384, 0);

#[map(name = "buckets")]
static BUCKETS: Array<Bucket> = Array::with_max_entries(MAX_BUCKETS, 0);

/// The current exclusion generation; zero means no exclusions.
#[map(name = "exclude_gen")]
static EXCLUDE_GEN: Array<u32> = Array::with_max_entries(1, 0);

/// Space for the active list and one staged or previous generation. The value
/// is a byte because it follows the 21-byte key unaligned.
#[map(name = "excluded_nets")]
static EXCLUDED_NETS: LpmTrie<[u8; EXCLUSION_KEY_BYTES], u8> =
    LpmTrie::with_max_entries((MAX_SUBNETS * 2) as u32, 0);

/// Whether the packet's remote address is exempt from global limits.
#[inline(always)]
fn global_excluded(flow: &FlowKey) -> bool {
    let Some(generation) = EXCLUDE_GEN.get(0).copied() else {
        return false;
    };
    if generation == 0 {
        return false;
    }
    let address_bits = match flow.family {
        AF_INET => 32,
        AF_INET6 => 128,
        _ => return false,
    };
    let key = LpmKey::new(
        EXCLUSION_HEADER_BITS + address_bits,
        exclusion_key(generation, flow.family, flow.remote),
    );
    EXCLUDED_NETS.get(&key).is_some()
}

#[cgroup_skb(ingress)]
pub fn netleash_ingress(ctx: SkBuffContext) -> i32 {
    handle(&ctx, DIR_DOWN)
}

#[cgroup_skb(egress)]
pub fn netleash_egress(ctx: SkBuffContext) -> i32 {
    handle(&ctx, DIR_UP)
}

/// Runs in the process creating an IPv4 or IPv6 socket: remember it as the
/// socket's owner. A socket inherited across `fork` or passed to another
/// process stays credited to the process that created it.
#[cgroup_sock(sock_create)]
pub fn netleash_sock_create(ctx: SockContext) -> i32 {
    // SAFETY: a helper call on the program's own context.
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let _ = SOCKET_OWNERS.insert(&cookie, &pid, 0);
    if let Ok(comm) = bpf_get_current_comm() {
        let _ = PROCESS_NAMES.insert(&pid, &comm, 0);
    }
    ALLOW
}

/// Runs when a socket is closed. Data TCP still sends after that counts for
/// the cgroup only.
#[cgroup_sock(sock_release)]
pub fn netleash_sock_release(ctx: SockContext) -> i32 {
    // SAFETY: as above.
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let _ = SOCKET_OWNERS.remove(&cookie);
    ALLOW
}

/// Add a packet to per-CPU counters.
#[inline(always)]
fn add(counters: *mut AppCounters, direction: u32, bytes: u64, frames: u64) {
    // SAFETY: a per-CPU map value: no other CPU writes this copy.
    unsafe {
        if direction == DIR_UP {
            (*counters).tx_bytes += bytes;
            (*counters).tx_packets += frames;
        } else {
            (*counters).rx_bytes += bytes;
            (*counters).rx_packets += frames;
        }
    }
}

/// Take `len` tokens from a bucket, refilling it for the time passed.
/// Lock-free: concurrent packets may refill a little more or less than
/// exact, which only shifts the rate by a packet's worth.
#[inline(always)]
fn take(index: u32, len: u32, now: u64) -> bool {
    let Some(bucket) = BUCKETS.get_ptr_mut(index) else {
        return true;
    };
    // SAFETY: the pointer is into a map value, valid for this program run;
    // concurrent runs only touch it through atomics.
    unsafe {
        let rate = (*bucket).rate;
        if rate == 0 {
            return true;
        }
        let burst = (*bucket).burst as i64;
        let tokens = addr_of_mut!((*bucket).tokens);
        let last_ns = addr_of_mut!((*bucket).last_ns);

        let last = load(last_ns);
        if now > last && compare_exchange(last_ns, last, now) {
            let elapsed = now - last;
            let refill = if elapsed >= NS_PER_SEC {
                burst
            } else {
                (elapsed * rate / NS_PER_SEC) as i64
            };
            let filled = fetch_add(tokens, refill) + refill;
            if filled > burst {
                fetch_add(tokens, burst - filled);
            }
        }

        let len = len as i64;
        if fetch_add(tokens, -len) - len >= 0 {
            return true;
        }
        fetch_add(tokens, len);
        false
    }
}

/// The cgroup's bucket slot in one direction, if it has a limit.
#[inline(always)]
fn bucket_of(cgroup: u64, direction: u32) -> Option<u32> {
    let key = BucketKey {
        cgroup,
        direction,
        pad: 0,
    };
    // SAFETY: the value is copied out immediately.
    unsafe { CGROUP_BUCKETS.get(&key) }
        .copied()
        .filter(|index| *index < MAX_BUCKETS)
}

/// Whether a download packet fits the cgroup's bucket and the global one.
/// Incoming packets can't be delayed, only dropped; TCP then slows down.
#[inline(always)]
fn download_allowed(cgroup: u64, len: u32, now: u64, excluded: bool) -> bool {
    if let Some(index) = bucket_of(cgroup, DIR_DOWN)
        && !take(index, len, now)
    {
        return false;
    }
    excluded || take(GLOBAL_DOWN, len, now)
}

/// How far ahead an upload packet may be scheduled before it is dropped.
/// With `fq`, TCP keeps far less than this queued. Without `fq`, packets
/// leave at once, so this is the burst a limit lets through before it
/// drops: half a second of traffic.
const HORIZON_NS: u64 = NS_PER_SEC / 2;

/// Schedule `len` bytes on a pacing bucket: returns when they may leave
/// (0 if the bucket has no limit), or None to drop them. For upload buckets,
/// `last_ns` is the time the bucket's next byte may leave.
#[inline(always)]
fn pace(index: u32, len: u32, now: u64) -> Option<u64> {
    let Some(bucket) = BUCKETS.get_ptr_mut(index) else {
        return Some(0);
    };
    // SAFETY: as in `take`: a map value, shared only through atomics.
    unsafe {
        let rate = (*bucket).rate;
        if rate == 0 {
            return Some(0);
        }
        let delta = len as u64 * NS_PER_SEC / rate;
        let next = addr_of_mut!((*bucket).last_ns);
        // An idle bucket starts from now; a busy one queues behind itself.
        let old = load(next);
        let start = if old < now && compare_exchange(next, old, now + delta) {
            now
        } else {
            fetch_add(next, delta)
        };
        if start > now + HORIZON_NS {
            fetch_add(next, delta.wrapping_neg());
            return None;
        }
        Some(start)
    }
}

/// When an upload packet may leave under its cgroup's and the global limit,
/// or None to drop it. The time goes in the packet's timestamp, which the
/// `fq` queueing discipline honors (Earliest Departure Time); without `fq`
/// the horizon still drops what is over the rate.
#[inline(always)]
fn upload_departure(cgroup: u64, len: u32, now: u64, excluded: bool) -> Option<u64> {
    let own = match bucket_of(cgroup, DIR_UP) {
        Some(index) => pace(index, len, now)?,
        None => 0,
    };
    let global = if excluded {
        0
    } else {
        pace(GLOBAL_UP, len, now)?
    };
    Some(own.max(global))
}

#[inline(always)]
/// Fill in a flow's remote address and ports from the packet's headers, and
/// return the length of its IP and transport headers, which every segment of
/// a GSO/GRO packet repeats on the wire.
fn parse(ctx: &SkBuffContext, protocol: u16, direction: u32, key: &mut FlowKey) -> Option<u64> {
    let up = direction == DIR_UP;
    let l4 = if protocol == ETH_P_IP {
        let Ok(ip) = ctx.load::<[u8; 20]>(0) else {
            return None;
        };
        key.family = AF_INET;
        key.protocol = ip[9];
        let remote = if up {
            [ip[16], ip[17], ip[18], ip[19]]
        } else {
            [ip[12], ip[13], ip[14], ip[15]]
        };
        key.remote[0] = remote[0];
        key.remote[1] = remote[1];
        key.remote[2] = remote[2];
        key.remote[3] = remote[3];
        ((ip[0] & 0x0f) as usize) * 4
    } else if protocol == ETH_P_IPV6 {
        // Addresses at 8 (source) and 24 (destination).
        let Ok(next) = ctx.load::<u8>(6) else {
            return None;
        };
        let Ok(remote) = ctx.load::<[u8; 16]>(if up { 24 } else { 8 }) else {
            return None;
        };
        key.family = AF_INET6;
        key.protocol = next;
        key.remote = remote;
        40
    } else {
        return None;
    };

    if (key.protocol == IPPROTO_TCP || key.protocol == IPPROTO_UDP)
        && let Ok(ports) = ctx.load::<[u8; 4]>(l4)
    {
        let source = u16::from_be_bytes([ports[0], ports[1]]);
        let dest = u16::from_be_bytes([ports[2], ports[3]]);
        key.local_port = if up { source } else { dest };
        key.remote_port = if up { dest } else { source };
    }
    let transport = match key.protocol {
        // The data offset, in 32-bit words, is the top half of byte 12.
        IPPROTO_TCP => ctx
            .load::<u8>(l4 + 12)
            .map_or(20, |b| (b >> 4) as usize * 4),
        IPPROTO_UDP => 8,
        _ => 0,
    };
    Some((l4 + transport) as u64)
}

#[inline(always)]
fn handle(ctx: &SkBuffContext, direction: u32) -> i32 {
    let Some(config) = CONFIG.get(0) else {
        return PASS;
    };
    if config.enabled == 0 {
        return PASS;
    }
    let skb = ctx.as_ptr() as *mut __sk_buff;
    // SAFETY: the context is a valid __sk_buff for this program run.
    let (ifindex, protocol, len, segments) =
        unsafe { ((*skb).ifindex, (*skb).protocol, (*skb).len, (*skb).gso_segs) };
    // A GSO/GRO packet goes on the wire as several frames, each with its own
    // link-layer header; userspace adds those headers back from this count.
    let frames = segments.max(1) as u64;
    if ifindex == LOOPBACK_IFINDEX || (config.ifindex != 0 && ifindex != config.ifindex) {
        return PASS;
    }
    // __sk_buff.protocol is in network byte order.
    let protocol = u16::from_be(protocol as u16);

    // SAFETY: plain helper calls on the program's own context.
    let cgroup = unsafe { bpf_skb_cgroup_id(skb) };
    let now = unsafe { bpf_ktime_get_ns() };
    let mut key = FlowKey {
        cgroup,
        ..FlowKey::default()
    };
    let headers = parse(ctx, protocol, direction, &mut key);
    let excluded = headers.is_some() && global_excluded(&key);
    if direction == DIR_UP {
        let Some(departure) = upload_departure(cgroup, len, now, excluded) else {
            return DROP;
        };
        // SAFETY: cgroup_skb egress programs may set the timestamp. Keep a
        // later one TCP's own pacing already chose.
        unsafe {
            if departure > now && departure > (*skb).tstamp {
                (*skb).tstamp = departure;
            }
        }
    } else if !download_allowed(cgroup, len, now, excluded) {
        return DROP;
    }

    // Bytes as the interface counts them: each extra segment of a GSO/GRO
    // packet repeats the IP and transport headers. (Userspace adds the
    // link-layer header per frame.)
    let bytes = len as u64 + (frames - 1) * headers.unwrap_or(0);

    let counters = match APP_STATS.get_ptr_mut(&cgroup) {
        Some(counters) => Some(counters),
        None => {
            let _ = APP_STATS.insert(&cgroup, &AppCounters::default(), BPF_NOEXIST.into());
            APP_STATS.get_ptr_mut(&cgroup)
        }
    };
    if let Some(counters) = counters {
        add(counters, direction, bytes, frames);
    }

    // SAFETY: a helper call on the program's own context.
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    // SAFETY: the value is copied out immediately.
    if let Some(pid) = unsafe { SOCKET_OWNERS.get(&cookie) }.copied() {
        let key = ProcessKey {
            cgroup,
            pid,
            pad: 0,
        };
        let counters = match PROCESS_STATS.get_ptr_mut(&key) {
            Some(counters) => Some(counters),
            None => {
                let _ = PROCESS_STATS.insert(&key, &AppCounters::default(), BPF_NOEXIST.into());
                PROCESS_STATS.get_ptr_mut(&key)
            }
        };
        if let Some(counters) = counters {
            add(counters, direction, bytes, frames);
        }
    }

    if headers.is_some() {
        let flow = match FLOWS.get_ptr_mut(&key) {
            Some(flow) => Some(flow),
            None => {
                let _ = FLOWS.insert(&key, &FlowCounters::default(), BPF_NOEXIST.into());
                FLOWS.get_ptr_mut(&key)
            }
        };
        if let Some(flow) = flow {
            // SAFETY: shared map value, updated only through atomics.
            unsafe {
                let counter = if direction == DIR_UP {
                    addr_of_mut!((*flow).tx_bytes)
                } else {
                    addr_of_mut!((*flow).rx_bytes)
                };
                fetch_add(counter, bytes);
                (*flow).last_seen_ns = bpf_ktime_get_ns();
            }
        }
    }
    PASS
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // The verifier rejects programs that could reach this.
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
