//! netleash: measures and limits network traffic per app with eBPF.
//!
//! Runs as root or with CAP_BPF, CAP_NET_ADMIN and CAP_PERFMON, attaches the
//! cgroup_skb and cgroup_sock programs in `ebpf/` to the root cgroup, and
//! talks JSON lines on stdin/stdout (see `protocol`). The programs detach
//! when the helper exits, however it exits: they are held by bpf_link file
//! descriptors, not left behind in the kernel like tc rules.

// The eBPF programs need unsafe; this side doesn't.
#![forbid(unsafe_code)]

mod apps;
mod capabilities;
mod dns;
mod limits;
mod processes;
mod protocol;
mod qdisc;
mod subnets;

use anyhow::{Context, Result, anyhow};
use apps::{CGROUP_ROOT, Cgroup, Kind};
use aya::{
    Ebpf,
    maps::{
        Array, HashMap as BpfHashMap, MapData, PerCpuHashMap,
        lpm_trie::{Key as LpmKey, LpmTrie},
    },
    programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, CgroupSock},
};
use limits::{Direction, GLOBAL_DOWN, GLOBAL_UP, MAX_RATE, Slots};
use netleash_common::{
    AF_INET, AF_INET6, AppCounters, Bucket, BucketKey, Comm, Config, EXCLUSION_HEADER_BITS,
    EXCLUSION_KEY_BYTES, FlowCounters, FlowKey, ProcessKey, exclusion_key,
};
use protocol::{Command, Connection, Event, Rates, Sample};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::{self, BufRead, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

static OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/netleash.bpf.o"));

struct Maps {
    config: Array<MapData, Config>,
    app_stats: PerCpuHashMap<MapData, u64, AppCounters>,
    // An LRU hash map; aya reads both kinds through HashMap.
    flows: BpfHashMap<MapData, FlowKey, FlowCounters>,
    cgroup_buckets: BpfHashMap<MapData, BucketKey, u32>,
    buckets: Array<MapData, Bucket>,
    exclude_gen: Array<MapData, u32>,
    excluded_nets: LpmTrie<MapData, [u8; EXCLUSION_KEY_BYTES], u8>,
    // LRU maps, read through the plain kinds too.
    process_stats: PerCpuHashMap<MapData, ProcessKey, AppCounters>,
    process_names: BpfHashMap<MapData, u32, Comm>,
}

/// Load the programs, attach them to the root cgroup and take the maps.
fn load() -> Result<(Ebpf, Maps)> {
    let mut bpf = Ebpf::load(OBJECT).context("loading the eBPF object")?;
    let root = fs::File::open(CGROUP_ROOT).context("opening the root cgroup")?;
    for (name, attach) in [
        ("netleash_ingress", CgroupSkbAttachType::Ingress),
        ("netleash_egress", CgroupSkbAttachType::Egress),
    ] {
        let program: &mut CgroupSkb = bpf
            .program_mut(name)
            .with_context(|| format!("missing program {name}"))?
            .try_into()?;
        program
            .load()
            .with_context(|| format!("verifying {name}"))?;
        // aya attaches with a bpf_link (Linux 5.7+), which the kernel always
        // adds alongside other programs, such as systemd's; it rejects an
        // explicit multi-attach flag.
        program
            .attach(&root, attach, CgroupAttachMode::Single)
            .with_context(|| format!("attaching {name}"))?;
    }
    // Per-process counts are extra: without them, traffic still counts per
    // app. (Linux before 5.9 has no release hook, for one.)
    if let Err(error) = attach_socket_programs(&mut bpf, &root) {
        eprintln!("netleash: not counting traffic per process: {error:#}");
    }
    let mut take = |name: &str| {
        bpf.take_map(name)
            .with_context(|| format!("missing map {name}"))
    };
    let maps = Maps {
        config: Array::try_from(take("config")?)?,
        app_stats: PerCpuHashMap::try_from(take("app_stats")?)?,
        flows: BpfHashMap::try_from(take("flows")?)?,
        cgroup_buckets: BpfHashMap::try_from(take("cgroup_buckets")?)?,
        buckets: Array::try_from(take("buckets")?)?,
        exclude_gen: Array::try_from(take("exclude_gen")?)?,
        excluded_nets: LpmTrie::try_from(take("excluded_nets")?)?,
        process_stats: PerCpuHashMap::try_from(take("process_stats")?)?,
        process_names: BpfHashMap::try_from(take("process_names")?)?,
    };
    Ok((bpf, maps))
}

/// Attach the programs that record which process creates each socket.
fn attach_socket_programs(bpf: &mut Ebpf, root: &fs::File) -> Result<()> {
    for name in ["netleash_sock_create", "netleash_sock_release"] {
        let program: &mut CgroupSock = bpf
            .program_mut(name)
            .with_context(|| format!("missing program {name}"))?
            .try_into()?;
        program
            .load()
            .with_context(|| format!("verifying {name}"))?;
        program
            .attach(root, CgroupAttachMode::Single)
            .with_context(|| format!("attaching {name}"))?;
    }
    Ok(())
}

fn emit(event: &Event) {
    let mut out = io::stdout().lock();
    let _ = serde_json::to_writer(&mut out, event);
    let _ = out.write_all(b"\n");
    let _ = out.flush();
}

/// Bytes received and sent on an interface, or on all but loopback.
fn interface_totals(interface: Option<&str>) -> (u64, u64) {
    let read = |name: &str, counter: &str| {
        fs::read_to_string(format!("/sys/class/net/{name}/statistics/{counter}"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    match interface {
        Some(name) => (read(name, "rx_bytes"), read(name, "tx_bytes")),
        None => fs::read_dir("/sys/class/net")
            .map(|entries| {
                entries
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|name| name != "lo")
                    .fold((0, 0), |(rx, tx), name| {
                        (rx + read(&name, "rx_bytes"), tx + read(&name, "tx_bytes"))
                    })
            })
            .unwrap_or((0, 0)),
    }
}

/// The link-layer header each frame on an interface carries: 14 bytes on
/// Ethernet and Wi-Fi (which the kernel presents as Ethernet), none on
/// tunnels such as WireGuard.
fn link_header_len(interface: &str) -> u64 {
    const ARPHRD_ETHER: &str = "1";
    match fs::read_to_string(format!("/sys/class/net/{interface}/type")) {
        Ok(kind) if kind.trim() == ARPHRD_ETHER => 14,
        _ => 0,
    }
}

/// An interface's index, from sysfs like its link type. Names are at most 15
/// bytes and can't contain `/`, so a name can't reach outside the interface's
/// own directory.
fn ifindex(name: &str) -> Result<u32> {
    let valid =
        !name.is_empty() && name.len() < 16 && !name.contains('/') && !name.starts_with('.');
    valid
        .then(|| fs::read_to_string(format!("/sys/class/net/{name}/ifindex")).ok())
        .flatten()
        .and_then(|index| index.trim().parse().ok())
        .ok_or_else(|| anyhow!("no network interface named {name}"))
}

/// Encode a normalized subnet for the longest-prefix-match trie.
fn subnet_lpm_key(generation: u32, subnet: subnets::Subnet) -> LpmKey<[u8; EXCLUSION_KEY_BYTES]> {
    let (family, remote) = match subnet.address {
        IpAddr::V4(ip) => {
            let mut remote = [0; 16];
            remote[..4].copy_from_slice(&ip.octets());
            (AF_INET, remote)
        }
        IpAddr::V6(ip) => (AF_INET6, ip.octets()),
    };
    LpmKey::new(
        EXCLUSION_HEADER_BITS + u32::from(subnet.prefix),
        exclusion_key(generation, family, remote),
    )
}

fn remote_address(key: &FlowKey) -> IpAddr {
    if key.family == netleash_common::AF_INET6 {
        IpAddr::V6(Ipv6Addr::from(key.remote))
    } else {
        IpAddr::V4(Ipv4Addr::new(
            key.remote[0],
            key.remote[1],
            key.remote[2],
            key.remote[3],
        ))
    }
}

fn protocol_name(protocol: u8) -> &'static str {
    match protocol {
        6 => "tcp",
        17 => "udp",
        1 | 58 => "icmp",
        _ => "other",
    }
}

/// The id traffic is reported under: the app or service id, or for other
/// units (sessions) the busiest process name.
fn report_id(cgroup: &Cgroup) -> String {
    match cgroup.unit.kind {
        Kind::App | Kind::Service => cgroup.unit.id.clone(),
        Kind::Other => cgroup
            .processes()
            .into_iter()
            .next()
            .unwrap_or_else(|| cgroup.unit.id.clone()),
    }
}

/// Bytes per second from a counter delta over `elapsed` seconds.
fn per_second(delta: u64, elapsed: f64) -> u64 {
    (delta as f64 / elapsed).round() as u64
}

struct Helper {
    maps: Maps,
    interface: Option<String>,
    cgroups: HashMap<u64, Cgroup>,
    ids: HashMap<u64, String>,
    last_scan: Instant,
    app_totals: HashMap<u64, (u64, u64)>,
    process_totals: HashMap<ProcessKey, (u64, u64)>,
    flow_totals: HashMap<FlowKey, (u64, u64)>,
    iface_totals: (u64, u64),
    last_tick: Instant,
    slots: Slots,
    /// Limits by app id and direction, in bytes per second.
    limits: HashMap<(String, Direction), u64>,
    resolver: dns::Resolver,
    /// Link-layer header bytes per frame on the interface.
    header_len: u64,
    /// Whether a global upload limit is set.
    global_up: bool,
    /// The interface this helper put the `fq` queueing discipline on.
    fq: Option<String>,
}

impl Helper {
    fn new(maps: Maps) -> Result<Self> {
        let mut helper = Self {
            maps,
            interface: None,
            cgroups: HashMap::new(),
            ids: HashMap::new(),
            last_scan: Instant::now(),
            app_totals: HashMap::new(),
            process_totals: HashMap::new(),
            flow_totals: HashMap::new(),
            iface_totals: interface_totals(None),
            last_tick: Instant::now(),
            slots: Slots::default(),
            limits: HashMap::new(),
            resolver: dns::Resolver::new(),
            header_len: 0,
            global_up: false,
            fq: None,
        };
        helper.rescan();
        helper.maps.config.set(
            0,
            &Config {
                ifindex: 0,
                enabled: 1,
            },
            0,
        )?;
        Ok(helper)
    }

    fn rescan(&mut self) {
        self.cgroups = apps::scan(Path::new(CGROUP_ROOT));
        self.ids = self
            .cgroups
            .iter()
            .map(|(id, cg)| (*id, report_id(cg)))
            .collect();
        self.last_scan = Instant::now();
        self.sync_cgroup_buckets();
    }

    /// Point every cgroup of a limited app at the app's bucket, and drop
    /// entries for cgroups that are gone or no longer limited.
    fn sync_cgroup_buckets(&mut self) {
        let mut wanted: HashMap<(u64, u32), u32> = HashMap::new();
        for (app, direction, slot) in self.slots.iter() {
            for (cgroup, id) in &self.ids {
                if id == app {
                    wanted.insert((*cgroup, direction as u32), slot);
                }
            }
        }
        let existing: Vec<BucketKey> = self.maps.cgroup_buckets.keys().flatten().collect();
        for key in existing {
            if !wanted.contains_key(&(key.cgroup, key.direction)) {
                let _ = self.maps.cgroup_buckets.remove(&key);
            }
        }
        for ((cgroup, direction), slot) in wanted {
            let key = BucketKey {
                cgroup,
                direction,
                pad: 0,
            };
            let _ = self.maps.cgroup_buckets.insert(&key, &slot, 0);
        }
    }

    fn set_bucket(&mut self, slot: u32, rate: Option<u64>) -> Result<()> {
        let bucket = match rate {
            Some(rate) => {
                let rate = rate.clamp(1, MAX_RATE);
                let burst = limits::burst(rate);
                Bucket {
                    tokens: burst as i64,
                    last_ns: 0,
                    rate,
                    burst,
                }
            }
            None => Bucket::default(),
        };
        self.maps.buckets.set(slot, &bucket, 0)?;
        Ok(())
    }

    /// Replace the global exclusions. Stage a new generation, then switch
    /// the selector only after all inserts succeed. A failed update leaves
    /// the active generation intact; stale entries are cleaned on retry.
    /// An empty list selects generation 0, which skips the lookup.
    fn set_exclusions(&mut self, values: &[String]) -> Result<()> {
        let subnets = subnets::parse_subnets(values)?;
        let active = self.maps.exclude_gen.get(&0, 0)?;
        let next = if subnets.is_empty() {
            0
        } else {
            active
                .checked_add(1)
                .context("exclusion generation exhausted")?
        };

        let keys: Vec<_> = self
            .maps
            .excluded_nets
            .keys()
            .collect::<std::result::Result<_, _>>()?;
        for key in keys {
            if key.data()[..4] != active.to_be_bytes() {
                self.maps.excluded_nets.remove(&key)?;
            }
        }

        for subnet in subnets {
            let key = subnet_lpm_key(next, subnet);
            self.maps.excluded_nets.insert(&key, &1, 0)?;
        }

        self.maps.exclude_gen.set(0, &next, 0)?;
        Ok(())
    }

    /// Apply a command; returns false when the helper should stop.
    fn command(&mut self, command: Command) -> Result<bool> {
        match command {
            Command::Stop => return Ok(false),
            Command::ExcludeSubnets { subnets, .. } => {
                self.set_exclusions(&subnets)?;
            }
            Command::Interface { name } => {
                let index = ifindex(&name)?;
                self.maps.config.set(
                    0,
                    &Config {
                        ifindex: index,
                        enabled: 1,
                    },
                    0,
                )?;
                self.iface_totals = interface_totals(Some(&name));
                self.header_len = link_header_len(&name);
                self.interface = Some(name);
                self.sync_qdisc();
            }
            Command::Limit {
                app: None,
                down,
                up,
            } => {
                self.set_bucket(GLOBAL_DOWN, down)?;
                self.set_bucket(GLOBAL_UP, up)?;
                self.global_up = up.is_some();
                self.sync_qdisc();
            }
            Command::Limit {
                app: Some(app),
                down,
                up,
            } => {
                for (direction, rate) in [(Direction::Down, down), (Direction::Up, up)] {
                    match rate {
                        Some(rate) => {
                            let slot = self
                                .slots
                                .get_or_assign(&app, direction)
                                .context("too many limited apps")?;
                            self.set_bucket(slot, Some(rate))?;
                            self.limits.insert((app.clone(), direction), rate);
                        }
                        None => {
                            if let Some(slot) = self.slots.release(&app, direction) {
                                self.set_bucket(slot, None)?;
                            }
                            self.limits.remove(&(app.clone(), direction));
                        }
                    }
                }
                self.sync_cgroup_buckets();
                self.sync_qdisc();
            }
        }
        Ok(true)
    }

    /// Upload limits pace packets with departure times, which only the `fq`
    /// queueing discipline honors. Put `fq` on the interface while an upload
    /// limit is set, and give the interface its default back afterwards.
    /// Without `fq`, limits still hold by dropping, just less smoothly.
    fn sync_qdisc(&mut self) {
        let wanted = (self.global_up || self.limits.keys().any(|(_, d)| *d == Direction::Up))
            .then(|| self.interface.clone())
            .flatten();
        if self.fq == wanted {
            return;
        }
        if let Some(previous) = self.fq.take() {
            qdisc::restore(&previous);
        }
        if let Some(interface) = wanted
            && qdisc::install_fq(&interface)
        {
            self.fq = Some(interface);
        }
    }

    /// A process's name: its own while it runs, else the name of the thread
    /// that created its latest socket.
    fn process_name(&self, pid: u32) -> String {
        if let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) {
            return comm.trim_end_matches('\n').to_string();
        }
        self.maps
            .process_names
            .get(&pid, 0)
            .map(|comm| processes::comm_name(&comm))
            .unwrap_or_default()
    }

    /// Forget processes that have exited and whose sockets went quiet, so
    /// the maps don't fill up; their last bytes were reported a sample ago.
    /// Returns their PIDs.
    fn prune_processes(&mut self, now: &mut HashMap<ProcessKey, (u64, u64)>) -> Vec<u32> {
        let idle = processes::idle(now, &self.process_totals);
        let exited = processes::exited(&idle, |pid| !Path::new(&format!("/proc/{pid}")).exists());
        for key in &idle {
            if exited.contains(&key.pid) {
                let _ = self.maps.process_stats.remove(key);
                now.remove(key);
            }
        }
        // A process can still be sending from a socket in another cgroup.
        let mut gone: Vec<u32> = exited
            .into_iter()
            .filter(|pid| !now.keys().any(|key| key.pid == *pid))
            .collect();
        gone.sort_unstable();
        for pid in &gone {
            let _ = self.maps.process_names.remove(pid);
        }
        gone
    }

    fn sample(&mut self) -> Sample {
        let elapsed = self.last_tick.elapsed().as_secs_f64().max(0.001);
        self.last_tick = Instant::now();

        // Per-cgroup byte counters, summed over CPUs. The programs see IP
        // packets; the interface's counters, which unidentified traffic is
        // worked out from, also count each frame's link-layer header.
        let header = self.header_len;
        let mut current: HashMap<u64, (u64, u64)> = HashMap::new();
        for (cgroup, values) in self.maps.app_stats.iter().flatten() {
            current.insert(cgroup, processes::sum(&values, header));
        }
        // Read right after the apps', so the two agree on a busy link.
        let totals = interface_totals(self.interface.as_deref());
        let total = Rates {
            rx: per_second(totals.0.saturating_sub(self.iface_totals.0), elapsed),
            tx: per_second(totals.1.saturating_sub(self.iface_totals.1), elapsed),
        };
        self.iface_totals = totals;
        if current.keys().any(|id| !self.ids.contains_key(id))
            || self.last_scan.elapsed() > Duration::from_secs(10)
        {
            self.rescan();
        }

        let mut process_now: HashMap<ProcessKey, (u64, u64)> = self
            .maps
            .process_stats
            .iter()
            .flatten()
            .map(|(key, values)| (key, processes::sum(&values, header)))
            .collect();
        let mut process_rates = processes::rates(&process_now, &self.process_totals, elapsed);

        let mut apps: BTreeMap<String, protocol::App> = BTreeMap::new();
        for (cgroup, (rx, tx)) in &current {
            let (prev_rx, prev_tx) = self.app_totals.get(cgroup).copied().unwrap_or((0, 0));
            let rates = Rates {
                rx: per_second(rx.saturating_sub(prev_rx), elapsed),
                tx: per_second(tx.saturating_sub(prev_tx), elapsed),
            };
            if rates.rx == 0 && rates.tx == 0 {
                continue;
            }
            let Some(info) = self.cgroups.get(cgroup) else {
                continue;
            };
            let id = self
                .ids
                .get(cgroup)
                .cloned()
                .unwrap_or_else(|| info.unit.id.clone());
            let app = apps.entry(id.clone()).or_insert_with(|| protocol::App {
                id: id.clone(),
                kind: info.unit.kind.clone(),
                units: Vec::new(),
                processes: Vec::new(),
                process_traffic: Vec::new(),
                rates: Rates::default(),
                limit_down: self.limits.get(&(id.clone(), Direction::Down)).copied(),
                limit_up: self.limits.get(&(id.clone(), Direction::Up)).copied(),
            });
            app.rates.rx += rates.rx;
            app.rates.tx += rates.tx;
            app.units.push(info.unit.unit.clone());
            for process in info.processes() {
                if !app.processes.contains(&process) {
                    app.processes.push(process);
                }
            }
            for (pid, rates) in process_rates.remove(cgroup).unwrap_or_default() {
                processes::merge(&mut app.process_traffic, pid, rates);
            }
        }
        self.app_totals = current;
        for app in apps.values_mut() {
            for process in &mut app.process_traffic {
                process.name = self.process_name(process.pid);
            }
            app.process_traffic
                .sort_by_key(|p| (std::cmp::Reverse(p.rates.rx + p.rates.tx), p.pid));
        }
        let exited_processes = self.prune_processes(&mut process_now);
        self.process_totals = process_now;

        // Per-connection counters.
        let mut connections = Vec::new();
        let mut flow_now: HashMap<FlowKey, (u64, u64)> = HashMap::new();
        for (key, counters) in self.maps.flows.iter().flatten() {
            let totals = (counters.rx_bytes, counters.tx_bytes);
            flow_now.insert(key, totals);
            let (prev_rx, prev_tx) = self.flow_totals.get(&key).copied().unwrap_or((0, 0));
            let rx = per_second(totals.0.saturating_sub(prev_rx), elapsed);
            let tx = per_second(totals.1.saturating_sub(prev_tx), elapsed);
            if rx == 0 && tx == 0 {
                continue;
            }
            let remote = remote_address(&key);
            connections.push(Connection {
                app: self
                    .ids
                    .get(&key.cgroup)
                    .cloned()
                    .unwrap_or_else(|| key.cgroup.to_string()),
                protocol: protocol_name(key.protocol),
                remote: remote.to_string(),
                host: self.resolver.name(remote),
                remote_port: key.remote_port,
                local_port: key.local_port,
                rates: Rates { rx, tx },
            });
        }
        self.flow_totals = flow_now;

        let mut apps: Vec<protocol::App> = apps.into_values().collect();
        apps.sort_by_key(|a| std::cmp::Reverse(a.rates.rx + a.rates.tx));
        connections.sort_by_key(|c| std::cmp::Reverse(c.rates.rx + c.rates.tx));
        Sample {
            interface: self.interface.clone(),
            total,
            apps,
            connections,
            exited_processes,
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        if let Some(interface) = self.fq.take() {
            qdisc::restore(&interface);
        }
    }
}

/// Speak the protocol on stdin/stdout until told to stop or stdin closes.
fn run() -> Result<()> {
    let (_bpf, maps) = load()?;
    let mut helper = Helper::new(maps)?;

    let (commands, incoming) = mpsc::channel::<String>();
    thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if commands.send(line).is_err() {
                return;
            }
        }
        // stdin closed: whoever started the helper is gone, so stop.
        let _ = commands.send(r#"{"cmd":"stop"}"#.into());
    });

    emit(&Event::Ready {
        version: env!("CARGO_PKG_VERSION").into(),
        features: vec!["exclude_subnets"],
    });
    let mut next = Instant::now() + Duration::from_secs(1);
    loop {
        let wait = next.saturating_duration_since(Instant::now());
        match incoming.recv_timeout(wait) {
            Ok(line) if line.trim().is_empty() => {}
            Ok(line) => match serde_json::from_str::<Command>(&line) {
                Ok(command) => {
                    // Only subnet replacements opt into a correlated reply.
                    // Acknowledge only after the helper activates the new list.
                    let request_id = match &command {
                        Command::ExcludeSubnets { request_id, .. } => *request_id,
                        _ => None,
                    };
                    match helper.command(command) {
                        Ok(true) => {
                            if let Some(request_id) = request_id {
                                emit(&Event::SubnetsUpdated { request_id });
                            }
                        }
                        Ok(false) => break,
                        Err(error) => emit(&Event::Error {
                            message: format!("{error:#}"),
                            request_id,
                        }),
                    }
                }
                Err(error) => emit(&Event::Error {
                    message: format!("bad command: {error}"),
                    request_id: None,
                }),
            },
            Err(mpsc::RecvTimeoutError::Timeout) => {
                emit(&Event::Sample(helper.sample()));
                next += Duration::from_secs(1);
                if next < Instant::now() {
                    next = Instant::now() + Duration::from_secs(1);
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    // Dropping the eBPF object closes the links, which detaches the programs.
    emit(&Event::Stopped);
    Ok(())
}

const USAGE: &str = "\
netleash: see and limit network traffic per app, with eBPF.

  netleash              speak JSON lines on stdin/stdout; needs root, or the
                        capabilities below
  netleash --capable    exit 0 if this binary can run without root
  netleash --version

Run it as root on demand (pkexec netleash, sudo netleash), or give the binary
the capabilities it needs once, then run it as yourself:

  sudo setcap cap_bpf,cap_net_admin,cap_perfmon+ep $(command -v netleash)

See https://github.com/sigmaSd/netleash for the protocol.";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |flag: &str| args.iter().any(|a| a == flag);
    if has("-h") || has("--help") {
        println!("{USAGE}");
        return;
    }
    if has("-V") || has("--version") {
        println!("netleash {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if has("--capable") {
        let missing = capabilities::missing();
        if missing.is_empty() {
            println!("netleash can run without root");
            return;
        }
        println!("netleash needs root, or: {}", missing.join(", "));
        std::process::exit(1);
    }
    capabilities::pass_to_children();
    if let Err(error) = run() {
        emit(&Event::Error {
            message: format!("{error:#}"),
            request_id: None,
        });
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_object_has_both_programs_and_all_maps() {
        let object = aya_obj::Object::parse(OBJECT).expect("aya parses the object");
        for program in ["netleash_ingress", "netleash_egress"] {
            assert!(object.programs.contains_key(program), "{program}");
        }
        for program in ["netleash_sock_create", "netleash_sock_release"] {
            assert!(object.programs.contains_key(program), "{program}");
        }
        for map in [
            "config",
            "app_stats",
            "flows",
            "cgroup_buckets",
            "buckets",
            "exclude_gen",
            "excluded_nets",
            "socket_owners",
            "process_names",
            "process_stats",
        ] {
            assert!(object.maps.contains_key(map), "{map}");
        }
    }

    /// A plain BPF atomic add (no fetch flag) never returns the old value,
    /// so code relying on it would silently compute garbage; see `fetch_add`
    /// in ebpf/src/main.rs.
    #[test]
    fn every_atomic_add_fetches() {
        const BPF_STX_ATOMIC_DW: u8 = 0xdb;
        const BPF_FETCH: i32 = 0x01;
        let object = aya_obj::Object::parse(OBJECT).unwrap();
        let mut atomics = 0;
        for function in object.functions.values() {
            for insn in &function.instructions {
                if insn.code == BPF_STX_ATOMIC_DW {
                    atomics += 1;
                    assert_ne!(
                        insn.imm & BPF_FETCH,
                        0,
                        "{} has a plain atomic add",
                        function.name
                    );
                }
            }
        }
        assert!(atomics > 0, "the token buckets use atomics");
    }

    #[test]
    fn subnet_trie_keys_include_generation_family_and_prefix() {
        let subnet = |value| subnets::Subnet::parse(value).unwrap();
        let v4 = subnet_lpm_key(7, subnet("192.168.2.11/16"));
        assert_eq!(v4.prefix_len(), 56);
        assert_eq!(&v4.data()[..5], &[0, 0, 0, 7, AF_INET]);
        assert_eq!(&v4.data()[5..9], &[192, 168, 0, 0]);
        assert_eq!(&v4.data()[9..], &[0; 12]);

        let v6 = subnet_lpm_key(8, subnet("fd00::1234/64"));
        assert_eq!(v6.prefix_len(), 104);
        assert_eq!(&v6.data()[..5], &[0, 0, 0, 8, AF_INET6]);
        assert_eq!(
            &v6.data()[5..],
            &"fd00::".parse::<Ipv6Addr>().unwrap().octets()
        );

        assert_eq!(subnet_lpm_key(1, subnet("0.0.0.0/0")).prefix_len(), 40);
        assert_eq!(subnet_lpm_key(1, subnet("::/0")).prefix_len(), 40);
        assert_eq!(
            subnet_lpm_key(1, subnet("192.168.2.11/32")).prefix_len(),
            72
        );
        assert_eq!(subnet_lpm_key(1, subnet("fd00::1/128")).prefix_len(), 168);
        assert_ne!(
            v4.data(),
            subnet_lpm_key(8, subnet("192.168.0.0/16")).data()
        );
        assert_ne!(
            subnet_lpm_key(1, subnet("0.0.0.0/0")).data(),
            subnet_lpm_key(1, subnet("::/0")).data()
        );
    }

    #[test]
    fn remote_addresses_by_family() {
        let mut key = FlowKey {
            family: 2,
            ..Default::default()
        };
        key.remote[..4].copy_from_slice(&[93, 184, 216, 34]);
        assert_eq!(remote_address(&key).to_string(), "93.184.216.34");
        let v6: Ipv6Addr = "2606:2800:220:1::1".parse().unwrap();
        let key = FlowKey {
            family: 10,
            remote: v6.octets(),
            ..Default::default()
        };
        assert_eq!(remote_address(&key).to_string(), "2606:2800:220:1::1");
    }

    #[test]
    fn interface_indexes_come_from_sysfs() {
        assert_eq!(ifindex("lo").unwrap(), 1);
        for name in [
            "",
            "nope0",
            "../lo",
            "lo/..",
            ".",
            "..",
            "a_name_too_long0",
            "lo\0",
        ] {
            assert!(ifindex(name).is_err(), "{name:?}");
        }
    }

    #[test]
    fn rates_round_per_second() {
        assert_eq!(per_second(1500, 1.0), 1500);
        assert_eq!(per_second(1500, 0.5), 3000);
        assert_eq!(per_second(0, 1.0), 0);
    }
}
