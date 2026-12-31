#!/bin/sh
# Live test of netleash as root, inside a throwaway VM running the host
# kernel (no sudo needed on the host). Run from the repository root:
#
#   scripts/vm.sh
#
# Builds a veth pair to a server in its own network namespace, runs traffic
# from two fake app scopes over IPv4 and IPv6, and checks what the helper
# reports and how its limits hold.

set -eu
HELPER=${HELPER:-target/release/netleash}
OUT=${OUT:-vm-test-out}
mkdir -p "$OUT"
rm -f "$OUT"/*
. scripts/vm-net.sh

# A socket opened before netleash starts: its traffic counts for the app, but
# netleash never saw which process created it.
in_cgroup "$APP_B" env TRAFFIC_DELAY=3 TRAFFIC_READY="$OUT/early.ready" \
  python3 scripts/traffic.py down 10.9.0.2 9000 50000000 > "$OUT/early.json" &
EARLY=$!
until [ -e "$OUT/early.ready" ]; do sleep 0.1; done

# The helper, fed commands through a fifo.
mkfifo "$OUT/commands"
"$HELPER" < "$OUT/commands" > "$OUT/events.jsonl" 2> "$OUT/stderr.log" &
HELPER_PID=$!
exec 3> "$OUT/commands"
send() { echo "$1" >&3; }
sleep 1
check "helper starts and attaches" "grep -q '\"type\":\"ready\"' $OUT/events.jsonl"
send '{"cmd":"interface","name":"veth0"}'

# Unlimited: measure both apps, IPv4 and IPv6.
FREE_DOWN=$(traffic "$APP_A" down 10.9.0.2 200000000)
FREE_UP6=$(traffic "$APP_B" up fd00::2 200000000)
echo "unlimited: download $FREE_DOWN B/s (IPv4), upload $FREE_UP6 B/s (IPv6)"
sleep 2

# Samples name the apps and carry their traffic.
check "download attributed to org.example.Fetcher" \
  "grep -q '\"id\":\"org.example.Fetcher\",\"kind\":\"app\"' $OUT/events.jsonl"
check "IPv6 upload attributed to org.example.Uploader" \
  "grep -q '\"id\":\"org.example.Uploader\",\"kind\":\"app\"' $OUT/events.jsonl"
check "connections carry remote addresses and ports" \
  "grep -q '\"remote\":\"10.9.0.2\"' $OUT/events.jsonl && grep -q '\"remote\":\"fd00::2\"' $OUT/events.jsonl && grep -q '\"remotePort\":9000' $OUT/events.jsonl"
check "loopback is not counted" "! grep -q '\"remote\":\"127.0.0.1\"' $OUT/events.jsonl"

# Apps add up to the interface's own counters, link-layer headers included:
# per mille of busy samples' bytes attributed to apps, in each direction.
attributed() { # rx|tx
  python3 - "$OUT/events.jsonl" "$1" <<'PY'
import json, sys
direction = sys.argv[2]
shares = []
for line in open(sys.argv[1]):
    event = json.loads(line)
    if event.get("type") != "sample" or event["total"][direction] < 10_000_000:
        continue
    apps = sum(app[direction] for app in event["apps"])
    shares.append(apps * 1000 // event["total"][direction])
print(min(shares) if shares else 0)
PY
}
RX=$(attributed rx)
TX=$(attributed tx)
echo "apps' share of busy samples: download $RX/1000, upload $TX/1000"
check "apps add up to the interface's counters" "[ $RX -ge 990 ] && [ $RX -le 1010 ] && [ $TX -ge 990 ] && [ $TX -le 1010 ]"

# Per process: two processes in one app scope, one downloading over IPv4 and
# one uploading over IPv6, and a child downloading on its parent's socket.
wait "$EARLY"
in_cgroup "$APP_A" python3 scripts/traffic.py down 10.9.0.2 9000 100000000 > "$OUT/down.json" &
DOWN=$!
in_cgroup "$APP_A" python3 scripts/traffic.py up fd00::2 9000 100000000 > "$OUT/up.json" &
UP=$!
wait "$DOWN" "$UP"
in_cgroup "$APP_A" python3 scripts/traffic.py fork-down 10.9.0.2 9000 50000000 > "$OUT/fork.json"
sleep 3
per_process() { # check
  python3 - "$OUT" "$1" <<'PY'
import json, sys
out, check = sys.argv[1], sys.argv[2]
load = lambda name: json.load(open(f"{out}/{name}.json"))
early, down, up, fork = load("early"), load("down"), load("up"), load("fork")
# Bytes per app and per (app, pid), from each sample's rates over a second.
apps, procs, names = {}, {}, {}
# Sample index of each PID's last traffic, and of each exit report.
last, exits = {}, []
for i, line in enumerate(open(f"{out}/events.jsonl")):
    event = json.loads(line)
    if event.get("type") != "sample":
        continue
    exits += [(pid, i) for pid in event["exitedProcesses"]]
    for app in event["apps"]:
        rx, tx = apps.get(app["id"], (0, 0))
        apps[app["id"]] = (rx + app["rx"], tx + app["tx"])
        for p in app["processTraffic"]:
            key = (app["id"], p["pid"])
            rx, tx = procs.get(key, (0, 0))
            procs[key] = (rx + p["rx"], tx + p["tx"])
            names[key] = p["name"]
            last[p["pid"]] = i
fetcher = lambda pid: procs.get(("org.example.Fetcher", pid), (0, 0))
near = lambda got, want: want * 0.9 <= got <= want * 1.15
if check == "report":
    for key, (rx, tx) in sorted(procs.items()):
        print(f"  {key[0]} pid {key[1]} ({names[key]}): rx {rx}, tx {tx}")
    print(f"  downloader {down['pid']}, uploader {up['pid']}, fork parent {fork['pid']} child {fork['child']}, early {early['pid']}")
elif check == "split":
    rx, tx = fetcher(down["pid"])
    urx, utx = fetcher(up["pid"])
    ok = near(rx, down["bytes"]) and tx < rx / 10 and near(utx, up["bytes"]) and urx < utx / 10
    ok = ok and names[("org.example.Fetcher", down["pid"])] == "python3"
    sys.exit(0 if ok else 1)
elif check == "fork":
    rx, _ = fetcher(fork["pid"])
    sys.exit(0 if near(rx, 50_000_000) and fork["child"] not in [k[1] for k in procs] else 1)
elif check == "sum":
    prx = sum(rx for (app, _), (rx, _) in procs.items() if app == "org.example.Fetcher")
    ptx = sum(tx for (app, _), (_, tx) in procs.items() if app == "org.example.Fetcher")
    rx, tx = apps["org.example.Fetcher"]
    print(f"  Fetcher: processes {prx}/{rx} rx, {ptx}/{tx} tx")
    sys.exit(0 if rx * 0.99 <= prx <= rx * 1.001 and tx * 0.99 <= ptx <= tx * 1.001 else 1)
elif check == "early":
    rx, _ = apps.get("org.example.Uploader", (0, 0))
    seen = ("org.example.Uploader", early["pid"]) in procs
    sys.exit(0 if not seen and rx >= early["bytes"] else 1)
elif check == "exited":
    pids = [down["pid"], up["pid"], fork["pid"]]
    reported = [pid for pid, _ in exits]
    ok = all(reported.count(pid) == 1 for pid in pids)
    ok = ok and all(i > last[pid] for pid, i in exits if pid in pids)
    sys.exit(0 if ok else 1)
PY
}
per_process report
check "two processes in one scope are told apart" "per_process split"
check "a forked child's traffic is credited to the socket's creator" "per_process fork"
check "per-process traffic adds up to the app's" "per_process sum"
check "a socket from before netleash counts for the app only" "per_process early"
check "exited processes are reported once, after their traffic" "per_process exited"

# Per-app download limit, IPv4.
send '{"cmd":"limit","app":"org.example.Fetcher","down":2000000,"up":null}'
sleep 1
R=$(traffic "$APP_A" down 10.9.0.2 10000000)
echo "Fetcher download limited to 2 MB/s: $R B/s"
check "per-app download limit holds (IPv4)" "within $R 2000000"
R=$(traffic "$APP_B" down 10.9.0.2 100000000)
echo "Uploader download, not limited: $R B/s"
check "other apps are not limited" "[ $R -gt 20000000 ]"

# Per-app upload limit, IPv6, paced rather than dropped.
retransmits() { awk '/^Tcp:/ { if (n++) print $13 }' /proc/net/snmp; }
send '{"cmd":"limit","app":"org.example.Uploader","down":null,"up":1000000}'
sleep 1
check "fq is installed for paced uploads" "tc qdisc show dev veth0 root | grep -q '^qdisc fq '"
BEFORE=$(retransmits)
R=$(traffic "$APP_B" up fd00::2 5000000)
RETRANSMITS=$(($(retransmits) - BEFORE))
echo "Uploader upload limited to 1 MB/s (IPv6): $R B/s, $RETRANSMITS TCP retransmissions"
check "per-app upload limit holds (IPv6)" "within $R 1000000"
check "paced uploads barely retransmit" "[ $RETRANSMITS -lt 20 ]"

# Without fq (a tunnel device, or someone changed it), limits drop instead.
tc qdisc del dev veth0 root
BEFORE=$(retransmits)
R=$(traffic "$APP_B" up fd00::2 5000000)
RETRANSMITS=$(($(retransmits) - BEFORE))
echo "same limit without fq: $R B/s, $RETRANSMITS TCP retransmissions"
check "upload limits hold without fq too" "within $R 1000000"

# Removing limits.
send '{"cmd":"limit","app":"org.example.Fetcher","down":null,"up":null}'
send '{"cmd":"limit","app":"org.example.Uploader","down":null,"up":null}'
sleep 1
check "the default queueing discipline is back" "! tc qdisc show dev veth0 root | grep -q '^qdisc fq '"
R=$(traffic "$APP_A" down 10.9.0.2 100000000)
echo "Fetcher download after removing its limit: $R B/s"
check "removing a limit restores full speed" "[ $R -gt 20000000 ]"

# Global limit covers every app.
send '{"cmd":"limit","app":null,"down":3000000,"up":null}'
sleep 1
R=$(traffic "$APP_B" down fd00::2 15000000)
echo "global download limit 3 MB/s, Uploader over IPv6: $R B/s"
check "global limit holds" "within $R 3000000"
send '{"cmd":"limit","app":null,"down":null,"up":null}'

# Global subnet exclusions: both directions and address families.
# Read complete JSON events; a sample may be written concurrently.
subnet_reply() { # expected type, request id
 python3 - "$OUT/events.jsonl" "$1" "$2" <<'PYTEST'
import json
import sys
from pathlib import Path

path, expected, request_id = sys.argv[1:]
events = []
for line in Path(path).read_text().splitlines():
    try:
        events.append(json.loads(line))
    except json.JSONDecodeError:
        continue
if expected == "ready":
    ok = any(e.get("type") == "ready" and
             "exclude_subnets" in e.get("features", []) for e in events)
elif expected == "legacy":
    # Exactly the successful correlated replies sent so far; legacy
    # replacements must not emit acknowledgements.
    ok = [e.get("request_id") for e in events
          if e.get("type") == "subnets_updated"] == [1]
elif expected == "legacy-error":
    ok = any(e.get("type") == "error" and "request_id" not in e and
             "invalid subnet: invalid-network" in e.get("message", "")
             for e in events)
else:
    replies = [e for e in events if e.get("request_id") == int(request_id)]
    ok = len(replies) == 1 and replies[0].get("type") == expected
    if ok and expected == "error":
        ok = "invalid subnet: invalid-network" in replies[0].get("message", "")
sys.exit(0 if ok else 1)
PYTEST
}
check "helper advertises subnet exclusions" "subnet_reply ready 0"
send '{"cmd":"limit","app":null,"down":3000000,"up":3000000}'
sleep 1
R=$(traffic "$APP_A" up 10.9.0.2 15000000)
check "global upload limit holds without exclusions" "within $R 3000000"
send '{"cmd":"exclude_subnets","request_id":1,"subnets":["10.9.0.0/24"]}'
sleep 1
check "subnet replacement acknowledges request 1" "subnet_reply subnets_updated 1"
R=$(traffic "$APP_A" down 10.9.0.2 100000000)
check "excluded IPv4 download bypasses global limit" "[ $R -gt 20000000 ]"
R=$(traffic "$APP_A" up 10.9.0.2 100000000)
check "excluded IPv4 upload bypasses global limit" "[ $R -gt 20000000 ]"
R=$(traffic "$APP_B" down fd00::2 15000000)
check "IPv6 download remains limited" "within $R 3000000"
R=$(traffic "$APP_B" up fd00::2 15000000)
check "IPv6 upload remains limited" "within $R 3000000"

# Only the remote address counts, in both directions.
send '{"cmd":"exclude_subnets","subnets":["10.9.0.1/32","fd00::1/128"]}'
sleep 1
R=$(traffic "$APP_A" down 10.9.0.2 15000000)
check "excluding the local address leaves downloads limited" "within $R 3000000"
R=$(traffic "$APP_B" up fd00::2 15000000)
check "excluding the local address leaves uploads limited" "within $R 3000000"
send '{"cmd":"exclude_subnets","subnets":["10.9.0.2/32"]}'
sleep 1
R=$(traffic "$APP_A" up 10.9.0.2 100000000)
check "excluding the remote address alone is enough" "[ $R -gt 20000000 ]"

# Run both families concurrently; excluded traffic must not starve the limit.
traffic "$APP_A" down 10.9.0.2 500000000 > "$OUT/excluded-rate" &
EXCLUDED_PID=$!
R=$(traffic "$APP_B" down fd00::2 15000000)
wait "$EXCLUDED_PID"
E=$(cat "$OUT/excluded-rate")
check "concurrent excluded download remains fast" "[ $E -gt 20000000 ]"
check "concurrent limited download retains its rate" "within $R 3000000"

# Replacing the list switches which family is excluded.
send '{"cmd":"exclude_subnets","subnets":["fd00::/64"]}'
sleep 1
R=$(traffic "$APP_A" down 10.9.0.2 15000000)
check "replaced IPv4 exclusion no longer applies" "within $R 3000000"
R=$(traffic "$APP_B" down fd00::2 100000000)
check "excluded IPv6 download bypasses global limit" "[ $R -gt 20000000 ]"
R=$(traffic "$APP_B" up fd00::2 100000000)
check "excluded IPv6 upload bypasses global limit" "[ $R -gt 20000000 ]"

send '{"cmd":"exclude_subnets","subnets":["10.9.0.0/24","fd00::/64"]}'
sleep 1
send '{"cmd":"limit","app":"org.example.Fetcher","down":2000000,"up":2000000}'
sleep 1
R=$(traffic "$APP_A" down 10.9.0.2 10000000)
check "excluded download still obeys app limit" "within $R 2000000"
R=$(traffic "$APP_A" up fd00::2 10000000)
check "excluded upload still obeys app limit" "within $R 2000000"
send '{"cmd":"limit","app":"org.example.Fetcher","down":null,"up":null}'
sleep 1

# An invalid replacement must preserve the entire active list.
send '{"cmd":"exclude_subnets","request_id":2,"subnets":["10.9.0.0/24","invalid-network"]}'
sleep 1
check "invalid subnet is reported" "grep -q 'invalid subnet: invalid-network' $OUT/events.jsonl"
check "invalid replacement correlates error to request 2" "subnet_reply error 2"
send '{"cmd":"exclude_subnets","subnets":["invalid-network"]}'
sleep 1
check "legacy invalid replacement has no request id" "subnet_reply legacy-error 0"
R=$(traffic "$APP_A" down 10.9.0.2 100000000)
check "invalid replacement preserves IPv4 exclusion" "[ $R -gt 20000000 ]"
R=$(traffic "$APP_B" up fd00::2 100000000)
check "invalid replacement preserves IPv6 exclusion" "[ $R -gt 20000000 ]"

# Measure excluded traffic using a fresh process, not earlier samples.
in_cgroup "$APP_A" python3 scripts/traffic.py down 10.9.0.2 9000 100000000 > "$OUT/excluded.json"
sleep 2
excluded_counted() {
 python3 - "$OUT" <<'PYTEST'
import json, sys
from pathlib import Path
out = Path(sys.argv[1])
result = json.loads((out / "excluded.json").read_text())
rx = 0
for line in (out / "events.jsonl").read_text().splitlines():
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        continue
    if event.get("type") == "sample":
        for app in event["apps"]:
            if app["id"] == "org.example.Fetcher":
                rx += sum(p["rx"] for p in app["processTraffic"] if p["pid"] == result["pid"])
sys.exit(0 if result["bytes"] == 100_000_000 and rx >= result["bytes"] * 0.9 else 1)
PYTEST
}
check "excluded traffic is still counted" "excluded_counted"

# Repeated replacements and clearing must not leave stale exclusions.
for i in 1 2 3 4 5; do
 send '{"cmd":"exclude_subnets","subnets":["10.9.0.0/24"]}'
 send '{"cmd":"exclude_subnets","subnets":["fd00::/64"]}'
done
sleep 1
R=$(traffic "$APP_A" down 10.9.0.2 15000000)
check "repeated replacements remove stale IPv4 exclusion" "within $R 3000000"
R=$(traffic "$APP_B" down fd00::2 100000000)
check "repeated replacements retain final IPv6 exclusion" "[ $R -gt 20000000 ]"
check "legacy replacements do not emit acknowledgements" "subnet_reply legacy 0"
send '{"cmd":"exclude_subnets","request_id":3,"subnets":[]}'
sleep 1
check "clearing exclusions acknowledges request 3" "subnet_reply subnets_updated 3"
R=$(traffic "$APP_B" down fd00::2 15000000)
check "clearing exclusions restores global download limit" "within $R 3000000"
R=$(traffic "$APP_A" up 10.9.0.2 15000000)
check "clearing exclusions restores global upload limit" "within $R 3000000"
send '{"cmd":"limit","app":null,"down":null,"up":null}'
sleep 1

# A bad command is reported, not fatal.
send '{"cmd":"interface","name":"nope0"}'
sleep 1
check "errors are reported" "grep -q 'no network interface named nope0' $OUT/events.jsonl"

# Stop: the programs detach with the helper.
send '{"cmd":"stop"}'
exec 3>&-
wait "$HELPER_PID" || true
check "helper stops cleanly" "grep -q '\"type\":\"stopped\"' $OUT/events.jsonl"
R=$(traffic "$APP_A" down 10.9.0.2 100000000)
echo "download after the helper stopped: $R B/s"
check "nothing is left attached" "[ $R -gt 20000000 ]"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
