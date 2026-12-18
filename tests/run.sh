#!/usr/bin/env bash
# NetTools smoke tests. These use fake iOS commands, so they run on Linux/macOS
# without scanning a real network. Run with bash or zsh.

set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/bin" "$TMP/home" "$TMP/etc" "$TMP/out"

cat > "$TMP/bin/ifconfig" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "en0" ]; then
    printf '%s\n' 'en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500'
    printf '%s\n' '    inet 192.168.1.10 netmask 0xffffff00 broadcast 192.168.1.255'
    printf '%s\n' '    ether aa:bb:cc:dd:ee:ff'
fi
EOF

cat > "$TMP/bin/netstat" <<'EOF'
#!/bin/sh
case "$*" in
    *-an*)
        for p in ${FAKE_NETSTAT_LISTEN:-}; do
            printf 'tcp4 0 0 *.%s *.* LISTEN\n' "$p"
        done
        ;;
    *-rn*)
        printf '%s\n' 'default 192.168.1.1 UGSc en0'
        ;;
esac
exit 0
EOF

cat > "$TMP/bin/arp" <<'EOF'
#!/bin/sh
exit 0
EOF

cat > "$TMP/bin/nc" <<'EOF'
#!/bin/sh
exit 0
EOF

cat > "$TMP/bin/nmap" <<'EOF'
#!/bin/sh
all="$*"
printf '%s\n' "$all" >> "${FAKE_LOG:-/dev/null}"

normal=""
grepout=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -oN) normal="$2"; shift 2 ;;
        -oG) grepout="$2"; shift 2 ;;
        *) shift ;;
    esac
done

case " $all " in
    *" -sT "*)
        entries=""
        for p in ${FAKE_SELF_OPEN:-}; do
            entries="$entries$p/open/tcp//ssh///, "
        done
        entries="${entries%, }"
        if [ "$grepout" = "-" ]; then
            printf 'Host: 127.0.0.1 ()\tPorts: %s\n' "$entries"
        elif [ -n "$grepout" ]; then
            printf '# Nmap done\n' > "$grepout"
        fi
        exit 0
        ;;
esac

if [ -n "$normal" ] && [ "$normal" != "-" ]; then
    if [ -n "${FAKE_NMAP_NORMAL_FILE:-}" ]; then
        cat "$FAKE_NMAP_NORMAL_FILE" > "$normal"
    else
        printf '%s\n' 'Nmap scan report for 192.168.1.50' 'Host is up.' > "$normal"
    fi
fi
if [ -n "$grepout" ] && [ "$grepout" != "-" ]; then
    if [ -n "${FAKE_NMAP_GREP_FILE:-}" ]; then
        cat "$FAKE_NMAP_GREP_FILE" > "$grepout"
    else
        printf '%s\n' '# Nmap done' > "$grepout"
    fi
fi
[ -n "${FAKE_NMAP_RAW:-}" ] && printf 'Raw packets sent: %s (0KB)\n' "$FAKE_NMAP_RAW"
exit 0
EOF

chmod 755 "$TMP/bin"/*

export HOME="$TMP/home"
export PATH="$TMP/bin:$PATH"
export FAKE_LOG="$TMP/nmap.log"
export FAKE_NETSTAT_LISTEN="22 80 443 2222 5353 8080"

. "$ROOT/payload/nettools.sh"

NT_CONF="$TMP/etc/nettools.conf"
NT_CONF_DEFAULT="$ROOT/payload/settings.default"
export NT_CONF NT_CONF_DEFAULT
NT_IP="192.168.1.10"

_nt_outdir() { printf '%s\n' "$TMP/out"; }

FAILED=0
fail() { printf 'FAIL: %s\n' "$*" >&2; FAILED=1; }
pass() { printf 'ok: %s\n' "$*"; }

selfscan_got() {
    printf '%s\n' "$1" | sed -n 's/^Host: .*Ports: //p' | grep -o '[0-9][0-9]*/open/' | cut -d/ -f1 | tr '\n' ' ' | sed 's/ $//'
}

check_self() {
    local name="$1" flag="$2" spec="$3" open="$4" want="$5" out got
    out=$(FAKE_SELF_OPEN="$open" _nt_selfscan "$flag" "$spec")
    got=$(selfscan_got "$out")
    if [ "$got" = "$want" ]; then
        pass "self-scan keeps only scanned ports: $name"
    else
        fail "self-scan $name: wanted [$want], got [$got]"
    fi
}

check_self default -p "$NT_PORTS" "22 80 443 8080" "22 80 443 8080"
check_self range -p "1-1024" "22 80" "22 80 443"
check_self all -p "-" "22 80 2222 5353 8080" "22 80 443 2222 5353 8080"
check_self top1000 --top-ports 1000 "22 80 443" "22 80 443"
check_self explicit -p "8080,8443" "8080" "8080"

cat > "$TMP/ps.normal" <<'EOF'
Starting Nmap 7.95 ( https://nmap.org ) at 2026-12-18 00:00 UTC
Nmap scan report for 192.168.1.50
Host is up (0.0010s latency).
Not shown: 997 closed tcp ports (reset)
PORT   STATE SERVICE
22/tcp open  ssh
80/tcp open  http
Nmap done: 1 IP address (1 host up) scanned in 1.23 seconds
EOF

cat > "$TMP/ps.grep" <<'EOF'
# Nmap 7.95 scan initiated
Host: 192.168.1.50 ()	Status: Up
Host: 192.168.1.50 ()	Ports: 22/open/tcp//ssh///, 80/open/tcp//http///	Ignored State: closed (997)
# Nmap done at 2026-12-18 00:00 UTC -- 1 IP address (1 host up) scanned in 1.23 seconds
EOF

export FAKE_NMAP_NORMAL_FILE="$TMP/ps.normal"
export FAKE_NMAP_GREP_FILE="$TMP/ps.grep"
export FAKE_NMAP_RAW="1234"

before=$(find "$TMP/out" -type f 2>/dev/null | grep -c . || true)
: > "$FAKE_LOG"
out=$(portscan 192.168.1.50 22,80,443 2>&1)
rc=$?
if [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -q '22/tcp open  ssh' && printf '%s\n' "$out" | grep -q 'Ports Scanned.*22,80,443'; then
    pass "portscan displays nmap results and stats"
else
    fail "portscan output (rc=$rc): $out"
fi
if grep -Fq -- '--min-rate 500 -p 22,80,443 192.168.1.50' "$FAKE_LOG"; then
    pass "portscan passes list spec and low-tier rate to nmap"
else
    fail "portscan nmap args: $(cat "$FAKE_LOG")"
fi
saved=$(find "$TMP/out" -type f -name 'portscan_192-168-1-50_*.txt' | head -1)
if [ -n "$saved" ] && grep -q 'Nmap scan report for 192.168.1.50' "$saved" && grep -q 'Probes Sent.*1,234' "$saved" && ! grep -q "$(printf '\033')" "$saved"; then
    pass "portscan saves a color-free report"
else
    fail "portscan saved report missing or wrong: ${saved:-none}"
fi
after=$(find "$TMP/out" -type f 2>/dev/null | grep -c . || true)
if [ "$after" -gt "$before" ]; then pass "portscan created a result file"; else fail "portscan did not save a file"; fi

: > "$FAKE_LOG"
out=$(portscan 192.168.1.50 top1000 2>&1)
rc=$?
if [ "$rc" -eq 0 ] && grep -Fq -- '--min-rate 1500 --host-timeout 300s --top-ports 1000 192.168.1.50' "$FAKE_LOG"; then
    pass "portscan applies topN rate and host timeout"
else
    fail "portscan top1000 (rc=$rc): $(cat "$FAKE_LOG")"
fi

: > "$FAKE_LOG"
out=$(portscan 192.168.1.50 all 2>&1)
rc=$?
if [ "$rc" -eq 0 ] && grep -Fq -- '--min-rate 3000 --host-timeout 600s -p - 192.168.1.50' "$FAKE_LOG"; then
    pass "portscan applies all-ports rate and timeout"
else
    fail "portscan all (rc=$rc): $(cat "$FAKE_LOG")"
fi

: > "$FAKE_LOG"
out=$(portscan 192.168.1.50 2>&1)
rc=$?
if [ "$rc" -eq 0 ] && grep -Fq -- "-p $NT_PORTS 192.168.1.50" "$FAKE_LOG"; then
    pass "portscan defaults to the common SSH/web port list"
else
    fail "portscan default (rc=$rc): $(cat "$FAKE_LOG")"
fi

: > "$FAKE_LOG"
portscan 192.168.1.50 bogus >/dev/null 2>&1
rc=$?
if [ "$rc" -ne 0 ] && [ ! -s "$FAKE_LOG" ]; then
    pass "portscan rejects an invalid port spec before scanning"
else
    fail "portscan invalid spec rc=$rc log=$(cat "$FAKE_LOG")"
fi

portscan >/dev/null 2>&1
if [ "$?" -ne 0 ]; then pass "portscan shows usage when no target is given"; else fail "portscan accepted no target"; fi

out=$(nethelp 2>&1)
if printf '%s\n' "$out" | grep -q 'portscan x.x.x.x \[ports\]' && printf '%s\n' "$out" | grep -q '=== SCAN ===' && printf '%s\n' "$out" | grep -q '=== PULL ===' && printf '%s\n' "$out" | grep -q '=== HELP / UTIL ==='; then
    pass "nethelp lists portscan in the grouped help"
else
    fail "nethelp output missing portscan or grouped headers"
fi

if [ "$FAILED" -eq 0 ]; then
    echo "All NetTools tests passed."
else
    echo "Some NetTools tests failed." >&2
fi
exit "$FAILED"
