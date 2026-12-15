#!/usr/bin/env bash
# Black-box comparison with dnsrecon. Starts the test suite's mock DNS
# server on 127.0.0.1 and 127.0.0.2, runs dnsrecon and dnsrecon-rs with the
# same arguments against it, and compares the records each one saves with
# -j, as sorted sets, plus the exit status.
#
# dnsrecon always talks to port 53. To point it at the mock's port without
# root, the script loads a small sitecustomize.py into dnsrecon's Python
# that rewrites port 53 to the mock's port for 127.0.0.0/8 addresses. The
# same file switches off two imports that break dnsrecon 1.2.0 on Python
# 3.13 and later. Nothing is installed or changed outside a temp dir.
#
# Usage: scripts/compare.sh            (all cases)
#        scripts/compare.sh -v         (also print the differences)
set -u
export LC_ALL=C

RS="${RS_BIN:-./target/release/dnsrecon-rs}"
MOCK="${MOCK_BIN:-./target/release/examples/mockdns}"
ORIG="${ORIG_BIN:-dnsrecon}"
verbose=0
[ "${1:-}" = "-v" ] && verbose=1

if ! command -v "$ORIG" >/dev/null 2>&1; then
    echo "dnsrecon not found, skipping comparison"
    exit 0
fi
for b in "$RS" "$MOCK"; do
    if [ ! -x "$b" ]; then
        echo "$b not found: cargo build --release --bins --examples"
        exit 2
    fi
done

tmp="$(mktemp -d)"
coproc MOCKSRV { "$MOCK"; }
read -r port <&"${MOCKSRV[0]}"
trap 'kill "$MOCKSRV_PID" 2>/dev/null; rm -rf "$tmp"' EXIT

mkdir -p "$tmp/shim"
cat > "$tmp/shim/sitecustomize.py" <<'PY'
import os
try:
    import dns._features
    dns._features.force("doh", False)
except Exception:
    pass
import urllib.request
if not hasattr(urllib.request, "FancyURLopener"):
    urllib.request.FancyURLopener = object
PORT = int(os.environ.get("DNSRECON_PORT", "53"))
if PORT != 53:
    import functools, socket
    import dns.query, dns.resolver

    def fix(where, port):
        return PORT if port == 53 and str(where).startswith("127.") else port

    def wrap(fname):
        orig = getattr(dns.query, fname)

        @functools.wraps(orig)
        def w(q, where, *a, **kw):
            a = list(a)
            # udp/tcp(q, where, timeout, port, ...); xfr(where, zone, rdtype,
            # rdclass, timeout, port, ...)
            host, idx = (q, 4) if fname == "xfr" else (where, 1)
            if "port" in kw:
                kw["port"] = fix(host, kw["port"])
            elif len(a) > idx:
                a[idx] = fix(host, a[idx])
            else:
                kw["port"] = fix(host, 53)
            return orig(q, where, *a, **kw)
        return w

    for f in ("udp", "tcp", "xfr", "udp_with_fallback"):
        if hasattr(dns.query, f):
            setattr(dns.query, f, wrap(f))
    _init = dns.resolver.Resolver.__init__

    def init(self, *a, **kw):
        _init(self, *a, **kw)
        self.port = PORT
    dns.resolver.Resolver.__init__ = init
    _connect = socket.socket.connect

    def connect(self, addr):
        if isinstance(addr, tuple) and len(addr) >= 2 and addr[1] == 53 and str(addr[0]).startswith("127."):
            addr = (addr[0], PORT) + tuple(addr[2:])
        return _connect(self, addr)
    socket.socket.connect = connect
PY

# Records from a -j file as sorted lines: type, name, address, target, port.
cat > "$tmp/records.py" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
def flat(items):
    for r in items:
        if isinstance(r, list):
            yield from flat(r)
        elif isinstance(r, dict):
            yield r
out = set()
for r in flat(data):
    t = str(r.get("type", "")).upper()
    if t in ("SCANINFO", ""):
        continue
    name = str(r.get("name", r.get("domain", "")))
    if name.startswith("@."):
        name = name[2:]
    target = str(r.get("target", r.get("mname", r.get("exchange", ""))))
    addr = str(r.get("address", ""))
    if t in ("TXT", "SPF"):
        addr = str(r.get("strings", ""))
    out.add(" ".join(x for x in (t, name.rstrip(".").lower(), target.rstrip(".").lower(), addr, str(r.get("port", ""))) if x))
for line in sorted(out):
    print(line)
PY

printf 'www\nftp\nmail\nvpn\ndev\nsip\ndc\nnothere\nrandom-name\n' > "$tmp/words"
printf 'www.example.org\ncdn.example.net\nnot-cached.example.com\n' > "$tmp/snoop"

N="-n 127.0.0.1 --lifetime 2"
cases=(
    "std|$N -d example.test"
    "std wildcard|$N -d wild.test"
    "axfr|$N -t axfr -d example.test"
    "axfr refused|$N -t axfr -d nsec3.test"
    "brt|$N -t brt -d example.test -D $tmp/words"
    "brt wildcard -f|$N -t brt -d wild.test -D $tmp/words -f --iw"
    "srv|$N -t srv -d example.test"
    "rvl|$N -r 192.0.2.0/28"
    "rvl range|$N -r 192.0.2.1-192.0.2.3"
    "zonewalk|$N -t zonewalk -d example.test"
    "zonewalk nsec3|$N -t zonewalk -d nsec3.test"
    "snoop|-n 127.0.0.2 --lifetime 2 -t snoop -D $tmp/snoop"
    "missing domain|$N -t axfr"
    "bad type|$N -t nope -d example.test"
)

same=0
diff_n=0
total=0
for c in "${cases[@]}"; do
    label="${c%%|*}"
    args="${c#*|}"
    total=$((total + 1))
    rm -f "$tmp/a.json" "$tmp/b.json"
    # shellcheck disable=SC2086
    DNSRECON_PORT="$port" PYTHONPATH="$tmp/shim" timeout 300 "$ORIG" $args -j "$tmp/a.json" \
        </dev/null >"$tmp/a.out" 2>"$tmp/a.err"
    ca=$?
    # shellcheck disable=SC2086
    timeout 300 "$RS" $args -p "$port" --rate 0 -j "$tmp/b.json" >"$tmp/b.out" 2>"$tmp/b.err"
    cb=$?
    python3 -I "$tmp/records.py" "$tmp/a.json" > "$tmp/a.rec"
    python3 -I "$tmp/records.py" "$tmp/b.json" > "$tmp/b.rec"
    na=$(wc -l < "$tmp/a.rec")
    nb=$(wc -l < "$tmp/b.rec")
    if [ "$ca" = "$cb" ] && cmp -s "$tmp/a.rec" "$tmp/b.rec"; then
        same=$((same + 1))
        printf 'same     %-18s %3d records, exit %d\n' "$label" "$na" "$ca"
    else
        diff_n=$((diff_n + 1))
        only_a=$(comm -23 "$tmp/a.rec" "$tmp/b.rec" | wc -l)
        only_b=$(comm -13 "$tmp/a.rec" "$tmp/b.rec" | wc -l)
        printf 'DIFFERS  %-18s dnsrecon %d records exit %d, dnsrecon-rs %d records exit %d (%d only in dnsrecon, %d only in dnsrecon-rs)\n' \
            "$label" "$na" "$ca" "$nb" "$cb" "$only_a" "$only_b"
        if [ "$verbose" = 1 ]; then
            diff "$tmp/a.rec" "$tmp/b.rec" | sed 's/^/    /'
        fi
    fi
done
echo
echo "$same of $total cases the same, $diff_n different"
