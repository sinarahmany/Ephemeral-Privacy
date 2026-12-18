#!/usr/bin/env bash
set -euo pipefail

APP_BIN="${1:-/Applications/Ephemeral Privacy.app/Contents/MacOS/tauri-app}"
if [[ ! -x "$APP_BIN" ]]; then
  echo "Error: App binary not found or not executable: $APP_BIN" >&2
  echo "Run: npm run tauri build -- --bundles app" >&2
  exit 1
fi

pkill -f "Ephemeral Privacy.app/Contents/MacOS/tauri-app" 2>/dev/null || true
sleep 0.5

echo "=== 1. DIRECT BASELINE LATENCY ==="
for i in 1 2 3; do
  curl -sS -o /dev/null -w "Direct example.com #$i: total=%{time_total}s code=%{http_code}\n" --max-time 10 "https://example.com/"
done

LOG_FILE="/tmp/ephemeral_e2e.log"
rm -f "$LOG_FILE"
"$APP_BIN" >"$LOG_FILE" 2>&1 &
APP_PID=$!

cleanup() {
  if kill -0 "$APP_PID" 2>/dev/null; then
    kill -TERM "$APP_PID" 2>/dev/null || true
    sleep 1
    kill -9 "$APP_PID" 2>/dev/null || true
  fi
  networksetup -setwebproxystate "Wi-Fi" off 2>/dev/null || true
  networksetup -setsecurewebproxystate "Wi-Fi" off 2>/dev/null || true
  networksetup -setsocksfirewallproxystate "Wi-Fi" off 2>/dev/null || true
}
trap cleanup EXIT

for _ in $(seq 1 40); do
  if nc -z 127.0.0.1 1080 2>/dev/null && grep -q "\[SYSTEM\] Configured OS proxy" "$LOG_FILE" 2>/dev/null; then
    break
  fi
  sleep 0.25
done
sleep 1.5

echo "=== 2. PROXY LATENCY (COLD vs CACHED REPEAT) ==="
for i in 1 2 3 4; do
  curl -sS -o /dev/null -w "Proxy example.com #$i: total=%{time_total}s code=%{http_code}\n" -x http://127.0.0.1:1080 --max-time 15 "https://example.com/"
done

echo "=== 3. WIRE-LEVEL TLS SNI SPLIT, HTTP SCRUB, IPv6, SOCKS5 & TRACKER MATRIX ==="
python3 - <<'PY'
import socket, struct, threading, time, ssl, sys

failures = []

# A. Wire-level SNI split
chunks = []
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.bind(("127.0.0.1", 0))
srv.listen(1)
port = srv.getsockname()[1]
def accept_tls():
    c, _ = srv.accept()
    c.settimeout(0.5)
    t0 = time.monotonic()
    try:
        while True:
            d = c.recv(4096)
            if not d:
                break
            chunks.append((round((time.monotonic()-t0)*1000, 2), len(d), b"secret-site.example.com" in d))
    except socket.timeout:
        pass
    c.close()
t = threading.Thread(target=accept_tls, daemon=True)
t.start()
ctx = ssl.create_default_context()
bio_in, bio_out = ssl.MemoryBIO(), ssl.MemoryBIO()
ssl_obj = ctx.wrap_bio(bio_in, bio_out, server_hostname="secret-site.example.com")
try:
    ssl_obj.do_handshake()
except ssl.SSLWantReadError:
    pass
hello = bio_out.read()
s = socket.create_connection(("127.0.0.1", 1080), timeout=5)
s.sendall(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
s.recv(1024)
s.sendall(hello)
time.sleep(0.35)
s.close()
t.join(timeout=2)
srv.close()
any_full_sni = any(h for _, _, h in chunks)
print(f"[SNI Split] chunks={chunks} full_sni_in_single_chunk={any_full_sni}")
if any_full_sni or len(chunks) < 2:
    failures.append(f"SNI split failed: {chunks}")

# B. IPv6 CONNECT
srv6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
srv6.bind(("::1", 0))
srv6.listen(1)
p6 = srv6.getsockname()[1]
threading.Thread(target=lambda: (lambda c: (c.sendall(b"V6:" + c.recv(1024)), c.close()))(srv6.accept()[0]), daemon=True).start()
s = socket.create_connection(("127.0.0.1", 1080), timeout=5)
s.sendall(f"CONNECT [::1]:{p6} HTTP/1.1\r\nHost: [::1]:{p6}\r\n\r\n".encode())
resp6 = s.recv(1024).splitlines()[0].decode()
s.sendall(b"OK")
echo6 = s.recv(1024).decode()
s.close()
srv6.close()
print(f"[IPv6 CONNECT] status={resp6} echo={echo6}")
if "200" not in resp6 or echo6 != "V6:OK":
    failures.append(f"IPv6 CONNECT failed: {resp6} {echo6}")

# C. Banner-first SOCKS5
srv_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv_s.bind(("127.0.0.1", 0))
srv_s.listen(1)
ps = srv_s.getsockname()[1]
def accept_banner():
    c, _ = srv_s.accept()
    c.sendall(b"220 READY\r\n")
    c.recv(1024)
    c.sendall(b"221 BYE\r\n")
    c.close()
threading.Thread(target=accept_banner, daemon=True).start()
s = socket.create_connection(("127.0.0.1", 1080), timeout=3)
s.settimeout(3.0)
s.sendall(b"\x05\x01\x00")
assert s.recv(2) == b"\x05\x00"
s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", ps))
assert s.recv(10)[:2] == b"\x05\x00"
banner = s.recv(1024).decode().strip()
s.sendall(b"QUIT\r\n")
bye = s.recv(1024).decode().strip()
s.close()
srv_s.close()
print(f"[SOCKS5 Banner] banner={banner!r} bye={bye!r}")
if banner != "220 READY" or bye != "221 BYE":
    failures.append(f"Banner-first SOCKS5 failed: {banner} {bye}")

# C.2 Plain HTTP Header Scrubbing & Keep-Alive Smuggling Protection
captured_http = {}
srv_h = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv_h.bind(("127.0.0.1", 0))
srv_h.listen(1)
ph = srv_h.getsockname()[1]
def accept_http():
    c, _ = srv_h.accept()
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = c.recv(4096)
        if not chunk:
            break
        data += chunk
    captured_http["raw"] = data.decode(errors="replace")
    c.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nOK")
    c.close()
threading.Thread(target=accept_http, daemon=True).start()
s = socket.create_connection(("127.0.0.1", 1080), timeout=3)
s.settimeout(3.0)
s.sendall((
    f"GET http://127.0.0.1:{ph}/test?a=1 HTTP/1.1\r\n"
    f"Host: 127.0.0.1:{ph}\r\n"
    f"Proxy-Connection: keep-alive\r\n"
    f"X-Forwarded-For: 1.2.3.4\r\n"
    f"Via: 1.1 proxy\r\n"
    f"Connection: keep-alive\r\n\r\n"
).encode())
while s.recv(4096):
    pass
smuggle_eof = False
try:
    s.sendall(b"GET http://doubleclick.net/ HTTP/1.1\r\nHost: doubleclick.net\r\n\r\n")
    if s.recv(1024) == b"":
        smuggle_eof = True
except OSError:
    smuggle_eof = True
s.close()
srv_h.close()
raw_h = captured_http.get("raw", "")
first_h = raw_h.splitlines()[0] if raw_h else ""
low_h = raw_h.lower()
http_ok = (
    first_h == "GET /test?a=1 HTTP/1.1"
    and "proxy-connection" not in low_h
    and "x-forwarded-for" not in low_h
    and "via:" not in low_h
    and "connection: close" in low_h
    and smuggle_eof
)
print(f"[HTTP Scrub & Smuggle] first_line={first_h!r} ok={http_ok}")
if not http_ok:
    failures.append(f"HTTP scrub/smuggle check failed: {raw_h!r} smuggle_eof={smuggle_eof}")

# D. Tracker & WebRTC Matrix (15 blocks + 2 allows)
matrix = [
    ("doubleclick.net", 443, True),
    ("www.googletagmanager.com", 443, True),
    ("www.google-analytics.com", 443, True),
    ("pagead2.googlesyndication.com", 443, True),
    ("connect.facebook.net", 443, True),
    ("pixel.facebook.com", 443, True),
    ("ads.tiktok.com", 443, True),
    ("smetrics.globalnews.ca", 443, True),
    ("c.amazon-adsystem.com", 443, True),
    ("api.permutive.com", 443, True),
    ("sb.scorecardresearch.com", 443, True),
    ("metrics.apple.com", 443, True),
    ("vortex.data.microsoft.com", 443, True),
    ("stun.l.google.com", 19302, True),
    ("global.turn.twilio.com", 3478, True),
    ("example.com", 443, False),
    ("globalnews.ca", 443, False),
]
blocked, allowed = 0, 0
for host, port, exp_block in matrix:
    s = socket.create_connection(("127.0.0.1", 1080), timeout=6)
    s.settimeout(6.0)
    s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
    line = s.recv(1024).splitlines()[0].decode()
    s.close()
    if exp_block:
        if "403" in line:
            blocked += 1
        else:
            failures.append(f"Expected 403 for {host}:{port}, got {line}")
    else:
        if "200" in line:
            allowed += 1
        else:
            failures.append(f"Expected 200 for {host}:{port}, got {line}")
print(f"[Filter Matrix] blocked={blocked}/15 allowed={allowed}/2")

if failures:
    print("FAILURES:", failures)
    sys.exit(1)
PY

echo "=== 4. UDP :5300 LOCAL DNS & SINKHOLE ==="
EX_IP=$(dig +short @127.0.0.1 -p 5300 example.com | head -n 1)
DC_IP=$(dig +short @127.0.0.1 -p 5300 doubleclick.net | head -n 1)
echo "[UDP :5300] example.com=$EX_IP doubleclick.net=$DC_IP"
if [[ -z "$EX_IP" || "$DC_IP" != "0.0.0.0" ]]; then
  echo "UDP :5300 DNS check failed!" >&2
  exit 1
fi

echo "=== 5. RESOURCE FOOTPRINT ==="
ps -o pid,rss,%cpu,%mem,comm -p "$APP_PID"

echo "=== 6. GRACEFUL SIGTERM & PROXY CLEANUP ==="
START_MS=$(python3 -c 'import time; print(int(time.time()*1000))')
kill -TERM "$APP_PID"
wait "$APP_PID" || true
END_MS=$(python3 -c 'import time; print(int(time.time()*1000))')
echo "SIGTERM exit elapsed_ms=$((END_MS - START_MS))"
networksetup -getwebproxy "Wi-Fi" | grep -E "Enabled:|Server:|Port:"
echo "=== E2E VERIFICATION PASSED ==="
