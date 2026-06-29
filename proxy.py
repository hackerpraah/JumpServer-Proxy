#!/usr/bin/env python3
"""
Stable forward HTTP/HTTPS proxy that supports typical website traffic end‑to‑end:
- HTTP/1.1 (chunked, large uploads/downloads, range requests, static files)
- HTTPS tunneling via CONNECT (HTTP/2, WSS handled transparently through TLS tunnel)
- WebSockets (ws:// via Upgrade 101; wss:// via CONNECT)
- Robust header intake (reads until CRLFCRLF with timeout)
- Non‑blocking, selector‑driven, back‑pressure friendly piping both directions
- Graceful shutdown on Ctrl‑C/SIGTERM
- Timeouts (connect/read/idle); TCP_NODELAY & keepalive
- ACLs (CIDR allow/deny), connection caps, health endpoint bound to same IP
- Auto‑select bind IP when --bind=auto (menu if TTY)
- If user leaves --port at the default 8080 and it's busy, auto‑searches ports 8000..9000 (increment +1) and binds to the first free one

Notes
-----
* For ws:// (cleartext WebSocket): we forward the HTTP Upgrade request to upstream then immediately pipe both ways; server's 101 + frames flow through the Pipe.
* For wss:// (TLS WebSocket) and HTTP/2 over TLS: handled inside the CONNECT tunnel transparently.
"""

import argparse
import ipaddress
import selectors
import signal
import socket
import sys
import threading
import time
from contextlib import closing, suppress

STOP = False
ACTIVE = set()
SEL_TIMEOUT = 0.5
CONN_ID = 0
CONN_ID_LOCK = threading.Lock()
MAX_HEADER_BYTES = 128 * 1024   # 128 KiB cap for request headers
HEADER_READ_TIMEOUT = 5.0       # seconds to assemble request line+headers


def next_conn_id():
    global CONN_ID
    with CONN_ID_LOCK:
        CONN_ID += 1
        return CONN_ID


def set_sock_opts(s):
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    with suppress(Exception): s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    with suppress(Exception): s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.setblocking(False)


# --------------------------- ACL helpers ---------------------------------

def compile_cidrs(cidrs):
    nets = []
    for c in cidrs or []:
        try:
            nets.append(ipaddress.ip_network(c, strict=False))
        except Exception:
            raise argparse.ArgumentTypeError(f"Invalid CIDR: {c}")
    return nets


def allowed(client_ip, allow_nets, deny_nets):
    ip = ipaddress.ip_address(client_ip)
    if deny_nets and any(ip in n for n in deny_nets):
        return False
    if allow_nets:
        return any(ip in n for n in allow_nets)
    return True


# --------------------------- logging -------------------------------------

def log(s, verbose=True):
    if verbose:
        print(s, flush=True)


def access_log(cid, peer, line, up_bytes, down_bytes, started, verbose=True):
    dur = time.time() - started
    log(f"[{cid}] {peer} {line} | up={up_bytes}B down={down_bytes}B dur={dur:.3f}s", verbose)


# --------------------------- I/O piping ----------------------------------
class Pipe:
    def __init__(self, a, b, idle_timeout):
        self.a, self.b = a, b
        self.idle_timeout = idle_timeout
        self.sel = selectors.DefaultSelector()
        self.sel.register(a, selectors.EVENT_READ, data=("a", b))
        self.sel.register(b, selectors.EVENT_READ, data=("b", a))
        self.last_io = time.time()
        self.bytes_ab = 0
        self.bytes_ba = 0

    def run(self):
        try:
            while True:
                now = time.time()
                if now - self.last_io > self.idle_timeout:
                    return
                events = self.sel.select(timeout=SEL_TIMEOUT)
                if not events:
                    continue
                for key, _ in events:
                    src_name, dst = key.data
                    src = key.fileobj
                    try:
                        chunk = src.recv(131072)  # 128 KiB batches
                    except (BlockingIOError, InterruptedError):
                        continue
                    if not chunk:
                        return
                    try:
                        dst.sendall(chunk)
                    except (BlockingIOError, InterruptedError):
                        time.sleep(0.001)
                        continue
                    self.last_io = now
                    if src_name == "a": self.bytes_ab += len(chunk)
                    else: self.bytes_ba += len(chunk)
        finally:
            self.close()

    def close(self):
        with suppress(Exception): self.sel.unregister(self.a)
        with suppress(Exception): self.sel.unregister(self.b)
        with suppress(Exception): self.a.shutdown(socket.SHUT_RD)
        with suppress(Exception): self.b.shutdown(socket.SHUT_RD)
        with suppress(Exception): self.a.close()
        with suppress(Exception): self.b.close()


# --------------------------- HTTP helpers --------------------------------

def read_headers_nonblocking(sock, timeout=HEADER_READ_TIMEOUT, cap=MAX_HEADER_BYTES):
    """Read request line + headers until CRLFCRLF without blocking the thread forever."""
    buf = bytearray()
    end = time.time() + timeout
    while time.time() < end and len(buf) < cap:
        try:
            chunk = sock.recv(65536)
        except (BlockingIOError, InterruptedError):
            time.sleep(0.005)
            continue
        if not chunk:
            break
        buf += chunk
        if b"\r\n\r\n" in buf:
            break
    return bytes(buf)


def parse_request_line_and_method(first_bytes):
    try:
        line = first_bytes.split(b"\r\n", 1)[0]
        parts = line.split()
        method = parts[0].upper() if len(parts) > 0 else b""
        return method, line
    except Exception:
        return b"", b""


def parse_host_port_from_headers(req_bytes):
    try:
        headers = req_bytes.split(b"\r\n\r\n", 1)[0].split(b"\r\n")
        host = None
        port = 80
        for h in headers[1:]:
            hl = h.lower()
            if hl.startswith(b"host:"):
                v = h.split(b":", 1)[1].strip().decode()
                if ":" in v:
                    host, p = v.rsplit(":", 1)
                    port = int(p)
                else:
                    host = v
                break
        return host, port
    except Exception:
        return None, None


def is_upgrade_request(req_bytes):
    hb = req_bytes.lower()
    return b"upgrade:" in hb and b"connection:" in hb


# --------------------------- client session ------------------------------

def handle_client(conn, addr, args):
    cid = next_conn_id()
    peer = f"{addr[0]}:{addr[1]}"
    started = time.time()
    ACTIVE.add(threading.current_thread())
    try:
        set_sock_opts(conn)
        conn.settimeout(args.read_timeout)

        # Hard route: raw TCP pipe to fixed upstream
        if args.route_ip and args.route_port:
            with closing(socket.create_connection((args.route_ip, args.route_port), timeout=args.connect_timeout)) as upstream:
                set_sock_opts(upstream)
                p = Pipe(conn, upstream, args.idle_timeout)
                p.run()
                access_log(cid, peer, f"ROUTE {args.route_ip}:{args.route_port}", p.bytes_ab, p.bytes_ba, started, not args.quiet)
                return

        # Read full headers (up to cap/timeout) to decide on CONNECT vs HTTP
        first = read_headers_nonblocking(conn)
        if not first:
            return

        method, reqline = parse_request_line_and_method(first)

        if method == b"CONNECT":
            # Authority-form: host:port
            try:
                target = reqline.split()[1].decode()
                host, port = (target.split(":", 1) + ["443"])[:2]
                port = int(port)
            except Exception:
                return
            log(f"[{cid}] CONNECT {host}:{port}", not args.quiet)
            with closing(socket.create_connection((host, port), timeout=args.connect_timeout)) as upstream:
                set_sock_opts(upstream)
                with suppress(Exception): conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                Pipe(conn, upstream, args.idle_timeout).run()
                # Bytes accounted inside Pipe
                return

        # Plain HTTP (absolute/relative). Send headers we read, then pipe bodies & responses.
        host, port = parse_host_port_from_headers(first)
        if not host:
            return
        meth = method.decode(errors='ignore')
        log(f"[{cid}] {meth} http://{host}:{port}", not args.quiet)
        with closing(socket.create_connection((host, port), timeout=args.connect_timeout)) as upstream:
            set_sock_opts(upstream)
            with suppress(Exception): upstream.sendall(first)
            # If this is an Upgrade (e.g., WebSocket h2c), immediately switch to raw piping.
            # For normal HTTP, this also streams request body + response bidirectionally.
            p = Pipe(conn, upstream, args.idle_timeout)
            p.run()
            access_log(cid, peer, f"{meth} {host}:{port}", p.bytes_ab, p.bytes_ba, started, not args.quiet)

    except Exception as e:
        log(f"[{cid}] ERROR {peer} - {e}", not args.quiet)
    finally:
        with suppress(Exception): conn.close()
        ACTIVE.discard(threading.current_thread())


# --------------------------- health server -------------------------------

def health_server(bind_ip, port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    set_sock_opts(srv)
    srv.bind((bind_ip, port))
    srv.listen(16)
    log(f"[health] listening on {bind_ip}:{port}")
    while not STOP:
        with suppress(TimeoutError, BlockingIOError):
            srv.settimeout(0.5)
            c, a = srv.accept()
            with c:
                req = b""
                with suppress(Exception): req = c.recv(1024)
                if req.startswith(b"GET /healthz"):
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                else:
                    c.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nNot Found")
    with suppress(Exception): srv.close()


# --------------------------- IP discovery --------------------------------

def _uniq(seq):
    seen, out = set(), []
    for x in seq:
        if x not in seen:
            out.append(x); seen.add(x)
    return out


def discover_ips(include_ipv6=False):
    ips_v4, ips_v6 = [], []
    for probe in [("8.8.8.8", 80), ("1.1.1.1", 80)]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(probe)
            ip = s.getsockname()[0]
            if ip and ip != "0.0.0.0": ips_v4.append(ip)
        except Exception:
            pass
        finally:
            with suppress(Exception): s.close()
    try:
        name = socket.gethostname()
        with suppress(Exception): ips_v4 += [i[4][0] for i in socket.getaddrinfo(name, None, family=socket.AF_INET)]
        if include_ipv6:
            with suppress(Exception): ips_v6 += [i[4][0] for i in socket.getaddrinfo(name, None, family=socket.AF_INET6)]
    except Exception:
        pass
    with suppress(Exception):
        _n, _a, addrs = socket.gethostbyname_ex(socket.gethostname())
        ips_v4 += addrs
    def is_loopback(ip):
        try: return ipaddress.ip_address(ip).is_loopback
        except Exception: return False
    ips_v4 = _uniq([ip for ip in ips_v4 if ip and not is_loopback(ip)])
    ips_v6 = _uniq([ip for ip in ips_v6 if ip and not is_loopback(ip)])
    choices = ["0.0.0.0"] + ips_v4
    if include_ipv6: choices = ["::"] + choices + ips_v6
    return _uniq(choices)


def choose_bind_ip(bind_arg, include_ipv6=False, quiet=False):
    if bind_arg and bind_arg.lower() != "auto":
        return bind_arg
    candidates = discover_ips(include_ipv6=include_ipv6)
    if not candidates:
        return "0.0.0.0"
    if not sys.stdin.isatty():
        for ip in candidates:
            if ip not in ("0.0.0.0", "::") and ":" not in ip:
                if not quiet: print(f"[auto] Selected bind IP: {ip}", flush=True)
                return ip
        if not quiet: print("[auto] Selected bind IP: 0.0.0.0", flush=True)
        return "0.0.0.0"
    print("Select bind IP:", flush=True)
    for idx, ip in enumerate(candidates):
        label = " (all IPv6)" if ip == "::" else (" (all IPv4)" if ip == "0.0.0.0" else "")
        print(f"  [{idx}] {ip}{label}")
    while True:
        sel = input(f"Enter choice [0-{len(candidates)-1}]: ").strip()
        if sel.isdigit():
            i = int(sel)
            if 0 <= i < len(candidates):
                chosen = candidates[i]
                print(f"[auto] Selected bind IP: {chosen}", flush=True)
                return chosen
        print("Invalid choice. Try again.", flush=True)



# --------------------------- main ----------------------------------------

def main():
    ap = argparse.ArgumentParser(description="Stable HTTP/HTTPS proxy with graceful shutdown & timeouts")
    ap.add_argument("--bind", default="auto", help="Bind IP (default: auto)")
    ap.add_argument("--ipv6", action="store_true", help="Include IPv6 addresses in selection")
    ap.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    ap.add_argument("--route-ip", default=None, help="Forward all traffic to this IP (optional)")
    ap.add_argument("--route-port", type=int, default=None, help="Forward all traffic to this port (optional)")
    ap.add_argument("--connect-timeout", type=float, default=7.0, help="Dial timeout seconds")
    ap.add_argument("--read-timeout", type=float, default=30.0, help="Read inactivity timeout seconds")
    ap.add_argument("--idle-timeout", type=float, default=120.0, help="Idle (no traffic) timeout seconds")
    ap.add_argument("--max-conns", type=int, default=1024, help="Max simultaneous connections")
    ap.add_argument("--allow", nargs="*", default=[], help="CIDR allowlist for client IPs")
    ap.add_argument("--deny", nargs="*", default=[], help="CIDR denylist for client IPs")
    ap.add_argument("--health-port", type=int, help="If set, exposes http://<bind-ip>:<health-port>/healthz")
    ap.add_argument("--quiet", action="store_true", help="Reduce logs")
    args = ap.parse_args()

    args.bind = choose_bind_ip(args.bind, include_ipv6=args.ipv6, quiet=args.quiet)
    allow_nets = compile_cidrs(args.allow)
    deny_nets = compile_cidrs(args.deny)

    def on_stop(signum, frame):
        global STOP
        STOP = True

    signal.signal(signal.SIGINT, on_stop)
    signal.signal(signal.SIGTERM, on_stop)

    if args.health_port:
        threading.Thread(target=health_server, args=(args.bind, args.health_port), daemon=True).start()

    # Server socket family based on chosen bind
    srv = socket.socket(socket.AF_INET6 if ":" in args.bind else socket.AF_INET, socket.SOCK_STREAM)
    set_sock_opts(srv)

    # If user left --port at default 8080, search 8000..9000 for a free port (increment +1)
    if args.port == 8080:
        bound = False
        for port in range(8000, 9001):
            try:
                srv.bind((args.bind, port))
                args.port = port
                bound = True
                if port != 8080:
                    log(f"[auto] Port 8080 busy or undesired; selected {port}", not args.quiet)
                break
            except OSError:
                continue
        if not bound:
            sys.exit("[!] No free port found in 8000–9000 range")
    else:
        # User explicitly asked for a port → respect it (fail fast if busy)
        srv.bind((args.bind, args.port))

    srv.listen(256)
    log(f"[+] Listening on {args.bind}:{args.port}", not args.quiet)

    try:
        while not STOP:
            try:
                srv.settimeout(0.5)
                conn, addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                if STOP:
                    break
                raise

            if len(ACTIVE) >= args.max_conns:
                with suppress(Exception): conn.close(); continue
            if not allowed(addr[0], allow_nets, deny_nets):
                with suppress(Exception): conn.close(); continue

            threading.Thread(target=handle_client, args=(conn, addr, args), daemon=True).start()

    finally:
        with suppress(Exception): srv.close()
        deadline = time.time() + 5.0
        while ACTIVE and time.time() < deadline:
            time.sleep(0.05)


if __name__ == "__main__":
    main()
