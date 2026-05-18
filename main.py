#!/usr/bin/env python3
"""Generate HTTP traffic through a two-hop proxy chain: me -> proxy_list -> proxy_target -> target."""

import json
import time
import argparse
import random
import socket
import ssl
import struct
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from datetime import datetime, timedelta
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup

CACHE_FILE = Path("proxies_cache.json")
CACHE_TTL_HOURS = 6
BASE_URL = "https://proxydb.net/"
DEFAULT_TARGET = "https://www.google.com"
REQUEST_TIMEOUT = 10
HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0"
}


# ---------------------------------------------------------------------------
# Proxy scraping
# ---------------------------------------------------------------------------

def fetch_page(session: requests.Session, offset: int) -> str:
    params = {"country": "RU", "offset": offset}
    time.sleep(random.uniform(1, 2))
    resp = session.get(BASE_URL, params=params, headers=HEADERS, timeout=15)
    resp.raise_for_status()
    return resp.text


def parse_proxies(html: str) -> list[dict]:
    """Parse proxies from hrefs like /37.18.73.60/5566#socks5."""
    soup = BeautifulSoup(html, "lxml")
    proxies = []
    for a in soup.find_all("a", href=True):
        href = a["href"]  # e.g. /37.18.73.60/5566#socks5
        if "#" not in href:
            continue
        path, proto = href.rsplit("#", 1)
        parts = path.strip("/").split("/")
        if len(parts) != 2:
            continue
        ip, port_str = parts
        if not port_str.isdigit():
            continue
        proxies.append({"ip": ip, "port": int(port_str), "proto": proto.lower()})
    return proxies


def scrape_all_proxies() -> list[dict]:
    session = requests.Session()
    all_proxies: list[dict] = []
    offset = 0
    print("Scraping proxies from proxydb.net …")
    while True:
        print(f"  offset={offset} …", end=" ", flush=True)
        try:
            html = fetch_page(session, offset)
        except requests.RequestException as exc:
            print(f"error: {exc}")
            break
        page_proxies = parse_proxies(html)
        print(f"{len(page_proxies)} found")
        if not page_proxies:
            break
        all_proxies.extend(page_proxies)
        offset += 30
        time.sleep(1)  # be polite
    print(f"Total proxies scraped: {len(all_proxies)}")
    return all_proxies


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------

def load_cache() -> list[dict] | None:
    if not CACHE_FILE.exists():
        return None
    data = json.loads(CACHE_FILE.read_text())
    saved_at = datetime.fromisoformat(data["saved_at"])
    if datetime.utcnow() - saved_at > timedelta(hours=CACHE_TTL_HOURS):
        print(f"Cache expired (>{CACHE_TTL_HOURS}h old), re-scraping.")
        return None
    print(f"Loaded {len(data['proxies'])} proxies from cache ({CACHE_FILE}).")
    return data["proxies"]


def save_cache(proxies: list[dict]) -> None:
    CACHE_FILE.write_text(json.dumps({
        "saved_at": datetime.utcnow().isoformat(),
        "proxies": proxies,
    }, indent=2))
    print(f"Saved {len(proxies)} proxies to {CACHE_FILE}.")


def get_proxies(force_refresh: bool = False) -> list[dict]:
    if not force_refresh:
        cached = load_cache()
        if cached is not None:
            return cached
    proxies = scrape_all_proxies()
    if proxies:
        save_cache(proxies)
    return proxies


# ---------------------------------------------------------------------------
# Low-level proxy protocol helpers
# ---------------------------------------------------------------------------

def _http_connect(sock: socket.socket, host: str, port: int) -> None:
    """Send HTTP CONNECT through sock, tunnel to host:port."""
    req = (
        f"CONNECT {host}:{port} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Proxy-Connection: keep-alive\r\n\r\n"
    )
    sock.sendall(req.encode())
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("Connection closed waiting for CONNECT response")
        data += chunk
    status_line = data.split(b"\r\n")[0]
    if b" 200 " not in status_line:
        raise ConnectionError(f"HTTP CONNECT failed: {status_line.decode(errors='replace')}")


def _socks4_connect(sock: socket.socket, host: str, port: int) -> None:
    """Do SOCKS4 handshake over sock to connect to host:port."""
    ip = socket.gethostbyname(host)
    req = b"\x04\x01" + struct.pack(">H", port) + socket.inet_aton(ip) + b"\x00"
    sock.sendall(req)
    resp = sock.recv(8)
    if len(resp) < 8 or resp[1] != 0x5A:
        raise ConnectionError(f"SOCKS4 connect failed (code {resp[1] if len(resp) > 1 else '?'})")


def _socks5_connect(
    sock: socket.socket, host: str, port: int,
    username: str | None = None, password: str | None = None,
) -> None:
    """Do SOCKS5 handshake over sock to connect to host:port."""
    # Auth negotiation: offer no-auth (0x00) and username/password (0x02)
    use_auth = bool(username and password)
    sock.sendall(b"\x05\x02\x00\x02" if use_auth else b"\x05\x01\x00")
    resp = sock.recv(2)
    if len(resp) < 2 or resp[0] != 0x05 or resp[1] == 0xFF:
        raise ConnectionError(f"SOCKS5 auth negotiation failed: {resp!r}")

    if resp[1] == 0x02:  # server chose username/password
        user_b = (username or "").encode()
        pass_b = (password or "").encode()
        auth_req = bytes([0x01, len(user_b)]) + user_b + bytes([len(pass_b)]) + pass_b
        sock.sendall(auth_req)
        auth_resp = sock.recv(2)
        if len(auth_resp) < 2 or auth_resp[1] != 0x00:
            raise ConnectionError(f"SOCKS5 authentication failed: {auth_resp!r}")

    # Connect request using domain name
    host_b = host.encode()
    req = (
        b"\x05\x01\x00\x03"
        + bytes([len(host_b)])
        + host_b
        + struct.pack(">H", port)
    )
    sock.sendall(req)

    # Response
    header = sock.recv(4)
    if len(header) < 4 or header[0] != 0x05:
        raise ConnectionError(f"SOCKS5 bad response: {header!r}")
    if header[1] != 0x00:
        codes = {1: "general failure", 2: "not allowed", 3: "net unreachable",
                 4: "host unreachable", 5: "connection refused", 6: "TTL expired"}
        raise ConnectionError(f"SOCKS5 error: {codes.get(header[1], f'code {header[1]}')}")

    # Drain bound address
    atyp = header[3]
    if atyp == 0x01:
        sock.recv(6)   # 4 IPv4 + 2 port
    elif atyp == 0x03:
        alen = sock.recv(1)[0]
        sock.recv(alen + 2)
    elif atyp == 0x04:
        sock.recv(18)  # 16 IPv6 + 2 port


def _proxy_connect(sock: socket.socket, proxy: dict, dest_host: str, dest_port: int) -> None:
    """Tunnel sock through proxy to dest_host:dest_port using proxy's protocol."""
    proto = proxy["proto"]
    if proto == "socks5":
        _socks5_connect(sock, dest_host, dest_port, proxy.get("username"), proxy.get("password"))
    elif proto == "socks4":
        _socks4_connect(sock, dest_host, dest_port)
    elif proto in ("http", "https"):
        _http_connect(sock, dest_host, dest_port)
    else:
        raise ValueError(f"Unsupported proxy protocol: {proto}")


# ---------------------------------------------------------------------------
# Two-hop chained request
# ---------------------------------------------------------------------------

def _read_http_response(sock: socket.socket) -> tuple[int, str]:
    """Read one full HTTP response from sock; return (status_code, status_line)."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk

    header_part, _, body_start = buf.partition(b"\r\n\r\n")
    status_line = header_part.split(b"\r\n")[0].decode(errors="replace")
    parts = status_line.split(" ", 2)
    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0

    headers_lower = header_part.lower()
    if b"transfer-encoding: chunked" in headers_lower:
        buf = body_start
        while True:
            while b"\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    return code, status_line
                buf += chunk
            line, _, buf = buf.partition(b"\r\n")
            chunk_size = int(line.split(b";")[0].strip(), 16)
            if chunk_size == 0:
                break
            while len(buf) < chunk_size + 2:
                chunk = sock.recv(4096)
                if not chunk:
                    return code, status_line
                buf += chunk
            buf = buf[chunk_size + 2:]
    else:
        import re
        m = re.search(rb"content-length:\s*(\d+)", headers_lower)
        if m:
            content_length = int(m.group(1))
            body = body_start
            while len(body) < content_length:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                body += chunk

    return code, status_line


def chained_request(
    proxy1: dict,
    proxy2: dict,
    target_url: str,
    timeout: int,
    requests_count: int = 1,
    jitter_min: float = 0.2,
    jitter_max: float = 5.0,
) -> tuple[int, str]:
    """
    Send GET target_url via: me -> proxy1 -> proxy2 -> target.
    Sends requests_count sequential HTTP requests on the same tunnel connection.
    Returns (status_code, status_line) of the last request. status_code=0 on error.
    """
    parsed = urlparse(target_url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    use_tls = parsed.scheme == "https"
    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    # Hop 1: connect to proxy1, ask it to tunnel to proxy2
    sock.connect((proxy1["ip"], proxy1["port"]))
    _proxy_connect(sock, proxy1, proxy2["ip"], proxy2["port"])

    # Hop 2: through proxy2, connect to target host
    _proxy_connect(sock, proxy2, host, port)

    # Wrap TLS if needed
    if use_tls:
        ctx = ssl.create_default_context()
        sock = ctx.wrap_socket(sock, server_hostname=host)

    code, status_line = 0, ""
    for i in range(requests_count):
        time.sleep(random.uniform(jitter_min, jitter_max))
        connection = "keep-alive" if i < requests_count - 1 else "close"
        sock.sendall(
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: {HEADERS['User-Agent']}\r\n"
            f"Connection: {connection}\r\n"
            f"\r\n".encode()
        )
        code, status_line = _read_http_response(sock)

    sock.close()
    return code, status_line


# ---------------------------------------------------------------------------
# Traffic generation
# ---------------------------------------------------------------------------

def try_proxy(proxy1: dict, proxy2: dict, target_url: str, timeout: int, requests_count: int = 1, jitter_min: float = 0.2, jitter_max: float = 5.0) -> bool:
    try:
        code, status = chained_request(proxy1, proxy2, target_url, timeout, requests_count, jitter_min, jitter_max)
        ok = 0 < code < 400
    except Exception as exc:
        ok = False
        status = f"{type(exc).__name__}: {str(exc)[:60]}"
        code = 0

    label = "OK " if ok else "FAIL"
    print(f"  [{label}] {proxy1['proto']:6s} {proxy1['ip']}:{proxy1['port']:<5d}  {status}")
    return ok


def run(
    proxies: list[dict],
    proxy2: dict,
    target_url: str,
    count: int,
    timeout: int,
    shuffle: bool,
    delay: float,
    parallel: int,
    requests_count: int = 1,
    jitter_min: float = 0.2,
    jitter_max: float = 5.0,
) -> None:
    if shuffle:
        random.shuffle(proxies)
    subset = proxies[:count]
    print(
        f"\nChain: me -> [list proxy] -> {proxy2['proto']}://{proxy2['ip']}:{proxy2['port']}"
        f" -> {target_url}\n"
        f"Using {len(subset)} list proxies, {parallel} worker(s), {requests_count} request(s) per proxy …\n"
    )
    successes = 0

    if parallel == 1:
        for proxy in subset:
            if try_proxy(proxy, proxy2, target_url, timeout, requests_count, jitter_min, jitter_max):
                successes += 1
            if delay > 0:
                time.sleep(delay)
    else:
        with ThreadPoolExecutor(max_workers=parallel) as executor:
            futures = {
                executor.submit(try_proxy, proxy, proxy2, target_url, timeout, requests_count, jitter_min, jitter_max): proxy
                for proxy in subset
            }
            for future in as_completed(futures):
                if future.result():
                    successes += 1

    print(f"\nDone. {successes}/{len(subset)} succeeded.")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_proxy_arg(value: str) -> dict:
    """Parse proto://[user:pass@]ip:port into dict."""
    parsed = urlparse(value)
    if not parsed.scheme or not parsed.hostname or not parsed.port:
        raise argparse.ArgumentTypeError(
            f"Invalid proxy format '{value}'. Use proto://ip:port  (e.g. socks5://user:pass@1.2.3.4:1080)"
        )
    return {
        "proto": parsed.scheme.lower(),
        "ip": parsed.hostname,
        "port": parsed.port,
        "username": parsed.username or None,
        "password": parsed.password or None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Send HTTP traffic via two-hop chain: "
            "me -> proxy_from_list -> proxy_target -> target"
        )
    )
    parser.add_argument(
        "--proxy-target", "-p", required=True, type=parse_proxy_arg,
        metavar="PROTO://IP:PORT",
        help="Second-hop proxy, e.g. socks5://1.2.3.4:1080"
    )
    parser.add_argument(
        "--target", default=DEFAULT_TARGET,
        help=f"Target URL (default: {DEFAULT_TARGET})"
    )
    parser.add_argument(
        "--count", "-n", type=int, default=20,
        help="Number of list proxies to use (default: 20, 0 = all)"
    )
    parser.add_argument(
        "--timeout", "-t", type=int, default=REQUEST_TIMEOUT,
        help=f"Per-request timeout seconds (default: {REQUEST_TIMEOUT})"
    )
    parser.add_argument(
        "--delay", "-d", type=float, default=0.0,
        help="Delay between requests in seconds (default: 0, ignored when --parallel > 1)"
    )
    parser.add_argument(
        "--parallel", "-P", type=int, default=1,
        help="Number of parallel workers (default: 1)"
    )
    parser.add_argument(
        "--requests", "-r", type=int, default=1,
        help="Number of sequential HTTP requests per proxy tunnel (default: 1)"
    )
    parser.add_argument(
        "--jitter-min", type=float, default=0.2, metavar="SECONDS",
        help="Minimum random delay before each HTTP request in seconds (default: 0.2)"
    )
    parser.add_argument(
        "--jitter-max", type=float, default=5.0, metavar="SECONDS",
        help="Maximum random delay before each HTTP request in seconds (default: 5.0)"
    )
    parser.add_argument(
        "--shuffle", action="store_true", default=True,
        help="Shuffle proxy list (default: true)"
    )
    parser.add_argument(
        "--no-shuffle", dest="shuffle", action="store_false",
        help="Disable shuffling"
    )
    parser.add_argument(
        "--refresh", action="store_true",
        help="Force re-scrape ignoring cache"
    )
    parser.add_argument(
        "--list", action="store_true",
        help="Print proxy list and exit"
    )
    parser.add_argument(
        "--interval", "-i", type=float, default=0.0, metavar="MINUTES",
        help="Repeat every N minutes (default: 0 = run once); proxy list re-shuffled each run"
    )
    args = parser.parse_args()

    proxies = get_proxies(force_refresh=args.refresh)
    if not proxies:
        print("No proxies available. Exiting.")
        return

    if args.list:
        for p in proxies:
            print(f"{p['proto']:6s}  {p['ip']}:{p['port']}")
        print(f"\nTotal: {len(proxies)}")
        return

    count = len(proxies) if args.count == 0 else args.count
    iteration = 0
    while True:
        iteration += 1
        if args.interval > 0:
            print(f"\n=== Run #{iteration} ===")
        try:
            proxies = get_proxies()  # honours cache TTL; re-shuffled inside run()
            if not proxies:
                print("No proxies available, skipping this run.")
            else:
                run(
                    proxies,
                    proxy2=args.proxy_target,
                    target_url=args.target,
                    count=count,
                    timeout=args.timeout,
                    shuffle=args.shuffle,
                    delay=args.delay,
                    parallel=args.parallel,
                    requests_count=args.requests,
                    jitter_min=args.jitter_min,
                    jitter_max=args.jitter_max,
                )
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            print(f"[ERROR] Run #{iteration} failed: {type(exc).__name__}: {exc}")

        if args.interval <= 0:
            break
        sleep_secs = args.interval * 60
        print(f"\nNext run in {args.interval:g} minute(s). Ctrl-C to stop.")
        try:
            time.sleep(sleep_secs)
        except KeyboardInterrupt:
            print("\nStopped.")
            break


if __name__ == "__main__":
    main()
