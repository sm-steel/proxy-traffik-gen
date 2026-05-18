Use Python as language, uv as tool to install versions/dependenicies
This is project to generate basic http to google.com traffic through socks5/http/https proxies.
List of proxies should be parsed from html: https://proxydb.net/?country=RU (also scan all pages) and saved as cache locally so it doesn't scan each time

## Architecture

Single-file project: `main.py`. Dependencies managed via `pyproject.toml` + uv.

### Traffic flow

```
me -> proxy_from_list -> proxy_target -> target (default: google.com)
```

- **proxy_from_list**: one proxy scraped from proxydb.net (rotated per request)
- **proxy_target**: fixed second-hop proxy supplied via `--proxy-target`
- Both hops are implemented as raw socket protocol handshakes (no `requests` library involved in traffic generation)

### Sections in main.py

**Proxy scraping** (`fetch_page`, `parse_proxies`, `scrape_all_proxies`)
- Paginates `proxydb.net/?country=RU&offset=0,30,60…` until an empty page
- Parses proxies from anchor hrefs in the format `/{ip}/{port}#{proto}`
- Supports http, https, socks4, socks5

**Cache** (`load_cache`, `save_cache`, `get_proxies`)
- Stores proxy list in `proxies_cache.json` with a UTC timestamp
- TTL: 6 hours; expired or missing cache triggers a fresh scrape
- `--refresh` flag forces re-scrape regardless of TTL

**Low-level proxy protocol helpers**
- `_http_connect(sock, host, port)` — sends HTTP CONNECT, reads 200 response
- `_socks4_connect(sock, host, port)` — SOCKS4 handshake over existing socket
- `_socks5_connect(sock, host, port, username, password)` — SOCKS5 handshake; offers both no-auth (0x00) and username/password (0x02, RFC 1929); credentials optional
- `_proxy_connect(sock, proxy, host, port)` — dispatches to the above based on `proxy["proto"]`

**Two-hop chained request** (`chained_request`)
- Opens a raw TCP socket to proxy1
- Calls `_proxy_connect` twice: proxy1→proxy2, then proxy2→target
- Wraps TLS via `ssl.create_default_context()` for https targets
- Sends a minimal HTTP/1.1 GET and reads back the status line
- Returns `(status_code, status_line)`

**Traffic generation** (`try_proxy`, `run`)
- `try_proxy`: calls `chained_request`, prints result, returns bool
- `run`: selects subset of proxies, runs them sequentially or in parallel
  - Sequential (`--parallel 1`): respects `--delay` between requests
  - Parallel (`--parallel N`): uses `ThreadPoolExecutor` + `as_completed`; `--delay` is ignored

**CLI** (`parse_proxy_arg`, `main`)
- `--proxy-target / -p` (required): `proto://[user:pass@]ip:port`
- `--target`: destination URL (default: `https://www.google.com`)
- `--count / -n`: how many list proxies to use (0 = all, default 20)
- `--timeout / -t`: per-request socket timeout in seconds (default 10)
- `--delay / -d`: seconds between requests in sequential mode
- `--parallel / -P`: number of worker threads (default 1)
- `--shuffle / --no-shuffle`: randomise proxy order (default: on)
- `--refresh`: force re-scrape cache
- `--list`: print proxy list and exit

### Proxy dict schema

```python
{"proto": "socks5", "ip": "1.2.3.4", "port": 1080, "username": None, "password": None}
```
`username`/`password` are only populated for `--proxy-target`; scraped proxies never carry credentials.