# Proxy Traffic Generator

**Generate HTTP(S) traffic through a two‑hop proxy chain** – a rapidly‑scraped proxy from `proxydb.net` (list proxy) chained to a user‑specified second‑hop proxy (the *target proxy*) and finally to a destination URL (default `https://www.google.com`).

---

## Features

- **Automatic proxy scraping** – pulls SOCKS4/5, HTTP and HTTPS proxies from `https://proxydb.net/` for a chosen country (currently hard‑coded to Russia) and caches the result for six hours.
- **Two‑hop chaining** – `me → list‑proxy → target‑proxy → destination` using raw socket hand‑shakes (no high‑level HTTP client).
- **Protocol support** – HTTP CONNECT, SOCKS4, SOCKS5 (with optional username/password).
- **Parallel execution** – run many tunnels concurrently with a configurable worker pool.
- **Configurable jitter, delay, and request count** – avoid burst patterns.
- **Cache persistence** – `proxies_cache.json` prevents re‑scraping on each run.
- **CLI‑driven** – all behaviour controlled via command‑line flags.

---

## Installation (using **uv**)

```bash
# 1. Ensure uv is installed (https://github.com/astral-sh/uv)
#    curl -LsSf https://astral.sh/uv/install.sh | sh

# 2. Clone the repository (if not already present)
git clone <repo‑url>
cd proxy-traffic-gen

# 3. Create an isolated virtual environment and install the project
uv venv .venv               # creates .venv directory
source .venv/bin/activate   # activate it (on Windows use .venv\Scripts\activate)
uv pip install -e .         # install the package in editable mode
```

The above installs the runtime dependencies defined in `pyproject.toml` (`requests`, `beautifulsoup4`, `lxml`).

---

## Quick Start

```bash
# Run a single test using a SOCKS5 target proxy
uv run python main.py \
    --proxy-target socks5://user:pass@1.2.3.4:1080 \
    --target https://www.google.com \
    --count 10   # use ten scraped list proxies
```

The script will:
1. Load the cached proxy list or scrape a fresh one.
2. Randomly shuffle the list (unless `--no-shuffle`).
3. For each selected proxy, open a TCP connection, tunnel through the target proxy, optionally wrap TLS, and send an HTTP GET.
4. Print success/failure per tunnel and a summary.

---

## Full Usage

```
usage: main.py [-h] --proxy-target PROXY_TARGET [--target TARGET]
               [--count COUNT] [--timeout TIMEOUT] [--delay DELAY]
               [--parallel PARALLEL] [--requests REQUESTS]
               [--jitter-min JITTER_MIN] [--jitter-max JITTER_MAX]
               [--shuffle | --no-shuffle] [--refresh] [--list]
               [--interval INTERVAL]

Send HTTP traffic via two‑hop chain: me -> proxy_from_list -> proxy_target -> target

options:
  -h, --help            show this help message and exit
  --proxy-target PROXY_TARGET, -p PROXY_TARGET
                        Second‑hop proxy, e.g. socks5://user:pass@1.2.3.4:1080
  --target TARGET       Target URL (default: https://www.google.com)
  --count COUNT, -n COUNT
                        Number of list proxies to use (default: 20, 0 = all)
  --timeout TIMEOUT, -t TIMEOUT
                        Per‑request timeout seconds (default: 10)
  --delay DELAY, -d DELAY
                        Delay between requests in seconds (default: 0, ignored
                        when --parallel > 1)
  --parallel PARALLEL, -P PARALLEL
                        Number of parallel workers (default: 1)
  --requests REQUESTS, -r REQUESTS
                        Number of sequential HTTP requests per proxy tunnel
                        (default: 1)
  --jitter-min JITTER_MIN
                        Minimum random delay before each HTTP request in seconds
                        (default: 0.2)
  --jitter-max JITTER_MAX
                        Maximum random delay before each HTTP request in seconds
                        (default: 5.0)
  --shuffle             Shuffle proxy list (default: true)
  --no-shuffle          Disable shuffling
  --refresh             Force re‑scrape ignoring cache
  --list                Print proxy list and exit
  --interval INTERVAL, -i INTERVAL
                        Repeat every N minutes (default: 0 = run once);
                        proxy list re‑shuffled each run
```

### Flags explained

- **`--proxy-target`** – required. Supports `http`, `https`, `socks4`, `socks5`. Username/password are optional and only used for SOCKS5 authentication.
- **`--count`** – how many scraped proxies to test. Use `0` to test the entire cache.
- **`--parallel`** – set >1 to run tunnels concurrently; the `--delay` flag is ignored in parallel mode.
- **`--requests`** – send multiple GETs over the same tunnel (useful for keep‑alive testing).
- **`--jitter-min/max`** – random pause between successive requests within a tunnel to mimic human traffic.
- **`--refresh`** – bypass the six‑hour cache and scrape fresh proxies.
- **`--list`** – only prints the cached proxy list and exits.
- **`--interval`** – useful for continuous monitoring; the script repeats the run every *N* minutes.

---

## Cache Details

The scraped proxy list is stored in `proxies_cache.json` alongside the script. Each entry looks like:

```json
{"proto": "socks5", "ip": "1.2.3.4", "port": 1080, "username": null, "password": null}
```

The cache expires after **6 hours**; after that the next execution will automatically re‑scrape unless `--refresh` is supplied.

---

## License

MIT – see the LICENSE file for details.
