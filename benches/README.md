# Benchmarks

How the performance of Wormway is measured, and the scripts that measure it against Nginx, against
mihomo where it is a proxy for encrypted protocols, and against frp and rathole where it makes
tunnels.
The latest results are in [RESULTS.md](RESULTS.md).

## Method

- **Open loop.** Send requests at a fixed rate, whatever the server does, and measure each
  latency from when the request was due. A closed-loop tool, where each connection sends its
  next request only after the last answer, slows down with the server and hides its stalls
  (coordinated omission).
- **Whole latency distributions.** Report p50, p99, p99.9 and the maximum rather than averages.
  Compare runs at the same rate, and look for the highest rate that still meets a latency target
  rather than for the highest throughput.
- **Warm up, then measure.** Discard a short warm-up, measure for 30 seconds, repeat every
  measurement three times and report the median.
- **Separate CPUs.** The load generator and the proxy should not share CPUs. `bench.py` pins the
  proxy to the upper half of the CPUs and the load generator and the upstream to the lower half,
  with `taskset`, and gives the proxy one thread or worker process per CPU it has.
- **Release builds.** `cargo build --release` uses fat LTO and one codegen unit.
- **Record the environment** with every result: hardware, operating system, kernel settings,
  versions and commit. `env.sh` prints them.

## Scripts

| Script | Purpose |
|---|---|
| `bench.py` | Builds Wormway once per allocator and once for profiling, runs the scenarios against Wormway and Nginx, and summarizes the results as Markdown tables. Linux only; the Python standard library only. |
| `env.sh` | Prints the environment of a run. |
| `load/` | `wormway-load`, which loads what oha cannot: listeners for datagrams, proxies for SOCKS5 and HTTP, and through an outbound of Wormway any other proxy. It works as oha does, at a fixed rate and with latencies from when each exchange was due, and `bench.py build` builds it. |
| `load.sh URL RATE [DURATION] [CONNECTIONS]` | Warms up, then sends HTTP requests to `URL` at `RATE` per second with [oha](https://github.com/hatoo/oha), and saves the latency report and the environment in `results/`. For a quick look at one setup. |

`results/` is not committed.

## Scenarios

The upstream is a separate Nginx that answers `ok` on `/` and 1 MiB on `/1m`, kept alive by
both proxies. In scenario 11 the proxies send files themselves, from a directory of the run:
Nginx with `sendfile`, as its default configuration has it. Both proxies leave their access logs off unless a scenario turns them on. Nginx
sets the headers that Wormway tells every upstream about the client with: `X-Real-IP`,
`X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Request-Id`.

| # | Scenario | Load |
|---|---|---|
| 1 | Small responses, HTTP/1.1 keep-alive | rates from 2000 to 40000 per second, 64 connections |
| 2 | HTTP/2 over TLS | the same rates, 16 requests at once on each of 8 connections |
| 3 | A TLS handshake per request | rates from 200 to 5000 per second, no keep-alive |
| 4 | 1 MiB responses | rates from 50 to 800 per second, 16 connections |
| 5 | Memory of 10000 idle WebSocket connections | resident memory before and while they are held |
| 6 | One of two upstream targets stops for 15 seconds | 2000 per second for 40 seconds; Wormway with passive checks and `retry_on_reset`, Nginx with `max_fails`, which retries on the other target by default |
| 7 | Features turned on one by one: request headers, rate limit, API key, JSON and combined access logs, all | 5000 and 10000 per second |
| 8 | A configuration change every second, SIGHUP for both | 5000 per second for 40 seconds, against the same load without changes |
| 9 | Where the CPU time goes, with `perf`: counters per request, then sampled call stacks | 10000 per second as in scenario 1, with one thread or worker and with one per CPU; skipped without `perf` |
| 10 | Memory of 10000 idle keep-alive connections, each after one request | resident memory before and while they are held |
| 11 | Files from a directory: a page of 2 KiB, then 1 MiB | the rates of scenarios 1 and 4 |
| 12 | Connections passed on to the upstream as they are (`stream` of Nginx): requests over kept ones, then a connection for each, then 1 MiB | rates from 5000 to 60000, from 500 to 10000 and from 50 to 1600 per second |
| 13 | Datagrams of 64 bytes passed on, and their answers back: 64 clients that go on, then one for each datagram, as with DNS | rates from 5000 to 100000 and from 1000 to 40000 per second |
| 14 | Wormway alone as a proxy whose clients sign in: setting up tunnels with SOCKS5 and with HTTP, exchanges of 64 bytes and of 1 MiB through kept ones, datagrams with SOCKS5, and plain HTTP requests | rates up to 10000 tunnels, 100000 exchanges and 40000 requests per second |
| 15 | Memory of 10000 idle connections that are passed on | resident memory before and while they are held |
| 16 | Encrypted proxies, Wormway and mihomo: Shadowsocks 2022, Trojan, VLESS, Trojan over WebSocket and Hysteria 2, each with exchanges of 64 bytes, a connection for each exchange, 1 MiB, and datagrams | 20000 exchanges, 500 and 2000 connections, up to 1600 MiB, and 20000 datagrams per second |
| 17 | Memory of 10000 idle connections through the same proxies, but for Hysteria 2, where all of them share one | resident memory before and while they are held |
| 18 | A server behind a tunnel, Wormway, frp and rathole, with each of two carriers: exchanges of 64 bytes, a connection for each exchange, 1 MiB, and datagrams | up to 40000 exchanges, 5000 connections, 800 MiB, and 40000 datagrams per second |
| 19 | Memory of 10000 idle connections through the same tunnels | resident memory of both ends before and while they are held |

A rate ladder stops at the first rate where the proxy falls more than 10% behind, p99 passes
50 ms, or more than 1% of the requests fail.

In scenarios 13, 14 and 16 to 19, `wormway-load` is the server at the other end as well: it sends
datagrams back, and over connections as many bytes as it is asked for. For datagrams, both proxies
ask the system for the same room, 4 MiB, of which it gives as much as `net.core.rmem_max` allows, and
Nginx listens with `reuseport`, without which it does not keep the datagrams of a client together.

Nginx has no part in scenarios 14 and 16 to 19. Scenarios 16 and 17 compare Wormway with
[mihomo](https://github.com/MetaCubeX/mihomo) if `--mihomo` says where that is, a program that many
clients of such proxies run and that can be the server too. Both get the same clients: outbounds of
Wormway in `wormway-load`, which it does not matter to who made the server.

Scenarios 18 and 19 compare tunnels with those of [frp](https://github.com/fatedier/frp) if `--frp`
says in which directory its programs are, and of [rathole](https://github.com/rapiz1/rathole) if
`--rathole` says where that is. The figures are of both ends together, which share the CPUs of the
proxy. Wormway (`wormway agent` at the other end) and frp go over QUIC, then over TLS, rathole over
Noise, then without encryption, as it does by default. A connection through Wormway and frp is a
stream of the one that carries the tunnel; rathole opens one of its own for each.

Then Wormway alone, against its defaults: the system and mimalloc allocators on scenarios 1,
4, 5 and 10; a backlog of 128 on scenario 3; the default pool of idle upstream connections against a
pool of one per thread, both with 256 connections; upstreams over h2c and over HTTP/2 with TLS on
scenario 1; and, with at least two CPUs for the proxy, one thread against several and
`reuseport`. `--scenarios` selects the variants too.

What each run records: oha's latency report, the CPU time and the resident memory of the proxy
(with its worker processes for Nginx), the connections that the kernel dropped from full accept
queues (`/proc/net/netstat`), and the requests per upstream connection (`stub_status` of the
upstream).

Scenario 9 adds what `perf stat` counted (`stat.csv`), with the cycles and instructions in the
kernel apart as well (virtual machines often lack these hardware counters); the functions with
the most samples of their own (`self.txt`); and every sampled call stack in the folded format of
flame graphs, weighted by the CPU time of its samples (`stacks.folded`). Nginx from nginx.org ships
without symbols, so most of its own functions show up as addresses.

perf counts on the build that scenario 1 measures, and samples a build of Wormway with frame
pointers, `target/bench/wormway-frames`: it walks those 1999 times a second, where unwinding
with DWARF, as for Nginx and for a Wormway given with `--wormway`, means copying 64 KiB of every
stack, at 199 samples a second. `sampling.txt` says which it was. A frame without a frame
pointer of its own, such as the functions of the C library that make system calls, hides its
caller; the stack above that is whole.

## On a Debian or Ubuntu server

Install the build tools, cmake included (Pingora builds zlib-ng with it), and Nginx from
nginx.org, for its current stable version (scenarios 12, 13 and 15 need its `stream` module, which
those of the distributions have in a package of its own), then stop the service it starts: `bench.py` starts its
own instances.

```sh
sudo apt install curl gnupg2 ca-certificates lsb-release build-essential cmake git
curl https://nginx.org/keys/nginx_signing.key | gpg --dearmor \
    | sudo tee /usr/share/keyrings/nginx-archive-keyring.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] http://nginx.org/packages/$(. /etc/os-release && echo "$ID") $(lsb_release -cs) nginx" \
    | sudo tee /etc/apt/sources.list.d/nginx.list
sudo apt update && sudo apt install nginx
sudo systemctl disable --now nginx
```

Install oha 1.9 or later, here the binary of its latest release for x86-64 (`oha-linux-arm64`
for ARM), and Rust:

```sh
sudo curl -L -o /usr/local/bin/oha https://github.com/hatoo/oha/releases/latest/download/oha-linux-amd64
sudo chmod +x /usr/local/bin/oha
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

For scenario 9, install `perf`, and let it sample the kernel too and name its functions, until
the next reboot:

```sh
sudo apt install linux-tools-common linux-tools-$(uname -r)
sudo sysctl kernel.perf_event_paranoid=1 kernel.kptr_restrict=0
```

The kernel lowers `kernel.perf_event_max_sample_rate` when taking samples holds it up, as the
stack copies of DWARF unwinding do, and keeps it low until the next reboot; `env.sh` prints it.
`sudo sysctl kernel.perf_event_max_sample_rate=100000` restores the default.

Build Wormway once per allocator, once more with frame pointers for scenario 9, and the load tool,
into `target/bench/`. The release profile links the whole program at once, which needs more than
2 GB of memory: on smaller machines, add a swap file for
the build, and remove it before measuring, so that swapping does not distort the memory figures.
`build` links with `-z separate-code`: perf cannot unwind the stacks of Wormway in the default
layout of rust-lld, the linker of Rust on x86-64 Linux since 1.90.

```sh
sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
python3 benches/bench.py build
sudo swapoff /swapfile && sudo rm /swapfile
```

Then a quick run, to check that everything works, and the full one. The full run takes several
hours, so start it in `tmux` or `screen`, or with `nohup`, to survive a lost SSH session.

```sh
python3 benches/bench.py run --quick
python3 benches/bench.py run
```

`--scenarios 1,3`, `--proxies wormway`, `--no-variants`, `--repeats`, `--duration` and
`--proxy-cpus` narrow a run down; `--help` lists them. `bench.py configs DIR` writes the
configurations that the proxies get, to read them.

To compare the encrypted proxies, download mihomo from its
[releases](https://github.com/MetaCubeX/mihomo/releases), here for x86-64, and say where it is:

```sh
curl -L https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-linux-amd64-compatible-v1.19.35.gz \
    | gunzip > ~/mihomo && chmod +x ~/mihomo
python3 benches/bench.py run --scenarios 16,17 --mihomo ~/mihomo
```

To compare the tunnels, do the same with [frp](https://github.com/fatedier/frp/releases) and
[rathole](https://github.com/rapiz1/rathole/releases):

```sh
curl -L https://github.com/fatedier/frp/releases/download/v0.72.1/frp_0.72.1_linux_amd64.tar.gz | tar xz -C ~
curl -L -o rathole.zip https://github.com/rapiz1/rathole/releases/download/v0.5.0/rathole-x86_64-unknown-linux-gnu.zip
unzip rathole.zip -d ~
python3 benches/bench.py run --scenarios 18,19 --frp ~/frp_0.72.1_linux_amd64 --rathole ~/rathole
```

Each run writes `benches/results/<time>/`: the configurations, the logs, a JSON file per
measurement and `summary.md`. To send a run, pack its directory:

```sh
tar czf <time>.tar.gz -C benches/results <time>
```

`bench.py soak --hours 24 --rate 5000` loads Wormway at a steady rate and records its memory
every minute, to compare the allocators over a long run.

## Caveats

- With the load generator and the upstream on the same machine as the proxy, the figures compare
  the proxies with each other; they do not predict a dedicated server. Where the tools' CPUs are
  saturated before the proxy's, the rate ladder stops early for both proxies alike.
- Scenario 3 measures what oha does: it may resume TLS sessions, which both proxies allow, so
  not every handshake is a full one. Wormway prefers the post-quantum key exchange
  `X25519MLKEM768`, which costs more than the `X25519` of OpenSSL before 3.5 (Debian 12, Ubuntu
  22.04 and 24.04), when the client offers it.
- Wormway keeps a pool of idle upstream connections per listener; Nginx one per worker process.
- In scenario 16 the clients cost about as much as the proxy, for they encrypt as well: with half of
  the CPUs for each, the clients may be what ends a ladder. The CPU time per exchange tells more
  about the proxy than the highest rate then.
- In scenarios 18 and 19 nothing is lost on the way and there is no distance, which is where a
  carrier over TCP looks best: over long lines that lose much, QUIC is the one to choose.
- The clients of scenarios 16 and 17 keep to the settings that both proxies understand, which are
  the defaults of Wormway: no multiplexing but that of Hysteria 2, and no `xtls-rprx-vision`.
- Nginx allocates the connections of each worker up front, about 450 bytes each, so its resident
  memory grows with `worker_connections`: 4096, enough for every scenario but the fifth and the
  tenth, which raise it to what their connections need.
- Nginx closes HTTP/2 connections after `keepalive_requests` too, and oha fails the requests in
  flight then, so the TLS server of Nginx has no such limit, as Wormway has none for HTTP/2.
