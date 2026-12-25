# Results

Wormway against Nginx on one server: scenarios 1 to 10 on 2026-12-07 at commit `6d8e1c3`, and
scenarios 11 to 15 on 2026-12-24 at commit `427c99f`. The method, the scenarios and the caveats are
in [README.md](README.md); the raw results are not committed. The load generator and the upstream
run on the same machine as the proxy, so the figures compare the two proxies with each other; they
do not predict a dedicated server.

## Environment

- A cloud server with 4 vCPUs (Intel Xeon Platinum 8575C: two physical cores, two hyperthreads
  each), 7.1 GiB of memory, Ubuntu 22.04 with Linux 5.15.
- The proxy runs on CPUs 2 and 3, the two hyperthreads of one core; oha and the upstream, a
  separate Nginx, on CPUs 0 and 1.
- Wormway: the release build with jemalloc, 2 threads, Rust 1.99.1. Nginx 1.30.6 from nginx.org
  with OpenSSL 3.0.2, 2 worker processes. oha 1.16.0.
- Each measurement: 5 seconds of warm-up, then 30 seconds, three times; the tables give the
  median. Scenarios 6 and 8 run once for 40 seconds.
- CPU is the user and system time of the proxy and its worker processes, per request.

## Summary

| | Wormway | Nginx | Wormway / Nginx |
|---|---|---|---|
| Small requests over HTTP/1.1 (1), CPU per request at 10000/s | 33.5 µs | 18.6 µs | 1.8 |
| The same over HTTP/2 with TLS (2) | 37.8 µs | 18.0 µs | 2.1 |
| A TLS handshake per request (3), CPU per request at 1000/s | 226 µs | 326 µs | 0.69 |
| 1 MiB responses (4), CPU per response at 400/s | 523 µs | 682 µs | 0.77 |
| Memory of an idle WebSocket connection (5) | 27.5 KiB | 21.9 KiB | 1.3 |
| Memory of an idle keep-alive connection (10) | 7.5 KiB | 0.6 KiB | 12.6 |
| A page of 2 KiB from a directory (11), CPU per request at 10000/s | 35.4 µs | 14.9 µs | 2.4 |
| A file of 1 MiB from a directory (11), CPU per response at 400/s | 534 µs | 102 µs | 5.2 |
| A connection passed on (12), CPU per connection at 2000/s | 78.7 µs | 62.0 µs | 1.3 |
| Requests over connections passed on (12), CPU per request at 20000/s | 13.6 µs | 13.3 µs | 1.0 |
| 1 MiB over connections passed on (12), CPU per MiB at 400/s | 302 µs | 457 µs | 0.66 |
| Datagrams passed on, and their answers (13), CPU per exchange at 100000/s | 8.5 µs | 9.9 µs | 0.86 |
| The same with a flow for each (13), CPU per exchange at 10000/s | 24.4 µs | 20.0 µs | 1.2 |
| Memory of an idle connection passed on (15) | 3.3 KiB | 9.8 KiB | 0.34 |

- No requests failed in any scenario, except 0.04% for Nginx while it reloaded its configuration
  every second (scenario 8).
- Small requests cost Wormway 1.8 to 2.1 times the CPU of Nginx. The kernel does about the same
  work for both; the difference is in user space (scenario 9).
- Wormway is ahead on TLS handshakes, with rustls, and on large responses.
- Nginx gives back the buffers of an idle keep-alive connection; Wormway keeps about 7 KiB for
  each.
- Files are where Nginx is furthest ahead: `sendfile` has the kernel send them, while Wormway reads
  and writes every byte, on two threads in turn.
- Connections and datagrams that are only passed on cost Wormway less than Nginx where much goes over
  each one, and up to a third more to set up.

## Scenarios

### 1. Small responses over HTTP/1.1, 64 connections

| Rate | Proxy | CPU per request | CPU | p50 | p99 | p99.9 |
|---|---|---|---|---|---|---|
| 2000/s | Nginx | 24.8 µs | 5% | 0.07 ms | 0.10 ms | 0.60 ms |
| | Wormway | 44.3 µs | 9% | 0.08 ms | 0.12 ms | 0.65 ms |
| 10000/s | Nginx | 18.6 µs | 19% | 0.12 ms | 0.27 ms | 2.22 ms |
| | Wormway | 33.5 µs | 33% | 0.17 ms | 0.36 ms | 2.79 ms |
| 20000/s | Nginx | 17.9 µs | 36% | 0.22 ms | 0.55 ms | 4.08 ms |
| | Wormway | 32.0 µs | 64% | 0.33 ms | 0.81 ms | 6.45 ms |
| 40000/s | Nginx | 17.2 µs | 69% | 0.43 ms | 1.74 ms | 15.8 ms |
| | Wormway | 31.2 µs | 125% | 0.66 ms | 10.3 ms | 34.5 ms |

Both proxies keep up with every rate. At 40000/s Wormway uses 125% of its two hyperthreads, and
its p99 rises to 10 ms. Resident memory stays between 23 and 29 MiB for both.

### 2. HTTP/2 over TLS, 16 requests at once on each of 8 connections

| Rate | Proxy | CPU per request | p50 | p99 | p99.9 |
|---|---|---|---|---|---|
| 10000/s | Nginx | 18.0 µs | 0.16 ms | 0.33 ms | 3.48 ms |
| | Wormway | 37.8 µs | 0.22 ms | 0.45 ms | 3.94 ms |
| 40000/s | Nginx | 17.8 µs | 0.49 ms | 2.00 ms | 17.8 ms |
| | Wormway | 32.8 µs | 0.84 ms | 9.56 ms | 37.2 ms |

### 3. A TLS handshake for every request

| Rate | Proxy | Achieved | CPU per request | CPU | p50 | p99 |
|---|---|---|---|---|---|---|
| 1000/s | Nginx | 1000/s | 326 µs | 33% | 0.46 ms | 0.75 ms |
| | Wormway | 1000/s | 226 µs | 23% | 0.44 ms | 0.70 ms |
| 3000/s | Nginx | 3000/s | 366 µs | 110% | 1.12 ms | 3.15 ms |
| | Wormway | 3000/s | 276 µs | 83% | 0.93 ms | 2.10 ms |
| 5000/s | Nginx | 4965/s | 400 µs | 198% | 132 ms | 206 ms |
| | Wormway | 5000/s | 279 µs | 139% | 1.10 ms | 21.0 ms |

At 5000 handshakes a second Nginx runs out of CPU, and requests queue. oha may resume TLS
sessions, and Wormway prefers the post-quantum key exchange, which costs more: see the caveats
in [README.md](README.md#caveats).

### 4. Responses of 1 MiB, 16 connections

| Rate | Proxy | CPU per response | CPU | p50 | p99 |
|---|---|---|---|---|---|
| 200/s | Nginx | 697 µs | 14% | 0.73 ms | 0.84 ms |
| | Wormway | 541 µs | 11% | 0.53 ms | 0.64 ms |
| 400/s | Nginx | 682 µs | 27% | 0.72 ms | 0.84 ms |
| | Wormway | 523 µs | 21% | 0.51 ms | 0.61 ms |
| 800/s | Nginx | 743 µs | 59% | 0.83 ms | 1.46 ms |
| | Wormway | 524 µs | 42% | 0.51 ms | 0.64 ms |

### 5 and 10. Memory of 10000 idle connections

The growth of the resident memory of the proxy while it holds the connections, per connection:

| Allocator of Wormway | WebSocket (5) | Keep-alive, after one request (10) |
|---|---|---|
| jemalloc (default) | 27.5 KiB | 7.5 KiB |
| mimalloc | 27.9 KiB | 7.4 KiB |
| the system's | 26.4 KiB | 7.3 KiB |
| Nginx | 21.9 KiB | 0.6 KiB |

A WebSocket connection holds the request and response headers and the buffers of both of its
sides for as long as it is open, in both proxies.

### 6. One of two upstream targets stops for 15 seconds, 2000 requests a second

Neither proxy failed a request: Wormway takes the target out after its first failure and tries
the request on the other one, as Nginx does. The worst latencies are higher for Wormway: p99.9
3.96 ms against 0.83 ms, and a maximum of 54.5 ms against 37.1 ms.

### 7. The cost of features, at 10000 requests a second

| Feature | Wormway | Nginx |
|---|---|---|
| None (the base) | 33.3 µs | 18.7 µs |
| Request headers changed | +0.5 µs (+2%) | ±0 |
| Rate limit | +0.2 µs (+1%) | ±0 |
| API key | +1.1 µs (+3%) | +0.1 µs (+1%) |
| Access log, combined format | +2.1 µs (+6%) | +1.2 µs (+6%) |
| Access log, JSON | +3.5 µs (+11%) | +1.3 µs (+7%) |
| All of them | +5.4 µs (+16%) | +1.8 µs (+10%) |

### 8. A configuration change every second, 5000 requests a second

| Proxy | Errors | p99 | p99.9 | CPU per request |
|---|---|---|---|---|
| Nginx, steady | 0 | 0.17 ms | 1.01 ms | 17.8 µs |
| Nginx, 30 reloads | 0.04% | 0.20 ms | 1.22 ms | 19.3 µs |
| Wormway, steady | 0 | 0.21 ms | 1.24 ms | 37.0 µs |
| Wormway, 30 changes | 0 | 0.21 ms | 0.92 ms | 37.0 µs |

Nginx starts new worker processes for every reload, which open new connections to the
upstream; Wormway swaps its configuration in the running process.

### 9. Where the CPU time goes, at 10000 requests a second

Per request, counted by `perf stat`:

| Proxy | Threads or workers | CPU | Instructions, user | Instructions, kernel | Cycles | Context switches |
|---|---|---|---|---|---|---|
| Nginx | 1 | 14.3 µs | 30,259 | 34,731 | 42,290 | 0.081 |
| Wormway | 1 | 24.3 µs | 77,515 | 34,006 | 73,947 | 0.082 |
| Nginx | 2 | 22.5 µs | 30,150 | 36,271 | 60,426 | 0.215 |
| Wormway | 2 | 38.0 µs | 77,909 | 35,224 | 107,169 | 0.255 |

The system calls and the network stack cost about the same for both; Wormway runs 2.6 times the
instructions of Nginx in user space. A second thread or worker costs both proxies 43% to 45% more
cycles per request, on two hyperthreads of one core. The samples of Wormway spread over many
functions, with none above 2% of its own time: reference counts of buffers, hashing of header
names, the allocator, the proxy loop of Pingora and tokio's I/O readiness.

### 11. Files from a directory, 64 connections for the page and 16 for 1 MiB

| File | Rate | Proxy | CPU per request | CPU | p50 | p99 |
|---|---|---|---|---|---|---|
| 2 KiB | 10000/s | Nginx | 14.9 µs | 15% | 0.08 ms | 0.18 ms |
| | | Wormway | 35.4 µs | 35% | 0.16 ms | 0.37 ms |
| | 40000/s | Nginx | 14.2 µs | 56% | 0.26 ms | 0.78 ms |
| | | Wormway | 33.9 µs | 134% | 0.75 ms | 7.72 ms |
| 1 MiB | 400/s | Nginx | 102 µs | 4% | 0.15 ms | 0.31 ms |
| | | Wormway | 534 µs | 21% | 0.48 ms | 0.56 ms |
| | 800/s | Nginx | 102 µs | 8% | 0.15 ms | 0.30 ms |
| | | Wormway | 535 µs | 43% | 0.50 ms | 0.70 ms |

### 12. Connections passed on as they are

| What goes over them | Rate | Proxy | CPU each | CPU | p50 | p99 |
|---|---|---|---|---|---|---|
| Small requests, 64 kept ones | 20000/s | Nginx | 13.3 µs | 26% | 0.21 ms | 0.45 ms |
| | | Wormway | 13.6 µs | 27% | 0.21 ms | 0.44 ms |
| | 60000/s | Nginx | 12.5 µs | 73% | 0.68 ms | 5.02 ms |
| | | Wormway | 13.4 µs | 79% | 0.68 ms | 3.74 ms |
| One small request each | 2000/s | Nginx | 62.0 µs | 12% | 0.10 ms | 0.18 ms |
| | | Wormway | 78.7 µs | 16% | 0.13 ms | 0.20 ms |
| | 10000/s | Nginx | 55.8 µs | 56% | 0.38 ms | 0.84 ms |
| | | Wormway | 65.9 µs | 66% | 0.41 ms | 1.01 ms |
| 1 MiB, 16 kept ones | 400/s | Nginx | 457 µs | 18% | 0.49 ms | 0.59 ms |
| | | Wormway | 302 µs | 12% | 0.33 ms | 0.45 ms |
| | 1600/s | Nginx | 497 µs | 79% | 0.73 ms | 1.43 ms |
| | | Wormway | 301 µs | 48% | 0.48 ms | 0.98 ms |

### 13. Datagrams of 64 bytes passed on, and their answers

| Flows | Rate | Proxy | CPU per exchange | CPU | p50 | p99 |
|---|---|---|---|---|---|---|
| 64 that go on | 20000/s | Nginx | 12.8 µs | 26% | 0.12 ms | 0.20 ms |
| | | Wormway | 12.4 µs | 25% | 0.12 ms | 0.20 ms |
| | 100000/s | Nginx | 9.9 µs | 99% | 0.17 ms | 4.65 ms |
| | | Wormway | 8.5 µs | 85% | 0.18 ms | 1.97 ms |
| One for each datagram | 10000/s | Nginx | 20.0 µs | 20% | 0.13 ms | 0.21 ms |
| | | Wormway | 24.4 µs | 24% | 0.13 ms | 0.21 ms |
| | 40000/s | Nginx | 16.8 µs | 67% | 0.16 ms | 0.67 ms |
| | | Wormway | 21.4 µs | 86% | 0.17 ms | 0.85 ms |

### 14. Wormway as a proxy whose clients sign in

| What clients do | Rate | CPU each | CPU | p50 | p99 |
|---|---|---|---|---|---|
| Open a tunnel with SOCKS5, for 64 bytes | 2000/s | 96 µs | 19% | 0.24 ms | 0.33 ms |
| Open a tunnel with HTTP, for 64 bytes | 2000/s | 80 µs | 16% | 0.20 ms | 0.28 ms |
| Exchange 64 bytes through a kept one | 20000/s | 17.9 µs | 36% | 0.13 ms | 0.21 ms |
| | 100000/s | 13.4 µs | 134% | 0.19 ms | 10.3 ms |
| Get 1 MiB through a kept one | 400/s | 284 µs | 11% | 0.40 ms | 0.50 ms |
| | 1600/s | 278 µs | 44% | 0.40 ms | 0.48 ms |
| Exchange datagrams of 64 bytes, with SOCKS5 | 20000/s | 16.2 µs | 32% | 0.12 ms | 0.21 ms |
| | 100000/s | 11.9 µs | 119% | 0.18 ms | 9.02 ms |
| Send plain HTTP requests | 10000/s | 26.3 µs | 26% | 0.14 ms | 0.28 ms |
| | 40000/s | 23.8 µs | 94% | 0.58 ms | 3.05 ms |

### 15. Memory of 10000 idle connections that are passed on

3.3 KiB for each with Wormway, 9.8 KiB with Nginx.

## Wormway's variants

Scenario 1 at 10000 requests a second, against the default build:

| Variant | CPU per request | Compared with the default |
|---|---|---|
| The default: jemalloc, a pool of 128 idle upstream connections per thread | 33.5 µs | |
| The system's allocator | 38.7 µs | +16% |
| mimalloc | 34.3 µs | +2%, with 13 MiB more resident memory |
| The default pool, 256 client connections | 34.0 µs | +1% |
| A pool of one idle upstream connection per thread, 256 client connections | 56.5 µs | +66% against the default pool with as many connections |
| `reuseport` | 33.4 µs | ±0 |
| One thread | 22.9 µs | −32%, with a p99 of 27.6 ms at 40000/s |
| Upstream over h2c | 39.4 µs | +18% |
| Upstream over HTTP/2 with TLS | 39.8 µs | +19% |

A backlog of 128 instead of 4096 changed nothing in scenario 3, and no connection was dropped
from a full accept queue in any scenario.

## Earlier runs

The CPU per request of scenario 1 at 10000/s, and the memory of an idle WebSocket connection, as
Wormway changed:

| Date | Commit | CPU per request | Idle WebSocket connection |
|---|---|---|---|
| 2026-11-04 | `d567e32`, `afad6f6` | 55.9 µs | 60.9 KiB |
| 2026-11-05 | `343785d` | 40.7 µs | 40.1 KiB |
| 2026-11-06 | `7e394a8` | 38.5 µs | 28.5 KiB |
| 2026-11-11 | `76fa4a6` | 37.8 µs | |
| 2026-12-07 | `6d8e1c3` | 33.5 µs | 27.5 KiB |

Nginx took 17.5 µs and 17.8 KiB in the earlier runs. Since 2026-12-07 it also sets the five
headers that tell the upstream about the client, as Wormway does; this run measured 18.6 µs and
21.9 KiB.

## Defaults

- Allocator: jemalloc, the default of the `wormway` binary: 13% less CPU than the system's, and
  as fast as mimalloc with less memory.
- `reuseport`: off. It gains nothing on two CPUs, and every process of the same user could bind
  the port too.
- `backlog` 4096, `upstream_keepalive_pool_size` 128, `keepalive_requests` 1000, and one thread
  per CPU.

Not measured yet: memory over a long run (`bench.py soak`), and machines with more cores.
