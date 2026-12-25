# Wormway

[中文](README.zh-CN.md)

A programmable network traffic proxy **library**, plus a ready-to-run **application** built on it. Written in Rust: gateway, multi-protocol proxy, reverse tunnels and a web dashboard.

> **Status: pre-release.** Wormway is developed by a single maintainer. Nothing has been published yet (no crates.io release, no binaries) and everything may change without notice.

## Planned scope

| Pillar | What it covers |
|---|---|
| Gateway | Reverse proxy, forward proxy and load balancing (HTTP/1.1, HTTP/2, gRPC, WebSocket), TLS with ACME, rate limiting, authentication (Basic, API keys, JWT), health checks. The L7 engine is based on [Pingora](https://github.com/cloudflare/pingora). |
| Proxy protocols | First batch: SOCKS5, HTTP CONNECT, Shadowsocks, Trojan, VLESS, Hysteria 2. More protocols later. |
| Reverse tunnels | Publish services that live behind NAT through the gateway. |
| Dashboard | A web UI and an Admin API for configuration, certificates, users and traffic. |

Deliverables: a set of embeddable crates (`wormway-*`) and a single `wormway` binary that wires them together. Configuration is a TOML file (`wormway.toml`).

Out of scope for now: end-user proxy clients (TUN, system proxy, client-side rule routing).

## What works today

The gateway is done, and so are the proxies, for SOCKS5 and HTTP and the encrypted ones for
Shadowsocks, Trojan, VLESS and Hysteria 2, and the reverse tunnels.

As a gateway, `wormway run` can stand in for Nginx in front of a few sites:

- HTTP/1.1, HTTP/2 over TLS and h2c, with WebSocket, gRPC and server-sent events passed through.
- Routes by host name (exact or wildcard), path (exact, prefix or regular expression), method,
  headers, query and client address; redirects, fixed responses, path rewrites, header changes
  with placeholders for what the request holds, compression, and error pages of your own.
- Files from a directory, as Nginx serves a frontend: index files, the page of a single-page
  application or a page for 404, conditional and range requests, and copies compressed ahead of
  time.
- Upstreams over TCP or Unix sockets, with round robin, weights, least connections or consistent
  hashing, backups and limits per target; HTTPS and HTTP/2 to them, with their certificates
  checked; timeouts, retries, active and passive health checks, and splits by weight between
  upstreams.
- Connections and datagrams that are passed on as they are: TCP, TLS by the host name that the
  client asks for, without decrypting it, and UDP, to upstreams with the same balancing, health
  checks and limits.
- Certificates from files, picked by the host name that clients send and read again without a
  restart, or from Let's Encrypt and other ACME authorities (HTTP-01, or DNS-01 through
  Cloudflare), renewed before they expire.
- The address of the client behind load balancers and CDNs, from `X-Forwarded-For`, another header
  or the PROXY protocol, and access rules by address.
- Limits on the rate of requests, on requests in progress, on body sizes and on the speed of
  responses, by client, header or consumer.
- Authentication with Basic, API keys, JWTs or client certificates (mutual TLS), or through a
  service such as Authelia, Authentik or oauth2-proxy.

As a proxy, it is a way out for people and machines:

- SOCKS5, with datagrams, and HTTP, with `CONNECT` and plain requests: on a port each or on the
  same one, and for HTTP over TLS and HTTP/2 as well.
- Shadowsocks (the methods of 2022 and the older ones), Trojan, VLESS and Hysteria 2, with
  datagrams, for the apps that speak them. To whoever knows no password, the last three can be a web
  server like any other, with the routes of the gateway. Trojan and VLESS also come in over
  WebSocket, at a path of a website or through a CDN.
- Hysteria 2 with a congestion control of its own, which finds out how fast a line is and stays
  there when much gets lost, and does not fill the queues of the line.
- Consumers that sign in with a name and a password, with a traffic quota per day, week or month,
  an end date, and limits on their connections and their speed.
- Links, codes to scan and a subscription for each consumer: as links, or as a configuration for the
  apps made of mihomo (Clash) or sing-box, with rules and groups of your own if you like.
- Rules by name, address, port, client and consumer: straight to the destination, nowhere, or
  through another proxy with any of these protocols, which upstreams of the gateway can use too.
  Groups of those take the fastest that works, the first, or each in turn. The network that Wormway
  is in stays out of reach unless a listener opens it.
- Names looked up by the name servers of the system or by others, over TLS or HTTPS if they offer
  it.
- What every consumer and listener uses, by hour, day and month, and the connections that are open,
  which the dashboard shows and ends.

With reverse tunnels, it gets to machines that nobody can connect to, such as those at home behind
address translation:

- Such a machine connects to a Wormway on the internet and stays connected: over QUIC, over TLS where
  that does not get through, or over WebSocket through a website or a CDN. It needs one command,
  `wormway agent`, and no configuration, or a few lines in that of a Wormway of its own.
- To the other end, the tunnel is one more way out. Upstreams that choose it publish websites, TCP
  and UDP services near the machine, with everything else that the gateway does, and rules of the
  proxies lead into its network.
- The machine says which destinations it lets others get to, by address, network, name and port. Both
  sides show that they know a password of which nobody in between learns anything, so there are no
  certificates to look after.
- Several machines can stand behind one name, each connection goes through the one with the least to
  do, and requests go on while a machine restarts.

For all of them:

- Access logs (JSON, the combined format of Nginx, or a line of your own), Prometheus metrics, and
  the traffic of the last minute in the dashboard.
- Settings in a TOML file, or kept in SQLite with a version for each change and rollbacks: change
  them through the Admin API, the dashboard or `wormway config apply`, without dropping
  connections.

## Quick start

Build the dashboard, then Wormway (see [Development](#development) for what the build needs):

```sh
pnpm --dir ui install && pnpm --dir ui build
cargo build --release -p wormway
```

A configuration that sends the requests to port 8080 on to an application on port 3000:

```toml
version = 1

[config]
source = "file"   # the settings below come from this file

[listeners.web]
listen = ["127.0.0.1:8080"]
protocol = "http"

[routes.all]
upstream = "app"

[upstreams.app]
targets = ["127.0.0.1:3000"]
```

```sh
target/release/wormway check -c wormway.toml
target/release/wormway run -c wormway.toml
```

Edit the file and send SIGHUP to apply the changes. The dashboard is at
<http://127.0.0.1:9872/ui/>, with the token in `data/admin.token` next to the configuration;
settings that come from a file are read-only there. Without `[config]`, listeners, routes and the other
dynamic settings live in the database instead, where the dashboard, the Admin API and
`wormway config apply` change them, and the file keeps the settings of Wormway itself, such as
`[admin]` and `[log]`. `wormway.example.toml` describes every setting, and
[`examples/`](examples) has complete setups.

## Repository layout

| Path | Content |
|---|---|
| `wormway-*/` | Library crates, one directory each: `wormway-core` (configuration model and route matching), `wormway-runtime` (listeners, configuration reloads and graceful shutdown), `wormway-gateway` (the gateway: HTTP on Pingora, and TCP, TLS and UDP passed on, with routes and load-balanced upstreams), `wormway-proxy` (the proxies and their rules), `wormway-protocols` (the messages of the encrypted proxy protocols), `wormway-quic` (QUIC for Hysteria 2 and the tunnels: sockets, TLS and congestion control), `wormway-tunnel` (what goes over a reverse tunnel, and how both ends sign in), `wormway-outbound` (the ways out: straight, or through other proxies, tunnels and groups of them), `wormway-accounts` (consumers: passwords, quotas and limits), `wormway-share` (links, subscriptions and codes to scan for the consumers, and links for machines), `wormway-dns` (names looked up for the proxies), `wormway-tls` (certificates picked by the host name the client sends), `wormway-acme` (certificates from Let's Encrypt and other ACME certificate authorities, renewed before they expire) and `wormway-control` (SQLite storage with configuration versions, the Admin API, Prometheus metrics and the dashboard); `wormway-testing` makes input for their tests. |
| `apps/wormway/` | The `wormway` binary: `wormway run` (the gateway, the proxies, the tunnels, the Admin API and the dashboard), `wormway agent` (the end of a tunnel for a machine that nobody can connect to), `wormway check` (validate a configuration file), `wormway schema`, and `wormway config export` and `wormway config apply` (the dynamic settings of a running Wormway, through its Admin API). |
| `ui/` | The dashboard (React and TypeScript). Wormway serves it under `/ui/` on the Admin API address, `http://127.0.0.1:9872/ui/` by default, and asks for the Admin API token. |
| `benches/` | How performance is measured on one Linux machine, against Nginx, against mihomo for the encrypted proxies, and against frp and rathole for the tunnels: the method, and `bench.py`, which runs the scenarios (request rates, TLS handshakes, connections and datagrams passed on, the proxies, the tunnels, memory of idle connections, configuration reloads, CPU profiles) and records the test environment; the latest results are in `benches/RESULTS.md`. |
| `examples/` | Configurations to start from, one directory each: `web-server` answers like a fresh Nginx, with a welcome page and a 404 page; `reverse-proxy` puts HTTPS with a certificate from Let's Encrypt in front of an application on two machines, with health checks and a rate limit; `frontend` serves the build of a single-page application and passes `/api/` on to its backend; `port-forwarding` passes a database, HTTPS by host name and a name server on to other machines; `proxy-server` is a SOCKS5 and HTTP proxy for a few people, with passwords, quotas and rules; `encrypted-proxies` puts Trojan, Hysteria 2 and VLESS behind a website on port 443, with a subscription for the apps, and has the other end for machines without an app; `reverse-tunnel` publishes the website of a NAS, SSH and a game server at home through a server on the internet. |
| `wormway.example.toml` | Example configuration. |
| `wormway.schema.json` | JSON Schema of the configuration file, generated by `wormway schema`. Editors use it for completion and validation, for example VS Code with Even Better TOML through the `#:schema` line at the top of the example. |

## Development

Requirements: Rust stable (MSRV 1.98), [cargo-nextest](https://nexte.st/), [cargo-deny](https://github.com/EmbarkStudios/cargo-deny), [typos](https://github.com/crate-ci/typos) and [pre-commit](https://pre-commit.com/).
Building also needs a C compiler, make and cmake, for aws-lc, zlib-ng and jemalloc. The `wormway` binary uses jemalloc as its allocator; `--no-default-features` builds it with the system's.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo nextest run --workspace
cargo test --workspace --doc
cargo deny check
typos
pre-commit install   # optional: run the checks as Git hooks
```

The dashboard needs Node.js 22.22 or later and pnpm 10. Build it before Wormway: release builds embed `ui/dist`, debug builds read it from disk, and without it Wormway serves a page that explains how to build it.

```sh
pnpm --dir ui install
pnpm --dir ui dev     # http://localhost:5173/ui/, API calls go to Wormway at 127.0.0.1:9872
pnpm --dir ui lint
pnpm --dir ui build   # writes ui/dist
```

## Contributing and security

- Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).
- This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE)

## Responsible use

Wormway is a general-purpose network proxy and gateway toolkit, intended for lawful purposes such as API gateways, reverse proxying, secure access to your own services and network research. You are responsible for complying with the laws and regulations of your jurisdiction and with the terms of the networks and services you connect to. The software is provided "as is", without warranty of any kind (see [LICENSE](LICENSE)).
