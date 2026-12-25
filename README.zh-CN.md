# Wormway

[English](README.md)

用 Rust 编写的可编程网络流量代理**库**，以及基于它构建的开箱即用**程序**：网关、多协议代理、反向隧道与 Web 面板。

> **状态：发布前（pre-release）。** Wormway 由一人维护。目前没有任何发布（没有 crates.io 版本，也没有二进制），一切都可能不经通知地变化。

## 规划范围

| 支柱 | 内容 |
|---|---|
| 网关 | 反向代理、正向代理与负载均衡（HTTP/1.1、HTTP/2、gRPC、WebSocket），TLS 与 ACME，限流，鉴权（Basic、API Key、JWT），健康检查。L7 引擎基于 [Pingora](https://github.com/cloudflare/pingora)。 |
| 代理协议 | 首批：SOCKS5、HTTP CONNECT、Shadowsocks、Trojan、VLESS、Hysteria 2，之后按需增加。 |
| 反向隧道 | 把位于 NAT 后的服务通过网关对外发布。 |
| 面板 | Web 界面与 Admin API，管理配置、证书、用户与流量。 |

交付物：一组可嵌入的 crate（`wormway-*`），以及把它们装配起来的单一二进制 `wormway`。配置文件为 TOML（`wormway.toml`）。

暂不涉及：面向终端用户的代理客户端（TUN、系统代理、客户端规则分流）。

## 现在能用的

网关、代理（SOCKS5 与 HTTP，以及加密的 Shadowsocks、Trojan、VLESS、Hysteria 2）和反向隧道都已完成。

作为网关，`wormway run` 可以在几个站点前面替代 Nginx：

- HTTP/1.1、TLS 上的 HTTP/2 与 h2c，WebSocket、gRPC 和 SSE（服务器推送事件）照常转发。
- 按主机名（精确或通配）、路径（精确、前缀或正则）、方法、请求头、查询参数和客户端地址路由；重定向、固定响应、路径重写、改写请求头与响应头（可以用占位符引用请求里的内容）、压缩，以及自定义错误页。
- 像 Nginx 一样直接发送目录里的文件，例如前端的构建产物：索引文件，单页应用的回退页面或 404 页面，条件请求与 Range 请求，预压缩文件。
- 上游可以是 TCP 地址或 Unix socket，支持轮询、加权、最少连接和一致性哈希，备用目标与单个目标的并发上限；可以用 HTTPS 与 HTTP/2 连接上游并校验其证书；超时、重试、主动与被动健康检查，以及在多个上游之间按权重分流。
- 原样转发连接与数据报：TCP、按客户端请求的主机名转发的 TLS（不解密）、UDP，上游同样有负载均衡、健康检查与限制。
- 证书来自文件（按客户端发送的主机名选择，不重启即可重新读取），或来自 Let's Encrypt 等 ACME 证书颁发机构（HTTP-01，或经 Cloudflare 的 DNS-01），到期前自动续期。
- 部署在负载均衡或 CDN 后面时识别真实客户端地址（`X-Forwarded-For`、其他请求头或 PROXY protocol），并按地址放行或拒绝。
- 按客户端、请求头或调用方限制请求速率与进行中的请求数，限制请求体大小和响应速度。
- 用 Basic、API Key、JWT 或客户端证书（双向 TLS）鉴权，或交给 Authelia、Authentik、oauth2-proxy 这类授权服务。

作为代理，它为人和机器提供出口：

- SOCKS5（包括 UDP）与 HTTP（`CONNECT` 和普通请求），各用一个端口或共用一个端口；HTTP 代理还可以走 TLS 与 HTTP/2。
- Shadowsocks（2022 系列与旧的加密方法）、Trojan、VLESS、Hysteria 2，都支持 UDP，供使用这些协议的应用连接。对不知道密码的人，后三种可以表现为一个普通的网站，由网关的路由应答。Trojan 与 VLESS 还可以走 WebSocket：放在网站的某个路径上，或套在 CDN 后面。
- Hysteria 2 使用自己实现的拥塞控制：自动测出线路的速度，丢包多时也不降速，也不会塞满线路上的队列。
- 调用方用名字和密码登录，可以按日、周、月设流量配额，设到期时间，限制连接数与速度。
- 每个调用方有自己的链接、二维码与订阅：订阅可以是链接，也可以是给 mihomo（Clash）或 sing-box 类应用的完整配置，并可加入自己的规则与分组。
- 按域名、地址、端口、客户端和调用方写规则：直连、拒绝，或经由另一个代理（以上协议都可以）；网关的上游也可以走这些代理。多个代理可以组成一组，取最快的、按顺序取第一个可用的，或轮流使用。除非监听器明确放开，否则到不了 Wormway 所在的内网。
- 域名用系统的或指定的 DNS 服务器解析，支持 DNS over TLS 与 DNS over HTTPS。
- 按小时、天、月统计每个调用方和监听器的流量；面板可以查看并断开在线连接。

借助反向隧道，它能到达别人连不到的机器，例如家里路由器后面的：

- 这样的机器主动连到公网上的 Wormway 并保持连接：走 QUIC，走不通时走 TLS，也可以经网站或 CDN 走 WebSocket。机器上只要一条命令 `wormway agent`，不用写配置；如果它自己也运行 Wormway，在配置里加几行即可。
- 对公网那一端来说，隧道就是一种出口。上游选用它，就能发布机器附近的网站、TCP 和 UDP 服务，网关的其他功能照常可用；代理规则也可以通往机器所在的内网。
- 机器自己决定允许访问哪些目的地，按地址、网段、域名和端口限定。两端互相证明自己知道密码，中间的人得不到任何信息，因此不需要维护证书。
- 一个名字后面可以有多台机器，每个连接走当前最闲的一台；机器重启期间请求不会中断。

以上共有：

- 访问日志（JSON、Nginx 的 combined 格式，或自定义格式）、Prometheus 指标，以及在面板里查看最近一分钟的流量。
- 配置写在 TOML 文件里，或存进 SQLite（每次修改一个版本，可以回滚），通过 Admin API、面板或 `wormway config apply` 修改，不断开连接。

## 快速开始

先编译面板，再编译 Wormway（编译需要的工具见[开发](#开发)）：

```sh
pnpm --dir ui install && pnpm --dir ui build
cargo build --release -p wormway
```

把发到 8080 端口的请求转给 3000 端口上的应用：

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

修改文件后发送 SIGHUP 即可生效。面板在 <http://127.0.0.1:9872/ui/>，token 在配置文件旁边的 `data/admin.token` 里；配置来自文件时，面板只能查看。不写 `[config]` 时，监听器、路由等动态配置存在数据库里，通过面板、Admin API 或 `wormway config apply` 修改，文件里只放 Wormway 自身的设置，例如 `[admin]` 和 `[log]`。所有配置项的说明见 `wormway.example.toml`，完整的例子见 [`examples/`](examples)。

## 仓库结构

| 路径 | 内容 |
|---|---|
| `wormway-*/` | 库 crate，每个一个目录：`wormway-core`（配置模型与路由匹配）、`wormway-runtime`（监听器、配置热更新与优雅关闭）、`wormway-gateway`（网关：基于 Pingora 的 HTTP，以及 TCP、TLS、UDP 的原样转发，路由与负载均衡的上游）、`wormway-proxy`（各种代理及其规则）、`wormway-protocols`（加密代理协议的报文）、`wormway-quic`（Hysteria 2 与隧道用的 QUIC：套接字、TLS 与拥塞控制）、`wormway-tunnel`（反向隧道里传输的内容，以及两端如何互相确认身份）、`wormway-outbound`（出口：直连，或经由其他代理、隧道及其分组）、`wormway-accounts`（调用方：密码、配额与限制）、`wormway-share`（给调用方的链接、订阅与二维码，以及给机器的链接）、`wormway-dns`（代理的域名解析）、`wormway-tls`（按客户端发送的主机名选择证书）、`wormway-acme`（从 Let's Encrypt 等 ACME 证书颁发机构申请证书，到期前自动续期）、`wormway-control`（SQLite 存储与配置版本、Admin API、Prometheus 指标、面板）；`wormway-testing` 只为测试生成输入。 |
| `apps/wormway/` | `wormway` 二进制：`wormway run`（网关、代理、隧道、Admin API 与面板）、`wormway agent`（隧道的机器一端，用在别人连不到的机器上）、`wormway check`（校验配置文件）、`wormway schema`，以及 `wormway config export` 和 `wormway config apply`（通过 Admin API 导出、应用运行中 Wormway 的动态配置）。 |
| `ui/` | 面板（React 与 TypeScript）。Wormway 在 Admin API 地址的 `/ui/` 下提供面板，默认是 `http://127.0.0.1:9872/ui/`，登录时输入 Admin API 的 token。 |
| `benches/` | 在一台 Linux 机器上测量性能的方法（与 Nginx 对比，加密代理与 mihomo 对比，隧道与 frp、rathole 对比），以及 `bench.py`：运行各个场景（请求速率、TLS 握手、连接与数据报的转发、代理、隧道、空闲连接的内存、配置热更新、CPU 采样）并记录测试环境；最近一次的结果见 `benches/RESULTS.md`。 |
| `examples/` | 可以直接上手的配置，每个一个目录：`web-server` 像刚装好的 Nginx 一样，提供欢迎页和 404 页；`reverse-proxy` 为部署在两台机器上的应用提供 HTTPS（Let's Encrypt 证书），带健康检查与限流；`frontend` 发送单页应用的构建产物，并把 `/api/` 转给后端；`port-forwarding` 把数据库、按主机名区分的 HTTPS 和 DNS 转发到其他机器；`proxy-server` 是给几个人用的 SOCKS5 与 HTTP 代理，带密码、配额和规则；`encrypted-proxies` 把 Trojan、Hysteria 2 与 VLESS 放在一个网站后面，共用 443 端口，用订阅告诉应用怎样连接，并附带给没有应用的机器用的另一端；`reverse-tunnel` 经公网上的服务器发布家里 NAS 的网站、SSH 和一个游戏服务器。 |
| `wormway.example.toml` | 示例配置。 |
| `wormway.schema.json` | 配置文件的 JSON Schema，由 `wormway schema` 生成。编辑器用它补全和校验，例如 VS Code 装上 Even Better TOML 后，示例开头的 `#:schema` 一行即可生效。 |

## 开发

依赖：Rust stable（MSRV 1.98）、[cargo-nextest](https://nexte.st/)、[cargo-deny](https://github.com/EmbarkStudios/cargo-deny)、[typos](https://github.com/crate-ci/typos) 和 [pre-commit](https://pre-commit.com/)。
编译还需要 C 编译器、make 和 cmake（aws-lc、zlib-ng、jemalloc 要用）。`wormway` 默认用 jemalloc 作内存分配器，加 `--no-default-features` 则改用系统的。

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo nextest run --workspace
cargo test --workspace --doc
cargo deny check
typos
pre-commit install   # 可选：把这些检查装成 Git 钩子
```

面板需要 Node.js 22.22 及以上和 pnpm 10。要先构建面板再构建 Wormway：release 构建会把 `ui/dist` 嵌入程序，debug 构建运行时从磁盘读取；没有构建面板时，Wormway 会返回一个说明构建方法的页面。

```sh
pnpm --dir ui install
pnpm --dir ui dev     # http://localhost:5173/ui/，API 请求转发给 127.0.0.1:9872 上的 Wormway
pnpm --dir ui lint
pnpm --dir ui build   # 输出到 ui/dist
```

## 贡献与安全

- 提交 Pull Request 前请先阅读 [CONTRIBUTING.md](CONTRIBUTING.md)。
- 请私下报告安全漏洞，见 [SECURITY.md](SECURITY.md)。
- 本项目遵循[行为准则](CODE_OF_CONDUCT.md)（英文）。

## 许可证

[MIT](LICENSE)

## 使用声明

Wormway 是通用的网络代理与网关工具集，面向合法用途，例如 API 网关、反向代理、安全访问自己的服务以及网络研究。使用者需自行遵守所在地区的法律法规，以及所连接的网络与服务的条款。本软件按「现状」提供，不附带任何形式的担保（见 [LICENSE](LICENSE)）。
