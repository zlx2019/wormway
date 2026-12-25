# Encrypted proxies

Proxies for a few people behind a website, on one machine and with one name. A browser that opens
`https://example.com` sees the site, and an app that knows a password gets to the internet:

- over Trojan, which looks like HTTPS, because it is;
- over Hysteria 2, which goes over UDP and stays fast on lines that lose much;
- over VLESS in a WebSocket, which a CDN can pass on.

All of them share port 443. A subscription tells the apps about them, and about every change.

## Before you start

- A machine that the internet reaches on ports 80 and 443 over TCP, and on port 443 over UDP for
  Hysteria 2: firewalls of cloud machines often leave the latter out. Let's Encrypt checks over port
  80 that the name is yours.
- A DNS record of the name that points to it.
- In `wormway.toml`: your name in place of `example.com`, passwords of your own
  (`openssl rand -base64 18`), and another path in `routes.websocket` (`openssl rand -hex 8`).

## Run it

Ports 80 and 443 need root. From the repository root:

```sh
cargo build --release -p wormway
target/release/wormway check -c examples/encrypted-proxies/wormway.toml
sudo target/release/wormway run -c examples/encrypted-proxies/wormway.toml
```

On Linux, `sudo setcap cap_net_bind_service=+ep target/release/wormway` lets Wormway open the ports
without running as root; the capability goes away when the binary is built again.

The log says when the certificate is issued, usually within a minute. Then `https://example.com`
shows the page in `site/`.

## Let people in

The dashboard is at <http://127.0.0.1:9872/ui/>, on the machine itself only, which
`ssh -L 9872:127.0.0.1:9872 example.com` brings to yours. It asks for the token in
`data/admin.token` next to the configuration. The page of each consumer shows its subscription, as a
link to paste and as a code to scan: apps made of mihomo (Clash) or sing-box get a whole
configuration from it, others the links. It tells the password, so it is for one person only. A new
password makes a new link, and the old one stops to work.

## Through a CDN

A CDN passes the WebSocket on, but neither Trojan nor Hysteria 2. Where only the addresses of a CDN
can be reached, give it a name of its own, such as `cdn.example.com`, that it answers for with this
machine behind it, over HTTPS:

```toml
# In [listeners.site]: the addresses of the CDN, which it publishes, and the header in which it
# tells those of the clients, here that of Cloudflare.
trusted_proxies = ["203.0.113.0/24"]
http = { client_ip_header = "CF-Connecting-IP" }

# In [listeners.websocket]: where the apps connect to.
public = ["cdn.example.com:443"]
```

The CDN has to let WebSockets through, and to check the certificate of this machine, which needs the
second name in `certificates.site` for that.

## A machine as the client

`client.toml` is the other end for machines without an app, such as a server or a CI runner. It
opens a SOCKS5 and HTTP proxy for the programs on that machine, and sends what comes in there
through the fastest of the three ways, and through another one if that breaks down. It takes the
same name, password and path as `wormway.toml`:

```sh
target/release/wormway run -c examples/encrypted-proxies/client.toml
curl -x socks5h://127.0.0.1:1080 https://example.org/
```

## Operate it

- Changes: edit `wormway.toml`, then `sudo kill -HUP <pid>`. Connections go on, but for those of
  consumers that are gone, turned off or out of traffic.
- The access log in `logs/access.log` has a line for each request to the website and for each
  connection through the proxies, with the consumer that it belongs to.
- Shadowsocks needs no certificate and no name: see `[listeners.shadowsocks]` in
  `wormway.example.toml` at the root of the repository, which describes all settings.
