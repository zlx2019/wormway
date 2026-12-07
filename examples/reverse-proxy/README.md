# Reverse proxy

Wormway in front of a web application that runs on two machines, as Nginx with certbot would do
it: HTTPS with a certificate from Let's Encrypt, HTTP sent on to HTTPS, HTTP/2, health checks, a
rate limit per client, compression and an access log, all in `wormway.toml`.

## Before you start

- A machine that the internet reaches on ports 80 and 443: Let's Encrypt checks that the names
  are yours over port 80 (the HTTP-01 challenge).
- DNS records of the names that point to it.
- In `wormway.toml`: your names in `certificates.site` and `routes.site`, the addresses of your
  application in `upstreams.app`, and the path of its health check. While you try the setup, set
  `directory = "letsencrypt-staging"`: its certificates are not trusted by browsers, but its rate
  limits are far higher.

Behind a firewall, or for a wildcard name, the DNS-01 challenge publishes a TXT record through
the API of Cloudflare instead: see `certificates.wildcard` in `wormway.example.toml` at the root of
the repository.

## Run it

Ports 80 and 443 need root. From the repository root:

```sh
cargo build --release -p wormway
target/release/wormway check -c examples/reverse-proxy/wormway.toml
sudo target/release/wormway run -c examples/reverse-proxy/wormway.toml
```

On Linux, `sudo setcap cap_net_bind_service=+ep target/release/wormway` lets Wormway open the two
ports without running as root; the capability goes away when the binary is built again.

On the first start Wormway orders the certificate, and the log says when it is issued, usually
within a minute. Until then, HTTPS handshakes for the names fail. Then:

```sh
curl -I http://example.com/      # 301 to https://example.com/
curl -I https://example.com/     # the answer of the application, over HTTP/2
```

Wormway keeps the certificate and its account at Let's Encrypt in `data/` next to the
configuration, and renews the certificate when a third of its lifetime is left.

## Operate it

- Changes: edit `wormway.toml`, then `sudo kill -HUP <pid>`; they take effect without dropping
  connections, as with `nginx -s reload`.
- Access log: `logs/access.log`, in the format of Nginx; after logrotate moves it,
  `sudo kill -USR1 <pid>` opens it again.
- Health of the targets, from the machine itself: `curl -H "Authorization: Bearer $(sudo cat
  examples/reverse-proxy/data/admin.token)" http://127.0.0.1:9872/api/v1/status/upstreams`. The
  dashboard is at <http://127.0.0.1:9872/ui/> with the same token, read-only while the settings
  come from the file.
