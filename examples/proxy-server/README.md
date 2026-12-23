# Proxy server

A proxy for a few people and machines, all in `wormway.toml`: SOCKS5 and HTTP on the same port, a
name and a password for each of them, quotas, rules for where they get to, and a line in the access
log for every connection.

## Try it

From the repository root:

```sh
cargo build --release -p wormway
target/release/wormway run -c examples/proxy-server/wormway.toml
```

Then, from the same machine:

```sh
curl -x socks5h://alice:change-me@127.0.0.1:1080 https://example.com/
curl -x http://alice:change-me@127.0.0.1:1080 https://example.com/
tail -n 1 examples/proxy-server/logs/access.log
```

Browsers do not sign in to SOCKS5 proxies: give them the HTTP one.

## Before others use it

1. Set a password for everybody: `htpasswd -nB alice` asks for one and prints its hash, which goes
   into `password_hash` without the name in front.
2. Listen on `0.0.0.0:1080`, and let port 1080 through the firewall for TCP, and 40000 to 40999 for
   UDP if clients send datagrams. On a cloud machine whose public address is not its own, clients
   are told to send those to the address that they have connected to; if one insists on being told
   it, set `udp_address`.
3. SOCKS5 and plain HTTP show names and passwords to everybody on the way. Where that matters, use
   the listener with TLS that is commented out in `wormway.toml`: clients speak HTTPS with the
   proxy then, `curl -x https://alice:...@proxy.example.com:443`.

Clients do not reach addresses that are not on the internet, such as those of the machine and of
its network, unless `private_networks = true` in the settings of the listener says so.

## Operate it

- Changes: edit `wormway.toml`, then `kill -HUP <pid>`. The connections of consumers that are gone,
  turned off or out of traffic end; all others go on.
- The dashboard at <http://127.0.0.1:9872/ui/>, with the token in `data/admin.token` next to the
  configuration, shows what everybody uses and which connections are open, and ends them.
- Another proxy behind this one, for some destinations or for all: see `[outbounds]` in
  `wormway.example.toml` at the root of the repository.
