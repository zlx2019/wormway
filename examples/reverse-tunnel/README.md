# Reverse tunnel

Services at home, published by a server on the internet:

- the website of a NAS, at `https://nas.example.com` with a certificate from Let's Encrypt;
- SSH to a machine at home, at port 2222 of the server;
- a game server over UDP.

Nobody can connect to the network at home, which has no address of its own on the internet. A machine
in it, such as the NAS itself, connects to the server and stays connected, and the server gets to the
services that way. To the server, that is one more way out: its upstreams have `outbound = "home"`, and
do everything else as if the services were next to it, with health checks, limits and the access log.

## Before you start

- A server that the internet reaches on the ports 80, 443, 2222 and 7443 over TCP, and on 7443 and
  19132 over UDP: firewalls of cloud machines often leave UDP out. The tunnel works over TCP alone as
  well, but slows down more on lines that lose much.
- A DNS record of `nas.example.com` that points to it, and one of `example.com`, or its address in
  place of that.
- A machine at home that runs all the time and gets to the services.
- In both files: the names, the addresses of your services, and a password of your own
  (`openssl rand -base64 24`). Drop the services that you do not have: each one is a listener, a route
  and an upstream.

## Run it

On the server, where ports 80 and 443 need root, from the repository root:

```sh
cargo build --release -p wormway
target/release/wormway check -c examples/reverse-tunnel/wormway.toml
sudo target/release/wormway run -c examples/reverse-tunnel/wormway.toml
```

On the machine at home, with a file:

```sh
target/release/wormway run -c examples/reverse-tunnel/machine.toml
```

or without one, which needs nothing but the program:

```sh
WORMWAY_TUNNEL='wormway://home:change-me-to-something-long@example.com:7443' \
    wormway agent --allow 192.168.1.10:5000 127.0.0.1:22 192.168.1.20:19132
```

The dashboard of the server writes that command for you, on the page of the outbound `home`: with its
password as it has to be written in a link, and with every way that leads to the listener.

Both say `the tunnel is up` in their logs. Then, from anywhere:

```sh
curl -I https://nas.example.com/
ssh -p 2222 example.com
```

## Keep it running

On Linux, systemd starts the machine's end again after a restart. In
`/etc/systemd/system/wormway-agent.service`:

```ini
[Unit]
Description=Wormway agent
Wants=network-online.target
After=network-online.target

[Service]
# WORMWAY_TUNNEL=wormway://home:...@example.com:7443
# WORMWAY_ALLOW=192.168.1.10:5000 127.0.0.1:22 192.168.1.20:19132
EnvironmentFile=/etc/wormway-agent.env
ExecStart=/usr/local/bin/wormway agent
Restart=always
DynamicUser=yes

[Install]
WantedBy=multi-user.target
```

The file with the link is for root only, `chmod 600 /etc/wormway-agent.env`, since the password is in
there; `sudo systemctl enable --now wormway-agent` starts it. When the line breaks down, the machine
connects again by itself, within seconds.

## Where only websites can be reached

Some networks let nothing out but HTTPS. The machine can come in over WebSocket then, at a path of the
website on port 443, which a CDN can pass on as well. On the server:

```toml
# It needs no addresses of its own. listeners.tunnel can stay for others.
[listeners.tunnel-web]
protocol = "tunnel"

# Nobody guesses the path: openssl rand -hex 8 makes one. With the host, it comes before routes.nas.
[routes.tunnel]
listeners = ["https"]
match = { hosts = ["nas.example.com"], paths = ["/9f2c41d7a0b6e835"] }
proxy = "tunnel-web"
```

On the machine:

```toml
address = "nas.example.com:443"
websocket = { path = "/9f2c41d7a0b6e835" }
```

What goes through is encrypted for the server once more, so a CDN sees none of it.

## Operate it

- Changes: edit the file, then `sudo kill -HUP <pid>`. The tunnel stays up unless its own settings
  change, and what goes through an old one goes on until it is over.
- The dashboard of the server, at <http://127.0.0.1:9872/ui/> with the token in `data/admin.token` next
  to the configuration, shows on the page Tunnels which machines are connected, how far away they are
  and how much goes through. `wormway_tunnel_machines` in the metrics is good for an alarm.
- The services see connections from the machine at home. The NAS learns the address of the client from
  `X-Forwarded-For`; others do if they understand the PROXY protocol, with `proxy_protocol = "v2"` in
  their route.
- Clients of the proxies get there too: a rule with `outbound = "home"` and
  `match = { ips = ["192.168.1.0/24"] }` makes a way into the network at home of them, as far as `allow`
  goes.
