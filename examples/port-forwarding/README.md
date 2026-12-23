# Port forwarding

Ports that lead to other machines, as with `stream` in the configuration of Nginx, all in
`wormway.toml`:

- a database over TCP, for one network only, with a second machine that stands in for the first;
- HTTPS that goes to the machine that the host name belongs to, without being decrypted on the way;
- a name server over UDP and TCP, with two machines that share the questions.

## Before you start

Replace the addresses of the machines and the names with your own, and drop the parts that you do
not need: each one is a listener, a route and an upstream. The machines behind `routes.shop` have to
expect the PROXY protocol, with which they learn the addresses of the clients; without
`proxy_protocol` they see that of Wormway.

## Run it

Ports 53 and 443 need root. On most Linux distributions `systemd-resolved` has port 53 on
127.0.0.53, which is not in the way of a single address of the machine such as `192.0.2.1:53` in
place of `0.0.0.0:53`. From the repository root:

```sh
cargo build --release -p wormway
target/release/wormway check -c examples/port-forwarding/wormway.toml
sudo target/release/wormway run -c examples/port-forwarding/wormway.toml
```

Then, from another machine:

```sh
psql -h <address> -U postgres
curl --connect-to ::<address>:443 https://wiki.example.com/
dig @<address> example.com
```

## Operate it

- Changes: edit `wormway.toml`, then `sudo kill -HUP <pid>`. Connections that are open go on; the
  clients of UDP listeners move when their target is gone.
- Connections and targets: the dashboard at <http://127.0.0.1:9872/ui/>, with the token in
  `data/admin.token` next to the configuration, shows which connections are open and which targets
  answer.
