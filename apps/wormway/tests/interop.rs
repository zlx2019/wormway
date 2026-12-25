//! End-to-end tests with mihomo, the core of most Clash apps, which CI downloads: it gets to
//! Wormway with what the subscription says, and Wormway gets to it with its outbounds. Without it,
//! as on most machines, the tests pass without doing anything, unless `WORMWAY_REQUIRE_MIHOMO` is
//! set.
#![cfg(unix)]

#[allow(dead_code, reason = "these tests need less of it")]
mod common;

use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use wormway_testing::free_port;

use crate::common::{PATIENCE, Wormway, get, temp_config, write_certificate};

/// Names the program.
const MIHOMO_ENV: &str = "WORMWAY_MIHOMO";
/// Set where it must be there, so that the tests cannot pass without it.
const REQUIRE_ENV: &str = "WORMWAY_REQUIRE_MIHOMO";
/// What every configuration of Wormway here begins with.
const START: &str = r#"
version = 1
[config]
source = "file"
[admin]
listen = "127.0.0.1:0"
[dns]
hosts = { "site.test" = ["127.0.0.1"] }
[certificates.site]
cert = "site.crt"
key = "site.key"
"#;
/// The password of alice, whatever the protocol.
const PASSWORD: &str = "aB3dE5fG7hJ9kLmNpQrStUvW";
/// Keys for the methods of Shadowsocks 2022.
const KEYS: [&str; 2] = [
    "AAECAwQFBgcICQoLDA0ODw==",
    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
];

/// Returns the program, or `None` where there is none.
fn mihomo() -> Option<PathBuf> {
    let program = std::env::var_os(MIHOMO_ENV);
    if program.is_none() {
        let is_required = std::env::var_os(REQUIRE_ENV).is_some();
        assert!(!is_required, "{MIHOMO_ENV} must name mihomo");
        eprintln!("skipped: {MIHOMO_ENV} does not name mihomo");
    }
    program.map(Into::into)
}

/// mihomo while it runs.
struct Mihomo {
    /// The process.
    child: Child,
    /// What it says.
    log: PathBuf,
}

impl Mihomo {
    /// Starts `program` with `config` in `dir`, and returns once it gets others to `site`. It listens
    /// some time before that, and hangs up on everybody until then.
    fn start(program: &Path, dir: &Path, mut config: Value, site: SocketAddr) -> Self {
        let port = free_port();
        let straight = json!({ "name": "straight", "type": "mixed", "listen": "127.0.0.1",
                               "port": port, "proxy": "DIRECT" });
        let listeners = config["listeners"].as_array_mut();
        listeners.expect("its listeners").push(straight);
        // JSON is YAML too.
        let file = dir.join("mihomo.yaml");
        std::fs::write(&file, config.to_string()).expect("write the configuration of mihomo");
        let log = dir.join("mihomo.log");
        let output = File::create(&log).expect("create the log of mihomo");
        let mut command = Command::new(program);
        command.arg("-d").arg(dir).arg("-f").arg(file);
        command.stdout(output.try_clone().expect("the same log"));
        let child = command.stderr(output).spawn().expect("start mihomo");
        let mihomo = Self { child, log };
        let deadline = Instant::now() + PATIENCE;
        while !leads_to(site, port) {
            assert!(Instant::now() < deadline, "mihomo leads nowhere");
            thread::sleep(Duration::from_millis(20));
        }
        mihomo
    }
}

impl Drop for Mihomo {
    /// Stops it, and shows what it has said if a test has failed.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if thread::panicking() {
            let log = std::fs::read_to_string(&self.log).unwrap_or_default();
            eprintln!("mihomo said:\n{log}");
        }
    }
}

/// Binds a port that is free over TCP and over UDP.
fn bind() -> (TcpListener, UdpSocket, SocketAddr) {
    loop {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("local address");
        if let Ok(socket) = UdpSocket::bind(address) {
            return (listener, socket, address);
        }
    }
}

/// Starts a destination that sends back whatever it gets, over TCP and over UDP.
fn site() -> SocketAddr {
    let (listener, socket, address) = bind();
    thread::spawn(move || {
        for stream in listener.incoming().map_while(Result::ok) {
            thread::spawn(move || std::io::copy(&mut &stream, &mut &stream));
        }
    });
    thread::spawn(move || {
        let mut room = vec![0; 65536];
        while let Ok((length, from)) = socket.recv_from(&mut room) {
            let _ = socket.send_to(&room[..length], from);
        }
    });
    address
}

/// Asks the SOCKS5 proxy on `port` for `command` with `destination`, and returns the connection
/// and the port in the reply.
fn ask(port: u16, command: u8, destination: &[u8]) -> (TcpStream, u16) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to the proxy");
    let limited = stream.set_read_timeout(Some(PATIENCE));
    limited.expect("set the read timeout");
    let mut reply = [0; 12];
    stream.write_all(&[5, 1, 0]).expect("greet the proxy");
    stream.read_exact(&mut reply[..2]).expect("its answer");
    let request = [&[5, command, 0], destination].concat();
    stream.write_all(&request).expect("ask the proxy");
    stream.read_exact(&mut reply[2..]).expect("its reply");
    assert_eq!(reply[..6], [5, 0, 5, 0, 0, 1], "the proxy does not agree");
    (stream, u16::from_be_bytes([reply[10], reply[11]]))
}

/// Whether the SOCKS5 proxy on `port` gets a byte to `site` and back.
fn leads_to(site: SocketAddr, port: u16) -> bool {
    let exchange = || {
        let mut stream = TcpStream::connect(("127.0.0.1", port))?;
        stream.set_read_timeout(Some(PATIENCE))?;
        let mut answers = [0; 13];
        stream.write_all(&[5, 1, 0])?;
        stream.read_exact(&mut answers[..2])?;
        let to = site.port().to_be_bytes();
        stream.write_all(&[&[5, 1, 0, 1, 127, 0, 0, 1], &to[..]].concat())?;
        stream.read_exact(&mut answers[2..12])?;
        stream.write_all(b"?")?;
        stream.read_exact(&mut answers[12..])
    };
    exchange().is_ok()
}

/// Gets to `site` through the SOCKS5 proxy on `port`, which leads there by `way`: by name over TCP,
/// and with datagrams. Everything that is sent comes back.
fn goes_through(way: &str, port: u16, site: SocketAddr) {
    println!("{way}");
    let to = site.port().to_be_bytes();
    let (mut stream, _) = ask(port, 1, &[&[3, 9], &b"site.test"[..], &to].concat());
    let bytes: Vec<u8> = (0..1 << 20).map(|at: u32| (at % 251) as u8).collect();
    let (mut writer, sent) = (stream.try_clone().expect("the same"), bytes.clone());
    let sending = thread::spawn(move || writer.write_all(&sent));
    let mut received = vec![0; bytes.len()];
    let read = stream.read_exact(&mut received);
    read.unwrap_or_else(|error| panic!("{way}: {error}"));
    assert!(received == bytes, "{way}: something else comes back");
    sending.join().expect("no panic").expect("send");

    // The proxy forgets the client once this connection ends.
    let (_open, relay) = ask(port, 3, &[1, 0, 0, 0, 0, 0, 0]);
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let limited = socket.set_read_timeout(Some(PATIENCE));
    limited.expect("set the read timeout");
    // The last one comes in several packets. Newer versions of mihomo pass on no more than 4096 bytes
    // at once with Hysteria 2, as Hysteria itself does.
    for size in [1, 1200, 4000] {
        let datagram = [&[0, 0, 0, 1, 127, 0, 0, 1], &to[..], &bytes[..size]].concat();
        let sent = socket.send_to(&datagram, ("127.0.0.1", relay));
        sent.expect("send a datagram");
        let mut room = [0; 9000];
        let received = socket.recv(&mut room);
        let length = received.unwrap_or_else(|error| panic!("{way}: {size}: {error}"));
        assert!(room[..length] == datagram, "{way}: {size}: another one");
    }
}

/// Everything that a subscription tells apps made of mihomo works, for every protocol: connections
/// and datagrams get to their destinations.
#[test]
fn takes_mihomo_in() {
    let Some(program) = mihomo() else {
        return;
    };
    let tls = "tls = { certificates = [\"site\"] }";
    let shadowsocks = |settings: &str| {
        format!("protocol = \"shadowsocks\"\nshadowsocks = {{ method = {settings} }}")
    };
    let listeners = [
        (
            "ss-128",
            shadowsocks(&format!(
                "\"2022-blake3-aes-128-gcm\", key = \"{}\"",
                KEYS[0]
            )),
        ),
        (
            "ss-256",
            shadowsocks(&format!(
                "\"2022-blake3-aes-256-gcm\", key = \"{}\"",
                KEYS[1]
            )),
        ),
        ("ss-aes", shadowsocks("\"aes-256-gcm\"")),
        ("ss-chacha", shadowsocks("\"chacha20-ietf-poly1305\"")),
        ("trojan", format!("protocol = \"trojan\"\n{tls}")),
        ("vless", format!("protocol = \"vless\"\n{tls}")),
        ("hysteria", format!("protocol = \"hysteria2\"\n{tls}")),
        (
            "hidden",
            format!(
                "protocol = \"hysteria2\"\n{tls}\nhysteria2 = {{ salamander = \"hide & seek\" }}"
            ),
        ),
    ];
    let mut text = format!(
        r#"{START}
        [consumers.alice]
        password = "{PASSWORD}"
        [listeners.web]
        listen = ["127.0.0.1:0"]
        protocol = "http"
        [routes.sub]
        listeners = ["web"]
        match = {{ paths = ["/sub/"] }}
        subscription = {{ host = "127.0.0.1" }}
        [listeners.secure]
        listen = ["127.0.0.1:{}"]
        protocol = "http"
        {tls}
        "#,
        free_port()
    );
    for (name, settings) in &listeners {
        let port = free_port();
        text.push_str(&format!(
            "[listeners.{name}]\nlisten = [\"127.0.0.1:{port}\"]\nproxy = {{ private_networks = true }}\n{settings}\n"
        ));
    }
    for protocol in ["trojan", "vless"] {
        text.push_str(&format!(
            "[listeners.{protocol}-ws]\nprotocol = \"{protocol}\"\nproxy = {{ private_networks = true }}\n\
             [routes.{protocol}]\nlisteners = [\"secure\"]\nmatch = {{ paths = [\"/{protocol}\"] }}\nproxy = \"{protocol}-ws\"\n"
        ));
    }
    let path = temp_config("interop-takes-mihomo-in", &text);
    let dir = path.parent().expect("directory");
    write_certificate(dir, "site");
    let mut wormway = Wormway::start_with_env(&path, &[("WORMWAY_ADMIN_TOKEN", "secret")]);
    let web = wormway.listener_addr("web");
    let admin = wormway.admin_addr();
    wormway.wait_for("Wormway is ready");

    let (status, links) = get(&admin, "/api/v1/consumers/alice/links", Some("secret"));
    assert_eq!(status, 200, "{links}");
    let links: Value = serde_json::from_str(&links).expect("JSON");
    let url = links["subscriptions"][0]["url"].as_str().expect("a URL");
    let (_, token) = url.rsplit_once('/').expect("a token");
    let (status, profile) = get(&web, &format!("/sub/{token}?format=clash"), None);
    assert_eq!(status, 200, "{profile}");
    let lines = profile.lines().skip_while(|line| *line != "proxies:");
    let proxies = lines.skip(1).map_while(|line| line.strip_prefix("  - "));
    let proxies = proxies.map(|proxy| serde_json::from_str(proxy).expect("JSON"));
    let proxies: Vec<Value> = proxies.collect();
    let names = proxies.iter().map(|proxy| proxy["name"].as_str());
    let names: Vec<_> = names.map(|name| name.expect("a name")).collect();
    let told = listeners.iter().map(|(name, _)| *name);
    let mut told: Vec<_> = told.chain(["trojan-ws", "vless-ws"]).collect();
    told.sort_unstable();
    assert_eq!(names, told);

    // One way in for each of them.
    let ways: Vec<_> = names.iter().map(|name| (*name, free_port())).collect();
    let entrances = ways.iter().map(|(name, port)| {
        json!({ "name": format!("to-{name}"), "type": "mixed", "listen": "127.0.0.1",
                "port": port, "udp": true, "proxy": name })
    });
    let entrances: Vec<_> = entrances.collect();
    let config = json!({ "log-level": "debug", "ipv6": false,
                         "proxies": proxies, "listeners": entrances });
    let site = site();
    let _mihomo = Mihomo::start(&program, dir, config, site);
    for (name, port) in ways {
        goes_through(name, port, site);
    }
}

/// Outbounds get to every kind of server that mihomo can be, with connections and datagrams.
#[test]
fn gets_through_mihomo() {
    let Some(program) = mihomo() else {
        return;
    };
    let ss = |cipher: &str, password: &str| {
        let inbound = json!({ "type": "shadowsocks", "cipher": cipher, "password": password });
        let outbound = format!(
            "protocol = \"shadowsocks\"\nmethod = \"{cipher}\"\npassword = \"{password}\"\n"
        );
        (inbound, outbound)
    };
    // What it takes in besides, and what an outbound needs for that.
    let inside = |protocol: &str, users: Value, more: Value, settings: &str| {
        let mut inbound = json!({ "type": protocol, "users": users,
                                  "certificate": "./site.crt", "private-key": "./site.key" });
        let fields = inbound.as_object_mut().expect("an object");
        fields.extend(more.as_object().expect("an object").clone());
        let outbound = format!(
            "protocol = \"{protocol}\"\npassword = \"{PASSWORD}\"\n\
             tls = {{ ca = \"site.crt\", sni = \"wormway.test\" }}\n{settings}\n"
        );
        (inbound, outbound)
    };
    let trojan = json!([{ "username": "alice", "password": PASSWORD }]);
    // The one that apps make from the password, as Wormway does.
    let vless = json!([{ "username": "alice", "uuid": "7288769b-26a8-57ca-ac4d-d1b3d9d885aa" }]);
    let hysteria = json!({ "alice": PASSWORD });
    let ws = json!({ "ws-path": "/ws" });
    let hidden = json!({ "obfs": "salamander", "obfs-password": "hide & seek" });
    let servers = [
        ("ss-128", ss("2022-blake3-aes-128-gcm", KEYS[0])),
        ("ss-256", ss("2022-blake3-aes-256-gcm", KEYS[1])),
        ("ss-aes", ss("aes-128-gcm", PASSWORD)),
        ("ss-chacha", ss("chacha20-ietf-poly1305", PASSWORD)),
        ("trojan", inside("trojan", trojan.clone(), json!({}), "")),
        (
            "trojan-ws",
            inside(
                "trojan",
                trojan,
                ws.clone(),
                "websocket = { path = \"/ws\" }",
            ),
        ),
        ("vless", inside("vless", vless.clone(), json!({}), "")),
        (
            "vless-ws",
            inside(
                "vless",
                vless,
                ws,
                "websocket = { path = \"/ws\", early_data = \"2KiB\" }",
            ),
        ),
        (
            "hysteria",
            inside("hysteria2", hysteria.clone(), json!({}), ""),
        ),
        (
            "hidden",
            inside(
                "hysteria2",
                hysteria,
                hidden,
                "hysteria2 = { salamander = \"hide & seek\" }",
            ),
        ),
    ];
    let (mut text, mut entrances) = (START.to_owned(), Vec::new());
    for (name, (mut inbound, outbound)) in servers.clone() {
        let port = free_port();
        inbound["name"] = json!(name);
        inbound["listen"] = json!("127.0.0.1");
        inbound["port"] = json!(port);
        entrances.push(inbound);
        text.push_str(&format!(
            "[listeners.{name}]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"socks5\"\nproxy = {{ auth = false }}\n\
             [rules.{name}]\nmatch = {{ listeners = [\"{name}\"] }}\noutbound = \"{name}\"\n\
             [outbounds.{name}]\naddress = \"127.0.0.1:{port}\"\n{outbound}\n"
        ));
    }
    let path = temp_config("interop-gets-through-mihomo", &text);
    let dir = path.parent().expect("directory");
    write_certificate(dir, "site");
    let config = json!({ "log-level": "debug", "ipv6": false, "mode": "direct",
                         "hosts": { "site.test": "127.0.0.1" }, "listeners": entrances });
    let site = site();
    let _mihomo = Mihomo::start(&program, dir, config, site);
    let mut wormway = Wormway::start(&path);
    wormway.wait_for("Wormway is ready");
    let log = wormway.drain();
    for (name, _) in &servers {
        let listening = format!("listening listener={name} addr=");
        let line = log.iter().find_map(|line| line.split_once(&listening));
        let (_, address) = line.expect("it listens");
        let address = address.split_whitespace().next();
        let address: SocketAddr = address.and_then(|at| at.parse().ok()).expect("its address");
        goes_through(name, address.port(), site);
    }
}
