//! What consumers are told, with the accounts and the certificates of a configuration in effect.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use http::{HeaderMap, HeaderValue};
use rcgen::{CertificateParams, DnType, Issuer, KeyPair};
use tempfile::TempDir;
use tokio::runtime::Handle;
use wormway_accounts::Accounts;
use wormway_core::config::{Config, Name, PublicHost};
use wormway_runtime::{Engine, Server, Services, ShareReport, SharesReport};
use wormway_share::{Answer, Asked, Refusal, Shares, Subscription, TunnelLink};
use wormway_tls::{Certificates, fingerprint};

/// Consumers of every kind, and certificates.
const PEOPLE: &str = r#"
    [consumers.alice]
    password = "correct horse"
    quota = { traffic = "1GiB" }
    [consumers.bob]
    uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
    [consumers.carol]
    password_hash = "$2y$05$atrG/e30xORMbAv1bZIkc.h3rExQKJ.8OeGA.FH5MZmlRoe1gClGC"
    [consumers.dave]
    password = "battery staple"
    enabled = false
    [consumers.erin]
    password = "long gone"
    expires_at = "2020-01-02T03:04:05Z"
    [certificates.own]
    cert = "own.pem"
    key = "own.key"
    [certificates.signed]
    cert = "signed.pem"
    key = "signed.key"
    [certificates.wild]
    cert = "wild.pem"
    key = "wild.key"
"#;

/// A listener with each protocol of the proxies.
const LISTENERS: &str = r#"
    [listeners.http]
    listen = ["0.0.0.0:8080"]
    protocol = "http_proxy"
    access = { allow = ["10.0.0.0/8"] }
    proxy = { auth = false }
    [listeners.hy]
    listen = ["0.0.0.0:443"]
    protocol = "hysteria2"
    tls = { certificates = ["own"] }
    hysteria2 = { salamander = { file = "salamander" } }
    [listeners.inside]
    listen = ["127.0.0.1:9443"]
    protocol = "trojan"
    tls = { certificates = ["own"] }
    [listeners.socks]
    listen = ["0.0.0.0:1080"]
    protocol = "mixed"
    [listeners.ss]
    listen = ["0.0.0.0:8388"]
    protocol = "shadowsocks"
    shadowsocks = { key = "AAECAwQFBgcICQoLDA0ODw==" }
    [listeners.trojan]
    listen = ["0.0.0.0:443"]
    protocol = "trojan"
    tls = { certificates = ["signed", "own"] }
    proxy = { consumers = ["alice", "erin"] }
    [listeners.vless]
    listen = ["0.0.0.0:8443"]
    protocol = "vless"
    tls = { certificates = ["wild"] }
"#;

/// A configuration in effect, as far as sharing goes.
struct World {
    /// Its files.
    dir: TempDir,
    /// Runs the engines of the accounts and the certificates.
    server: Server,
    /// What is tested.
    shares: Shares,
}

/// Returns the configuration with `text`.
fn config(text: &str) -> Config {
    Config::from_toml(&format!("version = 1\n{text}")).expect("a sound configuration")
}

/// Writes certificate `name` for `hosts` to `dir`, signed by itself or by `issuer`, and returns its
/// fingerprint as hex digits.
fn write_certificate(
    dir: &Path,
    name: &str,
    hosts: &[&str],
    issuer: Option<&Issuer<'_, KeyPair>>,
) -> String {
    let key = KeyPair::generate().expect("a key");
    let hosts: Vec<_> = hosts.iter().map(ToString::to_string).collect();
    let mut params = CertificateParams::new(hosts).expect("names");
    params.distinguished_name.push(DnType::CommonName, name);
    let certificate = match issuer {
        Some(issuer) => params.signed_by(&key, issuer),
        None => params.self_signed(&key),
    };
    let certificate = certificate.expect("a certificate");
    let write = |ending: &str, text: String| {
        std::fs::write(dir.join(format!("{name}.{ending}")), text).expect("write");
    };
    write("pem", certificate.pem());
    write("key", key.serialize_pem());
    let hash = fingerprint(certificate.der());
    hash.bytes().iter().map(|b| format!("{b:02x}")).collect()
}

impl World {
    /// Puts the people in effect, and `rest`, the listeners and the routes.
    async fn new(rest: &str) -> Self {
        let dir = tempfile::tempdir().expect("a directory");
        let key = KeyPair::generate().expect("a key");
        let mut authority = CertificateParams::new(Vec::<String>::new()).expect("no names");
        let name = &mut authority.distinguished_name;
        name.push(DnType::CommonName, "An authority");
        let issuer = Issuer::new(authority, key);
        write_certificate(dir.path(), "own", &["own.test"], None);
        write_certificate(dir.path(), "signed", &["signed.test"], Some(&issuer));
        write_certificate(dir.path(), "wild", &["*.wild.test"], Some(&issuer));
        std::fs::write(dir.path().join("salamander"), "hide & seek\n").expect("write");

        let mut services = Services::new();
        let certificates = Certificates::new(dir.path());
        certificates.register(&mut services);
        let accounts = Accounts::new(dir.path());
        accounts.register(&mut services);
        let shares = Shares::new(accounts, certificates);
        // Without listeners, which would take addresses of this machine.
        let server = Server::start(Handle::current(), services, config(PEOPLE)).await;
        let world = Self {
            dir,
            server: server.expect("start"),
            shares,
        };
        world.apply(PEOPLE, rest).await;
        world
    }

    /// Puts the consumers and certificates of `people` in effect, and `rest`.
    async fn apply(&self, people: &str, rest: &str) {
        self.server.apply(config(people)).await.expect("apply");
        let config = config(&format!("{people}\n{rest}"));
        let staged = self.shares.prepare(&config).await;
        staged.expect("nothing wrong").commit();
    }

    /// Returns what consumer `name` is told when `host` leads to the listeners.
    fn share(&self, name: &str, host: Option<&str>) -> Option<ShareReport> {
        let name: Name = name.parse().expect("a name");
        let host: Option<PublicHost> = host.map(|host| host.parse().expect("a host"));
        self.shares.share(&name, host.as_ref())
    }

    /// Returns the links of consumer `name` at `host`, by listener.
    fn links(&self, name: &str, host: &str) -> Vec<(String, String)> {
        let report = self.share(name, Some(host)).expect("a consumer");
        let links = report.links.into_iter();
        links
            .map(|link| (link.listener.to_string(), link.url))
            .collect()
    }

    /// Returns the token of consumer `name`.
    fn token(&self, name: &str) -> String {
        let report = self.share(name, Some("example.com")).expect("a consumer");
        let url = &report.subscriptions.first().expect("a subscription").url;
        url.rsplit('/').next().expect("a token").to_owned()
    }

    /// Reads the subscription of route `sub` with these settings.
    async fn load(&self, settings: &str) -> Result<Subscription, Vec<String>> {
        let settings = toml::from_str(settings).expect("settings");
        let route = "sub".parse().expect("a name");
        let loaded = Subscription::load(&route, &settings, self.dir.path()).await;
        loaded.map_err(|issues| issues.into_iter().map(|issue| issue.path).collect())
    }

    /// Fetches `target` from `example.com:8443` with the subscription, as app `agent`.
    fn fetch(
        &self,
        subscription: &Subscription,
        target: &str,
        agent: &'static str,
    ) -> Result<Answer, Refusal> {
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", HeaderValue::from_static(agent));
        headers.insert("accept", HeaderValue::from_static("text/html,*/*"));
        headers.insert(
            "accept-language",
            HeaderValue::from_static("zh-CN,en;q=0.5"),
        );
        let (path, query) = match target.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (target, None),
        };
        self.shares.answer(
            subscription,
            &Asked {
                scheme: "https",
                authority: Some("example.com:8443"),
                path,
                query,
                headers: &headers,
                from: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            },
        )
    }
}

/// Returns the header `name` of `answer`.
fn header<'a>(answer: &'a Answer, name: &str) -> Option<&'a str> {
    let mut headers = answer.headers.iter();
    let (_, value) = headers.find(|(known, _)| known.eq_ignore_ascii_case(name))?;
    value.to_str().ok()
}

/// Returns the content of `answer` as text.
fn text(answer: &Answer) -> &str {
    std::str::from_utf8(&answer.content).expect("text")
}

/// Everybody is told of the listeners that they may use, as far as they have what those ask for.
#[tokio::test]
async fn tells_everybody_what_is_theirs() {
    let world = World::new(LISTENERS).await;
    let own = {
        let pem = std::fs::read(world.dir.path().join("own.pem")).expect("read");
        let der = pem_to_der(&pem);
        let hash = fingerprint(&der);
        hash.bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let link = |listener: &str, url: &str| (listener.to_owned(), url.to_owned());
    let http = link("http", "http://example.com:8080#http");
    let alice = [
        http.clone(),
        link(
            "hy",
            &format!(
                "hysteria2://correct%20horse@example.com:443/?sni=own.test&obfs=salamander&obfs-password=hide%20%26%20seek&pinSHA256={own}#hy"
            ),
        ),
        link(
            "socks",
            "socks5://alice:correct%20horse@example.com:1080#socks",
        ),
        link(
            "ss",
            "ss://2022-blake3-aes-128-gcm:AAECAwQFBgcICQoLDA0ODw%3D%3D%3AUSERKEY@example.com:8388#ss",
        ),
        link(
            "trojan",
            "trojan://correct%20horse@example.com:443?security=tls&sni=signed.test&type=tcp#trojan",
        ),
        link(
            "vless",
            "vless://9c5a6b2f-0000-5000-8000-000000000000@example.com:8443?encryption=none&security=tls&sni=www.wild.test&type=tcp#vless",
        ),
    ];
    let told = world.links("alice", "example.com");
    assert_eq!(told.len(), alice.len());
    for ((listener, told), (expected_at, expected)) in told.iter().zip(&alice) {
        assert_eq!(listener, expected_at);
        match listener.as_str() {
            // The keys that come from passwords are for the tests of the protocols.
            "ss" => {
                let (start, end) = expected.split_once("USERKEY").expect("both ends");
                assert!(told.starts_with(start) && told.ends_with(end), "{told}");
            }
            "vless" => {
                let (_, end) = expected.split_once('@').expect("both ends");
                assert!(told.ends_with(end), "{told}");
            }
            _ => assert_eq!(told, expected),
        }
    }
    // Only VLESS knows people by a UUID, and only the open proxy asks for nothing.
    let bob = world.links("bob", "example.com");
    assert_eq!(bob[0], http);
    assert_eq!(bob[1].0, "vless");
    assert!(
        bob[1]
            .1
            .starts_with("vless://b831381d-6324-4d53-ad4f-8cda48b30811@")
    );
    assert_eq!(bob.len(), 2);
    assert_eq!(world.links("carol", "example.com"), [http]);
    let erin: Vec<_> = world.links("erin", "example.com");
    assert!(erin.iter().any(|(listener, _)| listener == "trojan"));
    let dave: Vec<_> = world.links("dave", "example.com");
    assert!(!dave.iter().any(|(listener, _)| listener == "trojan"));
    assert_eq!(world.share("frank", None), None);
}

/// Puts the example in effect whose configuration is `text`, as far as sharing goes.
async fn follow(world: &World, text: &str) {
    let example = Config::from_toml(text).expect("a sound configuration");
    let mut people = example.clone();
    people.listeners.clear();
    people.routes.clear();
    people.upstreams.clear();
    people.outbounds.clear();
    world.server.apply(people).await.expect("apply");
    let staged = world.shares.prepare(&example).await;
    staged.expect("nothing wrong").commit();
}

/// The example with a tunnel has the machine use the link that its other files say.
#[tokio::test]
async fn understands_the_example_with_a_tunnel() {
    let world = World::new("").await;
    let text = include_str!("../../examples/reverse-tunnel/wormway.toml");
    follow(&world, text).await;
    let report = world.shares.invite(&"home".parse().unwrap(), None);
    let links = report.expect("an outbound for machines").links;
    let [link] = &links[..] else {
        panic!("other links: {links:?}");
    };
    let readme = include_str!("../../examples/reverse-tunnel/README.md");
    let command = format!("WORMWAY_TUNNEL='{}' \\\n", link.url);
    assert!(readme.contains(&command), "{command}");

    let machine = include_str!("../../examples/reverse-tunnel/machine.toml");
    let machine = Config::from_toml(machine).expect("a sound configuration");
    let tunnel = &machine.tunnels[&"server".parse::<Name>().unwrap()];
    let link: TunnelLink = link.url.parse().unwrap();
    assert_eq!(&link.into_tunnel(tunnel.allow.clone()), tunnel);
}

/// The example with encrypted proxies tells of each of its ways in, and of the subscription, all at
/// the address of the website that they are behind.
#[tokio::test]
async fn understands_the_example() {
    let world = World::new("").await;
    let text = include_str!("../../examples/encrypted-proxies/wormway.toml");
    follow(&world, text).await;

    let report = world.share("alice", None).expect("a consumer");
    let subscription = &report.subscriptions[0].url;
    assert!(
        subscription.starts_with("https://example.com/sub/"),
        "{subscription}"
    );
    let links = report.links.iter();
    let links: Vec<_> = links
        .map(|link| (link.listener.as_str(), &*link.url))
        .collect();
    let [
        ("hysteria", hysteria),
        ("trojan", trojan),
        ("websocket", websocket),
    ] = links[..]
    else {
        panic!("other links: {links:?}");
    };
    assert_eq!(
        hysteria,
        "hysteria2://change-me-alice@example.com:443/?sni=example.com#hysteria"
    );
    assert_eq!(
        trojan,
        "trojan://change-me-alice@example.com:443?security=tls&sni=example.com&type=tcp#trojan"
    );
    assert!(
        websocket.contains("@example.com:443?encryption=none&security=tls&"),
        "{websocket}"
    );
    assert!(
        websocket.contains("&type=ws&host=example.com&path=%2Flive-"),
        "{websocket}"
    );
}

/// Reads the certificate in `pem`.
fn pem_to_der(pem: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let text = std::str::from_utf8(pem).expect("text");
    let lines = text.lines().filter(|line| !line.starts_with("-----"));
    let joined: String = lines.collect();
    let der = base64::engine::general_purpose::STANDARD.decode(joined);
    der.expect("Base64")
}

/// Clients expect the certificate that the listener presents for the host that they connect to,
/// and are told what it is only if nobody else vouches for it. A listener that only this machine
/// gets to is told of only if that is where the client is.
#[tokio::test]
async fn tells_what_to_expect() {
    let world = World::new(LISTENERS).await;
    let trojan = |host: &str| {
        let links = world.links("alice", host).into_iter();
        let mut links = links.filter(|(listener, _)| listener == "trojan");
        links.next().expect("a link").1
    };
    assert!(trojan("signed.test").contains("?security=tls&sni=signed.test&type=tcp#"));
    let own = trojan("own.test");
    assert!(own.contains("&sni=own.test&pcs="), "{own}");
    assert!(trojan("203.0.113.7").contains("@203.0.113.7:443?security=tls&sni=signed.test&type"));
    assert!(trojan("2001:db8::1").contains("@[2001:db8::1]:443?"));

    let inside = |host: &str| {
        let links = world.links("alice", host);
        links.iter().any(|(listener, _)| listener == "inside")
    };
    assert!(inside("127.0.0.1"));
    assert!(!inside("example.com"));
}

/// Links hold what each listener asks for, and nothing where one asks for nothing.
#[tokio::test]
async fn tells_what_to_show() {
    let world = World::new(
        r#"
        [certificates.soon]
        acme = { domains = ["*.soon.test", "soon.test"], challenge = "dns-01", dns = { provider = "cloudflare", api_token = { env = "TOKEN" } } }
        [listeners.mixed]
        listen = ["127.0.0.1:1080", "192.0.2.5:1080"]
        protocol = "mixed"
        tls = { certificates = ["soon"] }
        [listeners.old]
        listen = ["0.0.0.0:8388"]
        protocol = "shadowsocks"
        shadowsocks = { method = "aes-128-gcm" }
        [listeners.shared]
        listen = ["0.0.0.0:8389"]
        protocol = "shadowsocks"
        shadowsocks = { key = "AAECAwQFBgcICQoLDA0ODw==" }
        access = { allow = ["10.0.0.0/8"] }
        proxy = { auth = false }
        [listeners.trojan]
        listen = ["0.0.0.0:443"]
        protocol = "trojan"
        tls = { certificates = ["soon"] }
        "#,
    )
    .await;
    let shared =
        "ss://2022-blake3-aes-128-gcm:AAECAwQFBgcICQoLDA0ODw%3D%3D@example.com:8389#shared";
    let links = |name: &str| {
        let links = world.links(name, "example.com").into_iter();
        links.map(|(_, url)| url).collect::<Vec<_>>()
    };
    let old = "ss://YWVzLTEyOC1nY206Y29ycmVjdCBob3JzZQ@example.com:8388#old";
    assert_eq!(
        links("alice"),
        [
            "https://alice:correct%20horse@example.com:1080#mixed",
            old,
            shared,
            "trojan://correct%20horse@example.com:443?security=tls&sni=soon.test&type=tcp#trojan",
        ]
    );
    assert_eq!(links("carol"), [shared]);
}

/// Listeners with public addresses are told of at each of them, whatever host was asked for, and
/// apps can tell them apart.
#[tokio::test]
async fn tells_of_every_public_address() {
    let world = World::new(
        r#"
        [listeners.hy]
        listen = ["0.0.0.0:443"]
        protocol = "hysteria2"
        tls = { certificates = ["signed"] }
        public = ["signed.test:443,20000-30000"]
        [listeners.trojan]
        listen = ["127.0.0.1:10443"]
        protocol = "trojan"
        tls = { certificates = ["signed"] }
        public = [
            "signed.test:443",
            { address = "relay.test:20443", name = "Relay & more" },
            "203.0.113.7",
            { address = "other.test", name = "hy" },
        ]
        "#,
    )
    .await;
    for host in [None, Some("example.com")] {
        let report = world.share("alice", host).expect("a consumer");
        let links: Vec<_> = report.links.iter().map(|link| link.url.as_str()).collect();
        assert_eq!(
            links,
            [
                "hysteria2://correct%20horse@signed.test:443/?sni=signed.test&mport=443%2C20000-30000#hy",
                "trojan://correct%20horse@signed.test:443?security=tls&sni=signed.test&type=tcp#trojan%20%28signed.test%29",
                "trojan://correct%20horse@relay.test:20443?security=tls&sni=signed.test&type=tcp#Relay%20%26%20more",
                "trojan://correct%20horse@203.0.113.7:10443?security=tls&sni=signed.test&type=tcp#trojan%20%28203.0.113.7%29",
                "trojan://correct%20horse@other.test:10443?security=tls&sni=signed.test&type=tcp#hy%202",
            ]
        );
        assert!(report.links.iter().all(|link| link.code.is_some()));
    }
}

/// Routes that lead to a proxy are ways in as well, for the host and the path that they go by, over
/// TLS if there is some. A CDN in front of them has certificates of its own, so apps only expect
/// those of the listener if nothing is said about other addresses.
#[tokio::test]
async fn tells_of_the_ways_through_routes() {
    let world = World::new("").await;
    let own = std::fs::read(world.dir.path().join("own.pem")).expect("read");
    let own = fingerprint(&pem_to_der(&own)).to_string();
    let own = own.strip_prefix("sha256:").expect("a hash");
    // What comes behind the credentials of each link.
    let links = async |rest: &str, host: Option<&str>| -> Vec<String> {
        world.apply(PEOPLE, rest).await;
        let report = world.share("alice", host).expect("a consumer");
        let links = report.links.into_iter().map(|link| link.url);
        links
            .map(|url| url.split_once('@').expect("credentials").1.to_owned())
            .collect()
    };
    let example = Some("example.com");
    let ws = |host: &str, path: &str| format!("type=ws&host={host}&path=%2F{path}%3Fed%3D2048");

    // One without addresses, whose own public ones lead to the route, one that is there for any
    // host, and one that has an address as well, which its public one leads to.
    let site = r#"
        [listeners.plain]
        listen = ["0.0.0.0:80"]
        protocol = "http"
        [listeners.site]
        listen = ["0.0.0.0:443"]
        protocol = "http"
        tls = { certificates = ["own"] }
        [listeners.cdn]
        protocol = "vless"
        public = ["www.site.test", { address = "104.16.0.1:2053", name = "Fast" }]
        [listeners.chat]
        protocol = "vless"
        [listeners.trojan]
        listen = ["0.0.0.0:8443"]
        public = ["direct.test"]
        protocol = "trojan"
        tls = { certificates = ["signed"] }
        [routes.a]
        match = { hosts = ["www.site.test"], paths = ["/cdn"] }
        proxy = "cdn"
        [routes.b]
        match = { paths = ["/my chat/"] }
        proxy = "chat"
        [routes.c]
        match = { hosts = ["*.site.test", "own.test"], paths = [{ regex = "^/x+$" }, { exact = "/t" }] }
        proxy = "trojan"
    "#;
    let cdn = format!(
        "encryption=none&security=tls&sni=www.site.test&{}",
        ws("www.site.test", "cdn")
    );
    let expected = [
        format!("www.site.test:443?{cdn}#cdn%20%28www.site.test%29"),
        format!("104.16.0.1:2053?{cdn}#Fast"),
        format!(
            "example.com:443?encryption=none&security=tls&sni=own.test&pcs={own}&{}#chat",
            ws("example.com", "my%2520chat%2F")
        ),
        "direct.test:8443?security=tls&sni=signed.test&type=tcp#trojan".to_owned(),
        format!(
            "own.test:443?security=tls&sni=own.test&pcs={own}&{}#trojan%20%28WebSocket%29",
            ws("own.test", "t")
        ),
    ];
    assert_eq!(links(site, example).await, expected);

    // What is in front of the listener may end TLS, and nobody is told of what nobody gets to.
    let behind = r#"
        [listeners.web]
        listen = ["127.0.0.1:8080"]
        protocol = "http"
        [listeners.vless]
        protocol = "vless"
        [listeners.trojan]
        protocol = "trojan"
        [routes.a]
        match = { paths = ["/a"] }
        proxy = "vless"
        [routes.b]
        match = { paths = ["/b"] }
        proxy = "trojan"
    "#;
    assert_eq!(links(behind, example).await, Vec::<String>::new());
    let local = links(behind, Some("127.0.0.1")).await;
    let plain = format!("security=none&{}", ws("127.0.0.1", "a"));
    assert_eq!(
        local,
        [format!("127.0.0.1:8080?encryption=none&{plain}#vless")]
    );
    let public = behind.replace(
        "[listeners.vless]",
        "public = [\"c.test:443\"]\n[listeners.vless]",
    );
    let tls = |path| format!("security=tls&sni=c.test&{}", ws("c.test", path));
    let told = links(&public, None).await;
    let vless = format!("c.test:443?encryption=none&{}#vless", tls("a"));
    assert_eq!(told, [format!("c.test:443?{}#trojan", tls("b")), vless]);
    // An address is a host as well, but no name for TLS.
    let address = public.replace("c.test", "203.0.113.7");
    let told = links(&address, None).await;
    let tls = format!("security=tls&{}", ws("203.0.113.7", "b"));
    assert_eq!(told[0], format!("203.0.113.7:443?{tls}#trojan"));

    // Nobody can be told of a host or a path that only patterns describe.
    for hidden in ["hosts = [\"*.c.test\"]", "paths = [{ regex = \"^/a\" }]"] {
        let hidden = public.replace("paths = [\"/a\"]", hidden);
        assert_eq!(links(&hidden, None).await.len(), 1, "{hidden}");
    }
}

/// Machines get a link for every way into a listener for tunnels, which makes the tunnel as it is.
/// Consumers have nothing to do with that.
#[tokio::test]
async fn invites_machines() {
    let world = World::new("").await;
    let own = std::fs::read(world.dir.path().join("own.pem")).expect("read");
    let own = fingerprint(&pem_to_der(&own))
        .to_string()
        .replace(':', "%3A");
    std::fs::write(world.dir.path().join("home"), "correct horse/battery\n").expect("write");
    let rest = r#"
        [listeners.site]
        listen = ["0.0.0.0:443"]
        protocol = "http"
        tls = { certificates = ["own"] }
        [listeners.plain]
        listen = ["0.0.0.0:80"]
        protocol = "http"
        [listeners.agents]
        protocol = "tunnel"
        [listeners.near]
        listen = ["0.0.0.0:7443", "[::]:7443"]
        protocol = "tunnel"
        [listeners.relayed]
        listen = ["0.0.0.0:7444"]
        protocol = "tunnel"
        public = ["relay.test:443", { address = "[2001:db8::1]", name = "Six" }]
        [routes.agents]
        match = { paths = ["/agents"] }
        proxy = "agents"
        [outbounds.home]
        protocol = "tunnel"
        password = { file = "home" }
        [listeners.vless]
        listen = ["0.0.0.0:8443"]
        protocol = "vless"
        tls = { certificates = ["own"] }
        [outbounds.office]
        protocol = "trojan"
        address = "192.0.2.1:443"
        password = "battery staple"
        tls = {}
    "#;
    world.apply(PEOPLE, rest).await;
    let invite = |name: &str, host: &str| {
        let host: Option<PublicHost> = (!host.is_empty()).then(|| host.parse().unwrap());
        world.shares.invite(&name.parse().unwrap(), host.as_ref())
    };
    let links = |host: &str| {
        let report = invite("home", host).expect("an outbound for machines");
        assert_eq!(report.host.expect("a host").to_string(), host);
        let links = report.links.into_iter().map(|link| {
            let read: TunnelLink = link.url.parse().expect("a sound link");
            assert_eq!(read.to_string(), link.url);
            let at = link
                .url
                .strip_prefix("wormway://home:correct%20horse%2Fbattery@");
            let at = at.expect("the login").to_owned();
            (link.listener.to_string(), link.name, at)
        });
        links.collect::<Vec<_>>()
    };
    let link = |listener: &str, name: &str, at: &str| {
        (listener.to_owned(), name.to_owned(), at.to_owned())
    };
    let relayed = [
        link("relayed", "relayed (relay.test)", "relay.test:443"),
        link("relayed", "Six", "[2001:db8::1]:7444"),
    ];
    // The certificate is one that nobody else vouches for, and the route is on both listeners.
    let site = format!("own.test:443?websocket=%2Fagents&pin={own}");
    let mut expected = vec![
        link("agents", "agents", &site),
        link("near", "near", "own.test:7443"),
    ];
    expected.extend(relayed.clone());
    assert_eq!(links("own.test"), expected);
    let site =
        format!("example.com:443?websocket=%2Fagents&host=example.com&sni=own.test&pin={own}");
    expected[0] = link("agents", "agents", &site);
    expected[1] = link("near", "near", "example.com:7443");
    assert_eq!(links("example.com"), expected);

    // Without a host, it is one that a certificate is for.
    assert_eq!(invite("home", ""), invite("home", "own.test"));

    assert_eq!(invite("office", "own.test"), None);
    assert_eq!(invite("nobody", "own.test"), None);
    let links = world.links("alice", "own.test").into_iter();
    let listeners: Vec<_> = links.map(|(listener, _)| listener).collect();
    assert_eq!(listeners, ["vless"]);

    // Routes lead there over TLS only, whoever ends that.
    for (public, expected) in [
        ("[]", None),
        (
            "[\"www.test:443\"]",
            Some("wormway://home:correct%20horse%2Fbattery@www.test:443?websocket=%2Fagents"),
        ),
    ] {
        let rest = format!(
            r#"
            [listeners.plain]
            listen = ["0.0.0.0:80"]
            protocol = "http"
            public = {public}
            [listeners.agents]
            protocol = "tunnel"
            [routes.agents]
            match = {{ paths = ["/agents"] }}
            proxy = "agents"
            [outbounds.home]
            protocol = "tunnel"
            password = {{ file = "home" }}
            "#
        );
        world.apply(PEOPLE, &rest).await;
        let name = "home".parse().unwrap();
        let host = "own.test".parse().unwrap();
        let report = world.shares.invite(&name, Some(&host)).expect("a report");
        let links: Vec<_> = report.links.iter().map(|link| link.url.as_str()).collect();
        assert_eq!(links, Vec::from_iter(expected), "{public}");
    }
}

/// A subscription has the ways through routes that are encrypted, and the others only if it names
/// their listener. The host of a route is one that leads to the machine.
#[tokio::test]
async fn subscribes_to_the_ways_through_routes() {
    let site = r#"
        [listeners.web]
        listen = ["0.0.0.0:80"]
        protocol = "http"
        [listeners.secure]
        listen = ["0.0.0.0:443"]
        protocol = "http"
        tls = { certificates = ["signed"] }
        [listeners.open]
        protocol = "vless"
        [listeners.safe]
        protocol = "vless"
        [routes.a]
        listeners = ["web"]
        match = { hosts = ["a.test"], paths = ["/a"] }
        proxy = "open"
        [routes.b]
        match = { hosts = ["b.test"], paths = ["/b"] }
        proxy = "safe"
        [routes.sub]
        listeners = ["web"]
        match = { paths = ["/sub/"] }
        subscription = {}
    "#;
    let world = World::new(site).await;
    let token = world.token("alice");
    let fetch = async |settings: &str| {
        let subscription = world.load(settings).await.expect("a subscription");
        let answer = world.fetch(&subscription, &format!("/sub/{token}?format=links"), "");
        let links = text(&answer.expect("links")).to_owned();
        let names = links.lines().map(|line| line.rsplit_once('#'));
        let names = names.map(|line| line.expect("a name").1.to_owned());
        names.collect::<Vec<_>>()
    };
    assert_eq!(fetch("").await, ["safe"]);
    let named = fetch("listeners = [\"open\", \"safe\"]").await;
    assert_eq!(named, ["open", "safe"]);
    let host = world.share("alice", None).expect("a consumer").host;
    assert_eq!(host, Some("a.test".parse().expect("a host")));
}

/// The dashboard shows where the subscriptions are: at the host of the route, or the one that
/// leads to the machine, with the port and the path of the route.
#[tokio::test]
async fn tells_where_subscriptions_are() {
    let world = World::new("").await;
    let urls = async |rest: &str, host: Option<&str>| -> Vec<String> {
        world.apply(PEOPLE, rest).await;
        let report = world.share("alice", host).expect("a consumer");
        let urls = report.subscriptions.into_iter().map(|one| one.url);
        urls.map(|url| url.rsplit_once('/').expect("a path").0.to_owned())
            .collect()
    };
    let plain = "[listeners.web]\nlisten = [\"0.0.0.0:80\"]\nprotocol = \"http\"\n";
    let secure = "[listeners.site]\nlisten = [\"0.0.0.0:443\"]\nprotocol = \"http\"\ntls = { certificates = [\"signed\"] }\n";
    let sub = "[routes.sub]\nsubscription = {}\n";
    let example = Some("example.com");
    assert_eq!(
        urls(&format!("{plain}{sub}"), example).await,
        ["http://example.com"]
    );
    assert!(urls(&format!("{plain}{sub}"), None).await.is_empty());
    // Over TLS if there is a way.
    let both = format!("{plain}{secure}{sub}match = {{ paths = [\"/my sub\", \"/b/\"] }}\n");
    assert_eq!(urls(&both, example).await, ["https://example.com/my%20sub"]);
    assert_eq!(urls(&both, None).await, ["https://signed.test/my%20sub"]);
    let hosts = format!("{plain}{sub}match = {{ hosts = [\"*.a.test\", \"b.test\"] }}\n");
    assert_eq!(urls(&hosts, example).await, ["http://b.test"]);
    let wildcard = format!("{plain}{sub}match = {{ hosts = [\"*.a.test\"] }}\n");
    assert!(urls(&wildcard, example).await.is_empty());
    for (public, url) in [
        ("c.test", "http://c.test"),
        ("c.test:8080", "http://c.test:8080"),
        ("c.test:443", "https://c.test"),
        ("[2001:db8::1]:8080", "http://[2001:db8::1]:8080"),
    ] {
        let public = format!("{plain}public = [\"{public}\"]\n{sub}");
        assert_eq!(urls(&public, example).await, [url], "{public}");
    }
    assert!(
        urls(&plain.replace("web", "other"), example)
            .await
            .is_empty()
    );
}

/// Whoever has the token of a consumer gets what is for that one, until the password changes.
/// Nobody who is turned off gets anything, but those who have expired get to know it.
#[tokio::test]
async fn answers_whoever_has_a_token() {
    let sub = "[listeners.web]\nlisten = [\"0.0.0.0:80\"]\nprotocol = \"http\"\n[routes.sub]\nsubscription = {}\n";
    let rest = format!("{LISTENERS}{sub}");
    let world = World::new(&rest).await;
    let subscription = world.load("").await.expect("a subscription");
    let fetch = |target: &str| world.fetch(&subscription, target, "v2rayNG/1.10.29");
    let alice = world.token("alice");
    assert_eq!(alice.len(), 24);
    let answer = fetch(&format!("/sub/{alice}?format=links")).expect("links");
    assert_eq!(answer.consumer.as_str(), "alice");
    // Those that do not encrypt by themselves have to be named, and only this machine gets to the
    // one inside.
    let links: Vec<_> = text(&answer)
        .lines()
        .map(|line| line.rsplit_once('#').expect("a name").1)
        .collect();
    assert_eq!(links, ["hy", "ss", "trojan", "vless"]);
    assert!(text(&answer).contains("@example.com:8388#ss"));

    let bob = fetch(&format!("/{}?format=links", world.token("bob"))).expect("links");
    assert_eq!(text(&bob).lines().count(), 1);
    let erin = fetch(&world.token("erin")).expect("links");
    let usage = header(&erin, "subscription-userinfo").expect("usage");
    assert_eq!(usage, "upload=0; download=0; expire=1577934245");
    assert_eq!(fetch(&world.token("dave")).err(), Some(Refusal::Unknown));
    assert_eq!(
        fetch(&format!("{alice}?format=nope")).err(),
        Some(Refusal::Unreadable)
    );
    assert!(
        world
            .share("carol", Some("example.com"))
            .expect("a consumer")
            .subscriptions
            .is_empty()
    );

    let changed = PEOPLE.replace("correct horse", "correct horses");
    world.apply(&changed, &rest).await;
    assert_eq!(fetch(&alice).err(), Some(Refusal::Unknown));
    assert_ne!(world.token("alice"), alice);
    assert!(fetch(&world.token("alice")).is_ok());
}

/// After several unknown tokens from an address, it gets no more answers for a while, not even
/// with one that is right.
#[tokio::test]
async fn turns_guesses_away() {
    let sub = "[listeners.web]\nlisten = [\"0.0.0.0:80\"]\nprotocol = \"http\"\n[routes.sub]\nsubscription = {}\n";
    let world = World::new(sub).await;
    let subscription = world.load("").await.expect("a subscription");
    let fetch = |token: &str| world.fetch(&subscription, token, "curl/8").err();
    let alice = world.token("alice");
    for _ in 0..20 {
        assert_eq!(fetch(&alice), None);
    }
    for guess in 0..10 {
        assert_eq!(fetch(&format!("guess{guess}")), Some(Refusal::Unknown));
    }
    assert_eq!(fetch("guess"), Some(Refusal::TooManyGuesses));
    assert_eq!(fetch(&alice), Some(Refusal::TooManyGuesses));
}

/// Every app gets the form that it takes, and headers that tell it what to call the subscription,
/// when to come back, and how much is left.
#[tokio::test]
async fn suits_every_app() {
    let sub = "[listeners.web]\nlisten = [\"0.0.0.0:80\"]\nprotocol = \"http\"\n[routes.sub]\nsubscription = {}\n";
    let world = World::new(&format!("{LISTENERS}{sub}")).await;
    let settings = "title = \"我的 <b>代理</b>\"\nlisteners = [\"trojan\", \"socks\"]\nhost = \"signed.test\"\nupdate_interval = \"90m\"";
    let subscription = world.load(settings).await.expect("a subscription");
    let target = format!("/sub/{}", world.token("alice"));
    let fetch = |agent| {
        world
            .fetch(&subscription, &target, agent)
            .expect("an answer")
    };

    let clash = fetch("clash-verge/v2.4.3");
    assert_eq!(
        header(&clash, "content-type"),
        Some("text/yaml; charset=utf-8")
    );
    let lines: Vec<_> = text(&clash)
        .lines()
        .filter(|line| line.contains("\"server\""))
        .collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("\"type\":\"trojan\"") && lines[1].contains("\"type\":\"socks5\""));
    let title = "%E6%88%91%E7%9A%84%20%3Cb%3E%E4%BB%A3%E7%90%86%3C%2Fb%3E";
    for (name, value) in [
        ("cache-control", "no-store"),
        ("profile-update-interval", "2"),
        ("profile-title", "base64:5oiR55qEIDxiPuS7o+eQhjwvYj4="),
        (
            "subscription-userinfo",
            "upload=0; download=0; total=1073741824",
        ),
        (
            "content-disposition",
            &format!("attachment; filename*=UTF-8''{title}"),
        ),
        (
            "profile-web-page-url",
            &format!("https://example.com:8443{target}"),
        ),
    ] {
        assert_eq!(header(&clash, name), Some(value), "{name}");
    }
    let sing_box = fetch("SFA (sing-box 1.14.11; language zh_CN)");
    assert_eq!(header(&sing_box, "content-type"), Some("application/json"));
    let settings: serde_json::Value = serde_json::from_slice(&sing_box.content).expect("JSON");
    assert_eq!(settings["outbounds"][3]["tag"], "trojan");
    let list = fetch("v2rayN/7.16.0");
    assert_eq!(
        header(&list, "content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert!(text(&list).starts_with("dHJvamFuOi8v"));

    let page = fetch("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0");
    assert_eq!(
        header(&page, "content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(header(&page, "content-disposition"), None);
    assert_eq!(header(&page, "referrer-policy"), Some("no-referrer"));
    let policy = header(&page, "content-security-policy").expect("a policy");
    assert!(
        policy.starts_with("default-src 'none'; style-src 'sha256-"),
        "{policy}"
    );
    let html = text(&page);
    assert!(html.contains("<title>我的 &lt;b&gt;代理&lt;/b&gt;</title>"));
    assert!(!html.contains("<b>"));
    assert!(html.contains("已用 0 B，共 1 GiB"));
    assert!(html.contains(&format!("value=\"https://example.com:8443{target}\"")));
    assert!(html.contains("value=\"trojan://correct%20horse@signed.test:443?security=tls&amp;sni=signed.test&amp;type=tcp#trojan\""));
    assert_eq!(html.matches("<svg ").count(), 3);
    let token = target.trim_start_matches("/sub/");
    let url = format!("https%3A%2F%2Fexample.com%3A8443%2Fsub%2F{token}");
    for import in [
        format!("\"clash://install-config?url={url}&amp;name={title}\""),
        format!("\"sing-box://import-remote-profile?url={url}#{title}\""),
        format!("\"hiddify://import/https://example.com:8443/sub/{token}#{title}\""),
        format!("\"v2rayng://install-sub?url={url}#{title}\""),
        "\"shadowrocket://add/sub://aHR0cHM6Ly9leGFtcGxlLmNvbTo4NDQzL3N1Yi9".to_owned(),
    ] {
        assert!(html.contains(&import), "{import}");
    }
}

/// Templates keep what their authors have written, and those that cannot work are reported at
/// their setting.
#[tokio::test]
async fn reads_templates() {
    let sub = "[listeners.web]\nlisten = [\"0.0.0.0:80\"]\nprotocol = \"http\"\n[routes.sub]\nsubscription = {}\n";
    let world = World::new(&format!("{LISTENERS}{sub}")).await;
    let write = |name: &str, text: &str| {
        std::fs::write(world.dir.path().join(name), text).expect("write");
    };
    write("mine.yaml", "mode: global\n");
    write(
        "mine.json",
        r#"{ "outbounds": [{ "type": "selector", "tag": "a", "outbounds": ["*"] }] }"#,
    );
    write("own.yaml", "proxies:\n  - {}\n");
    write("own.json", "{}");
    let subscription = world
        .load("clash = \"mine.yaml\"\nsing_box = \"mine.json\"")
        .await;
    let subscription = subscription.expect("a subscription");
    let token = world.token("alice");
    let fetch = |format: &str| {
        let answer = world.fetch(&subscription, &format!("{token}?format={format}"), "");
        text(&answer.expect("an answer")).to_owned()
    };
    assert!(fetch("clash").starts_with("mode: global\nproxies:\n  - {"));
    let settings: serde_json::Value = serde_json::from_str(&fetch("sing-box")).expect("JSON");
    assert_eq!(
        settings["outbounds"][0]["outbounds"],
        serde_json::json!(["hy", "ss", "trojan", "vless"])
    );

    let problems = async |settings: &str| world.load(settings).await.err().expect("a problem");
    assert_eq!(
        problems("clash = \"own.yaml\"\nsing_box = \"own.json\"").await,
        [
            "routes.sub.subscription.clash",
            "routes.sub.subscription.sing_box"
        ]
    );
    assert_eq!(
        problems("clash = \"nope\"").await,
        ["routes.sub.subscription.clash"]
    );
    write("large.yaml", &"# much\n".repeat(700_000));
    assert_eq!(
        problems("clash = \"large.yaml\"").await,
        ["routes.sub.subscription.clash"]
    );
}
