//! Who sent a request: the address that connected, or the one that the trusted proxies in front
//! of the listener tell in a header.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use http::HeaderName;
use pingora::http::{HMap, RequestHeader};
use wormway_core::config::Listener;
use wormway_core::net::IpSet;

/// Tells the clients of the requests of a listener.
pub(crate) struct Clients {
    /// The proxies whose word counts.
    trusted: IpSet,
    /// The header in which they tell the client.
    header: HeaderName,
}

/// Who sent a request.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Client {
    /// Address of the client, an IPv4 address mapped to IPv6 as IPv4; `None` for a connection
    /// without IP addresses.
    pub(crate) ip: Option<IpAddr>,
    /// Port of the client, unless a header told its address.
    pub(crate) port: Option<u16>,
    /// The trusted proxy that sent the request, if one did.
    pub(crate) proxy: Option<Proxied>,
}

/// What a trusted proxy adds to a request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Proxied {
    /// Address of the proxy.
    pub(crate) ip: IpAddr,
    /// `X-Forwarded-For` for the upstream: the client, then the proxies after it, this one last.
    /// What stood in front of the client, which it wrote itself, is left out.
    pub(crate) forwarded_for: Box<str>,
    /// Whether the proxy got the request over TLS, if it says so in `X-Forwarded-Proto`.
    pub(crate) tls: Option<bool>,
}

impl Client {
    /// Whether the client used TLS: what a trusted proxy says about its side, or else `tls`,
    /// whether the listener has it.
    pub(crate) fn tls(&self, tls: bool) -> bool {
        self.proxy
            .as_ref()
            .and_then(|proxy| proxy.tls)
            .unwrap_or(tls)
    }
}

impl Clients {
    /// Takes the trusted proxies of `listener` and the header they use. The name of the header
    /// passed validation, so this fails only if the validation rules and the HTTP types
    /// disagree.
    pub(crate) fn new(listener: &Listener) -> Result<Self, String> {
        let header = listener.http.client_ip_header();
        Ok(Self {
            trusted: IpSet::new(&listener.trusted_proxies),
            header: HeaderName::from_bytes(header.as_bytes())
                .map_err(|error| format!("client_ip_header {header:?}: {error}"))?,
        })
    }

    /// Returns who sent `request` over a connection from `peer`.
    pub(crate) fn identify(&self, peer: Option<SocketAddr>, request: &RequestHeader) -> Client {
        let Some(peer) = peer else {
            return Client::default();
        };
        let ip = peer.ip().to_canonical();
        if !self.trusted.contains(ip) {
            return Client {
                ip: Some(ip),
                port: Some(peer.port()),
                proxy: None,
            };
        }
        let chain = self.chain(&request.headers);
        let mut forwarded_for = String::new();
        // Writing to a string does not fail.
        for hop in chain.iter().rev() {
            let _ = write!(forwarded_for, "{hop}, ");
        }
        let _ = write!(forwarded_for, "{ip}");
        Client {
            ip: chain.last().copied().or(Some(ip)),
            port: chain.is_empty().then(|| peer.port()),
            proxy: Some(Proxied {
                ip,
                forwarded_for: forwarded_for.into(),
                tls: forwarded_tls(&request.headers),
            }),
        }
    }

    /// Returns the addresses that the header tells, from the nearest to the client: the last
    /// one that is not a trusted proxy, or the farthest one if all are. What the header holds
    /// beyond the client, or beyond something that is not an address, counts for nothing.
    fn chain(&self, headers: &HMap) -> Vec<IpAddr> {
        let mut chain = Vec::new();
        for value in headers.get_all(&self.header).iter().rev() {
            for entry in value.as_bytes().rsplit(|&b| b == b',') {
                let Some(ip) = address(entry) else {
                    return chain;
                };
                chain.push(ip);
                if !self.trusted.contains(ip) {
                    return chain;
                }
            }
        }
        chain
    }
}

/// Returns the bytes of `ip`, by which clients are told apart.
pub(crate) fn ip_key(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

/// Parses an entry of a list of addresses: an address, in quotes or brackets or with a port as
/// some proxies write it. IPv4 addresses mapped to IPv6 come out as IPv4.
fn address(entry: &[u8]) -> Option<IpAddr> {
    let text = std::str::from_utf8(entry).ok()?.trim().trim_matches('"');
    let ip = match text.parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => match text.parse::<SocketAddr>() {
            Ok(address) => address.ip(),
            Err(_) => {
                let bare = text.strip_prefix('[')?.strip_suffix(']')?;
                IpAddr::V6(bare.parse::<Ipv6Addr>().ok()?)
            }
        },
    };
    Some(ip.to_canonical())
}

/// Returns whether `X-Forwarded-Proto` says that the client used TLS, if it says either.
fn forwarded_tls(headers: &HMap) -> Option<bool> {
    let proto = headers.get("x-forwarded-proto")?.as_bytes();
    if proto.eq_ignore_ascii_case(b"https") || proto.eq_ignore_ascii_case(b"wss") {
        Some(true)
    } else if proto.eq_ignore_ascii_case(b"http") || proto.eq_ignore_ascii_case(b"ws") {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The clients of a listener that trusts 10.0.0.0/8 and 2001:db8::/32, and reads `header`
    /// if set.
    fn clients(header: Option<&str>) -> Clients {
        let header = header.map_or(String::new(), |header| {
            format!("http = {{ client_ip_header = {header:?} }}")
        });
        let config = wormway_core::config::Config::from_toml(&format!(
            "version = 1\n[listeners.web]\nlisten = [\"127.0.0.1:80\"]\nprotocol = \"http\"\n\
             trusted_proxies = [\"10.0.0.0/8\", \"2001:db8::/32\"]\n{header}\n"
        ))
        .unwrap();
        Clients::new(&config.listeners["web"]).unwrap()
    }

    /// A request with `headers`.
    fn request(headers: &[(&'static str, &str)]) -> RequestHeader {
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        for (name, value) in headers {
            request.append_header(*name, *value).unwrap();
        }
        request
    }

    /// The client and the `X-Forwarded-For` of a request from `peer` with `values` of
    /// `X-Forwarded-For`.
    fn identify(peer: &str, values: &[&str]) -> (String, String) {
        let headers: Vec<_> = values.iter().map(|v| ("X-Forwarded-For", *v)).collect();
        let client = clients(None).identify(Some(peer.parse().unwrap()), &request(&headers));
        (
            client.ip.unwrap().to_string(),
            client
                .proxy
                .map_or("-".to_owned(), |proxy| proxy.forwarded_for.into()),
        )
    }

    /// The client is the last address that is not a trusted proxy; what it wrote itself in
    /// front of that is dropped.
    #[test]
    fn finds_the_client_behind_trusted_proxies() {
        let expect = |ip: &str, chain: &str| (ip.to_owned(), chain.to_owned());
        for (values, expected) in [
            (
                &["192.0.2.1"][..],
                expect("192.0.2.1", "192.0.2.1, 10.0.0.9"),
            ),
            (
                &["6.6.6.6, 192.0.2.1, 10.0.0.5"],
                expect("192.0.2.1", "192.0.2.1, 10.0.0.5, 10.0.0.9"),
            ),
            (
                &["6.6.6.6", "192.0.2.1,10.0.0.5"],
                expect("192.0.2.1", "192.0.2.1, 10.0.0.5, 10.0.0.9"),
            ),
            // Only proxies: the farthest one is as close to the client as it gets.
            (
                &["10.0.0.7, 10.0.0.5"],
                expect("10.0.0.7", "10.0.0.7, 10.0.0.5, 10.0.0.9"),
            ),
            (
                &["192.0.2.1, unknown, 10.0.0.5"],
                expect("10.0.0.5", "10.0.0.5, 10.0.0.9"),
            ),
            (&["unknown"], expect("10.0.0.9", "10.0.0.9")),
            (&[""], expect("10.0.0.9", "10.0.0.9")),
            (&[], expect("10.0.0.9", "10.0.0.9")),
            (
                &["192.0.2.1:4711"],
                expect("192.0.2.1", "192.0.2.1, 10.0.0.9"),
            ),
            (
                &["\"[2001:db9::1]:80\", [2001:db8::2]"],
                expect("2001:db9::1", "2001:db9::1, 2001:db8::2, 10.0.0.9"),
            ),
            (
                &["::ffff:192.0.2.1"],
                expect("192.0.2.1", "192.0.2.1, 10.0.0.9"),
            ),
        ] {
            assert_eq!(identify("10.0.0.9:1234", values), expected, "{values:?}");
        }
        assert_eq!(
            identify("[::ffff:10.0.0.9]:1234", &["192.0.2.1"]),
            expect("192.0.2.1", "192.0.2.1, 10.0.0.9")
        );
    }

    /// Whoever is not trusted is the client, whatever it claims; without an IP address there
    /// is none.
    #[test]
    fn believes_only_trusted_proxies() {
        assert_eq!(
            identify("192.0.2.9:1234", &["6.6.6.6"]),
            ("192.0.2.9".to_owned(), "-".to_owned())
        );
        let headers = [
            ("X-Forwarded-For", "6.6.6.6"),
            ("X-Forwarded-Proto", "https"),
        ];
        let client =
            clients(None).identify(Some("192.0.2.9:1234".parse().unwrap()), &request(&headers));
        assert_eq!((client.port, client.proxy), (Some(1234), None));
        assert_eq!(
            clients(None).identify(None, &request(&headers)),
            Client::default()
        );
    }

    /// Another header can tell the client, and `X-Forwarded-For` counts for nothing then.
    #[test]
    fn reads_the_configured_header() {
        let headers = [
            ("X-Forwarded-For", "6.6.6.6"),
            ("CF-Connecting-IP", "192.0.2.1"),
            ("X-Forwarded-Proto", "HTTPS"),
        ];
        let client = clients(Some("CF-Connecting-IP"))
            .identify(Some("10.0.0.9:1234".parse().unwrap()), &request(&headers));
        assert_eq!(client.ip, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(client.port, None);
        let proxy = client.proxy.unwrap();
        assert_eq!(&*proxy.forwarded_for, "192.0.2.1, 10.0.0.9");
        assert_eq!(proxy.tls, Some(true));
    }
}
