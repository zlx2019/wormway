//! The link that a machine makes a tunnel with: where to connect, the name of the outbound that it
//! signs in as, and the password. It is
//! `wormway://home:correct%20horse%20battery@example.com:7443`, and
//! `wormway://home:correct%20horse%20battery@www.example.com:443?websocket=%2Ftunnel` if there is a
//! web server in front.

use std::fmt;
use std::str::FromStr;

use wormway_core::config::{
    Allowed, Fingerprint, Secret, TargetAddress, Tunnel, TunnelTransport, UpstreamTls,
};

use crate::links::escape;

/// What such links start with.
const SCHEME: &str = "wormway://";

/// The link of a tunnel. Whoever has it can sign in, so logs should not have it.
#[derive(Clone, PartialEq, Eq)]
pub struct TunnelLink(Tunnel);

/// Why something is not the link of a tunnel. It does not repeat it, because of the password.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidTunnelLink {
    /// It does not have the form of one.
    #[error("must have the form wormway://NAME:PASSWORD@HOST:PORT")]
    Form,
    /// It has a setting that is not known here.
    #[error("unknown setting \"{0}\"")]
    Unknown(String),
    /// This setting has a value that makes no sense.
    #[error("invalid value of \"{0}\"")]
    Value(&'static str),
}

impl TunnelLink {
    /// Returns the settings of the tunnel, which lets the other side get to what is in `allow`.
    pub fn into_tunnel(self, allow: Vec<Allowed>) -> Tunnel {
        Tunnel { allow, ..self.0 }
    }
}

impl FromStr for TunnelLink {
    type Err = InvalidTunnelLink;

    /// Reads a link. What comes behind a `#` is for people.
    fn from_str(link: &str) -> Result<Self, InvalidTunnelLink> {
        use InvalidTunnelLink::{Form, Unknown, Value};
        let rest = link.trim().strip_prefix(SCHEME).ok_or(Form)?;
        let rest = rest.split_once('#').map_or(rest, |(rest, _)| rest);
        let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
        let (login, address) = rest.rsplit_once('@').ok_or(Form)?;
        let (name, password) = login.split_once(':').ok_or(Form)?;
        let address = address.strip_suffix('/').unwrap_or(address);
        let address: TargetAddress = address.parse().map_err(|_| Form)?;
        if matches!(address, TargetAddress::Unix(_)) {
            return Err(Form);
        }
        let mut tunnel = Tunnel {
            address,
            name: name.parse().map_err(|_| Form)?,
            password: Secret::Text(unescape(password).ok_or(Form)?),
            allow: Vec::new(),
            transport: None,
            websocket: None,
            tls: None,
            outbound: None,
            udp: None,
        };
        let mut tls = UpstreamTls::default();
        let mut host = None;
        for setting in query.split('&').filter(|setting| !setting.is_empty()) {
            let (key, value) = setting.split_once('=').unwrap_or((setting, ""));
            let value = unescape(value);
            match key {
                "transport" => {
                    let transport = value.as_deref().and_then(transport);
                    tunnel.transport = Some(transport.ok_or(Value("transport"))?);
                }
                "websocket" => {
                    let websocket = tunnel.websocket.get_or_insert_default();
                    websocket.path = Some(value.ok_or(Value("websocket"))?);
                }
                "host" => host = Some(value.ok_or(Value("host"))?),
                "sni" => tls.sni = Some(value.ok_or(Value("sni"))?),
                "pin" => {
                    let pin = value.and_then(|value| value.parse::<Fingerprint>().ok());
                    tls.pins.push(pin.ok_or(Value("pin"))?);
                }
                other => return Err(Unknown(other.to_owned())),
            }
        }
        match &mut tunnel.websocket {
            Some(websocket) => websocket.host = host,
            None if host.is_some() => return Err(Value("host")),
            None => {}
        }
        tunnel.tls = (tls != UpstreamTls::default()).then_some(tls);
        Ok(Self(tunnel))
    }
}

impl fmt::Display for TunnelLink {
    /// Writes the link, with the password.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Tunnel {
            address,
            name,
            password,
            transport,
            websocket,
            tls,
            ..
        } = &self.0;
        let password = match password {
            Secret::Text(password) => password.as_str(),
            // Links are made of what these have led to.
            Secret::Env(_) | Secret::File(_) => "",
        };
        write!(f, "{SCHEME}{name}:{}@{address}", escape(password))?;
        let mut settings = Vec::new();
        settings.extend(transport.map(|transport| ("transport", transport.to_string())));
        if let Some(websocket) = websocket {
            settings.push(("websocket", websocket.path().to_owned()));
            settings.extend(websocket.host.clone().map(|host| ("host", host)));
        }
        if let Some(tls) = tls {
            settings.extend(tls.sni.clone().map(|sni| ("sni", sni)));
            settings.extend(tls.pins.iter().map(|pin| ("pin", pin.to_string())));
        }
        for (i, (key, value)) in settings.into_iter().enumerate() {
            let sign = if i == 0 { '?' } else { '&' };
            write!(f, "{sign}{key}={}", escape(&value))?;
        }
        Ok(())
    }
}

/// Returns the transport called `name`.
fn transport(name: &str) -> Option<TunnelTransport> {
    use TunnelTransport::{Auto, Quic, Tcp};
    let mut all = [Auto, Quic, Tcp].into_iter();
    all.find(|transport| transport.to_string() == name)
}

/// Returns what `text` stands for, in which `%XX` is a byte. There is none if that is no text.
fn unescape(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((byte, more)) = rest.split_first() {
        rest = more;
        if *byte != b'%' {
            bytes.push(*byte);
            continue;
        }
        let (digits, more) = rest.split_first_chunk::<2>()?;
        let is_sound = digits.iter().all(u8::is_ascii_hexdigit);
        let digits = str::from_utf8(digits).ok().filter(|_| is_sound)?;
        bytes.push(u8::from_str_radix(digits, 16).ok()?);
        rest = more;
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the settings that `link` stands for, as the configuration has them.
    fn read(link: &str) -> serde_json::Value {
        let link: TunnelLink = link.parse().unwrap();
        let allow = vec!["nas.lan:80".parse().unwrap()];
        serde_json::to_value(link.into_tunnel(allow)).unwrap()
    }

    /// Links are written the way that they are read, whatever is in the password.
    #[test]
    fn reads_and_writes_links() {
        let password = "a:b@c/d?e=f&g#h %25 \u{e9}";
        let pin = format!("sha256:{}", "ab".repeat(32));
        for (link, more) in [
            ("example.com:7443".to_owned(), serde_json::json!({})),
            (
                "[2001:db8::1]:7443?transport=quic".to_owned(),
                serde_json::json!({ "transport": "quic" }),
            ),
            (
                "www.example.com:443?websocket=%2Ftunnel%3Fa%3Db".to_owned(),
                serde_json::json!({ "websocket": { "path": "/tunnel?a=b" } }),
            ),
            (
                format!(
                    "104.16.0.1:443?websocket=%2F&host=a.test&sni=b.test&pin={}",
                    escape(&pin)
                ),
                serde_json::json!({
                    "websocket": { "path": "/", "host": "a.test" },
                    "tls": { "sni": "b.test", "pins": [pin] },
                }),
            ),
        ] {
            let link = format!("wormway://home:{}@{link}", escape(password));
            assert_eq!(link.parse::<TunnelLink>().unwrap().to_string(), link);
            let mut read = read(&link);
            let read = read.as_object_mut().unwrap();
            let address = read.remove("address").unwrap();
            assert!(link.contains(&format!("@{}", address.as_str().unwrap())));
            assert_eq!(read.remove("name").unwrap(), "home");
            assert_eq!(read.remove("password").unwrap(), password);
            assert_eq!(
                read.remove("allow").unwrap(),
                serde_json::json!(["nas.lan:80"])
            );
            assert_eq!(serde_json::Value::from(read.clone()), more, "{link}");
        }
        // What people add, and what others leave as it is.
        let link = " wormway://home:p@ss:word@example.com:7443/?&#at home\n";
        let link: TunnelLink = link.parse().unwrap();
        assert_eq!(
            link.to_string(),
            "wormway://home:p%40ss%3Aword@example.com:7443"
        );
    }

    /// What is not a link does not get to anybody but whoever wrote it.
    #[test]
    fn refuses_other_things() {
        use InvalidTunnelLink::{Form, Unknown, Value};
        for (link, expected) in [
            ("", Form),
            ("https://home:secret@example.com:443", Form),
            ("wormway://home:secret@example.com", Form),
            ("wormway://home@example.com:7443", Form),
            ("wormway://example.com:7443", Form),
            ("wormway://Home:secret@example.com:7443", Form),
            ("wormway://home:secret%2@example.com:7443", Form),
            ("wormway://home:secret%+1@example.com:7443", Form),
            ("wormway://home:%ff@example.com:7443", Form),
            ("wormway://home:secret@unix:/run/a.sock", Form),
            (
                "wormway://home:secret@a.test:1?speed=9",
                Unknown("speed".to_owned()),
            ),
            (
                "wormway://home:secret@a.test:1?transport=udp",
                Value("transport"),
            ),
            ("wormway://home:secret@a.test:1?host=b.test", Value("host")),
            (
                "wormway://home:secret@a.test:1?websocket=%zz",
                Value("websocket"),
            ),
            ("wormway://home:secret@a.test:1?pin=sha256:00", Value("pin")),
        ] {
            let error = link.parse::<TunnelLink>().err().unwrap();
            assert_eq!(error, expected, "{link}");
            assert!(!error.to_string().contains("secret"));
        }
    }
}
