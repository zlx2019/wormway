//! Text with placeholders for what a request holds, such as `https://{host}{uri}`.

use std::fmt;
use std::str::FromStr;

use super::HeaderName;
use super::http::is_token;

/// Text with placeholders, which each request fills in:
///
/// - `{scheme}`: `https` or `http`, as the client used;
/// - `{host}`: the host name, without the port;
/// - `{uri}`: the path and the query, as sent;
/// - `{path}`: the path as routes compare it, with `%XX` where a URL needs it;
/// - `{query}`: the query, as sent, without the `?`;
/// - `{method}`, `{client_ip}`, `{request_id}`, `{consumer}`;
/// - `{client_cert.subject}`, `{client_cert.name}`, `{client_cert.serial}` and
///   `{client_cert.fingerprint}`: the distinguished name, the consumer name, the serial number
///   and the SHA-256 of the certificate that the client showed, the last two in hex; and
///   `{client_cert}` the certificate itself, as the `Client-Cert` header of RFC 9440 holds it;
/// - `{header.X-Name}`, `{cookie.name}`, `{query.name}`: a header, a cookie or a parameter of the
///   query, as sent;
/// - `{1}` to `{99}` and `{path.name}`: a group, by number or by name, of the regular expression
///   that the path of the request matched.
///
/// Placeholders without a value stand for nothing. A `{` that does not start a name and a `}`
/// stays as it is, as in JSON, and `{{host}` stands for the text `{host}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template(Vec<Part>);

/// A piece of a text with placeholders, such as a [`Template`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part<T = Placeholder> {
    /// Text, written as it is.
    Text(String),
    /// A value of the request.
    Value(T),
}

/// What a placeholder stands for, see [`Template`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Placeholder {
    /// `https` or `http`.
    Scheme,
    /// The host name without the port.
    Host,
    /// The path and the query, as sent.
    Uri,
    /// The normalized path, encoded.
    Path,
    /// The query, as sent.
    Query,
    /// The method.
    Method,
    /// The IP address of the client.
    ClientIp,
    /// The ID of the request.
    RequestId,
    /// The consumer that the authentication of the route found.
    Consumer,
    /// Something about the certificate that the client showed.
    ClientCert(CertField),
    /// The first value of a header.
    Header(HeaderName),
    /// The value of a cookie.
    Cookie(String),
    /// The first value of a parameter of the query.
    Param(String),
    /// A numbered group of a regular expression.
    Group(usize),
    /// A named group of the regular expression of the path.
    PathGroup(String),
}

/// What a placeholder tells about the certificate of a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertField {
    /// The certificate, in base64 between colons.
    Whole,
    /// The distinguished name of its subject.
    Subject,
    /// The name of the consumer that it stands for.
    Name,
    /// Its serial number, in hex.
    Serial,
    /// Its SHA-256, in hex.
    Fingerprint,
}

impl Template {
    /// Returns the pieces.
    pub fn parts(&self) -> &[Part] {
        &self.0
    }

    /// Returns the placeholders.
    pub fn placeholders(&self) -> impl Iterator<Item = &Placeholder> {
        self.0.iter().filter_map(|part| match part {
            Part::Value(placeholder) => Some(placeholder),
            Part::Text(_) => None,
        })
    }

    /// Returns the text if there are no placeholders.
    pub fn as_text(&self) -> Option<&str> {
        match self.0.as_slice() {
            [] => Some(""),
            [Part::Text(text)] => Some(text),
            _ => None,
        }
    }

    /// Whether the text between the placeholders holds a brace, which a URL cannot.
    pub fn has_braces(&self) -> bool {
        self.0
            .iter()
            .any(|part| matches!(part, Part::Text(text) if text.contains(['{', '}'])))
    }
}

impl FromStr for Template {
    type Err = UnknownPlaceholder;

    /// Splits `text` into its pieces, see [`Template`].
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        split(text, Placeholder::named)
            .map(Self)
            .map_err(UnknownPlaceholder)
    }
}

/// Splits `text` into text and the placeholders that `named` knows by name, or returns the name
/// of one that it does not know.
pub(super) fn split<T>(
    text: &str,
    named: impl Fn(&str) -> Option<T>,
) -> Result<Vec<Part<T>>, String> {
    let mut parts = Vec::new();
    let mut plain = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('{') {
        let (before, from) = rest.split_at(start);
        plain.push_str(before);
        let escaped = from.starts_with("{{");
        let open = if escaped { 2 } else { 1 };
        let Some(name) = name(&from[open..]) else {
            plain.push('{');
            rest = &from[1..];
            continue;
        };
        rest = &from[open + name.len() + 1..];
        if escaped {
            plain.push('{');
            plain.push_str(name);
            plain.push('}');
            continue;
        }
        let value = named(name).ok_or_else(|| name.to_owned())?;
        if !plain.is_empty() {
            parts.push(Part::Text(std::mem::take(&mut plain)));
        }
        parts.push(Part::Value(value));
    }
    plain.push_str(rest);
    if !plain.is_empty() {
        parts.push(Part::Text(plain));
    }
    Ok(parts)
}

/// Returns what `text`, which follows a `{`, starts with if it is the name of a placeholder and
/// a `}`: letters, digits, `.`, `-` and `_`.
fn name(text: &str) -> Option<&str> {
    let end = text.find('}')?;
    let name = &text[..end];
    let fits = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    fits.then_some(name)
}

impl Placeholder {
    /// Returns the placeholder called `name`, if there is one.
    fn named(name: &str) -> Option<Self> {
        Some(match name {
            "scheme" => Self::Scheme,
            "host" => Self::Host,
            "uri" => Self::Uri,
            "path" => Self::Path,
            "query" => Self::Query,
            "method" => Self::Method,
            "client_ip" => Self::ClientIp,
            "request_id" => Self::RequestId,
            "consumer" => Self::Consumer,
            "client_cert" => Self::ClientCert(CertField::Whole),
            "client_cert.subject" => Self::ClientCert(CertField::Subject),
            "client_cert.name" => Self::ClientCert(CertField::Name),
            "client_cert.serial" => Self::ClientCert(CertField::Serial),
            "client_cert.fingerprint" => Self::ClientCert(CertField::Fingerprint),
            _ => {
                if name.len() <= 2
                    && let Ok(group) = name.parse()
                {
                    return (group > 0).then_some(Self::Group(group));
                }
                let (kind, name) = name.split_once('.')?;
                match kind {
                    "header" => Self::Header(name.parse().ok()?),
                    "cookie" if is_token(name) => Self::Cookie(name.to_owned()),
                    "query" if !name.is_empty() => Self::Param(name.to_owned()),
                    "path" if !name.is_empty() => Self::PathGroup(name.to_owned()),
                    _ => return None,
                }
            }
        })
    }
}

impl fmt::Display for Placeholder {
    /// Writes the placeholder as templates hold it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Scheme => f.write_str("{scheme}"),
            Self::Host => f.write_str("{host}"),
            Self::Uri => f.write_str("{uri}"),
            Self::Path => f.write_str("{path}"),
            Self::Query => f.write_str("{query}"),
            Self::Method => f.write_str("{method}"),
            Self::ClientIp => f.write_str("{client_ip}"),
            Self::RequestId => f.write_str("{request_id}"),
            Self::Consumer => f.write_str("{consumer}"),
            Self::ClientCert(field) => f.write_str(match field {
                CertField::Whole => "{client_cert}",
                CertField::Subject => "{client_cert.subject}",
                CertField::Name => "{client_cert.name}",
                CertField::Serial => "{client_cert.serial}",
                CertField::Fingerprint => "{client_cert.fingerprint}",
            }),
            Self::Header(name) => write!(f, "{{header.{name}}}"),
            Self::Cookie(name) => write!(f, "{{cookie.{name}}}"),
            Self::Param(name) => write!(f, "{{query.{name}}}"),
            Self::Group(group) => write!(f, "{{{group}}}"),
            Self::PathGroup(name) => write!(f, "{{path.{name}}}"),
        }
    }
}

/// Error for a placeholder that does not exist.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "has an unknown placeholder {{{0}}}, expected {{scheme}}, {{host}}, {{uri}}, {{path}}, {{query}}, {{method}}, {{client_ip}}, {{request_id}}, {{consumer}}, {{client_cert}}, {{client_cert.FIELD}}, {{header.NAME}}, {{cookie.NAME}}, {{query.NAME}}, {{path.GROUP}} or the number of a group, or {{{{{0}}} for the text itself"
)]
pub struct UnknownPlaceholder(pub String);

#[cfg(test)]
mod tests {
    use super::*;

    /// Parses a template.
    fn parts(text: &str) -> Vec<Part> {
        text.parse::<Template>().unwrap().parts().to_vec()
    }

    /// A piece of text.
    fn text(text: &str) -> Part {
        Part::Text(text.to_owned())
    }

    /// Templates split into text and placeholders, each of which writes itself as it was read.
    #[test]
    fn splits_text_and_placeholders() {
        assert_eq!(
            parts("https://{host}:8443/new{uri}"),
            [
                text("https://"),
                Part::Value(Placeholder::Host),
                text(":8443/new"),
                Part::Value(Placeholder::Uri),
            ]
        );
        assert_eq!(parts(""), []);
        assert_eq!(parts("/"), [text("/")]);
        for placeholder in [
            "{scheme}",
            "{host}",
            "{uri}",
            "{path}",
            "{query}",
            "{method}",
            "{client_ip}",
            "{request_id}",
            "{consumer}",
            "{client_cert}",
            "{client_cert.subject}",
            "{client_cert.name}",
            "{client_cert.serial}",
            "{client_cert.fingerprint}",
            "{header.X-Tenant}",
            "{cookie.session}",
            "{query.page}",
            "{1}",
            "{99}",
            "{path.slug}",
        ] {
            let template: Template = placeholder.parse().unwrap();
            let [Part::Value(value)] = template.parts() else {
                panic!("{placeholder}: {template:?}");
            };
            assert_eq!(value.to_string(), placeholder);
            assert_eq!(template.as_text(), None);
        }
    }

    /// Braces that hold no name, as in JSON, are text, and doubling the first one keeps a name
    /// from being a placeholder.
    #[test]
    fn leaves_other_braces_alone() {
        for plain in [
            r#"{"group":"default","max_age":10886400}"#,
            "{}",
            "a } b { c",
            "{ host }",
            "{",
            "}}",
        ] {
            let template: Template = plain.parse().unwrap();
            assert_eq!(template.as_text(), Some(plain), "{plain}");
            assert!(template.has_braces());
        }
        assert_eq!(
            parts("{{host} is {host}"),
            [text("{host} is "), Part::Value(Placeholder::Host)]
        );
        assert_eq!(parts("{{\"a\":1}"), [text("{{\"a\":1}")]);
        assert!(!"/a{host}b".parse::<Template>().unwrap().has_braces());
    }

    /// Names that mean nothing are reported, with a way to write the text itself.
    #[test]
    fn rejects_unknown_placeholders() {
        for name in [
            "hots",
            "0",
            "100",
            "header.",
            "header.a.b.c.",
            "cookie.",
            "query.",
            "path.",
            "env.HOME",
            "client_cert.issuer",
            "Host",
        ] {
            let result = format!("a{{{name}}}").parse::<Template>();
            // Header names may hold dots.
            if name == "header.a.b.c." {
                assert!(result.is_ok());
                continue;
            }
            assert_eq!(result, Err(UnknownPlaceholder(name.to_owned())), "{name}");
        }
        let error = "{hots}".parse::<Template>().unwrap_err().to_string();
        assert!(error.starts_with("has an unknown placeholder {hots}, expected {scheme}, "));
        assert!(error.ends_with("or {{hots} for the text itself"), "{error}");
    }
}
