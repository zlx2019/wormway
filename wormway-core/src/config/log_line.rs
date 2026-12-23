//! The lines of the access log in a format of their own, such as
//! `{client_ip} "{method} {uri}" {status}`.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::HeaderName;
use super::template::{Part, split};

/// Format of the access log: `"json"` for an object per line, `"combined"` for the format of Nginx
/// and Apache that log analyzers read, or a line of its own with placeholders, see [`LogLine`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum AccessLogFormat {
    /// One JSON object per line.
    #[default]
    Json,
    /// The combined log format of Nginx and Apache.
    Combined,
    /// A line with placeholders.
    Line(LogLine),
}

/// A line of the access log with placeholders for what it keeps of a request, which have the
/// names that the fields of JSON lines have: `{time}`, `{client_ip}`, `{client_port}`,
/// `{proxy_ip}`, `{method}`, `{host}`, `{uri}`, `{protocol}`, `{status}`, `{request_bytes}`,
/// `{response_bytes}`, `{duration}`, `{listener}`, `{route}`, `{upstream}`, `{target}`,
/// `{upstream_duration}`, `{consumer}`, `{request_id}`, `{user_agent}`, `{referer}`, `{tls}` and
/// `{error}`; and `{header.NAME}` and `{response_header.NAME}` for any header of the request and
/// of the response.
///
/// Durations are in seconds. A value that a request does not have is `-`, and quotes, control
/// characters and bytes beyond ASCII come out as `\xHH`, as in the logs of Nginx. `{{status}`
/// stands for the text `{status}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogLine {
    /// The line as written in the configuration.
    text: String,
    /// Its pieces.
    parts: Vec<Part<LogField>>,
}

/// What a placeholder of a [`LogLine`] stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogField {
    /// When the request ended.
    Time,
    /// Address of the client.
    ClientIp,
    /// Port of the client.
    ClientPort,
    /// The trusted proxy that sent the request.
    ProxyIp,
    /// The method.
    Method,
    /// The host as sent, with the port.
    Host,
    /// The path and the query as sent.
    Uri,
    /// The HTTP version.
    Protocol,
    /// The status of the response.
    Status,
    /// Bytes of the request body.
    RequestBytes,
    /// Bytes of the response body.
    ResponseBytes,
    /// From the request header to the end of the response.
    Duration,
    /// The listener.
    Listener,
    /// The route.
    Route,
    /// The upstream.
    Upstream,
    /// The last target.
    Target,
    /// From choosing the first target to the response header of the last one.
    UpstreamDuration,
    /// The consumer.
    Consumer,
    /// The request ID.
    RequestId,
    /// The `User-Agent` header.
    UserAgent,
    /// The `Referer` header.
    Referer,
    /// The TLS version.
    Tls,
    /// Why the request failed.
    Error,
    /// A header of the request.
    RequestHeader(HeaderName),
    /// A header of the response.
    ResponseHeader(HeaderName),
}

impl LogField {
    /// Returns the field called `name`, if there is one.
    fn named(name: &str) -> Option<Self> {
        Some(match name {
            "time" => Self::Time,
            "client_ip" => Self::ClientIp,
            "client_port" => Self::ClientPort,
            "proxy_ip" => Self::ProxyIp,
            "method" => Self::Method,
            "host" => Self::Host,
            "uri" => Self::Uri,
            "protocol" => Self::Protocol,
            "status" => Self::Status,
            "request_bytes" => Self::RequestBytes,
            "response_bytes" => Self::ResponseBytes,
            "duration" => Self::Duration,
            "listener" => Self::Listener,
            "route" => Self::Route,
            "upstream" => Self::Upstream,
            "target" => Self::Target,
            "upstream_duration" => Self::UpstreamDuration,
            "consumer" => Self::Consumer,
            "request_id" => Self::RequestId,
            "user_agent" => Self::UserAgent,
            "referer" => Self::Referer,
            "tls" => Self::Tls,
            "error" => Self::Error,
            _ => {
                let (message, header) = name.split_once('.')?;
                match message {
                    "header" => Self::RequestHeader(header.parse().ok()?),
                    "response_header" => Self::ResponseHeader(header.parse().ok()?),
                    _ => return None,
                }
            }
        })
    }
}

impl LogLine {
    /// Returns the pieces.
    pub fn parts(&self) -> &[Part<LogField>] {
        &self.parts
    }
}

/// Error for a format of the access log that is none.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidLogFormat {
    /// Neither a format by name nor a line with a placeholder.
    #[error(
        "unknown format {0:?}, expected \"json\", \"combined\" or a line with placeholders such as {{client_ip}}"
    )]
    Unknown(String),
    /// A placeholder that the access log has no value for.
    #[error(
        "unknown placeholder {{{0}}}, expected the name of a field of JSON lines, such as {{status}}, {{header.NAME}} or {{response_header.NAME}}"
    )]
    Placeholder(String),
    /// More than one line.
    #[error("the format of the access log must be a single line")]
    Lines,
}

impl FromStr for AccessLogFormat {
    type Err = InvalidLogFormat;

    /// Reads a format by name, or a line with at least one placeholder.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "json" => return Ok(Self::Json),
            "combined" => return Ok(Self::Combined),
            _ => {}
        }
        if text.contains(['\n', '\r']) {
            return Err(InvalidLogFormat::Lines);
        }
        let parts = split(text, LogField::named).map_err(InvalidLogFormat::Placeholder)?;
        if !parts.iter().any(|part| matches!(part, Part::Value(_))) {
            return Err(InvalidLogFormat::Unknown(text.to_owned()));
        }
        Ok(Self::Line(LogLine {
            text: text.to_owned(),
            parts,
        }))
    }
}

impl fmt::Display for AccessLogFormat {
    /// Writes the format the way the configuration does.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Json => "json",
            Self::Combined => "combined",
            Self::Line(line) => &line.text,
        })
    }
}

impl TryFrom<String> for AccessLogFormat {
    type Error = InvalidLogFormat;

    /// Reads the format from its text.
    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<AccessLogFormat> for String {
    /// Writes the format as text.
    fn from(format: AccessLogFormat) -> Self {
        format.to_string()
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for AccessLogFormat {
    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "AccessLogFormat".into()
    }

    /// A string: one of two names, or a line.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "\"json\" for an object per line, \"combined\" for the format of Nginx and Apache, or a line with placeholders for the fields of JSON lines and any header, such as \"{client_ip} \\\"{method} {uri}\\\" {status} {duration} {header.X-Tenant} {response_header.Content-Type}\".",
            "type": "string",
            "anyOf": [
                { "enum": ["json", "combined"] },
                { "pattern": "\\{[a-z_]+(\\.[^}]+)?\\}" }
            ]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Formats come by name or as a line with placeholders, and are written back as read.
    #[test]
    fn reads_and_writes_formats() {
        let named = |text: &str| text.parse::<AccessLogFormat>().unwrap();
        assert_eq!(named("json"), AccessLogFormat::Json);
        assert_eq!(named("combined"), AccessLogFormat::Combined);
        let text = r#"{time} "{method} {{uri}" {header.X-Tenant} {response_header.Age}"#;
        let format = named(text);
        assert_eq!(format.to_string(), text);
        let AccessLogFormat::Line(line) = format else {
            panic!("expected a line");
        };
        let [
            Part::Value(LogField::Time),
            Part::Text(quote),
            Part::Value(LogField::Method),
            Part::Text(escaped),
            Part::Value(LogField::RequestHeader(tenant)),
            Part::Text(_),
            Part::Value(LogField::ResponseHeader(age)),
        ] = line.parts()
        else {
            panic!("{line:?}");
        };
        assert_eq!((quote.as_str(), escaped.as_str()), (" \"", " {uri}\" "));
        assert_eq!((tenant.as_str(), age.as_str()), ("X-Tenant", "Age"));
    }

    /// Names that are no format, placeholders without a value and line breaks are rejected.
    #[test]
    fn rejects_other_texts() {
        let error = |text: &str| text.parse::<AccessLogFormat>().unwrap_err();
        assert_eq!(error("apache"), InvalidLogFormat::Unknown("apache".into()));
        assert_eq!(error(""), InvalidLogFormat::Unknown(String::new()));
        for name in ["path", "header.", "header.a b", "cookie.id"] {
            let result = format!("{{{name}}}").parse::<AccessLogFormat>();
            assert!(result.is_err(), "{name}");
        }
        assert_eq!(
            error("{statsu}"),
            InvalidLogFormat::Placeholder("statsu".into())
        );
        assert_eq!(error("{status}\n"), InvalidLogFormat::Lines);
    }
}
