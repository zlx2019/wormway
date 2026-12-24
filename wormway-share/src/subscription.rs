//! Answers to the apps that fetch a subscription.

use std::net::IpAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::header::{ACCEPT, ACCEPT_LANGUAGE, USER_AGENT};
use http::{HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;
use wormway_accounts::Account;
use wormway_core::config::{Issue, Name, PublicAddress, Subscription as Settings};
use wormway_runtime::{ConsumerReport, ConsumerState};

use crate::format::Format;
use crate::links::{self, escape};
use crate::page::{POLICY, Page, Words};
use crate::{Shares, clash, sing_box};

/// The largest template, which is far more than anybody writes.
const MAX_TEMPLATE: u64 = 4 << 20;

/// A subscription of the configuration, ready to be answered with.
pub struct Subscription {
    /// What the configuration says.
    settings: Settings,
    /// The settings for mihomo that proxies are added to.
    clash: Option<String>,
    /// Those for sing-box.
    sing_box: Option<Value>,
}

impl Subscription {
    /// Reads the files of `settings`, those of route `route`, relative to `base`.
    pub async fn load(route: &Name, settings: &Settings, base: &Path) -> Result<Self, Vec<Issue>> {
        let (settings, base) = (settings.clone(), base.to_owned());
        let at = format!("routes.{route}.subscription");
        let place = at.clone();
        let reading = tokio::task::spawn_blocking(move || {
            let read = |field: &str, path: &Path| {
                let path = base.join(path);
                read(&path).map_err(|problem| {
                    let problem = format!("{}: {problem}", path.display());
                    Issue::new(format!("{place}.{field}"), problem)
                })
            };
            let clash = settings.clash.as_ref().map(|path| {
                let text = read("clash", path)?;
                match clash::template_problem(&text) {
                    Some(problem) => Err(Issue::new(format!("{place}.clash"), problem)),
                    None => Ok(text),
                }
            });
            let sing_box = settings.sing_box.as_ref().map(|path| {
                let text = read("sing_box", path)?;
                sing_box::read_template(&text)
                    .map_err(|problem| Issue::new(format!("{place}.sing_box"), problem))
            });
            match (clash.transpose(), sing_box.transpose()) {
                (Ok(clash), Ok(sing_box)) => Ok(Self {
                    settings,
                    clash,
                    sing_box,
                }),
                (clash, sing_box) => {
                    let problems = [clash.err(), sing_box.err()];
                    Err(problems.into_iter().flatten().collect())
                }
            }
        });
        reading.await.unwrap_or_else(|error| {
            let problem = format!("cannot read its files: {error}");
            Err(vec![Issue::new(at, problem)])
        })
    }
}

/// Reads the template at `path`.
fn read(path: &Path) -> Result<String, String> {
    let problem = |error: std::io::Error| format!("cannot be read: {error}");
    let length = std::fs::metadata(path).map_err(problem)?.len();
    if length > MAX_TEMPLATE {
        return Err("is larger than 4 MiB".to_owned());
    }
    std::fs::read_to_string(path).map_err(problem)
}

/// A request for a subscription.
#[derive(Clone, Copy)]
pub struct Asked<'a> {
    /// `https`, or `http` if the client used no TLS.
    pub scheme: &'a str,
    /// The host and the port that the client asked for.
    pub authority: Option<&'a str>,
    /// The path, whose last segment is the token.
    pub path: &'a str,
    /// What comes after a question mark.
    pub query: Option<&'a str>,
    /// The headers.
    pub headers: &'a HeaderMap,
    /// The address of the client.
    pub from: Option<IpAddr>,
}

/// What a client gets.
pub struct Answer {
    /// The consumer whose token it has.
    pub consumer: Name,
    /// The headers, but for the length. Some apps want the names in this very case.
    pub headers: Vec<(&'static str, HeaderValue)>,
    /// The content.
    pub content: Bytes,
}

/// Why a client gets none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The token belongs to nobody who may come in.
    Unknown,
    /// The client has tried too many of them.
    TooManyGuesses,
    /// The request asks for something that is not there.
    Unreadable,
}

impl Refusal {
    /// Returns why, for the logs.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Unknown => "unknown token",
            Self::TooManyGuesses => "too many unknown tokens",
            Self::Unreadable => "unknown format or host",
        }
    }
}

impl Shares {
    /// Answers what a client has `asked` for with `subscription`.
    pub fn answer(
        &self,
        subscription: &Subscription,
        asked: &Asked<'_>,
    ) -> Result<Answer, Refusal> {
        let state = self.shared.state.load();
        let token = asked.path.rsplit('/').next().unwrap_or_default();
        let find = || state.by_token(token);
        let member = match asked.from {
            Some(from) => self.shared.accounts.look_up(from, find),
            None => find().ok_or(wormway_accounts::Refusal::UnknownConsumer),
        };
        let member = member.map_err(|refusal| match refusal {
            wormway_accounts::Refusal::TooManyGuesses => Refusal::TooManyGuesses,
            _ => Refusal::Unknown,
        })?;
        let consumer = member.account.report(SystemTime::now());
        // Whoever has expired or used up its traffic gets to know that.
        if consumer.state == ConsumerState::TurnedOff {
            return Err(Refusal::Unknown);
        }
        let header = |name: HeaderName| {
            let value = asked.headers.get(name)?;
            value.to_str().ok()
        };
        let format = match asked.query.and_then(asked_format) {
            Some(name) => Format::named(name).ok_or(Refusal::Unreadable)?,
            None => Format::for_app(
                header(USER_AGENT).unwrap_or_default(),
                header(ACCEPT).is_some_and(|accept| accept.contains("text/html")),
            ),
        };
        let settings = &subscription.settings;
        // Nothing but a host and a port gets into the answer.
        let here = asked.authority.map(str::parse::<PublicAddress>);
        let here = here.and_then(Result::ok);
        let host = settings.host.as_ref();
        let host = host.or(here.as_ref().map(|here| &here.host));
        let taken: &[&str] = match format {
            Format::Clash => &clash::TAKEN,
            Format::SingBox => &sing_box::TAKEN,
            Format::Links | Format::Base64 | Format::Page => &[],
        };
        let certificates = &self.shared.certificates;
        let nodes = state.nodes(member, &settings.listeners, host, certificates, taken);
        let host = host.map(ToString::to_string);
        let title = settings.title.as_deref().or(host.as_deref());
        let title = title.unwrap_or("Wormway");
        let url = here.map(|here| {
            let port = here.port.map(|port| format!(":{port}"));
            let (host, port) = (here.host.in_url(), port.unwrap_or_default());
            format!("{}://{host}{port}{}", asked.scheme, asked.path)
        });
        let content = match format {
            Format::Links => links::list(&nodes),
            Format::Base64 => links::encoded_list(&nodes),
            Format::Clash => clash::profile(&nodes, subscription.clash.as_deref()),
            Format::SingBox => sing_box::profile(&nodes, subscription.sing_box.as_ref()),
            Format::Page => {
                let page = Page {
                    title,
                    url: url.as_deref().ok_or(Refusal::Unreadable)?,
                    consumer: &consumer,
                    expires_at: member.account.expires_at(),
                    nodes: &nodes,
                    words: Words::for_languages(header(ACCEPT_LANGUAGE).unwrap_or_default()),
                };
                page.html()
            }
        };
        let mut headers = vec![
            ("Content-Type", format.media_type().to_owned()),
            // It holds passwords.
            ("Cache-Control", "no-store".to_owned()),
        ];
        headers.extend(if format == Format::Page {
            about_page()
        } else {
            about_profile(&member.account, &consumer, settings, title, url)
        });
        let headers = headers
            .into_iter()
            .filter_map(|(name, value)| Some((name, value.try_into().ok()?)));
        Ok(Answer {
            consumer: consumer.name,
            headers: headers.collect(),
            content: content.into(),
        })
    }
}

/// Returns the form that `query` asks for, if it does.
fn asked_format(query: &str) -> Option<&str> {
    let mut parameters = query.split('&');
    parameters.find_map(|parameter| parameter.strip_prefix("format="))
}

/// Returns what browsers have to know about the page: what it may do, and that nobody else is to
/// hear of its address.
fn about_page() -> Vec<(&'static str, String)> {
    vec![
        ("Content-Security-Policy", POLICY.clone()),
        ("Referrer-Policy", "no-referrer".to_owned()),
        ("X-Content-Type-Options", "nosniff".to_owned()),
        ("X-Robots-Tag", "noindex".to_owned()),
    ]
}

/// Returns what apps show about a subscription called `title` and when they ask for it again: there
/// is no standard for these, but nearly all of them know them.
fn about_profile(
    account: &Account,
    consumer: &ConsumerReport,
    settings: &Settings,
    title: &str,
    url: Option<String>,
) -> Vec<(&'static str, String)> {
    let mut told = vec![
        (
            "Profile-Update-Interval",
            settings.update_hours().to_string(),
        ),
        (
            "Profile-Title",
            format!("base64:{}", STANDARD.encode(title)),
        ),
        (
            "Content-Disposition",
            format!("attachment; filename*=UTF-8''{}", escape(title)),
        ),
    ];
    // It counts both ways together, and apps add them up.
    let mut usage = format!("upload=0; download={}", consumer.used);
    if let Some(quota) = consumer.quota {
        usage.push_str(&format!("; total={quota}"));
    }
    let expires = account.expires_at();
    if let Some(at) = expires.and_then(|at| at.duration_since(UNIX_EPOCH).ok()) {
        usage.push_str(&format!("; expire={}", at.as_secs()));
    }
    told.push(("Subscription-Userinfo", usage));
    told.extend(url.map(|url| ("Profile-Web-Page-Url", url)));
    told
}
