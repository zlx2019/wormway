//! The page for people who open a subscription in a browser: how they are doing, and every way to
//! get it into an app, also into one on another device.

use std::sync::LazyLock;
use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use wormway_core::time::rfc3339;
use wormway_runtime::{ConsumerReport, ConsumerState};

use crate::links::{escape, link};
use crate::node::Node;
use crate::qr;

/// How the page looks: with what the device has, by day and by night.
const STYLE: &str = "\
:root{color-scheme:light dark;--back:#f4f4f5;--card:#fff;--line:#e4e4e7;--text:#18181b;--soft:#71717a}
@media(prefers-color-scheme:dark){:root{--back:#09090b;--card:#18181b;--line:#3f3f46;--text:#fafafa;--soft:#a1a1aa}}
*{box-sizing:border-box}
body{margin:0;background:var(--back);color:var(--text);font:16px/1.5 system-ui,sans-serif}
main{max-width:36rem;margin:0 auto;padding:1.5rem 1rem;display:grid;gap:1rem}
h1{font-size:1.5rem;margin:0;overflow-wrap:anywhere}
h2{font-size:1.125rem;margin:0}
p{margin:0}
section{background:var(--card);border:1px solid var(--line);border-radius:.75rem;padding:1.25rem;display:grid;gap:.875rem}
progress{width:100%;height:.5rem}
svg{display:block;width:min(100%,16rem);height:auto;margin:0 auto;background:#fff;border-radius:.5rem}
.soft{color:var(--soft);font-size:.875rem}
.row{display:flex;flex-wrap:wrap;gap:.5rem}
.row input{flex:1 1 12rem;min-width:0}
input,button,a{font:inherit;font-size:.875rem;color:inherit;background:none;border:1px solid var(--line);border-radius:.5rem;padding:.5rem .75rem}
a{text-decoration:none}
button{cursor:pointer}
a:hover,button:hover{border-color:var(--soft)}
details{border-top:1px solid var(--line);padding-top:.875rem}
summary{cursor:pointer;overflow-wrap:anywhere}
details[open] summary{margin-bottom:.875rem}
details>div{display:grid;gap:.875rem}
";

/// Copies what is next to a button, and says so. Without the clipboard, which takes TLS, the old
/// way does.
const SCRIPT: &str = "\
for(const button of document.querySelectorAll('button')){
button.addEventListener('click',async()=>{
const field=button.previousElementSibling;
try{await navigator.clipboard.writeText(field.value)}
catch{field.select();document.execCommand('copy')}
button.textContent=button.dataset.done})}
";

/// What browsers are told that the page may do: nothing but look like this, and copy.
pub(crate) static POLICY: LazyLock<String> = LazyLock::new(|| {
    let hash = |text: &str| STANDARD.encode(Sha256::digest(text));
    format!(
        "default-src 'none'; style-src 'sha256-{}'; script-src 'sha256-{}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        hash(STYLE),
        hash(SCRIPT)
    )
});

/// The words of the page in one language.
pub(crate) struct Words {
    /// The language.
    code: &'static str,
    /// Above the traffic.
    traffic: &'static str,
    /// How much was used: `{used}`.
    used: &'static str,
    /// How much was used of how much: `{used}` and `{quota}`.
    used_of: &'static str,
    /// Nothing is left.
    used_up: &'static str,
    /// When it starts anew: `{date}`.
    anew: &'static str,
    /// Until when the consumer may come in: `{date}`.
    valid: &'static str,
    /// Since when it may not: `{date}`.
    expired: &'static str,
    /// Above the ways to get everything into an app.
    add: &'static str,
    /// What to do there.
    add_hint: &'static str,
    /// What the address is.
    address: &'static str,
    /// On the buttons that copy.
    copy: &'static str,
    /// On those that have.
    copied: &'static str,
    /// Above the links.
    single: &'static str,
    /// What they are for.
    single_hint: &'static str,
    /// What to keep in mind.
    secret: &'static str,
}

/// English.
const ENGLISH: Words = Words {
    code: "en",
    traffic: "Traffic",
    used: "{used} used",
    used_of: "{used} of {quota} used",
    used_up: "The traffic is used up.",
    anew: "It starts anew on {date}.",
    valid: "Valid until {date}.",
    expired: "Expired on {date}.",
    add: "Add everything to an app",
    add_hint: "Scan the code with the app on your phone, or open the one on this device.",
    address: "Address of the subscription",
    copy: "Copy",
    copied: "Copied",
    single: "One at a time",
    single_hint: "For apps that take no subscriptions.",
    secret: "Keep this page to yourself: whoever has its address can use the proxies in your name.",
};

/// Chinese.
const CHINESE: Words = Words {
    code: "zh-CN",
    traffic: "流量",
    used: "已用 {used}",
    used_of: "已用 {used}，共 {quota}",
    used_up: "流量已用完。",
    anew: "{date} 重新计算。",
    valid: "有效期至 {date}。",
    expired: "已于 {date} 过期。",
    add: "全部添加到客户端",
    add_hint: "用手机上的客户端扫码，或者打开本机的客户端。",
    address: "订阅地址",
    copy: "复制",
    copied: "已复制",
    single: "单个节点",
    single_hint: "给不支持订阅的客户端用。",
    secret: "请不要把本页给别人：拿到地址的人可以用你的名义使用代理。",
};

impl Words {
    /// Returns those for a browser that accepts the languages in `accepted`, the best first.
    pub(crate) fn for_languages(accepted: &str) -> &'static Self {
        let mut accepted = accepted.split(',').map(str::trim_start);
        let known = accepted.find_map(|language| match language.get(..2)? {
            "zh" => Some(&CHINESE),
            "en" => Some(&ENGLISH),
            _ => None,
        });
        known.unwrap_or(&ENGLISH)
    }
}

/// What a page is about.
pub(crate) struct Page<'a> {
    /// What the subscription is called.
    pub(crate) title: &'a str,
    /// Its address.
    pub(crate) url: &'a str,
    /// How the consumer is doing.
    pub(crate) consumer: &'a ConsumerReport,
    /// When it may come in no longer.
    pub(crate) expires_at: Option<SystemTime>,
    /// The ways in.
    pub(crate) nodes: &'a [Node],
    /// The words to use.
    pub(crate) words: &'static Words,
}

impl Page<'_> {
    /// Writes the page.
    pub(crate) fn html(&self) -> String {
        let Words {
            code,
            add,
            add_hint,
            address,
            secret,
            ..
        } = self.words;
        let (title, name) = (plain(self.title), plain(self.consumer.name.as_str()));
        let apps: String = self
            .imports()
            .iter()
            .map(|(app, link)| format!("<a href=\"{}\">{app}</a>\n", plain(link)))
            .collect();
        format!(
            "<!doctype html>\n<html lang=\"{code}\">\n<head>\n<meta charset=\"utf-8\">\n\
             <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
             <meta name=\"robots\" content=\"noindex\">\n<title>{title}</title>\n\
             <style>{STYLE}</style>\n</head>\n<body>\n<main>\n\
             <header><h1>{title}</h1><p class=\"soft\">{name}</p></header>\n{state}\
             <section><h2>{add}</h2><p class=\"soft\">{add_hint}</p>\n{code_of_all}\
             {copy_all}<div class=\"row\">\n{apps}</div></section>\n{single}\
             <p class=\"soft\">{secret}</p>\n</main>\n<script>{SCRIPT}</script>\n</body>\n</html>\n",
            state = self.state(),
            code_of_all = drawing(self.url),
            copy_all = self.copy(address, self.url),
            single = self.single(),
        )
    }

    /// Writes how much was used, and until when the consumer may come in.
    fn state(&self) -> String {
        let (words, consumer) = (self.words, self.consumer);
        let used = readable(consumer.used);
        let traffic = match consumer.quota {
            Some(quota) => format!(
                "<p>{}</p>\n<progress max=\"{quota}\" value=\"{}\"></progress>\n",
                words
                    .used_of
                    .replace("{used}", &used)
                    .replace("{quota}", &readable(quota)),
                consumer.used.min(quota),
            ),
            None => format!("<p>{}</p>\n", words.used.replace("{used}", &used)),
        };
        let mut notes = Vec::new();
        if consumer.state == ConsumerState::UsedUp {
            notes.push(words.used_up.to_owned());
        }
        if let Some(until) = consumer.until.filter(|_| consumer.quota.is_some()) {
            notes.push(words.anew.replace("{date}", &day(until)));
        }
        if let Some(at) = self.expires_at {
            let is_over = consumer.state == ConsumerState::Expired;
            let text = if is_over { words.expired } else { words.valid };
            notes.push(text.replace("{date}", &day(at)));
        }
        let notes = if notes.is_empty() {
            String::new()
        } else {
            format!("<p class=\"soft\">{}</p>", notes.join(" "))
        };
        format!(
            "<section><h2>{}</h2>\n{traffic}{notes}</section>\n",
            words.traffic
        )
    }

    /// Returns the apps that can be told to fetch the subscription, with the links that do so.
    fn imports(&self) -> [(&'static str, String); 5] {
        let (url, title) = (escape(self.url), escape(self.title));
        let encoded = URL_SAFE_NO_PAD.encode(self.url);
        [
            (
                "Clash / mihomo",
                format!("clash://install-config?url={url}&name={title}"),
            ),
            (
                "sing-box",
                format!("sing-box://import-remote-profile?url={url}#{title}"),
            ),
            (
                "Shadowrocket",
                format!("shadowrocket://add/sub://{encoded}?remark={title}"),
            ),
            ("Hiddify", format!("hiddify://import/{}#{title}", self.url)),
            (
                "v2rayNG",
                format!("v2rayng://install-sub?url={url}#{title}"),
            ),
        ]
    }

    /// Writes the links to the single listeners.
    fn single(&self) -> String {
        let links = self.nodes.iter().filter_map(|node| {
            let link = link(node)?;
            Some(format!(
                "<details><summary>{} <span class=\"soft\">{}</span></summary><div>\n{}{}</div></details>\n",
                plain(&node.name),
                node.protocol,
                drawing(&link),
                self.copy(&node.name, &link),
            ))
        });
        let links: String = links.collect();
        if links.is_empty() {
            return links;
        }
        let words = self.words;
        format!(
            "<section><h2>{}</h2><p class=\"soft\">{}</p>\n{links}</section>\n",
            words.single, words.single_hint
        )
    }

    /// Writes `text`, which is called `label`, with a button that copies it.
    fn copy(&self, label: &str, text: &str) -> String {
        format!(
            "<div class=\"row\"><input readonly aria-label=\"{}\" value=\"{}\"><button type=\"button\" data-done=\"{}\">{}</button></div>\n",
            plain(label),
            plain(text),
            self.words.copied,
            self.words.copy,
        )
    }
}

/// Draws the QR code of `text`, or nothing if it is too long for one.
fn drawing(text: &str) -> String {
    let code = qr::draw(text);
    let drawing = code.map(|code| {
        format!(
            "<svg viewBox=\"0 0 {0} {0}\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR\"><path d=\"{1}\"/></svg>\n",
            code.size, code.path
        )
    });
    drawing.unwrap_or_default()
}

/// Writes `text` so that HTML takes it for nothing else, also inside of quotes.
fn plain(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    for letter in text.chars() {
        match letter {
            '&' => plain.push_str("&amp;"),
            '<' => plain.push_str("&lt;"),
            '>' => plain.push_str("&gt;"),
            '"' => plain.push_str("&quot;"),
            '\'' => plain.push_str("&#39;"),
            letter => plain.push(letter),
        }
    }
    plain
}

/// Writes `bytes` with the unit that suits them, such as `12.3 GiB`.
fn readable(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let (mut value, mut unit) = (bytes as f64 / 1024.0, 0);
    // What would be written as 1024.0 is one of the next.
    while value >= 1023.95 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    let digits = usize::from(value.fract() >= 0.05 && value < 1023.0);
    format!("{value:.digits$} {}", UNITS[unit])
}

/// Returns the day that `time` is on, in UTC.
fn day(time: SystemTime) -> String {
    let text = rfc3339(time);
    text.split_once('T')
        .map_or(text.clone(), |(day, _)| day.to_owned())
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::node::samples;

    /// The page of a consumer in this `state`, which has a quota of 2 GiB from 2025-10-29 to
    /// 2025-11-28 and may come in until 2026-01-02.
    fn page(state: ConsumerState, used: u64, accepted: &str) -> String {
        let at = |days: u64| UNIX_EPOCH + Duration::from_secs(days * 24 * 60 * 60);
        let consumer = ConsumerReport {
            name: "alice".parse().unwrap(),
            state,
            connections: 0,
            total: used,
            used,
            quota: Some(2 << 30),
            since: at(20_390),
            until: Some(at(20_420)),
        };
        let page = Page {
            title: "Here",
            url: "https://example.com/sub/token",
            consumer: &consumer,
            expires_at: Some(at(20_455)),
            nodes: &samples::every_kind(),
            words: Words::for_languages(accepted),
        };
        page.html()
    }

    /// Browsers take the style and run the script of the page, whose hashes the policy has, and
    /// nothing else.
    #[test]
    fn keeps_to_its_policy() {
        let html = page(ConsumerState::Active, 0, "");
        for tag in ["style", "script"] {
            let (_, rest) = html.split_once(&format!("<{tag}>")).unwrap();
            let (text, rest) = rest.split_once(&format!("</{tag}>")).unwrap();
            let hash = STANDARD.encode(Sha256::digest(text));
            assert!(POLICY.contains(&format!("{tag}-src 'sha256-{hash}'")));
            assert!(!rest.contains(&format!("<{tag}")));
        }
        assert!(!html.contains(" style=") && !html.contains(" onclick="));
    }

    /// Whatever people write stays text, also inside of quotes.
    #[test]
    fn takes_nothing_for_html() {
        assert_eq!(
            plain("<a href=\"x\">'&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;"
        );
    }

    /// People get to know how much is left and until when, or why nothing works any longer, in
    /// the first of their languages that there are words for.
    #[test]
    fn tells_how_they_are_doing() {
        let doing = |state, used, accepted| {
            let html = page(state, used, accepted);
            let (_, rest) = html.split_once("<h2>").unwrap();
            rest.split_once("</section>").unwrap().0.to_owned()
        };
        let english = doing(ConsumerState::Active, 1536 << 20, "de, en;q=0.8, zh;q=0.5");
        assert_eq!(
            english,
            "Traffic</h2>\n<p>1.5 GiB of 2 GiB used</p>\n\
             <progress max=\"2147483648\" value=\"1610612736\"></progress>\n\
             <p class=\"soft\">It starts anew on 2025-11-28. Valid until 2026-01-02.</p>"
        );
        let over = doing(ConsumerState::UsedUp, 3 << 30, "zh-CN,zh;q=0.9,en;q=0.8");
        assert!(over.contains("value=\"2147483648\""), "{over}");
        assert!(over.contains(">流量已用完。 2025-11-28 重新计算。 有效期至 2026-01-02。<"));
        let expired = doing(ConsumerState::Expired, 0, "*");
        assert!(expired.contains(" Expired on 2026-01-02.<"), "{expired}");
    }

    /// Every way in has its link and its code, but for those that there is no link to.
    #[test]
    fn has_every_link() {
        let html = page(ConsumerState::Active, 0, "");
        let nodes = samples::every_kind();
        let links: Vec<_> = nodes.iter().filter_map(link).collect();
        assert_eq!(html.matches("<details>").count(), links.len());
        assert_eq!(html.matches("<svg ").count(), links.len() + 1);
        for link in links {
            assert!(
                html.contains(&format!("value=\"{}\"", plain(&link))),
                "{link}"
            );
        }
    }
}
