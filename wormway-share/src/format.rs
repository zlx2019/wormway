//! The forms that apps take a subscription in.

/// A form of a subscription.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    /// Links, one in a line.
    Links,
    /// The same in Base64, which nearly every app takes.
    Base64,
    /// A configuration for mihomo, or Clash as people call it.
    Clash,
    /// A configuration for sing-box.
    SingBox,
    /// A page for people.
    Page,
}

impl Format {
    /// Returns the one called `name`, as in `?format=clash`.
    pub(crate) fn named(name: &str) -> Option<Self> {
        Some(match name {
            "links" => Self::Links,
            "base64" => Self::Base64,
            "clash" => Self::Clash,
            "sing-box" => Self::SingBox,
            "page" => Self::Page,
            _ => return None,
        })
    }

    /// Returns the one for an app that calls itself `agent`, which `shows_pages` if it is a
    /// browser.
    pub(crate) fn for_app(agent: &str, shows_pages: bool) -> Self {
        let agent = agent.to_ascii_lowercase();
        let is_one_of = |names: &[&str]| names.iter().any(|name| agent.contains(name));
        if is_one_of(&["hiddify"]) {
            // It says that it is like all of the others, and makes its own rules from links.
            Self::Base64
        } else if is_one_of(&["clash", "mihomo", "stash"]) {
            Self::Clash
        } else if is_one_of(&["sing-box"]) {
            Self::SingBox
        } else if shows_pages && agent.starts_with("mozilla/") {
            Self::Page
        } else {
            Self::Base64
        }
    }

    /// Returns its media type.
    pub(crate) fn media_type(self) -> &'static str {
        match self {
            Self::Links | Self::Base64 => "text/plain; charset=utf-8",
            Self::Clash => "text/yaml; charset=utf-8",
            Self::SingBox => "application/json",
            Self::Page => "text/html; charset=utf-8",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Apps get what they take by what they call themselves, and only browsers get the page.
    #[test]
    fn knows_the_apps() {
        for (agent, format) in [
            ("clash-verge/v2.4.3", Format::Clash),
            ("FlClash/v0.8.90 clash-verge Platform/macos", Format::Clash),
            ("ClashMetaForAndroid/2.11.18.Meta", Format::Clash),
            ("mihomo/1.19.4", Format::Clash),
            ("Stash/3.1.0 Clash/1.9.0", Format::Clash),
            (
                "NekoBox/Android/1.4.1 (Prefer ClashMeta Format)",
                Format::Clash,
            ),
            ("SFA (sing-box 1.14.11; language zh_CN)", Format::SingBox),
            (
                "SFI/1.14.11 (Build 1; sing-box 1.14.11; language en)",
                Format::SingBox,
            ),
            ("sing-box 1.14.11", Format::SingBox),
            (
                "HiddifyNext/2.5.7 (android) like ClashMeta v2ray sing-box",
                Format::Base64,
            ),
            ("v2rayN/7.16.0", Format::Base64),
            ("v2rayNG/1.10.29", Format::Base64),
            (
                "Shadowrocket/2701 CFNetwork/3826.500.131 Darwin/24.5.0",
                Format::Base64,
            ),
            ("curl/8.16.0", Format::Base64),
            ("", Format::Base64),
        ] {
            for shows_pages in [true, false] {
                assert_eq!(Format::for_app(agent, shows_pages), format, "{agent}");
            }
        }
        let browser = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";
        assert_eq!(Format::for_app(browser, true), Format::Page);
        assert_eq!(Format::for_app(browser, false), Format::Base64);
        assert_eq!(Format::named("sing-box"), Some(Format::SingBox));
        assert_eq!(Format::named("Clash"), None);
    }
}
