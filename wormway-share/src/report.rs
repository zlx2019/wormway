//! What the Admin API tells about sharing.

use wormway_accounts::Known;
use wormway_core::config::{Name, PublicHost};
use wormway_runtime::{LinkReport, ShareReport, SharesReport, SubscriptionReport};

use crate::state::token;
use crate::{Shares, links, qr};

impl SharesReport for Shares {
    fn share(&self, name: &Name, host: Option<&PublicHost>) -> Option<ShareReport> {
        let account = self.shared.accounts.find(name.as_str())?;
        let (state, certificates) = (self.shared.state.load(), &self.shared.certificates);
        // One with no password that is known itself still gets to listeners that do not ask.
        let stranger = Known {
            account,
            password: None,
            uuid: None,
        };
        let member = state.by_name(name).unwrap_or(&stranger);
        let host = host.cloned().or_else(|| state.host(certificates));
        let every: Vec<_> = state.doors.iter().map(|door| door.name.clone()).collect();
        let nodes = if every.is_empty() {
            Vec::new()
        } else {
            state.nodes(member, &every, host.as_ref(), certificates, &[])
        };
        let links = nodes.into_iter().filter_map(|node| {
            let url = links::link(&node)?;
            Some(LinkReport {
                code: qr::draw(&url),
                url,
                listener: node.listener,
                protocol: node.protocol,
                name: node.name,
            })
        });
        let token = token(member);
        let subscriptions = state.entrances.iter().filter_map(|entrance| {
            let url = entrance.url(host.as_ref(), token.as_ref()?)?;
            Some(SubscriptionReport {
                route: entrance.route.clone(),
                code: qr::draw(&url),
                url,
            })
        });
        Some(ShareReport {
            subscriptions: subscriptions.collect(),
            links: links.collect(),
            host,
        })
    }
}
