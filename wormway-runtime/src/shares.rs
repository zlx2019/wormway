//! What others need to get in: consumers have links to the listeners, and addresses where their apps
//! fetch them, and machines have links that make tunnels. The Admin API shows it.

use wormway_core::config::{Name, Protocol, PublicHost};

/// Tells what consumers and machines need to get in.
pub trait SharesReport: Send + Sync + 'static {
    /// Returns what consumer `name` needs, or `None` if there is no such consumer. `host` leads to
    /// the listeners whose settings do not tell where clients reach them.
    fn share(&self, name: &Name, host: Option<&PublicHost>) -> Option<ShareReport>;

    /// Returns what a machine needs to sign in for `outbound`, or `None` if that is not one that
    /// machines sign in for. `host` leads to the listeners as for [`share`](Self::share).
    fn invite(&self, outbound: &Name, host: Option<&PublicHost>) -> Option<InviteReport>;
}

/// What a consumer needs to get in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareReport {
    /// The host that leads to the listeners whose settings do not tell: the one that was given, or
    /// one that the configuration suggests, if it does. There are no links to them without it.
    pub host: Option<PublicHost>,
    /// Where its apps fetch everything, for each route with a subscription, in name order.
    pub subscriptions: Vec<SubscriptionReport>,
    /// The links to the listeners that it may use, in name order.
    pub links: Vec<LinkReport>,
}

/// Where apps fetch what a consumer needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionReport {
    /// The route with the subscription.
    pub route: Name,
    /// The address, which is as secret as the password.
    pub url: String,
    /// The address for a phone to read.
    pub code: Option<QrCode>,
}

/// A link to a listener with all that an app needs to use it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkReport {
    /// The listener.
    pub listener: Name,
    /// The protocol that it speaks.
    pub protocol: Protocol,
    /// What apps call it.
    pub name: String,
    /// The link, which holds the password.
    pub url: String,
    /// The link for a phone to read.
    pub code: Option<QrCode>,
}

/// What a machine needs to sign in for an outbound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteReport {
    /// The host that leads to the listeners whose settings do not tell, see [`ShareReport::host`].
    pub host: Option<PublicHost>,
    /// A link for each way into a listener for tunnels, in the order of the listeners.
    pub links: Vec<InviteLink>,
}

/// A link that a machine makes a tunnel with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteLink {
    /// The listener.
    pub listener: Name,
    /// What sets it apart from other ways into the same listener.
    pub name: String,
    /// The link, which holds the password.
    pub url: String,
}

/// A QR code as a drawing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrCode {
    /// How many modules it is wide and high, with the light ones around it that readers need.
    pub size: usize,
    /// The dark modules as the path of an SVG image, on a light ground.
    pub path: String,
}
