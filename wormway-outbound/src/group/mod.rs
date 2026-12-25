//! Several outbounds that look like one. Each connection goes through one that works, and if it
//! does not get out there after all, through another one. Which of them work is looked at now and
//! then, for as long as somebody needs to know.

mod look;

use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwapOption;
use tokio::time::timeout;
use wormway_core::config::GroupPick;
use wormway_protocols::{Destination, Host};
use wormway_runtime::{BoxFuture, MemberReport, MemberState};

pub(crate) use self::look::Fetch;
use self::look::{Look, Watch};
use crate::addresses::Addresses;
use crate::attempts::Attempts;
use crate::error::{ConnectError, Failure};
use crate::trail::Trail;
use crate::tunnel::Tunnel;
use crate::{Connected, Outbound};

/// How long a member has to itself to connect before the next one is tried at the same time.
const NEXT_MEMBER: Duration = Duration::from_secs(2);
/// How much faster another member has to be to take the place of the one that was the fastest.
const TOLERANCE: Duration = Duration::from_millis(50);

/// Several outbounds, one of which each connection goes through.
pub(crate) struct Group {
    /// They, in the order of the configuration.
    members: Box<[Member]>,
    /// Which of them connections go through.
    pick: GroupPick,
    /// Whose turn it is.
    turn: AtomicUsize,
    /// The one that is taken for the fastest.
    favourite: AtomicUsize,
    /// What the members are looked at with, and when.
    fetch: Arc<Fetch>,
    /// Has them looked at, once the group is in effect.
    watch: OnceLock<Watch>,
}

/// An outbound of a group.
struct Member {
    /// The outbound.
    outbound: Arc<Outbound>,
    /// What the last look at it has shown.
    look: ArcSwapOption<Look>,
    /// Whether it leads to machines that only have to be there to work, which shows without a look.
    is_plain: bool,
}

impl Member {
    /// Whether it seems to work: neither the last look at it has shown anything else, if there was
    /// one, nor what has gone through it since.
    fn works(&self) -> bool {
        match self.presence() {
            Some(presence) => presence.is_ok(),
            None => self.has_passed() && !self.outbound.is_failing(),
        }
    }

    /// Returns how far away the machine is that it leads to, or why there is none, if that shows
    /// without a look.
    fn presence(&self) -> Option<Result<Duration, &'static str>> {
        let tunnel = self.outbound.tunnel().filter(|_| self.is_plain);
        tunnel.map(Tunnel::presence)
    }

    /// Whether the last look at it has shown that it works, if there was one.
    fn has_passed(&self) -> bool {
        let look = self.look.load();
        look.as_ref().is_none_or(|look| look.result.is_ok())
    }

    /// Whether it seems to work, for datagrams too.
    fn passes_datagrams(&self) -> bool {
        self.works() && self.outbound.passes_datagrams()
    }

    /// Whether it has turned out since the last look that it does not work.
    fn has_failed(&self) -> bool {
        self.presence().is_none() && self.has_passed() && self.outbound.is_failing()
    }

    /// Returns how long it took to answer the last time, if it did.
    fn latency(&self) -> Option<Duration> {
        match self.presence() {
            Some(presence) => presence.ok(),
            None => self.look.load().as_ref()?.result.as_ref().ok().copied(),
        }
    }

    /// Returns whether it works, and since when that is known.
    fn report(&self) -> (MemberState, Option<SystemTime>) {
        if let Some(presence) = self.presence() {
            let down = |problem: &str| MemberState::Down(problem.to_owned());
            let state = presence.map_or_else(down, MemberState::Up);
            return (state, Some(SystemTime::now()));
        }
        let look = self.look.load();
        let state = match look.as_ref().map(|look| &look.result) {
            Some(Err(problem)) => MemberState::Down(problem.clone()),
            _ if self.outbound.is_failing() => {
                MemberState::Down("a connection has failed since the last look".to_owned())
            }
            Some(Ok(latency)) => MemberState::Up(*latency),
            None => MemberState::Unknown,
        };
        (state, look.as_ref().map(|look| look.at))
    }

    /// Whether it is the outbound with this ID, or a group that it belongs to.
    fn leads_to(&self, id: u64) -> bool {
        let group = self.outbound.group();
        self.outbound.id() == id || group.is_some_and(|group| group.has(id))
    }
}

impl Group {
    /// Goes through one of `members`, which are looked at with `fetch`. What the `last` group with
    /// this name knows about them still counts, if it has looked at them in the same way.
    pub(crate) fn new(
        members: Vec<Arc<Outbound>>,
        pick: GroupPick,
        fetch: Arc<Fetch>,
        last: Option<&Self>,
    ) -> Self {
        let last = last.filter(|last| last.fetch.is_like(&fetch));
        let known = |outbound: &Outbound| {
            let mut members = last?.members.iter();
            let member = members.find(|member| member.outbound.id() == outbound.id());
            member?.look.load_full()
        };
        let members = members.into_iter().map(|outbound| Member {
            look: ArcSwapOption::new(known(&outbound)),
            is_plain: outbound.tunnel().is_some() && fetch.is_usual,
            outbound,
        });
        let group = Self {
            members: members.collect(),
            pick,
            turn: AtomicUsize::new(0),
            favourite: AtomicUsize::new(0),
            fetch,
            watch: OnceLock::new(),
        };
        group.settle();
        group
    }

    /// Whether these are its members.
    pub(crate) fn consists_of(&self, members: &[Arc<Outbound>]) -> bool {
        let own = self.members.iter().map(|member| member.outbound.id());
        own.eq(members.iter().map(|outbound| outbound.id()))
    }

    /// Whether the outbound with this ID is one of the members, or belongs to one that is a group.
    fn has(&self, id: u64) -> bool {
        self.members.iter().any(|member| member.leads_to(id))
    }

    /// Whether one of the members seems to work.
    pub(crate) fn works(&self) -> bool {
        self.members.iter().any(Member::works)
    }

    /// Whether one of the members takes datagrams, as their settings have it.
    pub(crate) fn takes_datagrams(&self) -> bool {
        let mut members = self.members.iter();
        members.any(|member| member.outbound.takes_datagrams())
    }

    /// Whether datagrams get out through one of the members, for all that anybody knows.
    pub(crate) fn passes_datagrams(&self) -> bool {
        self.members.iter().any(Member::passes_datagrams)
    }

    /// Connects to `destination` through a member, with `addresses` and `trail` as for
    /// [`Outbound::connect`]. If that one does not work, another one gets its chance, and if it
    /// takes long, another one tries it at the same time.
    pub(crate) fn connect<'a>(
        &'a self,
        destination: &'a Destination,
        addresses: &'a Addresses<'_>,
        trail: &'a Trail,
    ) -> BoxFuture<'a, Result<Connected, ConnectError>> {
        Box::pin(async move {
            let (mut tried, mut problems) = (Vec::new(), Vec::new());
            let mut attempts = Attempts::new();
            loop {
                if let Some(index) = self.next(destination, &tried, |_| true, Member::works) {
                    let member = &self.members[index].outbound;
                    let connecting = member.connect(destination, addresses, trail);
                    attempts.add(tried.len(), connecting);
                    tried.push(index);
                } else if attempts.is_empty() {
                    return Err(ConnectError::outbound(problems.join("; ")));
                }
                let ended = if tried.len() == self.members.len() {
                    attempts.next().await
                } else {
                    let ended = timeout(NEXT_MEMBER, attempts.next()).await;
                    ended.ok().flatten()
                };
                match ended {
                    Some((turn, Ok(connected))) => {
                        // Those that had more time are not worth the wait until the next look.
                        for late in attempts.keys().filter(|other| **other < turn) {
                            self.members[tried[*late]].outbound.fail();
                        }
                        let member = &self.members[tried[turn]].outbound;
                        return Ok(Connected {
                            // That of a group in this one is closer.
                            member: connected.member.or_else(|| Some(member.clone())),
                            ..connected
                        });
                    }
                    Some((_, Err(error))) if error.failure == Failure::Outbound => {
                        problems.push(error.detail);
                    }
                    // It is not up to the member.
                    Some((_, Err(error))) => return Err(error),
                    None => {}
                }
            }
        })
    }

    /// Returns the outbound that datagrams to `destination` should go through, if there is one that
    /// takes them, besides those with an ID in `tried`.
    pub(crate) fn choose(&self, destination: &Destination, tried: &[u64]) -> Option<Arc<Outbound>> {
        let mut passed = Vec::new();
        let takes_them = |member: &Member| member.outbound.takes_datagrams();
        loop {
            let index = self.next(destination, &passed, takes_them, Member::passes_datagrams)?;
            let chosen = self.members[index].outbound.choose(destination, tried);
            if chosen.is_some() {
                return chosen;
            }
            passed.push(index);
        }
    }

    /// Whether datagrams that go through the outbound with this ID, which belongs to it, had better
    /// go through another one: it does not work, and there is one that does. Whoever asks still has
    /// some.
    pub(crate) fn leaves(&self, id: u64) -> bool {
        self.note_use();
        let of_them = |own| {
            let members = self.members.iter();
            members.filter(move |member| member.leads_to(id) == own)
        };
        let has_better =
            !of_them(true).any(Member::works) && of_them(false).any(Member::passes_datagrams);
        has_better || of_them(true).any(|member| member.outbound.leaves(id))
    }

    /// Whether none of its members leads anywhere for now, see [`Outbound::is_deserted`].
    pub(crate) fn is_deserted(&self) -> bool {
        let mut members = self.members.iter();
        members.all(|member| member.outbound.is_deserted())
    }

    /// Returns the index of the member to try next for `destination`, after those that were `tried`
    /// already, if there is another one that `fits`. Those of which nobody can say that each `works`
    /// have to wait until there are no others.
    fn next(
        &self,
        destination: &Destination,
        tried: &[usize],
        fits: impl Fn(&Member) -> bool,
        works: impl Fn(&Member) -> bool,
    ) -> Option<usize> {
        self.note_use();
        let left = || {
            let members = self.members.iter().enumerate();
            members.filter(|(index, member)| !tried.contains(index) && fits(member))
        };
        if left().any(|(_, member)| works(member)) {
            self.pick_of(destination, || left().filter(|(_, member)| works(member)))
        } else {
            self.pick_of(destination, left)
        }
    }

    /// Returns the index of the one of `members` that connections to `destination` go through.
    fn pick_of<'a, M>(&self, destination: &Destination, members: impl Fn() -> M) -> Option<usize>
    where
        M: Iterator<Item = (usize, &'a Member)>,
    {
        let picked = match self.pick {
            GroupPick::First => members().next(),
            GroupPick::Fastest => {
                let favourite = self.favourite.load(Ordering::Relaxed);
                let favourite = members().find(|(index, _)| *index == favourite);
                // Those that nobody knows anything about come last.
                let latency = |member: &Member| member.latency().unwrap_or(Duration::MAX);
                favourite.or_else(|| members().min_by_key(|(_, member)| latency(member)))
            }
            GroupPick::RoundRobin => {
                let turn = self.turn.fetch_add(1, Ordering::Relaxed);
                let turn = turn.checked_rem(members().count())?;
                members().nth(turn)
            }
            GroupPick::ConsistentHash => {
                // Every site ranks the members in an order of its own, which stays the same for the
                // others when one of them is not there.
                let site = site(&destination.host);
                members().max_by_key(|(_, member)| rank(site, member.outbound.name().as_str()))
            }
        };
        picked.map(|(index, _)| index)
    }

    /// Takes note that something goes through the group, and of members that have turned out not to
    /// work since the last look.
    fn note_use(&self) {
        let Some(watch) = self.watch.get() else {
            return;
        };
        watch.note_use();
        if self.members.iter().any(Member::has_failed) {
            watch.note_failure();
        }
    }

    /// Decides anew which member is the fastest.
    fn settle(&self) {
        let latency = |index: usize| {
            let member: &Member = self.members.get(index)?;
            member.latency().filter(|_| member.works())
        };
        let indexes = 0..self.members.len();
        let fastest = indexes.filter_map(|index| Some((latency(index)?, index)));
        let Some((shortest, fastest)) = fastest.min() else {
            return;
        };
        let favourite = latency(self.favourite.load(Ordering::Relaxed));
        if favourite.is_none_or(|favourite| favourite > shortest + TOLERANCE) {
            self.favourite.store(fastest, Ordering::Relaxed);
        }
    }

    /// Returns how the members are doing. The one that everything goes through is marked, if there
    /// is such a one.
    pub(crate) fn report(&self) -> Vec<MemberReport> {
        let members = || self.members.iter().enumerate();
        let mut working = members().filter(|(_, member)| member.works());
        let picked = match self.pick {
            GroupPick::First => working.next(),
            GroupPick::Fastest => {
                let favourite = self.favourite.load(Ordering::Relaxed);
                working.find(|(index, member)| *index == favourite && member.latency().is_some())
            }
            GroupPick::RoundRobin | GroupPick::ConsistentHash => None,
        };
        let picked = picked.map(|(index, _)| index);
        let reports = members().map(|(index, member)| {
            let (state, checked) = member.report();
            MemberReport {
                name: member.outbound.name().clone(),
                state,
                checked,
                is_picked: picked == Some(index),
            }
        });
        reports.collect()
    }
}

/// Returns what stands for the site that `host` belongs to: the last two parts of its name, which
/// the names of a site mostly have in common, or its address.
fn site(host: &Host) -> u64 {
    let mut hasher = DefaultHasher::new();
    match host {
        Host::Name(name) => {
            let name = name.as_str();
            let mut dots = name.rmatch_indices('.');
            let start = dots.nth(1).map_or(0, |(dot, _)| dot + 1);
            name[start..].hash(&mut hasher);
        }
        Host::Ip(ip) => ip.hash(&mut hasher),
    }
    hasher.finish()
}

/// Returns how much a `site` wants the member called `name`, compared with the others.
fn rank(site: u64, name: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    (site, name).hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use wormway_core::config::{CheckUrl, DnsSettings};
    use wormway_dns::Resolver;

    use super::*;
    use crate::Way;

    /// Outbounds with these names that go straight to destinations.
    fn outbounds(names: &[&str]) -> Vec<Arc<Outbound>> {
        let straight = |name: &&str| {
            let way = Way::Direct(Arc::default());
            Arc::new(Outbound::new(name.parse().unwrap(), way))
        };
        names.iter().map(straight).collect()
    }

    /// Fetches `url`, which nobody does here.
    fn fetch(url: &str) -> Arc<Fetch> {
        let url: CheckUrl = url.parse().unwrap();
        Arc::new(Fetch {
            url,
            is_usual: false,
            server: Destination::parse("site.test:80").unwrap(),
            tls: None,
            interval: Duration::from_secs(60),
            limit: Duration::from_secs(5),
            resolver: Resolver::new(DnsSettings::default()),
        })
    }

    /// A group of outbounds with these `names` that goes by `pick`.
    fn group(names: &[&str], pick: GroupPick) -> Group {
        Group::new(outbounds(names), pick, fetch("http://site.test/"), None)
    }

    /// Has the last look at the member at `index` have shown that it answers after `millis`, or
    /// that it does not.
    fn note(group: &Group, index: usize, millis: Option<u64>) {
        let answer = millis.map(Duration::from_millis);
        let look = Look {
            at: SystemTime::now(),
            result: answer.ok_or_else(|| "no answer".to_owned()),
        };
        group.members[index].look.store(Some(Arc::new(look)));
        group.settle();
    }

    /// Returns the name of the member that is next for `host`, after those that were `tried`.
    fn next(group: &Group, host: &str, tried: &[usize]) -> Option<String> {
        let to = Destination::new(Host::parse(host).unwrap(), 443).unwrap();
        let index = group.next(&to, tried, |_| true, Member::works)?;
        Some(group.members[index].outbound.name().to_string())
    }

    /// Returns the members that are next for `site.test`, one after the other has been tried.
    fn order(group: &Group) -> String {
        let (mut names, mut tried) = (String::new(), Vec::new());
        while let Some(name) = next(group, "site.test", &tried) {
            let is_it = |member: &Member| member.outbound.name().as_str() == name;
            tried.push(group.members.iter().position(is_it).unwrap());
            names.push_str(&name);
        }
        names
    }

    /// Returns the member that the report says everything goes through.
    fn picked(group: &Group) -> Option<String> {
        let report = group.report();
        let picked = report.iter().find(|member| member.is_picked);
        picked.map(|member| member.name.to_string())
    }

    /// The first member that works gets everything. Those that do not work have their chance after
    /// all others.
    #[test]
    fn takes_the_first() {
        let group = group(&["a", "b", "c"], GroupPick::First);
        assert_eq!(order(&group), "abc");
        assert_eq!(picked(&group).as_deref(), Some("a"));
        note(&group, 0, None);
        assert_eq!(
            (order(&group), picked(&group)),
            ("bca".to_owned(), Some("b".to_owned()))
        );
        group.members[1].outbound.fail();
        assert_eq!(
            (order(&group), picked(&group)),
            ("cab".to_owned(), Some("c".to_owned()))
        );
        group.members[2].outbound.fail();
        assert_eq!((order(&group), picked(&group)), ("abc".to_owned(), None));
        group.members[1].outbound.recover();
        assert_eq!(order(&group), "bac");
    }

    /// The fastest member gets everything, for as long as it works and none is much faster. The
    /// others step in from the fastest on.
    #[test]
    fn takes_the_fastest() {
        let group = group(&["a", "b", "c", "d"], GroupPick::Fastest);
        assert_eq!((order(&group), picked(&group)), ("abcd".to_owned(), None));
        note(&group, 1, Some(100));
        assert_eq!(
            (order(&group), picked(&group)),
            ("bacd".to_owned(), Some("b".to_owned()))
        );
        note(&group, 0, Some(70));
        assert_eq!(order(&group), "bacd", "not worth it");
        note(&group, 2, Some(49));
        assert_eq!(
            (order(&group), picked(&group)),
            ("cabd".to_owned(), Some("c".to_owned()))
        );
        note(&group, 2, None);
        assert_eq!(
            (order(&group), picked(&group)),
            ("abdc".to_owned(), Some("a".to_owned()))
        );
        group.members[0].outbound.fail();
        assert_eq!((order(&group), picked(&group)), ("bdac".to_owned(), None));
        // What has failed since the last look does not count for the next one.
        note(&group, 3, Some(200));
        assert_eq!(picked(&group).as_deref(), Some("b"));
        group.members[0].outbound.recover();
        note(&group, 0, Some(120));
        note(&group, 3, Some(90));
        group.members[1].outbound.fail();
        assert_eq!(order(&group), "dabc", "wherever they are");
        for index in 0..4 {
            note(&group, index, None);
        }
        assert_eq!(picked(&group), None);
        assert_eq!(order(&group).len(), 4);
    }

    /// Members get connections in turn, those that do not work excepted.
    #[test]
    fn takes_turns() {
        let group = group(&["a", "b", "c"], GroupPick::RoundRobin);
        let turns = |count| -> String {
            let turns = (0..count).map(|_| next(&group, "site.test", &[]).unwrap());
            turns.collect()
        };
        let six = turns(6);
        assert!("abcabcabc".contains(&six), "{six}");
        assert_eq!(picked(&group), None);
        note(&group, 1, None);
        let six = turns(6);
        assert!("acacacac".contains(&six), "{six}");
        assert_eq!(next(&group, "site.test", &[0, 2]).as_deref(), Some("b"));
        assert_eq!(next(&group, "site.test", &[0, 1, 2]), None);
    }

    /// All that goes to one site goes through the same member, whatever the name in front. Without
    /// a member, only its sites go elsewhere.
    #[test]
    fn stays_with_sites() {
        let group = group(&["a", "b", "c"], GroupPick::ConsistentHash);
        let sites: Vec<_> = (0..300).map(|site| format!("site{site}.test")).collect();
        let choices = || -> HashMap<&str, String> {
            let choice = |site: &String| next(&group, site, &[]).unwrap();
            sites
                .iter()
                .map(|site| (site.as_str(), choice(site)))
                .collect()
        };
        let before = choices();
        for (site, name) in &before {
            for host in ["www.", "a.b."] {
                assert_eq!(
                    next(&group, &format!("{host}{site}"), &[]).as_ref(),
                    Some(name)
                );
            }
        }
        for name in ["a", "b", "c"] {
            let count = before.values().filter(|chosen| *chosen == name).count();
            assert!((60..140).contains(&count), "{name}: {count}");
        }
        group.members[1].outbound.fail();
        for (site, name) in choices() {
            assert!(name != "b" && (before[site] == "b" || before[site] == name));
        }
        let of = |host: &str| next(&group, host, &[]);
        assert_eq!(of("192.0.2.1"), of("192.0.2.1"));
        assert_eq!(of("localhost"), of("localhost"));
        assert!((0..50).any(|last| of(&format!("192.0.2.{last}")) != of("192.0.2.1")));
    }

    /// A new group knows what the last one has found out about the members that stay, unless it
    /// fetches something else.
    #[test]
    fn keeps_what_is_known() {
        let members = outbounds(&["a", "b", "c"]);
        let new = |members: &[Arc<Outbound>], url: &str, last: Option<&Group>| {
            Group::new(members.to_vec(), GroupPick::Fastest, fetch(url), last)
        };
        let last = new(&members, "http://site.test/", None);
        note(&last, 0, Some(100));
        note(&last, 2, Some(10));
        let next = new(&members[1..], "http://site.test/", Some(&last));
        assert!(last.consists_of(&members) && !next.consists_of(&members));
        let report = next.report();
        assert_eq!(report[0].state, MemberState::Unknown);
        assert_eq!(report[1].state, MemberState::Up(Duration::from_millis(10)));
        assert!(report[0].checked.is_none() && report[1].checked.is_some());
        assert_eq!(picked(&next).as_deref(), Some("c"));
        let other = new(&members, "http://site.test/other", Some(&last));
        assert!(other.report().iter().all(|member| member.checked.is_none()));
    }

    /// Reports say what is wrong with members, whether a look has shown it or a connection.
    #[test]
    fn reports_problems() {
        let group = group(&["a", "b", "c"], GroupPick::First);
        note(&group, 0, None);
        note(&group, 1, Some(5));
        group.members[1].outbound.fail();
        group.members[2].outbound.fail();
        let down = |member: &MemberReport| match &member.state {
            MemberState::Down(problem) => problem.clone(),
            state => format!("{state:?}"),
        };
        let problems: Vec<_> = group.report().iter().map(down).collect();
        let since = "a connection has failed since the last look";
        assert_eq!(problems, ["no answer", since, since]);
    }

    /// Datagrams go through members that take them, in groups in the group too, and leave those
    /// that have turned out not to work once there is a better one.
    #[test]
    fn chooses_for_datagrams() {
        let inner = Arc::new(group(&["b", "c"], GroupPick::First));
        let nested = Outbound::new("nested".parse().unwrap(), Way::Group(inner.clone()));
        let blocked = Outbound::new("blocked".parse().unwrap(), Way::Block);
        let mut members = vec![Arc::new(blocked), Arc::new(nested)];
        members.extend(outbounds(&["d"]));
        let group = Group::new(members, GroupPick::First, fetch("http://site.test/"), None);
        assert!(group.takes_datagrams());
        let to = Destination::parse("site.test:53").unwrap();
        let choose = |tried: &[u64]| group.choose(&to, tried);
        let name = |chosen: Option<Arc<Outbound>>| chosen.map(|chosen| chosen.name().to_string());
        let b = choose(&[]).unwrap();
        assert_eq!(b.name().as_str(), "b");
        let c = choose(&[b.id()]).unwrap();
        assert_eq!(c.name().as_str(), "c");
        let d = choose(&[b.id(), c.id()]).unwrap();
        assert_eq!(d.name().as_str(), "d");
        assert_eq!(name(choose(&[b.id(), c.id(), d.id()])), None);
        let leaves = || [&b, &c, &d].map(|outbound| group.leaves(outbound.id()));
        assert_eq!(leaves(), [false; 3]);

        b.fail();
        assert_eq!(leaves(), [true, false, false]);
        assert_eq!(name(choose(&[])).as_deref(), Some("c"));
        // The group in between is as good as the best of its members.
        c.fail();
        assert_eq!(leaves(), [true, true, false]);
        assert_eq!(name(choose(&[])).as_deref(), Some("d"));
        d.fail();
        assert_eq!(leaves(), [false; 3]);

        // A proxy that has refused datagrams is good for connections only.
        for outbound in [&b, &c, &d] {
            outbound.recover();
        }
        assert_eq!(leaves(), [false; 3]);
        group.members[1].outbound.fail();
        assert_eq!(leaves(), [true, true, false], "a connection has shown it");
        group.members[1].outbound.recover();
        *b.refused() = Some(tokio::time::Instant::now());
        assert_eq!(name(choose(&[])).as_deref(), Some("c"));
        assert_eq!(order(&inner), "bc");
        assert_eq!(leaves(), [false; 3], "it has got one after all");
        *c.refused() = Some(tokio::time::Instant::now());
        assert_eq!(name(choose(&[])).as_deref(), Some("d"));
        assert_eq!(name(choose(&[d.id()])).as_deref(), Some("b"));
    }
}
