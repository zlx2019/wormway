//! End-to-end tests of `wormway agent`: a machine that nobody can connect to publishes a website
//! through a running Wormway.
#![cfg(unix)]

#[allow(dead_code, reason = "an agent has no Admin API")]
mod common;

use std::process::Command;

use crate::common::{Wormway, get, temp_config, upstream};

/// What the machine signs in with. It has to be written in another way in the link.
const PASSWORD: &str = "correct horse/battery";
/// The same in a link.
const ESCAPED: &str = "correct%20horse%2Fbattery";

/// Returns `wormway agent` with `args`, and `tunnel` as the link in its environment.
fn agent(tunnel: &str, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wormway"));
    command.arg("agent").args(args);
    for name in ["WORMWAY_ALLOW", "WORMWAY_LOG"] {
        command.env_remove(name);
    }
    command.env("WORMWAY_TUNNEL", tunnel);
    command
}

/// A website near the machine is there for everybody as long as the agent runs, which stops cleanly
/// and keeps the password to itself.
#[test]
fn publishes_a_website() {
    let target = upstream("hello from the machine");
    let config = format!(
        r#"version = 1
        [config]
        source = "file"
        [admin]
        listen = "127.0.0.1:0"
        [listeners.web]
        listen = ["127.0.0.1:0"]
        protocol = "http"
        [listeners.tunnel]
        listen = ["127.0.0.1:0"]
        protocol = "tunnel"
        [routes.all]
        upstream = "site"
        [upstreams.site]
        targets = ["{target}"]
        outbound = "home"
        [outbounds.home]
        protocol = "tunnel"
        password = "{PASSWORD}"
        "#
    );
    let mut wormway = Wormway::start(&temp_config("agent", &config));
    let tunnel = wormway.listener_addr("tunnel");
    let web = wormway.listener_addr("web");
    let link = format!("wormway://home:{ESCAPED}@{tunnel}");
    let allow = format!("192.0.2.1:80 {target}");
    let mut agent = Wormway::spawn(&mut agent(&link, &["--allow", &allow]));
    agent.wait_for("the tunnel is up");
    let expected = (200, "hello from the machine".to_owned());
    assert_eq!(get(&web, "/", None), expected);
    // There is nothing to read again.
    agent.signal("HUP");
    assert_eq!(get(&web, "/", None), expected);
    agent.signal("TERM");
    agent.wait_for("stopped");
    assert_eq!(agent.exit_code(), Some(0));
    let log = agent.drain().join("\n");
    assert!(!log.contains("horse"), "{log}");
    wormway.wait_for("a machine has left");
    wormway.signal("TERM");
    assert_eq!(wormway.exit_code(), Some(0));
}

/// What is wrong with the arguments is told right away, without the password.
#[test]
fn says_what_is_wrong() {
    let sound = format!("wormway://home:{ESCAPED}@example.com:7443");
    for (link, args, expected) in [
        (
            "https://home:horse@example.com",
            &["--allow", "nas.lan"][..],
            "error: the link of the tunnel: must have the form wormway://NAME:PASSWORD@HOST:PORT",
        ),
        (
            "wormway://home:horse@example.com:7443",
            &["--allow", "nas.lan"],
            "error: password: must have at least 16 bytes",
        ),
        (&sound, &[], "--allow <DESTINATION>"),
        (
            &sound,
            &["--allow", "nas.lan:0"],
            "invalid destination \"nas.lan:0\"",
        ),
        (
            &sound,
            &["--allow", "nas.lan", "--log", "a=b=c"],
            "error: what to log: ",
        ),
    ] {
        let output = agent(link, args).output().expect("run wormway");
        let told = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?}");
        assert!(told.contains(expected), "{args:?}: {told}");
        assert!(!told.contains("horse"), "{told}");
    }
}
