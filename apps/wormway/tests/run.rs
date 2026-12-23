//! End-to-end tests of `wormway run`: startup, the gateway, the Admin API, reload on SIGHUP and
//! shutdown on SIGINT or SIGTERM; and of the `wormway config` commands against a running Wormway.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

/// How long to wait for a log line or for the process to exit.
const PATIENCE: Duration = Duration::from_secs(10);

/// The Admin API on any free port, so that tests can run side by side.
const ADMIN: &str = "[admin]\nlisten = \"127.0.0.1:0\"\n";

/// File mode without listeners: starts with every binary build.
const EMPTY: &str = "version = 1\n[config]\nsource = \"file\"\n[admin]\nlisten = \"127.0.0.1:0\"\n";

/// Writes `text` as `wormway.toml` into a fresh directory named `name` in Cargo's temporary
/// directory for tests, and returns the path of the file. The data directory goes next to it.
fn temp_config(name: &str, text: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create the test directory");
    let path = dir.join("wormway.toml");
    std::fs::write(&path, text).expect("write the test configuration");
    path
}

/// Starts an HTTP server on a free loopback port that answers every request with `body`, and
/// returns its address.
fn upstream(body: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the upstream");
    let addr = listener.local_addr().expect("upstream address");
    std::thread::spawn(move || {
        for mut stream in listener.incoming().map_while(Result::ok) {
            // Skip the request head, then answer and close.
            let mut request = BufReader::new(stream.try_clone().expect("clone the stream"));
            let mut line = String::new();
            while request.read_line(&mut line).is_ok_and(|read| read > 2) {
                line.clear();
            }
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    addr
}

/// Writes a self-signed certificate for `wormway.test` and its key into `dir` as `<file>.crt` and
/// `<file>.key`.
fn write_certificate(dir: &Path, file: &str) {
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = rcgen::CertificateParams::new(vec!["wormway.test".to_owned()])
        .expect("certificate parameters")
        .self_signed(&key)
        .expect("certificate");
    std::fs::write(dir.join(format!("{file}.crt")), cert.pem()).expect("write the certificate");
    std::fs::write(dir.join(format!("{file}.key")), key.serialize_pem()).expect("write the key");
}

/// Sends `GET path` with an optional token to the Admin API at `addr`, and returns the status
/// code and the body.
fn get(addr: &str, path: &str, token: Option<&str>) -> (u16, String) {
    request(addr, "GET", path, token, "")
}

/// Sends `method path` with an optional token and `body`, JSON unless empty, to the Admin API at
/// `addr`, and returns the status code and the body of the answer.
fn request(addr: &str, method: &str, path: &str, token: Option<&str>, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to the Admin API");
    stream
        .set_read_timeout(Some(PATIENCE))
        .expect("set the read timeout");
    let authorization = token
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    let json = if body.is_empty() {
        ""
    } else {
        "Content-Type: application/json\r\n"
    };
    let length = body.len();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: wormway\r\n{authorization}{json}Content-Length: {length}\r\nConnection: close\r\n\r\n{body}"
    )
    .expect("send the request");
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .expect("read the response");
    let status = response
        .get(9..12)
        .and_then(|code| code.parse().ok())
        .expect("status code");
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or_default();
    (status, body)
}

/// Runs `wormway config ARGS -c path` with the Admin API token `token`, and returns the exit
/// code, standard output and standard error.
fn wormway_config(path: &Path, token: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_wormway"))
        .arg("config")
        .args(args)
        .arg("-c")
        .arg(path)
        .env_remove("WORMWAY_CONFIG")
        .env("WORMWAY_ADMIN_TOKEN", token)
        .output()
        .expect("run wormway config");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Starts `wormway run` in database mode with the Admin API token `token`, and returns it with
/// the address of the Admin API. The `wormway config` commands find the API through the file, so
/// the port the API got is written into it.
fn start_for_config(name: &str, token: &str) -> (Wormway, PathBuf, String) {
    let path = temp_config(name, &format!("version = 1\n{ADMIN}"));
    let mut wormway = Wormway::start_with_env(&path, &[("WORMWAY_ADMIN_TOKEN", token)]);
    let addr = wormway.admin_addr();
    wormway.wait_for("Wormway is ready");
    let text = format!("version = 1\n[admin]\nlisten = \"{addr}\"\n");
    std::fs::write(&path, text).expect("write the Admin API address");
    (wormway, path, addr)
}

/// A `wormway run` process and its log lines.
struct Wormway {
    /// The process.
    child: Child,
    /// Lines of standard error, read by a background thread.
    lines: Receiver<String>,
    /// Lines received so far, shown when a wait fails.
    seen: Vec<String>,
}

impl Wormway {
    /// Starts `wormway run` with the configuration file at `path`.
    fn start(path: &Path) -> Self {
        Self::start_with_env(path, &[])
    }

    /// Starts `wormway run` with the configuration file at `path` and extra environment variables.
    fn start_with_env(path: &Path, env: &[(&str, &str)]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_wormway"))
            .args(["run", "-c"])
            .arg(path)
            .env_remove("WORMWAY_CONFIG")
            .env_remove("WORMWAY_ADMIN_TOKEN")
            .envs(env.iter().copied())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start wormway");
        let stderr = child.stderr.take().expect("piped stderr");
        let (send, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            lines,
            seen: Vec::new(),
        }
    }

    /// Waits for a log line that contains `text` and returns it.
    fn wait_for(&mut self, text: &str) -> String {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) if line.contains(text) => return line,
                Ok(line) => self.seen.push(line),
                Err(_) => panic!(
                    "no log line contains {text:?}, got:\n{}",
                    self.seen.join("\n")
                ),
            }
        }
    }

    /// Returns every log line so far that no wait returned, without waiting for more.
    fn drain(&mut self) -> Vec<String> {
        while let Ok(line) = self.lines.try_recv() {
            self.seen.push(line);
        }
        self.seen.clone()
    }

    /// Waits until listener `name` listens and returns its first address.
    fn listener_addr(&mut self, name: &str) -> String {
        let line = self.wait_for(&format!("listening listener={name}"));
        line.split_once("addr=")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .expect("address in the log line")
            .to_owned()
    }

    /// Waits until the Admin API listens and returns its address, also when a wait for another
    /// line passed it already.
    fn admin_addr(&mut self) -> String {
        let listening = "Admin API listening";
        let line = match self.seen.iter().find(|line| line.contains(listening)) {
            Some(line) => line.clone(),
            None => self.wait_for(listening),
        };
        line.split_once("addr=")
            .map(|(_, addr)| addr.trim().to_owned())
            .expect("address in the log line")
    }

    /// Sends the signal `name`, such as `HUP` or `TERM`.
    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args(["-s", name, &self.child.id().to_string()])
            .status()
            .expect("run kill");
        assert!(status.success(), "kill -s {name} failed");
    }

    /// Waits for the process to exit and returns its exit code.
    fn exit_code(&mut self) -> Option<i32> {
        let deadline = Instant::now() + PATIENCE;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().expect("check the process") {
                return status.code();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("Wormway did not exit, log:\n{}", self.seen.join("\n"));
    }
}

impl Drop for Wormway {
    /// Kills the process if a test failed while it was running.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `wormway run` starts and stops cleanly on SIGTERM.
#[test]
fn stops_on_sigterm() {
    let mut wormway = Wormway::start(&temp_config("run-sigterm", EMPTY));
    wormway.wait_for("Wormway is ready");
    wormway.signal("TERM");
    wormway.wait_for("stopped");
    assert_eq!(wormway.exit_code(), Some(0));
}

/// SIGHUP rereads the file. An invalid file is reported and the running configuration stays;
/// changed static settings are only reported.
#[test]
fn reloads_on_sighup() {
    let path = temp_config("run-sighup", EMPTY);
    let mut wormway = Wormway::start(&path);
    wormway.wait_for("Wormway is ready");

    std::fs::write(&path, format!("{EMPTY}[server]\nthread = 4\n")).expect("write");
    wormway.signal("HUP");
    let failed = wormway.wait_for("reload failed");
    assert!(failed.contains("unknown field `thread`"), "{failed}");

    std::fs::write(&path, format!("{EMPTY}[server]\nthreads = 4\n")).expect("write");
    wormway.signal("HUP");
    wormway.wait_for("static settings changed");
    let reloaded = wormway.wait_for("configuration reloaded");
    assert!(reloaded.contains("config_version=2"), "{reloaded}");

    wormway.signal("INT");
    assert_eq!(wormway.exit_code(), Some(0));
}

/// The gateway forwards the requests of an HTTP listener to the upstream of their route.
#[test]
fn proxies_http_requests() {
    let target = upstream("hello from the upstream");
    let config = format!(
        "{EMPTY}[listeners.web]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\n[routes.all]\nupstream = \"app\"\n[upstreams.app]\ntargets = [\"{target}\"]\n"
    );
    let mut wormway = Wormway::start(&temp_config("run-proxy", &config));
    let addr = wormway.listener_addr("web");
    wormway.wait_for("Wormway is ready");

    assert_eq!(
        get(&addr, "/", None),
        (200, "hello from the upstream".to_owned())
    );
    wormway.signal("TERM");
    assert_eq!(wormway.exit_code(), Some(0));
}

/// SIGHUP with dynamic settings from the database applies them again, which reads the
/// certificate files again. Relative paths are relative to the configuration file.
#[test]
fn reloads_certificate_files_on_sighup() {
    let (mut wormway, path, _) = start_for_config("run-certificates", "cli-token");
    let dir = path.parent().expect("directory");
    write_certificate(dir, "site");
    let file = path.with_file_name("dynamic.toml");
    let certificate = "[certificates.site]\ncert = \"site.crt\"\nkey = \"site.key\"\n";
    std::fs::write(&file, format!("version = 1\n{certificate}")).expect("write");
    let file_arg = file.to_str().expect("UTF-8 path");
    let (code, _, err) = wormway_config(&path, "cli-token", &["apply", "-f", file_arg]);
    assert_eq!(code, Some(0), "{err}");
    wormway.wait_for("certificate loaded certificate=site");

    write_certificate(dir, "site");
    wormway.signal("HUP");
    wormway.wait_for("reloading the certificate files");
    wormway.wait_for("certificate loaded certificate=site");
    wormway.wait_for("configuration reloaded");
    wormway.signal("TERM");
    assert_eq!(wormway.exit_code(), Some(0));
}

/// When Pingora cannot load the system root certificates, the listener fails with the reason
/// instead of crashing the process.
#[test]
fn reports_unreadable_root_certificates() {
    let target = upstream("unused");
    let config = format!(
        "{EMPTY}[listeners.web]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\n[routes.all]\nupstream = \"app\"\n[upstreams.app]\ntargets = [\"{target}\"]\n"
    );
    let path = temp_config("run-root-certificates", &config);
    let missing = path.with_file_name("missing-ca.pem");
    let missing_dir = path.with_file_name("missing-ca");
    // Certificates in SSL_CERT_DIR would make up for the missing file, and some systems set it,
    // such as the Ubuntu runners of GitHub Actions.
    let mut wormway = Wormway::start_with_env(
        &path,
        &[
            ("SSL_CERT_FILE", missing.to_str().expect("UTF-8")),
            ("SSL_CERT_DIR", missing_dir.to_str().expect("UTF-8")),
        ],
    );
    wormway.wait_for("Error: listener web: cannot create the service");
    let cause = wormway.wait_for("cannot load the system root certificates");
    assert!(cause.contains("could not load certs from file"), "{cause}");
    assert_eq!(wormway.exit_code(), Some(1));
}

/// An invalid file is reported like `wormway check` does, before anything starts.
#[test]
fn reports_invalid_files() {
    let path = temp_config("run-invalid", "version = 1\n[log]\nlevel = \"info,=x=\"\n");
    let mut wormway = Wormway::start(&path);
    let line = wormway.wait_for("error: log.level: invalid filter directive");
    assert!(line.starts_with(&path.display().to_string()), "{line}");
    assert_eq!(wormway.exit_code(), Some(1));
}

/// A JWT secret that cannot be read stops the start, with its setting and the reason.
#[test]
fn reports_unreadable_jwt_secrets() {
    let config = format!(
        "{EMPTY}[jwt.main]\nalgorithm = \"HS256\"\nsecret = {{ env = \"WORMWAY_TEST_JWT_SECRET_UNSET\" }}\n"
    );
    let path = temp_config("run-jwt-secret", &config);
    let mut wormway = Wormway::start(&path);
    wormway.wait_for(
        "Error: invalid configuration: jwt.main.secret: environment variable WORMWAY_TEST_JWT_SECRET_UNSET is not set",
    );
    assert_eq!(wormway.exit_code(), Some(1));
}

/// The Admin API answers health checks without a token and everything else with it. The token
/// file is created on first start, readable by its owner only.
#[test]
fn serves_the_admin_api() {
    let path = temp_config("run-admin", &format!("version = 1\n{ADMIN}"));
    let mut wormway = Wormway::start(&path);
    let addr = wormway.admin_addr();
    wormway.wait_for("Wormway is ready");

    assert_eq!(get(&addr, "/healthz", None).0, 200);
    assert_eq!(get(&addr, "/api/v1/status", None).0, 401);
    let token_file = path.with_file_name("data").join("admin.token");
    let token = std::fs::read_to_string(&token_file).expect("token file");
    let (status, body) = get(&addr, "/api/v1/status", Some(token.trim()));
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(r#""source":"db""#), "{body}");
    let (status, body) = get(&addr, "/metrics", Some(token.trim()));
    assert_eq!(status, 200);
    assert!(body.contains("wormway_build_info"), "{body}");

    // Validation binds new addresses as a change would, but does not count as one.
    let taken = TcpListener::bind("127.0.0.1:0").expect("bind");
    let busy = format!(
        r#"{{"config":{{"listeners":{{"web":{{"listen":["{}"],"protocol":"http"}}}}}}}}"#,
        taken.local_addr().expect("address")
    );
    let validate = "/api/v1/config/validate";
    let (status, body) = request(&addr, "POST", validate, Some(token.trim()), &busy);
    assert_eq!(status, 422, "{body}");
    assert!(body.contains(r#""code":"apply_failed""#), "{body}");
    let (_, body) = get(&addr, "/metrics", Some(token.trim()));
    assert!(
        body.contains(r#"wormway_config_applies_total{result="ok"} 1"#),
        "{body}"
    );
    assert!(!body.contains(r#"result="error""#), "{body}");

    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&token_file)
        .expect("metadata")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    wormway.signal("TERM");
    assert_eq!(wormway.exit_code(), Some(0));
}

/// `WORMWAY_ADMIN_TOKEN` replaces the token file.
#[test]
fn takes_the_token_from_the_environment() {
    let path = temp_config("run-admin-env", &format!("version = 1\n{ADMIN}"));
    let mut wormway = Wormway::start_with_env(&path, &[("WORMWAY_ADMIN_TOKEN", "from-env")]);
    let addr = wormway.admin_addr();
    assert_eq!(get(&addr, "/api/v1/status", Some("from-env")).0, 200);
    assert!(!path.with_file_name("data").join("admin.token").exists());
    wormway.signal("TERM");
    assert_eq!(wormway.exit_code(), Some(0));
}

/// The Admin API reports the health of the targets that the gateway checks.
#[test]
fn reports_the_health_of_upstreams() {
    let target = upstream("hello from the upstream");
    let closed = TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("a free port");
    let config = format!(
        "{EMPTY}[listeners.web]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\n[routes.all]\nupstream = \"app\"\n[upstreams.app]\ntargets = [\"{target}\", \"{closed}\"]\nhealth_check = {{ kind = \"tcp\", interval = \"1h\" }}\n"
    );
    let path = temp_config("run-health", &config);
    let mut wormway = Wormway::start_with_env(&path, &[("WORMWAY_ADMIN_TOKEN", "health-token")]);
    let addr = wormway.admin_addr();
    wormway.wait_for("Wormway is ready");

    let (status, body) = get(&addr, "/api/v1/status/upstreams", Some("health-token"));
    assert_eq!(status, 200, "{body}");
    let report: serde_json::Value = serde_json::from_str(&body).expect("a JSON answer");
    let state = |address: SocketAddr| {
        let targets = report["upstreams"][0]["targets"].as_array();
        let target = targets
            .into_iter()
            .flatten()
            .find(|target| target["address"] == address.to_string())?;
        Some(format!("{} {}", target["state"], target["reason"]))
    };
    assert_eq!(
        state(target).as_deref(),
        Some(r#""healthy" null"#),
        "{body}"
    );
    assert_eq!(
        state(closed).as_deref(),
        Some(r#""unhealthy" "connection refused""#),
        "{body}"
    );
    wormway.signal("TERM");
    assert_eq!(wormway.exit_code(), Some(0));
}

/// Starts a server on a free loopback port that accepts connections and never answers, and
/// returns its address.
fn silent_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the upstream");
    let addr = listener.local_addr().expect("upstream address");
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming().map_while(Result::ok) {
            held.push(stream);
        }
    });
    addr
}

/// Returns a loopback address where nothing listens.
fn closed_port() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("a free port")
}

/// Scrapes the metrics from the Admin API at `addr` until they contain every line of
/// `expected`, and returns them. Requests are counted when they end, which can be just after
/// their response arrived.
fn metrics_with(addr: &str, token: &str, expected: &[String]) -> String {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let (status, body) = get(addr, "/metrics", Some(token));
        assert_eq!(status, 200, "{body}");
        if expected
            .iter()
            .all(|line| body.lines().any(|seen| seen == line))
        {
            return body;
        }
        assert!(
            Instant::now() < deadline,
            "missing some of {expected:#?} in:\n{body}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The metrics count requests by listener, route and status, attempts at targets by upstream
/// and result, retries included, but not requests without a usable target, and requests that
/// rate limits turned away; durations go into buckets. The health of every target and the
/// expiry of every certificate come from the state in effect.
#[test]
fn exports_metrics() {
    let (target, closed, refused) = (upstream("hello"), closed_port(), closed_port());
    let silent = silent_upstream();
    let config = format!(
        r#"{EMPTY}
[listeners.web]
listen = ["127.0.0.1:0"]
protocol = "http"
[routes.app]
match = {{ paths = ["/app"] }}
upstream = "app"
[routes.broken]
match = {{ paths = ["/broken"] }}
upstream = "broken"
[routes.slow]
match = {{ paths = ["/slow"] }}
upstream = "slow"
[routes.flaky]
match = {{ paths = ["/flaky"] }}
upstream = "flaky"
[routes.down]
match = {{ paths = ["/down"] }}
upstream = "down"
[routes.limited]
match = {{ paths = ["/limited"] }}
upstream = "limited"
rate_limit = {{ requests = 1, per = "1h" }}
[upstreams.limited]
targets = ["{target}"]
[upstreams.app]
targets = ["{target}", "{closed}"]
health_check = {{ kind = "tcp", interval = "1h" }}
[upstreams.broken]
targets = ["{closed}", "{refused}"]
retries = 1
[upstreams.slow]
targets = ["{silent}"]
timeouts = {{ read = "200ms" }}
[upstreams.flaky]
targets = ["{closed}", "{target}"]
[upstreams.down]
targets = ["{refused}"]
health_check = {{ kind = "tcp", interval = "1h" }}
[certificates.site]
cert = "site.crt"
key = "site.key"
"#
    );
    let path = temp_config("run-metrics", &config);
    write_certificate(path.parent().expect("directory"), "site");
    let mut wormway = Wormway::start_with_env(&path, &[("WORMWAY_ADMIN_TOKEN", "metrics-token")]);
    let web = wormway.listener_addr("web");
    let admin = wormway.admin_addr();
    wormway.wait_for("Wormway is ready");

    assert_eq!(get(&web, "/app", None).0, 200);
    assert_eq!(get(&web, "/none", None).0, 404);
    assert_eq!(get(&web, "/broken", None).0, 502);
    assert_eq!(get(&web, "/slow", None).0, 504);
    assert_eq!(get(&web, "/down", None).0, 503);
    // Round robin sends at least one of the two to the closed port first, then retries.
    assert_eq!(get(&web, "/flaky", None).0, 200);
    assert_eq!(get(&web, "/flaky", None).0, 200);
    assert_eq!(get(&web, "/limited", None).0, 200);
    assert_eq!(get(&web, "/limited", None).0, 429);

    let requests = |route: &str, status| {
        format!(
            r#"wormway_http_requests_total{{listener="web",route="{route}",status="{status}"}} 1"#
        )
    };
    let attempts = |upstream: &str, result: &str, count| {
        format!(
            r#"wormway_upstream_requests_total{{upstream="{upstream}",result="{result}"}} {count}"#
        )
    };
    let healthy = |upstream: &str, target: SocketAddr, value| {
        format!(
            r#"wormway_upstream_target_healthy{{upstream="{upstream}",target="{target}"}} {value}"#
        )
    };
    let expected = [
        requests("app", 200),
        requests("", 404),
        requests("broken", 502),
        requests("slow", 504),
        requests("down", 503),
        requests("limited", 200),
        requests("limited", 429),
        r#"wormway_rate_limited_total{route="limited"} 1"#.to_owned(),
        attempts("app", "ok", 1),
        attempts("broken", "error", 2),
        attempts("slow", "timeout", 1),
        attempts("flaky", "ok", 2),
        r#"wormway_http_request_duration_seconds_bucket{route="slow",le="0.1"} 0"#.to_owned(),
        r#"wormway_http_request_duration_seconds_count{route="slow"} 1"#.to_owned(),
        healthy("app", target, 1),
        healthy("app", closed, 0),
        healthy("broken", refused, 1),
    ];
    let body = metrics_with(&admin, "metrics-token", &expected);
    let expiry = body
        .lines()
        .find_map(|line| {
            line.strip_prefix(
                r#"wormway_certificate_expiry_timestamp_seconds{certificate="site"} "#,
            )
        })
        .and_then(|seconds| seconds.parse::<u64>().ok());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    assert!(expiry.is_some_and(|expiry| expiry > now), "{body}");
    assert!(
        !body.contains(r#"wormway_upstream_requests_total{upstream="down""#),
        "{body}"
    );
    assert!(
        body.contains("# HELP wormway_upstream_requests_total "),
        "{body}"
    );

    wormway.signal("TERM");
    assert_eq!(wormway.exit_code(), Some(0));
}

/// A certificate that the configuration gets through ACME is ordered as Wormway starts. When
/// the certificate authority cannot be reached, the attempt fails with the reason and waits an
/// hour before the next one, also across reloads; without a listener on port 80, HTTP-01 is
/// pointed out. The Admin API tells how the order went, and a renewal asked for through it
/// orders again at once.
#[test]
fn orders_acme_certificates() {
    let directory = format!("https://{}/directory", closed_port());
    let config = format!(
        "{EMPTY}[acme]\ndirectory = \"{directory}\"\n[certificates.site]\nacme = {{ domains = [\"site.test\"] }}\n"
    );
    let path = temp_config("run-acme", &config);
    let token = "acme-token";
    let mut wormway = Wormway::start_with_env(&path, &[("WORMWAY_ADMIN_TOKEN", token)]);
    // ACME runs next to the rest of the start, so its lines come in any order with the others.
    let failed = wormway.wait_for("cannot get the certificate through ACME");
    assert!(failed.contains("trying again in 1h"), "{failed}");
    let reason = format!("cannot create an ACME account at {directory}: ");
    assert!(failed.contains(&reason), "{failed}");
    assert!(failed.contains("Connection refused"), "{failed}");
    let earlier = wormway.drain();
    for line in [
        "no HTTP listener listens on port 80",
        "ordering a certificate through ACME certificate=site",
    ] {
        assert!(
            earlier.iter().any(|seen| seen.contains(line)),
            "{line} not in {earlier:#?}"
        );
    }

    // A reload keeps the wait after the failure: nothing is ordered again at once.
    wormway.signal("HUP");
    wormway.wait_for("configuration reloaded");
    std::thread::sleep(Duration::from_millis(500));
    let lines = wormway.drain();
    let orders = lines
        .iter()
        .filter(|line| line.contains("ordering a certificate through ACME"))
        .count();
    assert_eq!(orders, 1, "{lines:#?}");

    let admin = wormway.admin_addr();
    let (status, body) = get(&admin, "/api/v1/status/certificates", Some(token));
    assert_eq!(status, 200, "{body}");
    for part in [
        r#""name":"site","source":"acme","current":null"#,
        r#""ordering":false,"failures":1"#,
        &reason,
    ] {
        assert!(body.contains(part), "{part} not in {body}");
    }
    let renew = "/api/v1/certificates/site/renew";
    let (status, body) = request(&admin, "POST", renew, Some(token), "");
    assert_eq!(status, 202, "{body}");
    wormway.wait_for("renewal asked for certificate=site");
    wormway.wait_for("ordering a certificate through ACME certificate=site");
    let failed = wormway.wait_for("cannot get the certificate through ACME");
    assert!(failed.contains("trying again in 2h"), "{failed}");
    wormway.signal("TERM");
    assert_eq!(wormway.exit_code(), Some(0));
}

/// Returns the lines of the file at `path`, none if it does not exist.
fn file_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .map(|text| text.lines().map(str::to_owned).collect())
        .unwrap_or_default()
}

/// The access log gets a line per request, here in the combined format, and SIGUSR1 opens its
/// file again after it was moved away, as logrotate does.
#[test]
fn writes_the_access_log_and_reopens_it() {
    let target = upstream("hello");
    let config = format!(
        "{EMPTY}[log.access]\nformat = \"combined\"\npath = \"logs/access.log\"\n[listeners.web]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\n[routes.all]\nupstream = \"app\"\n[upstreams.app]\ntargets = [\"{target}\"]\n"
    );
    let path = temp_config("run-access-log", &config);
    let log = path.with_file_name("logs").join("access.log");
    let mut wormway = Wormway::start(&path);
    let addr = wormway.listener_addr("web");
    wormway.wait_for("Wormway is ready");

    assert_eq!(get(&addr, "/first", None), (200, "hello".to_owned()));
    let deadline = Instant::now() + PATIENCE;
    while file_lines(&log).is_empty() {
        assert!(Instant::now() < deadline, "no line in the access log");
        std::thread::sleep(Duration::from_millis(20));
    }
    let line = &file_lines(&log)[0];
    assert!(line.starts_with("127.0.0.1 - - ["), "{line}");
    assert!(
        line.ends_with(r#" +0000] "GET /first HTTP/1.1" 200 5 "-" "-""#),
        "{line}"
    );

    let moved = log.with_file_name("access.log.1");
    std::fs::rename(&log, &moved).expect("move the access log");
    wormway.signal("USR1");
    wormway.wait_for("opening the access log again");
    // The writer opens the file again within a second; until then lines go to the moved one.
    let deadline = Instant::now() + PATIENCE;
    while file_lines(&log).is_empty() {
        assert!(
            Instant::now() < deadline,
            "the access log was not opened again"
        );
        assert_eq!(get(&addr, "/again", None).0, 200);
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!file_lines(&moved).is_empty());
    wormway.signal("TERM");
    assert_eq!(wormway.exit_code(), Some(0));
}

/// `[log]` sets how the logs write times, in the local time zone if asked: the process log
/// with the pattern, the combined access log in the layout of Nginx.
#[test]
fn writes_times_as_configured() {
    let config = format!(
        r#"{EMPTY}[log]
time_format = "%Y/%m/%d %H:%M:%S %z"
time_zone = "local"
[log.access]
format = "combined"
path = "access.log"
[listeners.web]
listen = ["127.0.0.1:0"]
protocol = "http"
[routes.all]
respond = {{ status = 204 }}
"#
    );
    let path = temp_config("run-log-times", &config);
    let log = path.with_file_name("access.log");
    // Eight hours ahead of UTC, written so that it needs no time zone database.
    let mut wormway = Wormway::start_with_env(&path, &[("TZ", "CST-8")]);
    let addr = wormway.listener_addr("web");
    let ready = wormway.wait_for("Wormway is ready");
    let shape: String = ready
        .chars()
        .take(25)
        .map(|c| if c.is_ascii_digit() { '9' } else { c })
        .collect();
    assert_eq!(shape, "9999/99/99 99:99:99 +9999", "{ready}");
    assert_eq!(ready.get(19..25), Some(" +0800"), "{ready}");

    assert_eq!(get(&addr, "/", None).0, 204);
    let deadline = Instant::now() + PATIENCE;
    while file_lines(&log).is_empty() {
        assert!(Instant::now() < deadline, "no line in the access log");
        std::thread::sleep(Duration::from_millis(20));
    }
    let line = &file_lines(&log)[0];
    assert!(
        line.contains(r#" +0800] "GET / HTTP/1.1" 204 0 "-" "-""#),
        "{line}"
    );
    wormway.signal("TERM");
    assert_eq!(wormway.exit_code(), Some(0));
}

/// A client that leaves in the middle of its request header makes no error in the log, and
/// Pingora's own messages about failed requests stay out of it too: a target that refuses
/// connections makes one warning that names the route and the upstream.
#[test]
fn keeps_client_mistakes_out_of_the_log() {
    let closed = TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("a free port");
    let config = format!(
        "{EMPTY}[listeners.web]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\n[routes.broken]\nupstream = \"broken\"\n[upstreams.broken]\ntargets = [\"{closed}\"]\nretries = 0\n"
    );
    let mut wormway = Wormway::start(&temp_config("run-client-mistakes", &config));
    let addr = wormway.listener_addr("web");
    wormway.wait_for("Wormway is ready");

    let mut half = TcpStream::connect(&addr).expect("connect");
    half.write_all(b"GET / HTTP/1.1\r\nHost: wormway\r\n")
        .expect("send half a request header");
    drop(half);
    assert_eq!(get(&addr, "/", None).0, 502);
    let warning = wormway.wait_for("request failed: connection refused");
    for part in ["WARN", "route=broken", "upstream=broken", "status=502"] {
        assert!(warning.contains(part), "{part} not in {warning}");
    }
    std::thread::sleep(Duration::from_millis(300));
    let lines = wormway.drain();
    assert!(
        lines
            .iter()
            .all(|line| !line.contains("ERROR") && !line.contains("Fail to proxy")),
        "{}",
        lines.join("\n")
    );
    wormway.signal("TERM");
    assert_eq!(wormway.exit_code(), Some(0));
}

/// `wormway config apply` saves the settings of a file as a version from the command line, and
/// `wormway config export` writes them in a form that `apply` reads back.
#[test]
fn applies_and_exports_dynamic_settings() {
    let (mut wormway, path, addr) = start_for_config("config-apply", "cli-token");
    let (code, empty, _) = wormway_config(&path, "cli-token", &["export"]);
    assert_eq!(code, Some(0));
    assert!(empty.starts_with("version = 1\n"), "{empty}");

    let file = path.with_file_name("dynamic.toml");
    let file_arg = file.to_str().expect("UTF-8 path");
    write_certificate(path.parent().expect("directory"), "example");
    let certificate = "[certificates.example]\ncert = \"example.crt\"\nkey = \"example.key\"\n";
    std::fs::write(&file, format!("version = 1\n{certificate}")).expect("write");
    let apply = ["apply", "-f", file_arg, "-m", "from the command line"];
    let (code, out, err) = wormway_config(&path, "cli-token", &apply);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(out.trim(), "applied: version 1 is in effect");

    let (code, exported, _) = wormway_config(&path, "cli-token", &["export"]);
    assert_eq!(code, Some(0));
    assert!(exported.contains(certificate), "{exported}");
    std::fs::write(&file, exported).expect("write");
    let (code, out, _) = wormway_config(&path, "cli-token", &["apply", "-f", file_arg]);
    assert_eq!(code, Some(0));
    assert_eq!(
        out.trim(),
        "no change: these settings are already in effect"
    );

    let (status, body) = get(&addr, "/api/v1/config/versions", Some("cli-token"));
    assert_eq!(status, 200);
    assert!(
        body.contains(r#""source":"cli","comment":"from the command line""#),
        "{body}"
    );
    wormway.signal("TERM");
    assert_eq!(wormway.exit_code(), Some(0));
}

/// Problems are reported against the applied file, like `wormway check` does, and nothing is
/// applied: syntax errors before contacting Wormway, rule violations as Wormway reports them.
#[test]
fn reports_problems_with_applied_settings() {
    let (mut wormway, path, _) = start_for_config("config-problems", "cli-token");
    let file = path.with_file_name("dynamic.toml");
    let file_arg = file.to_str().expect("UTF-8 path");
    let file_name = file.display().to_string();

    std::fs::write(&file, "version = 1\n[listeners\n").expect("write");
    let (code, _, err) = wormway_config(&path, "cli-token", &["apply", "-f", file_arg]);
    assert_eq!(code, Some(1));
    assert!(
        err.starts_with(&format!("{file_name}:2:11: error:")),
        "{err}"
    );

    std::fs::write(&file, "version = 1\n[routes.web]\nupstream = \"missing\"\n").expect("write");
    let (code, _, err) = wormway_config(&path, "cli-token", &["apply", "-f", file_arg]);
    assert_eq!(code, Some(1));
    assert!(
        err.contains(&format!(
            "{file_name}: error: routes.web.upstream: unknown upstream \"missing\""
        )),
        "{err}"
    );

    let (code, _, err) = wormway_config(&path, "wrong-token", &["export"]);
    assert_eq!(code, Some(1));
    assert!(err.contains("missing or wrong token"), "{err}");
    assert!(err.contains("hint: set WORMWAY_ADMIN_TOKEN"), "{err}");

    wormway.signal("TERM");
    assert_eq!(wormway.exit_code(), Some(0));
    let (code, _, err) = wormway_config(&path, "cli-token", &["export"]);
    assert_eq!(code, Some(1));
    assert!(err.contains("cannot reach the Admin API"), "{err}");
}

/// Sends a request with the API key `test` to the listener at `addr`, and returns the status.
fn with_api_key(addr: &str) -> u16 {
    let mut stream = TcpStream::connect(addr).expect("connect to the listener");
    let limited = stream.set_read_timeout(Some(PATIENCE));
    limited.expect("set the read timeout");
    let request = "GET / HTTP/1.1\r\nHost: a.test\r\nX-API-Key: test\r\nConnection: close\r\n\r\n";
    stream.write_all(request.as_bytes()).expect("send");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read");
    let status = response.get(9..12).and_then(|code| code.parse().ok());
    status.expect("status code")
}

/// What consumers use is saved when Wormway stops, so that quotas go on where they were when it
/// starts again, until they are reset.
#[test]
fn keeps_usage_across_restarts() {
    let key = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    let text = format!(
        "version = 1\n[config]\nsource = \"file\"\n{ADMIN}\
         [listeners.web]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\n\
         [routes.hello]\nauth = {{ api_key = true }}\n\
         respond = {{ status = 200, body = \"hello, world\" }}\n\
         [consumers.alice]\napi_keys = [\"{key}\"]\n\
         quota = {{ traffic = \"15B\", per = \"total\" }}\n"
    );
    let path = temp_config("run-usage", &text);
    let start = || {
        let mut wormway = Wormway::start_with_env(&path, &[("WORMWAY_ADMIN_TOKEN", "secret")]);
        let web = wormway.listener_addr("web");
        let admin = wormway.admin_addr();
        (wormway, web, admin)
    };
    let api = |admin: &str, method: &str, path: &str| {
        let (status, body) = request(admin, method, path, Some("secret"), "");
        (status, serde_json::from_str(&body).unwrap_or_default())
    };
    // Requests are counted once they are over, which may be after the answer.
    let wait_for_used = |admin: &str, bytes: u64| {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let (_, body): (_, serde_json::Value) = api(admin, "GET", "/api/v1/status/consumers");
            let alice = &body["consumers"][0];
            if alice["used"] == bytes {
                break;
            }
            assert!(Instant::now() < deadline, "{alice}");
            std::thread::sleep(Duration::from_millis(10));
        }
    };

    let (mut wormway, web, admin) = start();
    assert_eq!(with_api_key(&web), 200);
    wait_for_used(&admin, 12);
    assert_eq!(with_api_key(&web), 200);
    wait_for_used(&admin, 24);
    assert_eq!(with_api_key(&web), 429);
    wormway.signal("TERM");
    assert_eq!(wormway.exit_code(), Some(0));

    let (mut wormway, web, admin) = start();
    assert_eq!(with_api_key(&web), 429);
    wait_for_used(&admin, 24);
    let (_, body) = api(&admin, "GET", "/api/v1/usage?group=consumer&listener=web");
    let alice = &body["usage"][1];
    let expected = serde_json::json!({
        "consumer": "alice", "upload": 0, "download": 24, "connections": 2,
    });
    assert_eq!(alice, &expected, "{body}");
    assert_eq!(body["usage"][0]["consumer"], serde_json::Value::Null);

    let (status, _) = api(&admin, "POST", "/api/v1/consumers/alice/reset-quota");
    assert_eq!(status, 204);
    assert_eq!(with_api_key(&web), 200);
    wait_for_used(&admin, 12);
    wormway.signal("TERM");
    assert_eq!(wormway.exit_code(), Some(0));

    let (_wormway, web, admin) = start();
    wait_for_used(&admin, 12);
    assert_eq!(with_api_key(&web), 200);
}
