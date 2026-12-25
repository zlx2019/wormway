//! What the tests have in common that run the program: its configuration, its log, and requests to it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

/// How long to wait for a log line or for the process to exit.
pub const PATIENCE: Duration = Duration::from_secs(10);

/// Writes `text` as `wormway.toml` into a fresh directory named `name` in Cargo's temporary
/// directory for tests, and returns the path of the file. The data directory goes next to it.
pub fn temp_config(name: &str, text: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create the test directory");
    let path = dir.join("wormway.toml");
    std::fs::write(&path, text).expect("write the test configuration");
    path
}

/// Writes a self-signed certificate for `wormway.test` and its key into `dir` as `<file>.crt` and
/// `<file>.key`.
pub fn write_certificate(dir: &Path, file: &str) {
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = rcgen::CertificateParams::new(vec!["wormway.test".to_owned()])
        .expect("certificate parameters")
        .self_signed(&key)
        .expect("certificate");
    std::fs::write(dir.join(format!("{file}.crt")), cert.pem()).expect("write the certificate");
    std::fs::write(dir.join(format!("{file}.key")), key.serialize_pem()).expect("write the key");
}

/// Starts an HTTP server on a free loopback port that answers every request with `body`, and
/// returns its address.
pub fn upstream(body: &'static str) -> SocketAddr {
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

/// Sends `GET path` with an optional token to the Admin API at `addr`, and returns the status
/// code and the body.
pub fn get(addr: &str, path: &str, token: Option<&str>) -> (u16, String) {
    request(addr, "GET", path, token, "")
}

/// Sends `method path` with an optional token and `body`, JSON unless empty, to the Admin API at
/// `addr`, and returns the status code and the body of the answer.
pub fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> (u16, String) {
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

/// A `wormway` process that goes on running, and its log lines.
pub struct Wormway {
    /// The process.
    child: Child,
    /// Lines of standard error, read by a background thread.
    lines: Receiver<String>,
    /// Lines received so far, shown when a wait fails.
    seen: Vec<String>,
}

impl Wormway {
    /// Starts `wormway run` with the configuration file at `path`.
    pub fn start(path: &Path) -> Self {
        Self::start_with_env(path, &[])
    }

    /// Starts `wormway run` with the configuration file at `path` and extra environment variables.
    pub fn start_with_env(path: &Path, env: &[(&str, &str)]) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_wormway"));
        command
            .args(["run", "-c"])
            .arg(path)
            .env_remove("WORMWAY_CONFIG")
            .env_remove("WORMWAY_ADMIN_TOKEN")
            .envs(env.iter().copied());
        Self::spawn(&mut command)
    }

    /// Starts `command`, which is one of `wormway`.
    pub fn spawn(command: &mut Command) -> Self {
        let mut child = command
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
    pub fn wait_for(&mut self, text: &str) -> String {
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
    pub fn drain(&mut self) -> Vec<String> {
        while let Ok(line) = self.lines.try_recv() {
            self.seen.push(line);
        }
        self.seen.clone()
    }

    /// Waits until listener `name` listens and returns its first address.
    pub fn listener_addr(&mut self, name: &str) -> String {
        let line = self.wait_for(&format!("listening listener={name}"));
        line.split_once("addr=")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .expect("address in the log line")
            .to_owned()
    }

    /// Waits until the Admin API listens and returns its address, also when a wait for another
    /// line passed it already.
    pub fn admin_addr(&mut self) -> String {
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
    pub fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args(["-s", name, &self.child.id().to_string()])
            .status()
            .expect("run kill");
        assert!(status.success(), "kill -s {name} failed");
    }

    /// Waits for the process to exit and returns its exit code.
    pub fn exit_code(&mut self) -> Option<i32> {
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
