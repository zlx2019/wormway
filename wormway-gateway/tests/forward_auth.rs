//! Integration tests of routes whose requests an authentication service decides on: what the
//! service is asked, what its answers do, and what happens without an answer.

#[allow(
    dead_code,
    reason = "these tests write their own upstreams and start servers without an access log"
)]
mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{AppendHeaders, IntoResponse, Response};
use tokio::net::TcpListener;

use crate::common::{addr, serve, start};

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);
/// The SHA-256 of `alice-key`.
const ALICE_KEY: &str = "sha256:72ee9d4355ccb9d3a4c9dbf37382e38e75c1b1a225b5bd1f729ee91bbda30c20";

/// The questions that an authentication service got: the request line and the headers of each.
type Questions = Arc<Mutex<Vec<(String, HeaderMap)>>>;

/// Returns the values of header `name`, separated by `|`.
fn header(headers: &HeaderMap, name: &str) -> String {
    let values = headers.get_all(name).iter();
    let values: Vec<_> = values.map(|value| value.to_str().expect("text")).collect();
    values.join("|")
}

/// Starts an authentication service that lets users in who say so in cookie `user`, and sends
/// the others to a login page. It answers 503 for user `busy`.
async fn auth_service(questions: Questions) -> SocketAddr {
    let app = axum::Router::new().fallback(move |request: Request| {
        let questions = questions.clone();
        async move {
            let headers = request.headers().clone();
            let line = format!("{} {}", request.method(), request.uri());
            questions
                .lock()
                .expect("questions")
                .push((line, headers.clone()));
            answer(&headers)
        }
    });
    serve(app).await
}

/// The answer of the authentication service to a question with `headers`.
fn answer(headers: &HeaderMap) -> Response {
    let user = header(headers, "cookie").replace("user=", "");
    match user.as_str() {
        "" => {
            let login = format!(
                "https://login.test/?to={}",
                header(headers, "x-original-url")
            );
            let headers = [("location", login), ("set-cookie", "state=1".to_owned())];
            (StatusCode::FOUND, AppendHeaders(headers), "please log in").into_response()
        }
        "busy" => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        user => AppendHeaders([
            ("remote-user", user),
            ("remote-groups", "admins"),
            ("remote-groups", "staff"),
            ("remote-secret", "not copied"),
            ("set-cookie", "user=renewed"),
        ])
        .into_response(),
    }
}

/// Starts an upstream that answers with the headers about the user that it got, and a cookie of
/// its own.
async fn app() -> SocketAddr {
    serve(axum::Router::new().fallback(|request: Request| async move {
        let of = |name: &str| header(request.headers(), name);
        let seen = format!(
            "user={} groups={} secret={} renamed={} consumer={}",
            of("remote-user"),
            of("remote-groups"),
            of("remote-secret"),
            of("x-renamed"),
            of("x-consumer")
        );
        ([("set-cookie", "app=1")], seen)
    }))
    .await
}

/// A client that ignores the proxy settings of the environment, follows no redirects and gives
/// up after [`LIMIT`].
fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(LIMIT)
        .build()
        .expect("client")
}

/// Sends `GET path` to `web` with `headers`.
async fn get(web: SocketAddr, path: &str, headers: &[(&str, &str)]) -> reqwest::Response {
    let mut request = client().get(format!("http://{web}{path}"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.send().await.expect("send")
}

/// Returns the headers of `response` as those that [`header`] reads.
fn headers_of(response: &reqwest::Response) -> HeaderMap {
    response.headers().clone()
}

/// A configuration whose routes ask the authentication service at `service` about requests for
/// `app`.
fn config(service: &str, app: SocketAddr) -> String {
    let forward = r#"forward = { upstream = "login", path = "/check?app=1", copy_headers = ["Remote-User", "Remote-Groups"], consumer_header = "Remote-User" }"#;
    format!(
        r#"
        [listeners.web]
        listen = ["127.0.0.1:0"]
        protocol = "http"
        [routes.all]
        upstream = "app"
        auth = {{ {forward} }}
        request_headers = {{ set = {{ "X-Renamed" = "{{header.Remote-User}}" }} }}
        [routes.keys]
        match = {{ paths = ["/keys"] }}
        upstream = "app"
        auth = {{ api_key = true, {forward} }}
        [routes.members]
        match = {{ paths = ["/members"] }}
        upstream = "app"
        auth = {{ consumers = ["alice"], {forward} }}
        [routes.fixed]
        match = {{ paths = ["/fixed"] }}
        respond = {{ status = 200, body = "hello {{consumer}}" }}
        response_headers = {{ set = {{ "X-Route" = "fixed" }} }}
        auth = {{ {forward} }}
        [upstreams.app]
        targets = ["{app}"]
        [upstreams.login]
        targets = [{service}]
        timeouts = {{ connect = "2s", read = "1s" }}
        [consumers.alice]
        api_keys = ["{ALICE_KEY}"]
        "#
    )
}

/// The service gets the headers of the request, its method and its target, and none that are
/// about its content or that only the service itself may set. Users that it lets in reach the
/// upstream with the headers that the route copies, whatever they sent themselves, and get the
/// cookies of both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn asks_the_service_about_requests() {
    let questions = Questions::default();
    let service = auth_service(questions.clone()).await;
    let text = config(&format!("\"{service}\""), app().await);
    let server = start(&text, Path::new(".")).await;
    let web = addr(&server, "web").await;

    let response = client()
        .post(format!("http://{web}/a%20b?c=1"))
        .header("Cookie", "user=alice")
        .header("Remote-User", "mallory")
        .header("Connection", "Remote-User")
        .header("If-None-Match", "\"1\"")
        .header("X-Forwarded-Uri", "/spoofed")
        .body("content")
        .send()
        .await
        .expect("send");
    assert_eq!(response.status(), 200);
    let cookies = header(&headers_of(&response), "set-cookie");
    assert_eq!(cookies, "app=1|user=renewed");
    assert_eq!(
        response.text().await.expect("body"),
        "user=alice groups=admins|staff secret= renamed=alice consumer=alice"
    );

    let (line, asked) = questions.lock().expect("questions").remove(0);
    assert_eq!(line, "GET /check?app=1");
    let host = web.to_string();
    for (name, expected) in [
        ("cookie", "user=alice"),
        ("host", &host),
        ("x-forwarded-for", "127.0.0.1"),
        ("x-forwarded-proto", "http"),
        ("x-forwarded-host", &host),
        ("x-forwarded-method", "POST"),
        ("x-forwarded-uri", "/a%20b?c=1"),
        ("x-original-method", "POST"),
        ("x-original-url", &format!("http://{web}/a%20b?c=1")),
        ("remote-user", ""),
        ("connection", ""),
        ("content-length", ""),
        ("if-none-match", ""),
    ] {
        assert_eq!(header(&asked, name), expected, "{name}");
    }

    let fixed = get(web, "/fixed", &[("Cookie", "user=carol")]).await;
    assert_eq!(header(&headers_of(&fixed), "set-cookie"), "user=renewed");
    assert_eq!(header(&headers_of(&fixed), "x-route"), "fixed");
    assert_eq!(fixed.text().await.expect("body"), "hello carol");
}

/// What the service answers to users that it does not let in reaches them as it is, with the
/// header changes of the route.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relays_the_answers_of_the_service() {
    let service = auth_service(Questions::default()).await;
    let text = config(&format!("\"{service}\""), app().await);
    let server = start(&text, Path::new(".")).await;
    let web = addr(&server, "web").await;

    let login = get(web, "/fixed?a=1", &[]).await;
    assert_eq!(login.status(), 302);
    let headers = headers_of(&login);
    let expected = format!("https://login.test/?to=http://{web}/fixed?a=1");
    assert_eq!(header(&headers, "location"), expected);
    assert_eq!(header(&headers, "set-cookie"), "state=1");
    assert_eq!(header(&headers, "x-route"), "fixed");
    assert_eq!(login.text().await.expect("body"), "please log in");
    let head = client().head(format!("http://{web}/")).send().await;
    let head = head.expect("send");
    assert_eq!(head.status(), 302);
    assert_eq!(header(&headers_of(&head), "content-length"), "13");
    assert_eq!(head.text().await.expect("no body"), "");

    let busy = get(web, "/", &[("Cookie", "user=busy")]).await;
    assert_eq!(busy.status(), 503);
}

/// Credentials that the route takes itself decide without the service, and take away what a
/// client says in its place. Consumers that the route leaves out get 403.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn asks_only_without_credentials() {
    let questions = Questions::default();
    let service = auth_service(questions.clone()).await;
    let text = config(&format!("\"{service}\""), app().await);
    let server = start(&text, Path::new(".")).await;
    let web = addr(&server, "web").await;

    let headers = [("X-API-Key", "alice-key"), ("Remote-User", "root")];
    let response = get(web, "/keys", &headers).await;
    assert_eq!(
        response.text().await.expect("body"),
        "user= groups= secret= renamed= consumer=alice"
    );
    let wrong = get(web, "/keys", &[("X-API-Key", "wrong")]).await;
    assert_eq!(wrong.status(), 401);
    assert!(questions.lock().expect("questions").is_empty());

    let asked = get(web, "/keys", &[("Cookie", "user=bob")]).await;
    assert!(asked.text().await.expect("body").contains("consumer=bob"));
    let member = get(web, "/members", &[("Cookie", "user=alice")]).await;
    assert_eq!(member.status(), 200);
    let other = get(web, "/members", &[("Cookie", "user=bob")]).await;
    assert_eq!(other.status(), 403);
}

/// A target of the service that does not answer is passed over; without any that does, requests
/// get 502, or 504 when it takes too long.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn needs_an_answer() {
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        listener.local_addr().expect("local address")
    };
    let app = app().await;
    let service = auth_service(Questions::default()).await;
    let targets = format!("\"{closed}\", \"{service}\"");
    let server = start(&config(&targets, app), Path::new(".")).await;
    let web = addr(&server, "web").await;
    for _ in 0..4 {
        let response = get(web, "/", &[("Cookie", "user=alice")]).await;
        assert_eq!(response.status(), 200);
    }

    let server = start(&config(&format!("\"{closed}\""), app), Path::new(".")).await;
    let web = addr(&server, "web").await;
    assert_eq!(get(web, "/", &[]).await.status(), 502);

    let silent = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let target = silent.local_addr().expect("local address");
    let server = start(&config(&format!("\"{target}\""), app), Path::new(".")).await;
    let web = addr(&server, "web").await;
    assert_eq!(get(web, "/", &[]).await.status(), 504);
}
