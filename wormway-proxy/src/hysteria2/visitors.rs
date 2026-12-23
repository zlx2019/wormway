//! The requests over HTTP/3 on a connection until one of them signs a consumer in. All others are
//! for the web server that the listener looks like.

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use h3::server::{RequestResolver, RequestStream};
use http::{Method, Request, Response, StatusCode};
use quinn::Connection;
use tokio::task::JoinSet;
use tokio::time::timeout;
use wormway_protocols::hysteria2::{HOST, PATH, SIGNED_IN, SignIn};
use wormway_quic::Speed;
use wormway_runtime::Shutdown;

use super::front::Front;
use super::user::User;
use crate::association::drained;
use crate::passage::Client;
use crate::service::ProxyService;

/// How long a client may take to send the headers of a request.
const HEADERS_TIMEOUT: Duration = Duration::from_secs(10);
/// The most bytes that these may have.
const MAX_HEADERS: u64 = 64 << 10;
/// How long a connection stays after its last request once the listener drains, for the answer to
/// arrive.
const LINGER: Duration = Duration::from_secs(2);

/// HTTP/3 on a connection.
pub(super) type Http3 = h3::server::Connection<h3_quinn::Connection, Bytes>;
/// A request that waits for its answer.
pub(super) type Exchange = RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// A request of a client.
type Asked = (Request<()>, Exchange);

/// Serves what comes in on the `connection` of `client` until a consumer signs in, who gets
/// everything at `speed` from then on. It is `None` if the client leaves before that, or if there
/// is nothing left to do for the listener.
pub(super) async fn receive(
    service: &Arc<ProxyService>,
    connection: &Connection,
    client: Client,
    speed: &Speed,
    shutdown: Shutdown,
) -> Option<(User, Http3)> {
    let mut builder = h3::server::builder();
    builder.max_field_section_size(MAX_HEADERS);
    // Few web servers send frames that mean nothing, and these would even say where they are from.
    builder.send_grease(false);
    let carrier = h3_quinn::Connection::new(connection.clone());
    let mut http: Http3 = builder.build(carrier).await.ok()?;
    let front = Arc::new(Front::new(service.clone(), client));
    let mut requests = JoinSet::new();
    let mut drains = pin!(drained(Some(shutdown)));
    let mut is_draining = false;
    loop {
        tokio::select! {
            accepted = http.accept() => match accepted {
                Ok(Some(resolver)) => drop(requests.spawn(answer(front.clone(), resolver))),
                // The client has nothing more to ask, or is gone.
                Ok(None) | Err(_) => return None,
            },
            Some(answered) = requests.join_next() => {
                if let Ok(Some((request, exchange))) = answered {
                    // Nothing else is read meanwhile: whatever comes after the answer is no longer
                    // for HTTP/3.
                    let sign_in = SignIn::read(request.headers());
                    let user = User::sign_in(service, connection, client, sign_in.credentials);
                    if let Some(user) = user.await {
                        user.welcome(exchange, speed, sign_in.receives).await?;
                        return Some((user, http));
                    }
                    let front = front.clone();
                    requests.spawn(async move {
                        front.answer(request, exchange).await;
                        None
                    });
                }
            }
            () = &mut drains, if !is_draining => {
                is_draining = true;
                // Those that are there still get their answers.
                http.shutdown(0).await.ok()?;
            }
        }
        if is_draining && requests.is_empty() {
            let _ = timeout(LINGER, connection.closed()).await;
            return None;
        }
    }
}

/// Reads the headers of a request and has the web server at the `front` answer it, unless it is one
/// that signs a consumer in, which is returned.
async fn answer(
    front: Arc<Front>,
    resolver: RequestResolver<h3_quinn::Connection, Bytes>,
) -> Option<Asked> {
    // An error has been answered already, as far as there is an answer.
    let resolved = timeout(HEADERS_TIMEOUT, resolver.resolve_request()).await;
    let (request, exchange) = resolved.ok()?.ok()?;
    if signs_in(&request) {
        return Some((request, exchange));
    }
    front.answer(request, exchange).await;
    None
}

/// Whether `request` is one that signs a consumer in.
fn signs_in(request: &Request<()>) -> bool {
    let uri = request.uri();
    request.method() == Method::POST && uri.host() == Some(HOST) && uri.path() == PATH
}

impl User {
    /// Tells the client that it has signed in, which waits for that on `exchange`, and sends it
    /// everything at `speed`: as much as it `receives`, unless there is a limit. It is `None` if the
    /// client is gone.
    async fn welcome(&self, mut exchange: Exchange, speed: &Speed, receives: u64) -> Option<()> {
        let settings = self.service.hysteria2.as_ref()?;
        speed.fix(settings.speed_for(receives));
        self.settle();
        let mut response = Response::new(());
        *response.status_mut() = StatusCode::from_u16(SIGNED_IN).ok()?;
        *response.headers_mut() = settings.welcome(self.service.udp).write();
        exchange.send_response(response).await.ok()?;
        exchange.finish().await.ok()
    }
}
