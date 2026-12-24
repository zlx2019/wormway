//! The web server that a listener looks like. The listener that is the `fallback` answers every
//! request of a visitor, as if that had connected there: the requests of a connection go to it over
//! HTTP/2, on a connection that is only in the memory of this process.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h3::error::{Code, StreamError};
use h3::server::RequestStream;
use http::{Method, Request, Response, StatusCode, Version, header};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::client::conn::http2::{self, SendRequest};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::sync::Mutex;
use wormway_core::config::Name;
use wormway_runtime::{BoxError, TlsFacts, Unwrapped};

use super::visitors::Exchange;
use crate::passage::Client;
use crate::service::ProxyService;

/// How many bytes wait in memory for the web server, or for us.
const PIPE: usize = 64 << 10;

/// What a visitor sends.
type FromVisitor = RequestStream<h3_quinn::RecvStream, Bytes>;
/// What it gets.
type ToVisitor = RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

/// The web server for one client.
pub(super) struct Front {
    /// The proxy.
    service: Arc<ProxyService>,
    /// The client.
    client: Client,
    /// Asks the web server, once somebody wanted to.
    asks: Mutex<Option<Arc<SendRequest<Upload>>>>,
}

impl Front {
    /// The one that `client` sees of `service`.
    pub(super) fn new(service: Arc<ProxyService>, client: Client) -> Self {
        Self {
            service,
            client,
            asks: Mutex::default(),
        }
    }

    /// Has the web server answer `request` on `exchange`.
    pub(super) async fn answer(&self, request: Request<()>, exchange: Exchange) {
        let (mut send, receive) = exchange.split();
        if let Err(error) = self.pass_on(request, receive, &mut send).await {
            tracing::debug!(
                listener = %self.service.listener, client = %self.client.address,
                "no answer for a visitor: {error}"
            );
            // Nothing happens if the client has broken it off.
            send.stop_stream(Code::H3_INTERNAL_ERROR);
        }
    }

    /// Does the work of [`Front::answer`], with what the client sends and gets.
    async fn pass_on(
        &self,
        request: Request<()>,
        receive: FromVisitor,
        send: &mut ToVisitor,
    ) -> Result<(), BoxError> {
        // It is not for web servers.
        if request.method() == Method::CONNECT {
            return Ok(refuse(send, StatusCode::METHOD_NOT_ALLOWED).await?);
        }
        let answered = match &self.service.fallback {
            Some(fallback) => {
                let upload = Upload::of(&request, receive).await?;
                let mut request = request.map(|()| upload);
                *request.version_mut() = Version::HTTP_2;
                self.ask(fallback, request).await?
            }
            None => None,
        };
        let Some(answered) = answered else {
            let not_found = StatusCode::NOT_FOUND;
            self.service.metrics.record(None, not_found.as_u16());
            return Ok(refuse(send, not_found).await?);
        };
        let (head, body) = answered.into_parts();
        let mut response = Response::new(());
        *response.status_mut() = head.status;
        *response.headers_mut() = head.headers;
        send.send_response(response).await?;
        download(body, send).await
    }

    /// Returns what the web server that is `fallback` says to `request`, or `None` if it does not
    /// run.
    async fn ask(
        &self,
        fallback: &Name,
        request: Request<Upload>,
    ) -> hyper::Result<Option<Response<Incoming>>> {
        let (head, body) = request.into_parts();
        // It does no harm to ask twice for what only reads.
        let copy = (head.method.is_safe() && body.is_end_stream())
            .then(|| Request::from_parts(head.clone(), Upload::default()));
        let Some(asks) = self.connect(fallback).await? else {
            return Ok(None);
        };
        let request = Request::from_parts(head, body);
        let mut failure = match (*asks).clone().try_send_request(request).await {
            Ok(response) => return Ok(Some(response)),
            Err(failure) => failure,
        };
        // The connection ends when the web server changes, and mostly gives back what has not left.
        let Some(request) = failure.take_message().or(copy) else {
            return Err(failure.into_error());
        };
        // Others may have replaced it already.
        let ended = |current: &mut Arc<_>| Arc::ptr_eq(current, &asks);
        self.asks.lock().await.take_if(ended);
        match self.connect(fallback).await? {
            Some(asks) => (*asks).clone().send_request(request).await.map(Some),
            None => Ok(None),
        }
    }

    /// Returns what asks `fallback`, or `None` if that does not run.
    async fn connect(&self, fallback: &Name) -> hyper::Result<Option<Arc<SendRequest<Upload>>>> {
        let mut asks = self.asks.lock().await;
        if let Some(asks) = asks.as_ref().filter(|asks| !asks.is_closed()) {
            return Ok(Some(asks.clone()));
        }
        let (near, far) = tokio::io::duplex(PIPE);
        let conn = Unwrapped {
            stream: Box::new(far),
            peer: self.client.address,
            proxy: self.client.proxy,
            local: self.client.local,
            tls: Some(TlsFacts {
                version: "TLSv1_3",
                // Quinn does not tell.
                cipher: "",
                http2: true,
            }),
        };
        if !self.service.shared.handover.pass(fallback, conn) {
            tracing::debug!(
                listener = %self.service.listener, client = %self.client.address, %fallback,
                "no answer for a visitor: the fallback does not run"
            );
            return Ok(None);
        }
        let builder = http2::Builder::new(TokioExecutor::new());
        let (sender, connection) = builder.handshake(TokioIo::new(near)).await?;
        // It ends with what asks over it, which hears about errors.
        tokio::spawn(connection);
        Ok(Some(asks.insert(Arc::new(sender)).clone()))
    }
}

/// Answers with nothing but `status`.
async fn refuse(send: &mut ToVisitor, status: StatusCode) -> Result<(), StreamError> {
    let mut response = Response::new(());
    *response.status_mut() = status;
    let length = header::HeaderValue::from_static("0");
    response
        .headers_mut()
        .insert(header::CONTENT_LENGTH, length);
    send.send_response(response).await?;
    send.finish().await
}

/// Passes the `body` of an answer on.
async fn download(mut body: Incoming, send: &mut ToVisitor) -> Result<(), BoxError> {
    while let Some(frame) = body.frame().await {
        match frame?.into_data() {
            Ok(data) => send.send_data(data).await?,
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    send.send_trailers(trailers).await?;
                }
            }
        }
    }
    Ok(send.finish().await?)
}

/// The body of a request, as it comes in.
#[derive(Default)]
struct Upload {
    /// What was read of it already.
    first: Option<Bytes>,
    /// The rest of it, until all of it was read.
    receive: Option<FromVisitor>,
    /// Whether only the trailers are left.
    ended: bool,
}

impl Upload {
    /// The body of `request`, which comes in on `receive`. Web servers do different things when they
    /// do not know whether there is one, so that is found out first where there mostly is none.
    async fn of(request: &Request<()>, mut receive: FromVisitor) -> Result<Self, StreamError> {
        let mostly_has_one = [Method::POST, Method::PUT, Method::PATCH].contains(request.method());
        let mut upload = Self::default();
        if !mostly_has_one {
            let Some(mut data) = receive.recv_data().await? else {
                return Ok(upload);
            };
            upload.first = Some(data.copy_to_bytes(data.remaining()));
        }
        upload.receive = Some(receive);
        Ok(upload)
    }
}

impl Body for Upload {
    type Data = Bytes;
    type Error = StreamError;

    /// Returns the next piece, and the trailers in the end.
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, StreamError>>> {
        if let Some(first) = self.first.take() {
            return Poll::Ready(Some(Ok(Frame::data(first))));
        }
        let Self { receive, ended, .. } = &mut *self;
        let Some(receiving) = receive else {
            return Poll::Ready(None);
        };
        if !*ended {
            match ready!(receiving.poll_recv_data(cx)) {
                Ok(Some(mut data)) => {
                    let data = data.copy_to_bytes(data.remaining());
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                Ok(None) => *ended = true,
                Err(error) => return Poll::Ready(Some(Err(error))),
            }
        }
        let trailers = ready!(receiving.poll_recv_trailers(cx));
        *receive = None;
        Poll::Ready(
            trailers
                .transpose()
                .map(|trailers| trailers.map(Frame::trailers)),
        )
    }

    /// Whether there is nothing more, as far as is known without waiting.
    fn is_end_stream(&self) -> bool {
        self.first.is_none() && self.receive.is_none()
    }
}
