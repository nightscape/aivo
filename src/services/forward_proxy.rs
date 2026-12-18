//! Loopback forward proxy that lets Claude Code keep talking to
//! `api.anthropic.com` (so Remote Control stays enabled) while `/v1/messages*`
//! is answered by aivo's inference target.
//!
//! Only `CONNECT api.anthropic.com` is TLS-terminated, with a leaf cert from a
//! per-launch in-memory CA. Every other CONNECT is a blind TCP tunnel.
//!
//! Security property: the client's `Authorization`/`x-api-key`/`cookie` (a
//! claude.ai OAuth token) never leave on an inference request, and an
//! inference request is never sent to Anthropic, even when the target fails.

use std::io;
use std::sync::Arc;

use anyhow::{Context, Result};
use base64::Engine as _;
use bytes::Bytes;
use futures::TryStreamExt;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Body as _, Frame, Incoming};
use hyper::header::{
    AUTHORIZATION, CONNECTION, COOKIE, HOST, HeaderMap, HeaderName, HeaderValue,
    PROXY_AUTHENTICATE, PROXY_AUTHORIZATION,
};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, KeyPair, KeyUsagePurpose, NameConstraints,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use subtle::ConstantTimeEq;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use url::Url;
use zeroize::Zeroizing;

use crate::services::trace;

pub const INTERCEPT_HOST: &str = "api.anthropic.com";
pub const ANTHROPIC_ORIGIN: &str = "https://api.anthropic.com";
pub const PROXY_USER: &str = "aivo";
const PASSWORD_LEN: usize = 32;
const CA_VALIDITY_BEFORE: time::Duration = time::Duration::hours(1);
const CA_VALIDITY_AFTER: time::Duration = time::Duration::days(30);

const X_API_KEY: &str = "x-api-key";
const HOP_BY_HOP: [&str; 10] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "expect",
];

type Body = UnsyncBoxBody<Bytes, io::Error>;

/// Where a request inside the intercepted TLS session goes. Inference carries
/// no Anthropic origin, so it cannot be sent there by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Inference,
    Anthropic,
}

/// What to do with a request addressed to the proxy itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyRoute {
    Intercept,
    Tunnel,
    MethodNotAllowed,
    /// CONNECT without a host.
    BadRequest,
}

/// Resolves dot segments, `%2e` and `\` the way the upstream URL parser will.
/// Routing and forwarding both use this result, so the path that is classified
/// is byte for byte the path that goes on the wire.
pub fn normalize_target(path_and_query: &str) -> Result<String, url::ParseError> {
    const HOST: &str = "normalize.invalid";
    let url = Url::parse(&format!("http://{HOST}{path_and_query}"))?;
    assert_eq!(
        url.host_str(),
        Some(HOST),
        "origin-form target changed host"
    );
    Ok(match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    })
}

/// `path` is a normalized origin-form target (see `normalize_target`).
pub fn route(path: &str) -> Route {
    let path_only = path.split_once('?').map_or(path, |(p, _)| p);
    if path_only == "/v1/messages" || path_only.starts_with("/v1/messages/") {
        Route::Inference
    } else {
        Route::Anthropic
    }
}

/// `host` is the authority host of the request target, if it has one.
pub fn proxy_route(method: &Method, host: Option<&str>) -> ProxyRoute {
    let Some(host) = host else {
        return if method == Method::CONNECT {
            ProxyRoute::BadRequest
        } else {
            ProxyRoute::MethodNotAllowed
        };
    };
    if method != Method::CONNECT {
        ProxyRoute::MethodNotAllowed
    } else if host
        .trim_end_matches('.')
        .eq_ignore_ascii_case(INTERCEPT_HOST)
    {
        ProxyRoute::Intercept
    } else {
        ProxyRoute::Tunnel
    }
}

/// Headers for the upstream leg. Inference requests lose every client
/// credential and carry only the target's bearer token.
pub fn upstream_headers(route: Route, incoming: &HeaderMap, bearer: &HeaderValue) -> HeaderMap {
    let mut headers = strip_hop_by_hop(incoming);
    headers.remove(HOST);
    if route == Route::Inference {
        headers.remove(AUTHORIZATION);
        headers.remove(X_API_KEY);
        headers.remove(COOKIE);
        headers.insert(AUTHORIZATION, bearer.clone());
    }
    headers
}

fn strip_hop_by_hop(incoming: &HeaderMap) -> HeaderMap {
    let listed: Vec<HeaderName> = incoming
        .get_all(CONNECTION)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b','))
        .filter_map(|name| HeaderName::from_bytes(name.trim_ascii()).ok())
        .collect();
    let mut headers = incoming.clone();
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
    for name in listed {
        headers.remove(name);
    }
    headers
}

pub struct ForwardProxyConfig {
    /// Anthropic-compatible base URL; the request path is appended verbatim.
    pub inference_base_url: Url,
    pub inference_token: Zeroizing<String>,
    /// `ANTHROPIC_ORIGIN` in production; tests point it at a loopback fake.
    pub anthropic_origin: Url,
}

/// Dropping the proxy stops the listener and every connection it spawned.
pub struct ForwardProxy {
    port: u16,
    password: Zeroizing<String>,
    ca_cert_pem: String,
    _shutdown: watch::Sender<()>,
}

impl ForwardProxy {
    pub async fn start(cfg: ForwardProxyConfig) -> Result<Self> {
        let mut inference_bearer =
            HeaderValue::try_from(format!("Bearer {}", *cfg.inference_token))
                .context("inference token is not a valid header value")?;
        inference_bearer.set_sensitive(true);
        let (ca_cert_pem, tls) = issue_certs()?;
        let password = Zeroizing::new(crate::services::rng::string_from(
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            PASSWORD_LEN,
        ));
        let expected_proxy_auth = basic_auth_header(&password);
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .context("bind forward proxy listener")?;
        let port = listener.local_addr()?.port();
        let (shutdown, shutdown_rx) = watch::channel(());
        let ctx = Ctx {
            shared: Arc::new(Shared {
                client: reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .context("build forward proxy http client")?,
                inference_base: cfg
                    .inference_base_url
                    .as_str()
                    .trim_end_matches('/')
                    .to_owned(),
                inference_bearer,
                anthropic_origin: cfg
                    .anthropic_origin
                    .as_str()
                    .trim_end_matches('/')
                    .to_owned(),
                tls: TlsAcceptor::from(Arc::new(tls)),
                expected_proxy_auth,
            }),
            shutdown: shutdown_rx,
        };
        ctx.clone().spawn(accept_loop(ctx, listener));
        Ok(Self {
            port,
            password,
            ca_cert_pem,
            _shutdown: shutdown,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Value for `HTTPS_PROXY`; the proxy answers 407 without these credentials.
    pub fn proxy_url(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "http://{PROXY_USER}:{}@127.0.0.1:{}",
            *self.password, self.port
        ))
    }

    /// The per-launch CA certificate the client must trust. The CA key exists
    /// only inside this process.
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }
}

struct Shared {
    client: reqwest::Client,
    inference_base: String,
    inference_bearer: HeaderValue,
    anthropic_origin: String,
    tls: TlsAcceptor,
    expected_proxy_auth: Zeroizing<String>,
}

#[derive(Clone)]
struct Ctx {
    shared: Arc<Shared>,
    shutdown: watch::Receiver<()>,
}

impl Ctx {
    /// Runs `fut` until it ends or the owning `ForwardProxy` is dropped.
    fn spawn(self, fut: impl Future<Output = Result<()>> + Send + 'static) {
        let mut shutdown = self.shutdown;
        tokio::spawn(async move {
            tokio::select! {
                res = fut => if let Err(e) = res {
                    trace::line("forward_proxy", &format!("connection ended: {e:#}"));
                },
                () = async { while shutdown.changed().await.is_ok() {} } => {}
            }
        });
    }
}

fn basic_auth_header(password: &str) -> Zeroizing<String> {
    let credentials = Zeroizing::new(format!("{PROXY_USER}:{password}"));
    Zeroizing::new(format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(credentials.as_bytes())
    ))
}

fn proxy_auth_matches(expected: &str, presented: Option<&HeaderValue>) -> bool {
    presented.is_some_and(|v| bool::from(v.as_bytes().ct_eq(expected.as_bytes())))
}

fn issue_certs() -> Result<(String, ServerConfig)> {
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.distinguished_name = common_name("aivo forward proxy CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.name_constraints = Some(NameConstraints {
        permitted_subtrees: vec![GeneralSubtree::DnsName(INTERCEPT_HOST.to_owned())],
        excluded_subtrees: Vec::new(),
    });
    let now = time::OffsetDateTime::now_utc();
    ca_params.not_before = now - CA_VALIDITY_BEFORE;
    ca_params.not_after = now + CA_VALIDITY_AFTER;
    let ca = ca_params.self_signed(&ca_key)?;

    let leaf_key = KeyPair::generate()?;
    let mut leaf_params = CertificateParams::new(vec![INTERCEPT_HOST.to_owned()])?;
    leaf_params.distinguished_name = common_name(INTERCEPT_HOST);
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.not_before = now - CA_VALIDITY_BEFORE;
    leaf_params.not_after = now + CA_VALIDITY_AFTER;
    let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key)?;

    let mut tls =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf.der().to_vec())],
                PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
            )?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((ca.pem(), tls))
}

fn common_name(cn: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn
}

async fn accept_loop(ctx: Ctx, listener: TcpListener) -> Result<()> {
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let ctx = ctx.clone();
                    conns.spawn(serve_proxy_conn(ctx, stream));
                }
                Err(e) => {
                    trace::line("forward_proxy", &format!("accept failed: {e}"));
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            },
            Some(done) = conns.join_next() => {
                if let Err(e) = done? {
                    trace::line("forward_proxy", &format!("connection ended: {e:#}"));
                }
            }
        }
    }
}

async fn serve_proxy_conn(ctx: Ctx, stream: TcpStream) -> Result<()> {
    hyper::server::conn::http1::Builder::new()
        .serve_connection(
            TokioIo::new(stream),
            service_fn(move |req| handle_proxy_request(ctx.clone(), req)),
        )
        .with_upgrades()
        .await?;
    Ok(())
}

async fn handle_proxy_request(
    ctx: Ctx,
    mut req: Request<Incoming>,
) -> Result<Response<Body>, std::convert::Infallible> {
    if !proxy_auth_matches(
        &ctx.shared.expected_proxy_auth,
        req.headers().get(PROXY_AUTHORIZATION),
    ) {
        let mut resp = text(
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            "aivo forward proxy needs credentials",
        );
        resp.headers_mut().insert(
            PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"aivo\""),
        );
        return Ok(resp);
    }
    let host = req.uri().host().map(str::to_owned);
    Ok(match proxy_route(req.method(), host.as_deref()) {
        ProxyRoute::BadRequest => text(StatusCode::BAD_REQUEST, "CONNECT target needs host:port"),
        ProxyRoute::MethodNotAllowed => {
            let mut resp = text(
                StatusCode::METHOD_NOT_ALLOWED,
                "aivo forward proxy accepts only CONNECT",
            );
            resp.headers_mut()
                .insert(hyper::header::ALLOW, HeaderValue::from_static("CONNECT"));
            resp
        }
        ProxyRoute::Intercept => {
            let on_upgrade = hyper::upgrade::on(&mut req);
            ctx.clone().spawn(async move {
                let upgraded = TokioIo::new(on_upgrade.await?);
                let tls = ctx.shared.tls.accept(upgraded).await?;
                serve_intercepted(ctx, tls).await
            });
            text(StatusCode::OK, "")
        }
        ProxyRoute::Tunnel => {
            let host = host.expect("Tunnel implies a host");
            let Some(port) = req.uri().port_u16() else {
                return Ok(text(
                    StatusCode::BAD_REQUEST,
                    "CONNECT target needs host:port",
                ));
            };
            match TcpStream::connect((connect_host(&host), port)).await {
                Ok(mut upstream) => {
                    let on_upgrade = hyper::upgrade::on(&mut req);
                    ctx.spawn(async move {
                        let mut client = TokioIo::new(on_upgrade.await?);
                        tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
                        Ok(())
                    });
                    text(StatusCode::OK, "")
                }
                Err(e) => text(
                    StatusCode::BAD_GATEWAY,
                    &format!("tunnel to {host}:{port} failed: {e}"),
                ),
            }
        }
    })
}

/// `Uri::host` keeps the brackets of an IPv6 literal; the resolver wants none.
fn connect_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

async fn serve_intercepted<S>(ctx: Ctx, tls: S) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    hyper::server::conn::http1::Builder::new()
        .serve_connection(
            TokioIo::new(tls),
            service_fn(move |req| forward(ctx.shared.clone(), req)),
        )
        .await?;
    Ok(())
}

async fn forward(
    shared: Arc<Shared>,
    req: Request<Incoming>,
) -> Result<Response<Body>, std::convert::Infallible> {
    // Asterisk-form (`OPTIONS *`) would parse as part of the host in normalize_target.
    let Some(target) = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .filter(|t| t.starts_with('/'))
    else {
        return Ok(text(
            StatusCode::BAD_REQUEST,
            "request needs an origin-form path",
        ));
    };
    let path = match normalize_target(target) {
        Ok(path) => path,
        Err(e) => {
            return Ok(text(
                StatusCode::BAD_REQUEST,
                &format!("bad request target: {e}"),
            ));
        }
    };
    let route = route(&path);
    let base = match route {
        Route::Inference => &shared.inference_base,
        Route::Anthropic => &shared.anthropic_origin,
    };
    let (parts, body) = req.into_parts();
    trace::line(
        "forward_proxy",
        &format!("route={route:?} method={} path={path}", parts.method),
    );
    let mut upstream = shared
        .client
        .request(parts.method, format!("{base}{path}"))
        .headers(upstream_headers(
            route,
            &parts.headers,
            &shared.inference_bearer,
        ));
    if !body.is_end_stream() {
        upstream = upstream.body(reqwest::Body::wrap_stream(body.into_data_stream()));
    }
    Ok(match upstream.send().await {
        Ok(resp) => {
            let mut out = Response::builder().status(resp.status());
            *out.headers_mut().expect("builder has no error yet") =
                strip_hop_by_hop(resp.headers());
            let stream = resp
                .bytes_stream()
                .map_ok(Frame::data)
                .map_err(io::Error::other);
            out.body(StreamBody::new(stream).boxed_unsync())
                .expect("status and headers come from a valid response")
        }
        Err(e) => text(
            StatusCode::BAD_GATEWAY,
            &format!(
                "{} upstream failed: {e}",
                if route == Route::Inference {
                    "inference"
                } else {
                    "anthropic"
                }
            ),
        ),
    })
}

fn text(status: StatusCode, msg: &str) -> Response<Body> {
    let body = Full::new(Bytes::from(msg.to_owned()))
        .map_err(|never| match never {})
        .boxed_unsync();
    Response::builder()
        .status(status)
        .body(body)
        .expect("static status and no headers")
}

#[cfg(test)]
pub(crate) mod tests;
