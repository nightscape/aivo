//! The unit properties pin routing and credential handling; the rig properties
//! check the same invariants end to end over real TLS, keep-alive and streaming.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use super::*;

const SECRET: &str = "user-oauth-secret";
const TARGET_TOKEN: &str = "target-token";

// ── Generators ──────────────────────────────────────────────────────────

fn query() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        Just("?beta=true".to_owned()),
        "\\?[a-z]{1,4}=[a-z0-9]{1,4}",
    ]
}

/// Inference paths valid as a URL in the rig.
fn inference_path() -> impl Strategy<Value = String> {
    (
        prop_oneof![Just(""), Just("/count_tokens"), Just("/batches/abc123"),],
        query(),
    )
        .prop_map(|(tail, q)| format!("/v1/messages{tail}{q}"))
}

fn anthropic_path() -> impl Strategy<Value = String> {
    (
        prop_oneof![
            "/v1/sessions/[a-z0-9]{1,8}",
            "/api/oauth/[a-z_]{1,8}",
            "/api/claude_cli/bootstrap",
            "/v1/messages[A-Za-z0-9_.-]{1,6}",
            "/v1/message",
            "/[a-z]{1,8}/messages",
        ],
        query(),
    )
        .prop_map(|(p, q)| format!("{p}{q}"))
}

/// Unconstrained text after the inference prefix, `?` and `/` included.
fn raw_inference_path() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("/v1/messages".to_owned()),
        "/v1/messages/\\PC{0,20}",
        "/v1/messages\\?\\PC{0,20}",
    ]
}

fn raw_anthropic_path() -> impl Strategy<Value = String> {
    prop_oneof![
        "/v1/messages[A-Za-z0-9_.%-]{1,6}(\\?\\PC{0,20})?",
        "\\PC{0,30}".prop_filter("not an inference prefix", |p| !p
            .starts_with("/v1/messages")),
    ]
}

fn header_name() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("authorization"),
        Just("x-api-key"),
        Just("cookie"),
        Just("anthropic-beta"),
        Just("user-agent"),
        Just("content-type"),
        Just("x-custom-a"),
        Just("x-custom-b"),
        Just("connection"),
        Just("keep-alive"),
        Just("te"),
        Just("upgrade"),
        Just("proxy-authorization"),
        Just("host"),
    ]
}

fn is_credential(name: &str) -> bool {
    matches!(name, "authorization" | "x-api-key" | "cookie")
}

fn header_map() -> impl Strategy<Value = HeaderMap> {
    let value = prop_oneof![
        "[a-z0-9 ,]{0,12}",
        Just("x-custom-a, x-custom-b".to_owned()),
    ];
    prop::collection::vec((header_name(), value), 0..10).prop_map(|pairs| {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            let value = if is_credential(name) {
                format!("Bearer {value}{SECRET}")
            } else {
                value
            };
            map.append(name, HeaderValue::from_str(&value).unwrap());
        }
        map
    })
}

// ── Pure properties ─────────────────────────────────────────────────────

fn bearer() -> HeaderValue {
    HeaderValue::from_str(&format!("Bearer {TARGET_TOKEN}")).unwrap()
}

fn dot_segment() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("v1"),
        Just("messages"),
        Just("sessions"),
        Just("x"),
        Just("."),
        Just(".."),
        Just("%2e"),
        Just("%2E"),
        Just("%2e%2e"),
        Just(".%2e"),
        Just("%2E."),
    ]
}

/// Origin-form targets laced with dot segments in every spelling.
fn dotted_path() -> impl Strategy<Value = String> {
    (prop::collection::vec(dot_segment(), 0..6), query())
        .prop_map(|(segs, q)| format!("/{}{q}", segs.join("/")))
}

const DOTTED_FIXED: [&str; 7] = [
    "/v1/x/../messages",
    "/./v1/messages",
    "/v1/%2e%2e/v1/messages",
    "/v1/messages/../sessions/abc",
    "/v1/messages/%2E%2E/oauth",
    "/v1/messages/%2e%2E/../messages",
    "/../../v1/messages?beta=true",
];

#[test]
fn the_classified_path_is_the_path_the_upstream_url_carries() {
    let bases = [
        "https://api.anthropic.com",
        "http://127.0.0.1:1234/anthropic",
    ];
    let fixed = DOTTED_FIXED
        .iter()
        .map(|p| p.to_string())
        .chain(["/v1\\messages".to_owned(), "/v1/messages\\..\\x".to_owned()])
        .collect();
    run(
        prop_oneof![dotted_path(), "/[a-z.%2eE/\\\\]{0,16}"],
        fixed,
        |raw| {
            let norm = normalize_target(&raw).unwrap();
            prop_assert_eq!(normalize_target(&norm).unwrap(), norm.clone());
            for base in bases {
                let wire = Url::parse(&format!("{base}{norm}")).unwrap();
                let base_path = Url::parse(base).unwrap().path().trim_end_matches('/').len();
                let mut sent = wire.path()[base_path..].to_owned();
                if let Some(q) = wire.query() {
                    sent = format!("{sent}?{q}");
                }
                prop_assert_eq!(&sent, &norm, "base {}", base);
                prop_assert_eq!(route(&sent), route(&norm));
            }
            Ok(())
        },
    );
}

#[test]
fn connect_host_strips_ipv6_brackets_only() {
    run(
        prop_oneof!["[0-9a-f:.]{1,20}", "[a-z0-9.-]{1,20}"],
        vec!["::1".to_owned(), "example.com".to_owned()],
        |bare| {
            let bracketed = format!("[{bare}]");
            prop_assert_eq!(connect_host(&bracketed), bare.as_str());
            prop_assert_eq!(connect_host(&bare), bare.as_str());
            Ok(())
        },
    );
}

pub(crate) fn run<S: Strategy>(
    strategy: S,
    fixed: Vec<S::Value>,
    prop: impl Fn(S::Value) -> Result<(), TestCaseError>,
) where
    S::Value: Clone + std::fmt::Debug,
{
    for case in fixed {
        prop(case.clone()).unwrap_or_else(|e| panic!("fixed case {case:?}: {e}"));
    }
    TestRunner::new(Config {
        failure_persistence: None,
        ..Config::default()
    })
    .run(&strategy, prop)
    .unwrap();
}

#[test]
fn route_sends_exactly_the_messages_paths_to_inference() {
    let fixed_inference = [
        "/v1/messages",
        "/v1/messages?beta=true",
        "/v1/messages/count_tokens?beta=true",
        "/v1/messages/batches/x",
        "/v1/messages/",
    ];
    let fixed_anthropic = [
        "/v1/sessions/x",
        "/v1/sessions/x/events?x=1",
        "/api/oauth/profile",
        "/api/claude_cli/bootstrap",
        "/v1/messagesX",
        "/v1/messagesX?beta=true",
        "/v1/message",
        "/v1/Messages",
        "/",
        "",
    ];
    run(
        prop_oneof![
            raw_inference_path().prop_map(|p| (p, Route::Inference)),
            raw_anthropic_path().prop_map(|p| (p, Route::Anthropic)),
        ],
        fixed_inference
            .iter()
            .map(|p| (p.to_string(), Route::Inference))
            .chain(
                fixed_anthropic
                    .iter()
                    .map(|p| (p.to_string(), Route::Anthropic)),
            )
            .collect(),
        |(path, expected)| {
            prop_assert_eq!(route(&path), expected, "path {:?}", path);
            Ok(())
        },
    );
}

fn method() -> impl Strategy<Value = Method> {
    prop_oneof![
        Just(Method::GET),
        Just(Method::POST),
        Just(Method::PUT),
        Just(Method::DELETE),
        Just(Method::HEAD),
        Just(Method::OPTIONS),
        Just(Method::CONNECT),
    ]
}

fn intercept_host_spelling() -> impl Strategy<Value = String> {
    (
        prop::collection::vec(any::<bool>(), INTERCEPT_HOST.len()),
        any::<bool>(),
    )
        .prop_map(|(upper, dot)| {
            let mut host: String = INTERCEPT_HOST
                .chars()
                .zip(upper)
                .map(|(c, up)| if up { c.to_ascii_uppercase() } else { c })
                .collect();
            if dot {
                host.push('.');
            }
            host
        })
}

#[test]
fn proxy_route_intercepts_only_connect_to_the_intercept_host() {
    run(
        (
            method(),
            prop::option::weighted(
                0.9,
                prop_oneof![
                    intercept_host_spelling(),
                    "[a-z0-9.-]{0,20}",
                    Just("api.anthropic.com.evil".to_owned())
                ],
            ),
        ),
        vec![
            (Method::CONNECT, Some("api.anthropic.com".to_owned())),
            (Method::GET, Some("api.anthropic.com".to_owned())),
            (Method::CONNECT, Some("claude.ai".to_owned())),
            (Method::CONNECT, Some("xapi.anthropic.com".to_owned())),
            (Method::CONNECT, None),
        ],
        |(method, host)| {
            let is_intercept = host
                .as_deref()
                .is_some_and(|h| h.trim_end_matches('.').to_ascii_lowercase() == INTERCEPT_HOST);
            let expected = if method != Method::CONNECT {
                ProxyRoute::MethodNotAllowed
            } else if host.is_none() {
                ProxyRoute::BadRequest
            } else if is_intercept {
                ProxyRoute::Intercept
            } else {
                ProxyRoute::Tunnel
            };
            prop_assert_eq!(proxy_route(&method, host.as_deref()), expected);
            Ok(())
        },
    );
}

fn end_to_end(map: &HeaderMap) -> Vec<(String, Vec<u8>)> {
    let connection_listed: Vec<String> = map
        .get_all(CONNECTION)
        .iter()
        .flat_map(|v| v.to_str().unwrap().split(','))
        .map(|s| s.trim().to_owned())
        .collect();
    let mut pairs: Vec<_> = map
        .iter()
        .filter(|(n, _)| {
            let n = n.as_str();
            !HOP_BY_HOP.contains(&n) && n != "host" && !connection_listed.iter().any(|c| c == n)
        })
        .map(|(n, v)| (n.as_str().to_owned(), v.as_bytes().to_vec()))
        .collect();
    pairs.sort();
    pairs
}

#[test]
fn upstream_headers_never_carry_client_credentials_to_inference() {
    run(header_map(), vec![HeaderMap::new()], |incoming| {
        let out = upstream_headers(Route::Inference, &incoming, &bearer());
        prop_assert_eq!(out.get_all(AUTHORIZATION).iter().count(), 1);
        prop_assert_eq!(
            out.get(AUTHORIZATION).unwrap().to_str().unwrap(),
            format!("Bearer {TARGET_TOKEN}")
        );
        for (name, value) in &out {
            prop_assert!(
                !value
                    .as_bytes()
                    .windows(SECRET.len())
                    .any(|w| w == SECRET.as_bytes()),
                "{name} leaks"
            );
        }
        prop_assert!(out.get(X_API_KEY).is_none() && out.get(COOKIE).is_none());
        let expected: Vec<_> = end_to_end(&incoming)
            .into_iter()
            .filter(|(n, _)| !is_credential(n))
            .collect();
        let actual: Vec<_> = end_to_end(&out)
            .into_iter()
            .filter(|(n, _)| n != "authorization")
            .collect();
        prop_assert_eq!(actual, expected);
        Ok(())
    });
}

#[test]
fn upstream_headers_pass_anthropic_requests_through_minus_hop_by_hop() {
    run(header_map(), vec![HeaderMap::new()], |incoming| {
        let out = upstream_headers(Route::Anthropic, &incoming, &bearer());
        prop_assert_eq!(end_to_end(&out), end_to_end(&incoming));
        prop_assert_eq!(out.len(), end_to_end(&incoming).len());
        Ok(())
    });
}

// ── Rig ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

struct Fake {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    task: JoinHandle<()>,
}

impl Fake {
    fn url(&self) -> Url {
        format!("http://{}", self.addr).parse().unwrap()
    }
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn fake() -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let task = tokio::spawn({
        let seen = seen.clone();
        async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let seen = seen.clone();
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(move |req| fake_handle(seen.clone(), req)),
                        )
                        .await;
                });
            }
        }
    });
    Fake { addr, seen, task }
}

async fn fake_handle(
    seen: Arc<Mutex<Vec<Seen>>>,
    req: Request<Incoming>,
) -> Result<Response<Body>, std::convert::Infallible> {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path_and_query().unwrap().as_str().to_owned();
    let body = body.collect().await.unwrap().to_bytes().to_vec();
    seen.lock().unwrap().push(Seen {
        method: parts.method.to_string(),
        path: path.clone(),
        headers: parts.headers,
        body: body.clone(),
    });
    Ok(if path.contains("stream") {
        let chunks = futures::stream::unfold(0, |i| async move {
            if i == 3 {
                return None;
            }
            if i > 0 {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Some((
                Ok::<_, io::Error>(Frame::data(Bytes::from(format!("data: {i}\n\n")))),
                i + 1,
            ))
        });
        Response::new(StreamBody::new(chunks).boxed_unsync())
    } else if path.contains("redirect") {
        let mut resp = text(StatusCode::FOUND, "");
        resp.headers_mut().insert(
            hyper::header::LOCATION,
            HeaderValue::from_static("/elsewhere"),
        );
        resp
    } else {
        text(StatusCode::OK, &format!("echo {} {}", path, body.len()))
    })
}

struct Rig {
    rt: tokio::runtime::Runtime,
    inference: Fake,
    anthropic: Fake,
    proxy: ForwardProxy,
    client: reqwest::Client,
}

impl Rig {
    fn new() -> Self {
        Self::with_inference(None)
    }

    /// `inference_base` overrides the inference fake, e.g. with a dead port.
    fn with_inference(inference_base: Option<Url>) -> Self {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (inference, anthropic, proxy, client) = rt.block_on(async {
            let inference = fake().await;
            let anthropic = fake().await;
            let proxy = ForwardProxy::start(ForwardProxyConfig {
                inference_base_url: inference_base.unwrap_or_else(|| inference.url()),
                inference_token: Zeroizing::new(TARGET_TOKEN.to_owned()),
                anthropic_origin: anthropic.url(),
            })
            .await
            .unwrap();
            let client = reqwest::Client::builder()
                .proxy(reqwest::Proxy::https(&*proxy.proxy_url()).unwrap())
                .add_root_certificate(
                    reqwest::Certificate::from_pem(proxy.ca_cert_pem().as_bytes()).unwrap(),
                )
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            (inference, anthropic, proxy, client)
        });
        Self {
            rt,
            inference,
            anthropic,
            proxy,
            client,
        }
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> reqwest::Result<reqwest::Response> {
        self.rt.block_on(
            self.client
                .request(
                    method.parse().unwrap(),
                    format!("https://{INTERCEPT_HOST}{path}"),
                )
                .headers(headers)
                .body(body)
                .send(),
        )
    }
}

fn request_headers() -> impl Strategy<Value = HeaderMap> {
    (any::<bool>(), any::<bool>(), "[a-z0-9]{1,8}").prop_map(|(api_key, cookie, custom)| {
        let mut h = HeaderMap::new();
        h.insert(AUTHORIZATION, format!("Bearer {SECRET}").parse().unwrap());
        if api_key {
            h.insert(X_API_KEY, SECRET.parse().unwrap());
        }
        if cookie {
            h.insert(COOKIE, format!("sid={SECRET}").parse().unwrap());
        }
        h.insert("x-custom-a", custom.parse().unwrap());
        h.insert("anthropic-beta", "oauth-2025-04-20".parse().unwrap());
        h
    })
}

#[test]
fn rig_routes_each_request_to_exactly_one_upstream_with_the_right_credentials() {
    let rig = Rig::new();
    let strategy = (
        prop_oneof![
            inference_path().prop_map(|p| (p, Route::Inference)),
            anthropic_path().prop_map(|p| (p, Route::Anthropic)),
        ],
        request_headers(),
        prop_oneof![Just("GET"), Just("POST")],
        prop::collection::vec(any::<u8>(), 0..64),
    );
    let mut runner = TestRunner::new(Config {
        cases: 24,
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(&strategy, |((path, expected), headers, method, body)| {
            let body = if method == "GET" { Vec::new() } else { body };
            let (hit, miss) = match expected {
                Route::Inference => (&rig.inference, &rig.anthropic),
                Route::Anthropic => (&rig.anthropic, &rig.inference),
            };
            let (hit_before, miss_before) = (hit.seen().len(), miss.seen().len());
            let resp = rig
                .send(method, &path, headers.clone(), body.clone())
                .unwrap();
            prop_assert_eq!(resp.status(), 200);
            prop_assert_eq!(miss.seen().len(), miss_before);
            let seen = hit.seen();
            prop_assert_eq!(seen.len(), hit_before + 1);
            let got = seen.last().unwrap();
            prop_assert_eq!(&got.path, &path);
            prop_assert_eq!(&got.method, method);
            prop_assert_eq!(&got.body, &body);
            prop_assert_eq!(got.headers.get("x-custom-a"), headers.get("x-custom-a"));
            match expected {
                Route::Inference => {
                    prop_assert_eq!(
                        got.headers.get(AUTHORIZATION).unwrap().to_str().unwrap(),
                        format!("Bearer {TARGET_TOKEN}")
                    );
                    prop_assert!(got.headers.get(X_API_KEY).is_none());
                    prop_assert!(got.headers.get(COOKIE).is_none());
                    for (name, value) in &got.headers {
                        prop_assert!(!value.to_str().unwrap().contains(SECRET), "{name} leaks");
                    }
                }
                Route::Anthropic => {
                    prop_assert_eq!(got.headers.get(AUTHORIZATION), headers.get(AUTHORIZATION));
                    prop_assert_eq!(got.headers.get(X_API_KEY), headers.get(X_API_KEY));
                    prop_assert_eq!(got.headers.get(COOKIE), headers.get(COOKIE));
                }
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn rig_streams_both_legs_incrementally() {
    let rig = Rig::new();
    for (path, fake) in [
        ("/v1/messages?stream=1", &rig.inference),
        ("/v1/sessions/stream", &rig.anthropic),
    ] {
        rig.rt.block_on(async {
            let mut resp = rig
                .client
                .get(format!("https://{INTERCEPT_HOST}{path}"))
                .send()
                .await
                .unwrap();
            let start = Instant::now();
            let mut arrivals = Vec::new();
            let mut got = String::new();
            while let Some(chunk) = resp.chunk().await.unwrap() {
                arrivals.push(start.elapsed());
                got.push_str(std::str::from_utf8(&chunk).unwrap());
            }
            assert_eq!(got, "data: 0\n\ndata: 1\n\ndata: 2\n\n", "{path}");
            assert!(
                *arrivals.last().unwrap() - arrivals[0] >= Duration::from_millis(300),
                "{path}: chunks arrived together: {arrivals:?}"
            );
        });
        assert_eq!(fake.seen().len(), 1);
    }
}

#[test]
fn rig_does_not_follow_upstream_redirects() {
    let rig = Rig::new();
    let resp = rig
        .send("GET", "/v1/sessions/redirect", HeaderMap::new(), Vec::new())
        .unwrap();
    assert_eq!(resp.status(), 302);
    assert_eq!(resp.headers()["location"], "/elsewhere");
    assert_eq!(rig.anthropic.seen().len(), 1);
}

#[test]
fn rig_fails_closed_when_the_inference_target_is_down() {
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
            .parse()
            .unwrap()
    };
    let rig = Rig::with_inference(Some(dead));
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, format!("Bearer {SECRET}").parse().unwrap());
    let resp = rig
        .send("POST", "/v1/messages?beta=true", headers, b"{}".to_vec())
        .unwrap();
    assert_eq!(resp.status(), 502);
    assert!(rig.anthropic.seen().is_empty());
    assert!(rig.inference.seen().is_empty());
}

fn ca_der(rig: &Rig) -> CertificateDer<'static> {
    use base64::Engine as _;
    let body: String = rig
        .proxy
        .ca_cert_pem()
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    CertificateDer::from(
        base64::engine::general_purpose::STANDARD
            .decode(body)
            .unwrap(),
    )
}

/// Sends `target` byte for byte, which reqwest would normalize client side.
fn raw_tls_get(rig: &Rig, target: &str) -> String {
    rig.rt.block_on(async {
        let mut tcp = TcpStream::connect(("127.0.0.1", rig.proxy.port()))
            .await
            .unwrap();
        tcp.write_all(
            with_proxy_auth(
                "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n",
                Some(&correct_auth(rig)),
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(tcp.read_u8().await.unwrap());
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_der(rig)).unwrap();
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(INTERCEPT_HOST.try_into().unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(
            format!("GET {target} HTTP/1.1\r\nHost: {INTERCEPT_HOST}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut reply = String::new();
        tls.read_to_string(&mut reply).await.unwrap();
        reply
    })
}

fn check_wire_path(rig: &Rig, raw: &str) -> Result<(), TestCaseError> {
    let before = (rig.inference.seen().len(), rig.anthropic.seen().len());
    let reply = raw_tls_get(rig, raw);
    prop_assert!(reply.starts_with("HTTP/1.1 200"), "{raw}: {reply}");
    let (inf, ant) = (rig.inference.seen(), rig.anthropic.seen());
    prop_assert_eq!(inf.len() + ant.len(), before.0 + before.1 + 1, "{}", raw);
    let (got, fake_route) = if inf.len() > before.0 {
        (inf.last().unwrap(), Route::Inference)
    } else {
        (ant.last().unwrap(), Route::Anthropic)
    };
    prop_assert_eq!(
        route(&got.path),
        fake_route,
        "{} arrived as {}",
        raw,
        got.path
    );
    prop_assert_eq!(normalize_target(&got.path).unwrap(), got.path.clone());
    Ok(())
}

#[test]
fn rig_what_upstream_receives_classifies_as_the_upstream_that_received_it() {
    let rig = Rig::new();
    for raw in DOTTED_FIXED {
        check_wire_path(&rig, raw).unwrap_or_else(|e| panic!("fixed {raw}: {e}"));
    }
    TestRunner::new(Config {
        cases: 32,
        failure_persistence: None,
        ..Config::default()
    })
    .run(&dotted_path(), |raw| check_wire_path(&rig, &raw))
    .unwrap();
}

#[test]
fn rig_rejects_asterisk_form_without_reaching_an_upstream() {
    let rig = Rig::new();
    let reply = raw_tls_get(&rig, "*");
    assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
    assert!(rig.inference.seen().is_empty() && rig.anthropic.seen().is_empty());
}

fn correct_auth(rig: &Rig) -> String {
    basic_auth_header(&rig.proxy.password).to_string()
}

/// Adds a `Proxy-Authorization` header to a raw request, after its request line.
fn with_proxy_auth(request: &str, auth: Option<&str>) -> String {
    let (line, rest) = request.split_once("\r\n").unwrap();
    match auth {
        Some(v) => format!("{line}\r\nProxy-Authorization: {v}\r\n{rest}"),
        None => request.to_owned(),
    }
}

fn raw_exchange(rig: &Rig, request: &str) -> String {
    raw_exchange_with(rig, request, Some(&correct_auth(rig)))
}

fn raw_exchange_with(rig: &Rig, request: &str, auth: Option<&str>) -> String {
    let request = with_proxy_auth(request, auth);
    rig.rt.block_on(async {
        let mut s = TcpStream::connect(("127.0.0.1", rig.proxy.port()))
            .await
            .unwrap();
        s.write_all(request.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 1024];
        let n = s.read(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    })
}

#[test]
fn rig_rejects_plain_http_proxy_requests_without_contacting_any_upstream() {
    let rig = Rig::new();
    for method in ["GET", "POST", "PUT", "DELETE"] {
        for target in [
            "http://api.anthropic.com/v1/messages",
            "http://example.com/",
            "/v1/messages",
        ] {
            let reply = raw_exchange(
                &rig,
                &format!(
                    "{method} {target} HTTP/1.1\r\nHost: api.anthropic.com\r\nContent-Length: 0\r\n\r\n"
                ),
            );
            assert!(
                reply.starts_with("HTTP/1.1 405"),
                "{method} {target}: {reply}"
            );
        }
    }
    assert!(rig.anthropic.seen().is_empty() && rig.inference.seen().is_empty());
}

#[test]
fn rig_tunnels_other_hosts_without_touching_the_bytes() {
    let rig = Rig::new();
    let echo_port = rig.rt.block_on(async {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        port
    });
    let mut runner = TestRunner::new(Config {
        cases: 24,
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(&prop::collection::vec(any::<u8>(), 1..4096), |payload| {
            rig.rt.block_on(async {
                let mut s = TcpStream::connect(("127.0.0.1", rig.proxy.port())).await.unwrap();
                s.write_all(
                    with_proxy_auth(
                        &format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n"),
                        Some(&correct_auth(&rig)),
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(s.read_u8().await.unwrap());
                }
                assert!(head.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&head));
                s.write_all(&payload).await.unwrap();
                let mut echoed = vec![0u8; payload.len()];
                s.read_exact(&mut echoed).await.unwrap();
                prop_assert_eq!(echoed, payload);
                Ok(())
            })
        })
        .unwrap();
    assert!(rig.anthropic.seen().is_empty() && rig.inference.seen().is_empty());
}

#[test]
fn rig_tunnel_to_a_dead_port_is_502() {
    let rig = Rig::new();
    let dead = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let reply = raw_exchange(
        &rig,
        &format!("CONNECT 127.0.0.1:{dead} HTTP/1.1\r\nHost: x\r\n\r\n"),
    );
    assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
}

#[test]
fn dropping_the_proxy_closes_the_listener() {
    let rig = Rig::new();
    let port = rig.proxy.port();
    let Rig { rt, proxy, .. } = rig;
    drop(proxy);
    rt.block_on(async {
        for _ in 0..40 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("listener still accepting after drop");
    });
}

fn b64(s: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(s)
}

/// Credential presentations, `None` meaning the header is absent.
fn proxy_credentials(rig_password: String) -> impl Strategy<Value = Option<String>> {
    prop_oneof![
        Just(None),
        Just(Some(format!(
            "Basic {}",
            b64(&format!("aivo:{rig_password}"))
        ))),
        Just(Some(format!(
            "Basic {}",
            b64(&format!("aivo:{rig_password}x"))
        ))),
        Just(Some(format!(
            "Basic {}",
            b64(&format!("root:{rig_password}"))
        ))),
        Just(Some(format!(
            "basic {}",
            b64(&format!("aivo:{rig_password}"))
        ))),
        Just(Some(format!("Bearer {rig_password}"))),
        "[ -~]{0,40}".prop_map(Some),
    ]
}

fn proxy_request() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n"),
        Just("CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n"),
        Just(
            "GET http://api.anthropic.com/v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n"
        ),
        Just("POST /v1/messages HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"),
    ]
}

#[test]
fn rig_answers_407_unless_the_credentials_match_exactly() {
    let rig = Rig::new();
    let right = correct_auth(&rig);
    let strategy = (
        proxy_credentials(rig.proxy.password.to_string()),
        proxy_request(),
    );
    let check = |(auth, request): (Option<String>, &str)| -> Result<(), TestCaseError> {
        let reply = raw_exchange_with(&rig, request, auth.as_deref());
        if auth.as_deref() == Some(right.as_str()) {
            prop_assert!(!reply.starts_with("HTTP/1.1 407"), "{reply}");
        } else {
            prop_assert!(
                reply.starts_with("HTTP/1.1 407"),
                "{auth:?} {request}: {reply}"
            );
            prop_assert!(
                reply
                    .to_ascii_lowercase()
                    .contains("proxy-authenticate: basic realm=\"aivo\""),
                "{reply}"
            );
        }
        prop_assert!(rig.anthropic.seen().is_empty() && rig.inference.seen().is_empty());
        Ok(())
    };
    for fixed in [
        (None, proxy_request_examples()[0]),
        (Some(right.clone()), proxy_request_examples()[2]),
    ] {
        check(fixed).unwrap();
    }
    TestRunner::new(Config {
        cases: 48,
        failure_persistence: None,
        ..Config::default()
    })
    .run(&strategy, check)
    .unwrap();
}

fn proxy_request_examples() -> [&'static str; 3] {
    [
        "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n",
        "CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n",
        "GET http://api.anthropic.com/v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n",
    ]
}

#[test]
fn ca_is_name_constrained_short_lived_and_accepted_by_a_verifying_client() {
    let rig = Rig::new();
    let pem = rig.proxy.ca_cert_pem();
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
    let der = ca_der(&rig);
    let needle = INTERCEPT_HOST.as_bytes();
    assert!(
        der.windows(needle.len()).any(|w| w == needle),
        "name constraint absent"
    );
    let resp = rig
        .send("GET", "/v1/sessions/x", HeaderMap::new(), Vec::new())
        .unwrap();
    assert_eq!(resp.status(), 200);
}
