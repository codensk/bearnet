use axum::{body::Body, response::Response};
use http::{
    header::{self, HeaderMap, HeaderName, HeaderValue},
    Request, StatusCode,
};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use reqwest::{redirect::Policy, Client};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use url::Url;

const DECOY_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone)]
pub(crate) struct DecoyClient {
    client: Client,
    upstream: Url,
}

impl DecoyClient {
    pub(crate) fn new(upstream: Url) -> reqwest::Result<Self> {
        let client = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(DECOY_TIMEOUT)
            .pool_max_idle_per_host(32)
            .build()?;
        Ok(Self { client, upstream })
    }

    pub(crate) async fn proxy(
        &self,
        request: Request<Incoming>,
        shutdown: CancellationToken,
    ) -> Response {
        let (parts, body) = request.into_parts();
        let mut target = self.upstream.clone();
        target.set_path(parts.uri.path());
        target.set_query(parts.uri.query());
        let headers = request_headers(parts.headers);
        let response = self
            .client
            .request(parts.method, target)
            .headers(headers)
            .body(reqwest::Body::wrap_stream(body.into_data_stream()));
        let response = tokio::select! {
            _ = shutdown.cancelled() => return empty_response(StatusCode::BAD_GATEWAY),
            response = response.send() => response,
        };
        match response {
            Ok(response) => {
                let status = StatusCode::from_u16(response.status().as_u16())
                    .unwrap_or(StatusCode::BAD_GATEWAY);
                let headers = response_headers(response.headers());
                let mut proxied = Response::new(Body::from_stream(response.bytes_stream()));
                *proxied.status_mut() = status;
                *proxied.headers_mut() = headers;
                proxied
            }
            Err(_) => empty_response(StatusCode::BAD_GATEWAY),
        }
    }
}

fn request_headers(mut headers: HeaderMap) -> HeaderMap {
    let connection_headers = connection_headers(&headers);
    for name in connection_headers {
        headers.remove(name);
    }
    for name in [
        header::CONNECTION,
        header::UPGRADE,
        header::HOST,
        header::AUTHORIZATION,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-authenticate"),
        HeaderName::from_static("proxy-authorization"),
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
    ] {
        headers.remove(name);
    }
    headers
}

fn response_headers(source: &HeaderMap) -> HeaderMap {
    let mut excluded = connection_headers(source);
    excluded.extend([
        header::CONNECTION,
        header::UPGRADE,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-authenticate"),
        HeaderName::from_static("proxy-authorization"),
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
    ]);
    source
        .iter()
        .filter(|(name, _)| !excluded.contains(*name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

fn connection_headers(headers: &HeaderMap) -> Vec<HeaderName> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .filter_map(|value| HeaderName::from_bytes(trim_ascii(value)).ok())
        .collect()
}

fn trim_ascii(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(u8::is_ascii_whitespace) {
        value = &value[1..];
    }
    while value.last().is_some_and(u8::is_ascii_whitespace) {
        value = &value[..value.len() - 1];
    }
    value
}

fn empty_response(status: StatusCode) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_LENGTH, HeaderValue::from_static("0"))
        .body(Body::empty())
        .expect("static response is valid")
}
