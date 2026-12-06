use axum::{
    body::Body,
    http::{header, Method, Uri},
    response::Response,
};

include!(concat!(env!("OUT_DIR"), "/web_assets.rs"));

pub(super) async fn frontend(uri: Uri, method: Method) -> Response {
    let path = uri.path();
    if !matches!(method, Method::GET | Method::HEAD)
        || ["/api", "/internal"].into_iter().any(|prefix| {
            path == prefix
                || path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    {
        return super::not_found().await;
    }
    let entry = if path.starts_with("/assets/") {
        path
    } else {
        "/index.html"
    };
    let Some((_, mime, contents)) = ASSETS.iter().find(|(asset, _, _)| *asset == entry) else {
        return super::not_found().await;
    };
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(*contents)
    };
    Response::builder()
        .header(header::CONTENT_TYPE, *mime)
        .header(header::CONTENT_LENGTH, contents.len())
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        )
        .body(body)
        .expect("static web asset response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn frontend_serves_panel_and_keeps_unknown_api_and_assets_separate() {
        for path in ["/api/v1/unknown", "/internal/unknown", "/assets/missing.js"] {
            let result = frontend(path.parse().unwrap(), Method::GET).await;
            assert_eq!(result.status(), StatusCode::NOT_FOUND);
        }
        let page = frontend("/login".parse().unwrap(), Method::GET).await;
        if ASSETS.is_empty() {
            assert_eq!(page.status(), StatusCode::NOT_FOUND);
        } else {
            assert_eq!(page.status(), StatusCode::OK);
            assert_eq!(
                page.headers()[header::CONTENT_TYPE],
                "text/html; charset=utf-8"
            );
            let bytes = page.into_body().collect().await.unwrap().to_bytes();
            assert!(String::from_utf8_lossy(&bytes).contains("/assets/"));
            let (script, _, contents) = ASSETS
                .iter()
                .find(|(path, _, _)| path.ends_with(".js"))
                .unwrap();
            let response = frontend(script.parse().unwrap(), Method::GET).await;
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "text/javascript; charset=utf-8"
            );
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&bytes[..], *contents);
        }
    }
}
