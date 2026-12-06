use bearnet_control_client::{
    AuthorizationDecision, ControlClient, ControlClientError, ControlSessionId, DenyReason,
    Heartbeat, OpenSession, UserId,
};
use bearnet_protocol::ProfileId;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use uuid::Uuid;

const TOKEN: &str = "internal-test-token-with-at-least-32-bytes";
const TEST_TIMEOUT: Duration = Duration::from_secs(5);

enum Action {
    Drop,
    Respond(u16, String),
}

async fn read_request(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 4096];
    let header_end = loop {
        let length = stream.read(&mut buffer).await.unwrap();
        assert_ne!(length, 0, "request ended before its headers");
        bytes.extend_from_slice(&buffer[..length]);
        if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let headers = String::from_utf8(bytes[..header_end].to_vec()).unwrap();
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    while bytes.len() < header_end + content_length {
        let length = stream.read(&mut buffer).await.unwrap();
        assert_ne!(length, 0, "request ended before its body");
        bytes.extend_from_slice(&buffer[..length]);
    }
    String::from_utf8(bytes).unwrap()
}

async fn server(actions: Vec<Action>) -> (String, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for action in actions {
            let (mut stream, _) = listener.accept().await.unwrap();
            requests.push(read_request(&mut stream).await);
            match action {
                Action::Drop => {}
                Action::Respond(status, body) => {
                    let reason = match status {
                        200 => "OK",
                        204 => "No Content",
                        500 => "Internal Server Error",
                        _ => unreachable!(),
                    };
                    stream
                        .write_all(
                            format!(
                                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .await
                        .unwrap();
                }
            }
        }
        requests
    });
    (format!("http://{address}"), task)
}

fn request_id(request: &str) -> String {
    let body = request.split("\r\n\r\n").nth(1).unwrap();
    let value: serde_json::Value = serde_json::from_str(body).unwrap();
    value["request_id"].as_str().unwrap().to_owned()
}

fn open() -> OpenSession {
    OpenSession {
        profile_id: ProfileId(Uuid::new_v4()),
        request_id: Uuid::new_v4(),
        transport: bearnet_control_client::SessionTransport::Udp,
    }
}

fn heartbeat() -> Heartbeat {
    Heartbeat {
        control_session_id: ControlSessionId(Uuid::new_v4()),
        request_id: Uuid::new_v4(),
        ip_bytes_in_delta: 17,
        ip_bytes_out_delta: 19,
    }
}

fn allowed_body() -> String {
    serde_json::json!({
        "decision": "allowed",
        "control_session_id": Uuid::new_v4(),
        "user_id": Uuid::new_v4(),
    })
    .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_retries_use_the_original_uuid_and_body() {
    let (endpoint, task) = server(vec![
        Action::Drop,
        Action::Respond(500, "{\"error\":\"temporary\"}".to_owned()),
        Action::Respond(200, allowed_body()),
    ])
    .await;
    let client = ControlClient::new(endpoint, TOKEN.to_owned()).unwrap();
    let request = open();

    let decision = timeout(TEST_TIMEOUT, client.open(request.clone()))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(decision, AuthorizationDecision::Allowed { .. }));
    let requests = timeout(TEST_TIMEOUT, task).await.unwrap().unwrap();
    assert_eq!(requests.len(), 3);
    for request_text in &requests {
        assert!(request_text
            .to_ascii_lowercase()
            .contains(&format!("authorization: bearer {TOKEN}").to_ascii_lowercase()));
        assert_eq!(request_id(request_text), request.request_id.to_string());
        assert_eq!(
            request_text.split("\r\n\r\n").nth(1).unwrap(),
            requests[0].split("\r\n\r\n").nth(1).unwrap()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn heartbeat_retries_use_one_uuid_and_close_is_idempotent() {
    let (endpoint, task) = server(vec![
        Action::Drop,
        Action::Respond(500, "{}".to_owned()),
        Action::Respond(200, allowed_body()),
        Action::Drop,
        Action::Respond(204, String::new()),
    ])
    .await;
    let client = ControlClient::new(endpoint, TOKEN.to_owned()).unwrap();
    let request = heartbeat();

    assert!(matches!(
        client.heartbeat(request.clone()).await.unwrap(),
        AuthorizationDecision::Allowed { .. }
    ));
    let mut close = request.clone();
    close.request_id = Uuid::new_v4();
    client.close(close.clone()).await.unwrap();
    let requests = timeout(TEST_TIMEOUT, task).await.unwrap().unwrap();
    assert_eq!(requests.len(), 5);
    for request_text in &requests[..3] {
        assert_eq!(request_id(request_text), request.request_id.to_string());
        assert!(request_text.starts_with(&format!(
            "POST /internal/v1/sessions/{}/heartbeat ",
            request.control_session_id.0
        )));
    }
    for request_text in &requests[3..] {
        assert_eq!(request_id(request_text), close.request_id.to_string());
        assert!(request_text.starts_with(&format!(
            "POST /internal/v1/sessions/{}/close ",
            close.control_session_id.0
        )));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authoritative_denial_is_returned_without_retry() {
    let body = serde_json::json!({
        "decision": "denied",
        "reason": "quota_exceeded"
    })
    .to_string();
    let (endpoint, task) = server(vec![Action::Respond(200, body)]).await;
    let client = ControlClient::new(endpoint, TOKEN.to_owned()).unwrap();

    let decision = client.heartbeat(heartbeat()).await.unwrap();

    assert_eq!(
        decision,
        AuthorizationDecision::Denied {
            reason: DenyReason::QuotaExceeded
        }
    );
    let requests = timeout(TEST_TIMEOUT, task).await.unwrap().unwrap();
    assert_eq!(requests.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unavailable_control_has_a_bounded_attempt_count_and_redacted_errors() {
    let (endpoint, task) = server(vec![Action::Drop, Action::Drop, Action::Drop]).await;
    let client = ControlClient::new(endpoint, TOKEN.to_owned()).unwrap();

    let error = timeout(TEST_TIMEOUT, client.open(open()))
        .await
        .unwrap()
        .unwrap_err();

    assert!(matches!(error, ControlClientError::Unavailable));
    assert!(!format!("{error:?} {error}").contains(TOKEN));
    assert_eq!(timeout(TEST_TIMEOUT, task).await.unwrap().unwrap().len(), 3);
}

#[test]
fn client_rejects_non_loopback_endpoints_and_redacts_its_token() {
    for endpoint in [
        "http://192.0.2.1:9000",
        "http://localhost:9000",
        "https://127.0.0.1:9000",
        "http://127.0.0.1:9000/internal?token=secret",
    ] {
        assert!(
            ControlClient::new(endpoint, TOKEN.to_owned()).is_err(),
            "{endpoint}"
        );
    }
    let client = ControlClient::new("http://127.0.0.1:9000", TOKEN.to_owned()).unwrap();
    assert!(!format!("{client:?}").contains(TOKEN));

    let session = ControlSessionId(Uuid::new_v4());
    let user = UserId(Uuid::new_v4());
    let decision = AuthorizationDecision::Allowed {
        control_session_id: session,
        user_id: user,
        quota: None,
    };
    assert_eq!(decision.control_session_id(), Some(session));
    assert_eq!(decision.user_id(), Some(user));
}
