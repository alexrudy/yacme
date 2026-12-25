//! A minimal HTTP server which stands in for an ACME provider in unit tests.

// Each test reads different parts of a request.
#![allow(dead_code)]

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::protocol::Url;
use crate::schema::directory::Directory;
use crate::service::Provider;

/// A request received by the server.
pub(crate) struct Received {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) head: String,
    pub(crate) body: Vec<u8>,
}

/// Start a server which answers every request with the headers and body chosen
/// by `handler`.
///
/// Responses are `200 OK` with a fresh nonce, unless `handler` includes a
/// `Status` header. Those responses only have the headers it chose.
///
/// `handler` is given the base URL of the server, which is also returned.
pub(crate) async fn serve<F>(handler: F) -> String
where
    F: Fn(&str, Received) -> (Vec<(&'static str, String)>, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let handler = Arc::new(handler);
    let server = base.clone();

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request(&mut stream).await;
            let (headers, body) = handler(&server, request);

            let status = headers.iter().find(|(name, _)| *name == "Status");
            let mut response = format!(
                "HTTP/1.1 {}\r\nConnection: close\r\nContent-Length: {}\r\n",
                status.map_or("200 OK", |(_, status)| status),
                body.len()
            );
            if status.is_none() {
                response.push_str("Replay-Nonce: nonce\r\n");
            }
            for (name, value) in headers.iter().filter(|(name, _)| *name != "Status") {
                response.push_str(&format!("{name}: {value}\r\n"));
            }
            response.push_str("\r\n");
            response.push_str(&body);
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });

    base
}

async fn read_request(stream: &mut TcpStream) -> Received {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert_ne!(n, 0, "connection closed mid-request");
        data.extend_from_slice(&buf[..n]);

        let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8(data[..end].to_vec()).unwrap();
        let length = head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, value)| value.trim().parse::<usize>().unwrap());

        let body = &data[end + 4..];
        if body.len() >= length {
            let mut request_line = head.split_whitespace();
            return Received {
                method: request_line.next().unwrap().to_owned(),
                path: request_line.next().unwrap().to_owned(),
                body: body.to_vec(),
                head,
            };
        }
    }
}

/// A [`Provider`] whose directory points at the server at `base`.
pub(crate) async fn provider(base: &str) -> Provider {
    let url = |path: &str| -> Url { format!("{base}{path}").parse().unwrap() };

    Provider::build()
        .directory_url(url("/directory"))
        .directory(Directory {
            new_nonce: url("/new-nonce"),
            new_account: url("/new-account"),
            new_order: url("/new-order"),
            new_authz: None,
            revoke_cert: url("/revoke-cert"),
            key_change: url("/key-change"),
            meta: None,
        })
        .build()
        .await
        .unwrap()
}
