//! Client for sending HTTP requests to an ACME server

use http::header::HeaderMap;
use serde::{Deserialize, Serialize};

use crate::protocol::errors::AcmeHTTPError;

use super::Request;
use super::Url;
use super::errors::{AcmeError, AcmeErrorCode, AcmeErrorDocument, HttpError};
use super::jose::Nonce;
use super::request::Key;
use super::response::{Decode, Response};

pub use AcmeClient as Client;

#[cfg(feature = "trace-requests")]
use jaws::fmt::JWTFormat;

#[cfg(feature = "trace-requests")]
use super::request::Encode;

const NONCE_HEADER: &str = "Replay-Nonce";

/// A root certificate to trust when connecting to an ACME provider.
///
/// The certificate might not be checked until the client is built, so a
/// malformed certificate can also cause an error there.
#[derive(Debug, Clone)]
pub struct RootCertificate(reqwest::Certificate);

impl RootCertificate {
    /// Load a root certificate from PEM.
    pub fn from_pem(pem: &[u8]) -> Result<Self, HttpError> {
        reqwest::Certificate::from_pem(pem)
            .map(Self)
            .map_err(HttpError::new)
    }

    /// Load a root certificate from DER.
    pub fn from_der(der: &[u8]) -> Result<Self, HttpError> {
        reqwest::Certificate::from_der(der)
            .map(Self)
            .map_err(HttpError::new)
    }

    pub(crate) fn into_inner(self) -> reqwest::Certificate {
        self.0
    }
}

/// Builder struct for an ACME HTTP client.
#[derive(Debug)]
pub struct ClientBuilder {
    inner: reqwest::ClientBuilder,
    new_nonce: Option<Url>,
    configuration: AcmeClientConfiguration,
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientBuilder {
    pub(crate) fn new() -> Self {
        let builder = reqwest::Client::builder().user_agent(crate::YACME_USER_AGENT);

        ClientBuilder {
            inner: builder,
            new_nonce: None,
            configuration: Default::default(),
        }
    }

    /// Set the URL to use to fetch a new nonce.
    ///
    /// This is used to bootstrap the nonce at the start of an interaction
    /// with an ACME provider, and to acquire a new nonce if an old one
    /// ends up invalidated. Both of these actions happen transparently
    /// when using the [`Client::execute`] method, to ensure that the JWT always
    /// contains a valid nonce.
    pub fn with_nonce_url(mut self, url: Url) -> Self {
        self.new_nonce = Some(url);
        self
    }

    /// Add a custom root certificate to the underlying HTTP client.
    ///
    /// This is useful if you are using a self-signed certificate from your ACME
    /// provider for testing, e.g. when using [Pebble](https://github.com/letsencrypt/pebble).
    pub fn add_root_certificate(mut self, cert: RootCertificate) -> Self {
        self.inner = self.inner.add_root_certificate(cert.into_inner());
        self
    }

    /// Set a timeout on the underlying HTTP client.
    pub fn timeout(mut self, timeout: std::time::Duration) -> Self {
        self.inner = self.inner.timeout(timeout);
        self
    }

    /// Set a connect timeout on the underlying HTTP client.
    pub fn connect_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.inner = self.inner.connect_timeout(timeout);
        self
    }

    /// Set the number of times to retry a request when a bad nonce is
    /// encountered. With `0`, the request is sent once. The default is 3.
    pub fn bad_nonce_retries(mut self, retries: usize) -> Self {
        self.configuration.nonce_retries = retries;
        self
    }

    /// Finalize this and build this client.
    pub fn build(self) -> Result<AcmeClient, HttpError> {
        Ok(AcmeClient {
            inner: self.inner.build().map_err(HttpError::new)?,
            nonce: None,
            new_nonce: self.new_nonce,
            configuration: self.configuration,
        })
    }
}

/// Client configuration specific to ACME
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeClientConfiguration {
    /// How many times to retry when a bad nonce is encountered.
    pub nonce_retries: usize,
}

impl Default for AcmeClientConfiguration {
    fn default() -> Self {
        Self { nonce_retries: 3 }
    }
}

/// ACME HTTP Client
///
/// The client handles sending ACME HTTP requests, and providing ACME HTTP
/// responses using the [`super::Request`] and [`super::Response`] objects
/// respectively.
///
/// # Example
///
/// You can use a Client to send HTTP requests to an ACME provider, using either
/// [`Client::get`] to send a plain HTTP GET request, or [`Client::execute`] to
/// send a signed ACME HTTP request.
///
/// See [`super::Request`] for more information on how to create a request.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use yacme::protocol::AcmeClient;
/// # use yacme::protocol::Request;
/// # use yacme::protocol::Response;
/// # use jaws::crypto::p256::elliptic_curve::Generate;
/// # use jaws::crypto::{ecdsa, p256};
/// #
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
///
/// let key: Arc<ecdsa::SigningKey<p256::NistP256>> = Arc::new(ecdsa::SigningKey::generate());
///
/// let mut client = AcmeClient::default();
/// client.set_new_nonce_url("https://acme.example.com/new-nonce".parse().unwrap());
///
/// let request = Request::get("https://acme.example.com/account/1".parse().unwrap(), key);
/// // This would normally be an actual response payload type, and not serde_json::Value.
/// let response: Response<serde_json::Value> = client.execute(request).await?;
///
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct AcmeClient {
    pub(super) inner: reqwest::Client,
    nonce: Option<Nonce>,
    new_nonce: Option<Url>,
    configuration: AcmeClientConfiguration,
}

impl Default for AcmeClient {
    /// A client with the default configuration and no `newNonce` URL.
    ///
    /// # Panics
    ///
    /// Panics if the underlying HTTP client can't be built.
    fn default() -> Self {
        ClientBuilder::new()
            .build()
            .expect("building the default HTTP client")
    }
}

impl AcmeClient {
    /// Create a new client builder to configure a client.
    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    /// Set the URL used for fetching a new Nonce from the ACME provider.
    pub fn set_new_nonce_url(&mut self, url: Url) {
        self.new_nonce = Some(url);
    }
}

impl AcmeClient {
    /// Run a plain HTTP `GET` request without using the ACME HTTP JWS
    /// protocol.
    pub async fn get<R>(&mut self, url: Url) -> Result<Response<R>, AcmeError>
    where
        R: Decode,
    {
        let response = self
            .inner
            .get(url.as_str())
            .send()
            .await
            .map_err(AcmeError::http)?;
        if !response.status().is_success() {
            return Err(process_error_response(response).await);
        }
        Response::from_decoded_response(response).await
    }

    /// Submit a post request to the ACME provider, using the ACME HTTP JWS
    #[cfg(all(feature = "trace-requests", not(doc)))]
    pub async fn post<P, K, L, R>(
        &mut self,
        url: Url,
        payload: P,
        key: K,
    ) -> Result<Response<R>, AcmeError>
    where
        P: Serialize,
        R: Decode + Encode,
        K: Into<Key<L>>,
        L: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        let request = Request::post(payload, url, key);
        self.execute(request).await
    }

    /// Submit a post-as-get request to the ACME provider, using the ACME HTTP JWS
    #[cfg(all(feature = "trace-requests", not(doc)))]
    pub async fn get_as_post<K, L, R>(&mut self, url: Url, key: K) -> Result<Response<R>, AcmeError>
    where
        R: Decode + Encode,
        K: Into<Key<L>>,
        L: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        let request = Request::get(url, key);
        self.execute(request).await
    }

    /// Submit a post request to the ACME provider, using the ACME HTTP JWS
    #[cfg(any(not(feature = "trace-requests"), doc))]
    pub async fn post<P, K, L, R>(
        &mut self,
        url: Url,
        payload: P,
        key: K,
    ) -> Result<Response<R>, AcmeError>
    where
        P: Serialize,
        R: Decode,
        K: Into<Key<L>>,
        L: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        let request = Request::post(payload, url, key);
        self.execute(request).await
    }

    /// Submit a post-as-get request to the ACME provider, using the ACME HTTP JWS
    #[cfg(any(not(feature = "trace-requests"), doc))]
    pub async fn get_as_post<K, L, R>(&mut self, url: Url, key: K) -> Result<Response<R>, AcmeError>
    where
        R: Decode,
        K: Into<Key<L>>,
        L: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        let request = Request::get(url, key);
        self.execute(request).await
    }

    /// Execute an HTTP request using the ACME protocol.
    ///
    /// See [`super::Request`] for more information on how to create a request.
    ///
    /// Request payloads must be serializable, and request responses must implement [`Decode`].
    /// `Decode` is implemented for all types that implement [`serde::Deserialize`].
    #[cfg(any(not(feature = "trace-requests"), doc))]
    pub async fn execute<P, K, R>(
        &mut self,
        request: Request<P, K>,
    ) -> Result<Response<R>, AcmeError>
    where
        P: Serialize,
        R: Decode,
        K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        Response::from_decoded_response(self.execute_internal(request).await?).await
    }

    /// Execute an HTTP request using the ACME protocol, and trace the request.
    ///
    /// Tracing is done using the [RFC 8885](https://tools.ietf.org/html/rfc8885) format,
    /// via the `tracing` crate, at the `trace` level.
    #[cfg(all(feature = "trace-requests", not(doc)))]
    pub async fn execute<P, K, R>(
        &mut self,
        request: Request<P, K>,
    ) -> Result<Response<R>, AcmeError>
    where
        P: Serialize,
        R: Decode + Encode,
        K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        tracing::trace!("REQ: \n{}", request.as_signed().formatted());
        Response::from_decoded_response(self.execute_internal(request).await?)
            .await
            .inspect(|r| {
                tracing::trace!("RES: \n{}", r.formatted());
            })
    }

    #[inline]
    async fn execute_internal<P, K>(
        &mut self,
        request: Request<P, K>,
    ) -> Result<reqwest::Response, AcmeError>
    where
        P: Serialize,
        K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        let mut nonce = self.get_nonce().await?;
        for retry in 0..=self.configuration.nonce_retries {
            let signed = request.sign(nonce)?;
            let response = self
                .inner
                .execute(signed.into_inner())
                .await
                .map_err(AcmeError::http)?;
            self.record_nonce(response.headers());
            if response.status().is_success() {
                return Ok(response);
            }

            match process_error_response(response).await {
                AcmeError::Acme(document) if matches!(document.kind(), AcmeErrorCode::BadNonce) => {
                    tracing::trace!(%retry, "Retrying request with next nonce");
                    nonce = self.get_nonce().await?;
                }
                error => {
                    return Err(error);
                }
            }
        }

        tracing::trace!("Nonce retries exhausted");
        Err(AcmeError::NonceRetriesExhausted(
            self.configuration.nonce_retries,
        ))
    }
}

async fn process_error_response(response: reqwest::Response) -> AcmeError {
    debug_assert!(
        !response.status().is_success(),
        "expected to process an error result"
    );
    let status = response.status();
    let body = match response.bytes().await {
        Ok(body) => body,
        Err(error) => {
            return AcmeError::http(error);
        }
    };

    if body.is_empty() {
        return AcmeHTTPError::new(status, None).into();
    }

    let document: AcmeErrorDocument = match serde_json::from_slice(&body) {
        Ok(error) => error,
        Err(error) if status.is_client_error() => {
            tracing::error!(%status, "Failed to parse error document {}: {}", error, String::from_utf8_lossy(&body));
            return AcmeHTTPError::new(status, Some(body)).into();
        }
        Err(_) => {
            let text = String::from_utf8_lossy(&body);
            tracing::trace!(%status, "RES: \n{}", text);
            return AcmeHTTPError::new(status, Some(body)).into();
        }
    };

    let text = String::from_utf8_lossy(&body);
    tracing::trace!(%document, "RES: \n{}", text);

    AcmeError::Acme(document)
}

pub(crate) fn extract_nonce(headers: &HeaderMap) -> Result<Nonce, AcmeError> {
    let value = headers.get(NONCE_HEADER).ok_or(AcmeError::MissingNonce)?;
    let is_base64url = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';

    value
        .to_str()
        .ok()
        .filter(|nonce| !nonce.is_empty() && nonce.bytes().all(is_base64url))
        .map(|nonce| Nonce::from(nonce.to_owned()))
        .ok_or_else(|| AcmeError::InvalidNonce(Some(value.clone())))
}

impl AcmeClient {
    /// Keep the nonce from a response for the next request.
    ///
    /// A missing or invalid nonce is ignored, and a new one is fetched when it
    /// is needed.
    fn record_nonce(&mut self, headers: &HeaderMap) {
        self.nonce = extract_nonce(headers).ok();
    }

    async fn get_nonce(&mut self) -> Result<Nonce, AcmeError> {
        if let Some(value) = self.nonce.take() {
            return Ok(value);
        }

        if let Some(url) = &self.new_nonce {
            tracing::debug!("Requesting a new nonce");
            let response = self
                .inner
                .head(url.as_str())
                .send()
                .await
                .map_err(AcmeError::nonce)?;

            response.error_for_status_ref().map_err(AcmeError::nonce)?;

            let value = extract_nonce(response.headers())?;
            Ok(value)
        } else {
            tracing::warn!("No nonce URL provided, unable to fetch new nonce");
            Err(AcmeError::MissingNonce)
        }
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[tokio::test]
    async fn bad_nonce_retries_are_in_addition_to_the_first_attempt() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        for retries in [0, 2] {
            let posts = Arc::new(AtomicUsize::new(0));
            let count = posts.clone();
            let base = crate::test_server::serve(move |_, request| {
                if request.method == "HEAD" {
                    return (vec![], String::new());
                }
                count.fetch_add(1, Ordering::SeqCst);
                (
                    vec![
                        ("Status", "400 Bad Request".to_owned()),
                        ("Replay-Nonce", "nonce".to_owned()),
                    ],
                    r#"{"type":"urn:ietf:params:acme:error:badNonce","detail":"no"}"#.to_owned(),
                )
            })
            .await;

            let mut client = AcmeClient::builder()
                .bad_nonce_retries(retries)
                .with_nonce_url(format!("{base}/new-nonce").parse().unwrap())
                .build()
                .unwrap();
            let url = format!("{base}/account").parse().unwrap();

            let error = client
                .get_as_post::<_, _, serde_json::Value>(url, crate::key!("ec-p255"))
                .await
                .unwrap_err();

            assert!(
                matches!(error, AcmeError::NonceRetriesExhausted(n) if n == retries),
                "{error}"
            );
            assert_eq!(posts.load(Ordering::SeqCst), retries + 1);
        }
    }

    #[tokio::test]
    async fn http_errors_can_be_told_apart() {
        // Accepts connections in the backlog, but never answers them.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = silent.local_addr().unwrap();
        let url: Url = format!("http://{address}/").parse().unwrap();

        let mut client = AcmeClient::builder()
            .timeout(std::time::Duration::from_millis(100))
            .build()
            .unwrap();
        let error = client.get::<serde_json::Value>(url).await.unwrap_err();
        assert!(
            matches!(&error, AcmeError::HttpRequest(e) if e.is_timeout() && !e.is_connect()),
            "{error:?}"
        );

        // Nothing can listen on port 0, so the connection always fails.
        let url: Url = "http://127.0.0.1:0/".parse().unwrap();
        let error = AcmeClient::default()
            .get::<serde_json::Value>(url)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, AcmeError::HttpRequest(e) if e.is_connect() && !e.is_timeout()),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn failed_nonce_request_reports_its_status() {
        let base = crate::test_server::serve(|_, _| {
            (
                vec![("Status", "503 Service Unavailable".to_owned())],
                String::new(),
            )
        })
        .await;

        let mut client = AcmeClient::default();
        client.set_new_nonce_url(format!("{base}/new-nonce").parse().unwrap());
        let url = format!("{base}/account").parse().unwrap();

        let error = client
            .get_as_post::<_, _, serde_json::Value>(url, crate::key!("ec-p255"))
            .await
            .unwrap_err();
        assert!(
            matches!(
                &error,
                AcmeError::NonceRequest(e)
                    if e.status() == Some(http::StatusCode::SERVICE_UNAVAILABLE)
            ),
            "{error:?}"
        );
    }

    #[test]
    fn extract_nonce_from_header() {
        let response = crate::response!("new-nonce.http");
        let nonce = extract_nonce(response.headers()).unwrap();
        assert_eq!(nonce.as_ref(), "oFvnlFP1wIhRlYS2jTaXbA");
    }

    #[test]
    fn invalid_nonce_is_rejected() {
        for value in ["", "a b", "a=", "a/b"] {
            let mut headers = HeaderMap::new();
            headers.insert(NONCE_HEADER, value.parse().unwrap());

            let error = extract_nonce(&headers).unwrap_err();
            assert!(matches!(error, AcmeError::InvalidNonce(_)), "{value:?}");
        }
    }

    #[tokio::test]
    async fn error_without_nonce_reports_the_problem() {
        let base = crate::test_server::serve(|_, request| {
            if request.method == "HEAD" {
                return (vec![], String::new());
            }
            (
                vec![("Status", "403 Forbidden".to_owned())],
                r#"{"type":"urn:ietf:params:acme:error:unauthorized","detail":"no"}"#.to_owned(),
            )
        })
        .await;

        let mut client = AcmeClient::default();
        client.set_new_nonce_url(format!("{base}/new-nonce").parse().unwrap());
        let url = format!("{base}/account").parse().unwrap();

        let error = client
            .get_as_post::<_, _, serde_json::Value>(url, crate::key!("ec-p255"))
            .await
            .unwrap_err();

        assert!(
            matches!(&error, AcmeError::Acme(doc) if doc.message() == "no"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn error_response_without_detail_preserves_subproblems() {
        let base = crate::test_server::serve(|_, request| {
            if request.method == "HEAD" {
                return (vec![], String::new());
            }
            (
                vec![("Status", "400 Bad Request".to_owned())],
                serde_json::json!({
                    "type": "urn:ietf:params:acme:error:malformed",
                    "instance": "https://example.com/errors/42",
                    "subproblems": [
                        {
                            "type": "urn:ietf:params:acme:error:rejectedIdentifier",
                            "identifier": {"type": "dns", "value": "bad.example.com"},
                        }
                    ]
                })
                .to_string(),
            )
        })
        .await;

        let mut client = AcmeClient::default();
        client.set_new_nonce_url(format!("{base}/new-nonce").parse().unwrap());
        let url = format!("{base}/new-order").parse().unwrap();

        let error = client
            .get_as_post::<_, _, serde_json::Value>(url, crate::key!("ec-p255"))
            .await
            .unwrap_err();

        match error {
            AcmeError::Acme(doc) => {
                assert_eq!(doc.detail(), None);
                assert_eq!(doc.instance(), Some("https://example.com/errors/42"));
                assert_eq!(doc.subproblems().len(), 1);
                assert_eq!(
                    doc.subproblems()[0].identifier(),
                    Some(&crate::schema::Identifier::dns("bad.example.com".into()))
                );
            }
            other => panic!("expected AcmeError::Acme, got {other}"),
        }
    }
}
