//! Errors which occur when working with an ACME Protocol

use std::fmt;

use bytes::Bytes;
use http::header::HeaderValue;
use thiserror::Error;

pub use self::acme::{AcmeErrorCode, AcmeErrorDocument};

/// An HTTP error response was returned, but it wasn't an Acme Error document
#[derive(Debug, Clone)]
pub struct AcmeHTTPError {
    status: http::StatusCode,
    body: Option<Bytes>,
}

impl AcmeHTTPError {
    /// Create a new HTTP error
    pub(crate) fn new(status: http::StatusCode, body: Option<Bytes>) -> Self {
        Self { status, body }
    }

    /// Body of the HTTP response
    pub fn body(&self) -> Option<Bytes> {
        self.body.clone()
    }

    /// Returned HTTP status code
    pub fn status(&self) -> http::StatusCode {
        self.status
    }
}

impl fmt::Display for AcmeHTTPError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(body) = self.body.as_ref() {
            write!(
                f,
                "The provider returned a {} response: {}",
                self.status,
                String::from_utf8_lossy(body)
            )
        } else {
            write!(f, "The provider returned a {} response", self.status)
        }
    }
}

impl core::error::Error for AcmeHTTPError {}

/// An error from the underlying HTTP client, such as a failure to connect.
///
/// The HTTP client is an implementation detail, so this type is opaque. Use its
/// methods to tell failures apart, rather than downcasting
/// [`source`][core::error::Error::source].
#[derive(Debug)]
pub struct HttpError(reqwest::Error);

// There is no `From<reqwest::Error>`, since that would make reqwest part of the
// public API.
impl HttpError {
    pub(crate) fn new(error: reqwest::Error) -> Self {
        Self(error)
    }

    /// Whether the request timed out.
    pub fn is_timeout(&self) -> bool {
        self.0.is_timeout()
    }

    /// Whether the client failed to connect to the server.
    pub fn is_connect(&self) -> bool {
        self.0.is_connect()
    }

    /// The HTTP status, if the error came from an unsuccessful response.
    pub fn status(&self) -> Option<http::StatusCode> {
        self.0.status()
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl core::error::Error for HttpError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Unified error type for errors arising from the ACME protocol.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AcmeError {
    /// The ACME provider returned an error, see [`AcmeErrorDocument`].
    #[error("An error occured with the ACME service: {0}")]
    Acme(#[source] self::acme::AcmeErrorDocument),

    /// The HTTP client encountered an error while fulfilling the HTTP
    /// request, and the ACME provider did not provide a corresponding error document.
    #[error("An error occured during the network request: {0}")]
    HttpRequest(#[from] HttpError),

    /// The provider returned a non-200 HTTP response, but it was not in the form of
    /// an ACME error document.
    #[error("The provider returned a {0} response")]
    HttpStatus(#[from] AcmeHTTPError),

    /// An error was encountered while trying to deserialize the JSON payload of the response.
    #[error("An error occured deserializing JSON: {0}")]
    JsonDeserialize(#[source] serde_json::Error),

    /// An error was encountered while trying to serialize the JSON payload of the request.
    #[error("An error occured serializing JSON: {0}")]
    JsonSerialize(#[source] serde_json::Error),

    /// An error occured while trying decode a PEM binary in a response.
    #[error("An error occured while deserializing a PEM document: {0}")]
    PemDecodeError(#[from] pem_rfc7468::Error),

    /// An error occured while trying decode a DER binary in a response.
    #[error("An error occured while deserializing a DER binary: {0}")]
    DerDecodeError(#[from] der::Error),

    /// The ACME Client encountered non utf-8 data in a response.
    #[error("The ACME Client encountered non utf-8 data: {0}")]
    Utf8Error(#[from] std::str::Utf8Error),

    /// The ACME provider indicated that an invalid nonce was used.
    #[error("The nonce header returned was not valid: {0:?}")]
    InvalidNonce(Option<HeaderValue>),

    /// The ACME provider did not provide a nonce. This is a bug in the provider's
    /// adherence to [RFC 8885](https://tools.ietf.org/html/rfc8555).
    #[error("No Nonce header was returned with the request")]
    MissingNonce,

    /// The client tried to get a valid nonce, but got an invalid one too many times in a row.
    #[error("Exhausted {0} retries trying to get a valid nonce.")]
    NonceRetriesExhausted(usize),

    /// The HTTP client encountered an error while making an additional HTTP
    /// request to get a new nonce, and the ACME provider did not provide a corresponding error document.
    #[error("An error occured during a network request to fetch a new nonce: {0}")]
    NonceRequest(#[source] HttpError),

    /// The signing algorithm encountered an error.
    #[error("An error occured while signing the JWS token: {0}")]
    Signing(#[source] jaws::crypto::signature::Error),

    /// Some data was missing from an input.
    #[error("Required configuration data is missing: {0}")]
    MissingData(&'static str),

    /// A signing key was not provided (e.g. for finalizing an order, or creating an account).
    #[error("Signing Key for {0} is missing")]
    MissingKey(&'static str),

    /// The ACME provider returned a response header that could not be parsed.
    #[error("The {0} header returned was not valid")]
    InvalidHeader(&'static str),

    /// The ACME provider indicated that a resource is not ready. This usually indicates
    /// that an error occured during e.g. validation, or the prerequisites for waiting
    /// on some process from the ACME provider were not fulfilled.
    #[error("{0} is not ready")]
    NotReady(&'static str),

    /// The ACME challenge is not a known challenge type for YACME.
    #[error("{0} is not a known challenge type")]
    UnknownChallenge(String),

    /// The authorization object returned a status other than Valid, indicating
    /// that an authorization encountered an error or was not fulfilled.
    #[error("Authorization status {0}, expected Valid")]
    AuthorizationError(String),
}

impl AcmeError {
    /// Constructor for a deserialization error.
    pub fn de(error: serde_json::Error) -> Self {
        AcmeError::JsonDeserialize(error)
    }

    /// Constructor for a serialization error.
    pub fn ser(error: serde_json::Error) -> Self {
        AcmeError::JsonSerialize(error)
    }

    /// Constructor for an HTTP request error.
    pub(crate) fn http(error: reqwest::Error) -> Self {
        AcmeError::HttpRequest(HttpError::new(error))
    }

    /// Constructor for a Nonce request error.
    pub(crate) fn nonce(error: reqwest::Error) -> Self {
        AcmeError::NonceRequest(HttpError::new(error))
    }
}

impl From<AcmeErrorDocument> for AcmeError {
    fn from(value: AcmeErrorDocument) -> Self {
        match value.kind() {
            acme::AcmeErrorCode::BadNonce => AcmeError::InvalidNonce(None),
            acme::AcmeErrorCode::Other(_) => AcmeError::Acme(value),
        }
    }
}

impl From<jaws::token::TokenSigningError> for AcmeError {
    fn from(error: jaws::token::TokenSigningError) -> Self {
        match error {
            jaws::token::TokenSigningError::Signing(error) => {
                AcmeError::Signing(jaws::crypto::signature::Error::from_source(error))
            }
            jaws::token::TokenSigningError::Serialization(error) => AcmeError::JsonSerialize(error),
            other => AcmeError::Signing(jaws::crypto::signature::Error::from_source(other)),
        }
    }
}

mod acme {
    use std::fmt;

    use serde::{Deserialize, Serialize};

    use crate::schema::Identifier;

    const BAD_NONCE_URN: &str = "urn:ietf:params:acme:error:badNonce";

    fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
    where
        T: Default + Deserialize<'de>,
        D: serde::Deserializer<'de>,
    {
        Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
    }

    /// Error document returned by ACME servers when a request has caused an
    /// error.
    ///
    /// ACME Error documents follow RFC 7807 "Problem Details for HTTP APIs"
    /// and RFC 8555 Section 6.7.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct AcmeErrorDocument {
        #[serde(rename = "type")]
        code: AcmeErrorCode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        instance: Option<String>,
        #[serde(
            default,
            deserialize_with = "deserialize_null_default",
            skip_serializing_if = "Vec::is_empty"
        )]
        subproblems: Vec<AcmeErrorDocument>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identifier: Option<Identifier>,
    }

    impl AcmeErrorDocument {
        /// The error code provided in the ACME error document.
        pub fn kind(&self) -> &AcmeErrorCode {
            &self.code
        }

        /// The error message, intended to be human readable, in the
        /// ACME error document.
        ///
        /// Returns an empty string if the `detail` field was omitted. Use
        /// [`AcmeErrorDocument::detail`] to distinguish an absent `detail`
        /// field.
        pub fn message(&self) -> &str {
            self.detail.as_deref().unwrap_or("")
        }

        /// The optional `detail` field from the RFC 7807 problem document.
        pub fn detail(&self) -> Option<&str> {
            self.detail.as_deref()
        }

        /// The optional `instance` URI reference identifying the specific
        /// occurrence of the problem.
        pub fn instance(&self) -> Option<&str> {
            self.instance.as_deref()
        }

        /// Subproblems describing individual errors, such as per-identifier
        /// failures (RFC 8555 Section 6.7.1).
        pub fn subproblems(&self) -> &[AcmeErrorDocument] {
            &self.subproblems
        }

        /// The ACME identifier associated with this subproblem, if present.
        pub fn identifier(&self) -> Option<&Identifier> {
            self.identifier.as_ref()
        }
    }

    impl fmt::Display for AcmeErrorDocument {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}", self.code)?;
            if let Some(detail) = &self.detail {
                write!(f, ": {detail}")?;
            }
            if !self.subproblems.is_empty() {
                write!(f, " (")?;
                for (i, sub) in self.subproblems.iter().enumerate() {
                    if i > 0 {
                        write!(f, "; ")?;
                    }
                    if let Some(identifier) = &sub.identifier {
                        write!(f, "[{identifier}] ")?;
                    }
                    write!(f, "{sub}")?;
                }
                write!(f, ")")?;
            }
            Ok(())
        }
    }

    impl core::error::Error for AcmeErrorDocument {}

    /// Specific code indicating the kind of error that an ACME server
    /// encountered.
    ///
    /// These codes are specified in RFC 8555.
    ///
    /// Not all codes are implemented here.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum AcmeErrorCode {
        /// A bad nonce was sent with the request. Try again with a new nonce.
        BadNonce,

        /// Some other error occured.
        Other(String),
    }

    impl AcmeErrorCode {
        /// The error type URI string for this error code.
        pub fn as_str(&self) -> &str {
            match self {
                AcmeErrorCode::BadNonce => BAD_NONCE_URN,
                AcmeErrorCode::Other(message) => message.as_str(),
            }
        }
    }

    impl Serialize for AcmeErrorCode {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            serializer.serialize_str(self.as_str())
        }
    }

    impl<'de> Deserialize<'de> for AcmeErrorCode {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            String::deserialize(deserializer).map(Self::from)
        }
    }

    impl fmt::Display for AcmeErrorCode {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                AcmeErrorCode::BadNonce => f.write_str("an invalid nonce was sent"),
                AcmeErrorCode::Other(message) => f.write_str(message),
            }
        }
    }

    impl From<String> for AcmeErrorCode {
        fn from(value: String) -> Self {
            let urn = value.split(':').collect::<Vec<_>>();

            const URN: &[&str; 5] = &["urn", "ietf", "params", "acme", "error"];

            if !urn
                .iter()
                .take(5)
                .zip(URN)
                .all(|(&part, &expected)| part == expected)
            {
                tracing::warn!("Unexpected URN: {value}");
            }

            if !urn.contains(&"error") {
                tracing::warn!("URN isn't an error: {value}");
            }

            let tag = urn.into_iter().nth(5);

            match tag {
                Some("badNonce") => AcmeErrorCode::BadNonce,
                _ => AcmeErrorCode::Other(value),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::schema::{Identifier, Order, challenges::Challenge};

    #[test]
    fn error_document_without_detail_parses() {
        let doc: AcmeErrorDocument = serde_json::from_value(json!({
            "type": "urn:ietf:params:acme:error:unauthorized",
        }))
        .unwrap();

        assert_eq!(doc.detail(), None);
        assert_eq!(doc.message(), "");
        assert_eq!(doc.instance(), None);
        assert!(doc.subproblems().is_empty());
        assert_eq!(doc.identifier(), None);
        assert_eq!(doc.to_string(), "urn:ietf:params:acme:error:unauthorized");

        let serialized = serde_json::to_value(&doc).unwrap();
        assert_eq!(
            serialized,
            json!({
                "type": "urn:ietf:params:acme:error:unauthorized",
            })
        );
        let roundtripped: AcmeErrorDocument = serde_json::from_value(serialized).unwrap();
        assert_eq!(roundtripped, doc);
    }

    #[test]
    fn error_document_handles_null_optional_fields() {
        let doc: AcmeErrorDocument = serde_json::from_value(json!({
            "type": "urn:ietf:params:acme:error:malformed",
            "detail": null,
            "instance": null,
            "subproblems": null,
            "identifier": null,
        }))
        .unwrap();

        assert_eq!(doc.detail(), None);
        assert_eq!(doc.instance(), None);
        assert!(doc.subproblems().is_empty());
        assert_eq!(doc.identifier(), None);
    }

    #[test]
    fn error_document_preserves_instance_and_subproblems() {
        let input = json!({
            "type": "urn:ietf:params:acme:error:malformed",
            "detail": "Some of the identifiers requested were rejected",
            "instance": "/acme/errors/123",
            "subproblems": [
                {
                    "type": "urn:ietf:params:acme:error:malformed",
                    "detail": "Invalid underscore in DNS name \"_example.org\"",
                    "identifier": {
                        "type": "dns",
                        "value": "_example.org",
                    }
                },
                {
                    "type": "urn:ietf:params:acme:error:rejectedIdentifier",
                    "identifier": {
                        "type": "dns",
                        "value": "example.com",
                    }
                }
            ]
        });

        let doc: AcmeErrorDocument = serde_json::from_value(input.clone()).unwrap();

        assert_eq!(
            doc.kind(),
            &AcmeErrorCode::Other("urn:ietf:params:acme:error:malformed".into())
        );
        assert_eq!(
            doc.detail(),
            Some("Some of the identifiers requested were rejected")
        );
        assert_eq!(doc.instance(), Some("/acme/errors/123"));
        assert_eq!(doc.subproblems().len(), 2);
        assert_eq!(
            doc.subproblems()[0].identifier(),
            Some(&Identifier::dns("_example.org".into()))
        );
        assert_eq!(
            doc.subproblems()[0].detail(),
            Some("Invalid underscore in DNS name \"_example.org\"")
        );
        assert_eq!(
            doc.subproblems()[1].identifier(),
            Some(&Identifier::dns("example.com".into()))
        );
        assert_eq!(doc.subproblems()[1].detail(), None);
        assert_eq!(
            doc.to_string(),
            "urn:ietf:params:acme:error:malformed: Some of the identifiers requested were rejected ([_example.org] urn:ietf:params:acme:error:malformed: Invalid underscore in DNS name \"_example.org\"; [example.com] urn:ietf:params:acme:error:rejectedIdentifier)"
        );

        let serialized = serde_json::to_value(&doc).unwrap();
        assert_eq!(serialized, input);
        let roundtripped: AcmeErrorDocument = serde_json::from_value(serialized).unwrap();
        assert_eq!(roundtripped, doc);
    }

    #[test]
    fn order_and_challenge_with_error_roundtrip() {
        let order_json = json!({
            "status": "invalid",
            "identifiers": [{"type": "dns", "value": "example.com"}],
            "error": {
                "type": "urn:ietf:params:acme:error:unauthorized",
                "detail": "Account not authorized",
                "instance": "https://example.com/acme/errors/order-1",
                "subproblems": [
                    {
                        "type": "urn:ietf:params:acme:error:rejectedIdentifier",
                        "identifier": {"type": "dns", "value": "example.com"},
                    }
                ]
            },
            "authorizations": ["https://example.com/acme/authz/1"],
            "finalize": "https://example.com/acme/order/1/finalize",
        });

        let order: Order = serde_json::from_value(order_json).unwrap();
        let serialized = serde_json::to_value(&order).unwrap();
        let roundtripped: Order = serde_json::from_value(serialized).unwrap();
        assert_eq!(roundtripped.error(), order.error());

        let challenge_json = json!({
            "type": "http-01",
            "url": "https://example.com/acme/chall/1",
            "status": "invalid",
            "token": "DGyRejmCefe7v4NfDGDKfA",
            "error": {
                "type": "urn:ietf:params:acme:error:badNonce",
            },
        });

        let challenge: Challenge = serde_json::from_value(challenge_json).unwrap();
        let serialized = serde_json::to_value(&challenge).unwrap();
        let roundtripped: Challenge = serde_json::from_value(serialized).unwrap();
        assert_eq!(roundtripped.error(), challenge.error());
        assert_eq!(
            roundtripped.error().unwrap().kind(),
            &AcmeErrorCode::BadNonce
        );
    }
}
