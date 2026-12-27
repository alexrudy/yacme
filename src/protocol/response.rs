//! HTTP responses which adhere to RFC 8885
//!
//! [RFC 8885][] does not constrain HTTP responses from the ACME service
//! strongly, except that they should contain a [nonce][super::jose::Nonce].
//!
//! The response type here also implements [`jaws::fmt::JWTFormat`] so that
//! it can be displayed in a form similar to those in [RFC 8885][] while
//! debugging.
//!
//! [RFC 8885]: https://datatracker.ietf.org/doc/html/rfc8555

use std::fmt::Write;

use chrono::{DateTime, Utc};
use reqwest::header::HeaderMap;
use serde::de::DeserializeOwned;

use super::AcmeError;
use super::Url;
use super::fmt::HttpCase;
use super::jose::Nonce;
use super::request::Encode;

use jaws::fmt;

/// Helper trait for any type which can be decoded from a
/// response from an ACME server.
///
/// This trait is blanket-implemetned for [`serde::de::DeserializeOwned`]
/// so most types should implement or derive [`serde::Deserialize`]
/// rather than implementing this type.
pub trait Decode: Sized {
    /// Decode an ACME response from a byte slice.
    fn decode(data: &[u8]) -> Result<Self, AcmeError>;
}

impl<T> Decode for T
where
    T: DeserializeOwned,
{
    fn decode(data: &[u8]) -> Result<Self, AcmeError> {
        serde_json::from_slice(data).map_err(AcmeError::de)
    }
}

/// A HTTP response from an ACME service
#[derive(Debug, Clone)]
pub struct Response<T> {
    url: Url,
    status: reqwest::StatusCode,
    headers: reqwest::header::HeaderMap,
    payload: T,
}

impl<T> Response<T>
where
    T: Decode,
{
    pub(crate) async fn from_decoded_response(
        response: reqwest::Response,
    ) -> Result<Self, AcmeError> {
        let url = response.url().clone().into();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.bytes().await?;
        let payload: T = T::decode(&body)?;

        Ok(Response {
            url,
            status,
            headers,
            payload,
        })
    }
}

impl<T> Response<T> {
    /// Response [`reqwest::StatusCode`]
    pub fn status(&self) -> reqwest::StatusCode {
        self.status
    }

    /// Destination URL from the original request.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// The headers returned with this response
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The seconds to wait for a retry, from now.
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        self.headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                if v.contains("GMT") {
                    DateTime::parse_from_rfc2822(v)
                        .map(|ts| ts.signed_duration_since(Utc::now()))
                        .ok()
                        .and_then(|d| d.to_std().ok())
                } else {
                    v.parse::<u64>().ok().map(std::time::Duration::from_secs)
                }
            })
    }

    /// Get the [`Nonce`] from this response.
    ///
    /// Normally, this is unnecessay, as [`super::AcmeClient`] will automatically handle
    /// and track [`Nonce`] values.
    pub fn nonce(&self) -> Option<Nonce> {
        super::client::extract_nonce(&self.headers).ok()
    }

    /// The URL from the `Location` HTTP header.
    ///
    /// Returns `Ok(None)` when the header is absent, and an
    /// [`AcmeError::InvalidHeader`] error when it is present but not valid.
    pub fn location(&self) -> Result<Option<Url>, AcmeError> {
        self.headers
            .get(reqwest::header::LOCATION)
            .map(|value| {
                let text = value
                    .to_str()
                    .map_err(|_| AcmeError::InvalidHeader("Location"))?;
                text.parse::<Url>()
                    .map_err(|_| AcmeError::InvalidHeader("Location"))
            })
            .transpose()
    }

    /// The [`mime::Mime`] from the `Content-Type` header.
    ///
    /// Returns `Ok(None)` when the header is absent, and an
    /// [`AcmeError::InvalidHeader`] error when it is present but not valid.
    pub fn content_type(&self) -> Result<Option<mime::Mime>, AcmeError> {
        self.headers
            .get(reqwest::header::CONTENT_TYPE)
            .map(|value| {
                let text = value
                    .to_str()
                    .map_err(|_| AcmeError::InvalidHeader("Content-Type"))?;
                text.parse::<mime::Mime>()
                    .map_err(|_| AcmeError::InvalidHeader("Content-Type"))
            })
            .transpose()
    }

    /// The response payload.
    pub fn payload(&self) -> &T {
        &self.payload
    }

    /// Extract just the response payload.
    pub fn into_inner(self) -> T {
        self.payload
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{CONTENT_TYPE, HeaderValue, LOCATION};

    fn response_with(headers: HeaderMap) -> Response<()> {
        Response {
            url: "https://example.com/".parse::<Url>().unwrap(),
            status: reqwest::StatusCode::OK,
            headers,
            payload: (),
        }
    }

    #[test]
    fn location_and_content_type_are_absent_or_parsed() {
        let empty = response_with(HeaderMap::new());
        assert!(empty.location().unwrap().is_none());
        assert!(empty.content_type().unwrap().is_none());

        let mut headers = HeaderMap::new();
        headers.insert(
            LOCATION,
            HeaderValue::from_static("https://example.com/order/1"),
        );
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let valid = response_with(headers);
        assert_eq!(
            valid.location().unwrap().unwrap().as_str(),
            "https://example.com/order/1"
        );
        assert_eq!(
            valid.content_type().unwrap().unwrap().to_string(),
            "application/json"
        );
    }

    #[test]
    fn malformed_headers_return_an_error_instead_of_panicking() {
        // Non-UTF-8 header values.
        let mut headers = HeaderMap::new();
        headers.insert(LOCATION, HeaderValue::from_bytes(b"\xff").unwrap());
        headers.insert(CONTENT_TYPE, HeaderValue::from_bytes(b"\xff").unwrap());
        let binary = response_with(headers);
        assert!(matches!(
            binary.location(),
            Err(AcmeError::InvalidHeader("Location"))
        ));
        assert!(matches!(
            binary.content_type(),
            Err(AcmeError::InvalidHeader("Content-Type"))
        ));

        // Valid UTF-8 but not a URL / MIME type.
        let mut headers = HeaderMap::new();
        headers.insert(LOCATION, HeaderValue::from_static("not a url"));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("not a mime"));
        let garbage = response_with(headers);
        assert!(matches!(
            garbage.location(),
            Err(AcmeError::InvalidHeader("Location"))
        ));
        assert!(matches!(
            garbage.content_type(),
            Err(AcmeError::InvalidHeader("Content-Type"))
        ));
    }
}

impl<T> fmt::JWTFormat for Response<T>
where
    T: Encode,
{
    fn fmt<W: fmt::Write>(&self, f: &mut fmt::IndentWriter<'_, W>) -> fmt::Result {
        writeln!(
            f,
            "HTTP/1.1 {} {}",
            self.status.as_u16(),
            self.status.canonical_reason().unwrap_or("")
        )?;
        for (header, value) in self.headers.iter() {
            writeln!(f, "{}: {}", header.titlecase(), value.to_str().unwrap())?;
        }

        writeln!(f)?;

        write!(f, "{}", self.payload.encode().unwrap())
    }
}
