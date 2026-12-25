//! # ACME Challenges
//!
//! Challenges used to validate ownership of an identifier, as part
//! of an authorization.

use std::ops::Deref;
use std::str::FromStr;

use base64ct::Encoding as _;
use chrono::{DateTime, Utc};
use jaws::crypto::sha2::{Digest, Sha256};
use jaws::key::JsonWebKey;
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, ser};

use crate::protocol::Url;
use crate::protocol::errors::AcmeErrorDocument;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChallengeInfo {
    url: Url,
    status: ChallengeStatus,
    #[serde(default)]
    validated: Option<DateTime<Utc>>,
    #[serde(default)]
    error: Option<AcmeErrorDocument>,
}

/// ACME challenge variety.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", tag = "type")]
#[non_exhaustive]
pub enum Challenge {
    /// HTTP-01 challenge where the client must serve a file at a specific URL.
    #[serde(rename = "http-01")]
    Http01(Http01Challenge),

    /// DNS-01 challenge where the client must set a DNS TXT record for a domain.
    #[serde(rename = "dns-01")]
    Dns01(Dns01Challenge),

    /// A challenge type not currently supported by YACME.
    #[serde(other)]
    UnknownChallenge,
}

impl Challenge {
    fn info(&self) -> Option<&ChallengeInfo> {
        match self {
            Challenge::Http01(http) => Some(&http.info),
            Challenge::Dns01(dns) => Some(&dns.info),
            _ => None,
        }
    }

    /// The name of the challenge type.
    pub fn name(&self) -> Option<&'static str> {
        match self {
            Challenge::Http01(_) => Some("http-01"),
            Challenge::Dns01(_) => Some("dns-01"),
            _ => None,
        }
    }

    /// The kind of challenge - HTTP-01, DNS-01, etc.
    pub fn kind(&self) -> ChallengeKind {
        self.into()
    }

    /// The URL of the challenge, which can be used to get updates, or to indicate
    /// that the challenge is ready for validation by the ACME provider.
    pub fn url(&self) -> Option<Url> {
        self.info().map(|i| i.url.clone())
    }

    /// Status of the challenge.
    pub fn status(&self) -> Option<ChallengeStatus> {
        self.info().map(|i| i.status)
    }

    /// Has the provider validated this challenge?
    pub fn is_finished(&self) -> bool {
        matches!(
            self.info().map(|i| i.status),
            Some(ChallengeStatus::Valid) | Some(ChallengeStatus::Invalid)
        )
    }

    /// Has the provider validated this challenge and found it to be valid?
    pub fn is_valid(&self) -> bool {
        matches!(self.info().map(|i| i.status), Some(ChallengeStatus::Valid))
    }

    /// When was this challenge validated?
    pub fn validated_at(&self) -> Option<DateTime<Utc>> {
        self.info().and_then(|i| i.validated)
    }

    /// Get the error document, if this challenge has failed.
    pub fn error(&self) -> Option<&AcmeErrorDocument> {
        self.info().and_then(|i| i.error.as_ref())
    }

    /// Get the inner HTTP-01 challenge, if this is an HTTP-01 challenge.
    pub fn http01(&self) -> Option<&Http01Challenge> {
        match self {
            Challenge::Http01(http) => Some(http),
            _ => None,
        }
    }

    /// Get the inner DNS-01 challenge, if this is an DNS-01 challenge.
    pub fn dns01(&self) -> Option<&Dns01Challenge> {
        match self {
            Challenge::Dns01(dns) => Some(dns),
            _ => None,
        }
    }
}

/// State of the ACME challenge.
#[derive(Debug, Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum ChallengeStatus {
    /// This challenge has not been submitted.
    Pending,
    /// The client has indicated that this challenge is ready to be validated, but
    /// the server has not yet validated it.
    Processing,

    /// The server has validated this challenge.
    Valid,

    /// The server has validated this challenge, but the validation failed.
    Invalid,
}

/// The different kinds of ACME challenges supported by YACME
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ChallengeKind {
    /// The HTTP-01 challenge.
    #[serde(rename = "http-01")]
    Http01,

    /// The DNS-01 challenge.
    #[serde(rename = "dns-01")]
    Dns01,

    /// Another challenge not currently supported by YACME.
    #[serde(other)]
    Unknown,
}

impl From<&Challenge> for ChallengeKind {
    fn from(value: &Challenge) -> Self {
        match value {
            Challenge::Http01(_) => ChallengeKind::Http01,
            Challenge::Dns01(_) => ChallengeKind::Dns01,
            _ => ChallengeKind::Unknown,
        }
    }
}

/// The challenge authorization token, which combines the provided token
/// with the thumbprint of the account signing key.
#[derive(Debug, Clone, Serialize)]
pub struct KeyAuthorization(String);

impl KeyAuthorization {
    fn new<K>(token: &str, key: &K) -> KeyAuthorization
    where
        K: jaws::key::SerializePublicJWK,
    {
        let thumb: jaws::key::Thumbprint<Sha256> =
            jaws::key::Thumbprint::from_jwk(&JsonWebKey::build_public(key))
                .expect("invalid key for thumbprint");
        KeyAuthorization(format!("{token}.{thumb}"))
    }

    /// The base64-encoded SHA-256 digest of the authorization token.
    pub fn b64digest(&self) -> String {
        let digest = Sha256::digest(self.as_bytes());
        base64ct::Base64UrlUnpadded::encode_string(&digest)
    }
}

impl Deref for KeyAuthorization {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        self.0.deref()
    }
}

impl From<String> for KeyAuthorization {
    fn from(value: String) -> Self {
        KeyAuthorization(value)
    }
}

/// Deserialize a challenge token, which may only use the base64url alphabet.
///
/// Clients use the token in file names and URLs, so anything else is rejected
/// (RFC 8555 section 8.3).
fn deserialize_token<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let token = String::deserialize(deserializer)?;
    let is_base64url = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';

    if token.is_empty() || !token.bytes().all(is_base64url) {
        return Err(serde::de::Error::custom(format!(
            "challenge token is not base64url: {token:?}"
        )));
    }

    Ok(token)
}

/// A challenge that requires the client to serve a file at a specific URL.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Http01Challenge {
    #[serde(flatten)]
    info: ChallengeInfo,
    #[serde(deserialize_with = "deserialize_token")]
    token: String,
}

impl Http01Challenge {
    /// The token used for challenge validation.
    ///
    /// This token is used as the contents of the file, and the URL for the acme-challenge
    /// file.
    pub fn token(&self) -> &str {
        &self.token
    }

    /// The URL at which the ACME provider will look for the challenge file on
    /// `domain`.
    ///
    /// Serve the [key authorization](Http01Challenge::authorization) there.
    pub fn target_url(&self, domain: &str) -> Result<Url, <reqwest::Url as FromStr>::Err> {
        format!("http://{domain}/.well-known/acme-challenge/{}", self.token).parse()
    }

    /// The URL for this challenge object with the ACME provider.
    pub fn url(&self) -> Url {
        self.info.url.clone()
    }

    /// Get the key authorization, used to validate the challenge.
    pub fn authorization<K>(&self, account_key: &K) -> KeyAuthorization
    where
        K: jaws::key::SerializePublicJWK,
    {
        KeyAuthorization::new(&self.token, account_key)
    }

    fn info(&self) -> Option<&ChallengeInfo> {
        Some(&self.info)
    }

    /// Check if the challenge has been verified by the ACME provider.
    pub fn is_finished(&self) -> bool {
        matches!(
            self.info().map(|i| i.status),
            Some(ChallengeStatus::Valid) | Some(ChallengeStatus::Invalid)
        )
    }

    /// Is the challenge accepted as valid by the ACME provider?
    pub fn is_valid(&self) -> bool {
        matches!(self.info().map(|i| i.status), Some(ChallengeStatus::Valid))
    }

    /// When was the challenge validated?
    pub fn validated_at(&self) -> Option<DateTime<Utc>> {
        self.info().and_then(|i| i.validated)
    }

    /// If the challenge was found to be invalid, what error document was returned with it?
    pub fn error(&self) -> Option<&AcmeErrorDocument> {
        self.info().and_then(|i| i.error.as_ref())
    }
}

/// DNS-01 challenge.
///
/// This challenge requires the client to create a TXT record with a specific value.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Dns01Challenge {
    #[serde(flatten)]
    info: ChallengeInfo,
    #[serde(deserialize_with = "deserialize_token")]
    token: String,
}

impl Dns01Challenge {
    /// The token value used for challenge validation.
    pub fn token(&self) -> &str {
        &self.token
    }

    /// The name of the DNS TXT record that should be created.
    pub fn record(&self, domain: &str) -> String {
        format!("_acme-challenge.{domain}.")
    }

    /// The value of the DNS TXT record that should be created.
    pub fn digest<K>(&self, account_key: &K) -> String
    where
        K: jaws::key::SerializePublicJWK,
    {
        self.authorization(account_key).b64digest()
    }

    /// The key authorization object for this challenge.
    pub fn authorization<K>(&self, account_key: &K) -> KeyAuthorization
    where
        K: jaws::key::SerializePublicJWK,
    {
        KeyAuthorization::new(&self.token, account_key)
    }
}

/// An empty request to indicate that the challenge is ready to be validated.
#[derive(Debug, Default)]
pub struct ChallengeReadyRequest;

impl ser::Serialize for ChallengeReadyRequest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let map = serializer.serialize_map(Some(0))?;
        map.end()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn challenge(kind: &str, token: &str) -> Result<Challenge, serde_json::Error> {
        serde_json::from_value(json!({
            "type": kind,
            "url": "https://example.com/acme/challenge",
            "status": "pending",
            "token": token,
        }))
    }

    #[test]
    fn http01_target_url() {
        let challenge = challenge("http-01", "a-Z_9").unwrap();
        let url = challenge
            .http01()
            .unwrap()
            .target_url("example.org")
            .unwrap();

        assert_eq!(
            url.as_str(),
            "http://example.org/.well-known/acme-challenge/a-Z_9"
        );
    }

    #[test]
    fn token_must_be_base64url() {
        for kind in ["http-01", "dns-01"] {
            for token in ["", "../secret", "a/b", "a=", "a b"] {
                assert!(challenge(kind, token).is_err(), "{kind} {token:?}");
            }
        }
    }
}
