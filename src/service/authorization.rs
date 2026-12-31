//! # Authorization of identifiers, and the associated challenges
//!
//! Authorizations prove that the ACME account controls the identifier (e.g. domain name) in
//! question, usually by asking the account to change some externally visible value.

use crate::protocol::{AcmeError, Request, Response, Url};
use crate::schema;
use crate::schema::challenges::ChallengeStatus;
use crate::schema::{
    Identifier,
    authorizations::Authorization as AuthorizationSchema,
    challenges::{
        Challenge as ChallengeSchema, ChallengeKind, ChallengeReadyRequest, Dns01Challenge,
        Http01Challenge,
    },
};

use super::{account::Account, client::Client, order::Order};

/// An Authorization is a proof that the account controls the identifier
///
/// Authorizations are attached to [`Order`]s, and contain a list of challenges that the account
/// must complete in order to prove control of the identifier.
#[derive(Debug)]
pub struct Authorization<'o, K> {
    order: &'o Order<'o, K>,
    data: schema::authorizations::Authorization,
    url: Url,
}

impl<'o, K> Authorization<'o, K> {
    pub(crate) fn new(
        order: &'o Order<'o, K>,
        data: schema::authorizations::Authorization,
        url: Url,
    ) -> Self {
        Self { order, data, url }
    }

    #[inline]
    pub(crate) fn client(&self) -> &Client {
        self.order.client()
    }

    #[inline]
    pub(crate) fn account(&self) -> &Account<K> {
        self.order.account()
    }

    /// The underlying data returned from the ACME provider.
    ///
    /// See [`crate::schema::authorizations::Authorization`] for details.
    pub fn data(&self) -> &schema::authorizations::Authorization {
        &self.data
    }

    /// Identifying URL for this authorization
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// The identifier for this authorization.
    pub fn identifier(&self) -> &Identifier {
        &self.data.identifier
    }

    /// Get a challenge by challenge kind.
    ///
    /// Challenge kinds are supplied as a string, and are defined in the ACME spec.
    /// This method supports `http-01` and `dns-01` challenges.
    /// Returns `None` for unsupported or unavailable challenge kinds.
    pub fn challenge<'c: 'o>(&'c self, kind: &ChallengeKind) -> Option<Challenge<'o, 'c, K>> {
        for chall in &self.data().challenges {
            if chall.kind() == *kind {
                let url = chall.url()?;
                return Some(Challenge::new(self, chall.clone(), url));
            }
        }
        None
    }

    /// Refresh the authorization data from the ACME provider.
    pub async fn refresh(&mut self) -> Result<(), AcmeError>
    where
        K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        let response: Response<schema::authorizations::Authorization> = self
            .client()
            .execute(Request::get(
                self.url().clone(),
                self.account().request_key(),
            ))
            .await?;

        self.data = response.into_inner();
        Ok(())
    }

    /// Wait for this authorization to get finalized (i.e. all challenges have responses)
    #[tracing::instrument(skip(self), level = "debug", fields(identifier = %self.data().identifier))]
    pub async fn finalize(&mut self) -> Result<(), AcmeError>
    where
        K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        tracing::debug!("Polling authorization resource to check for status updates");

        loop {
            tracing::trace!("Fetching authorization to check status");
            let info: Response<AuthorizationSchema> = self
                .client()
                .execute(Request::get(
                    self.url().clone(),
                    self.account().request_key(),
                ))
                .await?;

            let delay = info
                .retry_after()
                .unwrap_or_else(|| std::time::Duration::from_secs(1));

            self.data = info.into_inner();
            if self.data().status.is_finished() {
                tracing::debug!(status=?self.data().status, "Authorization is finished");
                break;
            }

            tracing::trace!(status=?self.data().status, delay=?delay, "Authorization is not finished");
            tokio::time::sleep(delay).await;
        }

        if !self.data().status.is_valid() {
            if let Some(error) = self
                .data()
                .challenges
                .iter()
                .filter_map(|c| c.error())
                .next()
            {
                tracing::error!("Authorization failed with challenge error: {:?}", error);
                return Err(AcmeError::from(error.clone()));
            };

            // Fallback used if we can't find a specific error message to respond with.
            return Err(AcmeError::AuthorizationError(format!(
                "{:?}",
                self.data().status
            )));
        }

        Ok(())
    }
}

/// ACME Challenge
///
/// A challenge is one way to prove to the ACME service provider that
/// this account controls the identifier (e.g. domain name) in question.
#[derive(Debug)]
pub struct Challenge<'a, 'c, K> {
    auth: &'c Authorization<'a, K>,
    data: schema::challenges::Challenge,
    url: Url,
}

impl<'a, 'c: 'a, K> Challenge<'a, 'c, K> {
    pub(crate) fn new(
        auth: &'a Authorization<'a, K>,
        data: schema::challenges::Challenge,
        url: Url,
    ) -> Self {
        Self { auth, data, url }
    }

    #[inline]
    pub(crate) fn client(&self) -> &Client {
        self.auth.client()
    }

    #[inline]
    pub(crate) fn account(&self) -> &Account<K> {
        self.auth.account()
    }

    /// Return the inner schema object.
    pub fn data(&self) -> &schema::challenges::Challenge {
        &self.data
    }

    /// The inner HTTP-01 challenge, if this is a HTTP-01 challenge.
    pub fn http01(&self) -> Option<Http01Challenge> {
        self.data().http01().cloned()
    }

    /// The inner DNS-01 challenge, if this is a DNS-01 challenge.
    pub fn dns01(&self) -> Option<Dns01Challenge> {
        self.data().dns01().cloned()
    }

    /// Identifying URL for this authorization
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Notify the server that the challenge is ready.
    pub async fn ready(&mut self) -> Result<(), AcmeError>
    where
        K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        let name = self.data().name().unwrap_or("<unknown>");
        tracing::trace!("POST to notify that challenge {} is ready", name);

        let request = Request::post(
            ChallengeReadyRequest,
            self.url().clone(),
            self.account().request_key(),
        );

        let response = self
            .client()
            .execute::<_, _, ChallengeSchema>(request)
            .await?;
        self.data = response.into_inner();
        tracing::debug!("Notified that challenge {} is ready", name);

        Ok(())
    }

    /// Wait for this specific challenge to get finalized.
    ///
    /// Returns once the challenge or its authorization is valid. It is an error
    /// for the challenge to be invalid, or for the authorization to finish in
    /// any other state.
    pub async fn finalize(&mut self) -> Result<(), AcmeError>
    where
        K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        tracing::debug!("Polling authorization resource to check for status updates");

        let name = self
            .data()
            .name()
            .ok_or_else(|| AcmeError::UnknownChallenge("Unknown".into()))?;

        loop {
            tracing::trace!("Fetching authorization to check status");
            let info: Response<AuthorizationSchema> = self
                .client()
                .execute(Request::get(
                    self.auth.url().clone(),
                    self.account().request_key(),
                ))
                .await?;

            let delay = info
                .retry_after()
                .unwrap_or_else(|| std::time::Duration::from_secs(1));

            let auth = info.into_inner();
            self.data = auth
                .challenges
                .into_iter()
                .find(|chall| chall.url().as_ref() == Some(&self.url))
                .ok_or_else(|| AcmeError::MissingData("challenge"))?;

            tracing::trace!("Checking challenge {name}");
            match self.data.status() {
                Some(ChallengeStatus::Invalid) => {
                    tracing::warn!("Challenge {name} is invalid");
                    return Err(match self.data.error() {
                        Some(error) => AcmeError::from(error.clone()),
                        None => AcmeError::NotReady("challenge"),
                    });
                }
                Some(ChallengeStatus::Valid) => {
                    tracing::debug!("Completed challenge {name}");
                    return Ok(());
                }
                _ => {}
            }

            if auth.status.is_valid() {
                tracing::warn!(
                    "Authorization is valid, but challenge {name} is not. Not waiting any longer"
                );
                return Ok(());
            }
            if auth.status.is_finished() {
                return Err(AcmeError::AuthorizationError(format!("{:?}", auth.status)));
            }

            tracing::trace!(auth_status=?auth.status, challenge_status=?self.data.status(), delay=?delay, "Authorization is not finished");
            tokio::time::sleep(delay).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::test_server;

    #[tokio::test]
    async fn challenge_lookup_ignores_unsupported_challenge_types() {
        let base = test_server::serve(|base, request| {
            let location = |path: &str| vec![("Location", format!("{base}{path}"))];
            match request.path.as_str() {
                "/new-account" => (location("/account"), json!({"status": "valid"}).to_string()),
                "/new-order" => (
                    location("/order"),
                    json!({
                        "status": "pending",
                        "identifiers": [{"type": "dns", "value": "example.com"}],
                        "authorizations": [format!("{base}/authz")],
                        "finalize": format!("{base}/finalize"),
                    }).to_string(),
                ),
                "/authz" => (
                    vec![],
                    json!({
                        "identifier": {"type": "dns", "value": "example.com"},
                        "status": "pending",
                        "challenges": [
                            {"type": "tls-alpn-01", "url": format!("{base}/tls"), "status": "pending", "token": "tls-token"},
                            {"type": "http-01", "url": format!("{base}/http"), "status": "pending", "token": "http-token"},
                            {"type": "dns-01", "url": format!("{base}/dns"), "status": "pending", "token": "dns-token"},
                        ],
                    }).to_string(),
                ),
                _ => (vec![], String::new()),
            }
        }).await;

        let provider = test_server::provider(&base).await;
        let account = provider
            .account(crate::key!("ec-p255"))
            .create()
            .await
            .unwrap();
        let order = account.order().dns("example.com").create().await.unwrap();
        let authorizations = order.authorizations().await.unwrap();
        let authorization = &authorizations[0];
        assert_eq!(
            authorization.data().challenges[0].kind(),
            ChallengeKind::Unknown
        );
        assert!(authorization.challenge(&ChallengeKind::Unknown).is_none());
        let http = authorization.challenge(&ChallengeKind::Http01).unwrap();
        assert_eq!(http.url().as_str(), format!("{base}/http"));
        assert_eq!(http.http01().unwrap().token(), "http-token");
        let dns = authorization.challenge(&ChallengeKind::Dns01).unwrap();
        assert_eq!(dns.url().as_str(), format!("{base}/dns"));
        assert_eq!(dns.dns01().unwrap().token(), "dns-token");
    }

    /// Run [`Challenge::finalize`] for a challenge which is pending when first
    /// read, and has the given statuses when polled.
    async fn finalize(
        challenge: &'static str,
        authorization: &'static str,
    ) -> Result<(), AcmeError> {
        let fetches = std::sync::atomic::AtomicUsize::new(0);
        let base = test_server::serve(move |base, request| {
            let location = |path: &str| vec![("Location", format!("{base}{path}"))];
            let order = json!({
                "status": "pending",
                "identifiers": [{"type": "dns", "value": "example.com"}],
                "authorizations": [format!("{base}/authz")],
                "finalize": format!("{base}/finalize"),
            });

            match request.path.as_str() {
                "/new-account" => (location("/account"), json!({"status": "valid"}).to_string()),
                "/new-order" => (location("/order"), order.to_string()),
                "/authz" => {
                    let first = fetches.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
                    let (challenge, authorization) = if first {
                        ("pending", "pending")
                    } else {
                        (challenge, authorization)
                    };
                    let body = json!({
                        "identifier": {"type": "dns", "value": "example.com"},
                        "status": authorization,
                        "challenges": [{
                            "type": "http-01",
                            "url": format!("{base}/challenge"),
                            "status": challenge,
                            "token": "token",
                        }],
                    });
                    (vec![], body.to_string())
                }
                _ => (vec![], String::new()),
            }
        })
        .await;

        let provider = test_server::provider(&base).await;
        let account = provider.account(crate::key!("ec-p255")).create().await?;
        let order = account.order().dns("example.com").create().await?;
        let authorizations = order.authorizations().await?;
        let mut challenge = authorizations[0].challenge(&ChallengeKind::Http01).unwrap();

        challenge.finalize().await
    }

    #[tokio::test]
    async fn finalize_succeeds_for_valid_challenge() {
        finalize("valid", "pending").await.unwrap();
    }

    #[tokio::test]
    async fn finalize_fails_for_invalid_challenge() {
        let error = finalize("invalid", "invalid").await.unwrap_err();
        assert!(matches!(error, AcmeError::NotReady("challenge")), "{error}");
    }

    #[tokio::test]
    async fn finalize_fails_for_invalid_authorization() {
        let error = finalize("pending", "invalid").await.unwrap_err();
        assert!(matches!(error, AcmeError::AuthorizationError(_)), "{error}");
    }
}
