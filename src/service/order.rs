//! # Certificate Orders
//!
//! Each order is for a single certificate chain, but that certificate chain
//! may cover multiple DNS identities.

use std::collections::HashSet;

use crate::protocol::{AcmeError, Request, Response, Url};
use crate::schema;
use crate::schema::{
    Identifier,
    authorizations::Authorization as AuthorizationSchema,
    orders::{CertificateChain, FinalizeOrder, NewOrderRequest},
    orders::{Order as OrderSchema, OrderStatus},
};
use chrono::{DateTime, Utc};
use jaws::crypto::signature::Keypair;
use x509_cert::spki::DynSignatureAlgorithmIdentifier;

use super::{
    account::Account, authorization::Authorization, client::Client, pagination::next_page,
};

const CONTENT_PEM_CHAIN: &str = "application/pem-certificate-chain";

/// Order for a certificate for a set of identifiers.
#[derive(Debug)]
pub struct Order<'a, K> {
    account: &'a Account<K>,
    data: schema::Order,
    url: Url,
}

impl<'a, K> Order<'a, K> {
    pub(crate) fn new(account: &'a Account<K>, data: schema::Order, url: Url) -> Self {
        Self { account, data, url }
    }

    #[inline]
    pub(crate) fn client(&self) -> &Client {
        self.account.client()
    }

    #[inline]
    pub(crate) fn account(&self) -> &Account<K> {
        self.account
    }

    /// The get URL for this order, for fetching and uniquely identifying
    /// this order.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// The order data, as defined by [`crate::schema::orders::Order`].
    ///
    /// This is useful for accessing the underlying order fields.
    pub fn data(&self) -> &schema::Order {
        &self.data
    }

    /// Get the status of this order.
    ///
    /// This does not refresh the underlying order data. To wait for a particular
    /// status, use [`Order::refresh`] along with this method.
    pub fn status(&self) -> OrderStatus {
        *self.data.status()
    }

    /// Refresh the order information from the ACME provider.
    pub async fn refresh(&mut self) -> Result<(), AcmeError>
    where
        K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        let response: Response<schema::Order> = self
            .client()
            .execute(Request::get(
                self.url().clone(),
                self.account().request_key(),
            ))
            .await?;

        self.data = response.into_inner();
        Ok(())
    }

    /// Fetch the authorizations for this order.
    pub async fn authorizations(&self) -> Result<Vec<Authorization<'_, K>>, AcmeError>
    where
        K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        let client = self.client();
        let mut authorizations = Vec::new();
        for auth_url in self.data.authorizations() {
            let authz: Response<AuthorizationSchema> = client
                .execute(Request::get(auth_url.clone(), self.account().request_key()))
                .await?;

            authorizations.push(Authorization::new(
                self,
                authz.into_inner(),
                auth_url.clone(),
            ));
        }

        Ok(authorizations)
    }

    /// Fetch a single authorization by identifier, refreshing that authorization on the way.
    pub async fn authorization(
        &self,
        id: &Identifier,
    ) -> Result<Option<Authorization<'_, K>>, AcmeError>
    where
        K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        Ok(self
            .authorizations()
            .await?
            .into_iter()
            .find(|authn| &authn.data().identifier == id))
    }

    /// Submit a certificate signing request for this order.
    ///
    /// This does not download the certificate itself, see [`Order::download`] for that, or use the
    /// combined [`Order::finalize_and_download`] method to submit the certificate signing request,
    /// and asynchronously wait for the certificate to be ready for download.
    pub async fn finalize<K2, S>(&mut self, key: &K2) -> Result<(), AcmeError>
    where
        K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
        K2: jaws::crypto::signature::Signer<S> + Keypair + DynSignatureAlgorithmIdentifier,
        K2::VerifyingKey:
            x509_cert::spki::EncodePublicKey + crate::cert::DynSubjectPublicKeyInfoOwned,
        S: x509_cert::spki::SignatureBitStringEncoding,
    {
        tracing::trace!("Creating CSR for finalization request");

        let body = FinalizeOrder::new(&self.data, key);
        let request = Request::post(
            body,
            self.data.finalize().clone(),
            self.account().request_key(),
        );
        tracing::trace!("Sending order finalize request");
        let info: Response<crate::schema::Order> = self.client().execute(request).await?;
        self.data = info.into_inner();

        Ok(())
    }

    /// Wait for a finalized order to become valid.
    async fn poll_for_order_ready(&mut self) -> Result<(), AcmeError>
    where
        K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        loop {
            tracing::trace!("Fetching order info to check status");
            let info: Response<OrderSchema> = self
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
            match self.status() {
                OrderStatus::Valid => return Ok(()),
                OrderStatus::Invalid => {
                    return Err(match self.data.error() {
                        Some(error) => AcmeError::from(error.clone()),
                        None => AcmeError::NotReady("certificate"),
                    });
                }
                OrderStatus::Ready | OrderStatus::Pending => {
                    return Err(AcmeError::NotReady("Order is not finalized"));
                }
                OrderStatus::Processing => {
                    tracing::trace!(delay=?delay, "Order is not finished");
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }

    /// Download the certificate for this order.
    ///
    /// In order for the certificate to be ready, you must have submitted a certificate signing request
    /// (see [`Order::finalize`]), and the order must have finished processing, which
    pub async fn download(&self) -> Result<CertificateChain, AcmeError>
    where
        K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        let order_info = &self.data;
        let Some(url) = order_info.certificate() else {
            return Err(AcmeError::NotReady("certificate"));
        };

        let mut request = Request::get(url.clone(), self.account().request_key());

        request
            .headers_mut()
            .insert(reqwest::header::ACCEPT, CONTENT_PEM_CHAIN.parse().unwrap());
        let certificate: Response<CertificateChain> = self.client().execute(request).await?;

        Ok(certificate.into_inner())
    }

    /// Finalize the order, and download the certificate.
    ///
    /// This submits the certificate signing request, and then waits for the ACME
    /// provider to indicate that the certifiacte is done processing before returning
    /// the certificate chain.
    ///
    /// If the order becomes invalid, the error reported by the provider is
    /// returned.
    pub async fn finalize_and_download<K2, S>(
        &mut self,
        key: &K2,
    ) -> Result<CertificateChain, AcmeError>
    where
        K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
        K2: jaws::crypto::signature::Signer<S> + Keypair + DynSignatureAlgorithmIdentifier,
        K2::VerifyingKey:
            x509_cert::spki::EncodePublicKey + crate::cert::DynSubjectPublicKeyInfoOwned,
        S: x509_cert::spki::SignatureBitStringEncoding,
    {
        self.finalize(key).await?;
        self.poll_for_order_ready().await?;
        self.download().await
    }
}

/// Builder to create a new Certificate order.
///
/// To create an [`OrderBuilder`], use [`Account::order`].
#[derive(Debug)]
pub struct OrderBuilder<'a, K> {
    account: &'a Account<K>,
    identifiers: Vec<Identifier>,
    #[cfg(feature = "acme-profiles")]
    profile: Option<String>,
    not_before: Option<DateTime<Utc>>,
    not_after: Option<DateTime<Utc>>,
}

impl<'a, K> OrderBuilder<'a, K> {
    pub(crate) fn new(account: &'a Account<K>) -> Self {
        Self {
            account,
            identifiers: Vec::new(),
            #[cfg(feature = "acme-profiles")]
            profile: None,
            not_before: None,
            not_after: None,
        }
    }

    /// Add an identifier to to this order.
    ///
    /// Currently, YACME only supports DNS identifiers.
    pub fn push(mut self, identifier: Identifier) -> Self {
        self.identifiers.push(identifier);
        self
    }

    /// Add a DNS identifier to this order.
    ///
    /// Currently, YACME only supports DNS identifiers.
    pub fn dns<S: Into<String>>(mut self, identifier: S) -> Self {
        self.identifiers.push(Identifier::dns(identifier.into()));
        self
    }

    #[cfg(feature = "acme-profiles")]
    /// Set the certificate profile to request
    ///
    /// Certificate profiles can be found in the provider directory
    pub fn profile<S: Into<String>>(mut self, profile: S) -> Self {
        self.profile = Some(profile.into());
        self
    }

    /// Set the start time for the certificate.
    ///
    /// This certificate will be considered invalid before this timestamp.
    pub fn start(mut self, when: DateTime<Utc>) -> Self {
        self.not_before = Some(when);
        self
    }

    /// Set the end time for this certificate.
    ///
    /// This certificate will be considered invalid after this timestamp.
    pub fn end(mut self, when: DateTime<Utc>) -> Self {
        self.not_after = Some(when);
        self
    }

    /// Send the request to create an order, returning an [`Order`].
    pub async fn create(self) -> Result<Order<'a, K>, AcmeError>
    where
        K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        let account = self.account;
        let payload = NewOrderRequest {
            identifiers: self.identifiers,
            #[cfg(feature = "acme-profiles")]
            profile: self.profile,
            not_before: self.not_before,
            not_after: self.not_after,
        };

        let order: Response<crate::schema::Order> = account
            .client()
            .execute(Request::post(
                payload,
                account.directory().new_order.clone(),
                account.request_key(),
            ))
            .await?;

        let order_url = order
            .location()?
            .ok_or(AcmeError::MissingData("order location URL"))?;
        let order = Order::new(account, order.into_inner(), order_url);

        Ok(order)
    }

    /// Get an existing order by URL
    pub async fn get(self, url: Url) -> Result<Order<'a, K>, AcmeError>
    where
        K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
    {
        let order: Response<crate::schema::Order> = self
            .account
            .client()
            .execute(Request::get(url.clone(), self.account.request_key()))
            .await?;
        let order = Order::new(self.account, order.into_inner(), url);
        Ok(order)
    }
}
pub(crate) async fn list<K>(
    account: &Account<K>,
    limit: Option<usize>,
) -> Result<Vec<Order<'_, K>>, AcmeError>
where
    K: jaws::algorithms::TokenSigner<jaws::SignatureBytes>,
{
    if limit == Some(0) {
        return Ok(Vec::new());
    }

    let client = account.client();
    let mut request = Request::get(
        account
            .data()
            .orders
            .as_ref()
            .ok_or_else(|| AcmeError::MissingData("orders url"))?
            .clone(),
        account.request_key(),
    );
    let mut orders = Vec::new();
    let mut page = 0;
    let mut seen = HashSet::new();
    loop {
        tracing::debug!("Fetching orders, page {page}");
        let response: Response<schema::orders::Orders> = client.execute(request.clone()).await?;
        let next = next_page(response.url(), response.headers());
        let orders_page = response.into_inner();

        for order_url in orders_page.orders {
            let response: Response<OrderSchema> = client
                .execute(Request::get(order_url.clone(), account.request_key()))
                .await?;
            let order = Order::new(account, response.into_inner(), order_url);
            orders.push(order);

            if limit == Some(orders.len()) {
                return Ok(orders);
            }
        }

        // Stop if the provider links back to a page we have already read.
        match next.filter(|url| seen.insert(url.clone())) {
            Some(next_url) => {
                request = request.with_url(next_url);
            }
            None => return Ok(orders),
        }
        page += 1;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use jaws::crypto::p256::elliptic_curve::Generate;
    use jaws::crypto::{ecdsa, p256};
    use serde_json::json;

    use super::*;
    use crate::test_server;

    /// Finalize an order which is `processing`, and then has the status
    /// `outcome`.
    async fn finalize_and_download(outcome: &'static str) -> AcmeError {
        let fetches = AtomicUsize::new(0);
        let base = test_server::serve(move |base, request| {
            let order = |status: &str| {
                json!({
                    "status": status,
                    "identifiers": [{"type": "dns", "value": "example.com"}],
                    "authorizations": [],
                    "finalize": format!("{base}/finalize"),
                    "error": (status == "invalid").then(|| json!({
                        "type": "urn:ietf:params:acme:error:caa",
                        "detail": "CAA forbids issuance",
                    })),
                })
                .to_string()
            };
            let location = |path: &str| ("Location", format!("{base}{path}"));
            let mut headers = vec![("Retry-After", "0".to_owned())];

            let body = match request.path.as_str() {
                "/new-account" => {
                    headers.push(location("/account"));
                    json!({"status": "valid"}).to_string()
                }
                "/new-order" => {
                    headers.push(location("/order"));
                    order("ready")
                }
                "/finalize" => order("processing"),
                "/order" if fetches.fetch_add(1, Ordering::SeqCst) == 0 => order("processing"),
                "/order" => order(outcome),
                _ => String::new(),
            };
            (headers, body)
        })
        .await;

        let provider = test_server::provider(&base).await;
        let account = provider
            .account(crate::key!("ec-p255"))
            .create()
            .await
            .unwrap();
        let mut order = account.order().dns("example.com").create().await.unwrap();
        let key = ecdsa::SigningKey::<p256::NistP256>::generate();

        let download =
            order.finalize_and_download::<_, ecdsa::der::Signature<p256::NistP256>>(&key);
        tokio::time::timeout(std::time::Duration::from_secs(5), download)
            .await
            .expect("polling should stop")
            .err()
            .expect("order should fail")
    }

    #[tokio::test]
    async fn invalid_order_returns_its_error() {
        let error = finalize_and_download("invalid").await;
        assert!(
            matches!(&error, AcmeError::Acme(doc) if doc.message() == "CAA forbids issuance"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn polling_stops_if_order_is_no_longer_processing() {
        for outcome in ["ready", "pending"] {
            let error = finalize_and_download(outcome).await;
            assert!(matches!(error, AcmeError::NotReady(_)), "{error}");
        }
    }
}
