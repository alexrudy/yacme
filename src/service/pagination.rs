//! Pagination of ACME list resources.

use reqwest::header::{HeaderMap, LINK};

use crate::protocol::Url;

/// The URL of the next page of a list, from its `Link` header (RFC 8288).
///
/// A relative URL is resolved against `base`.
pub(crate) fn next_page(base: &Url, headers: &HeaderMap) -> Option<Url> {
    let is_next = |params: &str| {
        params
            .split(';')
            .filter_map(|param| param.trim().trim_end_matches(',').split_once('='))
            .any(|(name, value)| {
                name.trim().eq_ignore_ascii_case("rel")
                    && value
                        .trim()
                        .trim_matches('"')
                        .split_ascii_whitespace()
                        .any(|rel| rel.eq_ignore_ascii_case("next"))
            })
    };

    headers
        .get_all(LINK)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split('<').skip(1))
        .filter_map(|link| link.split_once('>'))
        .find(|(_, params)| is_next(params))
        .and_then(|(target, _)| base.join(target).ok())
        .map(Url::from)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use super::*;
    use crate::test_server;

    fn next(links: &[&str]) -> Option<String> {
        let base = "https://example.com/acme/orders/1".parse().unwrap();
        let mut headers = HeaderMap::new();
        for link in links {
            headers.append(LINK, link.parse().unwrap());
        }
        next_page(&base, &headers).map(|url| url.as_str().to_owned())
    }

    #[test]
    fn next_page_from_link_header() {
        let expected = Some("https://example.com/acme/orders/1?cursor=2".to_owned());

        let response = crate::response!("order-list.http");
        let base = "https://example.com/acme/orders/1".parse().unwrap();
        let url = next_page(&base, response.headers()).unwrap();
        assert_eq!(
            url.as_str(),
            "https://example.com/acme/orders/rzGoeA?cursor=2"
        );

        assert_eq!(next(&[r#"<?cursor=2>; rel=next"#]), expected);
        assert_eq!(
            next(&[r#"<https://example.com/dir>;rel="index", <?cursor=2>;rel="last next""#]),
            expected
        );
        assert_eq!(next(&[r#"<https://example.com/dir>;rel="index""#]), None);
        assert_eq!(next(&[]), None);
    }

    // Return both the orders and the requests made to list and fetch them.
    async fn list_orders(limit: Option<usize>) -> (Vec<String>, Vec<String>) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let base = test_server::serve(move |base, request| {
            let url = |path: &str| format!("{base}{path}");
            if request.path.starts_with("/order") {
                seen.lock().unwrap().push(request.path.clone());
            }

            match request.path.as_str() {
                "/new-account" => (
                    vec![("Location", url("/account"))],
                    json!({"status": "valid", "orders": url("/orders")}).to_string(),
                ),
                // The last page links back to itself, which must not loop.
                "/orders" => (
                    vec![("Link", r#"</orders/2>;rel="next""#.to_owned())],
                    json!({"orders": [url("/order/1"), url("/order/2")]}).to_string(),
                ),
                "/orders/2" => (
                    vec![("Link", r#"</orders/2>;rel="next""#.to_owned())],
                    json!({"orders": [url("/order/3"), url("/order/4")]}).to_string(),
                ),
                _ => (
                    vec![],
                    json!({
                        "status": "pending",
                        "identifiers": [],
                        "authorizations": [],
                        "finalize": url("/finalize"),
                    })
                    .to_string(),
                ),
            }
        })
        .await;

        let provider = test_server::provider(&base).await;
        let account = provider
            .account(crate::key!("ec-p255"))
            .create()
            .await
            .unwrap();
        let orders = account.orders(limit).await.unwrap();
        let urls = orders
            .iter()
            .map(|order| order.url().path().to_owned())
            .collect();
        (urls, requests.lock().unwrap().clone())
    }

    #[tokio::test]
    async fn orders_follows_next_links() {
        let (urls, _) = list_orders(None).await;
        assert_eq!(urls, ["/order/1", "/order/2", "/order/3", "/order/4"]);
    }

    #[tokio::test]
    async fn orders_stops_requesting_at_the_limit() {
        let (urls, requests) = list_orders(Some(1)).await;
        assert_eq!(urls, ["/order/1"]);
        assert_eq!(requests, ["/orders", "/order/1"]);

        let (urls, requests) = list_orders(Some(2)).await;
        assert_eq!(urls, ["/order/1", "/order/2"]);
        assert_eq!(requests, ["/orders", "/order/1", "/order/2"]);

        let (urls, requests) = list_orders(Some(3)).await;
        assert_eq!(urls, ["/order/1", "/order/2", "/order/3"]);
        assert_eq!(
            requests,
            ["/orders", "/order/1", "/order/2", "/orders/2", "/order/3"]
        );
    }

    #[tokio::test]
    async fn zero_limit_skips_the_order_list() {
        let (urls, requests) = list_orders(Some(0)).await;
        assert!(urls.is_empty());
        assert!(requests.is_empty());
    }
}
