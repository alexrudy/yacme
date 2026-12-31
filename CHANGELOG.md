# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [8.0.0](https://github.com/alexrudy/yacme/compare/v7.0.1...v8.0.0) - 2026-12-31

### Other

- Return None for unsupported authorization challenges
- Upgrade reqwest to 0.13
- Remove reqwest from the public API
- Fix ACME problem document parsing and round-trip serialization
- Stop fetching orders as soon as the requested limit is reached

## [7.0.1](https://github.com/alexrudy/yacme/compare/v7.0.0...v7.0.1) - 2026-12-30

### Other

- Merge pull request #113 from Beehtrix/fix/yacme-invalid-headers
- Format malformed-header tests with rustfmt
- Return AcmeError for malformed response headers

## [7.0.0](https://github.com/alexrudy/yacme/compare/v6.0.0...v7.0.0) - 2026-12-26

This release fixes a number of places where YACME did not follow RFC 8555, and moves to jaws 3.0.

### Breaking changes

- Upgraded to jaws 3.0. Signing keys must satisfy the jaws 3 traits.
- `Provider::from_url` is now a constructor, short for `Provider::build().directory_url(url).build()`. It no longer takes `&self`, and returns `BuilderError`.
- `Http01Challenge::target_url` now takes the domain being authorized and returns a `Result`.
- `schema::account::UpdateAccount::contact` is now an `Option<Contacts>`. `None` leaves the contacts unchanged, and an empty list removes them.
- Removed `schema::orders::Orders::next`. The next page comes from the `Link` header, not the response body.
- `Identifier` is now `#[non_exhaustive]`.

### Changed behavior

- `bad_nonce_retries` now counts retries after the first attempt, so the default of 3 allows four attempts.
- `finalize_and_download` returns the order's error when issuance fails.
- `Account::orders` now reads every page of the order list, up to the limit if one is given. The limit is checked after each page, so more orders than that can be returned.
- Challenge tokens which are not base64url are rejected.

### Fixed

Accounts:

- External account binding is sent as a JWS object rather than a string.
- Account updates are signed with the account URL (`kid`).
- Account updates no longer fail when the response has no `Location` header.
- All contacts can now be removed from an account.

Orders and challenges:

- The requested validity period is sent as `notBefore` and `notAfter`, so servers now see it.
- `Challenge::finalize` no longer returns `Ok` for a failed challenge.
- Waiting for a certificate stops if the order is no longer processing.
- Order lists with more than one page are read in full.
- `Http01Challenge::target_url` no longer panics.

Clients and errors:

- Providers created with `from_url` or deserialized from storage can sign requests.
- Default clients send a `User-Agent`.
- An error response without a `Replay-Nonce` header reports the server's error, and invalid nonces are ignored.
- `bad_nonce_retries(0)` sends the request once instead of not at all.
- `AcmeClient::get` reports error statuses instead of trying to decode them.
- Unrecognized jaws signing errors are returned as `AcmeError::Signing`.

## [6.0.0](https://github.com/alexrudy/yacme/compare/v5.0.1...v6.0.0) - 2026-11-14

### Other

- Fixup `cargo doc`
- Upgrade jaws 1 -> 2
- CI robustness and pebble
- fmt & clippy
- Upgrade jaws and crypto

## [5.0.1](https://github.com/alexrudy/yacme/compare/v5.0.0...v5.0.1) - 2025-12-10

### Other

- Merge pull request #65 from alexrudy/chore/remove-release-ci-job
- remove release job from CI
- configure release-plz
- update dependabot config
