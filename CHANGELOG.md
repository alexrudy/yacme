# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [7.0.0](https://github.com/alexrudy/yacme/compare/v6.0.0...v7.0.0) - 2026-12-26

### Other

- Merge pull request #112 from alexrudy/dep/jaws-3
- Merge pull request #110 from alexrudy/fix/clear-account-contacts
- Upgrade jaws to 3.0.0
- Mark Identifier as non-exhaustive
- Allow all account contacts to be removed
- Merge pull request #105 from alexrudy/fix/order-polling-errors
- Merge pull request #104 from alexrudy/fix/account-update-location
- Merge pull request #106 from alexrudy/fix/order-list-pagination
- Merge pull request #107 from alexrudy/fix/missing-replay-nonce
- Merge pull request #108 from alexrudy/fix/bad-nonce-retry-count
- Check the HTTP status of unsigned GET requests
- Count bad nonce retries after the first attempt
- Keep the server's error when a response has no nonce
- Follow Link headers when listing orders
- Report why an order failed and stop polling it
- Don't require a Location header on account updates
- Merge pull request #98 from alexrudy/fix/challenge-finalize-stale-status
- Merge pull request #99 from alexrudy/fix/new-order-field-names
- Merge pull request #100 from alexrudy/fix/external-account-binding-object
- Merge pull request #101 from alexrudy/fix/account-update-kid
- Merge pull request #102 from alexrudy/fix/http01-target-url
- Make default and deserialized clients usable
- Fix Http01Challenge::target_url and validate tokens
- Sign account updates with the account URL
- Send externalAccountBinding as a JWS object
- Fix field names in newOrder requests
- Fix Challenge::finalize reading stale challenge status
- Upgrade jaws to the 3.0.0-rc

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
