# Changelog

All notable changes to `@paymos/hardhat` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this package adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.2] - 2027-01-01

- fix(plugins): enable npm OIDC trusted publishing across 28 npm packages [release:patch]
- ci(plugins): add npm OIDC publish workflows for 28 live npm packages

## [1.0.1] - 2027-01-01

- fix(plugins): add missing CIs, restore 4 PyPI auto-triggers, harden 21 lockfile-less JS/TS workflows

## [1.0.0] - 2026-12-19

### Added

- Native Hardhat 3 `HardhatPlugin` (`@paymos/hardhat`) with zero runtime dependencies (Node.js >= 22 built-ins only) and lazy-loaded task actions.
- Four Hardhat 3 tasks under the `paymos` namespace:
  - `paymos verify-webhook`: offline constant-time `X-Webhook-Signature` HMAC-SHA256 verification using environment-sourced secrets (`PAYMOS_WEBHOOK_SECRET` and optional rotated `PAYMOS_WEBHOOK_PREVIOUS_SECRET`), replay tolerance `0..86400s`, and a 1 MiB body cap.
  - `paymos check-time`: unsigned `GET https://api.paymos.io/v1/time` server clock-skew check with redirect refusal, timeout enforcement, bounded streaming reads, and strict `server_time` bounds validation.
  - `paymos validate-checkout`: strict Hosted Checkout allowlist validation (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` only) plus optional amount, currency, and deposit-network checks.
  - `paymos evm-networks`: canonical Paymos EVM mainnet catalog (8 chains with EIP-155 chain IDs) alongside non-EVM mainnets, deposit-only network notes (`NEAR`, `SUI`), and strictly separated accepted assets (4 stablecoins at 2dp and gold-backed `XAUT` at 6dp).
- Programmatic ESM + TypeScript declaration exports (`.`, `./core`, `./webhooks`, `./evm`) covering canonical catalog metadata, Hosted Checkout validation, HMAC-SHA256 request signing with strict lowercase key/secret pairing and route scope checks, constant-time webhook verification, RFC 9457 `ProblemDetails`, and linear-time fail-closed secret redaction.
- Full 20/20 Paymos SDK conformance vector test coverage and real Hardhat 3 HRE end-to-end tests.
