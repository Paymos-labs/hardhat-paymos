# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in `@paymos/hardhat`, email **security@paymos.io** with reproduction steps and affected version details. Please do not disclose vulnerabilities publicly before maintainers have had a chance to investigate and publish a fix.

## Security Design & Invariants

- **Zero runtime dependencies:** `@paymos/hardhat` relies solely on Node.js >= 22 built-in modules (`node:crypto`, `node:fs`, `node:path`, and global `fetch`) alongside `hardhat` as a peer dependency.
- **No secrets in config or CLI flags:** Never commit live API secrets (`sk_live_*`) or webhook signing secrets (`whsec_*`) to `hardhat.config.ts`, and never pass raw secrets on the command line. `paymos verify-webhook` reads signing secrets strictly from environment variables (`PAYMOS_WEBHOOK_SECRET` and optional `PAYMOS_WEBHOOK_PREVIOUS_SECRET`) and refuses raw secret values supplied to `--secret-env`.
- **Constant-time webhook verification:** `verifyWebhookSignature` evaluates every `(secret, v1)` pair with `crypto.timingSafeEqual` without early exit, enforces a strict single `X-Webhook-Signature` header (rejecting duplicates and non-canonical aliases), validates replay tolerance (`0..86400s`), and enforces a 1 MiB (`1_048_576`-byte) payload cap before buffering.
- **Strict request signing & unsigned time checks:** `signRequest` enforces exact lowercase key/secret pairing (`pk_live_*`/`rk_live_*` + `sk_live_*`, `pk_test_*`/`rk_test_*` + `sk_test_*`), enforces Payout key scope (`rk_*`) on `/v1/balances` and `/v1/withdrawals`, uses `""` for empty request bodies, and encodes query parameters per RFC 3986 before sorting. `fetchServerTime` calls unsigned `GET https://api.paymos.io/v1/time` with zero authentication headers, `redirect: "manual"` redirect refusal, timeout enforcement, and bounded response reading.
- **Fail-closed output redaction & RFC 9457 errors:** `redactSecrets` and `redactAndTruncate` run in linear `O(N)` time across raw, percent-encoded, and JSON Unicode escape variants without splitting `[REDACTED]` markers or UTF-16 surrogate pairs. API errors are modeled strictly as RFC 9457 `ProblemDetails` (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
