# @paymos/hardhat

Zero-runtime-dependency **Hardhat 3** plugin and TypeScript utility toolkit for [Paymos](https://paymos.io) custodial crypto payment integrations.

- **Native Hardhat 3 `HardhatPlugin`** with lazy-loaded task actions under the `paymos` task namespace.
- **Zero runtime dependencies** (Node.js >= 22 built-ins only: `node:crypto`, `node:fs`, `node:path`, and global `fetch`).
- **Offline constant-time webhook verification** (`X-Webhook-Signature`), **unsigned server clock-skew checks** (`GET https://api.paymos.io/v1/time`), **strict Hosted Checkout URL validation**, and **canonical EVM / non-EVM mainnet metadata**.

## About Paymos

[Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset kept separately in the Paymos ledger:

- **5 accepted crypto assets:** **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimal places) and **gold-backed `XAUT`** (6 invoice decimal places).
- **13 mainnet invoice deposit networks** (8 EVM chains + 5 non-EVM chains) and **11 Payment Channel & withdrawal networks** (`NEAR` and `SUI` are invoice deposit-only).
- **45 ISO 4217 fiat pricing currencies** (4 zero-decimal, 2 three-decimal, 39 two-decimal).
- **Single shared API host:** `https://api.paymos.io` for both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`).
- **Pricing:** 1.0% standard incoming processing fee per settled transfer (floored/rounded down; configurable 0–100% payer pass-through; reduced down to 0.3% on request for high-volume merchants). Paymos adds no withdrawal commission (disclosed subsidised network fee only).
- **Onboarding:** Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.

See the official docs: [Overview](https://paymos.io/docs/overview), [Server SDKs](https://paymos.io/docs/server-sdks), [Webhooks](https://paymos.io/docs/webhooks), [Webhook Verification](https://paymos.io/docs/webhooks/verify), [Supported Currencies](https://paymos.io/docs/supported-currencies), [Testing](https://paymos.io/docs/testing), [Error Codes](https://paymos.io/docs/errors/codes), and [Pricing](https://paymos.io/pricing).

## Installation

```bash
npm install --save-dev @paymos/hardhat hardhat@^3.0.0
```

Register the plugin in `hardhat.config.ts`:

```ts
import { defineConfig } from "hardhat/config";
import paymosPlugin from "@paymos/hardhat";

export default defineConfig({
  plugins: [paymosPlugin],
});
```

> **Security:** Never store live Paymos secrets (`sk_live_*` or `whsec_*`) inside `hardhat.config.ts`, and never pass raw secrets as CLI flags. Provide secrets strictly through environment variables (`PAYMOS_WEBHOOK_SECRET`, optional `PAYMOS_WEBHOOK_PREVIOUS_SECRET`).

## Hardhat 3 Tasks

### 1. `paymos verify-webhook`

Verifies a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}`) strictly offline using constant-time `crypto.timingSafeEqual` across primary and optional rotated secrets, enforcing a 1 MiB payload cap and replay tolerance (`0..86400s`, default `300s`):

```bash
export PAYMOS_WEBHOOK_SECRET="whsec_your_primary_secret"
# Optional during secret rotation:
export PAYMOS_WEBHOOK_PREVIOUS_SECRET="whsec_your_previous_secret"

npx hardhat paymos verify-webhook \
  --payload ./webhook-body.json \
  --signature "t=1700000000,v1=<64-lower-hex>" \
  --tolerance 300
```

Options: `--payload <file>`, `--signature <header>`, `--tolerance <seconds>` (default `300`), `--now <unix-seconds>` (optional test override), `--secret-env <ENV_NAME>` (default `PAYMOS_WEBHOOK_SECRET`), `--previous-secret-env <ENV_NAME>` (default `PAYMOS_WEBHOOK_PREVIOUS_SECRET`), `--json`, `--quiet`.

### 2. `paymos check-time`

Calls unsigned `GET https://api.paymos.io/v1/time` (sending zero `Authorization` or `X-Request-Timestamp` headers), refuses 3xx redirects, validates `{"server_time": <int64>}` bounds, and reports local clock skew in seconds:

```bash
npx hardhat paymos check-time --max-skew 30 --strict
```

Options: `--timeout <ms>` (default `10000`), `--max-skew <seconds>` (default `30`), `--strict`, `--json`, `--quiet`.

### 3. `paymos validate-checkout`

Strictly validates a Paymos Hosted Checkout URL (`https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}` only) and optional amount, currency, and deposit-network parameters:

```bash
npx hardhat paymos validate-checkout \
  --url "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX" \
  --amount "49.50" \
  --currency "USDC" \
  --paymos-network "BASE"
```

Options: `--url <checkout-url>`, `--amount <decimal>`, `--currency <code-or-asset>`, `--paymos-network <network-code>`, `--json`, `--quiet`.

### 4. `paymos evm-networks`

Lists Paymos's 8 EVM mainnet networks (with EIP-155 chain IDs) alongside the 5 non-EVM mainnet networks, deposit-only network boundaries (`NEAR`, `SUI`), and strictly separated accepted assets (4 stablecoins at 2dp and gold-backed `XAUT` at 6dp):

```bash
npx hardhat paymos evm-networks
npx hardhat paymos evm-networks --evm-only --json
npx hardhat paymos evm-networks --chain-id 9745
```

| Code | Network | Family | EIP-155 Chain ID | Deposits / Channels / Withdrawals |
| --- | --- | --- | --- | --- |
| `ERC20` | Ethereum | EVM | `1` | Deposits, Payment Channels, Withdrawals |
| `BEP20` | BNB Smart Chain | EVM | `56` | Deposits, Payment Channels, Withdrawals |
| `POLYGON` | Polygon | EVM | `137` | Deposits, Payment Channels, Withdrawals |
| `ARBITRUM` | Arbitrum | EVM | `42161` | Deposits, Payment Channels, Withdrawals |
| `OPTIMISM` | Optimism | EVM | `10` | Deposits, Payment Channels, Withdrawals |
| `BASE` | Base | EVM | `8453` | Deposits, Payment Channels, Withdrawals |
| `AVAX` | Avalanche | EVM | `43114` | Deposits, Payment Channels, Withdrawals |
| `PLASMA` | Plasma | EVM | `9745` | Deposits, Payment Channels, Withdrawals |
| `TRC20` | Tron | Non-EVM | — | Deposits, Payment Channels, Withdrawals |
| `TON` | TON | Non-EVM | — | Deposits, Payment Channels, Withdrawals |
| `SOL` | Solana | Non-EVM | — | Deposits, Payment Channels, Withdrawals |
| `NEAR` | NEAR | Non-EVM | — | Invoice deposits only |
| `SUI` | Sui | Non-EVM | — | Invoice deposits only |

## Programmatic Exports

`@paymos/hardhat` ships ESM JavaScript with full `.d.ts` TypeScript declarations across four subpaths:

- `@paymos/hardhat` — default export `paymosPlugin` (`HardhatPlugin`), named export `paymosPlugin`, plus all core exports.
- `@paymos/hardhat/core` — `signRequest`, `fetchServerTime`, `validateCheckoutUrl`, `parseProblemDetails`, `createProblemDetails`, `redactSecrets`, `redactAndTruncate`, and canonical catalog constants.
- `@paymos/hardhat/webhooks` — `verifyWebhookSignature`, `verifyAndParseWebhook`, `extractWebhookSignatureHeader`, `parseWebhookSignatureHeader`, `signWebhookPayload`, `buildWebhookSignatureHeader`.
- `@paymos/hardhat/evm` — `PAYMOS_EVM_NETWORKS`, `PAYMOS_NON_EVM_NETWORKS`, `PAYMOS_ALL_NETWORKS`, `getPaymosEvmNetworkByChainId`, `getPaymosNetworkByCode`, `isValidEvmAddress`, `isValidEvmTxHash`, `buildEvmExplorerTxUrl`.

```ts
import { verifyAndParseWebhook } from "@paymos/hardhat/webhooks";
import { getPaymosEvmNetworkByChainId } from "@paymos/hardhat/evm";
import { signRequest } from "@paymos/hardhat/core";

const baseNet = getPaymosEvmNetworkByChainId(8453); // { code: "BASE", chainId: 8453, ... }

const signed = signRequest({
  apiKey: process.env.PAYMOS_API_KEY!,
  apiSecret: process.env.PAYMOS_API_SECRET!,
  method: "GET",
  path: "/v1/balances",
});

const webhook = verifyAndParseWebhook({
  secret: process.env.PAYMOS_WEBHOOK_SECRET,
  previousSecret: process.env.PAYMOS_WEBHOOK_PREVIOUS_SECRET,
  headers: requestHeaders,
  rawBody: rawBodyBuffer,
});
```

## License

MIT — Copyright (c) 2026 Paymos Labs. Support: `support@paymos.io` · Security: `security@paymos.io`.
