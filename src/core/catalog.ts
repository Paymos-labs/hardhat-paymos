/**
 * Paymos canonical catalog and product constants.
 *
 * Source of truth: Paymos Merchant API v1 contract (`https://api.paymos.io`).
 */

/** Single shared Paymos Merchant API host for both Sandbox (`pk_test_*`/`rk_test_*`) and Production (`pk_live_*`/`rk_live_*`). */
export const API_BASE_URL = "https://api.paymos.io" as const;

/** Alias for {@link API_BASE_URL}. */
export const PAYMOS_API_ORIGIN = API_BASE_URL;

/** Canonical Paymos Hosted Checkout origin (`https://checkout.paymos.io/invoice/{id}`). */
export const PAYMOS_CHECKOUT_ORIGIN = "https://checkout.paymos.io" as const;

/** Canonical Paymos short Hosted Checkout origin (`https://pay.paymos.io/i/{id}`). */
export const PAYMOS_PAY_ORIGIN = "https://pay.paymos.io" as const;

/** Canonical Paymos Merchant Dashboard origin. */
export const PAYMOS_APP_ORIGIN = "https://app.paymos.io" as const;

/** Canonical Paymos documentation base URI for RFC 9457 ProblemDetails `type` references. */
export const PAYMOS_PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes#" as const;

/** Canonical unsigned system-time endpoint path. */
export const API_TIME_PATH = "/v1/time" as const;

/** Canonical HTTP Authorization scheme for signed Paymos Merchant API requests. */
export const AUTH_SCHEME = "HMAC-SHA256" as const;

/** Canonical request timestamp header for signed Paymos Merchant API requests. */
export const REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp" as const;

/** Canonical webhook HMAC signature header. */
export const WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature" as const;

/** Supplementary webhook delivery timestamp header. */
export const WEBHOOK_TIMESTAMP_HEADER = "X-Webhook-Timestamp" as const;

/** Supplementary webhook delivery identifier header. */
export const WEBHOOK_ID_HEADER = "X-Webhook-Id" as const;

/** Canonical User-Agent string with the required `paymos-` prefix. */
export const USER_AGENT = "paymos-hardhat/1.0.0" as const;

/** Webhook verification safety bounds. */
export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;
export const MAX_WEBHOOK_HEADER_BYTES = 4_096;
export const MAX_WEBHOOK_SIGNATURES = 16;
export const MAX_WEBHOOK_PAYLOAD_BYTES = 1_048_576; // 1 MiB
export const MAX_ROTATION_SECRETS = 8;

/** Unsigned `/v1/time` transport & timestamp validation bounds. */
export const MIN_SERVER_TIME_SECONDS = 1;
export const MAX_SERVER_TIME_SECONDS = 253_402_300_799; // 9999-12-31T23:59:59Z
export const DEFAULT_REQUEST_TIMEOUT_MS = 10_000;
export const MIN_REQUEST_TIMEOUT_MS = 100;
export const MAX_REQUEST_TIMEOUT_MS = 60_000;
export const DEFAULT_TIME_MAX_RESPONSE_BYTES = 8_192;

/**
 * Supported Paymos stablecoins (4 assets, 2 invoice decimal places).
 * Gold-backed `XAUT` is tracked separately in {@link PAYMOS_GOLD_BACKED_ASSETS}.
 */
export const PAYMOS_STABLECOINS = Object.freeze(["USDT", "USDC", "USD1", "DAI"] as const);

/**
 * Supported Paymos gold-backed asset (1 asset, 6 invoice decimal places).
 */
export const PAYMOS_GOLD_BACKED_ASSETS = Object.freeze(["XAUT"] as const);

/**
 * All 5 accepted Paymos crypto assets:
 * 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`.
 */
export const PAYMOS_ACCEPTED_ASSETS = Object.freeze([
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_BACKED_ASSETS,
] as const);

/** Invoice decimal precision per accepted crypto asset (stablecoins: 2dp; gold-backed XAUT: 6dp). */
export const PAYMOS_ASSET_DECIMALS: Readonly<Record<PaymosAcceptedAsset, 2 | 6>> = Object.freeze({
  USDT: 2,
  USDC: 2,
  USD1: 2,
  DAI: 2,
  XAUT: 6,
});

/** All 13 mainnet networks supported for invoice deposits. */
export const PAYMOS_INVOICE_DEPOSIT_NETWORKS = Object.freeze([
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "NEAR",
  "SUI",
  "PLASMA",
] as const);

/**
 * All 11 mainnet networks supported for Payment Channels and withdrawals.
 * `NEAR` and `SUI` are invoice deposit-only.
 */
export const PAYMOS_PAYMENT_CHANNEL_AND_WITHDRAWAL_NETWORKS = Object.freeze([
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "PLASMA",
] as const);

/** Mainnet networks supported for invoice deposits only (excluded from Payment Channels and withdrawals). */
export const PAYMOS_DEPOSIT_ONLY_NETWORKS = Object.freeze(["NEAR", "SUI"] as const);

/** All 8 canonical Paymos EVM mainnet networks. */
export const PAYMOS_EVM_NETWORK_CODES = Object.freeze([
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "AVAX",
  "PLASMA",
] as const);

/** All 5 canonical Paymos non-EVM mainnet networks. */
export const PAYMOS_NON_EVM_NETWORK_CODES = Object.freeze([
  "TRC20",
  "TON",
  "SOL",
  "NEAR",
  "SUI",
] as const);

/** All 9 canonical Paymos invoice statuses. */
export const PAYMOS_INVOICE_STATUSES = Object.freeze([
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const);

/** Invoice webhook event types (9). */
export const PAYMOS_INVOICE_WEBHOOK_EVENTS = Object.freeze([
  "invoice.awaiting_payment",
  "invoice.confirming",
  "invoice.underpaid_waiting",
  "invoice.paid",
  "invoice.paid_over",
  "invoice.underpaid",
  "invoice.expired",
  "invoice.cancelled",
  "invoice.paid_late",
] as const);

/** Withdrawal webhook event types (6 — also emitted for refunds with `data.type === "refund"`). */
export const PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS = Object.freeze([
  "withdrawal.created",
  "withdrawal.processing",
  "withdrawal.completed",
  "withdrawal.failed",
  "withdrawal.cancelled",
  "withdrawal.completion_rewound",
] as const);

/** Payment Channel deposit webhook event types (3). */
export const PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS = Object.freeze([
  "payment_channel.deposit.confirming",
  "payment_channel.deposit.reorged",
  "payment_channel.deposit.confirmed",
] as const);

/** All 18 canonical Paymos webhook event types. */
export const PAYMOS_WEBHOOK_EVENTS = Object.freeze([
  ...PAYMOS_INVOICE_WEBHOOK_EVENTS,
  ...PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  ...PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
] as const);

/**
 * Exact 45 ISO 4217 fiat currency codes supported for Paymos invoice pricing,
 * mapped to minor-unit decimal places (4 zero-decimal, 2 three-decimal, 39 two-decimal).
 */
export const PAYMOS_FIAT_MINOR_UNITS = Object.freeze({
  // Zero-decimal currencies (4)
  JPY: 0,
  KRW: 0,
  VND: 0,
  CLP: 0,
  // Three-decimal currencies (2)
  BHD: 3,
  KWD: 3,
  // Two-decimal currencies (39)
  USD: 2,
  EUR: 2,
  GBP: 2,
  CHF: 2,
  CAD: 2,
  AUD: 2,
  NZD: 2,
  PLN: 2,
  CZK: 2,
  DKK: 2,
  SEK: 2,
  NOK: 2,
  HUF: 2,
  RUB: 2,
  UAH: 2,
  GEL: 2,
  CNY: 2,
  HKD: 2,
  INR: 2,
  IDR: 2,
  MYR: 2,
  PHP: 2,
  THB: 2,
  PKR: 2,
  SGD: 2,
  BRL: 2,
  MXN: 2,
  ARS: 2,
  TRY: 2,
  AED: 2,
  ILS: 2,
  NGN: 2,
  ZAR: 2,
  BDT: 2,
  BMD: 2,
  LKR: 2,
  MMK: 2,
  SAR: 2,
  TWD: 2,
} as const);

/** All 45 supported ISO 4217 fiat currency codes. */
export const PAYMOS_FIAT_CURRENCIES: readonly PaymosFiatCurrency[] = Object.freeze(
  Object.keys(PAYMOS_FIAT_MINOR_UNITS) as PaymosFiatCurrency[],
);

/** Canonical Paymos HTTP status-to-error category mapping from SDK conformance contract. */
export const PAYMOS_HTTP_ERROR_CATEGORIES = Object.freeze({
  400: "validation",
  401: "authentication",
  403: "permission",
  404: "not_found",
  409: "conflict",
  410: "gone",
  429: "rate_limit",
  500: "server",
  503: "unavailable",
} as const);

/** Canonical Paymos product and pricing reference metadata. */
export const PAYMOS_PRODUCT_CANON = Object.freeze({
  model: "custodial" as const,
  ledgerModel: "Unified double-entry merchant balances per asset kept separately in the Paymos ledger.",
  incomingFeeStandard: "1.0%",
  incomingFeeHighVolumeFloor: "0.3%",
  incomingFeePayerPassThroughRange: "0-100%",
  withdrawalPaymosCommission: "None (disclosed subsidised network fee only).",
  onboarding:
    "Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.",
  assetsSummary: "4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT",
  invoiceDepositNetworkCount: 13,
  paymentChannelAndWithdrawalNetworkCount: 11,
  evmMainnetNetworkCount: 8,
  fiatCurrencyCount: 45,
  apiBaseUrl: API_BASE_URL,
  docsUrl: "https://paymos.io/docs/server-sdks",
  pricingUrl: "https://paymos.io/pricing",
});

export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number];
export type PaymosGoldBackedAsset = (typeof PAYMOS_GOLD_BACKED_ASSETS)[number];
export type PaymosAcceptedAsset = (typeof PAYMOS_ACCEPTED_ASSETS)[number];
export type PaymosInvoiceDepositNetwork = (typeof PAYMOS_INVOICE_DEPOSIT_NETWORKS)[number];
export type PaymosPaymentChannelAndWithdrawalNetwork =
  (typeof PAYMOS_PAYMENT_CHANNEL_AND_WITHDRAWAL_NETWORKS)[number];
export type PaymosDepositOnlyNetwork = (typeof PAYMOS_DEPOSIT_ONLY_NETWORKS)[number];
export type PaymosEvmNetworkCode = (typeof PAYMOS_EVM_NETWORK_CODES)[number];
export type PaymosNonEvmNetworkCode = (typeof PAYMOS_NON_EVM_NETWORK_CODES)[number];
export type InvoiceStatus = (typeof PAYMOS_INVOICE_STATUSES)[number];
export type PaymosInvoiceWebhookEvent = (typeof PAYMOS_INVOICE_WEBHOOK_EVENTS)[number];
export type PaymosWithdrawalWebhookEvent = (typeof PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS)[number];
export type PaymosPaymentChannelWebhookEvent =
  (typeof PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS)[number];
export type PaymosWebhookEventType = (typeof PAYMOS_WEBHOOK_EVENTS)[number];
export type PaymosFiatCurrency = keyof typeof PAYMOS_FIAT_MINOR_UNITS;
export type PaymosFiatMinorUnit = (typeof PAYMOS_FIAT_MINOR_UNITS)[PaymosFiatCurrency];
export type PaymosHttpErrorCategory =
  (typeof PAYMOS_HTTP_ERROR_CATEGORIES)[keyof typeof PAYMOS_HTTP_ERROR_CATEGORIES];

const STABLECOIN_SET: ReadonlySet<string> = new Set(PAYMOS_STABLECOINS);
const GOLD_BACKED_SET: ReadonlySet<string> = new Set(PAYMOS_GOLD_BACKED_ASSETS);
const ACCEPTED_ASSET_SET: ReadonlySet<string> = new Set(PAYMOS_ACCEPTED_ASSETS);
const INVOICE_DEPOSIT_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_INVOICE_DEPOSIT_NETWORKS);
const PAYMENT_CHANNEL_AND_WITHDRAWAL_SET: ReadonlySet<string> = new Set(
  PAYMOS_PAYMENT_CHANNEL_AND_WITHDRAWAL_NETWORKS,
);
const DEPOSIT_ONLY_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);
const EVM_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_EVM_NETWORK_CODES);
const NON_EVM_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_NON_EVM_NETWORK_CODES);
const INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_INVOICE_STATUSES);
const WEBHOOK_EVENT_SET: ReadonlySet<string> = new Set(PAYMOS_WEBHOOK_EVENTS);
const FIAT_CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_FIAT_CURRENCIES);

export function isPaymosStablecoin(value: string): value is PaymosStablecoin {
  return STABLECOIN_SET.has(value);
}

export function isPaymosGoldBackedAsset(value: string): value is PaymosGoldBackedAsset {
  return GOLD_BACKED_SET.has(value);
}

export function isPaymosAcceptedAsset(value: string): value is PaymosAcceptedAsset {
  return ACCEPTED_ASSET_SET.has(value);
}

export function isPaymosInvoiceDepositNetwork(value: string): value is PaymosInvoiceDepositNetwork {
  return INVOICE_DEPOSIT_NETWORK_SET.has(value);
}

export function isPaymosWithdrawalNetwork(
  value: string,
): value is PaymosPaymentChannelAndWithdrawalNetwork {
  return PAYMENT_CHANNEL_AND_WITHDRAWAL_SET.has(value);
}

export function isPaymosPaymentChannelNetwork(
  value: string,
): value is PaymosPaymentChannelAndWithdrawalNetwork {
  return PAYMENT_CHANNEL_AND_WITHDRAWAL_SET.has(value);
}

export function isPaymosDepositOnlyNetwork(value: string): value is PaymosDepositOnlyNetwork {
  return DEPOSIT_ONLY_NETWORK_SET.has(value);
}

export function isPaymosEvmNetwork(value: string): value is PaymosEvmNetworkCode {
  return EVM_NETWORK_SET.has(value);
}

export function isPaymosNonEvmNetwork(value: string): value is PaymosNonEvmNetworkCode {
  return NON_EVM_NETWORK_SET.has(value);
}

export function isPaymosInvoiceStatus(value: string): value is InvoiceStatus {
  return INVOICE_STATUS_SET.has(value);
}

export function isPaymosWebhookEvent(value: string): value is PaymosWebhookEventType {
  return WEBHOOK_EVENT_SET.has(value);
}

export function isPaymosFiatCurrency(value: string): value is PaymosFiatCurrency {
  return FIAT_CURRENCY_SET.has(value);
}

export function getFiatMinorUnits(currency: string): 0 | 2 | 3 | null {
  if (!isPaymosFiatCurrency(currency)) {
    return null;
  }
  return PAYMOS_FIAT_MINOR_UNITS[currency];
}

export function getAssetInvoiceDecimals(asset: string): 2 | 6 | null {
  if (!isPaymosAcceptedAsset(asset)) {
    return null;
  }
  return PAYMOS_ASSET_DECIMALS[asset];
}

export function getHttpErrorCategory(status: number): PaymosHttpErrorCategory | undefined {
  if (Object.prototype.hasOwnProperty.call(PAYMOS_HTTP_ERROR_CATEGORIES, status)) {
    return PAYMOS_HTTP_ERROR_CATEGORIES[status as keyof typeof PAYMOS_HTTP_ERROR_CATEGORIES];
  }
  return undefined;
}
