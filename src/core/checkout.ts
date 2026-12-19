import {
  getAssetInvoiceDecimals,
  getFiatMinorUnits,
  isPaymosAcceptedAsset,
  isPaymosFiatCurrency,
  isPaymosGoldBackedAsset,
  isPaymosInvoiceDepositNetwork,
  isPaymosStablecoin,
  PAYMOS_CHECKOUT_ORIGIN,
  PAYMOS_PAY_ORIGIN,
  type PaymosAcceptedAsset,
  type PaymosFiatCurrency,
  type PaymosInvoiceDepositNetwork,
} from "./catalog.js";
import { getPaymosNetworkByCode, type PaymosNetworkInfo } from "./evm.js";
import { isWellFormedUtf8String, PaymosValidationError, redactAndTruncate } from "./problem.js";

const MAX_CHECKOUT_URL_LENGTH = 2_048;
const NON_PRINTABLE_OR_WHITESPACE_RE = /[^\x21-\x7e]/;
const INVOICE_ID_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const STRICT_CHECKOUT_URL_RE =
  /^https:\/\/(?:(checkout\.paymos\.io)\/(invoice)|(pay\.paymos\.io)\/(i))\/([A-Za-z0-9][A-Za-z0-9_-]{0,127})$/;
const EMBEDDED_SECRET_PREFIX_RE = /(?:^|[-_])(?:(?:pk|rk|sk|rs)_(?:live|test)_|(?:whsec|wgt)_)/i;
const POSITIVE_DECIMAL_RE = /^(?:0|[1-9]\d*)(?:\.(\d+))?$/;

export type CheckoutUrlFailureReason =
  | "empty_url"
  | "url_too_long"
  | "invalid_characters"
  | "invalid_scheme"
  | "forbidden_backslash"
  | "forbidden_query"
  | "forbidden_fragment"
  | "forbidden_percent_encoding"
  | "forbidden_traversal"
  | "forbidden_userinfo"
  | "forbidden_port"
  | "forbidden_trailing_dot"
  | "unknown_host"
  | "invalid_path"
  | "invalid_invoice_id"
  | "malformed_url";

export type CheckoutUrlValidationResult =
  | {
      readonly valid: true;
      readonly url: string;
      readonly origin: typeof PAYMOS_CHECKOUT_ORIGIN | typeof PAYMOS_PAY_ORIGIN;
      readonly host: "checkout.paymos.io" | "pay.paymos.io";
      readonly pathPrefix: "/invoice/" | "/i/";
      readonly kind: "canonical" | "short";
      readonly invoiceId: string;
      readonly canonicalUrl: string;
    }
  | {
      readonly valid: false;
      readonly reason: CheckoutUrlFailureReason;
      readonly message: string;
    };

export interface CheckoutParametersInput {
  readonly amount?: string;
  readonly currency?: string;
  readonly network?: string;
}

export interface ValidatedCheckoutParameters {
  readonly valid: boolean;
  readonly errors: readonly string[];
  readonly amount?: string;
  readonly currency?: PaymosFiatCurrency | PaymosAcceptedAsset;
  readonly currencyKind?: "fiat" | "stablecoin" | "gold_backed";
  readonly maxDecimals?: 0 | 2 | 3 | 6;
  readonly network?: PaymosInvoiceDepositNetwork;
  readonly networkInfo?: PaymosNetworkInfo;
}

/**
 * Strictly validates a Paymos Hosted Checkout URL against the canonical allowlist:
 * - `https://checkout.paymos.io/invoice/{id}`
 * - `https://pay.paymos.io/i/{id}`
 *
 * Fail-closed rejections:
 * - non-HTTPS schemes (`http:`, `javascript:`, `data:`, uppercase `HTTPS://`)
 * - `?` queries, `#` fragments, `%` percent-encoding, `..` traversal, `\` backslashes
 * - explicit ports (including `:443`), trailing host dot (`.`), userinfo/credentials (`@`)
 * - unknown hosts, mismatched host/prefix combinations, control chars, or embedded credentials
 */
export function validateCheckoutUrl(rawUrl: unknown): CheckoutUrlValidationResult {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    return Object.freeze({
      valid: false,
      reason: "empty_url",
      message: "Hosted Checkout URL must be a non-empty string.",
    });
  }

  if (rawUrl.length > MAX_CHECKOUT_URL_LENGTH) {
    return Object.freeze({
      valid: false,
      reason: "url_too_long",
      message: "Hosted Checkout URL exceeds maximum allowed length (2048 characters).",
    });
  }

  if (!isWellFormedUtf8String(rawUrl) || NON_PRINTABLE_OR_WHITESPACE_RE.test(rawUrl)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_characters",
      message:
        "Hosted Checkout URL must contain only printable ASCII characters without whitespace or control characters.",
    });
  }

  if (!rawUrl.startsWith("https://")) {
    return Object.freeze({
      valid: false,
      reason: "invalid_scheme",
      message: 'Hosted Checkout URL must start with lowercase "https://".',
    });
  }

  if (rawUrl.includes("\\")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_backslash",
      message: "Hosted Checkout URL must not contain backslashes.",
    });
  }

  if (rawUrl.includes("?")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_query",
      message: 'Hosted Checkout URL must not contain a query string ("?").',
    });
  }

  if (rawUrl.includes("#")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_fragment",
      message: 'Hosted Checkout URL must not contain a fragment ("#").',
    });
  }

  if (rawUrl.includes("%")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_percent_encoding",
      message: 'Hosted Checkout URL must not contain percent-encoded characters ("%").',
    });
  }

  if (rawUrl.includes("..")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_traversal",
      message: 'Hosted Checkout URL must not contain path traversal ("..").',
    });
  }

  const afterScheme = rawUrl.slice("https://".length);
  const slashIdx = afterScheme.indexOf("/");
  if (slashIdx <= 0) {
    return Object.freeze({
      valid: false,
      reason: "invalid_path",
      message:
        "Hosted Checkout URL must include an allowed path (/invoice/{id} or /i/{id}).",
    });
  }

  const authority = afterScheme.slice(0, slashIdx);
  if (authority.includes("@")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_userinfo",
      message: 'Hosted Checkout URL must not include userinfo or credentials ("@").',
    });
  }

  if (authority.includes(":")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_port",
      message: 'Hosted Checkout URL must not specify an explicit port (including ":443").',
    });
  }

  if (authority.endsWith(".")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_trailing_dot",
      message: 'Hosted Checkout URL hostname must not end with a trailing dot (".").',
    });
  }

  if (authority !== "checkout.paymos.io" && authority !== "pay.paymos.io") {
    return Object.freeze({
      valid: false,
      reason: "unknown_host",
      message:
        "Hosted Checkout URL host is not allowlisted. Allowed hosts are checkout.paymos.io and pay.paymos.io.",
    });
  }

  const match = STRICT_CHECKOUT_URL_RE.exec(rawUrl);
  if (!match) {
    return Object.freeze({
      valid: false,
      reason: "invalid_path",
      message:
        "Hosted Checkout URL must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}.",
    });
  }

  const host = (match[1] ?? match[3]) as "checkout.paymos.io" | "pay.paymos.io";
  const pathPrefix = match[2] ? "/invoice/" : "/i/";
  const invoiceId = match[5]!;

  if (!INVOICE_ID_SEGMENT_RE.test(invoiceId) || EMBEDDED_SECRET_PREFIX_RE.test(invoiceId)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_invoice_id",
      message: "Hosted Checkout URL invoice identifier is invalid.",
    });
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return Object.freeze({
      valid: false,
      reason: "malformed_url",
      message: "Hosted Checkout URL could not be parsed.",
    });
  }

  if (
    parsed.protocol !== "https:" ||
    parsed.hostname !== host ||
    parsed.port !== "" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.search !== "" ||
    parsed.hash !== "" ||
    parsed.pathname !== `${pathPrefix}${invoiceId}` ||
    parsed.href !== rawUrl
  ) {
    return Object.freeze({
      valid: false,
      reason: "malformed_url",
      message: "Hosted Checkout URL did not survive strict canonical URL normalization.",
    });
  }

  const origin = host === "checkout.paymos.io" ? PAYMOS_CHECKOUT_ORIGIN : PAYMOS_PAY_ORIGIN;
  return Object.freeze({
    valid: true,
    url: rawUrl,
    origin,
    host,
    pathPrefix,
    kind: host === "checkout.paymos.io" ? "canonical" : "short",
    invoiceId,
    canonicalUrl: `${PAYMOS_CHECKOUT_ORIGIN}/invoice/${invoiceId}`,
  });
}

export function isValidCheckoutUrl(rawUrl: unknown): rawUrl is string {
  return validateCheckoutUrl(rawUrl).valid;
}

export function assertCheckoutUrl(
  rawUrl: string,
): Extract<CheckoutUrlValidationResult, { valid: true }> {
  const result = validateCheckoutUrl(rawUrl);
  if (!result.valid) {
    throw new PaymosValidationError(result.message, { code: result.reason });
  }
  return result;
}

/**
 * Validates optional Hosted Checkout / invoice amount, currency (45 ISO 4217 fiats,
 * 4 stablecoins at 2dp, or gold-backed XAUT at 6dp), and invoice deposit network (13 mainnets).
 */
export function validateCheckoutParameters(
  input: CheckoutParametersInput,
): ValidatedCheckoutParameters {
  const errors: string[] = [];
  if (!input || typeof input !== "object") {
    return Object.freeze({
      valid: false,
      errors: Object.freeze(["Checkout parameters must be an object."]),
    });
  }

  let resolvedCurrency: PaymosFiatCurrency | PaymosAcceptedAsset | undefined;
  let currencyKind: "fiat" | "stablecoin" | "gold_backed" | undefined;
  let maxDecimals: 0 | 2 | 3 | 6 | undefined;
  let resolvedNetwork: PaymosInvoiceDepositNetwork | undefined;
  let networkInfo: PaymosNetworkInfo | undefined;
  let resolvedAmount: string | undefined;

  const rawCurrencyInput: unknown = input.currency;
  if (rawCurrencyInput !== undefined && rawCurrencyInput !== "") {
    if (typeof rawCurrencyInput !== "string") {
      errors.push("Currency must be a string.");
    } else {
      const normalized = rawCurrencyInput.trim().toUpperCase();
      if (isPaymosStablecoin(normalized)) {
        resolvedCurrency = normalized;
        currencyKind = "stablecoin";
        maxDecimals = getAssetInvoiceDecimals(normalized) ?? 2;
      } else if (isPaymosGoldBackedAsset(normalized)) {
        resolvedCurrency = normalized;
        currencyKind = "gold_backed";
        maxDecimals = getAssetInvoiceDecimals(normalized) ?? 6;
      } else if (isPaymosFiatCurrency(normalized)) {
        resolvedCurrency = normalized;
        currencyKind = "fiat";
        maxDecimals = getFiatMinorUnits(normalized) ?? 2;
      } else {
        const safeSnippet = redactAndTruncate(rawCurrencyInput, 48);
        errors.push(
          `Unsupported currency "${safeSnippet}". Expected one of 45 ISO 4217 fiats, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.`,
        );
      }
    }
  }

  const rawAmountInput: unknown = input.amount;
  if (rawAmountInput !== undefined && rawAmountInput !== "") {
    if (typeof rawAmountInput !== "string") {
      errors.push("Amount must be a decimal string.");
    } else {
      const rawAmount = rawAmountInput.trim();
      const match = POSITIVE_DECIMAL_RE.exec(rawAmount);
      if (!match) {
        const safeSnippet = redactAndTruncate(rawAmountInput, 48);
        errors.push(
          `Invalid amount "${safeSnippet}". Expected a positive canonical decimal string (e.g. "49.99").`,
        );
      } else {
        const numeric = Number(rawAmount);
        if (!Number.isFinite(numeric) || numeric <= 0) {
          const safeSnippet = redactAndTruncate(rawAmountInput, 48);
          errors.push(`Amount "${safeSnippet}" must be strictly greater than zero.`);
        } else {
          const fraction = match[1] ?? "";
          if (maxDecimals !== undefined && fraction.length > maxDecimals) {
            errors.push(
              `Amount "${rawAmount}" has ${fraction.length} decimal places, exceeding the maximum ${maxDecimals} decimal places for ${resolvedCurrency}.`,
            );
          } else {
            resolvedAmount = rawAmount;
          }
        }
      }
    }
  }

  const rawNetworkInput: unknown = input.network;
  if (rawNetworkInput !== undefined && rawNetworkInput !== "") {
    if (typeof rawNetworkInput !== "string") {
      errors.push("Network must be a string.");
    } else {
      const normalizedNet = rawNetworkInput.trim().toUpperCase();
      if (!isPaymosInvoiceDepositNetwork(normalizedNet)) {
        const safeSnippet = redactAndTruncate(rawNetworkInput, 48);
        errors.push(
          `Unsupported Paymos network "${safeSnippet}". Expected one of the 13 canonical mainnet deposit networks.`,
        );
      } else {
        resolvedNetwork = normalizedNet;
        networkInfo = getPaymosNetworkByCode(normalizedNet);
        if (resolvedCurrency !== undefined && !isPaymosAcceptedAsset(resolvedCurrency)) {
          errors.push(
            `Network "${normalizedNet}" can only be pinned on crypto-denominated invoices (USDT, USDC, USD1, DAI, or gold-backed XAUT), not fiat "${resolvedCurrency}".`,
          );
        }
      }
    }
  }

  return Object.freeze({
    valid: errors.length === 0,
    errors: Object.freeze(errors),
    ...(resolvedAmount !== undefined ? { amount: resolvedAmount } : {}),
    ...(resolvedCurrency !== undefined ? { currency: resolvedCurrency } : {}),
    ...(currencyKind !== undefined ? { currencyKind } : {}),
    ...(maxDecimals !== undefined ? { maxDecimals } : {}),
    ...(resolvedNetwork !== undefined ? { network: resolvedNetwork } : {}),
    ...(networkInfo !== undefined ? { networkInfo } : {}),
  });
}
