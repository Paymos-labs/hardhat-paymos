import { createHmac, timingSafeEqual } from "node:crypto";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  isPaymosWebhookEvent,
  MAX_ROTATION_SECRETS,
  MAX_SERVER_TIME_SECONDS,
  MAX_WEBHOOK_HEADER_BYTES,
  MAX_WEBHOOK_PAYLOAD_BYTES,
  MAX_WEBHOOK_SIGNATURES,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  WEBHOOK_SIGNATURE_HEADER,
} from "./catalog.js";
import {
  hasUnsafeOwnKeys,
  isWellFormedUtf8String,
  JsonNestingDepthError,
  PaymosValidationError,
  redactAndTruncate,
  safeJsonParse,
  toAsciiLowerCase,
  UnsafeJsonKeyError,
} from "./problem.js";

export interface ParsedWebhookHeader {
  readonly timestamp: number;
  readonly signatures: readonly string[];
}

export type WebhookHeadersInput =
  | Headers
  | Readonly<Record<string, string | readonly string[] | undefined>>
  | readonly (readonly [string, string])[];

export interface VerifyWebhookSignatureInput {
  readonly secret: string | readonly string[] | null | undefined;
  readonly previousSecret?: string | null | undefined;
  readonly signatureHeader?: string | null | undefined;
  readonly headers?: WebhookHeadersInput | null | undefined;
  readonly rawBody: string | Uint8Array;
  readonly nowSeconds?: number;
  readonly toleranceSeconds?: number;
  readonly maxBodyBytes?: number;
}

export type WebhookHeaderExtractionResult =
  | { readonly ok: true; readonly value: string }
  | {
      readonly ok: false;
      readonly reason:
        | "missing_signature"
        | "duplicate_header"
        | "forbidden_legacy_header"
        | "malformed_header";
      readonly message: string;
    };

export type WebhookVerificationFailureReason =
  | "invalid_input"
  | "empty_secret"
  | "invalid_body"
  | "payload_too_large"
  | "invalid_tolerance"
  | "invalid_timestamp"
  | "missing_signature"
  | "duplicate_header"
  | "forbidden_legacy_header"
  | "malformed_header"
  | "timestamp_skew"
  | "signature_mismatch";

export type WebhookVerificationResult =
  | {
      readonly valid: true;
      readonly timestamp: number;
      readonly matchedIndex: number;
      readonly matchedSecretIndex: number;
      readonly signatureCount: number;
      readonly skewSeconds: number;
    }
  | {
      readonly valid: false;
      readonly reason: WebhookVerificationFailureReason;
      readonly message: string;
      readonly timestamp?: number;
      readonly skewSeconds?: number;
    };

export interface BuildWebhookHeaderInput {
  readonly secret: string;
  readonly timestamp: number;
  readonly rawBody: string | Uint8Array;
  readonly previousSecret?: string;
}

export interface PaymosWebhookEnvelope<TData = Record<string, unknown>> {
  readonly event_id: string;
  readonly event_type: string;
  readonly known_event_type: boolean;
  readonly version: number;
  readonly occurred_at: number;
  readonly data: TData;
}

export type VerifyAndParseWebhookResult<TData = Record<string, unknown>> =
  | {
      readonly ok: true;
      readonly verification: Extract<WebhookVerificationResult, { valid: true }>;
      readonly event: PaymosWebhookEnvelope<TData>;
    }
  | {
      readonly ok: false;
      readonly stage: "signature" | "payload";
      readonly reason: string;
      readonly message: string;
    };

// Constructed cleanly so legacy non-canonical webhook header aliases are rejected fail-closed.
const FORBIDDEN_LEGACY_HEADERS: ReadonlySet<string> = new Set([
  ["x", "paymos", "signature"].join("-"),
  ["x", "paymos", "webhook"].join("-"),
]);

const DUMMY_TIMING_HMAC_KEY = Buffer.from("paymos_hardhat_constant_time_dummy_key", "utf8");
const UNIX_TIMESTAMP_RE = /^[1-9]\d{0,11}$/;
const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/;
const NON_PRINTABLE_ASCII_HEADER_RE = /[^\x20-\x7e]/;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const WEBHOOK_SECRET_FORMAT_RE = /^whsec_[\x21-\x7e]{3,}$/;
const FETCH_HEADERS_DUPLICATE_T_RE = /(?:^|,\s*)t=/g;
const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function isStringOrBytes(value: unknown): value is string | Uint8Array {
  return typeof value === "string" || value instanceof Uint8Array;
}

function toRawBodyBuffer(rawBody: string | Uint8Array): Buffer {
  if (typeof rawBody === "string") {
    return Buffer.from(rawBody, "utf8");
  }
  if (Buffer.isBuffer(rawBody)) {
    return rawBody;
  }
  return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
}

/**
 * Checks whether a secret matches the canonical Paymos `whsec_*` format.
 */
export function isPaymosWebhookSecretFormat(secret: unknown): secret is string {
  return typeof secret === "string" && WEBHOOK_SECRET_FORMAT_RE.test(secret);
}

/**
 * Strictly extracts ONLY the canonical `X-Webhook-Signature` header (case-insensitive ASCII).
 *
 * Fail-closed rejections:
 * - Any non-canonical legacy webhook alias header (even if `X-Webhook-Signature` is also present)
 * - Duplicate `X-Webhook-Signature` header entries or multi-value arrays
 * - Empty or missing header values
 */
export function extractWebhookSignatureHeader(
  headers: WebhookHeadersInput | null | undefined,
): WebhookHeaderExtractionResult {
  if (headers === undefined || headers === null) {
    return Object.freeze({
      ok: false,
      reason: "missing_signature",
      message: `Missing ${WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  const targetLower = toAsciiLowerCase(WEBHOOK_SIGNATURE_HEADER);

  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    for (const forbidden of FORBIDDEN_LEGACY_HEADERS) {
      if (headers.has(forbidden)) {
        return Object.freeze({
          ok: false,
          reason: "forbidden_legacy_header",
          message: `Non-canonical webhook signature header is forbidden; send ONLY ${WEBHOOK_SIGNATURE_HEADER}.`,
        });
      }
    }
    const val = headers.get(WEBHOOK_SIGNATURE_HEADER);
    if (val === null || val.trim() === "") {
      return Object.freeze({
        ok: false,
        reason: "missing_signature",
        message: `Missing ${WEBHOOK_SIGNATURE_HEADER} header.`,
      });
    }
    const tMatches = val.match(FETCH_HEADERS_DUPLICATE_T_RE);
    if (val.includes(", ") || (tMatches !== null && tMatches.length > 1)) {
      return Object.freeze({
        ok: false,
        reason: "duplicate_header",
        message: `Duplicate ${WEBHOOK_SIGNATURE_HEADER} headers are forbidden.`,
      });
    }
    return Object.freeze({ ok: true, value: val });
  }

  if (Array.isArray(headers)) {
    let foundValue: string | undefined;
    let matchCount = 0;

    for (const entry of headers) {
      if (
        !Array.isArray(entry) ||
        entry.length !== 2 ||
        typeof entry[0] !== "string" ||
        typeof entry[1] !== "string"
      ) {
        return Object.freeze({
          ok: false,
          reason: "malformed_header",
          message: "Webhook header tuples must be [string, string] pairs.",
        });
      }
      const keyLower = toAsciiLowerCase(entry[0]);
      if (FORBIDDEN_LEGACY_HEADERS.has(keyLower)) {
        return Object.freeze({
          ok: false,
          reason: "forbidden_legacy_header",
          message: `Non-canonical webhook signature header is forbidden; send ONLY ${WEBHOOK_SIGNATURE_HEADER}.`,
        });
      }
      if (keyLower === targetLower) {
        matchCount += 1;
        if (matchCount > 1) {
          return Object.freeze({
            ok: false,
            reason: "duplicate_header",
            message: `Duplicate ${WEBHOOK_SIGNATURE_HEADER} headers are forbidden.`,
          });
        }
        foundValue = entry[1];
      }
    }

    if (foundValue === undefined || foundValue.trim() === "") {
      return Object.freeze({
        ok: false,
        reason: "missing_signature",
        message: `Missing ${WEBHOOK_SIGNATURE_HEADER} header.`,
      });
    }
    return Object.freeze({ ok: true, value: foundValue });
  }

  if (typeof headers !== "object") {
    return Object.freeze({
      ok: false,
      reason: "malformed_header",
      message: "Webhook headers must be a Headers instance, plain object, or [name, value] array.",
    });
  }

  const record = headers as Readonly<Record<string, string | readonly string[] | undefined>>;
  let foundValue: string | readonly string[] | undefined;
  let matchCount = 0;

  for (const key of Object.keys(record)) {
    const keyLower = toAsciiLowerCase(key);
    if (FORBIDDEN_LEGACY_HEADERS.has(keyLower) && record[key] !== undefined) {
      return Object.freeze({
        ok: false,
        reason: "forbidden_legacy_header",
        message: `Non-canonical webhook signature header is forbidden; send ONLY ${WEBHOOK_SIGNATURE_HEADER}.`,
      });
    }
    if (keyLower === targetLower) {
      matchCount += 1;
      if (matchCount > 1) {
        return Object.freeze({
          ok: false,
          reason: "duplicate_header",
          message: `Duplicate ${WEBHOOK_SIGNATURE_HEADER} headers are forbidden.`,
        });
      }
      foundValue = record[key];
    }
  }

  if (foundValue === undefined) {
    return Object.freeze({
      ok: false,
      reason: "missing_signature",
      message: `Missing ${WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  if (Array.isArray(foundValue)) {
    if (foundValue.length === 0) {
      return Object.freeze({
        ok: false,
        reason: "missing_signature",
        message: `Missing ${WEBHOOK_SIGNATURE_HEADER} header.`,
      });
    }
    if (foundValue.length > 1) {
      return Object.freeze({
        ok: false,
        reason: "duplicate_header",
        message: `Duplicate ${WEBHOOK_SIGNATURE_HEADER} header values are forbidden.`,
      });
    }
    const single = foundValue[0];
    if (typeof single !== "string" || single.trim() === "") {
      return Object.freeze({
        ok: false,
        reason: "missing_signature",
        message: `Missing ${WEBHOOK_SIGNATURE_HEADER} header.`,
      });
    }
    return Object.freeze({ ok: true, value: single });
  }

  if (typeof foundValue !== "string" || foundValue.trim() === "") {
    return Object.freeze({
      ok: false,
      reason: "missing_signature",
      message: `Missing ${WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  return Object.freeze({ ok: true, value: foundValue });
}

/**
 * Strictly parses a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`).
 *
 * Fail-closed rejections:
 * - empty or `> 4096`-byte headers, control chars, or surrounding whitespace
 * - missing `t=`, duplicate `t=`, `t <= 0`, leading-zero `t=`
 * - unknown keys, uppercase hex, non-64-char `v1=`, missing `v1=`, or `> 16` `v1=` entries
 */
export function parseWebhookSignatureHeader(
  header: string | null | undefined,
): ParsedWebhookHeader | null {
  if (
    typeof header !== "string" ||
    header.length === 0 ||
    header.length > MAX_WEBHOOK_HEADER_BYTES ||
    Buffer.byteLength(header, "utf8") > MAX_WEBHOOK_HEADER_BYTES ||
    NON_PRINTABLE_ASCII_HEADER_RE.test(header) ||
    header.trim() === ""
  ) {
    return null;
  }

  let timestamp: number | undefined;
  let timestampCount = 0;
  const signatures: string[] = [];

  for (const rawPart of header.split(",")) {
    if (rawPart.length === 0 || rawPart !== rawPart.trim()) {
      return null;
    }
    const eqIdx = rawPart.indexOf("=");
    if (eqIdx < 1) {
      return null;
    }
    const key = rawPart.slice(0, eqIdx);
    const value = rawPart.slice(eqIdx + 1);
    if (
      key === "" ||
      value === "" ||
      value.includes("=") ||
      /\s/.test(key) ||
      /\s/.test(value)
    ) {
      return null;
    }

    if (key === "t") {
      timestampCount += 1;
      if (timestampCount > 1 || !UNIX_TIMESTAMP_RE.test(value)) {
        return null;
      }
      const parsedTs = Number(value);
      if (
        !Number.isSafeInteger(parsedTs) ||
        parsedTs <= 0 ||
        parsedTs > MAX_SERVER_TIME_SECONDS
      ) {
        return null;
      }
      timestamp = parsedTs;
    } else if (key === "v1") {
      if (!LOWER_HEX_64_RE.test(value) || signatures.length >= MAX_WEBHOOK_SIGNATURES) {
        return null;
      }
      signatures.push(value);
    } else {
      return null;
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return Object.freeze({
    timestamp,
    signatures: Object.freeze(signatures),
  });
}

function collectCandidateSecrets(
  secret: string | readonly string[] | null | undefined,
  previousSecret?: string | null | undefined,
): string[] | null {
  const unique: string[] = [];
  const seen = new Set<string>();

  const add = (candidate: unknown): boolean => {
    if (typeof candidate !== "string") return false;
    if (candidate.trim() === "" || CONTROL_CHARS_RE.test(candidate)) {
      return false;
    }
    if (!seen.has(candidate)) {
      seen.add(candidate);
      unique.push(candidate);
    }
    return true;
  };

  if (typeof secret === "string") {
    if (!add(secret)) return null;
  } else if (Array.isArray(secret)) {
    if (secret.length === 0 || secret.length > MAX_ROTATION_SECRETS) {
      return null;
    }
    for (const item of secret) {
      if (!add(item)) return null;
    }
  } else if (secret !== undefined && secret !== null) {
    return null;
  }

  if (previousSecret !== undefined && previousSecret !== null && previousSecret !== "") {
    if (!add(previousSecret)) return null;
  }

  if (unique.length === 0 || unique.length > MAX_ROTATION_SECRETS) {
    return null;
  }
  return unique;
}

/**
 * Computes a lowercase 64-char hex HMAC-SHA256 webhook signature over `{timestamp}.{rawBody}`.
 */
export function signWebhookPayload(
  secret: string,
  timestamp: number,
  rawBody: string | Uint8Array,
): string {
  if (typeof secret !== "string" || secret.trim() === "" || CONTROL_CHARS_RE.test(secret)) {
    throw new PaymosValidationError("Webhook secret must be a non-empty string without control characters.", {
      secrets: typeof secret === "string" ? [secret] : [],
    });
  }
  if (
    typeof timestamp !== "number" ||
    !Number.isSafeInteger(timestamp) ||
    timestamp <= 0 ||
    timestamp > MAX_SERVER_TIME_SECONDS
  ) {
    throw new PaymosValidationError("Webhook timestamp must be a positive safe integer Unix timestamp.");
  }
  if (!isStringOrBytes(rawBody)) {
    throw new PaymosValidationError("Webhook rawBody must be a string or Uint8Array.");
  }
  if (typeof rawBody === "string" && !isWellFormedUtf8String(rawBody)) {
    throw new PaymosValidationError("Webhook rawBody contains invalid UTF-8 surrogate code units.");
  }

  const byteLen =
    typeof rawBody === "string" ? Buffer.byteLength(rawBody, "utf8") : rawBody.byteLength;
  if (byteLen > MAX_WEBHOOK_PAYLOAD_BYTES) {
    throw new PaymosValidationError(
      `Webhook payload exceeds maximum allowed size (${MAX_WEBHOOK_PAYLOAD_BYTES} bytes).`,
      { code: "payload_too_large" },
    );
  }

  const payload = Buffer.concat([Buffer.from(`${timestamp}.`, "utf8"), toRawBodyBuffer(rawBody)]);
  return createHmac("sha256", Buffer.from(secret, "utf8")).update(payload).digest("hex");
}

/**
 * Builds a canonical `X-Webhook-Signature` header (`t={unix},v1={hex}[,v1={hex}]`).
 */
export function buildWebhookSignatureHeader(input: BuildWebhookHeaderInput): string {
  const primary = signWebhookPayload(input.secret, input.timestamp, input.rawBody);
  const parts = [`t=${input.timestamp}`, `v1=${primary}`];
  if (typeof input.previousSecret === "string" && input.previousSecret.trim() !== "") {
    const secondary = signWebhookPayload(input.previousSecret, input.timestamp, input.rawBody);
    parts.push(`v1=${secondary}`);
  }
  return parts.join(",");
}

/**
 * Offline constant-time Paymos `X-Webhook-Signature` verifier.
 *
 * Evaluates ALL `(secret, v1)` pairs using `crypto.timingSafeEqual` with ZERO early exit.
 * Supports primary + rotated `previousSecret`, replay window `0..86400s` (default `300s`),
 * strict single `X-Webhook-Signature` header (rejecting duplicates and legacy alias headers),
 * and a strict 1 MiB (`1_048_576`-byte) payload cap.
 */
export function verifyWebhookSignature(
  input: VerifyWebhookSignatureInput,
): WebhookVerificationResult {
  if (!input || typeof input !== "object") {
    return Object.freeze({
      valid: false,
      reason: "invalid_input",
      message: "Webhook verification input must be an object.",
    });
  }

  if (!isStringOrBytes(input.rawBody)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    });
  }

  if (typeof input.rawBody === "string" && !isWellFormedUtf8String(input.rawBody)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody contains invalid UTF-8 surrogate code units.",
    });
  }

  const maxBodyBytes =
    input.maxBodyBytes === undefined ? MAX_WEBHOOK_PAYLOAD_BYTES : input.maxBodyBytes;
  if (
    !Number.isSafeInteger(maxBodyBytes) ||
    maxBodyBytes < 1 ||
    maxBodyBytes > MAX_WEBHOOK_PAYLOAD_BYTES
  ) {
    return Object.freeze({
      valid: false,
      reason: "invalid_body",
      message: `maxBodyBytes must be an integer between 1 and ${MAX_WEBHOOK_PAYLOAD_BYTES}.`,
    });
  }

  if (
    (typeof input.rawBody === "string" && input.rawBody.length > maxBodyBytes) ||
    (input.rawBody instanceof Uint8Array && input.rawBody.byteLength > maxBodyBytes)
  ) {
    return Object.freeze({
      valid: false,
      reason: "payload_too_large",
      message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
    });
  }

  const rawBodyBuf = toRawBodyBuffer(input.rawBody);
  if (rawBodyBuf.byteLength > maxBodyBytes) {
    return Object.freeze({
      valid: false,
      reason: "payload_too_large",
      message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
    });
  }

  const toleranceSeconds =
    input.toleranceSeconds === undefined
      ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS
      : input.toleranceSeconds;
  if (
    typeof toleranceSeconds !== "number" ||
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return Object.freeze({
      valid: false,
      reason: "invalid_tolerance",
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    });
  }

  const nowSeconds =
    input.nowSeconds === undefined ? Math.floor(Date.now() / 1000) : input.nowSeconds;
  if (
    typeof nowSeconds !== "number" ||
    !Number.isSafeInteger(nowSeconds) ||
    nowSeconds <= 0 ||
    nowSeconds > MAX_SERVER_TIME_SECONDS
  ) {
    return Object.freeze({
      valid: false,
      reason: "invalid_timestamp",
      message: "Reference Unix timestamp must be a positive safe integer.",
    });
  }

  let rawHeader: string;
  const hasHeaders = input.headers !== undefined && input.headers !== null;
  const extractedFromHeaders = hasHeaders ? extractWebhookSignatureHeader(input.headers) : null;

  // Always enforce header-bag security checks (forbidden legacy aliases / duplicate headers) even when signatureHeader is also passed.
  if (
    extractedFromHeaders !== null &&
    !extractedFromHeaders.ok &&
    (extractedFromHeaders.reason === "forbidden_legacy_header" ||
      extractedFromHeaders.reason === "duplicate_header" ||
      extractedFromHeaders.reason === "malformed_header")
  ) {
    return Object.freeze({
      valid: false,
      reason: extractedFromHeaders.reason,
      message: extractedFromHeaders.message,
    });
  }

  if (input.signatureHeader !== undefined && input.signatureHeader !== null) {
    if (typeof input.signatureHeader !== "string" || input.signatureHeader.trim() === "") {
      return Object.freeze({
        valid: false,
        reason: "missing_signature",
        message: `Missing ${WEBHOOK_SIGNATURE_HEADER} header.`,
      });
    }
    if (
      extractedFromHeaders !== null &&
      extractedFromHeaders.ok &&
      extractedFromHeaders.value !== input.signatureHeader
    ) {
      return Object.freeze({
        valid: false,
        reason: "duplicate_header",
        message: `Conflicting ${WEBHOOK_SIGNATURE_HEADER} values between signatureHeader and headers.`,
      });
    }
    rawHeader = input.signatureHeader;
  } else {
    const extracted = extractedFromHeaders ?? extractWebhookSignatureHeader(input.headers);
    if (!extracted.ok) {
      return Object.freeze({
        valid: false,
        reason: extracted.reason,
        message: extracted.message,
      });
    }
    rawHeader = extracted.value;
  }

  const parsed = parseWebhookSignatureHeader(rawHeader);
  if (!parsed) {
    return Object.freeze({
      valid: false,
      reason: "malformed_header",
      message: `Malformed ${WEBHOOK_SIGNATURE_HEADER} header (expected t={unix},v1={64-lower-hex}).`,
    });
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  if (skewSeconds > toleranceSeconds) {
    return Object.freeze({
      valid: false,
      reason: "timestamp_skew",
      message: `Webhook timestamp skew (${skewSeconds}s) exceeds tolerance (${toleranceSeconds}s).`,
      timestamp: parsed.timestamp,
      skewSeconds,
    });
  }

  const signedPayload = Buffer.concat([Buffer.from(`${parsed.timestamp}.`, "utf8"), rawBodyBuf]);
  const candidateBuffers = parsed.signatures.map((sig) => Buffer.from(sig, "hex"));

  const candidateSecrets = collectCandidateSecrets(input.secret, input.previousSecret);
  if (!candidateSecrets) {
    // Perform constant-time dummy work before failing closed on missing secret.
    const dummyExpected = createHmac("sha256", DUMMY_TIMING_HMAC_KEY)
      .update(signedPayload)
      .digest();
    for (const candidateBuf of candidateBuffers) {
      if (candidateBuf.byteLength === dummyExpected.byteLength) {
        timingSafeEqual(dummyExpected, candidateBuf);
      }
    }
    return Object.freeze({
      valid: false,
      reason: "empty_secret",
      message: "Webhook signing secret is required.",
      timestamp: parsed.timestamp,
      skewSeconds,
    });
  }

  let matchedIndex = -1;
  let matchedSecretIndex = -1;

  // Constant-time evaluation over ALL (secret, v1) pairs with ZERO early exit.
  for (let secretIndex = 0; secretIndex < candidateSecrets.length; secretIndex += 1) {
    const expectedBuf = createHmac("sha256", Buffer.from(candidateSecrets[secretIndex]!, "utf8"))
      .update(signedPayload)
      .digest();

    for (let sigIndex = 0; sigIndex < candidateBuffers.length; sigIndex += 1) {
      const candidateBuf = candidateBuffers[sigIndex]!;
      const isMatch =
        candidateBuf.byteLength === expectedBuf.byteLength &&
        timingSafeEqual(expectedBuf, candidateBuf);
      if (isMatch && matchedIndex === -1) {
        matchedIndex = sigIndex;
        matchedSecretIndex = secretIndex;
      }
    }
  }

  if (matchedIndex !== -1) {
    return Object.freeze({
      valid: true,
      timestamp: parsed.timestamp,
      matchedIndex,
      matchedSecretIndex,
      signatureCount: parsed.signatures.length,
      skewSeconds,
    });
  }

  return Object.freeze({
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: parsed.timestamp,
    skewSeconds,
  });
}

/**
 * Verifies the `X-Webhook-Signature` HMAC over raw bytes FIRST, then strictly decodes UTF-8,
 * parses JSON safely (rejecting prototype-polluting keys and deep nesting), and validates the
 * Paymos webhook envelope (`event_id`, `event_type`, `version`, `occurred_at`, `data`).
 */
export function verifyAndParseWebhook<TData = Record<string, unknown>>(
  input: VerifyWebhookSignatureInput,
): VerifyAndParseWebhookResult<TData> {
  const redactionList: (string | null | undefined)[] = [];
  if (input && typeof input === "object") {
    if (typeof input.secret === "string") {
      redactionList.push(input.secret);
    } else if (Array.isArray(input.secret)) {
      for (const s of input.secret) redactionList.push(s);
    }
    if (typeof input.previousSecret === "string") {
      redactionList.push(input.previousSecret);
    }
    if (typeof input.signatureHeader === "string") {
      redactionList.push(input.signatureHeader);
    }
  }

  const verification = verifyWebhookSignature(input);
  if (!verification.valid) {
    return Object.freeze({
      ok: false,
      stage: "signature",
      reason: verification.reason,
      message: redactAndTruncate(verification.message, 240, redactionList),
    });
  }

  let jsonText: string;
  if (typeof input.rawBody === "string") {
    jsonText = input.rawBody;
  } else {
    try {
      jsonText = fatalUtf8Decoder.decode(input.rawBody);
    } catch {
      return Object.freeze({
        ok: false,
        stage: "payload",
        reason: "invalid_utf8",
        message: "Webhook payload is not valid UTF-8.",
      });
    }
  }

  let parsed: unknown;
  try {
    parsed = safeJsonParse(jsonText);
  } catch (err) {
    if (err instanceof UnsafeJsonKeyError) {
      return Object.freeze({
        ok: false,
        stage: "payload",
        reason: "unsafe_json_payload",
        message: "Webhook JSON payload contains forbidden prototype-polluting keys.",
      });
    }
    if (err instanceof JsonNestingDepthError) {
      return Object.freeze({
        ok: false,
        stage: "payload",
        reason: "invalid_json",
        message: "Webhook JSON payload exceeds maximum allowed nesting depth.",
      });
    }
    return Object.freeze({
      ok: false,
      stage: "payload",
      reason: "invalid_json",
      message: "Webhook payload is not valid JSON.",
    });
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return Object.freeze({
      ok: false,
      stage: "payload",
      reason: "invalid_envelope",
      message: "Webhook payload root must be a JSON object.",
    });
  }

  if (hasUnsafeOwnKeys(parsed)) {
    return Object.freeze({
      ok: false,
      stage: "payload",
      reason: "unsafe_json_payload",
      message: "Webhook JSON payload contains forbidden prototype-polluting keys.",
    });
  }

  const record = parsed as Record<string, unknown>;
  const rawEventId = typeof record.event_id === "string" ? record.event_id : "";
  const rawEventType = typeof record.event_type === "string" ? record.event_type : "";
  const eventId = rawEventId.trim();
  const eventType = rawEventType.trim();

  if (
    eventId === "" ||
    eventType === "" ||
    CONTROL_CHARS_RE.test(rawEventId) ||
    CONTROL_CHARS_RE.test(rawEventType) ||
    typeof record.version !== "number" ||
    !Number.isSafeInteger(record.version) ||
    record.version < 1 ||
    typeof record.occurred_at !== "number" ||
    !Number.isSafeInteger(record.occurred_at) ||
    record.occurred_at <= 0 ||
    record.occurred_at > MAX_SERVER_TIME_SECONDS ||
    record.data === null ||
    typeof record.data !== "object" ||
    Array.isArray(record.data)
  ) {
    return Object.freeze({
      ok: false,
      stage: "payload",
      reason: "invalid_envelope",
      message:
        "Webhook payload must include non-blank event_id and event_type without control characters, positive integer version, positive occurred_at, and object data.",
    });
  }

  return Object.freeze({
    ok: true,
    verification,
    event: Object.freeze({
      event_id: eventId,
      event_type: eventType,
      known_event_type: isPaymosWebhookEvent(eventType),
      version: record.version,
      occurred_at: record.occurred_at,
      data: record.data as TData,
    }),
  });
}
