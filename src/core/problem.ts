import {
  getHttpErrorCategory,
  PAYMOS_PROBLEM_TYPE_BASE,
  type PaymosHttpErrorCategory,
} from "./catalog.js";

export const REDACTED = "[REDACTED]" as const;
export const DEFAULT_TRUNCATE_LENGTH = 240;
export const MIN_EXPLICIT_SECRET_LENGTH = 6;
export const DEFAULT_MAX_JSON_DEPTH = 64;

/** Canonical RFC 9457 ProblemDetails HTTP response headers. */
export const PROBLEM_JSON_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Content-Type": "application/problem+json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
});

export interface ProblemErrorItem {
  readonly code: string;
  readonly field?: string | null;
  readonly message: string;
}

export interface ProblemDetails {
  readonly type: string;
  readonly title: string;
  readonly status: number;
  readonly detail: string;
  readonly code?: string;
  readonly instance?: string;
  readonly field?: string | null;
  readonly errors?: readonly ProblemErrorItem[];
  readonly trace_id?: string;
  readonly category?: PaymosHttpErrorCategory;
}

export interface CreateProblemDetailsInput {
  readonly status: number;
  readonly code: string;
  readonly title: string;
  readonly detail: string;
  readonly field?: string | null;
  readonly errors?: readonly ProblemErrorItem[];
  readonly instance?: string;
  readonly traceId?: string;
}

export interface ParseProblemDetailsOptions {
  readonly secrets?: readonly (string | null | undefined)[];
  readonly maxBodyBytes?: number;
}

export interface PaymosErrorOptions {
  readonly code?: string;
  readonly secrets?: readonly (string | null | undefined)[];
}

const MAX_DECODE_PASSES = 6;
const MAX_UNICODE_BRACE_HEX_LEN = 16;
const MAX_PROBLEM_BODY_BYTES = 65_536;
const MAX_PROBLEM_STRING_LEN = 512;
const MAX_PROBLEM_CODE_LEN = 128;
const MAX_PROBLEM_ERRORS = 50;

const CONTROL_AND_LINE_SEP_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g;
const SAFE_CODE_RE = /^[a-z0-9_.-]{1,64}$/;
const PROBLEM_URI_DISALLOWED_RE = /[\u0000-\u0020\u007f-\uffff\\<>"'`]/;
const PROBLEM_URI_TRAVERSAL_RE = /%(?:25|2e|2f|5c)/i;
const FORBIDDEN_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);
const SENSITIVE_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-webhook-signature|x-.*(?:secret|token|key|signature))$/i;

// Strictly linear O(N) ReDoS-safe patterns (flat disjoint token classes, zero nested quantifiers).
// Printable-ASCII credential character class excluding whitespace, quotes, backslashes, brackets, `,`, `;`, and `:`.
// 1. `HMAC-SHA256 <key>:<sig>` or `HMAC-SHA256+<key>:<sig>` (handles whitespace, decoded %09/%0A, and `+`).
const AUTH_HEADER_TOKEN_RE =
  /\b(HMAC-SHA256)([ \t\r\n]+|\+)((?:\[REDACTED\]|[\x21\x23-\x26\x2a\x2b\x2d-\x39\x3d\x3f-\x5a\x5e\x5f\x61-\x7a\x7c\x7e]+):(?:\[REDACTED\]|[\x21\x23-\x26\x2a\x2b\x2d-\x39\x3d\x3f-\x5a\x5e\x5f\x61-\x7a\x7c\x7e]+))/gi;

// 2. O(N) redaction for Bearer and Basic credential tokens (preserves `Basic realm="..."`).
const BEARER_AUTH_TOKEN_RE =
  /\b(Bearer)([ \t\r\n]+|\+)([\x21\x23-\x26\x2a\x2b\x2d-\x3a\x3d\x3f-\x5a\x5e\x5f\x61-\x7a\x7c\x7e]+)/gi;
const BASIC_AUTH_TOKEN_RE =
  /\b(Basic)([ \t\r\n]+|\+)([\x21\x23-\x26\x2a\x2b\x2d-\x3a\x3d\x3f-\x5a\x5e\x5f\x61-\x7a\x7c\x7e]+)/gi;
const BASIC_REALM_PREFIX_RE = /^realm=/i;

// 3. Webhook signatures: `v1=<16+ hex>` (unbounded length, case-insensitive) and `t=<unix>,v1=<token>[,v1=...]` forms.
const WEBHOOK_V1_HEX_RE =
  /(^|[^A-Za-z0-9_])(v1[ \t]*=[ \t]*)([0-9a-f]{16,})(?![0-9a-f])/gi;
const WEBHOOK_TV1_HEADER_RE =
  /\b(t[ \t]*=[ \t]*[0-9]{1,12})((?:[ \t]*,[ \t]*v1[ \t]*=[ \t]*[\x21\x23-\x26\x2a\x2b\x2d-\x3a\x3d\x3f-\x5a\x5e\x5f\x61-\x7a\x7c\x7e]+)+)/gi;

// 4. Paymos credential prefixes (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`) with printable-ASCII symbols;
//    explicit all-`*` masks such as `pk_test_****` and `whsec_****` are preserved in the match handler.
const SECRET_TOKEN_RE =
  /(?:((?:pk|rk|sk|rs)_(?:live|test)_)|((?:whsec|wgt)_))([\x21\x23-\x26\x2a\x2b\x2d-\x39\x3d\x3f-\x5a\x5e\x5f\x61-\x7a\x7c\x7e]{3,})/gi;

const MASK_STARS_ONLY_RE = /^\*+$/;
const TRAILING_SENTENCE_PUNCT_RE = /[.?:]+$/;

interface DecodedState {
  readonly text: string;
  readonly starts: readonly number[];
  readonly ends: readonly number[];
}

interface Span {
  start: number;
  end: number;
}

export class UnsafeJsonKeyError extends Error {
  readonly forbiddenKey: string;

  constructor(key: string) {
    super(`Forbidden prototype-polluting key '${key}' is not allowed in JSON payloads.`);
    this.name = "UnsafeJsonKeyError";
    this.forbiddenKey = key;
  }
}

export class JsonNestingDepthError extends Error {
  readonly maxDepth: number;

  constructor(maxDepth: number) {
    super(`JSON nesting depth exceeds maximum allowed depth (${maxDepth}).`);
    this.name = "JsonNestingDepthError";
    this.maxDepth = maxDepth;
  }
}

/**
 * Checks whether a JS string contains only well-formed UTF-16 code units (no lone surrogates).
 */
export function isWellFormedUtf8String(value: unknown): value is string {
  if (typeof value !== "string") return false;
  if (typeof value.isWellFormed === "function") {
    return value.isWellFormed();
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= value.length) return false;
      const next = value.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return false;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

/**
 * Locale-independent ASCII lowercasing.
 */
export function toAsciiLowerCase(input: string): string {
  if (typeof input !== "string" || input.length === 0) return "";
  let out = "";
  let last = 0;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x41 && code <= 0x5a) {
      if (i > last) out += input.slice(last, i);
      out += String.fromCharCode(code + 0x20);
      last = i + 1;
    }
  }
  if (last === 0) return input;
  if (last < input.length) out += input.slice(last);
  return out;
}

function isHexDigit(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

function isAsciiWordChar(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x5f
  );
}

function isPrintableAsciiCodePoint(cp: number): boolean {
  return cp >= 0x20 && cp <= 0x7e;
}

function isControlCodePoint(cp: number): boolean {
  return (cp >= 0x00 && cp <= 0x1f) || (cp >= 0x7f && cp <= 0x9f);
}

function decodeCodePointForScanning(cp: number): string | null {
  if (cp < 0 || cp > 0x10ffff) {
    return null;
  }
  if (isPrintableAsciiCodePoint(cp)) {
    return String.fromCharCode(cp);
  }
  if (cp === 0x09 || cp === 0x0a || cp === 0x0d) {
    return String.fromCharCode(cp);
  }
  if (isControlCodePoint(cp)) {
    return " ";
  }
  return null;
}

function parseHexSlice(str: string, start: number, len: number): number {
  if (start < 0 || start + len > str.length) return -1;
  for (let i = 0; i < len; i += 1) {
    if (!isHexDigit(str.charCodeAt(start + i))) return -1;
  }
  return Number.parseInt(str.slice(start, start + len), 16);
}

function parseUnicodeBraceCodePoint(str: string, start: number, len: number): number {
  if (start < 0 || len < 1 || len > MAX_UNICODE_BRACE_HEX_LEN || start + len > str.length) {
    return -1;
  }
  for (let i = 0; i < len; i += 1) {
    if (!isHexDigit(str.charCodeAt(start + i))) return -1;
  }
  let firstNonZero = start;
  const end = start + len;
  while (firstNonZero < end - 1 && str.charCodeAt(firstNonZero) === 0x30) {
    firstNonZero += 1;
  }
  const trimmedHex = str.slice(firstNonZero, end);
  if (trimmedHex.length > 6) {
    return -1;
  }
  const cp = Number.parseInt(trimmedHex, 16);
  return cp <= 0x10ffff ? cp : -1;
}

function trimTrailingSentenceLength(token: string): number {
  const match = TRAILING_SENTENCE_PUNCT_RE.exec(token);
  return match ? token.length - match[0].length : token.length;
}

function isSecretStartBoundary(str: string, idx: number): boolean {
  if (idx <= 0) return true;
  const prevCode = str.charCodeAt(idx - 1);
  if (!isAsciiWordChar(prevCode)) return true;

  if (
    idx >= 2 &&
    str.charCodeAt(idx - 2) === 0x5c &&
    (prevCode === 0x6e ||
      prevCode === 0x72 ||
      prevCode === 0x74 ||
      prevCode === 0x62 ||
      prevCode === 0x66)
  ) {
    return true;
  }

  if (idx >= 3 && str.charCodeAt(idx - 3) === 0x25) {
    const cp = parseHexSlice(str, idx - 2, 2);
    if (cp >= 0 && isControlCodePoint(cp)) return true;
  }

  if (idx >= 4 && str.charCodeAt(idx - 4) === 0x5c && str.charCodeAt(idx - 3) === 0x78) {
    const cp = parseHexSlice(str, idx - 2, 2);
    if (cp >= 0 && isControlCodePoint(cp)) return true;
  }

  if (idx >= 6 && str.charCodeAt(idx - 6) === 0x5c && str.charCodeAt(idx - 5) === 0x75) {
    const cp = parseHexSlice(str, idx - 4, 4);
    if (cp >= 0 && isControlCodePoint(cp)) return true;
  }

  return false;
}

function decodeOnePass(state: DecodedState): { state: DecodedState; changed: boolean } {
  const { text, starts, ends } = state;
  const len = text.length;
  const outChars: string[] = [];
  const outStarts: number[] = [];
  const outEnds: number[] = [];
  let changed = false;
  let i = 0;

  while (i < len) {
    const ch = text.charCodeAt(i);

    if (ch === 0x5c) {
      let j = i;
      while (j < len && text.charCodeAt(j) === 0x5c) {
        j += 1;
      }

      if (j < len) {
        const nextCh = text.charCodeAt(j);

        if (nextCh === 0x2f) {
          outChars.push("/");
          outStarts.push(starts[i]!);
          outEnds.push(ends[j]!);
          changed = true;
          i = j + 1;
          continue;
        }

        // JSON single-letter control escapes: \n, \r, \t, \b, \f.
        if (
          nextCh === 0x6e ||
          nextCh === 0x72 ||
          nextCh === 0x74 ||
          nextCh === 0x62 ||
          nextCh === 0x66
        ) {
          const decodedEscape =
            nextCh === 0x6e
              ? "\n"
              : nextCh === 0x72
                ? "\r"
                : nextCh === 0x74
                  ? "\t"
                  : " ";
          outChars.push(decodedEscape);
          outStarts.push(starts[i]!);
          outEnds.push(ends[j]!);
          changed = true;
          i = j + 1;
          continue;
        }

        if (nextCh === 0x78 && j + 2 < len) {
          const cp = parseHexSlice(text, j + 1, 2);
          const decodedChar = cp >= 0 ? decodeCodePointForScanning(cp) : null;
          if (decodedChar !== null) {
            outChars.push(decodedChar);
            outStarts.push(starts[i]!);
            outEnds.push(ends[j + 2]!);
            changed = true;
            i = j + 3;
            continue;
          }
        }

        if (nextCh === 0x75 && j + 2 < len && text.charCodeAt(j + 1) === 0x7b) {
          let closeIdx = -1;
          const maxClose = Math.min(len - 1, j + 2 + MAX_UNICODE_BRACE_HEX_LEN);
          for (let k = j + 2; k <= maxClose; k += 1) {
            if (text.charCodeAt(k) === 0x7d) {
              closeIdx = k;
              break;
            }
          }
          const hexLen = closeIdx - (j + 2);
          if (closeIdx !== -1 && hexLen >= 1 && hexLen <= MAX_UNICODE_BRACE_HEX_LEN) {
            const cp = parseUnicodeBraceCodePoint(text, j + 2, hexLen);
            const decodedChar = cp >= 0 ? decodeCodePointForScanning(cp) : null;
            if (decodedChar !== null) {
              outChars.push(decodedChar);
              outStarts.push(starts[i]!);
              outEnds.push(ends[closeIdx]!);
              changed = true;
              i = closeIdx + 1;
              continue;
            }
          }
        }

        if (nextCh === 0x75 && j + 4 < len) {
          const cp = parseHexSlice(text, j + 1, 4);
          const decodedChar = cp >= 0 ? decodeCodePointForScanning(cp) : null;
          if (decodedChar !== null) {
            outChars.push(decodedChar);
            outStarts.push(starts[i]!);
            outEnds.push(ends[j + 4]!);
            changed = true;
            i = j + 5;
            continue;
          }
        }
      }

      for (let k = i; k < j; k += 1) {
        outChars.push("\\");
        outStarts.push(starts[k]!);
        outEnds.push(ends[k]!);
      }
      i = j;
      continue;
    }

    if (ch === 0x25 && i + 2 < len) {
      const cp = parseHexSlice(text, i + 1, 2);
      const decodedChar = cp >= 0 ? decodeCodePointForScanning(cp) : null;
      if (decodedChar !== null) {
        outChars.push(decodedChar);
        outStarts.push(starts[i]!);
        outEnds.push(ends[i + 2]!);
        changed = true;
        i += 3;
        continue;
      }
    }

    outChars.push(text[i]!);
    outStarts.push(starts[i]!);
    outEnds.push(ends[i]!);
    i += 1;
  }

  return {
    state: {
      text: outChars.join(""),
      starts: outStarts,
      ends: outEnds,
    },
    changed,
  };
}

function buildDecodedStates(input: string): DecodedState[] {
  const len = input.length;
  const starts = new Array<number>(len);
  const ends = new Array<number>(len);
  for (let i = 0; i < len; i += 1) {
    starts[i] = i;
    ends[i] = i + 1;
  }

  const initial: DecodedState = { text: input, starts, ends };
  const states: DecodedState[] = [initial];

  if (!input.includes("\\") && !input.includes("%")) {
    return states;
  }

  let current = initial;
  for (let pass = 0; pass < MAX_DECODE_PASSES; pass += 1) {
    const result = decodeOnePass(current);
    if (!result.changed) break;
    current = result.state;
    states.push(current);
  }
  return states;
}

function isSafeExplicitSecretVariant(candidate: string): boolean {
  if (candidate.length < MIN_EXPLICIT_SECRET_LENGTH) {
    return false;
  }
  if (candidate === REDACTED || REDACTED.includes(candidate)) {
    return false;
  }
  return true;
}

function sortUniqueSecrets(secrets?: readonly (string | null | undefined)[]): string[] {
  if (!Array.isArray(secrets) || secrets.length === 0) return [];
  const unique = new Set<string>();
  for (const secret of secrets) {
    if (typeof secret === "string" && isSafeExplicitSecretVariant(secret)) {
      unique.add(secret);
    }
  }
  return [...unique].sort((a, b) => b.length - a.length);
}

function safeEncodeURIComponent(value: string): string | null {
  if (!isWellFormedUtf8String(value)) return null;
  try {
    return encodeURIComponent(value);
  } catch {
    return null;
  }
}

function safeRfc3986EncodeSecret(value: string): string | null {
  const encoded = safeEncodeURIComponent(value);
  if (encoded === null) return null;
  return encoded.replace(
    /[!'()*]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function collectSubstringSpans(
  haystack: string,
  needle: string,
  caseInsensitive: boolean,
  starts: readonly number[],
  ends: readonly number[],
  spans: Span[],
): void {
  if (needle.length === 0 || needle.length > haystack.length) return;
  const searchHaystack = caseInsensitive ? toAsciiLowerCase(haystack) : haystack;
  const searchNeedle = caseInsensitive ? toAsciiLowerCase(needle) : needle;
  let pos = 0;
  while (pos <= searchHaystack.length - searchNeedle.length) {
    const idx = searchHaystack.indexOf(searchNeedle, pos);
    if (idx === -1) break;
    const endIdx = idx + searchNeedle.length - 1;
    if (idx >= 0 && endIdx >= idx && endIdx < starts.length && endIdx < ends.length) {
      const start = starts[idx]!;
      const end = ends[endIdx]!;
      if (Number.isFinite(start) && Number.isFinite(end) && end > start) {
        spans.push({ start, end });
      }
    }
    pos = idx + searchNeedle.length;
  }
}

function collectMatchSpansOnState(
  state: DecodedState,
  sortedSecrets: readonly string[],
  spans: Span[],
): void {
  const { text, starts, ends } = state;

  for (const secret of sortedSecrets) {
    collectSubstringSpans(text, secret, false, starts, ends, spans);
    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    if (jsonEscaped !== secret && isSafeExplicitSecretVariant(jsonEscaped)) {
      collectSubstringSpans(text, jsonEscaped, false, starts, ends, spans);
      if (jsonEscaped.includes("/")) {
        const slashEscapedJson = jsonEscaped.split("/").join("\\/");
        if (isSafeExplicitSecretVariant(slashEscapedJson)) {
          collectSubstringSpans(text, slashEscapedJson, false, starts, ends, spans);
        }
      }
    }
    if (secret.includes("/")) {
      const slashEscaped = secret.split("/").join("\\/");
      if (isSafeExplicitSecretVariant(slashEscaped)) {
        collectSubstringSpans(text, slashEscaped, false, starts, ends, spans);
      }
    }
    const urlEncoded = safeEncodeURIComponent(secret);
    if (urlEncoded !== null && urlEncoded !== secret && isSafeExplicitSecretVariant(urlEncoded)) {
      collectSubstringSpans(text, urlEncoded, true, starts, ends, spans);
    }
    const rfc3986 = safeRfc3986EncodeSecret(secret);
    if (
      rfc3986 !== null &&
      rfc3986 !== urlEncoded &&
      rfc3986 !== secret &&
      isSafeExplicitSecretVariant(rfc3986)
    ) {
      collectSubstringSpans(text, rfc3986, true, starts, ends, spans);
    }
  }

  AUTH_HEADER_TOKEN_RE.lastIndex = 0;
  for (
    let match = AUTH_HEADER_TOKEN_RE.exec(text);
    match !== null;
    match = AUTH_HEADER_TOKEN_RE.exec(text)
  ) {
    const scheme = match[1]!;
    const sep = match[2]!;
    const credential = match[3]!;
    const trimmedLen = trimTrailingSentenceLength(credential);
    if (trimmedLen > 0) {
      const tokenStart = match.index + scheme.length + sep.length;
      const tokenEnd = tokenStart + trimmedLen - 1;
      spans.push({ start: starts[tokenStart]!, end: ends[tokenEnd]! });
    }
  }

  BEARER_AUTH_TOKEN_RE.lastIndex = 0;
  for (
    let match = BEARER_AUTH_TOKEN_RE.exec(text);
    match !== null;
    match = BEARER_AUTH_TOKEN_RE.exec(text)
  ) {
    const scheme = match[1]!;
    const sep = match[2]!;
    const token = match[3]!;
    const trimmedLen = trimTrailingSentenceLength(token);
    if (trimmedLen > 0) {
      const tokenStart = match.index + scheme.length + sep.length;
      const tokenEnd = tokenStart + trimmedLen - 1;
      spans.push({ start: starts[tokenStart]!, end: ends[tokenEnd]! });
    }
  }

  BASIC_AUTH_TOKEN_RE.lastIndex = 0;
  for (
    let match = BASIC_AUTH_TOKEN_RE.exec(text);
    match !== null;
    match = BASIC_AUTH_TOKEN_RE.exec(text)
  ) {
    const scheme = match[1]!;
    const sep = match[2]!;
    const token = match[3]!;
    if (BASIC_REALM_PREFIX_RE.test(token)) {
      continue;
    }
    const trimmedLen = trimTrailingSentenceLength(token);
    if (trimmedLen > 0) {
      const tokenStart = match.index + scheme.length + sep.length;
      const tokenEnd = tokenStart + trimmedLen - 1;
      spans.push({ start: starts[tokenStart]!, end: ends[tokenEnd]! });
    }
  }

  WEBHOOK_V1_HEX_RE.lastIndex = 0;
  for (
    let match = WEBHOOK_V1_HEX_RE.exec(text);
    match !== null;
    match = WEBHOOK_V1_HEX_RE.exec(text)
  ) {
    const lead = match[1]!;
    const keyEq = match[2]!;
    const digest = match[3]!;
    const valueStart = match.index + lead.length + keyEq.length;
    const valueEnd = valueStart + digest.length - 1;
    spans.push({ start: starts[valueStart]!, end: ends[valueEnd]! });
  }

  WEBHOOK_TV1_HEADER_RE.lastIndex = 0;
  for (
    let match = WEBHOOK_TV1_HEADER_RE.exec(text);
    match !== null;
    match = WEBHOOK_TV1_HEADER_RE.exec(text)
  ) {
    const tPart = match[1]!;
    const v1Block = match[2]!;
    let offset = match.index + tPart.length;
    for (const part of v1Block.split(",")) {
      if (part.length > 0) {
        const eqPos = part.indexOf("=");
        if (eqPos !== -1) {
          let valRelStart = eqPos + 1;
          while (
            valRelStart < part.length &&
            (part.charCodeAt(valRelStart) === 0x20 || part.charCodeAt(valRelStart) === 0x09)
          ) {
            valRelStart += 1;
          }
          const rawVal = part.slice(valRelStart);
          const trimmedLen = trimTrailingSentenceLength(rawVal);
          if (trimmedLen >= 3) {
            const valueStart = offset + valRelStart;
            const valueEnd = valueStart + trimmedLen - 1;
            spans.push({ start: starts[valueStart]!, end: ends[valueEnd]! });
          }
        }
      }
      offset += part.length + 1;
    }
  }

  SECRET_TOKEN_RE.lastIndex = 0;
  for (
    let match = SECRET_TOKEN_RE.exec(text);
    match !== null;
    match = SECRET_TOKEN_RE.exec(text)
  ) {
    const matchStart = match.index;
    if (!isSecretStartBoundary(text, matchStart)) {
      continue;
    }
    const prefix = match[1] ?? match[2] ?? "";
    const rawPayload = match[3]!;
    let effectivePayloadLen = trimTrailingSentenceLength(rawPayload);

    // Preserve markdown `**pk_live_...**` closing delimiter when paired with leading `**`.
    if (
      matchStart >= 2 &&
      text.slice(matchStart - 2, matchStart) === "**" &&
      effectivePayloadLen >= 5 &&
      rawPayload.slice(effectivePayloadLen - 2, effectivePayloadLen) === "**"
    ) {
      effectivePayloadLen -= 2;
    }

    if (effectivePayloadLen < 3) {
      continue;
    }
    const effectivePayload = rawPayload.slice(0, effectivePayloadLen);
    if (MASK_STARS_ONLY_RE.test(effectivePayload)) {
      continue;
    }

    const matchEnd = matchStart + prefix.length + effectivePayloadLen - 1;
    spans.push({ start: starts[matchStart]!, end: ends[matchEnd]! });
  }
}

function mergeSpans(spans: readonly Span[]): Span[] {
  const valid: Span[] = [];
  for (const s of spans) {
    if (Number.isFinite(s.start) && Number.isFinite(s.end) && s.start >= 0 && s.end > s.start) {
      valid.push({ start: s.start, end: s.end });
    }
  }
  if (valid.length <= 1) return valid;
  valid.sort((a, b) => (a.start !== b.start ? a.start - b.start : b.end - a.end));
  const merged: Span[] = [valid[0]!];
  for (let i = 1; i < valid.length; i += 1) {
    const current = valid[i]!;
    const last = merged[merged.length - 1]!;
    if (current.start <= last.end) {
      if (current.end > last.end) {
        last.end = current.end;
      }
    } else {
      merged.push({ start: current.start, end: current.end });
    }
  }
  return merged;
}

/**
 * Scrubs C0 (0x00..0x1f), DEL (0x7f), C1 (0x80..0x9f), and Unicode line/paragraph
 * separators (`\u2028`, `\u2029`) to prevent log and header injection.
 */
export function scrubControlChars(input: string): string {
  if (typeof input !== "string" || input.length === 0) return "";
  return input.replace(CONTROL_AND_LINE_SEP_RE, " ").trim();
}

/**
 * Fail-closed O(N) redactor for explicit secrets and credential tokens
 * (`pk_*`, `rk_*`, `sk_*`, `rs_*`, `whsec_*`, `wgt_*`, `HMAC-SHA256 key:sig`,
 * `Bearer` / `Basic` tokens preserving `Basic realm="..."`, and `t=...,v1=...`
 * webhook signatures) across raw, multi-pass `%XX`, JSON `\n`/`\r`/`\t`/`\b`/`\f`,
 * `\u00XX`, `\u{...}` (up to 16 hex digits), `\xXX`, `\/`, and control-byte prefix encodings.
 */
export function redactSecrets(
  input: string,
  extraSecrets?: readonly (string | null | undefined)[],
): string {
  if (typeof input !== "string" || input.length === 0) return "";

  const sortedSecrets = sortUniqueSecrets(extraSecrets);
  const states = buildDecodedStates(input);
  const spans: Span[] = [];

  for (const state of states) {
    collectMatchSpansOnState(state, sortedSecrets, spans);
  }

  if (spans.length === 0) {
    return input;
  }

  const merged = mergeSpans(spans);
  if (merged.length === 0) {
    return input;
  }

  let out = "";
  let cursor = 0;
  for (const span of merged) {
    if (span.start > cursor) {
      out += input.slice(cursor, span.start);
    }
    out += REDACTED;
    cursor = span.end;
  }
  if (cursor < input.length) {
    out += input.slice(cursor);
  }
  return out;
}

/**
 * ALWAYS redacts secrets and scrubs control characters BEFORE applying truncation,
 * guaranteeing that secrets straddling a truncation boundary are never partially exposed,
 * `[REDACTED]` markers are never sliced in half, UTF-16 surrogate pairs are never split,
 * and output length is strictly clamped to `maxLength` even when `maxLength < 4`.
 */
export function redactAndTruncate(
  input: string,
  maxLength?: number,
  extraSecrets?: readonly (string | null | undefined)[],
): string {
  if (typeof input !== "string" || input.length === 0) return "";

  const limit =
    maxLength === undefined
      ? DEFAULT_TRUNCATE_LENGTH
      : typeof maxLength === "number" && Number.isSafeInteger(maxLength)
        ? maxLength
        : DEFAULT_TRUNCATE_LENGTH;

  if (limit <= 0) {
    return "";
  }

  const cleaned = scrubControlChars(redactSecrets(input, extraSecrets));
  if (cleaned.length <= limit) {
    return cleaned;
  }

  if (limit < 4) {
    return ".".repeat(limit);
  }

  let cut = limit - 3;

  // Never split a `[REDACTED]` marker across the truncation boundary.
  let searchPos = 0;
  while (searchPos < cut) {
    const idx = cleaned.indexOf(REDACTED, searchPos);
    if (idx === -1 || idx >= cut) break;
    if (idx < cut && cut < idx + REDACTED.length) {
      cut = idx;
      break;
    }
    searchPos = idx + REDACTED.length;
  }

  // Never split a UTF-16 surrogate pair across the truncation boundary.
  if (
    cut > 0 &&
    cut < cleaned.length &&
    cleaned.charCodeAt(cut - 1) >= 0xd800 &&
    cleaned.charCodeAt(cut - 1) <= 0xdbff &&
    cleaned.charCodeAt(cut) >= 0xdc00 &&
    cleaned.charCodeAt(cut) <= 0xdfff
  ) {
    cut -= 1;
  }

  if (cut <= 0) {
    return "...";
  }
  return `${cleaned.slice(0, cut)}...`;
}

/**
 * Redacts sensitive HTTP headers (`Authorization`, `X-Webhook-Signature`, cookies, etc.)
 * and sanitizes remaining header values for safe diagnostics.
 */
export function sanitizeHeaders(
  headers:
    | Headers
    | Readonly<Record<string, string | readonly string[] | undefined>>
    | null
    | undefined,
  extraSecrets?: readonly (string | null | undefined)[],
): Record<string, string | string[]> {
  const safe: Record<string, string | string[]> = Object.create(null) as Record<
    string,
    string | string[]
  >;
  if (!headers || typeof headers !== "object") {
    return safe;
  }

  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    headers.forEach((value, key) => {
      safe[key] = SENSITIVE_HEADER_RE.test(key)
        ? REDACTED
        : redactAndTruncate(value, MAX_PROBLEM_STRING_LEN, extraSecrets);
    });
    return safe;
  }

  for (const [key, rawValue] of Object.entries(headers)) {
    if (SENSITIVE_HEADER_RE.test(key)) {
      safe[key] = REDACTED;
    } else if (Array.isArray(rawValue)) {
      safe[key] = rawValue.map((item) =>
        redactAndTruncate(String(item), MAX_PROBLEM_STRING_LEN, extraSecrets),
      );
    } else if (rawValue !== undefined) {
      safe[key] = redactAndTruncate(String(rawValue), MAX_PROBLEM_STRING_LEN, extraSecrets);
    }
  }
  return safe;
}

/**
 * Verifies JSON nesting depth does not exceed `maxDepth` before parsing.
 */
export function assertSafeJsonNestingDepth(
  jsonText: string,
  maxDepth = DEFAULT_MAX_JSON_DEPTH,
): void {
  if (typeof jsonText !== "string") {
    throw new TypeError("JSON input must be a string.");
  }
  let depth = 0;
  let inString = false;
  let escaped = false;

  for (let i = 0; i < jsonText.length; i += 1) {
    const code = jsonText.charCodeAt(i);
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (code === 0x5c) {
        escaped = true;
      } else if (code === 0x22) {
        inString = false;
      }
      continue;
    }

    if (code === 0x22) {
      inString = true;
      continue;
    }

    if (code === 0x7b || code === 0x5b) {
      depth += 1;
      if (depth > maxDepth) {
        throw new JsonNestingDepthError(maxDepth);
      }
    } else if (code === 0x7d || code === 0x5d) {
      if (depth > 0) {
        depth -= 1;
      }
    }
  }
}

/**
 * Safely parses JSON while enforcing nesting depth limits and rejecting
 * prototype-polluting keys (`__proto__`, `constructor`, `prototype`).
 */
export function safeJsonParse(jsonText: string, maxDepth = DEFAULT_MAX_JSON_DEPTH): unknown {
  assertSafeJsonNestingDepth(jsonText, maxDepth);
  return JSON.parse(jsonText, (key, value: unknown) => {
    if (key !== "" && FORBIDDEN_OBJECT_KEYS.has(key)) {
      throw new UnsafeJsonKeyError(key);
    }
    return value;
  });
}

/**
 * Recursively checks an object graph for prototype-polluting own keys or excessive depth.
 */
export function hasUnsafeOwnKeys(value: unknown, maxDepth = DEFAULT_MAX_JSON_DEPTH): boolean {
  const seen = new WeakSet<object>();

  function walk(node: unknown, depth: number): boolean {
    if (node === null || typeof node !== "object") {
      return false;
    }
    if (depth > maxDepth) {
      return true;
    }
    if (seen.has(node)) {
      return false;
    }
    seen.add(node);

    const keys = Object.getOwnPropertyNames(node);
    for (const key of keys) {
      if (FORBIDDEN_OBJECT_KEYS.has(key)) {
        return true;
      }
      if (Array.isArray(node) && key === "length") {
        continue;
      }
      if (walk((node as Record<string, unknown>)[key], depth + 1)) {
        return true;
      }
    }
    return false;
  }

  return walk(value, 0);
}

function sanitizeProblemTypeUri(
  rawType: unknown,
  secrets?: readonly (string | null | undefined)[],
): string {
  if (typeof rawType !== "string" || rawType === "about:blank") {
    return "about:blank";
  }
  if (
    rawType.length === 0 ||
    rawType.length > MAX_PROBLEM_STRING_LEN ||
    PROBLEM_URI_DISALLOWED_RE.test(rawType) ||
    !rawType.startsWith("https://paymos.io") ||
    rawType.includes("@") ||
    PROBLEM_URI_TRAVERSAL_RE.test(rawType)
  ) {
    return "about:blank";
  }

  const afterScheme = rawType.slice("https://".length);
  const sepIdx = afterScheme.search(/[/?#]/);
  const rawAuthority = sepIdx === -1 ? afterScheme : afterScheme.slice(0, sepIdx);
  if (rawAuthority !== "paymos.io") {
    return "about:blank";
  }

  const rawPathAndRest = sepIdx === -1 ? "/" : afterScheme.slice(sepIdx);
  const pathStopIdx = rawPathAndRest.search(/[?#]/);
  const rawPath = pathStopIdx === -1 ? rawPathAndRest : rawPathAndRest.slice(0, pathStopIdx);
  if (
    rawPath.includes("//") ||
    rawPath.split("/").some((segment) => segment === "." || segment === "..")
  ) {
    return "about:blank";
  }

  let parsed: URL;
  try {
    parsed = new URL(rawType);
  } catch {
    return "about:blank";
  }

  if (
    parsed.protocol !== "https:" ||
    parsed.hostname !== "paymos.io" ||
    parsed.port !== "" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.pathname.includes("//") ||
    parsed.pathname.split("/").some((segment) => segment === "." || segment === "..")
  ) {
    return "about:blank";
  }

  if (redactSecrets(rawType, secrets) !== rawType) {
    return "about:blank";
  }

  return rawType;
}

function sanitizeStrictCode(
  rawCode: unknown,
  secrets?: readonly (string | null | undefined)[],
): string | undefined {
  if (typeof rawCode !== "string" || !SAFE_CODE_RE.test(rawCode)) {
    return undefined;
  }
  if (redactSecrets(rawCode, secrets) !== rawCode) {
    return undefined;
  }
  return rawCode;
}

function sanitizeProblemErrorItems(
  rawErrors: readonly unknown[],
  secrets?: readonly (string | null | undefined)[],
): readonly ProblemErrorItem[] {
  const cleaned: ProblemErrorItem[] = [];
  for (const item of rawErrors.slice(0, MAX_PROBLEM_ERRORS)) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) {
      continue;
    }
    const entry = item as Record<string, unknown>;
    const itemCode = sanitizeStrictCode(entry.code, secrets) ?? "";
    const itemMessage =
      typeof entry.message === "string"
        ? redactAndTruncate(entry.message, MAX_PROBLEM_STRING_LEN, secrets)
        : "";
    const itemField =
      entry.field === null
        ? null
        : typeof entry.field === "string"
          ? redactAndTruncate(entry.field, MAX_PROBLEM_CODE_LEN, secrets)
          : undefined;
    if (itemCode !== "" || itemMessage !== "") {
      cleaned.push(
        Object.freeze(
          itemField === undefined
            ? { code: itemCode, message: itemMessage }
            : { code: itemCode, field: itemField, message: itemMessage },
        ),
      );
    }
  }
  return Object.freeze(cleaned);
}

/**
 * Strictly parses an RFC 9457 `ProblemDetails` JSON payload (flat or multi-error shape),
 * rejecting unsafe keys, allowlisting `type` URIs (`about:blank` or `https://paymos.io/...`),
 * and redacting/truncating all strings fail-closed.
 */
export function parseProblemDetails(
  rawBody: string,
  options: ParseProblemDetailsOptions = {},
): ProblemDetails | null {
  const maxBytes =
    options.maxBodyBytes === undefined ? MAX_PROBLEM_BODY_BYTES : options.maxBodyBytes;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_PROBLEM_BODY_BYTES) {
    throw new RangeError(
      `maxBodyBytes must be an integer between 1 and ${MAX_PROBLEM_BODY_BYTES}.`,
    );
  }

  if (typeof rawBody !== "string" || rawBody.trim() === "") {
    return null;
  }

  if (rawBody.length > maxBytes || Buffer.byteLength(rawBody, "utf8") > maxBytes) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = safeJsonParse(rawBody);
  } catch {
    return null;
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }

  if (hasUnsafeOwnKeys(parsed)) {
    return null;
  }

  const record = parsed as Record<string, unknown>;
  const hasRfc9457Field =
    typeof record.type === "string" ||
    typeof record.title === "string" ||
    typeof record.status === "number" ||
    typeof record.detail === "string" ||
    typeof record.code === "string";
  if (!hasRfc9457Field) {
    return null;
  }

  if (
    record.status !== undefined &&
    (typeof record.status !== "number" ||
      !Number.isInteger(record.status) ||
      record.status < 100 ||
      record.status > 599)
  ) {
    return null;
  }

  const secrets = options.secrets;
  const status = typeof record.status === "number" ? record.status : 500;
  const type = sanitizeProblemTypeUri(record.type, secrets);
  const title =
    typeof record.title === "string" && record.title.trim() !== ""
      ? redactAndTruncate(record.title, MAX_PROBLEM_STRING_LEN, secrets)
      : `HTTP ${status}`;
  const detail =
    typeof record.detail === "string" && record.detail.trim() !== ""
      ? redactAndTruncate(record.detail, MAX_PROBLEM_STRING_LEN, secrets)
      : title;
  const code = sanitizeStrictCode(record.code, secrets);

  const instance =
    typeof record.instance === "string" && record.instance.trim() !== ""
      ? redactAndTruncate(record.instance, MAX_PROBLEM_STRING_LEN, secrets)
      : undefined;

  let field: string | null | undefined;
  if (record.field === null) {
    field = null;
  } else if (typeof record.field === "string") {
    field = redactAndTruncate(record.field, MAX_PROBLEM_CODE_LEN, secrets);
  }

  const traceId =
    typeof record.trace_id === "string" && record.trace_id.trim() !== ""
      ? redactAndTruncate(record.trace_id, MAX_PROBLEM_CODE_LEN, secrets)
      : undefined;

  const errors = Array.isArray(record.errors)
    ? sanitizeProblemErrorItems(record.errors, secrets)
    : undefined;

  const category = getHttpErrorCategory(status);

  return Object.freeze({
    type,
    title,
    status,
    detail,
    ...(code !== undefined ? { code } : {}),
    ...(instance !== undefined ? { instance } : {}),
    ...(field !== undefined ? { field } : {}),
    ...(errors !== undefined ? { errors } : {}),
    ...(traceId !== undefined ? { trace_id: traceId } : {}),
    ...(category !== undefined ? { category } : {}),
  });
}

/**
 * Constructs a canonical RFC 9457 `ProblemDetails` document using Paymos's
 * error documentation URI (`https://paymos.io/docs/errors/codes#<code>`).
 */
export function createProblemDetails(input: CreateProblemDetailsInput): ProblemDetails {
  if (!Number.isInteger(input.status) || input.status < 400 || input.status > 599) {
    throw new RangeError("ProblemDetails status must be an integer HTTP error status (400-599).");
  }
  const safeCode = sanitizeStrictCode(input.code) ?? "internal_error";
  const category = getHttpErrorCategory(input.status);

  let field: string | null | undefined;
  if (input.field === null) {
    field = null;
  } else if (typeof input.field === "string") {
    field = redactAndTruncate(input.field, MAX_PROBLEM_CODE_LEN);
  }

  const errors = Array.isArray(input.errors) ? sanitizeProblemErrorItems(input.errors) : undefined;

  return Object.freeze({
    type: `${PAYMOS_PROBLEM_TYPE_BASE}${safeCode}`,
    title: redactAndTruncate(input.title, MAX_PROBLEM_STRING_LEN),
    status: input.status,
    detail: redactAndTruncate(input.detail, MAX_PROBLEM_STRING_LEN),
    code: safeCode,
    ...(field !== undefined ? { field } : {}),
    ...(errors !== undefined ? { errors } : {}),
    ...(input.instance !== undefined
      ? { instance: redactAndTruncate(input.instance, MAX_PROBLEM_STRING_LEN) }
      : {}),
    ...(input.traceId !== undefined
      ? { trace_id: redactAndTruncate(input.traceId, MAX_PROBLEM_CODE_LEN) }
      : {}),
    ...(category !== undefined ? { category } : {}),
  });
}

/**
 * Formats a concise, redacted single-line summary from an RFC 9457 ProblemDetails object.
 * Iterates validation error collections safely without direct index assumptions.
 */
export function formatProblemSummary(
  problem: ProblemDetails | null | undefined,
  fallbackStatus = 0,
): string {
  const status = problem ? problem.status : fallbackStatus;
  const code =
    problem?.code ?? getHttpErrorCategory(status) ?? (status >= 500 ? "server" : "api_error");
  const detail =
    problem?.detail ||
    problem?.title ||
    (status > 0 ? `Paymos API request failed with HTTP ${status}.` : "Paymos API request failed.");

  let suffix = "";
  if (problem && typeof problem.field === "string" && problem.field !== "") {
    suffix = ` [field: ${problem.field}]`;
  } else if (problem?.errors && problem.errors.length > 0) {
    const items = problem.errors
      .slice(0, 3)
      .map((item) => {
        const fieldPart = item.field ? `${item.field}: ` : "";
        return `${fieldPart}${item.code || item.message}`;
      })
      .join("; ");
    suffix = ` [${items}]`;
  }

  const prefix = status > 0 ? `HTTP ${status} (${code}): ` : `(${code}): `;
  return redactAndTruncate(`${prefix}${detail}${suffix}`, DEFAULT_TRUNCATE_LENGTH);
}

export class PaymosError extends Error {
  readonly code: string;

  constructor(message: string, options: PaymosErrorOptions = {}) {
    const secrets = options.secrets ?? [];
    const safeMessage = redactAndTruncate(
      typeof message === "string" && message.length > 0 ? message : "Paymos operation failed.",
      300,
      secrets,
    );
    super(safeMessage);
    this.name = new.target.name;
    this.code =
      typeof options.code === "string" && options.code.length > 0
        ? redactAndTruncate(options.code, 64, secrets)
        : "paymos_error";
  }

  toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      code: this.code,
      message: this.message,
    };
  }
}

Object.defineProperty(PaymosError.prototype, Symbol.for("nodejs.util.inspect.custom"), {
  value: function inspectPaymosError(this: PaymosError): string {
    return `${this.name} (${this.code}): ${this.message}`;
  },
  configurable: true,
  writable: true,
});

export class PaymosValidationError extends PaymosError {
  constructor(message: string, options: PaymosErrorOptions = {}) {
    super(message, { ...options, code: options.code ?? "validation" });
  }
}

export class PaymosConfigurationError extends PaymosError {
  constructor(message: string, options: PaymosErrorOptions = {}) {
    super(message, { ...options, code: options.code ?? "configuration" });
  }
}

export class PaymosTransportError extends PaymosError {
  constructor(message: string, options: PaymosErrorOptions = {}) {
    super(message, { ...options, code: options.code ?? "transport_error" });
  }
}

export class PaymosApiError extends PaymosError {
  readonly status: number;
  readonly problem: ProblemDetails | null;
  readonly headers: Readonly<Record<string, string | string[]>>;

  constructor(
    status: number,
    rawBody: string,
    headers?: Headers | Readonly<Record<string, string | readonly string[] | undefined>>,
    options: PaymosErrorOptions = {},
  ) {
    const secrets = options.secrets ?? [];
    const problem = parseProblemDetails(rawBody, { secrets });
    const code = problem?.code ?? getHttpErrorCategory(status) ?? "api_error";
    const summary = formatProblemSummary(problem, status);
    super(`Paymos API error: ${summary}`, { code, secrets });
    this.status = status;
    this.problem = problem;
    this.headers = Object.freeze(sanitizeHeaders(headers, secrets));
  }

  override toJSON(): Record<string, unknown> {
    return {
      ...super.toJSON(),
      status: this.status,
      problem: this.problem,
    };
  }
}
