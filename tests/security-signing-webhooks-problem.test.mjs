import assert from "node:assert/strict";
import http from "node:http";
import { describe, it } from "node:test";
import {
  buildCanonicalQuery,
  buildWebhookSignatureHeader,
  createProblemDetails,
  extractWebhookSignatureHeader,
  fetchServerTime,
  formatProblemSummary,
  isPaymosWebhookSecretFormat,
  MAX_WEBHOOK_PAYLOAD_BYTES,
  normalizeApiBaseUrl,
  parseProblemDetails,
  parseServerTimePayload,
  parseWebhookSignatureHeader,
  PaymosApiError,
  PaymosConfigurationError,
  PaymosTransportError,
  PaymosValidationError,
  PROBLEM_JSON_HEADERS,
  REDACTED,
  redactAndTruncate,
  redactSecrets,
  signRequest,
  signWebhookPayload,
  validateApiKeyPair,
  verifyAndParseWebhook,
  verifyWebhookSignature,
} from "../dist/core/index.js";

describe("Signing Security: Key Pairing, Scope Enforcement, and RFC 3986 Query Ordering", () => {
  it("enforces exact lowercase live/test key-secret pairing and rejects mismatches", () => {
    assert.deepEqual(validateApiKeyPair("pk_live_abc", "sk_live_xyz"), {
      scope: "payment",
      environment: "live",
    });
    assert.deepEqual(validateApiKeyPair("rk_live_abc", "sk_live_xyz"), {
      scope: "payout",
      environment: "live",
    });
    assert.deepEqual(validateApiKeyPair("pk_test_abc", "sk_test_xyz"), {
      scope: "payment",
      environment: "test",
    });
    assert.deepEqual(validateApiKeyPair("rk_test_abc", "sk_test_xyz"), {
      scope: "payout",
      environment: "test",
    });

    const invalidPairs = [
      ["pk_live_abc", "sk_test_xyz"],
      ["rk_test_abc", "sk_live_xyz"],
      ["PK_LIVE_abc", "sk_live_xyz"],
      ["pk_live_abc", "SK_LIVE_xyz"],
      ["pk_live_", "sk_live_xyz"],
      ["pk_live_abc:injected", "sk_live_xyz"],
      ["unknown_live_abc", "sk_live_xyz"],
    ];
    for (const [k, s] of invalidPairs) {
      assert.throws(() => validateApiKeyPair(k, s), PaymosValidationError);
    }
  });

  it("enforces rk_* on /v1/balances and /v1/withdrawals, pk_* on invoices/refunds, test keys on sandbox, and unsigned /v1/time", () => {
    const balancesSigned = signRequest({
      apiKey: "rk_live_pay",
      apiSecret: "sk_live_sec",
      timestamp: 1700000000,
      method: "GET",
      path: "/v1/balances",
    });
    assert.equal(balancesSigned.scope, "payout");

    assert.throws(
      () =>
        signRequest({
          apiKey: "pk_live_pay",
          apiSecret: "sk_live_sec",
          timestamp: 1700000000,
          method: "GET",
          path: "/v1/balances",
        }),
      PaymosValidationError,
    );

    assert.throws(
      () =>
        signRequest({
          apiKey: "pk_test_pay",
          apiSecret: "sk_test_sec",
          timestamp: 1700000000,
          method: "POST",
          path: "/v1/withdrawals",
          body: "{}",
        }),
      PaymosValidationError,
    );

    assert.throws(
      () =>
        signRequest({
          apiKey: "rk_test_pay",
          apiSecret: "sk_test_sec",
          timestamp: 1700000000,
          method: "POST",
          path: "/v1/invoices",
          body: "{}",
        }),
      PaymosValidationError,
    );

    assert.throws(
      () =>
        signRequest({
          apiKey: "pk_live_pay",
          apiSecret: "sk_live_sec",
          timestamp: 1700000000,
          method: "POST",
          path: "/v1/sandbox/invoices/inv_1/simulate-payment",
          body: "{}",
        }),
      PaymosValidationError,
    );

    assert.throws(
      () =>
        signRequest({
          apiKey: "pk_test_pay",
          apiSecret: "sk_test_sec",
          timestamp: 1700000000,
          method: "GET",
          path: "/v1/time",
        }),
      PaymosValidationError,
    );
  });

  it("HIGH-2: enforces route scope on mixed-case, percent-encoded, and trailing-slash paths", () => {
    const pkBlockedPaths = [
      "/v1/Balances",
      "/V1/balances",
      "/v1/balances/",
      "/v1/%62alances",
      "/v1/%77ithdrawals",
      "/v1/TIME",
      "/v1/%74ime",
      "/v1/time/",
    ];
    for (const path of pkBlockedPaths) {
      assert.throws(
        () =>
          signRequest({
            apiKey: "pk_test_key",
            apiSecret: "sk_test_sec",
            timestamp: 1700000000,
            method: "GET",
            path,
          }),
        PaymosValidationError,
        `Expected pk_* rejection for path ${path}`,
      );
    }

    const rkBlockedPaths = ["/v1/%69nvoices", "/V1/Invoices", "/v1/%72efunds"];
    for (const path of rkBlockedPaths) {
      assert.throws(
        () =>
          signRequest({
            apiKey: "rk_test_key",
            apiSecret: "sk_test_sec",
            timestamp: 1700000000,
            method: "GET",
            path,
          }),
        PaymosValidationError,
        `Expected rk_* rejection for path ${path}`,
      );
    }

    const liveBlockedSandboxPaths = [
      "/v1/SANDBOX",
      "/v1/SANDBOX/",
      "/v1/%73andbox/invoices/inv_1/simulate-payment",
    ];
    for (const path of liveBlockedSandboxPaths) {
      assert.throws(
        () =>
          signRequest({
            apiKey: "pk_live_key",
            apiSecret: "sk_live_sec",
            timestamp: 1700000000,
            method: "POST",
            path,
          }),
        PaymosValidationError,
        `Expected live key rejection for sandbox path ${path}`,
      );
    }
  });

  it("performs RFC 3986 encode-before-sort, rejects traversal, and rejects unsorted/malformed raw queries (MEDIUM-3)", () => {
    const query = buildCanonicalQuery({
      v: ["-", "/", "!*'()"],
    });
    assert.equal(query, "?v=%21%2A%27%28%29&v=%2F&v=-");

    assert.throws(
      () =>
        signRequest({
          apiKey: "pk_test_key",
          apiSecret: "sk_test_sec",
          timestamp: 1700000000,
          method: "GET",
          path: "/v1/invoices/%252e%252e/balances",
        }),
      PaymosValidationError,
    );

    const invalidRawQueries = [
      "?z=1&a=2",
      "?status=paid_over&status=paid",
      "?a=%2",
      "?a=%GG",
      "?project_id=prj%2fa",
      "?a=1&&b=2",
      "?a=",
    ];
    for (const badQuery of invalidRawQueries) {
      assert.throws(
        () =>
          signRequest({
            apiKey: "pk_test_key",
            apiSecret: "sk_test_sec",
            timestamp: 1700000000,
            method: "GET",
            path: "/v1/invoices",
            query: badQuery,
          }),
        PaymosValidationError,
        `Expected raw query rejection for ${badQuery}`,
      );
    }
  });
});

describe("Unsigned GET /v1/time Transport Security", () => {
  it("locks base URL strictly to https://api.paymos.io unless allowLoopbackHttp is enabled", () => {
    assert.equal(normalizeApiBaseUrl(), "https://api.paymos.io");
    assert.equal(normalizeApiBaseUrl("https://api.paymos.io/"), "https://api.paymos.io");
    assert.throws(() => normalizeApiBaseUrl("http://127.0.0.1:8080"), PaymosConfigurationError);
    assert.throws(() => normalizeApiBaseUrl("https://api.paymos.io:443"), PaymosConfigurationError);
    assert.throws(() => normalizeApiBaseUrl("https://evil.example"), PaymosConfigurationError);
    assert.equal(
      normalizeApiBaseUrl("http://127.0.0.1:8080/", { allowLoopbackHttp: true }),
      "http://127.0.0.1:8080",
    );
  });

  it("sends ZERO auth headers over real loopback HTTP and validates server_time bounds", async () => {
    let seenHeaders = {};
    let seenMethod = "";
    let seenUrl = "";

    const server = http.createServer((req, res) => {
      seenHeaders = req.headers;
      seenMethod = req.method ?? "";
      seenUrl = req.url ?? "";
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ server_time: 1700000000 }));
    });

    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr === "object");

    try {
      const result = await fetchServerTime({
        baseUrl: `http://127.0.0.1:${addr.port}`,
        allowLoopbackHttp: true,
        clock: () => 1700000005_000,
      });

      assert.equal(seenMethod, "GET");
      assert.equal(seenUrl, "/v1/time");
      assert.equal(seenHeaders["authorization"], undefined);
      assert.equal(seenHeaders["x-request-timestamp"], undefined);
      assert.match(seenHeaders["user-agent"], /^paymos-hardhat\/\d+\.\d+\.\d+$/);

      assert.equal(result.serverTime, 1700000000);
      assert.equal(result.localTime, 1700000005);
      assert.equal(result.offsetSeconds, 5);
      assert.equal(result.skewSeconds, 5);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it("refuses 3xx redirects, oversized bodies, stalled body timeouts (LOW-5), duplicate keys (LOW-4), and invalid server_time", async () => {
    await assert.rejects(
      () =>
        fetchServerTime({
          fetchImpl: async () =>
            new Response(null, { status: 302, headers: { Location: "https://evil.example" } }),
        }),
      (err) => err instanceof PaymosTransportError && err.code === "redirect_refused",
    );

    await assert.rejects(
      () =>
        fetchServerTime({
          maxResponseBytes: 64,
          fetchImpl: async () =>
            new Response(`{"server_time":1700000000,"pad":"${"x".repeat(200)}"}`, { status: 200 }),
        }),
      (err) => err instanceof PaymosTransportError && err.code === "response_too_large",
    );

    // LOW-5: Stalled streaming response body must cancel reader when timeoutMs fires.
    // Keep a ref'd handle alive on Node 22 so node:test does not exit early while
    // fetchServerTime's unref()'d abort timer is pending.
    let streamCancelled = false;
    const keepAlive = setTimeout(() => {}, 5000);
    try {
      await assert.rejects(
        () =>
          fetchServerTime({
            timeoutMs: 100,
            fetchImpl: async () =>
              new Response(
                new ReadableStream({
                  start(controller) {
                    controller.enqueue(new TextEncoder().encode('{"server_time":'));
                  },
                  cancel() {
                    streamCancelled = true;
                  },
                }),
                { status: 200, headers: { "Content-Type": "application/json" } },
              ),
          }),
        (err) => err instanceof PaymosTransportError && err.code === "timeout",
      );
    } finally {
      clearTimeout(keepAlive);
    }
    assert.equal(streamCancelled, true);

    await assert.rejects(
      () =>
        fetchServerTime({
          fetchImpl: async () =>
            new Response(
              JSON.stringify({
                type: "about:blank",
                title: "Service Unavailable",
                status: 503,
                detail: "Maintenance window.",
                code: "unavailable",
              }),
              { status: 503, headers: PROBLEM_JSON_HEADERS },
            ),
        }),
      (err) => err instanceof PaymosApiError && err.status === 503 && err.code === "unavailable",
    );

    const invalidTimePayloads = [
      "{}",
      '{"server_time":"1700000000"}',
      '{"server_time":1700000000.5}',
      '{"server_time":1.7e9}',
      '{"server_time":0}',
      '{"server_time":-5}',
      '{"server_time":253402300800}',
      '{"server_time":1700000000,"__proto__":{"polluted":true}}',
      // LOW-4: duplicate top-level server_time key
      '{"server_time":1700000000,"server_time":1700000001}',
    ];
    for (const payload of invalidTimePayloads) {
      assert.throws(() => parseServerTimePayload(payload), PaymosTransportError);
    }
  });
});

describe("Webhook Verification Security: Rotation, Headers, Replay, and 1 MiB Cap", () => {
  it("supports primary and rotated previous whsec_* secrets (including printable-ASCII symbols, LOW-2)", () => {
    const oldSec = ["whsec", "old", "123"].join("_");
    const newSec = ["whsec", "new!@#~$%"].join("_");
    assert.equal(isPaymosWebhookSecretFormat(newSec), true);
    assert.equal(isPaymosWebhookSecretFormat("whsec_ab"), false);

    const rawBody = JSON.stringify({
      event_id: "evt_rot_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_rot_1" },
    });
    const header = buildWebhookSignatureHeader({
      secret: oldSec,
      timestamp: 1700000000,
      rawBody,
    });

    const verified = verifyWebhookSignature({
      secret: newSec,
      previousSecret: oldSec,
      signatureHeader: header,
      rawBody,
      nowSeconds: 1700000050,
      toleranceSeconds: 300,
    });
    assert.equal(verified.valid, true);
    if (verified.valid) {
      assert.equal(verified.matchedSecretIndex, 1);
      assert.equal(verified.skewSeconds, 50);
    }
  });

  it("MEDIUM-2: validates headers alongside signatureHeader, rejects non-string tuples, and detects Fetch Headers duplicate joins", () => {
    const legacyHeaderName = ["X", "Paymos", "Signature"].join("-");
    const secret = ["whsec", "primary", "1"].join("_");
    const rawBody =
      '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
    const validHeader = buildWebhookSignatureHeader({
      secret,
      timestamp: 1700000000,
      rawBody,
    });

    // Legacy header in input.headers must still be rejected even when signatureHeader is explicitly passed.
    const dualLegacy = verifyWebhookSignature({
      secret,
      signatureHeader: validHeader,
      headers: { [legacyHeaderName]: validHeader },
      rawBody,
      nowSeconds: 1700000000,
    });
    assert.equal(dualLegacy.valid, false);
    if (!dualLegacy.valid) assert.equal(dualLegacy.reason, "forbidden_legacy_header");

    // signatureHeader: null falls back cleanly to input.headers.
    const nullSigFallback = verifyWebhookSignature({
      secret,
      signatureHeader: null,
      headers: { "X-Webhook-Signature": validHeader },
      rawBody,
      nowSeconds: 1700000000,
    });
    assert.equal(nullSigFallback.valid, true);

    // Non-string tuple entries must fail closed.
    const badTuple = extractWebhookSignatureHeader([[123, validHeader]]);
    assert.equal(badTuple.ok, false);
    if (!badTuple.ok) assert.equal(badTuple.reason, "malformed_header");

    // Fetch Headers duplicate X-Webhook-Signature append joins with ", " and multiple t=.
    const dupFetchHeaders = new Headers();
    dupFetchHeaders.append("X-Webhook-Signature", validHeader);
    dupFetchHeaders.append("X-Webhook-Signature", validHeader);
    const extractedDup = extractWebhookSignatureHeader(dupFetchHeaders);
    assert.equal(extractedDup.ok, false);
    if (!extractedDup.ok) assert.equal(extractedDup.reason, "duplicate_header");
  });

  it("rejects legacy alias headers, duplicate headers, replay skew, malformed headers, and >1 MiB bodies", () => {
    const legacyHeaderName = ["X", "Paymos", "Signature"].join("-");
    const secret = ["whsec", "primary", "2"].join("_");
    const rawBody =
      '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
    const validHeader = buildWebhookSignatureHeader({
      secret,
      timestamp: 1700000000,
      rawBody,
    });

    const legacyOnly = extractWebhookSignatureHeader({ [legacyHeaderName]: validHeader });
    assert.equal(legacyOnly.ok, false);
    if (!legacyOnly.ok) assert.equal(legacyOnly.reason, "forbidden_legacy_header");

    const legacyAlongside = extractWebhookSignatureHeader({
      "X-Webhook-Signature": validHeader,
      [legacyHeaderName]: validHeader,
    });
    assert.equal(legacyAlongside.ok, false);
    if (!legacyAlongside.ok) assert.equal(legacyAlongside.reason, "forbidden_legacy_header");

    const duplicateCaseKeys = extractWebhookSignatureHeader({
      "X-Webhook-Signature": validHeader,
      "x-webhook-signature": validHeader,
    });
    assert.equal(duplicateCaseKeys.ok, false);
    if (!duplicateCaseKeys.ok) assert.equal(duplicateCaseKeys.reason, "duplicate_header");

    const duplicateArray = extractWebhookSignatureHeader({
      "X-Webhook-Signature": [validHeader, validHeader],
    });
    assert.equal(duplicateArray.ok, false);
    if (!duplicateArray.ok) assert.equal(duplicateArray.reason, "duplicate_header");

    const skewFail = verifyWebhookSignature({
      secret,
      signatureHeader: validHeader,
      rawBody,
      nowSeconds: 1700000301,
      toleranceSeconds: 300,
    });
    assert.equal(skewFail.valid, false);
    if (!skewFail.valid) assert.equal(skewFail.reason, "timestamp_skew");

    const badTolerance = verifyWebhookSignature({
      secret,
      signatureHeader: validHeader,
      rawBody,
      nowSeconds: 1700000000,
      toleranceSeconds: 86_401,
    });
    assert.equal(badTolerance.valid, false);
    if (!badTolerance.valid) assert.equal(badTolerance.reason, "invalid_tolerance");

    const sig = signWebhookPayload(secret, 1700000000, rawBody);
    assert.equal(parseWebhookSignatureHeader(`t=0,v1=${sig}`), null);
    assert.equal(parseWebhookSignatureHeader(`t=01700000000,v1=${sig}`), null);
    assert.equal(parseWebhookSignatureHeader(`t=1700000000,t=1700000000,v1=${sig}`), null);
    assert.equal(parseWebhookSignatureHeader(`t=1700000000,v1=${sig.toUpperCase()}`), null);
    assert.equal(
      parseWebhookSignatureHeader(
        `t=1700000000,${Array.from({ length: 17 }, () => `v1=${sig}`).join(",")}`,
      ),
      null,
    );

    const oversized = Buffer.alloc(MAX_WEBHOOK_PAYLOAD_BYTES + 1, 0x61);
    const tooLarge = verifyWebhookSignature({
      secret,
      signatureHeader: validHeader,
      rawBody: oversized,
      nowSeconds: 1700000000,
    });
    assert.equal(tooLarge.valid, false);
    if (!tooLarge.valid) assert.equal(tooLarge.reason, "payload_too_large");

    const protoBody =
      '{"event_id":"evt_proto","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"__proto__":{"x":1}}}';
    const protoHeader = buildWebhookSignatureHeader({
      secret,
      timestamp: 1700000000,
      rawBody: protoBody,
    });
    const protoParsed = verifyAndParseWebhook({
      secret,
      signatureHeader: protoHeader,
      rawBody: protoBody,
      nowSeconds: 1700000000,
    });
    assert.equal(protoParsed.ok, false);
    if (!protoParsed.ok) assert.equal(protoParsed.reason, "unsafe_json_payload");
  });
});

describe("RFC 9457 ProblemDetails and Fail-Closed O(N) Secret Redaction", () => {
  it("constructs RFC 9457 ProblemDetails with canonical headers and safe type allowlist", () => {
    assert.equal(PROBLEM_JSON_HEADERS["Content-Type"], "application/problem+json; charset=utf-8");
    assert.equal(PROBLEM_JSON_HEADERS["X-Content-Type-Options"], "nosniff");
    assert.equal(PROBLEM_JSON_HEADERS["Cache-Control"], "no-store");

    const demoKey = ["pk", "live", "demo123"].join("_");
    const created = createProblemDetails({
      status: 400,
      code: "validation_failed",
      title: "Bad Request",
      detail: `Validation failed for ${demoKey}.`,
      errors: [{ code: "field_required", field: "address", message: "Required." }],
    });
    assert.equal(created.type, "https://paymos.io/docs/errors/codes#validation_failed");
    assert.ok(!created.detail.includes(demoKey));
    assert.ok(created.detail.includes(REDACTED));

    const summary = formatProblemSummary(created);
    assert.ok(summary.includes("address: field_required"));

    const untrustedType = parseProblemDetails(
      JSON.stringify({
        type: "https://evil.example/docs#x",
        title: "Forbidden",
        status: 403,
        detail: "Denied.",
        code: "permission_denied",
      }),
    );
    assert.equal(untrustedType?.type, "about:blank");
  });

  it("HIGH-1: redacts JSON escapes, padded \\u{...}, Bearer/Basic (preserving Basic realm), symbol secrets, and long/repeated V1", () => {
    const sigHex = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
    const longHex160 = "ab".repeat(80);
    const symSecret = ["sk", "live", "a!@#$^&*~9"].join("_");
    const symKey = ["pk", "live", "k!@#1"].join("_");

    const cases = [
      ["raw key " + ["sk", "live", "abc123"].join("_"), "abc123"],
      ["single pct %70%6b%5f%6c%69%76%65%5f%73%65%63%72%65%74%31", "%70%6b"],
      ["double pct %2570%256b%255f%256c%2569%2576%2565%255f%2573%2565%2563", "%2570"],
      ["json u4 \\u0073\\u006b_live_u4sec", "u4sec"],
      ["json ubrace \\u{77}\\u{68}sec_rot9", "rot9"],
      // Leading-zero \u{...} up to 16 hex digits
      ["padded ubrace \\u{00000000000073}k_live_pad9", "pad9"],
      // JSON \n, \r, \t, \b, \f single-letter control escapes
      ["json lf foo\\n" + ["pk", "live", "lf1"].join("_"), "lf1"],
      ["json tab HMAC-SHA256\\t" + symKey + ":sig!@#1", "sig!@#1"],
      ["json bs foo\\b" + ["rk", "live", "bs1"].join("_"), "bs1"],
      ["json ff foo\\f" + ["pk", "live", "ff1"].join("_"), "ff1"],
      // Control byte percent prefixes
      ["ctrl lf foo%0A" + ["pk", "live", "ctrl1"].join("_"), "ctrl1"],
      ["ctrl tab bar%09" + ["rk", "live", "ctrl2"].join("_"), "ctrl2"],
      // HMAC-SHA256 with %09 and + and printable-ASCII symbols
      ["auth tab HMAC-SHA256%09" + symKey + ":AS+pbf8!@#=", "AS+pbf8"],
      ["auth plus HMAC-SHA256+" + symKey + ":AS+pbf8!@#=", "AS+pbf8"],
      // Printable-ASCII symbols in Paymos secret token
      [`sym token ${symSecret}.`, "!@#$^&*~9"],
      // Bearer & Basic credentials with space, %09, and +
      ["hdr Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload.sig", "secretpayload"],
      ["hdr Bearer+tok_plus_999", "tok_plus_999"],
      ["hdr Bearer%09tok_tab_999", "tok_tab_999"],
      ["hdr Basic dXNlcjpwYXNzMTIz", "dXNlcjpwYXNzMTIz"],
      ["hdr Basic+dXNlcjpwYXNzNDU2", "dXNlcjpwYXNzNDU2"],
      // Webhook signatures: >128 hex, uppercase V1=/T=, repeated ,v1=
      [`webhook hdr t=1700000000,v1=${sigHex}`, sigHex],
      [`webhook encoded t%3D1700000000%2Cv1%3D${sigHex}`, sigHex],
      [`long v1 T=1700000000,V1=${longHex160.toUpperCase()}`, longHex160.toUpperCase()],
      ["multi v1 T=1700000000,V1=alphaSig111,V1=betaSig222", "betaSig222"],
    ];

    for (const [sample, forbiddenFragment] of cases) {
      const redacted = redactSecrets(sample);
      assert.ok(
        !redacted.includes(forbiddenFragment),
        `Failed to redact ${forbiddenFragment} in: ${redacted}`,
      );
      assert.ok(redacted.includes(REDACTED), `Expected [REDACTED] in: ${redacted}`);
    }

    // Preserves harmless prose, Basic realm="...", and explicit all-* masks.
    assert.equal(redactSecrets("Uses HMAC-SHA256 signing."), "Uses HMAC-SHA256 signing.");
    assert.equal(
      redactSecrets('WWW-Authenticate: Basic realm="Paymos"'),
      'WWW-Authenticate: Basic realm="Paymos"',
    );
    assert.equal(redactSecrets("Mask pk_test_**** stays intact."), "Mask pk_test_**** stays intact.");
    assert.equal(redactSecrets("Mask whsec_**** stays intact."), "Mask whsec_**** stays intact.");
    // Preserves trailing period after symbol-containing token.
    assert.equal(redactSecrets(`Key ${symSecret}.`), `Key ${REDACTED}.`);
  });

  it("LOW-1 & MEDIUM-1: clamps maxLength < 4, preserves [REDACTED] and UTF-16 surrogates, and runs in O(N)", () => {
    const dynSecret = ["sk", "live", "topsecret999"].join("_");
    const truncatedRedacted = redactAndTruncate(`abcde ${dynSecret} tail`, 14);
    assert.ok(truncatedRedacted.length <= 14);
    assert.ok(!truncatedRedacted.includes("[REDAC"));

    // LOW-1: strict clamping when maxLength < 4 (never expands to 240).
    assert.equal(redactAndTruncate("hello world", 0), "");
    assert.equal(redactAndTruncate("hello world", -5), "");
    assert.equal(redactAndTruncate("hello world", 1), ".");
    assert.equal(redactAndTruncate("hello world", 2), "..");
    assert.equal(redactAndTruncate("hello world", 3), "...");
    assert.equal(redactAndTruncate("hi", 3), "hi");

    const emojiStr = `hello 😀😀😀😀 world`;
    for (let len = 1; len <= emojiStr.length; len += 1) {
      const out = redactAndTruncate(emojiStr, len);
      assert.equal(out.isWellFormed(), true, `Split surrogate pair at maxLength=${len}`);
      assert.ok(out.length <= len);
    }

    // O(N) timing check on 100 KB adversarial input.
    const bigInput = `${"HMAC-SHA256 ".repeat(4_000)}${["pk", "live", "a".repeat(20_000)].join("_")}`;
    const start = performance.now();
    const out = redactSecrets(bigInput);
    const elapsedMs = performance.now() - start;
    assert.ok(out.includes(REDACTED));
    assert.ok(elapsedMs < 500, `Expected linear O(N) redaction (<500ms), took ${elapsedMs}ms`);
  });
});
