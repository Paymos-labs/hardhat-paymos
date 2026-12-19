import assert from "node:assert/strict";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { createHardhatRuntimeEnvironment } from "hardhat/hre";
import paymosPlugin, {
  API_BASE_URL,
  buildWebhookSignatureHeader,
  MAX_WEBHOOK_PAYLOAD_BYTES,
  PAYMOS_EVM_NETWORKS,
  PAYMOS_NON_EVM_NETWORKS,
} from "../dist/index.js";
import * as coreSubpath from "../dist/core/index.js";
import * as evmSubpath from "../dist/core/evm.js";
import * as webhooksSubpath from "../dist/core/webhooks.js";

const pluginRoot = fileURLToPath(new URL("..", import.meta.url));

describe("Hardhat 3 HRE Integration: @paymos/hardhat", () => {
  it("exports clean subpath modules and a genuine Hardhat 3 plugin definition with lazy actions", () => {
    assert.equal(paymosPlugin.id, "@paymos/hardhat");
    assert.equal(paymosPlugin.npmPackage, "@paymos/hardhat");
    assert.ok(Array.isArray(paymosPlugin.tasks));
    assert.equal(paymosPlugin.tasks.length, 5);

    for (const def of paymosPlugin.tasks) {
      if (def.type === "NEW_TASK") {
        assert.equal(typeof def.action, "function", `Task ${def.id.join(" ")} must use lazy setAction`);
        assert.equal(def.inlineAction, undefined);
      }
    }

    assert.equal(coreSubpath.API_BASE_URL, API_BASE_URL);
    assert.equal(typeof webhooksSubpath.verifyWebhookSignature, "function");
    assert.equal(evmSubpath.PAYMOS_EVM_NETWORKS.length, 8);
  });

  it("registers paymos task namespace and executes all 4 subtasks inside a real Hardhat 3 HRE", async () => {
    const hre = await createHardhatRuntimeEnvironment(
      {
        plugins: [paymosPlugin],
      },
      {},
      pluginRoot,
    );

    const parentTask = hre.tasks.getTask("paymos");
    assert.equal(parentTask.isEmpty, true);
    assert.deepEqual([...parentTask.subtasks.keys()].sort(), [
      "check-time",
      "evm-networks",
      "validate-checkout",
      "verify-webhook",
    ]);

    // 1. paymos evm-networks
    const evmTask = hre.tasks.getTask(["paymos", "evm-networks"]);
    const allNetworks = await evmTask.run({ quiet: true });
    assert.equal(allNetworks.evmNetworks.length, PAYMOS_EVM_NETWORKS.length);
    assert.equal(allNetworks.nonEvmNetworks.length, PAYMOS_NON_EVM_NETWORKS.length);
    assert.equal(allNetworks.invoiceDepositNetworkCount, 13);
    assert.equal(allNetworks.paymentChannelAndWithdrawalNetworkCount, 11);
    assert.deepEqual(
      allNetworks.stablecoins.map((a) => [a.symbol, a.decimals]),
      [
        ["USDT", 2],
        ["USDC", 2],
        ["USD1", 2],
        ["DAI", 2],
      ],
    );
    assert.deepEqual(
      allNetworks.goldBackedAssets.map((a) => [a.symbol, a.decimals]),
      [["XAUT", 6]],
    );

    const plasmaOnly = await evmTask.run({ chainId: 9745, quiet: true });
    assert.equal(plasmaOnly.evmNetworks.length, 1);
    assert.equal(plasmaOnly.evmNetworks[0].code, "PLASMA");
    assert.equal(plasmaOnly.nonEvmNetworks.length, 0);

    await assert.rejects(() => evmTask.run({ chainId: 999999, quiet: true }), /Unsupported Paymos EVM chain ID/);

    // 2. paymos validate-checkout
    const checkoutTask = hre.tasks.getTask(["paymos", "validate-checkout"]);
    const checked = await checkoutTask.run({
      url: "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
      amount: "49.50",
      currency: "USDC",
      paymosNetwork: "BASE",
      quiet: true,
    });
    assert.equal(checked.valid, true);
    assert.equal(checked.invoiceId, "inv_74BPZFhr9qy9Uz2fbRkdJX");
    assert.equal(checked.parameters?.networkInfo?.chainId, 8453);

    await assert.rejects(
      () =>
        checkoutTask.run({
          url: "https://checkout.paymos.io:443/invoice/inv_1?a=1",
          quiet: true,
        }),
      /Invalid Paymos Hosted Checkout URL/,
    );

    // 3. paymos verify-webhook (offline with real file + env var + rotated previous secret)
    const verifyTask = hre.tasks.getTask(["paymos", "verify-webhook"]);
    const tmpDir = mkdtempSync(join(tmpdir(), "paymos-hardhat-test-"));
    const payloadFile = join(tmpDir, "webhook.json");
    const rawBody = JSON.stringify({
      event_id: "evt_hre_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_hre_1", status: "paid" },
    });
    writeFileSync(payloadFile, rawBody, "utf8");

    const oldEnvPrimary = process.env.PAYMOS_TEST_WH_PRIMARY;
    const oldEnvPrevious = process.env.PAYMOS_TEST_WH_PREVIOUS;
    const fixturePrimary = ["whsec", "primary", "fix1"].join("_");
    const fixturePrevious = ["whsec", "prev", "fix2"].join("_");
    process.env.PAYMOS_TEST_WH_PRIMARY = fixturePrimary;
    process.env.PAYMOS_TEST_WH_PREVIOUS = fixturePrevious;

    try {
      const sigPrimary = buildWebhookSignatureHeader({
        secret: fixturePrimary,
        timestamp: 1700000000,
        rawBody,
      });
      const verifiedPrimary = await verifyTask.run({
        payload: payloadFile,
        signature: sigPrimary,
        now: 1700000010,
        tolerance: 300,
        secretEnv: "PAYMOS_TEST_WH_PRIMARY",
        previousSecretEnv: "PAYMOS_TEST_WH_PREVIOUS",
        quiet: true,
      });
      assert.equal(verifiedPrimary.valid, true);
      assert.equal(verifiedPrimary.eventId, "evt_hre_1");
      assert.equal(verifiedPrimary.eventType, "invoice.paid");
      assert.equal(verifiedPrimary.matchedSecretIndex, 0);
      assert.equal(verifiedPrimary.skewSeconds, 10);

      const sigRotated = buildWebhookSignatureHeader({
        secret: fixturePrevious,
        timestamp: 1700000000,
        rawBody,
      });
      const verifiedRotated = await verifyTask.run({
        payload: payloadFile,
        signature: sigRotated,
        now: 1700000010,
        tolerance: 300,
        secretEnv: "PAYMOS_TEST_WH_PRIMARY",
        previousSecretEnv: "PAYMOS_TEST_WH_PREVIOUS",
        quiet: true,
      });
      assert.equal(verifiedRotated.valid, true);
      assert.equal(verifiedRotated.matchedSecretIndex, 1);

      // Guardrail: passing a raw whsec_* value as --secret-env must fail WITHOUT echoing the secret.
      const leakedCandidate = ["whsec", "never", "echoed"].join("_");
      await assert.rejects(
        () =>
          verifyTask.run({
            payload: payloadFile,
            signature: sigPrimary,
            now: 1700000010,
            secretEnv: leakedCandidate,
            quiet: true,
          }),
        (err) => {
          assert.ok(err instanceof Error);
          assert.ok(!err.message.includes(leakedCandidate));
          assert.match(err.message, /environment variable name/i);
          return true;
        },
      );

      // MEDIUM-4: reject negative --now, prototype-polluting env names, and avoid echoing suspicious mixed-case env names.
      await assert.rejects(
        () =>
          verifyTask.run({
            payload: payloadFile,
            signature: sigPrimary,
            now: -1,
            secretEnv: "PAYMOS_TEST_WH_PRIMARY",
            quiet: true,
          }),
        /--now must be 0/,
      );

      for (const badEnv of ["__proto__", "constructor", "prototype"]) {
        await assert.rejects(
          () =>
            verifyTask.run({
              payload: payloadFile,
              signature: sigPrimary,
              now: 1700000010,
              secretEnv: badEnv,
              quiet: true,
            }),
          /reserved JavaScript object property name/,
        );
      }

      const suspiciousMissingEnv = "mySuspiciousRawToken99";
      await assert.rejects(
        () =>
          verifyTask.run({
            payload: payloadFile,
            signature: sigPrimary,
            now: 1700000010,
            secretEnv: suspiciousMissingEnv,
            quiet: true,
          }),
        (err) => {
          assert.ok(err instanceof Error);
          assert.ok(!err.message.includes(suspiciousMissingEnv));
          assert.match(err.message, /not set/i);
          return true;
        },
      );

      // HIGH-3: reject NUL/control chars in payload path, directory path, and symlinks.
      await assert.rejects(
        () =>
          verifyTask.run({
            payload: `${payloadFile}\0.txt`,
            signature: sigPrimary,
            now: 1700000010,
            secretEnv: "PAYMOS_TEST_WH_PRIMARY",
            quiet: true,
          }),
        /NUL or control characters/,
      );

      await assert.rejects(
        () =>
          verifyTask.run({
            payload: tmpDir,
            signature: sigPrimary,
            now: 1700000010,
            secretEnv: "PAYMOS_TEST_WH_PRIMARY",
            quiet: true,
          }),
        /regular file/,
      );

      const symlinkPath = join(tmpDir, "webhook-link.json");
      let symlinkCreated = false;
      try {
        symlinkSync(payloadFile, symlinkPath, "file");
        symlinkCreated = true;
      } catch (err) {
        // Windows without Developer Mode / elevation returns EPERM on file symlinks; fall back to NTFS junction which lstatSync also reports as a symlink.
        if (err && typeof err === "object" && "code" in err && err.code === "EPERM") {
          symlinkSync(tmpDir, symlinkPath, "junction");
          symlinkCreated = true;
        } else {
          throw err;
        }
      }
      assert.equal(symlinkCreated, true);
      await assert.rejects(
        () =>
          verifyTask.run({
            payload: symlinkPath,
            signature: sigPrimary,
            now: 1700000010,
            secretEnv: "PAYMOS_TEST_WH_PRIMARY",
            quiet: true,
          }),
        /symbolic link/,
      );

      // Guardrail: oversized (>1 MiB) payload file must be rejected fail-closed.
      const oversizedFile = join(tmpDir, "oversized.json");
      writeFileSync(oversizedFile, Buffer.alloc(MAX_WEBHOOK_PAYLOAD_BYTES + 1, 0x7b));
      await assert.rejects(
        () =>
          verifyTask.run({
            payload: oversizedFile,
            signature: sigPrimary,
            now: 1700000010,
            secretEnv: "PAYMOS_TEST_WH_PRIMARY",
            quiet: true,
          }),
        /exceeds maximum allowed size/,
      );

      // Guardrail: tampered payload fails verification without leaking secrets.
      const tamperedFile = join(tmpDir, "tampered.json");
      writeFileSync(tamperedFile, rawBody.replace("inv_hre_1", "inv_tampered"), "utf8");
      await assert.rejects(
        () =>
          verifyTask.run({
            payload: tamperedFile,
            signature: sigPrimary,
            now: 1700000010,
            secretEnv: "PAYMOS_TEST_WH_PRIMARY",
            quiet: true,
          }),
        (err) => {
          assert.ok(err instanceof Error);
          assert.ok(!err.message.includes(process.env.PAYMOS_TEST_WH_PRIMARY));
          assert.match(err.message, /signature_mismatch/);
          return true;
        },
      );
    } finally {
      if (oldEnvPrimary === undefined) delete process.env.PAYMOS_TEST_WH_PRIMARY;
      else process.env.PAYMOS_TEST_WH_PRIMARY = oldEnvPrimary;
      if (oldEnvPrevious === undefined) delete process.env.PAYMOS_TEST_WH_PREVIOUS;
      else process.env.PAYMOS_TEST_WH_PREVIOUS = oldEnvPrevious;
      rmSync(tmpDir, { recursive: true, force: true });
    }

    // 4. paymos check-time (intercept global fetch to assert unsigned GET https://api.paymos.io/v1/time)
    const checkTimeTask = hre.tasks.getTask(["paymos", "check-time"]);
    const originalFetch = globalThis.fetch;
    const capturedRequests = [];

    globalThis.fetch = async (url, init) => {
      capturedRequests.push({ url: String(url), init });
      const nowSec = Math.floor(Date.now() / 1000);
      return new Response(JSON.stringify({ server_time: nowSec - 2 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    try {
      const timeResult = await checkTimeTask.run({ maxSkew: 30, strict: true, quiet: true });
      assert.equal(capturedRequests.length, 1);
      assert.equal(capturedRequests[0].url, "https://api.paymos.io/v1/time");
      assert.equal(capturedRequests[0].init.method, "GET");
      assert.equal(capturedRequests[0].init.redirect, "manual");
      const reqHeaders = new Headers(capturedRequests[0].init.headers);
      assert.equal(reqHeaders.get("authorization"), null);
      assert.equal(reqHeaders.get("x-request-timestamp"), null);
      assert.equal(timeResult.withinThreshold, true);
      assert.ok(timeResult.skewSeconds <= 3);

      // Verify --strict fails when clock skew exceeds --max-skew.
      globalThis.fetch = async () =>
        new Response(JSON.stringify({ server_time: Math.floor(Date.now() / 1000) - 120 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      await assert.rejects(
        () => checkTimeTask.run({ maxSkew: 30, strict: true, quiet: true }),
        /exceeds --max-skew threshold/,
      );

      // Verify 3xx redirect is refused fail-closed.
      globalThis.fetch = async () =>
        new Response(null, { status: 302, headers: { Location: "https://evil.example/v1/time" } });
      await assert.rejects(
        () => checkTimeTask.run({ quiet: true }),
        /refused unexpected HTTP 302 redirect/,
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
