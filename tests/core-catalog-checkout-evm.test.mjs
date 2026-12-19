import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  API_BASE_URL,
  assertCheckoutUrl,
  buildEvmExplorerTxUrl,
  getAssetInvoiceDecimals,
  getFiatMinorUnits,
  getHttpErrorCategory,
  getPaymosEvmNetworkByChainId,
  getPaymosNetworkByCode,
  isPaymosAcceptedAsset,
  isPaymosDepositOnlyNetwork,
  isPaymosEvmNetwork,
  isPaymosFiatCurrency,
  isPaymosGoldBackedAsset,
  isPaymosInvoiceDepositNetwork,
  isPaymosInvoiceStatus,
  isPaymosNonEvmNetwork,
  isPaymosPaymentChannelNetwork,
  isPaymosStablecoin,
  isPaymosWebhookEvent,
  isPaymosWithdrawalNetwork,
  isValidCheckoutUrl,
  isValidEvmAddress,
  isValidEvmTxHash,
  PAYMOS_ACCEPTED_ASSETS,
  PAYMOS_ALL_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_EVM_NETWORK_CODES,
  PAYMOS_EVM_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_FIAT_MINOR_UNITS,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_DEPOSIT_NETWORKS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_NON_EVM_NETWORK_CODES,
  PAYMOS_NON_EVM_NETWORKS,
  PAYMOS_PAYMENT_CHANNEL_AND_WITHDRAWAL_NETWORKS,
  PAYMOS_PRODUCT_CANON,
  PAYMOS_STABLECOINS,
  PAYMOS_WEBHOOK_EVENTS,
  validateCheckoutParameters,
  validateCheckoutUrl,
} from "../dist/core/index.js";

describe("Paymos Canonical Catalog & EVM Metadata", () => {
  it("strictly separates 4 stablecoins (2dp) from gold-backed XAUT (6dp)", () => {
    assert.deepEqual([...PAYMOS_STABLECOINS], ["USDT", "USDC", "USD1", "DAI"]);
    assert.deepEqual([...PAYMOS_GOLD_BACKED_ASSETS], ["XAUT"]);
    assert.equal(PAYMOS_ACCEPTED_ASSETS.length, 5);

    for (const coin of PAYMOS_STABLECOINS) {
      assert.equal(isPaymosStablecoin(coin), true);
      assert.equal(isPaymosGoldBackedAsset(coin), false);
      assert.equal(isPaymosAcceptedAsset(coin), true);
      assert.equal(getAssetInvoiceDecimals(coin), 2);
    }

    const goldAsset = PAYMOS_GOLD_BACKED_ASSETS[0];
    assert.equal(isPaymosStablecoin(goldAsset), false); // never classifies gold-backed asset as stablecoin
    assert.equal(isPaymosGoldBackedAsset(goldAsset), true);
    assert.equal(isPaymosAcceptedAsset(goldAsset), true);
    assert.equal(getAssetInvoiceDecimals(goldAsset), 6);
    assert.equal(getAssetInvoiceDecimals("BTC"), null);
  });

  it("matches exact 13 invoice deposit networks vs 11 Payment Channel & withdrawal networks (NEAR, SUI deposit-only)", () => {
    assert.equal(PAYMOS_INVOICE_DEPOSIT_NETWORKS.length, 13);
    assert.equal(PAYMOS_PAYMENT_CHANNEL_AND_WITHDRAWAL_NETWORKS.length, 11);
    assert.deepEqual([...PAYMOS_DEPOSIT_ONLY_NETWORKS], ["NEAR", "SUI"]);

    for (const net of PAYMOS_DEPOSIT_ONLY_NETWORKS) {
      assert.equal(isPaymosInvoiceDepositNetwork(net), true);
      assert.equal(isPaymosPaymentChannelNetwork(net), false);
      assert.equal(isPaymosWithdrawalNetwork(net), false);
      assert.equal(isPaymosDepositOnlyNetwork(net), true);
    }

    for (const net of PAYMOS_PAYMENT_CHANNEL_AND_WITHDRAWAL_NETWORKS) {
      assert.equal(isPaymosInvoiceDepositNetwork(net), true);
      assert.equal(isPaymosPaymentChannelNetwork(net), true);
      assert.equal(isPaymosWithdrawalNetwork(net), true);
      assert.equal(isPaymosDepositOnlyNetwork(net), false);
    }
  });

  it("matches exact 8 EVM mainnet networks with EIP-155 chain IDs and 5 non-EVM mainnet networks", () => {
    assert.equal(PAYMOS_EVM_NETWORK_CODES.length, 8);
    assert.equal(PAYMOS_NON_EVM_NETWORK_CODES.length, 5);
    assert.equal(PAYMOS_EVM_NETWORKS.length, 8);
    assert.equal(PAYMOS_NON_EVM_NETWORKS.length, 5);
    assert.equal(PAYMOS_ALL_NETWORKS.length, 13);

    const expectedEvmChainIds = [
      ["ERC20", 1],
      ["BEP20", 56],
      ["POLYGON", 137],
      ["ARBITRUM", 42161],
      ["OPTIMISM", 10],
      ["BASE", 8453],
      ["AVAX", 43114],
      ["PLASMA", 9745],
    ];

    for (const [code, chainId] of expectedEvmChainIds) {
      assert.equal(isPaymosEvmNetwork(code), true);
      assert.equal(isPaymosNonEvmNetwork(code), false);
      const byChain = getPaymosEvmNetworkByChainId(chainId);
      assert.ok(byChain, `Missing EVM chainId ${chainId}`);
      assert.equal(byChain.code, code);
      assert.equal(byChain.depositOnly, false);
      assert.equal(byChain.supportsWithdrawal, true);
      assert.equal(byChain.supportsPaymentChannel, true);
      const byCode = getPaymosNetworkByCode(code);
      assert.equal(byCode?.chainId, chainId);
    }

    assert.equal(getPaymosEvmNetworkByChainId(11155111), undefined);
    assert.equal(getPaymosEvmNetworkByChainId(-1), undefined);

    for (const code of ["TRC20", "TON", "SOL", "NEAR", "SUI"]) {
      assert.equal(isPaymosNonEvmNetwork(code), true);
      assert.equal(isPaymosEvmNetwork(code), false);
      const info = getPaymosNetworkByCode(code);
      assert.ok(info);
      assert.equal(info.chainId, null);
      assert.equal(info.depositOnly, code === "NEAR" || code === "SUI");
    }
  });

  it("matches exact 45 ISO 4217 fiat currencies (4x0dp, 2x3dp, 39x2dp), 9 invoice statuses, and 18 webhook events", () => {
    assert.equal(PAYMOS_FIAT_CURRENCIES.length, 45);
    const zeroDp = PAYMOS_FIAT_CURRENCIES.filter((c) => PAYMOS_FIAT_MINOR_UNITS[c] === 0);
    const threeDp = PAYMOS_FIAT_CURRENCIES.filter((c) => PAYMOS_FIAT_MINOR_UNITS[c] === 3);
    const twoDp = PAYMOS_FIAT_CURRENCIES.filter((c) => PAYMOS_FIAT_MINOR_UNITS[c] === 2);

    assert.deepEqual(zeroDp.sort(), ["CLP", "JPY", "KRW", "VND"]);
    assert.deepEqual(threeDp.sort(), ["BHD", "KWD"]);
    assert.equal(twoDp.length, 39);
    assert.equal(getFiatMinorUnits("JPY"), 0);
    assert.equal(getFiatMinorUnits("KWD"), 3);
    assert.equal(getFiatMinorUnits("USD"), 2);
    assert.equal(getFiatMinorUnits("ZZZ"), null);
    assert.equal(isPaymosFiatCurrency("EUR"), true);

    assert.equal(PAYMOS_INVOICE_STATUSES.length, 9);
    for (const s of PAYMOS_INVOICE_STATUSES) {
      assert.equal(isPaymosInvoiceStatus(s), true);
    }

    assert.equal(PAYMOS_WEBHOOK_EVENTS.length, 18);
    for (const e of PAYMOS_WEBHOOK_EVENTS) {
      assert.equal(isPaymosWebhookEvent(e), true);
    }
    assert.equal(isPaymosWebhookEvent("invoice.paid_late"), true);
    assert.equal(isPaymosWebhookEvent("withdrawal.completion_rewound"), true);
    assert.equal(isPaymosWebhookEvent("payment_channel.deposit.reorged"), true);

    assert.equal(API_BASE_URL, "https://api.paymos.io");
    assert.equal(PAYMOS_PRODUCT_CANON.model, "custodial");
    assert.equal(PAYMOS_PRODUCT_CANON.incomingFeeStandard, "1.0%");
    assert.equal(PAYMOS_PRODUCT_CANON.incomingFeeHighVolumeFloor, "0.3%");
    assert.equal(getHttpErrorCategory(429), "rate_limit");
    assert.equal(getHttpErrorCategory(418), undefined);
  });

  it("validates EVM addresses, tx hashes, and explorer tx URLs", () => {
    assert.equal(isValidEvmAddress("0x1111111111111111111111111111111111111111"), true);
    assert.equal(isValidEvmAddress("0x1234"), false);
    const txHash = `0x${"ab".repeat(32)}`;
    assert.equal(isValidEvmTxHash(txHash), true);
    assert.equal(isValidEvmTxHash("0x1234"), false);

    assert.equal(buildEvmExplorerTxUrl(8453, txHash), `https://basescan.org/tx/${txHash}`);
    assert.equal(buildEvmExplorerTxUrl("PLASMA", txHash), `https://plasmascan.to/tx/${txHash}`);
    assert.throws(() => buildEvmExplorerTxUrl(999999, txHash), RangeError);
    assert.throws(() => buildEvmExplorerTxUrl(1, "not-a-tx"), TypeError);
  });
});

describe("Paymos Hosted Checkout Strict Validation", () => {
  it("accepts ONLY canonical checkout.paymos.io/invoice/{id} and pay.paymos.io/i/{id}", () => {
    const canonical = validateCheckoutUrl("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX");
    assert.equal(canonical.valid, true);
    if (canonical.valid) {
      assert.equal(canonical.kind, "canonical");
      assert.equal(canonical.invoiceId, "inv_74BPZFhr9qy9Uz2fbRkdJX");
      assert.equal(canonical.canonicalUrl, "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX");
    }

    const short = assertCheckoutUrl("https://pay.paymos.io/i/inv_prod_1");
    assert.equal(short.kind, "short");
    assert.equal(short.invoiceId, "inv_prod_1");
    assert.equal(short.canonicalUrl, "https://checkout.paymos.io/invoice/inv_prod_1");
    assert.equal(isValidCheckoutUrl("https://pay.paymos.io/i/inv-123_ABC"), true);
  });

  it("fails closed on every forbidden Hosted Checkout URL pattern", () => {
    const forbiddenUrls = [
      "",
      "http://checkout.paymos.io/invoice/inv_1",
      "HTTPS://checkout.paymos.io/invoice/inv_1",
      "javascript:alert(1)",
      "https://checkout.paymos.io/invoice/inv_1?foo=bar",
      "https://checkout.paymos.io/invoice/inv_1#frag",
      "https://checkout.paymos.io/invoice/inv_%31",
      "https://checkout.paymos.io/invoice/../inv_1",
      "https://checkout.paymos.io:443/invoice/inv_1",
      "https://pay.paymos.io:443/i/inv_1",
      "https://checkout.paymos.io./invoice/inv_1",
      "https://user:pass@checkout.paymos.io/invoice/inv_1",
      "https://checkout.paymos.io/i/inv_1",
      "https://pay.paymos.io/invoice/inv_1",
      ["https://paymos.io", "pay", "inv_1"].join("/"),
      ["https://paymos.io", "i", "inv_1"].join("/"),
      "https://evil.example/invoice/inv_1",
      "https://checkout.paymos.io/invoice/inv_1/",
      "https://checkout.paymos.io/invoice/inv_1\\extra",
      "https://checkout.paymos.io/invoice/inv_1\n",
      "https://checkout.paymos.io/invoice/pk_live_leakedkey",
    ];

    for (const badUrl of forbiddenUrls) {
      const result = validateCheckoutUrl(badUrl);
      assert.equal(result.valid, false, `Expected rejection for ${JSON.stringify(badUrl)}`);
    }
  });

  it("validates optional checkout amount, currency, and network parameters", () => {
    const okStable = validateCheckoutParameters({
      amount: "19.99",
      currency: "USDT",
      network: "BASE",
    });
    assert.equal(okStable.valid, true);
    assert.equal(okStable.currencyKind, "stablecoin");
    assert.equal(okStable.maxDecimals, 2);
    assert.equal(okStable.networkInfo?.chainId, 8453);

    const okGold = validateCheckoutParameters({
      amount: "0.012345",
      currency: "XAUT",
      network: "ERC20",
    });
    assert.equal(okGold.valid, true);
    assert.equal(okGold.currencyKind, "gold_backed");
    assert.equal(okGold.maxDecimals, 6);

    const okJpy = validateCheckoutParameters({ amount: "1500", currency: "JPY" });
    assert.equal(okJpy.valid, true);
    assert.equal(okJpy.maxDecimals, 0);

    const badJpy = validateCheckoutParameters({ amount: "1500.5", currency: "JPY" });
    assert.equal(badJpy.valid, false);

    const badUsdtPrecision = validateCheckoutParameters({ amount: "10.123", currency: "USDT" });
    assert.equal(badUsdtPrecision.valid, false);

    const badFiatPinned = validateCheckoutParameters({
      amount: "10.00",
      currency: "USD",
      network: "BASE",
    });
    assert.equal(badFiatPinned.valid, false);

    // LOW-3: non-string runtime inputs and secret redaction in error messages.
    const badRuntimeTypes = validateCheckoutParameters({
      amount: 123,
      currency: {},
      network: 99,
    });
    assert.equal(badRuntimeTypes.valid, false);
    assert.equal(badRuntimeTypes.errors.length, 3);

    const leakedSecretParam = ["pk", "live", "paramLeak123"].join("_");
    const redactedInvalid = validateCheckoutParameters({
      currency: leakedSecretParam,
      network: leakedSecretParam,
      amount: leakedSecretParam,
    });
    assert.equal(redactedInvalid.valid, false);
    for (const msg of redactedInvalid.errors) {
      assert.ok(!msg.includes(leakedSecretParam), `Secret leaked in error: ${msg}`);
      assert.ok(msg.includes("[REDACTED]"), `Expected [REDACTED] in error: ${msg}`);
    }
  });
});
