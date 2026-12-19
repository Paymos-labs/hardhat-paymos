import { emptyTask, task } from "hardhat/config";
import * as hardhatPlugins from "hardhat/plugins";
import { ArgumentType } from "hardhat/types/arguments";
import type { HardhatPlugin } from "hardhat/types/plugins";
import { PAYMOS_PLUGIN_ID } from "./tasks/shared.js";

export * from "./core/index.js";
export type { VerifyWebhookTaskArguments, VerifyWebhookTaskOutput } from "./tasks/verify-webhook.js";
export type { CheckTimeTaskArguments, CheckTimeTaskOutput } from "./tasks/check-time.js";
export type {
  ValidateCheckoutTaskArguments,
  ValidateCheckoutTaskOutput,
} from "./tasks/validate-checkout.js";
export type { EvmNetworksTaskArguments, EvmNetworksTaskOutput } from "./tasks/evm-networks.js";

const pluginDefinition: HardhatPlugin = {
  id: PAYMOS_PLUGIN_ID,
  npmPackage: PAYMOS_PLUGIN_ID,
  tasks: [
    emptyTask(
      "paymos",
      "Paymos custodial crypto payment verification, server clock checks, Hosted Checkout validation, and EVM network tools",
    ).build(),

    task(
      ["paymos", "verify-webhook"],
      "Verify a Paymos X-Webhook-Signature offline using constant-time HMAC-SHA256",
    )
      .addOption({
        name: "payload",
        description: "Path to the raw webhook request body file (max 1 MiB)",
        type: ArgumentType.FILE,
        defaultValue: "",
      })
      .addOption({
        name: "signature",
        description: "Exact X-Webhook-Signature header value (t={unix},v1={64-lower-hex})",
        type: ArgumentType.STRING,
        defaultValue: "",
      })
      .addOption({
        name: "tolerance",
        description: "Replay tolerance window in seconds (0..86400)",
        type: ArgumentType.INT,
        defaultValue: 300,
      })
      .addOption({
        name: "now",
        description: "Optional reference Unix timestamp override in seconds (0 = system clock)",
        type: ArgumentType.INT,
        defaultValue: 0,
      })
      .addOption({
        name: "secretEnv",
        description: "Environment variable name holding the primary Paymos webhook secret",
        type: ArgumentType.STRING,
        defaultValue: "PAYMOS_WEBHOOK_SECRET",
      })
      .addOption({
        name: "previousSecretEnv",
        description: "Optional environment variable name holding a rotated previous webhook secret",
        type: ArgumentType.STRING,
        defaultValue: "PAYMOS_WEBHOOK_PREVIOUS_SECRET",
      })
      .addFlag({
        name: "json",
        description: "Emit structured JSON output",
      })
      .addFlag({
        name: "quiet",
        description: "Suppress stdout output",
      })
      .setAction(() => import("./tasks/verify-webhook.js"))
      .build(),

    task(
      ["paymos", "check-time"],
      "Check local clock skew against unsigned GET https://api.paymos.io/v1/time",
    )
      .addOption({
        name: "timeout",
        description: "HTTP request timeout in milliseconds (100..60000)",
        type: ArgumentType.INT,
        defaultValue: 10_000,
      })
      .addOption({
        name: "maxSkew",
        description: "Advisory maximum clock skew threshold in seconds (0..86400)",
        type: ArgumentType.INT,
        defaultValue: 30,
      })
      .addFlag({
        name: "strict",
        description: "Fail with a non-zero error if clock skew exceeds --max-skew",
      })
      .addFlag({
        name: "json",
        description: "Emit structured JSON output",
      })
      .addFlag({
        name: "quiet",
        description: "Suppress stdout output",
      })
      .setAction(() => import("./tasks/check-time.js"))
      .build(),

    task(
      ["paymos", "validate-checkout"],
      "Strictly validate a Paymos Hosted Checkout URL and optional amount/currency/network parameters",
    )
      .addOption({
        name: "url",
        description:
          "Hosted Checkout URL (https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id})",
        type: ArgumentType.STRING,
        defaultValue: "",
      })
      .addOption({
        name: "amount",
        description: "Optional positive invoice decimal amount string to validate",
        type: ArgumentType.STRING,
        defaultValue: "",
      })
      .addOption({
        name: "currency",
        description: "Optional ISO 4217 fiat currency (45) or accepted asset (USDT, USDC, USD1, DAI, XAUT)",
        type: ArgumentType.STRING,
        defaultValue: "",
      })
      .addOption({
        name: "paymosNetwork",
        description:
          "Optional Paymos mainnet deposit network code (13 networks, e.g. ERC20, BASE, PLASMA)",
        type: ArgumentType.STRING,
        defaultValue: "",
      })
      .addFlag({
        name: "json",
        description: "Emit structured JSON output",
      })
      .addFlag({
        name: "quiet",
        description: "Suppress stdout output",
      })
      .setAction(() => import("./tasks/validate-checkout.js"))
      .build(),

    task(
      ["paymos", "evm-networks"],
      "List canonical Paymos EVM and non-EVM mainnet networks and accepted assets",
    )
      .addFlag({
        name: "evmOnly",
        description: "List only the 8 EVM mainnet networks with EIP-155 chain IDs",
      })
      .addOption({
        name: "chainId",
        description: "Filter by a specific Paymos EVM mainnet EIP-155 chain ID",
        type: ArgumentType.INT,
        defaultValue: 0,
      })
      .addFlag({
        name: "json",
        description: "Emit structured JSON output",
      })
      .addFlag({
        name: "quiet",
        description: "Suppress stdout output",
      })
      .setAction(() => import("./tasks/evm-networks.js"))
      .build(),
  ],
};

type DefinePluginFn = (plugin: HardhatPlugin) => HardhatPlugin;
const maybeDefinePlugin = (hardhatPlugins as { definePlugin?: DefinePluginFn }).definePlugin;

/**
 * Official Hardhat 3 plugin for Paymos (`@paymos/hardhat`).
 * Add to `plugins: [paymosPlugin]` inside `hardhat.config.ts`.
 */
export const paymosPlugin: HardhatPlugin =
  typeof maybeDefinePlugin === "function"
    ? maybeDefinePlugin(pluginDefinition)
    : pluginDefinition;

export default paymosPlugin;
