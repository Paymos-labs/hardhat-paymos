import type { HardhatRuntimeEnvironment } from "hardhat/types/hre";
import type { NewTaskActionFunction } from "hardhat/types/tasks";
import {
  validateCheckoutParameters,
  validateCheckoutUrl,
  type ValidatedCheckoutParameters,
} from "../core/checkout.js";
import { isPaymosEvmNetworkInfo } from "../core/evm.js";
import { emitTaskOutput, failTask } from "./shared.js";

export interface ValidateCheckoutTaskArguments {
  readonly url: string;
  readonly amount: string;
  readonly currency: string;
  readonly paymosNetwork: string;
  readonly json: boolean;
  readonly quiet: boolean;
}

export interface ValidateCheckoutTaskOutput {
  readonly valid: true;
  readonly url: string;
  readonly canonicalUrl: string;
  readonly host: "checkout.paymos.io" | "pay.paymos.io";
  readonly kind: "canonical" | "short";
  readonly invoiceId: string;
  readonly parameters?: ValidatedCheckoutParameters;
}

const validateCheckoutAction: NewTaskActionFunction<ValidateCheckoutTaskArguments> = async (
  taskArgs,
  _hre: HardhatRuntimeEnvironment,
): Promise<ValidateCheckoutTaskOutput> => {
  const rawUrl = typeof taskArgs.url === "string" ? taskArgs.url : "";
  if (rawUrl.trim() === "") {
    failTask(
      "Missing required --url value (expected https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}).",
    );
  }

  const urlResult = validateCheckoutUrl(rawUrl);
  if (!urlResult.valid) {
    failTask(`Invalid Paymos Hosted Checkout URL (${urlResult.reason}): ${urlResult.message}`, [
      rawUrl,
    ]);
  }

  const hasParameters =
    (typeof taskArgs.amount === "string" && taskArgs.amount.trim() !== "") ||
    (typeof taskArgs.currency === "string" && taskArgs.currency.trim() !== "") ||
    (typeof taskArgs.paymosNetwork === "string" && taskArgs.paymosNetwork.trim() !== "");

  let validatedParams: ValidatedCheckoutParameters | undefined;
  if (hasParameters) {
    validatedParams = validateCheckoutParameters({
      amount: taskArgs.amount || undefined,
      currency: taskArgs.currency || undefined,
      network: taskArgs.paymosNetwork || undefined,
    });
    if (!validatedParams.valid) {
      failTask(`Invalid checkout parameters: ${validatedParams.errors.join(" ")}`);
    }
  }

  const output: ValidateCheckoutTaskOutput = Object.freeze({
    valid: true,
    url: urlResult.url,
    canonicalUrl: urlResult.canonicalUrl,
    host: urlResult.host,
    kind: urlResult.kind,
    invoiceId: urlResult.invoiceId,
    ...(validatedParams !== undefined ? { parameters: validatedParams } : {}),
  });

  const lines = [
    "Paymos Hosted Checkout URL is valid",
    `  URL:           ${output.url}`,
    `  Canonical URL: ${output.canonicalUrl}`,
    `  Format:        ${output.kind} (${output.host})`,
    `  Invoice ID:    ${output.invoiceId}`,
  ];

  if (validatedParams) {
    if (validatedParams.currency) {
      const kindLabel =
        validatedParams.currencyKind === "gold_backed"
          ? "gold-backed asset"
          : validatedParams.currencyKind === "stablecoin"
            ? "stablecoin"
            : "ISO 4217 fiat";
      lines.push(
        `  Currency:      ${validatedParams.currency} (${kindLabel}, up to ${validatedParams.maxDecimals} decimal places)`,
      );
    }
    if (validatedParams.amount) {
      lines.push(`  Amount:        ${validatedParams.amount}`);
    }
    if (validatedParams.networkInfo) {
      const net = validatedParams.networkInfo;
      const chainLabel = isPaymosEvmNetworkInfo(net)
        ? `EVM chainId ${net.chainId}`
        : `non-EVM (${net.family})`;
      const withdrawalNote = net.depositOnly ? "invoice deposit-only" : "deposits + Payment Channels + withdrawals";
      lines.push(`  Network:       ${net.code} (${net.name}, ${chainLabel}, ${withdrawalNote})`);
    }
  }

  emitTaskOutput(output, { json: taskArgs.json, quiet: taskArgs.quiet, lines });
  return output;
};

export default validateCheckoutAction;
