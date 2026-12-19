import type { HardhatRuntimeEnvironment } from "hardhat/types/hre";
import type { NewTaskActionFunction } from "hardhat/types/tasks";
import {
  DEFAULT_REQUEST_TIMEOUT_MS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
} from "../core/catalog.js";
import { fetchServerTime, type ServerTimeCheckResult } from "../core/signing.js";
import { emitTaskOutput, failTask } from "./shared.js";

export interface CheckTimeTaskArguments {
  readonly timeout: number;
  readonly maxSkew: number;
  readonly strict: boolean;
  readonly json: boolean;
  readonly quiet: boolean;
}

export interface CheckTimeTaskOutput extends ServerTimeCheckResult {
  readonly maxSkewSeconds: number;
  readonly withinThreshold: boolean;
}

const checkTimeAction: NewTaskActionFunction<CheckTimeTaskArguments> = async (
  taskArgs,
  _hre: HardhatRuntimeEnvironment,
): Promise<CheckTimeTaskOutput> => {
  const timeoutMs =
    typeof taskArgs.timeout === "number" ? taskArgs.timeout : DEFAULT_REQUEST_TIMEOUT_MS;
  const maxSkewSeconds = typeof taskArgs.maxSkew === "number" ? taskArgs.maxSkew : 30;

  if (
    !Number.isSafeInteger(maxSkewSeconds) ||
    maxSkewSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    maxSkewSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    failTask(
      `--max-skew must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    );
  }

  let result: ServerTimeCheckResult;
  try {
    result = await fetchServerTime({ timeoutMs });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Failed to query Paymos /v1/time.";
    failTask(message);
  }

  const withinThreshold = result.skewSeconds <= maxSkewSeconds;
  const output: CheckTimeTaskOutput = Object.freeze({
    ...result,
    maxSkewSeconds,
    withinThreshold,
  });

  const signPrefix = output.offsetSeconds > 0 ? "+" : "";
  const statusLabel = withinThreshold
    ? `OK (within ${maxSkewSeconds}s threshold)`
    : `WARNING (exceeds ${maxSkewSeconds}s threshold)`;

  const lines = [
    `Paymos server time check (${output.url}, unsigned GET)`,
    `  Server time: ${output.serverTime} (${output.serverIso})`,
    `  Local time:  ${output.localTime}`,
    `  Clock skew:  ${output.skewSeconds}s (offset ${signPrefix}${output.offsetSeconds}s)`,
    `  Latency:     ${output.latencyMs}ms`,
    `  Status:      ${statusLabel}`,
  ];

  emitTaskOutput(output, { json: taskArgs.json, quiet: taskArgs.quiet, lines });

  if (taskArgs.strict && !withinThreshold) {
    failTask(
      `Local clock skew (${output.skewSeconds}s) exceeds --max-skew threshold (${maxSkewSeconds}s). Synchronize system NTP clock before signing requests.`,
    );
  }

  return output;
};

export default checkTimeAction;
