import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  type Stats,
} from "node:fs";
import { resolve } from "node:path";
import type { HardhatRuntimeEnvironment } from "hardhat/types/hre";
import type { NewTaskActionFunction } from "hardhat/types/tasks";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_PAYLOAD_BYTES,
  WEBHOOK_SIGNATURE_HEADER,
} from "../core/catalog.js";
import { isPaymosWebhookSecretFormat, verifyAndParseWebhook } from "../core/webhooks.js";
import {
  assertEnvVarName,
  emitTaskOutput,
  failTask,
  formatEnvVarLabelForError,
  readOwnEnvVar,
} from "./shared.js";

const PATH_CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;

export interface VerifyWebhookTaskArguments {
  readonly payload: string;
  readonly signature: string;
  readonly tolerance: number;
  readonly now: number;
  readonly secretEnv: string;
  readonly previousSecretEnv: string;
  readonly json: boolean;
  readonly quiet: boolean;
}

export interface VerifyWebhookTaskOutput {
  readonly valid: true;
  readonly eventId: string;
  readonly eventType: string;
  readonly knownEventType: boolean;
  readonly version: number;
  readonly occurredAt: number;
  readonly timestamp: number;
  readonly skewSeconds: number;
  readonly matchedIndex: number;
  readonly matchedSecretIndex: number;
  readonly signatureCount: number;
  readonly secretFormatWarning: boolean;
}

function readBoundedPayloadFile(filePath: string): Buffer {
  if (typeof filePath !== "string" || filePath.trim() === "" || PATH_CONTROL_CHARS_RE.test(filePath)) {
    failTask("Webhook payload path must be a non-empty file path without NUL or control characters.");
  }

  const resolvedPath = resolve(filePath);
  let lstats: Stats;
  try {
    lstats = lstatSync(resolvedPath);
  } catch {
    return failTask(
      "Unable to read webhook payload file. Check that the path exists and is readable.",
    );
  }

  if (lstats.isSymbolicLink()) {
    failTask("Webhook payload path must not be a symbolic link.");
  }
  if (!lstats.isFile()) {
    failTask("Webhook payload path must reference a regular file.");
  }
  if (lstats.size > MAX_WEBHOOK_PAYLOAD_BYTES) {
    failTask(
      `Webhook payload file exceeds maximum allowed size (${MAX_WEBHOOK_PAYLOAD_BYTES} bytes).`,
    );
  }

  const openFlags =
    fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0);

  let fd: number | null = null;
  try {
    fd = openSync(resolvedPath, openFlags);
    const stats = fstatSync(fd);
    if (!stats.isFile()) {
      failTask("Webhook payload path must reference a regular file.");
    }
    if (lstats.dev > 0 && lstats.ino > 0 && (stats.dev !== lstats.dev || stats.ino !== lstats.ino)) {
      failTask("Webhook payload file changed unexpectedly while opening.");
    }
    if (stats.size > MAX_WEBHOOK_PAYLOAD_BYTES) {
      failTask(
        `Webhook payload file exceeds maximum allowed size (${MAX_WEBHOOK_PAYLOAD_BYTES} bytes).`,
      );
    }

    const chunkSize = 65_536;
    const chunks: Buffer[] = [];
    let totalBytes = 0;

    for (;;) {
      const buf = Buffer.allocUnsafe(chunkSize);
      const bytesRead = readSync(fd, buf, 0, chunkSize, null);
      if (bytesRead <= 0) {
        break;
      }
      totalBytes += bytesRead;
      if (totalBytes > MAX_WEBHOOK_PAYLOAD_BYTES) {
        failTask(
          `Webhook payload file exceeds maximum allowed size (${MAX_WEBHOOK_PAYLOAD_BYTES} bytes).`,
        );
      }
      chunks.push(buf.subarray(0, bytesRead));
    }

    return Buffer.concat(chunks, totalBytes);
  } catch (err) {
    if (err instanceof Error && err.name === "HardhatPluginError") {
      throw err;
    }
    return failTask(
      "Unable to read webhook payload file. Check that the path exists and is readable.",
    );
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors.
      }
    }
  }
}

const verifyWebhookAction: NewTaskActionFunction<VerifyWebhookTaskArguments> = async (
  taskArgs,
  _hre: HardhatRuntimeEnvironment,
): Promise<VerifyWebhookTaskOutput> => {
  const payloadPath = typeof taskArgs.payload === "string" ? taskArgs.payload : "";
  if (payloadPath.trim() === "") {
    failTask("Missing required --payload <file> path to the raw webhook request body.");
  }

  const signatureHeader = typeof taskArgs.signature === "string" ? taskArgs.signature : "";
  if (signatureHeader.trim() === "") {
    failTask(`Missing required --signature value for the ${WEBHOOK_SIGNATURE_HEADER} header.`);
  }

  const primaryEnvName = assertEnvVarName(
    "--secret-env",
    taskArgs.secretEnv || "PAYMOS_WEBHOOK_SECRET",
  );
  const primarySecret = readOwnEnvVar(primaryEnvName);
  if (primarySecret === undefined) {
    failTask(
      `${formatEnvVarLabelForError(primaryEnvName)} is not set. Export your Paymos webhook signing secret (whsec_*) in the environment instead of passing secrets on the CLI.`,
    );
  }

  let previousSecret: string | undefined;
  const previousEnvRaw =
    typeof taskArgs.previousSecretEnv === "string" ? taskArgs.previousSecretEnv.trim() : "";
  if (previousEnvRaw !== "") {
    const previousEnvName = assertEnvVarName("--previous-secret-env", previousEnvRaw);
    previousSecret = readOwnEnvVar(previousEnvName);
  }

  const rawNow = taskArgs.now;
  let nowSeconds: number | undefined;
  if (rawNow !== undefined) {
    if (typeof rawNow !== "number" || !Number.isSafeInteger(rawNow) || rawNow < 0) {
      failTask("--now must be 0 (system clock) or a positive integer Unix timestamp.");
    }
    nowSeconds = rawNow === 0 ? undefined : rawNow;
  }

  const extraSecrets = [primarySecret, previousSecret, signatureHeader];
  const rawBody = readBoundedPayloadFile(payloadPath);

  const toleranceSeconds =
    typeof taskArgs.tolerance === "number"
      ? taskArgs.tolerance
      : DEFAULT_WEBHOOK_TOLERANCE_SECONDS;

  const parsedResult = verifyAndParseWebhook({
    secret: primarySecret,
    previousSecret,
    signatureHeader,
    rawBody,
    toleranceSeconds,
    nowSeconds,
  });

  if (!parsedResult.ok) {
    failTask(
      `Webhook verification failed (${parsedResult.stage}/${parsedResult.reason}): ${parsedResult.message}`,
      extraSecrets,
    );
  }

  const secretFormatWarning =
    !isPaymosWebhookSecretFormat(primarySecret) ||
    (previousSecret !== undefined && !isPaymosWebhookSecretFormat(previousSecret));

  const output: VerifyWebhookTaskOutput = Object.freeze({
    valid: true,
    eventId: parsedResult.event.event_id,
    eventType: parsedResult.event.event_type,
    knownEventType: parsedResult.event.known_event_type,
    version: parsedResult.event.version,
    occurredAt: parsedResult.event.occurred_at,
    timestamp: parsedResult.verification.timestamp,
    skewSeconds: parsedResult.verification.skewSeconds,
    matchedIndex: parsedResult.verification.matchedIndex,
    matchedSecretIndex: parsedResult.verification.matchedSecretIndex,
    signatureCount: parsedResult.verification.signatureCount,
    secretFormatWarning,
  });

  const secretLabel =
    output.matchedSecretIndex === 0
      ? "primary secret"
      : `rotated secret #${output.matchedSecretIndex}`;

  const lines = [
    `Paymos webhook signature verified (${WEBHOOK_SIGNATURE_HEADER})`,
    `  Event ID:   ${output.eventId}`,
    `  Event Type: ${output.eventType}${output.knownEventType ? "" : " (unrecognized event type)"}`,
    `  Version:    ${output.version}`,
    `  Timestamp:  ${output.timestamp} (skew ${output.skewSeconds}s)`,
    `  Match:      v1[${output.matchedIndex}] of ${output.signatureCount} via ${secretLabel}`,
  ];
  if (secretFormatWarning) {
    lines.push(
      "  Warning:    Configured webhook secret does not start with the standard whsec_ prefix.",
    );
  }

  emitTaskOutput(output, { json: taskArgs.json, quiet: taskArgs.quiet, lines });
  return output;
};

export default verifyWebhookAction;
