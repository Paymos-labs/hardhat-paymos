import { HardhatPluginError } from "hardhat/plugins";
import { redactAndTruncate, toAsciiLowerCase } from "../core/problem.js";

export const PAYMOS_PLUGIN_ID = "@paymos/hardhat" as const;

const ENV_VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const SAFE_DISPLAY_ENV_NAME_RE = /^[A-Z][A-Z0-9_]{0,63}$/;
const ACCIDENTAL_SECRET_PREFIX_RE = /^(?:whsec_|wgt_|(?:pk|rk|sk|rs)_(?:live|test)_)/i;
const FORBIDDEN_ENV_NAMES: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

/**
 * Throws a redacted `HardhatPluginError` scoped to `@paymos/hardhat`.
 * Guarantees secrets never leak into terminal output or stack summaries.
 */
export function failTask(
  message: string,
  extraSecrets?: readonly (string | null | undefined)[],
): never {
  throw new HardhatPluginError(PAYMOS_PLUGIN_ID, redactAndTruncate(message, 320, extraSecrets));
}

/**
 * Validates that a CLI option contains an environment variable NAME (e.g. `PAYMOS_WEBHOOK_SECRET`),
 * never a raw credential value or prototype-polluting identifier.
 */
export function assertEnvVarName(optionLabel: string, rawName: string): string {
  const trimmed = typeof rawName === "string" ? rawName.trim() : "";
  if (trimmed === "") {
    failTask(`${optionLabel} must be a non-empty environment variable name.`);
  }
  if (ACCIDENTAL_SECRET_PREFIX_RE.test(trimmed)) {
    failTask(
      `${optionLabel} must be an environment variable name (for example, PAYMOS_WEBHOOK_SECRET), never a raw secret passed on the command line.`,
      [trimmed],
    );
  }
  if (FORBIDDEN_ENV_NAMES.has(toAsciiLowerCase(trimmed))) {
    failTask(`${optionLabel} must not use a reserved JavaScript object property name.`);
  }
  if (!ENV_VAR_NAME_RE.test(trimmed)) {
    failTask(
      `${optionLabel} must be a valid environment variable identifier (letters, digits, and underscores only).`,
      [trimmed],
    );
  }
  return trimmed;
}

/**
 * Reads an own property from `process.env` without walking the prototype chain.
 */
export function readOwnEnvVar(envName: string): string | undefined {
  if (!Object.prototype.hasOwnProperty.call(process.env, envName)) {
    return undefined;
  }
  const value = process.env[envName];
  return typeof value === "string" && value.trim() !== "" ? value : undefined;
}

/**
 * Returns a safe label for error diagnostics — only echoes canonical ALL_CAPS env var names,
 * avoiding echoing suspicious or mixed-case values that could be accidental secrets.
 */
export function formatEnvVarLabelForError(envName: string): string {
  return SAFE_DISPLAY_ENV_NAME_RE.test(envName)
    ? `Environment variable ${envName}`
    : "The configured webhook secret environment variable";
}

/**
 * Safely writes task output to stdout unless `quiet` is enabled.
 */
export function emitTaskOutput(
  payload: unknown,
  options: { readonly json?: boolean; readonly quiet?: boolean; readonly lines?: readonly string[] },
): void {
  if (options.quiet) {
    return;
  }
  if (options.json) {
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    return;
  }
  if (options.lines && options.lines.length > 0) {
    process.stdout.write(`${options.lines.join("\n")}\n`);
  }
}
