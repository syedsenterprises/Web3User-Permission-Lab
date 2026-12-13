/**
 * Web3User Permission Lab - BLK-03 Stage 5G
 * Fail-closed sandbox guardrails for opt-in live AWS/GCP KMS validation.
 *
 * Enforces strict provider separation (no shared confirmation or fingerprint variables),
 * non-production environment checks, and explicit sandbox resource identification.
 */

export type LiveKmsProvider = "aws" | "gcp";

const PROD_MARKER_REGEX = /(?:^|[-_/:.])(prod|production)(?:$|[-_/:.])/i;
const SANDBOX_MARKER_REGEX = /(?:sandbox|staging|dev|test)/i;
const FINGERPRINT_HEX_REGEX = /^[0-9a-f]{64}$/i;

export interface ValidatedSandboxEnv {
  resourceId: string;
  expectedFingerprint: string;
  region?: string;
  allowSoftwareInSandbox?: boolean;
}

export function assertSandboxGuardrails(
  provider: LiveKmsProvider,
  resourceId: string,
  env: NodeJS.ProcessEnv = process.env,
): ValidatedSandboxEnv {
  if (env.WEB3USER_KMS_LIVE_TEST !== "1") {
    throw new Error("REFUSED: WEB3USER_KMS_LIVE_TEST must equal '1' to execute live KMS sandbox tests");
  }

  if (env.NODE_ENV === "production") {
    throw new Error("REFUSED: Live KMS sandbox tests cannot run when NODE_ENV=production");
  }

  if (!env.NODE_ENV || env.NODE_ENV.trim() === "") {
    throw new Error("REFUSED: NODE_ENV must be explicitly set (e.g., 'test') for live KMS sandbox tests");
  }

  const trimmedResource = resourceId.trim();
  if (!trimmedResource) {
    throw new Error("REFUSED: Target sandbox KMS resource identifier is empty");
  }

  if (PROD_MARKER_REGEX.test(trimmedResource)) {
    throw new Error(
      `REFUSED: Resource identifier '${trimmedResource}' appears to target a production resource`,
    );
  }

  if (!SANDBOX_MARKER_REGEX.test(trimmedResource)) {
    throw new Error(
      `REFUSED: Resource identifier '${trimmedResource}' must explicitly include a sandbox/staging/dev/test marker`,
    );
  }

  const confirmVar =
    provider === "aws" ? "WITNESS_AWS_SANDBOX_CONFIRM" : "WITNESS_GCP_SANDBOX_CONFIRM";
  const fpVar =
    provider === "aws"
      ? "WITNESS_AWS_EXPECTED_KEY_FINGERPRINT"
      : "WITNESS_GCP_EXPECTED_KEY_FINGERPRINT";

  const confirm = env[confirmVar]?.trim() ?? "";
  if (!confirm || confirm !== trimmedResource) {
    throw new Error(
      `REFUSED: ${confirmVar} must exactly match the configured ${provider.toUpperCase()} sandbox resource identifier`,
    );
  }

  const rawFingerprint = env[fpVar]?.trim() ?? "";
  if (!rawFingerprint || !FINGERPRINT_HEX_REGEX.test(rawFingerprint)) {
    throw new Error(
      `REFUSED: ${fpVar} must be a valid 64-character hex SHA-256 fingerprint`,
    );
  }

  if (provider === "aws") {
    const region = env.WITNESS_AWS_REGION?.trim() ?? "";
    if (!region) {
      throw new Error("REFUSED: WITNESS_AWS_REGION is required for live AWS KMS sandbox validation");
    }
    return {
      resourceId: trimmedResource,
      expectedFingerprint: rawFingerprint.toLowerCase(),
      region,
    };
  }

  return {
    resourceId: trimmedResource,
    expectedFingerprint: rawFingerprint.toLowerCase(),
    allowSoftwareInSandbox: env.WITNESS_GCP_ALLOW_SOFTWARE_IN_SANDBOX === "true",
  };
}
