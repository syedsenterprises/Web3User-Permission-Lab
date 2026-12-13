/**
 * Web3User Permission Lab - BLK-03 Stage 5G
 * Offline Unit Tests for Live KMS Sandbox Guardrails (GAP-06).
 */

import { describe, expect, it } from "vitest";
import { assertSandboxGuardrails } from "./helpers/kms-live-guardrails.js";
import { GcpKmsWitnessSigner } from "../../src/witness/gcp-kms-signer.js";
import { KmsKeyValidationError } from "../../src/witness/cloud-kms-signer.js";

const VALID_AWS_KEY = "alias/web3user-blk03-sandbox-ed25519";
const VALID_GCP_KEY =
  "projects/gen-lang-client-0820078885/locations/asia-south1/keyRings/web3user-blk03-sandbox-ring/cryptoKeys/web3user-blk03-sandbox-ed25519/cryptoKeyVersions/1";
const VALID_FP = "a".repeat(64);

describe("BLK-03 Stage 5G: Live KMS Sandbox Guardrails (Offline)", () => {
  it("accepts valid provider-specific AWS and GCP sandbox environments", () => {
    const awsRes = assertSandboxGuardrails("aws", VALID_AWS_KEY, {
      NODE_ENV: "test",
      WEB3USER_KMS_LIVE_TEST: "1",
      WITNESS_AWS_SANDBOX_CONFIRM: VALID_AWS_KEY,
      WITNESS_AWS_EXPECTED_KEY_FINGERPRINT: VALID_FP,
      WITNESS_AWS_REGION: "ap-south-1",
    });
    expect(awsRes).toEqual({
      resourceId: VALID_AWS_KEY,
      expectedFingerprint: VALID_FP,
      region: "ap-south-1",
    });

    const gcpRes = assertSandboxGuardrails("gcp", VALID_GCP_KEY, {
      NODE_ENV: "test",
      WEB3USER_KMS_LIVE_TEST: "1",
      WITNESS_GCP_SANDBOX_CONFIRM: VALID_GCP_KEY,
      WITNESS_GCP_EXPECTED_KEY_FINGERPRINT: VALID_FP,
      WITNESS_GCP_ALLOW_SOFTWARE_IN_SANDBOX: "true",
    });
    expect(gcpRes).toEqual({
      resourceId: VALID_GCP_KEY,
      expectedFingerprint: VALID_FP,
      allowSoftwareInSandbox: true,
    });
  });

  it("rejects missing or incorrect confirmation", () => {
    expect(() =>
      assertSandboxGuardrails("aws", VALID_AWS_KEY, {
        NODE_ENV: "test",
        WEB3USER_KMS_LIVE_TEST: "1",
        WITNESS_AWS_EXPECTED_KEY_FINGERPRINT: VALID_FP,
        WITNESS_AWS_REGION: "ap-south-1",
      }),
    ).toThrow(/WITNESS_AWS_SANDBOX_CONFIRM must exactly match/);

    expect(() =>
      assertSandboxGuardrails("gcp", VALID_GCP_KEY, {
        NODE_ENV: "test",
        WEB3USER_KMS_LIVE_TEST: "1",
        WITNESS_GCP_SANDBOX_CONFIRM: "projects/wrong/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
        WITNESS_GCP_EXPECTED_KEY_FINGERPRINT: VALID_FP,
      }),
    ).toThrow(/WITNESS_GCP_SANDBOX_CONFIRM must exactly match/);
  });

  it("rejects missing or malformed fingerprint", () => {
    expect(() =>
      assertSandboxGuardrails("aws", VALID_AWS_KEY, {
        NODE_ENV: "test",
        WEB3USER_KMS_LIVE_TEST: "1",
        WITNESS_AWS_SANDBOX_CONFIRM: VALID_AWS_KEY,
        WITNESS_AWS_REGION: "ap-south-1",
      }),
    ).toThrow(/WITNESS_AWS_EXPECTED_KEY_FINGERPRINT must be a valid 64-character hex/);

    expect(() =>
      assertSandboxGuardrails("gcp", VALID_GCP_KEY, {
        NODE_ENV: "test",
        WEB3USER_KMS_LIVE_TEST: "1",
        WITNESS_GCP_SANDBOX_CONFIRM: VALID_GCP_KEY,
        WITNESS_GCP_EXPECTED_KEY_FINGERPRINT: "not-a-valid-hex-fingerprint",
      }),
    ).toThrow(/WITNESS_GCP_EXPECTED_KEY_FINGERPRINT must be a valid 64-character hex/);
  });

  it("rejects production-like resource names and resources without sandbox markers", () => {
    expect(() =>
      assertSandboxGuardrails("aws", "alias/web3user-prod-ed25519", {
        NODE_ENV: "test",
        WEB3USER_KMS_LIVE_TEST: "1",
        WITNESS_AWS_SANDBOX_CONFIRM: "alias/web3user-prod-ed25519",
        WITNESS_AWS_EXPECTED_KEY_FINGERPRINT: VALID_FP,
        WITNESS_AWS_REGION: "ap-south-1",
      }),
    ).toThrow(/appears to target a production resource/);

    expect(() =>
      assertSandboxGuardrails("aws", "alias/web3user-unmarked-key", {
        NODE_ENV: "test",
        WEB3USER_KMS_LIVE_TEST: "1",
        WITNESS_AWS_SANDBOX_CONFIRM: "alias/web3user-unmarked-key",
        WITNESS_AWS_EXPECTED_KEY_FINGERPRINT: VALID_FP,
        WITNESS_AWS_REGION: "ap-south-1",
      }),
    ).toThrow(/must explicitly include a sandbox\/staging\/dev\/test marker/);
  });

  it("rejects NODE_ENV=production, missing NODE_ENV, or missing WEB3USER_KMS_LIVE_TEST=1", () => {
    expect(() =>
      assertSandboxGuardrails("aws", VALID_AWS_KEY, {
        NODE_ENV: "production",
        WEB3USER_KMS_LIVE_TEST: "1",
        WITNESS_AWS_SANDBOX_CONFIRM: VALID_AWS_KEY,
        WITNESS_AWS_EXPECTED_KEY_FINGERPRINT: VALID_FP,
        WITNESS_AWS_REGION: "ap-south-1",
      }),
    ).toThrow(/cannot run when NODE_ENV=production/);

    expect(() =>
      assertSandboxGuardrails("aws", VALID_AWS_KEY, {
        WEB3USER_KMS_LIVE_TEST: "1",
        WITNESS_AWS_SANDBOX_CONFIRM: VALID_AWS_KEY,
        WITNESS_AWS_EXPECTED_KEY_FINGERPRINT: VALID_FP,
        WITNESS_AWS_REGION: "ap-south-1",
      }),
    ).toThrow(/NODE_ENV must be explicitly set/);

    expect(() =>
      assertSandboxGuardrails("aws", VALID_AWS_KEY, {
        NODE_ENV: "test",
        WITNESS_AWS_SANDBOX_CONFIRM: VALID_AWS_KEY,
        WITNESS_AWS_EXPECTED_KEY_FINGERPRINT: VALID_FP,
        WITNESS_AWS_REGION: "ap-south-1",
      }),
    ).toThrow(/WEB3USER_KMS_LIVE_TEST must equal '1'/);
  });

  it("rejects cross-provider variable reuse (no fallback to shared or other provider vars)", () => {
    // Providing GCP vars or legacy shared vars when running AWS must fail closed
    expect(() =>
      assertSandboxGuardrails("aws", VALID_AWS_KEY, {
        NODE_ENV: "test",
        WEB3USER_KMS_LIVE_TEST: "1",
        WITNESS_KMS_SANDBOX_CONFIRM: VALID_AWS_KEY,
        WITNESS_EXPECTED_KEY_FINGERPRINT: VALID_FP,
        WITNESS_GCP_SANDBOX_CONFIRM: VALID_AWS_KEY,
        WITNESS_GCP_EXPECTED_KEY_FINGERPRINT: VALID_FP,
        WITNESS_AWS_REGION: "ap-south-1",
      }),
    ).toThrow(/WITNESS_AWS_SANDBOX_CONFIRM must exactly match/);

    // Providing AWS vars when running GCP must fail closed
    expect(() =>
      assertSandboxGuardrails("gcp", VALID_GCP_KEY, {
        NODE_ENV: "test",
        WEB3USER_KMS_LIVE_TEST: "1",
        WITNESS_AWS_SANDBOX_CONFIRM: VALID_GCP_KEY,
        WITNESS_AWS_EXPECTED_KEY_FINGERPRINT: VALID_FP,
      }),
    ).toThrow(/WITNESS_GCP_SANDBOX_CONFIRM must exactly match/);
  });

  it("rejects GCP SOFTWARE protection when WITNESS_GCP_ALLOW_SOFTWARE_IN_SANDBOX is not explicitly 'true'", async () => {
    const validated = assertSandboxGuardrails("gcp", VALID_GCP_KEY, {
      NODE_ENV: "test",
      WEB3USER_KMS_LIVE_TEST: "1",
      WITNESS_GCP_SANDBOX_CONFIRM: VALID_GCP_KEY,
      WITNESS_GCP_EXPECTED_KEY_FINGERPRINT: VALID_FP,
    });
    expect(validated.allowSoftwareInSandbox).toBe(false);

    const mockSoftwareGcpClient: any = {
      getCryptoKeyVersion: async () => [
        {
          name: VALID_GCP_KEY,
          state: "ENABLED",
          protectionLevel: "SOFTWARE",
          algorithm: "EC_SIGN_ED25519",
        },
      ],
    };

    const signer = new GcpKmsWitnessSigner(
      {
        provider: "gcp",
        witnessId: "witness-gcp-guardrail-sw",
        keyVersionName: VALID_GCP_KEY,
        expectedKeyFingerprint: validated.expectedFingerprint,
        allowSoftwareInSandbox: validated.allowSoftwareInSandbox,
      },
      mockSoftwareGcpClient,
    );

    await expect(signer.initialize()).rejects.toThrow(KmsKeyValidationError);
  });
});
