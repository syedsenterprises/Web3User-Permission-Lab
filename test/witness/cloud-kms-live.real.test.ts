/**
 * Web3User Permission Lab - BLK-03 Stage 4 / Stage 5G
 * Opt-in Live AWS KMS / GCP Cloud KMS Sandbox Validation Suite
 *
 * Environment-variable contract (strictly separated per provider):
 * - WEB3USER_KMS_LIVE_TEST=1                  Explicit opt-in gate (suite skipped otherwise).
 * - NODE_ENV                                  Must be explicitly set and NOT "production" (fail-closed).
 *
 * AWS Sandbox Variables (when testing AWS):
 * - WITNESS_AWS_KEY_ID                        Sandbox AWS KMS Key ID/ARN/Alias (must contain sandbox/staging/dev/test, no prod).
 * - WITNESS_AWS_SANDBOX_CONFIRM               Must exactly match WITNESS_AWS_KEY_ID.
 * - WITNESS_AWS_REGION                        Target AWS region.
 * - WITNESS_AWS_EXPECTED_KEY_FINGERPRINT      Expected 64-char lowercase SHA-256 raw public key fingerprint.
 * - WITNESS_AWS_USE_FIPS                      Optional ("false" for regions without KMS FIPS endpoints).
 *
 * GCP Sandbox Variables (when testing GCP):
 * - WITNESS_GCP_KEY_VERSION_NAME              Sandbox GCP CryptoKeyVersion resource name (no prod).
 * - WITNESS_GCP_SANDBOX_CONFIRM               Must exactly match WITNESS_GCP_KEY_VERSION_NAME.
 * - WITNESS_GCP_EXPECTED_KEY_FINGERPRINT      Expected 64-char lowercase SHA-256 raw public key fingerprint.
 * - WITNESS_GCP_ALLOW_SOFTWARE_IN_SANDBOX     Set to "true" only when validating a SOFTWARE sandbox key.
 *
 * Safety Guarantees:
 * - Skipped by default in all local and CI runs.
 * - Zero shared confirmation or fingerprint variables across providers.
 * - Never creates, rotates, or deletes cloud keys or modifies IAM policies.
 * - Always cleans up signer/client resources in `finally` blocks.
 */

import { createPublicKey, randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import { AwsKmsWitnessSigner } from "../../src/witness/aws-kms-signer.js";
import { GcpKmsWitnessSigner } from "../../src/witness/gcp-kms-signer.js";
import { computeKeyFingerprint } from "../../src/witness/cloud-kms-signer.js";
import { toCanonicalWitnessReceiptData } from "../../src/witness/signing.js";
import {
  canonicalWitnessReceiptPayload,
  verifyWitnessReceipt,
} from "../../src/monotonic-witness.js";
import { assertSandboxGuardrails } from "./helpers/kms-live-guardrails.js";

const LIVE_ENABLED = process.env.WEB3USER_KMS_LIVE_TEST === "1";
const AWS_LIVE_ENABLED = LIVE_ENABLED && Boolean(process.env.WITNESS_AWS_KEY_ID?.trim());
const GCP_LIVE_ENABLED = LIVE_ENABLED && Boolean(process.env.WITNESS_GCP_KEY_VERSION_NAME?.trim());

function buildTestCanonicalPreimage(witnessId: string) {
  const receipt = toCanonicalWitnessReceiptData({
    version: 1,
    witnessId,
    epochId: "1",
    sequenceNumber: "1",
    ticketId: `ticket-${randomUUID()}`,
    authorizationId: `auth-${randomUUID()}`,
    bindingDigest: "sha256:" + "a".repeat(64),
    policyId: "sandbox-policy-1",
    policyRevision: 1,
    debitedAmount: "1",
    budgetWindows: [
      {
        windowType: "DAILY",
        windowStart: Math.floor(Date.now() / 1000),
        cumulativeSpentAfter: "1",
      },
    ],
    committedAtSeconds: Math.floor(Date.now() / 1000),
  });
  return {
    receipt,
    preimage: canonicalWitnessReceiptPayload(receipt),
  };
}

describe.skipIf(!LIVE_ENABLED)("BLK-03 Opt-In Live AWS / GCP KMS Sandbox Validation", () => {
  it.skipIf(!AWS_LIVE_ENABLED)(
    "AWS KMS sandbox: initializes, verifies key & fingerprint, signs Ed25519 receipt, verifies signature, and closes",
    async () => {
      const validated = assertSandboxGuardrails("aws", process.env.WITNESS_AWS_KEY_ID ?? "");

      const useFipsEndpoint =
        process.env.WITNESS_AWS_USE_FIPS === "true"
          ? true
          : process.env.WITNESS_AWS_USE_FIPS === "false"
            ? false
            : undefined;

      const signer = new AwsKmsWitnessSigner({
        provider: "aws",
        witnessId: "witness-aws-live-sandbox",
        keyId: validated.resourceId,
        region: validated.region!,
        expectedKeyFingerprint: validated.expectedFingerprint,
        useFipsEndpoint,
      });

      try {
        await signer.initialize();
        expect(signer.getState()).toBe("READY");

        const pubHex = signer.getPublicKeyHex();
        const pubPem = signer.getPublicKeyPem();
        expect(pubHex).toMatch(/^[0-9a-f]{64}$/);
        expect(pubPem).toContain("-----BEGIN PUBLIC KEY-----");
        expect(computeKeyFingerprint(Buffer.from(pubHex, "hex"))).toBe(validated.expectedFingerprint);

        const canonical = buildTestCanonicalPreimage(signer.getWitnessId());
        const signed = await signer.signReceipt(canonical.preimage, 1);
        expect(signed.signatureHex).toMatch(/^[0-9a-f]{128}$/);

        const pubKeyObj = createPublicKey(pubPem);
        const verified = verifyWitnessReceipt(pubKeyObj, {
          ...canonical.receipt,
          signature: signed.signatureHex,
        });
        expect(verified).toBe(true);
      } finally {
        await signer.close();
        expect(signer.getState()).toBe("CLOSED");
      }
    },
  );

  it.skipIf(!GCP_LIVE_ENABLED)(
    "GCP Cloud KMS sandbox: initializes, checks protection level & CRC32C, signs Ed25519 receipt, verifies signature, and closes",
    async () => {
      const validated = assertSandboxGuardrails(
        "gcp",
        process.env.WITNESS_GCP_KEY_VERSION_NAME ?? "",
      );

      const signer = new GcpKmsWitnessSigner({
        provider: "gcp",
        witnessId: "witness-gcp-live-sandbox",
        keyVersionName: validated.resourceId,
        expectedKeyFingerprint: validated.expectedFingerprint,
        allowSoftwareInSandbox: validated.allowSoftwareInSandbox,
      });

      try {
        await signer.initialize();
        expect(signer.getState()).toBe("READY");

        const pubHex = signer.getPublicKeyHex();
        const pubPem = signer.getPublicKeyPem();
        expect(pubHex).toMatch(/^[0-9a-f]{64}$/);
        expect(pubPem).toContain("-----BEGIN PUBLIC KEY-----");
        expect(computeKeyFingerprint(Buffer.from(pubHex, "hex"))).toBe(validated.expectedFingerprint);

        const canonical = buildTestCanonicalPreimage(signer.getWitnessId());
        const signed = await signer.signReceipt(canonical.preimage, 1);
        expect(signed.signatureHex).toMatch(/^[0-9a-f]{128}$/);

        const pubKeyObj = createPublicKey(pubPem);
        const verified = verifyWitnessReceipt(pubKeyObj, {
          ...canonical.receipt,
          signature: signed.signatureHex,
        });
        expect(verified).toBe(true);
      } finally {
        await signer.close();
        expect(signer.getState()).toBe("CLOSED");
      }
    },
  );
});
