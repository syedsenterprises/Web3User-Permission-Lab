/**
 * Web3User Permission Lab - BLK-03 Stage 5I.4 Phase 1 Evidence Closure
 * Isolated unit test verifying AwsKmsWitnessSigner rejects `useFipsEndpoint: false`
 * in production BEFORE constructing @aws-sdk/client-kms `KMSClient` or calling `send()`.
 */

import { afterEach, describe, expect, it, vi } from "vitest";

const { mockSend, mockKmsClientCtor } = vi.hoisted(() => {
  const sendFn = vi.fn();
  const ctorFn = vi.fn(function MockKMSClient(this: any, _config: unknown) {
    this.send = sendFn;
    this.destroy = vi.fn();
  });
  return { mockSend: sendFn, mockKmsClientCtor: ctorFn };
});

vi.mock("@aws-sdk/client-kms", () => ({
  KMSClient: mockKmsClientCtor,
  GetPublicKeyCommand: vi.fn(),
  SignCommand: vi.fn(),
}));

import { AwsKmsWitnessSigner } from "../../src/witness/aws-kms-signer.js";
import { KmsConfigurationError } from "../../src/witness/cloud-kms-signer.js";

const VALID_FINGERPRINT = "a".repeat(64);

describe("BLK-03 Stage 5I.4: AwsKmsWitnessSigner KMSClient Construction Boundary", () => {
  const originalNodeEnv = process.env.NODE_ENV;

  afterEach(() => {
    process.env.NODE_ENV = originalNodeEnv;
    vi.clearAllMocks();
  });

  it("rejects useFipsEndpoint: false in production BEFORE KMSClient constructor or send() is called", () => {
    process.env.NODE_ENV = "production";

    let thrown: unknown;
    try {
      new AwsKmsWitnessSigner({
        provider: "aws",
        witnessId: "witness-aws-ctor-guard",
        keyId: "arn:aws:kms:ap-south-1:123456789012:key/test-key",
        region: "ap-south-1",
        expectedKeyFingerprint: VALID_FINGERPRINT,
        useFipsEndpoint: false,
        credentials: {
          accessKeyId: "AKIA_TEST_SECRET_ID",
          secretAccessKey: "TEST_SECRET_ACCESS_KEY_VALUE",
        },
      });
    } catch (err) {
      thrown = err;
    }

    expect(thrown).toBeInstanceOf(KmsConfigurationError);
    const message = (thrown as Error).message;
    expect(message).toMatch(/SECURITY_VIOLATION.*FIPS/);
    expect(message).not.toContain("AKIA_TEST_SECRET_ID");
    expect(message).not.toContain("TEST_SECRET_ACCESS_KEY_VALUE");
    expect(message).not.toContain("123456789012");

    expect(mockKmsClientCtor).not.toHaveBeenCalled();
    expect(mockSend).not.toHaveBeenCalled();
  });

  it("positive control: invokes mocked KMSClient constructor with FIPS endpoint when useFipsEndpoint is omitted in production", () => {
    process.env.NODE_ENV = "production";

    new AwsKmsWitnessSigner({
      provider: "aws",
      witnessId: "witness-aws-ctor-positive",
      keyId: "arn:aws:kms:ap-south-1:123456789012:key/test-key",
      region: "ap-south-1",
      expectedKeyFingerprint: VALID_FINGERPRINT,
    });

    expect(mockKmsClientCtor).toHaveBeenCalledTimes(1);
    expect(mockKmsClientCtor).toHaveBeenCalledWith(
      expect.objectContaining({
        region: "ap-south-1",
        maxAttempts: 1,
        endpoint: "https://kms-fips.ap-south-1.amazonaws.com",
      }),
    );
    expect(mockSend).not.toHaveBeenCalled();
  });
});
