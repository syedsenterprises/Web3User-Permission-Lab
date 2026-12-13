/**
 * Web3User Permission Lab - Milestone 13-D Phase D2: Cloud KMS Signer Verification Suite
 *
 * Comprehensive tests for:
 * 1. CRC32C Castagnoli parsing, upfront Proxy rejection, and descriptor-based validation (D-1 to D-7, B-1 to B-10, P-1 to P-3).
 * 2. SPKI ASN.1 DER wire format parsing, 44-byte Ed25519 key extraction, and fingerprint calculation.
 * 3. AwsKmsWitnessSigner (ECC_NIST_EDWARDS25519, maxAttempts: 1, throttling retry, fail-closed boundaries).
 * 4. GcpKmsWitnessSigner (EC_SIGN_ED25519, SOFTWARE protection, retry: null, dual-RPC init, fail-closed boundaries).
 *
 * Reference: FN-SEC-01 (Cloud KMS/HSM Signing Adapter)
 */

import { describe, it, expect, beforeEach } from "vitest";
import { generateKeyPairSync, createHash } from "node:crypto";
import Long from "long";
import {
  calculateCrc32c,
  parseAndValidateCrc32cValue,
  verifyGcpPublicKeyCrc32c,
  parseSpkiPemToDer,
  extractRawEd25519PublicKey,
  computeKeyFingerprint,
  KmsKeyValidationError,
  KmsConfigurationError,
  WitnessNotReadyError,
  WitnessClosedError,
  WitnessUnavailableError,
  ED25519_SPKI_HEADER,
} from "../../src/witness/cloud-kms-signer.js";
import { AwsKmsWitnessSigner } from "../../src/witness/aws-kms-signer.js";
import { GcpKmsWitnessSigner } from "../../src/witness/gcp-kms-signer.js";

describe("Milestone 13-D Phase D2: Cloud KMS Witness Signer Suite (FN-SEC-01)", () => {
  // Generate a legitimate Ed25519 key pair for tests
  const testKeys = generateKeyPairSync("ed25519");
  const testSpkiDer = testKeys.publicKey.export({ type: "spki", format: "der" });
  const testSpkiPem = testKeys.publicKey.export({ type: "spki", format: "pem" }).toString();
  const testRawKeyBytes = testSpkiDer.subarray(testSpkiDer.length - 32);
  const testFingerprint = createHash("sha256").update(testRawKeyBytes).digest("hex").toLowerCase();

  // ==========================================================================
  // 1. Mandatory 17 Cases & 3 Proxy Tests (Step 2A.4.6 & Step 2A.4.7)
  // ==========================================================================
  describe("CRC32C Input Validation & Upfront Proxy Rejection", () => {
    // ------------------------------------------------------------------------
    // P-1, P-2, P-3: Proxy Diagnostic Tests
    // ------------------------------------------------------------------------
    it("P-1: Proxy rejection occurs upfront before any Proxy trap executes", () => {
      let trapExecuted = false;
      const proxy = new Proxy({}, {
        get: () => { trapExecuted = true; return undefined; },
        has: () => { trapExecuted = true; return false; },
        getPrototypeOf: () => { trapExecuted = true; return Long.prototype; },
        getOwnPropertyDescriptor: () => { trapExecuted = true; return undefined; },
      });

      expect(() => parseAndValidateCrc32cValue(proxy)).toThrow(KmsKeyValidationError);
      expect(() => parseAndValidateCrc32cValue(proxy)).toThrow(/Proxy objects are strictly prohibited/);
      expect(trapExecuted).toBe(false);
    });

    it("P-2: Accessor-producing Proxy is rejected by upfront check without invoking its descriptor trap", () => {
      let descriptorTrapExecuted = false;
      let getterExecuted = false;
      const accessorProxy = new Proxy({}, {
        getPrototypeOf: () => Long.prototype,
        getOwnPropertyDescriptor: (target, prop) => {
          descriptorTrapExecuted = true;
          return {
            get: () => { getterExecuted = true; return 1; },
            enumerable: true,
            configurable: true,
          };
        },
      });

      expect(() => parseAndValidateCrc32cValue(accessorProxy)).toThrow(KmsKeyValidationError);
      expect(descriptorTrapExecuted).toBe(false);
      expect(getterExecuted).toBe(false);
    });

    it("P-3: Genuine inputs bypass Proxy check and verify subsequent CRC32C and key fingerprint", () => {
      const validCrc = calculateCrc32c(Buffer.from(testSpkiPem, "utf8"));
      expect(() => {
        verifyGcpPublicKeyCrc32c(testSpkiPem, validCrc);
      }).not.toThrow();

      const extracted = extractRawEd25519PublicKey(parseSpkiPemToDer(testSpkiPem));
      const computedFp = computeKeyFingerprint(extracted);
      expect(computedFp).toBe(testFingerprint);
    });

    // ------------------------------------------------------------------------
    // D-1 to D-7: Descriptor & Prototype Integrity Cases (Step 2A.4.6)
    // ------------------------------------------------------------------------
    it("D-1: Genuine Long with ordinary own data properties is accepted", () => {
      const genuineLong = Long.fromNumber(3808825987, true);
      const res = parseAndValidateCrc32cValue(genuineLong);
      expect(res).toBe(3808825987);
    });

    it("D-2: Genuine Long with own getter descriptor for low is rejected without calling getter", () => {
      let getterCalled = false;
      const fake = Object.create(Long.prototype);
      Object.defineProperty(fake, "low", {
        get: () => { getterCalled = true; return -486141309; },
        enumerable: true,
        configurable: true,
      });
      Object.defineProperty(fake, "high", {
        value: 0,
        writable: true,
        enumerable: true,
        configurable: true,
      });

      expect(() => parseAndValidateCrc32cValue(fake)).toThrow(KmsKeyValidationError);
      expect(() => parseAndValidateCrc32cValue(fake)).toThrow(/accessor descriptor detected/);
      expect(getterCalled).toBe(false);
    });

    it("D-3: Genuine Long with own getter descriptor for high is rejected without calling getter", () => {
      let getterCalled = false;
      const fake = Object.create(Long.prototype);
      Object.defineProperty(fake, "low", {
        value: -486141309,
        writable: true,
        enumerable: true,
        configurable: true,
      });
      Object.defineProperty(fake, "high", {
        get: () => { getterCalled = true; return 0; },
        enumerable: true,
        configurable: true,
      });

      expect(() => parseAndValidateCrc32cValue(fake)).toThrow(KmsKeyValidationError);
      expect(() => parseAndValidateCrc32cValue(fake)).toThrow(/accessor descriptor detected/);
      expect(getterCalled).toBe(false);
    });

    it("D-4: Genuine Long with own getter/setter descriptor is rejected", () => {
      const fake = Object.create(Long.prototype);
      Object.defineProperty(fake, "low", {
        get: () => 1,
        set: () => {},
        enumerable: true,
        configurable: true,
      });
      Object.defineProperty(fake, "high", {
        value: 0,
        writable: true,
        enumerable: true,
        configurable: true,
      });

      expect(() => parseAndValidateCrc32cValue(fake)).toThrow(KmsKeyValidationError);
      expect(() => parseAndValidateCrc32cValue(fake)).toThrow(/accessor descriptor detected/);
    });

    it("D-5: Genuine Long with valid data descriptors and overridden toString() derives correct checksum", () => {
      const genuineLong = Long.fromNumber(3808825987, true);
      genuineLong.toString = () => "malicious-string";
      const res = parseAndValidateCrc32cValue(genuineLong);
      expect(res).toBe(3808825987);
    });

    it("D-6: Object.create(Long.prototype) without own descriptors is rejected", () => {
      const fake = Object.create(Long.prototype);
      expect(() => parseAndValidateCrc32cValue(fake)).toThrow(KmsKeyValidationError);
      expect(() => parseAndValidateCrc32cValue(fake)).toThrow(/missing own property descriptors/);
    });

    it("D-7: Object.create(Long.prototype) with plausible own numeric data descriptors is accepted safely", () => {
      const fake = Object.create(Long.prototype);
      Object.defineProperty(fake, "low", {
        value: -486141309,
        writable: true,
        enumerable: true,
        configurable: true,
      });
      Object.defineProperty(fake, "high", {
        value: 0,
        writable: true,
        enumerable: true,
        configurable: true,
      });

      const res = parseAndValidateCrc32cValue(fake);
      expect(res).toBe(3808825987);
    });

    // ------------------------------------------------------------------------
    // B-1 to B-10: Baseline Cases (Step 2A.4.5)
    // ------------------------------------------------------------------------
    it("B-1: Genuine Long zero is accepted", () => {
      const genuineZero = Long.fromNumber(0, true);
      expect(parseAndValidateCrc32cValue(genuineZero)).toBe(0);
    });

    it("B-2: Genuine Long max (0xFFFFFFFF) is accepted", () => {
      const genuineMax = Long.fromNumber(0xffffffff, true);
      expect(parseAndValidateCrc32cValue(genuineMax)).toBe(4294967295);
    });

    it("B-3: Long with nonzero high word is rejected", () => {
      const nonzeroHigh = Long.fromBits(10, 1, true);
      expect(() => parseAndValidateCrc32cValue(nonzeroHigh)).toThrow(KmsKeyValidationError);
      expect(() => parseAndValidateCrc32cValue(nonzeroHigh)).toThrow(/nonzero high word/);
    });

    it("B-4: Long with non-integer or non-finite bitfields is rejected", () => {
      const fake = Object.create(Long.prototype);
      Object.defineProperty(fake, "low", { value: NaN, writable: true, enumerable: true, configurable: true });
      Object.defineProperty(fake, "high", { value: 0, writable: true, enumerable: true, configurable: true });

      expect(() => parseAndValidateCrc32cValue(fake)).toThrow(KmsKeyValidationError);
      expect(() => parseAndValidateCrc32cValue(fake)).toThrow(/non-integer or non-finite bitfields/);

      const fakeFloat = Object.create(Long.prototype);
      Object.defineProperty(fakeFloat, "low", { value: 12.34, writable: true, enumerable: true, configurable: true });
      Object.defineProperty(fakeFloat, "high", { value: 0, writable: true, enumerable: true, configurable: true });
      expect(() => parseAndValidateCrc32cValue(fakeFloat)).toThrow(/non-integer or non-finite bitfields/);
    });

    it("B-5: Forged marker object { __isLong__: true } is rejected", () => {
      expect(() => parseAndValidateCrc32cValue({ __isLong__: true })).toThrow(KmsKeyValidationError);
      expect(() => parseAndValidateCrc32cValue({ __isLong__: true })).toThrow(/Unsupported CRC32C representation/);
    });

    it("B-6: Forged marker object { __isLong__: true, low, high } with malicious toString() is rejected", () => {
      const forged = {
        __isLong__: true,
        low: -486141309,
        high: 0,
        toString: () => "3808825987",
      };
      expect(() => parseAndValidateCrc32cValue(forged)).toThrow(KmsKeyValidationError);
      expect(() => parseAndValidateCrc32cValue(forged)).toThrow(/Unsupported CRC32C representation/);
    });

    it("B-7: Primitive numbers: valid accepted, negative, float, and out-of-range rejected", () => {
      expect(parseAndValidateCrc32cValue(3808825987)).toBe(3808825987);
      expect(parseAndValidateCrc32cValue(0)).toBe(0);
      expect(parseAndValidateCrc32cValue(4294967295)).toBe(4294967295);

      expect(() => parseAndValidateCrc32cValue(-1)).toThrow(/out of unsigned 32-bit integer range/);
      expect(() => parseAndValidateCrc32cValue(12.34)).toThrow(/out of unsigned 32-bit integer range/);
      expect(() => parseAndValidateCrc32cValue(4294967296)).toThrow(/out of unsigned 32-bit integer range/);
      expect(() => parseAndValidateCrc32cValue(NaN)).toThrow(/out of unsigned 32-bit integer range/);
      expect(() => parseAndValidateCrc32cValue(Infinity)).toThrow(/out of unsigned 32-bit integer range/);
    });

    it("B-8: Decimal strings: valid accepted, malformed and out-of-range rejected", () => {
      expect(parseAndValidateCrc32cValue("3808825987")).toBe(3808825987);
      expect(parseAndValidateCrc32cValue("0")).toBe(0);
      expect(parseAndValidateCrc32cValue("4294967295")).toBe(4294967295);

      expect(() => parseAndValidateCrc32cValue("abc")).toThrow(/Malformed CRC32C decimal string/);
      expect(() => parseAndValidateCrc32cValue("0x1234")).toThrow(/Malformed CRC32C decimal string/);
      expect(() => parseAndValidateCrc32cValue("-1")).toThrow(/Malformed CRC32C decimal string/);
      expect(() => parseAndValidateCrc32cValue("4294967296")).toThrow(/out of unsigned 32-bit integer range/);
      expect(() => parseAndValidateCrc32cValue("")).toThrow(/Malformed CRC32C decimal string/);
    });

    it("B-9: Missing checksum metadata (null, undefined) is rejected", () => {
      expect(() => parseAndValidateCrc32cValue(null)).toThrow(/Missing required pemCrc32c/);
      expect(() => parseAndValidateCrc32cValue(undefined)).toThrow(/Missing required pemCrc32c/);
    });

    it("B-10: Standard Castagnoli test vector and corrupted PEM detection", () => {
      const vectorAscii = "123456789";
      const expectedVectorCrc = 0xe3069283; // 3808825987 unsigned decimal
      expect(calculateCrc32c(Buffer.from(vectorAscii, "utf8"))).toBe(expectedVectorCrc);

      // Verify CRC32C matching
      const validCrc = calculateCrc32c(Buffer.from(testSpkiPem, "utf8"));
      expect(() => verifyGcpPublicKeyCrc32c(testSpkiPem, validCrc)).not.toThrow();

      // Corrupt a single byte in PEM string
      const corruptedPem = testSpkiPem.replace("M", "N");
      expect(() => verifyGcpPublicKeyCrc32c(corruptedPem, validCrc)).toThrow(KmsKeyValidationError);
      expect(() => verifyGcpPublicKeyCrc32c(corruptedPem, validCrc)).toThrow(/CRC32C checksum mismatch/);
    });
  });

  // ==========================================================================
  // 2. SPKI ASN.1 DER Wire Format & Public Key Extraction
  // ==========================================================================
  describe("SPKI ASN.1 DER Decoding", () => {
    it("extracts raw 32-byte Ed25519 public key from 44-byte SPKI structure", () => {
      expect(testSpkiDer.byteLength).toBe(44);
      expect(Buffer.from(testSpkiDer).subarray(0, 12).equals(ED25519_SPKI_HEADER)).toBe(true);

      const rawKey = extractRawEd25519PublicKey(testSpkiDer);
      expect(rawKey.byteLength).toBe(32);
      expect(Buffer.from(rawKey).toString("hex")).toBe(Buffer.from(testRawKeyBytes).toString("hex"));
    });

    it("rejects SPKI DER payload with invalid length", () => {
      const shortDer = testSpkiDer.subarray(0, 43);
      expect(() => extractRawEd25519PublicKey(shortDer)).toThrow(KmsKeyValidationError);
      expect(() => extractRawEd25519PublicKey(shortDer)).toThrow(/expected 44 bytes/);

      const longDer = Buffer.concat([testSpkiDer, Buffer.from([0x00])]);
      expect(() => extractRawEd25519PublicKey(longDer)).toThrow(KmsKeyValidationError);
      expect(() => extractRawEd25519PublicKey(longDer)).toThrow(/expected 44 bytes/);
    });

    it("rejects SPKI DER payload with invalid OID prefix", () => {
      const corruptedDer = Buffer.from(testSpkiDer);
      corruptedDer[6] = 0x99; // Corrupt OID byte
      expect(() => extractRawEd25519PublicKey(corruptedDer)).toThrow(KmsKeyValidationError);
      expect(() => extractRawEd25519PublicKey(corruptedDer)).toThrow(/Invalid SPKI header/);
    });

    it("computes lowercase SHA-256 fingerprint", () => {
      const fp = computeKeyFingerprint(testRawKeyBytes);
      expect(fp).toBe(testFingerprint);
      expect(fp).toMatch(/^[0-9a-f]{64}$/);
    });
  });

  // ==========================================================================
  // 3. AwsKmsWitnessSigner Unit Tests
  // ==========================================================================
  describe("AwsKmsWitnessSigner", () => {
    const originalEnv = process.env.NODE_ENV;

    beforeEach(() => {
      process.env.NODE_ENV = originalEnv;
    });

    it("enforces mandatory expectedKeyFingerprint in production mode", () => {
      process.env.NODE_ENV = "production";

      expect(() => {
        new AwsKmsWitnessSigner({
          provider: "aws",
          witnessId: "witness-aws-1",
          keyId: "arn:aws:kms:us-east-1:123456789012:key/test-key-id",
          region: "us-east-1",
        });
      }).toThrow(KmsConfigurationError);
      expect(() => {
        new AwsKmsWitnessSigner({
          provider: "aws",
          witnessId: "witness-aws-1",
          keyId: "arn:aws:kms:us-east-1:123456789012:key/test-key-id",
          region: "us-east-1",
        });
      }).toThrow(/expectedKeyFingerprint.*is strictly mandatory in production mode/);

      // Instantiation succeeds with valid 64-char fingerprint
      expect(() => {
        new AwsKmsWitnessSigner({
          provider: "aws",
          witnessId: "witness-aws-1",
          keyId: "arn:aws:kms:us-east-1:123456789012:key/test-key-id",
          region: "us-east-1",
          expectedKeyFingerprint: testFingerprint,
        });
      }).not.toThrow();
    });

    it("enforces fail-closed FIPS validation in AwsKmsWitnessSigner constructor before super() and KMSClient", async () => {
      process.env.NODE_ENV = "production";

      let sendCalled = false;
      const mockClient: any = {
        send: async () => {
          sendCalled = true;
          return {};
        },
      };

      // 1. Direct constructor config useFipsEndpoint: false in production throws BEFORE super() / KMSClient
      let thrown: any;
      try {
        new AwsKmsWitnessSigner(
          {
            provider: "aws",
            witnessId: "witness-aws-prod-no-fips",
            keyId: "arn:aws:kms:ap-south-1:123456789012:key/test-key-id",
            region: "ap-south-1",
            expectedKeyFingerprint: testFingerprint,
            useFipsEndpoint: false,
            totalTimeoutMs: 1, // Would fail in super() if FIPS check ran after super()
            credentials: { accessKeyId: "AKIA_SECRET_ID", secretAccessKey: "SECRET_VALUE" },
          },
          mockClient,
        );
      } catch (err) {
        thrown = err;
      }
      expect(thrown).toBeInstanceOf(KmsConfigurationError);
      expect(thrown.message).toMatch(/SECURITY_VIOLATION.*FIPS/);
      expect(thrown.message).not.toContain("AKIA_SECRET_ID");
      expect(thrown.message).not.toContain("SECRET_VALUE");
      expect(thrown.message).not.toContain("123456789012");
      expect(sendCalled).toBe(false);

      // 2. Production direct constructor config omitted defaults to FIPS endpoint
      const prodDefaultSigner = new AwsKmsWitnessSigner({
        provider: "aws",
        witnessId: "witness-aws-prod-default-fips",
        keyId: "arn:aws:kms:ap-south-1:123456789012:key/test-key-id",
        region: "ap-south-1",
        expectedKeyFingerprint: testFingerprint,
      });
      const resolvedEndpoint = await (prodDefaultSigner as any).client.config.endpoint();
      expect(resolvedEndpoint.hostname).toBe("kms-fips.ap-south-1.amazonaws.com");

      // 3. clientOverride remains functional in production when FIPS is not disabled
      const prodOverrideSigner = new AwsKmsWitnessSigner(
        {
          provider: "aws",
          witnessId: "witness-aws-prod-override",
          keyId: "arn:aws:kms:ap-south-1:123456789012:key/test-key-id",
          region: "ap-south-1",
          expectedKeyFingerprint: testFingerprint,
        },
        mockClient,
      );
      expect(prodOverrideSigner.getWitnessId()).toBe("witness-aws-prod-override");
    });

    it("initializes with GetPublicKey, asserts ECC_NIST_EDWARDS25519, and caches keys", async () => {
      let getPublicKeyCalled = false;

      const mockClient: any = {
        send: async (cmd: any) => {
          if (cmd.constructor.name === "GetPublicKeyCommand") {
            getPublicKeyCalled = true;
            return {
              KeySpec: "ECC_NIST_EDWARDS25519",
              PublicKey: new Uint8Array(testSpkiDer),
            };
          }
          throw new Error("Unexpected command");
        },
      };

      const signer = new AwsKmsWitnessSigner(
        {
          provider: "aws",
          witnessId: "witness-aws-1",
          keyId: "test-key-id",
          region: "us-east-1",
          expectedKeyFingerprint: testFingerprint,
        },
        mockClient,
      );

      expect(signer.getState()).toBe("UNINITIALIZED");
      await signer.initialize();
      expect(signer.getState()).toBe("READY");
      expect(getPublicKeyCalled).toBe(true);
      expect(signer.getPublicKeyHex()).toBe(Buffer.from(testRawKeyBytes).toString("hex").toLowerCase());
      expect(signer.getPublicKeyPem()).toContain("-----BEGIN PUBLIC KEY-----");
    });

    it("rejects non-Ed25519 KeySpec during initialization", async () => {
      const mockClient: any = {
        send: async () => ({
          KeySpec: "ECC_NIST_P256",
          PublicKey: new Uint8Array(testSpkiDer),
        }),
      };

      const signer = new AwsKmsWitnessSigner(
        {
          provider: "aws",
          witnessId: "witness-aws-1",
          keyId: "test-key-id",
          region: "us-east-1",
        },
        mockClient,
      );

      await expect(signer.initialize()).rejects.toThrow(KmsKeyValidationError);
      await expect(signer.initialize()).rejects.toThrow(/expected 'ECC_NIST_EDWARDS25519', received 'ECC_NIST_P256'/);
      expect(signer.getState()).toBe("FAILED");
    });

    it("signs receipt canonically using PureEd25519 RAW MessageType", async () => {
      let capturedSignArgs: any = null;
      const fakeSignature = Buffer.alloc(64, 0xab);

      const mockClient: any = {
        send: async (cmd: any) => {
          if (cmd.constructor.name === "GetPublicKeyCommand") {
            return {
              KeySpec: "ECC_NIST_EDWARDS25519",
              PublicKey: new Uint8Array(testSpkiDer),
            };
          }
          if (cmd.constructor.name === "SignCommand") {
            capturedSignArgs = cmd.input;
            return {
              Signature: new Uint8Array(fakeSignature),
            };
          }
          throw new Error("Unexpected command");
        },
      };

      const signer = new AwsKmsWitnessSigner(
        {
          provider: "aws",
          witnessId: "witness-aws-1",
          keyId: "test-key-id",
          region: "us-east-1",
        },
        mockClient,
      );

      await signer.initialize();

      const preimage = "web3user-witness-receipt-v1\nticket-12345";
      const result = await signer.signReceipt(preimage, 42);

      expect(capturedSignArgs).not.toBeNull();
      expect(capturedSignArgs.SigningAlgorithm).toBe("ED25519_SHA_512");
      expect(capturedSignArgs.MessageType).toBe("RAW");
      expect(Buffer.from(capturedSignArgs.Message).toString("utf8")).toBe(preimage);

      expect(result.signatureHex).toBe(fakeSignature.toString("hex").toLowerCase());
      expect(result.generation).toBe(42);
    });

    it("retries on ThrottlingException when remaining budget >= 500ms, succeeding on attempt 2", async () => {
      let signAttempts = 0;
      const fakeSignature = Buffer.alloc(64, 0xfe);

      const mockClient: any = {
        send: async (cmd: any) => {
          if (cmd.constructor.name === "GetPublicKeyCommand") {
            return { KeySpec: "ECC_NIST_EDWARDS25519", PublicKey: new Uint8Array(testSpkiDer) };
          }
          if (cmd.constructor.name === "SignCommand") {
            signAttempts++;
            if (signAttempts === 1) {
              const throttleErr: any = new Error("Rate exceeded");
              throttleErr.name = "ThrottlingException";
              throttleErr.$metadata = { httpStatusCode: 400 };
              throw throttleErr;
            }
            return { Signature: new Uint8Array(fakeSignature) };
          }
          throw new Error("Unexpected command");
        },
      };

      const signer = new AwsKmsWitnessSigner(
        {
          provider: "aws",
          witnessId: "witness-aws-1",
          keyId: "test-key-id",
          region: "us-east-1",
          totalTimeoutMs: 5000,
          maxRetries: 1,
        },
        mockClient,
      );

      await signer.initialize();
      const res = await signer.signReceipt("preimage", 10);
      expect(signAttempts).toBe(2);
      expect(res.signatureHex).toBe(fakeSignature.toString("hex"));
    });

    it("fails closed immediately on ambiguous KMSInternalException without retrying", async () => {
      let signAttempts = 0;

      const mockClient: any = {
        send: async (cmd: any) => {
          if (cmd.constructor.name === "GetPublicKeyCommand") {
            return { KeySpec: "ECC_NIST_EDWARDS25519", PublicKey: new Uint8Array(testSpkiDer) };
          }
          if (cmd.constructor.name === "SignCommand") {
            signAttempts++;
            const internalErr: any = new Error("Internal failure");
            internalErr.name = "KMSInternalException";
            internalErr.$metadata = { httpStatusCode: 500 };
            throw internalErr;
          }
          throw new Error("Unexpected command");
        },
      };

      const signer = new AwsKmsWitnessSigner(
        {
          provider: "aws",
          witnessId: "witness-aws-1",
          keyId: "test-key-id",
          region: "us-east-1",
          maxRetries: 1,
        },
        mockClient,
      );

      await signer.initialize();
      await expect(signer.signReceipt("preimage", 1)).rejects.toThrow(WitnessUnavailableError);
      expect(signAttempts).toBe(1); // Crucial: Exactly 1 attempt, zero retries
    });

    it("enforces lifecycle: throws WitnessNotReadyError before init, WitnessClosedError after close", async () => {
      const mockClient: any = {
        send: async () => ({
          KeySpec: "ECC_NIST_EDWARDS25519",
          PublicKey: new Uint8Array(testSpkiDer),
        }),
      };

      const signer = new AwsKmsWitnessSigner(
        { provider: "aws", witnessId: "witness-aws-1", keyId: "test-key-id", region: "us-east-1" },
        mockClient,
      );

      await expect(signer.signReceipt("test", 1)).rejects.toThrow(WitnessNotReadyError);

      await signer.initialize();
      await signer.close();
      expect(signer.getState()).toBe("CLOSED");
      await expect(signer.signReceipt("test", 1)).rejects.toThrow(WitnessClosedError);
    });
  });

  // ==========================================================================
  // 4. GcpKmsWitnessSigner Unit Tests
  // ==========================================================================
  describe("GcpKmsWitnessSigner", () => {
    const originalEnv = process.env.NODE_ENV;

    beforeEach(() => {
      process.env.NODE_ENV = originalEnv;
    });

    const validKeyVersionName =
      "projects/test-proj/locations/us-central1/keyRings/ring-1/cryptoKeys/key-1/cryptoKeyVersions/1";

    it("validates keyVersionName format during instantiation", () => {
      expect(() => {
        new GcpKmsWitnessSigner({
          provider: "gcp",
          witnessId: "witness-gcp-1",
          keyVersionName: "invalid-name",
        });
      }).toThrow(KmsConfigurationError);
      expect(() => {
        new GcpKmsWitnessSigner({
          provider: "gcp",
          witnessId: "witness-gcp-1",
          keyVersionName: "invalid-name",
        });
      }).toThrow(/Invalid keyVersionName format/);
    });

    it("initializes via dual-RPC: verifies version state & HSM protection level, verifies CRC32C, caches keys", async () => {
      let getVersionCalled = false;
      let getPublicKeyCalled = false;

      const validCrc = calculateCrc32c(Buffer.from(testSpkiPem, "utf8"));

      const mockClient: any = {
        getCryptoKeyVersion: async (req: any) => {
          getVersionCalled = true;
          return [
            {
              name: validKeyVersionName,
              state: "ENABLED",
              protectionLevel: "HSM",
              algorithm: "EC_SIGN_ED25519",
            },
          ];
        },
        getPublicKey: async (req: any) => {
          getPublicKeyCalled = true;
          return [
            {
              name: validKeyVersionName,
              algorithm: "EC_SIGN_ED25519",
              pem: testSpkiPem,
              pemCrc32c: { value: validCrc },
            },
          ];
        },
      };

      const signer = new GcpKmsWitnessSigner(
        {
          provider: "gcp",
          witnessId: "witness-gcp-1",
          keyVersionName: validKeyVersionName,
          expectedKeyFingerprint: testFingerprint,
        },
        mockClient,
      );

      await signer.initialize();
      expect(signer.getState()).toBe("READY");
      expect(getVersionCalled).toBe(true);
      expect(getPublicKeyCalled).toBe(true);
      expect(signer.getPublicKeyHex()).toBe(Buffer.from(testRawKeyBytes).toString("hex").toLowerCase());
    });

    it("enforces GCP protectionLevel policy across production and sandbox environments", async () => {
      const origEnv = process.env.NODE_ENV;
      const validCrc = calculateCrc32c(Buffer.from(testSpkiPem, "utf8"));

      const makeMockClient = (protectionLevel: any): any => ({
        getCryptoKeyVersion: async () => [
          {
            name: validKeyVersionName,
            state: "ENABLED",
            protectionLevel,
            algorithm: "EC_SIGN_ED25519",
          },
        ],
        getPublicKey: async () => [
          {
            name: validKeyVersionName,
            algorithm: "EC_SIGN_ED25519",
            pem: testSpkiPem,
            pemCrc32c: { value: validCrc },
          },
        ],
      });

      try {
        // 1. Production + HSM (enum 2 and string "HSM"): accepted
        process.env.NODE_ENV = "production";
        const prodHsm = new GcpKmsWitnessSigner(
          {
            provider: "gcp",
            witnessId: "witness-gcp-prod-hsm",
            keyVersionName: validKeyVersionName,
            expectedKeyFingerprint: testFingerprint,
          },
          makeMockClient("HSM"),
        );
        await prodHsm.initialize();
        expect(prodHsm.getState()).toBe("READY");

        const prodHsmEnum = new GcpKmsWitnessSigner(
          {
            provider: "gcp",
            witnessId: "witness-gcp-prod-hsm-enum",
            keyVersionName: validKeyVersionName,
            expectedKeyFingerprint: testFingerprint,
          },
          makeMockClient(2),
        );
        await prodHsmEnum.initialize();
        expect(prodHsmEnum.getState()).toBe("READY");

        // 2. Production + SOFTWARE: rejected
        const prodSoftware = new GcpKmsWitnessSigner(
          {
            provider: "gcp",
            witnessId: "witness-gcp-prod-sw",
            keyVersionName: validKeyVersionName,
            expectedKeyFingerprint: testFingerprint,
          },
          makeMockClient("SOFTWARE"),
        );
        await expect(prodSoftware.initialize()).rejects.toThrow(KmsKeyValidationError);
        expect(prodSoftware.getState()).toBe("FAILED");

        // 3. Production + allowSoftwareInSandbox override: rejected at construction
        expect(() => {
          new GcpKmsWitnessSigner(
            {
              provider: "gcp",
              witnessId: "witness-gcp-prod-override",
              keyVersionName: validKeyVersionName,
              expectedKeyFingerprint: testFingerprint,
              allowSoftwareInSandbox: true,
            },
            makeMockClient("SOFTWARE"),
          );
        }).toThrow(KmsConfigurationError);

        // 4. Non-production + SOFTWARE without explicit override: rejected
        process.env.NODE_ENV = "test";
        const nonProdSwNoOverride = new GcpKmsWitnessSigner(
          {
            provider: "gcp",
            witnessId: "witness-gcp-test-sw-no-override",
            keyVersionName: validKeyVersionName,
          },
          makeMockClient("SOFTWARE"),
        );
        await expect(nonProdSwNoOverride.initialize()).rejects.toThrow(KmsKeyValidationError);
        expect(nonProdSwNoOverride.getState()).toBe("FAILED");

        // 5. Non-production + SOFTWARE with explicit override: accepted
        const nonProdSwOverride = new GcpKmsWitnessSigner(
          {
            provider: "gcp",
            witnessId: "witness-gcp-test-sw-override",
            keyVersionName: validKeyVersionName,
            allowSoftwareInSandbox: true,
          },
          makeMockClient(1),
        );
        await nonProdSwOverride.initialize();
        expect(nonProdSwOverride.getState()).toBe("READY");

        // 6. EXTERNAL, EXTERNAL_VPC, and unknown protection levels: always rejected
        for (const badLevel of ["EXTERNAL", "EXTERNAL_VPC", "PROTECTION_LEVEL_UNSPECIFIED", 0, 3, 4, "UNKNOWN", undefined]) {
          const badSigner = new GcpKmsWitnessSigner(
            {
              provider: "gcp",
              witnessId: "witness-gcp-bad-level",
              keyVersionName: validKeyVersionName,
              allowSoftwareInSandbox: true,
            },
            makeMockClient(badLevel),
          );
          await expect(badSigner.initialize()).rejects.toThrow(KmsKeyValidationError);
        }
      } finally {
        process.env.NODE_ENV = origEnv;
      }
    });

    it("rejects public key when CRC32C checksum does not match", async () => {
      const mockClient: any = {
        getCryptoKeyVersion: async () => [
          {
            name: validKeyVersionName,
            state: "ENABLED",
            protectionLevel: "HSM",
            algorithm: "EC_SIGN_ED25519",
          },
        ],
        getPublicKey: async () => [
          {
            name: validKeyVersionName,
            algorithm: "EC_SIGN_ED25519",
            pem: testSpkiPem,
            pemCrc32c: { value: 999999999 }, // Mismatched checksum
          },
        ],
      };

      const signer = new GcpKmsWitnessSigner(
        {
          provider: "gcp",
          witnessId: "witness-gcp-1",
          keyVersionName: validKeyVersionName,
        },
        mockClient,
      );

      await expect(signer.initialize()).rejects.toThrow(KmsKeyValidationError);
      await expect(signer.initialize()).rejects.toThrow(/CRC32C checksum mismatch/);
    });

    it("signs receipt passing retry: null and data buffer to asymmetricSign", async () => {
      let capturedCallOptions: any = null;
      let capturedRequest: any = null;
      const fakeSig = Buffer.alloc(64, 0xcd);
      const validCrc = calculateCrc32c(Buffer.from(testSpkiPem, "utf8"));

      const mockClient: any = {
        getCryptoKeyVersion: async () => [
          { name: validKeyVersionName, state: "ENABLED", protectionLevel: "HSM", algorithm: "EC_SIGN_ED25519" },
        ],
        getPublicKey: async () => [
          { name: validKeyVersionName, algorithm: "EC_SIGN_ED25519", pem: testSpkiPem, pemCrc32c: { value: validCrc } },
        ],
        asymmetricSign: async (req: any, opts: any) => {
          capturedRequest = req;
          capturedCallOptions = opts;
          return [{ signature: new Uint8Array(fakeSig) }];
        },
      };

      const signer = new GcpKmsWitnessSigner(
        {
          provider: "gcp",
          witnessId: "witness-gcp-1",
          keyVersionName: validKeyVersionName,
        },
        mockClient,
      );

      await signer.initialize();
      const preimage = "preimage-content-v1";
      const res = await signer.signReceipt(preimage, 88);

      expect(capturedRequest.name).toBe(validKeyVersionName);
      expect(Buffer.from(capturedRequest.data).toString("utf8")).toBe(preimage);
      expect(capturedCallOptions.retry).toBeNull(); // MANDATORY: GAX retries suppressed
      expect(res.signatureHex).toBe(fakeSig.toString("hex"));
      expect(res.generation).toBe(88);
    });

    it("fails closed immediately on gRPC RESOURCE_EXHAUSTED (8) without retrying", async () => {
      let signCalls = 0;
      const validCrc = calculateCrc32c(Buffer.from(testSpkiPem, "utf8"));

      const mockClient: any = {
        getCryptoKeyVersion: async () => [
          { name: validKeyVersionName, state: "ENABLED", protectionLevel: "HSM", algorithm: "EC_SIGN_ED25519" },
        ],
        getPublicKey: async () => [
          { name: validKeyVersionName, algorithm: "EC_SIGN_ED25519", pem: testSpkiPem, pemCrc32c: { value: validCrc } },
        ],
        asymmetricSign: async () => {
          signCalls++;
          const err: any = new Error("Quota exceeded");
          err.code = 8; // RESOURCE_EXHAUSTED
          throw err;
        },
      };

      const signer = new GcpKmsWitnessSigner(
        {
          provider: "gcp",
          witnessId: "witness-gcp-1",
          keyVersionName: validKeyVersionName,
          maxRetries: 1,
        },
        mockClient,
      );

      await signer.initialize();
      await expect(signer.signReceipt("preimage", 1)).rejects.toThrow(WitnessUnavailableError);
      expect(signCalls).toBe(1); // Zero retries
    });

    it("fails closed immediately on gRPC UNAVAILABLE (14) without retrying", async () => {
      let signCalls = 0;
      const validCrc = calculateCrc32c(Buffer.from(testSpkiPem, "utf8"));

      const mockClient: any = {
        getCryptoKeyVersion: async () => [
          { name: validKeyVersionName, state: "ENABLED", protectionLevel: "HSM", algorithm: "EC_SIGN_ED25519" },
        ],
        getPublicKey: async () => [
          { name: validKeyVersionName, algorithm: "EC_SIGN_ED25519", pem: testSpkiPem, pemCrc32c: { value: validCrc } },
        ],
        asymmetricSign: async () => {
          signCalls++;
          const err: any = new Error("Stream dropped");
          err.code = 14; // UNAVAILABLE
          throw err;
        },
      };

      const signer = new GcpKmsWitnessSigner(
        {
          provider: "gcp",
          witnessId: "witness-gcp-1",
          keyVersionName: validKeyVersionName,
          maxRetries: 1,
        },
        mockClient,
      );

      await signer.initialize();
      await expect(signer.signReceipt("preimage", 1)).rejects.toThrow(WitnessUnavailableError);
      expect(signCalls).toBe(1); // Zero retries
    });

    it("allows AWS initialization budget > 2500ms up to 8000ms HARD_MAX while keeping signing RPC capped at 2500ms", async () => {
      let signTimeoutSeen = 0;
      let destroyed = false;
      const validSpkiDer = Buffer.concat([ED25519_SPKI_HEADER, testRawKeyBytes]);
      const slowAwareAwsClient: any = {
        send: async (cmd: any, opts: any) => {
          if (cmd.constructor.name === "GetPublicKeyCommand") {
            expect(opts?.abortSignal).toBeInstanceOf(AbortSignal);
            expect(opts?.abortSignal?.aborted).toBe(false);
            return {
              KeySpec: "ECC_NIST_EDWARDS25519",
              PublicKey: new Uint8Array(validSpkiDer),
            };
          }
          // SignCommand: capture that per-attempt abort fires at ~2500ms even with totalTimeoutMs: 8000
          const signStart = performance.now();
          await new Promise((_resolve, reject) => {
            opts?.abortSignal?.addEventListener("abort", () => {
              signTimeoutSeen = performance.now() - signStart;
              const err: any = new Error("Sign aborted at per-attempt deadline");
              err.name = "AbortError";
              reject(err);
            });
          });
        },
        destroy: () => {
          destroyed = true;
        },
      };

      // 1. totalTimeoutMs > 8000ms rejected by HARD_MAX_TIMEOUT_MS
      expect(() => {
        new AwsKmsWitnessSigner(
          {
            provider: "aws",
            witnessId: "witness-aws-over-hard-max",
            keyId: "arn:aws:kms:us-east-1:123456789012:key/test",
            region: "us-east-1",
            totalTimeoutMs: 8001,
          },
          slowAwareAwsClient,
        );
      }).toThrow(KmsConfigurationError);

      // 2. totalTimeoutMs = 8000ms initializes and keeps signing RPC capped at 2500ms
      const signer = new AwsKmsWitnessSigner(
        {
          provider: "aws",
          witnessId: "witness-aws-8000-budget",
          keyId: "arn:aws:kms:us-east-1:123456789012:key/test",
          region: "us-east-1",
          totalTimeoutMs: 8000,
          maxRetries: 0,
        },
        slowAwareAwsClient,
      );

      await signer.initialize();
      expect(signer.getState()).toBe("READY");

      await expect(signer.signReceipt("preimage", 1)).rejects.toThrow(WitnessUnavailableError);
      expect(signTimeoutSeen).toBeGreaterThanOrEqual(2400);
      expect(signTimeoutSeen).toBeLessThan(3200);

      await signer.close();
      expect(destroyed).toBe(true);
      expect(signer.getState()).toBe("CLOSED");
    }, 6000);

    it("fails closed on AWS initialization timeout and cleans up cleanly on close", async () => {
      let aborted = false;
      let destroyed = false;
      const hangingAwsClient: any = {
        send: (_cmd: any, opts: any) =>
          new Promise((_resolve, reject) => {
            opts?.abortSignal?.addEventListener("abort", () => {
              aborted = true;
              const err: any = new Error("Aborted");
              err.name = "AbortError";
              reject(err);
            });
          }),
        destroy: () => {
          destroyed = true;
        },
      };

      const signer = new AwsKmsWitnessSigner(
        {
          provider: "aws",
          witnessId: "witness-aws-init-expire",
          keyId: "arn:aws:kms:us-east-1:123456789012:key/test",
          region: "us-east-1",
          totalTimeoutMs: 500,
        },
        hangingAwsClient,
      );

      let caught: any;
      try {
        await signer.initialize();
      } catch (e) {
        caught = e;
      }
      expect(caught).toBeInstanceOf(WitnessUnavailableError);
      expect(caught.reason).toBe("INITIALIZATION_TIMEOUT_EXCEEDED");
      expect(aborted).toBe(true);
      expect(signer.getState()).toBe("FAILED");

      await signer.close();
      expect(destroyed).toBe(true);
      expect(signer.getState()).toBe("CLOSED");
    });

    it("enforces initialization timeouts for AWS GetPublicKey, GCP getCryptoKeyVersion, and GCP getPublicKey", async () => {
      // 1. AWS GetPublicKey timeout via abortSignal
      let awsAbortTriggered = false;
      const slowAwsClient: any = {
        send: (_cmd: any, opts: any) =>
          new Promise((_resolve, reject) => {
            opts?.abortSignal?.addEventListener("abort", () => {
              awsAbortTriggered = true;
              const err: any = new Error("Request aborted");
              err.name = "AbortError";
              reject(err);
            });
          }),
      };

      const awsTimeoutSigner = new AwsKmsWitnessSigner(
        {
          provider: "aws",
          witnessId: "witness-aws-init-timeout",
          keyId: "arn:aws:kms:us-east-1:123456789012:key/test",
          region: "us-east-1",
          totalTimeoutMs: 500,
        },
        slowAwsClient,
      );

      await expect(awsTimeoutSigner.initialize()).rejects.toThrow(WitnessUnavailableError);
      expect(awsAbortTriggered).toBe(true);
      expect(awsTimeoutSigner.getState()).toBe("FAILED");

      // 2. GCP getCryptoKeyVersion timeout
      let gcpRpc1TimeoutOpt: number | undefined;
      let gcpRpc1Aborted = false;
      const slowGcpRpc1Client: any = {
        getCryptoKeyVersion: (_req: any, opts: any) => {
          gcpRpc1TimeoutOpt = opts?.timeout;
          return new Promise((_resolve, reject) => {
            opts?.signal?.addEventListener("abort", () => {
              gcpRpc1Aborted = true;
              const err: any = new Error("Aborted");
              err.name = "AbortError";
              reject(err);
            });
          });
        },
      };

      const gcpTimeoutRpc1 = new GcpKmsWitnessSigner(
        {
          provider: "gcp",
          witnessId: "witness-gcp-rpc1-timeout",
          keyVersionName: validKeyVersionName,
          totalTimeoutMs: 500,
        },
        slowGcpRpc1Client,
      );

      await expect(gcpTimeoutRpc1.initialize()).rejects.toThrow(WitnessUnavailableError);
      expect(gcpRpc1TimeoutOpt).toBe(500);
      expect(gcpRpc1Aborted).toBe(true);

      // 3. GCP getPublicKey timeout
      let gcpRpc2TimeoutOpt: number | undefined;
      let gcpRpc2Aborted = false;
      const slowGcpRpc2Client: any = {
        getCryptoKeyVersion: async () => [
          { name: validKeyVersionName, state: "ENABLED", protectionLevel: "HSM", algorithm: "EC_SIGN_ED25519" },
        ],
        getPublicKey: (_req: any, opts: any) => {
          gcpRpc2TimeoutOpt = opts?.timeout;
          return new Promise((_resolve, reject) => {
            opts?.signal?.addEventListener("abort", () => {
              gcpRpc2Aborted = true;
              const err: any = new Error("Aborted");
              err.name = "AbortError";
              reject(err);
            });
          });
        },
      };

      const gcpTimeoutRpc2 = new GcpKmsWitnessSigner(
        {
          provider: "gcp",
          witnessId: "witness-gcp-rpc2-timeout",
          keyVersionName: validKeyVersionName,
          totalTimeoutMs: 500,
        },
        slowGcpRpc2Client,
      );

      await expect(gcpTimeoutRpc2.initialize()).rejects.toThrow(WitnessUnavailableError);
      expect(gcpRpc2TimeoutOpt).toBeGreaterThan(0);
      expect(gcpRpc2TimeoutOpt).toBeLessThanOrEqual(500);
      expect(gcpRpc2Aborted).toBe(true);
    });

    it("allows GCP initialization budget > 2500ms up to 8000ms HARD_MAX while keeping signing RPC capped at 2500ms", async () => {
      const validCrc = calculateCrc32c(Buffer.from(testSpkiPem, "utf8"));
      let rpc1TimeoutOpt: number | undefined;
      let rpc2TimeoutOpt: number | undefined;
      let signTimeoutOpt: number | undefined;
      let closedCalled = false;

      const mockClient: any = {
        getCryptoKeyVersion: async (_req: any, opts: any) => {
          rpc1TimeoutOpt = opts?.timeout;
          return [
            { name: validKeyVersionName, state: "ENABLED", protectionLevel: "HSM", algorithm: "EC_SIGN_ED25519" },
          ];
        },
        getPublicKey: async (_req: any, opts: any) => {
          rpc2TimeoutOpt = opts?.timeout;
          return [
            { name: validKeyVersionName, algorithm: "EC_SIGN_ED25519", pem: testSpkiPem, pemCrc32c: { value: validCrc } },
          ];
        },
        asymmetricSign: async (_req: any, opts: any) => {
          signTimeoutOpt = opts?.timeout;
          return [{ signature: new Uint8Array(64).fill(0xab) }];
        },
        close: async () => {
          closedCalled = true;
        },
      };

      // 1. totalTimeoutMs > 8000ms is rejected by HARD_MAX_TIMEOUT_MS guard
      expect(() => {
        new GcpKmsWitnessSigner(
          {
            provider: "gcp",
            witnessId: "witness-gcp-over-hard-max",
            keyVersionName: validKeyVersionName,
            totalTimeoutMs: 8001,
          },
          mockClient,
        );
      }).toThrow(KmsConfigurationError);

      // 2. totalTimeoutMs = 8000ms gives init RPC 1 full 8000ms budget, while signing RPC remains capped at 2500ms
      const signer = new GcpKmsWitnessSigner(
        {
          provider: "gcp",
          witnessId: "witness-gcp-8000-budget",
          keyVersionName: validKeyVersionName,
          totalTimeoutMs: 8000,
        },
        mockClient,
      );

      await signer.initialize();
      expect(rpc1TimeoutOpt).toBe(8000);
      expect(rpc2TimeoutOpt).toBeGreaterThan(2500);
      expect(rpc2TimeoutOpt).toBeLessThanOrEqual(8000);

      const signed = await signer.signReceipt("preimage", 1);
      expect(signed.signatureHex).toHaveLength(128);
      expect(signTimeoutOpt).toBe(2500);

      await signer.close();
      expect(closedCalled).toBe(true);
      expect(signer.getState()).toBe("CLOSED");
    });

    it("fails closed when GCP initialization exhausts total budget between RPCs and cleans up on close", async () => {
      let rpc2Called = false;
      let closedCalled = false;
      const slowBetweenRpcsClient: any = {
        getCryptoKeyVersion: async () => {
          await new Promise((r) => setTimeout(r, 520));
          return [
            { name: validKeyVersionName, state: "ENABLED", protectionLevel: "HSM", algorithm: "EC_SIGN_ED25519" },
          ];
        },
        getPublicKey: async () => {
          rpc2Called = true;
          return [];
        },
        close: async () => {
          closedCalled = true;
        },
      };

      const signer = new GcpKmsWitnessSigner(
        {
          provider: "gcp",
          witnessId: "witness-gcp-budget-exhausted",
          keyVersionName: validKeyVersionName,
          totalTimeoutMs: 500,
        },
        slowBetweenRpcsClient,
      );

      let caught: any;
      try {
        await signer.initialize();
      } catch (e) {
        caught = e;
      }
      expect(caught).toBeInstanceOf(WitnessUnavailableError);
      expect(caught.reason).toBe("INITIALIZATION_TIMEOUT_EXCEEDED");
      expect(rpc2Called).toBe(false);
      expect(signer.getState()).toBe("FAILED");

      await signer.close();
      expect(closedCalled).toBe(true);
      expect(signer.getState()).toBe("CLOSED");
    });

    it("sanitizes raw provider error messages and sensitive identifiers from WitnessUnavailableError", async () => {
      const sensitiveMsg =
        "AccessDenied for arn:aws:kms:us-east-1:123456789012:key/secret at https://internal-kms.corp.local token=ya29.secret_token_xyz";
      const leakyAwsClient: any = {
        send: async () => {
          const err: any = new Error(sensitiveMsg);
          err.name = "AccessDeniedException";
          err.$metadata = { httpStatusCode: 403 };
          throw err;
        },
      };

      const awsSigner = new AwsKmsWitnessSigner(
        {
          provider: "aws",
          witnessId: "witness-aws-sanitize",
          keyId: "arn:aws:kms:us-east-1:123456789012:key/test",
          region: "us-east-1",
        },
        leakyAwsClient,
      );

      let caughtAws: any;
      try {
        await awsSigner.initialize();
      } catch (e) {
        caughtAws = e;
      }
      expect(caughtAws).toBeInstanceOf(WitnessUnavailableError);
      expect(caughtAws.message).not.toContain("123456789012");
      expect(caughtAws.message).not.toContain("arn:aws:kms");
      expect(caughtAws.message).not.toContain("internal-kms.corp.local");
      expect(caughtAws.message).not.toContain("ya29.secret_token_xyz");
      expect(caughtAws.message).toContain("type=AccessDeniedException");
      expect(caughtAws.message).toContain("status=403");
      expect(caughtAws.cause).toBeDefined();

      const leakyGcpClient: any = {
        getCryptoKeyVersion: async () => {
          const err: any = new Error(
            "Permission denied on projects/secret-prod-proj/locations/us-central1/keyRings/r/cryptoKeys/k with bearer secret-tok",
          );
          err.code = 7;
          throw err;
        },
      };

      const gcpSigner = new GcpKmsWitnessSigner(
        {
          provider: "gcp",
          witnessId: "witness-gcp-sanitize",
          keyVersionName: validKeyVersionName,
        },
        leakyGcpClient,
      );

      let caughtGcp: any;
      try {
        await gcpSigner.initialize();
      } catch (e) {
        caughtGcp = e;
      }
      expect(caughtGcp).toBeInstanceOf(WitnessUnavailableError);
      expect(caughtGcp.message).not.toContain("secret-prod-proj");
      expect(caughtGcp.message).not.toContain("secret-tok");
      expect(caughtGcp.message).toContain("code=7");
      expect(caughtGcp.cause).toBeDefined();
    });
  });
});
