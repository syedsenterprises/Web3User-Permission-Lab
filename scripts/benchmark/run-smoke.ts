/**
 * Web3User Permission Lab - BLK-03 Stage 5I.10B
 * Smoke Test for Local Benchmark Harness Isolation, DB Teardown & gRPC mTLS Wiring
 */

import net from "node:net";
import { randomUUID } from "node:crypto";
import {
  withIsolatedBenchmarkDb,
  MockAwsKmsSimulator,
  blockedExternalAttempts,
} from "./harness-core.js";
import { AwsKmsWitnessSigner } from "../../src/witness/aws-kms-signer.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { RemoteDurableWitnessClient } from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { verifyWitnessReceipt } from "../../src/monotonic-witness.js";

async function main() {
  const { result, teardownVerified } = await withIsolatedBenchmarkDb("smoke", async (ctx) => {
    // 1. Verify egress guard blocks external IP
    let egressBlocked = false;
    try {
      const sock = net.createConnection({ host: "1.1.1.1", port: 443 });
      sock.destroy();
    } catch (err: any) {
      egressBlocked = String(err.message).includes("EGRESS_BLOCKED");
    }
    if (!egressBlocked) {
      throw new Error("Egress guard failed to block external TCP connection");
    }

    // 2. Wire Mock KMS + gRPC mTLS 1.3 server + RemoteDurableWitnessClient
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 5 });
    const signer = new AwsKmsWitnessSigner(
      {
        provider: "aws",
        witnessId: "witness-bench-smoke",
        keyId: "arn:aws:kms:ap-south-1:123456789012:key/sandbox-smoke",
        region: "ap-south-1",
        expectedKeyFingerprint: kms.fingerprint,
        useFipsEndpoint: false,
      },
      kms.createClient(),
    );

    const certs = generateTestCertificates();
    const service = new GrpcWitnessServiceImpl({ pool: ctx.pool, signer });
    const server = await startGrpcWitnessServer({
      serviceImpl: service,
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
    });

    const client = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${server.port}`,
      caCert: certs.caCert,
      clientCert: certs.engineClientCert,
      clientKey: certs.engineClientKey,
    });

    try {
      const authId = `auth-smoke-${randomUUID()}`;
      const res = await client.reserveTicket({
        authorizationId: authId,
        bindingDigest: "sha256:" + "b".repeat(64),
        policyId: "bench-policy-1",
        policyRevision: 1,
        requestedAmount: "10",
        budgetWindows: [
          {
            windowType: "DAILY",
            windowStart: Math.floor(Date.now() / 1000) - (Math.floor(Date.now() / 1000) % 86400),
            maxLimit: "1000000",
          },
        ],
        idempotencyKey: `idem-${authId}`,
      });
      if (res.decision !== "ALLOW" || !res.ticketId) {
        throw new Error(`Reserve failed: ${JSON.stringify(res)}`);
      }
      const committed = await client.commitTicket({
        ticketId: res.ticketId,
        authorizationId: authId,
        bindingDigest: "sha256:" + "b".repeat(64),
        policyId: "bench-policy-1",
        policyRevision: 1,
        debitedAmount: "10",
        idempotencyKey: `commit-${authId}`,
      });
      if (committed.decision !== "ALLOW" || !committed.receipt) {
        throw new Error(`Commit failed: ${JSON.stringify(committed)}`);
      }
      const verified = verifyWitnessReceipt(kms.keyPair.publicKey, committed.receipt);
      if (!verified) {
        throw new Error("Receipt verification failed");
      }
      return {
        dbName: ctx.dbName,
        pgVersion: ctx.pgVersion,
        egressBlocked,
        blockedAttempts: blockedExternalAttempts.length,
        kmsStats: kms.stats,
        verified,
      };
    } finally {
      client.close();
      await server.stop();
    }
  });

  if (!teardownVerified) {
    throw new Error("Isolated DB teardown verification failed");
  }
  console.log(JSON.stringify({ smoke: "PASS", teardownVerified, ...result }, null, 2));
}

main().catch((err) => {
  console.error("SMOKE_FAIL:", err);
  process.exit(1);
});
