/**
 * Web3User Permission Lab — BLK-05 Phase 3C
 * Live 3-Node mTLS etcd v3.5.18 + Disposable PostgreSQL 16.15
 * Consensus, Atomic Fencing, Crash Recovery & Migration 008 Fault-Injection Suite
 */

import { describe, it, expect, beforeAll, afterEach, afterAll } from "vitest";
import { createHash, generateKeyPairSync, sign as ed25519Sign } from "node:crypto";
import pg from "pg";

import { RealEtcdCluster } from "./helpers/real-etcd-cluster.js";
import { LoopbackFaultProxy } from "./helpers/loopback-fault-proxy.js";
import {
  createManagedTestPool,
  destroyDisposableTestDb,
  closeAdminTestPool,
} from "./helpers/pg-test-teardown.js";

import {
  EtcdClientAdapter,
  EtcdTransactionConflictError,
  type IEtcdClientAdapter,
  type IEtcdTxnBuilder,
} from "../../src/witness/etcd-client-adapter.js";
import {
  EtcdConsensusLogWriter,
  CrossStoreRecoveryCoordinator,
  getClusterAnchorPath,
  getConsensusLogKey,
  getProposalFenceKey,
} from "../../src/witness/cross-store-recovery.js";
import { PostgresConsensusStore } from "../../src/witness/consensus-store.js";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { ConsensusCoordinator } from "../../src/witness/consensus-coordinator.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { WitnessRole } from "../../src/witness/auth.js";
import {
  loadWitnessDaemonConfigFromEnv,
  startWitnessDaemon,
} from "../../src/witness/daemon.js";
import {
  computeBootstrapTrustDigest,
  computeCanonicalPayloadHash,
  computeCanonicalWindowId,
  formatEpochAdvanceRotationMessage,
  formatEpochInitializeBootstrapMessage,
} from "../../src/witness/state-machine.js";
import type {
  BootstrapTrustedKeyEntry,
  EpochAdvancePayload,
  EpochInitializePayload,
  PolicyUpdatePayload,
  TicketCommitPayload,
} from "../../src/witness/state-machine-types.js";

function makeEd25519Keypair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const spki = publicKey.export({ type: "spki", format: "der" });
  const rawPub = spki.subarray(spki.length - 32);
  const pubHex = rawPub.toString("hex");
  const fpHex = createHash("sha256").update(rawPub).digest("hex");
  return {
    pubHex,
    fpHex,
    signHex: (msg: string) => ed25519Sign(null, Buffer.from(msg, "utf8"), privateKey).toString("hex"),
  };
}

function digestOf(tag: string): string {
  return `sha256:${createHash("sha256").update(tag).digest("hex")}`;
}

const PEER_CTX = {
  role: WitnessRole.ENGINE_POD,
  identity: "engine-pod-3c",
  fingerprintSha256: "fp-3c",
  commonName: "engine-pod-3c",
  serialNumber: "1",
  sanUris: [] as string[],
};

function makePolicyDef(policyId: string, revision: number, maxLimit: string): string {
  return JSON.stringify({
    schemaVersion: 1,
    policyId,
    revision,
    windowLimits: { DAILY: maxLimit },
  });
}

describe("BLK-05 Phase 3C: Live 3-Node mTLS etcd v3.5.18 Integration & Fault Injection", () => {
  let adminPool: pg.Pool;
  const createdDatabases: string[] = [];

  const activeClusters: RealEtcdCluster[] = [];
  const activeAdapters: EtcdClientAdapter[] = [];
  const activeProxies: LoopbackFaultProxy[] = [];
  const activeDaemons: Array<Awaited<ReturnType<typeof startWitnessDaemon>>> = [];
  const activeDbPools: Array<{ dbName: string; pool: pg.Pool }> = [];

  beforeAll(() => {
    adminPool = createManagedTestPool({
      host: process.env.PGHOST || "127.0.0.1",
      port: Number(process.env.PGPORT || 5432),
      user: process.env.PGUSER || "postgres",
      password: process.env.PGPASSWORD || "postgres",
      database: "postgres",
    });
  });

  afterEach(async () => {
    while (activeDaemons.length > 0) {
      const d = activeDaemons.pop()!;
      await d.shutdown("PHASE3C_CLEANUP").catch(() => {});
    }
    while (activeAdapters.length > 0) {
      const a = activeAdapters.pop()!;
      await a.close().catch(() => {});
    }
    while (activeProxies.length > 0) {
      const p = activeProxies.pop()!;
      await p.stop().catch(() => {});
    }
    while (activeClusters.length > 0) {
      const c = activeClusters.pop()!;
      await c.stop().catch(() => {});
    }
    while (activeDbPools.length > 0) {
      const { dbName, pool } = activeDbPools.pop()!;
      await destroyDisposableTestDb({ adminPool, dbName, pool, trackedDatabases: createdDatabases });
    }
  });

  afterAll(async () => {
    await closeAdminTestPool(adminPool, createdDatabases);
  });

  async function createDisposableDb(tag: string): Promise<{ dbName: string; pool: pg.Pool; dbUrl: string }> {
    const dbName = `web3user_p3c_${tag}_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const host = process.env.PGHOST || "127.0.0.1";
    const port = Number(process.env.PGPORT || 5432);
    const user = process.env.PGUSER || "postgres";
    const password = process.env.PGPASSWORD || "postgres";
    const pool = createManagedTestPool({ host, port, user, password, database: dbName });
    activeDbPools.push({ dbName, pool });
    await new PostgresWitnessStore({ pool, epochId: `p3c-${tag}-boot` }).initializeBlk05Schema();
    const dbUrl = `postgres://${encodeURIComponent(user)}:${encodeURIComponent(password)}@${host}:${port}/${dbName}`;
    return { dbName, pool, dbUrl };
  }

  async function startDisposableCluster(): Promise<RealEtcdCluster> {
    const cluster = new RealEtcdCluster({ tls: true });
    activeClusters.push(cluster);
    await cluster.start(30_000);
    return cluster;
  }

  async function seedEpochPolicyAndTrust(params: {
    pool: pg.Pool;
    coordinator: ConsensusCoordinator;
    clusterId: string;
    epochId: string;
    signer: LocalEd25519WitnessSigner;
    policyId?: string;
    maxLimit?: string;
  }): Promise<{ policyId: string; windowId: string; windowStart: number }> {
    const policyId = params.policyId ?? "pol-3c";
    const maxLimit = params.maxLimit ?? "1000";

    await params.pool.query(
      `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
       VALUES ($1, 1, 1700000000, '', 0)
       ON CONFLICT (epoch_id) DO NOTHING`,
      [params.epochId],
    );

    await params.coordinator.proposeAndCommit({
      epochId: params.epochId,
      epochHeight: 1,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      proposalIdentityKey: `init-${params.epochId}`,
      payload: {
        epochId: params.epochId,
        epochHeight: 1,
        sequenceFloor: 0n,
        createdSeconds: 1700000000,
      } satisfies EpochInitializePayload,
    });

    const def = makePolicyDef(policyId, 1, maxLimit);
    await params.coordinator.proposeAndCommit({
      epochId: params.epochId,
      epochHeight: 1,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      proposalIdentityKey: `pol-${params.epochId}-${policyId}-1`,
      payload: {
        policyId,
        revision: 1,
        policyHash: computeCanonicalPayloadHash(JSON.parse(def), 2),
        definitionJson: def,
      } satisfies PolicyUpdatePayload,
    });

    const pubHex = await params.signer.getPublicKeyHex();
    const fpHex = createHash("sha256").update(Buffer.from(pubHex, "hex")).digest("hex");
    await params.pool.query(
      `INSERT INTO witness_trusted_keys (cluster_id, epoch_id, witness_id, public_key_hex, key_fingerprint, bootstrap_trust_digest, activated_at_seconds, source_log_index)
       VALUES ($1, $2, $3, $4, $5, $6, 1700000000, 1)
       ON CONFLICT DO NOTHING`,
      [params.clusterId, params.epochId, params.signer.getWitnessId(), pubHex, fpHex, "a".repeat(64)],
    );

    const nowSec = Math.floor(Date.now() / 1000);
    const windowStart = Math.floor(nowSec / 86400) * 86400;
    const windowId = computeCanonicalWindowId(params.clusterId, policyId, "DAILY", windowStart);
    return { policyId, windowId, windowStart };
  }

  function createService(params: {
    pool: pg.Pool;
    signer: LocalEd25519WitnessSigner;
    coordinator: ConsensusCoordinator;
    clusterId: string;
    leaseTtlSeconds?: number;
  }): GrpcWitnessServiceImpl {
    return new GrpcWitnessServiceImpl({
      pool: params.pool,
      signer: params.signer,
      clusterId: params.clusterId,
      consensusMode: "etcd-consensus",
      consensusCoordinator: params.coordinator,
      etcdConsensusLeaseTtlSeconds: params.leaseTtlSeconds ?? 30,
    });
  }

  async function reserveOne(params: {
    svc: GrpcWitnessServiceImpl;
    tag: string;
    policyId: string;
    amount: string;
    windowStart: number;
  }) {
    const binding = digestOf(params.tag);
    const authId = `auth-${params.tag}`;
    const res = await params.svc.reserveTicket(
      {
        request: {
          idempotency_key: `idem-r-${params.tag}`,
          authorization_id: authId,
          binding_digest: binding,
          policy_id: params.policyId,
          policy_revision: 1,
          lease_ttl_seconds: 300,
          budget_windows: [
            {
              window_type: "DAILY",
              window_start_seconds: params.windowStart,
              requested_amount: params.amount,
              max_cumulative_amount: "1000",
            },
          ],
        },
      },
      PEER_CTX,
    );
    expect(res.decision, JSON.stringify(res)).toBe("DECISION_ALLOW");
    return { ticketId: res.ticket_id, authorizationId: authId, bindingDigest: binding };
  }

  async function commitOne(params: {
    svc: GrpcWitnessServiceImpl;
    ticketId: string;
    authorizationId: string;
    bindingDigest: string;
    tag: string;
  }) {
    return params.svc.commitTicket(
      {
        request: {
          ticket_id: params.ticketId,
          authorization_id: params.authorizationId,
          binding_digest: params.bindingDigest,
          idempotency_key: `idem-c-${params.tag}`,
        },
      },
      PEER_CTX,
    );
  }

  async function assertCanonicalAccounting(params: {
    pool: pg.Pool;
    windowId: string;
    expectedCurrent: string;
    expectedHeld: string;
    expectedQuarantined: string;
    expectedReceiptCountForWindow: number;
  }) {
    const accRes = await params.pool.query(
      `SELECT current_amount, held_amount, quarantined_amount FROM witness_accumulators WHERE window_id = $1`,
      [params.windowId],
    );
    expect(accRes.rows).toHaveLength(1);
    expect(accRes.rows[0].current_amount.toString()).toBe(params.expectedCurrent);
    expect(accRes.rows[0].held_amount.toString()).toBe(params.expectedHeld);
    expect(accRes.rows[0].quarantined_amount.toString()).toBe(params.expectedQuarantined);

    const recRes = await params.pool.query(
      `SELECT COUNT(*)::int AS cnt, COALESCE(SUM(t.requested_amount), 0)::text AS sum_amt
       FROM witness_receipts r
       JOIN witness_tickets t ON t.ticket_id = r.ticket_id
       WHERE t.window_id = $1`,
      [params.windowId],
    );
    expect(recRes.rows[0].cnt).toBe(params.expectedReceiptCountForWindow);
    const expectedVerifiedReceiptSum = (BigInt(params.expectedCurrent) - BigInt(params.expectedQuarantined)).toString();
    expect(recRes.rows[0].sum_amt).toBe(expectedVerifiedReceiptSum);
  }

  it("1. Proposal committed in real 3-node etcd while client receives timeout -> recovers CONFIRMED_COMMITTED without fence", async () => {
    const cluster = await startDisposableCluster();
    const { pool } = await createDisposableDb("s1");
    const clusterId = "cl-3c-1";
    const epochId = "ep-3c-1";
    const signer = new LocalEd25519WitnessSigner("w-3c-1");

    const directAdapter = cluster.createAdapter();
    activeAdapters.push(directAdapter);
    const setupStore = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });
    const setupCoord = new ConsensusCoordinator({ clusterId, etcd: directAdapter, consensusStore: setupStore });
    const { policyId, windowId, windowStart } = await seedEpochPolicyAndTrust({ pool, coordinator: setupCoord, clusterId, epochId, signer });

    const leader = await cluster.getLeaderInfo();
    const proxy = new LoopbackFaultProxy(cluster.members[leader.leaderIndex].clientPort);
    activeProxies.push(proxy);
    const proxyEp = await proxy.start();

    const proxiedAdapter = new EtcdClientAdapter({
      endpoints: [proxyEp],
      dialTimeoutMs: 2000,
      requestTimeoutMs: 1200,
      credentials: cluster.tlsCredentials,
      grpcOptions: { "grpc.ssl_target_name_override": "localhost" },
    });
    activeAdapters.push(proxiedAdapter);

    const coord = new ConsensusCoordinator({ clusterId, etcd: proxiedAdapter, consensusStore: setupStore, etcdTimeoutMs: 1200 });
    const svc = createService({ pool, signer, coordinator: coord, clusterId });

    const r = await reserveOne({ svc, tag: "3c-1", policyId, amount: "200", windowStart });

    proxy.armDropNextResponse();
    const commitRes = await commitOne({ svc, ...r, tag: "3c-1" });
    expect(commitRes.decision).toBe("DECISION_ALLOW");
    expect(proxy.getTelemetry().faultsTriggered).toBeGreaterThanOrEqual(1);

    const anchorKv = await directAdapter.get(getClusterAnchorPath(clusterId));
    expect(anchorKv).not.toBeNull();
    expect(JSON.parse(anchorKv!.value).lastAppliedAppIndex).toBe("3");

    const proposalId = ConsensusCoordinator.deriveDeterministicProposalId(clusterId, epochId, "TICKET_COMMIT", `${r.ticketId}:${epochId}:1`);
    expect(await directAdapter.get(getProposalFenceKey(clusterId, epochId, proposalId))).toBeNull();

    const tRow = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [r.ticketId]);
    expect(tRow.rows[0].state).toBe("COMMITTED");
    const oRow = await pool.query(`SELECT status FROM witness_signing_outbox WHERE ticket_id = $1`, [r.ticketId]);
    expect(oRow.rows[0].status).toBe("COMPLETED");
    await assertCanonicalAccounting({
      pool,
      windowId,
      expectedCurrent: "200",
      expectedHeld: "0",
      expectedQuarantined: "0",
      expectedReceiptCountForWindow: 1,
    });
  }, 60_000);

  it("2. Proposal not committed and atomic fencing succeeds -> writes fenceKey and releases PG hold", async () => {
    const cluster = await startDisposableCluster();
    const { pool } = await createDisposableDb("s2");
    const clusterId = "cl-3c-2";
    const epochId = "ep-3c-2";
    const signer = new LocalEd25519WitnessSigner("w-3c-2");

    const directAdapter = cluster.createAdapter();
    activeAdapters.push(directAdapter);
    const store = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });
    const setupCoord = new ConsensusCoordinator({ clusterId, etcd: directAdapter, consensusStore: store });
    const { policyId, windowId, windowStart } = await seedEpochPolicyAndTrust({ pool, coordinator: setupCoord, clusterId, epochId, signer });

    const leader = await cluster.getLeaderInfo();
    const proxy = new LoopbackFaultProxy(cluster.members[leader.leaderIndex].clientPort);
    activeProxies.push(proxy);
    const proxyEp = await proxy.start();

    const proxiedAdapter = new EtcdClientAdapter({
      endpoints: [proxyEp],
      dialTimeoutMs: 2000,
      requestTimeoutMs: 1000,
      credentials: cluster.tlsCredentials,
      grpcOptions: { "grpc.ssl_target_name_override": "localhost" },
    });
    activeAdapters.push(proxiedAdapter);

    const coord = new ConsensusCoordinator({ clusterId, etcd: proxiedAdapter, consensusStore: store, etcdTimeoutMs: 1000 });
    const svc = createService({ pool, signer, coordinator: coord, clusterId });

    const r = await reserveOne({ svc, tag: "3c-2", policyId, amount: "250", windowStart });

    proxy.setDropAll();
    await expect(commitOne({ svc, ...r, tag: "3c-2" })).rejects.toThrow();
    proxy.setPassthrough();

    await pool.query(`UPDATE witness_signing_outbox SET lease_expires_at_seconds = 1 WHERE ticket_id = $1`, [r.ticketId]);
    const sweeperCoord = new ConsensusCoordinator({ clusterId, etcd: directAdapter, consensusStore: store });
    const sweeperSvc = createService({ pool, signer, coordinator: sweeperCoord, clusterId });
    await sweeperSvc.sweepExpiredOutboxLeases(10);

    const proposalId = ConsensusCoordinator.deriveDeterministicProposalId(clusterId, epochId, "TICKET_COMMIT", `${r.ticketId}:${epochId}:1`);
    expect(await directAdapter.get(getProposalFenceKey(clusterId, epochId, proposalId))).not.toBeNull();
    expect(await directAdapter.get(getConsensusLogKey(clusterId, epochId, 3n))).toBeNull();

    const tRow = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [r.ticketId]);
    expect(tRow.rows[0].state).toBe("QUARANTINED_BLOCKED");
    const oRow = await pool.query(`SELECT status FROM witness_signing_outbox WHERE ticket_id = $1`, [r.ticketId]);
    expect(oRow.rows[0].status).toBe("FAILED");
    await assertCanonicalAccounting({
      pool,
      windowId,
      expectedCurrent: "0",
      expectedHeld: "0",
      expectedQuarantined: "0",
      expectedReceiptCountForWindow: 0,
    });
  }, 60_000);

  it("3. Proposal-versus-fence race in both linearization orders against real etcd v3.5.18", async () => {
    const cluster = await startDisposableCluster();
    const { pool } = await createDisposableDb("s3");
    const clusterId = "cl-3c-3";
    const epochId = "ep-3c-3";
    const signer = new LocalEd25519WitnessSigner("w-3c-3");
    const directAdapter = cluster.createAdapter();
    activeAdapters.push(directAdapter);

    const store = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });
    const coord = new ConsensusCoordinator({ clusterId, etcd: directAdapter, consensusStore: store });
    const { windowStart } = await seedEpochPolicyAndTrust({ pool, coordinator: coord, clusterId, epochId, signer });

    const anchorBefore = await directAdapter.get(getClusterAnchorPath(clusterId));
    const expectedMod = anchorBefore!.modRevision;

    let releaseProposalGate!: () => void;
    let signalProposalPrepared!: () => void;
    const proposalGate = new Promise<void>((r) => (releaseProposalGate = r));
    const proposalPrepared = new Promise<void>((r) => (signalProposalPrepared = r));

    const gatedAdapter: IEtcdClientAdapter = {
      connect: () => directAdapter.connect(),
      close: () => directAdapter.close(),
      healthCheck: (t) => directAdapter.healthCheck(t),
      get: (k, o) => directAdapter.get(k, o),
      getRange: (p, o) => directAdapter.getRange(p, o),
      put: (k, v, o) => directAdapter.put(k, v, o),
      delete: (k, o) => directAdapter.delete(k, o),
      deleteRange: (p, o) => directAdapter.deleteRange(p, o),
      watch: (t, o, cb, eb) => directAdapter.watch(t, o, cb, eb),
      recoverAmbiguousTxn: (k, e, o) => directAdapter.recoverAmbiguousTxn(k, e, o),
      txn(): IEtcdTxnBuilder {
        const realBuilder = directAdapter.txn();
        const wrapped: IEtcdTxnBuilder = {
          if(c) { realBuilder.if(c); return wrapped; },
          and(c) { realBuilder.and(c); return wrapped; },
          then(...ops) { realBuilder.then(...ops); return wrapped; },
          else(...ops) { realBuilder.else(...ops); return wrapped; },
          async commit(opts) {
            signalProposalPrepared();
            await proposalGate;
            return realBuilder.commit(opts);
          },
        };
        return wrapped;
      },
    };

    const delayedWriter = new EtcdConsensusLogWriter(gatedAdapter, clusterId);
    const directWriter = new EtcdConsensusLogWriter(directAdapter, clusterId);

    const payloadA: TicketCommitPayload = {
      ticketId: "t-race-a",
      epochId,
      authorizationId: "auth-race-a",
      bindingDigest: "3".repeat(64),
      policyId: "pol-3c",
      policyRevision: 1,
      debitedAmount: 100n,
      budgetWindows: [{ windowType: "DAILY", windowStart, cumulativeSpentAfter: 100n, maxLimit: 1000n }],
    };
    const propA = "prop-race-a";
    const hashA = computeCanonicalPayloadHash(payloadA, 2);

    const delayedPromise = delayedWriter.commitEntry({
      epochId,
      epochHeight: 1,
      appLogIndex: 3n,
      raftTerm: 1n,
      commandType: "TICKET_COMMIT",
      payload: payloadA,
      proposalId: propA,
      expectedPriorAnchorModRevision: expectedMod,
    });

    await proposalPrepared;
    const fenceResA = await directWriter.fenceAmbiguousProposal({
      epochId,
      appLogIndex: 3n,
      proposalId: propA,
      expectedPayloadHash: hashA,
    });
    expect(fenceResA.status).toBe("CONFIRMED_FAILED");

    releaseProposalGate();
    await expect(delayedPromise).rejects.toThrow(EtcdTransactionConflictError);
    expect(await directAdapter.get(getConsensusLogKey(clusterId, epochId, 3n))).toBeNull();
    expect(await directAdapter.get(getProposalFenceKey(clusterId, epochId, propA))).not.toBeNull();

    // Order B: Proposal commits first, subsequent fence observes commit and does NOT create fenceKey
    const payloadB: TicketCommitPayload = { ...payloadA, ticketId: "t-race-b", authorizationId: "auth-race-b" };
    const propB = "prop-race-b";
    const hashB = computeCanonicalPayloadHash(payloadB, 2);
    const committedB = await directWriter.commitEntry({
      epochId,
      epochHeight: 1,
      appLogIndex: 3n,
      raftTerm: 1n,
      commandType: "TICKET_COMMIT",
      payload: payloadB,
      proposalId: propB,
      expectedPriorAnchorModRevision: expectedMod,
    });
    expect(committedB.entry.appLogIndex).toBe(3n);

    const fenceResB = await directWriter.fenceAmbiguousProposal({
      epochId,
      appLogIndex: 3n,
      proposalId: propB,
      expectedPayloadHash: hashB,
    });
    expect(fenceResB.status, fenceResB.details).toBe("CONFIRMED_COMMITTED");
    expect(await directAdapter.get(getProposalFenceKey(clusterId, epochId, propB))).toBeNull();
  }, 60_000);

  it("4. One etcd member unavailable while quorum remains -> commits and catches up on rejoin", async () => {
    const cluster = await startDisposableCluster();
    const { pool } = await createDisposableDb("s4");
    const clusterId = "cl-3c-4";
    const epochId = "ep-3c-4";
    const signer = new LocalEd25519WitnessSigner("w-3c-4");

    const adapter = cluster.createAdapter();
    activeAdapters.push(adapter);
    const store = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });
    const coord = new ConsensusCoordinator({ clusterId, etcd: adapter, consensusStore: store });
    const { policyId, windowId, windowStart } = await seedEpochPolicyAndTrust({ pool, coordinator: coord, clusterId, epochId, signer });

    const leader = await cluster.getLeaderInfo();
    const followerIdx = [0, 1, 2].find((i) => i !== leader.leaderIndex)!;
    await cluster.stopMember(followerIdx);

    const svc = createService({ pool, signer, coordinator: coord, clusterId });
    const r = await reserveOne({ svc, tag: "3c-4", policyId, amount: "300", windowStart });
    const c = await commitOne({ svc, ...r, tag: "3c-4" });
    expect(c.decision).toBe("DECISION_ALLOW");

    await assertCanonicalAccounting({
      pool,
      windowId,
      expectedCurrent: "300",
      expectedHeld: "0",
      expectedQuarantined: "0",
      expectedReceiptCountForWindow: 1,
    });

    await cluster.restartMember(followerIdx);
    const rejoinedAdapter = cluster.createAdapter([cluster.members[followerIdx].grpcEndpoint]);
    activeAdapters.push(rejoinedAdapter);
    expect(await rejoinedAdapter.get(getConsensusLogKey(clusterId, epochId, 3n))).not.toBeNull();
  }, 75_000);

  it("5. Quorum lost during proposal and recovery -> fails INDETERMINATE, preserves held_amount, recovers after quorum returns", async () => {
    const cluster = await startDisposableCluster();
    const { pool } = await createDisposableDb("s5");
    const clusterId = "cl-3c-5";
    const epochId = "ep-3c-5";
    const signer = new LocalEd25519WitnessSigner("w-3c-5");

    const adapter = cluster.createAdapter();
    activeAdapters.push(adapter);
    const store = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });
    const coord = new ConsensusCoordinator({ clusterId, etcd: adapter, consensusStore: store, etcdTimeoutMs: 1200 });
    const { policyId, windowId, windowStart } = await seedEpochPolicyAndTrust({ pool, coordinator: coord, clusterId, epochId, signer });

    const svc = createService({ pool, signer, coordinator: coord, clusterId });
    const r = await reserveOne({ svc, tag: "3c-5", policyId, amount: "350", windowStart });

    await cluster.stopMember(1);
    await cluster.stopMember(2);

    await expect(commitOne({ svc, ...r, tag: "3c-5" })).rejects.toThrow();

    const tRow = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [r.ticketId]);
    expect(tRow.rows[0].state).toBe("COMMITTING_SIGNING_PENDING");
    await assertCanonicalAccounting({
      pool,
      windowId,
      expectedCurrent: "0",
      expectedHeld: "350",
      expectedQuarantined: "0",
      expectedReceiptCountForWindow: 0,
    });

    await cluster.restartMember(1);
    await cluster.restartMember(2);
    await cluster.waitForLeader({ timeoutMs: 25_000 });

    const recoveredAdapter = cluster.createAdapter();
    activeAdapters.push(recoveredAdapter);
    const recoveredCoord = new ConsensusCoordinator({ clusterId, etcd: recoveredAdapter, consensusStore: store });
    const recoveredSvc = createService({ pool, signer, coordinator: recoveredCoord, clusterId });
    await pool.query(`UPDATE witness_signing_outbox SET lease_expires_at_seconds = 1 WHERE ticket_id = $1`, [r.ticketId]);
    await recoveredSvc.sweepExpiredOutboxLeases(10);

    const tAfter = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [r.ticketId]);
    const finalState = tAfter.rows[0].state as string;
    expect(["COMMITTED", "QUARANTINED_BLOCKED"]).toContain(finalState);
    if (finalState === "COMMITTED") {
      await assertCanonicalAccounting({
        pool,
        windowId,
        expectedCurrent: "350",
        expectedHeld: "0",
        expectedQuarantined: "0",
        expectedReceiptCountForWindow: 1,
      });
    } else {
      const proposalId = ConsensusCoordinator.deriveDeterministicProposalId(clusterId, epochId, "TICKET_COMMIT", `${r.ticketId}:${epochId}:1`);
      expect(await recoveredAdapter.get(getProposalFenceKey(clusterId, epochId, proposalId))).not.toBeNull();
      await assertCanonicalAccounting({
        pool,
        windowId,
        expectedCurrent: "0",
        expectedHeld: "0",
        expectedQuarantined: "0",
        expectedReceiptCountForWindow: 0,
      });
    }
  }, 90_000);

  it("6. Leader change during proposal -> elects new leader, preserves single debit and cursor convergence", async () => {
    const cluster = await startDisposableCluster();
    const { pool } = await createDisposableDb("s6");
    const clusterId = "cl-3c-6";
    const epochId = "ep-3c-6";
    const signer = new LocalEd25519WitnessSigner("w-3c-6");

    const leaderBefore = await cluster.getLeaderInfo();
    const remainingEndpoints = cluster.members
      .filter((_, idx) => idx !== leaderBefore.leaderIndex)
      .map((n) => n.grpcEndpoint);

    const adapter = cluster.createAdapter(remainingEndpoints);
    activeAdapters.push(adapter);
    const store = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });
    const coord = new ConsensusCoordinator({ clusterId, etcd: adapter, consensusStore: store });
    const { policyId, windowId, windowStart } = await seedEpochPolicyAndTrust({ pool, coordinator: coord, clusterId, epochId, signer });

    const svc = createService({ pool, signer, coordinator: coord, clusterId });
    const r = await reserveOne({ svc, tag: "3c-6", policyId, amount: "180", windowStart });

    await cluster.stopMember(leaderBefore.leaderIndex);
    const leaderAfter = await cluster.waitForLeader({ excludeLeaderId: leaderBefore.leaderId, timeoutMs: 25_000 });
    expect(leaderAfter.leaderId).not.toBe(leaderBefore.leaderId);

    const c = await commitOne({ svc, ...r, tag: "3c-6" });
    expect(c.decision).toBe("DECISION_ALLOW");

    const pgState = await store.recover(epochId);
    const anchorKv = await adapter.get(getClusterAnchorPath(clusterId));
    expect(JSON.parse(anchorKv!.value).lastAppliedAppIndex).toBe(pgState.lastAppliedAppIndex.toString());
    await assertCanonicalAccounting({
      pool,
      windowId,
      expectedCurrent: "180",
      expectedHeld: "0",
      expectedQuarantined: "0",
      expectedReceiptCountForWindow: 1,
    });
  }, 75_000);

  it("7. PostgreSQL outbox lease expiry and stale-worker fencing -> blocks stale worker after fence", async () => {
    const cluster = await startDisposableCluster();
    const { pool } = await createDisposableDb("s7");
    const clusterId = "cl-3c-7";
    const epochId = "ep-3c-7";
    const signer = new LocalEd25519WitnessSigner("w-3c-7");

    const directAdapter = cluster.createAdapter();
    activeAdapters.push(directAdapter);
    const store = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });
    const setupCoord = new ConsensusCoordinator({ clusterId, etcd: directAdapter, consensusStore: store });
    const { policyId, windowId, windowStart } = await seedEpochPolicyAndTrust({ pool, coordinator: setupCoord, clusterId, epochId, signer });

    const leader = await cluster.getLeaderInfo();
    const proxy = new LoopbackFaultProxy(cluster.members[leader.leaderIndex].clientPort);
    activeProxies.push(proxy);
    const proxyEp = await proxy.start();
    const proxiedAdapter = new EtcdClientAdapter({
      endpoints: [proxyEp],
      dialTimeoutMs: 2000,
      requestTimeoutMs: 1000,
      credentials: cluster.tlsCredentials,
      grpcOptions: { "grpc.ssl_target_name_override": "localhost" },
    });
    activeAdapters.push(proxiedAdapter);

    const coord = new ConsensusCoordinator({ clusterId, etcd: proxiedAdapter, consensusStore: store, etcdTimeoutMs: 1000 });
    const svc = createService({ pool, signer, coordinator: coord, clusterId, leaseTtlSeconds: 30 });
    const r = await reserveOne({ svc, tag: "3c-7", policyId, amount: "220", windowStart });

    // Worker A persists Phase 1+2+2.5 outbox/signing evidence, then stalls/fails before etcd commit
    proxy.setDropAll();
    await expect(commitOne({ svc, ...r, tag: "3c-7" })).rejects.toThrow();
    proxy.setPassthrough();

    await pool.query(`UPDATE witness_signing_outbox SET lease_expires_at_seconds = 1 WHERE ticket_id = $1`, [r.ticketId]);
    const sweeperCoord = new ConsensusCoordinator({ clusterId, etcd: directAdapter, consensusStore: store });
    const sweeperSvc = createService({ pool, signer, coordinator: sweeperCoord, clusterId, leaseTtlSeconds: 30 });
    await sweeperSvc.sweepExpiredOutboxLeases(10);

    await expect(commitOne({ svc: sweeperSvc, ...r, tag: "3c-7" })).rejects.toThrow();

    const oRow = await pool.query(`SELECT status, fencing_generation FROM witness_signing_outbox WHERE ticket_id = $1`, [r.ticketId]);
    expect(oRow.rows[0].status).toBe("FAILED");
    expect(Number(oRow.rows[0].fencing_generation)).toBeGreaterThanOrEqual(2);
    await assertCanonicalAccounting({
      pool,
      windowId,
      expectedCurrent: "0",
      expectedHeld: "0",
      expectedQuarantined: "0",
      expectedReceiptCountForWindow: 0,
    });
  }, 60_000);

  it("8. Restart after durable signing evidence but before proposal -> daemon fences absent proposal cleanly", async () => {
    const cluster = await startDisposableCluster();
    const { pool, dbUrl } = await createDisposableDb("s8");
    const clusterId = "cl-3c-8";
    const epochId = "ep-3c-8";
    const signer = new LocalEd25519WitnessSigner("w-3c-8");

    const directAdapter = cluster.createAdapter();
    activeAdapters.push(directAdapter);
    const store = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });
    const setupCoord = new ConsensusCoordinator({ clusterId, etcd: directAdapter, consensusStore: store });
    const { policyId, windowId, windowStart } = await seedEpochPolicyAndTrust({ pool, coordinator: setupCoord, clusterId, epochId, signer });

    const leader = await cluster.getLeaderInfo();
    const proxy = new LoopbackFaultProxy(cluster.members[leader.leaderIndex].clientPort);
    activeProxies.push(proxy);
    const proxyEp = await proxy.start();
    const proxiedAdapter = new EtcdClientAdapter({
      endpoints: [proxyEp],
      dialTimeoutMs: 2000,
      requestTimeoutMs: 1000,
      credentials: cluster.tlsCredentials,
      grpcOptions: { "grpc.ssl_target_name_override": "localhost" },
    });
    activeAdapters.push(proxiedAdapter);

    const coord = new ConsensusCoordinator({ clusterId, etcd: proxiedAdapter, consensusStore: store, etcdTimeoutMs: 1000 });
    const svc = createService({ pool, signer, coordinator: coord, clusterId });
    const r = await reserveOne({ svc, tag: "3c-8", policyId, amount: "160", windowStart });

    // Phase 2.5 persists real durable signing evidence on witness_signing_outbox before etcd proposal drops
    proxy.setDropAll();
    await expect(commitOne({ svc, ...r, tag: "3c-8" })).rejects.toThrow();
    proxy.setPassthrough();

    const evCheck = await pool.query(`SELECT signature_hex, signer_public_key_hex FROM witness_signing_outbox WHERE ticket_id = $1`, [r.ticketId]);
    expect(evCheck.rows[0].signature_hex).toBeTruthy();
    expect(evCheck.rows[0].signer_public_key_hex).toBeTruthy();

    await pool.query(`UPDATE witness_signing_outbox SET lease_expires_at_seconds = 1 WHERE ticket_id = $1`, [r.ticketId]);

    const cfg = loadWitnessDaemonConfigFromEnv({
      NODE_ENV: "test",
      DATABASE_URL: dbUrl,
      WITNESS_SIGNER_PROVIDER: "local",
      WITNESS_ID: signer.getWitnessId(),
      WITNESS_ALLOW_INSECURE_GRPC: "true",
      WITNESS_GRPC_PORT: "0",
      WITNESS_HEALTH_PORT: "0",
      WITNESS_CONSENSUS_MODE: "etcd-consensus",
      WITNESS_CLUSTER_ID: clusterId,
      WITNESS_EPOCH_ID: epochId,
      WITNESS_ETCD_ENDPOINTS: cluster.grpcEndpoints.join(","),
      WITNESS_DISABLE_LEASE_SWEEPER: "true",
    });

    const daemon = await startWitnessDaemon(cfg, {
      createEtcdClient: () => cluster.createAdapter(),
    });
    activeDaemons.push(daemon);

    const proposalId = ConsensusCoordinator.deriveDeterministicProposalId(clusterId, epochId, "TICKET_COMMIT", `${r.ticketId}:${epochId}:1`);
    expect(await directAdapter.get(getProposalFenceKey(clusterId, epochId, proposalId))).not.toBeNull();
    const tRow = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [r.ticketId]);
    expect(tRow.rows[0].state).toBe("QUARANTINED_BLOCKED");
    await assertCanonicalAccounting({
      pool,
      windowId,
      expectedCurrent: "0",
      expectedHeld: "0",
      expectedQuarantined: "0",
      expectedReceiptCountForWindow: 0,
    });
  }, 60_000);

  it("9. Restart after etcd commit before PG finalization -> daemon finalizes receipt via witness_trusted_keys", async () => {
    const cluster = await startDisposableCluster();
    const { pool, dbUrl } = await createDisposableDb("s9");
    const clusterId = "cl-3c-9";
    const epochId = "ep-3c-9";
    const signer = new LocalEd25519WitnessSigner("w-3c-9");

    const directAdapter = cluster.createAdapter();
    activeAdapters.push(directAdapter);
    const store = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });
    const setupCoord = new ConsensusCoordinator({ clusterId, etcd: directAdapter, consensusStore: store });
    const { policyId, windowId, windowStart } = await seedEpochPolicyAndTrust({ pool, coordinator: setupCoord, clusterId, epochId, signer });

    const leader = await cluster.getLeaderInfo();
    const proxy = new LoopbackFaultProxy(cluster.members[leader.leaderIndex].clientPort);
    activeProxies.push(proxy);
    const proxyEp = await proxy.start();
    const proxiedAdapter = new EtcdClientAdapter({
      endpoints: [proxyEp],
      dialTimeoutMs: 2000,
      requestTimeoutMs: 1000,
      credentials: cluster.tlsCredentials,
      grpcOptions: { "grpc.ssl_target_name_override": "localhost" },
    });
    activeAdapters.push(proxiedAdapter);

    const coord = new ConsensusCoordinator({ clusterId, etcd: proxiedAdapter, consensusStore: store, etcdTimeoutMs: 1000 });
    const svc = createService({ pool, signer, coordinator: coord, clusterId });
    const r = await reserveOne({ svc, tag: "3c-9", policyId, amount: "190", windowStart });

    // Persist real Phase 2.5 durable signing evidence via commitOne() while etcd is dropped
    proxy.setDropAll();
    await expect(commitOne({ svc, ...r, tag: "3c-9" })).rejects.toThrow();
    proxy.setPassthrough();

    await pool.query(`UPDATE witness_signing_outbox SET lease_expires_at_seconds = 1 WHERE ticket_id = $1`, [r.ticketId]);

    const writer = new EtcdConsensusLogWriter(directAdapter, clusterId);
    const anchorKv = await directAdapter.get(getClusterAnchorPath(clusterId));
    await writer.commitEntry({
      epochId,
      epochHeight: 1,
      appLogIndex: 3n,
      raftTerm: 1n,
      commandType: "TICKET_COMMIT",
      proposalId: ConsensusCoordinator.deriveDeterministicProposalId(clusterId, epochId, "TICKET_COMMIT", `${r.ticketId}:${epochId}:1`),
      expectedPriorAnchorModRevision: anchorKv!.modRevision,
      payload: {
        ticketId: r.ticketId,
        epochId,
        authorizationId: r.authorizationId,
        bindingDigest: r.bindingDigest,
        policyId,
        policyRevision: 1,
        debitedAmount: 190n,
        budgetWindows: [{ windowType: "DAILY", windowStart, cumulativeSpentAfter: 190n, maxLimit: 1000n }],
      } satisfies TicketCommitPayload,
    });

    const cfg = loadWitnessDaemonConfigFromEnv({
      NODE_ENV: "test",
      DATABASE_URL: dbUrl,
      WITNESS_SIGNER_PROVIDER: "local",
      WITNESS_ID: signer.getWitnessId(),
      WITNESS_ALLOW_INSECURE_GRPC: "true",
      WITNESS_GRPC_PORT: "0",
      WITNESS_HEALTH_PORT: "0",
      WITNESS_CONSENSUS_MODE: "etcd-consensus",
      WITNESS_CLUSTER_ID: clusterId,
      WITNESS_EPOCH_ID: epochId,
      WITNESS_ETCD_ENDPOINTS: cluster.grpcEndpoints.join(","),
      WITNESS_DISABLE_LEASE_SWEEPER: "true",
    });

    const daemon = await startWitnessDaemon(cfg, {
      createEtcdClient: () => cluster.createAdapter(),
    });
    activeDaemons.push(daemon);

    const tRow = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [r.ticketId]);
    expect(tRow.rows[0].state).toBe("COMMITTED");
    const oRow = await pool.query(`SELECT status FROM witness_signing_outbox WHERE ticket_id = $1`, [r.ticketId]);
    expect(oRow.rows[0].status).toBe("COMPLETED");
    await assertCanonicalAccounting({
      pool,
      windowId,
      expectedCurrent: "190",
      expectedHeld: "0",
      expectedQuarantined: "0",
      expectedReceiptCountForWindow: 1,
    });
  }, 60_000);

  it("10. Anchor advancement and epoch transition with bootstrap & rotation trusted-key verification", async () => {
    const cluster = await startDisposableCluster();
    const { pool } = await createDisposableDb("s10");
    const clusterId = "cl-3c-10";
    const epoch1 = "ep-3c-10-1";
    const epoch2 = "ep-3c-10-2";

    const k1 = makeEd25519Keypair();
    const k2 = makeEd25519Keypair();
    const trustRoot: BootstrapTrustedKeyEntry[] = [{ witnessId: "w-rot", publicKeyHex: k1.pubHex, keyFingerprint: k1.fpHex }];
    const trustDigest = computeBootstrapTrustDigest(clusterId, trustRoot);

    const adapter = cluster.createAdapter();
    activeAdapters.push(adapter);
    const store = new PostgresConsensusStore({ pool, clusterId, bootstrapTrustedKeys: trustRoot });
    const coord = new ConsensusCoordinator({ clusterId, etcd: adapter, consensusStore: store });

    const initMsg = formatEpochInitializeBootstrapMessage(clusterId, {
      epochId: epoch1,
      epochHeight: 1,
      sequenceFloor: 0n,
      issuerWitnessId: "w-rot",
      issuerPublicKey: k1.pubHex,
      issuerKeyFingerprint: k1.fpHex,
      bootstrapTrustDigest: trustDigest,
    });
    await coord.proposeAndCommit({
      epochId: epoch1,
      epochHeight: 1,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      proposalIdentityKey: `init-${epoch1}`,
      payload: {
        epochId: epoch1,
        epochHeight: 1,
        sequenceFloor: 0n,
        createdSeconds: 1700000000,
        issuerWitnessId: "w-rot",
        issuerPublicKey: k1.pubHex,
        issuerKeyFingerprint: k1.fpHex,
        bootstrapTrustDigest: trustDigest,
        bootstrapSignatureHex: k1.signHex(initMsg),
      } satisfies EpochInitializePayload,
    });

    const stateBeforeAdv = await store.recover(epoch1);
    const rotMsg = formatEpochAdvanceRotationMessage(clusterId, {
      fromEpochId: epoch1,
      toEpochId: epoch2,
      newHeight: 2,
      issuerWitnessId: "w-rot",
      issuerPublicKey: k2.pubHex,
      issuerKeyFingerprint: k2.fpHex,
    });
    await coord.proposeAndCommit({
      epochId: epoch1,
      epochHeight: 1,
      raftTerm: 1n,
      commandType: "EPOCH_ADVANCE",
      proposalIdentityKey: `adv-${epoch2}`,
      payload: {
        fromEpochId: epoch1,
        toEpochId: epoch2,
        newHeight: 2,
        priorChainHeadHash: stateBeforeAdv.chainHeadHash,
        advancedAtSeconds: 1700000100,
        issuerWitnessId: "w-rot",
        issuerPublicKey: k2.pubHex,
        issuerKeyFingerprint: k2.fpHex,
        rotationSignatureHex: k1.signHex(rotMsg),
      } satisfies EpochAdvancePayload,
    });

    const anchorKv = await adapter.get(getClusterAnchorPath(clusterId));
    const anchor = JSON.parse(anchorKv!.value);
    expect(anchor.epochId).toBe(epoch1);
    expect(anchor.lastAppliedAppIndex).toBe("2");

    const tkRows = await pool.query(
      `SELECT epoch_id, public_key_hex FROM witness_trusted_keys WHERE cluster_id = $1 ORDER BY epoch_id`,
      [clusterId],
    );
    expect(tkRows.rows).toEqual([
      { epoch_id: epoch1, public_key_hex: k1.pubHex },
      { epoch_id: epoch2, public_key_hex: k2.pubHex },
    ]);
  }, 60_000);

  it("11-12. Duplicate concurrent recovery/sweepers and repeat recovery idempotency", async () => {
    const cluster = await startDisposableCluster();
    const { pool } = await createDisposableDb("s11");
    const clusterId = "cl-3c-11";
    const epochId = "ep-3c-11";
    const signer = new LocalEd25519WitnessSigner("w-3c-11");

    const adapter = cluster.createAdapter();
    activeAdapters.push(adapter);
    const store = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });
    const coord = new ConsensusCoordinator({ clusterId, etcd: adapter, consensusStore: store });
    const { policyId, windowId, windowStart } = await seedEpochPolicyAndTrust({ pool, coordinator: coord, clusterId, epochId, signer });

    const svc = createService({ pool, signer, coordinator: coord, clusterId });
    const r = await reserveOne({ svc, tag: "3c-11", policyId, amount: "140", windowStart });

    const writer = new EtcdConsensusLogWriter(adapter, clusterId);
    const anchorKv = await adapter.get(getClusterAnchorPath(clusterId));
    await writer.commitEntry({
      epochId,
      epochHeight: 1,
      appLogIndex: 3n,
      raftTerm: 1n,
      commandType: "TICKET_COMMIT",
      proposalId: ConsensusCoordinator.deriveDeterministicProposalId(clusterId, epochId, "TICKET_COMMIT", `${r.ticketId}:${epochId}:1`),
      expectedPriorAnchorModRevision: anchorKv!.modRevision,
      payload: {
        ticketId: r.ticketId,
        epochId,
        authorizationId: r.authorizationId,
        bindingDigest: r.bindingDigest,
        policyId,
        policyRevision: 1,
        debitedAmount: 140n,
        budgetWindows: [{ windowType: "DAILY", windowStart, cumulativeSpentAfter: 140n, maxLimit: 1000n }],
      } satisfies TicketCommitPayload,
    });

    // Legacy committed ticket without durable signing evidence in outbox
    await pool.query(
      `UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = 1 WHERE ticket_id = $1`,
      [r.ticketId],
    );
    await pool.query(
      `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, fencing_generation, preimage, status, lease_expires_at_seconds, window_id, requested_amount, created_at_seconds, updated_at_seconds)
       VALUES ($1, $2, $3, 1, 1, $4, 'SIGNING', 1, $5, 140, 1700000000, 1700000000)`,
      [
        `int-legacy-${r.ticketId}`,
        r.ticketId,
        epochId,
        JSON.stringify({
          ticket_id: r.ticketId,
          epoch_id: epochId,
          sequence_number: "1",
          authorization_id: r.authorizationId,
          binding_digest: r.bindingDigest,
          policy_id: policyId,
          policy_revision: 1,
          debited_amount: "140",
          budget_windows: [{ window_type: "DAILY", window_start_seconds: windowStart, cumulative_spent_after: "140" }],
        }),
        windowId,
      ],
    );

    const [rec1, rec2] = await Promise.all([
      coord.reconcileCommittedEpoch(epochId),
      coord.reconcileCommittedEpoch(epochId),
    ]);
    expect(rec1.appliedCount + rec2.appliedCount).toBe(1);

    await Promise.all([
      svc.sweepExpiredOutboxLeases(10),
      svc.sweepExpiredOutboxLeases(10),
    ]);

    const recoveryCoord = new CrossStoreRecoveryCoordinator(pool, adapter, store);
    const verifyRes = await recoveryCoord.recoverAndVerify({ clusterId, epochId });
    expect(verifyRes.ready).toBe(true);
    expect(verifyRes.replayedCount).toBe(0);
    const repeatRec = await coord.reconcileCommittedEpoch(epochId);
    expect(repeatRec.appliedCount).toBe(0);

    const tRow = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [r.ticketId]);
    expect(tRow.rows[0].state).toBe("QUARANTINED_UNCONFIRMED");
    await assertCanonicalAccounting({
      pool,
      windowId,
      expectedCurrent: "140",
      expectedHeld: "0",
      expectedQuarantined: "140",
      expectedReceiptCountForWindow: 0,
    });
  }, 60_000);
});
