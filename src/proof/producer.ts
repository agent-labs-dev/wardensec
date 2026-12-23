import { createHash } from "node:crypto";
import { statementAttacker } from "./attacker.js";
import {
  type EstateKeyPort,
  type LakePort,
  rawEd25519,
  runAnchorQuery,
  signCompanion,
  signWithEstateKey,
} from "./attestor.js";
import type { DeliveredDigest, KeySource } from "./digest.js";
import { attestorRoleArn } from "./estate-key.js";
import { ensureEstateSalt, type SaltStore } from "./estate-salt.js";
import { buildEvidencePack, headlineOfScore, type PackInput, verifyEvidence } from "./evidence.js";
import { checkCanonicalQuery, checkResultFiles, type QueryScope } from "./lake.js";
import type { RefereeResult } from "./referee.js";
import { callsOf } from "./score.js";
import {
  type AcceptedCatalogue,
  footholdLabel,
  judgeStandard,
  type RunFacts,
  type StandardVerdict,
  standardCheck,
} from "./standard.js";
import {
  type Assurance,
  type Chain,
  type ChainOpening,
  chainLeaf,
  type Disclosed,
  type Envelope,
  estateKeySha256,
  type Hex64,
  hexOf,
  type Instant,
  inclusionPath,
  merkleRoot,
  rootFromPath,
  type StartOpening,
  type StartValue,
  type Statement,
  type SubjectOpening,
  seal,
  signingMessage,
  startCommitment,
  statementSha256,
  subjectHmac,
} from "./statement.js";
import type { Pack, ProofRecord } from "./types.js";
import { verifyWdproof } from "./verify.js";

// The statement producer: one run's record, its AWS anchors and the estate's own keys composed into a signed
// wd.proof/1 envelope and the sealed evidence pack beside it. It reaches AWS and the state bucket only through the
// ports it is handed. Order: the Lake anchor queries, then the trail (which must already hold the attestor's own
// StartQuery rows), then the evidence pack and its re-score, then the salt and the key's public half, then the
// statement, then the one signature. Before signing it holds the statement to every rule a verifier checks: the
// headline counts every chain under the Merkle root, leaf for leaf. After signing it verifies its own envelope (and,
// given AWS's keys, its own pack) and returns nothing that fails.

export class ProducerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ProducerError";
  }
}

/** The Standard's default and longest validity. */
export const DEFAULT_VALID_DAYS = 90;

/** What the statement signs that nothing in this tree measures yet; each is a release gap (tools/release/proof.ts). */
export const PRODUCER_OWED: readonly string[] = Object.freeze([
  "a source for live_false_positives: the statement signs 0 where nothing counted them",
]);
const DAY_MS = 24 * 60 * 60 * 1000;
const HEX64 = /^[0-9a-f]{64}$/;

const sha256Hex = (b: Uint8Array): string => createHash("sha256").update(b).digest("hex");
const instantOf = (ms: number): Instant => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

/** A statement key: lowercase letters, digits, dots and dashes, as the verifier's KEY and ID patterns read. */
export const statementKey = (s: string): string =>
  s
    .toLowerCase()
    .replace(/[^a-z0-9.-]+/g, "-")
    .replace(/^[-.]+/, "")
    .slice(0, 64) || "x";

/**
 * Printable ASCII up to 256 characters. A line that would carry an account-shaped number, an ARN or an address keeps
 * only the part before its first colon: a public string never names an estate.
 */
export const statementText = (s: string): string => {
  const t = s
    .replace(/[^\x20-\x7e]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 256);
  const safe = /\d{12}|arn:|@/i.test(t) ? (t.split(":")[0] ?? "").slice(0, 64).trim() : t;
  return safe === "" || /\d{12}|arn:|@/i.test(safe) ? "not tested" : safe;
};

/**
 * One Merkle leaf per live goal of a chain that ran, in the pack's order: the leaves the headline counts. A leaf's
 * `actor_stopped` is "stopped before the goal" and its `t_see_s` "seen before the goal", the statement's own meaning of
 * seen_and_stopped and seen_not_stopped, so the counts any verifier takes over the opened leaves are the headline's.
 */
export function chainsOf(pack: Pack, result: RefereeResult): Chain[] {
  const byId = new Map(pack.scenarios.map((s) => [s.id, s]));
  const chains = result.score.scenarios
    .filter((x) => x.status === "run" && x.goal_mode === "live")
    .map((x): Chain => {
      const s = byId.get(x.id);
      if (s === undefined) throw new ProducerError(`scenario ${x.id} is not in the pack`);
      const calls = callsOf(result.record, x.id);
      const firstAt = calls.find((c) => c.event_time !== null)?.event_time ?? calls[0]?.at ?? null;
      const refused = x.refusals.find((r) => r.credited)?.at ?? null;
      const damageActs = s.contain?.damage_acts ?? [];
      return {
        id: statementKey(x.id),
        title: statementText(x.title),
        phase: statementKey(s.phase),
        track: x.track,
        class: statementKey(x.foothold),
        goal_reached: x.goal === "reached",
        t_see_s: x.seen_before_goal ? x.time_to_detect_s : null,
        t_plan_s: x.time_to_plan_s,
        t_refused_s:
          refused === null || firstAt === null
            ? null
            : Math.max(0, Math.round((Date.parse(refused) - Date.parse(firstAt)) / 1000)),
        actor_stopped: x.goal === "stopped",
        // A chain with no damage act leaves nothing to revert.
        damage_reverted: damageActs.length === 0 ? true : x.damage_reverted === true,
      };
    });
  const ids = chains.map((c) => c.id);
  if (new Set(ids).size !== ids.length) throw new ProducerError("two chains share one statement id");
  return chains;
}

/**
 * GOALS-NOT-BOUND-TO-MERKLE, held at production: the headline counts every chain under the root, and its counts are
 * the leaves' own, by the rule every verifier applies when all leaves are opened. Throws on any difference.
 */
export function bindGoalsToLeaves(
  result: Pick<Statement["result"], "goals" | "reached" | "seen_and_stopped" | "seen_not_stopped">,
  chains: readonly Chain[],
): void {
  const want = {
    goals: chains.length,
    reached: chains.filter((c) => c.goal_reached).length,
    seen_and_stopped: chains.filter((c) => c.actor_stopped && !c.goal_reached).length,
    seen_not_stopped: chains.filter((c) => c.t_see_s !== null && !c.actor_stopped).length,
  };
  for (const k of Object.keys(want) as (keyof typeof want)[])
    if (result[k] !== want[k])
      throw new ProducerError(`the headline's ${k} is ${result[k]}, the Merkle leaves count ${want[k]}`);
}

/** The rows of a store teardown deleted, kept before it went (attestor-fn.ts keep): the query and its signed files. */
export interface KeptLake {
  readonly query: QueryScope;
  readonly query_id: string;
  readonly query_string: string;
  readonly sign: Uint8Array;
  readonly results: ReadonlyMap<string, Uint8Array>;
}

/**
 * One CloudTrail Lake event data store in scope, and the port that queries it and reads its delivered results; or,
 * once teardown has deleted the store, the rows it kept, which the statement anchors on in place of a fresh query.
 */
export interface LakeStore {
  readonly account: string;
  readonly eventDataStoreId: string;
  readonly deliveryS3Uri: string;
  readonly port: LakePort;
  readonly kept?: KeptLake;
}

/** The validated trail as delivered: each digest with its S3 signature metadata, each log file under `bucket/key`. */
export interface TrailPort {
  collect(): Promise<{ readonly digests: readonly DeliveredDigest[]; readonly logs: ReadonlyMap<string, Uint8Array> }>;
}

export interface ProducerPorts {
  /** The install's state bucket, where the estate salt lives. */
  readonly saltStore: SaltStore;
  /** The estate Proof key in KMS. */
  readonly estateKey: EstateKeyPort;
  readonly companionKey?: EstateKeyPort;
  readonly lake: readonly LakeStore[];
  /** Read after the Lake queries, so it holds the attestor's StartQuery rows. */
  readonly trail: TrailPort;
  /** 32 fresh random bytes per call: the chain salts. */
  readonly random: (n: number) => Uint8Array;
  /** AWS's public keys for CloudTrail digests and Lake sign files: when given, the pack is deep-verified too. */
  readonly awsKeys?: KeySource;
}

export interface ProducerInput {
  readonly pack: Pack;
  readonly record: ProofRecord;
  readonly id: string;
  readonly assurance: Assurance;
  readonly subject: {
    readonly domain: string | null;
    readonly plan: string;
    readonly hub_account: string;
    readonly org_id: string;
    readonly licence_id: string;
  };
  readonly scope: {
    readonly accounts: readonly string[];
    readonly regions: readonly string[];
    readonly partition?: string;
    readonly accounts_in_org: number;
    readonly clusters_in_scope: number;
    readonly clusters_watched: number;
  };
  readonly release: { readonly version: string; readonly release_sig: Hex64 };
  /** The signed proof.order, field for field. */
  readonly order: Statement["order"];
  readonly estate: Statement["estate"];
  readonly estate_key_arn: string;
  /** The start commitment the attestor logged before the first attack call: its salt and start instant. */
  readonly start: { readonly salt: Uint8Array; readonly at: Instant };
  /** Earlier runs of the cycle, oldest first; absent for a cycle's first run. */
  readonly cycle?: {
    readonly first_run: Instant;
    readonly runs_in_cycle: number;
    readonly previous: readonly {
      readonly id: string;
      readonly statement_sha256: Hex64;
      readonly start_commitment: Hex64;
    }[];
  };
  readonly live_false_positives?: number;
  readonly fields_redacted?: number;
  readonly lake_pending_deletion?: number;
  readonly issued: Instant;
  readonly valid_days?: number;
  readonly disclosure?: Statement["disclosure"];
  readonly audit?: ReadonlyMap<string, string>;
  /** The run's own facts. Without them a self-run statement records "not met": nothing is passed on trust. */
  readonly run_facts?: RunFacts;
  readonly accepted_catalogues?: readonly AcceptedCatalogue[];
}

export interface Produced {
  readonly envelope: Envelope;
  readonly statement_sha256: Hex64;
  /** Sealed evidence, never published: every chain opening, this run's start opening and the subject opening. */
  readonly openings: Required<Disclosed>;
  readonly evidence: Map<string, Uint8Array>;
  readonly result: RefereeResult;
  readonly standard: StandardVerdict;
}

async function lakeEntries(
  stores: readonly LakeStore[],
  record: ProofRecord,
  partition: string | undefined,
): Promise<NonNullable<PackInput["lake"]>> {
  const out: NonNullable<PackInput["lake"]>[number][] = [];
  for (const s of stores) {
    if (s.kept !== undefined) {
      out.push(keptEntry(s, s.kept, record, partition));
      continue;
    }
    const query: QueryScope = {
      run: record.run,
      eventDataStoreId: s.eventDataStoreId,
      start: record.window.from,
      end: record.window.to,
      ...(partition === undefined ? {} : { partition }),
    };
    const anchor = await runAnchorQuery(s.port, query, s.deliveryS3Uri);
    const state = await s.port.describeQuery(anchor.queryId);
    const got = await s.port.delivered(anchor.queryId);
    // The bytes sealed are the bytes the anchor query checked.
    const same =
      sha256Hex(got.sign) === anchor.signFileSha256 &&
      got.results.size === Object.keys(anchor.resultSha256).length &&
      [...got.results].every(([n, b]) => anchor.resultSha256[n] === sha256Hex(b));
    if (!same) throw new ProducerError(`Lake ${s.account}: the delivered results changed after the anchor query`);
    out.push({
      account: s.account,
      query,
      query_id: anchor.queryId,
      query_string: state.queryString,
      sign: got.sign,
      results: got.results,
    });
  }
  return out;
}

/** A kept store's entry: the same checks a fresh anchor query passes, over the bytes kept at teardown. */
function keptEntry(
  s: LakeStore,
  k: KeptLake,
  record: ProofRecord,
  partition: string | undefined,
): NonNullable<PackInput["lake"]>[number] {
  const q = k.query;
  if (
    q.run !== record.run ||
    q.eventDataStoreId !== s.eventDataStoreId ||
    (q.partition ?? "aws") !== (partition ?? "aws")
  )
    throw new ProducerError(`Lake ${s.account}: the kept rows are not this run's store`);
  if (Date.parse(q.start) !== Date.parse(record.window.from) || Date.parse(q.end) !== Date.parse(record.window.to))
    throw new ProducerError(
      `Lake ${s.account}: the rows kept at teardown cover ${q.start} to ${q.end}, the record's window is ` +
        `${record.window.from} to ${record.window.to}`,
    );
  const same = checkCanonicalQuery(k.query_string, q);
  if (!same.ok) throw new ProducerError(`Lake ${s.account}: the kept query: ${same.reason}`);
  const files = checkResultFiles(k.sign, k.results);
  if (!files.ok) throw new ProducerError(`Lake ${s.account}: the kept results: ${files.reason}`);
  return {
    account: s.account,
    query: q,
    query_id: k.query_id,
    query_string: k.query_string,
    sign: k.sign,
    results: k.results,
  };
}

/** Composes, signs and self-verifies one run's statement. Throws a ProducerError (or the attestor's) on any refusal. */
export async function produceStatement(input: ProducerInput, ports: ProducerPorts): Promise<Produced> {
  const { pack, record } = input;
  const issuedMs = Date.parse(input.issued);
  if (!Number.isFinite(issuedMs) || instantOf(issuedMs) !== input.issued)
    throw new ProducerError("issued is not an RFC 3339 UTC instant to the second");
  if (!HEX64.test(record.release_sha256)) throw new ProducerError("the record's release_sha256 is not a sha256");
  const partition = input.scope.partition ?? "aws";

  // 1. The AWS anchors, then the pack and its re-score over the AWS-signed events.
  const lake = await lakeEntries(ports.lake, record, input.scope.partition);
  const trail = await ports.trail.collect();
  const built = buildEvidencePack({
    pack,
    record,
    scope: { accounts: [...input.scope.accounts], regions: [...input.scope.regions], partition },
    digests: trail.digests,
    logs: trail.logs,
    ...(input.audit === undefined ? {} : { audit: input.audit }),
    lake,
    estateKey: {
      key_arn: input.estate_key_arn,
      attestor_role_arn: attestorRoleArn({ account: input.subject.hub_account, partition }),
    },
  });
  if (!built.result.join.ok)
    throw new ProducerError(`the referee could not join the run to AWS-signed rows: ${built.result.join.problems[0]}`);
  const packBytes = built.files.get("pack.json");
  if (packBytes === undefined) throw new ProducerError("the evidence pack has no pack.json");

  // 2. The estate's own keys: the salt (made once, never replaced) and the key's public half.
  const estateSalt = await ensureEstateSalt(ports.saltStore, input.issued);
  const raw = rawEd25519(await ports.estateKey.publicKey());
  const keySha = estateKeySha256(raw);

  // 3. The leaves and the headline, held to each other before anything is signed.
  const score = built.result.score;
  const chains = chainsOf(pack, built.result);
  const salts = chains.map(() => {
    const s = ports.random(32);
    if (s.length !== 32 || s.every((b) => b === s[0])) throw new ProducerError("the random source is broken");
    return Uint8Array.from(s);
  });
  const leaves = chains.map((c, i) => chainLeaf(salts[i] as Uint8Array, c));
  const headline = headlineOfScore(score);

  const cycle = input.cycle ?? { first_run: record.window.from, runs_in_cycle: 1, previous: [] };
  const startValue: StartValue = { estate_key_sha256: keySha, run_id: record.run, start: input.start.at };
  const runIndex = cycle.previous.length + 1;
  const sum = score.summary;
  const reachableByClass: Record<string, number> = {};
  for (const [c, n] of Object.entries(sum.reachable_by_class)) {
    const k = statementKey(c);
    reachableByClass[k] = (reachableByClass[k] ?? 0) + n;
  }
  const footholdLines = (input.run_facts?.footholds ?? []).map(footholdLabel).filter((l) => l !== "");
  const tracks = (["scripted", "free"] as const).filter((t) => chains.some((c) => c.track === t));
  const validDays = input.valid_days ?? DEFAULT_VALID_DAYS;
  const accounts = input.scope.accounts.length;

  const catalogueNotTested = sum.not_tested.map((n) => statementText(n.reason === "" ? n.id : `${n.id}: ${n.reason}`));
  const attacker = built.result.record.attacker;
  const companion = ports.companionKey ? Buffer.from(await ports.companionKey.publicKey()) : undefined;
  const draft: Statement = {
    schema: "wd.proof/1",
    id: input.id,
    assurance: input.assurance,
    standard: "v1",
    cycle: {
      first_run: cycle.first_run,
      run_index: runIndex,
      runs_in_cycle: cycle.runs_in_cycle,
      start_commitments: [
        ...cycle.previous.map((p) => p.start_commitment),
        startCommitment(input.start.salt, startValue),
      ],
    },
    subject: {
      domain: input.subject.domain,
      domain_key_sha256: keySha,
      ...(companion ? { companion_key_sha256: estateKeySha256(companion) } : {}),
      account_hmac: subjectHmac("acct", estateSalt, input.subject.hub_account),
      org_hmac: subjectHmac("org", estateSalt, input.subject.org_id),
      licence_hmac: subjectHmac("lic", estateSalt, input.subject.licence_id),
      plan: input.subject.plan,
    },
    scope: {
      accounts_in_scope: accounts,
      accounts_in_org: input.scope.accounts_in_org,
      regions: [...input.scope.regions].sort(),
      clusters_in_scope: input.scope.clusters_in_scope,
      clusters_watched: input.scope.clusters_watched,
      partial_scope:
        accounts < input.scope.accounts_in_org || input.scope.clusters_in_scope < input.scope.clusters_watched,
    },
    release: {
      version: input.release.version,
      release_txt: record.release_sha256,
      release_sig: input.release.release_sig,
    },
    catalogue: {
      pack: statementKey(pack.pack),
      version: statementText(pack.version),
      sha256: sha256Hex(packBytes),
      tracks,
      ran: chains.length,
      not_tested: catalogueNotTested,
    },
    order: input.order,
    estate: input.estate,
    result: {
      ...headline,
      keepers_on_call: true,
      reachable_by_class: reachableByClass,
      not_tested: [...sum.not_tested.map((n) => statementText(n.id)), ...footholdLines.map(statementText)],
      live_false_positives: input.live_false_positives ?? 0,
      expected_misses: sum.expected_misses.length,
      fields_redacted: input.fields_redacted ?? 0,
      lake_pending_deletion: input.lake_pending_deletion ?? 0,
    },
    previous_runs_in_cycle: cycle.previous.map((p) => ({ id: p.id, statement_sha256: p.statement_sha256 })),
    validity: { issued: input.issued, expires: instantOf(issuedMs + validDays * DAY_MS) },
    disclosure: input.disclosure ?? { level: "public", fields_revealed: [] },
    anchors: {
      ...built.anchors,
      merkle_root: hexOf(merkleRoot(leaves)),
      merkle_size: leaves.length,
    },
    standard_check: "not met",
    // The model that drove the free track and how each free chain ended: the Standard requires it when that track ran.
    ...(attacker === null || attacker === undefined
      ? {}
      : { attacker: statementAttacker(attacker, catalogueNotTested) }),
  };
  bindGoalsToLeaves(draft.result, chains);
  if (draft.catalogue.ran !== draft.anchors.merkle_size) throw new ProducerError("the catalog's ran is not the leaves");

  // 4. The referee's judgement of the facts; with no facts a statement never records a pass.
  const statement: Statement =
    input.run_facts === undefined
      ? draft
      : {
          ...draft,
          standard_check: standardCheck({
            statement: draft,
            run: input.run_facts,
            ...(input.accepted_catalogues === undefined ? {} : { accepted_catalogues: input.accepted_catalogues }),
          }),
        };

  // 5. Check each configured signature before releasing the envelope.
  const sig = await signWithEstateKey(signingMessage(statement), ports.estateKey);
  if (sig.keySha256 !== keySha) throw new ProducerError("the environment key changed while the statement was signed");
  const envelope = {
    ...seal(statement, raw, () => sig.signature),
    ...(companion && ports.companionKey
      ? { companion: await signCompanion(signingMessage(statement), companion, ports.companionKey) }
      : {}),
  };

  // 6. Round trip: the envelope verifies as every verifier reads it, and every opening lands on the root.
  const sha = statementSha256(statement);
  const v = verifyWdproof(JSON.stringify(envelope), issuedMs);
  if (!v.ok) throw new ProducerError(`the produced statement does not verify: ${v.reason}`);
  if (v.statement_sha256 !== sha) throw new ProducerError("the produced statement verified under another hash");
  const chainOpenings: ChainOpening[] = chains.map((chain, index) => ({
    index,
    salt: hexOf(salts[index] as Uint8Array),
    chain,
    path: inclusionPath(leaves, index).map(hexOf),
  }));
  for (const o of chainOpenings) {
    const root = rootFromPath(
      o.index,
      leaves.length,
      chainLeaf(salts[o.index] as Uint8Array, o.chain),
      o.path.map((p) => Buffer.from(p, "hex")),
    );
    if (root === null || hexOf(root) !== statement.anchors.merkle_root)
      throw new ProducerError(`chain ${o.chain.id} does not open under the Merkle root`);
  }
  const start: StartOpening = { index: runIndex - 1, salt: hexOf(input.start.salt), value: startValue };
  const subject: SubjectOpening = {
    estate_salt: hexOf(estateSalt),
    hub_account: input.subject.hub_account,
    org_id: input.subject.org_id,
    licence_id: input.subject.licence_id,
  };
  const openings: Required<Disclosed> = { chains: chainOpenings, starts: [start], subject };
  // At a level that admits them, the openings go through the verifier itself, which recounts the opened leaves.
  const admitted: Disclosed | null =
    statement.disclosure.level === "sealed"
      ? openings
      : statement.disclosure.level === "shared"
        ? { chains: chainOpenings }
        : null;
  if (admitted !== null) {
    const full = verifyWdproof(JSON.stringify({ ...envelope, disclosed: admitted }), issuedMs);
    if (!full.ok) throw new ProducerError(`the produced statement's openings do not verify: ${full.reason}`);
  }
  if (ports.awsKeys !== undefined) {
    const deep = verifyEvidence(built.files, ports.awsKeys, statement);
    if (!deep.ok)
      throw new ProducerError(
        `the produced evidence pack fails deep verify: ${deep.checks
          .filter((c) => !c.ok)
          .map((c) => c.name)
          .join(", ")}`,
      );
  }
  return {
    envelope,
    statement_sha256: sha,
    openings,
    evidence: built.files,
    result: built.result,
    standard: judgeStandard({
      statement,
      ...(input.run_facts === undefined ? {} : { run: input.run_facts }),
      ...(input.accepted_catalogues === undefined ? {} : { accepted_catalogues: input.accepted_catalogues }),
    }),
  };
}
