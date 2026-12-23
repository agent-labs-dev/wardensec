import { createHash } from "node:crypto";
import type { FoldInput } from "./kernel/fold.js";
import { companionCommitment, ownerCommitment, readCompanion, setupCommitment } from "./kernel/genesis.js";
import { parseEnvelope } from "./kernel/record.js";
import { type Json, parseStrict } from "./kernel/strictjson.js";

// what a degraded fold's log line names about the three genesis commitments, so a mismatch is diagnosable from
// the line alone. Each is the first 12 hex of the sha256 of a commitment, never the commitment: the hub role's tag
// (live), position 0's own (genesis) and the one its snapshot seals (snapshot, already a sha256). Null when unread.

export interface CommitmentPrints {
  readonly live: string | null;
  readonly genesis: string | null;
  readonly snapshot: string | null;
}

const PRINT = 12;
const sha256 = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");
const isObject = (v: Json | undefined): v is Record<string, Json> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** The three prints from what a fold read; never throws. */
export function commitmentPrints(input: Pick<FoldInput, "hub" | "commitments"> | null): CommitmentPrints {
  const tag = input?.commitments.genesis;
  const live = typeof tag === "string" && tag !== "unread" ? sha256(tag).slice(0, PRINT) : null;
  let genesis: string | null = null;
  let snapshot: string | null = null;
  const zero = input?.hub?.find((v) => v.bytes !== null && !v.delete_marker && /^r\/0{12}\.json$/.test(v.key));
  const read = zero?.bytes == null ? null : parseEnvelope(zero.bytes, { source: "hub", key: zero.key });
  if (read?.ok === true) {
    const parsed = parseStrict(read.record.body_c14n);
    const body = parsed.ok ? parsed.value : null;
    const setup = isObject(body) && isObject(body.setup) ? body.setup : null;
    const base =
      setup === null
        ? null
        : setup.owner_fp === undefined
          ? setupCommitment(setup.code)
          : ownerCommitment(setup.code, setup.owner_fp);
    const signing = isObject(body) && isObject(body.signing) ? body.signing : null;
    const policy = signing && Object.hasOwn(signing, "ml_dsa_87_v1") ? readCompanion(signing.ml_dsa_87_v1) : undefined;
    const own = policy === undefined ? base : base && policy ? companionCommitment(base, policy) : null;
    genesis = own === null ? null : sha256(own).slice(0, PRINT);
    const params = isObject(body) && isObject(body.install) ? body.install.params : null;
    const seal = Array.isArray(params)
      ? params.find((p) => isObject(p) && p.stack === "hub" && p.name === "GenesisCommitment")
      : undefined;
    const hash = isObject(seal) ? seal.value_sha256 : null;
    snapshot = typeof hash === "string" && /^[0-9a-f]{64}$/.test(hash) ? hash.slice(0, PRINT) : null;
  }
  return Object.freeze({ live, genesis, snapshot });
}

/** The words a refusal or a log line carries for a degraded fold: its closed cause and the three prints. */
export function degradedWords(cause: string, p: CommitmentPrints): string {
  return `${cause}; commitment sha256 live ${p.live ?? "unread"}, genesis ${p.genesis ?? "unread"}, snapshot ${p.snapshot ?? "none"}`;
}
