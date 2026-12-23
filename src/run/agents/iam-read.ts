import { GetAccessKeyLastUsedCommand, GetRoleCommand, GetUserCommand } from "@aws-sdk/client-iam";
import type { FollowupRequest } from "../../agent/followup.js";
import { pageDigest } from "../../collectors/aws/json.js";
import type { EvidenceRecord } from "../../model/evidence.js";
import { GLOBAL_REGION } from "../../model/index.js";
import type { AccountId, IsoDateTime, RunId } from "../../model/primitives.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import type { HandleTable, KeyedHasher } from "../../normalise/handles.js";
import type { StepContext } from "../lifecycle.js";
import { scanReadPass } from "../scan-read.js";

// (wiring audit 2 D4): the agents' targeted IAM entity read.

const ARN = /^arn:aws(?:-[a-z]+)*:iam::([0-9]{12}):(role|user)\/(?:[A-Za-z0-9_+=.@-]+\/)*([A-Za-z0-9_+=.@-]{1,64})$/;

export interface IamReadInput {
  readonly ctx: StepContext;
  readonly keyed: KeyedHasher;
  readonly handles: HandleTable;
  /** The accounts whose store events carry this access key (by the run's keyed hash); the hub when none does. */
  readonly accountsOfKey: (keyId: string) => readonly string[];
  readonly hub: string;
}

function clientFor(i: IamReadInput, account: string) {
  const scope = i.ctx.broker.scope(account as AccountId, GLOBAL_REGION);
  if (scope === null) throw new Error("FOLLOWUP_NO_SESSION");
  return i.ctx.clients.client("iam", scope);
}

function normalise(
  i: IamReadInput,
  kind: "iam.role" | "iam.user",
  account: string,
  api: string,
  raw: Record<string, unknown>,
): EvidenceRecord {
  const body = JSON.parse(JSON.stringify(raw)) as Record<string, unknown>;
  const nctx: NormaliseContext = {
    run_id: i.ctx.run.run_id as RunId,
    account: account as AccountId,
    region: "global",
    observed_at: new Date(i.ctx.run.clock.now()).toISOString() as IsoDateTime,
    source: { api, page: 1, response_sha256: pageDigest(body as never), request: {} },
    keyed: i.keyed,
    handles: i.handles,
    clusters: [],
  };
  const r = normaliseEvidence(kind, body, nctx);
  if (!r.ok) throw new Error("FOLLOWUP_NOT_NORMALISED");
  return r.record;
}

/** The iamEntity port: one principal's record by its ARN, or by one of its access keys. */
export function iamEntityReader(i: IamReadInput) {
  return async (req: Extract<FollowupRequest, { api: "iam_entity" }>): Promise<{ evidence: EvidenceRecord[] }> => {
    const signal = { abortSignal: i.ctx.signal };
    const arn = req.arn;
    if (arn === undefined && req.key_id !== undefined) {
      const accounts = i.accountsOfKey(req.key_id);
      const account = accounts[0] ?? i.hub;
      const used = await scanReadPass("agents_reads", () =>
        clientFor(i, account).send(new GetAccessKeyLastUsedCommand({ AccessKeyId: req.key_id }), signal),
      );
      if (used.UserName === undefined) throw new Error("FOLLOWUP_NO_SUBJECT");
      const out = await scanReadPass("agents_reads", () =>
        clientFor(i, account).send(new GetUserCommand({ UserName: used.UserName }), signal),
      );
      if (out.User === undefined) throw new Error("FOLLOWUP_NO_SUBJECT");
      return {
        evidence: [normalise(i, "iam.user", account, "iam:GetUser", out.User as unknown as Record<string, unknown>)],
      };
    }
    const m = arn === undefined ? null : ARN.exec(arn);
    if (m === null) throw new Error("FOLLOWUP_NO_SUBJECT");
    const [, account, type, name] = m as unknown as [string, string, string, string];
    if (type === "role") {
      const out = await scanReadPass("agents_reads", () =>
        clientFor(i, account).send(new GetRoleCommand({ RoleName: name }), signal),
      );
      if (out.Role === undefined) throw new Error("FOLLOWUP_NO_SUBJECT");
      return {
        evidence: [normalise(i, "iam.role", account, "iam:GetRole", out.Role as unknown as Record<string, unknown>)],
      };
    }
    const out = await scanReadPass("agents_reads", () =>
      clientFor(i, account).send(new GetUserCommand({ UserName: name }), signal),
    );
    if (out.User === undefined) throw new Error("FOLLOWUP_NO_SUBJECT");
    return {
      evidence: [normalise(i, "iam.user", account, "iam:GetUser", out.User as unknown as Record<string, unknown>)],
    };
  };
}
