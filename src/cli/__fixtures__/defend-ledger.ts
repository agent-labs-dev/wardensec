// Test support for `verify --defend` and `defend undo --print`: a Defend undo ledger over an in-memory bucket holding
// one act, the boundary form of a role quarantine (tag the hold, then DenyAllBoundary), signed by a test passkey and
// executed through the verifier's own write-ahead with the real IAM hand against the fake AWS.

import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { s3Client } from "../../awslite/s3.js";
import { iamClient } from "../../awslite/svc/iam.js";
import { Bucket } from "../../testing/__fixtures__/awslite-bucket.js";
import { actHash } from "../../verifier/challenge.js";
import { iamHand } from "../../verifier/hands/iam.js";
import { ACT12_MARK } from "../../verifier/judge/plan.js";
import type { Roster } from "../../verifier/judge/quorum.js";
import { type DefendEntry, Ledger, loadLedger } from "../../verifier/ledger.js";
import { executeAccepted, type Hands } from "../../verifier/reconcile.js";
import { revertNow } from "../../verifier/revert.js";
import { DefendStore } from "../../verifier/store.js";
import { type Caller, FakeAws } from "../../verifier/testing/fake-aws.js";
import { actBody, keeper, passkey, request, roster, signAct, type TestKey } from "../../verifier/testing/judge.js";

type Obj = { [k: string]: Json };

export const ACCOUNT = "444455556666";
export const ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/ci-deployer`;
export const DENY_BOUNDARY = `arn:aws:iam::${ACCOUNT}:policy/wardensec/Wardensec-Defend-DenyAllBoundary`;
export const DEV_BOUNDARY = `arn:aws:iam::${ACCOUNT}:policy/dev-boundary`;
export const ANCHOR = { head: "c".repeat(64), hash: "d".repeat(64), count: 7, seq: 6 };

export interface DefendLedgerWorld {
  readonly bucket: Bucket;
  readonly store: DefendStore;
  /** What a reader of this ledger opens its store with (selfcheck/defend-reads.ts readDefendLedger). */
  readonly storeOptions: ConstructorParameters<typeof DefendStore>[0];
  readonly act_hash: string;
  readonly act12: string;
  readonly key: TestKey;
  readonly roster: Roster;
  readonly role: ReturnType<FakeAws["addRole"]>;
  entries(): DefendEntry[];
  /** Reverts every live item of the act now, through the verifier's revert engine. */
  revert(): Promise<void>;
}

/** `anchor`: the authority position the verifier names in every entry (default ANCHOR, a made-up one); `key`: the
 *  keeper's passkey that signs the act (default a fresh k_alice), so a test can sign with a real ledger's key. */
export async function defendLedger(
  o: {
    drill?: boolean;
    execute?: boolean;
    anchor?: { head: string; hash: string; count: number; seq: number };
    key?: TestKey;
    /** The install's name the ledger lives under (default "prod"); the setup tree reads "wardensec". */
    instance?: string;
    /** The account the act's target and Defend's roles live in (default ACCOUNT). */
    account?: string;
    /** The install the act's body names (default the act vector's own), so a run's recompute of it can agree. */
    install?: { instance_id: string; hub_account_id: string };
  } = {},
): Promise<DefendLedgerWorld> {
  const account = o.account ?? ACCOUNT;
  const vector = actBody() as Obj;
  const body = (account === ACCOUNT ? vector : JSON.parse(canon(vector).split(ACCOUNT).join(account))) as Obj;
  const roleArn = `arn:aws:iam::${account}:role/ci-deployer`;
  const denyBoundary = DENY_BOUNDARY.split(ACCOUNT).join(account);
  const devBoundary = DEV_BOUNDARY.split(ACCOUNT).join(account);
  body.drill = o.drill === true;
  if (o.install !== undefined) {
    body.instance_id = o.install.instance_id;
    body.hub_account_id = o.install.hub_account_id;
  }
  const item = ((body.plan as Obj).items as Obj[])[0] as Obj;
  (item.binding as Obj).forward = [
    {
      account,
      i: 0,
      op: "tag_role",
      params: { Key: "wardensec-held", Value: ACT12_MARK },
      region: "global",
      resource_arn: roleArn,
    },
    {
      account,
      i: 1,
      op: "put_role_permissions_boundary",
      params: { PermissionsBoundary: denyBoundary },
      region: "global",
      resource_arn: roleArn,
    },
  ];
  (item.binding as Obj).inverse_rule = "restore_recorded_boundary";
  const c14n = canon(body);
  const act_hash = actHash(c14n);
  const key = o.key ?? passkey("k_alice");
  const req = JSON.parse(request(body, [signAct(key, c14n)])) as Obj;

  const fake = new FakeAws({ account, authorise: () => "allow", managedPolicyQuota: 10 });
  fake.addPolicy(denyBoundary, "{}");
  fake.addPolicy(devBoundary, "{}");
  const role = fake.addRole("ci-deployer", { boundary: devBoundary });
  const session: Obj = {
    role_arn: `arn:aws:iam::${account}:role/Wardensec-Defend-Act`,
    session_name: `wd-a-${act_hash.slice(0, 32)}`,
    source_identity: `wd-defend-${act_hash.slice(0, 32)}`,
    access_key_id: "ASIA" + "EXAMPLEEXAMPLE02",
    mode: "act",
    expires: "2026-10-09T12:15:00Z",
  };
  const actor: Caller = { name: "act", principal: session.role_arn as string };
  const api = iamClient({ region: fake.region, credentials: fake.credentialsFor(actor), transport: fake.transport });
  let t = Date.parse(String(body.created)) + 60_000;
  const hand = iamHand({
    reader: api,
    writer: () => api,
    now: () => t,
    sleep: (ms) => {
      t += ms;
      return Promise.resolve();
    },
  });
  let keys = 0;
  const hands: Hands = {
    ...hand,
    session: (_h, _c, mode) => {
      keys++;
      return Promise.resolve({ ...session, mode, access_key_id: `ASIA${String(keys).padStart(16, "0")}` });
    },
    trail: () => Promise.resolve("seen"),
  };
  const bucket = new Bucket("wd-state");
  const s3 = s3Client({
    region: "eu-west-1",
    credentials: () => ({ accessKeyId: "WDSTEXAMPLEEXAMPLE01", secretAccessKey: "s".repeat(40) }),
    transport: bucket.transport,
  });
  const storeOptions = { s3, bucket: "wd-state", instance: o.instance ?? "prod" };
  const store = new DefendStore(storeOptions);
  const open = async () => {
    const loaded = await loadLedger(store);
    if (!loaded.ok) throw new Error(loaded.reason);
    return new Ledger({
      store,
      loaded,
      echo: { putLogEvents: () => Promise.resolve({}) },
      verifier_build: "b".repeat(64),
      authority_anchor: o.anchor ?? ANCHOR,
      now: () => t,
    });
  };
  const ledger = await open();
  const acc = await ledger.append({
    kind: "accepted",
    drill: o.drill === true,
    matches_suggestion: false,
    act_hash,
    request: req,
    ...(o.drill === true ? {} : { expires_at: "2026-10-09T13:00:00Z" }),
    t: { judge_ms: 40, hands_ms: 0, read_back_ms: null },
  });
  if (!acc.ok) throw new Error("accept");
  if (o.execute !== false && o.drill !== true) {
    await executeAccepted({ ledger, hands, now: () => t, mayStartEffect: () => true }, acc.entry);
  }
  const entries = (): DefendEntry[] =>
    bucket.objects
      .filter((x) => x.key.includes("/defend/ledger/"))
      .sort((a, b) => (a.key < b.key ? -1 : 1))
      .map((x) => JSON.parse(x.body.toString("utf8")) as DefendEntry);
  return {
    bucket,
    store,
    storeOptions,
    act_hash,
    act12: act_hash.slice(0, 12),
    key,
    roster: roster([keeper(key.keeper, [key])]),
    role,
    entries,
    async revert() {
      t += 60_000;
      await revertNow(
        {
          ledger: await open(),
          hands,
          now: () => t,
          mayStartEffect: () => true,
          renewalPending: () => Promise.resolve(false),
          foreignWrites: () => Promise.resolve("none"),
        },
        entries(),
        act_hash,
      );
    },
  };
}
