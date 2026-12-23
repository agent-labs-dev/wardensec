import { describe, expect, it, vi } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { iamClient } from "../../awslite/svc/iam.js";
import { DEFEND_ACTIONS } from "../actions/table.js";
import { ACT12_MARK, principalBlast } from "../judge/plan.js";
import { type Caller, FakeAws } from "../testing/fake-aws.js";
import { type Binding, observeCaller, sessionGate, stepCaller } from "../testing/session-gate.js";
import { iamHand } from "./iam.js";

// ("Quarantine"): the key is held by a tag on its user first, its status is recorded under the hold, then it is set
// Inactive; the inverse turns it back on only if it is still Inactive and Warden set it so. And the plan's
// principal blast: EKS access entries and aws-auth mappings (Kubernetes access a deny does not stop), sessions chained
// from the principal, and a box shorter than the role's session.

type Obj = { [k: string]: Json };
const ACCOUNT = "444455556666";
const KEY = "AKIAIOSFODNN7EXAMPLE";
const ACT = "0123456789ab".padEnd(64, "c");
const ACT12 = ACT.slice(0, 12);
const USER_ARN = `arn:aws:iam::${ACCOUNT}:user/ci-deployer`;
const SESSION: Obj = {
  role_arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`,
  session_name: `wd-a-${ACT.slice(0, 32)}`,
  source_identity: `wd-defend-${ACT.slice(0, 32)}`,
  access_key_id: "ASIAEXAMPLEEXAMPLE02",
  mode: "act",
  expires: "2026-10-19T12:15:00Z",
};

const KEY_ITEM: Binding = {
  act_hash: ACT,
  action: "aws.iam.access_key.deactivate",
  target: { cloud: "aws", account: ACCOUNT, region: "global", type: "iam.access_key", key_id: KEY, arn: USER_ARN },
  actRole: SESSION.role_arn as string,
};

// Every hand call runs under the session policy the verifier would assume it with (testing/session-gate.ts).
function world(status: "Active" | "Inactive" = "Active") {
  const gate = sessionGate();
  const fake = new FakeAws({ account: ACCOUNT, authorise: gate.authorise });
  const client = (c: Caller) =>
    iamClient({ region: fake.region, credentials: fake.credentialsFor(c), transport: fake.transport });
  const user = fake.addUser("ci-deployer", { keys: { [KEY]: status } });
  const hand = iamHand({
    reader: client(observeCaller(KEY_ITEM)),
    writer: (c) => client(stepCaller(KEY_ITEM, c)),
    now: () => 0,
    sleep: () => Promise.resolve(),
  });
  return { fake, user, hand, refused: gate.refused };
}

const call = (op: string, params: Obj, step: number, extra: Obj = {}): Obj => ({
  item: 0,
  step,
  op,
  account: ACCOUNT,
  region: "global",
  resource_arn: USER_ARN,
  params,
  session: SESSION,
  ...extra,
});
const TAG = call("tag_user", { Key: "wardensec-key-held", Value: ACT12_MARK }, 0);
const OFF = call("deactivate_access_key", { AccessKeyId: KEY, Status: "Inactive" }, 1);

describe("key deactivation", () => {
  it("holds the user, records the key's status under the hold, sets it Inactive, reads back, and turns it back on", async () => {
    const { user, hand } = world();
    expect(await hand.call(ACT, TAG)).toMatchObject({ outcome: "ok" });
    expect(user.tags.get("wardensec-key-held")).toBe(ACT12);
    const prior = await hand.prior(ACT, OFF as never);
    expect(prior).toEqual({ Status: "Active" });
    const off = { ...OFF, recorded_prior: prior as Json };
    expect(await hand.observe(ACT, off)).toBe("none");
    expect(await hand.call(ACT, off)).toMatchObject({ outcome: "ok" });
    expect(user.keys.get(KEY)).toBe("Inactive");
    expect(await hand.call(ACT, off)).toMatchObject({ outcome: "already" });
    expect(await hand.readBack(ACT, [TAG, off])).toBe(true);
    const on = hand.inverse(ACT, off);
    expect(on).toMatchObject({
      op: "reactivate_access_key",
      step: 1,
      params: { AccessKeyId: KEY },
      recorded_prior: { Status: "Active" },
    });
    expect(await hand.call(ACT, { ...on, session: SESSION } as Obj)).toMatchObject({ outcome: "ok" });
    expect(user.keys.get(KEY)).toBe("Active");
    const untag = hand.inverse(ACT, TAG);
    expect(await hand.call(ACT, { ...untag, session: SESSION } as Obj)).toMatchObject({ outcome: "ok" });
    expect(user.tags.has("wardensec-key-held")).toBe(false);
  });

  it.each(["propagates", "absent", "foreign", "persistent", "other error"])(
    "bounds the hold propagation retry when the hold is %s",
    async (scenario) => {
      const { hand, user } = world();
      await hand.call(ACT, TAG);
      const refused = { kind: "denied", code: "AccessDenied" };
      const update = vi.fn().mockRejectedValue(refused);
      if (scenario === "other error") update.mockRejectedValue({ kind: "client", code: "ValidationError" });
      if (scenario === "propagates") update.mockRejectedValueOnce(refused).mockResolvedValue(undefined);
      const held = user.tags.get("wardensec-key-held");
      const getUser = vi.fn().mockResolvedValue({
        tags:
          scenario === "absent" ? [] : [{ key: "wardensec-key-held", value: scenario === "foreign" ? "other" : held }],
      });
      const sleep = vi.fn().mockResolvedValue(undefined);
      const api = {
        getUser,
        updateAccessKey: update,
        listAccessKeys: async () => ({ items: [{ accessKeyId: KEY, status: "Active" }], next: null }),
      } as unknown as ReturnType<typeof iamClient>;
      const retry = iamHand({ reader: api, writer: () => api, now: () => 0, sleep });
      const outcome =
        scenario === "propagates" ? "ok" : scenario === "other error" ? "ValidationError" : "AccessDenied";
      expect(await retry.call(ACT, OFF)).toEqual({ outcome });
      expect(update).toHaveBeenCalledTimes(scenario === "propagates" ? 2 : scenario === "persistent" ? 7 : 1);
      for (const args of update.mock.calls) expect(args).toEqual(["ci-deployer", KEY, "Inactive"]);
      expect(sleep.mock.calls.length).toBeLessThanOrEqual(6);
      if (scenario === "other error") expect(sleep).not.toHaveBeenCalled();
    },
  );

  it("never turns on a key it did not turn off", async () => {
    const { user, hand } = world("Inactive");
    await hand.call(ACT, TAG);
    const prior = await hand.prior(ACT, OFF as never);
    expect(prior).toEqual({ Status: "Inactive" });
    const off = { ...OFF, recorded_prior: prior as Json };
    expect(await hand.call(ACT, off)).toMatchObject({ outcome: "already" });
    const on = { ...hand.inverse(ACT, off), session: SESSION } as Obj;
    expect(await hand.call(ACT, on)).toMatchObject({ outcome: "already" });
    expect(user.keys.get(KEY)).toBe("Inactive");
  });

  it("leaves a key someone turned back on alone, and refuses to reactivate with no recorded prior", async () => {
    const { user, hand } = world();
    await hand.call(ACT, TAG);
    const off = { ...OFF, recorded_prior: { Status: "Active" } };
    await hand.call(ACT, off);
    user.keys.set(KEY, "Active");
    const on = { ...hand.inverse(ACT, off), session: SESSION } as Obj;
    expect(await hand.call(ACT, on)).toMatchObject({ outcome: "already" });
    user.keys.set(KEY, "Inactive");
    const bare = call("reactivate_access_key", { AccessKeyId: KEY }, 1);
    expect(await hand.call(ACT, bare)).toMatchObject({ outcome: "NoRecordedPrior" });
    expect(user.keys.get(KEY)).toBe("Inactive");
  });

  it("answers a key that is not the user's, and a status other than Inactive, without a write", async () => {
    const { fake, hand } = world();
    const other = call("deactivate_access_key", { AccessKeyId: "AKIAI44QH8DHBEXAMPLE", Status: "Inactive" }, 1);
    expect(await hand.call(ACT, other)).toMatchObject({ outcome: "NoSuchEntity" });
    const on = call("reactivate_access_key", { AccessKeyId: "AKIAI44QH8DHBEXAMPLE" }, 1, {
      recorded_prior: { Status: "Active" },
    });
    expect(await hand.call(ACT, on)).toMatchObject({ outcome: "already" });
    expect(
      await hand.call(ACT, call("deactivate_access_key", { AccessKeyId: KEY, Status: "Active" }, 1)),
    ).toMatchObject({ outcome: "BadParams" });
    expect(fake.calls.filter((c) => c.operation === "UpdateAccessKey")).toEqual([]);
  });
});

describe("the principal blast", () => {
  const ROLE = DEFEND_ACTIONS.find((a) => a.id === "aws.iam.role.quarantine");
  const KEYS = DEFEND_ACTIONS.find((a) => a.id === "aws.iam.access_key.deactivate");
  const none = {
    access_entries: [],
    aws_auth_clusters: [],
    derived_roles: [],
    derived_sessions: 0,
    max_session_s: 3600,
  };

  it("adds nothing for a principal with no Kubernetes access, no chained sessions and a box as long as its sessions", () => {
    expect(principalBlast("aws.iam.role.quarantine", none, 3600)).toEqual({
      blast: { access_entries: 0, aws_auth_mappings: 0, derived_sessions: 0 },
      caveats: [],
      partial: false,
      not_contained: [],
      offers: { suspend_access_entries: [], quarantine_roles: [] },
    });
  });

  it("lists access entries and offers their suspension; an aws-auth mapping is partial and named", () => {
    const facts = {
      ...none,
      access_entries: [
        "arn:aws:eks:eu-west-1:444455556666:access-entry/prod/role/444455556666/ci-deployer/b2",
        "arn:aws:eks:eu-west-1:444455556666:access-entry/dev/role/444455556666/ci-deployer/a1",
      ],
      aws_auth_clusters: [
        "arn:aws:eks:eu-west-1:444455556666:cluster/legacy",
        "arn:aws:eks:eu-west-1:444455556666:cluster/legacy",
      ],
    };
    const r = principalBlast("aws.iam.role.quarantine", facts, 3600);
    expect(r.blast).toMatchObject({ access_entries: 2, aws_auth_mappings: 1 });
    expect(r.caveats).toEqual(["kubernetes_access_persists"]);
    expect(r.partial).toBe(true);
    expect(r.not_contained).toEqual(["arn:aws:eks:eu-west-1:444455556666:cluster/legacy"]);
    expect(r.offers.suspend_access_entries).toEqual([...facts.access_entries].sort());
    const entriesOnly = principalBlast("aws.iam.role.quarantine", { ...facts, aws_auth_clusters: [] }, 3600);
    expect([entriesOnly.partial, entriesOnly.caveats]).toEqual([false, ["kubernetes_access_persists"]]);
  });

  it("lists sessions chained in the last 36 hours and offers each role's quarantine apart", () => {
    const r = principalBlast(
      "aws.iam.user.quarantine",
      {
        ...none,
        derived_sessions: 5,
        derived_roles: [
          "arn:aws:iam::444455556666:role/b",
          "arn:aws:iam::444455556666:role/a",
          "arn:aws:iam::444455556666:role/b",
        ],
        max_session_s: null,
      },
      3600,
    );
    expect(r.blast.derived_sessions).toBe(5);
    expect(r.caveats).toEqual(["derived_sessions_persist"]);
    expect(r.offers.quarantine_roles).toEqual(["arn:aws:iam::444455556666:role/a", "arn:aws:iam::444455556666:role/b"]);
  });

  it("says a stolen session outlives a box shorter than the role's maximum session", () => {
    expect(principalBlast("aws.iam.role.quarantine", { ...none, max_session_s: 43_200 }, 3600).caveats).toEqual([
      "sessions_outlive_box",
    ]);
    expect(principalBlast("aws.iam.role.quarantine", { ...none, max_session_s: 3600 }, 3600).caveats).toEqual([]);
  });

  it("for a key: sessions minted from it persist, and the key's Kubernetes access ends with the key", () => {
    const r = principalBlast(
      "aws.iam.access_key.deactivate",
      {
        ...none,
        access_entries: ["arn:aws:eks:eu-west-1:444455556666:access-entry/prod/user/444455556666/ci-deployer/c3"],
      },
      3600,
    );
    expect(r.caveats).toEqual(["derived_sessions_persist"]);
    expect(r.partial).toBe(false);
  });

  it("only ever names caveats its action's row allows", () => {
    const all = {
      access_entries: ["arn:aws:eks:eu-west-1:444455556666:access-entry/prod/role/444455556666/x/1"],
      aws_auth_clusters: ["arn:aws:eks:eu-west-1:444455556666:cluster/legacy"],
      derived_roles: ["arn:aws:iam::444455556666:role/a"],
      derived_sessions: 1,
      max_session_s: 43_200,
    };
    for (const a of [ROLE, KEYS]) {
      if (a === undefined) throw new Error("row");
      for (const c of principalBlast(a.id as never, all, 3600).caveats) expect(a.caveats).toContain(c);
    }
    expect(() => principalBlast("aws.s3.bucket.block_public" as never, all, 3600)).toThrow(RangeError);
  });
});
