import { describe, expect, it } from "vitest";
import { say, sentenceText } from "../console/model/cases.js";
import { type Actor, actorIdOf } from "../intel/actor.js";
import { renderSentence } from "../intel/sentences.js";
import { buildEvidenceStore } from "../intel/store.js";
import { ACCOUNT, event, RUN_ID } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import type { KeyedHash } from "../model/primitives.js";
import { HandleTable } from "../normalise/handles.js";
import { actorNames, callParts, lineChips, principalName, reachGaps, refParts, sentenceOf } from "./case-names.js";

// One name per principal wherever a case is drawn: AWS's own short form, the kind in words beside it, the account
// never inside it; a cited call by what it did; every open gap listed.

describe("principalName", () => {
  it("names a role session as role/session, without the account or the ARN", () => {
    expect(principalName("arn:aws:sts::123456789012:assumed-role/ops-admin/alice")).toEqual({
      kind: "session",
      name: "ops-admin/alice",
    });
    // An Identity Center session keeps the person's session name whole.
    expect(principalName("arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin_0a1b/ann@example.org").name).toBe(
      "AWSReservedSSO_Admin_0a1b/ann@example.org",
    );
  });

  it("names a user, a role and a federated user by their own name without the path", () => {
    expect(principalName("arn:aws:iam::123456789012:user/eng/bob")).toEqual({ kind: "user", name: "bob" });
    expect(principalName("arn:aws:iam::123456789012:role/service/deployer")).toEqual({
      kind: "role",
      name: "deployer",
    });
    expect(principalName("arn:aws:sts::123456789012:federated-user/carol")).toEqual({
      kind: "federated",
      name: "carol",
    });
    expect(principalName("arn:aws:iam::123456789012:root")).toEqual({ kind: "root", name: "root" });
  });

  it("shows anything that is not an identity ARN as it is, and marks a cut display", () => {
    expect(principalName("bob")).toEqual({ kind: "other", name: "bob" });
    expect(principalName("arn:aws:s3:::bucket")).toEqual({ kind: "other", name: "arn:aws:s3:::bucket" });
    expect(principalName("arn:aws:iam::123456789012:group/admins")).toEqual({
      kind: "other",
      name: "arn:aws:iam::123456789012:group/admins",
    });
    expect(principalName("arn:aws:sts::123456789012:assumed-role/ops", false).kind).toBe("other");
    expect(principalName("arn:aws:sts::123456789012:assumed-role/ops-admin/ali", true).name).toBe("ops-admin/ali...");
    expect(principalName("arn:aws:sts::123456789012:assumed-role/ops-admin/ali", false).name).toBe("ops-admin/ali");
  });
});

describe("refParts and sentenceOf", () => {
  const names = new HandleTable({ rng: () => 0.25 });
  const who = names.principal("arn:aws:sts::123456789012:assumed-role/ops-admin/alice");
  const user = names.principal("arn:aws:iam::123456789012:user/bob");
  const root = names.principal("arn:aws:iam::123456789012:root");
  const bare = names.principal("dave");
  const bucket = names.resource("arn:aws:s3:::logs-bucket");

  it("puts the principal's kind in words beside its fenced name", () => {
    expect(refParts(names, who)).toEqual(["role session ", { estate: "ops-admin/alice" }]);
    expect(refParts(names, user)).toEqual(["IAM user ", { estate: "bob" }]);
    expect(refParts(names, root)).toEqual(["the account's root user"]);
    expect(refParts(names, bare)).toEqual([{ estate: "dave" }]);
    expect(refParts(names, bucket)).toEqual([{ estate: "arn:aws:s3:::logs-bucket" }]);
    expect(refParts(names, "user-424242")).toEqual([{ estate: "user-424242" }]);
  });

  it("never prints a call's record id: a call the store does not hold is a recorded call", () => {
    expect(refParts(names, "t/00000000-0000-4000-8000-000000000001")).toEqual(["a recorded call"]);
  });

  it("opens a sentence that starts with a name with a capital, and joins the words around it", () => {
    const s = sentenceOf([{ ref: who }, { text: " (123456789012) made a call." }], names);
    expect(sentenceText(s)).toBe("Role session ‹ops-admin/alice› (123456789012) made a call.");
    expect(s).toEqual(["Role session ", { estate: "ops-admin/alice" }, " (123456789012) made a call."]);
    expect(sentenceText(sentenceOf([{ text: "By " }, { ref: user }], names))).toBe("By IAM user ‹bob›");
  });
});

describe("reachGaps", () => {
  const missing = [say`Resource policies were not evaluated.`];

  it("lists each reason the reach is not complete, and the unread files", () => {
    const gaps = reachGaps({ blast_radius: { complete: false, missing }, object_reads_checked: false }).map(
      sentenceText,
    );
    expect(gaps).toEqual([
      "What they can reach was not fully checked: Resource policies were not evaluated.",
      "Warden did not check whether these actors read S3 objects.",
    ]);
  });

  it("says the reach is not fully checked even when no reason was recorded", () => {
    expect(
      reachGaps({ blast_radius: { complete: false, missing: [] }, object_reads_checked: true }).map(sentenceText),
    ).toEqual(["What they can reach was not fully checked."]);
  });

  it("lists nothing when the reach and the reads were both checked", () => {
    expect(reachGaps({ blast_radius: { complete: true, missing }, object_reads_checked: true })).toEqual([]);
  });
});

describe("lineChips", () => {
  const actors = [
    { actor_id: "a/p", kind: "principal", value: { estate: "ops-admin/alice" } },
    { actor_id: "a/s", kind: "session", value: { estate: "ops-admin/alice, from 03:12:00 UTC" } },
    { actor_id: "a/k", kind: "access_key", value: { estate: "cred-1" } },
  ];
  const shown = new Map([
    ["a/p", "ops-admin/alice"],
    ["a/s", "ops-admin/alice"],
    ["a/k", "cred-1"],
  ]);

  it("shows one chip for a principal and its session on the same line", () => {
    expect(lineChips(actors, ["a/s", "a/p", "a/k"], shown)).toEqual(["a/p", "a/k"]);
  });

  it("keeps the session's chip on a line its principal is not on, and drops an actor the page does not know", () => {
    expect(lineChips(actors, ["a/s", "a/gone"], shown)).toEqual(["a/s"]);
  });
});

const h = (c: string): KeyedHash => c.repeat(32) as KeyedHash;
const names = new HandleTable({ rng: () => 0.4 });
const ALICE = names.principal(`arn:aws:sts::${ACCOUNT}:assumed-role/ops-admin/alice`);
const BOB = names.principal(`arn:aws:iam::${ACCOUNT}:user/bob`);
const VM = names.resource(`arn:aws:ec2:us-east-1:${ACCOUNT}:instance/i-0abc`);
// Longer than a display holds: the side table cuts it and says so.
const KEY = names.resource(`arn:aws:kms:us-east-1:${ACCOUNT}:key/1ff16b61-d044-4741-9265-5f0e4c3b2a19-long-tail-xx`);

function call(n: number, at: string, name: string, who: string, key: KeyedHash, on: string): EventRecord {
  const base = event();
  return {
    ...base,
    tid: `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`,
    time: at,
    event_name: name,
    resources: [{ type: "AWS::EC2::Instance", arn_h: h("e"), handle: on }],
    principal: { ...base.principal, handle: who, access_key_h: key },
  } as EventRecord;
}
const RUN = {
  ...call(1, "2026-09-08T03:46:17Z", "RunInstances", ALICE, h("5"), VM),
  lineage: { workload: "instance", passed_h: h("b"), workloads_h: [h("c")] },
} as EventRecord;
// One call that made two instances: neither is named by the call's first resource.
const RUN2 = {
  ...call(7, "2026-09-08T03:47:02Z", "RunInstances", ALICE, h("5"), VM),
  lineage: { workload: "instance", passed_h: h("b"), workloads_h: [h("d"), h("f")] },
} as EventRecord;
const S1 = call(2, "2026-09-08T03:12:00Z", "ListBuckets", ALICE, h("5"), VM);
const S2 = call(3, "2026-09-08T05:40:09Z", "ListBuckets", ALICE, h("6"), VM);
const BY_BOB = call(4, "2026-09-08T03:00:00Z", "ListUsers", BOB, h("7"), VM);
const CUT = call(5, "2026-09-08T03:50:00Z", "Decrypt", ALICE, h("5"), KEY);
// Not a name the store would hold; a record reaches callParts only through it, but the guard does not lean on that.
const ODD = call(6, "2026-09-08T03:51:00Z", "List Users<b>", ALICE, h("5"), VM);
const STORE = buildEvidenceStore({
  run_id: RUN_ID,
  profile: "full",
  aws_now: "2026-09-08T06:00:00Z",
  horizon: "2026-09-08T00:00:00Z",
  evidence: [],
  events: [RUN, RUN2, S1, S2, BY_BOB, CUT],
  findings: [],
  history: { baseline: [], resolved: [] },
  aggregates: null,
  coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
});

function actor(kind: Actor["kind"], id: KeyedHash, value: string, at: string, evidence: string[]): Actor {
  return {
    actor_id: actorIdOf(kind, id),
    kind,
    value,
    first_seen: at,
    last_seen: at,
    entry: "lineage",
    role_in_case: "member",
    evidence,
  } as Actor;
}

describe("callParts", () => {
  it("names the workload a principal created by the call that created it, after the words", () => {
    const parts = renderSentence("claim.workload_child", { creator: ALICE, account: ACCOUNT, workload: RUN.tid });
    expect(sentenceText(sentenceOf(parts, names, STORE))).toBe(
      `Role session ‹ops-admin/alice› (${ACCOUNT}) created a workload and handed it an existing role: RunInstances on ‹instance/i-0abc› at 03:46:17 UTC.`,
    );
  });

  it("keeps the mark on a target whose name was cut short", () => {
    expect(names.expand(KEY)?.display.truncated).toBe(true);
    const on = callParts(names, CUT)[1] as { estate: string };
    expect(on.estate.startsWith("key/1ff16b61-")).toBe(true);
    expect(on.estate.endsWith("...")).toBe(true);
    // The fence shows any character outside ASCII as its code point, so the mark is ASCII.
    expect(sentenceText([on])).not.toContain("U+");
  });

  it("says a call whose name is not an AWS event name is a call, without the name", () => {
    expect(callParts(names, ODD)[0]).toBe("a call on ");
  });
});

describe("actorNames", () => {
  const principal = actor("principal", h("1"), ALICE, S1.time, [S1.tid]);
  const first = actor("session", h("5"), "cred-1", S1.time, [S1.tid, RUN.tid]);
  const second = actor("session", h("6"), "cred-2", S2.time, [S2.tid]);

  it("names a lone session by the principal that called with it", () => {
    const shown = actorNames(names, [principal, first], STORE);
    expect(shown.get(principal.actor_id)?.value).toEqual({ estate: "ops-admin/alice" });
    expect(shown.get(first.actor_id)).toEqual({ value: { estate: "ops-admin/alice" }, base: "ops-admin/alice" });
  });

  it("tells two sessions of one principal apart by when each was first seen", () => {
    const shown = actorNames(names, [principal, first, second], STORE);
    expect(shown.get(principal.actor_id)?.value.estate).toBe("ops-admin/alice");
    expect(shown.get(first.actor_id)?.value.estate).toBe("ops-admin/alice, from 03:12:00 UTC");
    expect(shown.get(second.actor_id)?.value.estate).toBe("ops-admin/alice, from 05:40:09 UTC");
    expect(shown.get(second.actor_id)?.base).toBe("ops-admin/alice");
  });

  it("numbers sessions of one principal first seen in the same second", () => {
    const twin = { ...second, first_seen: first.first_seen };
    const shown = actorNames(names, [first, twin], STORE);
    expect([shown.get(first.actor_id)?.value.estate, shown.get(twin.actor_id)?.value.estate]).toEqual([
      "ops-admin/alice, from 03:12:00 UTC (1)",
      "ops-admin/alice, from 03:12:00 UTC (2)",
    ]);
  });

  it("names a workload by what its creating call made, never by a case-local placeholder", () => {
    const vm = actor("workload", h("c"), "work-1", RUN.time, [RUN.tid]);
    expect(actorNames(names, [vm], STORE).get(vm.actor_id)?.value.estate).toBe("instance/i-0abc");
    const a = actor("workload", h("d"), "work-2", RUN2.time, [RUN2.tid]);
    const b = actor("workload", h("f"), "work-3", "2026-09-08T03:47:09Z", [RUN2.tid]);
    const shown = actorNames(names, [a, b], STORE);
    expect([shown.get(a.actor_id)?.value.estate, shown.get(b.actor_id)?.value.estate]).toEqual([
      "RunInstances at 03:47:02 UTC, from 03:47:02 UTC",
      "RunInstances at 03:47:02 UTC, from 03:47:09 UTC",
    ]);
    const stray = actor("workload", h("0"), "work-4", RUN.time, [RUN.tid]);
    expect(actorNames(names, [stray], STORE).get(stray.actor_id)?.value.estate).not.toBe("instance/i-0abc");
  });

  it("names a session only by a call made with its own key, not by another principal's call in its evidence", () => {
    const mixed = actor("session", h("5"), "cred-1", S1.time, [BY_BOB.tid, S1.tid]);
    expect(actorNames(names, [mixed], STORE).get(mixed.actor_id)?.value.estate).toBe("ops-admin/alice");
    const none = actor("access_key", h("9"), "cred-9", S1.time, [BY_BOB.tid]);
    expect(actorNames(names, [none], STORE).get(none.actor_id)?.value.estate).not.toBe("bob");
  });
});
