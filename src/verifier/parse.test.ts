import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { canon, parseCanonical } from "../authority/kernel/canon.js";
import { SEAL_WORDS } from "../authority/kernel/seal.js";
import type { Json } from "../authority/kernel/strictjson.js";
import {
  parseActRequest,
  parseStored,
  readCancel,
  readConfirm,
  readPlanRequest,
  readProposal,
  readTarget,
  readVerdict,
} from "./parse.js";

// The records' strict parsers, held to recorded vectors written outside this code (src/verifier/__vectors__/records:
// canonical texts and hashes made with Python's json and hashlib), then to the rules one at a time.

interface Vector {
  name: string;
  record: "act_request" | "authority_as_act" | "cancel" | "confirm";
  text: string;
  expect: { ok: boolean; path?: string; hash?: string };
}

const DIR = join(import.meta.dirname, "__vectors__", "records");
const VECTORS: Vector[] = readdirSync(DIR)
  .filter((f) => f.endsWith(".json"))
  .sort()
  .map((f) => JSON.parse(readFileSync(join(DIR, f), "utf8")) as Vector);

function parseVector(v: Vector): { ok: boolean; path?: string } {
  if (v.record === "cancel") return parseStored(v.text, readCancel, "cancel");
  if (v.record === "confirm") return parseStored(v.text, (x, p) => readConfirm(x, p, SEAL_WORDS), "confirm");
  return parseActRequest(v.text);
}

const ACT = VECTORS[0] as Vector;
const request = (): { body: Record<string, Json>; sigs: Json[] } =>
  JSON.parse(ACT.text) as { body: Record<string, Json>; sigs: Json[] };

function bodyWith(edit: (b: Record<string, Json>) => void): string {
  const r = request();
  edit(r.body);
  return canon(r);
}

describe("the recorded vectors", () => {
  it("are canonical by the kernel's own reading where they claim to be", () => {
    expect(VECTORS.length).toBeGreaterThanOrEqual(20);
    for (const v of VECTORS) {
      if (v.expect.path === "request") expect(parseCanonical(v.text).ok, v.name).toBe(false);
      else expect(parseCanonical(v.text).ok, v.name).toBe(true);
    }
  });

  it("each parse or refuse exactly as recorded, at the recorded path", () => {
    for (const v of VECTORS) {
      const r = parseVector(v);
      expect(r.ok, v.name).toBe(v.expect.ok);
      if (!v.expect.ok) expect(r, v.name).toEqual({ ok: false, reason: "schema", path: v.expect.path });
    }
  });

  it("give back the body's canonical text, the exact bytes a keeper signed", () => {
    const r = parseActRequest(ACT.text);
    if (!r.ok) throw new Error(r.path);
    expect(ACT.text.startsWith(`{"body":${r.value.body_c14n},"sigs":`)).toBe(true);
    expect(Object.isFrozen(r.value)).toBe(true);
  });
});

describe("an act body", () => {
  const refusedAt = (text: string): string | null => {
    const r = parseActRequest(text);
    return r.ok ? null : r.path;
  };

  it("allows a critical act an hour, and no more", () => {
    const at = (end: string): string | null =>
      refusedAt(
        bodyWith((b) => {
          b.class = "critical";
          b.not_after = end;
        }),
      );
    expect(at("2026-10-09T13:01:00Z")).toBe(null);
    expect(at("2026-10-09T13:01:01Z")).toBe("request.body.not_after");
    expect(at("2026-10-09T12:01:00Z")).toBe("request.body.not_after");
  });

  it("refuses a missing field, an embedded plan of another intent, and a plan that refused", () => {
    expect(refusedAt(bodyWith((b) => delete b.drill))).toBe("request.body.drill");
    expect(refusedAt(bodyWith((b) => (b.intent = "revert")))).toBe("request.body.act_ref");
    expect(
      refusedAt(
        bodyWith((b) => {
          b.intent = "revert";
          b.act_ref = "7".repeat(64);
        }),
      ),
    ).toBe("request.body.plan.intent");
    expect(refusedAt(bodyWith((b) => ((b.plan as Record<string, Json>).refusal = "target_busy")))).toBe(
      "request.body.plan.refusal",
    );
  });

  it("refuses a forward step out of order, and a plan of more than three items", () => {
    const plan = (b: Record<string, Json>) => b.plan as { items: Record<string, Json>[] };
    expect(
      refusedAt(
        bodyWith((b) => {
          const item = plan(b).items[0] as { binding: { forward: Record<string, Json>[] } };
          (item.binding.forward[0] as Record<string, Json>).i = 1;
        }),
      ),
    ).toBe("request.body.plan.items[0].binding.forward[0].i");
    expect(
      refusedAt(
        bodyWith((b) => {
          const it = plan(b).items[0] as Json;
          plan(b).items = [it, it, it, it] as Record<string, Json>[];
        }),
      ),
    ).toBe("request.body.plan.items");
  });

  it("refuses a model's text by shape: a keeper statement is one bounded line", () => {
    const stmt = (s: string): string | null =>
      refusedAt(
        bodyWith((b) => {
          b.evidence = { kind: "keeper_statement", statement: s };
        }),
      );
    expect(stmt("I saw the role used from a network we do not own.")).toBe(null);
    expect(stmt("line one\nline two")).toBe("request.body.evidence.statement");
    expect(stmt("x".repeat(201))).toBe("request.body.evidence.statement");
    expect(stmt(" padded")).toBe("request.body.evidence.statement");
  });

  it("refuses a webauthn signature with a respelled base64url, and accepts an armoured sshsig", () => {
    const withSig = (sig: Json): string | null => {
      const r = request();
      r.sigs = [sig];
      return refusedAt(canon(r));
    };
    const good = (request().sigs[0] ?? {}) as Record<string, Json>;
    expect(withSig({ ...good, credential_id: `${"q".repeat(21)}r` })).toBe("request.sigs[0].credential_id");
    const armour = `-----BEGIN SSH SIGNATURE-----\n${"U1NIU0lH".repeat(9)}\n-----END SSH SIGNATURE-----\n`;
    expect(withSig({ kind: "sshsig", credential_id: `${"q".repeat(21)}g`, sshsig: armour })).toBe(null);
    expect(
      withSig({ kind: "sshsig", credential_id: `${"q".repeat(21)}g`, sshsig: armour.replace("BEGIN", "BEGIN PGP") }),
    ).toBe("request.sigs[0].sshsig");
  });
});

describe("a target", () => {
  const read = (t: Record<string, Json>): string | null => {
    try {
      readTarget(t);
      return null;
    } catch (e) {
      return (e as { path: string }).path;
    }
  };
  const role = {
    cloud: "aws",
    account: "444455556666",
    region: "global",
    type: "iam.role",
    arn: "arn:aws:iam::444455556666:role/ci-deployer",
    unique_id: "AROAEXAMPLEROLEID0001",
  };

  it("in request mode names a role or a user by ARN alone, and nothing else unpinned", () => {
    const req = (t: Record<string, Json>): string | null => {
      try {
        readTarget(t, "target", true);
        return null;
      } catch (e) {
        return (e as { path: string }).path;
      }
    };
    const { unique_id: _u, ...byArn } = role;
    expect(req(byArn)).toBe(null);
    expect(req({ ...byArn, type: "iam.user", arn: "arn:aws:iam::444455556666:user/ci" })).toBe(null);
    expect(req(role)).toBe(null);
    // A key still needs its key id, an instance its instance id; outside request mode every pin is required.
    expect(req({ ...byArn, type: "iam.access_key", arn: "arn:aws:iam::444455556666:user/ci" })).toBe(
      "target.unique_id",
    );
    expect(read(byArn)).toBe("target.unique_id");
  });

  it("carries exactly the pins its type needs", () => {
    expect(read(role)).toBe(null);
    const { unique_id: _u, ...unpinned } = role;
    expect(read(unpinned)).toBe("target.unique_id");
    expect(read({ ...role, instance_id: "i-0123456789abcdef0" })).toBe("target.instance_id");
    expect(read({ ...role, region: "eu-central-1" })).toBe("target.region");
    expect(read({ ...role, arn: "arn:aws:iam::444455556666:user/ci-deployer" })).toBe("target.arn");
  });

  it("holds an instance's ARN to its id and region, and a bucket's to its name", () => {
    const ec2 = {
      cloud: "aws",
      account: "444455556666",
      region: "eu-central-1",
      type: "ec2.instance",
      arn: "arn:aws:ec2:eu-central-1:444455556666:instance/i-0123456789abcdef0",
      instance_id: "i-0123456789abcdef0",
    };
    expect(read(ec2)).toBe(null);
    expect(read({ ...ec2, instance_id: "i-0123456789abcdef1" })).toBe("target.arn");
    expect(read({ ...ec2, region: "us-east-1" })).toBe("target.arn");
    const s3 = { cloud: "aws", account: "444455556666", region: "global", type: "s3.bucket", bucket: "logs-1" };
    expect(read({ ...s3, arn: "arn:aws:s3:::logs-1" })).toBe(null);
    expect(read({ ...s3, arn: "arn:aws:s3:::logs-2" })).toBe("target.arn");
  });

  it("puts a node outside a namespace and a pod inside one", () => {
    const k8s = {
      cloud: "k8s",
      cluster_arn: "arn:aws:eks:eu-central-1:444455556666:cluster/hub",
      kind: "Pod",
      namespace: "payments",
      name: "api-7d9f",
      uid: "6f1c2a9e-1b2c-4d3e-8f9a-0b1c2d3e4f50",
    };
    expect(read(k8s)).toBe(null);
    const { namespace: _n, ...node } = { ...k8s, kind: "Node" };
    expect(read(node)).toBe(null);
    expect(read({ ...k8s, kind: "Node" })).toBe("target.namespace");
    expect(read({ ...k8s, name: "Api" })).toBe("target.name");
  });
});

describe("the other records", () => {
  const ok = (r: { ok: boolean }): boolean => r.ok;
  const proposal = {
    v: 1,
    kind: "defend.proposal",
    instance_id: "prod",
    created: "2026-10-09T12:00:00Z",
    order: "8".repeat(64),
    run_id: "01J9ZK3Q8V5W2X7Y4N6M0P1R2S",
    finding_id: "f/3Fq9xYz2Ab",
    events: [{ account: "444455556666", region: "eu-central-1", event_id: "6f1c2a9e-1b2c-4d3e-8f9a-0b1c2d3e4f50" }],
  };

  it("reads a proposal, a plan request and a verdict strictly", () => {
    expect(ok(parseStored(canon(proposal), readProposal, "proposal"))).toBe(true);
    expect(parseStored(canon({ ...proposal, events: [] }), readProposal, "proposal")).toMatchObject({
      path: "proposal.events",
    });
    const req = JSON.parse(ACT.text).body;
    const planRequest = {
      v: 1,
      kind: "defend.plan",
      instance_id: "prod",
      created: "2026-10-09T12:00:00Z",
      actor_sub: "a1b2c3d4-keeper",
      intent: "apply",
      items: [{ action: "aws.iam.role.quarantine", target: req.plan.items[0].target, time_box_s: 3600 }],
      evidence: req.evidence,
    };
    expect(ok(parseStored(canon(planRequest), readPlanRequest, "request"))).toBe(true);
    expect(parseStored(canon({ ...planRequest, plan_id: "x" }), readPlanRequest, "request")).toMatchObject({
      path: "request.plan_id",
    });
    const h = "9".repeat(64);
    const verdict = {
      v: 1,
      act_hash: h,
      verdict: "refused",
      why: "replay",
      act12: h.slice(0, 12),
      at: "2026-10-09T12:00:00Z",
    };
    expect(ok(parseStored(canon(verdict), readVerdict, "verdict"))).toBe(true);
    const { why: _w, ...noWhy } = verdict;
    expect(parseStored(canon(noWhy), readVerdict, "verdict")).toMatchObject({ path: "verdict.why" });
    expect(parseStored(canon({ ...verdict, act12: "000000000000" }), readVerdict, "verdict")).toMatchObject({
      path: "verdict.act12",
    });
  });

  it("refuses a confirmation whose words are not seal words", () => {
    const v = VECTORS.find((x) => x.record === "confirm") as Vector;
    const body = JSON.parse(v.text) as Record<string, Json>;
    expect(
      parseStored(
        canon({ ...body, words: ["zzz", "yyy", "xxx", "www"] }),
        (x, p) => readConfirm(x, p, SEAL_WORDS),
        "confirm",
      ),
    ).toMatchObject({
      path: "confirm.words[0]",
    });
    expect(parseStored(canon({ ...body, ctx: "wardensec.defend.v1" }), readConfirm, "confirm")).toMatchObject({
      path: "confirm.ctx",
    });
  });
});
