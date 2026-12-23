import { describe, expect, it, vi } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { listenerPolicyClient } from "../../awslite/svc/listener-policy.js";
import {
  LISTENER_POLICY_REQUEST,
  listenerPolicyForm,
  listenerPolicyRequest,
} from "../../console/plan/listener-policy.js";
import { actBodyText } from "../../defend/contain.js";
import { coverageSurfaces } from "../../pq/coverage.js";
import { postQuantumRemedies } from "../../render/pq-remedies.js";
import { fillPostForm } from "../../signer/__fixtures__/draft-roundtrip.js";
import { LISTENER_POLICIES, type ListenerKind } from "../actions/table.js";
import { actHash } from "../challenge.js";
import { pagerMail } from "../echo.js";
import { DEFAULT_LIMITS } from "../judge/limits.js";
import type { Roster } from "../judge/quorum.js";
import { type DefendEntry, type LedgerState, liveTargetHash } from "../ledger.js";
import { parseStored, readActBody, readPlanRequest, readTarget } from "../parse.js";
import { answerApply, applyMisfit, refBinding } from "../plan-refs.js";
import type { CallDraft } from "../reconcile.js";
import { sessionPolicyFor } from "../session-policy.js";
import type { Obj } from "./common.js";
import { checkListenerPolicy, type ListenerPolicyReader, listenerPolicyHand } from "./listener-policy.js";
import { transportHands } from "./transport.js";

const ACCOUNT = "123456789012";
const REGION = "us-west-2";
const NOW = Date.UTC(2026, 10, 13);
const BEFORE = "ELBSecurityPolicy-TLS13-1-2-2021-06";
const CIPHER = "TLS_AES_256_GCM_SHA384";
const PROFILE = `TLSv1.3/${CIPHER}`;
const GUIDED_TARGET = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/classic-sample`;
const ALB = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:listener/app/sample/0123456789abcdef/0123456789abcdef`;
const NLB = ALB.replace("/app/", "/net/");
const ARN_FOR = { application: ALB, network: NLB } as const;

function formOf(arn: string, policy: string, profiles = PROFILE, tested = "yes") {
  const data = fillPostForm(
    listenerPolicyForm("sample-intent"),
    LISTENER_POLICY_REQUEST,
    {
      listener: arn,
      current: BEFORE,
      policy,
      clients: profiles,
      ...(tested === "yes" ? { tested } : {}),
    },
    "Request a signed plan",
  );
  const form = new URLSearchParams();
  for (const [key, value] of Object.entries(data)) for (const v of [value].flat()) form.append(key, v);
  return form;
}

function targetOf(kind: ListenerKind, after = LISTENER_POLICIES[kind][0] as string, clients = [PROFILE]) {
  return readTarget({
    cloud: "aws",
    type: "elbv2.listener",
    account: ACCOUNT,
    region: REGION,
    arn: ARN_FOR[kind],
    tls_before: BEFORE,
    tls_policy: after,
    tls_clients: clients,
  });
}

function fixture(kind: ListenerKind) {
  const arn = ARN_FOR[kind];
  const balance = arn.replace(":listener/", ":loadbalancer/").replace(/\/[^/]+$/, "");
  const group = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:targetgroup/sample/0123456789abcdef`;
  let current = BEFORE;
  let protocol = kind === "application" ? "HTTPS" : "TLS";
  let backend = kind === "application" ? "HTTP" : "TCP";
  let mtls: string | null = null;
  let marked = true;
  let managed = false;
  let clock = NOW;
  const reader = {
    describeListener: vi.fn(async () => ({ arn, balance, protocol, policy: current, mtls })),
    describeTags: vi.fn(async () => [
      { arn, tags: marked ? [{ key: "wardensec:tls-policy", value: "unmanaged" }] : [] },
      { arn: balance, tags: managed ? [{ key: "aws:cloudformation:stack-id", value: "sample" }] : [] },
    ]),
    describeSslPolicy: vi.fn(async (name: string) => ({
      kinds: [kind],
      protocols: name === BEFORE ? ["TLSv1.2", "TLSv1.3"] : ["TLSv1.3"],
      ciphers: [CIPHER, "ECDHE-RSA-AES128-GCM-SHA256"],
    })),
    describeTargetGroups: vi.fn(async (_arn: string, _marker: string | null) => ({
      items: [{ arn: group, protocol: backend }],
      next: null,
    })),
    describeTargetHealth: vi.fn(async () => ["healthy"]),
  } satisfies ListenerPolicyReader;
  const modifyListenerPolicy = vi.fn((_arn: string, policy: string) => {
    current = policy;
    return Promise.resolve(null);
  });
  return {
    reader,
    modifyListenerPolicy,
    set: (policy: string) => {
      current = policy;
      return Promise.resolve();
    },
    protocol: (value: string) => {
      protocol = value;
    },
    backend: (value: string) => {
      backend = value;
    },
    mtls: () => {
      mtls = "verify";
    },
    unmark: () => {
      marked = false;
    },
    manage: () => {
      managed = true;
    },
    hand: (target: Obj) =>
      listenerPolicyHand({
        target,
        reader,
        writer: () => ({ modifyListenerPolicy }),
        now: () => clock,
        sleep: (ms) => {
          clock += ms;
          return Promise.resolve();
        },
      }),
  };
}

const askContext = {
  now_ms: NOW,
  build: "c".repeat(64),
  roster: { keepers: [], read: () => null } as unknown as Roster,
  limits: DEFAULT_LIMITS,
  signed: { crown_jewel_accounts: [], raise_class: [] },
  protected_ids: new Set<string>(),
};

function forward(target: Obj, policy = String(target.tls_policy)): CallDraft {
  return {
    item: 0,
    step: 0,
    op: "set_listener_policy",
    account: ACCOUNT,
    region: REGION,
    resource_arn: String(target.arn),
    params: { Before: BEFORE, SslPolicy: policy },
  };
}

const op = (draft: CallDraft, prior?: Json): Obj => ({
  ...draft,
  ...(prior === undefined ? {} : { recorded_prior: prior }),
});

describe("signed listener policy remedies", () => {
  it.each(postQuantumRemedies())(
    "gives the register’s $surface.surface a usable remedy disposition",
    ({ surface, draftable, steps }) => {
      expect(steps?.length).toBeGreaterThan(50);
      if (surface.id === "01" || surface.id === "02") {
        expect(draftable).toBe(true);
      } else {
        expect(draftable).toBe(false);
        expect(steps).not.toContain("listener policy form");
      }
    },
  );

  it("covers every registered surface and drafts nothing for a Classic listener", () => {
    expect(postQuantumRemedies().map(({ surface }) => surface.id)).toEqual(coverageSurfaces.map(({ id }) => id));
    expect(
      listenerPolicyRequest(formOf(GUIDED_TARGET, LISTENER_POLICIES.application[0] as string), "demo", "user", NOW),
    ).toMatchObject({
      ok: false,
      reason: expect.stringContaining("Application HTTPS or Network TLS"),
    });
  });

  it.each(Object.entries(ARN_FOR) as [ListenerKind, string][])(
    "drafts, judges, applies, re-reads, and undoes %s",
    async (kind, arn) => {
      const after = LISTENER_POLICIES[kind][0] as string;
      const request = listenerPolicyRequest(formOf(arn, after), "demo", "user", NOW);
      if (!request.ok) throw Error(request.reason);
      const parsed = parseStored(request.text, readPlanRequest, "request");
      if (!parsed.ok) throw Error(parsed.path);
      const items = parsed.value.items as readonly Json[];
      const target = readTarget((items[0] as Obj).target);
      const f = fixture(kind);
      expect(await checkListenerPolicy(f.reader, target)).toEqual({ ok: true, policy: BEFORE });
      const answer = answerApply(
        {
          kind: "ref",
          id: "01JC0000000000000000000001",
          intent: "apply",
          act_ref: null,
          request_sha256: "a".repeat(64),
          items,
          evidence: parsed.value.evidence as Obj,
        },
        [
          {
            ok: true,
            target,
            observed: { identity: arn, prior: { SslPolicy: BEFORE }, blast: {}, caveats: [], partial: true },
          },
        ],
        {
          state: { active: new Map() } as unknown as LedgerState,
          entries: [],
          plan: () => undefined,
        },
        askContext,
      );
      if (!answer.ok) throw Error(answer.why);
      const body = actBodyText({
        plan: answer.plan,
        evidence: parsed.value.evidence as Obj,
        created_ms: NOW,
        instance_id: "demo",
        hub_account_id: ACCOUNT,
        nonce: new Uint8Array(16),
      });
      expect(body).not.toBeNull();
      if (body === null) throw Error("Cannot draft action");
      const signed = parseStored(body, readActBody, "body");
      if (!signed.ok) throw Error(signed.path);
      expect(refBinding(signed.value, { plan: canon(answer.plan), ref: canon(answer.ref) }, null)).toBeNull();
      const held = pagerMail(
        {
          kind: "hold",
          body_c14n: body,
          hold_until: new Date(NOW + 60_000).toISOString().replace(".000Z", "Z"),
        },
        { console_origin: "https://console.example.test" },
      );
      expect(held.text).toContain("Undo now");
      expect(held.text).not.toContain("warden defend undo --print");

      const item = (answer.plan.items as Obj[])[0] as Obj;
      const step = ((item.binding as Obj).forward as Obj[])[0] as Obj;
      expect(step.params).toEqual({ Before: BEFORE, SslPolicy: after });
      const policy = sessionPolicyFor({ body: signed.value, item: 0, step, mode: "act" });
      expect(policy.ok && policy.policy.Statement).toEqual([
        expect.objectContaining({
          Action: ["elasticloadbalancing:ModifyListener"],
          Resource: arn,
          Condition: expect.objectContaining({
            "ForAllValues:StringEquals": { "elasticloadbalancing:SecurityPolicy": after },
          }),
        }),
      ]);
      // The production router supplies separate read and write credentials for each call.
      const hash = actHash(body);
      const entries: DefendEntry[] = [
        { kind: "accepted", act_hash: hash, request: { body: signed.value } } as unknown as DefendEntry,
      ];
      let serial = 0;
      const unused = (): never => {
        throw Error("Unexpected service");
      };
      let inScope = false;
      let scopeReads = 0;
      const h = transportHands({
        inScope: () => inScope && ++scopeReads <= 2,
        protectedIds: () => new Set(),
        assume: () =>
          Promise.resolve({
            packed: 40,
            keys: {
              accessKeyId: `ASIA${String(++serial).padStart(16, "0")}`,
              secretAccessKey: "example",
              sessionToken: "example",
              expiration: new Date(NOW + 900_000),
            },
          }),
        iam: unused,
        clients: {
          ec2: unused,
          asg: unused,
          waf: unused,
          invoke: unused,
          estate: unused,
          egress: unused,
          listener: () => ({ ...f.reader, modifyListenerPolicy: f.modifyListenerPolicy }),
        },
        lookup: () => Promise.resolve([]),
        entries: () => entries,
        tags: { instance: "demo", iam_region: REGION },
        partition: "aws",
        now: () => NOW,
        sleep: () => Promise.resolve(),
      });
      const draft = forward(target);
      const before = await h.prior(hash, draft);
      expect(before).toEqual({ SslPolicy: BEFORE });
      await expect(h.session(hash, draft, "act")).rejects.toThrow("out of scope");
      expect(serial).toBe(1); // Only the observe session used by the prior.
      inScope = true;
      const call = { ...op(draft, before), session: await h.session(hash, draft, "act") };
      entries.push({ kind: "intent", act_hash: hash, call } as unknown as DefendEntry);
      // The session and call admission were in scope. The final check just before the send is not.
      await expect(h.call(hash, call, NOW + 1000)).resolves.toEqual({ outcome: "ProtectedTarget" });
      expect(f.modifyListenerPolicy).not.toHaveBeenCalled();
      scopeReads = 0;
      await expect(h.call(hash, call, NOW + 1000)).resolves.toEqual({ outcome: "ok" });
      await expect(h.readBack?.(hash, [call])).resolves.toBe(true);
      expect(f.modifyListenerPolicy).toHaveBeenLastCalledWith(arn, after);
      const inverse = h.inverse(hash, call);
      if (inverse === null) throw Error("No inverse");
      expect(inverse.params).toEqual({ Before: after, SslPolicy: BEFORE });
      inScope = false;
      const undo = { ...op(inverse), session: await h.session(hash, inverse, "revert") };
      await expect(h.call(hash, undo)).resolves.toEqual({ outcome: "ok" });
      await expect(h.call(hash, undo)).resolves.toEqual({ outcome: "already" });
      expect(f.modifyListenerPolicy.mock.calls).toEqual([
        [arn, after],
        [arn, BEFORE],
      ]);
    },
  );

  it("refuses a client’s incompatible profile, a managed or unmarked listener, TCP passthrough, mutual TLS and encrypted backends", async () => {
    const target = targetOf("application");
    const incompatible = targetOf("application", undefined, ["TLSv1.2/ECDHE-RSA-AES128-GCM-SHA256"]);
    for (const [change, why, testTarget] of [
      [(f: ReturnType<typeof fixture>) => f.manage(), "listener_ownership_unproven", target],
      [(f: ReturnType<typeof fixture>) => f.unmark(), "listener_ownership_unproven", target],
      [(f: ReturnType<typeof fixture>) => f.mtls(), "listener_client_incompatible", target],
      [(f: ReturnType<typeof fixture>) => f.backend("HTTPS"), "listener_backend_unproven", target],
      [() => undefined, "listener_client_incompatible", incompatible],
    ] as const) {
      const f = fixture("application");
      change(f);
      expect(await checkListenerPolicy(f.reader, testTarget)).toEqual({ ok: false, why });
      expect(f.modifyListenerPolicy).not.toHaveBeenCalled();
    }
    const pass = fixture("network");
    pass.protocol("TCP");
    expect(await checkListenerPolicy(pass.reader, targetOf("network"))).toEqual({ ok: false, why: "gone" });
  });

  it("refuses a listener request without the signed client test statement", () => {
    expect(
      applyMisfit({
        kind: "ref",
        id: "01JC0000000000000000000001",
        intent: "apply",
        act_ref: null,
        request_sha256: "a".repeat(64),
        items: [{ action: "aws.elbv2.listener.set_tls_policy", target: targetOf("network"), time_box_s: 3600 }],
        evidence: { kind: "keeper_statement", statement: "Change the policy." },
      }),
    ).toEqual({ ok: false, why: "not_allowed", field: "action" });
  });

  it("serializes different policy drafts for the same listener without blocking another listener", () => {
    const target = targetOf("application");
    const next = targetOf("application", LISTENER_POLICIES.application[1] as string, [
      "TLSv1.3/TLS_AES_128_GCM_SHA256",
    ]);
    expect(liveTargetHash(target)).toBe(liveTargetHash(next));
    expect(liveTargetHash(target)).not.toBe(liveTargetHash(targetOf("network")));
  });

  it("sends only the listener ARN and policy through the real query client", async () => {
    const requests: URLSearchParams[] = [];
    const after = LISTENER_POLICIES.application[0] as string;
    const client = listenerPolicyClient({
      region: REGION,
      credentials: () => ({ accessKeyId: "AKIAEXAMPLEEXAMPLE01", secretAccessKey: "s".repeat(40) }),
      transport: (req) => {
        const form = new URLSearchParams(req.body.toString("utf8"));
        requests.push(form);
        const action = form.get("Action");
        const listener =
          action === "DescribeListeners"
            ? `<Listeners><member><ListenerArn>${ALB}</ListenerArn><LoadBalancerArn>${ALB.replace(":listener/", ":loadbalancer/").replace(/\/[^/]+$/, "")}</LoadBalancerArn><Protocol>HTTPS</Protocol><SslPolicy>${BEFORE}</SslPolicy></member></Listeners>`
            : "";
        return Promise.resolve({
          status: 200,
          headers: {},
          body: Buffer.from(
            `<${action}Response><${action}Result>${listener}</${action}Result><ResponseMetadata><RequestId>request-id</RequestId></ResponseMetadata></${action}Response>`,
          ),
        });
      },
    });
    await expect(client.describeListener(ALB)).resolves.toMatchObject({ arn: ALB, policy: BEFORE, protocol: "HTTPS" });
    await expect(client.modifyListenerPolicy(ALB, after)).resolves.toBe("request-id");
    expect(requests.map((form) => Object.fromEntries(form))).toEqual([
      { Action: "DescribeListeners", Version: "2015-12-01", "ListenerArns.member.1": ALB },
      { Action: "ModifyListener", Version: "2015-12-01", ListenerArn: ALB, SslPolicy: after },
    ]);
  });

  it("reads a lost write response back and restores the first recorded policy", async () => {
    const f = fixture("network");
    const target = targetOf("network");
    const h = f.hand(target);
    const draft = forward(target);
    const call = op(draft, await h.prior("act", draft));
    f.modifyListenerPolicy.mockImplementationOnce((_arn, after) => {
      f.set(after);
      return Promise.reject(new Error("Connection lost after write"));
    });
    await expect(h.call("act", call)).rejects.toThrow("Connection lost after write");
    await expect(h.observe("act", call)).resolves.toBe("effect");
    const inverse = h.inverse("act", call);
    if (inverse === null) throw Error("No inverse");
    expect(inverse.params.SslPolicy).toBe(BEFORE);
    await expect(h.call("act", op(inverse))).resolves.toEqual({ outcome: "ok" });
  });

  it("re-reads at the write boundary after earlier reads succeeded", async () => {
    const f = fixture("application");
    const target = targetOf("application");
    const h = f.hand(target);
    const draft = forward(target);
    const prior = await h.prior("act", draft);
    f.reader.describeTargetHealth.mockImplementationOnce(() => {
      f.set("ELBSecurityPolicy-2016-08");
      return Promise.resolve(["healthy"]);
    });
    await expect(h.call("act", op(draft, prior))).resolves.toEqual({ outcome: "ListenerPolicyChanged" });
    expect(f.modifyListenerPolicy).not.toHaveBeenCalled();
  });

  it.each([
    "describeListener",
    "describeTags",
    "describeSslPolicy",
    "describeTargetGroups",
    "describeTargetHealth",
  ] as const)("fails closed when the %s read fails", async (method) => {
    const f = fixture("application");
    const h = f.hand(targetOf("application"));
    const draft = forward(targetOf("application"));
    const prior = await h.prior("act", draft);
    f.reader[method].mockRejectedValueOnce(new Error("Connection lost"));
    await expect(h.call("act", op(draft, prior))).rejects.toThrow("Connection lost");
    expect(f.modifyListenerPolicy).not.toHaveBeenCalled();
  });

  it("keeps readback unverified after a failed inventory re-read, and refuses undo of a concurrent policy", async () => {
    const f = fixture("network");
    const target = targetOf("network");
    const h = f.hand(target);
    const draft = forward(target);
    const call = op(draft, await h.prior("act", draft));
    await h.call("act", call);
    f.reader.describeTargetHealth.mockImplementation(() => {
      f.reader.describeListener.mockRejectedValueOnce(new Error("Read unavailable"));
      return Promise.resolve(["healthy"]);
    });
    await expect(h.readBack("act", [call])).resolves.toBe(false);
    f.set("ELBSecurityPolicy-2016-08");
    const inverse = h.inverse("act", call);
    if (inverse === null) throw Error("No inverse");
    await expect(h.call("act", op(inverse))).resolves.toEqual({ outcome: "ListenerPolicyChanged" });
    expect(f.modifyListenerPolicy).toHaveBeenCalledTimes(1);
  });
});
