import { describe, expect, it } from "vitest";
import { deploymentApproval } from "../../../applier/approval.js";
import { EMPTY_SHA256, type ParamsForm, paramsForm } from "../../../console/authority/params-form.js";
import {
  type DeploymentIntent,
  deploymentIntentSetSha256,
  deploymentIntentSha256,
} from "../../../install/deployment-intent.js";
import {
  BUCKET,
  DAY,
  HOUR,
  hex,
  iso,
  keeperId,
  Ledger,
  MIN,
  newKey,
  ORIGIN,
  type Placed,
  RP_ID,
} from "../../../testing/authority-ledger.js";
import { KIND_CLASSES } from "../body.js";
import { canon } from "../canon.js";
import { lockRow } from "../classes.js";
import { FOLD_REFUSALS, type FoldState, fold } from "../fold.js";
import type { Json } from "../strictjson.js";
import {
  ADMIN_SWITCHES,
  GENESIS_SEALS,
  isAdminSwitch,
  isGenesisSeal,
  paramsUntil,
  readInstallParams,
  readParamsManifest,
  STACK_TEMPLATES,
} from "./install-params.js";

// `install.params`: a keeper parameter changes only by this record. The kernel recomputes each change's effect from the
// named release's params.json, supplied by the folder by hash; the class is the strongest change's; time-boxed values
// need `expires` and revert within 24 hours of taking effect.

const K1 = keeperId(1);
const RELEASE = "a".repeat(64);
const h = (c: string): string => c.repeat(64);

const entry = (cls: "keeper" | "derived", effect: string, pub = true) => ({
  class: cls,
  effect,
  because: "Why this parameter has this class.",
  public: pub,
});
const PARAMS_JSON = `${JSON.stringify(
  {
    v: 1,
    widening: ["AlertEmail", "BreakglassPrincipals", "GateBootstrap", "InstallerPrincipals"],
    time_boxed: ["BreakglassPrincipals", "GateBootstrap"],
    never_replace: { "wardensec-hub.yaml": ["StateBucket"] },
    templates: {
      "wardensec-gate.yaml": {
        GateBootstrap: entry("keeper", "widens"),
        InstallerPrincipals: entry("keeper", "widens"),
        OwnerEmail: entry("keeper", "widens"),
      },
      "wardensec-hub.yaml": {
        AlertEmail: entry("keeper", "widens"),
        NoticeEmail: entry("keeper", "widens"),
        OwnerEmail: entry("keeper", "widens"),
        LogRetentionDays: entry("keeper", "quiets"),
        ScanHours: entry("keeper", "louder"),
        Theme: entry("keeper", "neutral"),
        ModelCap: entry("keeper", "narrows", false),
        ImageRef: entry("derived", "widens"),
      },
      // The Defend stacks' templates and the cluster stack's footprint size.
      "wardensec-defend.yaml": {
        EnclaveCidr: entry("keeper", "neutral"),
        HubVpcId: entry("derived", "neutral"),
      },
      "wardensec-defend-cluster.yaml": {
        ClusterName: entry("keeper", "widens"),
        VerifierSecurityGroupId: entry("derived", "widens"),
      },
      "wardensec-cluster.yaml": { FootprintSize: entry("keeper", "neutral") },
    },
  },
  null,
  1,
)}\n`;
const PARAMS_BYTES = new Uint8Array(Buffer.from(PARAMS_JSON));
const PARAMS_SHA = hex(PARAMS_BYTES);
const V0 = h("0");
const sha = (text: string): string => hex(new Uint8Array(Buffer.from(text, "utf8")));

/** Genesis signs AlertEmail at V0; the folder runs the genesis release and holds its params.json. */
function setup(hold = true, snapshotName = "AlertEmail") {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a], undefined, {
    install: {
      signing_rp_id: RP_ID,
      signing_origin: ORIGIN,
      console_origin: "https://console.wd.example.test",
      authority_bucket: BUCKET,
      release: { version: "1.0.0", release_sha256: RELEASE, kernel_sha256: "b".repeat(64), seq: 1 },
      params: [{ stack: "hub", name: snapshotName, value_sha256: V0, shown: "" }],
      accepted_gaps: [],
    },
  });
  const manifests = new Map<string, Uint8Array>(hold ? [[PARAMS_SHA, PARAMS_BYTES]] : []);
  const input = () =>
    L.input({
      trust: {
        models: [],
        release: { release_sha256: RELEASE, kernel_sha256: "b".repeat(64), params_sha256: PARAMS_SHA },
        manifests,
      },
    });
  const run = (now = L.now()): FoldState => {
    const s = fold(input(), now);
    for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
    return s;
  };
  return { L, a, run, input };
}

const change = (
  stack: string,
  name: string,
  effect: string,
  over: Record<string, Json> = {},
): Record<string, Json> => ({
  stack,
  name,
  before_sha256: h("0"),
  after_sha256: h("1"),
  shown: null,
  effect,
  ...over,
});
const fields = (changes: Record<string, Json>[], expires: string | null = null, release = RELEASE) => ({
  release_sha256: release,
  changes,
  expires,
});
const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
const reasonOf = (s: FoldState, p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;
const signedValue = (s: FoldState, stack: string, name: string) =>
  s.install_records.params.find((p) => p.stack === stack && p.name === name);

describe("install.params", () => {
  it("accepts a deployment commitment in the signed body and refuses a malformed one", () => {
    const changeFields = fields([change("hub", "Theme", "neutral")]);
    expect(readInstallParams({ ...changeFields, deployment_intents_sha256: h("7") })).not.toBeNull();
    expect(readInstallParams({ ...changeFields, deployment_intents_sha256: null })).toBeNull();
  });

  it("binds the deployment proof to effective approval and a live current credential", () => {
    const { L, a, input } = setup(true, "NoticeEmail");
    const address = "notice@example.com";
    const intent: DeploymentIntent = {
      v: 2,
      install_id: L.instance,
      account: L.account,
      region: "eu-west-1",
      target: { kind: "stack", name: "wardensec-hub" },
      release_sha256: RELEASE,
      template_sha256: h("2"),
      parameters: { NoticeEmail: address },
      code: {},
      before_sha256: h("3"),
      nonce: h("4"),
    };
    const hashes = [deploymentIntentSha256(intent)];
    const changeFields = {
      ...fields([change("hub", "NoticeEmail", "widens", { shown: address, after_sha256: sha(address) })]),
      deployment_intent: JSON.parse(canon(intent)),
      deployment_intents_sha256: deploymentIntentSetSha256(hashes),
    };
    const outsider = L.put("install.params", K1, changeFields, { key: newKey(keeperId(9)), refused: true });
    expect(deploymentApproval(input(), L.now(), outsider.body_sha256, hashes, intent)).toBeNull();
    const p = L.put("install.params", K1, changeFields, { key: a });
    expect(deploymentApproval(input(), L.now(), p.body_sha256, hashes, intent)).toBeNull();
    L.wait(DAY + 10 * MIN);
    expect(deploymentApproval(input(), L.now(), p.body_sha256, hashes, intent)).toEqual({
      releaseSha256: RELEASE,
      intents: new Set(hashes),
      settings: changeFields.changes,
    });
    expect(deploymentApproval(input(), L.now(), p.body_sha256, [h("7")], intent)).toBeNull();
    L.put("credential.freeze", K1, { credential_id: a.credential_id, reason: "lost" }, { key: a, link: "anchor" });
    expect(deploymentApproval(input(), L.now(), p.body_sha256, hashes, intent)).toBeNull();
  });

  it("is in the kind table with every class its effects map to", () => {
    expect(KIND_CLASSES["install.params"]).toEqual(["restraint", "loud", "quiet", "root"]);
    expect(Object.values(STACK_TEMPLATES)).toContain("wardensec-hub.yaml");
  });

  it("a widening change is root: it waits 24 hours, then the ledger signs the new value", () => {
    const { L, a, run } = setup();
    expect(signedValue(run(), "hub", "AlertEmail")).toMatchObject({ value_sha256: V0, by: null });
    const p = L.put("install.params", K1, fields([change("hub", "AlertEmail", "widens")]), { key: a });
    let s = run();
    expect(decisionOf(s, p)).toMatchObject({ cls: "root", lock_s: lockRow("root").solo_lock_s, status: "locked" });
    L.wait(DAY + 10 * MIN);
    s = run();
    expect(decisionOf(s, p)?.status).toBe("applied");
    expect(signedValue(s, "hub", "AlertEmail")).toEqual({
      stack: "hub",
      name: "AlertEmail",
      value_sha256: h("1"),
      by: p.body_sha256,
      until_ms: null,
      // The change carried no clear value (`shown: null`), so the fold holds none.
      shown: null,
    });
  });

  it("keeps each signed value's clear form only where it hashes to it, and the earlier one through a revert", () => {
    const { run } = setup();
    // Genesis signed V0 with no clear form (`shown` is ""; one that was not its value would be refused at genesis): the fold keeps none.
    expect(signedValue(run(), "hub", "AlertEmail")?.shown).toBeNull();
    const yes = "yes";
    const no = "no";
    // A time-boxed change from a snapshot value whose clear form genesis carried.
    const g = new Ledger();
    const k = newKey(K1);
    g.genesis([k], undefined, {
      install: {
        signing_rp_id: RP_ID,
        signing_origin: ORIGIN,
        console_origin: "https://console.wd.example.test",
        authority_bucket: BUCKET,
        release: { version: "1.0.0", release_sha256: RELEASE, kernel_sha256: "b".repeat(64), seq: 1 },
        params: [
          { stack: "gate", name: "GateBootstrap", value_sha256: sha(no), shown: no },
          // NoticeEmail, not OwnerEmail: the owner address can never be signed empty (param_owner_required), while an
          // empty notice address is legitimate, so it carries the empty value's clear form here.
          { stack: "hub", name: "NoticeEmail", value_sha256: sha(""), shown: "" },
        ],
        accepted_gaps: [],
      },
    });
    const fold2 = (now = g.now()) =>
      fold(
        g.input({
          trust: {
            models: [],
            release: { release_sha256: RELEASE, kernel_sha256: "b".repeat(64), params_sha256: PARAMS_SHA },
            manifests: new Map([[PARAMS_SHA, PARAMS_BYTES]]),
          },
        }),
        now,
      );
    let s = fold2();
    expect(signedValue(s, "gate", "GateBootstrap")).toMatchObject({ value_sha256: sha(no), shown: no });
    // An empty value's clear form is "": it hashes to the empty value.
    expect(signedValue(s, "hub", "NoticeEmail")).toMatchObject({ value_sha256: sha(""), shown: "" });
    const p = g.put(
      "install.params",
      K1,
      fields(
        [change("gate", "GateBootstrap", "widens", { before_sha256: sha(no), after_sha256: sha(yes), shown: yes })],
        iso(g.t + 30 * DAY),
      ),
      { key: k },
    );
    g.wait(25 * HOUR);
    s = fold2();
    const effective = decisionOf(s, p)?.effective_at as number;
    expect(signedValue(s, "gate", "GateBootstrap")).toMatchObject({ value_sha256: sha(yes), shown: yes });
    s = fold2(g.now(effective + DAY - g.t));
    expect(signedValue(s, "gate", "GateBootstrap")).toMatchObject({ value_sha256: sha(no), shown: no, by: null });
  });

  it("adding a principal who may change Warden waits 24 hours alone", () => {
    const { L, a, run } = setup();
    const p = L.put("install.params", K1, fields([change("gate", "InstallerPrincipals", "widens")]), { key: a });
    expect(decisionOf(run(), p)).toMatchObject({ cls: "root", lock_s: lockRow("root.long").solo_lock_s });
  });

  it("takes the strongest change's class: quiets is quiet, louder and neutral loud, narrows restraint", () => {
    const { L, a, run } = setup();
    const quiet = L.put(
      "install.params",
      K1,
      fields([change("hub", "LogRetentionDays", "quiets"), change("hub", "ModelCap", "narrows")]),
      { key: a },
    );
    const loud = L.put(
      "install.params",
      K1,
      fields([change("hub", "ScanHours", "louder"), change("hub", "Theme", "neutral")]),
      { key: a },
    );
    const narrow = L.put("install.params", K1, fields([change("hub", "ModelCap", "narrows")]), {
      key: a,
      link: "anchor",
    });
    const s = run();
    expect(decisionOf(s, quiet)?.cls).toBe("quiet");
    expect(decisionOf(s, loud)?.cls).toBe("loud");
    expect(decisionOf(s, narrow)).toMatchObject({ cls: "restraint", status: "applied" });
  });

  it("refuses an effect that is not the one params.json gives (wrong_class)", () => {
    const { L, a, run } = setup();
    const p = L.put("install.params", K1, fields([change("hub", "AlertEmail", "neutral")]), { key: a, refused: true });
    expect(reasonOf(run(), p)).toBe("wrong_class");
    const q = L.put("install.params", K1, fields([change("hub", "LogRetentionDays", "louder")]), {
      key: a,
      refused: true,
    });
    expect(reasonOf(run(), q)).toBe("wrong_class");
  });

  it("refuses an unknown parameter, a derived one, and a clear value params.json does not mark public", () => {
    const { L, a, run } = setup();
    const unknown = L.put("install.params", K1, fields([change("hub", "Nope", "widens")]), { key: a, refused: true });
    const wrongStack = L.put("install.params", K1, fields([change("edge", "AlertEmail", "widens")]), {
      key: a,
      refused: true,
    });
    const derived = L.put("install.params", K1, fields([change("hub", "ImageRef", "widens")]), {
      key: a,
      refused: true,
    });
    const secret = L.put(
      "install.params",
      K1,
      fields([change("hub", "ModelCap", "narrows", { shown: "10", after_sha256: sha("10") })]),
      {
        key: a,
        refused: true,
        link: "anchor",
      },
    );
    const s = run();
    expect(reasonOf(s, unknown)).toBe("param_unknown");
    expect(reasonOf(s, wrongStack)).toBe("param_unknown");
    expect(reasonOf(s, derived)).toBe("param_not_keeper");
    expect(reasonOf(s, secret)).toBe("param_not_public");
  });

  // A keeper parameter of the Defend stack, of a Defend cluster stack and the cluster stack's FootprintSize change only
  // by install.params, judged by the release's own class like any other; a derived one is refused, and a body naming a
  // stack the kernel does not know is unreadable.
  it("carries the Defend stacks and the footprint size, judged by their class", () => {
    expect(STACK_TEMPLATES).toMatchObject({
      defend: "wardensec-defend.yaml",
      defendCluster: "wardensec-defend-cluster.yaml",
      cluster: "wardensec-cluster.yaml",
    });
    const { L, a, run } = setup();
    const enclave = L.put("install.params", K1, fields([change("defend", "EnclaveCidr", "neutral")]), { key: a });
    const cluster = L.put("install.params", K1, fields([change("defendCluster", "ClusterName", "widens")]), {
      key: a,
    });
    const small = L.put(
      "install.params",
      K1,
      fields([change("cluster", "FootprintSize", "neutral", { shown: "small", after_sha256: sha("small") })]),
      { key: a },
    );
    const derived = L.put("install.params", K1, fields([change("defend", "HubVpcId", "neutral")]), {
      key: a,
      refused: true,
    });
    const derivedCluster = L.put(
      "install.params",
      K1,
      fields([change("defendCluster", "VerifierSecurityGroupId", "widens")]),
      { key: a, refused: true },
    );
    const weaker = L.put("install.params", K1, fields([change("defendCluster", "ClusterName", "neutral")]), {
      key: a,
      refused: true,
    });
    const s = run();
    expect(decisionOf(s, enclave)?.cls).toBe("loud");
    expect(decisionOf(s, cluster)?.cls).toBe("root");
    expect(decisionOf(s, small)?.cls).toBe("loud");
    expect(reasonOf(s, derived)).toBe("param_not_keeper");
    expect(reasonOf(s, derivedCluster)).toBe("param_not_keeper");
    expect(reasonOf(s, weaker)).toBe("wrong_class");
    expect(readInstallParams(fields([change("memberDefend", "BlockSets", "widens")]) as never)).toBeNull();
  });

  it("refuses a change whose value before is not the one the ledger signed", () => {
    const { L, a, run } = setup();
    const p = L.put("install.params", K1, fields([change("hub", "AlertEmail", "widens", { before_sha256: h("7") })]), {
      key: a,
      refused: true,
    });
    expect(reasonOf(run(), p)).toBe("param_stale");
  });

  it("refuses a release the ledger has not adopted, and a release whose params.json is not held here", () => {
    const { L, a, run } = setup();
    const other = L.put("install.params", K1, fields([change("hub", "AlertEmail", "widens")], null, h("9")), {
      key: a,
      refused: true,
    });
    expect(reasonOf(run(), other)).toBe("release_not_adopted");
    const blind = setup(false);
    const p = blind.L.put("install.params", K1, fields([change("hub", "AlertEmail", "widens")]), {
      key: blind.a,
      refused: true,
    });
    expect(reasonOf(blind.run(), p)).toBe("params_unknown");
  });

  it("a time-boxed value needs expires, and reverts within 24 hours of taking effect", () => {
    const { L, a, run } = setup();
    const bare = L.put("install.params", K1, fields([change("gate", "GateBootstrap", "widens")]), {
      key: a,
      refused: true,
    });
    expect(reasonOf(run(), bare)).toBe("param_expires");
    // `expires` far ahead: the time-box still ends it 24 hours after it takes effect.
    const p = L.put("install.params", K1, fields([change("gate", "GateBootstrap", "widens")], iso(L.t + 30 * DAY)), {
      key: a,
    });
    // GateBootstrap adds a principal who may change Warden: 24 hours alone.
    L.wait(25 * HOUR);
    let s = run();
    const d = decisionOf(s, p);
    expect(d?.status).toBe("applied");
    const effective = d?.effective_at as number;
    expect(signedValue(s, "gate", "GateBootstrap")).toMatchObject({
      value_sha256: h("1"),
      by: p.body_sha256,
      until_ms: effective + DAY,
    });
    s = run(L.now(effective + DAY - L.t));
    expect(signedValue(s, "gate", "GateBootstrap")).toMatchObject({ value_sha256: h("0"), by: null, until_ms: null });
  });

  it("refuses a clear value that is not the value the record signs (review fix)", () => {
    const { L, a, run } = setup();
    // The warrant would print `shown` as the value after; the ledger would sign the attacker's address.
    const lie = L.put(
      "install.params",
      K1,
      fields([change("hub", "AlertEmail", "widens", { shown: "keepers@corp.test", after_sha256: sha("x@evil.test") })]),
      { key: a, refused: true },
    );
    expect(reasonOf(run(), lie)).toBe("bad_body");
    const truth = L.put(
      "install.params",
      K1,
      fields([
        change("hub", "AlertEmail", "widens", { shown: "keepers@corp.test", after_sha256: sha("keepers@corp.test") }),
      ]),
      { key: a },
    );
    expect(decisionOf(run(), truth)).toMatchObject({ cls: "root", status: "locked" });
  });

  it("after a time-boxed value reverts, the next change starts from the reverted value (review fix)", () => {
    const { L, a, run } = setup();
    const first = L.put(
      "install.params",
      K1,
      fields([change("gate", "GateBootstrap", "widens")], iso(L.t + 30 * DAY)),
      {
        key: a,
      },
    );
    L.wait(25 * HOUR);
    let s = run();
    expect(decisionOf(s, first)?.status).toBe("applied");
    L.wait(DAY + 10 * MIN);
    s = run();
    expect(signedValue(s, "gate", "GateBootstrap")).toMatchObject({ value_sha256: h("0"), by: null });
    // Naming the expired value as `before` is stale; naming the reverted one is admitted and applies.
    const stale = L.put(
      "install.params",
      K1,
      fields(
        [change("gate", "GateBootstrap", "widens", { before_sha256: h("1"), after_sha256: h("2") })],
        iso(L.t + DAY),
      ),
      { key: a, refused: true },
    );
    expect(reasonOf(run(), stale)).toBe("param_stale");
    const again = L.put(
      "install.params",
      K1,
      fields([change("gate", "GateBootstrap", "widens", { after_sha256: h("2") })], iso(L.t + 4 * DAY)),
      { key: a },
    );
    L.wait(25 * HOUR);
    s = run();
    expect(decisionOf(s, again)?.status).toBe("applied");
    expect(signedValue(s, "gate", "GateBootstrap")).toMatchObject({ value_sha256: h("2"), by: again.body_sha256 });
  });

  it("refuses an expires at or before the record's creation", () => {
    const { L, a, run } = setup();
    const p = L.put("install.params", K1, fields([change("hub", "AlertEmail", "widens")], iso(L.t - HOUR)), {
      key: a,
      refused: true,
    });
    expect(reasonOf(run(), p)).toBe("param_expires");
  });

  it("reads exactly its fields", () => {
    const { L, a, run } = setup();
    const bad = [
      fields([]),
      fields([change("hub", "AlertEmail", "widens", { after_sha256: h("0") })]),
      fields([change("hub", "AlertEmail", "widens"), change("hub", "AlertEmail", "widens")]),
      fields([change("nowhere", "AlertEmail", "widens")]),
      fields([change("hub", "AlertEmail", "wider")]),
      { ...fields([change("hub", "AlertEmail", "widens")]), extra: 1 },
    ];
    for (const f of bad) {
      const p = L.put("install.params", K1, f, { key: a, refused: true });
      expect(reasonOf(run(), p), JSON.stringify(f)).toBe("bad_body");
    }
  });

  it("paramsUntil: an untimed record keeps its expires; a time-boxed one ends at the earlier of the two", () => {
    expect(paramsUntil(null, false, 1_000, 86_400)).toBeNull();
    expect(paramsUntil(5_000, false, 1_000, 86_400)).toBe(5_000);
    expect(paramsUntil(5_000, true, 1_000, 86_400)).toBe(5_000);
    expect(paramsUntil(10 * DAY, true, 1_000, 86_400)).toBe(1_000 + DAY);
  });
});

// Install › Parameters drafts the body the kernel judges: the console's form binds exactly the parameter, the value
// before the fold holds, the typed value and its hash, and the effect params.json gives; the kernel recomputes all of
// it, so a body the form did not make (a stale before, another effect, no expires on a time-boxed value) is refused.
// The owner address is the warning channel every other wait relies on. Moving it waits the root.long row
// whatever a release's params.json says, it is never emptied, and the notice address is never the owner address.
describe("the owner address", () => {
  const OWNER = "owner@example.test";
  /** Genesis signs the owner address on both stacks and the notice address empty. */
  function owned(json = PARAMS_JSON) {
    const bytes = new Uint8Array(Buffer.from(json));
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a], undefined, {
      install: {
        signing_rp_id: RP_ID,
        signing_origin: ORIGIN,
        console_origin: "https://console.wd.example.test",
        authority_bucket: BUCKET,
        release: { version: "1.0.0", release_sha256: RELEASE, kernel_sha256: "b".repeat(64), seq: 1 },
        params: [
          { stack: "hub", name: "OwnerEmail", value_sha256: sha(OWNER), shown: OWNER },
          { stack: "gate", name: "OwnerEmail", value_sha256: sha(OWNER), shown: OWNER },
          { stack: "hub", name: "NoticeEmail", value_sha256: sha(""), shown: "" },
        ],
        accepted_gaps: [],
      },
    });
    const run = (now = L.now()): FoldState => {
      const s = fold(
        L.input({
          trust: {
            models: [],
            release: { release_sha256: RELEASE, kernel_sha256: "b".repeat(64), params_sha256: hex(bytes) },
            manifests: new Map([[hex(bytes), bytes]]),
          },
        }),
        now,
      );
      for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
      return s;
    };
    return { L, a, run };
  }
  const move = (stack: string, name: string, before: string, after: string, effect = "widens") =>
    change(stack, name, effect, {
      before_sha256: sha(before),
      after_sha256: sha(after),
      shown: after === "" ? null : after,
    });

  it("a move of the owner address waits the widening row, on the hub and the gate", () => {
    const { L, a, run } = owned();
    const hub = L.put("install.params", K1, fields([move("hub", "OwnerEmail", OWNER, "new@example.test")]), { key: a });
    const gate = L.put("install.params", K1, fields([move("gate", "OwnerEmail", OWNER, "new@example.test")]), {
      key: a,
    });
    const s = run();
    const long = lockRow("root.long").solo_lock_s;
    expect(long).toBe(DAY / 1000);
    expect(decisionOf(s, hub)).toMatchObject({ cls: "root", lock_s: long, status: "locked" });
    expect(decisionOf(s, gate)).toMatchObject({ cls: "root", lock_s: long, status: "locked" });
  });

  it("waits the widening row even when a release classes the owner address a neutral change", () => {
    const json = PARAMS_JSON.replace(/"OwnerEmail": \{\n\s+"class": "keeper",\n\s+"effect": "widens"/g, (m) =>
      m.replace('"widens"', '"neutral"'),
    );
    expect(json).not.toBe(PARAMS_JSON);
    const { L, a, run } = owned(json);
    const p = L.put("install.params", K1, fields([move("hub", "OwnerEmail", OWNER, "new@example.test", "neutral")]), {
      key: a,
    });
    expect(decisionOf(run(), p)).toMatchObject({ cls: "root", lock_s: lockRow("root.long").solo_lock_s });
  });

  it("refuses an owner address that hashes to the empty value (param_owner_required)", () => {
    const { L, a, run } = owned();
    const hub = L.put("install.params", K1, fields([move("hub", "OwnerEmail", OWNER, "")]), { key: a, refused: true });
    const gate = L.put("install.params", K1, fields([move("gate", "OwnerEmail", OWNER, "")]), {
      key: a,
      refused: true,
    });
    const s = run();
    expect(reasonOf(s, hub)).toBe("param_owner_required");
    expect(reasonOf(s, gate)).toBe("param_owner_required");
    expect(signedValue(s, "hub", "OwnerEmail")?.value_sha256).toBe(sha(OWNER));
  });

  it("refuses a genesis that signs the owner address empty", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)], undefined, {
      install: {
        signing_rp_id: RP_ID,
        signing_origin: ORIGIN,
        console_origin: "https://console.wd.example.test",
        authority_bucket: BUCKET,
        release: { version: "1.0.0", release_sha256: RELEASE, kernel_sha256: "b".repeat(64), seq: 1 },
        params: [{ stack: "gate", name: "OwnerEmail", value_sha256: sha(""), shown: "" }],
        accepted_gaps: [],
      },
    });
    const s = fold(L.input(), L.now());
    expect(s.degraded).toBe("genesis_mismatch");
    expect(s.refused.find((r) => r.seq === 0)?.reason).toBe("param_owner_required");
  });

  it("refuses a notice address equal to the signed owner address, either way round (param_notice_is_owner)", () => {
    const { L, a, run } = owned();
    const notice = L.put("install.params", K1, fields([move("hub", "NoticeEmail", "", OWNER)]), {
      key: a,
      refused: true,
    });
    expect(reasonOf(run(), notice)).toBe("param_notice_is_owner");
    // Another address is a notice address; the empty one subscribes nobody and is legitimate.
    const other = L.put("install.params", K1, fields([move("hub", "NoticeEmail", "", "notices@example.test")]), {
      key: a,
    });
    L.wait(DAY + 10 * MIN);
    expect(decisionOf(run(), other)?.status).toBe("applied");
    const owner = L.put("install.params", K1, fields([move("hub", "OwnerEmail", OWNER, "notices@example.test")]), {
      key: a,
      refused: true,
    });
    expect(reasonOf(run(), owner)).toBe("param_notice_is_owner");
    const cleared = L.put("install.params", K1, fields([move("hub", "NoticeEmail", "notices@example.test", "")]), {
      key: a,
    });
    expect(reasonOf(run(), cleared)).toBeUndefined();
  });

  it("refuses the second of two waiting records that move the notice and owner addresses onto one value", () => {
    const { L, a, run } = owned();
    const owner = L.put("install.params", K1, fields([move("hub", "OwnerEmail", OWNER, "same@example.test")]), {
      key: a,
    });
    const notice = L.put("install.params", K1, fields([move("hub", "NoticeEmail", "", "same@example.test")]), {
      key: a,
    });
    L.wait(3 * DAY + 10 * MIN);
    const s = run();
    // The notice move waits an hour and the owner move a day, so the notice move applies first and the owner move fails.
    expect(decisionOf(s, notice)?.status).toBe("applied");
    expect(decisionOf(s, owner)).toMatchObject({ status: "failed", failed: "param_notice_is_owner" });
    expect(signedValue(s, "hub", "OwnerEmail")?.value_sha256).toBe(sha(OWNER));
  });
});

describe("the standalone console switch", () => {
  it("names exactly the edge stack's EdgeEnabled", () => {
    expect(ADMIN_SWITCHES.map((s) => [s.stack, s.name])).toEqual([["edge", "EdgeEnabled"]]);
    expect(isAdminSwitch("edge", "EdgeEnabled")).toBe(true);
    expect(isAdminSwitch("hub", "EdgeEnabled")).toBe(false);
  });

  it("refuses a change to it as param_admin_switch, alone or beside another change, before params.json is read", () => {
    const { L, a, run } = setup();
    const off = change("edge", "EdgeEnabled", "quiets", { after_sha256: sha("no"), shown: "no" });
    const alone = L.put("install.params", K1, fields([off]), { key: a, refused: true });
    expect(reasonOf(run(), alone)).toBe("param_admin_switch");
    const mixed = L.put("install.params", K1, fields([change("hub", "AlertEmail", "widens"), off]), {
      key: a,
      refused: true,
    });
    expect(reasonOf(run(), mixed)).toBe("param_admin_switch");
    // The release this fold holds does not class it at all: the refusal is the switch's, not param_unknown.
    expect(PARAMS_JSON).not.toContain("EdgeEnabled");
  });

  it("refuses a committed switch that names another stack or a different value", () => {
    const { L, a, run } = setup();
    const off = change("edge", "EdgeEnabled", "quiets", { after_sha256: sha("no"), shown: "no" });
    for (const [name, value] of [
      ["wardensec-hub", "no"],
      ["wardensec-edge", "yes"],
    ]) {
      const intent = {
        v: 2,
        target: { kind: "stack", name: name ?? "" },
        release_sha256: RELEASE,
        parameters: { EdgeEnabled: value ?? "" },
      };
      const refused = L.put(
        "install.params",
        K1,
        {
          ...fields([off]),
          deployment_intent: intent,
          deployment_intents_sha256: sha(canon([sha(canon(intent))])),
        },
        { key: a, refused: true },
      );
      expect(reasonOf(run(), refused)).toBe("param_admin_switch");
    }
  });
});

// The genesis seals are the kernel's, keyed by stack and name, refused before a release's params.json is read.
describe("the genesis seals", () => {
  const SEALS = [
    ["hub", "GenesisCommitment"],
    ["hub", "AuthorityGeneration"],
    ["edge", "FirstOperatorEmail"],
    ["base", "BootstrapPrincipalArn"],
  ] as const;

  it("names exactly the four seals", () => {
    expect(GENESIS_SEALS.map((s) => [s.stack, s.name])).toEqual(SEALS);
    expect(isGenesisSeal("hub", "GenesisCommitment")).toBe(true);
    expect(isGenesisSeal("gate", "GenesisCommitment")).toBe(false);
  });

  it("refuses a change to each seal as param_fixed, an empty bootstrap principal too", () => {
    const { L, a, run } = setup();
    for (const [stack, name] of SEALS) {
      const p = L.put("install.params", K1, fields([change(stack, name, "widens")]), { key: a, refused: true });
      expect(reasonOf(run(), p), `${stack}.${name}`).toBe("param_fixed");
    }
    const cleared = L.put(
      "install.params",
      K1,
      fields([change("base", "BootstrapPrincipalArn", "widens", { after_sha256: sha("") })]),
      { key: a, refused: true },
    );
    expect(reasonOf(run(), cleared)).toBe("param_fixed");
    // In a body with other changes the seal still refuses the whole record.
    const mixed = L.put(
      "install.params",
      K1,
      fields([change("hub", "AlertEmail", "widens"), change("edge", "FirstOperatorEmail", "widens")]),
      { key: a, refused: true },
    );
    expect(reasonOf(run(), mixed)).toBe("param_fixed");
  });

  it("cannot be unsealed by a release's params.json that classes a seal as a plain keeper parameter", () => {
    const json = PARAMS_JSON.replace(
      '"wardensec-hub.yaml": {',
      '"wardensec-hub.yaml": {\n      "GenesisCommitment": {"class": "keeper", "effect": "narrows", "because": "x", "public": true},',
    );
    expect(readParamsManifest(JSON.parse(json))?.templates.get("wardensec-hub.yaml")?.get("GenesisCommitment")).toEqual(
      {
        class: "keeper",
        effect: "narrows",
        public: true,
      },
    );
    const bytes = new Uint8Array(Buffer.from(json));
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a], undefined, {
      install: {
        signing_rp_id: RP_ID,
        signing_origin: ORIGIN,
        console_origin: "https://console.wd.example.test",
        authority_bucket: BUCKET,
        release: { version: "1.0.0", release_sha256: RELEASE, kernel_sha256: "b".repeat(64), seq: 1 },
        params: [],
        accepted_gaps: [],
      },
    });
    const p = L.put("install.params", K1, fields([change("hub", "GenesisCommitment", "narrows")]), {
      key: a,
      refused: true,
    });
    const s = fold(
      L.input({
        trust: {
          models: [],
          release: { release_sha256: RELEASE, kernel_sha256: "b".repeat(64), params_sha256: hex(bytes) },
          manifests: new Map([[hex(bytes), bytes]]),
        },
      }),
      L.now(),
    );
    expect(reasonOf(s, p)).toBe("param_fixed");
  });
});

describe("install.params drafted by Install › Parameters", () => {
  const manifest = () => {
    const m = readParamsManifest(JSON.parse(PARAMS_JSON) as Parameters<typeof readParamsManifest>[0]);
    if (m === null) throw new Error("fixture params.json does not read");
    return m;
  };
  const drafted = (s: FoldState, over: Partial<ParamsForm> = {}) => {
    const out = paramsForm(
      s,
      RELEASE,
      manifest(),
      { stack: "hub", name: "NoticeEmail", value: " ops@example.test", before: V0, hours: null, ...over },
      new Set(["hub"]),
    );
    if (!out.ok) throw new Error(out.refusal);
    return { out, fields: JSON.parse(out.fields) as Record<string, Json> };
  };

  it("binds exactly the stack, the name, the hashes before and after and the typed value, and folds to it", () => {
    const { L, a, run } = setup(true, "NoticeEmail");
    const { out, fields } = drafted(run());
    expect(fields).toEqual({
      release_sha256: RELEASE,
      changes: [
        {
          stack: "hub",
          name: "NoticeEmail",
          before_sha256: V0,
          after_sha256: sha(" ops@example.test"),
          // the value exactly as typed, leading space and all: nothing the keeper did not type is signed.
          shown: " ops@example.test",
          effect: "widens",
        },
      ],
      expires: null,
    });
    expect(out.cls).toBe("root");
    const p = L.put("install.params", K1, fields, { key: a });
    expect(decisionOf(run(), p)).toMatchObject({ cls: "root", status: "locked" });
    L.wait(DAY + 10 * MIN);
    expect(signedValue(run(), "hub", "NoticeEmail")).toMatchObject({
      value_sha256: sha(" ops@example.test"),
      shown: " ops@example.test",
      by: p.body_sha256,
    });
  });

  it("refuses a stale before, a wrong effect and a time-boxed change with no expires, in the form and the kernel", () => {
    const { L, a, run } = setup(true, "NoticeEmail");
    expect(
      paramsForm(
        run(),
        RELEASE,
        manifest(),
        { stack: "hub", name: "NoticeEmail", value: "x@example.test", before: h("7"), hours: null },
        new Set(["hub"]),
      ),
    ).toEqual({ ok: false, refusal: "param_stale" });
    const { fields } = drafted(run());
    const changes = fields.changes as Record<string, Json>[];
    const stale = L.put(
      "install.params",
      K1,
      { ...fields, changes: [{ ...changes[0], before_sha256: h("7") }] },
      { key: a, refused: true },
    );
    expect(reasonOf(run(), stale)).toBe("param_stale");
    const wrong = L.put(
      "install.params",
      K1,
      { ...fields, changes: [{ ...changes[0], effect: "neutral" }] },
      { key: a, refused: true },
    );
    expect(reasonOf(run(), wrong)).toBe("wrong_class");
    const gate = { stack: "gate" as const, name: "GateBootstrap", value: "yes", before: EMPTY_SHA256, hours: 4 };
    expect(paramsForm(run(), RELEASE, manifest(), gate, new Set(["gate"]))).toEqual({
      ok: false,
      refusal: "param_unavailable",
    });
    const body = { ...fields, changes: [change("gate", "GateBootstrap", "widens")], expires: iso(L.t + 4 * DAY) };
    const bare = L.put("install.params", K1, { ...body, expires: null }, { key: a, refused: true });
    expect(reasonOf(run(), bare)).toBe("param_expires");
    const ok = L.put("install.params", K1, body, { key: a });
    expect(decisionOf(run(), ok)).toMatchObject({ cls: "root", status: "locked" });
  });
});
