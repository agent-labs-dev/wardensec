import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { settingMatches } from "../applier/starting-state.js";
import type { InstallParams, ParamsManifest } from "../authority/kernel/kinds/install-params.js";
import { planStackSetting } from "../console/authority/deployment-setting.js";
import { carriedDerive, carriedDrift, keeperRestores, signedState } from "../gate/apply/carry.js";
import { canonTemplate, parseTemplateStrict } from "../release/canon.js";
import { evaluateConditions } from "../release/cfn-values.js";
import type { VerifiedRelease } from "../release/verify.js";
import { HUB_DEPLOYMENT_ARCHIVES } from "./deployment-intent.js";
import { resolveParam } from "./param-sources.js";
import { installedParameterControl, listedParameter, supportsParameterValue } from "./parameter-changes.js";
import { NO_TRAIL_GROUP } from "./trail-group.js";

const sha = (v: string | Uint8Array) => createHash("sha256").update(v).digest("hex");
const group = "/aws/cloudtrail/hub";
const scope = { account: "111122223333", region: "eu-west-1", installId: "abcdefgh" };
const releaseHash = "a".repeat(64);
const live = {
  InstallId: scope.installId,
  Release: "1.0.0",
  TrailLogGroupName: NO_TRAIL_GROUP,
  TrailLogGroupInAccount: "false",
};
const setting: InstallParams = {
  changes: [
    {
      stack: "hub",
      name: "TrailLogGroupName",
      shown: group,
      before_sha256: sha(NO_TRAIL_GROUP),
      after_sha256: sha(group),
      effect: "quiets",
    },
  ],
  release_sha256: releaseHash,
  expires_ms: null,
};

const flagChange = {
  stack: "hub",
  name: "TrailLogGroupInAccount",
  shown: "true",
  before_sha256: sha("false"),
  after_sha256: sha("true"),
  effect: "quiets",
} as const;

it.each(["local", "cross-account"])(
  "binds a %s trail group in the signed console intent and independent applier",
  (location) => {
    const local = location === "local";
    const current = { ...live, TrailLogGroupName: local ? NO_TRAIL_GROUP : "/archive/trail" };
    const first = setting.changes[0];
    if (!first) throw new Error("missing group change");
    const nameChange = { ...first, before_sha256: sha(current.TrailLogGroupName) };
    const signed = { ...setting, changes: local ? [nameChange, flagChange] : [nameChange] };
    const stackId = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-hub/id`;
    const name = "wardensec-hub.yaml";
    const bytes = Buffer.from(
      JSON.stringify({
        Parameters: Object.fromEntries(Object.keys(live).map((k) => [k, { Type: "String" }])),
        Resources: {},
      }),
    );
    const hash = sha(canonTemplate(bytes));
    const release = {
      release_sha256: releaseHash,
      text: {
        release: live.Release,
        canon: [{ name, sha256: hash }],
        files: [
          { name, sha256: sha(bytes), bytes: bytes.length },
          ...Object.values(HUB_DEPLOYMENT_ARCHIVES).map((name) => ({ name, sha256: sha(name) })),
        ],
      },
    } as unknown as VerifiedRelease;
    const review = (choice: InstallParams) =>
      planStackSetting(
        {
          stackId,
          stackStatus: "UPDATE_COMPLETE",
          parameters: Object.entries(current).map(([key, value]) => ({ key, value })),
        },
        scope,
        release,
        choice,
        bytes,
      );
    const intent = review(signed);
    if (!intent) throw new Error("no signed review");
    const expected = { ...current, TrailLogGroupName: group, TrailLogGroupInAccount: String(local) };
    expect(intent.parameters).toEqual(expected);
    const matches = (parameters: Record<string, string>, changes: InstallParams["changes"] = signed.changes) =>
      settingMatches(
        { stack_id: stackId, template_sha256: hash, parameters: current },
        { ...intent, parameters },
        hash,
        changes,
      );
    expect(matches(expected)).toBe(true);
    expect(matches({ ...expected, TrailLogGroupInAccount: String(!local) })).toBe(false);
    expect(matches({ ...current, TrailLogGroupInAccount: "true" }, [flagChange])).toBe(false);
    expect(review({ ...signed, changes: [flagChange] })).toBeNull();
    for (const invalid of ["aws/forbidden", "arn:aws:logs:eu-west-1:111122223333:log-group:trail"]) {
      const forged = {
        ...signed,
        changes: [{ ...nameChange, shown: invalid, after_sha256: sha(invalid) }, ...signed.changes.slice(1)],
      };
      expect(matches({ ...expected, TrailLogGroupName: invalid }, forged.changes)).toBe(false);
      expect(review(forged)).toBeNull();
    }
    expect(matches({ ...expected, TrailLogGroupName: "/other" })).toBe(false);
    expect(matches({ ...expected, Release: "other" })).toBe(false);
  },
);

it("reconciles the signed group and both filters and alarms without resetting the flag to genesis", () => {
  const params = (by: string | null, flag = "false") =>
    signedState(
      [
        {
          stack: "hub",
          name: "TrailLogGroupInAccount",
          shown: flag,
          value_sha256: sha(flag),
          by: flag === "true" ? by : null,
          until_ms: null,
        },
        { stack: "hub", name: "TrailLogGroupName", shown: group, value_sha256: sha(group), by, until_ms: null },
      ],
      "hub",
    );
  const state = params("b".repeat(64), "true");
  const remote = params("c".repeat(64));
  expect(carriedDerive(remote, live, new Map())("TrailLogGroupInAccount")).toEqual({ ok: true, value: "false" });
  expect(carriedDrift(remote, { ...live, TrailLogGroupName: group }, "hub")).toEqual([]);
  const restorations = keeperRestores(state, live, "hub", (name) => name === "TrailLogGroupName", {}, new Map());
  expect(keeperRestores(state, live, "hub", () => true, {}, new Map())).toEqual({
    TrailLogGroupName: group,
    TrailLogGroupInAccount: "true",
  });
  const flag = carriedDerive(state, live, new Map())("TrailLogGroupInAccount");
  expect(flag).toEqual({ ok: true, value: "true" });
  expect(restorations).toEqual({ TrailLogGroupName: group });
  expect(params(null).get("TrailLogGroupInAccount")?.shown).toBe("false");
  const refs = { ...live, ...restorations, TrailLogGroupInAccount: flag.ok ? flag.value : "" };
  expect(carriedDrift(state, refs, "hub")).toEqual([]);
  const hub = parseTemplateStrict(
    readFileSync(new URL("../../infra/cloudformation/wardensec-hub.yaml", import.meta.url)),
  );
  const template = hub as Parameters<typeof evaluateConditions>[0];
  const resources = template.Resources as Record<string, { Condition?: string; Properties?: Record<string, unknown> }>;
  const trail = Object.values(resources).filter((r) => r.Condition === "TrailInAccount");
  expect(trail.map((r) => r.Properties?.AlarmName ?? r.Properties?.FilterName).sort()).toEqual([
    "wardensec-error-burst",
    "wardensec-error-burst",
    "wardensec-unexpected-write",
    "wardensec-unexpected-write",
  ]);
  const condition = (template.Conditions as typeof template).TrailInAccount;
  if (!condition) throw new Error("missing trail condition");
  for (const [values, expected] of [
    [live, false],
    [refs, true],
  ] as const)
    expect(
      evaluateConditions({ Conditions: { TrailInAccount: condition } }, { refs: values, getAtts: {}, pseudo: {} })
        .TrailInAccount,
    ).toBe(expected);
});

it("accepts only bare group names and keeps the location out of standalone controls", () => {
  expect(installedParameterControl("hub", "TrailLogGroupInAccount")).toBe(false);
  for (const v of [
    "",
    "aws/reserved",
    "arn:aws:logs:eu-west-1:111122223333:log-group:org",
    "x".repeat(59),
    "a*",
    "a b",
  ])
    expect(supportsParameterValue("hub", "TrailLogGroupName", v), v).toBe(false);
  for (const v of [NO_TRAIL_GROUP, group, "a".repeat(58)])
    expect(supportsParameterValue("hub", "TrailLogGroupName", v)).toBe(true);
});

it("admits a trail location only in the signed group change, including in the parameter source", () => {
  const name = "TrailLogGroupInAccount";
  const groupName = "TrailLogGroupName";
  const spec = { class: "keeper", effect: "quiets", public: true } as const;
  const manifest: ParamsManifest = {
    time_boxed: [],
    templates: new Map([
      [
        "wardensec-hub.yaml",
        new Map([
          [name, spec],
          [groupName, spec],
        ]),
      ],
    ]),
  };
  const batch = [...setting.changes, flagChange];
  expect(listedParameter(manifest, "hub", groupName)).toBe(true);
  expect(listedParameter(manifest, "hub", name)).toBe(false);
  expect(listedParameter(manifest, "hub", name, [flagChange])).toBe(false);
  expect(listedParameter(manifest, "hub", name, [{ ...flagChange, stack: "edge", name: groupName }, flagChange])).toBe(
    false,
  );
  expect(listedParameter(manifest, "hub", name, batch)).toBe(true);
  const env = {
    context: { accountId: scope.account, region: scope.region },
    outputs: {},
    estate: { "logs.trailLogGroupInAccount": { ok: true, value: "false" } as const },
    docs: {},
    release: {},
  };
  expect(resolveParam(name, { ...env, keeper: {} })).toEqual({ ok: true, value: "false" });
  expect(resolveParam(name, { ...env, keeper: { trailLogGroupInAccount: "true" } })).toMatchObject({ ok: false });
  for (const location of ["true", "false"] as const) {
    const keeper = { trailLogGroupName: group, trailLogGroupInAccount: location };
    expect(resolveParam(name, { ...env, keeper })).toEqual({ ok: true, value: location });
    expect(resolveParam(groupName, { ...env, keeper })).toEqual({ ok: true, value: group });
  }
});
