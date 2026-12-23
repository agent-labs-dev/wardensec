import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { EVIDENCE_KINDS, type EventRecord, KIND_COLLECTOR } from "../../model/index.js";
import { COLLECTOR_PLACEMENT } from "../../run/scope.js";
import { ACCOUNT, baseInput, OTHER_ACCOUNT, REGION, REGION2, receipt } from "../__fixtures__/estate.js";
import { FUNDS_KEY_H, SIGNER_H, takeoverEstate, warmSigners } from "../__fixtures__/V-005.js";
import { newNetworkEstate } from "../__fixtures__/V-017a.js";
import { LISTER_H, call as parameterCall, warmStores } from "../__fixtures__/V-018.js";
import { call, TRAINER_H, warmCompute } from "../__fixtures__/V-026.js";
import { ALICE_H, destinationHistory, historyAggregates, stolenKeyEstate } from "../__fixtures__/V-043.js";
import { V017A } from "../core/V-017a.js";
import { V018 } from "../core/V-018.js";
import { V026 } from "../core/V-026.js";
import { V043 } from "../core/V-043.js";
import { V005 } from "../crypto/V-005.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { factKey, factScopes, historyScopes, regionalHistory, regionNoveltyHistory } from "./scope.js";

it.each([...EVIDENCE_KINDS, "s3.bucket_location", "cloudfront", "route53"] as const)(
  "joins %s in the scope of its source",
  (kind) => {
    const scope = factScopes[kind];
    const collector =
      kind === "cloudfront" || kind === "route53" ? kind : kind === "s3.bucket_location" ? null : KIND_COLLECTOR[kind];
    const placement = collector === null ? null : COLLECTOR_PLACEMENT[collector];
    const global = placement === "global" || placement === "org" || collector === "s3";
    const sourceRegion = placement === "global" || placement === "org" ? "global" : REGION;
    expect(scope).toBe(global ? "account" : placement === "cluster" ? "cluster" : "region");
    const index = new Map([[factKey(kind, ACCOUNT, sourceRegion, "resource", "cluster-a"), kind]]);
    expect(index.get(factKey(kind, ACCOUNT, REGION, "resource", "cluster-a"))).toBe(kind);
    expect(index.has(factKey(kind, ACCOUNT, REGION2, "resource", "cluster-a"))).toBe(scope === "account");
    expect(index.has(factKey(kind, OTHER_ACCOUNT, REGION, "resource", "cluster-a"))).toBe(false);
    if (global) expect(index.has(factKey(kind, ACCOUNT, undefined, "resource"))).toBe(true);
    expect(index.has(factKey(kind, ACCOUNT, REGION, "resource", "cluster-b"))).toBe(scope !== "cluster");
  },
);

it("refuses a join on an undeclared fact", () => {
  expect(() => factKey("unlisted" as never, ACCOUNT, REGION, "resource")).toThrow(/Missing scope/);
});

it("declares the baseline and maturity scope of each rule that reads retained counters", () => {
  const root = fileURLToPath(new URL("../", import.meta.url));
  const sources = readdirSync(root, { recursive: true, encoding: "utf8" }).filter(
    (path) => /\/V-[\da-z]+\.ts$/.test(path) && !path.startsWith("__fixtures__"),
  );
  const readers = sources
    .filter((path) =>
      /ctx\.aggregates|regionalHistory\(ctx|kmsKeySignedRecently\(/.test(readFileSync(root + path, "utf8")),
    )
    .map((path) => path.split("/").pop()?.replace(".ts", ""))
    .sort();
  expect(readers).toEqual(Object.keys(historyScopes).sort());
  const history = warmCompute(10),
    ctx = { scoped_history: { [`${ACCOUNT}|${REGION2}`]: history } };
  for (const rule of Object.keys(historyScopes) as (keyof typeof historyScopes)[]) {
    expect(regionalHistory(ctx, rule, ACCOUNT, REGION)).toBeNull();
    expect(regionalHistory(ctx, rule, ACCOUNT, REGION2)).toBe(history);
    expect(regionalHistory(ctx, rule, OTHER_ACCOUNT, REGION2)).toBeNull();
  }
  expect(regionNoveltyHistory(ctx, ACCOUNT)?.daily).toEqual(history.daily);
  expect(regionNoveltyHistory(ctx, OTHER_ACCOUNT)).toBeNull();
});

it("keeps the signing threshold local when a busier Region is read on the same days", () => {
  const aggregates = warmSigners(10);
  for (const day of Object.values(aggregates.daily)) {
    day.drained[`${ACCOUNT}|${REGION2}|sign`] = 1;
    day.key_signer[`${FUNDS_KEY_H}|${SIGNER_H}:${ACCOUNT}:${REGION2}`] = 100;
  }
  const result = runEngine(
    [V005],
    buildRuleCtx(RuleCtxInput.parse(baseInput({ ...takeoverEstate(), aggregates }))),
    "detect",
  );
  expect(result.findings.find((f) => f.facts.code === "SIGN_VOLUME_SPIKE")?.facts.daily_mean).toBe(10);
});

it("distinguishes local Bedrock history, foreign history and an upgrade still learning", () => {
  const history = warmCompute(10);
  const empty = warmCompute(10);
  for (const day of Object.values(empty.daily)) day.bedrock_principals = {};
  const event: EventRecord = call("bedrock", "CreateFoundationModelAgreement", { principal_h: TRAINER_H });
  const run = (local?: typeof history) =>
    runEngine(
      [V026],
      buildRuleCtx(
        RuleCtxInput.parse(
          baseInput({
            aggregates: history,
            scoped_history: {
              [`${ACCOUNT}|${REGION2}`]: history,
              ...(local ? { [`${ACCOUNT}|${REGION}`]: local } : {}),
            },
            events: [event],
            receipts: [receipt("cloudtrail-events")],
          }),
        ),
      ),
      "detect",
    ).findings;
  expect(run(history)).toHaveLength(0);
  expect(run(empty)[0]).toMatchObject({ state: "NEW", facts: { code: "MODEL_ACCESS_NEW", baseline_days: 10 } });
  expect(run()[0]).toMatchObject({ state: "LEARNING", facts: { baseline_days: 0 } });
});

it("does not identify a principal from the network history of another Region", () => {
  const { aggregates, events } = newNetworkEstate();
  if (!aggregates) throw Error("missing network history");
  const check = (region: string) =>
    runEngine(
      [V017A],
      buildRuleCtx(
        RuleCtxInput.parse(
          baseInput({
            aggregates,
            events,
            scoped_history: { [`${ACCOUNT}|${region}`]: aggregates },
          }),
        ),
      ),
      "detect",
    ).findings.filter((f) => f.facts.code === "PRINCIPAL_NEW_NETWORK");
  expect(check(REGION)).toHaveLength(1);
  expect(check(REGION2)).toHaveLength(0);
});

it("learns a parameter path read only in the caller's Region", () => {
  const aggregates = warmStores(10);
  const empty = warmStores(10);
  for (const d of Object.values(empty.daily)) d.principal_event = {};
  const events = [
    parameterCall("ssm", "GetParametersByPath", { principal_h: LISTER_H, request: { withDecryption: true } }),
  ];
  const check = (knownHere: boolean) =>
    runEngine(
      [V018],
      buildRuleCtx(
        RuleCtxInput.parse(
          baseInput({
            events,
            aggregates,
            scoped_history: {
              [`${ACCOUNT}|${REGION}`]: knownHere ? aggregates : empty,
              [`${ACCOUNT}|${REGION2}`]: aggregates,
            },
          }),
        ),
      ),
      "detect",
    ).findings.filter((f) => f.facts.code === "PARAMETER_PATH_DECRYPT");
  expect(check(true)).toHaveLength(0);
  expect(check(false)[0]).toMatchObject({ state: "NEW", facts: { baseline_days: 10 } });
});

it("judges first use in a Region across one account and leaves other novelty local", () => {
  const input = stolenKeyEstate();
  const history = historyAggregates();
  const check = (account: string, dest?: typeof history) =>
    runEngine(
      [V043],
      buildRuleCtx(
        RuleCtxInput.parse({
          ...input,
          scoped_history: { [`${account}|${REGION}`]: history, ...(dest ? { [`${account}|${REGION2}`]: dest } : {}) },
        }),
      ),
      "detect",
    ).findings;
  const destination = destinationHistory(history);
  const novelty = (dest?: typeof history) => check(ACCOUNT, dest).filter((f) => f.facts.check === "NEW_REGION");
  expect(novelty()).toHaveLength(0);
  expect(novelty(destination)).toHaveLength(1);
  const day = Object.values(destination.daily)[0];
  if (!day) throw Error("missing history day");
  day.principal_regions[`${ALICE_H}|${REGION2}`] = 1;
  day.principal_event[`${ALICE_H}|ListBuckets`] = 1;
  expect(novelty(destination)).toHaveLength(0);
  expect(check(ACCOUNT).filter((f) => f.region === REGION2 && f.facts.check === "NEW_UA_CLASS")).toHaveLength(0);
  expect(check(OTHER_ACCOUNT)).toHaveLength(0);
});
