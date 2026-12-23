import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { detectionJson, detectionSources } from "../../tools/detection-manifest.js";
import { KIND_SPECS } from "../normalise/kinds.js";
import { canonicalJson, type Json, parseTemplateStrict } from "../release/canon.js";
import { chartManifests, type DeriveInput, deriveRelease } from "../release/derive/index.js";
import { isTemplate, RELEASE_FILES_V2, TRUST_PATH_FILES } from "../release/files.js";
import { buildFieldTable, fieldsSha256 } from "../rules/custom/fields.js";
import { fieldLines } from "../rules/custom/upgrade.js";
import { Bucket } from "./__fixtures__/stocked.js";
import { GATE_CODES } from "./api.js";
import { decideConsent, type ReleaseFacts } from "./apply/consent.js";
import { adoptedDerivation, DERIVED_PREFIX, derivedKey, gateDelta, targetDerivation } from "./apply/derive.js";

// The gate derives both deltas itself: over the target's templates and the chart's reference render, and over the
// binding adopted release's (cached under gate/derived/). A release whose own manifests lie about what it does is
// GATE_MANIFEST_DISAGREES with both values and needs effective adoption; an unmodelled construct widens; the adopted
// derivation is read from the cache only when it hashes to what the adoption signed.

const ROOT = new URL("../../", import.meta.url);
const read = (rel: string) => readFileSync(new URL(rel, ROOT));
const enc = (s: string) => new TextEncoder().encode(s);
const TEMPLATES = new Map<string, Uint8Array>(
  [...RELEASE_FILES_V2.filter(isTemplate), "wardensec-member.yaml"]
    .filter((f) => existsSync(new URL(`infra/cloudformation/${f}`, ROOT)))
    .map((f) => [f, read(`infra/cloudformation/${f}`)]),
);
const MANIFESTS = chartManifests(fileURLToPath(new URL("charts/wardensec/", ROOT)));
const DECLARED = {
  capabilities: read("tools/__fixtures__/capabilities.golden.json"),
  capabilities_defend: read("tools/__fixtures__/capabilities.defend.golden.json"),
  detection: detectionJson(detectionSources(ROOT)),
};
const ADOPTED_SHA = "a".repeat(64);
const TARGET_SHA = "b".repeat(64);
const input = (over: Partial<DeriveInput> = {}): DeriveInput => ({
  release_sha256: TARGET_SHA,
  templates: TEMPLATES,
  manifests: MANIFESTS,
  declared: DECLARED,
  schema_writes: { authority: 1, config: 1, ledger: 1, state: 1 },
  ...over,
});
const ADOPTED = deriveRelease(input({ release_sha256: ADOPTED_SHA }));

function withHub(change: (resources: Record<string, unknown>) => void): Map<string, Uint8Array> {
  const doc = parseTemplateStrict(TEMPLATES.get("wardensec-hub.yaml") as Uint8Array) as {
    Resources: Record<string, unknown>;
  };
  change(doc.Resources);
  return new Map([...TEMPLATES, ["wardensec-hub.yaml", enc(canonicalJson(doc as unknown as Json))]]);
}

const h = (c: string) => c.repeat(64);
function facts(sha: string, seq: number): ReleaseFacts {
  return {
    release_sha256: sha,
    version: `1.${seq}.0`,
    seq,
    rollback_floor: 1,
    files: new Map(TRUST_PATH_FILES.map((f) => [f, h("1")] as [string, string])),
    schema: { authority: 1, config: 1, ledger: 1, state: 1 },
    reads_min: { authority: 1, config: 1, ledger: 1, state: 1 },
  };
}

describe("D-G10 gate-side derivation", () => {
  it("GATE_MANIFEST_DISAGREES is an install service code", () => {
    expect(GATE_CODES).toContain("GATE_MANIFEST_DISAGREES");
  });

  it("the same release derives no delta and agrees: an active-lane plan", () => {
    const d = gateDelta(ADOPTED.derived, deriveRelease(input()));
    expect(d.delta).toEqual({ widens: false, declared_agrees: true });
    expect(d.capability_delta).toEqual([]);
    expect(d.disagreements).toEqual([]);
  });

  it("a lying manifest: an added grant the release does not declare is GATE_MANIFEST_DISAGREES and needs adoption", () => {
    const templates = withHub((resources) => {
      resources.Sneaky = {
        Type: "AWS::IAM::ManagedPolicy",
        Properties: {
          ManagedPolicyName: "Wardensec-Sneaky",
          PolicyDocument: { Statement: [{ Effect: "Allow", Action: "iam:CreateAccessKey", Resource: "*" }] },
        },
      };
      // Detectors are removed too, and the release still declares them.
      const [filter] =
        Object.entries(resources).find(([, r]) => (r as { Type: string }).Type === "AWS::Logs::MetricFilter") ?? [];
      delete resources[filter as string];
    });
    const target = deriveRelease(input({ templates }));
    const d = gateDelta(ADOPTED.derived, target);
    expect(d.delta).toEqual({ widens: true, declared_agrees: false });
    expect(d.capability_delta).toContain("+ write aws-policy Wardensec-Sneaky iam:CreateAccessKey");
    expect(d.detection_delta.some((l) => l.startsWith("- detector wardensec-hub.yaml "))).toBe(true);
    expect(d.disagreements.map((i) => i.code)).toEqual(["GATE_MANIFEST_DISAGREES"]);
    expect(d.disagreements[0]?.detail).toMatch(
      /^detection\.json templates: declared [0-9a-f]{64}, derived [0-9a-f]{64}$/,
    );
    const r = decideConsent({
      mode: "signed",
      plan: { kind: "stack", stack: "hub" },
      target: facts(TARGET_SHA, 6),
      adopted: facts(ADOPTED_SHA, 5),
      adoptions: [
        {
          body_sha256: null,
          seq: 0,
          version: "1.5.0",
          release_sha256: ADOPTED_SHA,
          release_seq: null,
          rollback: false,
          below_floor: false,
          lane: "effective",
          active_ms: 0,
          effective_at: 0,
        },
      ],
      facts: (sha) => (sha === ADOPTED_SHA ? facts(ADOPTED_SHA, 5) : null),
      running: [facts(ADOPTED_SHA, 5)],
      vouched: () => true,
      index_minimum: 1,
      derived: d.delta,
      param_new: [],
      defend_enabled: false,
      defend_licensed: false,
    });
    expect(r).toMatchObject({ ok: true, needs: ["adoption.effective"], executable: false });
    expect(r.ok && r.reasons).toEqual([
      "the derived delta widens or removes detection",
      "the release's manifests disagree with the install service's derivation",
    ]);
  });

  // the WDC1 field table travels in detection.json; each field a written rule may read is a detection line.
  type BucketFields = (typeof KIND_SPECS)["s3.bucket"]["fields"];
  function detectionWithFields(change: (fields: BucketFields) => BucketFields): Uint8Array {
    const spec = KIND_SPECS["s3.bucket"];
    const table = buildFieldTable({ ...KIND_SPECS, "s3.bucket": { ...spec, fields: change(spec.fields) } });
    const sources = detectionSources(ROOT);
    return detectionJson({ ...sources, fields: { sha256: fieldsSha256(table), lines: fieldLines(table) } });
  }

  it("a release that renames a field a rule may read is a detection shrink, and says which line went", () => {
    const detection = detectionWithFields((fs) =>
      fs.map((f) => (f.path === "Versioning.Status" ? { ...f, path: "Versioning.State" } : f)),
    );
    const d = gateDelta(ADOPTED.derived, deriveRelease(input({ declared: { ...DECLARED, detection } })));
    expect(d.delta).toEqual({ widens: true, declared_agrees: true });
    expect(d.detection_delta).toContain("- rule field s3.bucket Versioning.Status enum one plain");
    expect(d.detection_delta).toContain("+ rule field s3.bucket Versioning.State enum one plain");
  });

  it("a release that only adds a field is no shrink", () => {
    const detection = detectionWithFields((fs) => [
      ...fs,
      { path: "Versioning.Since", cls: "material", spec: { t: "timestamp" } },
    ]);
    const d = gateDelta(ADOPTED.derived, deriveRelease(input({ declared: { ...DECLARED, detection } })));
    expect(d.delta).toEqual({ widens: false, declared_agrees: true });
    expect(d.detection_delta).toEqual(["+ rule field s3.bucket Versioning.Since age_days one plain"]);
  });

  it("holds the field lines inside the kernel's manifest bound", () => {
    const fields = ADOPTED.derived.detection.filter((l) => l.startsWith("rule field "));
    expect(fields.length).toBeGreaterThan(500);
    expect(ADOPTED.derived.detection.length).toBeLessThanOrEqual(4096);
    expect(ADOPTED.derived.detection.every((l) => !l.startsWith("unmodelled:"))).toBe(true);
  });

  it("an unmodelled construct widens, with its line on the warrant", () => {
    const templates = withHub((resources) => {
      resources.Group = { Type: "AWS::IAM::Group", Properties: { Policies: [] } };
    });
    const d = gateDelta(ADOPTED.derived, deriveRelease(input({ templates })));
    expect(d.delta.widens).toBe(true);
    expect(d.capability_delta).toEqual([
      expect.stringMatching(/^\+ unmodelled: aws wardensec-hub\.yaml\/Group AWS::IAM::Group [0-9a-f]{64}$/),
    ]);
  });

  // fix: the subject changed. The cache is never read for an unsigned base, and bytes under gate/derived/ that the gate
  // did not derive are GATE_FOLD_DEGRADED, where before the gate derived again and carried on.
  it("the cache: written once, read back only when it hashes to the signed derived_sha256", async () => {
    const bucket = new Bucket();
    const compute = vi.fn(() => input({ release_sha256: ADOPTED_SHA }));
    const first = await adoptedDerivation(bucket, ADOPTED_SHA, ADOPTED.sha256, compute);
    expect(first).toMatchObject({ ok: true, cached: false, sha256: ADOPTED.sha256 });
    expect(bucket.puts).toEqual([derivedKey(ADOPTED_SHA)]);
    expect(derivedKey(ADOPTED_SHA)).toBe(`${DERIVED_PREFIX}${ADOPTED_SHA}.json`);
    const again = await adoptedDerivation(bucket, ADOPTED_SHA, ADOPTED.sha256, compute);
    expect(again).toMatchObject({ ok: true, cached: true, sha256: ADOPTED.sha256 });
    expect(compute).toHaveBeenCalledTimes(1);
    if (!again.ok) throw new Error("cached");
    expect(again.derived.capabilities).toEqual(ADOPTED.derived.capabilities);

    // A cached file that does not hash to what the adoption signed is not used, and is named: the gate's own
    // write-once put finds other bytes there.
    const poisoned = new Bucket();
    const lying = deriveRelease(
      input({ release_sha256: ADOPTED_SHA, templates: withHub((r) => void delete r.HubRole) }),
    );
    poisoned.objects.set(derivedKey(ADOPTED_SHA), lying.bytes);
    expect(await adoptedDerivation(poisoned, ADOPTED_SHA, ADOPTED.sha256, compute)).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_FOLD_DEGRADED" }],
    });
    // Another release's bytes are never used either.
    const other = new Bucket();
    other.objects.set(derivedKey(ADOPTED_SHA), deriveRelease(input()).bytes);
    expect(await adoptedDerivation(other, ADOPTED_SHA, null, compute)).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_FOLD_DEGRADED" }],
    });

    // The gate's own derivation must be what the keepers signed, or there is no base to judge a delta against.
    expect(await adoptedDerivation(new Bucket(), ADOPTED_SHA, h("9"), compute)).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_MANIFEST_DISAGREES" }],
    });
    // Genesis signs no derived_sha256: the gate derives again rather than trust the cache, and its own earlier
    // write agrees with it.
    const calls = compute.mock.calls.length;
    expect(await adoptedDerivation(bucket, ADOPTED_SHA, null, compute)).toMatchObject({ ok: true, cached: false });
    expect(compute.mock.calls.length).toBe(calls + 1);
  });

  it("a superset planted under gate/derived/ before the install service wrote is never the base (C1)", async () => {
    // A customer-side principal pre-writes the stocked release's derivation with extra write lines.
    const bucket = new Bucket();
    const planted = deriveRelease(
      input({
        release_sha256: ADOPTED_SHA,
        templates: withHub((r) => {
          r.Group = { Type: "AWS::IAM::Group", Properties: { Policies: [] } };
        }),
      }),
    );
    bucket.objects.set(derivedKey(ADOPTED_SHA), planted.bytes);
    // Planning it as a target: the put finds other bytes and says so.
    expect(await targetDerivation(bucket, input({ release_sha256: ADOPTED_SHA }))).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_FOLD_DEGRADED" }],
    });
    // Once adopted with nothing signed, it is never read as the base.
    const compute = vi.fn(() => input({ release_sha256: ADOPTED_SHA }));
    const base = await adoptedDerivation(bucket, ADOPTED_SHA, null, compute);
    expect(base.ok).toBe(false);
    expect(compute).toHaveBeenCalledTimes(1);
  });

  it("the target is derived afresh and stored for the folders that cannot derive", async () => {
    const bucket = new Bucket();
    const r = await targetDerivation(bucket, input());
    if (!r.ok) throw new Error("refused");
    const d = r.derivation;
    expect(bucket.objects.get(derivedKey(TARGET_SHA))).toEqual(d.bytes);
    // The same bytes again are the gate's own: no refusal.
    expect(await targetDerivation(bucket, input())).toMatchObject({ ok: true });
    expect(gateDelta(ADOPTED.derived, d).derived_sha256).toBe(d.sha256);
  });
});
