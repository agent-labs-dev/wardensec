import { describe, expect, it } from "vitest";
import { declaredScannerImage, type ScanCronJob } from "../collectors/k8s/selfcheck.js";
import type { K8sItem } from "../collectors/k8s/types.js";
import { declaredDigest, evaluateDeployment, evaluateTickSchedule, UNSTAMPED } from "./deployment.js";

// Setup-mode. Warden is deployed however the operator already deploys, so the check that its deployment drifted may
// not ask a deploy tool anything: it compares what the cluster's own CronJob declares with what this run is executing.
// `kubectl set image` by hand is then a finding on Argo and off it.

const HUB = "111122223333";
const REGION = "us-west-1";
const A = `sha256:${"a".repeat(64)}`;
const B = `sha256:${"b".repeat(64)}`;
const REPO = "registry.invalid/wardensec";

function cronjob(over: Partial<ScanCronJob> = {}): ScanCronJob {
  return {
    name: "wardensec",
    schedule: "*/5 * * * *",
    suspend: false,
    image: `${REPO}@${A}`,
    node_group: null,
    ...over,
  };
}

function run(over: Partial<Parameters<typeof evaluateDeployment>[0]> = {}) {
  return evaluateDeployment({
    hub_account: HUB,
    home_region: REGION,
    cronjob: cronjob(),
    image_digest_running: A,
    ...over,
  });
}

describe("the deployment is what it was deployed as", () => {
  it("says nothing when the CronJob declares the digest this run is executing", () => {
    const r = run();
    expect(r.signals).toEqual([]);
    expect(r.receipts).toEqual([{ code: "SELF_DRIFT", status: "complete", sentence: null }]);
  });

  // The rendered manifests are always `<IMAGE_REPO>@<IMAGE_DIGEST>`, whatever applied them, so a tag in the cluster
  // means something other than a render wrote it — and what runs tomorrow is not what was reviewed today.
  it("is drift when the declared image is not pinned by digest, whatever is running", () => {
    for (const image of [`${REPO}:latest`, REPO, `${REPO}:v1@sha256:short`, `${REPO}@sha512:${"a".repeat(128)}`]) {
      const r = run({ cronjob: cronjob({ image }) });
      expect(
        r.signals.map((s) => s.subject),
        image,
      ).toEqual(["image_not_pinned"]);
      expect(r.signals[0]?.code).toBe("SELF_DRIFT");
      expect(r.signals[0]?.facts).toEqual({ declared_pinned: false });
      expect(r.receipts[0]?.status, image).toBe("complete");
    }
  });

  it("is drift when the declared digest is not the digest this run is executing", () => {
    const r = run({ cronjob: cronjob({ image: `${REPO}@${B}` }) });
    expect(r.signals.map((s) => s.subject)).toEqual(["image_declared_vs_running"]);
    expect(r.signals[0]).toMatchObject({ code: "SELF_DRIFT", account: HUB, region: REGION });
    expect(r.signals[0]?.facts).toEqual({ declared_pinned: true, matches_running: false });
  });

  // Facts are numbers, booleans and tokens (model/finding.ts FactValue): a digest is neither, and an image reference
  // is estate-written text that never reaches a finding's facts.
  it("puts no image reference and no digest in the facts", () => {
    const facts = run({ cronjob: cronjob({ image: `${REPO}@${B}` }) }).signals[0]?.facts ?? {};
    for (const value of Object.values(facts)) expect(typeof value).toBe("boolean");
  });

  // Three ways the comparison cannot be made. Each owes a receipt, because an empty result is how the lifecycle
  // infers health: silence here would resolve yesterday's drift finding on a run that never looked.
  it("owes an unobserved receipt, and raises nothing, when it could not compare", () => {
    const cases: [string, ReturnType<typeof run>][] = [
      ["no cluster", run({ cronjob: null })],
      ["no scanner container", run({ cronjob: cronjob({ image: null }) })],
      ["own digest unknown", run({ image_digest_running: UNSTAMPED })],
    ];
    for (const [label, r] of cases) {
      expect(r.signals, label).toEqual([]);
      expect(r.receipts.length, label).toBe(1);
      expect(r.receipts[0]?.status, label).toBe("unobserved");
      expect((r.receipts[0]?.sentence ?? "").length, label).toBeGreaterThan(60);
      expect(r.receipts[0]?.code, label).toBe("SELF_DRIFT");
    }
  });

  // An unpinned declaration is reported even when this run does not know its own digest: it is a fact about the
  // deployment, not a comparison.
  it("still reports an unpinned declaration when the run's own digest is unknown", () => {
    const r = run({ cronjob: cronjob({ image: `${REPO}:latest` }), image_digest_running: UNSTAMPED });
    expect(r.signals.map((s) => s.subject)).toEqual(["image_not_pinned"]);
  });

  it("reads a digest off a reference only at the end, where a tag cannot hide one", () => {
    expect(declaredDigest(`${REPO}@${A}`)).toBe(A);
    expect(declaredDigest(`${REPO}:v1@${A}`)).toBe(A);
    expect(declaredDigest(`${REPO}@${A}:latest`)).toBeNull();
    expect(declaredDigest(REPO)).toBeNull();
  });
});

// The collector side: the declared image comes off the item stream the evidence already carries, by container name.
function item(containers: { name: string; image?: string }[]): K8sItem {
  const untrusted: Record<string, string> = {};
  containers.forEach((c, i) => {
    untrusted[`material.template.containers[${i}].name`] = c.name;
    if (c.image !== undefined) untrusted[`material.template.containers[${i}].image`] = c.image;
  });
  return { untrusted } as unknown as K8sItem;
}

describe("the declared image is read by container name", () => {
  it("reads the scanner container wherever it sits in the list", () => {
    expect(declaredScannerImage(item([{ name: "container", image: `${REPO}@${A}` }]))).toBe(`${REPO}@${A}`);
    expect(
      declaredScannerImage(
        item([
          { name: "injected", image: "evil:latest" },
          { name: "container", image: `${REPO}@${A}` },
        ]),
      ),
    ).toBe(`${REPO}@${A}`);
  });

  it("reads absence as absence: another container's image is never the scanner's", () => {
    expect(declaredScannerImage(item([{ name: "injected", image: "evil:latest" }]))).toBeNull();
    expect(declaredScannerImage(item([]))).toBeNull();
    expect(declaredScannerImage(item([{ name: "container" }]))).toBeNull();
  });
});

// The CronJob's schedule is a tick and the cadence lives in config.yaml `scan` (src/run/gate.ts). A cluster left on the
// old daily schedule keeps scanning daily and looks entirely healthy, but the gate then reads a manual request once a
// day, by which time every request has expired: "Run now" does nothing and says nothing. That silence is the whole
// reason this check exists.
describe("the scan CronJob still fires on a tick", () => {
  const tick = (over: Partial<ScanCronJob> = {}) =>
    evaluateTickSchedule({
      hub_account: HUB,
      home_region: REGION,
      cronjob: cronjob(over),
      image_digest_running: A,
    });

  it("raises nothing on the shipped tick", () => {
    const out = tick();
    expect(out.signals).toEqual([]);
    expect(out.receipts).toEqual([{ code: "TICK_SCHEDULE_UNEXPECTED", status: "complete", sentence: null }]);
  });

  it("raises TICK_SCHEDULE_UNEXPECTED on the daily schedule the tick replaced, and says which way it drifted", () => {
    const slow = tick({ schedule: "0 6 * * *" });
    expect(slow.signals.map((x) => x.code)).toEqual(["TICK_SCHEDULE_UNEXPECTED"]);
    expect(slow.signals[0]?.subject).toBe("tick_too_slow");
    expect(slow.signals[0]?.facts).toMatchObject({ tick_period_seconds: 86400, expected_max_seconds: 300 });
    // The quarter-hour tick this release replaced is slow now too: the install service puts the 5-minute one back.
    expect(tick({ schedule: "*/15 * * * *" }).signals[0]?.subject).toBe("tick_too_slow");
  });

  it("names a schedule it cannot read, and one the object does not carry, rather than passing them", () => {
    expect(tick({ schedule: "every so often" }).signals[0]?.subject).toBe("schedule_unreadable");
    expect(tick({ schedule: null }).signals[0]?.subject).toBe("schedule_absent");
  });

  it("holds the check unobserved, never clean, when no resident cluster was listed", () => {
    const out = evaluateTickSchedule({
      hub_account: HUB,
      home_region: REGION,
      cronjob: null,
      image_digest_running: A,
    });
    expect(out.signals).toEqual([]);
    expect(out.receipts[0]?.status).toBe("unobserved");
  });
});
