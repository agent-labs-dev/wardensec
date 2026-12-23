import { gzipSync } from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import { FoldClock } from "../authority/time.js";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { ALICE, consoleHarness } from "../console/__fixtures__/signing.js";
import { objectLine, parseLaneMessage } from "../lane/event.js";
import { type Finding, tidFor } from "../model/index.js";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import { type Estate, HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";
import { TICK_PERIOD_MS } from "./tick.js";

// An administrator set an expiry rule on a bucket the day before the install, and sets one on the same bucket a few
// minutes after the first signature. The first full run reads only the earlier write: history. A change check reads
// the later write from the live-event reader and files it NEW. The next hourly check reads CloudTrail to a point before
// the later write, so it reads the earlier write alone; the one after it reads both. Whatever the order of the first
// full run and the first signature, every run judges from the first signature, the later write stays judged at every
// run after the change check, and the finding page and Findings show it, citing the later write.

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const TIMEOUT = 600_000;
const BUCKET = "ops-config-archive";
let serial = 0;
const uuid = () => `${(++serial).toString(16).padStart(8, "0")}-1c2d-4e3f-8a4b-7e8f9a0b1c2d`;

function expiry(at: number): TrailEvent {
  return {
    eventVersion: "1.09",
    eventID: uuid(),
    eventTime: new Date(at).toISOString(),
    eventName: "PutBucketLifecycleConfiguration",
    eventSource: "s3.amazonaws.com",
    awsRegion: HOME_REGION,
    readOnly: false,
    sourceIPAddress: "198.51.100.40",
    userAgent: "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
    recipientAccountId: HUB,
    userIdentity: {
      type: "AssumedRole",
      principalId: "AROAEXAMPLE9:setup",
      arn: `arn:aws:sts::${HUB}:assumed-role/ops-admin/setup`,
      accountId: HUB,
      accessKeyId: "ASIAADMINSESSION0001",
      sessionContext: {
        sessionIssuer: {
          type: "Role",
          principalId: "AROAEXAMPLE9",
          arn: `arn:aws:iam::${HUB}:role/ops-admin`,
          accountId: HUB,
          userName: "ops-admin",
        },
        attributes: { creationDate: new Date(at).toISOString(), mfaAuthenticated: "false" },
      },
    },
    requestParameters: {
      bucketName: BUCKET,
      LifecycleConfiguration: { Rule: [{ Expiration: { Days: 1 }, Status: "Enabled", ID: "expire-all" }] },
    },
    responseElements: null,
    resources: [{ type: "AWS::S3::Bucket", ARN: `arn:aws:s3:::${BUCKET}`, accountId: HUB }],
  } as TrailEvent;
}

const stamp = (ms: number) =>
  new Date(ms)
    .toISOString()
    .replace(/[-:]/gu, "")
    .replace(/\.\d{3}Z$/u, "Z");
const hourPath = (ms: number) => new Date(ms).toISOString().slice(0, 13).replace(/[-T]/gu, "/");

// The calls as the lane's drain persists them: one object, one line per call, under the state prefix's events/.
function drained(estate: Estate, calls: readonly TrailEvent[]): void {
  const at = estate.clock.now() - MIN;
  const lines = calls.map((e, i) => {
    const p = parseLaneMessage(
      JSON.stringify({
        version: "0",
        id: uuid(),
        "detail-type": "AWS API Call via CloudTrail",
        source: `aws.${e.eventSource.split(".")[0]}`,
        account: HUB,
        time: e.eventTime,
        region: HOME_REGION,
        resources: [],
        detail: e,
      }),
      { accounts: new Set([HUB]), regions: new Set([HOME_REGION]) },
    );
    if (!p.ok) throw new Error(`fixture rejected: ${p.reason}`);
    return objectLine(p.event, { queue: "lane", messageId: `m-${serial}-${i}` });
  });
  const key = `wardensec/${LIVE_INSTANCE}/events/${hourPath(at)}/${stamp(at)}-0a0b0c${(serial % 256).toString(16).padStart(2, "0")}-0000.ndjson.gz`;
  estate.bucket.objects.set(key, gzipSync(Buffer.from(`${lines.join("\n")}\n`, "utf8")));
}

const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

interface Seen {
  readonly label: string;
  readonly watching: string | null;
  readonly row: { state: Finding["state"]; severity: string; history: boolean; cites: string[] } | null;
  readonly page: { readonly head: string; readonly events: string[]; readonly found: boolean };
}

// The day in one order: `signedFirst`, the first signature lands before the first full run starts; else the first full
// run starts five seconds before it and folds it while it runs.
async function day(signedFirst: boolean, earlierCalls = 1) {
  const estate = makeOfflineEstate();
  const L = new Ledger(HUB, LIVE_INSTANCE);
  const deps = {
    authority: () => ledgerSources(L, () => ({})),
    authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
    gateAuthority: () => ledgerSources(L, () => ({})),
    gateClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
  };
  const t0 = estate.clock.now();
  const earlier = Array.from({ length: earlierCalls }, (_, i) => expiry(t0 - 20 * HOUR + i * MIN));
  estate.scenario.history = [...earlier];
  L.t = signedFirst ? t0 - 5_000 : t0 + 5_000;
  const genesis = L.t;
  L.genesis([newKey(keeperId(1))], undefined, {
    license: testLicense({ hub: HUB, issued: L.t - DAY, expires: L.t + 300 * DAY, features: ["watch", "defend"] }),
  });
  const write = expiry(genesis + 3 * MIN);
  let fid = "";
  const seen: Seen[] = [];
  const read = async (label: string, run: Awaited<ReturnType<typeof liveRun>>) => {
    const f = run.artifacts.findings.find((x) => x.rule_id === "V-027" && x.facts.code === "LIFECYCLE_EXPIRY");
    if (f !== undefined) fid = f.finding_id;
    const h = await consoleHarness([], { bucket: estate.bucket, empty: true, edge: true });
    h.clock.now = new Date(estate.clock.now());
    const body = (await h.get(ALICE, `/${fid}`)).body;
    const page = text(body);
    expect(page).toContain("Rule V-027");
    const all = (await h.get(ALICE, "/findings?view=all")).body;
    const at = all.indexOf("data-hourly-found");
    const heading = /<div class="page-title">([\s\S]*?)<\/div>/.exec(body)?.[1] ?? "";
    const head = /objects (Critical|High|Medium|Low|Info) ([a-z ]+)$/u.exec(text(heading).trim());
    seen.push({
      label,
      watching: run.artifacts.manifest?.watching_since ?? null,
      row:
        f === undefined
          ? null
          : {
              state: f.state,
              severity: f.severity.assigned,
              history: f.facts.before_install === true,
              cites: f.evidence.map((e) => e.ref),
            },
      page: {
        head: head === null ? "" : `${head[1]} ${head[2]}`,
        events: [...page.matchAll(/t\/[0-9a-f-]{36}/gu)].map(([ref]) => ref),
        found: at !== -1 && all.slice(at, all.indexOf("</section>", at)).includes(`/${fid}`),
      },
    });
  };
  await read("full", await liveRun(estate, 1, { deps }));
  estate.scenario.history = [...earlier, write];
  estate.clock.advance(13 * MIN);
  drained(estate, [write]);
  const mark = Math.floor(estate.clock.now() / TICK_PERIOD_MS) * TICK_PERIOD_MS;
  const tick = { mark, window: { from: mark - TICK_PERIOD_MS, to: mark }, fresh: 1, last_triggered_mark: null };
  await read("change check", await liveRun(estate, 2, { deps, again: true, profile: "log", tick }));
  estate.clock.advance(20_000);
  const first = await liveRun(estate, 3, { deps, again: true, profile: "log" });
  // The first hourly check reads CloudTrail to a point before the later write; the second past it.
  expect(Date.parse(first.artifacts.manifest?.event_window.to ?? "")).toBeLessThan(Date.parse(write.eventTime));
  await read("first hourly", first);
  estate.clock.advance(7 * MIN);
  const second = await liveRun(estate, 4, { deps, again: true, profile: "log" });
  expect(Date.parse(second.artifacts.manifest?.event_window.to ?? "")).toBeGreaterThan(Date.parse(write.eventTime));
  await read("second hourly", second);
  estate.clock.advance(HOUR);
  await read("next full", await liveRun(estate, 5, { deps, again: true }));
  return { seen, genesis: new Date(genesis).toISOString(), earlier: earlier.map((e) => tidFor(e.eventID)), write };
}

// Each order with one earlier write, and one with thirteen: more than a board row lists of its citations.
for (const [signedFirst, earlierCalls] of [
  [true, 1],
  [false, 1],
  [true, 13],
] as const) {
  const order = signedFirst ? "signed before the first full run starts" : "signed while the first full run runs";
  const calls = earlierCalls === 1 ? "one earlier write" : `${earlierCalls} earlier writes`;
  describe(`an administrator's write after the first signature, ${order}, beside ${calls}`, () => {
    it(
      "every run judges from the first signature; the write stays judged and shown once judged; the earlier write stays history",
      async () => {
        const d = await day(signedFirst, earlierCalls);
        const write = tidFor(d.write.eventID);
        // The first signature is the watch start every run records, whichever ran first.
        for (const s of d.seen) {
          expect({ run: s.label, watching: s.watching }).toEqual({ run: s.label, watching: d.genesis });
        }
        // The first full run read only the earlier writes: history, at info, citing them alone.
        const full = d.seen[0] as Seen;
        expect(full.row).toEqual({ state: "BASELINE", severity: "info", history: true, cites: d.earlier });
        expect(full.page.head).toBe("Info baseline");
        // From the change check on, the row is judged on the later write and cites it, on the board and on its page.
        for (const s of d.seen.slice(1)) {
          expect({ run: s.label, severity: s.row?.severity, history: s.row?.history }).toEqual({
            run: s.label,
            severity: "high",
            history: false,
          });
          expect({ run: s.label, cites: s.row?.cites.includes(write) }).toEqual({ run: s.label, cites: true });
          expect({ run: s.label, head: s.page.head.split(" ")[0] }).toEqual({ run: s.label, head: "High" });
          expect({ run: s.label, shown: s.page.events.includes(write) }).toEqual({ run: s.label, shown: true });
        }
        // Until the next full scan reads it, Findings lists it among what the change checks found since the full scan.
        for (const s of d.seen.slice(1, -1)) {
          expect({ run: s.label, found: s.page.found }).toEqual({ run: s.label, found: true });
        }
        // Told once: NEW at the change check, never NEW again.
        expect(d.seen.filter((s) => s.row?.state === "NEW").map((s) => s.label)).toEqual(["change check"]);
      },
      TIMEOUT,
    );
  });
}
