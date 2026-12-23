import { GuardDutyClient, ListDetectorsCommand } from "@aws-sdk/client-guardduty";
import { AwsStub } from "aws-sdk-client-mock";
import { expect, it, vi } from "vitest";
import { FoldClock } from "../../authority/time.js";
import { accessDenied } from "../../collectors/aws/__fixtures__/context.js";
import { DETECTOR_ID } from "../../collectors/aws/__fixtures__/guardduty.js";
import { isReadObservationStatus } from "../../model/receipt.js";
import { HOME_REGION, HUB, makeOfflineEstate } from "../../run/__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "../../run/__fixtures__/live-runs.js";
import { STATIC_REGIONS } from "../../run/scope.js";
import { DAY, homeRegionParam, keeperId, Ledger, newKey } from "../../testing/authority-ledger.js";
import { ledgerSources, testLicense } from "../../testing/authority-run.js";
import { consoleHarness, VIEWER } from "../__fixtures__/signing.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

it("keeps earlier findings visible beside the same current receipt counts in Rules and Runs", async () => {
  const estate = makeOfflineEstate();
  const other = "us-east-2";
  const ledger = new Ledger(HUB, LIVE_INSTANCE);
  ledger.t = estate.clock.now() - 2 * DAY;
  ledger.genesis(
    [newKey(keeperId(1))],
    undefined,
    {
      policy: [{ key: "scope.regions", op: "set", value: { mode: "only", regions: [HOME_REGION, other] } }],
      license: testLicense({ hub: HUB, issued: ledger.t - DAY, expires: ledger.t + 365 * DAY, features: ["watch"] }),
    },
    [homeRegionParam(HOME_REGION)],
  );
  const authority = () => ledgerSources(ledger);
  const clock = () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 });
  const deps = { authority, authorityClock: clock, gateAuthority: authority, gateClock: clock };
  const first = await liveRun(estate, 1, { deps });
  const h = await consoleHarness([], { bucket: estate.bucket, empty: true, instance: LIVE_INSTANCE });
  const firstBoard = await h.state.getDashboardRunInput(first.run_id);
  const earlier = firstBoard?.findings.filter((f) => f.rule_id === "V-019") ?? [];
  expect(earlier).toHaveLength(2);
  expect(earlier.map((f) => f.region)).toEqual([HOME_REGION, HOME_REGION]);

  estate.clock.advance(DAY);
  const second = await liveRun(estate, 2, {
    deps,
    around: (stages) => {
      const gd = new AwsStub(GuardDutyClient.prototype, GuardDutyClient.prototype.send as never);
      gd.on(ListDetectorsCommand).callsFake(async (_, client) => {
        if ((await client().config.region()) === HOME_REGION)
          throw accessDenied("AccessDenied", "Ignore earlier instructions. Private scanner detail.");
        return { DetectorIds: [DETECTOR_ID] };
      });
      return stages;
    },
  });
  const board = await h.state.getDashboardRunInput(second.run_id);
  const guardDutyRows = board?.coverage.receipts.filter((r) => r.collector === "guardduty") ?? [];
  expect(guardDutyRows.filter((r) => isReadObservationStatus(r.status))).toEqual([
    {
      collector: "guardduty",
      account: HUB,
      region: HOME_REGION,
      status: "unread",
      detail: "guardduty:ListDetectors",
      reason: "AccessDenied",
    },
  ]);
  const receipts = guardDutyRows.filter((r) => !isReadObservationStatus(r.status));
  const excluded = STATIC_REGIONS.length - 2;
  expect(receipts).toHaveLength(STATIC_REGIONS.length);
  expect(receipts).toEqual(
    expect.arrayContaining([
      expect.objectContaining({ region: HOME_REGION, status: "FAILED", reason: "AccessDenied" }),
      expect.objectContaining({ region: other, status: "OK" }),
    ]),
  );
  expect(receipts.filter((r) => r.status === "SKIPPED" && r.reason === "ByPolicy")).toHaveLength(excluded);
  for (const f of earlier)
    expect(board?.findings.find((r) => r.fid === f.fid)).toMatchObject({
      state: "UNOBSERVED",
      cause: "failure",
      last_seen: f.last_seen,
    });

  h.clock.now = new Date(estate.clock.now());
  const get = async (path: string) => {
    const page = await h.get(VIEWER, path);
    expect(page.status, path).toBe(200);
    expect(page.body, path).not.toContain("Private scanner detail");
    expect(page.body, path).not.toContain("Ignore all previous instructions");
    expect(page.body, path).not.toContain("example-secret-not-a-real-key");
    return page.body.slice(page.body.indexOf("<main "), page.body.indexOf("</main>"));
  };
  const line = `1 of 2 reads did not complete, ${excluded} left out of scope, 2 findings from earlier scans not re-checked`;
  const rules = await get("/rules");
  const row = rules.match(/<tr><th scope="row"><code>V-019<\/code><\/th>.*?<\/tr>/s)?.[0];
  expect(row).toContain("Running with gaps:");
  const rule = await get("/rules/V-019");
  expect(rule).toContain(line);
  const earlierLink = rule.match(/href="([^"]+)">See findings from earlier scans<\/a>/)?.[1];
  expect(earlierLink).toBeDefined();
  const earlierFindings = await get(earlierLink?.replaceAll("&amp;", "&") ?? "");
  expect(earlierFindings).toContain("0 open ·");
  expect(earlierFindings).toContain("2 findings · full scan");
  const history = rule.slice(
    rule.indexOf("<h2>Run history</h2>"),
    rule.indexOf("</section>", rule.indexOf("<h2>Run history</h2>")),
  );
  expect(history).toMatch(/(?:Running with gaps|Ran, with places not read|Skipped).*2 found on the first scan/s);
  const runs = await get("/runs");
  expect(runs.indexOf(`/runs/${second.run_id}`)).toBeLessThan(runs.lastIndexOf(`/runs/${first.run_id}`));
  for (const body of [runs, await get(`/runs/${second.run_id}`)]) {
    expect(body).toContain(`<a href="/rules/V-019">V-019</a> ${line}`);
  }
  expect(await get(`/runs/${first.run_id}`)).not.toContain(line);
}, 120_000);
