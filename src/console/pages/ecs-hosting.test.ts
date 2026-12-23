import { describe, expect, it } from "vitest";
import {
  ECS_ADMISSION_LINE,
  ECS_AUDIT_LINE,
  ECS_DECOY_LINE,
  ECS_KUBERNETES_LINE,
  ECS_NETWORK_LINE,
  ECS_NOT_THERE_HEADING,
  ECS_NOT_THERE_LINES,
  ECS_PREVIEW_LINE,
  ECS_SCAN_LINE,
  ECS_SCHEDULE_WORDS,
  ECS_ZONE_LINE,
} from "../../model/hosting-words.js";
import { baselineFacts } from "../../posture/__fixtures__/posture.js";
import { assuranceOf, assuranceText } from "../../posture/assurance.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { declaredLinesOf } from "../../run/digest.js";
import { EKS_ONLY_SENTENCES } from "../__fixtures__/eks-only-sentences.js";
import { ALICE, consoleHarness, HIGH, seedBoard, VIEWER } from "../__fixtures__/signing.js";
import { firstRunWords, nextRunWords } from "../freshness.js";
import { screenText } from "../words/plain.js";
import { assuranceBlock, assurancePageBody } from "./assurance.js";
import { coveragePart } from "./coverage.js";

const text = (body: string) => screenText(body);
const mustNotSay = (what: string, body: string) => {
  const seen = text(body);
  for (const s of EKS_ONLY_SENTENCES) expect(seen, `${what} says "${s}" on ECS`).not.toContain(text(s));
};

const ECS_FACTS = baselineFacts({
  hosting: "ecs",
  audit_log: null,
  node: { signed_dedicated: null, live_dedicated: null },
});
// The worst case for the rows: an install whose live reads, if they were taken at face value, are an EKS install's.
const ECS_FACTS_WITH_EKS_READS = baselineFacts({
  hosting: "ecs",
  audit_log: { signed: "on", live: "off" },
  node: { signed_dedicated: true, live_dedicated: false },
});

async function consoleOn(hosting: "ecs" | undefined) {
  const h = await consoleHarness([HIGH], { empty: true });
  h.deps.config = { ...h.deps.config, ...(hosting === undefined ? {} : { hosting }) };
  // On ECS the console is built with no Kubernetes reader (console/command.ts); on EKS the harness has none either, so the
  // setup row's words differ only by the hosting.
  await seedBoard(h.state, [HIGH], { declared_lines: declaredLinesOf([], hosting) });
  return h;
}

describe("the assurance panel on an ECS install", () => {
  it("says what stands in place of the cluster audit log and the node group, and never that they are not read", () => {
    for (const facts of [ECS_FACTS, ECS_FACTS_WITH_EKS_READS]) {
      const rows = assuranceOf(facts);
      const audit = rows.find((r) => r.id === "cluster_audit_log");
      const node = rows.find((r) => r.id === "node");
      expect(audit).toMatchObject({ value: "ecs_record", drift: false, step_up: null, since: null });
      expect(audit?.unread).toBeUndefined();
      expect(audit?.attacker_needs).toContain(ECS_AUDIT_LINE);
      expect(audit?.attacker_needs).toContain(
        "An account administrator can still start a changed task before that page.",
      );
      expect(node).toMatchObject({ value: "fargate", drift: false, step_up: null });
      expect(node?.unread).toBeUndefined();
      expect(node?.attacker_needs).toContain("Fargate makes no attestation claim.");
      // Nothing of the panel reads "not read" for a thing that cannot be read on ECS.
      expect(assuranceText(rows).join("\n")).not.toContain("Cluster audit log (not read)");
      expect(assuranceText(rows).join("\n")).not.toContain("Scanner nodes (not read)");
      mustNotSay("the assurance rows", assuranceText(rows).join("\n"));
    }
  });

  it("is what it was on EKS: the same rows, word for word, when the facts name no hosting", () => {
    const eks = assuranceOf(baselineFacts());
    expect(eks.find((r) => r.id === "cluster_audit_log")?.label).toBe("Cluster audit log");
    expect(eks.find((r) => r.id === "node")?.label).toBe("Scanner nodes");
    expect(
      assuranceOf(baselineFacts({ audit_log: { signed: "on", live: "on" } })).find((r) => r.id === "cluster_audit_log")
        ?.attacker_needs,
    ).toContain("A deleted admission policy is seen in minutes");
    expect(
      assuranceOf(baselineFacts({ node: { signed_dedicated: true, live_dedicated: false } })).find(
        (r) => r.id === "node",
      )?.attacker_needs,
    ).toContain("The scanner shares nodes with your workloads.");
  });

  it("is drawn on /assurance and in the Install page's block, with none of EKS's sentences", async () => {
    const h = await consoleOn("ecs");
    h.deps.assurance = async () => ECS_FACTS;
    const page = (await h.get(VIEWER, "/assurance")).body;
    expect(text(page)).toContain("Record of changes to Warden's runtime");
    expect(text(page)).toContain(text(ECS_AUDIT_LINE));
    mustNotSay("/assurance", page);
    const block = assuranceBlock(assuranceOf(ECS_FACTS));
    expect(block).toContain("Where the scanner runs");
    mustNotSay("the Health block", block);
    mustNotSay("the page body", assurancePageBody(assuranceOf(ECS_FACTS_WITH_EKS_READS)));
  });
});

describe("the coverage lines of an ECS install", () => {
  it("say, under their own heading, each thing Warden's runtime does not have there, and nothing else is added to EKS", () => {
    const lines = declaredLinesOf(["s3-control — 1 of 3 reads declared not made."], "ecs");
    expect(lines).toEqual([
      "s3-control — 1 of 3 reads declared not made.",
      ECS_NOT_THERE_HEADING,
      ...ECS_NOT_THERE_LINES,
    ]);
    expect(declaredLinesOf(["a", "b"], undefined)).toEqual(["a", "b"]);
    // The board keeps to its forty lines whatever the digest brought: the ECS lines are kept, the rest is cut.
    const crowded = declaredLinesOf(
      Array.from({ length: 60 }, (_, i) => `line ${i}`),
      "ecs",
    );
    expect(crowded).toHaveLength(40);
    expect(crowded.slice(-ECS_NOT_THERE_LINES.length)).toEqual([...ECS_NOT_THERE_LINES]);
  });

  it("are the plan's lines: no admission control, no network policy, no Kubernetes audit, scans every 5 minutes", () => {
    expect(ECS_ADMISSION_LINE).toContain("has no admission control");
    expect(ECS_ADMISSION_LINE).toContain(
      "pages within minutes if anyone else registers, changes, schedules or runs one, or starts one with a changed command, in the Region Warden runs in",
    );
    // The watchers stand in the hub's Region alone; elsewhere the roles' trust refuses the task instead.
    expect(ECS_ADMISSION_LINE).toContain("no task in another Region can use its roles");
    expect(ECS_ADMISSION_LINE).toContain("An account administrator can still start a changed task before that page.");
    expect(ECS_NETWORK_LINE).toContain("no Kubernetes network policy");
    expect(ECS_NETWORK_LINE).toContain("DNS lookups are not filtered");
    expect(ECS_AUDIT_LINE).toContain("not a Kubernetes audit log");
    expect(ECS_KUBERNETES_LINE).toContain("Watch reads EKS settings through AWS APIs");
    expect(ECS_KUBERNETES_LINE).toContain(
      "Approved readers can read Kubernetes objects in this account during full scans",
    );
    expect(ECS_KUBERNETES_LINE).toContain("no EKS audit logs or in-cluster enforcement");
    expect(ECS_DECOY_LINE).toBe(
      "ECS supports decoys with keeper approval. Email, pager, Slack and signed webhooks work on both hostings.",
    );
    expect(ECS_DECOY_LINE).toContain("Slack and signed webhooks work on both hostings");
    expect(ECS_ZONE_LINE).toContain("One zone");
    expect(ECS_PREVIEW_LINE).toBe("One worker previews custom rules on stored data.");
    expect(ECS_SCAN_LINE).toBe(
      "Scheduled change scans run every 5 minutes alongside continuous live-event monitoring.",
    );
  });

  it("render in the coverage part itself, under the heading, and only when the board carries them", () => {
    const board = (lines: string[]) =>
      sweepDashboardInput(DashboardInput.parse({ ...dashboardInput(), declared_lines: lines }));
    const html = text(coveragePart(board(declaredLinesOf([], "ecs"))));
    expect(html).toContain(text(ECS_NOT_THERE_HEADING));
    for (const line of ECS_NOT_THERE_LINES) expect(html, line).toContain(text(line));
    mustNotSay("the coverage part", html);
    expect(text(coveragePart(board(declaredLinesOf([], undefined))))).not.toContain(text(ECS_ADMISSION_LINE));
  });
});

describe("the Install page on an ECS install", () => {
  it("says where Warden runs and what is not there, and offers no node group, delivery or secrets controller", async () => {
    const h = await consoleOn("ecs");
    const body = (await h.get(VIEWER, "/install")).body;
    expect(body).toContain('data-hosting="ecs"');
    for (const line of ECS_NOT_THERE_LINES) expect(text(body), line).toContain(text(line));
    expect(body).not.toContain('data-param="NodeGroupName"');
    expect(body).not.toContain('data-param="GitopsServiceAccount"');
    expect(body).not.toContain('data-param="EsoServiceAccount"');
    mustNotSay("the Install page", body);
  });

  it("offers no access-entry check, speaks of the task it runs in, and keeps both on EKS", async () => {
    const ecs = text((await (await consoleOn("ecs")).get(VIEWER, "/install")).body);
    const eks = text((await (await consoleOn(undefined)).get(VIEWER, "/install")).body);
    expect(eks).toContain("Clusters accept access entries");
    expect(ecs).not.toContain("Clusters accept access entries");
    expect(ecs).toContain("from inside the task it runs in");
    expect(eks).toContain("from inside the cluster it runs in");
    expect(ecs).not.toContain(text("Relied on in your cluster, not installed by Warden"));
    expect(eks).toContain(text("Relied on in your cluster, not installed by Warden"));
  });

  it("says in Settings that Warden runs in no EKS cluster, and keeps the EKS sentence there", async () => {
    const ecs = text((await (await consoleOn("ecs")).get(VIEWER, "/settings")).body);
    const eks = text((await (await consoleOn(undefined)).get(VIEWER, "/settings")).body);
    expect(ecs).not.toContain("Warden runs inside its own cluster");
    expect(eks).not.toContain("On ECS Warden runs in no EKS cluster");
  });

  it("keeps its EKS placement rows, schedule words and assurance rows, and none of the ECS lines, on EKS", async () => {
    const h = await consoleOn(undefined);
    h.deps.assurance = async () => baselineFacts({ audit_log: { signed: "on", live: "on" } });
    const install = (await h.get(VIEWER, "/install")).body;
    expect(install).not.toContain('data-hosting="ecs"');
    expect(text(install)).toContain("This console has no Kubernetes reader");
    for (const line of ECS_NOT_THERE_LINES) expect(text(install), line).not.toContain(text(line));
    const assurance = (await h.get(VIEWER, "/assurance")).body;
    expect(text(assurance)).toContain("A deleted admission policy is seen in minutes");
    expect(text(assurance)).toContain("Cluster audit log");
  });

  it("points a suspended scan and an outstanding request to EventBridge Scheduler", async () => {
    const h = await consoleOn("ecs");
    h.deps.ecsSchedule = async () => ({ schedule: "rate(5 minutes)", suspend: true });
    const page = await h.get(ALICE, "/runs?requested=01JG0000000000000000000000");
    expect(page.status).toBe(200);
    expect(text(page.body).split(ECS_SCHEDULE_WORDS.enable)).toHaveLength(3);
    expect(page.body).not.toContain('action="/runs/request"');
    mustNotSay("suspended run", page.body);
  });

  it("says, for the scan schedule, that the console reads no Kubernetes CronJob on ECS and says when scans start", async () => {
    const h = await consoleOn("ecs");
    const body = (await h.get(VIEWER, "/install")).body;
    expect(text(body)).toContain(text(ECS_SCHEDULE_WORDS.first));
    expect(ECS_SCHEDULE_WORDS.first).toContain(ECS_SCAN_LINE);
  });
});

describe("the status bar and the first-run banner on an ECS install", () => {
  const ECS_READ = { kind: "unreadable", why: "ecs" } as const;
  it("name the EventBridge schedule, never a Kubernetes reader or CronJob", () => {
    const words = [nextRunWords(ECS_READ, null, ""), firstRunWords(ECS_READ, null)];
    expect(words[0]).toBe(ECS_SCHEDULE_WORDS.next);
    expect(words[1]).toBe(ECS_SCHEDULE_WORDS.first);
    for (const w of words) mustNotSay("a schedule word", w);
    // On EKS they still name the reader and the CronJob.
    expect(nextRunWords({ kind: "unreadable", why: "no-reader" }, null, "")).toBe("unknown (no Kubernetes reader)");
    expect(firstRunWords({ kind: "absent" }, null)).toContain("There is no CronJob named wardensec");
  });
});
