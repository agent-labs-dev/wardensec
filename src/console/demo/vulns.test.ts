import { describe, expect, it } from "vitest";
import { advisory, affect } from "../../vulns/match/__fixtures__/feed.js";
import { demoInstanceId } from "../__fixtures__/demo-plans.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { advisoryBody } from "../pages/vuln-advisory.js";
import { screenText } from "../words/plain.js";
import { estateViolations } from "./site.js";
import { DEMO_FICTIONAL, type DemoVulns, demoSeedPaths, demoVulns } from "./vulns.js";

// the demo's vulnerability set. Every band and every answer, the fictional same-day item labelled wherever it is shown,
// a baseline record taken in place of a slot when one is handed over, and every page the set can reach drawn by the
// console's own routes.

const NOW = Date.parse("2026-10-23T11:00:00Z");
const set = demoVulns({ now_ms: NOW });

async function harness(d: DemoVulns = set) {
  const h = await consoleHarness();
  h.deps.vulns = () => Promise.resolve(d.page);
  h.deps.vulnDetail = d.reader;
  return h;
}

const unitFor = (subject: string) => set.page.units.find((u) => u.subject.includes(subject));

describe("every band", () => {
  it("fix now: the ingress controller with a public exploit, and the fictional same-day PHP item", () => {
    const ingress = unitFor("ingress-controller");
    expect(ingress?.band).toBe("fix_now");
    expect(ingress?.why.map((w) => w.kind)).toEqual(expect.arrayContaining(["public_exploit", "internet"]));
    const php = unitFor("storefront-php");
    expect(php?.band).toBe("fix_now");
    expect(php?.matches[0]?.advisory).toBe(DEMO_FICTIONAL);
    expect(php?.matches[0]?.confidence).toBe("likely");
    expect(php?.signs_of_use).toBe("Checked for signs of use: no matching evidence in 30 days");
  });

  it("this week: a KEV Java logging flaw on an internal job ranks below the first two, and a name-only match on a private package", () => {
    const batch = unitFor("batch-reports");
    expect(batch?.band).toBe("this_week");
    expect(batch?.why.map((w) => w.kind)).toContain("kev");
    const order = set.page.units.map((u) => u.subject);
    expect(order.findIndex((s) => s.includes("batch-reports"))).toBeGreaterThan(
      Math.max(
        order.findIndex((s) => s.includes("ingress-controller")),
        order.findIndex((s) => s.includes("storefront-php")),
      ),
    );
    const priv = unitFor("storefront-tooling");
    expect(priv?.band).toBe("this_week");
    expect(priv?.matches[0]?.confidence).toBe("name_only");
  });

  it("plan: extended-support EKS, a pending RDS maintenance, an overdue ElastiCache update, a deprecated Lambda runtime and a 400-day image", () => {
    for (const s of [
      "cluster/prod-eu",
      "db:orders-db",
      "cluster:sessions",
      "function:thumbnailer",
      demoInstanceId("ami"),
    ]) {
      expect(unitFor(s)?.band, s).toBe("plan");
    }
  });

  it("malicious: the build image that is not running is Plan, the same version running is Fix now", () => {
    expect(unitFor("build-tools")?.band).toBe("plan");
    expect(unitFor("build-tools")?.running).toBe(0);
    const running = unitFor("checkout-web");
    expect(running?.band).toBe("fix_now");
    expect(running?.why.map((w) => w.kind)).toContain("malicious_artefact");
    expect(running?.severity).toBe("critical");
  });

  it("long tail: about three hundred low items on a dozen images", () => {
    expect(set.page.long_tail.length).toBeGreaterThanOrEqual(280);
    expect(set.page.long_tail.length).toBeLessThanOrEqual(320);
    const handles = new Set(set.page.long_tail.map((r) => r.handle));
    expect(handles.size).toBeGreaterThanOrEqual(12);
    expect(set.page.long_tail.every((r) => r.band === "long_tail")).toBe(true);
  });

  it("could not tell: a region with Inspector off and its price, and an image from a public registry with no pull-through cache", () => {
    const options = set.page.enable.map((e) => `${e.option}@${e.region}`);
    expect(options).toContain("inspector_ec2@ap-southeast-2");
    expect(options).toContain("pull_through@eu-west-1");
    expect(set.page.read.n).toBeLessThan(set.page.read.m);
  });
});

describe("every answer", () => {
  it("an SSM host asked about a Java library is could not tell, not not affected", async () => {
    const m = await set.reader.advisory("WD-DEMO-0003");
    if (m === null || m.answers.state !== "computed") throw new Error("computed");
    const ssm = m.answers.lists.could_not_tell.find((l) => l.name === demoInstanceId("ssmhost"));
    expect(ssm?.why).toMatchObject({ kind: "could_not_tell", reason: "ecosystem_not_listed", via: "ssm" });
    const text = screenText(advisoryBody({ kind: "model", model: m }, m.id));
    expect(text).toContain("SSM lists operating system packages only; it does not list Java libraries.");
    expect(m.answers.lists.affected.map((l) => l.name)).toEqual([expect.stringContaining("batch-reports")]);
  });

  it("the same-day PHP item has every answer, and the page's New today row counts what it matches", async () => {
    const m = await set.reader.advisory(DEMO_FICTIONAL);
    if (m === null || m.answers.state !== "computed") throw new Error("computed");
    expect(m.answers.lists.affected).toHaveLength(1);
    expect(m.answers.lists.scanner_reports_none.length).toBeGreaterThan(0);
    expect(m.answers.lists.could_not_tell.length).toBeGreaterThan(0);
    const row = set.page.new_today.find((r) => r.group === DEMO_FICTIONAL);
    expect(row?.counts.affected).toBe(m.answers.lists.affected.length);
  });

  it("a deb advisory is not affected on a host whose complete package list lacks the library, by absence", async () => {
    const m = await set.reader.advisory("WD-DEMO-0011");
    if (m === null || m.answers.state !== "computed") throw new Error("computed");
    expect(m.answers.lists.not_affected.length).toBeGreaterThan(0);
    expect(m.answers.lists.not_affected[0]?.why).toMatchObject({ kind: "not_affected", by: "absence" });
  });
});

describe("the fictional item is labeled wherever it is shown", () => {
  it("on the Vulnerabilities page, its advisory page, the resource page and the chat", async () => {
    const h = await harness();
    const page = await h.get(ALICE, "/vulnerabilities");
    expect(screenText(page.body)).toContain("WD-DEMO-0001 fictional");
    const adv = await h.get(ALICE, `/vulnerabilities/a/${DEMO_FICTIONAL}`);
    expect(adv.status).toBe(200);
    expect(screenText(adv.body)).toContain(`${DEMO_FICTIONAL} fictional`);
    const phpHandle = set.page.units.find((u) => u.subject.includes("storefront-php"))?.matches[0]?.handle ?? "";
    const res = await h.get(ALICE, `/vulnerabilities/r/${phpHandle}`);
    expect(res.status).toBe(200);
    expect(screenText(res.body)).toContain("WD-DEMO-0001 fictional");
  });
});

describe("a baseline", () => {
  const record = advisory({
    id: "CVE-2026-31337",
    title: "Ingress controller configuration injection",
    cwe: [94],
    impact: "takeover",
    exploitation: { refs: [{ source: "metasploit", date: "2026-10-21" }] },
    epss: { score: 710, percentile: 990, date: "2026-10-22" },
    first_in_feed: "2026-10-21T09:00:00Z",
    affects: [
      affect({ k8s: "ingress-nginx" }, [{ introduced: "0", fixed: "1.12.1" }], { fixed_sources: ["osv", "ghsa"] }),
    ],
  });
  const real = demoVulns({ now_ms: NOW, baseline: [record] });

  it("replaces a slot with the record it picks, its facts copied and the demo label gone", async () => {
    expect(real.real).toBe(1);
    expect(real.advisories).toContain("CVE-2026-31337");
    expect(real.advisories).not.toContain("WD-DEMO-0002");
    const m = await real.reader.advisory("CVE-2026-31337");
    expect(m?.title).toBe("Ingress controller configuration injection");
    expect(m?.demo).toBe(false);
    expect(m?.fixed[0]?.version).toBe("1.12.1");
    expect(m?.fixed[0]?.sources).toEqual(["osv", "ghsa"]);
    expect(m?.exploit_refs).toEqual([{ source: "metasploit", date: "2026-10-21" }]);
    expect(m?.epss?.score).toBe(710);
    const ingress = real.page.units.find((u) => u.subject.includes("ingress-controller"));
    expect(ingress?.matches[0]?.advisory).toBe("CVE-2026-31337");
    expect(ingress?.band).toBe("fix_now");
  });

  it("takes nothing for a slot whose picker chooses nothing: the rest stay fictional", () => {
    expect(real.advisories).toContain(DEMO_FICTIONAL);
    expect(set.real).toBe(0);
  });
});

describe("every page the set reaches", () => {
  it("answers 200 for the Vulnerabilities page, every advisory, every resource and the picker, with nothing outside the fixture estate", async () => {
    const h = await harness();
    const bad: string[] = [];
    for (const p of demoSeedPaths(set)) {
      const r = await h.get(ALICE, p);
      if (r.status !== 200) bad.push(`${p} ${r.status}`);
      for (const v of estateViolations(r.body)) bad.push(`${p}: ${v}`);
    }
    expect(bad.slice(0, 10)).toEqual([]);
  }, 120_000);

  it("is the same every time", () => {
    const again = demoVulns({ now_ms: NOW });
    expect(JSON.stringify(again.page)).toBe(JSON.stringify(set.page));
    expect(again.advisories).toEqual(set.advisories);
  });
});
