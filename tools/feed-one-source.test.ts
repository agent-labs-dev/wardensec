import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { feedSources } from "../src/advisories/fetch/handler.js";
import { RELEASE_LINES, TEMPLATE_PARAM_SOURCES } from "../src/install/param-sources.js";
import { sampleRelease } from "../src/release/__fixtures__/release.js";
import { parseReleaseText } from "../src/release/text.js";
import { HUB_PARAMETERS } from "./acts/hub.js";
import { type CfnObject, parseTemplate } from "./cfn.js";
import { proxyAllowlistHosts } from "./egress-allowlist.js";
import { CLASSES } from "./param-class.js";

// The install fetches its advisory feed from wardensec.ai/feed and from nowhere else. The vendor's bucket is private
// now, so there is no second source: no release line, hub parameter, function setting, allowlist entry or open
// path names one. These tests hold every place that once did.

const ROOT = join(import.meta.dirname, "..");
const hub = parseTemplate(readFileSync(join(ROOT, "infra", "cloudformation", "wardensec-hub.yaml"), "utf8"));
const resources = hub.Resources as Record<string, CfnObject>;

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? files(p) : [p];
  });
}

describe("the install fetches from wardensec.ai/feed only", () => {
  it("the fetch function has exactly one source", () => {
    expect(feedSources().map((s) => s.base)).toEqual(["https://wardensec.ai/feed/"]);
  });

  it("a release naming feed-bucket is refused by the parser, and the sample names none", () => {
    const good = sampleRelease().text.toString("latin1");
    expect(good).not.toContain("feed-bucket");
    const at = good.indexOf("\nfile ");
    const named = `${good.slice(0, at)}\nfeed-bucket wardensec-feed-123456789012${good.slice(at)}`;
    const r = parseReleaseText(Buffer.from(named, "latin1"));
    expect(r.ok ? "ok" : r.code).toBe("RELEASE_TEXT_GRAMMAR");
  });

  it("the hub template has no FeedBucket parameter and gives the fetch function no vendor-bucket variable", () => {
    expect(Object.keys(hub.Parameters as object)).not.toContain("FeedBucket");
    const props = (resources.AdvisoriesFunction as CfnObject).Properties as CfnObject;
    const fn = props.Environment as { Variables: Record<string, unknown> };
    expect(Object.keys(fn.Variables).sort()).toEqual([
      "WARDEN_ADVISORIES_BUCKET",
      "WARDEN_ADVISORIES_FETCH",
      "WARDEN_RELEASE_BUCKET",
      "WARDEN_RELEASE_SHA256",
    ]);
    expect(readFileSync(join(ROOT, "infra", "cloudformation", "wardensec-hub.yaml"), "utf8")).not.toMatch(
      /FeedBucket|WARDEN_FEED_BUCKET/,
    );
  });

  it("setup derives, classifies and passes no FeedBucket, and no release line feeds one", () => {
    expect(HUB_PARAMETERS.map((p) => p.name)).not.toContain("FeedBucket");
    expect(Object.keys(TEMPLATE_PARAM_SOURCES)).not.toContain("FeedBucket");
    expect(Object.keys(CLASSES)).not.toContain("FeedBucket");
    expect(RELEASE_LINES as readonly string[]).not.toContain("feed bucket");
  });

  it("the egress allowlist has no vendor S3 host, and the chart and policies name none", () => {
    const hosts = proxyAllowlistHosts({
      region: "eu-west-1",
      proxiedRegions: ["us-east-1", "eu-west-1"],
      endpointServices: ["sts", "logs", "ec2"],
      workloadHosts: ["api.model.example"],
      console: true,
      s3ControlAccounts: ["111122223333"],
    });
    for (const h of hosts) expect(h, h).not.toMatch(/wardensec-feed|\.s3\.([a-z0-9-]+\.)?amazonaws\.com$/);
    for (const dir of ["charts", "policies"])
      for (const f of files(join(ROOT, dir))) expect(readFileSync(f, "utf8"), f).not.toMatch(/wardensec-feed-/);
  });
});
