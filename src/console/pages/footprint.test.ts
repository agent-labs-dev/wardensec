import { describe, expect, it } from "vitest";
import { inventory as ecsInventory } from "../../footprint/__fixtures__/uninstall.js";
import { expectedFromChart, expectedFromTemplate } from "../../footprint/expected.js";
import { buildInventory, type InstallInventory } from "../../footprint/inventory.js";
import { whySentence } from "../../footprint/why.js";
import {
  CLUSTER_PREREQUISITES,
  CLUSTER_PREREQUISITES_MEASURED,
  CLUSTER_PREREQUISITES_TITLE,
} from "../../install/kube/prerequisites.js";
import { escHtml } from "../../render/escape.js";
import { consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { FOOTPRINT_CARD_WORDS } from "../words/proactive.js";
import { applicationUrl, FOOTPRINT_NOT_READ, FOOTPRINT_NOT_YET, footprintSections, placeLabel } from "./footprint.js";
import { footprintCard } from "./install.js";

// the Footprint is read-only, grouped by place, each row with its why and a month's price, totals at the top, a drift
// banner and the AWS application link. Drift rows are estate text and reach the page only through the untrusted path.
// the sections are one function the Install page can mount.

const HUB = { account: "111111111111", region: "us-east-1" };
const MEMBER = { account: "222222222222", region: "eu-west-1" };

const template = {
  Resources: {
    HubRole: { Type: "AWS::IAM::Role" },
    StateBucket: { Type: "AWS::S3::Bucket" },
    Application: { Type: "AWS::ServiceCatalogAppRegistry::Application" },
    LedgerKey: { Type: "AWS::KMS::Key" },
  },
};
const member = { Resources: { MemberRole: { Type: "AWS::IAM::Role" } } };
const chart = [{ apiVersion: "v1", kind: "ServiceAccount", metadata: { name: "wardensec" } }];

function inventory(opts: { drift?: boolean } = {}): InstallInventory {
  const expected = [
    ...expectedFromTemplate({ template: "hub", stack: "wardensec-hub", place: HUB, body: template }),
    ...expectedFromTemplate({ template: "member", stack: "wardensec-member", place: MEMBER, body: member }),
    ...expectedFromChart({ cluster: "prod", namespace: "wardensec", objects: chart }),
  ];
  const hubLive = [
    { logical_id: "HubRole", physical_id: "Wardensec-Hub", type: "AWS::IAM::Role", status: "CREATE_COMPLETE" },
    {
      logical_id: "StateBucket",
      physical_id: "wardensec-state-q2r3s4t5",
      type: "AWS::S3::Bucket",
      status: "CREATE_COMPLETE",
    },
    {
      logical_id: "Application",
      physical_id: "0abcdefghijklmnopqrstuvwxy",
      type: "AWS::ServiceCatalogAppRegistry::Application",
      status: "CREATE_COMPLETE",
    },
    ...(opts.drift
      ? []
      : [{ logical_id: "LedgerKey", physical_id: "1234abcd-12ab", type: "AWS::KMS::Key", status: "CREATE_COMPLETE" }]),
  ];
  const tagged = opts.drift ? [{ arn: "arn:aws:iam::111111111111:role/<img src=x onerror=alert(1)>" }] : [];
  return buildInventory({
    install_id: "q2r3s4t5",
    at: "2026-10-20T08:00:00.000Z",
    release: "v1.4.0",
    expected,
    live: {
      stacks: new Map([
        ["wardensec-hub", { place: HUB, resources: hubLive }],
        [
          "wardensec-member",
          {
            place: MEMBER,
            resources: [
              {
                logical_id: "MemberRole",
                physical_id: "Wardensec-Member",
                type: "AWS::IAM::Role",
                status: "CREATE_COMPLETE",
              },
            ],
          },
        ],
      ]),
      k8s: new Map([
        ["prod", [{ api_version: "v1", kind: "ServiceAccount", namespace: "wardensec", name: "wardensec" }]],
      ]),
      tagged: [{ place: HUB, resources: tagged }],
      gaps: [],
    },
    billed_last_30d: 412.5,
  }).inventory;
}

async function get(source: unknown | "absent" | "throws") {
  const h = await consoleHarness();
  if (source === "throws") h.deps.footprint = () => Promise.reject(new Error("bucket gone"));
  else if (source !== "absent") h.deps.footprint = () => Promise.resolve(source);
  // the Footprint is a section of Install now; /footprint redirects to it.
  return await h.get(VIEWER, "/install");
}

describe("the Footprint sections", () => {
  it("groups rows by place: the hub account, each member account, each namespace", () => {
    const html = footprintSections({ kind: "inventory", inventory: inventory() });
    for (const heading of [
      "Warden&#39;s account 111111111111, us-east-1",
      "Account 222222222222, eu-west-1",
      "Namespace <code>wardensec</code> in cluster prod",
    ])
      expect(html).toContain(heading);
    expect(html.indexOf("Warden&#39;s account")).toBeLessThan(html.indexOf("Account 222222222222"));
    expect(placeLabel({ cluster: "prod", namespace: null }, null)).toBe("Cluster prod, cluster-wide");
  });

  it("gives each row its why, its month's price and what uninstall does with it", () => {
    const html = footprintSections({ kind: "inventory", inventory: inventory() });
    expect(html).toContain(escHtml(whySentence("hub/StateBucket")));
    expect(html).toContain(escHtml(whySentence("k8s/ServiceAccount/wardensec")));
    expect(html).toContain("$1.00");
    expect(html).toContain("kept with the signed record");
    expect(html).toContain("<code>HubRole</code>");
  });

  it("puts the totals at the top, with the billed cost when the cost tag is on", () => {
    const inv = inventory();
    const html = footprintSections({ kind: "inventory", inventory: inv });
    expect(html).toContain(`$${inv.totals.usd_month_fixed.toFixed(2)}</b><span> a month at list price`);
    expect(html).toContain("$412.50");
    for (const priced of [true, false]) {
      const embedded = footprintSections({ kind: "inventory", inventory: inv }, priced);
      expect(embedded).not.toContain('class="money"');
      expect(embedded).toContain("$412.50");
    }
    expect(html.indexOf("footprint-totals")).toBeLessThan(html.indexOf("footprint-place"));
    expect(html).toContain("Nothing has drifted");
  });

  it("folds each place behind its count and month, and dates the read in UTC words, never a raw instant", () => {
    const inv = inventory();
    const html = footprintSections({ kind: "inventory", inventory: inv });
    const places = html.match(/<details class="card footprint-place" data-place="[^"]*"><summary><h3>/g) ?? [];
    expect(places.length).toBeGreaterThan(1);
    // Closed by default: no place opens its table until asked.
    expect(html).not.toMatch(/<details class="card footprint-place"[^>]* open/);
    expect(html).toMatch(
      /<\/h3><span class="muted">\d+ resources?, \$[\d,.]+ a month(, \d+ not priced)?<\/span><\/summary>/,
    );
    // A place priced at nothing says so in words, never "$0.00 a month".
    expect(html).not.toContain("$0.00 a month");
    const free = inventory();
    const zero = footprintSections({
      kind: "inventory",
      inventory: { ...free, rows: free.rows.map((r) => ({ ...r, usd_month: 0 })) },
    });
    expect(zero).toMatch(/<\/h3><span class="muted">\d+ resources?, no charge of their own<\/span><\/summary>/);
    const unknown = footprintSections({
      kind: "inventory",
      inventory: { ...free, rows: free.rows.map((r, i) => (i === 0 ? { ...r, usd_month: null } : r)) },
    });
    expect(unknown).toMatch(/ a month, \d+ not priced<\/span><\/summary>/);
    expect(html).not.toContain(`read ${inv.at}`);
    expect(html).toMatch(/Read by the full scan at \d{1,2} [A-Z][a-z]{2} \d{4}, \d\d:\d\d UTC\./);
  });

  it("links the install's AWS application", () => {
    const inv = inventory();
    expect(applicationUrl(inv)).toBe(
      "https://us-east-1.console.aws.amazon.com/myapplications/home?region=us-east-1#/applications/0abcdefghijklmnopqrstuvwxy",
    );
    expect(footprintSections({ kind: "inventory", inventory: inv })).toContain(escHtml(applicationUrl(inv) ?? ""));
    expect(applicationUrl({ ...inv, application: null })).toBeNull();
  });

  it("raises a drift banner and draws drift rows only through the untrusted path", () => {
    const html = footprintSections({ kind: "inventory", inventory: inventory({ drift: true }) });
    expect(html).toContain(
      'role="alert" data-footprint-drift>Drift: 1 object that no template declares, and 1 declared resource not found.',
    );
    expect(html).not.toContain("<img");
    const drift = html.slice(html.indexOf('id="footprint-drift"'));
    expect(drift).toContain('<bdi class="untrusted">');
    expect(drift).toContain("<code>LedgerKey</code>");
    expect(drift).not.toMatch(/[‹›]/);
    expect(drift).toContain("&lt;img");
    expect(drift).toContain("alert(1)&gt;");
  });

  it("draws a forged own-looking name through the untrusted path too", () => {
    const inv = inventory();
    const forged = { ...inv, rows: inv.rows.map((r, i) => (i === 0 ? { ...r, name: "a b<i>" } : r)) };
    const html = footprintSections({ kind: "inventory", inventory: forged });
    expect(html).not.toContain("<i>");
    expect(html).toContain('<bdi class="untrusted">');
  });
});

describe("the Footprint inventory on Install", () => {
  it("draws the inventory in Install's Footprint section, read-only, for a viewer", async () => {
    const res = await get(JSON.parse(JSON.stringify(inventory())));
    expect(res.status).toBe(200);
    // The live cost section stays on Now; Install draws the inventory.
    expect(res.body.indexOf('id="footprint-inventory"')).toBeGreaterThan(res.body.indexOf('id="footprint"'));
    expect(res.body).toContain("Warden&#39;s account 111111111111");
    const main = res.body.slice(res.body.indexOf("<main"), res.body.indexOf("</main>"));
    expect(main).not.toMatch(/<form(?![^>]*action="\/signout")[^>]*method="post"/i);
  });

  it("says none written yet when absent, and could not read on a throw or a record outside its shape", async () => {
    // This console has no live record, so no running cost is drawn and none is promised.
    expect((await get("absent")).body).toContain(escHtml(FOOTPRINT_CARD_WORDS.none_unpriced));
    expect((await get(null)).body).toContain(escHtml(FOOTPRINT_CARD_WORDS.none_unpriced));
    expect((await get(null)).body).not.toContain("running costs above");
    expect((await get("throws")).body).toContain(escHtml(FOOTPRINT_NOT_READ));
    const bad = { ...JSON.parse(JSON.stringify(inventory())), v: 2 };
    const res = await get(bad);
    expect(res.status).toBe(200);
    expect(res.body).toContain(escHtml(FOOTPRINT_NOT_READ));
    expect(res.body).toContain(
      '<code class="mono">warden footprint</code> <button type="button" data-copy>Copy</button>',
    );
    expect(res.body).not.toContain("Warden&#39;s account 111111111111");
  });
});

describe("the cluster prerequisites on the Footprint page", () => {
  it("lists both, in their fixed words, whatever the inventory's state", () => {
    for (const read of [
      { kind: "none" } as const,
      { kind: "unread" } as const,
      { kind: "inventory", inventory: inventory() } as const,
    ]) {
      const html = footprintSections(read);
      expect(html).toContain("data-footprint-prerequisites");
      expect(html).toContain(escHtml(CLUSTER_PREREQUISITES_TITLE));
      for (const p of CLUSTER_PREREQUISITES) expect(html).toContain(escHtml(p.listed));
      expect(html).toContain(escHtml(CLUSTER_PREREQUISITES_MEASURED));
    }
  });
});

describe("the Footprint page of an ECS install", () => {
  const ecs = { kind: "inventory", inventory: ecsInventory({ ecs: true, members: false }) } as const;

  it("lists no cluster controller and counts no pods, from the config's hosting or the inventory's own stacks", () => {
    for (const html of [
      footprintSections(ecs),
      footprintSections(ecs, true, false, "ecs"),
      footprintSections({ kind: "none" }, true, false, "ecs"),
      footprintSections({ kind: "unread" }, true, false, "ecs"),
    ]) {
      expect(html).not.toContain("data-footprint-prerequisites");
      expect(html).not.toContain(escHtml(CLUSTER_PREREQUISITES_TITLE));
      expect(html).not.toContain(escHtml(CLUSTER_PREREQUISITES_MEASURED));
      expect(html).not.toMatch(/pods? running|pods not read/);
    }
    expect(footprintSections(ecs)).toMatch(/[0-9]+ regions?\./);
    expect(footprintSections(ecs)).toContain("The bill could not be read in full.");
  });

  it("gives each resource its ECS reason, where the EKS install keeps its own", () => {
    const html = footprintSections(ecs);
    for (const id of ["edge/ConsoleTargetGroup", "edge/AlbSecurityGroup", "release/ChartRepository"] as const) {
      expect(html, id).toContain(escHtml(whySentence(id, "ecs")));
      expect(html, id).not.toContain(escHtml(whySentence(id)));
    }
    const eks = footprintSections({ kind: "inventory", inventory: ecsInventory({ members: false }) });
    for (const id of ["edge/ConsoleTargetGroup", "release/ChartRepository"] as const)
      expect(eks, id).toContain(escHtml(whySentence(id)));
  });
});

// The day-one inventory the full scan writes: the cluster is not read (its rows and pods come from nowhere), a place
// may go unread, and the inventory's release field is the scanner package's version, not the release the install
// adopted. The page says what was read and claims nothing else.
describe("what the Footprint says it read", () => {
  const dayOne = (unread: InstallInventory["unread"] = []): InstallInventory => {
    const inv = inventory();
    return {
      ...inv,
      release: "v0.1.0",
      rows: inv.rows.filter((r) => "account" in r.place),
      unread,
      totals: { ...inv.totals, pods: 0 },
    };
  };

  it("says drift was not checked where a declared place was not read, never that nothing drifted", () => {
    const html = footprintSections({
      kind: "inventory",
      inventory: dayOne([
        { source: "stack", place: HUB },
        { source: "tag", place: { account: HUB.account, region: "eu-west-1" } },
      ]),
    });
    expect(html).not.toContain("Nothing has drifted");
    expect(html).toContain("Drift not checked in 2 places where Warden could not list its own resources.");
    expect(footprintSections({ kind: "inventory", inventory: dayOne() })).toContain("Nothing has drifted");
  });

  it("says both the drift it found and the places it could not check", () => {
    const inv: InstallInventory = { ...inventory({ drift: true }), unread: [{ source: "stack", place: HUB }] };
    const html = footprintSections({ kind: "inventory", inventory: inv });
    expect(html).toContain("Drift: 1 object that no template declares, and 1 declared resource not found.");
    expect(html).toContain("Drift not checked in 1 place where Warden could not list its own resources.");
  });

  it("says pods were not read when the scan read no cluster, and counts them when it did", () => {
    const html = footprintSections({ kind: "inventory", inventory: dayOne() });
    expect(html).not.toContain("0 pods running");
    expect(html).toContain("pods not read by this scan");
    expect(footprintSections({ kind: "inventory", inventory: inventory() })).toMatch(/[0-9]+ pods? running/);
  });

  it("names no second version beside the one Install › Version reads", () => {
    const html = footprintSections({ kind: "inventory", inventory: dayOne() });
    expect(html).not.toContain("v0.1.0");
    expect(html).toContain("Read by the full scan at");
  });
});

describe("the places a full scan did not read", () => {
  // A link elsewhere on Install points at the list by this id: it lands on the line with the count.
  it("are one line with their count, the places folded under it, at the id a link points at", () => {
    const inv = inventory();
    const place = inv.unread[0]?.place ?? { account: "111122223333", region: "us-east-1" };
    const unread = Array.from({ length: 18 }, (_, i) => ({ place, source: i === 0 ? "stack" : "tag" }));
    const html = footprintSections({ kind: "inventory", inventory: { ...inv, unread } as InstallInventory });
    expect(html).toContain(
      '<details class="footprint-unread" id="footprint-unread" data-footprint-unread><summary>Warden&#39;s own resources not listed in 18 places</summary>',
    );
    expect(html).not.toContain("<h3>Not read by this full scan</h3>");
  });

  // Beside Now's and Runs' "398 of 400 reads", the same page must not say the full scan did not read 18 places: these
  // are the reads of what Warden itself runs, said as such, with what each read was.
  it("are said as the list of Warden's own resources, never as the full scan's reads of the estate", () => {
    const inv = inventory();
    const place = inv.unread[0]?.place ?? { account: "111122223333", region: "us-east-1" };
    const unread = [
      { place, source: "stack" },
      { place, source: "tag" },
    ];
    const html = footprintSections({ kind: "inventory", inventory: { ...inv, unread } as InstallInventory });
    expect(html).not.toMatch(/Not read by this full scan|the full scan could not read/);
    expect(html).toContain("not the full scan&#39;s reads of your accounts");
    expect(html).toContain("(its stack&#39;s resources)");
    expect(html).toContain("(its resources by tag)");
  });
});

describe("Footprint before the first full scan counts every resource", () => {
  it("promises running costs only where the page shows them", () => {
    const shown = footprintSections({ kind: "none" }, true);
    expect(shown).toContain(escHtml(FOOTPRINT_NOT_YET));
    const bare = footprintSections({ kind: "none" }, false);
    expect(bare).not.toContain("running costs");
    expect(bare).toContain(escHtml(FOOTPRINT_CARD_WORDS.none_unpriced));
    expect(footprintCard({ kind: "none" }, null)).not.toContain("running costs");
  });
});
