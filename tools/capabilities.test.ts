import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { SCANNER_PROXIED_HOSTS } from "../src/aws/clients.js";
import { CHECKS_PLACEMENT_ACTIONS, CHECKS_ROLE, CHECKS_ROLE_ACTIONS } from "../src/checks/catalogue.js";
import { CLOUDFORMATION_STACK_WRITES, MUTATING_ACTIONS, STOCK_MUTATING_ACTIONS } from "../src/setup/actions.js";
import { DEFEND_AREA } from "./capabilities/defend.js";
import { SCANNER_AREA, SCANNER_READS, scannerCapabilityActions, scannerReadActions } from "./capabilities/scanner.js";
import {
  type AreaInput,
  buildCapabilities,
  CAPABILITY_AREAS,
  CAPABILITY_TEMPLATES,
  type CapabilityArea,
  composeAreaRows,
  diffCapabilities,
  GOLDEN_DEFEND_PATH,
  GOLDEN_PATH,
  main,
  manifestJson,
  type ReleaseFacts,
  ROOT,
  readManifest,
  releaseFacts,
  rolesOfTemplate,
  type TemplateContext,
} from "./capabilities.js";
import { extractPolicyDocuments, findPolicyDoc, parseTemplate } from "./cfn.js";
import { evaluate, type Statement } from "./lambda-grants.js";
import { INSTALL_VALUES, loadTemplate, placeholderDoc, TEMPLATES, type Template } from "./policy-docs.js";
import { type Policy as BucketPolicy, evaluate as evaluateBucket } from "./policy-eval.js";
import { renderJson } from "./render-placeholders.js";

// The capability manifest is the release's answer to "what may this thing do?", and its hash is what a launch link
// carries as ReviewedCapabilities. Two things must hold: the hash is a function of the tree alone (so a reviewer's
// approval means something), and the diff against what main ships is readable in one screen — here, the AWS front
// door replacing the Cloudflare one, with the scanner's and the sink's egress untouched.

const GOLDEN = join(ROOT, GOLDEN_PATH);
const ORIGIN_MAIN = join(ROOT, "tools", "__fixtures__", "capabilities.origin-main.json");
const RELEASE = "fixture-release";
// The hub read role's managed set since its ledger policy (the ledger key through CloudWatch Logs, the undo ledger's
// versions).
const HUB_READ_LEDGER_LINE =
  "~ read role Wardensec-Hub-ReadOnly (hub, SecurityAudit + ViewOnlyAccess + Wardensec-Deny-DataPlane + Wardensec-Deny-Secrets + Wardensec-ReadExtras + Wardensec-ReadExtras-Ledger, 5 actions, policies 7391185d26b5)";
// The scanner proxy hosts added: later than the baselines some diffs below are taken against. later added Identity
// Center and Roles Anywhere to that set (they are in SCANNER_PROXIED_HOSTS) and Secrets Manager to the proxied regional
// set: those hosts are named here too, so the older diffs keep their subject. the release's estate moved from the
// deleted kustomize overlay to the chart's reference render: its install id and home region, the Kubernetes grants, the
// egress proxy's hosts and the secrets. A historical golden is read under today's estate, so a diff against it shows
// only what its own slice changed.
function rebased(path: string): ReturnType<typeof readManifest> {
  const now = buildCapabilities({ release: RELEASE });
  const moved = JSON.parse(
    JSON.stringify(readManifest(path)).replaceAll("wdexampl", "aaaaaaaa").replaceAll("eu-central-1", "us-east-1"),
  ) as ReturnType<typeof readManifest>;
  return {
    ...moved,
    read: { ...moved.read, kubernetes: now.read.kubernetes },
    dial: {
      ...moved.dial,
      scanner_proxy: now.dial.scanner_proxy,
      sink: now.dial.sink,
      console_proxy: now.dial.console_proxy,
    },
    secrets: now.secrets,
  };
}

const vu07Host = (l: string): boolean =>
  [...SCANNER_PROXIED_HOSTS, "secretsmanager"].some(
    (h) => l.startsWith(`+ dial ${h}.`) && l.endsWith("(scanner_proxy)"),
  );

describe("the release's capability manifest", () => {
  it("is the golden file, byte for byte", () => {
    const manifest = buildCapabilities({ release: RELEASE });
    expect(manifestJson(manifest)).toBe(manifestJson(readManifest(GOLDEN)));
  });

  // Three full builds, each of which parses six templates and renders an overlay: about two seconds of work on its
  // own and more under a loaded worker, against vitest's five-second default. The budget is stated rather than left
  // to luck, the way the policy-size CLI's is.
  it("hashes the same twice, and the hash covers what the manifest says", { timeout: 60_000 }, () => {
    const first = buildCapabilities({ release: RELEASE });
    const second = buildCapabilities({ release: RELEASE });
    expect(first.sha256).toBe(second.sha256);
    expect(first).toEqual(second);
    // A different release name is a different manifest: the hash is over everything but itself.
    expect(buildCapabilities({ release: "r2" }).sha256).not.toBe(first.sha256);
  });

  it("says what this release reads, writes, dials and receives", () => {
    const m = buildCapabilities({ release: RELEASE });
    const roles = m.read.aws_roles.map((r) => r.role);
    expect(roles).toContain("Wardensec-Hub-ReadOnly");
    expect(roles).toContain("Wardensec-Spoke-ReadOnly");
    // the setup page's read role and the two launch helpers' roles are gone with their functions.
    for (const gone of ["-install", "-address", "-edge-helper"]) {
      expect(
        m.read.aws_roles.some((r) => r.role.endsWith(gone)),
        gone,
      ).toBe(false);
    }
    expect(m.read.aws_roles.some((r) => r.until === "finish-setup")).toBe(false);
    // the Kubernetes grants are the chart's: the gate's apply and retire roles, the installer's read and the scanner's
    // run reads, and the scanner's cluster-wide reader and the console's reads, which the manifest names; the reader
    // never a Secret.
    expect(Object.keys(m.read.kubernetes)).toContain("wardensec/scanner-runs");
    expect(Object.keys(m.read.kubernetes)).toContain("wardensec-reader");
    expect(Object.keys(m.read.kubernetes)).toContain("wardensec/console-reads");
    const reader = m.read.kubernetes["wardensec-reader"];
    if (!Array.isArray(reader)) throw new Error("reader must enumerate its resource grants");
    expect(reader).toContain("namespaces,nodes,pods,services,endpoints,serviceaccounts,configmaps get,list");
    for (const grant of reader.filter((line) => !line.startsWith("/"))) {
      const resources = grant.split(" ")[0]?.split(",");
      expect(resources).not.toContain("secrets");
      expect(resources).not.toContain("*");
    }
    // The console writes two keys of its prefix, run requests and its intent key, and hands records to the notary. It
    // writes no decision, no enrolment and nothing in the ledger group. Its Check buttons invoke the checks function,
    // its one invoke row.
    expect(m.write.filter((w) => w.who === "console").map((w) => w.where)).toEqual([
      // Check now invokes the advisory fetch function.
      "lambda:wardensec-advisories:live",
      "lambda:wardensec-authority-notary:live",
      "lambda:wardensec-checks:live",
      "s3://wardensec-state-000000000000-aaaaaaaa/wardensec/wardensec/console/install-checks/*/slot-*.json",
      "s3://wardensec-state-000000000000-aaaaaaaa/wardensec/wardensec/console/intent-key.json",
      "s3://wardensec-state-000000000000-aaaaaaaa/wardensec/wardensec/console/runs/*",
    ]);
    expect(m.write.map((w) => w.who).sort()).toEqual([
      // the advisory fetch function's bucket.
      "advisories",
      "authority",
      // the notary's door addresses, under door/ of the release bucket.
      "authority",
      "checks",
      "console",
      "console",
      "console",
      "console",
      "console",
      "console",
      // the install gate writes its own prefix of the release bucket (plans, the bell's lease, its journal).
      "gate",
      // and the edge pool's wd- door users.
      "gate",
      // and the push step's staged values, into the one secret the scanner mounts.
      "gate",
      "sbom",
      // The export spool and the two opt-in delivery destinations.
      "scanner",
      "scanner",
      "scanner",
      // The scanner writes its state, ledger and exact replay object and deletes from its two lane queues.
      "scanner",
      "scanner",
      "scanner",
      "scanner",
      "scanner",
      // the sink's Slack channel row went with the bot.
    ]);
    // The notary writes authority records, once each, in this install's authority bucket, and, the address beside a
    // landed invite once under door/ of the release bucket, which only the gate reads.
    expect(m.write.filter((w) => w.who === "authority").map((w) => w.where)).toEqual([
      "s3://wardensec-authority-000000000000-aaaaaaaa-g*/r/*",
      "s3://wardensec-release-000000000000-aaaaaaaa/door/*",
    ]);
    // the gate's door users are the edge pool's wd- users and no other; the console gains no Cognito write. and the
    // push step's staged values, the one secret the scanner mounts; a write, never a read.
    expect(m.write.filter((w) => w.who === "gate").map((w) => w.where)).toEqual([
      "cognito-idp:wardensec-edge/wd-*",
      "s3://wardensec-release-000000000000-aaaaaaaa/gate/*",
      "secretsmanager:wardensec/<InstallId>/push-staged",
    ]);
    expect(m.write.some((w) => w.who === "console" && w.where.startsWith("cognito-idp:"))).toBe(false);
    expect(m.write.filter((w) => w.where.startsWith("logs:")).map((w) => w.who)).toEqual(["scanner"]);
    expect(m.dial.console_proxy).toEqual(["public-keys.auth.elb.us-east-1.amazonaws.com"]);
    // the model router's host left with the router;: the Slack bot's with the bot.
    expect(m.dial.sink).toEqual([]);
    expect(m.receive.map((r) => `${r.host}${r.path ?? ""}`)).not.toContain("console.wardensec.example.com/install*");
    expect(m.dial.install_responder).toEqual([]);
    // the chart's ExternalSecrets: the scanner's, the embers and the push step's staged values. The Slack bot token's
    // projection went with the bot.
    expect(m.secrets.map((s) => s.name)).toEqual([
      "wardensec/aaaaaaaa/embers",
      "wardensec/aaaaaaaa/push-staged",
      "wardensec/aaaaaaaa/scanner",
    ]);
  });

  // L5 of the mode boundary (setup): the manifest cannot hide a widening. Deployed mode's roles are what a long-lived,
  // reachable component holds, and none of them may hold a verb that shapes an estate. A template change that granted
  // the scanner, the console, the helpers or the setup responder one would fail here AND change the hash the operator
  // reviewed as ReviewedCapabilities — two different people would have to miss it.
  it("gives no deployed role a verb that creates or modifies a stack", () => {
    const forbidden = new Set(CLOUDFORMATION_STACK_WRITES.map((action) => `cloudformation:${action}`));
    const offenders = buildCapabilities({ release: RELEASE })
      .read.aws_roles.flatMap((role) => (role.actions ?? []).map((action) => ({ role: role.role, action })))
      .filter(({ action }) => forbidden.has(action))
      .map(({ role, action }) => `${role}: ${action}`);
    expect(offenders).toEqual([]);
  });

  // The manifest's `actions` list covers a role's INLINE policies only: a managed policy attached by ARN reaches it
  // as a name. The hub's read-only role is exactly that shape, so the assertion above would be vacuous for the most
  // important role in the product. This reads the templates themselves — every Allow statement of every role, inline
  // policy and managed policy the install path creates — so the claim "no deployed identity can create a stack" is
  // made against the thing that actually grants it. Wildcards count: `cloudformation:*` and `*` are widenings too.
  it("writes no Allow of a stack-mutating verb into any policy the install path creates", () => {
    const forbidden = CLOUDFORMATION_STACK_WRITES.map((action) => `cloudformation:${action}`);
    const covers = (granted: string): boolean => {
      if (granted === "*") return true;
      const pattern = new RegExp(`^${granted.replaceAll("*", "[A-Za-z0-9]*")}$`, "i");
      return forbidden.some((f) => pattern.test(f));
    };
    const offenders: string[] = [];
    let statements = 0;
    for (const spec of CAPABILITY_TEMPLATES) {
      const template = parseTemplate(readFileSync(join(ROOT, spec.file), "utf8")) as Record<string, unknown>;
      const resources = (template.Resources ?? {}) as Record<string, Record<string, unknown>>;
      for (const [logicalId, resource] of Object.entries(resources)) {
        const type = String(resource.Type);
        if (!/^AWS::IAM::(Role|ManagedPolicy|RolePolicy|Policy)$/.test(type)) continue;
        const properties = (resource.Properties ?? {}) as Record<string, unknown>;
        const documents = [
          properties.PolicyDocument,
          ...(Array.isArray(properties.Policies) ? properties.Policies : []).map(
            (p) => (p as Record<string, unknown>).PolicyDocument,
          ),
        ];
        for (const document of documents) {
          const raw = (document as { Statement?: unknown } | undefined)?.Statement;
          for (const s of (Array.isArray(raw) ? raw : raw === undefined ? [] : [raw]) as Record<string, unknown>[]) {
            if (s.Effect !== "Allow") continue;
            statements++;
            const actions = Array.isArray(s.Action) ? s.Action : s.Action === undefined ? [] : [s.Action];
            for (const action of actions) {
              if (typeof action === "string" && covers(action)) offenders.push(`${spec.name}/${logicalId}: ${action}`);
            }
          }
        }
      }
    }
    expect(offenders).toEqual([]);
    // The walk found the policies it claims to have read, rather than quietly matching nothing.
    expect(statements).toBeGreaterThan(30);
  });

  // The notary's role is the one writer of the authority bucket, so the holders are two; its write is named under
  // the authority area above.
  it("declares the console's and the notary's s3:PutObject as writes rather than pretending they have none", () => {
    // The deployed console legitimately holds s3:PutObject, to write its bundles and boards to the state bucket. The
    // assertions above are over what SETUP mode may write. Setup now holds s3:PutObject too, for stocking alone (held
    // to src/setup/stock.ts by src/setup/mode.test.ts), so this test's subject changed: the console's write is still
    // not covered by the setup door, and this is what covers it: it is named, in the manifest, under the same hash the
    // operator reviews as ReviewedCapabilities.
    expect(MUTATING_ACTIONS.filter(([s, a]) => `${s}:${a}` === "s3:PutObject")).toEqual(
      STOCK_MUTATING_ACTIONS.filter(([s]) => s === "s3"),
    );
    const m = buildCapabilities({ release: RELEASE });
    const holders = m.read.aws_roles.filter((r) => (r.actions ?? []).includes("s3:PutObject")).map((r) => r.role);
    // the checks function's claim markers are the third, declared under the checks area. the advisory fetch function's
    // role writes its bucket, declared under the scanner area as "advisories".
    expect([...holders].sort()).toEqual([
      "Wardensec-Advisories-Fetch",
      "Wardensec-Authority-Notary",
      "Wardensec-Checks",
      "Wardensec-Console",
      "Wardensec-Hub-ReadOnly",
      "Wardensec-Sbom-Export",
    ]);
    expect(m.write.filter((w) => w.who === "sbom")).toEqual([
      expect.objectContaining({ where: expect.stringMatching(/\/sbom\/report-state[.]json$/) }),
    ]);
    expect(m.write).toContainEqual({ who: "scanner", where: "s3://wardensec-advisories-000000000000-aaaaaaaa-n/r" });
    expect(m.write.some((w) => w.who === "advisories")).toBe(true);
    expect(m.write.some((w) => w.who === "console")).toBe(true);
    expect(m.write.some((w) => w.who === "authority")).toBe(true);
    expect(m.write.some((w) => w.who === "checks")).toBe(true);
  });
});

describe("the diff a reviewer reads", () => {
  const manifest = buildCapabilities({ release: RELEASE });
  const diff = diffCapabilities(rebased(ORIGIN_MAIN), manifest);

  it("names the AWS front door as what this release adds", () => {
    // the proxy's hosts are the install's derivation now, so they are read off the manifest, not a diff.
    expect(manifest.dial.console_proxy).toEqual(["public-keys.auth.elb.us-east-1.amazonaws.com"]);
    // the setup page went with the setup plane, so the front door adds no /install route and no setup role.
    expect(diff.filter((l) => l.includes("/install*"))).toEqual([]);
    expect(diff.some((l) => l.startsWith("+ read role") && l.includes("-install"))).toBe(false);
  });

  it("has no Cloudflare front door", () => {
    expect(
      Object.values(manifest.dial)
        .flat()
        .some((h) => h.includes("cloudflareaccess.com")),
    ).toBe(false);
    expect(manifest.secrets.some((x) => x.name.endsWith("/console"))).toBe(false);
  });

  // The eks-audit collector reads each discovered cluster's control-plane group in the cluster's own region, so the
  // scanner proxy gains one `logs.<r>` host per proxied region — and nothing else: no apiserver hostname, ever.
  it("dials the eks-audit collector's logs host per proxied region, no apiserver hostname, and nothing for the sink", () => {
    for (const r of ["ap-southeast-2", "eu-west-1"])
      expect(manifest.dial.scanner_proxy).toContain(`logs.${r}.amazonaws.com`);
    // retired the model router and the Slack bot: the sink dials nothing.
    expect(manifest.dial.sink).toEqual([]);
    expect(manifest.dial.scanner_proxy.some((h) => h.includes("eks.amazonaws.com"))).toBe(false);
  });

  // The builder sorts each role's managed policies and the diff joins them in order, so a baseline holding the same
  // set in another order reports a change to a role nothing changed. The spoke read role's set is identical on both
  // sides; the hub role gained the ledger policy and two opt-in export actions.
  it("reports no change to a read role whose managed set did not change", () => {
    expect(diff.filter((l) => l.includes("read role Wardensec-Spoke-ReadOnly "))).toEqual([]);
    expect(diff.filter((l) => l.includes("read role Wardensec-Hub-ReadOnly "))).toEqual([HUB_READ_LEDGER_LINE]);
  });

  it("is empty against itself", () => {
    const m = buildCapabilities({ release: RELEASE });
    expect(diffCapabilities(m, m)).toEqual([]);
  });
});

// Reading a proxy's allowlist moved with its format: the squid.conf reader is gone and the hosts a proxy document
// admits are read by the proxy's own parser, held in tools/egress-allowlist.test.ts.

// One install per estate: the hub role and its managed policies have fixed names, so the manifest names
// them the same way for every estate, whatever the console's address and whatever the install's id.
describe("the hub roles are named by their fixed names", () => {
  const hubTemplate = parseTemplate(readFileSync(join(ROOT, "infra/cloudformation/wardensec-hub.yaml"), "utf8"));
  const hubSpec = CAPABILITY_TEMPLATES.find((t) => t.name === "hub") as (typeof CAPABILITY_TEMPLATES)[number];
  const ctx: TemplateContext = { instance: "wardensec", consoleEnabled: true, provider: "alb-cognito" };

  it("names the hub role and its managed policies as the template does", () => {
    const role = rolesOfTemplate(hubTemplate, hubSpec, ctx).find((r) => r.role.startsWith("Wardensec-Hub-ReadOnly"));
    expect(role?.role).toBe("Wardensec-Hub-ReadOnly");
    expect(role?.managed).toEqual([
      "SecurityAudit",
      "ViewOnlyAccess",
      "Wardensec-Deny-DataPlane",
      "Wardensec-Deny-Secrets",
      "Wardensec-ReadExtras",
      "Wardensec-ReadExtras-Ledger",
    ]);
  });

  it("names no role with a placeholder it could not fill", () => {
    for (const spec of CAPABILITY_TEMPLATES) {
      const template = parseTemplate(readFileSync(join(ROOT, spec.file), "utf8"));
      for (const role of rolesOfTemplate(template, spec, ctx)) expect(role.role, spec.name).not.toMatch(/[<>]/);
    }
  });
});

// the rows a release grants are written one file per area under tools/capabilities/, so two designs that each grant
// something to their own component never edit one table. The composition is checked here; the golden above proves the
// split changed no byte of the manifest.
describe("capability rows come from one file per area", () => {
  const facts: ReleaseFacts = {
    instance: "wardensec",
    region: "eu-west-1",
    account: "111122223333",
    globalRegion: "us-east-1",
    stateBucket: "wardensec-state-111122223333-abcdefgh",
    ledgerLogGroup: "/wardensec/ledger",
    consoleEnabled: true,
    provider: "alb-cognito",
    consoleHostname: "console.prod.example.invalid",
    signingHostname: "sign.prod.example.invalid",
    zone: "prod.example.invalid",
    kubernetes: {},
    dial: {
      scanner_proxy: ["sts.eu-west-1.amazonaws.com"],
      sink: ["slack.com"],
      console_proxy: ["keys.example.invalid"],
    },
    secrets: [],
  };
  const input: AreaInput = { facts, edgeTemplate: true, defend: false };

  // the bell's derived hub parameters, the agents' AgentModelArns among them, add no capability of the gate's own: its
  // writes stay its release prefix and, with the console edge, the door users of the edge pool, and the agents' invoke
  // grants are the template's, on that parameter.
  it("gives the install gate its release prefix and the door users only, whatever hub parameters the bell derives", () => {
    const gate = CAPABILITY_AREAS.find((a) => a.area === "gate") as CapabilityArea;
    expect(gate.rows(input)).toEqual({
      write: [
        { who: "gate", where: "cognito-idp:wardensec-edge/wd-*" },
        // the push step's staged values, proved against each applied secret.stage.
        { who: "gate", where: "secretsmanager:wardensec/<InstallId>/push-staged" },
        { who: "gate", where: `s3://${facts.stateBucket.replace(/^wardensec-state-/, "wardensec-release-")}/gate/*` },
      ],
      dial: { install_responder: [] },
      receive: [],
    });
    const hub = readFileSync(join(ROOT, "infra/cloudformation/wardensec-hub.yaml"), "utf8");
    const ceilings = readFileSync(join(ROOT, "infra/cloudformation/wardensec-boundaries.yaml"), "utf8");
    const pinned = [hub, ceilings].flatMap((body) =>
      body.split("\n").filter((line) => line.includes('"Sid":"PinnedModelsOnly"')),
    );
    // The three grants of the call (the invoke role's policy, its boundary, the model endpoint), each with both
    // statements: the chosen models as they are, and the routed models only through a chosen profile.
    expect(pinned).toHaveLength(3);
    for (const l of pinned) {
      expect(l).toContain('"Action":"bedrock:InvokeModel","Resource": !Ref AgentModelArns}');
      expect(l).toContain('!If [AgentsRouted, {"Sid":"RoutedModelsThroughProfiles","Effect":"Allow",');
      expect(l).toContain(
        '"Action":"bedrock:InvokeModel","Resource": !Ref AgentRoutedModelArns,"Condition":{"ArnEquals":{"bedrock:InferenceProfileArn": !Ref AgentModelArns}}}, !Ref "AWS::NoValue"]',
      );
    }
  });

  // (-8): with Defend on, the gate subscribes each keeper's confirmation address to the confirm topic after a signed
  // defend.enable, and the console gains nothing. This test's subject changed: the gate's other Defend write is the
  // member-defend StackSet's DefendEnabled per existing instance.
  it("gives the install gate the confirm subscriptions with Defend on, and the console no subscription", () => {
    const gate = CAPABILITY_AREAS.find((a) => a.area === "gate") as CapabilityArea;
    expect(gate.rows({ ...input, defend: true }).write).toEqual([
      ...gate.rows(input).write,
      { who: "gate", where: "sns:wardensec-defend-confirm" },
      { who: "gate", where: "cloudformation:stackset/wardensec-member-defend" },
    ]);
    const all = composeAreaRows({ ...input, defend: true }).write;
    expect(all.filter((w) => w.where === "sns:wardensec-defend-confirm").map((w) => w.who)).toEqual(["gate"]);
    expect(all.some((w) => w.who === "console" && w.where.startsWith("sns:"))).toBe(false);
  });

  it("registers the ten areas in the plan's order, the checks function's last", () => {
    expect(CAPABILITY_AREAS.map((a) => a.area)).toEqual([
      "scanner",
      "console",
      "authority",
      "gate",
      "defend",
      "witness",
      "broker",
      "obs",
      "relay",
      "checks",
    ]);
  });

  it("gives every component and every dial list exactly one owning area", () => {
    const who = CAPABILITY_AREAS.flatMap((a) => a.who);
    expect(new Set(who).size).toBe(who.length);
    const dial = CAPABILITY_AREAS.flatMap((a) => a.dial);
    expect(new Set(dial).size).toBe(dial.length);
    expect([...dial].sort()).toEqual(["console_proxy", "install_responder", "scanner_proxy", "sink"]);
  });

  it("writes each area's rows under its own name only", () => {
    for (const area of CAPABILITY_AREAS) {
      const rows = area.rows(input);
      for (const w of rows.write) expect(area.who, `${area.area} wrote as ${w.who}`).toContain(w.who);
      for (const key of Object.keys(rows.dial)) expect(area.dial, `${area.area} filled ${key}`).toContain(key);
    }
  });

  it("composes to the rows the manifest carries: scanner, sink, console, the notary and the checks function", () => {
    const rows = composeAreaRows(input);
    expect([...rows.write.map((w) => w.who)].sort()).toEqual([
      // the advisory fetch function's bucket, and Check now.
      "advisories",
      "authority",
      "authority",
      "checks",
      "console",
      "console",
      "console",
      "console",
      "console",
      "console",
      // the install gate writes its own prefix of the release bucket (plans, the bell's lease, its journal).
      "gate",
      // and the edge pool's wd- door users.
      "gate",
      // and the push step's staged values, into the one secret the scanner mounts.
      "gate",
      "sbom",
      // The export spool and the two opt-in delivery destinations.
      "scanner",
      "scanner",
      "scanner",
      // The scanner writes its state, ledger and exact replay object and deletes from its two lane queues.
      "scanner",
      "scanner",
      "scanner",
      "scanner",
      "scanner",
      // the sink's Slack channel row went with the bot.
    ]);
    expect(rows.dial.scanner_proxy).toEqual(["sts.eu-west-1.amazonaws.com"]);
    expect(rows.dial.sink).toEqual(["slack.com"]);
    expect(rows.dial.console_proxy).toEqual(["keys.example.invalid"]);
    // The setup plane is gone: the install path dials and receives nothing until the gate lands.
    expect(rows.dial.install_responder).toEqual([]);
    expect(rows.receive.map((r) => r.to)).toEqual(["wardensec-console:8080", "lambda:wardensec-signer:live"]);
    // The areas whose designs have not landed grant nothing yet. The authority area's one row is the notary's write
    // held above.
    for (const name of ["defend", "witness", "broker", "obs", "relay"]) {
      const area = CAPABILITY_AREAS.find((a) => a.area === name) as CapabilityArea;
      expect(area.rows(input), name).toEqual({ write: [], dial: {}, receive: [] });
    }
  });

  it("refuses an area that grants under another area's name, or fills a list it does not own", () => {
    const thief: CapabilityArea = {
      area: "obs",
      who: ["obs"],
      dial: [],
      rows: () => ({ write: [{ who: "scanner", where: "s3://elsewhere/*" }], dial: {}, receive: [] }),
    };
    expect(() => composeAreaRows(input, [...CAPABILITY_AREAS.filter((a) => a.area !== "obs"), thief])).toThrow(
      /obs writes as scanner/,
    );
    const dialer: CapabilityArea = {
      area: "relay",
      who: ["relay"],
      dial: [],
      rows: () => ({ write: [], dial: { sink: ["collector.example.invalid"] }, receive: [] }),
    };
    expect(() => composeAreaRows(input, [...CAPABILITY_AREAS.filter((a) => a.area !== "relay"), dialer])).toThrow(
      /relay fills dial list sink/,
    );
    const twin: CapabilityArea = {
      area: "relay",
      who: ["scanner"],
      dial: [],
      rows: () => ({ write: [], dial: {}, receive: [] }),
    };
    expect(() => composeAreaRows(input, [...CAPABILITY_AREAS.filter((a) => a.area !== "relay"), twin])).toThrow(
      /scanner is owned by two areas/,
    );
  });
});

// ---- the console's powers, judged by the policy evaluator (authority-and-license.md 3.4, SC-) ---------------
//
// The manifest says what the console writes. This proves IAM agrees, for one rendered install with the console on: the
// console role's own policy, the permissions boundary it carries and the bucket policies are read out of the hub
// template, and a request is allowed only when the role's policy allows it, the boundary allows it, and nothing denies
// it. The identity evaluator checks the grants. The bucket evaluator also binds each statement to its principal.
describe("the console role can do what the manifest says and nothing the authority took away", () => {
  const hubTemplate = TEMPLATES.find((t) => t.name === "hub") as Template;
  const ceilingTemplate = TEMPLATES.find((t) => t.name === "boundaries");
  if (!ceilingTemplate) throw new Error("missing administrator boundaries");
  const hubDocs = [
    ...extractPolicyDocuments(loadTemplate(hubTemplate)),
    ...extractPolicyDocuments(loadTemplate(ceilingTemplate)),
  ];
  const on = { ...hubTemplate.map, conditions: { ...hubTemplate.map.conditions, CreateConsole: true } };
  const render = (id: string, path = "PolicyDocument"): Statement[] =>
    (
      renderJson(placeholderDoc(findPolicyDoc(hubDocs, id, path), on), INSTALL_VALUES, { strict: true }) as {
        Statement: Statement[];
      }
    ).Statement;
  const IDENTITY = render("ConsoleRole", "Policies[0].PolicyDocument");
  const BOUNDARY = renderJson<{ Statement: Statement[] }>(
    placeholderDoc(findPolicyDoc(hubDocs, "ConsoleBoundary"), {
      ...ceilingTemplate.map,
      conditions: { ...ceilingTemplate.map.conditions, IncludesDefend: false },
    }),
    INSTALL_VALUES,
    { strict: true },
  ).Statement;
  const bucket = (id: string) =>
    renderJson<BucketPolicy>(placeholderDoc(findPolicyDoc(hubDocs, id), on), INSTALL_VALUES, { strict: true });
  const STATE_POLICY = bucket("StateBucketPolicy");
  const AUTHORITY_POLICY = bucket("AuthorityBucketPolicy");

  const P = INSTALL_VALUES.P as string;
  const REGION = INSTALL_VALUES.REGION as string;
  const ACCOUNT = INSTALL_VALUES.HUB_ACCT as string;
  const STATE = `arn:${P}:s3:::${INSTALL_VALUES.STATE_BUCKET as string}`;
  const AUTHORITY = `arn:${P}:s3:::${INSTALL_VALUES.AUTHORITY_BUCKET as string}`;
  const NOTARY = `arn:${P}:lambda:${REGION}:${ACCOUNT}:function:wardensec-authority-notary`;
  const GROUP = `arn:${P}:logs:${REGION}:${ACCOUNT}:log-group:/wardensec/ledger/${INSTALL_VALUES.INSTALL_ID as string}`;
  const CONTEXT = {
    "aws:PrincipalArn": `arn:${P}:iam::${ACCOUNT}:role/Wardensec-Console`,
    "aws:SecureTransport": "true",
    "aws:SourceVpce": (INSTALL_VALUES.VPCE_IDS as string[])[0] as string,
    "aws:ViaAWSService": "false",
    "s3:if-none-match": "*",
  };

  const bucketDenials = (policy: BucketPolicy, action: string, resource: string) =>
    evaluateBucket(
      policy,
      { Version: "2012-10-17", Statement: [] },
      { principal: CONTEXT["aws:PrincipalArn"], action, resource, context: CONTEXT },
      ACCOUNT,
    ).deniedBy;
  const may = (action: string, resource: string, bucketPolicy?: BucketPolicy): boolean => {
    const req = { action, resource, context: CONTEXT, unproven: "ignore" } as const;
    const identity = evaluate(IDENTITY, req);
    const boundary = evaluate(BOUNDARY, req);

    return (
      identity.allowed &&
      identity.blockedBy.length === 0 &&
      boundary.allowed &&
      boundary.blockedBy.length === 0 &&
      (!bucketPolicy || bucketDenials(bucketPolicy, action, resource).length === 0)
    );
  };

  it("read only the hub's alarm namespace and two topic counts", () => {
    const alarm = `arn:${P}:cloudwatch:${REGION}:${ACCOUNT}:alarm:`;
    const topic = `arn:${P}:sns:${REGION}:${ACCOUNT}:`;
    expect(may("cloudwatch:DescribeAlarms", `${alarm}wardensec-deadman-log`)).toBe(true);
    expect(may("cloudwatch:DescribeAlarms", `${alarm}customer-alarm`)).toBe(false);
    expect(may("cloudwatch:DisableAlarmActions", `${alarm}wardensec-deadman-log`)).toBe(false);
    for (const name of ["wardensec-pager", "wardensec-notice"]) {
      expect(may("sns:GetTopicAttributes", topic + name)).toBe(true);
      expect(may("sns:ListSubscriptionsByTopic", topic + name)).toBe(false);
      expect(may("sns:SetTopicAttributes", topic + name)).toBe(false);
    }
    expect(may("sns:GetTopicAttributes", `${topic}other`)).toBe(false);
  });

  it("is named Wardensec-Console, inside the guard's protected names", () => {
    const role = rolesOfTemplate(
      parseTemplate(readFileSync(join(ROOT, "infra/cloudformation/wardensec-hub.yaml"), "utf8")),
      CAPABILITY_TEMPLATES.find((t) => t.name === "hub") as (typeof CAPABILITY_TEMPLATES)[number],
      { instance: "wardensec", consoleEnabled: true, provider: "alb-cognito" },
    ).find((r) => r.role.toLowerCase().includes("console"));
    const resources = loadTemplate(hubTemplate).Resources as Record<
      string,
      { Properties: { PermissionsBoundary?: unknown } }
    >;
    expect(resources.ConsoleRole?.Properties.PermissionsBoundary).toEqual({
      "Fn::Sub": `arn:\${AWS::Partition}:iam::\${AWS::AccountId}:policy/Wardensec-Boundary-Console`,
    });
    expect(role?.role).toBe("Wardensec-Console");
    expect(role?.role).toMatch(/^Wardensec-/);
  });

  it("invokes the notary through its live alias and this stack's version, and in no other way", () => {
    expect(may("lambda:InvokeFunction", `${NOTARY}:live`)).toBe(true);
    // Lambda authorises an alias invoke on the version it resolves to: this stack's own version.
    expect(may("lambda:InvokeFunction", `${NOTARY}:1`)).toBe(true);
    for (const target of [
      NOTARY,
      `${NOTARY}:$LATEST`,
      `${NOTARY}:2`,
      `arn:${P}:lambda:${REGION}:${ACCOUNT}:function:wardensec-install:live`,
    ])
      expect(may("lambda:InvokeFunction", target), target).toBe(false);
    for (const action of [
      "lambda:UpdateFunctionCode",
      "lambda:UpdateAlias",
      "lambda:AddPermission",
      "lambda:GetFunction",
      "lambda:InvokeAsync",
    ])
      expect(may(action, `${NOTARY}:live`), action).toBe(false);
  });

  it("invokes the checks function through its live alias and this stack's version, and in no other way", () => {
    const CHECKS = `arn:${P}:lambda:${REGION}:${ACCOUNT}:function:wardensec-checks`;
    expect(may("lambda:InvokeFunction", `${CHECKS}:live`)).toBe(true);
    expect(may("lambda:InvokeFunction", `${CHECKS}:1`)).toBe(true);
    for (const target of [CHECKS, `${CHECKS}:$LATEST`, `${CHECKS}:2`, `${CHECKS}-other:live`])
      expect(may("lambda:InvokeFunction", target), target).toBe(false);
    for (const action of [
      "lambda:UpdateFunctionCode",
      "lambda:UpdateAlias",
      "lambda:AddPermission",
      "lambda:InvokeAsync",
    ])
      expect(may(action, `${CHECKS}:live`), action).toBe(false);
  });

  it("explicitly denies $LATEST and the unqualified ARN of all three functions, and admits the advisories alias", () => {
    const fn = (n: string) => `arn:${P}:lambda:${REGION}:${ACCOUNT}:function:${n}`;
    const denied = (resource: string) =>
      evaluate(IDENTITY, { action: "lambda:InvokeFunction", resource, context: CONTEXT, unproven: "ignore" }).blockedBy;
    for (const n of ["wardensec-authority-notary", "wardensec-checks", "wardensec-advisories"]) {
      expect(may("lambda:InvokeFunction", fn(`${n}:live`)), n).toBe(true);
      expect(may("lambda:InvokeFunction", fn(`${n}:1`)), n).toBe(true);
      for (const target of [fn(n), fn(`${n}:$LATEST`)]) expect(denied(target), target).toContain("UnpublishedDeny");
    }
  });

  it("can read Watch lane and hourly finding evidence without writing it or drafting Defend plans", () => {
    const scope = `${STATE}/wardensec/wardensec`;
    for (const key of [
      "events/2026/10/20/08/20261020T080002Z-00000001-0000.ndjson.gz",
      "lane/receipts/2026/10/20/08/20261020T080002Z-00000001.json",
      "profiles/log/findings/01JAAAAAAAAAAAAAAAAAAAAAAA.json.gz",
      "profiles/log/dashboard/current.json",
    ]) {
      expect(may("s3:GetObject", `${scope}/${key}`, STATE_POLICY), key).toBe(true);
      expect(may("s3:PutObject", `${scope}/${key}`, STATE_POLICY), key).toBe(false);
    }
    expect(
      may("s3:PutObject", `${scope}/console/defend/plans/2026102008/01JAAAAAAAAAAAAAAAAAAAAAAA.json`, STATE_POLICY),
    ).toBe(false);
  });

  it("writes run requests and its intent key, and no decision, enrolment, head or other key", () => {
    const prefix = `${STATE}/wardensec/wardensec/console`;
    expect(may("s3:PutObject", `${prefix}/runs/01JAAAAAAAAAAAAAAAAAAAAAAA.json`, STATE_POLICY)).toBe(true);
    expect(may("s3:PutObject", `${prefix}/intent-key.json`, STATE_POLICY)).toBe(true);
    for (const key of [
      "decisions/01JAAAAAAAAAAAAAAAAAAAAAAA.json",
      "head.json",
      "operators/E-01JAAAAAAAAAAAAAAAAAAAAAAA.json",
      "operators/head.json",
      "marks/01JAAAAAAAAAAAAAAAAAAAAAAA.json",
      "anything.json",
    ])
      expect(may("s3:PutObject", `${prefix}/${key}`, STATE_POLICY), key).toBe(false);
    expect(may("s3:PutObject", `${STATE}/wardensec/wardensec/board.json`, STATE_POLICY)).toBe(false);
    // The bucket refuses the same writes even to an identity policy that allowed them, so a later widening of the
    // role's own document cannot bring a decision write back on its own.
    const everything: Statement[] = [{ Effect: "Allow", Action: "s3:PutObject", Resource: "*" }];
    const bucketBlocks = (key: string): string[] => bucketDenials(STATE_POLICY, "s3:PutObject", `${prefix}/${key}`);
    expect(
      evaluate(everything, {
        action: "s3:PutObject",
        resource: `${prefix}/decisions/x`,
        context: CONTEXT,
        unproven: "ignore",
      }).allowed,
    ).toBe(true);
    for (const key of ["decisions/x.json", "operators/E-x.json", "head.json"])
      expect(bucketBlocks(key), key).toContain("DenyConsolePutOutsideConsole");
    expect(bucketBlocks("runs/x.json")).toEqual([]);
  });

  it("writes nothing in the ledger group, on any stream", () => {
    for (const stream of ["decisions/wardensec", "wardensec/2026-10-05T06:00:00Z", "anything"])
      for (const action of ["logs:CreateLogStream", "logs:PutLogEvents"])
        expect(may(action, `${GROUP}:log-stream:${stream}`), `${action} ${stream}`).toBe(false);
  });

  it("reads the authority bucket and writes nothing there", () => {
    expect(may("s3:GetObject", `${AUTHORITY}/r/000000000001.json`, AUTHORITY_POLICY)).toBe(true);
    expect(may("s3:GetObjectVersion", `${AUTHORITY}/r/000000000001.json`, AUTHORITY_POLICY)).toBe(true);
    expect(may("s3:ListBucketVersions", AUTHORITY, AUTHORITY_POLICY)).toBe(true);
    expect(may("s3:ListBucket", AUTHORITY, AUTHORITY_POLICY)).toBe(true);
    expect(may("s3:PutObject", `${AUTHORITY}/r/000000000002.json`, AUTHORITY_POLICY)).toBe(false);
    // Another bucket that merely looks like it stays out of reach.
    expect(may("s3:GetObject", `arn:${P}:s3:::someone-elses-bucket/r/000000000001.json`)).toBe(false);
  });

  // The console staged the Slack bot token, and the bot is gone, so it stages no secret at all now.
  it("keeps the reads it had, stages no secret and reads no secret", () => {
    expect(may("s3:GetObject", `${STATE}/wardensec/wardensec/board.json`, STATE_POLICY)).toBe(true);
    const secret = `arn:${P}:secretsmanager:${REGION}:${ACCOUNT}:secret:wardensec/${INSTALL_VALUES.INSTALL_ID as string}/sink-slack-AbCdEf`;
    expect(may("secretsmanager:PutSecretValue", secret)).toBe(false);
    expect(may("secretsmanager:GetSecretValue", secret)).toBe(false);
  });

  // no Slack bot exists, so the hub creates no secret for its token and no resource policy names one.
  // The console's grants above still refuse that ARN, whatever a stale stack still holds.
  it("creates no Slack bot-token secret in the hub", () => {
    const resources = (loadTemplate(hubTemplate) as { Resources: Record<string, { Type: string }> }).Resources;
    expect(Object.keys(resources).filter((id) => /SlackToken|SinkSecret/.test(id))).toEqual([]);
    const secrets = Object.values(resources).filter((r) => r.Type === "AWS::SecretsManager::Secret");
    expect(JSON.stringify(secrets)).not.toMatch(/sink-slack|slack_bot_token/);
    expect(secrets.length).toBeGreaterThan(0);
  });

  // the sink answers every digest NOT_PUSHED, so a metric or an alarm on that answer counts nothing; the hub keeps
  // neither, nor the PushEnabled switch that only governed them.
  it("creates no metric or alarm on the sink's post answer, and no PushEnabled parameter", () => {
    const t = loadTemplate(hubTemplate) as {
      Parameters: Record<string, unknown>;
      Conditions: Record<string, unknown>;
      Resources: Record<string, { Type: string; Properties?: Record<string, unknown> }>;
    };
    expect(Object.keys(t.Parameters)).not.toContain("PushEnabled");
    expect(Object.keys(t.Conditions)).not.toContain("PushConfigured");
    expect(JSON.stringify(t.Resources)).not.toMatch(/WardensecPosted|WardensecPostFailed|wardensec-post/);
    expect(JSON.stringify(t.Resources)).toMatch(/"WardensecRan"/);
  });

  // the door hashes a signed-in address under the people key, and the fold reads the hub role's commitment tags. The
  // console gains those two reads and the decrypt the first needs, through Secrets Manager only, and no write.
  it("reads the people key through Secrets Manager, the hub role's tags, and no other secret", () => {
    const install = INSTALL_VALUES.INSTALL_ID as string;
    const secret = (name: string) =>
      `arn:${P}:secretsmanager:${REGION}:${ACCOUNT}:secret:wardensec/${install}/${name}-AbCdEf`;
    const cmk = `arn:${P}:kms:${REGION}:${ACCOUNT}:key/${INSTALL_VALUES.SECRETS_KEY_ID as string}`;
    const viaSm = { ...CONTEXT, "kms:ViaService": `secretsmanager.${REGION}.amazonaws.com` };
    const mayIn = (action: string, resource: string, context: Record<string, string>): boolean => {
      const req = { action, resource, context, unproven: "ignore" } as const;
      const identity = evaluate(IDENTITY, req);
      const boundary = evaluate(BOUNDARY, req);
      return identity.allowed && identity.blockedBy.length === 0 && boundary.allowed && boundary.blockedBy.length === 0;
    };
    expect(may("secretsmanager:GetSecretValue", secret("people-key"))).toBe(true);
    for (const other of ["scanner", "sink-slack", "people-key-old"]) {
      expect(may("secretsmanager:GetSecretValue", secret(other)), other).toBe(false);
    }
    expect(may("secretsmanager:PutSecretValue", secret("people-key"))).toBe(false);
    expect(mayIn("kms:Decrypt", cmk, viaSm)).toBe(true);
    expect(mayIn("kms:Decrypt", cmk, { ...CONTEXT, "kms:ViaService": `s3.${REGION}.amazonaws.com` })).toBe(false);
    expect(mayIn("kms:Encrypt", cmk, viaSm)).toBe(false);
    expect(may("iam:ListRoleTags", `arn:${P}:iam::${ACCOUNT}:role/Wardensec-Hub-ReadOnly`)).toBe(true);
    expect(may("iam:ListRoleTags", `arn:${P}:iam::${ACCOUNT}:role/Wardensec-Console`)).toBe(false);
    expect(may("iam:TagRole", `arn:${P}:iam::${ACCOUNT}:role/Wardensec-Hub-ReadOnly`)).toBe(false);
    // The secret's own policy refuses its value to every other principal, the hub role under the same boundary included.
    const SECRET_POLICY = render("PeopleKeySecretPolicy", "ResourcePolicy");
    const refused = (principal: string) =>
      evaluate(SECRET_POLICY, {
        action: "secretsmanager:GetSecretValue",
        resource: secret("people-key"),
        context: { ...CONTEXT, "aws:PrincipalArn": `arn:${P}:iam::${ACCOUNT}:role/${principal}` },
        unproven: "ignore",
      }).blockedBy.length > 0;
    expect(refused("Wardensec-Console")).toBe(false);
    for (const other of ["Wardensec-Hub-ReadOnly", "Wardensec-Deploy", "wardensec-secrets-reader"]) {
      expect(refused(other), other).toBe(true);
    }
  });
});

// two goldens. Off is the release's manifest as it was, with no Defend role and no Defend write. On is that manifest
// plus exactly the Defend roles and the Defend writes, and the Defend stacks' words, and it still holds no verb that
// shapes a stack.
describe("the Defend capability manifest (DF-S35)", () => {
  const off = buildCapabilities({ release: RELEASE });
  const on = buildCapabilities({ release: RELEASE, defend: true });
  const DEFEND_ROLES = [
    "Wardensec-Defend-Act",
    "Wardensec-Defend-FenceWriter",
    "Wardensec-Defend-K8s",
    "Wardensec-Defend-Verifier",
  ];

  it("is the Defend golden file, byte for byte", () => {
    expect(manifestJson(on)).toBe(manifestJson(readManifest(join(ROOT, GOLDEN_DEFEND_PATH))));
  });

  // the console's live source files plan requests, act requests and signatures where the verifier reads them, under
  // console/defend/ (ConsoleWrite's DefendOn resource). The manifest says so with Defend on, and only then.
  it("lists the console's one Defend write prefix with Defend on, and not with it off", () => {
    const where = "s3://wardensec-state-000000000000-aaaaaaaa/wardensec/wardensec/console/defend/*";
    expect(on.write.filter((w) => w.who === "console").map((w) => w.where)).toContain(where);
    expect(off.write.some((w) => w.where === where)).toBe(false);
  });

  it("grants nothing of Defend's when Defend is off", () => {
    expect(off.read.aws_roles.filter((r) => r.role.startsWith("Wardensec-Defend"))).toEqual([]);
    expect(off.write.filter((w) => DEFEND_AREA.who.includes(w.who))).toEqual([]);
    expect((off.plan ?? []).map((p) => p.template).filter((t) => t.startsWith("defend"))).toEqual([]);
  });

  it("adds exactly the Defend roles, the Defend writes and the Defend stacks' words when it is on", () => {
    const diff = diffCapabilities(off, on);
    expect(diff.filter((l) => l.startsWith("- ") || l.startsWith("~ "))).toEqual([]);
    expect(
      diff
        .filter((l) => l.startsWith("+ read role"))
        .map((l) => l.split(" ")[3])
        .sort(),
    ).toEqual(DEFEND_ROLES);
    expect(diff.filter((l) => l.startsWith("+ plan")).map((l) => l.split(" ")[2])).toEqual([
      "defend",
      "defend-cluster",
      "member-defend",
    ]);
    const writes = on.write.filter((w) => DEFEND_AREA.who.includes(w.who)).map((w) => `${w.who} ${w.where}`);
    expect(writes).toEqual([
      "defend-act each Defend account: the actions of DEFEND_ACTIONS, under Wardensec-Defend-Act, only from the enclave",
      "defend-k8s each Defend cluster: the ClusterRole wardensec-defend, as the group wardensec-defend",
      "fence-writer each Defend account: attaches and detaches only the fixed Warden deny policy, under Wardensec-Defend-FenceWriter",
      "verifier logs:/wardensec/ledger-defend",
      "verifier s3://wardensec-state-000000000000-aaaaaaaa/wardensec/wardensec/defend/*",
      "verifier sns:wardensec-pager",
    ]);
    // and the install gate's Defend writes, the keepers' confirm subscriptions after a signed defend.enable, and the
    // member-defend StackSet's existing instances.
    expect(on.write.filter((w) => w.who === "gate").map((w) => w.where)).toEqual([
      "cloudformation:stackset/wardensec-member-defend",
      "cognito-idp:wardensec-edge/wd-*",
      "s3://wardensec-release-000000000000-aaaaaaaa/gate/*",
      // the push step's staged values (on with Defend off too).
      "secretsmanager:wardensec/<InstallId>/push-staged",
      "sns:wardensec-defend-confirm",
    ]);
    // and the console's one Defend write prefix, where the verifier reads its plan and act requests.
    expect(on.write.filter((w) => w.who === "console" && w.where.endsWith("/console/defend/*")).length).toBe(1);
    // one more, the gate's member-defend StackSet write.
    expect(diff.filter((l) => l.startsWith("+ write")).length).toBe(writes.length + 3);
  });

  it("gives no Defend role a verb that creates or modifies a stack", () => {
    const forbidden = new Set(CLOUDFORMATION_STACK_WRITES.map((action) => `cloudformation:${action}`));
    const offenders = on.read.aws_roles
      .flatMap((role) => (role.actions ?? []).map((action) => `${role.role}: ${action}`))
      .filter((l) => forbidden.has(l.slice(l.indexOf(": ") + 2)));
    expect(offenders).toEqual([]);
  });

  it("is written by the CLI with --defend", () => {
    const out: string[] = [];
    expect(main(["--release", RELEASE, "--defend", "--check", GOLDEN_DEFEND_PATH], (s) => void out.push(s))).toBe(0);
    expect(out.join("")).toMatch(/current/);
  });
});

// ----: the checks function ------------------------------------------------------------
//
// Check never runs in the console role. The console gains exactly one row, invoke on wardensec-checks' live alias, and
// the scanner and the agents gain nothing. The function's own role reads, plus its claim
// markers. The fixture preserves the historical grant sections for this comparison.
describe("the checks function: one console row, its own read-only role", () => {
  const BEFORE = join(ROOT, "tools", "__fixtures__", "capabilities.before-co18.grants.json");
  // came after: the console role's two reads of the run ledger (the run facts). Named here so the diff below still
  // shows only what grants beside them.
  const LATER_CONSOLE_READS = [
    "logs:DescribeLogStreams",
    "logs:GetLogEvents",
    "cloudwatch:DescribeAlarms",
    "sns:GetTopicAttributes",
    // A signed standalone member scope plan reads the admitted StackSet and current overrides.
    "cloudformation:DescribeStackEvents",
    "cloudformation:DescribeStackInstance",
    "cloudformation:DescribeStackSet",
    "cloudformation:ListStackInstances",
    // On ECS the console reads its own scan schedule for Home's and Install's next-scan time.
    "scheduler:GetSchedule",
  ];
  // came after: the console stages no secret, so its put, describe and data-key grants went with the bot.
  const RP11_CONSOLE_GONE = ["kms:GenerateDataKey", "secretsmanager:DescribeSecret", "secretsmanager:PutSecretValue"];
  const diff = diffCapabilities(rebased(BEFORE), buildCapabilities({ release: RELEASE }));

  it("adds the checks role, the console row and the scanner export destinations", () => {
    // The console's whole change: its role's policy, by the one invoke row, and the row the manifest names. came after:
    // Check now's row. Named so the rest is alone.
    expect(
      diff.filter(
        (l) => /\bconsole\b|Wardensec-Console/i.test(l) && l !== "+ write console: lambda:wardensec-advisories:live",
      ),
    ).toEqual([
      expect.stringMatching(/^~ read role Wardensec-Console \(hub, 19 actions, policies [0-9a-f]{12}\)$/),
      "+ write console: lambda:wardensec-checks:live",
      "+ write console: s3://wardensec-state-000000000000-aaaaaaaa/wardensec/wardensec/console/install-checks/*/slot-*.json",
    ]);
    expect(diff).toContainEqual(
      expect.stringMatching(/^\+ read role Wardensec-Checks \(hub, 20 actions, policies [0-9a-f]{12}\)$/),
    );
    expect(diff).toContain("+ write checks: s3://wardensec-state-000000000000-aaaaaaaa/wardensec/wardensec/checks/*");
    // Later releases add the ledger policy and the exact first-Notice replay object.
    expect(diff.filter((l) => l.includes("role Wardensec-Hub-ReadOnly "))).toEqual([HUB_READ_LEDGER_LINE]);
    expect(diff.filter((l) => l.includes("role Wardensec-Spoke-ReadOnly "))).toEqual([]);
    // came after: the invoke role's policy gained the routed models, only through a chosen profile. Its one action is
    // unchanged; only its policy's digest moved.
    expect(diff.filter((l) => l.includes("role Wardensec-Agent-Invoke "))).toEqual([
      expect.stringMatching(/^~ read role Wardensec-Agent-Invoke \(hub, 1 actions, policies [0-9a-f]{12}\)$/),
    ]);
    // came after: the sink's Slack channel row went with the bot. Named here so the diff still shows only.
    expect(
      diff.filter((l) => /^[+~-] write (scanner|sink)/.test(l) && l !== "- write sink: slack channel C0EXAMPLE1"),
    ).toEqual([
      "+ write scanner: events:us-east-1:000000000000:event-bus/default (opt-in)",
      "+ write scanner: s3://wardensec-advisories-000000000000-aaaaaaaa-n/r",
      "+ write scanner: s3://wardensec-spool-000000000000-wardensec/exports/*",
      "+ write scanner: securityhub:us-east-1:000000000000:product/000000000000/default (opt-in)",
    ]);
    expect(
      diff.filter(
        (l) =>
          (l.includes("dial") || l.includes("receive") || l.includes("secret")) &&
          l !== "- dial slack.com (sink)" &&
          // came after: the vulnerability collectors' proxy hosts.
          !vu07Host(l) &&
          // came after: the ESO reader also reads the embers secret the scanner mounts.
          !/^~ read role wardensec-secrets-reader \(hub, 3 actions, policies [0-9a-f]{12}\)$/.test(l) &&
          // came after: the secrets collector's two Secrets Manager reads (metadata and policy, never a value).
          !/^\+ read aws secretsmanager:(ListSecrets|GetResourcePolicy)$/.test(l) &&
          // came after: the gate writes the push step's staged values.
          l !== "+ write gate: secretsmanager:wardensec/<InstallId>/push-staged",
      ),
    ).toEqual([]);
  });

  it("gives the console role exactly one new action, InvokeFunction on the checks function's live alias", () => {
    const m = buildCapabilities({ release: RELEASE });
    const before = readManifest(BEFORE);
    const actions = (x: typeof m, role: string) => x.read.aws_roles.find((r) => r.role === role)?.actions ?? [];
    expect(actions(m, "Wardensec-Console").filter((a) => !LATER_CONSOLE_READS.includes(a))).toEqual(
      [
        "cloudformation:DescribeStacks",
        ...actions(before, "Wardensec-Console").filter((a) => !RP11_CONSOLE_GONE.includes(a)),
      ].sort(),
    );
    expect(actions(m, "Wardensec-Console")).toContain("lambda:InvokeFunction");
  });

  it("gives the checks role its reads, its claims and Lambda's placement, and no other write", () => {
    const m = buildCapabilities({ release: RELEASE });
    const role = m.read.aws_roles.find((r) => r.role === CHECKS_ROLE);
    expect(role?.accounts).toBe("hub");
    expect(role?.actions).toEqual(
      [
        ...CHECKS_ROLE_ACTIONS,
        ...CHECKS_PLACEMENT_ACTIONS,
        "kms:Decrypt",
        "logs:CreateLogStream",
        "logs:PutLogEvents",
      ].sort(),
    );
    for (const a of role?.actions ?? []) {
      if (/^[a-z0-9-]+:(Get|List|Describe)/.test(a)) continue;
      expect(
        [...CHECKS_PLACEMENT_ACTIONS, "s3:PutObject", "sts:AssumeRole", "kms:Decrypt"].concat(
          "logs:CreateLogStream",
          "logs:PutLogEvents",
        ),
        a,
      ).toContain(a);
    }
  });
});

// the capability goldens list every vulnerability collector read, the manifest carries them, and a new read changes the
// hash. The boundary generator and ReadExtras' ScannerReads are built from the same list.
describe("the scanner's AWS reads in the manifest", () => {
  const manifest = buildCapabilities({ release: RELEASE });

  it("lists each collector's reads once, exact, sorted, and owned by the scanner area", () => {
    expect(SCANNER_READS.map((r) => r.collector)).toEqual([
      "inspector2",
      "ecr",
      "ecs",
      "ssm",
      "lambda",
      "eks",
      "ec2",
      "regions",
      "guardduty",
      "beanstalk",
      "rds",
      "dataservices",
      "footprint",
      "identity-center",
      "secrets",
      "resource-policies",
      "cicd-identity",
      "ai-surface",
      "cognito",
      "cloudhsm",
      "elb",
      "apigateway",
      "account-contacts",
      "agents-logging",
      "config",
    ]);
    const all = SCANNER_READS.flatMap((r) => r.actions);
    expect(new Set(all).size).toBe(all.length);
    for (const a of all) expect(a).toMatch(/^[a-z0-9-]+:[A-Z][A-Za-z0-9]+$/);
    expect(manifest.read.aws_actions).toEqual(scannerCapabilityActions());
    for (const a of [
      "organizations:ListParents",
      "iam:GetAccountAuthorizationDetails",
      "inspector2:ListFindings",
      "ecr:DescribeImageScanFindings",
      "ecs:DescribeTasks",
      "ssm:GetInventory",
      "lambda:ListFunctions",
      "eks:DescribeClusterVersions",
      "rds:DescribeDBMajorEngineVersions",
      "elasticbeanstalk:DescribePlatformVersion",
      "memorydb:DescribeServiceUpdates",
      "es:DescribeDomains",
      "kafka:ListClustersV2",
      "mq:DescribeBrokerEngineTypes",
    ])
      expect(manifest.read.aws_actions, a).toContain(a);
    // Never an action the slice keeps out.
    for (const a of [
      "inspector2:GetCodeSnippet",
      "inspector2:CreateSbomExport",
      "ssm:ListInventoryEntries",
      "ecs:DescribeTaskDefinition",
      "elasticbeanstalk:DescribeConfigurationSettings",
      "es:DescribeDomainConfig",
    ])
      expect(manifest.read.aws_actions, a).not.toContain(a);
  });

  it("grants exactly the ELB operations recorded by the inventory and TLS collectors", () => {
    const actions = new Set<string>();
    for (const name of ["elb", "pq-alb", "pq-classic"]) {
      const source = readFileSync(join(ROOT, "src/collectors/aws", `${name}.ts`), "utf8");
      const operations = [...source.matchAll(/"(?:elasticloadbalancing:)?(Describe\w+)"/g)];
      expect(operations.length, name).toBeGreaterThan(0);
      for (const [, operation] of operations) actions.add(`elasticloadbalancing:${operation}`);
    }
    expect(SCANNER_READS.find((row) => row.collector === "elb")?.actions).toEqual([...actions].sort());
  });

  it("grants exactly the scanner reads in every read template", () => {
    for (const name of ["hub", "member", "spoke", "org"]) {
      const file = `infra/cloudformation/wardensec-${name}.yaml`;
      const text = readFileSync(join(ROOT, file), "utf8");
      const at = text.indexOf('{"Sid":"ScannerReads"');
      expect(at, file).toBeGreaterThan(0);
      const block = text.slice(at, text.indexOf("]}", at));
      expect(
        [...block.matchAll(/"([a-z0-9-]+:[A-Za-z0-9]+)"/g)].map((m) => m[1]),
        file,
      ).toEqual(scannerReadActions());
    }
  });

  it("changes the hash and prints one line for a new read, and refuses a read two areas claim", () => {
    const facts = releaseFacts({ root: ROOT });
    const input: AreaInput = { facts, edgeTemplate: false, defend: false };
    const twice: CapabilityArea = { ...SCANNER_AREA, area: "console", who: [], dial: [] };
    expect(() => composeAreaRows(input, [SCANNER_AREA, twice])).toThrow(/claimed by two areas/);
    const fewer = { ...manifest, read: { ...manifest.read, aws_actions: manifest.read.aws_actions?.slice(1) } };
    const diff = diffCapabilities(fewer as typeof manifest, manifest);
    expect(diff).toEqual([`+ read aws ${scannerCapabilityActions()[0]}`]);
  });

  it("dials the vulnerability collectors' hosts through the scanner proxy in the home and each proxied region", () => {
    for (const h of SCANNER_PROXIED_HOSTS) {
      expect(manifest.dial.scanner_proxy.filter((d) => d.startsWith(`${h}.`)).length, h).toBeGreaterThanOrEqual(2);
    }
  });
});

// The push step signs its webhooks and mail in the scanner with the courier key it derives from the
// staged webhook_signing_key. No KMS signing key, no kms:Sign for any role, no hub-stack grant.
describe("the push step's signing needs no grant", () => {
  it("gives no role kms:Sign, with Defend off or on", () => {
    for (const defend of [false, true]) {
      const m = buildCapabilities({ release: RELEASE, defend });
      const signers = m.read.aws_roles.filter((r) => (r.actions ?? []).some((a) => /^kms:(Sign|\*)$/.test(a)));
      expect(signers.map((r) => r.role)).toEqual([]);
    }
  });
});
