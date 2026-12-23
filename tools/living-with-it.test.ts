import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { SCANNER_SECRET_FILES, STATE_BUCKET_PATTERN } from "../src/model/config.js";
import { SUPPRESSION_MAX_DAYS } from "../src/model/suppression.js";
import type { CfnObject, CfnValue } from "./cfn.js";
import { loadOrgJson, loadTemplate, ROOT, TEMPLATES, type Template } from "./policy-docs.js";

// Living with it over months (backlog group 4: M8, M9, M10, M13, and the operator questions beside them — moving the
// instance, adding a second person, losing a passkey, rotating what it holds, the certificate, the cost ceilings).
//
// Every obligation in this product is one of three things: automated, watched by an alarm, or written down for
// somebody at 03:00. This file holds the third kind to the first two: where a document states a number, a cadence, a
// command or a hole, the number comes from the code here and the claim fails when the code moves. It is deliberately
// the only place that asserts a document against a CloudFormation policy: a recovery path that exists because a Deny
// is missing must stop being printed the day that Deny lands.

type Obj = { [k: string]: CfnValue };

const doc = (path: string): string => readFileSync(join(ROOT, path), "utf8");
// Living with it over months is R-upkeep (the first week, the maintenance
// calendar, a release to adopt), the hidden-object recovery is R-01's, reinstalling over the old bucket is
// R-move-instance's, and what Warden holds, with its rotations, is SELF-revoke's. Everything this file asserts about an obligation over months reads those pages. The
// install guide, with its cost and contents sections, is on the website and is not asserted here.
const UPKEEP = doc("runbooks/R-upkeep.md");
const CONSOLE_EDGE = doc("runbooks/R-console-edge.md");
const SECRETS = doc("runbooks/SELF-revoke.md");
const MOVE = doc("runbooks/R-move-instance.md");
const R01 = doc("runbooks/R-01.md");
const template = (name: string): CfnObject => loadTemplate(TEMPLATES.find((t) => t.name === name) as Template);

// The body under one heading, up to the next heading of the same level or higher. A `#` inside a fenced block is a
// shell comment, not a heading: these passages are mostly commands, and cutting at the first one would assert
// against a paragraph.
function section(text: string, heading: string): string {
  const start = text.indexOf(`\n${heading}\n`);
  expect(start, heading).toBeGreaterThan(-1);
  const level = (/^#+/.exec(heading.trim()) as RegExpExecArray)[0].length;
  const body: string[] = [];
  let fenced = false;
  for (const line of text.slice(start + heading.length + 2).split("\n")) {
    if (line.startsWith("```")) fenced = !fenced;
    const hash = fenced ? null : /^(#+) /.exec(line);
    if (hash !== null && (hash[1] as string).length <= level) break;
    body.push(line);
  }
  return body.join("\n");
}

// Every repository path a passage names must exist: a runbook that points at a deleted file is worse than one that
// points nowhere, because it reads as a way out.
function pathsIn(text: string): string[] {
  const re =
    /(?:docs|runbooks|tools|src|infra|deploy|data|policy|\.github)\/[\w./-]*[\w-]\.(?:md|ts|json|yaml|yml|sh)/g;
  return [...new Set(text.match(re) ?? [])];
}

function assertPathsExist(text: string, where: string): void {
  for (const path of pathsIn(text)) {
    expect(existsSync(join(ROOT, path)), `${where} names ${path}`).toBe(true);
  }
}

// A markdown table's body rows, each already split into cells.
function tableRows(text: string): string[][] {
  return text
    .split("\n")
    .filter((line) => line.startsWith("|") && !/^\|[\s:-]+\|/.test(line))
    .map((line) =>
      line
        .slice(1, line.lastIndexOf("|"))
        .split(" | ")
        .map((c) => c.trim()),
    )
    .slice(1);
}

describe("upgrading the environment, not only the image (M8)", () => {
  const upgrade = section(UPKEEP, "## A release to adopt, and going back");

  it("names every artifact of the install that a release can change", () => {
    for (const name of [
      // One install per estate: the two front-door stacks have fixed names.
      "wardensec-address",
      "wardensec-edge",
      "wardensec-hub",
      "wardensec-hub-global",
      "wardensec-spoke",
      "infra/org/scp-wardensec-guard.json",
      "infra/org/rcp-wardensec-nodata.json",
    ]) {
      expect(upgrade, name).toContain(name);
    }
    assertPathsExist(upgrade, "Upgrading the stacks");
  });

  it("gives the capability diff as a command this build takes", () => {
    expect(upgrade).toContain("npm run capabilities --");
    expect(upgrade).toContain("--base");
    expect(upgrade).toContain("tools/__fixtures__/capabilities.golden.json");
    expect(existsSync(join(ROOT, "tools/__fixtures__/capabilities.golden.json"))).toBe(true);
    // The flags have to be ones the tool parses, or the operator meets "unknown argument" at 03:00.
    const usage = doc("tools/capabilities.ts");
    for (const flag of ["--release", "--base"]) expect(usage, flag).toContain(`a === "${flag}"`);
  });

  it("says which stacks record what was reviewed, and which cannot", () => {
    const carries = (name: string): boolean =>
      Object.keys((template(name).Parameters ?? {}) as Obj).includes("ReviewedCapabilities");
    expect(carries("hub"), "hub carries ReviewedCapabilities").toBe(true);
    expect(carries("edge"), "edge carries ReviewedCapabilities").toBe(true);
    expect(carries("hub-global"), "hub-global does not").toBe(false);
    expect(carries("member"), "member does not").toBe(false);
    // So the document must say both halves: two stacks answer the question, two do not.
    expect(upgrade).toMatch(/`wardensec-hub-global` and the watched account StackSet carry no `ReviewedCapabilities`/);
  });

  it("distinguishes the CloudFormation deploy role from the organization policy exception", () => {
    expect(upgrade).toContain("`Wardensec-Deploy` or `Wardensec-DeployV2`");
    expect(upgrade).toContain("`wardensec-iac-deploy` role has no identity policy");
    const scp = loadOrgJson("scp") as { Statement: { Sid?: string; Condition?: Obj }[] };
    const protect = scp.Statement.find((s) => s.Sid === "ProtectStateLedgerAndAlarms");
    expect(JSON.stringify(protect?.Condition)).toContain("<IAC_DEPLOY_ROLE>");
  });

  // `aws cloudformation deploy` merges the overrides against the template's parameter list and sets
  // `UsePreviousValue: True` for every one the caller left out, so on an existing stack an omitted parameter keeps
  // the value the stack is running — it does not fall back to the template default. The document said the opposite
  // and sent the operator to re-type every parameter, `ExternalId` included; and `ExternalId` is `NoEcho`, so what
  // `describe-stacks` hands back to re-type is `****`, a literal value that fails every spoke AssumeRole at once.
  it("states the parameter-retention rule `deploy` actually has, and never sends a NoEcho value back", () => {
    expect(upgrade).toContain("UsePreviousValue=true");
    expect(upgrade).toContain("keeps the parameters you leave out");
    expect(upgrade).not.toContain("falls back to the *template's* default");
    expect(upgrade).not.toContain("`deploy` has no equivalent");
    expect(upgrade).toContain("Never re-send those asterisks");
    // removed ExternalId, the one NoEcho parameter the hub and spoke had; the passage now says neither has one, and the
    // templates are held to that.
    expect(upgrade).toContain("has a `NoEcho` parameter any more");
    for (const name of ["hub", "member"]) {
      const parameters = (template(name).Parameters ?? {}) as Record<string, Obj>;
      for (const [p, spec] of Object.entries(parameters)) expect(spec.NoEcho, `${name} ${p}`).toBeUndefined();
    }
  });

  // the setup plane went with, so there is no page to re-open after an upgrade and no code to re-mint. The passage that
  // told the operator to set SetupOpen and roll BootstrapNonce is gone with it, and no template declares either
  // parameter any more.
  it("no longer tells the operator to re-open setup after an upgrade, because no template has the parameters", () => {
    for (const name of ["hub", "hub-global", "edge", "member"]) {
      const parameters = Object.keys((template(name).Parameters ?? {}) as Obj);
      expect(parameters, name).not.toContain("SetupOpen");
      expect(parameters, name).not.toContain("BootstrapNonce");
    }
    expect(UPKEEP).not.toContain("SetupOpen");
    expect(UPKEEP).not.toContain("BootstrapNonce");
  });
});

describe("the maintenance calendar (M9), and the install service that stops without a word (M10)", () => {
  const calendar = section(UPKEEP, "## The maintenance calendar");
  const rows = tableRows(calendar);

  it("gives every obligation a cadence, a way to do it, and what happens if nobody does", () => {
    expect(rows.length).toBeGreaterThanOrEqual(10);
    for (const row of rows) {
      expect(row.length, row.join(" | ")).toBe(4);
      for (const cell of row) expect(cell.length, row.join(" | ")).toBeGreaterThan(2);
    }
    assertPathsExist(calendar, "Maintenance calendar");
  });

  it("covers every recurring obligation this build has", () => {
    for (const needle of [
      // the network pins, the Slack token and the fork's scheduled workflow left the calendar with the values file, the
      // bot and the customer-fork CI; the install gate re-reads the pins and the rows below replace them.
      "Exceptions",
      "Access Analyzer",
      "certificate",
      "ReviewedCapabilities",
      // the roster is the ledger's, changed under Settings, People.
      "Settings, People",
      "LICENSE_EXPIRING",
      "StateRetentionDays",
    ]) {
      expect(calendar, needle).toContain(needle);
    }
  });

  it("takes its numbers from the code, not from memory", () => {
    expect(calendar, "the suppression ceiling").toContain(`${SUPPRESSION_MAX_DAYS} days`);
    // The 60-day rule GitHub applies to scheduled workflows is gone from the calendar with the customer-fork workflow
    // that carried the weekly schedule.
  });

  it("says plainly where nothing is watching", () => {
    const silent = rows.filter((r) => /nothing tells you/i.test(r[3] as string));
    expect(silent.length, "the honest column").toBeGreaterThanOrEqual(3);
  });
});

describe("a state object that is hidden rather than deleted (M13)", () => {
  const recovery = section(R01, "## A state object is hidden, not deleted");

  it("gives the path from an unexpected BOOTSTRAP to the restored object", () => {
    expect(recovery).toContain("BOOTSTRAP");
    expect(recovery).toContain("aws s3api list-object-versions");
    expect(recovery).toContain("DeleteMarkers");
    expect(recovery).toContain("--version-id");
    expect(recovery).toContain("wardensec-auditor");
    expect(recovery).toContain("s3:DeleteObjectVersion");
    expect(recovery).toContain("wardensec-iac-deploy` role has no identity policy");
    // The run's own tell: COVERAGE_GAP on state_bucket is what the code raises (src/run/steps/scope.ts).
    expect(recovery).toContain("COVERAGE_GAP");
    assertPathsExist(recovery, "the delete-marker recovery");
  });

  it("is reachable from R-01, where a coverage finding sends the reader", () => {
    expect(R01).toContain("delete marker");
    expect(R01).toContain("#a-state-object-is-hidden-not-deleted");
  });

  it("checks both the bucket exemptions and the state object denies on the deployment roles", () => {
    const base = template("base").Resources as Record<string, Obj>;
    for (const id of ["DeployBoundary", "InstallerRole"]) {
      const policy = JSON.stringify(base[id]);
      expect(policy, id).toContain("s3:DeleteObject*");
      expect(policy, id).toContain("wardensec-state-");
    }
    const hub = template("hub");
    const policy = (((hub.Resources as Record<string, Obj>).StateBucketPolicy as Obj).Properties as Obj)
      .PolicyDocument as Obj;
    const statements = policy.Statement as Obj[];
    const denyAll = statements.find((s) => s.Sid === "DenyEveryoneElse");
    const exempt = JSON.stringify(denyAll?.Condition ?? {}).replaceAll(
      "Wardensec-Deploy${DeployRoleSuffix}",
      "Wardensec-Deploy",
    );
    expect(exempt, "the deploy role is outside the bucket's catch-all deny").toContain(
      '{"Fn::Sub":"arn:${AWS::Partition}:iam::${AWS::AccountId}:role/Wardensec-Deploy"}',
    );
    expect(exempt).not.toContain("wardensec-iac-deploy");
    const denies = statements.filter(
      (s) =>
        s.Effect === "Deny" &&
        JSON.stringify(s.Action ?? []).includes("s3:DeleteObject") &&
        !JSON.stringify(s.Condition ?? {}).includes("ConsoleRole"),
    );
    expect(
      denies.map((s) => s.Sid),
      "deletion is also denied on protected removal reports and Defend records",
    ).toEqual(["RetireRecordWriter", "ModelAllowanceNoDelete", "NoUnversionedDelete", "DenyDefendDelete"]);
    expect(denies[3]).toEqual({
      Sid: "DenyDefendDelete",
      Effect: "Deny",
      Principal: "*",
      Action: ["s3:DeleteObject", "s3:DeleteObjectVersion"],
      Resource: { "Fn::Sub": `arn:\${AWS::Partition}:s3:::\${StateBucket}/wardensec/*/defend/*` },
    });
    const retire = denies[0] as Obj;
    expect(JSON.stringify(retire.Resource)).toContain("/uninstall/*/progress.json");
    expect(JSON.stringify(retire.Condition)).toContain("Wardensec-Gate-Retire");
    const model = denies[1] as Obj;
    expect(model.Action).toBe("s3:DeleteObject");
    expect(model.Condition).toBeUndefined();
    expect(JSON.stringify(model.Resource)).toContain("/model-runtime/lanes/*");
    const unversioned = denies[2] as Obj;
    expect(
      unversioned.Action,
      "it refuses the delete that leaves a marker; a versioned delete is DeleteObjectVersion",
    ).toBe("s3:DeleteObject");
    expect(
      unversioned.Condition,
      "S3 refuses s3:versionid on DeleteObject, so the deny is unconditional",
    ).toBeUndefined();
    const covered = JSON.stringify(unversioned.Resource);
    for (const prefix of ["runs", "snapshots", "findings", "evidence", "witness", "inbox"]) {
      expect(covered, prefix).toContain(`/wardensec/\${InstallId}/${prefix}/*`);
      expect(recovery, prefix).toContain(`\`${prefix}/\``);
    }
    expect(covered, "and nothing outside the run objects").not.toContain("dashboard");
    expect(recovery).toContain("NoUnversionedDelete");
    const scp = loadOrgJson("scp") as { Statement: { Sid?: string; Action: string[] | string }[] };
    const protect = scp.Statement.find((s) => s.Sid === "ProtectStateLedgerAndAlarms");
    const actions = Array.isArray(protect?.Action) ? protect.Action : [String(protect?.Action)];
    expect(actions, "the organization policy does not cover DeleteObject either").not.toContain("s3:DeleteObject");
  });
});

describe("everything this build holds a credential for has a rotation (SELF-revoke, which absorbed R-secrets)", () => {
  // The sink reads no secret file (its empty list is gone), so the scanner's are the files to cover.
  it("has a row for every secret file the scanner reads", () => {
    for (const name of SCANNER_SECRET_FILES) {
      expect(SECRETS, name).toContain(name);
    }
  });

  it("has a row for every key External Secrets projects into a namespace", () => {
    const keys = new Set<string>();
    // the chart's ExternalSecrets, since the kustomize tree is deleted.
    for (const file of ["charts/wardensec/templates/externalsecret.yaml"]) {
      for (const m of doc(file).matchAll(/secretKey: ([\w.-]+)/g)) keys.add(m[1] as string);
    }
    expect(keys.size).toBeGreaterThan(0);
    // The chart projects the embers and staged push values keys, each with its row. It projects no slack_bot_token and
    // the hub creates no such secret, so the runbook keeps no row for it.
    expect(keys).not.toContain("slack_bot_token");
    expect(SECRETS).not.toContain("slack_bot_token");
    for (const key of ["embers.json", "notify_address", "webhook_signing_key"]) {
      expect(keys, key).toContain(key);
    }
    for (const key of keys) expect(SECRETS, key).toContain(key);
  });

  it("names the credentials it holds that are not files, and says who rotates them", () => {
    // The console's front door holds credentials that never reach a secret file, and a reader who finds none here
    // concludes this document is the whole inventory. The one-time sign-in code went with the setup plane.
    expect(SECRETS).toMatch(/app client secret/i);
    expect(SECRETS).toContain("R-console-edge.md");
    expect(SECRETS).toContain("warden door reissue");
    expect(SECRETS).not.toContain("bootstrap-operator");
    assertPathsExist(SECRETS, "SELF-revoke");
  });
});

describe("the runbooks say what the code does", () => {
  it("does not tell a team of one that a policy change needs two reviewers", () => {
    expect(CONSOLE_EDGE).not.toMatch(/two reviewers/i);
  });

  // the bootstrap secret went with the setup plane, so nothing the edge creates is left scheduled for deletion and
  // nothing promises that reopening setup is free.
  it("does not promise that reopening setup is free, and the console endpoint keeps no secret to reopen it with", () => {
    const edge = template("edge");
    expect((edge.Resources as Record<string, Obj>).BootstrapSecret).toBeUndefined();
    expect(CONSOLE_EDGE).not.toMatch(/`yes` recreates them; users and decisions are untouched/);
  });

  it("keeps a lost passkey and a second person on paths that exist", () => {
    for (const heading of ["## Invite someone", "## Offboard someone", "## Reset a lost factor"]) {
      expect(CONSOLE_EDGE, heading).toContain(heading);
    }
    assertPathsExist(CONSOLE_EDGE, "R-console-edge");
  });

  // How many signatures a change needs is the ledger's approvals-needed record.
  it("explains how a second confirmed approver raises the signature floor", () => {
    expect(CONSOLE_EDGE).toContain("`quiet`, `access`, `root` and `defend`");
    expect(CONSOLE_EDGE).toContain("`min(2, K)` signatures");
    expect(CONSOLE_EDGE).toContain("the floor is two signatures automatically");
    expect(CONSOLE_EDGE).not.toContain("operators.yaml");
  });
});

describe("moving the instance (L1, written now that the register names a home)", () => {
  const move = MOVE;

  it("names the four things that are not portable, each as the code states it", () => {
    // The bucket name is derived from the hub account, so a new hub account is a new bucket and a new chain.
    // The runbook quotes the schema itself, so a change to one fails on the other rather than drifting.
    expect(move, "the bucket's shape").toContain(STATE_BUCKET_PATTERN.source);
    // The pod's namespace is checked at boot against the config's.
    expect(move).toContain("NAMESPACE_MISMATCH");
    expect(doc("src/config/load.ts")).toContain("NAMESPACE_MISMATCH");
    // The signing hostname discards every decision ever recorded.
    expect(move).toContain("discard-every-decision");
    expect(doc("infra/cloudformation/wardensec-edge.yaml")).toContain("discard-every-decision");
    // And exactly one cluster is resident.
    expect(move).toContain("mode: resident");
    expect(doc("src/model/config.ts")).toContain("at most one cluster may be mode: resident");
  });

  it("sends the reader to documents and steps that exist", () => {
    assertPathsExist(move, "R-move-instance");
    expect(move).toContain("SELF-revoke.md");
    expect(UPKEEP, "and the page that outlives the install offers it").toContain("R-move-instance.md");
  });
});

// Reinstalling over the surviving Object-Locked bucket is the one migration that touches a resource nobody can
// recreate, and the document's promise rests on a property of the template that is easy to lose sight of:
// wardensec-hub.yaml has no existing-bucket parameter, so `BucketName` is whatever the parameters render. The import
// adopts $OLD_BUCKET, and then the full-template update either renders the same name — and keeps it — or renders a
// different one, which CloudFormation answers by replacing the bucket. `UpdateReplacePolicy: Retain` retains the old
// bucket; it does not keep StateBucket attached to it. Nothing errors. The stack simply ends up pointing at an empty
// bucket while the ledger sits in the retained one, and the operator finds out at the first run.
describe("the reinstall-over-a-locked-bucket migration says what the template actually does", () => {
  const hub = template("hub");
  const importing = section(MOVE, "## Keeping the old state bucket");
  const stateBucket = (hub.Resources as Obj).StateBucket as Obj;
  const bucket = stateBucket.Properties as Obj;

  it("has no existing-bucket parameter to adopt a name with, which is why the rule below exists", () => {
    const parameters = Object.keys((hub.Parameters ?? {}) as Obj);
    expect(parameters.filter((p) => /bucket/i.test(p) && /state|existing/i.test(p))).toEqual([]);
    // The name is rendered from the account and the install's id, and nothing else.
    expect(JSON.stringify(bucket.BucketName)).toContain("InstallId");
    expect(JSON.stringify(bucket.BucketName)).toContain("wardensec-state-$" + "{AWS::AccountId}");
  });

  it("keeps the retain policy that makes the failure silent rather than loud", () => {
    expect(stateBucket.UpdateReplacePolicy).toBe("Retain");
    expect(stateBucket.DeletionPolicy).toBe("RetainExceptOnCreate");
  });

  it("states the rule, both shapes it holds in, and what a mismatch looks like", () => {
    expect(importing).toContain("no existing-bucket parameter");
    expect(importing).toContain("the parameters must render `$OLD_BUCKET`");
    expect(importing).toMatch(/replacement/);
    // Whitespace-insensitive: the claim is the sentence, not where the paragraph happens to wrap.
    expect(importing.replace(/\s+/g, " ")).toContain("it does not keep `StateBucket` attached to it");
    // The one supported shape, and the refusal of every other.
    expect(importing).toContain("the **same** `InstallId` that built it");
    expect(importing).not.toContain("`Environment`");
    expect(importing).toContain("is not supported");
  });

  it("gives the operator a read that catches it, against an output the template really has", () => {
    expect(Object.keys((hub.Outputs ?? {}) as Obj)).toContain("StateBucketName");
    expect(importing).toContain("StateBucketName");
    expect(importing).toContain("must equal $OLD_BUCKET");
  });
});
