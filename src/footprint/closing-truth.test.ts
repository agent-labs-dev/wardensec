import { describe, expect, it } from "vitest";
import { HUB, inventory } from "./__fixtures__/uninstall.js";
import { identityRowFor } from "./identities.js";
import type { InstallInventory } from "./record.js";
import type { NamespaceInventory } from "./uninstall-namespace.js";
import { staysText, uninstallPlan, uninstallPlanText } from "./uninstall-plan.js";
import { STACK_ROWS } from "./where.js";

// The closing statements of a finished signed removal on both hostings, reduced to what matters: "What stays" names
// only what stands at the end, what the cluster keeps, the records left in the person's own zone, and the settings the
// kept buckets keep. Test account and fictional ids.

const A = HUB.account;
const R = HUB.region;
const arn = (resource: string) => `arn:aws:ec2:${R}:${A}:${resource}`;
const INSTANCE = arn("instance/i-0eea70a0a0fdbaef7");
const ENI = arn("network-interface/eni-0874cacde06f79fce");
const VOLUME = arn("volume/vol-06470460c4dca46d8");
const STRANGER = arn("volume/vol-0f86fb3537b49c072");

/** An EKS install whose scan found three resources only the install's tag accounts for. */
const withStrangers = (): InstallInventory =>
  inventory({ tagged: [{ arn: INSTANCE }, { arn: ENI }, { arn: VOLUME }, { arn: STRANGER }] });
const planOf = (inv: InstallInventory) => uninstallPlan({ inventory: inv, defend: { on: true, live_items: 0 } });
const UNDECLARED = "Carries the install's tag but no template declares it";

/** The namespace as a finished EKS removal last reads it. */
const NAMESPACE: NamespaceInventory = {
  present: true,
  total: 4,
  warden: 3,
  role: true,
  binding: true,
  others: ["configmaps/kube-root-ca.crt", "serviceaccounts/default"],
};

describe("what stays after a finished removal is what stands now", () => {
  it("names a tagged resource only while the final search still finds it standing; not checked when unread", () => {
    const inv = withStrangers();
    const plan = planOf(inv);
    // Before the removal the card names each of them, as it should: they stand then.
    expect(uninstallPlanText(plan, inv).filter((l) => l.includes(UNDECLARED))).toHaveLength(4);
    // At the end the instance is AWS's record (terminated), the interface and one volume are gone from the search,
    // and one volume's state could not be read.
    const end = staysText(plan, inv, {
      search: {
        left: [
          { arn: INSTANCE, record: { state: "terminated" } },
          { arn: STRANGER, unread: `aws ec2 describe-volumes --region ${R} --volume-ids vol-0f86fb3537b49c072` },
        ],
      },
      namespace: NAMESPACE,
    });
    expect(end.filter((l) => l.includes(UNDECLARED))).toEqual([]);
    expect(end.some((l) => l.includes("i-0eea70a0a0fdbaef7") || l.includes("eni-0874cacde06f79fce"))).toBe(false);
    expect(end.some((l) => l.includes("vol-06470460c4dca46d8"))).toBe(false);
    const unread = end.filter((l) => l.includes("vol-0f86fb3537b49c072"));
    expect(unread).toHaveLength(1);
    expect(unread[0]).toContain(
      `: could not check; its state could not be read. Read it with: aws ec2 describe-volumes --region ${R} --volume-ids vol-0f86fb3537b49c072`,
    );
    // The kept buckets and the ledger key still stand and are still named.
    expect(end.some((l) => l.startsWith("  wd-StateBucket (S3 bucket)"))).toBe(true);
  });
});

describe("what the cluster keeps is named, with why and the command that removes it", () => {
  const inv = inventory();
  const plan = planOf(inv);

  it("names the namespace, Role and RoleBinding retire and the wardensec-retire pair at the end", () => {
    const end = staysText(plan, inv, { namespace: NAMESPACE });
    expect(end).toContain(
      "  Namespace wardensec in cluster prod, with configmaps/kube-root-ca.crt, serviceaccounts/default: it may still hold Lease wardensec-lane and objects the removal did not read. Delete it and everything in it with: kubectl delete namespace wardensec",
    );
    expect(end).toContain(
      "  Role retire and RoleBinding retire in prod/wardensec: kept so the removal could read back what it deleted; they bind group wardensec-retire, whose only access entry goes with wardensec-gate, so once the removal has finished no one holds them. They go with the namespace, or delete them with: kubectl -n wardensec delete role/retire rolebinding/retire",
    );
    expect(end).toContain(
      "  ClusterRole wardensec-retire and ClusterRoleBinding wardensec-retire in cluster prod: the administrator removes cluster access objects by recorded UID; they bind group wardensec-retire, whose only access entry goes with wardensec-gate, so once the removal has finished no one holds them. The access cleanup command printed when the removal finishes deletes them with Warden's admission policies. To delete only these yourself, wait until the removal has finished, then remove their guard before them. If Kubernetes refuses the second command, wait a few seconds and repeat it: kubectl delete validatingadmissionpolicybinding/wardensec-guard-shared; kubectl delete clusterrolebinding/wardensec-retire clusterrole/wardensec-retire",
    );
  });

  it("says the namespace was not checked when the removal recorded no last read of it, and names it on the card", () => {
    const end = staysText(plan, inv, {});
    expect(end).toContain(
      "  Namespace wardensec in cluster prod: could not check; its state could not be read. Read it with: kubectl get namespace wardensec",
    );
    const card = uninstallPlanText(plan, inv);
    expect(card.some((l) => l.startsWith("  Namespace wardensec in cluster prod, with serviceaccounts/default"))).toBe(
      true,
    );
    expect(
      card.some((l) => l.startsWith("  ClusterRole wardensec-retire and ClusterRoleBinding wardensec-retire")),
    ).toBe(true);
  });

  it("names nothing of a cluster on an ECS install", () => {
    const ecs = inventory({ ecs: true, defend: false, members: false });
    const end = staysText(uninstallPlan({ inventory: ecs, defend: { on: false, live_items: 0 } }), ecs, {});
    expect(end.some((l) => /Namespace|ClusterRole|kubectl/.test(l))).toBe(false);
  });
});

describe("the certificate-validation records left in the person's own zone are named", () => {
  const RECORDS = [
    { name: "_27305a65c85f3727395790dceeb33700.console.example.com.", type: "CNAME", zone: "Z0482068PK45Z8EAAGQ8" },
    { name: "_b416948400000000000000000000000a.sign.example.com.", type: "CNAME", zone: "Z0482068PK45Z8EAAGQ8" },
  ];

  for (const hosting of ["eks", "ecs"] as const) {
    it(`${hosting}: by exact name, type and zone at the end and on the card`, () => {
      const inv = hosting === "eks" ? inventory() : inventory({ ecs: true, defend: false, members: false });
      const plan = planOf(inv);
      const end = staysText(plan, inv, { namespace: NAMESPACE, validation: RECORDS });
      for (const r of RECORDS)
        expect(end).toContain(
          `  ${r.name} (CNAME record) in hosted zone ${r.zone}. Delete it after wardensec-edge is gone if the value still matches.`,
        );
      expect(
        uninstallPlanText(plan, inv, RECORDS).filter((l) => l.includes("(CNAME record) in hosted zone")),
      ).toHaveLength(2);
    });
  }

  it("names them by their hosts when the certificate could not be read for their names", () => {
    const base = inventory();
    const host: Record<string, string> = { ConsoleAddress: "console.example.com", SignerAddress: "sign.example.com" };
    const inv = { ...base, rows: base.rows.map((r) => (host[r.name] ? { ...r, id: host[r.name] as string } : r)) };
    const text = staysText(planOf(inv), inv, { namespace: NAMESPACE, validation: null }).join("\n");
    expect(text).toContain(
      "  The exact certificate-validation records for console.example.com and sign.example.com could not be read. Check their names and values before removing any DNS records.",
    );
  });
});

describe("the kept buckets' notification settings are said to stay, and to be inert", () => {
  it("the state bucket's upload notification to the deleted Defend function, the authority bucket's EventBridge", () => {
    const inv = inventory();
    const end = staysText(planOf(inv), inv, { namespace: NAMESPACE });
    const state = end.find((l) => l.startsWith("  wd-StateBucket (S3 bucket)"));
    const authority = end.find((l) => l.startsWith("  wd-AuthorityBucket (S3 bucket)"));
    expect(state).toMatch(
      /Its upload notification is left set as the stack made it: it names Defend's function wardensec-defend, which the removal deletes, so it invokes nothing\.$/,
    );
    expect(authority).toMatch(
      /Its EventBridge notification is left on as the stack made it: S3 still sends its object events to the account's default event bus, and the rule that read them goes with wardensec-gate, so nothing of Warden's acts on them\.$/,
    );
    // Without Defend's stack the state bucket was never given the notification, and nothing is said of it.
    const all = inventory();
    const off = { ...all, rows: all.rows.filter((r) => r.origin !== "stack:wardensec-defend") };
    const plain = staysText(planOf(off), off, { namespace: NAMESPACE }).find((l) =>
      l.startsWith("  wd-StateBucket (S3 bucket)"),
    );
    expect(plain).not.toContain("notification");
  });

  // The hub sets the state bucket's notification on its own DefendEnabled, which deleting Defend's stack leaves as it
  // is: a second run, whose inventory lacks that stack, still says the notification stays.
  it("is decided by the hub's DefendEnabled, the same on a run after Defend's stack is gone", () => {
    const all = inventory();
    const gone = { ...all, rows: all.rows.filter((r) => r.origin !== "stack:wardensec-defend") };
    const stateLine = (inv: InstallInventory, state_notification: boolean) =>
      staysText(uninstallPlan({ inventory: inv, defend: { on: true, live_items: 0 }, state_notification }), inv, {
        namespace: NAMESPACE,
      }).find((l) => l.startsWith("  wd-StateBucket (S3 bucket)"));
    expect(stateLine(all, true)).toContain("Its upload notification is left set as the stack made it");
    expect(stateLine(gone, true)).toContain("Its upload notification is left set as the stack made it");
    expect(stateLine(all, false)).not.toContain("notification");
  });
});

describe("what the cluster stack's node group made is the stack's", () => {
  it("the card's step for wardensec-cluster says the node group's instances, volumes and interfaces go with it", () => {
    const inv = inventory();
    const card = uninstallPlanText(planOf(inv), inv);
    const step = card.find((l) => /^[0-9]+\. Delete stack wardensec-cluster /.test(l));
    expect(step).toMatch(
      / Its node group's instances, and the volumes and network interfaces they launched with, go with the group\.$/,
    );
    expect(card.some((l) => /^[0-9]+\. Delete stack wardensec-hub /.test(l) && l.includes("node group"))).toBe(false);
  });
});

describe("the customer's retained items", () => {
  const retained = [
    "StateBucket",
    "AuthorityBucket",
    "LedgerKey",
    "LedgerKeyAlias",
    "SecretsKey",
    "LogsKey",
    "CodeSigningProfile",
  ];
  const idOf = (inv: InstallInventory, name: string) => inv.rows.find((r) => r.name === name)?.id ?? "";

  it("are named before the removal and at its end, and the key's deletion date is never assumed", () => {
    const inv = inventory();
    const plan = planOf(inv);
    const card = uninstallPlanText(plan, inv);
    for (const name of retained) expect(card.some((l) => l.includes(idOf(inv, name)))).toBe(true);
    expect(card.some((l) => /Delete LedgerLogGroup /.test(l))).toBe(true);
    // The final search did not find the scheduled key: its date is unread, with the read to run.
    const unread = staysText(plan, inv, { search: { left: [] }, namespace: NAMESPACE });
    for (const name of retained) expect(unread.some((l) => l.includes(idOf(inv, name)))).toBe(true);
    const key = unread.filter((l) => l.includes(idOf(inv, "SecretsKey")));
    expect(key).toHaveLength(1);
    expect(key[0]).toContain("could not check; its state could not be read. Read it with: aws kms describe-key");
    // A dated record of the key is said by the final search's own line instead.
    for (const name of ["SecretsKey", "LogsKey"]) {
      const keyArn = `arn:aws:kms:${R}:${A}:key/${idOf(inv, name)}`;
      const dated = staysText(plan, inv, {
        search: {
          left: [{ arn: keyArn, record: { state: "PendingDeletion", until: Date.parse("2026-12-26T23:26:08Z") } }],
        },
        namespace: NAMESPACE,
      });
      expect(dated.some((l) => l.includes(idOf(inv, name)))).toBe(false);
    }
  });
});

it("describes the separate setup, signed apply and signed retirement uses of the deploy role", () => {
  const deploy = identityRowFor("Wardensec-Deploy");
  expect(deploy?.who).toContain("The approved setup session applies the initial stacks before founding.");
  expect(deploy?.who).toContain("The applier applies signed changes after founding.");
  expect(deploy?.who).toContain("Retirement uses the role for signed deletions of Warden stacks.");
  expect(deploy?.never).not.toMatch(/never (?:delete|deletes)|any deletions/i);
  expect(identityRowFor("Wardensec-BootstrapDeployment")?.write).toContain("one named initial stack");
  expect(identityRowFor("Wardensec-Gate")?.never).toContain("CloudFormation mutations");
});

it("describes global watchers as event rules whose DNS rules require zone IDs and whose topic needs a subscriber", () => {
  const watchers = STACK_ROWS.find((row) => row.template === "wardensec-hub-global.yaml");
  expect(JSON.stringify(watchers)).toMatch(/Event rules.*topic that needs a subscriber/);
  expect(JSON.stringify(watchers)).toContain("when you supply the console zone IDs");
  expect(JSON.stringify(watchers)).not.toMatch(/deployed alarms/i);
});
