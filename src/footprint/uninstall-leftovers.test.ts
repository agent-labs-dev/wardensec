import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { HUB, inventory } from "./__fixtures__/uninstall.js";
import { MERGED_STATEMENTS, ORG_POLICIES_STAY, organizationEndLines } from "./organization-words.js";
import type { InstallInventory } from "./record.js";
import { staysText, uninstallPlan, uninstallPlanText } from "./uninstall-plan.js";
import {
  clusterSettingsStay,
  DECOYS_MAY_STAY,
  defendLeftovers,
  stoppedStepWords,
  withStoppedWords,
} from "./uninstall-words.js";
import { whySentence } from "./why.js";

// What a removal leaves that no stack, no approved step and no tag search leads to. The card says it before the
// signature and the report says it again at the end.

const said = (inv: InstallInventory, organization?: boolean) => {
  const plan = uninstallPlan({
    inventory: inv,
    defend: { on: false, live_items: 0 },
    ...(organization === undefined ? {} : { organization }),
  });
  return [uninstallPlanText(plan, inv), staysText(plan, inv)];
};
const group = defendLeftovers();

describe("what Defend can leave", () => {
  it("is named before approval and at the end, on EKS and on ECS, whatever the inventory holds", () => {
    for (const inv of [inventory(), inventory({ defend: false }), inventory({ ecs: true, defend: false })])
      for (const lines of said(inv)) expect(lines).toEqual(expect.arrayContaining(group));
  });

  // That these are the name and key Defend writes is checked beside its hands (verifier/hands/leftover-names.test.ts).
  it("names a candidate, and asks for its creator and its users before the one delete", () => {
    const [what = "", find = "", creator = "", interfaces = "", rules = "", remove = ""] = group;
    expect(what).toContain("The uninstall never deletes it");
    // Sealed means no rules; an isolation cut short before that can leave the default one.
    expect(what).toContain("Once Defend has sealed it, it holds no rules");
    expect(what).toContain("An isolation interrupted earlier can leave the outbound rule");
    // The tag key alone would also match a group someone else made, or one of another VPC.
    expect(group.join("\n")).not.toContain("tag-key");
    expect(find).toContain("A match is a candidate, not proof");
    for (const filter of ["vpc-id,Values=<vpc-id>", "group-name,Values=wardensec-isolation", "Values=<vpc-id>"])
      expect(find).toContain(filter);
    expect(creator).toContain("CreateSecurityGroup event names role Wardensec-Defend-Act");
    expect(creator).toMatch(/AttributeKey=ResourceName,AttributeValue=<group-id>$/);
    expect(interfaces).toMatch(/describe-network-interfaces .*Name=group-id,Values=<group-id>$/);
    expect(rules).toMatch(/Name=ip-permission.group-id,Values=<group-id>$/);
    expect(remove).toContain("only when its creation is proved and both checks are empty. Leave any other group alone");
    // A full stop copied with a command would match nothing, or fail.
    expect(remove).toMatch(/aws ec2 delete-security-group --region <region> --group-id <group-id>$/);
  });

  it("is told apart from what the end of an act removes", () => {
    const isolation = whySentence("acts/IsolationGroup");
    expect(isolation).toContain("stays until an administrator deletes it");
    expect(isolation).not.toMatch(/removed/);
    // The undo of a pod's isolation deletes its policy, so the uninstall does not send anyone to look for one.
    const quarantine = whySentence("acts/QuarantinePolicy");
    expect(quarantine).toContain("wardensec-quarantine");
    expect(quarantine).toContain("deleted when the act is undone or with its pod");
    for (const lines of said(inventory())) expect(lines.join("\n")).not.toContain("wardensec-quarantine");
    // An undo is recorded once its pod is gone, which says nothing of a policy a finalizer still holds.
    const doc = readFileSync("docs/operations.md", "utf8").replace(/\s+/g, " ");
    expect(doc).toContain("It does not read whether Kubernetes has finished");
    expect(doc).toContain(
      "a policy can remain while garbage collection is pending or a network controller's finalizer",
    );
    expect(doc).toContain("`kubectl get networkpolicies -A -l wardensec.ai/quarantine` lists none");
    // The act's end detaches the policy and takes the address out. The policy and the block set themselves stay.
    expect(whySentence("acts/FencePolicy")).toContain("detached when the act ends");
    expect(whySentence("acts/BlockSetAddress")).toContain("taken out when the act ends");
  });
});

describe("decoys no record names", () => {
  const text = DECOYS_MAY_STAY.join("\n");

  it("are said as possible before approval and at the end, on EKS and on ECS", () => {
    for (const inv of [inventory(), inventory({ ecs: true, defend: false })])
      for (const lines of said(inv)) expect(lines).toEqual(expect.arrayContaining([...DECOYS_MAY_STAY]));
    expect(text).toContain("whether or not that run could confirm its record of them");
    expect(text).toContain("this uninstall does not remove them");
    expect(text).toContain("Never delete a resource because its name looks like a decoy");
  });

  it("are named by no identifier, and neither is the secret that records them", () => {
    expect(text).not.toMatch(/arn:|AKIA|ASIA|wardensec\/|embers-|EmbersSecret|[0-9]{12}/);
    // The recorded secret is a row of the hub's own stack: nothing said of decoys may point at it.
    const inv = inventory();
    const secret = inv.rows.find((r) => r.name === "EmbersSecret");
    expect(secret).toBeDefined();
    for (const lines of said(inv)) expect(lines.join("\n")).not.toMatch(/EmbersSecret|\/embers/);
  });
});

describe("cluster settings turned on for Warden", () => {
  const lines = clusterSettingsStay("prod", HUB.region);

  it("are listed with the command that turns each off, for an EKS install only", () => {
    for (const text of said(inventory())) expect(text).toEqual(expect.arrayContaining(lines));
    for (const text of said(inventory({ ecs: true }))) for (const line of lines) expect(text).not.toContain(line);
  });

  it("name audit logs, the private endpoint and network policy, and say access entries stay", () => {
    const text = lines.join("\n");
    expect(text).toContain('"types":["audit"],"enabled":false');
    expect(text).toContain("endpointPrivateAccess=false");
    expect(text).toContain('{"enableNetworkPolicy":"false"}');
    // One key sent alone would drop the customer's other settings of the add-on.
    expect(text).toContain("replace the add-on's whole configuration, so first add any others it has");
    expect(text).toContain("Access entries cannot be turned off again.");
    expect(text).toContain("Check that nothing else needs one");
  });
});

describe("the organization's policies", () => {
  const alone = inventory({ members: false, orgStack: false });

  it("follow the hub's own organization setting, whatever member rows the scan holds", () => {
    // A stack that deploys no member still attaches its policies, and the scan never visits the management account.
    for (const text of said(alone, true)) expect(text).toContain(ORG_POLICIES_STAY);
    for (const text of said(alone, false)) {
      expect(text).not.toContain(ORG_POLICIES_STAY);
      expect(text.join("\n")).not.toContain("wardensec-org");
    }
    // Where the hub's setting is not read, the same is said as possible.
    for (const text of said(alone)) expect(text).toContain(ORG_POLICIES_STAY);
  });

  it("are told apart from the steps where the scan shows them", () => {
    for (const inv of [inventory(), inventory({ orgStack: true }), inventory({ members: false, orgStack: true })])
      for (const text of said(inv, false)) {
        const all = text.join("\n");
        expect(all).toContain("This command changes nothing there, and none of it is a numbered step");
        expect(all).toContain("Keep the stack as it is while wardensec-hub stands");
        expect(all).toContain(MERGED_STATEMENTS);
      }
  });

  it("say what keeps being denied, for whom, and the order that ends it", () => {
    expect(ORG_POLICIES_STAY).toContain("keep denying after this uninstall, until that stack is deleted");
    expect(ORG_POLICIES_STAY).toContain("your own self-managed StackSets");
    expect(ORG_POLICIES_STAY).toContain("AWSCloudFormationStackSetExecutionRole");
    expect(ORG_POLICIES_STAY.indexOf("HubGuards to lifted")).toBeLessThan(
      ORG_POLICIES_STAY.indexOf("then they delete wardensec-org"),
    );
  });

  it("name the two statements a stack delete leaves in a policy of the customer's own, and keep the rest", () => {
    expect(MERGED_STATEMENTS).toContain("deletes the organization's resource policy when the stack made it");
    expect(MERGED_STATEMENTS).toContain("If ExistingResourcePolicy is yes, the policy is yours");
    const saved = MERGED_STATEMENTS.indexOf("saves the ResourcePolicyStatements output");
    expect(saved).toBeGreaterThan(-1);
    expect(saved).toBeLessThan(MERGED_STATEMENTS.indexOf("remove only the statements"));
    expect(MERGED_STATEMENTS).toContain("WardensecHubReadsOrganization and WardensecDefendGuardWalk");
    expect(MERGED_STATEMENTS).toContain("keeping every other statement");
    for (const state of [
      { state: "done" },
      { state: "open", policies: ["Wardensec-NoData p-nodata001"] },
      { state: "unread" },
    ] as const)
      expect(organizationEndLines(state)).toContain(MERGED_STATEMENTS);
  });
});

it("says none of it when no stack was read, so an empty scan names nothing", () => {
  const inv = inventory();
  const empty = { ...inv, rows: inv.rows.filter((r) => !r.origin.startsWith("stack:")) };
  for (const text of said(empty)) {
    for (const line of group) expect(text).not.toContain(line);
    expect(text).not.toContain(ORG_POLICIES_STAY);
  }
});

it("gives a stopped step a sentence that says who can finish it, and leaves other codes alone", () => {
  expect(stoppedStepWords("MemberDefendStands")).toContain("then you run warden uninstall again");
  for (const code of ["ManagementAccountAct", "OutsideSessionReach", "OutsideRetireReach", "NoVerbForStep"])
    expect(stoppedStepWords(code), code).toMatch(/^This .*\.$/);
  // No code of the guard's step sends anyone to detach a policy they know only by its name.
  for (const cause of ["GuardIdentityChanged", "GuardOwnershipUnverified", "GuardIdentityNotApproved", "Timeout"])
    expect(stoppedStepWords(`GuardNotDetached.${cause}`)).toContain("Do not detach a policy by its name");
  expect(stoppedStepWords("ManagementAccountAct")).toContain("it stays until that stack is gone");
  for (const code of ["StackStillPresent", "constructor", ""]) expect(stoppedStepWords(code), code).toBeUndefined();
  const stopped = { failed: "ManagementAccountAct", done: ["one"] };
  expect(withStoppedWords(stopped)).toEqual({ ...stopped, detail: stoppedStepWords("ManagementAccountAct") });
  // A detail the step already has is the more exact one.
  for (const run of ["removed", { failed: "NoVerbForStep", detail: "own words" }, { failed: "StackStillPresent" }])
    expect(withStoppedWords(run)).toBe(run);
});
