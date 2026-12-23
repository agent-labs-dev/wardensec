import { describe, expect, it } from "vitest";
import { fuseDocumentText } from "../../install/deploy-window-fuse.js";
import { WINDOW_OPENER_ROLES } from "../../run/self.js";
import { ACCT, context, type Ev, event, OTHER, ROLE, T0 } from "./__fixtures__/lane.js";
import { lr11 } from "./lr-11.js";

const roleArn = (name: string) => `arn:aws:iam::${ACCT}:role/${name}`;
const policyArn = (name: string, account = ACCT) => `arn:aws:iam::${account}:policy/${name}`;
const DEPLOY_ROLE = "Wardensec-DeployV2";

describe.each([
  { hosting: "eks" as const, stem: "Wardensec-Deploy", other: "Wardensec-Deploy-Ecs", lastDefend: 2 },
  { hosting: "ecs" as const, stem: "Wardensec-Deploy-Ecs", other: "Wardensec-Deploy", lastDefend: 1 },
])("LR-11 $hosting deploy-window writes", ({ hosting, stem, other, lastDefend }) => {
  const ctx = context({
    installDeploy: {
      partition: "aws",
      account: ACCT,
      role: new Set([roleArn(DEPLOY_ROLE)]),
      openers: new Set(WINDOW_OPENER_ROLES.map(roleArn)),
      hosting,
    },
  });
  const severity = (e: Ev) => lr11(event(e), ctx)[0]?.severity;

  it.each(["Wardensec-Applier", "Wardensec-BootstrapDeployment"])("recognizes approved writes from %s", (name) => {
    const who = ROLE(name);
    const key = "wardensec:window:stack:0123456789abcdef";
    expect(severity({ name: "TagRole", who, rp: { roleName: DEPLOY_ROLE, tags: [{ key, value: "42" }] } })).toBe(
      "info",
    );
    expect(severity({ name: "UntagRole", who, rp: { roleName: DEPLOY_ROLE, tagKeys: [key] } })).toBe("info");
    expect(severity({ name: "UntagRole", who, rp: { roleName: DEPLOY_ROLE, tagKeys: [key, "wardensec:owner"] } })).toBe(
      "critical",
    );
    for (const action of ["AttachRolePolicy", "DetachRolePolicy"]) {
      const attach = (policy: string, actor = who) =>
        severity({ name: action, who: actor, rp: { roleName: DEPLOY_ROLE, policyArn: policy } });
      expect(attach(policyArn(`${stem}-Defend-${lastDefend}`))).toBe("info");
      expect(attach(policyArn(`${stem}-Defend-${lastDefend + 1}`))).toBe("critical");
      expect(attach(policyArn(`${other}-Defend-1`))).toBe("critical");
      expect(attach(policyArn(`${stem}-Defend-1`, OTHER))).toBe("critical");
      expect(attach(policyArn(`${stem}-Defend-1`), ROLE(name, OTHER))).toBe("critical");
      expect(attach(policyArn(`${stem}-Defend-1`), ROLE(`other/${name}`))).toBe("critical");
    }
  });

  it("accepts only the exact fuse issuer, policy, default switch and bounded document", () => {
    const clock = ROLE("Wardensec-Applier-Fuse");
    const rp = {
      policyArn: policyArn(`${stem}-Fuse`),
      policyDocument: fuseDocumentText(T0 / 1000 + 3600),
      setAsDefault: true,
    };
    const rotate = (request = rp, who = clock) => severity({ name: "CreatePolicyVersion", who, rp: request });
    expect(rotate()).toBe("info");
    expect(rotate({ ...rp, setAsDefault: false })).toBe("critical");
    expect(rotate({ ...rp, policyArn: policyArn(`${other}-Fuse`) })).toBe("critical");
    expect(rotate({ ...rp, policyDocument: rp.policyDocument.replace('"Deny"', '"Allow"') })).toBe("critical");
    expect(rotate(rp, ROLE("other/Wardensec-Applier-Fuse"))).toBe("critical");
  });
});
