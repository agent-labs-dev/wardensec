import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { defendConfirmationKey } from "../src/gate/defend-foundation.js";
import { ROOT_TRUST_HINT, releaseCommand } from "../src/release/command.js";
import { baseRowRefusal } from "../src/setup/bootstrap/base-update.js";
import type { ChangeRow } from "../src/setup/changeset.js";
import { templateResources } from "../src/setup/template-intent.js";
import { type CfnObject, parseTemplate } from "./cfn.js";
import { shippedTemplate } from "./release/shipped.js";

const scope = { account: "111111111111", region: "us-east-1", partition: "aws" };
const source = (name: string) =>
  readFileSync(new URL(`../infra/cloudformation/wardensec-${name}.yaml`, import.meta.url));
const foundation = source("boundaries");
const params = {
  Hosting: "eks",
  OrgId: "",
  AgentModelArns: "",
  AgentRoutedModelArns: "",
  TrailLogGroupName: "",
  FlowLogBucket: "",
  FlowLogsSensor: "off",
  WitnessAccountId: "",
  SbomAdminAccount: "",
};
describe("the licence in the signed administrator plan", () => {
  it.each(["watch", "defend"])(
    "renders the %s confirmation key, and scopes the disabled export key to installations that opt in",
    (product) => {
      const active = templateResources(shippedTemplate(foundation), { ...params, DefendProduct: product }, scope).map(
        (r) => r.logicalId,
      );
      expect(active.includes("ConfirmKey")).toBe(product === "defend");
      expect(active.includes("ConfirmKeyAlias")).toBe(product === "defend");
      const base = parseTemplate(source("base").toString()) as CfnObject;
      const keys = base.Resources as Record<string, CfnObject>;
      expect(keys.SbomReadPolicy).toMatchObject({ Condition: "HasExport" });
      expect(keys.SbomKey).toMatchObject({
        Condition: "HasExport",
        Type: "AWS::KMS::Key",
        Properties: { Enabled: false, PendingWindowInDays: 30 },
      });
      expect(JSON.stringify(keys.SbomKey)).toContain("SbomSourceAccount");
      expect(shippedTemplate(source("base")).length).toBeLessThanOrEqual(51200);
      expect(shippedTemplate(foundation).length).toBeLessThanOrEqual(51200);
    },
  );
  it("requires the administrator update before a signed Defend activation can be planned", () => {
    const install = "abcdefgh",
      arn = `arn:aws:kms:${scope.region}:${scope.account}:key/01234567-89ab-4def-8000-0123456789ab`;
    const read = (product: string, key?: string, orgId = "") =>
      defendConfirmationKey(
        { params: { DefendProduct: product, InstallId: install, OrgId: orgId }, outputs: { ConfirmKeyArn: key } },
        install,
        scope.account,
        scope.region,
      );
    expect(read("watch")).toEqual({
      code: "GATE_PARAM_NOT_READ",
      detail: `Run \`${releaseCommand("base-update", undefined, [], "<release>")}\` with the Defend licence to create the confirmation key, then sign Defend activation. ${ROOT_TRUST_HINT}`,
    });
    expect(read("defend", arn)).toBe(arn);
    expect(read("defend", arn.replace(scope.account, "222222222222"))).toMatchObject({ code: "GATE_PARAM_NOT_READ" });
    const orgWatch = read("watch", undefined, "o-abcdefghij");
    expect(orgWatch).toMatchObject({
      code: "GATE_PARAM_NOT_READ",
      detail: expect.stringContaining("supply the Defend licence during setup"),
    });
    expect(orgWatch).not.toHaveProperty("detail", expect.stringContaining("base-update"));
    expect(read("defend", arn, "o-abcdefghij")).toBe(arn);
    expect(read("defend", undefined, "o-abcdefghij")).toMatchObject({
      code: "GATE_PARAM_NOT_READ",
      detail: expect.stringContaining("check the boundaries stack"),
    });
    expect(defendConfirmationKey(null, install, scope.account, scope.region)).not.toHaveProperty(
      "detail",
      expect.stringContaining("base-update"),
    );
  });
  it("permits only the licensed administrator update to add the HMAC key and alias", () => {
    const rows: ChangeRow[] = [
      { logicalId: "ConfirmKey", resourceType: "AWS::KMS::Key", action: "Add", replacement: "" },
      { logicalId: "ConfirmKeyAlias", resourceType: "AWS::KMS::Alias", action: "Add", replacement: "" },
    ];
    expect(baseRowRefusal(rows, "wardensec-boundaries")).not.toBeNull();
    expect(baseRowRefusal(rows, "wardensec-boundaries", true)).toBeNull();
    expect(
      baseRowRefusal(
        [
          {
            ...rows[0],
            logicalId: "ForeignKey",
            resourceType: "AWS::KMS::Key",
            action: "Add",
            replacement: "",
          },
        ],
        "wardensec-boundaries",
        true,
      ),
    ).not.toBeNull();
  });
});
