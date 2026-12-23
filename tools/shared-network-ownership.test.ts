import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { type CfnObject, parseTemplate } from "./cfn.js";

const directory = "infra/cloudformation";
const templates = new Map(
  readdirSync(directory)
    .filter((name) => name.endsWith(".yaml"))
    .map((name) => [name, parseTemplate(readFileSync(join(directory, name), "utf8"))]),
);

describe("network rule ownership", () => {
  it("requires every standalone rule to target a group created by the installation", () => {
    const runtime = templates.get("wardensec-ecs.yaml") as CfnObject;
    const consoleOutput = (runtime.Outputs as CfnObject).ConsoleSecurityGroupId as CfnObject;
    expect(consoleOutput.Value).toEqual({ Ref: "ConsoleGroup" });
    expect(((runtime.Resources as CfnObject).ConsoleGroup as CfnObject).Type).toBe("AWS::EC2::SecurityGroup");
    expect(consoleOutput.Export).toEqual({ Name: { "Fn::Sub": "wardensec-console-group-${InstallId}" } });
    for (const [file, template] of templates) {
      const resources = template.Resources as Record<string, CfnObject>;
      for (const [name, resource] of Object.entries(resources)) {
        if (!/^AWS::EC2::SecurityGroup(?:Ingress|Egress)$/.test(String(resource.Type))) continue;
        const target = (resource.Properties as CfnObject).GroupId as CfnObject;
        if (file === "wardensec-edge.yaml" && name === "ClusterSgIngress") {
          expect(target).toEqual({ "Fn::ImportValue": (consoleOutput.Export as CfnObject).Name });
        } else {
          expect(resources[String(target?.Ref)]?.Type, `${file} ${name}`).toBe("AWS::EC2::SecurityGroup");
        }
      }
    }
  });

  it("keeps direct group rule writes out of product code", () => {
    for (const file of readdirSync("src", { recursive: true, encoding: "utf8" })) {
      if (!file.endsWith(".ts") || /\.test\.ts$|__fixtures__/.test(file)) continue;
      const source = readFileSync(join("src", file), "utf8");
      // All released setup commands enter through the hosting check, including non-interactive launcher retries.
      if (file !== "setup/dispatch.ts") expect(source, file).not.toMatch(/import[^;]+\bsetupDispatch\b[^;]+from/);
      expect(source, file).not.toMatch(
        /(?:authorize-security-group-(?:ingress|egress)\b|new\s+AuthorizeSecurityGroup(?:Ingress|Egress)Command|\.authorizeSecurityGroup(?:Ingress|Egress)\s*\(|\.call\s*\(\s*(?:"ec2"\s*,\s*)?"AuthorizeSecurityGroup(?:Ingress|Egress)")/,
      );
    }
  });
});
