import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseDocument, visit } from "yaml";
import { installOfStateBucket } from "../src/setup/footprint.js";
import { parseTemplate } from "./cfn.js";

// The instance id is the hub's InstallId everywhere (memory decision instance-id): the notary, checks, signer and
// verifier bind to it, and every state-bucket grant names wardensec/${InstallId}/. A name bound to the old constant
// "wardensec" is a split the next install falls into, so this holds the templates and the code to the one id.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const CFN = join(ROOT, "infra/cloudformation");
const text = (rel: string) => readFileSync(join(ROOT, rel), "utf8");
// Kubernetes namespace/service-account pairs and the gate's image repository, which are not state paths.
const NOT_A_STATE_PATH = [/wardensec-cache\/wardensec\/wardensec/, /the wardensec\/wardensec association/];

const ECS_SERVICE_ARN =
  /^arn:\$\{AWS::Partition\}:ecs:\$\{AWS::Region\}:\$\{AWS::AccountId\}:service\/[a-zA-Z0-9_-]{1,255}\/[a-zA-Z0-9_-]{1,255}$/;

const GENERATED_ECS_SERVICE_ARN =
  /^arn:aws:ecs:\*:\$\{AWS::AccountId\}:service(?:\/wardensec\/wardensec-\*|-deployment\/wardensec\/wardensec-\*\/\*)$/;

function constantStatePaths(source: string): string[] {
  const pieces: string[] = [];
  let offset = 0;
  visit(parseDocument(source, { logLevel: "silent" }), {
    Scalar(_key, node) {
      if (
        typeof node.value !== "string" ||
        (!ECS_SERVICE_ARN.test(node.value) && !GENERATED_ECS_SERVICE_ARN.test(node.value)) ||
        !node.range
      )
        return;
      const [start, end] = node.range;
      if (source.slice(start, end).includes("\n")) return;
      pieces.push(source.slice(offset, start));
      offset = end;
    },
  });
  pieces.push(source.slice(offset));
  return pieces
    .join("")
    .split("\n")
    .filter((l) => l.includes("wardensec/wardensec") && !NOT_A_STATE_PATH.some((r) => r.test(l)));
}

type Obj = Record<string, unknown>;
const resource = (file: string, id: string): Obj =>
  ((parseTemplate(text(`infra/cloudformation/${file}`)) as Obj).Resources as Record<string, Obj>)[id]
    ?.Properties as Obj;
const env = (file: string, id: string): Obj => (resource(file, id).Environment as Obj).Variables as Obj;

describe("the instance id is the install id, end to end", () => {
  it("no template names the state prefix wardensec/wardensec/", () => {
    for (const f of readdirSync(CFN).filter((n) => n.endsWith(".yaml"))) {
      expect(constantStatePaths(readFileSync(join(CFN, f), "utf8")), f).toEqual([]);
    }
  });

  it("checks the whole line outside each complete ECS service ARN", () => {
    // biome-ignore lint/suspicious/noTemplateCurlyInString: these are CloudFormation pseudo parameters.
    const service = "arn:${AWS::Partition}:ecs:${AWS::Region}:${AWS::AccountId}:service/wardensec/wardensec-";
    const key = "wardensec/wardensec/state";
    for (const name of ["console", "egress", "lane", "preview"])
      expect(constantStatePaths(`Resource: !Sub "${service}${name}"`)).toEqual([]);
    const arn = service + "console";
    for (const input of [
      `Key: "${key}"`,
      `Resources: [!Sub "${arn}", "${key}"]`,
      `Resource: "arn:aws:s3:::bucket/${key}"`,
      `Resource: !Sub "${arn} trailing ${key}"`,
      `Resource: !Sub "${arn}" # ${key}`,
    ])
      expect(
        constantStatePaths(input).some((line) => line.includes(key)),
        input,
      ).toBe(true);
  });

  it("gives the notary, checks, signer and verifier functions the hub's InstallId", () => {
    const install = { Ref: "InstallId" };
    expect(env("wardensec-edge.yaml", "SignerFunction").WARDEN_INSTALL_ID).toEqual(install);
    for (const fn of ["VerifierFunction", "IntakeFunction", "PlanFunction", "OrdersFunction"]) {
      expect(env("wardensec-defend.yaml", fn).WD_INSTALL_ID, fn).toEqual(install);
    }
  });

  it("binds the signer's heartbeat read and the verifier's wake to the install's prefix", () => {
    const policy = JSON.stringify(resource("wardensec-hub.yaml", "StateBucketPolicy"));
    // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub variable, not JavaScript
    expect(policy).toContain("/wardensec/${InstallId}/defend/heartbeat.json");
    const wake = JSON.stringify(resource("wardensec-hub.yaml", "StateBucket").NotificationConfiguration);
    // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub variable, not JavaScript
    expect(wake).toContain('{"Fn::Sub":"wardensec/${InstallId}/console/defend/"}');
  });

  it("reads setup's instance off the state bucket's name, and nothing off another shape", () => {
    expect(installOfStateBucket("wardensec-state-111122223333-a2b3c4d5")).toBe("a2b3c4d5");
    for (const bad of [
      "wardensec-state-111122223333-3f2a",
      "wardensec-state-111122223333",
      "wardensec-state-1-a2b3c4d5",
    ]) {
      expect(installOfStateBucket(bad), bad).toBeNull();
    }
  });

  it("keeps no instance constant in the code that runs on an install", () => {
    const files = [
      "src/signer/lambda.ts",
      "src/verifier/ports.ts",
      "src/verifier/intake/event-index.ts",
      "src/setup/uninstall-entry.ts",
      "src/setup/defend.ts",
      "src/setup/footprint.ts",
      "src/install/uninstall-ports.ts",
      "tools/state-bucket.ts",
    ];
    for (const f of files) {
      expect(text(f), f).not.toMatch(/(INSTANCE(_ID)?|instance(Id)?)\s*[:=]\s*"wardensec"|wardensec\/wardensec\//);
      expect(text(f), f).not.toMatch(/PRIMARY_INSTANCE_ID/);
    }
  });
});
