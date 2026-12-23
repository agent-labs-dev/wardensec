import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { extractPolicyDocuments, parseTemplate } from "../cfn.js";
import type { CapabilityArea } from "./index.js";

// The install path. What a derived value lets another role do is the template's to say, and is held there (the agents'
// invoke grants name exactly AgentModelArns). Never a template resource, so no address enters a parameter or a stack
// event. A write, never a read.
export const GATE_AREA: CapabilityArea = {
  area: "gate",
  who: ["gate"],
  dial: ["install_responder"],
  rows: ({ facts, defend }) => ({
    write: [
      { who: "gate", where: "cognito-idp:wardensec-edge/wd-*" },
      { who: "gate", where: "secretsmanager:wardensec/<InstallId>/push-staged" },
      { who: "gate", where: `s3://${facts.stateBucket.replace(/^wardensec-state-/, "wardensec-release-")}/gate/*` },
      ...(defend
        ? [
            { who: "gate", where: "sns:wardensec-defend-confirm" },
            { who: "gate", where: "cloudformation:stackset/wardensec-member-defend" },
          ]
        : []),
    ],
    dial: { install_responder: [] },
    receive: [],
  }),
};

/** The gate reader's actions and resource scope from the shipped administrator and gate policies. */
export function gateInventoryGrants(root: string): { action: string; resources: string[]; role: string }[] {
  const file = resolve(root, "infra/cloudformation/wardensec-gate.yaml");
  if (!existsSync(file)) return [];
  const base = resolve(root, "infra/cloudformation/wardensec-base.yaml");
  const templates = [file, base].filter((f) => existsSync(f)).map((f) => parseTemplate(readFileSync(f, "utf8")));
  const docs = templates.flatMap(extractPolicyDocuments);
  if (!docs.some((d) => d.logicalId === "GateMeasurementBoundary")) return [];
  const reader = templates
    .flatMap((t) => Object.entries(t.Resources ?? {}))
    .find(([id]) => id === "GateMeasurementRole")?.[1];
  const props = (reader as { Properties?: { RoleName?: string; Path?: string } } | undefined)?.Properties;
  if (!props || typeof props.RoleName !== "string") throw new Error("Missing measurement role name");
  const readerName = (props.Path ?? "/").slice(1) + props.RoleName;
  const grants: { action: string; resources: string[]; role: string }[] = [];
  for (const doc of docs.filter((d) =>
    ["GateMeasurementPolicy", "GateMeasurementRole", "GateMeasurementAccess"].includes(d.logicalId),
  )) {
    const policy = doc.doc as {
      Statement?: {
        Action?: string | string[];
        Resource?: string | (string | { "Fn::Sub": string })[];
        Effect: string;
      }[];
    };
    for (const st of policy.Statement ?? []) {
      if (st.Effect !== "Allow" || st.Resource === undefined) continue;
      for (const action of [st.Action ?? []].flat()) {
        if (action === "sts:AssumeRole" && !JSON.stringify(st.Resource).includes(`:role/${readerName}"`)) continue;
        grants.push({
          action,
          role: doc.logicalId === "GateMeasurementAccess" ? "Wardensec-Gate" : readerName,
          resources: [st.Resource ?? []]
            .flat()
            .map((v) => (typeof v === "string" ? v : v["Fn::Sub"]))
            .sort(),
        });
      }
    }
  }
  return grants.sort((a, b) => (a.action < b.action ? -1 : a.action > b.action ? 1 : 0));
}
