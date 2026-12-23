import { readFileSync } from "node:fs";
import recorded from "./edge-protection.json" with { type: "json" };

export const edgeTemplate = readFileSync("infra/cloudformation/wardensec-edge.yaml");
export function recordedProtectionChange(install: string): typeof recorded {
  return JSON.parse(JSON.stringify(recorded).replaceAll("mggy3pir", install));
}

export const recordedRows = () =>
  recorded.Changes.map(({ ResourceChange: c }) => ({
    logicalId: c.LogicalResourceId,
    action: c.Action,
    resourceType: c.ResourceType,
    replacement: c.Replacement,
    beforeContext: c.BeforeContext,
    afterContext: c.AfterContext,
    details: c.Details.map(({ Target: t }) => ({
      requiresRecreation: t.RequiresRecreation,
      path: t.Path,
      beforeValue: t.BeforeValue,
      afterValue: t.AfterValue,
    })),
  }));
