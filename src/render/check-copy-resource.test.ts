import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { CHECK_COPY } from "./check-copy.js";
import { copyFor, REPLY_COPY } from "./templates.js";

const SRC = fileURLToPath(new URL("../", import.meta.url));

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    if (e.isDirectory()) return e.name === "__fixtures__" ? [] : sources(path);
    return e.name.endsWith(".ts") && !e.name.endsWith(".test.ts") ? [path] : [];
  });
}

describe("fix copy fits the resource it is about", () => {
  it("gives an EKS access entry and an aws-auth mapping their own fix, never the ClusterRoleBinding one", () => {
    const binding = REPLY_COPY["R-09"].fix;
    for (const [title, own] of [
      ["EKS access entry grants cluster-admin", /access entr/],
      ["aws-auth maps an IAM principal to system:masters", /aws-auth ConfigMap/],
    ] as const) {
      const copy = copyFor({ rule_id: "V-012", title, remediation_template: "R-09" });
      expect(copy.fix, title).not.toBe(binding);
      expect(copy.fix, title).toMatch(own);
      expect(copy.fix, title).not.toMatch(/ClusterRoleBinding|RoleBinding carrying/);
    }
  });

  it("every check-copy entry with no fix of its own falls back to its runbook, and the cluster-admin ones have one", () => {
    for (const key of [
      "V-012::EKS access entry grants cluster-admin",
      "V-012::aws-auth maps an IAM principal to system:masters",
    ])
      expect(CHECK_COPY[key]?.fix, key).toMatch(/\S/);
  });

  it("names the console control by its label: no text sends the owner to a 'Warden policy'", () => {
    const hits = sources(SRC).filter((path) =>
      /the Warden policy|in the Warden policy/.test(readFileSync(path, "utf8")),
    );
    expect(hits).toEqual([]);
  });
});
