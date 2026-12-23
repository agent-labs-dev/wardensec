import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { KUBE_KINDS } from "./address.js";
import { CONTROLLER_CODES, CONTROLLER_COMMANDS } from "./controllers.js";
import {
  CLUSTER_PREREQUISITES,
  ESO_CHART_VERSION,
  EXTERNAL_SECRETS,
  LOAD_BALANCER_CONTROLLER,
  missingPrerequisites,
  prerequisiteOfKind,
  readServedApis,
} from "./prerequisites.js";

const ROOT = fileURLToPath(new URL("../../..", import.meta.url));

const discovery = (served: Record<string, readonly string[] | null>) => {
  const asked: string[] = [];
  return {
    asked,
    client: {
      servedResources: (gv: string) => {
        asked.push(gv);
        return Promise.resolve(served[gv] ?? null);
      },
    },
  };
};

describe("the cluster prerequisites", () => {
  it("are the chart's two controller-served groups, derived from the kind table", () => {
    expect(EXTERNAL_SECRETS.groupVersion).toBe("external-secrets.io/v1");
    expect(EXTERNAL_SECRETS.resources).toEqual(["secretstores", "externalsecrets"]);
    expect(LOAD_BALANCER_CONTROLLER.groupVersion).toBe(KUBE_KINDS.TargetGroupBinding.apiVersion);
    expect(LOAD_BALANCER_CONTROLLER.resources).toEqual(["targetgroupbindings"]);
    expect(prerequisiteOfKind("SecretStore")).toBe(EXTERNAL_SECRETS);
    expect(prerequisiteOfKind("ExternalSecret")).toBe(EXTERNAL_SECRETS);
    expect(prerequisiteOfKind("TargetGroupBinding")).toBe(LOAD_BALANCER_CONTROLLER);
    expect(prerequisiteOfKind("Deployment")).toBeNull();
  });

  it("say one fixed printable sentence each, the ESO one naming its version floor and the OIDC provider", () => {
    for (const p of CLUSTER_PREREQUISITES) {
      expect(p.sentence).toMatch(/^[ -~]{1,600}$/);
      expect(p.command("prod-eks")).toMatch(/^helm repo add /);
    }
    expect(EXTERNAL_SECRETS.sentence).toContain("External Secrets controller (ESO) 0.17 or later");
    for (const p of CLUSTER_PREREQUISITES) expect(`${p.sentence} ${p.listed}`).not.toMatch(/\boperators?\b/i);
    expect(EXTERNAL_SECRETS.sentence).toContain("IAM OIDC provider");
    expect(LOAD_BALANCER_CONTROLLER.sentence).toContain("AWS Load Balancer Controller");
  });

  it("pin the controller chart version and name the target cluster", () => {
    expect(EXTERNAL_SECRETS.command("prod-eks")).toContain(`--version ${ESO_CHART_VERSION}`);
    expect(LOAD_BALANCER_CONTROLLER.command("prod-eks")).toContain("--set clusterName=prod-eks ");
  });

  it("are served only when discovery lists every resource; an older ESO serving v1beta1 alone is missing", async () => {
    const all = discovery({
      "external-secrets.io/v1": ["clustersecretstores", "externalsecrets", "secretstores"],
      "elbv2.k8s.aws/v1beta1": ["ingressclassparams", "targetgroupbindings"],
    });
    expect(await readServedApis(all.client)).toEqual({ "external-secrets": true, "load-balancer-controller": true });
    expect(all.asked).toEqual(["external-secrets.io/v1", "elbv2.k8s.aws/v1beta1"]);
    const old = discovery({ "external-secrets.io/v1beta1": ["externalsecrets", "secretstores"] });
    expect(await readServedApis(old.client)).toEqual({ "external-secrets": false, "load-balancer-controller": false });
    const half = discovery({ "external-secrets.io/v1": ["externalsecrets"] });
    expect((await readServedApis(half.client))["external-secrets"]).toBe(false);
  });

  it("name the load balancer controller only when the console edge is planned", () => {
    const none = { "external-secrets": false, "load-balancer-controller": false } as const;
    expect(missingPrerequisites(none, { edgePlanned: true })).toEqual([EXTERNAL_SECRETS, LOAD_BALANCER_CONTROLLER]);
    expect(missingPrerequisites(none, { edgePlanned: false })).toEqual([EXTERNAL_SECRETS]);
    expect(
      missingPrerequisites({ "external-secrets": true, "load-balancer-controller": true }, { edgePlanned: true }),
    ).toEqual([]);
  });
});

describe("the words that list the cluster prerequisites", () => {
  const read = (path: string) => readFileSync(join(ROOT, path), "utf8").replace(/\s+/g, " ");

  // The install skill says the same in tools/install-doc.test.ts: .dockerignore drops .claude, and this suite runs in
  // the image's test stage.
  it("docs/operations.md lists both in the fixed words", () => {
    const text = read("docs/operations.md").replaceAll("`", "");
    for (const p of CLUSTER_PREREQUISITES) expect(text, p.id).toContain(p.listed.replace(/\.$/, ""));
    for (const code of ["NO_EXTERNAL_SECRETS", "NO_LOAD_BALANCER_CONTROLLER", "GATE_KUBE_PREREQUISITE"]) {
      expect(text).toContain(code);
    }
    expect(text).toContain("when A00 and R9 could not read the cluster, A11's plan refuses with the same sentence");
    expect(text).not.toMatch(/when neither could reach the API server/);
  });

  // What is measured after an apply: each controller code with the one command it prints.
  it("docs/operations.md names each controller code with its command, and what R11 says", () => {
    const text = read("docs/operations.md").replaceAll("`", "");
    for (const code of CONTROLLER_CODES) {
      const row = text.split("|").map((c) => c.trim());
      const at = row.indexOf(code);
      expect(at, code).toBeGreaterThan(-1);
      expect(row[at + 2], code).toBe(CONTROLLER_COMMANDS[code]);
    }
    expect(text).toContain("R11 says the controller's sentence only on that measurement");
    expect(text).toContain(
      "An apply that leaves them as they were measures nothing: their status is from an earlier apply, so the record says unmeasured",
    );
  });

  it("the security model's principle 11 line names both, and no longer says there is no prerequisite", () => {
    const text = read("docs/security-model.md");
    expect(text).not.toMatch(/No prerequisite beyond one AWS account and a passkey/i);
    expect(text).toContain("External Secrets Operator 0.17 or later");
    expect(text).toContain("AWS Load Balancer Controller");
    expect(text).toContain(
      "after an apply that creates their objects or changes an ExternalSecret's or the TargetGroupBinding's spec, the install service reads that both act on Warden's own objects",
    );
    expect(text).toContain("an apply that leaves them as they were measures nothing and says so");
    expect(text).toContain(
      "The External Secrets controller stays a prerequisite rather than the install service writing",
    );
  });

  it("the chart says what it relies on and does not install", () => {
    const comments = readFileSync(join(ROOT, "charts/wardensec/Chart.yaml"), "utf8").replace(/^# ?/gm, "");
    const text = comments.replace(/\s+/g, " ");
    expect(text).toContain("External Secrets Operator 0.17 or later, serving external-secrets.io/v1");
    expect(text).toContain("AWS Load Balancer Controller");
    expect(text).toContain("Setup refuses by name before any stack when either is missing.");
    expect(text).not.toContain("serves neither");
    expect(text).toContain(
      "After an apply that creates their objects or changes an ExternalSecret's or the TargetGroupBinding's spec, the gate reads whether both controllers act on Warden's objects",
    );
  });
});
