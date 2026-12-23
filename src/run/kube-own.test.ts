import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { EXTERNAL_SECRETS_DEFAULT } from "../install/gate-docs.js";
import { LEASE_NAME } from "../lane/lease.js";
import { WardenConfig } from "../model/config.js";
import {
  EXTERNAL_SECRETS,
  EXTERNAL_SECRETS_CONTROLLER,
  installKubeWorks,
  keyedKubeWorks,
  LANE_ACCOUNT,
  LOAD_BALANCER_CONTROLLER,
  POD_ACCOUNTS,
  SECRET_STORE,
  SECRET_STORE_ACCOUNT,
  TARGET_GROUP_BINDING,
} from "./kube-own.js";

// Every name a work holds is the release chart's own: read from the templates, never restated.
const chart = (file: string) =>
  readFileSync(new URL(`../../charts/wardensec/templates/${file}`, import.meta.url), "utf8");

function namesOf(text: string, kind: string): string[] {
  return text
    .split(/^---$/m)
    .filter((doc) => new RegExp(`^kind: ${kind}$`, "m").test(doc))
    .map((doc) => /^metadata:\n {2}name: ([a-z0-9-]+)$/m.exec(doc)?.[1] ?? "");
}

describe("the install's own works in its namespace", () => {
  it("names exactly the chart's ExternalSecrets, the Secrets they write, its store and the store's account", () => {
    const es = chart("externalsecret.yaml");
    expect(namesOf(es, "ExternalSecret")).toEqual([...EXTERNAL_SECRETS]);
    const targets = [...es.matchAll(/^ {2}target:\n {4}name: ([a-z0-9-]+)$/gm)].map((m) => m[1]);
    expect(targets).toEqual([...EXTERNAL_SECRETS]);
    const store = chart("secretstore.yaml");
    expect(namesOf(store, "SecretStore")).toEqual([SECRET_STORE]);
    expect(store).toMatch(new RegExp(`serviceAccountRef:\\n\\s+name: ${SECRET_STORE_ACCOUNT}\\n`));
  });

  it("names the chart's pod accounts, the lane's account and Lease, the binding and the guard's load balancer controller", () => {
    const accounts = namesOf(chart("serviceaccounts.yaml"), "ServiceAccount");
    for (const a of POD_ACCOUNTS) expect(accounts).toContain(a);
    expect(POD_ACCOUNTS).not.toContain(SECRET_STORE_ACCOUNT);
    expect(chart("lane.yaml")).toMatch(/serviceAccountName: wardensec\n/);
    expect(LANE_ACCOUNT).toBe("system:serviceaccount:wardensec:wardensec");
    expect(chart("rbac.yaml")).toContain(`resourceNames: ["${LEASE_NAME}"]`);
    expect(namesOf(chart("targetgroupbinding.yaml"), "TargetGroupBinding")).toEqual([TARGET_GROUP_BINDING]);
    expect(chart("admission-guard.yaml")).toContain(`request.userInfo.username == ('${LOAD_BALANCER_CONTROLLER}')`);
  });

  it("takes the default controller from the config, and the gate renders the same default", () => {
    const parsed = WardenConfig.shape.admission.parse({});
    expect(parsed.controllers.external_secrets).toBe(EXTERNAL_SECRETS_CONTROLLER);
    expect(EXTERNAL_SECRETS_DEFAULT).toBe(EXTERNAL_SECRETS_CONTROLLER);
  });

  it("never deletes, never writes a Secret but its own, and keys writers and names alike", () => {
    const works = installKubeWorks({ external_secrets: EXTERNAL_SECRETS_CONTROLLER });
    for (const w of works) expect(w.verbs).not.toContain("delete");
    for (const w of works.filter((x) => x.resource === "secrets")) expect(w.names).toEqual([...EXTERNAL_SECRETS]);
    for (const w of works.filter((x) => x.names === null)) expect(w.resource).toBe("events");
    const keyed = keyedKubeWorks(works, (v) => `k(${v})`);
    expect(keyed.every((w) => (w.identity === "node") === (w.writer_h === undefined))).toBe(true);
    expect(keyed.find((w) => w.resource === "leases")).toEqual({
      identity: "service_account",
      writer_h: `k(${LANE_ACCOUNT})`,
      api_group: "coordination.k8s.io",
      resource: "leases",
      subresource: "",
      verbs: ["create", "update"],
      names_h: [`k(${LEASE_NAME})`],
    });
  });
});
