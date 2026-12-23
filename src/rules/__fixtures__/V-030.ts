import type { z } from "zod";
import type { EvidenceRecord } from "../../model/index.js";
import { TITLES } from "../core/V-030.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import { baseInput, CLUSTER, healthyReceipts, receipt } from "./estate.js";
import {
  ADMIN_H,
  APP_SA_H,
  INTRUDER_H,
  MANAGER_H,
  NODE_H,
  type RequestOpts,
  request,
  runWithManagers,
  SCHEDULER_H,
} from "./V-029.js";

// V-030 scenarios for src/rules/core/V-030.test.ts and the generated fixtures/rules/V-030/* files. A write is one audit
// request tuple as the boundary keeps it (see __fixtures__/V-029.ts, whose builders these use): the identity class decided
// from the authenticator's fields, every name keyed. Nothing here names a real estate.
export const RULE_ID = "V-030";

export const write = (o: Omit<RequestOpts, "verb"> & { verb?: string }): EvidenceRecord =>
  request("eksaudit.workload_write", { verb: "create", ...o });

export function v030Input(evidence: EvidenceRecord[], over: Partial<RuleCtxInput> = {}): RuleCtxInput {
  return baseInput({ run: runWithManagers(), evidence, ...over });
}

export function personEstate(): EvidenceRecord[] {
  return [
    write({ user: ADMIN_H, identity: "iam_mapped", resource: "deployments", namespace: "payments", count: 4 }),
    write({ user: ADMIN_H, identity: "iam_mapped", resource: "cronjobs", namespace: "payments" }),
    write({ user: ADMIN_H, identity: "iam_mapped", resource: "validatingwebhookconfigurations", verb: "patch" }),
  ];
}

export function operatorEstate(): EvidenceRecord[] {
  return [
    // A service account that is not the GitOps identity runs a DaemonSet; someone else makes a Deployment.
    write({ user: APP_SA_H, identity: "service_account", resource: "daemonsets", verb: "patch", namespace: "ops" }),
    write({ user: APP_SA_H, identity: "service_account", resource: "jobs", namespace: "ops" }),
    write({ user: INTRUDER_H, identity: "iam_mapped", resource: "statefulsets", verb: "update", namespace: "ops" }),
  ];
}

export function quietEstate(): EvidenceRecord[] {
  return [
    // The GitOps identity, the control plane and a node are not outside it.
    write({ user: MANAGER_H, identity: "service_account", resource: "deployments", namespace: "payments", count: 300 }),
    write({ user: MANAGER_H, identity: "service_account", resource: "mutatingwebhookconfigurations", verb: "update" }),
    write({ user: SCHEDULER_H, identity: "control_plane", resource: "deployments", verb: "patch" }),
    write({ user: NODE_H, identity: "node", resource: "jobs", verb: "patch" }),
    // A refused write, an error answer, and an object that is not a workload.
    write({ user: ADMIN_H, identity: "iam_mapped", resource: "deployments", decision: "forbid" }),
    write({ user: ADMIN_H, identity: "iam_mapped", resource: "cronjobs", code: 500 }),
    write({ user: ADMIN_H, identity: "iam_mapped", resource: "configmaps" }),
  ];
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V030_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-030/pos/person-writes-workloads-jobs-and-webhooks.json",
    fixture: {
      name: "a person creates a Deployment and a CronJob and patches a validating webhook configuration",
      rule_id: RULE_ID,
      kind: "positive",
      input: v030Input(personEstate()),
      expect: {
        findings: 3,
        severities: {
          "code=WORKLOAD_OUTSIDE_GITOPS": "medium",
          "code=CRONJOB_OUTSIDE_GITOPS": "high",
          "code=WEBHOOK_OUTSIDE_GITOPS": "high",
        },
        titles: [TITLES.WORKLOAD_OUTSIDE_GITOPS, TITLES.CRONJOB_OUTSIDE_GITOPS, TITLES.WEBHOOK_OUTSIDE_GITOPS],
        facts: [
          { code: "WORKLOAD_OUTSIDE_GITOPS", identity: "iam_mapped", requests: 4, daemonset: false },
          { code: "CRONJOB_OUTSIDE_GITOPS", created: true },
          { code: "WEBHOOK_OUTSIDE_GITOPS", created: false },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-030/pos/service-account-and-daemonset.json",
    fixture: {
      name: "a service account other than the GitOps one patches a DaemonSet and a Job, and a person updates a StatefulSet",
      rule_id: RULE_ID,
      kind: "positive",
      input: v030Input(operatorEstate()),
      expect: {
        findings: 2,
        facts: [
          { code: "WORKLOAD_OUTSIDE_GITOPS", identity: "service_account", daemonset: true, kinds_of_object: 2 },
          { code: "WORKLOAD_OUTSIDE_GITOPS", identity: "iam_mapped", daemonset: false },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-030/neg/gitops-controllers-and-nodes.json",
    fixture: {
      name: "the GitOps identity, the control plane and a node write, and a refused write, an error and a ConfigMap are not drift",
      rule_id: RULE_ID,
      kind: "negative",
      input: v030Input(quietEstate()),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-030/empty/eks-audit-receipt-failed.json",
    fixture: {
      name: "the audit receipt FAILED: the rule is UNOBSERVED, never clean, with a person's writes in hand",
      rule_id: RULE_ID,
      kind: "empty",
      input: baseInput({
        run: runWithManagers(),
        evidence: personEstate(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "eks-audit"),
          receipt("eks-audit", { cluster: CLUSTER, status: "FAILED", reason: "AuditLogAbsent" }),
        ],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
