// tools/gen-rule-fixtures.ts: regenerates fixtures/rules/<id>/{pos,neg,empty}/*.json from the __fixtures__ builders so
// eids and hashes stay consistent with the model; run after changing a builder or a rule contract.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { envNameShape } from "../src/collectors/k8s/podspec.js";
import {
  ACCOUNT,
  accessKeyRecord,
  baseInput,
  CLUSTER,
  configmapRecord,
  control,
  healthyReceipts,
  IMAGE_A,
  IMAGE_B,
  KEY_H,
  KEY_H2,
  plannedReceipts,
  REGION,
  receipt,
  resetCounters,
  SECRET_H,
  v001Estate,
  workloadRecord,
} from "../src/rules/__fixtures__/estate.js";
import { RuleFixture } from "../src/rules/fixtures.js";

const root = fileURLToPath(new URL("../", import.meta.url));
function write(rel: string, fixture: unknown): void {
  const parsed = RuleFixture.parse(fixture);
  const path = resolve(root, rel);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, `${JSON.stringify(fixture, null, 2)}\n`);
  process.stdout.write(`${rel} (${parsed.name})\n`);
}

const failed = (collector: string) => ({ status: "FAILED" as const, reason: "AccessDenied" as const, collector });

interface Scenario {
  rel: string;
  fixture: unknown;
}

const byPath = (list: readonly { path: string; fixture: unknown }[]): Scenario[] =>
  list.map(({ path, fixture }) => ({ rel: path, fixture }));

// Scenario modules in registry order; each loader runs right after resetCounters(), so a module's import-time constants
// and its builders see the counters its own test file sees.
const MODULES: readonly { id: string; load: () => Promise<readonly Scenario[]> }[] = [
  { id: "V-002", load: async () => (await import("../src/rules/__fixtures__/V-002.js")).V002_FIXTURES },
  { id: "V-003", load: async () => byPath((await import("../src/rules/__fixtures__/V-003.js")).v003Fixtures()) },
  { id: "V-004", load: async () => byPath((await import("../src/rules/__fixtures__/V-004.js")).FIXTURES) },
  { id: "V-008", load: async () => byPath((await import("../src/rules/__fixtures__/V-008.js")).v008Fixtures()) },
  { id: "V-009", load: async () => byPath((await import("../src/rules/__fixtures__/V-009.js")).v009Fixtures()) },
  { id: "V-010", load: async () => (await import("../src/rules/__fixtures__/V-010.js")).V010_FIXTURES },
  { id: "V-011", load: async () => byPath((await import("../src/rules/__fixtures__/V-011.js")).V011_FIXTURES) },
  { id: "V-011a", load: async () => byPath((await import("../src/rules/__fixtures__/V-011a.js")).V011A_FIXTURES) },
  { id: "V-012", load: async () => (await import("../src/rules/__fixtures__/V-012.js")).V012_FIXTURES },
  { id: "V-013a", load: async () => byPath((await import("../src/rules/__fixtures__/V-013a.js")).v013aFixtures()) },
  { id: "V-013", load: async () => byPath((await import("../src/rules/__fixtures__/V-013.js")).v013Fixtures()) },
  { id: "V-014", load: async () => byPath((await import("../src/rules/__fixtures__/V-014.js")).v014Fixtures()) },
  { id: "V-014a", load: async () => byPath((await import("../src/rules/__fixtures__/V-014a.js")).v014aFixtures()) },
  { id: "V-014b", load: async () => byPath((await import("../src/rules/__fixtures__/V-014b.js")).v014bFixtures()) },
  { id: "V-015a", load: async () => byPath((await import("../src/rules/__fixtures__/V-015a.js")).v015aFixtures()) },
  { id: "V-015", load: async () => byPath((await import("../src/rules/__fixtures__/V-015.js")).v015Fixtures()) },
  { id: "V-016", load: async () => byPath((await import("../src/rules/__fixtures__/V-016.js")).V016_FIXTURES) },
  { id: "V-017a", load: async () => byPath((await import("../src/rules/__fixtures__/V-017a.js")).V017A_FIXTURES) },
  { id: "V-019a", load: async () => byPath((await import("../src/rules/__fixtures__/V-019a.js")).V019A_FIXTURES) },
  { id: "V-017", load: async () => byPath((await import("../src/rules/__fixtures__/V-017.js")).V017_FIXTURES) },
  { id: "V-020", load: async () => byPath((await import("../src/rules/__fixtures__/V-020.js")).V020_FIXTURES) },
  { id: "V-020a", load: async () => byPath((await import("../src/rules/__fixtures__/V-020a.js")).V020A_FIXTURES) },
  { id: "V-021", load: async () => byPath((await import("../src/rules/__fixtures__/V-021.js")).v021Fixtures()) },
  { id: "V-022", load: async () => byPath((await import("../src/rules/__fixtures__/V-022.js")).V022_FIXTURES) },
  { id: "V-023", load: async () => byPath((await import("../src/rules/__fixtures__/V-023.js")).V023_FIXTURES) },
  { id: "V-019", load: async () => byPath((await import("../src/rules/__fixtures__/V-019.js")).V019_FIXTURES) },
  { id: "V-024", load: async () => byPath((await import("../src/rules/__fixtures__/V-024.js")).V024_FIXTURES) },
  { id: "V-026", load: async () => byPath((await import("../src/rules/__fixtures__/V-026.js")).v026Fixtures()) },
  { id: "V-018", load: async () => byPath((await import("../src/rules/__fixtures__/V-018.js")).v018Fixtures()) },
  { id: "V-007", load: async () => byPath((await import("../src/rules/__fixtures__/V-007.js")).v007Fixtures()) },
  { id: "V-006", load: async () => byPath((await import("../src/rules/__fixtures__/V-006.js")).v006Fixtures()) },
  { id: "V-005", load: async () => byPath((await import("../src/rules/__fixtures__/V-005.js")).v005Fixtures()) },
  { id: "V-027", load: async () => byPath((await import("../src/rules/__fixtures__/V-027.js")).V027_FIXTURES) },
  { id: "V-028", load: async () => byPath((await import("../src/rules/__fixtures__/V-028.js")).V028_FIXTURES) },
  { id: "V-029", load: async () => byPath((await import("../src/rules/__fixtures__/V-029.js")).V029_FIXTURES) },
  { id: "V-030", load: async () => byPath((await import("../src/rules/__fixtures__/V-030.js")).V030_FIXTURES) },
  { id: "V-031", load: async () => byPath((await import("../src/rules/__fixtures__/V-031.js")).V031_FIXTURES) },
  { id: "V-032", load: async () => byPath((await import("../src/rules/__fixtures__/V-032.js")).V032_FIXTURES) },
  { id: "V-033", load: async () => byPath((await import("../src/rules/__fixtures__/V-033.js")).V033_FIXTURES) },
  { id: "V-034", load: async () => byPath((await import("../src/rules/__fixtures__/V-034.js")).v034Fixtures()) },
  { id: "V-035", load: async () => byPath((await import("../src/rules/__fixtures__/V-035.js")).V035_FIXTURES) },
  { id: "V-036", load: async () => byPath((await import("../src/rules/__fixtures__/V-036.js")).V036_FIXTURES) },
  { id: "V-037", load: async () => byPath((await import("../src/rules/__fixtures__/V-037.js")).V037_FIXTURES) },
  { id: "V-038", load: async () => byPath((await import("../src/rules/__fixtures__/V-038.js")).V038_FIXTURES) },
  { id: "V-051", load: async () => byPath((await import("../src/rules/__fixtures__/V-051.js")).V051_FIXTURES) },
  { id: "V-100", load: async () => byPath((await import("../src/rules/__fixtures__/V-100.js")).V100_FIXTURES) },
  { id: "V-040", load: async () => byPath((await import("../src/rules/__fixtures__/V-040.js")).V040_FIXTURES) },
  { id: "V-041", load: async () => byPath((await import("../src/rules/__fixtures__/V-041.js")).v041Fixtures()) },
  { id: "V-043", load: async () => byPath((await import("../src/rules/__fixtures__/V-043.js")).V043_FIXTURES) },
  { id: "V-044", load: async () => byPath((await import("../src/rules/__fixtures__/V-044.js")).V044_FIXTURES) },
  { id: "V-045", load: async () => byPath((await import("../src/rules/__fixtures__/V-045.js")).V045_FIXTURES) },
  // Last: the vulnerability scenarios take handle numbers (STR#) from the shared counter, so any module after them
  // would move its on-disk files.
  { id: "V-046", load: async () => byPath((await import("../src/rules/__fixtures__/V-046.js")).V046_FIXTURES) },
  { id: "V-047", load: async () => byPath((await import("../src/rules/__fixtures__/V-047.js")).V047_FIXTURES) },
  { id: "V-048", load: async () => byPath((await import("../src/rules/__fixtures__/V-048.js")).V048_FIXTURES) },
  { id: "V-049", load: async () => byPath((await import("../src/rules/__fixtures__/V-049.js")).V049_FIXTURES) },
  { id: "V-050", load: async () => byPath((await import("../src/rules/__fixtures__/V-050.js")).V050_FIXTURES) },
];

async function scenarioModules(): Promise<void> {
  for (const m of MODULES) {
    resetCounters();
    for (const { rel, fixture } of await m.load()) {
      if (!rel.startsWith(`fixtures/rules/${m.id}/`)) {
        throw new Error(`${m.id}: scenario path outside its directory: ${rel}`);
      }
      write(rel, fixture);
    }
  }
}

resetCounters();

// V-001
write("fixtures/rules/V-001/pos/inline-akia-matches-active-key.json", {
  name: "inline AKIA in a workload and its live pod matches an Active IAM key",
  rule_id: "V-001",
  kind: "positive",
  input: baseInput({ ...v001Estate() }),
  expect: {
    findings: 1,
    severities: { "*": "critical" },
    facts: [
      {
        detector: "aws_access_key_id",
        matches_active_iam_key: true,
        places: 2,
        env_places: 2,
        fleet_size: 1,
        fleet_key: "image",
      },
    ],
    titles: ["Active IAM access key inline in workload configuration"],
  },
});
write("fixtures/rules/V-001/pos/secret-in-configmap-and-pods.json", {
  name: "secret material in a ConfigMap and a pod, plus a JWT on another fleet",
  rule_id: "V-001",
  kind: "positive",
  input: baseInput({
    evidence: [
      configmapRecord("cm/app-config", [{ detector: "aws_secret_key", hmac: SECRET_H }]),
      workloadRecord("k8s.pod", "pod/worker-1", [
        { image_h: IMAGE_B, env: [{ inline: true, detector: "aws_secret_key", hmac: SECRET_H }] },
      ]),
      workloadRecord("k8s.workload", "deploy/worker", [
        { image_h: IMAGE_B, env: [{ inline: true, detector: "aws_secret_key", hmac: SECRET_H }] },
      ]),
      workloadRecord("k8s.workload", "deploy/api", [
        { image_h: IMAGE_A, env: [{ inline: true, detector: "jwt", hmac: KEY_H2, name_credential_shaped: true }] },
      ]),
      workloadRecord("k8s.pod", "pod/api-1", [
        { image_h: IMAGE_A, env: [{ inline: true, detector: "jwt", hmac: KEY_H2, name_credential_shaped: true }] },
      ]),
      accessKeyRecord("AKIA0002", KEY_H, "Inactive"),
    ],
  }),
  expect: {
    findings: 2,
    severities: { "detector=aws_secret_key": "critical", "detector=jwt": "high" },
    facts: [
      {
        detector: "aws_secret_key",
        secret_material: true,
        places: 3,
        configmap_places: 1,
        env_places: 2,
        fleet_size: 1,
      },
      { detector: "jwt", secret_material: false, places: 2, name_shaped: true, matches_active_iam_key: false },
    ],
    titles: ["Secret material inline in workload configuration"],
  },
});
write("fixtures/rules/V-001/neg/valuefrom-and-benign-values.json", {
  name: "valueFrom references and non-credential detector hits produce nothing",
  rule_id: "V-001",
  kind: "negative",
  input: baseInput({
    evidence: [
      workloadRecord("k8s.workload", "deploy/api", [
        {
          image_h: IMAGE_A,
          env: [
            { inline: false, detector: "aws_access_key_id", hmac: KEY_H },
            { inline: true, detector: "email", hmac: KEY_H2 },
          ],
        },
      ]),
      workloadRecord("k8s.pod", "pod/api-1", [
        { image_h: IMAGE_A, env: [{ inline: false, detector: "aws_access_key_id", hmac: KEY_H }] },
      ]),
      configmapRecord("cm/app-config", [{ detector: "ipv4", hmac: SECRET_H }]),
      accessKeyRecord("AKIA0001", KEY_H, "Active"),
    ],
  }),
  expect: { findings: 0 },
});
// The shapes a real cluster is full of: a credential word over a path, a URI or a flag, and the certificate
// Kubernetes publishes in every namespace.
const located = (name: string, value: string) => ({
  inline: true,
  name_credential_shaped: envNameShape(name, value) === "credential",
});
write("fixtures/rules/V-001/neg/estate-benign-shapes.json", {
  name: "located names and published CA bundle entropy produce nothing",
  rule_id: "V-001",
  kind: "negative",
  input: baseInput({
    evidence: [
      workloadRecord("k8s.workload", "deploy/loki", [
        {
          image_h: IMAGE_A,
          env: [
            located("AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/secrets/eks.amazonaws.com/serviceaccount/token"),
            located("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://169.254.170.23/v1/credentials"),
            located("BROKER_REQUIRE_SASL_AUTHENTICATION", "true"),
          ],
        },
      ]),
      // The cluster's own CA: a certificate is measured like any other value now, so the live collector's fingerprint
      // for it is `high_entropy`, and the entry is declined because its value IS the mounted CA
      // (collectors/k8s/configmaps.ts `cluster_ca_data`).
      configmapRecord("cm/kube-root-ca.crt", [{ detector: "high_entropy", hmac: SECRET_H }], {
        cluster_ca_data: [0],
      }),
    ],
  }),
  expect: { findings: 0 },
});
write("fixtures/rules/V-001/empty/k8s-receipt-failed.json", {
  name: "k8s collector FAILED: the rule is UNOBSERVED, never clean",
  rule_id: "V-001",
  kind: "empty",
  input: baseInput({
    receipts: [
      ...healthyReceipts().filter((r) => r.collector !== "k8s"),
      receipt("k8s", { cluster: CLUSTER, status: "FAILED", reason: "AccessDenied" }),
    ],
  }),
  expect: { findings: 0, unobserved: true, skipped: true },
});

// V-025
write("fixtures/rules/V-025/pos/receipt-failed-and-control.json", {
  name: "a FAILED collector, a throttled event scope and a failed control",
  rule_id: "V-025",
  kind: "positive",
  input: baseInput({
    receipts: [
      receipt("iam", { controls: [control("C3", "FAIL")] }),
      ...plannedReceipts().filter((r) => !["iam", "kms", "cloudtrail-events"].includes(r.collector)),
      receipt("kms", { ...failed("kms"), expected_actions_denied: ["kms:ListKeys"] }),
      receipt("cloudtrail-events", { status: "PARTIAL", reason: "Throttled" }),
    ],
  }),
  expect: {
    min_findings: 4,
    codes: ["COVERAGE_GAP", "EXPECTED_PERMISSION_MISSING", "CONTROL_FAILED"],
    severities: {
      "status=FAILED": "high",
      "status=PARTIAL": "medium",
      EXPECTED_PERMISSION_MISSING: "high",
      CONTROL_FAILED: "high",
    },
    facts: [
      { code: "COVERAGE_GAP", collector: "kms", status: "FAILED", reason: "AccessDenied" },
      { code: "CONTROL_FAILED", control: "C3" },
    ],
  },
});
write("fixtures/rules/V-025/pos/self-drift-and-rule-error.json", {
  name: "self-check drift, policy defects and engine feedback",
  rule_id: "V-025",
  kind: "positive",
  input: baseInput({
    receipts: plannedReceipts(),
    self: {
      signals: [
        { code: "SELF_DRIFT", account: ACCOUNT, region: REGION, subject: "netpol" },
        { code: "NODE_NOT_DEDICATED", account: ACCOUNT, cluster: CLUSTER },
        {
          code: "CRD_GROUPS_UNREADABLE",
          account: ACCOUNT,
          cluster: CLUSTER,
          subject: "group-a",
          security_relevant: true,
        },
        { code: "CRD_GROUPS_UNREADABLE", account: ACCOUNT, cluster: CLUSTER, subject: "group-b" },
        { code: "CRD_GROUPS_UNREADABLE", account: ACCOUNT, cluster: CLUSTER, subject: "group-c" },
        { code: "CRD_GROUPS_UNREADABLE", account: ACCOUNT, cluster: CLUSTER, subject: "group-d" },
        { code: "ADMISSION_MANAGERS_UNSET", account: ACCOUNT },
      ],
      learning_families: [{ account: ACCOUNT, family: "key", days_observed: 3 }],
    },
    policy: {
      invalid_suppressions: [
        { index: 0, issues: [{ path: "expires", message: "expires at most 90 days after created" }] },
      ],
    },
    engine: {
      errors: [{ rule_id: "V-004", error: "RangeError" }],
      rejected: [
        {
          rule_id: "V-009",
          finding_id: "f/6Yt3Bn9Kq2",
          violations: [{ invariant: "I1", rule_id: "V-009", finding_id: "f/6Yt3Bn9Kq2", detail: "absence claimed" }],
        },
      ],
      orphan_suppressions: ["S-0042", "S-0043", "S-0044"],
      policy_delta: {
        config_changed: false,
        suppressions: { added: 1, removed: 0, changed: 0 },
        allowlists: { added: 0, removed: 0, changed: 0 },
        demotes_critical: true,
      },
    },
  }),
  expect: {
    findings: 10,
    codes: [
      "SELF_DRIFT",
      "NODE_NOT_DEDICATED",
      "CRD_GROUPS_UNREADABLE",
      "CONFIG_INVALID",
      "WARMUP",
      "RULE_ERROR",
      "SUPPRESSION_ORPHAN",
      "POLICY_DEMOTES_CRITICAL",
    ],
    severities: {
      SELF_DRIFT: "critical",
      NODE_NOT_DEDICATED: "medium",
      "subject=group-a": "high",
      "subject=crd_groups": "info",
      CONFIG_INVALID: "high",
      WARMUP: "info",
      RULE_ERROR: "high",
      SUPPRESSION_ORPHAN: "low",
      POLICY_DEMOTES_CRITICAL: "critical",
    },
    facts: [
      { code: "RULE_ERROR", subject: "V-004", error: "RangeError" },
      { code: "RULE_ERROR", subject: "V-009", invariant: "I1", rejected: 1 },
      { code: "CONFIG_INVALID", subject: "suppressions.0" },
      { code: "CRD_GROUPS_UNREADABLE", subject: "crd_groups", groups: 3 },
      { code: "SUPPRESSION_ORPHAN", subject: "suppressions", entries: 3 },
    ],
    titles: [
      "Configured CRD group unreadable",
      "Configured CRD groups unreadable",
      "Suppressions match no current finding",
    ],
  },
});
write("fixtures/rules/V-025/neg/all-ok.json", {
  name: "every receipt OK, every control PASS, no signal",
  rule_id: "V-025",
  kind: "negative",
  input: baseInput({
    receipts: [
      receipt("iam", { controls: [control("C3", "PASS")] }),
      ...plannedReceipts().filter((r) => r.collector !== "iam"),
    ],
  }),
  expect: { findings: 0 },
});
write("fixtures/rules/V-025/empty/no-receipts.json", {
  name: "no receipt at all: every planned scope is a coverage gap",
  rule_id: "V-025",
  kind: "empty",
  input: baseInput({ receipts: [] }),
  expect: {
    min_findings: 11,
    codes: ["COVERAGE_GAP"],
    severities: { "*": "high" },
    facts: [
      { collector: "iam", status: "ABSENT" },
      { collector: "k8s", status: "ABSENT" },
      { collector: "orgs", status: "ABSENT" },
    ],
  },
});

await scenarioModules();
