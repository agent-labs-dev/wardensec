import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { PLANTED, policy } from "../../collectors/k8s/__fixtures__/cluster.js";
import { envNameShape, PodSpec, reducePodSpec } from "../../collectors/k8s/podspec.js";
import { Finding as FindingSchema } from "../../model/index.js";
import {
  accessKeyRecord,
  baseInput,
  CLUSTER,
  configmapRecord,
  healthyReceipts,
  IMAGE_A,
  IMAGE_B,
  KEY_H,
  KEY_H2,
  receipt,
  SECRET_H,
  v001Estate,
  workloadRecord,
} from "../__fixtures__/estate.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { TITLES, V001 } from "./V-001.js";
import { V031 } from "./V-031.js";

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput(input)));
  const out = runEngine([V001], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

describe("V-001 credentials in workload config", () => {
  it("finds an inline AKIA across a workload and its live pod and grades it CRITICAL when the key is Active", () => {
    const out = run(v001Estate());
    expect(out.findings).toHaveLength(1);
    const f = out.findings[0] as NonNullable<(typeof out.findings)[0]>;
    expect(f).toMatchObject({
      rule_id: "V-001",
      mode: "state",
      cluster: CLUSTER,
      severity: { floor: "critical", ceiling: "critical" },
      title: "Active IAM access key inline in workload configuration",
      remediation_template: "R-02",
    });
    expect(f.facts).toMatchObject({
      detector: "aws_access_key_id",
      matches_active_iam_key: true,
      places: 2,
      fleet_size: 1,
      fleet_key: "image",
      credential_h: KEY_H,
    });
    expect(f.evidence).toHaveLength(2);
    expect(
      f.evidence.every((c) =>
        /^fingerprints\.material\.(spec|template)\.containers\[0\]\.env\[/.test(c.fields[0] ?? ""),
      ),
    ).toBe(true);
    expect(f.resources).toHaveLength(2);
    expect(FindingSchema.safeParse(f).success).toBe(true);
    expect(V001.fingerprint(f)).toBe(f.fingerprint);
  });

  it("grades a key id that matches no Active key HIGH, and secret material CRITICAL", () => {
    const out = run({
      evidence: [
        workloadRecord("k8s.workload", "deploy/a", [
          { image_h: IMAGE_A, env: [{ inline: true, detector: "aws_access_key_id", hmac: KEY_H }] },
        ]),
        workloadRecord("k8s.pod", "pod/b", [
          { image_h: IMAGE_B, env: [{ inline: true, detector: "pem", hmac: SECRET_H }] },
        ]),
        accessKeyRecord("AKIA0009", KEY_H2, "Active"),
      ],
    });
    const byDetector = (d: string) => out.findings.find((f) => f.facts.detector === d);
    expect(byDetector("aws_access_key_id")?.severity.floor).toBe("high");
    expect(byDetector("aws_access_key_id")?.facts.matches_active_iam_key).toBe(false);
    expect(byDetector("pem")?.severity.floor).toBe("critical");
    expect(byDetector("pem")?.facts.secret_material).toBe(true);
  });

  it("counts fleets by image, never by name (I3), and identifies one credential across places", () => {
    const out = run({
      evidence: [
        workloadRecord("k8s.workload", "deploy/a", [
          { image_h: IMAGE_A, env: [{ inline: true, detector: "slack_token", hmac: SECRET_H }] },
        ]),
        workloadRecord("k8s.workload", "deploy/b", [
          { image_h: IMAGE_B, env: [{ inline: true, detector: "slack_token", hmac: SECRET_H }] },
        ]),
        workloadRecord("k8s.pod", "pod/a-1", [
          { image_h: IMAGE_A, env: [{ inline: true, detector: "slack_token", hmac: SECRET_H }] },
        ]),
        configmapRecord("cm/shared", [{ detector: "slack_token", hmac: SECRET_H }]),
      ],
    });
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]?.facts).toMatchObject({ places: 4, env_places: 3, configmap_places: 1, fleet_size: 2 });
  });

  it("keeps the fingerprint when the credential moves to a new pod, changes it when the credential changes", () => {
    const before = run({
      evidence: [workloadRecord("k8s.pod", "pod/old", [{ env: [{ inline: true, detector: "jwt", hmac: KEY_H }] }])],
    });
    const moved = run({
      evidence: [workloadRecord("k8s.pod", "pod/new", [{ env: [{ inline: true, detector: "jwt", hmac: KEY_H }] }])],
    });
    const swapped = run({
      evidence: [workloadRecord("k8s.pod", "pod/new", [{ env: [{ inline: true, detector: "jwt", hmac: KEY_H2 }] }])],
    });
    expect(moved.findings[0]?.fingerprint).toBe(before.findings[0]?.fingerprint);
    expect(swapped.findings[0]?.fingerprint).not.toBe(before.findings[0]?.fingerprint);
  });

  it("ignores valueFrom references, non-credential detectors and ConfigMap values when policy says so", () => {
    const evidence = [
      workloadRecord("k8s.pod", "pod/a", [
        {
          env: [
            { inline: false, detector: "aws_secret_key", hmac: SECRET_H },
            { inline: true, detector: "email", hmac: KEY_H },
          ],
        },
      ]),
      configmapRecord("cm/a", [{ detector: "github_token", hmac: KEY_H2 }]),
    ];
    expect(run({ evidence }).findings.map((f) => f.facts.detector)).toEqual(["github_token"]);
    const off = run({ evidence, policy: { policy: { kubernetes: { configmap_values: "names-only" } } } });
    expect(off.findings).toEqual([]);
    const noted = run({
      evidence: [
        ...evidence,
        workloadRecord("k8s.pod", "pod/b", [{ env: [{ inline: true, detector: "jwt", hmac: KEY_H }] }]),
      ],
      policy: { policy: { kubernetes: { configmap_values: "off" } } },
    });
    expect(noted.findings[0]?.coverage_note).toMatch(/ConfigMap values not scanned/);
  });

  it("reports a credential-shaped name with an inline value even when no detector fired, at HIGH", () => {
    const out = run({
      evidence: [
        workloadRecord("k8s.workload", "deploy/a", [
          {
            image_h: IMAGE_A,
            env: [
              { inline: true, name_credential_shaped: true },
              { inline: false, name_credential_shaped: true },
            ],
          },
        ]),
      ],
    });
    expect(out.findings).toHaveLength(1);
    const f = out.findings[0] as NonNullable<(typeof out.findings)[0]>;
    expect(f).toMatchObject({
      severity: { floor: "high", ceiling: "critical" },
      facts: { detector: "none", name_shaped: true, places: 1 },
    });
    expect(V001.fingerprint(f)).toBe(f.fingerprint);
  });

  // The shapes a real cluster is full of: name-shaped and entropy hits that are not secrets.
  describe("on the shapes a real cluster is full of", () => {
    const inline = (name: string, value: string) => ({
      inline: true,
      name_credential_shaped: envNameShape(name, value) === "credential",
    });

    it("reports nothing for a name that locates a file or gates a feature", () => {
      const out = run({
        evidence: [
          workloadRecord("k8s.workload", "deploy/loki", [
            {
              image_h: IMAGE_A,
              env: [
                inline("AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/secrets/eks.amazonaws.com/serviceaccount/token"),
                inline("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://169.254.170.23/v1/credentials"),
                inline("BROKER_REQUIRE_SASL_AUTHENTICATION", "true"),
                inline("WARDEN_SINK_SECRETS_DIR", "/var/run/wardensec/sink-secrets"),
              ],
            },
          ]),
        ],
      });
      expect(out.findings).toEqual([]);
    });

    it("still reports a credible inline credential under the same clause", () => {
      const out = run({
        evidence: [
          workloadRecord("k8s.workload", "deploy/api", [
            { image_h: IMAGE_A, env: [inline("API_TOKEN", "s3cr3t-Passw0rd-9f2x")] },
          ]),
        ],
      });
      expect(out.findings).toHaveLength(1);
      expect(out.findings[0]).toMatchObject({
        title: TITLES.name_only,
        severity: { floor: "high" },
        facts: { detector: "none", name_shaped: true },
      });
    });

    // The collector declines an entry only when its value IS the kubelet-mounted cluster CA
    // (collectors/k8s/configmaps.ts `cluster_ca_data`), and a certificate is fingerprinted like any other
    // value now, so `high_entropy` is the shape a real collector produces for one.
    it("declines the cluster's own CA, counts it, and says something true on what it does report", () => {
      const evidence = [
        configmapRecord("cm/kube-root-ca.crt", [{ detector: "high_entropy", hmac: SECRET_H }], {
          cluster_ca_data: [0],
        }),
        configmapRecord("cm/kube-root-ca.crt-2", [{ detector: "high_entropy", hmac: KEY_H2 }], {
          cluster_ca_data: [0],
        }),
      ];
      expect(run({ evidence }).findings).toEqual([]);
      const withOther = run({
        evidence: [...evidence, configmapRecord("cm/app", [{ detector: "high_entropy", hmac: KEY_H }])],
      });
      expect(withOther.findings).toHaveLength(1);
      expect(withOther.findings[0]?.facts).toMatchObject({ detector: "high_entropy", suppressed_cluster_ca: 2 });
      expect(withOther.findings[0]?.coverage_note).toBe(
        "2 ConfigMap values not reported: each is the cluster CA mounted into this pod, byte for byte",
      );
    });

    // A certificate that is NOT this cluster's CA — the apiserver's client CA bundle is the measured example —
    // is reported. Two honest findings beat a forgeable suppression.
    it("reports a certificate that is not the mounted CA", () => {
      const out = run({
        evidence: [
          configmapRecord("cm/extension-apiserver-authentication", [{ detector: "high_entropy", hmac: KEY_H2 }]),
        ],
      });
      expect(out.findings.map((f) => f.facts.detector)).toEqual(["high_entropy"]);
      expect(out.findings[0]?.facts.suppressed_cluster_ca).toBeUndefined();
      expect(out.findings[0]?.coverage_note).toBeUndefined();
    });

    it("declines public keys and grades an entropy-only value Low", () => {
      const pem = configmapRecord("cm/extension-apiserver-authentication", [
        { detector: "high_entropy", hmac: KEY_H2 },
      ]);
      const declined = run({ evidence: [{ ...pem, volatile: { public_pem: { data: [0], binary_data: [] } } }] });
      expect(declined.findings).toEqual([]);
      const withOther = run({
        evidence: [
          { ...pem, volatile: { public_pem: { data: [0], binary_data: [] } } },
          configmapRecord("cm/app", [{ detector: "high_entropy", hmac: KEY_H }]),
        ],
      });
      expect(withOther.findings[0]?.facts).toMatchObject({ suppressed_public_keys: 1 });
      expect(withOther.findings[0]?.severity).toMatchObject({ assigned: "low", ceiling: "low" });
      expect(withOther.findings[0]?.coverage_note).toBe(
        "1 ConfigMap value not reported: it is a certificate or public key",
      );
    });

    it("keeps every other detector in the object that holds the CA", () => {
      const out = run({
        evidence: [
          configmapRecord(
            "cm/kube-root-ca.crt",
            [
              { detector: "high_entropy", hmac: KEY_H2 },
              { detector: "pem", hmac: SECRET_H },
            ],
            { cluster_ca_data: [0] },
          ),
        ],
      });
      expect(out.findings.map((f) => f.facts.detector)).toEqual(["pem"]);
      expect(out.findings[0]?.facts.suppressed_cluster_ca).toBe(1);
      expect(out.findings[0]?.coverage_note).toBe(
        "1 ConfigMap value not reported: it is the cluster CA mounted into this pod, byte for byte",
      );
    });

    // The suppression is per entry: `update` on a recognised ConfigMap must not turn a planted credential into
    // the cluster CA. Entry 0 is the CA; entry 1 is the plant.
    it("reports a credential-shaped value parked under another key of the object holding the CA", () => {
      const out = run({
        evidence: [
          configmapRecord(
            "cm/kube-root-ca.crt",
            [
              { detector: "high_entropy", hmac: KEY_H2 },
              { detector: "high_entropy", hmac: SECRET_H },
            ],
            { cluster_ca_data: [0] },
          ),
        ],
      });
      expect(out.findings).toHaveLength(1);
      expect(out.findings[0]?.facts).toMatchObject({ detector: "high_entropy", credential_h: SECRET_H });
      expect(out.findings[0]?.facts.suppressed_cluster_ca).toBe(1);
    });

    // The object an attacker created: named like the one the apiserver publishes, in a namespace of their own,
    // with a credential under `ca.crt`. The collector marks nothing, because the value is not the mounted CA.
    it("reports an attacker-created bundle whose published key holds a credential", () => {
      const out = run({
        evidence: [
          configmapRecord("cm/kube-root-ca.crt", [{ detector: "high_entropy", hmac: SECRET_H }], {
            cluster_ca_data: [],
          }),
        ],
      });
      expect(out.findings).toHaveLength(1);
      expect(out.findings[0]?.facts).toMatchObject({ detector: "high_entropy", credential_h: SECRET_H });
      expect(out.findings[0]?.facts.suppressed_cluster_ca).toBeUndefined();
    });
  });

  // Warden's signed release sits in an immutable ConfigMap in its own namespace: digests and signatures, which meet the
  // 64-hex and entropy measures as a key does. Only Warden's gate may write there (the chart's admission guard).
  describe("Warden's own release ConfigMap", () => {
    const own = { is_self: true, immutable: true };

    it("does not report its digests and signatures, and counts them on what it does report", () => {
      const release = configmapRecord(
        "cm/wardensec-release",
        [
          { detector: "high_entropy", hmac: SECRET_H },
          { detector: "high_entropy", hmac: KEY_H2 },
          { detector: "hex64", hmac: KEY_H },
        ],
        own,
      );
      expect(run({ evidence: [release] }).findings).toEqual([]);
      const withOther = run({
        evidence: [release, configmapRecord("cm/app", [{ detector: "high_entropy", hmac: "b".repeat(32) }])],
      });
      expect(withOther.findings).toHaveLength(1);
      expect(withOther.findings[0]?.facts).toMatchObject({ detector: "high_entropy", suppressed_own_digests: 3 });
      expect(withOther.findings[0]?.coverage_note).toBe(
        "3 Warden configuration values not reported: each matched only the digest or entropy measure",
      );
    });

    it("still reports a real secret in the same ConfigMap shape", () => {
      const out = run({
        evidence: [
          configmapRecord(
            "cm/wardensec-release",
            [
              { detector: "high_entropy", hmac: KEY_H2 },
              { detector: "pem", hmac: SECRET_H },
              { detector: "github_token", hmac: KEY_H },
            ],
            own,
          ),
        ],
      });
      expect(out.findings.map((f) => [f.facts.detector, f.title, f.severity.assigned]).sort()).toEqual([
        ["github_token", TITLES.secret, "critical"],
        ["pem", TITLES.secret, "critical"],
      ]);
      expect(out.findings[0]?.facts.suppressed_own_digests).toBe(1);
    });

    it("reports the same match in a ConfigMap outside Warden's namespace, or one that can be changed", () => {
      for (const opts of [{ is_self: false, immutable: true }, { is_self: true, immutable: false }, {}]) {
        const out = run({
          evidence: [configmapRecord("cm/wardensec-release", [{ detector: "high_entropy", hmac: SECRET_H }], opts)],
        });
        expect(
          out.findings.map((f) => f.facts.detector),
          JSON.stringify(opts),
        ).toEqual(["high_entropy"]);
        expect(out.findings[0]?.facts.suppressed_own_digests).toBeUndefined();
      }
    });
  });

  // Warden's console runs with the digests of the release it pins in its environment (charts/wardensec/templates/
  // console.yaml): 64 hex characters, which the entropy and 64-hex measures read as they read a key. A fresh install
  // raised them as a high credential finding about Warden itself.
  describe("Warden's own workloads", () => {
    const own = (r: ReturnType<typeof workloadRecord>) => ({ ...r, volatile: { ...r.volatile, is_self: true } });

    it("counts a release digest in Warden's own namespace and never reports it", () => {
      const out = run({
        evidence: [
          own(
            workloadRecord("k8s.workload", "deploy/wardensec-console", [
              { env: [{ inline: true, detector: "high_entropy", hmac: SECRET_H }] },
            ]),
          ),
          own(
            workloadRecord("k8s.pod", "pod/wardensec-console", [
              { env: [{ inline: true, detector: "hex64", hmac: KEY_H }] },
            ]),
          ),
        ],
      });
      expect(out.findings).toEqual([]);
    });

    it("still reports a key's own shape, a credential-named variable, or the same digest anywhere else", () => {
      const key = run({
        evidence: [
          own(
            workloadRecord("k8s.workload", "deploy/wardensec-console", [
              { env: [{ inline: true, detector: "aws_secret_key", hmac: SECRET_H }] },
            ]),
          ),
        ],
      });
      expect(key.findings.map((f) => f.facts.detector)).toEqual(["aws_secret_key"]);
      const named = run({
        evidence: [
          own(
            workloadRecord("k8s.workload", "deploy/wardensec-console", [
              { env: [{ inline: true, detector: "high_entropy", hmac: SECRET_H, name_credential_shaped: true }] },
            ]),
          ),
        ],
      });
      expect(named.findings).toHaveLength(1);
      const elsewhere = run({
        evidence: [
          workloadRecord("k8s.workload", "deploy/app", [
            { env: [{ inline: true, detector: "high_entropy", hmac: SECRET_H }] },
          ]),
        ],
      });
      expect(elsewhere.findings.map((f) => f.facts.detector)).toEqual(["high_entropy"]);
      expect(elsewhere.findings[0]?.severity.assigned).toBe(named.findings[0]?.severity.assigned);
    });
  });

  it("keeps confirmed credential evidence when the same value also has an entropy-only hit", () => {
    const evidence = [
      workloadRecord("k8s.workload", "deploy/app", [
        { env: [{ inline: true, detector: "high_entropy", hmac: SECRET_H }] },
      ]),
      workloadRecord("k8s.pod", "pod/app", [{ env: [{ inline: true, detector: "aws_secret_key", hmac: SECRET_H }] }]),
    ];
    expect(run({ evidence }).findings).toMatchObject([
      { severity: { assigned: "critical" }, facts: { detector: "aws_secret_key", secret_material: true } },
    ]);
  });

  it("does not claim a negative key match when the IAM receipt is not OK; a positive match still counts", () => {
    const partialIam = [
      receipt("iam", { status: "PARTIAL", reason: "Throttled" }),
      ...healthyReceipts().filter((r) => r.collector !== "iam"),
    ];
    const noMatch = run({
      evidence: [
        workloadRecord("k8s.pod", "pod/a", [
          { image_h: IMAGE_A, env: [{ inline: true, detector: "aws_access_key_id", hmac: KEY_H }] },
        ]),
        accessKeyRecord("AKIA0009", KEY_H2, "Active"),
      ],
      receipts: partialIam,
    });
    expect(noMatch.findings[0]?.facts.iam_keys_observed).toBe(false);
    expect(noMatch.findings[0]?.facts.matches_active_iam_key).toBeUndefined();
    expect(noMatch.findings[0]?.severity.floor).toBe("high");
    const match = run({ ...v001Estate(), receipts: partialIam });
    expect(match.findings[0]?.facts.matches_active_iam_key).toBe(true);
    expect(match.findings[0]?.severity.floor).toBe("critical");
  });

  it("is UNOBSERVED, never clean, when the k8s collector failed (I9)", () => {
    const ctx = buildRuleCtx(
      RuleCtxInput.parse(
        baseInput({
          ...v001Estate(),
          receipts: [
            ...healthyReceipts().filter((r) => r.collector !== "k8s"),
            receipt("k8s", { cluster: CLUSTER, status: "FAILED", reason: "AccessDenied" }),
          ],
        }),
      ),
    );
    const out = runEngine([V001], ctx, "detect");
    expect(out.findings).toEqual([]);
    expect(out.skipped).toEqual([{ rule_id: "V-001", missing: ["k8s.workload", "k8s.pod", "k8s.configmap"] }]);
  });

  it("reads no side-table string (I5)", () => {
    const source = readFileSync(new URL("./V-001.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(/\.untrusted|STR#|\.handle\b(?!,)|ua_class/);
  });
});

it("checks startup and debug containers and command arguments without storing values", () => {
  const id = PLANTED.AWS_ACCESS_KEY_ID;
  const env = [{ name: "AWS_ACCESS_KEY_ID", value: id }];
  const spec = PodSpec.parse({
    containers: [{ name: "main", args: [id] }],
    initContainers: [{ name: "init", env, command: [id] }],
    ephemeralContainers: [{ name: "debug", env, args: [id], securityContext: { privileged: true } }],
  });
  const reduced = reducePodSpec(spec, policy(), "material.spec");
  expect(JSON.stringify(reduced)).not.toContain(id);
  const pod = workloadRecord("k8s.pod", "debug", []);
  pod.material.system_namespace = false;
  pod.material.spec = reduced.material;
  pod.fingerprints = reduced.fingerprints;
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: [pod] })));
  const out = runEngine([V001, V031], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  expect(out.findings.find((f) => f.rule_id === V001.id)?.facts).toMatchObject({ places: 5, env_places: 2 });
  expect(out.findings.find((f) => f.rule_id === V031.id)?.evidence[0]?.fields).toContain(
    "material.spec.ephemeral_containers[0].privileged",
  );
});
