import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { KEY, PLANTED, policy, referenceCluster, SCOPE } from "../../collectors/k8s/__fixtures__/cluster.js";
import { collectK8s, type K8sItem } from "../../collectors/k8s/index.js";
import {
  derShapedArmour,
  forgedArmour,
  OTHER_PUBLISHED_CERT,
  PUBLISHED_CERT,
} from "../../fieldpolicy/__fixtures__/certificate.js";
import { keyedHash } from "../../fieldpolicy/index.js";
import { type EvidenceRecord, Finding as FindingSchema, sha256Hex } from "../../model/index.js";
import { seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence, normaliseK8sItem } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { baseInput, NOW, RUN_ID } from "../__fixtures__/estate.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { TITLES, V001 } from "./V-001.js";

// The producer → consumer join V-001 depends on: the resident collector reduces a pod and its Deployment template, the
// normaliser keeps that reduction as the record's material, and the rule finds the planted key in both places and
// matches it to the Active IAM key.

async function collect(transport = referenceCluster()): Promise<K8sItem[]> {
  const items: K8sItem[] = [];
  await collectK8s({
    transport,
    policy: policy(),
    scope: SCOPE,
    now: () => new Date(NOW),
    emit: (i) => items.push(i),
  });
  return items;
}

const keyed = (v: string) => keyedHash(KEY, v);

function ctx(over: Partial<NormaliseContext>): NormaliseContext {
  return {
    run_id: RUN_ID,
    account: SCOPE.account,
    region: SCOPE.region,
    observed_at: NOW,
    source: { api: "k8s:core/v1/pods", page: 1, response_sha256: sha256Hex("page") },
    keyed,
    handles: new HandleTable({ rng: seededRng(11) }),
    ...over,
  };
}

describe("V-001 on collector output", () => {
  it("collectK8s → normaliseK8sItem → V-001 finds the planted key in the pod and its template and matches the Active IAM key", async () => {
    const items = await collect();
    const handles = new HandleTable({ rng: seededRng(11) });
    const k8s: EvidenceRecord[] = [];
    for (const item of items) {
      const r = normaliseK8sItem(item, ctx({ cluster: SCOPE.cluster, handles }));
      expect(r.ok, `${item.kind} ${item.stable_id}: ${r.ok ? "" : r.detail}`).toBe(true);
      if (r.ok) k8s.push(r.record);
    }
    expect(k8s.some((r) => r.kind === "k8s.pod")).toBe(true);
    expect(k8s.some((r) => r.kind === "k8s.workload")).toBe(true);
    const key = normaliseEvidence(
      "iam.access_key",
      {
        AccessKeyId: PLANTED.AWS_ACCESS_KEY_ID,
        Status: "Active",
        UserName: "svc-api",
        UserId: "AIDAEXAMPLE0000000001",
        CreateDate: "2026-01-02T03:04:05Z",
      },
      ctx({
        region: "global",
        handles,
        source: { api: "iam:ListAccessKeys", page: 1, response_sha256: sha256Hex("keys") },
      }),
    );
    expect(key.ok).toBe(true);
    if (!key.ok) return;
    expect(key.record.material).toMatchObject({ Status: "Active", AccessKeyId_h: keyed(PLANTED.AWS_ACCESS_KEY_ID) });

    const data = RuleCtxInput.parse(baseInput({ evidence: [...k8s, key.record] }));
    const out = runEngine([V001], buildRuleCtx(data), "detect");
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    const akia = out.findings.find((f) => f.facts.detector === "aws_access_key_id");
    expect(akia).toBeDefined();
    expect(akia).toMatchObject({
      title: TITLES.active_key,
      severity: { floor: "critical", assigned: "critical" },
      cluster: SCOPE.cluster,
      facts: {
        credential_h: keyed(PLANTED.AWS_ACCESS_KEY_ID),
        matches_active_iam_key: true,
        places: 2,
        env_places: 2,
        fleet_size: 1,
        fleet_key: "image",
      },
    });
    expect(akia?.evidence.map((c) => c.fields[0]).sort()).toEqual([
      "fingerprints.material.spec.containers[0].env[0].value",
      "fingerprints.material.template.containers[0].env[0].value",
    ]);
    // The secret key, the connection string and the ConfigMap values are their own findings; no raw value anywhere.
    // The cluster CA yields nothing: its ConfigMap entry holds the same bytes the transport says the kubelet
    // mounted, so kube-root-ca.crt does not put a finding on every namespace of every install.
    const detectors = out.findings.map((f) => f.facts.detector).sort();
    expect(detectors).toEqual(["aws_access_key_id", "aws_secret_key", "google_api_key", "url_userinfo"]);
    // One ConfigMap finding, not two: the entry that IS the mounted CA is declined, and counted.
    expect(out.findings.filter((f) => f.facts.configmap_places === 1)).toHaveLength(1);
    expect(out.findings.every((f) => f.facts.suppressed_cluster_ca === 1)).toBe(true);
    expect(out.findings[0]?.coverage_note).toBe(
      "1 ConfigMap value not reported: it is the cluster CA mounted into this pod, byte for byte",
    );
    const serialised = JSON.stringify([...k8s, ...out.findings]);
    for (const raw of Object.values(PLANTED)) expect(serialised).not.toContain(raw);
  });

  // The attacker with `create configmaps` in a namespace of their own, and the attacker with `update` on the
  // real object. Both produced zero findings while the suppression was keyed on the object name: the
  // suppression review's B3/B4/B5 cases. Run end to end — collector, normaliser, rule — because that is where they were run.
  it("reports a credential planted in a bundle named like the cluster's own, in the value and in binaryData", async () => {
    const cert = PUBLISHED_CERT;
    const transport = referenceCluster().set("/api/v1/configmaps", [
      // B4: attacker-created object, attacker-chosen namespace, credential under the published key name.
      {
        apiVersion: "v1",
        kind: "ConfigMap",
        metadata: { name: "kube-root-ca.crt", namespace: "payments", uid: "u-attack-1" },
        data: { "ca.crt": "Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM" },
      },
      // B5: the same trick in binaryData, which the real object does not have at all.
      {
        apiVersion: "v1",
        kind: "ConfigMap",
        metadata: { name: "kube-root-ca.crt", namespace: "wardensec", uid: "u-attack-2" },
        binaryData: { "ca.crt": Buffer.from("Wm4vK7pQ2xR9tY3uW8eA1sD5fG6hJ0kN").toString("base64") },
      },
      // B3: the real certificate with a live token appended, inside the published key itself.
      {
        apiVersion: "v1",
        kind: "ConfigMap",
        metadata: { name: "kube-root-ca.crt", namespace: "kube-system", uid: "u-attack-3" },
        data: { "ca.crt": `${cert}xoxb-1234567890-abcdefghij` },
      },
    ]);
    const handles = new HandleTable({ rng: seededRng(11) });
    const records: EvidenceRecord[] = [];
    for (const item of await collect(transport)) {
      const r = normaliseK8sItem(item, ctx({ cluster: SCOPE.cluster, handles }));
      if (r.ok) records.push(r.record);
    }
    const out = runEngine([V001], buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: records }))), "detect");
    expect(out.errors).toEqual([]);
    const cmFindings = out.findings.filter((f) => f.facts.configmap_places === 1);
    expect(cmFindings.map((f) => f.facts.detector).sort()).toEqual(["high_entropy", "high_entropy", "slack_token"]);
    // Nothing was declined here: not one of the three entries is the mounted CA.
    expect(cmFindings.every((f) => f.facts.suppressed_cluster_ca === undefined)).toBe(true);
  });

  // The replacement for the parser, end to end. Every forgery the three adversarial passes produced, plus a
  // real certificate that is not this cluster CA, in one ConfigMap: every forgery is reported; the mounted CA and the
  // real certificate, which parses as one, are declined and counted, and nothing is announced as public by design.
  it("reports every shape of forged armour, and declines the mounted CA and a real certificate", async () => {
    const secret = "Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM";
    const transport = referenceCluster().set("/api/v1/configmaps", [
      {
        apiVersion: "v1",
        kind: "ConfigMap",
        metadata: { name: "kube-root-ca.crt", namespace: "payments", uid: "u-forge-1" },
        data: {
          "a-mounted-ca": PUBLISHED_CERT,
          "b-armour": forgedArmour(secret),
          "c-der-shape": derShapedArmour(secret),
          "d-ca-plus-forged": `${PUBLISHED_CERT}${derShapedArmour(secret)}`,
          "e-nested": forgedArmour(forgedArmour(secret)),
          "f-foreign-ca": OTHER_PUBLISHED_CERT,
        },
      },
    ]);
    const handles = new HandleTable({ rng: seededRng(11) });
    const records: EvidenceRecord[] = [];
    for (const item of await collect(transport)) {
      const r = normaliseK8sItem(item, ctx({ cluster: SCOPE.cluster, handles }));
      if (r.ok) records.push(r.record);
    }
    const out = runEngine([V001], buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: records }))), "detect");
    expect(out.errors).toEqual([]);
    const cm = out.findings.filter((f) => f.facts.configmap_places === 1);
    // The armoured secret appears three times under one keyed hash, so the forgeries give two findings: the secret
    // and the CA-plus-forged-block value. The foreign certificate is a certificate.
    expect(cm.length).toBeGreaterThanOrEqual(2);
    expect(cm.every((f) => f.facts.suppressed_cluster_ca === 1 && f.facts.suppressed_public_keys === 1)).toBe(true);
    expect(out.findings.some((f) => f.coverage_note?.includes("public by design") === true)).toBe(false);
  });

  // No mount, nothing suppressed. An offline replay or a pod without the projected volume reports the CA rows
  // too: the estate noise is the cost of a missing mount, not a reason to guess.
  it("suppresses nothing when the transport has no mounted CA", async () => {
    const transport = referenceCluster();
    transport.clusterCa = undefined;
    const handles = new HandleTable({ rng: seededRng(11) });
    const records: EvidenceRecord[] = [];
    for (const item of await collect(transport)) {
      const r = normaliseK8sItem(item, ctx({ cluster: SCOPE.cluster, handles }));
      if (r.ok) records.push(r.record);
    }
    const out = runEngine([V001], buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: records }))), "detect");
    expect(out.errors).toEqual([]);
    expect(out.findings.every((f) => f.facts.suppressed_cluster_ca === undefined)).toBe(true);
    // The CA's entry is still declined, as a certificate, never as this cluster's mounted CA.
    expect(out.findings.filter((f) => f.facts.configmap_places === 1).map((f) => f.facts.detector)).not.toContain(
      "high_entropy",
    );
    expect(out.findings.some((f) => Number(f.facts.suppressed_public_keys ?? 0) >= 1)).toBe(true);
  });

  // The two attacks that produced zero findings end to end after the previous round: a credential in forged
  // certificate armour, which was counted and announced to the operator as "public by design" in any object,
  // under any key, in any namespace; and a credential with eleven characters of noise beside it, which the
  // benign half of the registry claimed before any credential detector was offered the value. Run through the
  // collector, the normaliser and the rule, because that is where they were measured.
  it("reports a credential in forged certificate armour, and one masked by an address, an email or a phone number", async () => {
    const secret = "Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM";
    const armoured = `-----BEGIN CERTIFICATE-----\n${secret}\n-----END CERTIFICATE-----\n`;
    const transport = referenceCluster()
      .set("/api/v1/configmaps", [
        {
          apiVersion: "v1",
          kind: "ConfigMap",
          metadata: { name: "app-config", namespace: "payments", uid: "u-armour-1" },
          data: { "anything.txt": armoured },
        },
      ])
      .set("/api/v1/pods", [
        {
          apiVersion: "v1",
          kind: "Pod",
          metadata: { name: "masked-1", namespace: "payments", uid: "u-masked-1" },
          spec: {
            containers: [
              {
                name: "app",
                image: "registry.example/app:1",
                env: [
                  { name: "SESSION_SECRET", value: `${secret} 10.0.0.1` },
                  { name: "SIGNING_KEY", value: `nobody@example.com ${secret}` },
                  { name: "API_TOKEN", value: `${secret} +14155550123` },
                ],
              },
            ],
          },
          status: { phase: "Running" },
        },
      ]);
    const handles = new HandleTable({ rng: seededRng(11) });
    const records: EvidenceRecord[] = [];
    for (const item of await collect(transport)) {
      const r = normaliseK8sItem(item, ctx({ cluster: SCOPE.cluster, handles }));
      if (r.ok) records.push(r.record);
    }
    const out = runEngine([V001], buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: records }))), "detect");
    expect(out.errors).toEqual([]);
    // One credential, one keyed hash: the armoured ConfigMap entry and all three masked env values join.
    const finding = out.findings.find((f) => f.facts.detector === "high_entropy");
    expect(finding?.facts).toMatchObject({ configmap_places: 1, env_places: 3 });
    // And the armour is not counted as the cluster CA, nor announced to the operator as anything.
    expect(finding?.facts.suppressed_cluster_ca).toBeUndefined();
    expect(finding?.coverage_note).toBeUndefined();
  });

  // A cluster as an install finds it: the CA in its published bundle, the apiserver's client certificate beside it, and
  // Warden's own signed release, immutable in its namespace, beside the planted key. Each kind of declined value adds
  // its sentence to the note every finding carries; all three together are past the note's bound in the contract.
  it("files the planted key when the CA, a certificate and Warden's own digests are all declined", async () => {
    const transport = referenceCluster().set("/api/v1/configmaps", [
      {
        apiVersion: "v1",
        kind: "ConfigMap",
        metadata: { name: "kube-root-ca.crt", namespace: "payments", uid: "u-day-1" },
        data: { "ca.crt": PUBLISHED_CERT },
      },
      {
        apiVersion: "v1",
        kind: "ConfigMap",
        metadata: { name: "extension-apiserver-authentication", namespace: "kube-system", uid: "u-day-2" },
        data: { "requestheader-client-ca-file": OTHER_PUBLISHED_CERT },
      },
      {
        apiVersion: "v1",
        kind: "ConfigMap",
        metadata: { name: "wardensec-release", namespace: "wardensec", uid: "u-day-3" },
        immutable: true,
        data: { "bundle.sig": "Wm4vK7pQ2xR9tY3uW8eA1sD5fG6hJ0kN", "manifest.sig": "Hq3vB8pL1xR6tY2uW9eA4sD7fG5hJ0kZ" },
      },
    ]);
    const handles = new HandleTable({ rng: seededRng(11) });
    const records: EvidenceRecord[] = [];
    for (const item of await collect(transport)) {
      const r = normaliseK8sItem(item, ctx({ cluster: SCOPE.cluster, handles }));
      if (r.ok) records.push(r.record);
    }
    const out = runEngine([V001], buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: records }))), "detect");
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    const akia = out.findings.find((f) => f.facts.detector === "aws_access_key_id");
    expect(akia?.facts).toMatchObject({
      suppressed_cluster_ca: 1,
      suppressed_public_keys: 1,
      suppressed_own_digests: 2,
    });
    // The note is held to the contract's bound, and still tells each kind of declined value and how many.
    expect(FindingSchema.safeParse(akia).success).toBe(true);
    expect(akia?.coverage_note).toBe(
      "4 ConfigMap values not reported: 1 is the cluster CA mounted into this pod, 1 is a certificate or public key, 2 are Warden digests or signatures",
    );
  });

  it("normaliseK8sItem refuses an item without a cluster scope and one that is not a K8sItem", async () => {
    const [item] = await collect();
    expect(normaliseK8sItem(item, ctx({}))).toMatchObject({ ok: false, reason: "Schema" });
    expect(normaliseK8sItem({ kind: "iam.user" }, ctx({ cluster: SCOPE.cluster }))).toMatchObject({
      ok: false,
      reason: "Schema",
    });
  });
});

// A host key list as `ssh-keyscan` prints it is public material: declined end to end. The same list with a credential
// in its comment is still a credential.
it("declines an ssh-keyscan host list and still reports a credential in its comment", async () => {
  const x = generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }).x ?? "";
  const encoded = Buffer.concat([
    Buffer.from([0, 0, 0, 11]),
    Buffer.from("ssh-ed25519"),
    Buffer.from([0, 0, 0, 32]),
    Buffer.from(x, "base64url"),
  ]).toString("base64");
  const scanned = `# git.example.test:22 SSH-2.0-OpenSSH_9.6\ngit.example.test ssh-ed25519 ${encoded}\n`;
  const configMapFindings = async (value: string) => {
    const transport = referenceCluster().set("/api/v1/configmaps", [
      {
        apiVersion: "v1",
        kind: "ConfigMap",
        metadata: { name: "ssh-known-hosts", namespace: "ci", uid: "u-ssh-1" },
        data: { known_hosts: value },
      },
    ]);
    const handles = new HandleTable({ rng: seededRng(11) });
    const records: EvidenceRecord[] = [];
    for (const item of await collect(transport)) {
      const r = normaliseK8sItem(item, ctx({ cluster: SCOPE.cluster, handles }));
      if (r.ok) records.push(r.record);
    }
    const out = runEngine([V001], buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: records }))), "detect");
    expect(out.errors).toEqual([]);
    return out.findings.filter((f) => f.facts.configmap_places === 1);
  };
  expect(await configMapFindings(scanned)).toEqual([]);
  expect(await configMapFindings(`# token Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM\n${scanned}`)).toHaveLength(1);
});
