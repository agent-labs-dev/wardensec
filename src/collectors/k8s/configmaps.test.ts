import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  derShapedArmour,
  forgedArmour,
  OTHER_PUBLISHED_CERT,
  PUBLISHED_CERT,
} from "../../fieldpolicy/__fixtures__/certificate.js";
import { sha256Hex } from "../../model/index.js";
import { policy, SCOPE } from "./__fixtures__/cluster.js";
import type { ItemDraft, PageCtx, RunCtx } from "./collect.js";
import {
  awsAuthDraft,
  configMapsSpec,
  isClusterCaValue,
  isPublicPem,
  isSshKnownHosts,
  reservedName,
} from "./configmaps.js";
import { DEFAULT_SELF } from "./types.js";

// `cluster_ca_data` is what V-001 reads to decline an entry, per entry: the entries whose value IS the CA the
// kubelet mounted into this pod. Identity, not analysis. Nothing here parses a certificate, reads an object
// name or reads a key name — all three were attacker-chosen, and the parser that replaced the names was beaten
// three times by forged armour.

const PAGE: PageCtx = { page: 1, sha256: sha256Hex("page"), observed_at: "2026-09-09T06:00:00Z" };

// What the kubelet mounted. Every namespace's kube-root-ca.crt holds these same bytes.
const MOUNTED_CA = PUBLISHED_CERT;
// A real, published certificate that is not this cluster's CA: the apiserver client CA bundle is this shape.
const OTHER_CA = OTHER_PUBLISHED_CERT;
const CREDENTIAL = "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9";

function reduce(
  name: string,
  namespace: string,
  data: Record<string, string>,
  binaryData?: Record<string, string>,
  // `null` is "no mount", which a default parameter cannot express: `undefined` would take the default.
  ca: string | null = MOUNTED_CA,
): ItemDraft {
  const cluster_ca = ca ?? undefined;
  const ctx = { policy: policy(), scope: SCOPE, self: DEFAULT_SELF, page_limit: 500, cluster_ca } as RunCtx;
  const cm = configMapsSpec.schema.parse({
    apiVersion: "v1",
    kind: "ConfigMap",
    metadata: { name, namespace },
    data,
    ...(binaryData === undefined ? {} : { binaryData }),
  });
  const out = configMapsSpec.reduce(cm, PAGE, ctx);
  const drafts = Array.isArray(out) ? out : out === undefined ? [] : [out];
  return drafts[0] as ItemDraft;
}

describe("configMapsSpec", () => {
  it("declines the entry whose value IS the mounted CA, in any namespace and under any key", () => {
    expect(reduce("kube-root-ca.crt", "payments", { "ca.crt": MOUNTED_CA }).material.cluster_ca_data).toEqual([0]);
    // Kubernetes puts the same bytes in every namespace, so the value decides and the object name buys nothing
    // either way: the CA under a key of someone else's choosing is still the CA.
    expect(reduce("app-config", "payments", { "tls-bundle": MOUNTED_CA }).material.cluster_ca_data).toEqual([0]);
    expect(reduce("app-config", "payments", { LOG_LEVEL: "debug" }).material.cluster_ca_data).toEqual([]);
  });

  it("reports a real certificate that is not the mounted CA", () => {
    // The apiserver's client CA bundle. It is genuinely published and genuinely not this cluster's CA, so it
    // is reported: two honest findings beat a suppression an attacker can forge.
    const draft = reduce("extension-apiserver-authentication", "kube-system", { "client-ca-file": OTHER_CA });
    expect(draft.material.cluster_ca_data).toEqual([]);
    expect(draft.fingerprints["material.data[0]"]?.detector).toBe("high_entropy");
  });

  it("declines nothing at all when no CA is mounted", () => {
    // An offline run, a fixture, a pod without the projected volume. Failing towards reporting is the only
    // safe direction; the estate noise is the cost of a missing mount, not a reason to guess.
    const draft = reduce("kube-root-ca.crt", "payments", { "ca.crt": MOUNTED_CA }, undefined, null);
    expect(draft.material.cluster_ca_data).toEqual([]);
    expect(draft.fingerprints["material.data[0]"]?.detector).toBe("high_entropy");
  });

  it("refuses an attacker-created bundle: the object name and the key name buy nothing", () => {
    // `create configmaps` in a namespace of one's own was a self-serve suppression: this object is named
    // exactly like the one the apiserver publishes and its `ca.crt` is a credential.
    const planted = reduce("kube-root-ca.crt", "attacker-ns", { "ca.crt": CREDENTIAL });
    expect(planted.material.cluster_ca_data).toEqual([]);
    expect(planted.fingerprints["material.data[0]"]?.detector).toBe("high_entropy");
    // binaryData was the same trick for free: the real object carries none, so a marked binary entry could only
    // ever be one an attacker put there. It is compared decoded, exactly as the field policy scans it.
    const binary = reduce(
      "kube-root-ca.crt",
      "attacker-ns",
      {},
      { "ca.crt": Buffer.from(CREDENTIAL).toString("base64") },
    );
    expect(binary.material.cluster_ca_binary_data).toEqual([]);
    expect(binary.fingerprints["material.binary_data[0]"]?.detector).toBe("high_entropy");
    expect(
      reduce("x", "attacker-ns", {}, { "ca.crt": Buffer.from(MOUNTED_CA).toString("base64") }).material
        .cluster_ca_binary_data,
    ).toEqual([0]);
    // The real cluster CA, in the attacker's own namespace, still is the cluster CA.
    expect(reduce("kube-root-ca.crt", "attacker-ns", { "ca.crt": MOUNTED_CA }).material.cluster_ca_data).toEqual([0]);
  });

  it("declines nothing for any shape of forged armour", () => {
    // Every forgery the three adversarial passes produced, and one real certificate that is not the mount.
    const secret = "Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM";
    const shapes: [string, string][] = [
      [forgedArmour(secret), "a bare secret in armour"],
      [derShapedArmour(secret), "the three-tag DER shape"],
      [`${MOUNTED_CA}${derShapedArmour(secret)}`, "the mounted CA beside a forged block"],
      [forgedArmour(forgedArmour(secret)), "armour nested in armour"],
      [OTHER_CA, "a real certificate that is not the mount"],
    ];
    for (const [value, name] of shapes) {
      const draft = reduce("kube-root-ca.crt", "payments", { "ca.crt": value });
      expect(draft.material.cluster_ca_data, name).toEqual([]);
      expect(draft.fingerprints["material.data[0]"], name).toBeDefined();
    }
  });

  it("declines per entry: a second key of the same object inherits nothing", () => {
    // A principal with `update` on kube-root-ca.crt parks a credential beside the CA. Keys are sorted, so
    // `ca.crt` is entry 0 and the planted one is entry 1 — and only entry 0 is the mounted CA.
    const draft = reduce("kube-root-ca.crt", "payments", { "ca.crt": MOUNTED_CA, "z-planted": CREDENTIAL });
    expect(draft.material.cluster_ca_data).toEqual([0]);
    expect(draft.fingerprints["material.data[1]"]?.detector).toBe("high_entropy");
  });

  it("reports a credential appended to the CA inside the published key itself", () => {
    // One line lower than the planted second key: the same object, the same key, the credential after the CA.
    // The value is not the CA, so it is not declined.
    const draft = reduce("kube-root-ca.crt", "payments", { "ca.crt": `${MOUNTED_CA}xoxb-1234567890-abcdefghij` });
    expect(draft.material.cluster_ca_data).toEqual([]);
    expect(draft.fingerprints["material.data[0]"]?.detector).toBe("slack_token");
  });

  it("keeps the value out of the reduction: keys are untrusted, the bundle survives as a fingerprint at most", () => {
    const draft = reduce("extension-apiserver-authentication", "kube-system", { "client-ca-file": OTHER_CA });
    expect(draft.untrusted["material.keys[0]"]).toBe("client-ca-file");
    expect(JSON.stringify(draft)).not.toContain(OTHER_CA.slice(30, 80));
  });
});

describe("isClusterCaValue", () => {
  it("accepts only the mounted CA, and a bundle of nothing but its blocks", () => {
    expect(isClusterCaValue(MOUNTED_CA, MOUNTED_CA)).toBe(true);
    // A ConfigMap round-trip may change line endings and trailing whitespace; it cannot change the certificate.
    expect(isClusterCaValue(MOUNTED_CA.replace(/\n/g, "\r\n"), MOUNTED_CA)).toBe(true);
    expect(isClusterCaValue(`  ${MOUNTED_CA.trim()}\n\n`, MOUNTED_CA)).toBe(true);
    // A bundle every block of which is the mounted CA.
    expect(isClusterCaValue(`${MOUNTED_CA}${MOUNTED_CA}`, MOUNTED_CA)).toBe(true);
    // And nothing else, ever.
    expect(isClusterCaValue(`${MOUNTED_CA}${OTHER_CA}`, MOUNTED_CA)).toBe(false);
    expect(isClusterCaValue(`${MOUNTED_CA}\nAKIAIOSFODNN7EXAMPLE\n`, MOUNTED_CA)).toBe(false);
    expect(isClusterCaValue(OTHER_CA, MOUNTED_CA)).toBe(false);
    expect(isClusterCaValue(derShapedArmour("Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM"), MOUNTED_CA)).toBe(false);
    expect(isClusterCaValue("", MOUNTED_CA)).toBe(false);
    expect(isClusterCaValue(MOUNTED_CA, undefined)).toBe(false);
    expect(isClusterCaValue(MOUNTED_CA, "")).toBe(false);
  });
});

describe("an aws-auth name kept for Kubernetes and EKS", () => {
  it("is any eks: or system: name but a node's own template", () => {
    expect(reservedName("eks:addon-manager")).toBe(true);
    expect(reservedName("eks:node-manager")).toBe(true);
    expect(reservedName("system:kube-controller-manager")).toBe(true);
    expect(reservedName("system:node:ip-10-0-1-5.ec2.internal")).toBe(true);
    expect(reservedName("system:node:{{EC2PrivateDNSName}}")).toBe(false);
    expect(reservedName("system:node:{{SessionName}}")).toBe(false);
    expect(reservedName("ops-admin")).toBe(false);
    expect(reservedName("eksadmin")).toBe(false);
  });
});

it("decline only complete SSH public host keys", () => {
  const key = generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }).x;
  if (key === undefined) throw new Error("missing test public key");
  const encoded = Buffer.concat([
    Buffer.from([0, 0, 0, 11]),
    Buffer.from("ssh-ed25519"),
    Buffer.from([0, 0, 0, 32]),
    Buffer.from(key, "base64url"),
  ]).toString("base64");
  const knownHosts = `example.test ssh-ed25519 ${encoded}\n[example.test]:2222 ssh-ed25519 ${encoded}\n`;
  expect(isSshKnownHosts(knownHosts)).toBe(true);
  expect(isSshKnownHosts(`${knownHosts}garbage\n`)).toBe(false);
  expect(isSshKnownHosts(`example.test ssh-rsa ${encoded}`)).toBe(false);
  expect(isSshKnownHosts(`example.test ssh-ed25519 ${encoded} extra`)).toBe(true);
  expect(isSshKnownHosts(`example.test ssh-ed25519 ${encoded} Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM`)).toBe(false);
});

it("declines what ssh-keyscan and a .pub file print, and keeps a credential riding in a comment", () => {
  const key = generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }).x;
  if (key === undefined) throw new Error("missing test public key");
  const encoded = Buffer.concat([
    Buffer.from([0, 0, 0, 11]),
    Buffer.from("ssh-ed25519"),
    Buffer.from([0, 0, 0, 32]),
    Buffer.from(key, "base64url"),
  ]).toString("base64");
  const scanned = `# git.example.test:22 SSH-2.0-OpenSSH_9.6\ngit.example.test ssh-ed25519 ${encoded}\n`;
  expect(isSshKnownHosts(scanned)).toBe(true);
  expect(isSshKnownHosts(`ssh-ed25519 ${encoded} deploy@build-host\n`)).toBe(true);
  expect(isSshKnownHosts(`# token Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM\n${scanned}`)).toBe(false);
  expect(isSshKnownHosts(`# AKIAIOSFODNN7EXAMPLE\n${scanned}`)).toBe(false);
  expect(isSshKnownHosts("# only a comment\n")).toBe(false);
});

describe("a ConfigMap value that is public by design", () => {
  // A real published certificate the field-policy fixtures already hold.
  const CERT = OTHER_PUBLISHED_CERT.trim();
  const PUBLIC = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey.export({
    type: "spki",
    format: "pem",
  }) as string;
  const PRIVATE = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey.export({
    type: "pkcs8",
    format: "pem",
  }) as string;

  it("is a certificate, a bundle of them or a public key, each of which parses", () => {
    expect(isPublicPem(CERT)).toBe(true);
    expect(isPublicPem(`${CERT}\n${CERT}\n`)).toBe(true);
    expect(isPublicPem(PUBLIC)).toBe(true);
  });

  it("is never a private key, a secret dressed as a certificate, or a certificate with anything beside it", () => {
    expect(isPublicPem(PRIVATE)).toBe(false);
    const fake = "-----BEGIN CERTIFICATE-----\nWnE4dksycEw5eFI0dFk3dVcxZUEzc0Q2Zkcwa0o1a00=\n-----END CERTIFICATE-----";
    expect(isPublicPem(fake)).toBe(false);
    expect(isPublicPem(`${CERT}\nZq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM`)).toBe(false);
    expect(isPublicPem(`${CERT}\n${PRIVATE}`)).toBe(false);
    // A public key's or a certificate's armour with a private key riding behind the object's own bytes.
    const der = (pem: string) => Buffer.from(pem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, ""), "base64");
    const armour = (label: string, bytes: Buffer) =>
      `-----BEGIN ${label}-----\n${bytes.toString("base64").replace(/(.{64})/g, "$1\n")}\n-----END ${label}-----\n`;
    expect(isPublicPem(armour("PUBLIC KEY", Buffer.concat([der(PUBLIC), der(PRIVATE)])))).toBe(false);
    expect(isPublicPem(armour("CERTIFICATE", Buffer.concat([der(CERT), der(PRIVATE)])))).toBe(false);
    expect(isPublicPem(armour("PUBLIC KEY", der(PUBLIC)))).toBe(true);
    expect(isPublicPem("Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM")).toBe(false);
  });
});

describe("the aws-auth record's node templates", () => {
  it("names, among the sorted entries, those whose username is a node's own template", () => {
    const ctx = { policy: policy(), scope: SCOPE, self: DEFAULT_SELF, page_limit: 500 } as RunCtx;
    const cm = configMapsSpec.schema.parse({
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: { name: "aws-auth", namespace: "kube-system", uid: "u-aws-auth" },
      data: {
        mapRoles: [
          "- rolearn: arn:aws:iam::123456789012:role/web-nodes",
          "  username: system:node:{{EC2PrivateDNSName}}",
          "  groups: [system:bootstrappers, system:nodes]",
          "- rolearn: arn:aws:iam::123456789012:role/fargate-pods",
          "  username: system:node:{{SessionName}}",
          "  groups: [system:bootstrappers, system:nodes]",
          "- rolearn: arn:aws:iam::123456789012:role/hand-mapped",
          "  username: system:node:ip-10-0-1-5.ec2.internal",
          "- rolearn: arn:aws:iam::123456789012:role/ops",
          "  username: ops",
        ].join("\n"),
      },
    });
    const draft = awsAuthDraft(cm, ctx);
    const roles = draft.material.map_roles as { arn_h: string }[];
    const at = (role: string) =>
      roles.findIndex((r) => r.arn_h === policy().keyring.hash(`arn:aws:iam::123456789012:role/${role}`));
    const template = (draft.volatile.node_template as { map_roles: number[] }).map_roles;
    expect([...template].sort()).toEqual([at("web-nodes"), at("fargate-pods")].sort());
    expect(template).not.toContain(at("hand-mapped"));
    expect((draft.volatile.reserved as { map_roles: number[] }).map_roles).toEqual([at("hand-mapped")]);
  });
});
