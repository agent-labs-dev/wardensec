import { expect, it } from "vitest";
import {
  canonicalEffectiveResource,
  componentKey,
  type FindingParent,
  type PostQuantumFinding,
  parentKey,
} from "./index.js";

const arn = "arn:aws:elasticloadbalancing:us-east-1:000000000123:listener/app/load-balancer/example/https";
const resource = canonicalEffectiveResource({ kind: "arn", arn });
if (!resource) throw new Error("Invalid fixture ARN");
const listener: FindingParent = {
  account: "000000000123",
  region: "us-east-1",
  resource,
  leg: "frontend",
  use: "signature",
  purpose: "certificate-subject-key",
};

it("assigns two SNI certificates and two mTLS anchors distinct keys under one listener", () => {
  const children = [
    { kind: "sni-certificate", id: "site1:certA" },
    { kind: "sni-certificate", id: "site2:certB" },
    { kind: "mtls-anchor", id: "ca1" },
    { kind: "mtls-anchor", id: "ca2" },
  ] as const;
  const keys = children.map((child) => componentKey(listener, child));
  expect(new Set(keys).size).toBe(4);
  for (const key of keys) expect(JSON.parse(key)[0]).toBe(parentKey(listener));
});

it("separates cryptographic purposes for the same certificate attachment and separates connection legs", () => {
  const certificate = { kind: "sni-certificate", id: "site1:certA" } as const;
  const purposes = [
    "certificate-subject-key",
    "issuer-signature",
    "chain-or-root",
    "handshake-authentication",
  ] as const;
  expect(new Set(purposes.map((purpose) => componentKey({ ...listener, purpose }, certificate))).size).toBe(4);
  expect(parentKey({ ...listener, leg: "backend" })).not.toBe(parentKey(listener));
  expect(parentKey({ ...listener, use: "key-establishment" })).not.toBe(parentKey(listener));
});

it("converges ingress and direct listener identities after an effective-resource join", () => {
  const direct: PostQuantumFinding = { parent: listener, evidence: { use: "signature" } };
  const alias = "listener.example.test:443";
  const resolved = canonicalEffectiveResource({ kind: "resolved-alias", alias, bindings: [{ alias, arn }] });
  if (!resolved) throw new Error("Unresolved fixture alias");
  const declared: PostQuantumFinding = {
    ...direct,
    parent: { ...listener, resource: resolved },
    declarations: [{ resource: "cluster/namespace/ingress", relationship: "declares" }],
  };
  expect(parentKey(direct.parent)).toBe(parentKey(declared.parent));
  expect(canonicalEffectiveResource({ kind: "resolved-alias", alias, bindings: [] })).toBeUndefined();
  expect(
    canonicalEffectiveResource({
      kind: "resolved-alias",
      alias,
      bindings: [
        { alias, arn },
        { alias, arn: `${arn}-other` },
      ],
    }),
  ).toBeUndefined();
});
