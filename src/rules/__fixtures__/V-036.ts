import type { z } from "zod";
import type { ChangeRecord, EvidenceKind, EvidenceRecord, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { TITLES } from "../crypto/V-036.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import { ACCOUNT, ahashOf, baseInput, healthyReceipts, NOW, nextHandle, REGION, RUN_ID, receipt } from "./estate.js";

// V-036 scenario builders and the fixtures/rules/V-036/* files they generate (tools/gen-rule-fixtures.ts). A key, an
// enclave host and its instance profile are shaped as the normaliser leaves them (normalise/kinds.ts,
// normalisePolicyDocument): literal actions and condition keys, keyed hashes for principals and condition values, names
// only as untrusted handles. Nothing here names a real estate.
export const RULE_ID = "V-036";

type Tree = { [key: string]: JsonValue };
const h = (label: string): KeyedHash => sha256Hex(label).slice(0, 32);
export const roleArn = (name: string): string => `arn:aws:iam::${ACCOUNT}:role/${name}`;
const profileArn = (name: string): string => `arn:aws:iam::${ACCOUNT}:instance-profile/${name}`;
let strCounter = 3600;
const nextStr = (): `STR#${number}` => {
  strCounter += 1;
  return `STR#${strCounter}`;
};

export interface Cond {
  op: string;
  key: string;
  values: JsonValue[];
}
export const PIN: Cond = {
  op: "StringEqualsIgnoreCase",
  key: "kms:RecipientAttestation:ImageSha384",
  values: [h("image-measurement")],
};
export const ANY_IMAGE: Cond = {
  op: "StringLike",
  key: "kms:RecipientAttestation:ImageSha384",
  values: [`wild:${h("*")}`],
};
export const PRESENT_ONLY: Cond = { op: "Null", key: "kms:RecipientAttestation:ImageSha384", values: ["false"] };
export const REQUIRE_ATTESTATION_DENY: Cond = {
  op: "Null",
  key: "kms:RecipientAttestation:ImageSha384",
  values: ["true"],
};

export function statement(
  effect: "Allow" | "Deny",
  actions: string[],
  principals: string[] | "any",
  condition: Cond[] = [],
): Tree {
  const st: Tree = {
    Effect: effect,
    Action: [...actions].sort(),
    Resource: ["*"],
    Principal:
      principals === "any"
        ? { Any: true }
        : { AWS: principals.map((p) => ({ h: h(p), account: ACCOUNT, kind: "role" })) },
  };
  if (condition.length > 0) st.Condition = condition.map((c) => ({ op: c.op, key: c.key, values: c.values }));
  return st;
}

function record(
  kind: EvidenceKind,
  api: string,
  type: string,
  stableId: string,
  region: string,
  material: Tree,
  volatile: Tree = {},
): EvidenceRecord {
  return {
    eid: eidFor(kind, ACCOUNT, region, stableId),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${stableId}`),
    kind,
    source: {
      api,
      account: ACCOUNT,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${kind}|${stableId}`),
      request: { Limit: 100 },
    },
    resource: { type, stable_id_h: h(stableId), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile,
    untrusted: { "material.Name": nextStr() },
    fingerprints: {},
    asset_class: kind === "kms.key" ? "none" : "none",
    collector_run_id: RUN_ID,
  };
}

export function keyRecord(id: string, statements: Tree[], o: { state?: string } = {}): EvidenceRecord {
  return record("kms.key", "kms:DescribeKey", "AWS::KMS::Key", id, REGION, {
    Arn_h: h(`arn:aws:kms:${REGION}:${ACCOUNT}:key/${id}`),
    KeyUsage: "ENCRYPT_DECRYPT",
    KeyState: o.state ?? "Enabled",
    Enabled: (o.state ?? "Enabled") === "Enabled",
    KeyManager: "CUSTOMER",
    Policy: { Version: "2012-10-17", Statement: statements },
  });
}

export interface HostOpts {
  profile?: string;
  enclave?: boolean;
  image?: string;
  state?: string;
}

export function hostRecord(id: string, o: HostOpts = {}): EvidenceRecord {
  return record(
    "ec2.instance",
    "ec2:DescribeInstances",
    "AWS::EC2::Instance",
    id,
    REGION,
    {
      InstanceType: "m6i.xlarge",
      State: { Name: o.state ?? "running" },
      ImageId_h: h(`ami:${o.image ?? "a"}`),
      IamInstanceProfile: { Arn_h: h(profileArn(o.profile ?? "signer")) },
      EnclaveOptions: { Enabled: o.enclave ?? true },
      MetadataOptions: { HttpTokens: "required", HttpPutResponseHopLimit: 2 },
    },
    {},
  );
}

export function profileRecord(name: string, roles: string[]): EvidenceRecord {
  return record("iam.instance_profile", "iam:ListInstanceProfiles", "AWS::IAM::InstanceProfile", name, "global", {
    Arn_h: h(profileArn(name)),
    Roles: roles.map((r) => ({ Arn_h: h(roleArn(r)), RoleId_h: h(`rid:${r}`) })),
  });
}

export function changed(rec: EvidenceRecord, path: string): ChangeRecord {
  return {
    eid: rec.eid,
    kind: "CHANGED",
    changed_paths: [{ path, from_hash: sha256Hex("before"), to_hash: sha256Hex("after") }],
  };
}

export const ADMIN = roleArn("key-admin");
export const SIGNER = roleArn("signer");
const DECRYPT = ["kms:Decrypt", "kms:GenerateDataKey"];

export function v036Input(evidence: EvidenceRecord[], over: Partial<RuleCtxInput> = {}): RuleCtxInput {
  return baseInput({ evidence, receipts: healthyReceipts(), ...over });
}

// The host's role opens a key with no attestation, beside a statement that does pin an image.
export function holeEstate(): EvidenceRecord[] {
  return [
    hostRecord("i-enclave01"),
    profileRecord("signer", ["signer"]),
    keyRecord("key-gated-with-hole", [
      statement("Allow", DECRYPT, [SIGNER], [PIN]),
      statement("Allow", DECRYPT, [SIGNER]),
    ]),
    keyRecord("key-never-gated", [statement("Allow", DECRYPT, [SIGNER])]),
  ];
}

export function driftEstate(): { evidence: EvidenceRecord[]; changes: ChangeRecord[] } {
  const host = hostRecord("i-enclave02", { image: "b" });
  return {
    evidence: [
      host,
      profileRecord("signer", ["signer"]),
      keyRecord("key-any-image", [statement("Allow", DECRYPT, [SIGNER], [ANY_IMAGE])]),
      keyRecord("key-presence-only", [statement("Allow", ["kms:Decrypt"], [SIGNER], [PRESENT_ONLY])]),
    ],
    changes: [changed(host, "material.ImageId_h")],
  };
}

export function quietEstate(): { evidence: EvidenceRecord[]; changes: ChangeRecord[] } {
  const idle = hostRecord("i-enclave03");
  const plain = hostRecord("i-plain01", { enclave: false, profile: "web" });
  const gone = hostRecord("i-gone01", { state: "terminated" });
  return {
    evidence: [
      idle,
      plain,
      gone,
      profileRecord("signer", ["signer"]),
      profileRecord("web", ["web"]),
      // Pinned image: the gate is whole.
      keyRecord("key-pinned", [statement("Allow", DECRYPT, [SIGNER], [PIN]), statement("Allow", ["kms:*"], [ADMIN])]),
      // An ungated Allow for the signer, but a Deny without attestation closes it.
      keyRecord("key-deny-gated", [
        statement("Allow", DECRYPT, [SIGNER]),
        statement("Deny", DECRYPT, "any", [REQUIRE_ATTESTATION_DENY]),
      ]),
      // Ungated, but for a role that runs on no enclave host, and for non-decrypting actions.
      keyRecord("key-other-role", [statement("Allow", DECRYPT, [roleArn("web")])]),
      keyRecord("key-sign-only", [statement("Allow", ["kms:Sign", "kms:GetPublicKey"], [SIGNER])]),
      // A key pending deletion opens to nobody.
      keyRecord("key-dying", [statement("Allow", DECRYPT, [SIGNER])], { state: "PendingDeletion" }),
    ],
    // Metadata options moved on the plain host and a tag-like path moved on the enclave host: neither is drift.
    changes: [changed(plain, "material.ImageId_h"), changed(idle, "material.InstanceType")],
  };
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V036_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-036/pos/host-role-opens-key-without-attestation.json",
    fixture: {
      name: "an enclave host's role reaches two keys without attestation, one of them gated for other statements",
      rule_id: RULE_ID,
      kind: "positive",
      input: v036Input(holeEstate()),
      expect: {
        findings: 2,
        severities: { "key_gated=true": "critical", "key_gated=false": "high" },
        titles: [TITLES.ENCLAVE_KEY_UNATTESTED],
        facts: [
          { check: "enclave_key_unattested", key_gated: true, roles: 1, hosts: 1 },
          { check: "enclave_key_unattested", key_gated: false, roles: 1, hosts: 1 },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-036/pos/unpinned-attestation-and-host-drift.json",
    fixture: {
      name: "a wildcard image and a presence-only attestation, and an enclave host whose image changed",
      rule_id: RULE_ID,
      kind: "positive",
      input: v036Input(driftEstate().evidence, { changes: driftEstate().changes }),
      expect: {
        findings: 3,
        severities: { "check=attestation_unpinned": "high", "check=enclave_host_drift": "high" },
        titles: [TITLES.ATTESTATION_UNPINNED, TITLES.ENCLAVE_HOST_DRIFT],
        facts: [
          { check: "attestation_unpinned", statements: 1 },
          { check: "attestation_unpinned", statements: 1 },
          { check: "enclave_host_drift", image_changed: true },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-036/neg/pinned-gate-deny-and-quiet-hosts.json",
    fixture: {
      name: "pinned gates, a closing Deny, other roles, non-decrypting actions, a dying key and unrelated host changes",
      rule_id: RULE_ID,
      kind: "negative",
      input: v036Input(quietEstate().evidence, { changes: quietEstate().changes }),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-036/empty/kms-and-ec2-receipts-failed.json",
    fixture: {
      name: "the KMS and EC2 receipts FAILED: UNOBSERVED, never clean, even with open keys in hand",
      rule_id: RULE_ID,
      kind: "empty",
      input: baseInput({
        evidence: [...holeEstate(), ...driftEstate().evidence],
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "kms" && r.collector !== "ec2"),
          receipt("kms", { status: "FAILED", reason: "AccessDenied" }),
          receipt("ec2", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
