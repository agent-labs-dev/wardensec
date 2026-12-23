import { describe, expect, it } from "vitest";
import {
  attestorRoleArn,
  KEY_ADMIN_ACTIONS,
  PROOF_KEY_SPEC,
  PROOF_KEY_USAGE,
  PROOF_MESSAGE_TYPE,
  PROOF_SIGNING_ALGORITHM,
  proofKeyPolicy,
  proofKeyRequest,
} from "./estate-key.js";

// A KMS key-policy evaluator for the statements this key uses, worst case for the key: every principal in the account
// is assumed to hold an IAM policy allowing everything, so whatever the account root is allowed, they are too.

const ACCOUNT = "111122223333";
const ATTESTOR = attestorRoleArn({ account: ACCOUNT });

interface Req {
  readonly principal: string;
  readonly action: string;
  readonly context?: Readonly<Record<string, string>>;
}

type Stmt = {
  Effect: "Allow" | "Deny";
  Principal: "*" | { AWS: string };
  Action: string | string[];
  Condition?: Record<string, Record<string, string>>;
};

const accountOf = (arn: string): string => arn.split(":")[4] ?? "";

function principalIn(s: Stmt, p: string): boolean {
  if (s.Principal === "*") return true;
  const named = s.Principal.AWS;
  if (named.endsWith(":root")) return accountOf(named) === accountOf(p) && accountOf(p) !== "";
  return named === p;
}

function conditionHolds(c: Stmt["Condition"], ctx: Readonly<Record<string, string>>): boolean {
  for (const [op, kv] of Object.entries(c ?? {})) {
    for (const [k, want] of Object.entries(kv)) {
      const have = ctx[k];
      if (op === "StringEquals" || op === "ArnEquals") {
        if (have !== want) return false;
      } else if (op === "StringNotEquals" || op === "ArnNotEquals") {
        // A negated operator holds when the key is absent: the request carries no such value to equal it.
        if (have === want) return false;
      } else {
        throw new Error(`operator ${op} is not modeled`);
      }
    }
  }
  return true;
}

function decide(policy: Record<string, unknown>, r: Req): "allow" | "deny" | "implicit" {
  const ctx = { "aws:PrincipalArn": r.principal, ...(r.context ?? {}) };
  let allowed = false;
  for (const s of policy.Statement as Stmt[]) {
    const actions = Array.isArray(s.Action) ? s.Action : [s.Action];
    if (!actions.includes(r.action) || !principalIn(s, r.principal) || !conditionHolds(s.Condition, ctx)) continue;
    if (s.Effect === "Deny") return "deny";
    allowed = true;
  }
  return allowed ? "allow" : "implicit";
}

const policy = proofKeyPolicy({ account: ACCOUNT });
const ed = { "kms:SigningAlgorithm": PROOF_SIGNING_ALGORITHM, "kms:MessageType": PROOF_MESSAGE_TYPE };

const OTHERS = [
  `arn:aws:iam::${ACCOUNT}:root`,
  `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`,
  `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/Proof-Runner`,
  `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/Proof-RunSession`,
  `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/Proof-Executor`,
  `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/Proof-Referee`,
  `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/foothold-abc123def-1`,
  `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/wdp-abc123def-flag-role-1`,
  `arn:aws:iam::${ACCOUNT}:user/wardensec-proof/foothold-abc123def-f4`,
  `arn:aws:iam::${ACCOUNT}:role/Proof-Attestor`,
  `arn:aws:iam::${ACCOUNT}:role/other/Proof-Attestor`,
  "arn:aws:iam::444455556666:role/wardensec-proof/Proof-Attestor",
  `arn:aws:iam::${ACCOUNT}:user/admin`,
];

describe("estate Proof key policy", () => {
  it("lets the attestor sign, Ed25519 over the raw message only", () => {
    expect(ATTESTOR).toBe(`arn:aws:iam::${ACCOUNT}:role/wardensec-proof/Proof-Attestor`);
    expect(decide(policy, { principal: ATTESTOR, action: "kms:Sign", context: ed })).toBe("allow");
  });

  it("refuses the attestor any other signing mode, each mode on its own", () => {
    for (const context of [
      { ...ed, "kms:SigningAlgorithm": "ED25519_PH_SHA_512" },
      { ...ed, "kms:MessageType": "DIGEST" },
      { "kms:SigningAlgorithm": "ECDSA_SHA_256", "kms:MessageType": "DIGEST" },
      {},
    ]) {
      expect(decide(policy, { principal: ATTESTOR, action: "kms:Sign", context })).toBe("deny");
    }
  });

  it("refuses Sign to every other principal by explicit Deny, administrators and other proof roles included", () => {
    for (const principal of OTHERS) {
      expect(decide(policy, { principal, action: "kms:Sign", context: ed }), principal).toBe("deny");
    }
  });

  it("refuses grants and key-material moves to everyone, the attestor included", () => {
    for (const principal of [ATTESTOR, ...OTHERS]) {
      for (const action of [
        "kms:CreateGrant",
        "kms:ReplicateKey",
        "kms:ImportKeyMaterial",
        "kms:UpdatePrimaryRegion",
      ]) {
        expect(decide(policy, { principal, action }), `${principal} ${action}`).toBe("deny");
      }
    }
  });

  it("allows no data-key or decrypt action to anyone and keeps administration with the account", () => {
    for (const action of ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey", "kms:Verify", "kms:GenerateMac"]) {
      for (const principal of [ATTESTOR, ...OTHERS]) expect(decide(policy, { principal, action })).not.toBe("allow");
    }
    expect(KEY_ADMIN_ACTIONS).not.toContain("kms:Sign");
    expect(
      decide(policy, { principal: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`, action: "kms:PutKeyPolicy" }),
    ).toBe("allow");
    expect(decide(policy, { principal: "arn:aws:iam::444455556666:root", action: "kms:PutKeyPolicy" })).toBe(
      "implicit",
    );
    expect(decide(policy, { principal: `arn:aws:iam::${ACCOUNT}:root`, action: "kms:GetPublicKey" })).toBe("allow");
  });

  it("names no principal outside the hub account", () => {
    const text = JSON.stringify(policy);
    for (const m of text.matchAll(/arn:aws:iam::(\d{12})/g)) expect(m[1]).toBe(ACCOUNT);
  });
});

describe("estate Proof key request", () => {
  const req = proofKeyRequest({ account: ACCOUNT }, "abcdefgh");
  it("is an Ed25519 sign-only single-Region KMS key carrying the policy above", () => {
    expect(req.KeySpec).toBe(PROOF_KEY_SPEC);
    expect(PROOF_KEY_SPEC).toBe("ECC_NIST_EDWARDS25519");
    expect(req.KeyUsage).toBe(PROOF_KEY_USAGE);
    expect(req.Origin).toBe("AWS_KMS");
    expect(req.MultiRegion).toBe(false);
    expect(JSON.parse(req.Policy as string)).toEqual(policy);
  });
  it("never carries the run tag, which chooses what a run may touch", () => {
    expect(JSON.stringify(req.Tags)).not.toContain("wardensec-proof");
  });
  it("refuses a bad install id or account", () => {
    expect(() => proofKeyRequest({ account: ACCOUNT }, "ABC")).toThrow(/install id/);
    expect(() => proofKeyPolicy({ account: "12" })).toThrow(/account/);
  });
});
