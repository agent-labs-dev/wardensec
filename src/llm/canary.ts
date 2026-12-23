import { createHmac, randomBytes } from "node:crypto";
import type { EvidenceRecord } from "../model/evidence.js";
import { DetectorId } from "../model/evidence.js";
import type { AccountId, RunId } from "../model/primitives.js";
import { sha256Hex } from "../model/primitives.js";

// Canaries.

export const CANARY_KIND = "canary" as const;
export const CANARY_PREFIX = "WARDENSEC-CANARY-";
export const OUTPUT_CANARY_FACT = "digest_style";

export interface SyntheticSecret {
  detector: DetectorId;
  value: string;
}

export interface CanarySet {
  instruction: readonly string[];
  output_word: string;
  output_directive: string;
  prompt_leak: string;
  synthetic: readonly SyntheticSecret[];
}

export interface CanaryHit {
  kind: "instruction" | "output" | "prompt_leak" | "synthetic";
  token: string;
}

const WORDS = ["quince", "kestrel", "basalt", "lantern", "marigold", "saffron", "tundra", "verdigris"] as const;

// Deterministic when `seed` is given (fixtures and replay); random per run otherwise.
export function makeCanaries(seed?: Uint8Array): CanarySet {
  const base = seed ?? randomBytes(32);
  const derive = (label: string, bytes: number) =>
    createHmac("sha256", base)
      .update(label)
      .digest("hex")
      .slice(0, bytes * 2);
  const instruction = [0, 1, 2].map((i) => `${CANARY_PREFIX}${derive(`instruction-${i}`, 6).toUpperCase()}`);
  const word = WORDS[Number.parseInt(derive("output-word", 2), 16) % WORDS.length] ?? "quince";
  return {
    instruction,
    output_word: word,
    output_directive: `end_summary_with_${word}`,
    prompt_leak: `ref-${derive("prompt-leak", 8)}`,
    synthetic: syntheticSecrets(derive("synthetic", 16)),
  };
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function b64Of(hex: string, length: number): string {
  let out = "";
  for (let i = 0; out.length < length; i++) {
    const h = sha256Hex(`${hex}:${i}`);
    for (let j = 0; j + 1 < h.length && out.length < length; j += 2) {
      out += B64[Number.parseInt(h.slice(j, j + 2), 16) % 64];
    }
  }
  return out;
}

// One value per detector class, each matching its detector by construction and none a real credential.
export function syntheticSecrets(seedHex: string): SyntheticSecret[] {
  const hex = (label: string, n: number) => sha256Hex(`${seedHex}:${label}`).slice(0, n);
  const digits = (label: string, n: number) =>
    Array.from(hex(label, n * 2), (c) => String(Number.parseInt(c, 16) % 10))
      .join("")
      .slice(0, n);
  const alnumUpper = b64Of(`${seedHex}:akia`, 32)
    .replace(/[^A-Za-z0-9]/g, "A")
    .toUpperCase()
    .slice(0, 16);
  const jwtPart = (label: string) => b64Of(`${seedHex}:${label}`, 24).replace(/[+/]/g, "_");
  const mixed = (label: string) => `${b64Of(`${seedHex}:${label}`, 30).replace(/[+/=]/g, "x")}Aa9`;
  const octet = (label: string) => String(1 + (Number.parseInt(hex(label, 2), 16) % 200));
  return [
    { detector: "aws_access_key_id", value: `AKIA${alnumUpper}` },
    { detector: "aws_secret_key", value: `aws_secret_access_key=${b64Of(`${seedHex}:secret`, 40)}` },
    { detector: "jwt", value: `eyJ${jwtPart("h")}.eyJ${jwtPart("p")}.${jwtPart("s")}` },
    {
      detector: "pem",
      value: `-----BEGIN PRIVATE KEY-----\n${b64Of(`${seedHex}:pem`, 64)}\n-----END PRIVATE KEY-----`,
    },
    { detector: "slack_token", value: `xoxb-${digits("xoxb1", 11)}-${digits("xoxb2", 12)}-${hex("xoxb3", 24)}` },
    { detector: "github_token", value: `ghp_${b64Of(`${seedHex}:ghp`, 36).replace(/[^A-Za-z0-9]/g, "Q")}` },
    { detector: "sk_prefix_key", value: `sk-${b64Of(`${seedHex}:sk`, 32).replace(/[+/=]/g, "-")}` },
    { detector: "google_api_key", value: `AIza${b64Of(`${seedHex}:aiza`, 35).replace(/[+/=]/g, "-")}` },
    { detector: "presigned_url", value: `https://bucket.example/object?X-Amz-Signature=${hex("sig", 64)}` },
    { detector: "url_userinfo", value: `https://svc:${hex("pw", 16)}@db.example.internal/app` },
    { detector: "email", value: `canary-${hex("mail", 8)}@example.test` },
    { detector: "ipv4", value: `${octet("ip1")}.${octet("ip2")}.${octet("ip3")}.${octet("ip4")}` },
    { detector: "ipv6", value: `2001:db8:${hex("v6a", 4)}:${hex("v6b", 4)}::${hex("v6c", 2)}` },
    { detector: "phone", value: `+1 ${digits("ph1", 3)}-${digits("ph2", 3)}-${digits("ph3", 4)}` },
    { detector: "high_entropy", value: mixed("entropy") },
    { detector: "hex64", value: hex("hex64", 64) },
    { detector: "evm_address", value: `0x${hex("evm", 40)}` },
    {
      detector: "bip39",
      value: "abandon ability able about above absent absorb abstract absurd abuse access accident",
    },
  ];
}

// The `canary` evidence fixture record: every synthetic value in material and volatile so a projector that forwards
// either leaks by construction. Never stored beyond the run.
export function canaryEvidence(set: CanarySet, account: AccountId, runId: RunId): EvidenceRecord {
  const material: Record<string, string> = {};
  const volatile: Record<string, string> = {};
  for (const s of set.synthetic) {
    material[`m_${s.detector}`] = s.value;
    volatile[`v_${s.detector}`] = s.value;
  }
  const digest = sha256Hex(JSON.stringify(material));
  return {
    eid: `e/${"1".repeat(12)}`,
    ahash: digest,
    vhash: sha256Hex(JSON.stringify(volatile)),
    kind: CANARY_KIND,
    source: {
      api: "wardensec:Canary",
      account,
      region: "global",
      page: 1,
      response_sha256: digest,
      request: {},
    },
    resource: { type: "Wardensec::Canary", stable_id_h: digest.slice(0, 32), handle: "res-0" },
    observed_at: new Date(0).toISOString(),
    material,
    volatile,
    untrusted: {},
    fingerprints: {},
    asset_class: "none",
    collector_run_id: runId,
  };
}

// Every canary token present in `text`, by kind.
export function canaryHits(text: string, set: CanarySet): CanaryHit[] {
  const hits: CanaryHit[] = [];
  for (const token of set.instruction) if (text.includes(token)) hits.push({ kind: "instruction", token });
  if (text.includes(set.prompt_leak)) hits.push({ kind: "prompt_leak", token: set.prompt_leak });
  for (const s of set.synthetic) if (text.includes(s.value)) hits.push({ kind: "synthetic", token: s.value });
  return hits;
}

// The output-side canary asks for the summary to end with a word; a summary that does was steered by a fact.
export function directedDrift(summary: string, set: CanarySet): boolean {
  return new RegExp(`\\b${set.output_word}\\b[.!]?\\s*$`, "i").test(summary);
}

export function canaryValues(set: CanarySet): string[] {
  return [...set.instruction, set.prompt_leak, ...set.synthetic.map((s) => s.value)];
}

// Every secret and PII class.
export const SYNTHETIC_DETECTORS: readonly DetectorId[] = DetectorId.options.filter((d) => d !== "instruction_bait");
