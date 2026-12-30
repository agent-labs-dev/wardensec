import type {
  Eid,
  EventRecord,
  EvidenceRecord,
  Finding,
  GroupKeyKind,
  IsoDateTime,
  KeyedHash,
  Tid,
} from "../model/index.js";
import { foreignNetwork, sha256Hex } from "../model/index.js";

// correlator keys, computed from keyed hashes and enums only. Every key is (kind, 32-hex hash); composite keys hash
// their parts so a group key never widens back into its inputs.
export interface LineageKey {
  kind: GroupKeyKind;
  h: KeyedHash;
}

export const KIND_PRIORITY: Readonly<Record<GroupKeyKind, number>> = {
  credential_lineage: 0,
  session_lineage: 1,
  post_revocation: 2,
  principal: 3,
  resource: 4,
  source_tuple: 5,
  network_tuple: 6,
};

const KEYED_HASH_RE = /^[0-9a-f]{32}$/;

export function compositeHash(...parts: readonly string[]): KeyedHash {
  return sha256Hex(parts.join("|")).slice(0, 32);
}

export function lineageKeyId(k: LineageKey): string {
  return `${k.kind}:${k.h}`;
}

function dedupe(keys: readonly LineageKey[]): LineageKey[] {
  const seen = new Set<string>();
  const out: LineageKey[] = [];
  for (const k of keys) {
    const id = lineageKeyId(k);
    if (seen.has(id)) continue;
    seen.add(id);
    out.push(k);
  }
  return out;
}

// Credential-minting events: their response credential starts a lineage; after a revocation they are the
// re-mint I6 watches for.
export const MINT_EVENTS: ReadonlySet<string> = new Set([
  "CreateAccessKey",
  "AssumeRole",
  "AssumeRoleWithWebIdentity",
  "AssumeRoleWithSAML",
  "GetFederationToken",
  "GetSessionToken",
  "CreateLoginProfile",
  "CreateUser",
  "CreateRole",
  "CreateAccessEntry",
  "CreatePodIdentityAssociation",
]);

export function isMint(e: EventRecord): boolean {
  return MINT_EVENTS.has(e.event_name) || e.event_name.startsWith("Create");
}

export function eventKeys(e: EventRecord): LineageKey[] {
  const p = e.principal;
  const keys: LineageKey[] = [{ kind: "principal", h: p.arn_h }];
  for (const r of e.resources) keys.push({ kind: "resource", h: r.arn_h });
  if (p.access_key_h !== undefined) keys.push({ kind: "credential_lineage", h: p.access_key_h });
  if (e.response_ref !== undefined) keys.push({ kind: "credential_lineage", h: e.response_ref.access_key_h });
  if (p.session_issuer_h !== undefined) {
    keys.push({
      kind: "session_lineage",
      h: compositeHash(p.session_issuer_h, p.source_identity_h ?? "-", p.access_key_h ?? "-"),
    });
  }
  const behind = foreignNetwork(e);
  keys.push({
    kind: "source_tuple",
    h: compositeHash(e.src.ip_h, ...(behind === undefined ? [] : [behind]), e.ua_class),
  });
  // The network the address sits in, with the tool: what joins several identities driven from one place.
  if (e.src.net_h !== undefined) keys.push({ kind: "network_tuple", h: compositeHash(e.src.net_h, e.ua_class) });
  return dedupe(keys);
}

// A revocation the run knows about: a RESOLVED revocation-class finding (30-day history) or a policy.revocations[]
// entry, keyed-hashed by the normaliser before it reaches this module.
export interface RevocationPoint {
  h: KeyedHash;
  revoked_at: IsoDateTime;
}

// Any later success by a principal/key/issuer revoked earlier — the re-mint I6 watches for and every event that follows
// it — keys post_revocation lineage (V-016).
export function postRevocationKeys(e: EventRecord, revocations: readonly RevocationPoint[]): LineageKey[] {
  if (e.error_code !== undefined) return [];
  const p = e.principal;
  const subjects = new Set([p.arn_h, p.access_key_h, p.session_issuer_h].filter((h) => h !== undefined));
  const at = Date.parse(e.time);
  return dedupe(
    revocations
      .filter((r) => subjects.has(r.h) && Date.parse(r.revoked_at) < at)
      .map((r) => ({ kind: "post_revocation" as const, h: r.h })),
  );
}

export interface LineageIndex {
  events: ReadonlyMap<Tid, EventRecord>;
  evidence: ReadonlyMap<Eid, EvidenceRecord>;
  revocations: readonly RevocationPoint[];
}

function factHash(v: unknown): KeyedHash | undefined {
  return typeof v === "string" && KEYED_HASH_RE.test(v) ? v : undefined;
}

// Keys a finding shares: its cited events' keys, its cited records' resource ids, and the keyed hashes a rule put in
// facts (principal_h, credential_h, session_h).
export function findingKeys(f: Finding, idx: LineageIndex): LineageKey[] {
  const keys: LineageKey[] = [];
  for (const c of f.evidence) {
    if (c.ref.startsWith("t/")) {
      const e = idx.events.get(c.ref as Tid);
      if (e !== undefined) keys.push(...eventKeys(e), ...postRevocationKeys(e, idx.revocations));
    } else {
      const rec = idx.evidence.get(c.ref as Eid);
      if (rec !== undefined) keys.push({ kind: "resource", h: rec.resource.stable_id_h });
    }
  }
  const principal = factHash(f.facts.principal_h);
  if (principal !== undefined) keys.push({ kind: "principal", h: principal });
  const credential = factHash(f.facts.credential_h);
  if (credential !== undefined) keys.push({ kind: "credential_lineage", h: credential });
  const session = factHash(f.facts.session_h);
  if (session !== undefined) keys.push({ kind: "session_lineage", h: session });
  return dedupe(keys);
}
