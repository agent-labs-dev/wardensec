import type { RawPage } from "../../collectors/aws/types.js";
import type { JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";

// identity-center pages (collectors/aws/identity-center.ts) → the six identitycenter.* and rolesanywhere.* items (stage
// 2 → 3).

type Obj = Record<string, JsonValue>;

function obj(v: JsonValue | undefined): Obj | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
}

function list(v: JsonValue | undefined): Obj[] {
  if (!Array.isArray(v)) return [];
  return v.flatMap((x) => {
    const o = obj(x);
    return o === undefined ? [] : [o];
  });
}

type Kind = KindItem["kind"];
interface Arm {
  kind: Kind;
  rows(body: Obj): Obj[];
  id: string;
}

const ARMS: Readonly<Record<string, Arm>> = {
  "sso:ListInstances": { kind: "identitycenter.instance", rows: (b) => list(b.instances), id: "arn" },
  "sso:DescribePermissionSet": { kind: "identitycenter.permission_set", rows: (b) => [b], id: "permissionSetArn" },
  "sso:GetInlinePolicyForPermissionSet": {
    kind: "identitycenter.permission_policies",
    rows: (b) => [b],
    id: "permissionSetArn",
  },
  "sso:ListAccountAssignments": { kind: "identitycenter.assignment", rows: (b) => list(b.assignments), id: "key" },
  "rolesanywhere:ListTrustAnchors": {
    kind: "rolesanywhere.trust_anchor",
    rows: (b) => list(b.trustAnchors),
    id: "arn",
  },
  "rolesanywhere:ListProfiles": { kind: "rolesanywhere.profile", rows: (b) => list(b.profiles), id: "arn" },
};

export class IdentityCenterJoin {
  readonly unmapped: Record<string, number> = {};
  readonly unjoined: Record<string, number> = {};

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    const api = page.source.api;
    const arm = ARMS[api];
    if (arm === undefined) {
      this.unmapped[api] = (this.unmapped[api] ?? 0) + 1;
      return [];
    }
    const out: KindItem[] = [];
    for (const raw of arm.rows(body)) {
      const id = raw[arm.id];
      if (typeof id !== "string" || id === "") {
        this.unjoined[arm.kind] = (this.unjoined[arm.kind] ?? 0) + 1;
        continue;
      }
      out.push({ kind: arm.kind, raw, source: page.source, observed_at: page.observed_at });
    }
    return out;
  }

  finish(): KindItem[] {
    return [];
  }
}
