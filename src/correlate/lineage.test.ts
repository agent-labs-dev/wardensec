import { describe, expect, it } from "vitest";
import { finding } from "../model/__fixtures__/samples.js";
import { CandidateGroup } from "../model/index.js";
import {
  accessKeyRecord,
  event,
  IP_H,
  KEY_H,
  KEY_H2,
  PRINCIPAL_H,
  PRINCIPAL_H2,
  RES_H,
} from "../rules/__fixtures__/estate.js";
import { compositeHash, eventKeys, findingKeys, isMint, postRevocationKeys } from "./lineage.js";

describe("lineage keys", () => {
  it("derives principal, resource, credential, session and source-tuple keys from an event", () => {
    const e = event({
      access_key_h: KEY_H,
      response_key_h: KEY_H2,
      session_issuer_h: PRINCIPAL_H2,
      source_identity_h: RES_H,
      resource_h: RES_H,
      type: "AssumedRole",
      net_h: RES_H,
    });
    const keys = eventKeys(e);
    expect(keys).toContainEqual({ kind: "principal", h: PRINCIPAL_H });
    expect(keys).toContainEqual({ kind: "resource", h: RES_H });
    expect(keys).toContainEqual({ kind: "credential_lineage", h: KEY_H });
    expect(keys).toContainEqual({ kind: "credential_lineage", h: KEY_H2 });
    expect(keys).toContainEqual({ kind: "session_lineage", h: compositeHash(PRINCIPAL_H2, RES_H, KEY_H) });
    expect(keys).toContainEqual({ kind: "source_tuple", h: compositeHash(IP_H, "aws_cli") });
    expect(keys).toContainEqual({ kind: "network_tuple", h: compositeHash(RES_H, "aws_cli") });
    // Without a network there is no network key.
    expect(eventKeys(event({ type: "AssumedRole" })).some((k) => k.kind === "network_tuple")).toBe(false);
    expect(keys.every((k) => CandidateGroup.shape.key.safeParse(k).success)).toBe(true);
  });

  it("keeps an address copied behind another party's VPC endpoint apart from the real one", () => {
    const source = (e: ReturnType<typeof event>) => eventKeys(e).find((k) => k.kind === "source_tuple")?.h;
    const through = (ip_class: "org_egress" | "unknown", net_h: string) => ({
      ...event({ ip_class, net_h }),
      vpc_endpoint: true as const,
    });
    const real = source(event({ net_h: RES_H }));
    expect(source(through("org_egress", RES_H))).toBe(real);
    expect(source(through("unknown", KEY_H))).not.toBe(real);
    expect(source(through("unknown", KEY_H))).not.toBe(source(through("unknown", KEY_H2)));
    expect(source(through("unknown", KEY_H))).toBe(source(through("unknown", KEY_H)));
  });

  it("dedupes and omits keys whose inputs are absent", () => {
    const keys = eventKeys(event({ access_key_h: KEY_H, response_key_h: KEY_H }));
    expect(keys.filter((k) => k.kind === "credential_lineage")).toHaveLength(1);
    expect(keys.some((k) => k.kind === "session_lineage")).toBe(false);
  });

  it("keys a successful mint after a revocation as post_revocation (I6)", () => {
    const revoked = [{ h: PRINCIPAL_H, revoked_at: "2026-09-07T00:00:00Z" }];
    expect(postRevocationKeys(event({ name: "CreateAccessKey", time: "2026-09-08T00:00:00Z" }), revoked)).toEqual([
      { kind: "post_revocation", h: PRINCIPAL_H },
    ]);
    expect(postRevocationKeys(event({ name: "CreateAccessKey", time: "2026-09-06T00:00:00Z" }), revoked)).toEqual([]);
    expect(postRevocationKeys(event({ name: "CreateAccessKey", error_code: "AccessDenied" }), revoked)).toEqual([]);
    expect(postRevocationKeys(event({ name: "ListUsers", time: "2026-09-08T00:00:00Z" }), revoked)).toEqual([
      { kind: "post_revocation", h: PRINCIPAL_H },
    ]);
    expect(postRevocationKeys(event({ name: "ListUsers", principal_h: PRINCIPAL_H2 }), revoked)).toEqual([]);
    expect(
      postRevocationKeys(event({ name: "AssumeRole", access_key_h: KEY_H }), [
        { h: KEY_H, revoked_at: "2026-09-01T00:00:00Z" },
      ]),
    ).toEqual([{ kind: "post_revocation", h: KEY_H }]);
    expect(isMint(event({ name: "CreatePolicyVersion" }))).toBe(true);
  });

  it("keys a finding by its cited events, cited records and hashed facts, never by a name", () => {
    const e = event({ access_key_h: KEY_H });
    const rec = accessKeyRecord("AKIA0001", KEY_H2, "Active");
    const f = {
      ...finding(),
      evidence: [
        { ref: e.tid, fields: ["event_name"], ahash_at_eval: "a".repeat(64) },
        { ref: rec.eid, fields: ["material.status"], ahash_at_eval: rec.ahash },
      ],
      facts: { principal_h: PRINCIPAL_H2, credential_h: KEY_H2, session_h: "not-a-hash", places: 2 },
    };
    const keys = findingKeys(f, {
      events: new Map([[e.tid, e]]),
      evidence: new Map([[rec.eid, rec]]),
      revocations: [],
    });
    expect(keys).toContainEqual({ kind: "credential_lineage", h: KEY_H });
    expect(keys).toContainEqual({ kind: "resource", h: KEY_H2 });
    expect(keys).toContainEqual({ kind: "principal", h: PRINCIPAL_H2 });
    expect(keys).toContainEqual({ kind: "credential_lineage", h: KEY_H2 });
    expect(keys.some((k) => k.kind === "session_lineage")).toBe(false);
  });
});
