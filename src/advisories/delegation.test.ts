import { describe, expect, it } from "vitest";
import { delegationBody, feedTrust, sha, sshSigned } from "./__fixtures__/feed.js";
import { DELEGATION_NAMESPACE, leftDelegation, newestDelegation, verifyDelegation } from "./delegation.js";

const t = feedTrust();
const both = [t.feed.a.kid, t.feed.b.kid];
const sign = (body: unknown, by = t.release.slice(0, 2), ns = DELEGATION_NAMESPACE) => sshSigned(body, by, ns);
const check = (b: Buffer, state = t.state) => {
  const r = verifyDelegation(b, state, null);
  return r.ok ? "ok" : r.check;
};

describe("the feed delegation", () => {
  it("verifies under the release threshold and exposes its active keys and reset", () => {
    const r = verifyDelegation(sign(delegationBody(both, { reset: { seq: 7, head_sha256: sha("h") } })), t.state, null);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect([...r.delegation.active]).toEqual(both);
    expect(r.delegation.reset).toEqual({ seq: 7, head_sha256: sha("h") });
    expect(r.delegation.notAfter).toBe("2026-11-19T00:00:00Z");
  });

  it("refuses one release signature, another namespace, and feed or curator signatures", () => {
    const body = delegationBody(both);
    expect(check(sign(body, t.release.slice(0, 1)))).toBe("delegation_signatures");
    expect(check(sign(body, t.release.slice(0, 2), "wardensec-release-v1"))).toBe("delegation_signatures");
    expect(check(sign(body, [t.curator, t.release[0] as (typeof t.release)[number]]))).toBe("delegation_signatures");
  });

  it("refuses a reach past 30 days, or none", () => {
    expect(check(sign(delegationBody(both, { not_after: "2026-11-19T00:00:01Z" })))).toBe("delegation_span");
    expect(check(sign(delegationBody(both, { not_after: "2026-10-20T00:00:00Z" })))).toBe("delegation_span");
  });

  it("refuses kids the root does not list as feed keys, or distrusts, and an active list in one custody", () => {
    expect(check(sign(delegationBody([t.feed.a.kid, t.feed.stranger.kid])))).toBe("delegation_key");
    const curatorAsFeed = `wdf-${t.curator.ckid.slice(4)}`;
    expect(check(sign(delegationBody([t.feed.a.kid, curatorAsFeed])))).toBe("delegation_key");
    expect(check(sign(delegationBody([t.feed.a.kid, t.feed.c.kid])))).toBe("delegation_custody");
    const distrusted = { ...t.state, distrusted: new Set([t.feed.b.kid]) };
    expect(check(sign(delegationBody(both)), distrusted)).toBe("delegation_key");
  });

  it("refuses a malformed file whole", () => {
    expect(check(Buffer.from("{}"))).toBe("schema");
    expect(check(Buffer.alloc(32 * 1024 + 1, 0x20))).toBe("file_bytes");
  });

  it("keeps the newest by serial, and says which keys left it", () => {
    const v = (serial: number, active = both) => {
      const r = verifyDelegation(sign(delegationBody(active, { serial })), t.state, null);
      if (!r.ok) throw new Error(r.check);
      return r.delegation;
    };
    const d1 = v(1);
    const d2 = v(2, [t.feed.b.kid, t.feed.c.kid]);
    expect(newestDelegation(null, d1).delegation).toBe(d1);
    expect(newestDelegation(d1, d2)).toMatchObject({ delegation: d2, changed: true });
    expect(newestDelegation(d2, d1)).toMatchObject({ delegation: d2, changed: false, conflict: false });
    const d2b = v(2, [t.feed.a.kid, t.feed.b.kid]);
    expect(newestDelegation(d2, d2b)).toMatchObject({ delegation: d2, changed: false, conflict: true });
    expect([...leftDelegation(d1, d2)]).toEqual([t.feed.a.kid]);
  });
});
