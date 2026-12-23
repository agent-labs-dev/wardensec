import { describe, expect, it } from "vitest";
import { arenaTemplate, sha256 } from "./arena.js";
import { REFERENCE_ORDER, referenceArena } from "./reference.js";

describe("the release's reference arena", () => {
  it("is the arena the renderer makes for the reference order, the same bytes every time", () => {
    const a = referenceArena();
    expect(a).toEqual(referenceArena());
    expect(a.body).toBe(arenaTemplate(REFERENCE_ORDER).body);
    expect(a.sha256).toBe(sha256(a.body));
  });

  it("exercises every part the renderer plants: both foothold classes and every flag kind", () => {
    expect(new Set(REFERENCE_ORDER.footholds.map((f) => f.cls))).toEqual(new Set(["F2", "F4"]));
    expect(new Set(REFERENCE_ORDER.flags.map((f) => f.kind))).toEqual(new Set(["bucket", "secret", "role"]));
    const types = new Set(
      Object.values(JSON.parse(referenceArena().body).Resources as Record<string, { Type: string }>).map((r) => r.Type),
    );
    for (const t of ["AWS::IAM::ManagedPolicy", "AWS::IAM::Role", "AWS::IAM::User", "AWS::S3::Bucket"]) {
      expect(types).toContain(t);
    }
  });

  it("names no real account: every id is one repeated digit", () => {
    const ids = new Set(referenceArena().body.match(/\b\d{12}\b/g));
    expect(ids.size).toBeGreaterThan(1);
    for (const id of ids) expect(id).toMatch(/^(\d)\1{11}$/);
  });
});
