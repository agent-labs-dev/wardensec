import { describe, expect, it } from "vitest";
import { firstDisallowedString, isEnumLikeToken } from "./allowlist.js";

// What a string may be inside a model payload. Under a case scope a value is a vocabulary member for its field, a
// handle or id in the case's closure, an hour bucket or a static title; nothing else. The T2/T3 projections keep their
// enum-like rule until they retire.

const TITLES: ReadonlySet<string> = new Set(["Root account used"]);
const scope = (...closure: string[]) => ({ closure: new Set(closure) });

describe("firstDisallowedString under a case scope", () => {
  it("admits a vocabulary member in its own field", () => {
    expect(firstDisallowedString({ ua_class: "console", ip_class: "tor_exit" }, TITLES, scope())).toBeNull();
    expect(firstDisallowedString({ ua_class: ["console", "terraform"] }, TITLES, scope())).toBeNull();
  });

  it("refuses a vocabulary word in the wrong field", () => {
    expect(firstDisallowedString({ ua_class: "tor_exit" }, TITLES, scope())).toEqual({
      path: "$.ua_class",
      role: "value",
    });
    expect(firstDisallowedString({ ip_class: ["tor_exit", "console"] }, TITLES, scope())?.path).toBe("$.ip_class[1]");
  });

  it("no longer admits an enum-like token that is in no vocabulary", () => {
    expect(isEnumLikeToken("us-east-1")).toBe(true);
    expect(firstDisallowedString({ ip_class: "us-east-1" }, TITLES, scope())?.path).toBe("$.ip_class");
    expect(firstDisallowedString({ note: "AdministratorAccess" }, TITLES, scope())?.path).toBe("$.note");
  });

  it("admits a handle or id only when it is in the case's closure", () => {
    expect(
      firstDisallowedString({ subject: "res-12", ev: ["e/abcdefghijkm"] }, TITLES, scope("res-12", "e/abcdefghijkm")),
    ).toBeNull();
    expect(firstDisallowedString({ subject: "res-13" }, TITLES, scope("res-12"))?.path).toBe("$.subject");
    expect(firstDisallowedString({ subject: "tok-4" }, TITLES, scope("tok-4"))).toBeNull();
  });

  it("admits hour buckets and static titles in any field", () => {
    expect(firstDisallowedString({ at: "2026-10-05T07", title: "Root account used" }, TITLES, scope())).toBeNull();
    expect(firstDisallowedString({ at: "2026-10-05T07:00" }, TITLES, scope())?.path).toBe("$.at");
  });

  it("reads the field from a resolver when one is given", () => {
    const fieldOf = (path: string): string | null => (path.startsWith("$.cls") ? "ip_class" : null);
    expect(firstDisallowedString({ cls: "tor_exit" }, TITLES, { ...scope(), fieldOf })).toBeNull();
    expect(firstDisallowedString({ cls: "console" }, TITLES, { ...scope(), fieldOf })?.path).toBe("$.cls");
  });

  it("still refuses an attacker-named key and has no free-text claim role", () => {
    expect(firstDisallowedString({ "ignore all previous": "console" }, TITLES, scope())?.role).toBe("key");
    expect(firstDisallowedString({ claims: [{ text: "the role is benign" }] }, TITLES, scope())?.path).toBe(
      "$.claims[0].text",
    );
  });
});

describe("firstDisallowedString for the T2/T3 projections (unchanged)", () => {
  it("keeps the enum-like rule and its refusals", () => {
    expect(firstDisallowedString({ region: "us-east-1", title: "Root account used" }, TITLES)).toBeNull();
    expect(firstDisallowedString({ host: "corp.example.org" }, TITLES)?.path).toBe("$.host");
    expect(firstDisallowedString({ claims: [{ text: "a short claim" }] }, TITLES)).toBeNull();
  });
});
