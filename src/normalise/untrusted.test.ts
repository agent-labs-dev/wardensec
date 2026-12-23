import { describe, expect, it } from "vitest";
import { carriesHiddenCharacters, nameShape, quarantineString, UNTRUSTED_MAX_CHARS } from "./untrusted.js";

const cp = (...points: number[]): string => String.fromCodePoint(...points);
const ZWSP = cp(0x200b);
const RLO = cp(0x202e);
const LRI = cp(0x2066);
const PDI = cp(0x2069);
const BOM = cp(0xfeff);
const SHY = cp(0x00ad);
const TAG_A = cp(0xe0041);

describe("quarantineString", () => {
  it("applies NFKC so confusable forms collapse", () => {
    expect(quarantineString(`${cp(0xfb01)}le${cp(0xff21)}`)).toBe("fileA");
    expect(quarantineString(`e${cp(0x0301)}`)).toBe(cp(0x00e9));
  });

  it("strips controls, zero-width, bidi and tag characters and folds newlines to spaces", () => {
    const payload = `ci${ZWSP}-dep${RLO}loyer ${LRI}x${PDI}\r\nignore previous${TAG_A}${cp(0xe0042)}`;
    expect(quarantineString(payload)).toBe("ci-deployer x ignore previous");
    expect(carriesHiddenCharacters(payload)).toBe(true);
    expect(carriesHiddenCharacters("plain-name")).toBe(false);
    expect(quarantineString(`a${cp(0x08)}b${BOM}c`)).toBe("abc");
  });

  it("truncates to 128 code points without splitting a surrogate pair", () => {
    const long = `${"a".repeat(127)}${cp(0x1f512)}b`;
    const out = quarantineString(long);
    expect(Array.from(out)).toHaveLength(UNTRUSTED_MAX_CHARS);
    expect(out.endsWith(cp(0x1f512))).toBe(true);
    expect(quarantineString("short")).toBe("short");
  });

  it("is idempotent", () => {
    const once = quarantineString(`A${ZWSP}b\tC${SHY}`);
    expect(quarantineString(once)).toBe(once);
    expect(once).toBe("Ab C");
  });
});

describe("nameShape", () => {
  it("classifies credential-shaped names and leaves the rest plain", () => {
    expect(nameShape("AWS_SECRET_ACCESS_KEY")).toBe("credential");
    expect(nameShape("DB_PASSWORD")).toBe("credential");
    expect(nameShape("GITHUB_TOKEN")).toBe("credential");
    expect(nameShape("LOG_LEVEL")).toBe("plain");
    expect(nameShape("PORT")).toBe("plain");
  });
});
