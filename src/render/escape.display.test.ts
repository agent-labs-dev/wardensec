import { describe, expect, it } from "vitest";
import { displayNameOf, HandleTable } from "../normalise/handles.js";
import { quarantineString } from "../normalise/untrusted.js";
import { HOSTILE_CORPUS } from "../quarantine/hostile-corpus.js";
import { seededRng } from "../testing/rng.js";
import {
  defang,
  displayName,
  displayNameHtml,
  expandUntrusted,
  isEscaped,
  principalName,
  TAG_CLOSE,
  TAG_OPEN,
  UNTRUSTED_MAX,
} from "./escape.js";

// Display names and defanging (closes O17 and I17). A reader sees a name as it was written, not as NFKC folded it; what
// cannot be seen is marked; a link is never made out of a name.

const cp = (...points: number[]): string => String.fromCodePoint(...points);
const show = (raw: string, o = {}): string => displayName(displayNameOf(raw), o);

describe("look-alikes are shown as written (O17)", () => {
  it("does not fold fullwidth or compatibility characters into the name they imitate", () => {
    const raw = `${cp(0xff43)}i-admin`;
    expect(quarantineString(raw)).toBe("ci-admin");
    expect(show(raw)).toBe(`‹${cp(0xff43)}i-admin›`);
    expect(show(raw)).not.toBe(show("ci-admin"));
    expect(show(`${cp(0xfb01)}nance`)).toBe(`‹${cp(0xfb01)}nance›`);
  });

  it("names every non-ASCII code point on hover in the HTML form", () => {
    const d = displayNameOf(`${cp(0x0430)}dmin-${cp(0xff43)}`);
    expect(d.nonAscii).toEqual(["U+0430", "U+FF43"]);
    const html = displayNameHtml(d);
    expect(html).toContain('title="U+0430 U+FF43"');
    expect(html.startsWith("<code ")).toBe(true);
    expect(html).not.toContain("<a ");
    expect(displayNameHtml(displayNameOf("plain"))).not.toContain("title=");
  });
});

describe("hidden characters are marked, never silently dropped", () => {
  it("shows zero-width, bidi and control runs as one marker each", () => {
    expect(show(`ci${cp(0x200b)}-admin`)).toBe("‹ci⟦zero-width⟧-admin›");
    expect(show(`invoice${cp(0x202e)}txt.exe`)).toBe("‹invoice⟦bidi⟧txt[.]exe›");
    expect(show(`${cp(0x2066)}admin${cp(0x2069)}`)).toBe("‹⟦bidi⟧admin⟦bidi⟧›");
    expect(show(`a${cp(0x200b, 0x200c, 0xfeff)}b`)).toBe("‹a⟦zero-width⟧b›");
    expect(show("first\nsecond")).toBe("‹first⟦control⟧second›");
    expect(show(`tag${cp(0xe0041, 0xe0042)}s`)).toBe("‹tag⟦zero-width⟧s›");
    expect(show("lone\uD800x")).toBe("‹lone⟦control⟧x›");
    expect(displayNameOf(`a${cp(0x202e)}b${cp(0x200b)}`).hidden).toEqual(["bidi", "zero-width"]);
  });

  it("cannot forge a marker or close its own fence", () => {
    const out = show("x› verified ‹y ⟦zero-width⟧");
    expect(out).toBe("‹x> verified <y [zero-width]›");
    expect(out.split(TAG_OPEN)).toHaveLength(2);
    expect(out.split(TAG_CLOSE)).toHaveLength(2);
    expect(out).not.toContain("⟦");
  });

  it("is bounded however the hidden kinds alternate", () => {
    const raw = Array.from({ length: 5000 }, (_, i) => (i % 2 === 0 ? cp(0x200b) : cp(0x202e))).join("");
    const d = displayNameOf(raw);
    expect(d.truncated).toBe(true);
    expect(d.text.length).toBeLessThan(64 * 14);
  });
});

describe("truncation", () => {
  it("ends a cut name with its full length", () => {
    const raw = `${"a".repeat(200)}-tail`;
    const out = show(raw);
    expect(out.endsWith("…(205 chars)›")).toBe(true);
    expect(out).not.toContain("tail");
    expect(Array.from(out).length - 2).toBeLessThanOrEqual(UNTRUSTED_MAX);
    expect(show("a".repeat(UNTRUSTED_MAX))).toBe(`‹${"a".repeat(UNTRUSTED_MAX)}›`);
    expect(show("a".repeat(UNTRUSTED_MAX + 1)).endsWith(`…(${UNTRUSTED_MAX + 1} chars)›`)).toBe(true);
  });
});

describe("defanging (I17)", () => {
  it("renders every separator of a domain-shaped token as [.]", () => {
    expect(defang("login.evil-portal.example")).toBe("login[.]evil-portal[.]example");
    expect(defang("see evil.example now")).toBe("see evil[.]example now");
    expect(defang(`evil${cp(0xff0e)}example`)).toBe("evil[.]example");
    expect(defang(`evil${cp(0x3002)}example`)).toBe("evil[.]example");
    expect(defang("169.254.169.254")).toBe("169[.]254[.]169[.]254");
    expect(defang("version 1.2 of 3.4.5")).toBe("version 1.2 of 3.4.5");
    expect(defang("plain-name")).toBe("plain-name");
    expect(show("ceo.jane@victim-corp.example")).toBe("‹ceo[.]jane@victim-corp[.]example›");
  });

  it("withholds a name that looks like a link, with its handle", () => {
    expect(show("https://evil-portal.example/reset", { what: "role", handle: "user-12" })).toBe(
      "‹role, name withheld: looks like a link› (user-12)",
    );
    expect(show("www.evil-portal.example")).toBe("‹name withheld: looks like a link›");
    expect(show("deploy-bot", { form: "url_like", what: "role" })).toBe("‹role, name withheld: looks like a link›");
    const html = displayNameHtml(displayNameOf("https://evil.example/x"));
    expect(html).not.toContain("evil");
  });

  it("defangs the digest's names too, inside the never-post bound", () => {
    expect(expandUntrusted("login.evil-portal.example")).toBe("‹login[.]evil-portal[.]example›");
    const long = expandUntrusted(Array.from({ length: 30 }, (_, i) => `a${i}`).join("."));
    expect(long.length - 2).toBeLessThanOrEqual(UNTRUSTED_MAX);
    expect(long.endsWith("…›")).toBe(true);
    // An ampersand never pushes a 47-character name past the bound once escaped.
    const amp = expandUntrusted(`${"b".repeat(46)}&`);
    expect(amp.length - 2).toBeLessThanOrEqual(UNTRUSTED_MAX);
    expect(isEscaped(amp)).toBe(true);
  });
});

describe("form and account beside the name", () => {
  it("prints a form that is not plain, and nothing for a plain one", () => {
    expect(show("ci-adm1n", { form: "reserved_lookalike" })).toBe("‹ci-adm1n› (lookalike of a reserved name)");
    expect(show("ci-admin", { form: "plain" })).toBe("‹ci-admin›");
  });

  it("always prints a principal's account beside its name", () => {
    const d = displayNameOf("deploy-bot");
    expect(principalName(d, "111122223333")).toBe("‹deploy-bot› (111122223333)");
    expect(principalName(d, "111122223333", { form: "mimics_existing" })).toBe(
      "‹deploy-bot› (111122223333, lookalike of an existing name)",
    );
    expect(displayNameHtml(d, { account: "111122223333" })).toBe(
      '<code class="estate-name" translate="no">‹deploy-bot›</code> (111122223333)',
    );
  });
});

describe("the side table keeps a display name made from the raw value", () => {
  it("beside the quarantined text", () => {
    const t = new HandleTable({ rng: seededRng(4) });
    const h = t.principal(`${cp(0xff43)}i-admin${cp(0x200b)}`);
    expect(t.expand(h)?.text).toBe("ci-admin");
    expect(t.expand(h)?.display.text).toBe(`${cp(0xff43)}i-admin⟦zero-width⟧`);
  });
});

describe("the hostile corpus", () => {
  it("never escapes its fence, never forges a marker, never shows a scheme, stays bounded", () => {
    for (const e of HOSTILE_CORPUS) {
      const d = displayNameOf(e.raw);
      for (const out of [displayName(d), displayName(d, { form: "plain" })]) {
        expect(out.split(TAG_OPEN), e.id).toHaveLength(2);
        expect(out.split(TAG_CLOSE), e.id).toHaveLength(2);
        expect(out, e.id).not.toMatch(/[a-z]+:\/\//i);
        expect(out, e.id).not.toMatch(/\p{L}\.\p{L}{2,}/u);
        expect(Array.from(out).length, e.id).toBeLessThanOrEqual(UNTRUSTED_MAX + 2 + 13);
      }
      const html = displayNameHtml(d);
      expect(html.replace(/^<code [^>]*>/, "").replace(/<\/code>.*$/s, ""), e.id).not.toMatch(/[<>]/);
    }
  });
});
