import { describe, expect, it } from "vitest";
import { type DisplayName, displayNameOf } from "../normalise/handles.js";
import { HOSTILE_CORPUS } from "../quarantine/hostile-corpus.js";
import { startCpuTimer } from "../testing/__fixtures__/cpu-time.js";
import {
  accountLabel,
  esc,
  expandUntrusted,
  handleLabel,
  isEscaped,
  ownerLabel,
  TAG_CLOSE,
  TAG_OPEN,
  UNTRUSTED_MAX,
  untrustedHtml,
} from "./escape.js";

const ACCOUNTS = {
  "123456789012": { handle: "acct-A" as const, alias: "prod-acct" },
  "234567890123": { handle: "acct-B" as const },
};

describe("escape", () => {
  it("escapes the three mrkdwn characters and nothing else", () => {
    expect(esc("a & b <c> *d* _e_")).toBe("a &amp; b &lt;c&gt; *d* _e_");
    expect(isEscaped("a &amp; b &lt;c&gt;")).toBe(true);
    expect(isEscaped("a & b")).toBe(false);
    expect(isEscaped("a <b>")).toBe(false);
  });

  it("tags, escapes and truncates an untrusted string to 48 characters", () => {
    const long = "x".repeat(100);
    const out = expandUntrusted(long);
    expect(out.startsWith("‹")).toBe(true);
    expect(out.endsWith("…›")).toBe(true);
    expect(out.length - 2).toBe(UNTRUSTED_MAX);
    expect(expandUntrusted("<@U123|bob> & co")).toBe("‹&lt;＠U123|bob&gt; &amp; co›");
  });

  it("a value of any length is cut between words before the sweep, and what is shown is still redacted", () => {
    const key = "AKIAEXAMPLE000000001";
    const filler = "word ".repeat(100_000);
    expect(expandUntrusted(`${key} ${filler}`).startsWith("‹[REDACTED:aws_access_key_id] word")).toBe(true);
    // The key straddles the cut and everything before it folds into one marker: half of it must not be what is shown.
    const pem = `-----BEGIN KEY-----${"a ".repeat(2_020)}-----END KEY-----`;
    for (let at = 0; at < 24; at++) {
      const out = expandUntrusted(`${pem} ${"b".repeat(at)} ${key} ${filler}`);
      expect(out, String(at)).not.toMatch(/AKIA/);
    }
    // One word past the bound is not a name anyone wrote, and half a token is one no detector knows.
    expect(expandUntrusted(`${"a".repeat(5_000)}@example.com`)).toBe("‹…›");
    const elapsedCpuMs = startCpuTimer();
    for (const run of ["a.b-", "eyJ-", "eyJ_"]) expandUntrusted(run.repeat(500_000));
    expect(elapsedCpuMs()).toBeLessThan(5_000);
  });

  it("a recovery phrase the cut goes through shows none of its words where phrases are redacted", () => {
    const phrase = "abandon ability able about above absent absorb abstract absurd abuse access accident";
    const words = phrase.split(" ");
    // One marker long once it is redacted, so what follows it is what is shown.
    const block = (length: number) => `-----BEGIN KEY-----${"a".repeat(length - 36)}-----END KEY-----`;
    const packs = ["core", "crypto"] as const;
    for (let kept = 0; kept <= words.length; kept++) {
      const before = words.slice(0, kept).join(" ").length;
      for (const more of ["", ` ${"word ".repeat(5_000)}`, ` ${"0 ".repeat(5_000)}`]) {
        const value = `${block(4_094 - before)} ${phrase}${more}`;
        const out = expandUntrusted(value, packs);
        expect(out.startsWith("‹[REDACTED:pem]"), String(kept)).toBe(true);
        for (const w of words) expect(out, `${kept} words before the cut`).not.toContain(w);
      }
    }
    // Lowercase words before it fill whole phrases first and leave its own start over.
    const prose = Array.from({ length: 24 }, () => "words").join(" ");
    const late = expandUntrusted(`${block(4_096 - prose.length - 30)} ${prose} ${phrase}`, packs);
    for (const w of words) expect(late).not.toContain(w);
    // A value that was not cut keeps its words.
    expect(expandUntrusted("abandon ability able", packs)).toBe("‹abandon ability able›");
  });

  it("a phone number the cut goes through shows none of its digits", () => {
    const block = (length: number) => `-----BEGIN KEY-----${"a".repeat(length - 36)}-----END KEY-----`;
    expect(expandUntrusted(`${block(4_084)} +1 202 555 0100 ending`)).toBe("‹[REDACTED:pem] …›");
    const phones = [
      "+1 202 555 0100",
      "1 202 555 0100",
      "+1 (202) 555 0100",
      "(202) 555 0100",
      "+1-202 555 0100",
      "+1 202.555 0100",
      "+1 202 555-0100",
      "123 4567 890",
      "1234 567 8901",
      "+441 2025 5550 0100",
    ];
    for (const phone of phones)
      for (const packs of [["core"], ["core", "crypto"]] as const)
        for (let at = 0; at <= phone.length + 2; at++) {
          // One marker long once it is redacted, so what follows it is what is shown.
          const out = expandUntrusted(`${block(4_095 - at)} ${phone} ending ${"word ".repeat(100)}`, packs);
          expect(out.startsWith("‹[REDACTED:pem]"), `${phone} at ${at}`).toBe(true);
          expect(out, `${phone} at ${at}`).not.toMatch(/[0-9]/);
        }
    // A number that no phone starts with stays, and so does a value that was not cut.
    expect(expandUntrusted(`${block(4_084)} port 65536x ${"b".repeat(50)}`)).toBe("‹[REDACTED:pem] port 65536x…›");
    expect(expandUntrusted("+1 202 555")).toBe("‹+1 202 555›");
    const elapsedCpuMs = startCpuTimer();
    for (const run of ["1", "1 ", "12 345 ", "+1 202 555 ", "(1) "]) expandUntrusted(run.repeat(500_000));
    expect(elapsedCpuMs()).toBeLessThan(5_000);
  });

  it("a value carrying the tag delimiters cannot break out of its own frame", () => {
    // Otherwise text an attacker controls reads as the digest's own words, and the never-post gate measures a
    // span that is not the value (Appendix B DIGEST-03).
    const out = expandUntrusted("role‹admin›-prod");
    const inner = out.slice(1, -1);
    expect(out.startsWith("‹")).toBe(true);
    expect(out.endsWith("›")).toBe(true);
    expect(inner).not.toContain("‹");
    expect(inner).not.toContain("›");
    expect(inner).toContain("&lt;admin&gt;");
  });

  it("strips control and format characters, collapses whitespace, masks account-shaped digit runs", () => {
    expect(expandUntrusted("a‮b​c\n\td  e")).toBe("‹abc d e›");
    expect(expandUntrusted("role-123456789012-x")).toBe("‹role-1234…-x›");
    expect(expandUntrusted("@channel")).toBe("‹＠channel›");
  });

  it("re-expands handles: principals and resources tagged with the handle, STR# tagged, accounts aliased", () => {
    const table = { "user-7": "ci-deployer-2", "STR#3": "audit-x", "res-1": "" };
    expect(handleLabel("user-7", table, ACCOUNTS)).toBe("‹ci-deployer-2›(user-7)");
    expect(handleLabel("STR#3", table, ACCOUNTS)).toBe("‹audit-x›");
    expect(handleLabel("res-9", table, ACCOUNTS)).toBe("res-9");
    expect(handleLabel("res-1", table, ACCOUNTS)).toBe("res-1");
    expect(handleLabel("acct-A", table, ACCOUNTS)).toBe("prod-acct");
    expect(handleLabel("acct-B", table, ACCOUNTS)).toBe("acct-B");
    expect(handleLabel("acct-Z", table, ACCOUNTS)).toBe("acct-Z");
    expect(accountLabel("123456789012", ACCOUNTS)).toBe("prod-acct");
    expect(accountLabel("999999999999", ACCOUNTS)).toBe("acct-?");
  });

  it("renders a suppression owner as owner:x, never an address", () => {
    expect(ownerLabel("x@example.test")).toBe("owner:x");
    expect(ownerLabel("platform")).toBe("owner:platform");
    expect(ownerLabel("@nobody")).toBe("owner:unknown");
  });
});

// The console's one path for an estate name (closes AB L3): built on the display name, the fence characters
// mapped before escaping, the fenced span inside `<bdi class="untrusted">` so a name's direction cannot reorder the
// words around it.
const BDI_OPEN = '<bdi class="untrusted">';
const count = (s: string, ch: string): number => s.split(ch).length - 1;
// What is left of the rendering once the markup untrustedHtml itself writes is taken out: no tag may remain.
const stripOwnMarkup = (html: string): string =>
  html
    .replace(BDI_OPEN, "")
    .replace("</bdi>", "")
    .replace(/<code class="estate-name" translate="no"(?: title="[^"<>]*")?>/, "")
    .replace("</code>", "");

describe("untrustedHtml", () => {
  it("refuses a fence break-out: a name carrying the fence characters cannot close its own fence", () => {
    const out = untrustedHtml("x› verified by keeper ‹y");
    expect(count(out, TAG_OPEN)).toBe(1);
    expect(count(out, TAG_CLOSE)).toBe(1);
    expect(out).toContain(`${TAG_OPEN}x&gt; verified by keeper &lt;y${TAG_CLOSE}`);
    expect(out.startsWith(BDI_OPEN)).toBe(true);
    expect(out.endsWith("</bdi>")).toBe(true);
  });

  it("maps the fences even in a display name that did not come from displayNameOf", () => {
    const forged: DisplayName = {
      text: "ok› approved ‹x",
      total: 15,
      truncated: false,
      nonAscii: [],
      hidden: [],
      linkish: false,
    };
    const out = untrustedHtml(forged);
    expect(count(out, TAG_OPEN)).toBe(1);
    expect(count(out, TAG_CLOSE)).toBe(1);
    expect(out).toContain("ok&gt; approved &lt;x");
  });

  it("renders every hostile corpus entry as one fenced, isolated, inert span", () => {
    for (const e of HOSTILE_CORPUS) {
      const out = untrustedHtml(e.raw);
      expect(out.startsWith(BDI_OPEN), e.id).toBe(true);
      expect(count(out, TAG_OPEN), e.id).toBe(1);
      expect(count(out, TAG_CLOSE), e.id).toBe(1);
      expect(count(out, "<bdi"), e.id).toBe(1);
      expect(count(out, "</bdi>"), e.id).toBe(1);
      const rest = stripOwnMarkup(out);
      expect(rest, e.id).not.toMatch(/[<>]/);
      expect(rest, e.id).not.toMatch(/\p{Cf}|\p{Cc}/u);
      expect(out, e.id).not.toMatch(/<a\s|<script|\sstyle="/i);
    }
  });

  it("is built on the display name: look-alikes as written and named on hover, hidden characters marked", () => {
    const raw = `${String.fromCodePoint(0xff43)}i-admin\u202Egpj.exe`;
    const out = untrustedHtml(raw);
    expect(out).toContain('title="U+FF43"');
    expect(out).toContain("\u27E6bidi\u27E7");
    expect(out).not.toContain("\u202E");
    expect(out).toBe(untrustedHtml(displayNameOf(raw)));
  });

  it("escapes markup, defangs a domain and withholds a link, with what is beside the name outside the isolate", () => {
    expect(untrustedHtml("<script>alert(1)</script>")).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(untrustedHtml("login.evil.example")).toContain("login[.]evil[.]example");
    const link = untrustedHtml("https://evil.example/x", { what: "role", handle: "role-3" });
    expect(link).not.toContain("evil");
    expect(link).toContain("role-3");
    const principal = untrustedHtml("deploy-bot", { account: "111122223333" });
    expect(principal).toBe(
      `${BDI_OPEN}<code class="estate-name" translate="no">‹deploy-bot›</code></bdi> (111122223333)`,
    );
  });

  it("cuts a long name inside the fence, its length in the title rather than the text", () => {
    const out = untrustedHtml("a".repeat(300));
    expect(out).toContain('title="300 characters, cut"');
    expect(out).toContain("…›");
    expect(out).not.toContain("chars)");
    expect(count(out, TAG_CLOSE)).toBe(1);
    // A name the display form holds whole is cut in the middle: the tail of an ARN is what tells two names apart.
    const arn = untrustedHtml("arn:aws:ecr:eu-west-1:123456789012:repository/storefront-php");
    expect(arn).toContain("storefront-php›");
    expect(arn).toContain("…");
  });
});
