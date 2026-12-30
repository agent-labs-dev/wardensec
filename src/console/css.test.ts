import { describe, expect, it } from "vitest";
import { CONSOLE_CSS } from "./css.js";
import { CASE_CSS } from "./css-case.js";
import { NOW_CSS } from "./css-now.js";
import { PLAN_CSS } from "./css-plan.js";

// the Now state block's own rules. Every class the state draws is styled, its new rules spend tokens only, and none of
// them paints a role colour: red reaches the state only through .now-ember, and brass and the light have their own
// selectors (below).

function rules(css: string): { selector: string; body: string }[] {
  const flat = css.replace(/@media[^{]*\{((?:[^{}]*\{[^{}]*\})*)\s*\}/g, "$1");
  return [...flat.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map((m) => ({
    selector: (m[1] ?? "").trim(),
    body: m[2] ?? "",
  }));
}

// The served stylesheet is the console's rules and then the response panel's (html.ts).
const ALL = rules(`${CONSOLE_CSS}\n${PLAN_CSS}`);
// The same rules with the comments that lead a rule taken off its selector, and the print and contrast :root kept apart.
const BARE = ALL.map((r) => ({ selector: r.selector.replace(/\/\*[\s\S]*?\*\//g, "").trim(), body: r.body }));
const rule = (sel: string) => BARE.find((r) => r.selector.split(",").some((x) => x.trim() === sel));
it.each(["password", "date", "datetime-local", "search"])(
  "styles %s fields and their keyboard focus like text fields",
  (type) => {
    const selector = `input[type=${type}]`;
    expect(rule(selector)?.body).toBe(rule("input[type=text]")?.body);
    expect(rule(`${selector}:focus-visible`)?.body).toContain("outline:2px solid var(--focus)");
    if (type !== "search") {
      expect(BARE.some((r) => r.selector.split(",").includes(selector) && r.body.includes("max-width:48ch"))).toBe(
        true,
      );
    }
  },
);

it("sets a field's name apart from its help text, and keeps a refused field's edge in caution", () => {
  expect(rule("label")?.body).toContain("font-weight:var(--w-semibold);color:var(--fg-1)");
  expect(rule("label:has(input[type=checkbox])")?.body).toContain("font-weight:var(--w-regular)");
  expect(rule("p.hint")?.body).toContain("color:var(--fg-3)");
  expect(rule("main [aria-invalid=true]")?.body).toBe("border-color:var(--warn)");
});
it("sets the six check words in rows of three, as the signing page does", () => {
  expect(rule("ol.check-words")?.body).toContain("display:grid;grid-template-columns:repeat(3,");
});

const ROOT = BARE.find((r) => r.selector === ":root" && r.body.includes("--wd-bg:#"));
const NEW = ["h1.band-count", ".band-quiet", ".band-related", ".blind-lines"];

describe("the Now state block's styles", () => {
  it("styles every element the state block draws for Blinded, related bands and a quiet case", () => {
    for (const cls of [...NEW, ".band-related li", ".blind-lines li", ".band-count", ".now-ember"]) {
      expect(
        ALL.some((r) => r.selector.split(",").some((x) => x.trim() === cls)),
        cls,
      ).toBe(true);
    }
  });

  it("spends tokens only, and never paints a role color on the new classes", () => {
    const mine = ALL.filter((r) => NEW.some((n) => r.selector.includes(n.replace(/^h1/, ""))));
    expect(mine.length).toBeGreaterThanOrEqual(NEW.length);
    for (const r of mine) {
      expect(r.body, r.selector).not.toMatch(/#[0-9a-f]{3,8}\b|rgb\(|hsl\(/i);
      expect(r.body, r.selector).not.toMatch(/--(attack|signed|live|wd-attack|wd-seal|wd-light|wd-gate)/);
    }
  });

  it("draws lining figures from the root, so the serif's 1 never reads as I", () => {
    expect(ROOT?.body).toContain("font-variant-numeric:lining-nums");
    // A "font:" shorthand resets both numeric settings on every heading that sets one, so the lnum feature is held on
    // every element over any shorthand, and nothing else sets features.
    expect(BARE.find((r) => r.selector === "*" && r.body.includes("font-feature"))?.body).toBe(
      'font-feature-settings:"lnum" 1 !important',
    );
    expect(BARE.filter((r) => r.body.includes("font-feature-settings"))).toHaveLength(1);
    // Columns that align keep tabular figures on top of it.
    expect(rule(".num")?.body).toContain("tabular-nums");
  });

  it("labels Home in sans 13/600 sentence case, never shouted mono capitals", () => {
    for (const sel of [".cap", ".band-grid dt", ".item .when", ".feed-item .job", ".band-top"]) {
      const body = rule(sel)?.body ?? "";
      expect(body, sel).toContain("var(--sans)");
      expect(body, sel).not.toContain("var(--mono)");
      expect(body, sel).not.toContain("uppercase");
    }
  });

  it("keeps every focus ring on --focus, the attack band's included", () => {
    expect(ROOT?.body).toContain("--focus:var(--wd-focus)");
    expect(rule(":focus-visible")?.body).toContain("outline:2px solid var(--focus)");
    expect(rule(".attack-strip :focus-visible")?.body).toBe("outline-color:var(--wd-focus)");
    // The attack card is dark, so its ring stays Paper like everywhere else.
    expect(rule(".now-ember :focus-visible")).toBeUndefined();
    for (const r of BARE.filter((x) => x.selector.includes(":focus-visible"))) {
      expect(r.body, r.selector).not.toMatch(/var\(--(attack|signed|live)/);
    }
  });

  // Where a role colour may appear. A rule is read per selector: every selector of a rule that spends the token must be
  // on the list.
  const spenders = (token: RegExp) =>
    BARE.filter((r) => !r.selector.startsWith("@") && token.test(r.body)).flatMap((r) =>
      r.selector.split(",").map((x) => ({ sel: x.trim(), body: r.body })),
    );
  const NOT_ROOT = (r: { sel: string }) => r.sel !== ":root";

  it("paints red only on an attack: the strip, the Now band, the case bar, rows and lines, and the rail's pill", () => {
    const ATTACK = ["attack-strip", "now-ember", "case-attack", "health-under-attack"];
    const users = spenders(/var\(--(attack|attack-fill|attack-line|wd-attack|wd-attack-fill|wd-attack-line)\)/).filter(
      NOT_ROOT,
    );
    for (const u of users)
      expect(
        ATTACK.some((a) => u.sel.includes(a)),
        `red on ${u.sel}`,
      ).toBe(true);
    for (const a of ATTACK)
      expect(
        users.some((u) => u.sel.includes(a)),
        a,
      ).toBe(true);
    // The band and the strip carry the fill, the 6px rule and the eyebrow; nothing else about them is red.
    expect(rule(".now-ember")?.body).toMatch(/background:var\(--attack-fill\)/);
    expect(rule(".now-ember")?.body).toMatch(/border-left:6px solid var\(--attack-line\)/);
    expect(rule(".now-ember")?.body).not.toContain("background:var(--wd-attack)");
    expect(rule(".attack-strip")?.body).toMatch(/border-left:6px solid var\(--attack-line\)/);
    expect(rule(".now-ember .band-eyebrow")?.body).toContain("color:var(--attack)");
    expect(rule(".case-bar.case-attack")?.body).toContain("background:var(--attack-fill)");
    // An attack in the list of cases has the attack's ground, as on Home, so it stands out from a critical problem.
    expect(rule("li.case-row.case-attack")?.body).toBe("border-color:var(--attack-line);background:var(--attack-fill)");
    // The plan's line and the head of the case were a thin line and no red at all. They are now the same band as Home's.
    for (const band of [".case-line.case-attack", ".cc-headline.case-attack"]) {
      expect(rule(band)?.body, band).toContain("border-left:6px solid var(--attack-line)");
      expect(rule(band)?.body, band).toContain("background:var(--attack-fill)");
    }
    expect(rule(".health-under-attack")?.body).toContain("color:var(--attack)");
    // Blinded is not an attack: it keeps a caution outline.
    expect(rule(".case-bar.case-blind")?.body).toBe("border-color:var(--wd-caution)");
    expect(rule("li.case-row.case-blind")?.body).toBe("border-color:var(--wd-caution)");
    expect(rule(".now-ember:not(.attack)")?.body).toContain("border-left-color:var(--wd-caution)");
  });

  it("paints brass only on what is signed or held", () => {
    const SIGNED = [
      ".health-contained",
      ".plan-signed",
      ".plan[data-plan-state=signed] .plan-seal",
      ".plan[data-plan-state=signed] .plan-seal-lede",
      ".case-contained",
      ".clock-contained",
      ".ln-held",
      ".ln-edge-held",
      ".ln-count-held",
      ".mark-held",
      ".actor-held",
      ".seal",
      ".seals",
      ".seal-words",
      ".seal-label",
      ".sigil .seal",
      ".sigil-svg",
      ".before-passkeys .check-seal",
      ".before-passkeys ol.check-words",
    ];
    const users = spenders(/var\(--(signed|wd-seal|wd-seal-strong)\)/).filter(NOT_ROOT);
    for (const u of users)
      expect(
        SIGNED.some((a) => u.sel.includes(a)),
        `brass on ${u.sel}`,
      ).toBe(true);
    for (const a of [
      ".health-contained",
      ".plan-signed",
      ".plan[data-plan-state=signed] .plan-seal",
      ".case-contained",
      ".clock-contained",
      ".ln-held",
      ".mark-held",
      ".actor-held",
    ]) {
      expect(
        users.some((u) => u.sel.includes(a)),
        a,
      ).toBe(true);
    }
    // An unsigned plan's sign box is neutral: its rule and its sentence turn brass only under a signed plan.
    expect(rule(".plan-seal")?.body).not.toMatch(/--signed|--wd-seal/);
    expect(rule(".plan-seal")?.body).toContain("border-left:2px solid var(--line-3)");
    expect(rule(".plan-seal-lede")?.body).toBe("color:var(--fg-1)");
    // Waiting is not held: the step states stay neutral.
    expect(users.some((u) => u.sel.includes("step-held"))).toBe(false);
  });

  it("writes the response panel's and the page sheets' colors as tokens only", () => {
    for (const css of [PLAN_CSS, NOW_CSS, CASE_CSS]) {
      expect(css).not.toMatch(
        /#[0-9A-Fa-f]{3,8}\b|\brgba?\(|\bhsla?\(|--(char|soot|cinder|edge|ash|stone|bone|ember)\b/,
      );
    }
  });

  it("spends the light nowhere: the gate is cut out of the mark, never lit by state", () => {
    expect(
      spenders(/var\(--(live|wd-light|wd-gate)\)/)
        .filter(NOT_ROOT)
        .map((u) => u.sel),
    ).toEqual([]);
  });

  it("spends the action color on buttons and the focus ring only", () => {
    for (const u of spenders(/var\(--wd-(action|on-action|action-hover)\)/).filter(NOT_ROOT)) {
      // The link to a plan's signature on Needs you is a sign button too (its address ends in /sign).
      expect(/button|\.sign\b|\/sign"\]|:focus-visible/.test(u.sel), `action color on ${u.sel}`).toBe(true);
    }
    expect(rule("button.primary")?.body).toContain("background:var(--wd-action)");
    expect(rule("button.primary:hover")?.body).toContain("background:var(--wd-action-hover)");
    expect(rule(".now-ember .button.sign")).toBe(rule("button.primary"));
    expect(rule(".now-ember .button.sign[data-coached]")?.body).toContain("outline:2px solid var(--wd-focus)");
  });

  it("draws needs-attention in caution, and critical in its own red mark that never fills a ground", () => {
    expect(rule(".health-failing")?.body).toContain("var(--wd-caution)");
    expect(rule(".health-unknown")?.body).toContain("var(--wd-caution)");
    expect(rule(".tag.tag-critical")?.body).toContain("border-color:var(--sev-critical)");
    expect(rule(".sev.sev-critical")?.body).toContain("border-color:var(--sev-critical)");
    expect(ROOT?.body).toContain("--sev-critical:var(--wd-critical)");
    expect(ROOT?.body).toContain("--sev-high:var(--wd-caution)");
    // The red of a critical problem is a bar, a word or an outline. Only an attack has a red ground.
    for (const r of BARE)
      if (/background(-color)?:[^;]*--(wd-critical|sev-critical)\b/.test(r.body)) expect(r.selector).toBe("never");
    for (const r of BARE)
      if (/background(-color)?:[^;]*--sev-mark-critical\b/.test(r.body))
        for (const s of r.selector.split(",")) expect(s, s).toMatch(/::before$|\.rail$|\.sevbar|\bi$|rect|\.seg/);
    // One Critical tag reads the same inside an attack band as anywhere else on the page.
    const crit = BARE.filter(
      (r) => /\.(sev\.sev|tag\.tag)-critical\b/.test(r.selector) && /(^|;)(border-)?color:/.test(r.body),
    );
    expect(crit.map((r) => r.selector)).toEqual(
      expect.arrayContaining([
        expect.stringContaining(".sev.sev-critical"),
        expect.stringContaining(".tag.tag-critical"),
      ]),
    );
    expect(CASE_CSS).not.toMatch(/\.case-(attack|blind)[^{]*\.sev/);
    for (const r of crit) expect(r.body, r.selector).toMatch(/color:var\(--sev-critical\)/);
    for (const r of crit) expect(r.body, r.selector).not.toMatch(/var\(--(wd-)?attack/);
  });

  it("draws a resource under a rule heading flush left, with no empty severity slot before it", () => {
    expect(rule(".row[data-titled] .sev")?.body).toContain("display:none");
    expect(rule(".row[data-titled]")?.body).toContain("grid-template-columns:var(--cols-t)");
    expect(rule(".row[data-titled] .rail")?.body).toContain("order:-2");
    expect(rule(".row[data-titled] .title")?.body).toContain("order:-1");
    // At every width the titled grid is the list's grid less the severity slot, with the resource right after the rail.
    const defs = [...CONSOLE_CSS.matchAll(/--cols:([^;]+);--cols-t:([^;}]+)[;}]/g)];
    expect(defs.length).toBe(5);
    for (const [, cols, titled] of defs) {
      const c = (cols ?? "").trim().split(/\s+(?![^(]*\))/);
      const t = (titled ?? "").trim().split(/\s+(?![^(]*\))/);
      expect(t.length, titled).toBe(c.length - 1);
      expect(t[1], titled).toBe("minmax(0,1fr)");
      expect([...t].sort(), titled).toEqual(c.filter((x, i) => !(i === 1 && x === "80px")).sort());
    }
  });

  it("breaks text copied from an account and mono hashes anywhere, so a phone never scrolls sideways", () => {
    expect(rule("bdi.untrusted")?.body).toContain("overflow-wrap:anywhere");
    expect(rule(".mono")?.body).toContain("overflow-wrap:anywhere");
  });

  it("sticks every bar under a sticky banner, not behind it", () => {
    const bars = [".sidebar", ".pagehead", ".filterbar", ".panel", "nav.toc", ".list-head", ".group"];
    for (const sel of [...bars, ".install-head", ".install-pages"]) {
      const sticky = BARE.find((r) => r.selector === sel && r.body.includes("position:sticky"))?.body ?? "";
      expect(sticky, sel).toMatch(/top:[^;]*var\(--banner-h,0px\)|top:var\(--stick/);
    }
    expect(rule(".flush")?.body).toContain("var(--banner-h,0px)");
  });

  it("fits the rail to the window under the demo banner and scrolls it inside itself", () => {
    const rail = BARE.find((r) => r.selector === ".sidebar" && r.body.includes("position:sticky"))?.body ?? "";
    expect(rail).toContain("height:calc(100vh - var(--banner-h,0px))");
    expect(rail).toContain("overflow-y:auto");
  });

  it("puts the first line under attack in the shared heading face, as the page's one h1", () => {
    const h1 = rule("h1");
    expect(h1?.body).toContain("var(--sans)");
    expect(rule(".band-head")).toBe(h1);
  });

  it("draws two weights, 400 to 600, and never the browser's bold", () => {
    const css = `${CONSOLE_CSS}\n${PLAN_CSS}`;
    // Every weight is one of the three tokens; no rule spells a number, "bold" or "bolder".
    expect(css).not.toMatch(/font-weight:\s*(?!var\(--w-(regular|semibold)\))[^;}]+/);
    expect(css).not.toMatch(/font:\s*(\d{3}|bold)\b/);
    // The elements a browser draws at 700 by itself are held to the semibold token.
    for (const sel of ["b", "strong", "h4", "h5", "h6"]) expect(rule(sel)?.body, sel).toContain("var(--w-semibold)");
    expect(rule("th")?.body).toContain("font-weight:var(--w-semibold)");
  });

  it("keeps the skip link above the demo banner when it takes focus", () => {
    expect(rule(".skip")?.body).toMatch(/z-index:(\d+)/);
    expect(Number(/z-index:(\d+)/.exec(rule(".skip")?.body ?? "")?.[1])).toBeGreaterThan(50);
  });
});

describe("the console's layout at a phone and a wide screen", () => {
  // The raw stylesheet keeps its media blocks, so a phone rule is read inside the block it belongs to.
  const block = (media: string): string => {
    const out: string[] = [];
    let at = CONSOLE_CSS.indexOf(`@media ${media}{`);
    while (at >= 0) {
      let depth = 0;
      let i = CONSOLE_CSS.indexOf("{", at);
      const start = i + 1;
      for (; i < CONSOLE_CSS.length; i++) {
        if (CONSOLE_CSS[i] === "{") depth++;
        if (CONSOLE_CSS[i] === "}" && --depth === 0) break;
      }
      out.push(CONSOLE_CSS.slice(start, i));
      at = CONSOLE_CSS.indexOf(`@media ${media}{`, i);
    }
    return out.join("\n");
  };

  it("bleeds the Install section links by main's own side padding, which a phone narrows", () => {
    const install = rule("nav.install-links")?.body ?? "";
    expect(install).toContain("margin:0 calc(-1 * var(--gutter");
    expect(install).toContain("padding:var(--s-2) var(--gutter");
    const mains = BARE.filter((r) => r.selector === "main" && r.body.includes("--gutter"));
    expect(mains.map((r) => /--gutter:([^;]+)/.exec(r.body)?.[1])).toEqual(["var(--s-6)", "var(--s-4)"]);
    for (const m of mains) expect(m.body).toMatch(/padding:var\(--s-\d+\) var\(--gutter\)/);
    expect(block("(max-width:720px)")).toContain("main{--gutter:var(--s-4)");
  });

  it("sets a stacked table's caption as a line above its rows, not a one-word column", () => {
    expect(block("(max-width:640px)")).toContain("main table:not(.keep-grid) caption{display:block");
  });

  it("stacks each setting on a phone under its own line, with 12 px of room above and below", () => {
    const phone = block("(max-width:640px)");
    const apart = "padding:var(--s-3) 0;border-top:var(--hairline) solid var(--line-1)";
    expect(phone).toContain(`main table.setting-rows tbody tr{${apart}`);
    const row = /main \.settings-index li\{([^}]*)\}/.exec(phone)?.[1] ?? "";
    expect(row).toContain(apart);
    expect(row).toContain("grid-template-columns:minmax(0,1fr)");
  });

  it("keeps a Vulnerabilities row's own link on one line, in a cell only as wide as it", () => {
    // Only where the table is a table: a stacked cell is a block as wide as its row, never a 1% box.
    const wide = /\.vtbl td\[data-label=""\]\{([^}]*)\}/.exec(block("(min-width:641px)"))?.[1] ?? "";
    expect(wide).toContain("white-space:nowrap");
    expect(wide).toContain("width:1%");
    expect(CONSOLE_CSS.split('.vtbl td[data-label=""]{')).toHaveLength(2);
  });

  it("puts a gap between a button and the link beside it, and wraps the link whole", () => {
    const row = rule(".defend-access")?.body ?? "";
    expect(row).toContain("display:flex");
    expect(row).toContain("flex-wrap:wrap");
    expect(row).toContain("gap:var(--s-3)");
  });

  it("shows a finding's title on two lines and its place and age under it on a phone, never dropped", () => {
    const phone = block("(max-width:760px)");
    expect(phone).toContain(".list .row>.title{");
    expect(phone).toMatch(/\.list \.row>\.title\{[^}]*white-space:normal[^}]*-webkit-line-clamp:2/);
    expect(phone).toMatch(/\.list \.row>\.c-where\{display:block;grid-column:3;grid-row:2/);
    expect(phone).toMatch(/\.list \.row>\.c-age\{display:block;grid-column:4;grid-row:2/);
    expect(phone).toMatch(/\.list \.rule \.rule-t\{white-space:normal/);
  });

  it("drops the Findings list's State heading with its column, so no heading sits over the wrong column", () => {
    expect(block("(max-width:900px)")).toContain(".list .c-state,.list-head>:nth-child(3){display:none}");
  });

  it("keeps the Held heading visible over its fixed-width column", () => {
    const held = rule(".list-head>.c-held")?.body ?? "";
    expect(held).not.toContain("clip-path:inset(50%)");
    expect(held).not.toContain("display:none");
    // Every heading in the row is in the row's own face, the Resource heading too.
    expect(rule(".list-head>.c-res")?.body).toBe("font-family:inherit");
  });

  it("lets the Rules table scroll inside itself between a phone and a wide screen, never the page", () => {
    expect(block("(min-width:641px) and (max-width:1100px)")).toContain(
      "main table.rules{display:block;overflow-x:auto;max-width:100%}",
    );
  });

  it("lets the tables of figures behind the Install sparklines scroll inside their card, keeping their grid", () => {
    expect(rule(".scroll")?.body).toContain("overflow-x:auto");
    expect(rule("table.slo-days td")?.body).toContain("white-space:nowrap");
  });

  it("keeps a resource name in a findings row on one line on a wide screen, and lets it wrap on a phone", () => {
    expect(rule(".row bdi.untrusted code.estate-name")?.body).toBe("white-space:nowrap");
    expect(block("(max-width:760px)")).toContain(".list .row>.title code.estate-name{white-space:normal}");
  });

  it("keeps the page's name and Sign out on the header's first row on a phone, on every page", () => {
    const phone = block("(max-width:720px)");
    expect(phone).toContain(".head-right{display:contents}");
    expect(phone).toContain(".head-right>.signout{order:1;flex:none;margin-left:auto}");
    expect(phone).not.toContain(".head-right>.signout{flex:1 1 100%}");
  });

  it("keeps a cluster's name and region on one line on a wide screen only", () => {
    expect(block("(min-width:641px)")).toContain(
      "table.clusters td:nth-child(1),table.clusters td:nth-child(1) code.estate-name,table.clusters td:nth-child(3){white-space:nowrap}",
    );
  });

  it("sets the case decision form's review button one step under the note box", () => {
    expect(CASE_CSS).toContain("#decide form>p:last-child{margin:var(--s-3) 0 0}");
  });

  it("styles the Install detail fold as one card whose blocks are sections inside it", () => {
    expect(rule("details.card")?.body).toContain("border:var(--hairline) solid var(--line-1)");
    expect(rule("details.health-detail>section.card")?.body).toContain("border:0");
  });

  it("wraps only suggested questions inside the chat grid", () => {
    expect(rule('.grid[action="/chat"]>button[name=q]')?.body).toContain(
      "min-width:0;white-space:normal;overflow-wrap:break-word",
    );
    expect(rule("button")?.body).toContain("white-space:nowrap");
    expect(rule(".grid button")).toBeUndefined();
  });

  it("reserves a separate column for Copy in snippets and inline commands", () => {
    for (const selector of [".command-snippet pre.panel-head", ".terminal-command:has(>button[data-copy])"]) {
      const layout = rule(selector)?.body;
      expect(layout).toContain("display:grid;grid-template-columns:minmax(0,1fr) max-content");
      expect(layout).toContain("gap:var(--s-2)");
    }
    expect(rule(".command-snippet pre.panel-head>code")?.body).toContain("white-space:pre-wrap;overflow-wrap:anywhere");
    expect(rule(".terminal-command>.muted")?.body).toContain("grid-column:1/-1");
  });

  it("lets pinned terminal commands wrap inside list items and table cells at every width", () => {
    const cmd = rule(".terminal-command code")?.body ?? "";
    expect(cmd).toContain("white-space:normal");
    expect(cmd).toContain("overflow-wrap:anywhere");
  });
});

describe("Install › Parameters at a wide screen", () => {
  it("gives the stack column room for its longest name, breaks it rather than spill, and keeps a gutter between columns", () => {
    expect(CONSOLE_CSS).toContain("table.params td,table.params th{overflow-wrap:anywhere;padding-right:var(--s-4)}");
    const width = (n: number) =>
      Number(new RegExp(`table\\.params thead th:nth-child\\(${n}\\)\\{width:(\\d+)%\\}`).exec(CONSOLE_CSS)?.[1]);
    expect(width(2)).toBeGreaterThanOrEqual(10);
    expect([1, 2, 3, 4].map(width).reduce((a, b) => a + b, 0)).toBe(100);
  });

  it("keeps hidden copy inputs collapsed over input[type=text] and anchored inside table.params cells", () => {
    const sr = rule("input[type=text].sr-only")?.body ?? "";
    expect(sr).toContain("position:absolute");
    expect(sr).toContain("width:1px");
    expect(sr).toContain("height:1px");
    expect(sr).toContain("min-height:0");
    expect(sr).toContain("padding:0");
    expect(sr).toContain("border:0");
    const bodyOf = (sel: string) =>
      BARE.filter((r) => r.selector.split(",").some((x) => x.trim() === sel))
        .map((r) => r.body)
        .join(";");
    expect(bodyOf("table.params td")).toContain("position:relative");
    expect(bodyOf("table.release-now td")).toContain("position:relative");
  });
});

it("keeps controls intact while allowing command and support text to wrap", () => {
  const global = BARE.find(({ selector }) => selector === "button,.button");
  expect(global?.body).toContain("white-space:nowrap;overflow-wrap:normal");
  expect(global?.body).not.toContain("overflow-wrap:anywhere");
  for (const selector of [".panel-head>code", ".support-code>code"]) {
    expect(rule(selector)?.body, selector).toContain("flex:1 1 auto;min-width:0;overflow-wrap:anywhere");
  }
  for (const selector of [".panel-head>button", ".terminal-command>button", ".support-code>button"]) {
    expect(rule(selector)?.body, selector).toContain("flex:0 0 auto;white-space:nowrap;overflow-wrap:normal");
  }
  for (const container of [".vactions", ".filterbar", ".chips"]) {
    for (const button of ["button", ".button"]) {
      expect(rule(`${container} ${button}`)?.body).toContain("flex-shrink:0");
    }
  }
  expect(rule(".param-link")?.body).toBe("white-space:nowrap;overflow-wrap:normal;word-break:normal");
  expect(CONSOLE_CSS).toContain("@media (min-width:641px){table td:has(>.param-link){width:1%;white-space:nowrap}}");
});
