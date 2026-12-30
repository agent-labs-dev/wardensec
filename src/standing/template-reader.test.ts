import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import {
  REGISTRY_FILE,
  registryText,
  STANDING_TEMPLATES_FILE,
  standingTemplatesFile,
} from "../../tools/gen-standing-templates.js";
import { parseStrict } from "../authority/kernel/strictjson.js";
import { RELEASE_FILES_V2 } from "../release/files.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { property, type Rand } from "../testing/rng.js";
import { DEFEND_HARD_LIMITS } from "../verifier/judge/limits.js";
import { CLAUSE_NAMES } from "../verifier/standing/clauses.js";
import { TEMPLATE_BINDER_ACTIONS } from "../verifier/standing/template-binders.js";
import { resolveTemplate, TEMPLATE_CODE_SHA256, TEMPLATE_REGISTRY } from "../verifier/standing/templates.js";
import {
  bundledSources,
  generatedRegistry,
  loadRegistry,
  readTemplate,
  TEMPLATE_CODE_FILES,
  TEMPLATE_LIMITS,
  type TemplateRead,
  templateCodeDigest,
  templateDigest,
  templateListing,
} from "./template-reader.js";

// Templates are data the signed release carries: each file reads under the strict reader, its canonical digest is the
// one pinned, and the release's listing names exactly those digests. Anything else in a template is refused by name.

const DIR = join(import.meta.dirname, "templates");
const ROOT = join(import.meta.dirname, "..", "..");
const BUNDLED_TEMPLATES = bundledSources().map((b) => ({ ...b, sha256: templateDigest(b.json) ?? "" }));
const FIRST_SET = ["T1-fresh-key", "T2-fresh-identity", "T3-escalation", "T4-console-door", "T6-trail-tamper"];

type Obj = Record<string, unknown>;
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;
const T1 = (): Obj => clone(BUNDLED_TEMPLATES[0]?.json) as Obj;
const T2 = (): Obj => clone(BUNDLED_TEMPLATES[1]?.json) as Obj;
const T3 = (): Obj => clone(BUNDLED_TEMPLATES[2]?.json) as Obj;
const T6 = (): Obj => clone(BUNDLED_TEMPLATES[4]?.json) as Obj;

function edit(base: Obj, path: readonly string[], value: unknown): Obj {
  const out = clone(base);
  let o: Obj = out;
  for (const k of path.slice(0, -1)) o = o[k] as Obj;
  const last = path[path.length - 1] as string;
  if (value === undefined) delete o[last];
  else o[last] = value;
  return out;
}

/** What a standing-order file imports without its digest: nothing here decides if, on whom or how an order acts. */
const UNPINNED_IMPORTS: Readonly<Record<string, string>> = {
  "src/authority/kernel/canon.ts": "the kernel's canonical JSON",
  "src/authority/kernel/clock.ts": "the kernel's time format",
  "src/authority/kernel/intrinsics.ts": "the kernel's UTF-8 decoder",
  "src/authority/kernel/kinds/read.ts": "the kernel's shape checks",
  "src/authority/kernel/strictjson.ts": "the kernel's strict parser",
  "src/json/parse.ts": "the shared JSON parser",
  "src/defend/words.ts": "the page's words",
  "src/standing/registry.gen.json": "holds the digest itself",
};

/** The repository files a source file loads at run time: its value imports and re-exports, and dynamic imports. */
function runtimeImports(file: string, text: string): string[] {
  const out: string[] = [];
  const add = (spec: ts.Expression | undefined) => {
    if (spec === undefined || !ts.isStringLiteralLike(spec)) throw new Error(`${file}: an import is not a literal`);
    if (spec.text.startsWith(".")) {
      out.push(posix.join(posix.dirname(file), spec.text).replace(/\.js$/, ".ts"));
    }
  };
  const visit = (n: ts.Node): void => {
    if (ts.isImportDeclaration(n)) {
      const c = n.importClause;
      const named = c?.namedBindings;
      const typesOnly =
        c?.isTypeOnly === true ||
        (c !== undefined &&
          c.name === undefined &&
          named !== undefined &&
          ts.isNamedImports(named) &&
          named.elements.every((e) => e.isTypeOnly));
      if (!typesOnly) add(n.moduleSpecifier);
    } else if (ts.isExportDeclaration(n) && n.moduleSpecifier !== undefined && !n.isTypeOnly) {
      add(n.moduleSpecifier);
    } else if (ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword) {
      add(n.arguments[0]);
    }
    ts.forEachChild(n, visit);
  };
  visit(ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true));
  return out;
}

const refused = (r: TemplateRead) => (r.ok ? "accepted" : `${r.code} ${r.at}`);

describe("the bundled templates", () => {
  it("are alpha.3's first set, each reading under the strict reader", () => {
    expect(TEMPLATE_REGISTRY.map((e) => (e.ok ? e.template.id : `${e.file}: ${e.why}`))).toEqual(FIRST_SET);
  });

  it("hold file, digest and release listing equal", () => {
    // The directory holds exactly the bundled files: none is shipped that the registry does not read.
    expect(readdirSync(DIR).sort()).toEqual(BUNDLED_TEMPLATES.map((b) => b.file).sort());
    const listing = JSON.parse(standingTemplatesFile().bytes.toString("utf8")) as {
      templates: { id: string; version: number; sha256: string }[];
    };
    expect(listing).toEqual(templateListing());
    for (const [i, b] of BUNDLED_TEMPLATES.entries()) {
      // The file on disk, read strictly (no duplicate key, no lone surrogate), is the value the zip carries.
      const parsed = parseStrict(readFileSync(join(DIR, b.file), "utf8"));
      expect(parsed.ok, b.file).toBe(true);
      if (!parsed.ok) continue;
      expect(parsed.value).toEqual(b.json);
      const digest = templateDigest(parsed.value);
      expect(digest, b.file).toBe(b.sha256);
      const read = readTemplate(parsed.value);
      expect(read.ok && `${read.template.id}.json`).toBe(b.file);
      expect(listing.templates[i]).toEqual({
        id: read.ok ? read.template.id : "",
        version: read.ok ? read.template.version : 0,
        sha256: digest,
      });
    }
  });

  it("are the registry the verifier carries, read again from the files and the code their meaning rests on", () => {
    const fresh = generatedRegistry();
    expect(JSON.parse(readFileSync(join(ROOT, REGISTRY_FILE), "utf8"))).toEqual(JSON.parse(registryText()));
    expect(TEMPLATE_CODE_SHA256).toBe(fresh.code_sha256);
    expect(TEMPLATE_CODE_SHA256).toBe(templateCodeDigest());
    expect(TEMPLATE_REGISTRY.map((e) => (e.ok ? e.sha256 : null))).toEqual(fresh.templates.map((t) => t.sha256));
  });

  it("keeps manual-plan identities equivalent but refuses them after the creator-history change", () => {
    const installedCode = "c646788e4d1bef61ab7563b0a64cfe2174b0c58dc21ac7996bbfcf1fe7923941";
    const manualPlans = [
      "3ddf3c662452855d4465777fc4586d476defaf7735eea1dff0715166aee4a5c0",
      "1d72880c624fd883e8052e3dcd6e0e19fdfb9c7ca9621ff3c525e0daec58f04c",
      "9e380639bf0ebe629a76ee6bbcd0d7ecfea06880b643faee236cf62a5837fdc7",
    ];
    const installed = BUNDLED_TEMPLATES.map((b) => ({ ...b, sha256: templateDigest(b.json, installedCode) ?? "" }));
    for (const code of manualPlans) {
      const historical = loadRegistry(installed, code);
      for (const [index, entry] of TEMPLATE_REGISTRY.entries()) {
        if (!entry.ok) throw new Error(entry.why);
        const ref = { id: entry.template.id, version: entry.template.version, sha256: installed[index]?.sha256 ?? "" };
        expect(resolveTemplate(ref, historical)).toEqual({ ok: true, template: entry.template });
        expect(resolveTemplate(ref)).toEqual({ ok: false, why: "template_changed" });
        expect(resolveTemplate({ ...ref, sha256: entry.sha256 })).toEqual({ ok: true, template: entry.template });
      }
    }
  });

  it("keep the references signed on v0.1.0, and give any other code its own", () => {
    const signed = {
      "T1-fresh-key": "50b4b02f5eced7063045eb87d72f76f0419a02f5d8c470728ea0c3d74771e6bf",
      "T2-fresh-identity": "d6de8684bd7f21f50f2b227d9c9a881dc5b60d0552b5cea25f5cc302ca9fdeda",
      "T3-escalation": "1b9d1bad2998bd8be3ffaee9b2a1ea95c387617772fae164e06f7151f123b91d",
      "T4-console-door": "e6d345b572e2dafbeaa9cb362d9a8b307de166d84f226cfabe980407d3e7e787",
      "T6-trail-tamper": "bce98fb3172abfdf6d1ef91ba27e50849a576e24263f3fbf7fd0d8fae8326b60",
    };
    const digests = (code?: string) =>
      Object.fromEntries(BUNDLED_TEMPLATES.map((b) => [b.file.replace(".json", ""), templateDigest(b.json, code)]));
    expect(digests()).toEqual(signed);
    expect(
      Object.fromEntries(TEMPLATE_REGISTRY.map((e) => (e.ok ? [e.template.id, e.sha256] : [e.file, null]))),
    ).toEqual(signed);
    expect(digests("22d40de793d361b9e27f1bd40d35d28e135261e7b5e77a1a774a6b91defc21fc")).toEqual(signed);
    const other = digests("0".repeat(64));
    for (const [id, digest] of Object.entries(signed)) expect(other[id], id).not.toBe(digest);
  });

  it("pin every runtime file under src/verifier/standing, so a new helper cannot change a signed order unseen", () => {
    const dir = "src/verifier/standing/";
    const runtime = readdirSync(join(ROOT, dir), { recursive: true, encoding: "utf8" })
      .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts") && !f.split("/").includes("__fixtures__"))
      .map((f) => `${dir}${f}`);
    expect(runtime).toContain(`${dir}firing.ts`);
    expect(TEMPLATE_CODE_FILES.filter((f) => f.startsWith(dir)).sort()).toEqual(runtime.sort());
  });

  it("pin every file those import at run time, but the few that decide nothing about an order", () => {
    const imported = new Set(
      TEMPLATE_CODE_FILES.filter((f) => f.startsWith("src/verifier/standing/")).flatMap((f) =>
        runtimeImports(f, readFileSync(join(ROOT, f), "utf8")),
      ),
    );
    expect([...imported]).toContain("src/verifier/judge/protect.ts");
    expect([...imported].filter((f) => !TEMPLATE_CODE_FILES.includes(f)).sort()).toEqual(
      Object.keys(UNPINNED_IMPORTS).sort(),
    );
    expect(new Set(TEMPLATE_CODE_FILES).size).toBe(TEMPLATE_CODE_FILES.length);
  });

  it("pin the ids the protected set matches on, which its own file reads from a helper", () => {
    expect(
      runtimeImports(
        "src/verifier/judge/protect.ts",
        readFileSync(join(ROOT, "src/verifier/judge/protect.ts"), "utf8"),
      ),
    ).toContain("src/verifier/judge/evidence.ts");
    expect(TEMPLATE_CODE_FILES).toContain("src/verifier/judge/evidence.ts");
  });

  it("tell a value import from a type import", () => {
    const text = [
      'import type { A } from "./a.js";',
      'import { type B } from "./b.js";',
      'export type { C } from "./c.js";',
      'import { type D, d } from "./d.js";',
      'export { e } from "../e.js";',
      'const f = import("./f.js");',
    ].join("\n");
    expect(runtimeImports("x/y/z.ts", text)).toEqual(["x/y/d.ts", "x/e.ts", "x/y/f.ts"]);
  });

  it.each(["src/authority/kernel/caps.ts", "src/verifier/store/slots.ts", "src/verifier/store/template-slots.ts"])(
    "pin %s, which decides a once-per-event or budget claim outside that directory",
    (file) => {
      expect(TEMPLATE_CODE_FILES).toContain(file);
    },
  );

  it("change their digest when the code their meaning rests on changes, though the template file does not", () => {
    const json = BUNDLED_TEMPLATES[0]?.json;
    const other = templateDigest(json, "0".repeat(64));
    expect(other).not.toBe(templateDigest(json));
    // Every file named is one the verifier's zip carries for the trigger, the binders, the creator rule or the evaluator.
    for (const f of ["clauses", "template-binders", "derive", "trigger", "predicate", "managed"]) {
      expect(TEMPLATE_CODE_FILES).toContain(`src/verifier/standing/${f}.ts`);
    }
    // An order signed against the old digest names a template the release does not carry under it: held.
    const t = TEMPLATE_REGISTRY[0];
    if (t === undefined || !t.ok) throw new Error("no T1");
    expect(resolveTemplate({ id: t.template.id, version: t.template.version, sha256: other ?? "" })).toEqual({
      ok: false,
      why: "template_changed",
    });
  });

  it.each([
    [
      "creator-history judgement",
      "src/rules/clauses/creation-history-evidence.ts",
      "if (g.disagrees)",
      "if (!g.disagrees)",
    ],
    ["protected set", "src/verifier/judge/protect.ts", "ids.has(pin)", "!ids.has(pin)"],
    ["intake body limit", "src/verifier/intake/store.ts", "16 * 1024 * 1024", "8 * 1024 * 1024"],
  ] as const)("refuses the old signed template reference when the %s changes", (_, input, before, after) => {
    const root = makeTempDir("warden-standing-template-");
    const t = TEMPLATE_REGISTRY[0];
    if (t?.ok !== true) throw new Error("no T1");
    const ref = { id: t.template.id, version: t.template.version, sha256: t.sha256 };
    try {
      for (const file of TEMPLATE_CODE_FILES) {
        const target = join(root, file);
        mkdirSync(dirname(target), { recursive: true });
        writeFileSync(target, readFileSync(join(ROOT, file)));
      }
      expect(templateCodeDigest(root)).toBe(TEMPLATE_CODE_SHA256);
      const source = readFileSync(join(ROOT, input), "utf8");
      const changed = source.replace(before, after);
      expect(changed).not.toBe(source);
      writeFileSync(join(root, input), changed);
      const digest = templateCodeDigest(root);
      const registry = loadRegistry(
        BUNDLED_TEMPLATES.map((b) => ({ ...b, sha256: templateDigest(b.json, digest) ?? "" })),
        digest,
      );
      expect(resolveTemplate(ref, registry)).toEqual({ ok: false, why: "template_changed" });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("ship as standing-templates.json, whose digest the signed release.json lists", () => {
    expect(RELEASE_FILES_V2 as readonly string[]).toContain(STANDING_TEMPLATES_FILE);
    const { bytes, sha256 } = standingTemplatesFile();
    expect(standingTemplatesFile().bytes.equals(bytes)).toBe(true);
    expect(sha256).toMatch(/^[0-9a-f]{64}$/);
    // Canonical JSON: no white space between tokens.
    expect(bytes.toString("utf8")).toBe(JSON.stringify(JSON.parse(bytes.toString("utf8"))));
  });

  it("keep alpha.3's rules: offspring templates never reach an existing caller; caller templates are critical", () => {
    for (const e of TEMPLATE_REGISTRY) {
      if (!e.ok) continue;
      const t = e.template;
      const caps = DEFEND_HARD_LIMITS.caps;
      if (t.reach === "offspring") {
        expect(t.bind.origin_max, t.id).toBe("never");
        expect(t.ceilings.per_hour).toBeLessThanOrEqual(caps.template_offspring_firings_per_hour.ceiling);
      } else {
        expect([t.ceilings.class_min, t.ceilings.per_hour <= caps.template_caller_firings_per_hour.ceiling]).toEqual([
          "critical",
          true,
        ]);
        expect(t.ceilings.rehearsal_min_s).toBeGreaterThanOrEqual(24 * 3600);
      }
    }
    const reach = Object.fromEntries(
      TEMPLATE_REGISTRY.flatMap((e) => (e.ok ? [[e.template.id, e.template.reach]] : [])),
    );
    expect(reach).toEqual({
      "T1-fresh-key": "offspring",
      "T2-fresh-identity": "offspring",
      "T3-escalation": "caller",
      "T4-console-door": "caller",
      "T6-trail-tamper": "caller",
    });
  });
});

describe("the strict reader", () => {
  const cases: readonly [string, Obj, string][] = [
    ["an unknown top field", edit(T1(), ["note"], "x"), "TPL_FIELD $.note"],
    ["a missing field", edit(T1(), ["ceilings"], undefined), "TPL_SCHEMA $.ceilings"],
    ["a float", edit(T1(), ["version"], 1.5), "TPL_CANON $"],
    ["an id off its grammar", edit(T1(), ["id"], "fresh key"), "TPL_SCHEMA $.id"],
    ["a version of 0", edit(T1(), ["version"], 0), "TPL_LIMIT $.version"],
    ["words outside printable ASCII", edit(T1(), ["title"], "Fresh\nkey"), "TPL_SCHEMA $.title"],
    ["words too long", edit(T1(), ["sentence"], "a".repeat(401)), "TPL_LIMIT $.sentence"],
    ["an unknown trigger field", edit(T1(), ["trigger", "narrative"], "x"), "TPL_FIELD $.trigger.narrative"],
    ["no events", edit(T1(), ["trigger", "events"], []), "TPL_SCHEMA $.trigger.events"],
    [
      "an event that is not an AWS source",
      edit(T1(), ["trigger", "events"], [{ source: "evil.example.com", name: "CreateAccessKey" }]),
      "TPL_SCHEMA $.trigger.events[0].source",
    ],
    [
      "a repeated event",
      edit(
        T1(),
        ["trigger", "events"],
        [
          { source: "iam.amazonaws.com", name: "CreateAccessKey" },
          { source: "iam.amazonaws.com", name: "CreateAccessKey" },
        ],
      ),
      "TPL_SCHEMA $.trigger.events[1]",
    ],
    [
      "a predicate reading a request parameter",
      edit(T1(), ["trigger", "where"], { eq: ["requestParameters.userName", "bob"] }),
      "TPL_WHERE $.trigger.where.eq",
    ],
    [
      "a clause outside the registry",
      edit(T1(), ["trigger", "clause"], "model_says_bad"),
      "TPL_CLAUSE $.trigger.clause",
    ],
    ["a burst of one", edit(T1(), ["trigger", "burst", "count"], 1), "TPL_LIMIT $.trigger.burst.count"],
    [
      "a burst window of a day",
      edit(T1(), ["trigger", "burst", "window_s"], 86400),
      "TPL_LIMIT $.trigger.burst.window_s",
    ],
    ["an unknown creator rule", edit(T1(), ["trigger", "creator"], "trusted"), "TPL_SCHEMA $.trigger.creator"],
    [
      "a binder and action the table does not pair",
      edit(T1(), ["bind", "targets"], [{ binder: "event.created_key", action: "aws.iam.role.fence" }]),
      "TPL_BIND $.bind.targets[0]",
    ],
    [
      "an action outside the catalogue",
      edit(T1(), ["bind", "targets"], [{ binder: "event.created_key", action: "aws.iam.access_key.delete" }]),
      "TPL_BIND $.bind.targets[0]",
    ],
    [
      "one binder twice",
      edit(
        T1(),
        ["bind", "targets"],
        [
          { binder: "event.created_key", action: "aws.iam.access_key.deactivate" },
          { binder: "event.created_key", action: "aws.iam.access_key.deactivate" },
        ],
      ),
      "TPL_BIND $.bind.targets[1]",
    ],
    [
      "an offspring template reaching the origin",
      edit(T1(), ["bind", "origin_max"], "listed"),
      "TPL_BIND $.bind.origin_max",
    ],
    [
      "an hourly ceiling past the offspring row",
      edit(T1(), ["ceilings", "per_hour"], 61),
      "TPL_LIMIT $.ceilings.per_hour",
    ],
    ["an hourly ceiling past the caller row", edit(T3(), ["ceilings", "per_hour"], 7), "TPL_LIMIT $.ceilings.per_hour"],
    ["live acts past the order row", edit(T1(), ["ceilings", "live"], 101), "TPL_LIMIT $.ceilings.live"],
    ["a box past the action's own", edit(T1(), ["ceilings", "box_s"], 72 * 3600 + 1), "TPL_LIMIT $.ceilings.box_s"],
    [
      "a caller template at standard",
      edit(T3(), ["ceilings", "class_min"], "standard"),
      "TPL_CEILING $.ceilings.class_min",
    ],
    [
      "a caller template that rehearses under a day",
      edit(T3(), ["ceilings", "rehearsal_min_s"], 3600),
      "TPL_CEILING $.ceilings.rehearsal_min_s",
    ],
    [
      "a caller's user quarantined",
      edit(T6(), ["bind", "targets"], [{ binder: "caller.user", action: "aws.iam.user.quarantine" }]),
      "TPL_BIND $.bind.targets[0]",
    ],
    [
      "a caller's role quarantined",
      edit(T6(), ["bind", "targets"], [{ binder: "caller.role", action: "aws.iam.role.quarantine" }]),
      "TPL_BIND $.bind.targets[0]",
    ],
    ["a name-reading binder without a window", edit(T2(), ["bind", "fresh_s"], undefined), "TPL_BIND $.bind.fresh_s"],
    ["a window past 15 minutes", edit(T2(), ["bind", "fresh_s"], 901), "TPL_LIMIT $.bind.fresh_s"],
    ["a window with no name to gate", edit(T1(), ["bind", "fresh_s"], 900), "TPL_FIELD $.bind.fresh_s"],
    [
      "a named user alone, without a window",
      edit(
        edit(T2(), ["bind", "targets"], [{ binder: "event.named_user", action: "aws.iam.user.quarantine" }]),
        ["bind", "fresh_s"],
        undefined,
      ),
      "TPL_BIND $.bind.fresh_s",
    ],
    [
      "a caller template with no rule for what is unusual",
      edit(T3(), ["trigger", "unusual"], undefined),
      "TPL_SCHEMA $.trigger.unusual",
    ],
    [
      "an offspring template with a caller rule",
      edit(T1(), ["trigger", "unusual"], { history: "grant", signals: ["new_network"], min: 1 }),
      "TPL_FIELD $.trigger.unusual",
    ],
    [
      "a caller rule asking for no signal",
      edit(T3(), ["trigger", "unusual", "min"], 0),
      "TPL_LIMIT $.trigger.unusual.min",
    ],
    [
      "a caller rule asking for more signals than it lists",
      edit(T3(), ["trigger", "unusual", "min"], 3),
      "TPL_LIMIT $.trigger.unusual.min",
    ],
    [
      "a caller rule with an unknown signal",
      edit(T3(), ["trigger", "unusual", "signals"], ["model_says_odd"]),
      "TPL_SCHEMA $.trigger.unusual.signals[0]",
    ],
    [
      "a caller rule listing one signal twice",
      edit(T3(), ["trigger", "unusual", "signals"], ["new_network", "new_network"]),
      "TPL_SCHEMA $.trigger.unusual.signals",
    ],
    [
      "a caller rule with an unknown history",
      edit(T3(), ["trigger", "unusual", "history"], "anything"),
      "TPL_SCHEMA $.trigger.unusual.history",
    ],
    [
      "a caller rule on a template that takes any caller",
      edit(T6(), ["trigger", "unusual"], { history: "grant", signals: ["new_network"], min: 1 }),
      "TPL_FIELD $.trigger.unusual",
    ],
    [
      "a caller template taking any caller with no clause",
      edit(T6(), ["trigger", "clause"], undefined),
      "TPL_CLAUSE $.trigger.clause",
    ],
  ];
  for (const [what, json, want] of cases) {
    it(`refuses ${what}`, () => expect(refused(readTemplate(json))).toBe(want));
  }

  it("reads what a template reaches from the binder table: a name alone is offspring behind the freshness gate", () => {
    const named = readTemplate(
      edit(T2(), ["bind", "targets"], [{ binder: "event.named_user", action: "aws.iam.user.quarantine" }]),
    );
    expect(named).toMatchObject({ ok: true, template: { reach: "offspring", bind: { fresh_s: 900 } } });
    const fenced = readTemplate(
      edit(T6(), ["bind", "targets"], [{ binder: "caller.user", action: "aws.iam.user.fence" }]),
    );
    expect(fenced).toMatchObject({ ok: true, template: { reach: "caller" } });
    // The bundled templates name a window exactly where a binder reads a name, and say what makes a caller unusual.
    const of = (id: string) => TEMPLATE_REGISTRY.flatMap((e) => (e.ok && e.template.id === id ? [e.template] : []))[0];
    expect([of("T1-fresh-key")?.bind.fresh_s, of("T2-fresh-identity")?.bind.fresh_s]).toEqual([null, 900]);
    expect(of("T3-escalation")?.trigger.unusual).toEqual({
      history: "grant",
      signals: ["new_network", "human_without_mfa"],
      min: 1,
    });
    expect(of("T4-console-door")?.trigger.unusual).toMatchObject({ history: "door", min: 1 });
    expect(of("T6-trail-tamper")?.trigger).toMatchObject({ creator: "any", unusual: null, clause: "trail_tamper" });
  });

  it("accepts the role quarantine's box only up to its 24 hours", () => {
    const t2 = clone(BUNDLED_TEMPLATES[1]?.json) as Obj;
    expect(readTemplate(edit(t2, ["ceilings", "box_s"], 24 * 3600)).ok).toBe(true);
    expect(refused(readTemplate(edit(t2, ["ceilings", "box_s"], 24 * 3600 + 1)))).toBe("TPL_LIMIT $.ceilings.box_s");
  });

  it("never throws, and accepts nothing outside its limits (fuzz)", () => {
    const leaves: unknown[] = [null, true, false, 0, 1, -1, 2, 61, 86400, 1e9, "", "x", "never", "listed", [], {}, [1]];
    const mutate = (rand: Rand, v: unknown, depth: number): unknown => {
      if (rand.chance(0.15) || depth > 5) return rand.pick(leaves);
      if (Array.isArray(v)) return v.map((x) => (rand.chance(0.3) ? mutate(rand, x, depth + 1) : x));
      if (typeof v === "object" && v !== null) {
        const o: Obj = {};
        for (const [k, x] of Object.entries(v)) {
          if (rand.chance(0.05)) continue;
          o[rand.chance(0.03) ? `${k}_x` : k] = rand.chance(0.3) ? mutate(rand, x, depth + 1) : x;
        }
        return o;
      }
      return rand.chance(0.5) ? rand.pick(leaves) : v;
    };
    property({ seed: 0x7e3b1a7e, runs: 3000 }, (rand) => {
      const base = clone(rand.pick(BUNDLED_TEMPLATES).json);
      const r = readTemplate(mutate(rand, base, 0));
      if (!r.ok) return;
      const t = r.template;
      expect(t.trigger.clause === null || CLAUSE_NAMES.includes(t.trigger.clause)).toBe(true);
      for (const b of t.bind.targets) {
        expect(TEMPLATE_BINDER_ACTIONS[b.binder] as readonly string[]).toContain(b.action);
      }
      const caps = DEFEND_HARD_LIMITS.caps;
      const row =
        t.reach === "caller" ? caps.template_caller_firings_per_hour : caps.template_offspring_firings_per_hour;
      expect(t.ceilings.per_hour).toBeLessThanOrEqual(row.ceiling);
      expect(t.ceilings.per_activation).toBeLessThanOrEqual(TEMPLATE_LIMITS.per_activation);
      if (t.reach === "offspring") expect(t.bind.origin_max).toBe("never");
      else expect(t.ceilings.class_min).toBe("critical");
      // A name never acts without its window; an existing caller is never quarantined, and is unusual only by its
      // own rule (more than one signal) or, under `any`, by a clause.
      const fresh = t.bind.targets.some((b) =>
        ["event.named_user", "event.named_role", "event.created_login_profile"].includes(b.binder),
      );
      expect(t.bind.fresh_s !== null).toBe(fresh);
      if (t.bind.fresh_s !== null) expect(t.bind.fresh_s).toBeLessThanOrEqual(900);
      for (const b of t.bind.targets) {
        if (b.binder.startsWith("caller.")) expect(b.action).not.toMatch(/quarantine/);
      }
      if (t.reach === "caller" && t.trigger.creator === "unusual")
        expect(t.trigger.unusual?.min).toBeGreaterThanOrEqual(1);
      if (t.reach === "caller" && t.trigger.creator === "any") expect(t.trigger.clause).not.toBeNull();
    });
  });
});

describe("the registry", () => {
  const ref = (i: number) => {
    const e = TEMPLATE_REGISTRY[i];
    if (e === undefined || !e.ok) throw new Error("fixture");
    return { id: e.template.id, version: e.template.version, sha256: e.sha256 };
  };

  it("resolves an order's template only by its exact id, version and digest", () => {
    expect(resolveTemplate(ref(0))).toMatchObject({ ok: true, template: { id: "T1-fresh-key" } });
    expect(resolveTemplate({ ...ref(0), sha256: "0".repeat(64) })).toEqual({ ok: false, why: "template_changed" });
    expect(resolveTemplate({ ...ref(0), version: 2 })).toEqual({ ok: false, why: "template_changed" });
    expect(resolveTemplate({ ...ref(0), id: "T9-unknown" })).toEqual({ ok: false, why: "template_unknown" });
  });

  it("fires nothing from a bundled template that does not read or is not its pin, and says why", () => {
    const [b1, b2, b3] = BUNDLED_TEMPLATES as [
      (typeof BUNDLED_TEMPLATES)[0],
      (typeof BUNDLED_TEMPLATES)[0],
      (typeof BUNDLED_TEMPLATES)[0],
    ];
    const reg = loadRegistry([
      { ...b1, json: edit(b1.json as Obj, ["trigger", "clause"], "unknown") },
      { ...b2, sha256: "0".repeat(64) },
      b3,
      { ...b3, file: "T3-escalation-copy.json" },
    ]);
    expect(reg.map((e) => (e.ok ? "ok" : `${e.why} ${e.code ?? ""}`.trim()))).toEqual([
      "unreadable TPL_CLAUSE",
      "digest_differs",
      "ok",
      "unreadable TPL_SCHEMA",
    ]);
    expect(resolveTemplate(ref(0), reg)).toEqual({ ok: false, why: "template_unreadable" });
    expect(resolveTemplate(ref(1), reg)).toEqual({ ok: false, why: "template_unreadable" });
    expect(resolveTemplate(ref(2), reg)).toMatchObject({ ok: true });
    expect(() => templateListing(reg)).toThrow(/does not read/);
    // Two files with one id and version name neither.
    const twice = loadRegistry([b3, b3]);
    expect(twice.map((e) => (e.ok ? "ok" : e.why))).toEqual(["duplicate", "duplicate"]);
  });
});
