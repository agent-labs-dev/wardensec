import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  buildConfusables,
  CONFUSABLE_SOURCES,
  readReservedPrefixes,
  renderConfusables,
} from "../../tools/gen-confusables.js";
import { loadPinnedPsl } from "../model/psl.js";
import { CONFUSABLE_PAIRS, RESERVED_PREFIXES } from "./confusables.generated.js";
import {
  boundedDistance,
  classifyNames,
  editBudget,
  NAME_FORM_PRECEDENCE,
  NAMEFORM_OPS_PER_RUN,
  NameCorpus,
  type NameEntry,
  NameForm,
  nameFormOf,
  skeleton,
} from "./nameform.js";
import { nameShape } from "./untrusted.js";

const psl = loadPinnedPsl();
const form = (name: string) => nameFormOf(name, { psl });
const fresh = (name: string, creator = "p/creator"): NameEntry => ({ name, new: true, creator });
const old = (name: string): NameEntry => ({ name, new: false });

describe("baked tables", () => {
  it("the committed confusables module is a fresh generation of its sources and data/reserved-prefixes.json", () => {
    const committed = readFileSync(new URL("./confusables.generated.ts", import.meta.url), "utf8");
    expect(committed).toBe(renderConfusables(buildConfusables(), readReservedPrefixes()));
    expect(RESERVED_PREFIXES).toEqual(readReservedPrefixes());
  });

  it("every confusable row is non-ASCII, NFKC-stable and targets one character of [A-Za-z0-9_-]", () => {
    expect(CONFUSABLE_PAIRS.length).toBeGreaterThan(80);
    for (const [cp, target] of CONFUSABLE_PAIRS) {
      const ch = String.fromCodePoint(cp);
      expect(cp).toBeGreaterThan(0x7f);
      expect(ch.normalize("NFKC")).toBe(ch);
      expect(target).toMatch(/^[A-Za-z0-9_-]$/);
    }
  });

  it("refuses a bad source row instead of shipping it", () => {
    expect(() => buildConfusables({ a: [0x61] })).toThrow(/ASCII/);
    expect(() => buildConfusables({ A: [0xff21] })).toThrow(/NFKC/);
    expect(() => buildConfusables({ a: [0x0430], o: [0x0430] })).toThrow(/twice/);
    expect(() => buildConfusables({ "!": [0x0430] })).toThrow(/outside/);
    expect(() => readReservedPrefixes('{"prefixes":[]}')).toThrow(/non-empty/);
    expect(() => readReservedPrefixes('{"prefixes":["aws-","aws-"]}')).toThrow(/twice/);
    expect(() => readReservedPrefixes('{"prefixes":["a b"]}')).toThrow(/printable/);
    expect(Object.keys(CONFUSABLE_SOURCES)).toContain("-");
  });

  it("names the reserved prefixes the design lists", () => {
    for (const p of [
      "AWSServiceRole",
      "OrganizationAccountAccessRole",
      "aws-",
      "eks-",
      "kube-",
      "system:",
      "wardensec-",
    ]) {
      expect(RESERVED_PREFIXES).toContain(p);
    }
  });
});

describe("skeleton and distance", () => {
  it("folds NFKC, homoglyphs, hidden characters, case and the ASCII look-alikes to one skeleton", () => {
    expect(skeleton("Admin")).toBe(skeleton("\u0410dmin"));
    expect(skeleton("ADMIN")).toBe("admln");
    expect(skeleton("adm\u200Bin")).toBe(skeleton("admin"));
    expect(skeleton("\uFF41dmin")).toBe(skeleton("admin"));
    expect(skeleton("Ro1e")).toBe(skeleton("RoIe"));
    expect(skeleton("Role")).toBe(skeleton("RoIe"));
    expect(skeleton("modern")).toBe(skeleton("modem"));
    expect(skeleton("pr0d")).toBe(skeleton("prod"));
    expect(skeleton("a\u2013b")).toBe("a-b");
  });

  it("stops at the bound and agrees with the full distance below it", () => {
    expect(boundedDistance("kitten", "sitting", 3)).toBe(3);
    expect(boundedDistance("kitten", "sitting", 2)).toBe(3);
    expect(boundedDistance("abc", "abc", 0)).toBe(0);
    expect(boundedDistance("abc", "abcdef", 2)).toBe(3);
    expect(boundedDistance("", "ab", 2)).toBe(2);
  });

  it("allows no edit under 6 characters, one under 10, two from 10", () => {
    expect([editBudget(4), editBudget(5), editBudget(6), editBudget(9), editBudget(10), editBudget(40)]).toEqual([
      0, 0, 1, 1, 2, 2,
    ]);
  });
});

describe("name forms", () => {
  it("is a closed enum with one precedence order covering every member", () => {
    expect([...NAME_FORM_PRECEDENCE].sort()).toEqual([...NameForm.options].sort());
    expect(NAME_FORM_PRECEDENCE[0]).toBe("reserved_lookalike");
    expect(NAME_FORM_PRECEDENCE.at(-1)).toBe("plain");
  });

  it("plain for ordinary names", () => {
    for (const n of [
      "deploy-bot",
      "ci-runner",
      "payments-api",
      "AWSServiceRoleForSupport",
      "kube-proxy",
      "system:masters",
      "OrganizationAccountAccessRole",
      "wardensec-reader",
      "aws-load-balancer-controller",
      "eks-admins",
    ]) {
      expect(form(n), n).toBe("plain");
    }
  });

  it("hidden_chars for bidi, zero-width and control characters", () => {
    expect(form("billing\u200Breport")).toBe("hidden_chars");
    expect(form("ops\u202Etxt.exe")).toBe("hidden_chars");
    expect(form("ops\tteam")).toBe("hidden_chars");
    expect(form("ops\u2066x\u2069")).toBe("hidden_chars");
  });

  it("confusable for an NFKC change, mixed scripts or a baked homoglyph", () => {
    expect(form("\uFF41dmin-team")).toBe("confusable");
    expect(form("p\u0430yments")).toBe("confusable");
    expect(form("\u0440\u0430\u0441")).toBe("confusable");
    expect(form("ops\u2013team")).toBe("confusable");
    expect(form("dev-\u6771\u4EAC")).toBe("plain");
    expect(form("\u05D0x-team")).toBe("confusable");
  });

  it("reserved_lookalike within the edit budget of a reserved prefix, never on the prefix itself", () => {
    expect(form("AWSServiceRo1eForSupport")).toBe("reserved_lookalike");
    expect(form("AWSServiceR0leForSupport")).toBe("reserved_lookalike");
    expect(form("AWSSrviceRoleForBackup")).toBe("reserved_lookalike");
    expect(form("OrganizationAccountAccessRoIe")).toBe("reserved_lookalike");
    expect(form("OrganisationAccountAccessRole")).toBe("reserved_lookalike");
    expect(form("\u0430ws-node")).toBe("reserved_lookalike");
    expect(form("systern:masters")).toBe("reserved_lookalike");
    expect(form("vvardensec-reader")).toBe("reserved_lookalike");
    // Starting with the prefix in any letter case is the prefix, not a look-alike of it.
    expect(form("awsservicerolefor-x")).toBe("plain");
    // Short prefixes allow no edit: these are ordinary names, not look-alikes.
    expect(form("app-server")).toBe("plain");
    expect(form("ewe-service")).toBe("plain");
    expect(form("cube-runner")).toBe("plain");
  });

  it("random_shaped above 3.8 bits over at least 16 characters", () => {
    expect(form("x7Kq2LmP9vRt4WzB")).toBe("random_shaped");
    expect(form("x7Kq2LmP9vRt4Wz")).toBe("plain");
    expect(form("aaaaaaaaaaaaaaaaaaaaaaaa")).toBe("plain");
    expect(form("payments-api-production-writer")).toBe("plain");
    expect(form("build-x7Kq2LmP9vRt4WzB-cache")).toBe("random_shaped");
  });

  it("url_like only when an explicit public-suffix rule ends a dotted label", () => {
    expect(psl.listedSuffix("a.co.uk")).toBe("co.uk");
    expect(psl.listedSuffix("prod.internal")).toBeNull();
    expect(psl.publicSuffix("prod.internal")).toBe("internal");
    expect(form("login.example.com")).toBe("url_like");
    expect(form("see https://login.example.co.uk/x")).toBe("url_like");
    expect(form("prod.internal")).toBe("plain");
    expect(form("my.role")).toBe("plain");
    expect(form("10.0.0.1")).toBe("plain");
  });

  it("orders forms by precedence when several apply", () => {
    // A reserved look-alike that also hides characters and uses a homoglyph is a look-alike first.
    expect(form("AWSServ\u0456ceRole\u200BForX")).toBe("reserved_lookalike");
    expect(form("p\u0430y\u200Bments")).toBe("hidden_chars");
    expect(form("l\u043Egin.example.com")).toBe("confusable");
  });

  it("keeps the credential-name probe as its own shape", () => {
    expect(nameShape("DB_PASSWORD")).toBe("credential");
  });
});

describe("classifyNames", () => {
  it("marks a new name that mimics an existing one, and only new names", () => {
    const run = classifyNames(
      [
        old("payments-admin"),
        old("ci-runner"),
        fresh("payrnents-admin"),
        fresh("ci-runner"),
        fresh("payments-admln"),
        old("paymentz-admin"),
      ],
      { psl },
    );
    expect(run.forms.map((f) => f.form)).toEqual([
      "plain",
      "plain",
      "mimics_existing",
      "plain",
      "mimics_existing",
      "plain",
    ]);
    expect(run.partial).toBe(false);
    expect(run.bounded_creators).toEqual([]);
  });

  it("never calls a name a mimic of itself, nor of another new name", () => {
    const run = classifyNames(
      [old("billing-reader"), fresh("billing-reader"), fresh("billing-readers"), fresh("billing-readerz")],
      { psl },
    );
    expect(run.forms.map((f) => f.form)).toEqual(["plain", "plain", "mimics_existing", "mimics_existing"]);
    const lone = classifyNames([fresh("alpha-service"), fresh("alpha-servicf")], { psl });
    expect(lone.forms.map((f) => f.form)).toEqual(["plain", "plain"]);
  });

  it("a skeleton-equal name mimics even under the edit budget's zero for short names", () => {
    const run = classifyNames([old("ops"), fresh("\u043Eps"), fresh("opz")], { psl });
    expect(run.forms.map((f) => f.form)).toEqual(["plain", "mimics_existing", "plain"]);
  });

  it("on exhaustion gives the remaining names plain with a partial flag and names the top five creators", () => {
    const entries: NameEntry[] = [old("reporting-admin")];
    const creators = ["p/a", "p/b", "p/c", "p/d", "p/e", "p/f"];
    creators.forEach((c, i) => {
      for (let j = 0; j <= i; j++) entries.push(fresh(`flood-${c.slice(2)}-${j}-role`, c));
    });
    entries.push(fresh("reporting-admln", "p/z"));
    const run = classifyNames(entries, { psl, opsBudget: 10 });
    expect(run.partial).toBe(true);
    expect(run.ops).toBeLessThanOrEqual(10);
    const last = run.forms.at(-1);
    expect(last).toEqual({ form: "plain", partial: true });
    expect(run.bounded_creators).toEqual(["p/f", "p/e", "p/d", "p/c", "p/b"]);
  });

  it("is deterministic and independent of the order existing names arrive in", () => {
    const base = [
      old("orders-writer"),
      old("orders-reader"),
      old("inventory-sync"),
      fresh("orders-wrlter"),
      fresh("inventory-sinc"),
    ];
    const a = classifyNames(base, { psl }).forms.slice(3);
    const b = classifyNames([base[2], base[1], base[0], base[3], base[4]] as NameEntry[], { psl }).forms.slice(3);
    expect(a).toEqual(b);
    expect(a.map((f) => f.form)).toEqual(["mimics_existing", "mimics_existing"]);
  });
});

// (W20): the run's corpus pass. Existing names are the estate's users and roles; new names are the ones this run's
// create events carried, under the caller's refs. Only refs come back, never a name.
describe("NameCorpus, the run's corpus pass", () => {
  it("marks a lookalike of an existing role name mimics_existing, and nothing else", () => {
    const corpus = new NameCorpus();
    for (const n of ["payments-deployer", "app-role", "billing-reader"]) corpus.addExisting(n);
    corpus.addNew("e1\nroleName.form", "payrnents-deployer", "alice");
    corpus.addNew("e2\nroleName.form", "unrelated-service", "alice");
    // The role created this run is in the inventory too: it never resembles itself.
    corpus.addExisting("unrelated-service");
    const r = corpus.classify({ psl });
    expect([...r.mimics]).toEqual(["e1\nroleName.form"]);
    expect(r.partial).toBe(false);
    expect(r.bounded_creators).toEqual([]);
    expect(r.limit).toBe(NAMEFORM_OPS_PER_RUN);
  });

  it("does not depend on the order names were seen", () => {
    const names = ["payments-deployer", "app-role", "billing-reader", "data-pipeline-runner"];
    const run = (order: readonly string[]) => {
      const corpus = new NameCorpus();
      for (const n of order) corpus.addExisting(n);
      corpus.addNew("b", "data-pipeline-runer");
      corpus.addNew("a", "biling-reader");
      return corpus.classify({ psl });
    };
    const first = run(names);
    expect([...first.mimics].sort()).toEqual(["a", "b"]);
    expect(run([...names].reverse())).toEqual(first);
  });

  it("stops a flood of names at the budget: the rest are not compared, and the top creators are named", () => {
    const corpus = new NameCorpus();
    for (let i = 0; i < 2_000; i++) corpus.addExisting(`service-role-${String(i).padStart(5, "0")}`);
    for (let i = 0; i < 500; i++)
      corpus.addNew(
        `n${String(i).padStart(4, "0")}`,
        `service-rale-${String(i).padStart(5, "0")}`,
        i % 3 === 0 ? "mallory" : "bob",
      );
    const limit = 3_000;
    const r = corpus.classify({ psl, opsBudget: limit });
    expect(r.partial).toBe(true);
    expect(r.ops).toBeLessThanOrEqual(limit);
    expect(r.bounded_creators).toEqual(["bob", "mallory"]);
    // The budget is what was spent, and the same flood with the full budget compares everything.
    const full = corpus.classify({ psl });
    expect(full.partial).toBe(false);
    expect(full.mimics.size).toBeGreaterThan(r.mimics.size);
  });

  it("with no new names spends nothing", () => {
    const corpus = new NameCorpus();
    corpus.addExisting("app-role");
    expect(corpus.classify({ psl })).toEqual({
      mimics: new Set(),
      ops: 0,
      limit: NAMEFORM_OPS_PER_RUN,
      partial: false,
      bounded_creators: [],
    });
  });
});
