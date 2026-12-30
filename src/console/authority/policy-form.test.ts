import { describe, expect, it, vi } from "vitest";
import { fold } from "../../authority/kernel/fold.js";
import { agentModelChoices, MODEL_OFF } from "../../authority/kernel/policykeys/intel.js";
import { SHAPE_OPS } from "../../authority/kernel/policykeys/row.js";
import {
  POLICY_DEFAULTS,
  POLICY_KEY_TABLE,
  POLICY_KEYS,
  policyRow,
  readChange,
} from "../../authority/kernel/policykeys.js";
import {
  ACCOUNT,
  DAY,
  INSTANCE,
  keeperId,
  Ledger,
  MIN,
  newKey,
  ORIGIN,
  RP_ID,
} from "../../testing/authority-ledger.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../../testing/authority-run.js";
import { readInRelease } from "../pages/settings/state.js";
import { EFFECT_REFUSAL_WORDS, FORM_WORDS, WATCHING_WORDS } from "../words/settings.js";
import {
  type FieldSpec,
  fieldLabel,
  POLICY_DRAFT_ACTION,
  policyForm,
  proposalForm,
  readPolicyForm,
  renderPolicyForm,
  rowUnit,
  shown,
} from "./policy-form.js";
import { scopeEffectOf } from "./scope-effect.js";

vi.mock("../../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

// One form generated from any row spec; no row has page code of its own.

const row = (key: string) => {
  const r = policyRow(key);
  if (r === null) throw new Error(key);
  return r;
};
const form = (o: Record<string, string>) => new URLSearchParams(o);

describe("the generated policy form", () => {
  it("reads raw proposals, the optional SBOM account and only real time zones", () => {
    for (const [key, v] of [
      ["network.org_egress_cidrs", "10.0.0.0/8"],
      ["allowlists.deployer_principals", "arn:aws:iam::111122223333:role/deploy"],
    ] as const) {
      const html = proposalForm(key, v, "tok", "p");
      const fields = new URLSearchParams(
        [...html.matchAll(/type="hidden" name="([^"]+)" value="([^"]*)"/g)].map(([, k, x]): [string, string] => [
          k ?? "",
          x ?? "",
        ]),
      );
      const change = readPolicyForm(fields)?.change;
      expect(change).toEqual({ key, op: "add", value: v });
      expect(readChange(change).ok).toBe(true);
    }
    const key = "intel.advisories.sbom_admin_account";
    for (const v of ["0".repeat(12), ""]) expect(readPolicyForm(form({ key, op: "set", v }))?.change.value).toBe(v);
    const zone = (v: string) => readPolicyForm(form({ key: "digest.timezone", op: "set", v }));
    expect(zone("Europe/Londno")).toBeNull();
    expect(zone("Europe/London")?.change.value).toBe("Europe/London");
  });
  it("gives every wait and daily cap its own enforceable limits", () => {
    const render = (key: string) => renderPolicyForm(policyForm(row(key)), {}, { intent: "tok", id: "r" });
    expect(render("assurance.solo_locks")).toMatch(/value="root.long"[^<]*<label[^<]+<\/label>.*?min="60" max="2880"/);
    expect(render("assurance.unlocked_caps")).toContain('min="3" max="12"');
    expect(render("assurance.unlocked_caps")).toContain('min="5" max="40"');
  });
  it("builds a form for every row of the table and renders it at the default", () => {
    for (const key of POLICY_KEYS) {
      const spec = policyForm(row(key));
      expect(spec.ops).toEqual(SHAPE_OPS[spec.shape]);
      const html = renderPolicyForm(spec, POLICY_DEFAULTS[key] ?? null, { intent: "tok", id: "r" });
      if (readInRelease(row(key))) expect(html, key).not.toContain(FORM_WORDS.as_json);
      if (key === "assets.embers") {
        expect(html).toContain("warden embers create");
        continue;
      }
      if (key === "assurance.second_path") {
        expect(html).toBe("");
        continue;
      }
      expect(html).toContain(`action="${POLICY_DRAFT_ACTION}"`);
      expect(html).toContain(`name="key" value="${key}"`);
    }
    expect(Object.keys(POLICY_KEY_TABLE).length).toBe(POLICY_KEYS.length);
  });

  it.each([
    ["assets.classes", "v-0", "Matches"],
    ["rules.custom", "v", "Value"],
    ["cognito.pools", "v", "Value"],
  ])("labels the %s object with a legend and each control with its own label", (key, suffix, legend) => {
    const html = renderPolicyForm(policyForm(row(key)), POLICY_DEFAULTS[key] ?? null, { intent: "tok", id: "r" });
    expect(html).toContain(`<fieldset><legend>${legend}</legend><label for="r-${suffix}-0">`);
    expect(html).not.toContain(`<label for="r-${suffix}">`);
    for (const [, id] of html.matchAll(/<label for="([^"]+)"/g)) expect(html).toContain(`id="${id}"`);
  });

  it("takes each field from the check's own spec: bounds, choices, yes or no, lists and objects", () => {
    expect(policyForm(row("rules.shadow_days")).field).toEqual({ kind: "int", min: 1, max: 90 });
    expect(policyForm(row("kubernetes.configmap_values")).field).toEqual({
      kind: "enum",
      values: ["scan-values", "names-only", "off"],
    });
    expect(policyForm(row("llm.enabled")).field).toEqual({ kind: "bool" });
    expect(policyForm(row("rules.packs"))).toMatchObject({ shape: "list", field: { kind: "enum" }, max_items: 4 });
    expect(policyForm(row("rules.status"))).toMatchObject({ shape: "map", subject: { kind: "text", max: 8 } });
    expect(policyForm(row("revocations")).field.kind).toBe("object");
    expect(policyForm(row("allowlists.intentionally_public_buckets")).ceiling).toBe(true);
  });

  it("renders a number with its bounds, prefilled, and a Why the approver writes", () => {
    const html = renderPolicyForm(policyForm(row("rules.shadow_days")), 7, { intent: "tok", id: "r" });
    expect(html).toContain('min="1" max="90"');
    expect(html).toContain('value="7"');
    expect(html).toContain('name="note"');
    expect(html).toContain('name="intent" value="tok"');
  });

  it("offers one Remove per list item and one Clear per map subject", () => {
    const list = renderPolicyForm(policyForm(row("rules.packs")), ["cognito", "edge"], { intent: "t", id: "p" });
    expect(list.match(/name="op" value="remove"/g)?.length).toBe(2);
    // `core` is fixed; the kernel refuses its removal, so the form shows it fixed and offers no Remove.
    const core = renderPolicyForm(policyForm(row("rules.packs")), ["core", "edge"], { intent: "t", id: "p" });
    expect(core.match(/name="op" value="remove"/g)?.length).toBe(1);
    expect(core).toContain(WATCHING_WORDS.core_fixed);
    expect(list).toContain('name="op" value="add"');
    const map = renderPolicyForm(policyForm(row("rules.status")), { "V-001": "live" }, { intent: "t", id: "s" });
    expect(map.match(/name="op" value="unset"/g)?.length).toBe(1);
    expect(map).toContain('name="op" value="set"');
  });

  it("reads as the value now, then what it changes to, with a stored spelling shown where it differs", () => {
    const zone = renderPolicyForm(policyForm(row("digest.timezone")), "Etc/UTC", { intent: "t", id: "z" });
    const now = zone.indexOf('<p class="policy-now">Now: <strong>UTC</strong> <code>Etc/UTC</code></p>');
    expect(now).toBeGreaterThan(-1);
    expect(zone.indexOf('<label for="z-v">Change to')).toBeGreaterThan(now);
    const days = renderPolicyForm(policyForm(row("rules.shadow_days")), 7, { intent: "t", id: "d" });
    expect(days).toMatch(/<p class="policy-now">Now: <strong>[^<]+<\/strong><\/p><label for="d-v">Change to/);
    // A list's items now come under one Now, the fixed core among them, before the Add.
    const packs = renderPolicyForm(policyForm(row("rules.packs")), ["core", "edge"], { intent: "t", id: "p" });
    expect(packs.split(FORM_WORDS.now)).toHaveLength(2);
    expect(packs.indexOf(FORM_WORDS.now)).toBeLessThan(packs.indexOf(WATCHING_WORDS.core_fixed));
    expect(packs.indexOf(WATCHING_WORDS.core_fixed)).toBeLessThan(packs.indexOf('name="op" value="add"'));
  });

  it("escapes every value it shows", () => {
    const html = renderPolicyForm(policyForm(row("agent.standing_rules")), ['<script>alert(1)</script>"'], {
      intent: '"><x',
      id: "a",
    });
    expect(html).not.toContain("<script>");
    expect(html).not.toContain('"><x');
  });

  it("reads each editor back into a change the kernel reads", () => {
    const cases: [Record<string, string>, unknown][] = [
      [
        { key: "rules.shadow_days", op: "set", v: "3" },
        { key: "rules.shadow_days", op: "set", value: 3 },
      ],
      [
        { key: "llm.enabled", op: "set", v: "false" },
        { key: "llm.enabled", op: "set", value: false },
      ],
      [
        { key: "kubernetes.configmap_values", op: "set", v: '"off"' },
        { key: "kubernetes.configmap_values", op: "set", value: "off" },
      ],
      [
        { key: "rules.packs", op: "add", v: '"edge"' },
        { key: "rules.packs", op: "add", value: "edge" },
      ],
      [
        { key: "rules.packs", op: "remove", item: '"edge"' },
        { key: "rules.packs", op: "remove", value: "edge" },
      ],
      [
        { key: "rules.status", op: "set", subject: "V-001", v: '"shadow"' },
        { key: "rules.status", op: "set", subject: "V-001", value: "shadow" },
      ],
      [
        { key: "rules.status", op: "unset", subject: "V-001" },
        { key: "rules.status", op: "unset", subject: "V-001" },
      ],
      [
        {
          key: "revocations",
          op: "add",
          "v.kind": '"user"',
          "v.id": "alice",
          "v.revoked_at": "2026-10-01T00:00:00Z",
        },
        {
          key: "revocations",
          op: "add",
          value: { kind: "user", id: "alice", revoked_at: "2026-10-01T00:00:00Z" },
        },
      ],
    ];
    for (const [posted, change] of cases) {
      const read = readPolicyForm(form(posted));
      expect(read?.change).toEqual(change);
      expect(readChange(read?.change).ok).toBe(true);
    }
  });

  it("reads the end as midnight UTC and the ceiling as a number, and refuses what no form posts", () => {
    const read = readPolicyForm(
      form({
        key: "allowlists.intentionally_public_buckets",
        op: "add",
        v: "b-1",
        expires: "2026-11-01",
        ceiling: "3",
      }),
    );
    expect(read).toMatchObject({ expires: "2026-11-01T00:00:00Z", ceiling: 3 });
    expect(readPolicyForm(form({ key: "rules.shadow_days", op: "set", v: "three" }))).toBeNull();
    expect(readPolicyForm(form({ key: "rules.shadow_days", op: "add", v: "3" }))).toBeNull();
    expect(readPolicyForm(form({ key: "no.such", op: "set", v: "3" }))).toBeNull();
    expect(readPolicyForm(form({ key: "rules.status", op: "set", v: '"live"' }))).toBeNull();
    expect(readPolicyForm(form({ key: "rules.shadow_days", op: "set", v: "3", expires: "soon" }))).toBeNull();
    expect(readPolicyForm(null)).toBeNull();
  });
});

// Every editable control a form draws, and whether a screen reader can name it: a label for its id, a label around it,
// or an aria-label.
function unnamedControls(html: string): string[] {
  const named = new Set([...html.matchAll(/<label[^>]*\bfor="([^"]+)"/g)].map((m) => m[1]));
  const labels = [...html.matchAll(/<label\b[^>]*>[\s\S]*?<\/label>/g)].map((l) => [
    l.index ?? 0,
    (l.index ?? 0) + l[0].length,
  ]);
  const out: string[] = [];
  for (const c of html.matchAll(/<(input|select|textarea)\b([^>]*)>/g)) {
    const attrs = c[2] ?? "";
    if (/type="(hidden|submit|button)"/.test(attrs) || /aria-label(ledby)?=/.test(attrs)) continue;
    const at = c.index ?? 0;
    if (labels.some(([from, to]) => at > (from as number) && at < (to as number))) continue;
    const id = /\bid="([^"]+)"/.exec(attrs)?.[1];
    if (id === undefined || !named.has(id)) out.push(attrs.slice(0, 80));
  }
  return out;
}

const objectKeys = (spec: FieldSpec | null, into: Set<string>): Set<string> => {
  if (spec === null) return into;
  if (spec.kind === "object") {
    for (const [k, s] of [...Object.entries(spec.required), ...Object.entries(spec.optional)]) {
      into.add(k);
      objectKeys(s === null ? null : (s as FieldSpec), into);
    }
  } else if (spec.kind === "array") objectKeys(spec.item === null ? null : (spec.item as FieldSpec), into);
  return into;
};

describe("a form a person can read and fill (settings forms)", () => {
  it("names every object field in words, never by its raw key", () => {
    const keys = new Set<string>();
    for (const key of POLICY_KEYS) {
      const spec = policyForm(row(key));
      objectKeys(spec.field, keys);
      objectKeys(spec.subject, keys);
    }
    const missing = [...keys].filter((k) => fieldLabel(k) === null);
    expect(missing).toEqual([]);
  });

  it("gives every control of every row's form an accessible name, and every id once", () => {
    for (const key of POLICY_KEYS) {
      const html = renderPolicyForm(policyForm(row(key)), POLICY_DEFAULTS[key] ?? null, { intent: "t", id: "r" });
      expect(unnamedControls(html), key).toEqual([]);
      const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]);
      expect(new Set(ids).size, key).toBe(ids.length);
    }
    // A list with several items draws one Remove form each, each with its own Why.
    const two = renderPolicyForm(policyForm(row("agent.standing_rules")), ["a", "b"], { intent: "t", id: "r" });
    expect(unnamedControls(two)).toEqual([]);
  });

  it("shows and reads a number in the unit its row is read in: dollars, percent, minutes, hours", () => {
    const budget = renderPolicyForm(policyForm(row("agents.budget.day_usd")), 1500, { intent: "t", id: "b" });
    expect(budget).toContain('value="15"');
    expect(budget).toContain('step="0.01"');
    expect(budget).toContain('max="500"');
    expect(budget).toContain("From $0 to $500.");
    expect(budget).not.toContain("1500");
    const cases: [string, string, number][] = [
      ["agents.budget.day_usd", "20", 2000],
      ["agents.budget.day_usd", "12.5", 1250],
      ["rules.precision_bar", "95.5", 955],
      ["assurance.critical_hold", "15", 900],
      ["scan.manual_min_gap_seconds", "30", 1800],
      ["scan.interval_seconds", "12", 43_200],
    ];
    for (const [key, v, want] of cases) {
      expect(readPolicyForm(form({ key, op: "set", v }))?.change.value, key).toBe(want);
    }
    expect(readPolicyForm(form({ key: "agents.budget.day_usd", op: "set", v: "1e3" }))).toBeNull();
    // A whole shown number keeps its zeros: 595 s is 10 minutes, 71999 s is 20 hours.
    const minutes = rowUnit("assurance.solo_locks");
    const hours = rowUnit("scan.interval_seconds");
    if (minutes === null || hours === null) throw new Error("unit");
    expect([595, 1195, 600].map((b) => shown(minutes, b))).toEqual(["10", "20", "10"]);
    expect([71_999, 5400, 5000].map((b) => shown(hours, b))).toEqual(["20", "1.5", "1.39"]);
    const day = renderPolicyForm(policyForm(row("scan.interval_seconds")), 71_999, { intent: "t", id: "d" });
    expect(day).toContain('value="20"');
    expect(day).toContain("From 1 hour to 24 hours.");
    // A value the unit cannot show exactly is posted back as it was when the shown text is left alone.
    const odd = renderPolicyForm(policyForm(row("scan.interval_seconds")), 5000, { intent: "t", id: "o" });
    expect(odd).toContain('value="1.39"');
    const posted = (html: string, v: string) => {
      const f = form({ key: "scan.interval_seconds", op: "set", v });
      for (const m of html.matchAll(/<input type="hidden" name="(v~base)" value="([^"]*)">/g))
        f.set(m[1] ?? "", m[2] ?? "");
      return readPolicyForm(f)?.change.value;
    };
    expect(posted(odd, "1.39")).toBe(5000);
    expect(posted(odd, "1.5")).toBe(5400);
    expect(posted(day, "20")).toBe(71_999);
    expect(posted(day, "19")).toBe(68_400);
    // An exact value needs no carried base.
    expect(budget).not.toContain("~base");
    // A count with no sane top says no range at all, never 9007199254740991.
    const tags = renderPolicyForm(policyForm(row("allowlists.weak_imds_asgs")), [], { intent: "t", id: "w" });
    expect(tags).not.toContain(String(Number.MAX_SAFE_INTEGER));
    expect(tags).not.toContain("asg or lt tag");
  });

  it("offers only the choices a list can still take, and fills an export's slot itself", () => {
    const packs = renderPolicyForm(policyForm(row("rules.packs")), ["core", "edge"], { intent: "t", id: "p" });
    const offered = [...packs.matchAll(/<option value="([^"]+)"/g)].map((m) => (m[1] ?? "").replaceAll("&quot;", ""));
    expect(offered).not.toContain("core");
    expect(offered).not.toContain("edge");
    expect(offered.length).toBeGreaterThan(0);
    const exports = renderPolicyForm(policyForm(row("export.targets")), [{ id: "x-01" }], { intent: "t", id: "x" });
    expect(exports).toContain('name="v.id" value="&quot;x-02&quot;"');
    expect(exports).not.toMatch(/<option value="&quot;x-0/);
    expect(exports).toContain('name="expires"');
    expect(exports).toContain("ExportSecurityHub");
    const parsed = readPolicyForm(
      new URLSearchParams({
        key: "export.targets",
        op: "add",
        "v.id": '"x-02"',
        "v.sink": '"files"',
        "v.formats": "csv\njsonl",
        "v.content": "findings",
        "v.min_severity": '"medium"',
        "v.text_mode": '"escaped"',
        expires: "2026-10-02T16:15",
      }),
    );
    expect(parsed).toMatchObject({
      change: { value: { formats: ["csv", "jsonl"], content: ["findings"], text_mode: "escaped" } },
      expires: "2026-10-02T16:15:00Z",
    });
  });

  it("picks regions and clusters from what Warden found, never as JSON, and keeps its own one watched", () => {
    const choices = {
      items: [
        { value: "us-east-1", label: "us-east-1", fixed: true },
        { value: "eu-west-1", label: "eu-west-1" },
      ],
    };
    const html = renderPolicyForm(policyForm(row("scope.regions")), POLICY_DEFAULTS["scope.regions"] ?? null, {
      intent: "t",
      id: "g",
      choices,
    });
    expect(html).not.toContain("JSON");
    expect(html).toContain('name="v.item" value="eu-west-1"');
    expect(unnamedControls(html)).toEqual([]);
    const only = readPolicyForm(
      form({ key: "scope.regions", op: "set", "v.mode": "only", "v.item": "eu-west-1", "v.fixed": "us-east-1" }),
    );
    expect(only?.change.value).toEqual({ mode: "only", regions: ["eu-west-1", "us-east-1"] });
    const own = "arn:aws:eks:us-east-1:111122223333:cluster/platform-hub";
    const except = new URLSearchParams({ key: "scope.clusters", op: "set", "v.mode": "except", "v.fixed": own });
    except.append("v.item", own);
    except.append("v.item", "arn:aws:eks:eu-west-1:123456789012:cluster/prod-eu");
    expect(readPolicyForm(except)?.change.value).toEqual({
      mode: "except",
      clusters: ["arn:aws:eks:eu-west-1:123456789012:cluster/prod-eu"],
    });
    expect(readPolicyForm(form({ key: "scope.regions", op: "set", "v.mode": "all" }))?.change.value).toEqual({
      mode: "all",
      regions: [],
    });
    for (const r of [only, readPolicyForm(except)]) expect(readChange(r?.change).ok).toBe(true);
  });

  const genesisWithHub = (L: Ledger, keys: ReturnType<typeof newKey>[], own: string, licensed = true) =>
    L.genesis(keys, undefined, {
      ...(licensed
        ? { license: testLicense({ hub: ACCOUNT, issued: L.t - DAY, expires: L.t + 300 * DAY, features: ["watch"] }) }
        : {}),
      install: {
        signing_rp_id: RP_ID,
        signing_origin: ORIGIN,
        console_origin: "https://console.wd.example.test",
        authority_bucket: L.bucket,
        release: { version: "1.0.0", release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64), seq: 1 },
        params: [],
        accepted_gaps: [],
        hub: { account_id: ACCOUNT, home_region: "us-east-1", cluster_arn: own, install_id: INSTANCE },
      },
    });

  it("says beside each scope choice whether choosing it widens or narrows, and its wait from the kernel", () => {
    const own = `arn:aws:eks:us-east-1:${ACCOUNT}:cluster/platform-hub`;
    const eu = "arn:aws:eks:eu-west-1:123456789012:cluster/prod-eu";
    const dev = "arn:aws:eks:eu-west-1:123456789012:cluster/dev";
    const k1 = keeperId(1);
    const L = new Ledger();
    const a = newKey(k1);
    genesisWithHub(L, [a], own);
    L.wait(MIN);
    const state = fold(
      L.input({ first_complete_ms: L.t - MIN, runs: [{ run_id: "r1", at_ms: L.t - MIN, critical: false }] } as never),
      L.now(),
    );
    const stateWithScan = fold(
      L.input({
        run_facts: { first_complete_ms: L.t - MIN, runs: [{ run_id: "r1", at_ms: L.t - MIN, critical: false }] },
      }),
      L.now(),
    );
    const choices = {
      items: [
        { value: own, label: "platform-hub", fixed: true },
        { value: eu, label: "prod-eu" },
        { value: dev, label: "dev" },
      ],
      effect: scopeEffectOf(stateWithScan, k1, L.t),
    };
    const html = renderPolicyForm(
      policyForm(row("scope.clusters")),
      { mode: "only", clusters: [eu, own] },
      { intent: "t", id: "c", choices },
    );
    const label = (needle: string, doc = html) => {
      const at = doc.indexOf(needle);
      return at < 0 ? "" : doc.slice(at, doc.indexOf("</label>", at));
    };
    const effect = (needle: string, doc = html) =>
      /data-effect="(\w+)">([^<]*)</.exec(label(needle, doc))?.slice(1) ?? [];
    // The choice signed now changes nothing; every cluster widens what Warden watches; one less narrows it.
    expect(effect('value="only"')).toEqual([]);
    expect(effect('value="all"')[0]).toBe("access");
    expect(effect(`value="${dev}"`)).toEqual([
      "access",
      "Widens what Warden watches: in effect 1 hour after the last approval.",
    ]);
    expect(effect(`value="${eu}"`)).toEqual([
      "quiet",
      "Narrows what Warden watches: needs an end date, and waits 1 hour after the last approval.",
    ]);
    // A change the kernel refuses (part wider, part narrower) shows the kernel's refusal words.
    expect(effect('value="except"')).toEqual(["refused", EFFECT_REFUSAL_WORDS.split_change]);
    // Without a completed scan, narrowing refuses basis_unavailable rather than claiming a wait.
    const preScanHtml = renderPolicyForm(
      policyForm(row("scope.clusters")),
      { mode: "only", clusters: [eu, own] },
      { intent: "t", id: "p", choices: { ...choices, effect: scopeEffectOf(state, k1, L.t) } },
    );
    expect(effect(`value="${eu}"`, preScanHtml)).toEqual(["refused", EFFECT_REFUSAL_WORDS.basis_unavailable]);

    // On an unlicensed install, widening and narrowing show the unlicensed refusal, never in effect.
    const Lu = new Ledger();
    genesisWithHub(Lu, [newKey(k1)], own, false);
    const unlicensedState = fold(Lu.input(), Lu.now());
    const unlicensedHtml = renderPolicyForm(
      policyForm(row("scope.regions")),
      { mode: "only", regions: ["us-east-1"] },
      {
        intent: "t",
        id: "u",
        choices: {
          items: [
            { value: "us-east-1", label: "us-east-1", fixed: true },
            { value: "eu-west-1", label: "eu-west-1" },
          ],
          effect: scopeEffectOf(unlicensedState, k1, Lu.t),
        },
      },
    );
    expect(effect('value="eu-west-1"', unlicensedHtml)).toEqual(["refused", EFFECT_REFUSAL_WORDS.unlicensed]);

    const regions = renderPolicyForm(
      policyForm(row("scope.regions")),
      { mode: "all", regions: [] },
      {
        intent: "t",
        id: "g",
        choices: {
          items: [{ value: "us-east-1", label: "us-east-1", fixed: true }],
          effect: scopeEffectOf(stateWithScan, k1, L.t),
        },
      },
    );
    expect(regions).toContain('data-effect="quiet"');
    expect(regions).not.toContain('value="us-east-1"><span class="hint"');
  });

  it("takes a pause or an away as a time in UTC, and an empty one as none", () => {
    const html = renderPolicyForm(policyForm(row("scan.paused")), null, { intent: "t", id: "z" });
    expect(html).toContain('type="datetime-local"');
    expect(html).not.toContain("JSON");
    expect(readPolicyForm(form({ key: "scan.paused", op: "set", v: "2026-10-22T10:00" }))?.change.value).toEqual({
      until: "2026-10-22T10:00:00Z",
    });
    expect(readPolicyForm(form({ key: "scan.paused", op: "set", v: "" }))?.change.value).toBeNull();
    expect(readPolicyForm(form({ key: "assurance.away_until", op: "set", v: "2026-10-22T10:00" }))?.change.value).toBe(
      "2026-10-22T10:00:00Z",
    );
    // The time of day a scheduled run starts is a time field, which cannot hold 99:99.
    const anchor = renderPolicyForm(policyForm(row("scan.anchor_utc")), "06:00", { intent: "t", id: "a" });
    expect(anchor).toContain('type="time"');
  });

  it("offers each role the models this release allows it, or off, one form a role", () => {
    const html = renderPolicyForm(policyForm(row("agents.models")), {}, { intent: "t", id: "m" });
    expect(html).not.toContain("JSON");
    expect(html.match(/name="subject" value="/g)?.length).toBe(4);
    const lead = /name="subject" value="lead">[\s\S]*?<\/select>/.exec(html)?.[0] ?? "";
    const offered = [...lead.matchAll(/<option value="([^"]+)"/g)].map((m) => m[1]);
    expect(offered).toEqual([...agentModelChoices("lead"), MODEL_OFF]);
    const read = readPolicyForm(form({ key: "agents.models", op: "set", subject: "lead", v: MODEL_OFF }));
    expect(read?.change).toEqual({ key: "agents.models", op: "set", subject: "lead", value: MODEL_OFF });
  });

  it("ticks an export's formats instead of asking for them typed, and reads the ticks as the same record", () => {
    const html = renderPolicyForm(policyForm(row("export.targets")), [], { intent: "t", id: "x" });
    for (const f of ["ocsf", "asff", "csv", "jsonl"])
      expect(html).toMatch(new RegExp(`<input type="checkbox"[^>]*name="v\\.formats"[^>]*value="${f}"`));
    expect(html).not.toMatch(/<textarea[^>]*name="v\.formats"/);
    const fields = {
      key: "export.targets",
      op: "add",
      "v.id": '"x-02"',
      "v.sink": '"files"',
      "v.content": "findings",
      "v.min_severity": '"medium"',
      "v.text_mode": '"escaped"',
      expires: "2026-10-02T16:15",
    };
    const ticked = new URLSearchParams(fields);
    ticked.append("v.formats", "csv");
    ticked.append("v.formats", "jsonl");
    const typed = new URLSearchParams({ ...fields, "v.formats": "csv\njsonl" });
    expect(readPolicyForm(ticked)?.change).toBeDefined();
    expect(readPolicyForm(ticked)).toEqual(readPolicyForm(typed));
  });
});
