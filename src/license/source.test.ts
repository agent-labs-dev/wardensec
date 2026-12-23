import { describe, expect, it, vi } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { testCommands } from "../cli/__fixtures__/table.js";
import type { LedgerAccess } from "../cli/authority.js";
import { dispatch, ledgerLicenseSource } from "../cli/dispatch.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { ALICE, consoleHarness } from "../console/__fixtures__/signing.js";
import { wireAuthority } from "../console/command.js";
import { dayInWords } from "../notify/license.js";
import { silentLog } from "../state/__fixtures__/fakes.js";
import { DAY, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import { bootLicense, evaluateLicense } from "./boot.js";
import { foldLicenseSource, licenseReadOf, licenseViewOf } from "./source.js";

// one licence read over the authority fold feeds every CLI entry's boot line and the console's Settings › Licence, pill
// and /defend strip. The kernel verifies a real signature: a test key stands in for the shipped list and for the
// release's own trust file, as src/run/e2e.authority.test.ts does.

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

// The config fixture's state bucket names this account, and its instance is the primary one.
const ACC = "123456789012";

function ledger(o: { expires: number; features?: string[] }): Ledger {
  const L = new Ledger(ACC, "wardensec");
  const license = testLicense({
    hub: ACC,
    issued: L.t - 30 * DAY,
    expires: o.expires,
    ...(o.features === undefined ? {} : { features: o.features, plan: "defend-early" }),
  });
  L.genesis([newKey(keeperId(1))], undefined, { license });
  return L;
}

function access(L: Ledger): LedgerAccess {
  return { account: ACC, sources: (_bucket, signal) => ledgerSources(L)(signal), close: () => undefined };
}

async function cliLine(L: Ledger): Promise<string> {
  const err: string[] = [];
  const paths = makeEstate();
  const code = await dispatch(["authority", "verify"], {
    commands: testCommands({ authority: () => Promise.resolve({ kind: "exit", code: 0 }) }),
    paths,
    env: {},
    log: silentLog,
    stdout: () => undefined,
    stderr: (s) => void err.push(s),
    license: { source: ledgerLicenseSource({ env: {}, log: silentLog, paths, open: async () => access(L) }) },
  });
  expect(code).toBe(0);
  return err.join("");
}

function console_(L: Ledger, atMs = L.t + 60_000) {
  return wireAuthority(
    {
      read: () => Promise.resolve({ input: L.input(), now: { early: atMs, late: atMs } as ReturnType<Ledger["now"]> }),
      peopleKey: () => Promise.reject(new Error("unused")),
      invoke: () => Promise.reject(new Error("unused")),
    },
    () => atMs,
    silentLog,
  );
}

describe("the licence read over the fold", () => {
  it("gives the same licence status on the CLI line and on Settings › Licence, from one ledger", async () => {
    const expires = Date.UTC(2027, 9, 5, 12, 0, 0);
    const L = ledger({ expires });
    const line = await cliLine(L);
    expect(line).toBe(`license: Watch, valid until ${dayInWords(expires)}\n`);
    const wired = console_(L);
    const view = await wired.license();
    const r = { input: L.input(), state: fold(L.input(), L.now(60_000)), now: L.now(60_000) };
    // One judgement: the console's, the boot's and the fold's own verdict agree.
    expect(view.status).toEqual(evaluateLicense(licenseReadOf(r)).status);
    expect(view.status).toEqual(r.state.license);
    const boot = await bootLicense("authority", { stderr: () => undefined, source: foldLicenseSource(async () => r) });
    expect(boot.boot.kind === "checked" ? boot.boot.status : null).toEqual(view.status);
    expect(view.keys?.map((k) => k.kid)).toEqual(TEST_LICENSE_KEYS.ok ? TEST_LICENSE_KEYS.keys.map((k) => k.kid) : []);
    const h = await consoleHarness();
    h.deps.license = wired.license;
    const page = (await h.get(ALICE, "/settings")).body;
    expect(page).toContain('id="s-licence"');
    expect(page).toContain(dayInWords(expires));
    expect(page).not.toContain("could not read the license");
    expect(licenseViewOf(r).status.state).toBe("valid");
  });

  it("an expired licence locks /defend, and the CLI line says expired", async () => {
    // A Defend licence that ran out two days after genesis: valid when installed, expired on every read since.
    const at = new Ledger(ACC, "wardensec").t;
    const ran = ledger({ expires: at + 2 * DAY, features: ["watch", "defend"] });
    expect(await cliLine(ran)).toMatch(/^license: Defend, expired on .*; watching only\n$/);
    const wired = console_(ran, at + 10 * DAY);
    expect((await wired.license()).status.state).toBe("expired");
    const h = await consoleHarness();
    h.deps.license = wired.license;
    h.deps.authority = { ...wired.authority, keeperOf: () => null };
    const page = (await h.get(ALICE, "/defend")).body;
    // with Defend off and no valid licence, /defend is the locked card (the strip drawn before it).
    expect(page).toContain("data-defend-locked");
    expect(page).toContain("The license expired on");
    // While it was still valid, the same ledger draws no strip.
    const before = await consoleHarness();
    const early = console_(ran, at + 60_000);
    before.deps.license = early.license;
    before.deps.authority = { ...early.authority, keeperOf: () => null };
    expect((await before.get(ALICE, "/defend")).body).not.toContain("data-defend-locked");
  });

  it("says not read when the entry has no ledger, the config does not load, or the read did not finish", async () => {
    const L = ledger({ expires: Date.UTC(2027, 9, 5) });
    const paths = makeEstate();
    const src = ledgerLicenseSource({ env: {}, log: silentLog, paths, open: async () => access(L) });
    expect(await src("selfplay")).toBeNull();
    expect(await src("preflight")).toBeNull();
    const broken = ledgerLicenseSource({ env: {}, log: silentLog, paths: makeEstate({ config: "state: [" }) });
    await expect(broken("authority")).rejects.toThrow();
    const unread = ledgerLicenseSource({
      env: {},
      log: silentLog,
      paths,
      open: async () => ({
        ...access(L),
        sources: () => ledgerSources(L, () => ({ hub: "fail" }))(new AbortController().signal),
      }),
    });
    expect(await unread("authority")).toBeNull();
  });
});
