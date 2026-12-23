import { describe, expect, it } from "vitest";
import { assertion, Ledger, newKey, RP_ID } from "../../testing/authority-ledger.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { K1, run } from "../pages/__fixtures__/authority.js";

describe("on-demand approval test run", () => {
  it("explains the missing approval prerequisite without asking for a retry", async () => {
    const h = await consoleHarness([]);
    const res = await h.get(ALICE, "/defend/test-run");
    expect(res.status).toBe(403);
    expect(res.body).toContain("No signing passkey");
    expect(res.body).not.toContain("practice check did not finish");
    expect(res.body).not.toContain("Review Defend before retrying");
  });
  it("offers no test run without a signing page and explains the missing setup", async () => {
    const ledger = new Ledger();
    ledger.genesis([newKey(K1)]);
    const h = await consoleHarness([], { empty: true });
    h.deps.authority = {
      fold: async () => run(ledger),
      keeperOf: () => K1,
      invoke: () => {
        throw new Error("unused");
      },
      outcomes: new SignOutcomes(),
    };
    Object.assign(h.deps.config.config.console, { signing_hostname: null });
    const card = await h.get(ALICE, "/defend");
    expect(card.body).not.toContain('href="/defend/test-run"');
    const res = await h.get(ALICE, "/defend/test-run");
    expect(res.status).toBe(403);
    expect(res.body).toContain("signing page is not configured");
    expect(res.body).not.toContain("No signing passkey");
  });

  it("escapes the signing hostname in the test run link", async () => {
    const ledger = new Ledger();
    ledger.genesis([newKey(K1)]);
    const h = await consoleHarness([], { empty: true, hosts: { console: "console.wd.example.test", signer: RP_ID } });
    h.deps.authority = {
      fold: async () => run(ledger),
      keeperOf: () => K1,
      invoke: () => Promise.reject(new Error("unused")),
      outcomes: new SignOutcomes(),
    };
    Object.assign(h.deps.config.config.console, { signing_hostname: 'sign.example.test"&' });
    const res = await h.get(ALICE, "/defend/test-run");
    expect(res.status).toBe(200);
    expect(res.body).toContain('href="https://sign.example.test&quot;&amp;/sign#');
  });

  it("requires an enrolled key for practice and points to Passkeys", async () => {
    const ledger = new Ledger();
    ledger.genesis([newKey(K1)]);
    const state = run(ledger);
    const h = await consoleHarness([], { empty: true, hosts: { console: "console.wd.example.test", signer: RP_ID } });
    h.deps.authority = {
      fold: async () => ({
        ...state,
        roster: { ...state.roster, keepers: state.roster.keepers.map((k) => ({ ...k, credentials: [] })) },
      }),
      keeperOf: () => K1,
      invoke: () => Promise.reject(new Error("unused")),
      outcomes: new SignOutcomes(),
    };
    const r = await h.get(ALICE, "/defend/test-run");
    expect(r.status).toBe(403);
    expect(r.body).toContain("Signing passkey required");
    expect(r.body).toContain('href="/passkeys"');
    expect(r.body).not.toContain("before retrying");
  });
  it("review and sign without a response plan or an action write", async () => {
    const ledger = new Ledger();
    const key = newKey(K1);
    ledger.genesis([key]);
    const h = await consoleHarness([], { empty: true, hosts: { console: "console.wd.example.test", signer: RP_ID } });
    h.deps.authority = {
      fold: () => Promise.resolve(run(ledger)),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      invoke: () => Promise.reject(new Error("a test run may not invoke the notary")),
      outcomes: new SignOutcomes(),
    };
    expect((await h.get(ALICE, "/defend")).body).toContain('href="/defend/test-run"');
    expect((await h.get(VIEWER, "/defend/test-run")).status).toBe(403);
    const review = await h.get(ALICE, "/defend/test-run");
    expect(review.status).toBe(200);
    const fragment = /\/sign#([A-Za-z0-9_-]+)/.exec(review.body)?.[1];
    if (!fragment) throw new Error("missing test run signer link");
    const packet = JSON.parse(Buffer.from(fragment, "base64url").toString("utf8")) as { body: string; intent: string };
    const sig = assertion(key, packet.body);
    const fields = {
      body: packet.body,
      intent: packet.intent,
      sig_credential_id: sig.credential_id,
      sig_authenticator_data: sig.authenticator_data,
      sig_client_data_json: sig.client_data_json,
      sig_signature: sig.signature,
    };
    expect((await h.post(ALICE, "/defend/test-run/decide", { ...fields, sig_signature: "invalid" })).status).toBe(422);
    h.clock.now = new Date(h.clock.now.getTime() + 29 * 60_000);
    const accepted = await h.post(ALICE, "/defend/test-run/decide", fields);
    expect(accepted.status).toBe(200);
    expect(accepted.body).toContain("Test run passed");
    expect((await h.get(ALICE, "/defend")).body).toContain("Your passkey verified.");
    expect(await h.state.listRunRequests(0, Date.parse("2030-01-01"))).toEqual({ ids: [], truncated: false });
    expect((await h.state.listKeys(`${h.state.prefix}/defend/`)).keys).toEqual([]);
  });
});
