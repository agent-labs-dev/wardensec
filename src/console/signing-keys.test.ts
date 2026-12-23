import { describe, expect, it, vi } from "vitest";
import type { FoldInput, FoldState } from "../authority/kernel/fold.js";
import { ALICE, BOB, consoleHarness, type Harness, signedFields } from "./__fixtures__/signing.js";
import { lastUsedOf } from "./authority/last-used.js";
import { signReadiness, verifyKeeper } from "./plan/sign.js";
import { targetPaths } from "./review.js";
import type { AuthorityConsoleDeps, RequestContext } from "./types.js";

// Genesis makes the founder's passkey in the authority roster alone. Here Alice's only key is that one, as on a fresh
// install, and every page that asks for a signature must offer it.

const RUN_FORM = targetPaths({ kind: "run" }).draftForm;
const SIGNER = /href="https:\/\/sign\.wardensec\.example\.com\/sign#([A-Za-z0-9_-]+)"/;

function genesisRoster(h: Harness, over: Partial<{ state: string; frozen: boolean }> = {}): FoldState {
  const c = h.alice.credential;
  return {
    status: "folded",
    degraded: null,
    freezes: over.frozen === true ? [{ credential_id: c.id, in_force: true }] : [],
    roster: {
      keepers: [
        {
          keeper_id: "k_alice",
          state: "confirmed",
          credentials: [
            {
              credential_id: c.id,
              alg: c.alg,
              spki: Buffer.from(c.public_key, "base64").toString("base64url"),
              label: "Laptop",
              key_class: "device_bound",
              state: over.state ?? "live",
              enrolled_seq: 0,
            },
          ],
        },
      ],
      invites: [],
    },
  } as unknown as FoldState;
}

async function afterGenesis(over: Parameters<typeof genesisRoster>[1] = {}): Promise<Harness> {
  // Nobody is listed with a key in the operators store, as on an install that ships no operators file.
  const h = await consoleHarness(undefined, { credentials: { [ALICE]: [], [BOB]: [] } });
  const state = genesisRoster(h, over);
  h.deps.authority = {
    fold: () => Promise.resolve(state),
    keeperOf: (identity: { email: string }) => (identity.email === ALICE ? "k_alice" : null),
  } as unknown as AuthorityConsoleDeps;
  return h;
}

function handoff(body: string): {
  intent: string;
  body: Record<string, unknown>;
  return: string;
  credentials: string[];
} {
  const m = SIGNER.exec(body);
  if (m?.[1] === undefined) throw new Error("no signer link");
  return JSON.parse(Buffer.from(m[1], "base64url").toString("utf8")) as never;
}

describe("the passkey genesis made counts everywhere a signature is asked for", () => {
  it("Passkeys lists the genesis passkey and says it is held, never 'no passkey yet' or 'your first passkey'", async () => {
    const h = await afterGenesis();
    const page = (await h.get(ALICE, "/passkeys")).body;
    expect(page).toContain(`data-credential="${h.alice.credential.id}"`);
    expect(page).toContain("Laptop");
    expect(page).toContain("the first signature, in the ledger");
    expect(page).not.toContain("You hold no passkey yet");
    expect(page).not.toContain("This is your first passkey");
    expect(page).toContain("a passkey you already hold authorizes it");
  });

  it("dates the genesis passkey's last use at its registration, never 'never', when a complete read finds no later signature", async () => {
    const h = await afterGenesis();
    const state = {
      ...genesisRoster(h),
      install: { genesis_lm: Date.parse("2026-10-05T08:30:15Z") },
      signed_at: new Map(),
    };
    const read = lastUsedOf(
      { hub: [], mailbox: [], capped: false } as unknown as FoldInput,
      state as unknown as FoldState,
    );
    expect(read.complete).toBe(true);
    expect(read.at.size).toBe(0);
    (h.deps.authority as { lastUsed?: unknown }).lastUsed = async () => read;
    const page = (await h.get(ALICE, "/passkeys")).body;
    const row = /<tr data-credential="[^"]+">[\s\S]*?<\/tr>/.exec(page.split('id="passkey-rows"')[1] ?? "")?.[0] ?? "";
    expect(row).toContain("<td>Registered 5 Oct 2026, 08:30 UTC</td>");
    expect(row).not.toContain("<td>never</td>");
  });

  it("Run a scan now offers the signer with the genesis passkey, and the signed request is recorded", async () => {
    const h = await afterGenesis();
    const draft = await h.post(ALICE, "/runs/request", { note: "benchmark" }, RUN_FORM);
    expect(draft.status).toBe(200);
    expect(draft.body).not.toContain("Register a passkey");
    const link = handoff(draft.body);
    expect(link.credentials).toEqual([h.alice.credential.id]);
    const res = await h.post(ALICE, link.return, signedFields(link.intent, link.body, h.alice));
    expect(res.status).toBe(303);
    expect(res.headers.location).toMatch(/^\/runs\?requested=/);
  });

  it("another keeper's roster key never signs for this person, and a frozen or revoked key offers nothing", async () => {
    const h = await afterGenesis();
    const bob = await h.post(BOB, "/runs/request", { note: "x" }, RUN_FORM);
    expect(bob.body).toContain("Register a passkey");
    for (const over of [{ frozen: true }, { state: "revoked" }]) {
      const g = await afterGenesis(over);
      const draft = await g.post(ALICE, "/runs/request", { note: "x" }, RUN_FORM);
      expect(draft.body).toContain("You hold no passkey yet");
      expect(SIGNER.test(draft.body)).toBe(false);
    }
  });

  it("a ledger the console cannot read counts no roster key, and says the ledger is unread, not 'no passkey'", async () => {
    const h = await afterGenesis();
    h.deps.authority = {
      fold: () => Promise.reject(new Error("ledger unreadable")),
      keeperOf: () => "k_alice",
    } as unknown as AuthorityConsoleDeps;
    const draft = await h.post(ALICE, "/runs/request", { note: "x" }, RUN_FORM);
    expect(draft.body).toContain("could not be read just now");
    expect(draft.body).not.toContain("Register a passkey");
    expect(SIGNER.test(draft.body)).toBe(false);
    const page = (await h.get(ALICE, "/passkeys")).body;
    expect(page).toContain("could not be read just now");
    expect(page).not.toContain("You hold no passkey yet");
  });

  it("a keeper the operators file does not list is pointed at the ledger's own flow, never a register sure to refuse", async () => {
    const h = await afterGenesis();
    const ops = await h.deps.store.operators();
    vi.spyOn(h.deps.store, "operators").mockResolvedValue({ ...ops, operators: [] });
    const page = (await h.get(ALICE, "/passkeys")).body;
    expect(page).toContain(`data-credential="${h.alice.credential.id}"`);
    expect(page).toContain('id="ledger-passkeys"');
    expect(page).toContain('href="/settings#your-passkeys"');
    // The spare is started here, as the same ledger draft Settings makes, which goes on to the signer's enrolment page.
    expect(page).toMatch(
      /<form method="post" action="\/authority\/credential\.add\/draft"><input type="hidden" name="intent" value="[^"]+"><input type="hidden" name="class" value="root"><input type="hidden" name="fields" value="\{\}">/,
    );
    expect(page).not.toContain("Register this device");
    expect(page).not.toContain(">Remove</a>");
  });

  it("Defend's plan page offers the signer with the genesis passkey, and its signature verifies", async () => {
    const h = await afterGenesis();
    const hash = "ab".repeat(32);
    const sig = h.alice.sign(hash);
    const form = new URLSearchParams({
      sig_credential_id: sig.credential_id,
      sig_authenticator_data: sig.authenticator_data,
      sig_client_data_json: sig.client_data_json,
      sig_signature: sig.signature,
    });
    const ctx = {
      deps: h.deps,
      identity: { email: ALICE, key: "sub-alice" },
      role: "keeper",
      now: h.clock.now,
      req: { form },
    } as unknown as RequestContext;
    expect(await signReadiness(ctx)).toEqual({
      ok: true,
      signing: "sign.wardensec.example.com",
      credentials: [h.alice.credential.id],
    });
    expect(await verifyKeeper(ctx, hash)).toMatchObject({ ok: true, credential_id: h.alice.credential.id });
  });
});
