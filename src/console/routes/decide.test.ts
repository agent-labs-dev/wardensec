import { describe, expect, it } from "vitest";
import { ulid } from "../../model/ulid.js";
import { runRequestBodyHash } from "../../policy/run-requests.js";
import { ALICE, BOB, consoleHarness, HIGH, signedFields, tail, VIEWER } from "../__fixtures__/signing.js";
import { type DecideTarget, DRAFT_FIELDS, NOTE_MAX_CHARS, runDecideFormId, targetPaths } from "../review.js";
import { DECIDE_ROUTES } from "./decide.js";

// The decision ledger is frozen. This file held the decision path end to end (draft, sign, decide, the scanner's
// reader, the witness, quorums) and the console's drafting of D- records; every one of those had the deleted writer as
// its subject. They are replaced by the tests below: each address answers 410 before it reads the request, to keepers
// and viewers alike, and nothing is drafted, signed, recorded or witnessed. The subject changed again: the 410 routes
// are deleted with the rest of the ledger's leftovers, so each old address meets no route at all, and still nothing is
// drafted, signed or recorded.

describe("the decision ledger's old addresses", () => {
  it("meet no route at every draft and decide address, and write nothing", async () => {
    const h = await consoleHarness();
    const before = [...h.bucket.objects.keys()].sort();
    const D = "D-01J9Q7ZZZZZZZZZZZZZZZZZZZZ";
    for (const path of [
      `/f/${tail(HIGH)}/draft`,
      `/f/${tail(HIGH)}/decide`,
      "/config/draft",
      "/config/decide",
      `/decisions/${D}/draft`,
      `/decisions/${D}/decide`,
    ]) {
      for (const who of [ALICE, BOB, VIEWER]) {
        const res = await h.post(who, path, {
          scope: "finding",
          reason: "accepted_risk",
          note: "x",
          expires_days: "30",
        });
        expect(res.status, `${who} ${path}`).toBe(404);
        expect(res.body).not.toContain("sign#");
      }
    }
    expect(await h.state.getDecisionHead()).toBeNull();
    expect([...h.bucket.objects.keys()].sort()).toEqual(before);
  });
});

describe("the forms other pages post to these routes", () => {
  const D = "D-01J9Q7ZZZZZZZZZZZZZZZZZZZZ";

  // the decision ledger's paths are still spelled once (targetPaths); deleted their routes, so none matches. A run
  // request's two routes still verify their form id.
  it("spells each path and form id once; the frozen ones have no route, and the run request's verify their form id", () => {
    expect(targetPaths({ kind: "finding", fid: "f/2QQQn5XkAB" })).toEqual({
      back: "/f/2QQQn5XkAB",
      backLabel: "Back to the finding",
      draftFrom: "the finding's page",
      draft: "/f/2QQQn5XkAB/draft",
      draftForm: "draft:f:2QQQn5XkAB",
      decide: "/f/2QQQn5XkAB/decide",
      decideForm: "decide:f:2QQQn5XkAB",
    });
    expect(targetPaths({ kind: "config" })).toMatchObject({
      draft: "/config/draft",
      draftForm: "draft:config",
      decide: "/config/decide",
      decideForm: "decide:config",
    });
    expect(targetPaths({ kind: "decision", id: D })).toMatchObject({
      draft: `/decisions/${D}/draft`,
      draftForm: `draft:d:${D}`,
      decide: `/decisions/${D}/decide`,
      decideForm: `decide:d:${D}`,
    });
    const targets: DecideTarget[] = [
      { kind: "finding", fid: "f/2QQQn5XkAB" },
      { kind: "config" },
      { kind: "decision", id: D },
    ];
    for (const target of targets) {
      const paths = targetPaths(target);
      for (const path of [paths.draft, paths.decide]) {
        expect(
          DECIDE_ROUTES.find((r) => r.pattern.test(path)),
          path,
        ).toBeUndefined();
      }
    }
    const run = targetPaths({ kind: "run" });
    const draftRoute = DECIDE_ROUTES.find((r) => r.method === "POST" && r.pattern.test(run.draft));
    expect(draftRoute?.form, run.draft).toBe(run.draftForm);
    const decideRoute = DECIDE_ROUTES.find((r) => r.method === "POST" && r.pattern.test(run.decide));
    expect(typeof decideRoute?.form).toBe("function");
    const sampleBody = {
      v: 1,
      kind: "run",
      instance_id: "wardensec-test",
      created: "2026-09-12T10:00:00.000Z",
      not_after: "2026-09-12T10:15:00.000Z",
      actor: ALICE,
      nonce: "q2Jk0x9vW3lN8sRt5yUe1A",
      note: "check",
    } as const;
    const formFn = decideRoute?.form as (params: Record<string, string>, form: URLSearchParams | null) => string;
    expect(formFn({}, new URLSearchParams({ body: JSON.stringify(sampleBody) }))).toBe(
      runDecideFormId(runRequestBodyHash(sampleBody)),
    );
  });

  it("binds POST /runs/decide intent to body_hash and refuses replaying the same signed run request", async () => {
    const h = await consoleHarness();
    let seq = 0;
    h.deps.newDecisionId = () => `D-${ulid(h.clock.now.getTime(), new Uint8Array(10).fill(++seq))}`;
    const run = targetPaths({ kind: "run" });
    const draft = await h.post(ALICE, run.draft, { note: "re-scan after fix" }, run.draftForm);
    const m = /href="https:\/\/sign\.wardensec\.example\.com\/sign#([A-Za-z0-9_-]+)"/.exec(draft.body);
    if (draft.status !== 200 || m?.[1] === undefined) throw new Error(`no signer link (HTTP ${draft.status})`);
    const handoff = JSON.parse(Buffer.from(m[1], "base64url").toString("utf8")) as {
      return: string;
      intent: string;
      body: Parameters<typeof signedFields>[1];
    };
    const posted = signedFields(handoff.intent, handoff.body, h.alice);

    // An intent issued for a different body_hash is refused with 400 and writes nothing.
    const wrongIntent = h.intent(ALICE, runDecideFormId("0".repeat(64)));
    const mismatched = await h.post(ALICE, handoff.return, { ...posted, intent: wrongIntent });
    expect(mismatched.status).toBe(400);

    // First valid submission lands.
    const first = await h.post(ALICE, handoff.return, posted);
    expect(first.status).toBe(303);
    expect(first.headers.location).toMatch(/^\/runs\?requested=/);
    const objectCountAfterFirst = h.bucket.objects.size;

    // Replaying the exact same signed body+sig under a valid intent is refused with 409 and writes nothing new.
    const second = await h.post(ALICE, handoff.return, posted);
    expect(second.status).toBe(409);
    expect(h.bucket.objects.size).toBe(objectCountAfterFirst);
  });

  // the decision-ledger drafts' value lists (scopes, reasons, overlay keys, actions, confidences) went with the reader;
  // the field names stay, since the frozen addresses still name them.
  it("names the draft fields as the console design does", () => {
    expect(DRAFT_FIELDS).toEqual({
      finding: ["scope", "reason", "note", "expires_days", "proposed_by_model", "model_confidence"],
      config: ["key", "entries", "note", "expires_days"],
      admin: ["what", "setting_key", "setting_value", "secret", "secret_value", "note", "expires_days"],
      decision: ["action", "note"],
      // Send test names one channel on the Runs form.
      run: ["note", "send_test"],
    });
    expect(NOTE_MAX_CHARS).toBe(200);
  });
});
