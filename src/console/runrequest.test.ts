import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { type FoldState, fold } from "../authority/kernel/fold.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { RunRequest } from "../model/run-request.js";
import { DAY, keeperId, Ledger, MIN, newKey } from "../testing/authority-ledger.js";
import { ALICE, consoleHarness, type Harness, signedFields } from "./__fixtures__/signing.js";
import { targetPaths } from "./review.js";
import type { AuthorityConsoleDeps } from "./types.js";

// acceptance: Send test is a run request naming one channel, signed like any run request, recorded only when the
// channel is an effective Slack channel or signed webhook in the console's fold. The words it sends are fixed (destination.ts), and the
// push step, never the console, sends them.

const RUN_FORM = targetPaths({ kind: "run" }).draftForm;
const K1 = keeperId(1);
const SLACK = "https://hooks.slack.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx";
const SLACK_FP = createHash("sha256").update(SLACK, "utf8").digest("hex");
const ALARM = { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) };
const OWNER = { channel_id: "C-0000000b", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: K1 };
const ROOM = { channel_id: "C-0000000c", role: "report", kind: "webhook", fp: SLACK_FP, format: "chat" };

const HOOK = { ...ROOM, channel_id: "C-0000000d", format: "json", fp: "4".repeat(64) };

function ledgerState(stage: boolean): FoldState {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a], undefined, {
    channels: [ALARM, OWNER, ROOM, HOOK] as unknown as Json,
    egress: { hosts: ["hooks.slack.com", "hooks.example.com"] },
  });
  if (stage) {
    L.put("secret.stage", K1, { secret: "notify_address", value_id: "v_room", fingerprint: SLACK_FP }, { key: a });
    L.put("secret.stage", K1, { secret: "notify_address", value_id: "v_hook", fingerprint: HOOK.fp }, { key: a });
    L.put(
      "secret.stage",
      K1,
      { secret: "webhook_signing_key", value_id: "v_key", fingerprint: "7".repeat(64) },
      { key: a },
    );
    L.wait(DAY + 10 * MIN);
  }
  return fold(L.input(), L.now());
}

function withLedger(h: Harness, state: FoldState | null): void {
  const authority = {
    fold: () => (state === null ? Promise.reject(new Error("ledger unreadable")) : Promise.resolve(state)),
  } as unknown as AuthorityConsoleDeps;
  h.deps.authority = authority;
}

async function sendTest(h: Harness, channel: string, beforeReturn?: () => void) {
  const draft = await h.post(ALICE, "/runs/request", { send_test: channel }, RUN_FORM);
  const m = /href="https:\/\/sign\.wardensec\.example\.com\/sign#([A-Za-z0-9_-]+)"/.exec(draft.body);
  if (draft.status !== 200 || m?.[1] === undefined) return { draft, res: null, body: null };
  const handoff = JSON.parse(Buffer.from(m[1], "base64url").toString("utf8")) as {
    intent: string;
    body: Record<string, unknown>;
    return: string;
  };
  beforeReturn?.();
  const res = await h.post(ALICE, handoff.return, signedFields(handoff.intent, handoff.body, h.alice));
  return { draft, res, body: handoff.body };
}

async function requests(h: Harness): Promise<RunRequest[]> {
  const listed = await h.state.listRunRequests(0, 8.64e15);
  const out: RunRequest[] = [];
  for (const id of listed.ids) {
    const r = await h.state.getRunRequest(id);
    if (r !== null) out.push(RunRequest.parse(r));
  }
  return out;
}

describe("Send test is a run request with fixed text to an effective channel", () => {
  it.each([ROOM, HOOK])(
    "rechecks $format at signed return on ECS and records only an effective channel",
    async (channel) => {
      const h = await consoleHarness();
      h.deps.config.hosting = "ecs";
      withLedger(h, ledgerState(true));
      const refused = await sendTest(h, channel.channel_id, () => withLedger(h, ledgerState(false)));
      expect(refused.draft.status).toBe(200);
      expect(refused.res?.status).toBe(409);
      expect(await requests(h)).toEqual([]);
      withLedger(h, ledgerState(true));
      const { draft, res } = await sendTest(h, channel.channel_id);
      expect(draft.status).toBe(200);
      expect(res?.status).toBe(303);
      expect((await requests(h)).map((r) => r.send_test)).toEqual([channel.channel_id]);
      expect((await h.post(ALICE, "/runs/request", { note: "checking" }, RUN_FORM)).status).toBe(200);
    },
  );

  it("records a signed request naming an effective Slack channel, and nothing but its id", async () => {
    const h = await consoleHarness();
    withLedger(h, ledgerState(true));
    const { draft, res, body } = await sendTest(h, ROOM.channel_id);
    expect(draft.body).toContain("the selected Slack channel or signed webhook");
    expect(draft.body).toContain("can start a manual scan at the next gate check");
    expect(draft.body).toContain("uses one of the day&#39;s manual runs");
    expect(draft.body).toContain("The request names channel C-0000000c.");
    expect(body).toMatchObject({ kind: "run", send_test: ROOM.channel_id, note: "Send test" });
    expect(JSON.stringify(body)).not.toContain("hooks.slack.com");
    expect(res?.status).toBe(303);
    expect(res?.headers.location).toMatch(/^\/runs\?requested=/);
    const stored = await requests(h);
    expect(stored.map((r) => r.send_test)).toEqual([ROOM.channel_id]);
  });

  it("records the signed JSON test request by channel id alone", async () => {
    const h = await consoleHarness();
    withLedger(h, ledgerState(true));
    const { body, res } = await sendTest(h, HOOK.channel_id);
    expect(res?.status).toBe(303);
    expect(body).toMatchObject({ kind: "run", send_test: HOOK.channel_id, note: "Send test" });
    expect(JSON.stringify(body)).not.toContain(HOOK.fp);
    expect((await requests(h)).map((r) => r.send_test)).toEqual([HOOK.channel_id]);
  });

  it("refuses a channel whose address is not staged and one not in effect, recording nothing", async () => {
    for (const [state, channel] of [
      [ledgerState(false), ROOM.channel_id],
      [ledgerState(true), "C-ffffffff"],
    ] as const) {
      const h = await consoleHarness();
      withLedger(h, state);
      const { res } = await sendTest(h, channel);
      expect(res?.status).toBe(409);
      expect(await requests(h)).toEqual([]);
    }
  });

  it("refuses when the ledger cannot be read, and never takes a pasted URL as a channel", async () => {
    const h = await consoleHarness();
    withLedger(h, null);
    expect((await sendTest(h, ROOM.channel_id)).res?.status).toBe(409);
    const pasted = await sendTest(h, SLACK);
    expect(pasted.res).toBeNull();
    expect(pasted.draft.status).toBe(400);
    expect(await requests(h)).toEqual([]);
  });

  it("a request without send_test is still a plain run request", async () => {
    const h = await consoleHarness();
    const draft = await h.post(ALICE, "/runs/request", { note: "checking" }, RUN_FORM);
    expect(draft.status).toBe(200);
    expect(draft.body).toContain("Ask Warden to scan now");
  });
});
