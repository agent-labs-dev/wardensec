import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { FOLD_REFUSALS, type FoldState, fold } from "../../authority/kernel/fold.js";
import { channelFingerprint, ownerCommitment, ownerFingerprint } from "../../authority/kernel/genesis.js";
import { lockRowFor } from "../../authority/kernel/kinds/index.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { Clock, notaryDeps } from "../../notary/__fixtures__/notary.js";
import { createNotary } from "../../notary/handler.js";
import { alertDraftCases } from "../../signer/__fixtures__/draft-form-cases.js";
import { checkDraft, fillDraftForm } from "../../signer/__fixtures__/draft-roundtrip.js";
import { assertion, DAY, keeperId, Ledger, MIN, newKey, RP_ID, SETUP_CODE } from "../../testing/authority-ledger.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { doorSealer } from "../door-seal.js";
import { alertsSection } from "../pages/settings/alerts.js";
import type { AuthorityConsoleDeps } from "../types.js";
import {
  CHANNEL_FORM_REFUSALS,
  type ChannelRandom,
  channelForm,
  isChannelForm,
  ownerChannel,
  proveSeal,
  sealText,
  sendTestChannel,
} from "./channels.js";
import { SignOutcomes } from "./decide.js";
import { AUTHORITY_DRAFT_FORM } from "./draft.js";

// acceptance (6; the design's test table: "AM1 4.2 and 6.2 channel classes; re-staging an address is root 72 h; Send
// test only to an effective channel"). Every draft is folded by the real kernel: the class the console names must be
// the class the kernel gives the record.

const K1 = keeperId(1);
const SLACK = "https://hooks.slack.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx";
const SLACK2 = "https://hooks.slack.com/services/T0A1B2C3/B0A1B2C3/zyxwvutsrqponmlkjihgfedc";
const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

let n = 0;
const RANDOM: ChannelRandom = {
  channelId: () => (++n).toString(16).padStart(8, "0"),
  nonce: () => "ab".repeat(16),
  valueId: () => `v_test${++n}`,
};

const OWNER = {
  channel_id: "C-0000000b",
  role: "notice",
  kind: "email",
  fp: "2".repeat(64),
  keeper_id: K1,
  confirm: true,
};
const GENESIS: Json[] = [{ channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) }, OWNER];

function world(over: Record<string, Json> = {}, browser = false) {
  const L = new Ledger();
  const a = newKey(K1);
  if (browser) {
    const owner_fp = ownerFingerprint(SETUP_CODE, "owner@example.com");
    L.genesisCommitment = ownerCommitment(SETUP_CODE, owner_fp);
    L.genesis([a], undefined, { setup: { code: SETUP_CODE, owner_fp } });
  } else L.genesis([a], undefined, { channels: GENESIS, ...over });
  const state = (): FoldState => {
    const s = fold(L.input(), L.now());
    for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
    return s;
  };
  /** Puts the draft's fields as the kernel would receive them, and returns the kernel's decision. */
  const put = (kind: string, fields: string) => {
    const p = L.put(kind, K1, JSON.parse(fields) as Record<string, Json>, { key: a });
    const s = state();
    return { p, d: s.decisions.find((d) => d.body_sha256 === p.body_sha256), s };
  };
  return { L, a, state, put };
}

const form = (o: Record<string, string>) => new URLSearchParams({ channel_form: "1", ...o });

function draftOf(s: FoldState, o: Record<string, string>) {
  const r = channelForm(s, form(o), RANDOM);
  if (!r.ok) throw new Error(`refused: ${r.refusal}`);
  return r.draft;
}

/** Stages a channel URL and waits out its 24-hour lock. */
function staged(w: ReturnType<typeof world>, url = SLACK, format = "chat") {
  const d = draftOf(w.state(), { op: "stage", secret: "notify_address", format, value: url });
  w.put(d.kind, d.fields);
  w.L.wait(DAY + 10 * MIN);
}

function confirmSecond(fixture: ReturnType<typeof world>) {
  const b = newKey(keeperId(2));
  const invitation = fixture.L.put(
    "keeper.invite",
    K1,
    {
      person: { keeper_id: b.keeper, email_hmac: "5".repeat(64), display: "Second keeper" },
      expires: new Date(fixture.L.t + 6 * DAY).toISOString().replace(".000Z", "Z"),
    },
    { key: fixture.a },
  );
  fixture.L.wait(DAY + 10 * MIN);
  const accepted = fixture.L.enrolling("keeper.accept", b.keeper, Ledger.ref(invitation), [b]);
  fixture.L.put(
    "keeper.confirm",
    K1,
    {
      ...Ledger.ref(accepted),
      spki_sha256: [createHash("sha256").update(Buffer.from(b.spki, "base64url")).digest("hex")],
    },
    { key: fixture.a },
  );
  fixture.L.wait(3 * DAY + 10 * MIN);
  return b;
}

describe("alert setup after confirming a second approver", () => {
  const notice = { op: "add_email", role: "notice", keeper: keeperId(2), address: "second@example.com" };
  const email = { op: "add_email", role: "alarm", address: "pager@example.com" };

  function pair() {
    const w = world({}, true);
    const b = confirmSecond(w);
    expect(w.state().witness_records.channels).toMatchObject([{ role: "notice", keeper_id: K1 }]);
    const apply = (fields: Record<string, string>) => {
      const d = draftOf(w.state(), fields);
      const placed = w.put(d.kind, d.fields);
      expect(placed.d?.cls).toBe(d.cls);
      if (placed.d?.status === "pending") w.L.put("approve", b.keeper, Ledger.ref(placed.p), { key: b });
      w.L.wait(DAY + 10 * MIN);
      expect(w.state().decisions.find((x) => x.body_sha256 === placed.p.body_sha256)?.status).toBe("applied");
      return d;
    };
    return { w, b, apply };
  }

  it.each(["add_email", "add_slack", "add_webhook"])("adds %s before or after the missing notice", (op) => {
    for (const noticeFirst of [false, true]) {
      const { w, apply } = pair();
      if (noticeFirst) expect(apply(notice)).toMatchObject({ cls: "root", wait: "24h" });
      const value = op === "add_slack" ? SLACK : "https://alerts.example.com/hook";
      if (op !== "add_email")
        apply({ op: "stage", secret: "notify_address", format: op === "add_slack" ? "chat" : "json", value });
      if (op === "add_webhook") apply({ op: "stage", secret: "webhook_signing_key", value: "x".repeat(40) });
      const alarm = apply(op === "add_email" ? email : { op, role: "alarm", fp: sha(value) });
      expect(alarm.cls).toBe(op === "add_email" ? "loud" : "root");
      if (!noticeFirst) expect(apply(notice)).toMatchObject({ cls: "root", wait: "24h" });
      const state = w.state();
      const channels = state.witness_records.channels ?? [];
      expect(channels).toHaveLength(3);
      for (const c of channels.filter((c) => c.role === "alarm" || c.keeper_id === notice.keeper)) {
        expect(channelForm(state, form({ op: "remove", channel_id: c.channel_id }), RANDOM)).toEqual({
          ok: false,
          refusal: c.role === "alarm" ? "channels_no_alarm" : "channels_notice_missing",
        });
      }
    }
  });

  it("rejects unrelated additions and notices for unconfirmed keepers", () => {
    const { w } = pair();
    for (const fields of [
      { ...email, role: "report" },
      { ...notice, keeper: K1 },
    ])
      expect(channelForm(w.state(), form(fields), RANDOM)).toEqual({ ok: false, refusal: "channels_no_alarm" });
    expect(channelForm(w.state(), form({ ...notice, keeper: keeperId(3) }), RANDOM)).toEqual({
      ok: false,
      refusal: "channels_unknown_keeper",
    });
  });

  it("does not let a pending notice erase an alarm added during its lock", () => {
    const { w, b, apply } = pair();
    const d = draftOf(w.state(), notice);
    const { p } = w.put(d.kind, d.fields);
    w.L.put("approve", b.keeper, Ledger.ref(p), { key: b });
    apply(email);
    const state = w.state();
    expect(state.decisions.find((x) => x.body_sha256 === p.body_sha256)?.failed).toBe("channels_no_alarm");
    expect(state.witness_records.channels?.some((c) => c.role === "alarm")).toBe(true);
  });
});

describe("channel classes as AM1 4.2 and 6.2, from the kernel", () => {
  it("only Pager email can be added without a wait", () => {
    for (const role of ["alarm", "report"]) {
      const w = world();
      const d = draftOf(w.state(), { op: "add_email", role, address: "Ops@Example.com " });
      const cls = role === "alarm" ? "loud" : "root";
      expect(d).toMatchObject({ kind: "witness.channels", cls, wait: role === "alarm" ? "none" : "24h" });
      expect(w.put(d.kind, d.fields).d?.cls).toBe(cls);
    }
  });

  it("adding a notice channel is root with the widening-row lock, mailed to the old and the owner address", () => {
    const w = world();
    const d = draftOf(w.state(), { op: "add_email", role: "notice", keeper: K1, address: "me@example.com" });
    expect(d).toMatchObject({ cls: "root", wait: "24h", mails_old_and_owner: true });
    expect(w.put(d.kind, d.fields).d?.cls).toBe("root");
    expect(lockRowFor("witness.channels", "root")).toBe("root.long");
  });

  it("changing an approver's confirmation address is root 24 h", () => {
    const w = world();
    const add = draftOf(w.state(), { op: "add_email", role: "notice", keeper: K1, address: "two@example.com" });
    w.put(add.kind, add.fields);
    w.L.wait(3 * DAY + 10 * MIN);
    const second = w
      .state()
      .witness_records.channels?.find((c) => c.channel_id !== OWNER.channel_id && c.role === "notice");
    expect(second).toBeDefined();
    // The founder's confirmation address is the owner address: fixed here.
    expect(channelForm(w.state(), form({ op: "confirm", channel_id: second?.channel_id ?? "" }), RANDOM)).toEqual({
      ok: false,
      refusal: "owner_fixed",
    });
    // Ticking "confirmation" on a new notice address moves the mark: root.
    const moved = draftOf(w.state(), {
      op: "add_email",
      role: "notice",
      keeper: K1,
      address: "three@example.com",
      confirm: "on",
    });
    expect(moved.cls).toBe("root");
    expect(w.put(moved.kind, moved.fields).d?.cls).toBe("root");
  });

  it("removing any channel is root 72 h; the owner address cannot be removed here", () => {
    const w = world();
    // The kernel refuses a set without an alarm, so removing the only one is refused before signing, by its word.
    expect(channelForm(w.state(), form({ op: "remove", channel_id: "C-0000000a" }), RANDOM)).toEqual({
      ok: false,
      refusal: "channels_no_alarm",
    });
    const w2 = world();
    const add = draftOf(w2.state(), { op: "add_email", role: "alarm", address: "pager@example.com" });
    w2.put(add.kind, add.fields);
    const rm = draftOf(w2.state(), { op: "remove", channel_id: "C-0000000a" });
    expect(rm).toMatchObject({ cls: "root", wait: "24h", mails_old_and_owner: true });
    expect(w2.put(rm.kind, rm.fields).d?.cls).toBe("root");
    expect(channelForm(w2.state(), form({ op: "remove", channel_id: OWNER.channel_id }), RANDOM)).toEqual({
      ok: false,
      refusal: "owner_fixed",
    });
  });

  it.each(["alarm", "report"])("requires protected staging for a Slack %s address", (role) => {
    const result = channelForm(world().state(), form({ op: "add_slack", role, value: SLACK }), RANDOM);
    expect(result.ok).toBe(false);
  });

  it("re-staging the address behind an existing channel is a remove plus an add: root 72 h, a new channel id", () => {
    const w = world();
    staged(w);
    const add = draftOf(w.state(), { op: "add_slack", role: "alarm", fp: sha(SLACK) });
    expect(add).toMatchObject({
      cls: "root",
      wait: "24h",
      mails_old_and_owner: true,
      egress: { host: "hooks.slack.com", missing: true },
    });
    w.put(add.kind, add.fields);
    w.L.wait(DAY + 10 * MIN);
    const slack = w.state().witness_records.channels?.find((c) => c.kind === "webhook");
    expect(slack?.fp).toBe(sha(SLACK));
    staged(w, SLACK2);
    const re = draftOf(w.state(), { op: "restage", channel_id: slack?.channel_id ?? "", fp: sha(SLACK2) });
    expect(re).toMatchObject({ cls: "root", wait: "24h", mails_old_and_owner: true });
    const next = (JSON.parse(re.fields) as { channels: { channel_id: string; fp: string }[] }).channels;
    expect(next.some((c) => c.channel_id === slack?.channel_id)).toBe(false);
    expect(next.find((c) => c.fp === sha(SLACK2))?.channel_id).not.toBe(slack?.channel_id);
    expect(w.put(re.kind, re.fields).d?.cls).toBe("root");
    // An e-mail channel re-staged is the same: a new id and a new opening.
    const mail = draftOf(w.state(), { op: "restage", channel_id: "C-0000000a", address: "new@example.com" });
    expect(mail.cls).toBe("root");
    expect(mail.seal).toMatchObject({ openings: [{ address: "new@example.com" }] });
  });

  it("refuses a webhook channel whose address is not staged and applied, and a notice webhook", () => {
    const w = world();
    expect(channelForm(w.state(), form({ op: "add_slack", role: "alarm", fp: sha(SLACK) }), RANDOM)).toEqual({
      ok: false,
      refusal: "not_staged",
    });
    expect(channelForm(w.state(), form({ op: "add_slack", role: "notice", fp: sha(SLACK) }), RANDOM)).toEqual({
      ok: false,
      refusal: "bad_role",
    });
    staged(w);
    expect(channelForm(w.state(), form({ op: "add_webhook", role: "report", fp: sha(SLACK) }), RANDOM)).toEqual({
      ok: false,
      refusal: "no_signing_key",
    });
  });

  it("every refusal is a closed word", () => {
    const w = world();
    const forms: Record<string, string>[] = [{}, { op: "nope" }, { op: "add_email", role: "alarm", address: "x y" }];
    for (const o of forms) {
      const r = channelForm(w.state(), form(o), RANDOM);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(CHANNEL_FORM_REFUSALS).toContain(r.refusal);
    }
    expect(isChannelForm("witness.channels", form({}))).toBe(true);
    expect(isChannelForm("policy.change", form({}))).toBe(false);
  });
});

describe("staged values are fingerprinted, access 1 h, and never shown back", () => {
  it("stages a Slack URL as secret.stage notify_address: access, 1 h, the URL's sha256, the host named", () => {
    const w = world();
    const d = draftOf(w.state(), { op: "stage", secret: "notify_address", format: "chat", value: SLACK });
    expect(d).toMatchObject({ kind: "secret.stage", cls: "access", wait: "1h" });
    expect(d.egress).toEqual({ host: "hooks.slack.com", missing: true });
    expect(d.fields).not.toContain("hooks.slack.com");
    expect(JSON.parse(d.fields).value_id).toMatch(/^chat_/);
    const json = draftOf(w.state(), {
      op: "stage",
      secret: "notify_address",
      format: "json",
      value: "https://hooks.example.com/in",
    });
    expect(JSON.parse(json.fields).value_id).toMatch(/^json_/);
    expect(JSON.parse(d.fields)).toMatchObject({ secret: "notify_address", fingerprint: sha(SLACK) });
    expect(w.put(d.kind, d.fields).d?.cls).toBe("access");
    expect(lockRowFor("secret.stage", "access")).toBe("access");
  });

  it("names the egress host as present when first signature carried it", () => {
    const hooked = [
      ...GENESIS,
      { channel_id: "C-0000000c", role: "report", kind: "webhook", fp: "3".repeat(64), format: "chat" },
    ];
    const w = world({ channels: hooked, egress: { hosts: ["hooks.slack.com"] } });
    const d = draftOf(w.state(), { op: "stage", secret: "notify_address", format: "chat", value: SLACK });
    expect(d.egress).toEqual({ host: "hooks.slack.com", missing: false });
  });

  it("refuses a Slack URL that is not one, and a signing key of the wrong shape", () => {
    const w = world();
    for (const value of ["https://example.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx", "http://x", ""]) {
      const r = channelForm(w.state(), form({ op: "stage", secret: "notify_address", format: "chat", value }), RANDOM);
      expect(r).toEqual({ ok: false, refusal: "bad_value" });
    }
    const k = channelForm(w.state(), form({ op: "stage", secret: "webhook_signing_key", value: "short" }), RANDOM);
    expect(k).toEqual({ ok: false, refusal: "bad_value" });
    const m = channelForm(w.state(), form({ op: "stage", secret: "model_key", value: "x".repeat(40) }), RANDOM);
    expect(m).toEqual({ ok: false, refusal: "bad_form" });
  });

  it("the seal proves only the body it was drafted for", () => {
    const w = world();
    const stage = draftOf(w.state(), { op: "stage", secret: "notify_address", format: "chat", value: SLACK });
    const body = canon({ ...(JSON.parse(stage.fields) as Record<string, Json>), kind: "secret.stage" });
    expect(stage.seal).not.toBeNull();
    const sealed = sealText(stage.seal ?? { v: 1, value: "" });
    expect(proveSeal("secret.stage", body, sealed)).toEqual({ v: 1, value: SLACK });
    expect(proveSeal("secret.stage", body, sealText({ v: 1, value: SLACK2 }))).toBeNull();
    const mail = draftOf(w.state(), { op: "add_email", role: "alarm", address: "ops@example.com" });
    const opened = proveSeal("witness.channels", mail.fields, sealText(mail.seal ?? { v: 1, value: "" }));
    expect(opened).toMatchObject({ openings: [{ address: "ops@example.com", nonce: "ab".repeat(16) }] });
    const o = (opened as unknown as { openings: { channel_id: string; nonce: string; address: string }[] }).openings[0];
    expect(channelFingerprint(o?.channel_id ?? "", o?.nonce ?? "", "ops@example.com")).toBe(
      (JSON.parse(mail.fields) as { channels: { channel_id: string; fp: string }[] }).channels.find(
        (c) => c.channel_id === o?.channel_id,
      )?.fp,
    );
    const swapped = sealText({ v: 1, openings: [{ ...(o as NonNullable<typeof o>), address: "evil@example.com" }] });
    expect(proveSeal("witness.channels", mail.fields, swapped)).toBeNull();
    expect(proveSeal("witness.channels", stage.fields, sealed)).toBeNull();
  });
});

describe("Send test only to an effective channel", () => {
  it("requires both applied stages for a signed JSON webhook test", () => {
    const hook = { channel_id: "C-0000000d", role: "alarm", kind: "webhook", fp: "4".repeat(64), format: "json" };
    const w = world({ channels: [...GENESIS, hook] });
    w.put("secret.stage", canon({ secret: "notify_address", value_id: "v_hook", fingerprint: hook.fp }));
    w.L.wait(DAY + 10 * MIN);
    expect(sendTestChannel(w.state(), hook.channel_id)).toEqual({ ok: false, refusal: "no_signing_key" });
    w.put("secret.stage", canon({ secret: "webhook_signing_key", value_id: "v_key", fingerprint: "7".repeat(64) }));
    expect(sendTestChannel(w.state(), hook.channel_id).ok).toBe(false);
    w.L.wait(DAY + 10 * MIN);
    expect(sendTestChannel(w.state(), hook.channel_id)).toMatchObject({ ok: true, channel: hook });
  });

  it("refuses a channel still waiting and an unknown id, and takes an effective Slack channel", () => {
    const w = world();
    staged(w);
    const add = draftOf(w.state(), { op: "add_slack", role: "report", fp: sha(SLACK) });
    w.put(add.kind, add.fields);
    expect(w.state().witness_records.channels?.some((c) => c.kind === "webhook")).toBe(false);
    w.L.wait(DAY + 10 * MIN);
    const s = w.state();
    const slack = s.witness_records.channels?.find((c) => c.kind === "webhook");
    expect(slack).toBeDefined();
    expect(sendTestChannel(s, slack?.channel_id ?? "")).toMatchObject({ ok: true });
    // Email tests use the signed alert request in Settings.
    expect(s.witness_records.channels?.find((c) => c.channel_id === "C-0000000a")?.kind).toBe("email");
    expect(sendTestChannel(s, "C-0000000a")).toMatchObject({ ok: false, refusal: "not_sendable" });
    expect(sendTestChannel(s, "C-ffffffff")).toEqual({ ok: false, refusal: "not_effective" });
    expect(sendTestChannel(s, "https://hooks.slack.com/x")).toEqual({ ok: false, refusal: "unknown_channel" });
    // A removal waiting its 24 hours: the channel is still effective until it lands, then it is not.
    const rm = draftOf(s, { op: "remove", channel_id: slack?.channel_id ?? "" });
    w.put(rm.kind, rm.fields);
    expect(sendTestChannel(w.state(), slack?.channel_id ?? "").ok).toBe(true);
    w.L.wait(3 * DAY + 10 * MIN);
    expect(sendTestChannel(w.state(), slack?.channel_id ?? "")).toEqual({ ok: false, refusal: "not_effective" });
  });

  it("the owner channel is the founder's confirmation address first signature sealed", () => {
    expect(ownerChannel(world().state())?.channel_id).toBe(OWNER.channel_id);
  });
});

describe("through the console's draft and decide routes", () => {
  type Link = { body: string; intent: string; return: string; door?: string };
  const KEY = new Uint8Array(32).fill(9);

  async function routes(o: { sealer?: boolean; fixture?: ReturnType<typeof world>; bindPasskey?: boolean } = {}) {
    const { L, a } = o.fixture ?? world();
    const clock = new Clock(L.t);
    const notary = createNotary(notaryDeps(L, clock).deps);
    const h = await consoleHarness(
      undefined,
      o.bindPasskey ? { hosts: { signer: RP_ID, console: "console.wd.example.test" } } : {},
    );
    h.clock.now = new Date(L.t);
    const sent: Record<string, unknown>[] = [];
    const sealer = doorSealer(KEY);
    const authority: AuthorityConsoleDeps = {
      fold: () => Promise.resolve(fold(L.input(), L.now())),
      invoke: (p) => {
        sent.push(p);
        return notary(p);
      },
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
      ...(o.sealer === false
        ? {}
        : {
            sealDoor: (v: string, sha: string) => sealer.seal(v, sha),
            openDoor: (t: string, sha: string) => sealer.open(t, sha),
          }),
    };
    h.deps.authority = authority;
    const draft = (kind: string, fields: Record<string, string>) =>
      h.post(
        ALICE,
        `/authority/${kind}/draft`,
        { channel_form: "1", note: "Ops pager.", ...fields },
        AUTHORITY_DRAFT_FORM,
      );
    const decide = (link: Link, door: string | undefined) => {
      clock.t = L.t + MIN;
      const record = canon({ v: 2, body_c14n: link.body, sig: assertion(a, link.body) });
      return h.post(ALICE, link.return, { intent: link.intent, record, ...(door === undefined ? {} : { door }) });
    };
    return { L, a, h, sent, sealer, draft, decide };
  }

  const linkOf = (html: string): Link => {
    const m = /href="https:\/\/sign\.wardensec\.example\.com\/warrant#([A-Za-z0-9_-]+)"/.exec(html);
    if (m === null) throw new Error("no signer link");
    return JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8")) as Link;
  };

  it.each(alertDraftCases(K1, sha(SLACK), SLACK))(
    "signs and folds $kind / $variant through its route",
    async ({ kind, variant, values }) => {
      const fixture = world({
        channels: [...GENESIS, { channel_id: "C-0000000c", role: "report", kind: "email", fp: "3".repeat(64) }],
      });
      if (variant === "webhook") {
        fixture.put(
          "secret.stage",
          canon({ secret: "webhook_signing_key", value_id: "v_test_key", fingerprint: "7".repeat(64) }),
        );
      }
      if (variant === "slack" || variant === "webhook") staged(fixture, SLACK, variant === "webhook" ? "json" : "chat");
      const extra: Record<string, string> = {};
      if (variant === "replace webhook") {
        staged(fixture);
        const route = draftOf(fixture.state(), { op: "add_slack", role: "report", fp: sha(SLACK) });
        fixture.put(route.kind, route.fields);
        fixture.L.wait(DAY + 10 * MIN);
        const channel = fixture.state().witness_records.channels?.find((row) => row.fp === sha(SLACK));
        if (!channel) throw new Error("missing enrolled webhook");
        staged(fixture, SLACK2);
        extra.channel_id = channel.channel_id;
        extra.fp = sha(SLACK2);
      }
      if (variant === "confirm notice address") {
        const b = confirmSecond(fixture);
        for (const address of ["second@example.com", "spare@example.com"]) {
          const route = draftOf(fixture.state(), { op: "add_email", role: "notice", keeper: b.keeper, address });
          const notice = fixture.put(route.kind, route.fields);
          fixture.L.put("approve", b.keeper, Ledger.ref(notice.p), { key: b });
          fixture.L.wait(3 * DAY + 10 * MIN);
        }
        const channels = fixture.state().witness_records.channels?.filter((row) => row.keeper_id === b.keeper);
        const channel = channels?.[1];
        if (!channel) throw new Error("missing second keeper's spare notice channel");
        extra.channel_id = channel.channel_id;
      }
      const t = await routes({ fixture, bindPasskey: true });
      if (variant === "verified deployment") {
        const authority = t.h.deps.authority;
        if (!authority) throw new Error("missing alert fixture");
        authority.reviewChannelDeployment = (_state, fields) => {
          const { channels } = JSON.parse(fields) as { channels: { channel_id: string; role: string; kind: string }[] };
          const placements = channels
            .filter(({ kind, role }) => kind === "email" && role !== "report")
            .map(({ channel_id, role }, n) => ({ id: channel_id, slot: role === "notice" ? "owner" : `a${n}` }));
          return Promise.resolve({
            v: 1,
            release_sha256: "a".repeat(64),
            intent_sha256: "b".repeat(64),
            before_sha256: "c".repeat(64),
            nonce: "d".repeat(64),
            placements,
            sealed: [{ id: OWNER.channel_id, token: "E".repeat(80) }],
          });
        };
      }
      const html = alertsSection({
        state: fixture.state(),
        access: { kind: "keeper", intent: t.h.intent(ALICE, AUTHORITY_DRAFT_FORM) },
        now_ms: t.L.t,
        check: null,
        checkable: false,
        runIntent: null,
        checkIntent: null,
      });
      const path = `/authority/${kind}/draft`;
      const options = [...html.matchAll(/<form\b[^>]*>[\s\S]*?<\/form>/g)]
        .map(([markup]) => markup)
        .filter((markup) => markup.includes(`action="${path}"`));
      const posted: Record<string, string> = {
        ...Object.fromEntries(Object.entries(values)),
        ...extra,
        note: "Review the alert change.",
      };
      const markup = options.find((candidate) =>
        Object.entries(posted).every(([name, value]) => {
          if (["op", "secret", "format", "channel_id", "alert_test"].includes(name))
            return candidate.includes(`name="${name}" value="${value}"`);
          return true;
        }),
      );
      if (markup === undefined) throw new Error(`missing rendered form for ${variant}`);
      const hidden = [...markup.matchAll(/<input type="hidden" name="([^"]+)"/g)].map((m) => m[1]);
      const edits = Object.fromEntries(
        Object.entries(posted).filter(
          ([name]) => !hidden.includes(name) && (name !== "note" || kind !== "witness.test"),
        ),
      );
      const body = await checkDraft(t, kind, fillDraftForm(markup, kind, edits));
      expect(Object.hasOwn(body, "channel_deployment")).toBe(variant === "verified deployment");
    },
  );

  it("an e-mail channel: the body holds the fingerprint, the link the sealed opening, the ledger writer gets it proved", async () => {
    const t = await routes();
    const res = await t.draft("witness.channels", { op: "add_email", role: "alarm", address: "pager@example.com" });
    expect(res.status).toBe(200);
    expect(res.body).toContain("Makes Warden louder");
    const link = linkOf(res.body);
    expect(link.body).not.toContain("pager@example.com");
    expect(JSON.stringify(link)).not.toContain("pager@example.com");
    expect(typeof link.door).toBe("string");
    const out = await t.decide(link, link.door);
    expect(out.status).toBe(200);
    expect(out.body).toContain("The ledger writer wrote this decision at position 1");
    const opened = t.sent.at(-1)?.door as string;
    expect(proveSeal("witness.channels", link.body, opened)).toMatchObject({
      openings: [{ address: "pager@example.com" }],
    });
  });

  it("refuses a decide whose opening was lifted from another draft, and sends nothing to the ledger writer", async () => {
    const t = await routes();
    const one = linkOf(
      (await t.draft("witness.channels", { op: "add_email", role: "alarm", address: "a@example.com" })).body,
    );
    const two = linkOf(
      (await t.draft("witness.channels", { op: "add_email", role: "report", address: "b@example.com" })).body,
    );
    const out = await t.decide(two, one.door);
    expect(out.status).toBe(400);
    expect(t.sent).toEqual([]);
  });

  it("a stage names its 1-hour wait and the host, never echoes the value, and drafts nothing without a sealer", async () => {
    const t = await routes();
    const res = await t.draft("secret.stage", { op: "stage", secret: "notify_address", format: "chat", value: SLACK });
    expect(res.status).toBe(200);
    expect(res.body).toContain("Waits at once with two approvers, 1 hour with one approver");
    expect(res.body).toContain("hooks.slack.com yet");
    expect(res.body).toContain("waits 1 hour with two approvers, 24 hours with one approver");
    expect(res.body).not.toContain(SLACK);
    expect(linkOf(res.body).body).not.toContain(SLACK);
    const plain = await routes({ sealer: false });
    const none = await plain.draft("secret.stage", {
      op: "stage",
      secret: "notify_address",
      format: "chat",
      value: SLACK,
    });
    expect(none.status).toBe(503);
  });

  it("refuses a form posted to the other kind's route", async () => {
    const t = await routes();
    const res = await t.draft("witness.channels", {
      op: "stage",
      secret: "notify_address",
      format: "chat",
      value: SLACK,
    });
    expect(res.status).toBe(422);
  });
});
