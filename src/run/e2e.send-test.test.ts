import { createHash } from "node:crypto";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { FoldClock } from "../authority/time.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { stateKeys } from "../model/index.js";
import { DeliveryBook } from "../notify/delivery.js";
import { DAY, HOUR, keeperId, Ledger, MIN, newKey } from "../testing/authority-ledger.js";
import { ledgerSources } from "../testing/authority-run.js";
import type { PinnedRequest } from "../witness/courier/webhook.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  HUB,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import type { GateRun } from "./gate.js";
import { type RunResult, runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// end to end: a Send test rides a manual run, and the run's own push step (persist_post) sends the fixed words to the
// one channel the request named, by the staged URL, only when its own fold holds that channel as an effective Slack
// channel whose address stage has applied. The network is the only stand-in: the name lookup and the pinned POST.

const posts: PinnedRequest[] = [];
const proxy = "http://wardensec-egress:3128";
vi.mock("node:dns/promises", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:dns/promises")>();
  return { ...real, lookup: () => Promise.resolve([{ address: "34.0.0.10", family: 4 }]) };
});
vi.mock("../witness/courier/webhook.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../witness/courier/webhook.js")>();
  return {
    ...real,
    pinnedPost: (r: PinnedRequest) => {
      posts.push(r);
      return Promise.resolve({ status: 200 });
    },
  };
});

const K1 = keeperId(1);
const ROOM_URL = "https://hooks.slack.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx";
const OTHER_URL = "https://hooks.slack.com/services/T0A1B2C3/B0A1B2C3/zyxwvutsrqponmlkjihgfedc";
const fp = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const ROOM = "C-0000000c";
const OTHER = "C-0000000d";
const log = createObsLogger({ level: "silent" });

function world(stageRoom: boolean) {
  const estate = makeOfflineEstate();
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const L = new Ledger(HUB, config.config.instance_id);
  L.t = estate.clock.now() - 2 * DAY;
  const a = newKey(K1);
  L.genesis([a], undefined, {
    channels: [
      { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
      { channel_id: "C-0000000b", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: K1 },
      { channel_id: ROOM, role: "report", kind: "webhook", fp: fp(ROOM_URL), format: "chat" },
      { channel_id: OTHER, role: "report", kind: "webhook", fp: fp(OTHER_URL), format: "chat" },
    ],
    egress: { hosts: ["hooks.slack.com"] },
  });
  const stage = (url: string) =>
    L.put("secret.stage", K1, { secret: "notify_address", value_id: "v_x", fingerprint: fp(url) }, { key: a });
  // The other room's address is staged and applied; the room under test only when asked.
  stage(OTHER_URL);
  if (stageRoom) stage(ROOM_URL);
  L.wait(DAY + HOUR);
  L.t = Math.min(L.t, estate.clock.now() - MIN);
  return { estate, config, paths, L };
}

function runWith(w: ReturnType<typeof world>, verdict: GateRun): Promise<RunResult> {
  installAwsMocks(w.estate.clock, w.estate.scenario);
  return runLifecycle({
    config: w.config,
    log,
    env: { ...ENV, HTTPS_PROXY: proxy },
    paths: w.paths,
    clock: w.estate.clock,
    random: deterministicRandom("send-test"),
    ...buildStages({
      ...w.estate.deps(1),
      authority: () => ledgerSources(w.L, () => ({})),
      authorityClock: () => new FoldClock({ wall: () => w.estate.clock.now(), mono: () => 0 }),
      // The URLs staged for the push step: both rooms' (WR wiring supplies these from the staged Secret).
      slackWebhooks: () => Promise.resolve([ROOM_URL, OTHER_URL]),
    }),
    gate: () => Promise.resolve(verdict),
  });
}

// The whole message as the room gets it: the fixed words in the frame that names the account, with previews off.
const TEST_BODY = JSON.stringify({
  text: [
    `TEST RUN: Warden alert test (account ending ${HUB.slice(-4)})`,
    "TEST RUN. Nothing happened: this mail checks that Warden's alerts reach you.",
    "If it reached the wrong person, change the address under Alerts in Settings.",
  ].join("\n"),
  unfurl_links: false,
  unfurl_media: false,
});
// Any post with the test's words, whatever else it says.
const isSendTest = (p: PinnedRequest): boolean => p.body.includes("TEST RUN");

const manual = (send_test?: string): GateRun => ({
  run: true,
  trigger: "manual",
  request_id: "01J9Q7ZZZZZZZZZZZZZZZZZZZZ",
  ...(send_test === undefined ? {} : { send_test }),
  sentence: "Requested by alice@example.com: Send test",
});

describe("the push step sends Send test's fixed words to the one channel named", () => {
  const TIMEOUT = 120_000;
  const sent: Record<string, PinnedRequest[]> = {};
  const books: Record<string, DeliveryBook> = {};

  beforeAll(async () => {
    for (const [name, w, v] of [
      ["named", world(true), manual(ROOM)],
      ["unstaged", world(false), manual(ROOM)],
      ["email", world(true), manual("C-0000000a")],
      ["none", world(true), manual()],
    ] as const) {
      posts.length = 0;
      const r = await runWith(w, v);
      expect(r.gate?.run).toBe(true);
      sent[name] = [...posts];
      if (name === "named" || name === "unstaged")
        expect(
          w.estate.bucket.getJson(
            stateKeys.runDelivery(
              { instance_id: w.config.config.instance_id, profile: w.config.config.scan.profile },
              r.run_id,
            ),
          ),
        ).toMatchObject({
          channels: expect.arrayContaining([
            expect.objectContaining({ channel_id: ROOM, kind: "slack", outcome: name === "named" ? "sent" : "failed" }),
          ]),
        });
      const key = stateKeys.delivery({
        instance_id: w.config.config.instance_id,
        profile: w.config.config.scan.profile,
      });
      const bytes = w.estate.bucket.objects.get(key);
      if (bytes !== undefined) books[name] = DeliveryBook.parse(JSON.parse(new TextDecoder().decode(bytes)));
    }
  }, TIMEOUT);

  it("posts the fixed body, once, to the named channel's staged URL and nowhere else", () => {
    const testPosts = (sent.named ?? []).filter(isSendTest);
    expect(testPosts.map((p) => p.url.toString())).toEqual([ROOM_URL]);
    expect(testPosts[0]?.body).toBe(TEST_BODY);
    expect(testPosts[0]?.hostname).toBe("hooks.slack.com");
    expect(testPosts[0]?.proxy).toBe(proxy);
  });

  it("sends nothing when the channel's address stage has not applied, to an e-mail channel, or with no Send test", () => {
    for (const name of ["unstaged", "email", "none"]) {
      expect((sent[name] ?? []).filter(isSendTest)).toEqual([]);
    }
  });

  // Send test always leaves a statement against the channel it named: delivered when it posted, and a failed `unstaged`
  // delivery when the channel is signed but no applied stage put its URL in the push step's Secret.
  it("writes a statement to the book either way: delivered, or failed as unstaged", () => {
    const last = (name: string) => books[name]?.targets[ROOM]?.history.at(-1);
    expect(last("named")).toMatchObject({ message: "notice", outcome: "delivered" });
    expect(last("unstaged")).toMatchObject({ message: "notice", outcome: "failed", reason: "unstaged" });
    expect(books.email?.targets[ROOM]).toBeUndefined();
  });
});
