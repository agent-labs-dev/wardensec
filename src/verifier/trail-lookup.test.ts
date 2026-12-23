import { describe, expect, it } from "vitest";
import type { SessionKeys } from "./hands/transport.js";
import { trailLookup } from "./ports.js";

const KEYS = { accessKeyId: "ASIAEXAMPLE", secretAccessKey: "s", sessionToken: "t" } as unknown as SessionKeys;
const ATTR = { key: "ResourceName", value: "web" } as const;

/** A CloudTrail that answers each call from `answers` in turn, on a clock only the waits move. */
function trail(answers: ("read" | "throttled" | "refused")[]) {
  let t = 1_000;
  const calls: { region: string; at: number }[] = [];
  const aws = {
    trailAs: (_k: SessionKeys, region: string) => ({
      lookupAll: () => {
        calls.push({ region, at: t });
        const a = answers.shift() ?? "read";
        return Promise.resolve(a === "read" ? { outcome: "read" as const, events: [] } : { outcome: a, code: "x" });
      },
    }),
  } as never;
  const lookup = trailLookup(
    aws,
    (ms) => {
      t += ms;
      return Promise.resolve();
    },
    () => t,
  );
  return { lookup, calls };
}

describe("CloudTrail lookups under LookupEvents' two calls a second", () => {
  it("tries a throttled lookup again, slower, instead of reading it as unread", async () => {
    const { lookup, calls } = trail(["throttled", "throttled", "read"]);
    expect(await lookup(KEYS, "us-east-1", ATTR, new Date(0))).toEqual([]);
    expect(calls.map((c) => c.at - 1_000)).toEqual([0, 500, 1_500]);
  });

  it("paces lookups in one Region and gives up after three throttles or at once on a refusal", async () => {
    const paced = trail([]);
    for (let n = 0; n < 3; n++) await paced.lookup(KEYS, "eu-west-1", ATTR, new Date(0));
    await paced.lookup(KEYS, "us-east-1", ATTR, new Date(0));
    expect(paced.calls.map((c) => [c.region, c.at - 1_000])).toEqual([
      ["eu-west-1", 0],
      ["eu-west-1", 500],
      ["eu-west-1", 1_000],
      ["us-east-1", 1_000],
    ]);
    expect(await trail(["throttled", "throttled", "throttled"]).lookup(KEYS, "us-east-1", ATTR, new Date(0))).toBe(
      null,
    );
    const refused = trail(["refused"]);
    expect(await refused.lookup(KEYS, "us-east-1", ATTR, new Date(0))).toBe(null);
    expect(refused.calls).toHaveLength(1);
  });
});
