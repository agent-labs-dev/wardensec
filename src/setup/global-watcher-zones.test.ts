import { expect, it } from "vitest";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { STACK_NAMES } from "../install/contract.js";
import { EVENT_PATTERN_MAX_CHARS, keepsWatcherZones, watcherPatternChars } from "../install/parameter-changes.js";
import { SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { setupAws } from "./aws.js";
import { globalWatcherZones } from "./global-watcher-zones.js";

const home = "eu-central-1";
const other = "us-west-2";
const held = "ZPREVIOUS,ZOTHER";
const faults = [
  "denied",
  "ambiguous",
  "missing zones",
  "empty regions",
  "wrong stack",
  "truncated",
  "duplicate zone",
  "unsettled",
  "put back",
] as const;
function estate(fault?: (typeof faults)[number], proposed?: string, kept = held, denied?: string, peer = other) {
  const visits: string[] = [];
  const aws: AwsCaller = {
    call(service, action, input, schema, options) {
      return Promise.resolve().then(() => {
        const region = options?.region;
        if (action === "DescribeRegions")
          return schema.parse({
            Regions: (fault === "empty regions" ? [] : [home, peer]).map((RegionName) => ({ RegionName })),
          });
        if (service !== "cloudformation" || action !== "DescribeStacks") throw new Error("unexpected call");
        const StackName = input.StackName;
        expect(Object.keys(input)).toEqual(["StackName"]);
        expect([STACK_NAMES.edge, STACK_NAMES.base, STACK_NAMES.hubGlobal]).toContain(StackName);
        if (!StackName) throw new AwsCallError(service, action, "AccessDenied", 403);
        if (StackName === STACK_NAMES.edge) {
          visits.push(String(region));
          if (region === peer && denied) throw new AwsCallError(service, action, denied, 403);
          if (fault === "denied") throw new AwsCallError(service, action, "AccessDenied", 403);
          if (fault === "ambiguous") throw new AwsCallError(service, action, "ValidationError", 400);
          if (region === home) throw new AwsCallError(service, action, "ValidationError", 400, "Stack does not exist");
        }
        const params =
          StackName === STACK_NAMES.edge
            ? [{ ParameterKey: "ZoneId", ParameterValue: "ZGREEN" }]
            : StackName === STACK_NAMES.base
              ? [{ ParameterKey: "ExistingPublicZoneId", ParameterValue: "ZHOME" }]
              : fault === "missing zones"
                ? []
                : [{ ParameterKey: "EdgeZoneIds", ParameterValue: kept }];
        return schema.parse({
          ...(fault === "truncated" ? { NextToken: "next" } : {}),
          Stacks: [
            {
              StackName: fault === "wrong stack" ? "other" : StackName,
              StackId: "stack",
              CreationTime: new Date(0),
              StackStatus:
                fault === "unsettled"
                  ? "UPDATE_IN_PROGRESS"
                  : fault === "put back"
                    ? "UPDATE_ROLLBACK_COMPLETE"
                    : StackName === proposed
                      ? "REVIEW_IN_PROGRESS"
                      : "CREATE_COMPLETE",
              Parameters: fault === "duplicate zone" ? [...params, ...params] : params,
            },
          ],
        });
      });
    },
  };
  return { aws, visits };
}
it("reads the named console stack in every enabled Region and appends only missing watcher zones", async () => {
  const e = estate();
  expect(await globalWatcherZones(e.aws, home)).toMatchObject({ value: `${held},ZGREEN,ZHOME` });
  expect(e.visits.sort()).toEqual([home, other]);
  const typed = `${held},ZHOME,ZGREEN`;
  expect((await globalWatcherZones(e.aws, home, undefined, typed)).value).toBe(typed);
  await expect(globalWatcherZones(e.aws, home, undefined, "ZHOME")).rejects.toThrow("keep the existing entries");
});
it.each(["AccessDenied", "AccessDeniedException", "UnrecognizedClientException", "OptInRequired"])(
  "keeps existing zones when an optional Region returns %s",
  async (code) => {
    const read = await globalWatcherZones(estate(undefined, undefined, held, code).aws, home);
    expect(read).toMatchObject({ value: `${held},ZHOME`, skipped: [`${other} (${code})`] });
  },
);

it("reads a stack AWS put back only when the change was setup's own", async () => {
  const read = (own: boolean) =>
    globalWatcherZones(estate("put back").aws, home, undefined, undefined, undefined, () => own);
  expect(await read(true)).toMatchObject({ value: `${held},ZGREEN,ZHOME` });
  await expect(read(false)).rejects.toThrow("UPDATE_ROLLBACK_COMPLETE");
});

it("skips excluded peers before dispatch but still requires home and global reads", async () => {
  const e = estate();
  expect(await globalWatcherZones(e.aws, home, undefined, undefined, [home, other].join(","))).toMatchObject({
    value: `${held},ZHOME`,
    skipped: [`${other} (opted out)`],
  });
  expect(e.visits).toEqual([home]);
  const global = estate(undefined, undefined, held, "AccessDenied", "us-east-1");
  await expect(globalWatcherZones(global.aws, home, undefined, undefined, "us-east-1")).rejects.toThrow("us-east-1");
  await expect(globalWatcherZones(estate(undefined, undefined, held, "Timeout").aws, home)).rejects.toThrow("Timeout");
});

it("holds a checklist read when the listed edges no longer include the current console", async () => {
  await expect(globalWatcherZones(estate().aws, home, "ZHOME")).rejects.toThrow(
    "console endpoint inventory for eu-central-1",
  );
});
it("reads a proposed but never executed watcher or console stack as absent so setup proposes it again", async () => {
  expect(await globalWatcherZones(estate(undefined, STACK_NAMES.hubGlobal).aws, home)).toMatchObject({
    value: "ZGREEN,ZHOME",
    missing: ["ZGREEN", "ZHOME"],
  });
  expect((await globalWatcherZones(estate(undefined, STACK_NAMES.edge).aws, home)).value).toBe(`${held},ZHOME`);
  await expect(globalWatcherZones(estate(undefined, STACK_NAMES.base).aws, home)).rejects.toThrow(
    `${STACK_NAMES.base} in ${home} (REVIEW_IN_PROGRESS)`,
  );
});
it.each(faults)("holds the watcher update on an incomplete inventory (%s)", async (fault) => {
  await expect(globalWatcherZones(estate(fault).aws, home)).rejects.toThrow(/A07.*Resume setup/);
});

it("holds a ValidationError that names a different missing console stack", async () => {
  const sdk = sdkLoader({
    "ec2:DescribeRegions": () => ({ Regions: [{ RegionName: home }] }),
    "cloudformation:DescribeStacks": ({ StackName }) => {
      expect(StackName).toBe(STACK_NAMES.edge);
      throw Object.assign(new SdkError("ValidationError", 400), {
        message: "Stack with id another-stack does not exist",
      });
    },
  });
  await expect(globalWatcherZones(setupAws({ region: home, loader: sdk.loader }), home)).rejects.toThrow(
    `${STACK_NAMES.edge} in ${home} (ValidationError)`,
  );
});

// The watcher's pattern must fit EventBridge's limit for every list setup admits, and every list that fits is admitted.
it("admits a watcher list whose pattern fits and refuses one that would not, read or typed", async () => {
  const ids = (n: number, len: number) => Array.from({ length: n }, (_, i) => `Z${String(i).padStart(len - 1, "0")}`);
  // 41 ids of 21 characters, an existing list the 40-zone cap stranded: 1,495 characters (with V2 deploy suffix).
  const kept = ids(41, 21).join(",");
  expect(watcherPatternChars(kept.split(","))).toBe(1495);
  const read = (await globalWatcherZones(estate(undefined, undefined, kept).aws, home)).value.split(",");
  expect(read).toHaveLength(43);
  expect(read.slice(0, 41)).toEqual(kept.split(","));
  // The longest ids: 44 of them render to 2,095 characters, over 2,048.
  const over = ids(44, 33).join(",");
  expect(watcherPatternChars([...over.split(","), "ZGREEN", "ZHOME"])).toBeGreaterThan(EVENT_PATTERN_MAX_CHARS);
  await expect(globalWatcherZones(estate(undefined, undefined, over).aws, home)).rejects.toThrow(
    `over EventBridge's ${EVENT_PATTERN_MAX_CHARS}`,
  );
  await expect(
    globalWatcherZones(estate().aws, home, undefined, `${held},ZHOME,ZGREEN,${ids(44, 33).join(",")}`),
  ).rejects.toThrow(`over EventBridge's ${EVENT_PATTERN_MAX_CHARS}`);
  expect(keepsWatcherZones("", ids(42, 33).join(","))).toBe(true);
  expect(keepsWatcherZones("", ids(43, 33).join(","))).toBe(false);
  expect(keepsWatcherZones(kept, `${kept},ZNEW`)).toBe(true);
});
