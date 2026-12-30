import { AccountClient, ListRegionsCommand } from "@aws-sdk/client-account";
import { describe, expect, it } from "vitest";
import {
  awsliteRequest,
  Fake,
  holdRequests,
  jsonAnswer,
  rejection,
  sdkConfig,
  sdkRequest,
  sdkSend,
  serviceOptions,
} from "../../testing/__fixtures__/awslite-fake.js";
import type { Transport } from "../http.js";
import { collectPages, ProtocolInputError } from "../protocol.js";
import { accountClient, type RegionOptStatus } from "./account.js";

// Account (`Census`, R4): ListRegions. Run against a local fake; request bytes held to recordings the SDK is proved to
// send.

const REST = "application/json";
const acct = (t: Transport) => accountClient(serviceOptions(t));
const sdk = () => new AccountClient(sdkConfig());

describe("Account request bytes equal the recorded examples, and the recording is what the SDK sends", async () => {
  await holdRequests(new URL("./__fixtures__/account.requests.json", import.meta.url), [
    {
      name: "ListRegions",
      sdk: () => sdkRequest(sdk(), new ListRegionsCommand({})),
      awslite: () => awsliteRequest((t) => acct(t).listRegions({}, null)),
    },
    {
      name: "ListRegions of a member account, enabled only, second page",
      sdk: () =>
        sdkRequest(
          sdk(),
          new ListRegionsCommand({
            AccountId: "444455556666",
            NextToken: "r2",
            RegionOptStatusContains: ["ENABLED", "ENABLED_BY_DEFAULT"],
          }),
        ),
      awslite: () =>
        awsliteRequest((t) =>
          acct(t).listRegions({ accountId: "444455556666", statuses: ["ENABLED", "ENABLED_BY_DEFAULT"] }, "r2"),
        ),
    },
  ]);
});

describe("ListRegions", () => {
  it("returns every region with its state, as the SDK reads it, from the one Account endpoint", async () => {
    const res = jsonAnswer(
      {
        Regions: [
          { RegionName: "eu-west-1", RegionOptStatus: "ENABLED_BY_DEFAULT" },
          { RegionName: "af-south-1", RegionOptStatus: "DISABLED" },
          { RegionName: "me-central-1", RegionOptStatus: "ENABLING" },
        ],
      },
      200,
      REST,
    );
    const fake = new Fake(() => res);
    const page = await acct(fake.transport).listRegions({}, null);
    const theirs = (await sdkSend(new AccountClient(sdkConfig(res)), new ListRegionsCommand({}))) as {
      Regions: { RegionName: string; RegionOptStatus: string }[];
    };
    expect(page.items).toEqual(
      theirs.Regions.map((r) => ({ regionName: r.RegionName, regionOptStatus: r.RegionOptStatus })),
    );
    expect(page.next).toBeNull();
    expect(fake.requests[0]?.headers.authorization).toContain("/us-east-1/account/aws4_request");
  });

  it("names its caller outside the signature, because the endpoint refuses a request without a User-Agent", async () => {
    const fake = new Fake((req) =>
      /^[!-~]+$/.test(req.headers["user-agent"] ?? "")
        ? jsonAnswer({ Regions: [{ RegionName: "eu-west-1", RegionOptStatus: "ENABLED" }] }, 200, REST)
        : jsonAnswer({ message: "Forbidden" }, 403, REST),
    );
    const page = await acct(fake.transport).listRegions({ statuses: ["ENABLED", "ENABLED_BY_DEFAULT"] }, null);
    expect(page.items).toEqual([{ regionName: "eu-west-1", regionOptStatus: "ENABLED" }]);
    const { headers } = fake.requests[0] ?? {};
    expect(headers?.["user-agent"]).toBe("wardensec");
    expect(headers?.authorization).toMatch(/SignedHeaders=[^,]*host/);
    expect(headers?.authorization).not.toMatch(/SignedHeaders=[^,]*user-agent/);
  });

  it("pages to the end; an unknown state or malformed region is malformed", async () => {
    const fake = new Fake((_r, n) =>
      jsonAnswer(
        n === 0
          ? { Regions: [{ RegionName: "eu-west-1", RegionOptStatus: "ENABLED_BY_DEFAULT" }], NextToken: "r2" }
          : { Regions: [{ RegionName: "eu-west-2", RegionOptStatus: "ENABLED_BY_DEFAULT" }] },
        200,
        REST,
      ),
    );
    const c = acct(fake.transport);
    expect(
      (await collectPages((t) => c.listRegions({}, t), { maxPages: 3, maxItems: 100 })).map((r) => r.regionName),
    ).toEqual(["eu-west-1", "eu-west-2"]);
    for (const bad of [
      { Regions: [{ RegionName: "eu-west-1", RegionOptStatus: "PAUSED" }] },
      { Regions: [{ RegionName: "../x", RegionOptStatus: "ENABLED" }] },
    ]) {
      expect(
        await rejection(acct(new Fake(() => jsonAnswer(bad, 200, REST)).transport).listRegions({}, null)),
      ).toMatchObject({
        kind: "malformed",
      });
    }
  });

  it("refuses bad filters before any request", async () => {
    const fake = new Fake(() => jsonAnswer({}, 200, REST));
    const c = acct(fake.transport);
    for (const p of [
      c.listRegions({ accountId: "12" }, null),
      c.listRegions({ statuses: [] }, null),
      c.listRegions({ statuses: ["ON" as RegionOptStatus] }, null),
      c.listRegions({}, ""),
    ]) {
      expect(await rejection(p)).toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });
});
