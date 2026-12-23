import { describe, expect, it } from "vitest";
import { Fake, jsonAnswer, rejection, serviceOptions } from "../../testing/__fixtures__/awslite-fake.js";
import { collectPages, ProtocolInputError } from "../protocol.js";
import { taggingClient } from "./tagging.js";

// The Resource Groups Tagging API: the tag search the footprint asks per account and region. The SDK's client is not in
// this tree, so these hold the request to the service's published JSON 1.1 form and the answer to its shape.

const JSON11 = "application/x-amz-json-1.1";
const ARN = "arn:aws:iam::111122223333:role/Wardensec-Hub-ReadOnly";

describe("GetResources: the install's tag search", () => {
  it("asks for the tag and its value, a page at a time, and returns ARNs with their tags", async () => {
    const pages = [
      jsonAnswer(
        {
          PaginationToken: "p2",
          ResourceTagMappingList: [{ ResourceARN: ARN, Tags: [{ Key: "wardensec:install-id", Value: "q2r3s4t5" }] }],
        },
        200,
        JSON11,
      ),
      jsonAnswer(
        { PaginationToken: "", ResourceTagMappingList: [{ ResourceARN: "arn:aws:s3:::wd-bucket" }] },
        200,
        JSON11,
      ),
    ];
    const fake = new Fake((_r, n) => pages[n] as ReturnType<typeof jsonAnswer>);
    const all = await collectPages(
      (t) =>
        taggingClient(serviceOptions(fake.transport)).getResources(
          [{ key: "wardensec:install-id", values: ["q2r3s4t5"] }],
          t,
        ),
      {
        maxPages: 5,
        maxItems: 100,
      },
    );
    expect(all).toEqual([
      { arn: ARN, tags: [{ key: "wardensec:install-id", value: "q2r3s4t5" }] },
      { arn: "arn:aws:s3:::wd-bucket", tags: [] },
    ]);
    expect(fake.requests[0]?.headers["x-amz-target"]).toBe("ResourceGroupsTaggingAPI_20170126.GetResources");
    expect(fake.json(0)).toEqual({
      TagFilters: [{ Key: "wardensec:install-id", Values: ["q2r3s4t5"] }],
      ResourcesPerPage: 100,
    });
    expect(fake.json(1).PaginationToken).toBe("p2");
    expect(fake.requests[0]?.host).toBe("tagging.eu-west-1.amazonaws.com");
  });

  it("refuses an empty or malformed filter before any request", async () => {
    const fake = new Fake(() => jsonAnswer({}, 200, JSON11));
    const c = taggingClient(serviceOptions(fake.transport));
    expect(await rejection(c.getResources([], null))).toBeInstanceOf(ProtocolInputError);
    expect(await rejection(c.getResources([{ key: "bad\nkey", values: [] }], null))).toBeInstanceOf(ProtocolInputError);
    expect(fake.requests).toEqual([]);
  });

  it("reads an answer with no resources as none, and a mapping with no ARN as malformed", async () => {
    const empty = new Fake(() => jsonAnswer({}, 200, JSON11));
    expect(await taggingClient(serviceOptions(empty.transport)).getResources([{ key: "k", values: [] }], null)).toEqual(
      {
        items: [],
        next: null,
      },
    );
    const bad = new Fake(() => jsonAnswer({ ResourceTagMappingList: [{ Tags: [] }] }, 200, JSON11));
    await expect(
      taggingClient(serviceOptions(bad.transport)).getResources([{ key: "k", values: [] }], null),
    ).rejects.toBeDefined();
  });
});
