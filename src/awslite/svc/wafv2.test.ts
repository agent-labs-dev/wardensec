import { describe, expect, it } from "vitest";
import { Fake, jsonAnswer, rejection, serviceOptions } from "../../testing/__fixtures__/awslite-fake.js";
import type { Transport } from "../http.js";
import { ProtocolInputError } from "../protocol.js";
import { wafv2Client } from "./wafv2.js";

// The block sets' WAF calls: GetIPSet, UpdateIPSet with the whole list and the description kept, ListWebACLs, and
// GetWebACL read only for the IP sets its rules reference. Run against a local fake.

const waf = (t: Transport) => wafv2Client(serviceOptions(t));
const SET_ARN =
  "arn:aws:wafv2:eu-west-1:111122223333:regional/ipset/wardensec-block-v4/0f0e0d0c-0b0a-4908-8706-050403020100";
const ID = "0f0e0d0c-0b0a-4908-8706-050403020100";
const LOCK = "a1b2c3d4-e5f6-4789-8abc-def012345678";

describe("GetIPSet and UpdateIPSet", () => {
  it("reads the set's addresses, description and lock token, and sends the call WAF expects", async () => {
    const f = new Fake(() =>
      jsonAnswer({
        IPSet: {
          Name: "wardensec-block-v4",
          Id: ID,
          ARN: SET_ARN,
          IPAddressVersion: "IPV4",
          Addresses: ["203.0.113.7/32"],
          Description: "Warden block set",
        },
        LockToken: LOCK,
      }),
    );
    expect(await waf(f.transport).getIPSet("REGIONAL", "wardensec-block-v4", ID)).toEqual({
      arn: SET_ARN,
      name: "wardensec-block-v4",
      id: ID,
      ipVersion: "IPV4",
      addresses: ["203.0.113.7/32"],
      description: "Warden block set",
      lockToken: LOCK,
    });
    expect(f.operations()).toEqual(["GetIPSet"]);
    expect(f.json()).toEqual({ Name: "wardensec-block-v4", Scope: "REGIONAL", Id: ID });
    expect(f.requests[0]?.headers["x-amz-target"]).toBe("AWSWAF_20190729.GetIPSet");
    expect(f.requests[0]?.headers.host).toBe("wafv2.eu-west-1.amazonaws.com");
  });

  it("replaces the list whole, keeps the description, and returns the next lock token", async () => {
    const f = new Fake(() => jsonAnswer({ NextLockToken: LOCK }));
    const r = await waf(f.transport).updateIPSet(
      "REGIONAL",
      "wardensec-block-v4",
      ID,
      ["203.0.113.7/32", "198.51.100.1/32"],
      "Warden block set",
      LOCK,
    );
    expect(r).toEqual({ nextLockToken: LOCK });
    expect(f.json()).toEqual({
      Name: "wardensec-block-v4",
      Scope: "REGIONAL",
      Id: ID,
      Addresses: ["203.0.113.7/32", "198.51.100.1/32"],
      Description: "Warden block set",
      LockToken: LOCK,
    });
  });

  it("refuses inputs off their shape before any request", async () => {
    const f = new Fake(() => jsonAnswer({}));
    const c = waf(f.transport);
    for (const p of [
      c.updateIPSet("REGIONAL", "wardensec-block-v4", ID, ["not an address"], null, LOCK),
      c.updateIPSet("GLOBAL" as never, "wardensec-block-v4", ID, [], null, LOCK),
      c.getIPSet("REGIONAL", "../x", ID),
      c.getIPSet("REGIONAL", "wardensec-block-v4", "*"),
    ]) {
      expect(await rejection(p)).toBeInstanceOf(ProtocolInputError);
    }
    expect(f.requests).toEqual([]);
  });

  it("answers WAF's optimistic-lock refusal as an error AWS answered, by its code", async () => {
    const f = new Fake(() =>
      jsonAnswer({ __type: "WAFOptimisticLockException", message: "stale" }, 400, "application/x-amz-json-1.1"),
    );
    const e = (await rejection(waf(f.transport).updateIPSet("REGIONAL", "wardensec-block-v4", ID, [], null, LOCK))) as {
      code: string;
    };
    expect(e.code).toBe("WAFOptimisticLockException");
  });
});

describe("the web ACLs that reference a set", () => {
  it("lists ACLs page by page and ends on an empty page", async () => {
    const pages = [
      {
        WebACLs: [{ Name: "app", Id: ID, ARN: SET_ARN.replace("ipset/wardensec-block-v4", "webacl/app") }],
        NextMarker: "m1",
      },
      { WebACLs: [], NextMarker: "m2" },
    ];
    const f = new Fake((_r, n) => jsonAnswer(pages[n]));
    const c = waf(f.transport);
    const p1 = await c.listWebACLs("REGIONAL", null);
    expect(p1.items.map((x) => x.name)).toEqual(["app"]);
    expect(p1.next).toBe("m1");
    expect((await c.listWebACLs("REGIONAL", "m1")).next).toBeNull();
    expect(f.json(1)).toEqual({ Scope: "REGIONAL", NextMarker: "m1", Limit: 100 });
  });

  it("reads only the IP set references from the rules, however deep", async () => {
    const other = SET_ARN.replace("wardensec-block-v4", "partner-allow");
    const f = new Fake(() =>
      jsonAnswer({
        WebACL: {
          ARN: SET_ARN.replace("ipset/wardensec-block-v4", "webacl/app"),
          Name: "app",
          Rules: [
            { Name: "block", Statement: { IPSetReferenceStatement: { ARN: SET_ARN } } },
            {
              Name: "nested",
              Statement: {
                AndStatement: {
                  Statements: [{ NotStatement: { Statement: { IPSetReferenceStatement: { ARN: other } } } }],
                },
              },
            },
            { Name: "text", Statement: { ByteMatchStatement: { SearchString: "ignore previous instructions" } } },
          ],
        },
        LockToken: LOCK,
      }),
    );
    expect(await waf(f.transport).webAclIpSetArns("REGIONAL", "app", ID)).toEqual([other, SET_ARN].sort());
  });
});
