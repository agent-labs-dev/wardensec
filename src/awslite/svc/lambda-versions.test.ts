import { describe, expect, it } from "vitest";
import {
  awsliteRequest,
  Fake,
  holdRequests,
  jsonAnswer,
  rejection,
  serviceOptions,
} from "../../testing/__fixtures__/awslite-fake.js";
import type { Transport } from "../http.js";
import { ProtocolInputError } from "../protocol.js";
import { lambdaVersionsClient } from "./lambda-versions.js";

// ListVersionsByFunction, written by hand from Lambda's published REST-JSON protocol (GET
// /2015-03-31/functions/{FunctionName}/versions, Marker and MaxItems as query members, no body), as lambda.test.ts's
// recordings are: the AWS SDK's Lambda client is not in this tree.

const FN = "wardensec-gate";
const SHA = "q7HuAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const REST = "application/json";
const client = (t: Transport) => lambdaVersionsClient(serviceOptions(t));

describe("ListVersionsByFunction request bytes equal the recorded examples", async () => {
  await holdRequests(new URL("./__fixtures__/lambda-versions.requests.json", import.meta.url), [
    {
      name: "ListVersionsByFunction",
      sdk: null,
      awslite: () => awsliteRequest((t) => client(t).listVersions(FN, null)),
    },
    {
      name: "ListVersionsByFunction, a later page",
      sdk: null,
      awslite: () => awsliteRequest((t) => client(t).listVersions(FN, "Nzg5")),
    },
  ]);
});

describe("ListVersionsByFunction: each version's code hash, a page at a time", () => {
  it("reads the name, version and code hash of each, and the marker of the next page", async () => {
    const fake = new Fake(() =>
      jsonAnswer(
        {
          NextMarker: "Nzg5",
          Versions: [
            { FunctionName: FN, Version: "$LATEST", CodeSha256: SHA, Environment: { Variables: { A: "x" } } },
            { FunctionName: FN, Version: "93", CodeSha256: SHA, Runtime: "nodejs22.x" },
          ],
        },
        200,
        REST,
      ),
    );
    expect(await client(fake.transport).listVersions(FN, null)).toEqual({
      items: [
        { functionName: FN, version: "$LATEST", codeSha256: SHA },
        { functionName: FN, version: "93", codeSha256: SHA },
      ],
      next: "Nzg5",
    });
    const last = new Fake(() => jsonAnswer({ Versions: [] }, 200, REST));
    expect(await client(last.transport).listVersions(FN, "Nzg5")).toEqual({ items: [], next: null });
  });

  it("reads an answered FunctionName given as the name or as the function's ARN", async () => {
    // AWS's examples answer the bare name; the field's type admits the ARN. The live proof records which it sends.
    const arn = `arn:aws:lambda:eu-west-1:111122223333:function:${FN}`;
    const versions = [
      { FunctionName: FN, Version: "7", CodeSha256: SHA },
      { FunctionName: arn, Version: "8", CodeSha256: SHA },
      { FunctionName: `${arn}:9`, Version: "9", CodeSha256: SHA },
      // Another region's function, or this one qualified by another version, names no function of this install.
      { FunctionName: arn.replace("eu-west-1", "us-east-1"), Version: "10", CodeSha256: SHA },
      { FunctionName: `${arn}:3`, Version: "11", CodeSha256: SHA },
    ];
    const fake = new Fake(() => jsonAnswer({ Versions: versions }, 200, REST));
    const names = (await client(fake.transport).listVersions(FN, null)).items.map((v) => v.functionName);
    expect(names).toEqual([FN, FN, FN, arn.replace("eu-west-1", "us-east-1"), `${arn}:3`]);
    for (const bad of [`${FN}:live`, `${arn}:live:x`, `arn:aws:s3:::${FN}`, ""]) {
      const odd = new Fake(() =>
        jsonAnswer({ Versions: [{ FunctionName: bad, Version: "7", CodeSha256: SHA }] }, 200, REST),
      );
      expect(await rejection(client(odd.transport).listVersions(FN, null)), bad).toBeInstanceOf(Error);
    }
  });

  it("refuses a name that carries a qualifier or an ARN, before any request", async () => {
    const fake = new Fake(() => jsonAnswer({}, 200, REST));
    for (const bad of [`${FN}:live`, `arn:aws:lambda:eu-west-1:111122223333:function:${FN}`, ""])
      expect(await rejection(client(fake.transport).listVersions(bad, null))).toBeInstanceOf(ProtocolInputError);
    expect(fake.requests).toEqual([]);
  });
});
