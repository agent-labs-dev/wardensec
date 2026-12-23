import { describe, expect, it } from "vitest";
import { CfnRequestEnvelope } from "../install/custom-resources.js";
import { launchLog } from "./log.js";
import { RESPONSE_ATTEMPTS, reasonSentence, responseBody, sendResponse } from "./respond.js";

const REQUEST = CfnRequestEnvelope.parse({
  RequestType: "Create",
  ResponseURL:
    "https://cloudformation-custom-resource-response-eucentral1.s3.eu-central-1.amazonaws.com/arn%3Aaws%3Acloudformation/abc?X-Amz-Signature=0123",
  StackId: "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-edge/3f9a1c2e-1111-4222-8333-444455556666",
  RequestId: "5f1e2d3c-4b5a-4968-8776-655443322110",
  LogicalResourceId: "EdgeChecks",
  ResourceType: "Custom::WardensecEdgeChecks",
  ResourceProperties: {},
});

describe("reasonSentence", () => {
  it("makes one sentence of at most 400 characters", () => {
    expect(reasonSentence("Add the four NS records,\n  then choose Retry")).toBe(
      "Add the four NS records, then choose Retry.",
    );
    const long = reasonSentence(`${"word ".repeat(200)}end.`);
    expect(long.length).toBe(400);
    expect(long.endsWith("…")).toBe(true);
    expect(reasonSentence("  ")).toBe("The console endpoint helper failed without a reason.");
  });
});

describe("responseBody", () => {
  it("answers for the request, carries Data on success and a clamped reason on failure", () => {
    expect(
      JSON.parse(
        responseBody(REQUEST, {
          status: "SUCCESS",
          physicalResourceId: "wardensec-edge-checks",
          data: { Checked: "true" },
        }),
      ),
    ).toEqual({
      Status: "SUCCESS",
      PhysicalResourceId: "wardensec-edge-checks",
      StackId: REQUEST.StackId,
      RequestId: REQUEST.RequestId,
      LogicalResourceId: "EdgeChecks",
      Data: { Checked: "true" },
    });
    const failed = JSON.parse(
      responseBody(REQUEST, { status: "FAILED", physicalResourceId: "x", reason: "y".repeat(900) }),
    );
    expect(failed.Reason.length).toBeLessThanOrEqual(400);
    expect(failed.Data).toBeUndefined();
  });

  it("refuses Data over 4,096 bytes before it leaves", () => {
    expect(() =>
      responseBody(REQUEST, { status: "SUCCESS", physicalResourceId: "x", data: { Big: "x".repeat(4096) } }),
    ).toThrow();
  });
});

describe("sendResponse", () => {
  it("retries a failed PUT and stops at the first 2xx", async () => {
    const statuses = [500, 503, 200];
    const puts: string[] = [];
    const sleeps: number[] = [];
    const lines: string[] = [];
    const ok = await sendResponse("https://bucket.s3.amazonaws.com/x", "{}", {
      put: (url) => {
        puts.push(url);
        return Promise.resolve({ status: statuses.shift() ?? 200 });
      },
      sleep: (ms) => {
        sleeps.push(ms);
        return Promise.resolve();
      },
      log: launchLog((l) => lines.push(l)),
    });
    expect(ok).toBe(true);
    expect(puts).toHaveLength(3);
    expect(sleeps).toEqual([500, 1000]);
    expect(lines.map((l) => JSON.parse(l).http_status)).toEqual([500, 503]);
    expect(lines.map((l) => JSON.parse(l).msg)).toEqual(["launch.response.unsent", "launch.response.unsent"]);
  });

  it("gives up after its attempts, logging only the failure kind", async () => {
    const lines: string[] = [];
    const ok = await sendResponse("https://bucket.s3.amazonaws.com/x", '{"secret":"no"}', {
      put: () => Promise.reject(new TypeError("fetch failed")),
      sleep: () => Promise.resolve(),
      log: launchLog((l) => lines.push(l)),
    });
    expect(ok).toBe(false);
    expect(lines).toHaveLength(RESPONSE_ATTEMPTS);
    expect(lines.join("")).not.toContain("secret");
  });
});
