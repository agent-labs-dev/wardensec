import { describe, expect, it } from "vitest";
import { answer, Fake, serviceOptions, xmlAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { retirementS3 } from "./s3-retirement.js";

const BUCKET = "wardensec-spool-111111111111-abcd2345";
const OWNER = "111111111111";

describe("the retirement function's spool lock inspection", () => {
  it("reads only the owner's lock configuration and recognizes a configured bucket", async () => {
    const fake = new Fake(() =>
      xmlAnswer(
        "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>",
      ),
    );
    const s3 = retirementS3({ ...serviceOptions(fake.transport), expectedBucketOwner: OWNER });
    expect(await s3.objectLockEnabled(BUCKET)).toBe(true);
    expect(fake.requests[0]).toMatchObject({
      method: "GET",
      path: "/",
      queryString: "object-lock=",
      headers: { "x-amz-expected-bucket-owner": OWNER },
    });
  });

  it("distinguishes an absent lock from refused or malformed evidence", async () => {
    const fake = new Fake(() => xmlAnswer("<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>", 404));
    const s3 = retirementS3(serviceOptions(fake.transport));
    expect(await s3.objectLockEnabled(BUCKET)).toBe(false);
    fake.handler = () => xmlAnswer("<Error><Code>AccessDenied</Code></Error>", 403);
    await expect(s3.objectLockEnabled(BUCKET)).rejects.toMatchObject({ code: "AccessDenied" });
    fake.handler = () => xmlAnswer("<ObjectLockConfiguration/>");
    await expect(s3.objectLockEnabled(BUCKET)).rejects.toThrow();
  });
});

it("sends exactly the requested S3 precondition on each progress put", async () => {
  const fake = new Fake(() => answer(200, "", { "x-amz-version-id": "version" }));
  const store = retirementS3({ ...serviceOptions(fake.transport), expectedBucketOwner: OWNER });
  for (const condition of [{ IfNoneMatch: "*" }, { IfMatch: '"abc"' }] as const)
    expect(await store.putUninstallProgress(BUCKET, "progress.json", Buffer.from("{}"), condition)).toBe("version");
  expect(fake.requests.map(({ headers }) => [headers["if-none-match"], headers["if-match"]])).toEqual([
    ["*", undefined],
    [undefined, '"abc"'],
  ]);
});
