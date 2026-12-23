import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { s3ClientOf } from "./s3-client.js";

const files = (dir: string): string[] =>
  readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? files(p) : p.endsWith(".ts") ? [p] : [];
  });

describe("every S3 client the product makes addresses buckets by path", () => {
  it("names the regional endpoint, never a host carrying the bucket's name", async () => {
    const c = s3ClientOf({ region: "eu-west-1" });
    expect(await c.config.forcePathStyle).toBe(true);
    expect(c.config.followRegionRedirects).toBe(false);
  });

  it("is the only place outside tests that constructs one", () => {
    const makers = files(fileURLToPath(new URL("..", import.meta.url)))
      .filter((p) => !/\.test\.ts$|__fixtures__/.test(p) && !p.endsWith(join("aws", "s3-client.ts")))
      .filter((p) => readFileSync(p, "utf8").includes("new S3Client("));
    expect(makers).toEqual([]);
  });
});
