import { expect, it } from "vitest";
import { buildLambda, ROOT } from "../../tools/build-lambda.js";
import { readStoredZip } from "../../tools/release/zip.js";

it("builds the same signer ZIP for two release names", async () => {
  const first = { root: ROOT, release: "0.1.0-alpha.4" };
  const second = { root: ROOT, release: "0.1.0-alpha.5" };
  const a = await buildLambda("signer", { ...first });
  const b = await buildLambda("signer", { ...second });
  expect(a.archive.equals(b.archive)).toBe(true);
  expect(readStoredZip(a.archive).map(({ name }) => name)).not.toContain("signer/release.json");
});
