import { chmodSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { ago, DAY, type Rel, run, SHELLS, serveIndex, sha, stubEngine, type World, world } from "./fixture.js";

// STS in a Region that does not exist, or that the account has not enabled, fails like a bad session. The launcher
// asks us-east-1 which Regions the account has before it sends a person to renew credentials that work.

const worlds: World[] = [];
afterAll(() => {
  for (const w of worlds) rmSync(w.dir, { recursive: true, force: true });
});
const V1: Rel = { name: "v1.0.0", seq: 1, date: ago(15 * DAY), channel: "stable" };
const LISTED = "us-east-1\\topt-in-not-required\\nme-central-1\\tnot-opted-in\\neu-central-2\\topted-in\\n";

/** STS fails, with `why`; `regions` is what ec2 describe-regions prints, or its failure when null. */
function failing(why: string, regions: string | null) {
  const w = world({ serial: 5, prev: sha("prev"), releases: [] });
  worlds.push(w);
  stubEngine(w, "docker");
  w.publish(V1);
  serveIndex(w, { serial: 6, prev: sha(readFileSync(join(w.data, "trust", "index.txt"))), releases: [V1] });
  const aws = join(w.bin, "aws");
  const before = readFileSync(aws, "utf8");
  const read = regions === null ? "echo '(UnauthorizedOperation)' >&2; exit 254" : `printf '${regions}'`;
  const stub = before.replace(
    'case "$1 $2" in',
    () =>
      `case "$1 $2" in\n  "sts get-caller-identity") echo '${why}' >&2; exit 254 ;;\n  "ec2 describe-regions") ${read} ;;`,
  );
  expect(stub).not.toBe(before);
  writeFileSync(aws, stub);
  chmodSync(aws, 0o755);
  return w;
}
const awsLog = (w: World) => readFileSync(join(w.dir, "aws.log"), "utf8");
const code = (r: { stderr: string }) =>
  /^([A-Z0-9_]+):/m.exec(r.stderr)?.[1] ?? /\(([A-Z0-9_]+)\):/.exec(r.stderr)?.[1];
const NO_ENDPOINT = "Could not connect to the endpoint URL";
const BAD_TOKEN = "An error occurred (InvalidClientTokenId) when calling the GetCallerIdentity operation";

for (const shell of SHELLS)
  describe(`the launcher and a home Region it cannot use, under ${shell.name}`, () => {
    it("calls a Region AWS does not list a name to correct", () => {
      const w = failing(NO_ENDPOINT, LISTED);
      const r = run(w, shell, ["setup", "whoami"], { env: { AWS_REGION: "us-eats-1" } });
      expect(code(r)).toBe("CREDENTIALS_REGION");
      expect(r.stderr).toContain("AWS lists no Region named us-eats-1.");
      expect(r.stderr).not.toContain("Check the selected AWS profile");
      const asked = awsLog(w)
        .split("\n")
        .filter((line) => line.includes("ec2 describe-regions"));
      expect(asked).toHaveLength(1);
      expect(asked[0]).toContain("--region us-east-1");
      expect(asked[0]).not.toContain("us-eats-1");
    });

    it("calls a Region the account has not enabled one to enable", () => {
      const w = failing(BAD_TOKEN, LISTED);
      const r = run(w, shell, ["setup", "whoami"], { env: { AWS_REGION: "me-central-1" } });
      expect(code(r)).toBe("CREDENTIALS_REGION");
      expect(r.stderr).toContain("me-central-1 is an AWS Region, but this account has not enabled it.");
      expect(r.stderr).toContain("aws account enable-region --region-name me-central-1");
    });

    it.each([
      ["an enabled Region", "eu-central-2", LISTED],
      ["a denied Region read", "us-eats-1", null],
      ["a Region read without us-east-1", "us-eats-1", "eu-west-1\\topt-in-not-required\\n"],
    ])("keeps the caller refusal after %s", (_what, region, regions) => {
      const r = run(failing(BAD_TOKEN, regions), shell, ["setup", "whoami"], { env: { AWS_REGION: region } });
      expect(code(r)).toBe("CALLER");
      expect(r.stderr).toContain("AWS could not identify the caller");
    });

    it("still calls an expired session expired, without asking about Regions", () => {
      const w = failing("An error occurred (ExpiredToken) when calling the GetCallerIdentity operation", LISTED);
      const r = run(w, shell, ["setup", "whoami"], { env: { AWS_REGION: "us-eats-1" } });
      expect(code(r)).toBe("SESSION_EXPIRED");
      expect(awsLog(w)).not.toContain("describe-regions");
    });
  });
