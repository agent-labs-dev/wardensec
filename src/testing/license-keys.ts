// Test-only: a license key no release ships, and licenses signed with it.
import { createHash, createPrivateKey, sign } from "node:crypto";
import { parseLicenseKeys } from "../authority/kernel/license.js";

const TEST_KID = "wd-test-0000000000000001";
const PRIV = createPrivateKey({
  key: Buffer.concat([
    Buffer.from("302e020100300506032b657004220420", "hex"),
    createHash("sha256").update("wardensec wdl1 test vector key 1", "utf8").digest(),
  ]),
  format: "der",
  type: "pkcs8",
});
/** The test key as a license-keys file lists it, for a test that also swaps the release's own trust (trust.ts). */
export const TEST_LICENSE_KEY_FILE = Object.freeze([
  Object.freeze({
    kid: TEST_KID,
    alg: "Ed25519",
    public_key: "lZ6QB4BG_WKY14MnVLJ6qpSVPOA3aisStyx6DxEtU74",
    not_after: "2028-10-02T00:00:00Z",
  }),
]);
export const TEST_LICENSE_KEYS = parseLicenseKeys(TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })));

const isoS = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

/** A license signed with the test key, naming `hub` and valid from `issued` to `expires`. */
export function testLicense(o: {
  hub: string;
  issued: number;
  expires: number;
  features?: string[];
  plan?: string;
}): string {
  const payload = {
    v: 1,
    kid: TEST_KID,
    license_id: "00000000-0000-4000-8000-000000000001",
    account_id: "a3e9c2d4-7b16-4f08-8c5a-2e9d1b6f4a73",
    licensee: "Example Ltd",
    estate: "production",
    hub_account_id: o.hub,
    plan: o.plan ?? "watch",
    features: o.features ?? ["watch"],
    issued_at: isoS(o.issued),
    not_before: isoS(o.issued),
    expires_at: isoS(o.expires),
  };
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  return `WDL1.${body}.${sign(null, Buffer.from(`WDL1.${body}`), PRIV).toString("base64url")}`;
}

/** A license with Defend, for the test ledger's hub account, valid for 300 days from `issued`. */
export function defendTestLicense(hub: string, issued: number): string {
  return testLicense({
    hub,
    issued,
    expires: issued + 300 * 86_400_000,
    features: ["watch", "defend"],
    plan: "defend",
  });
}

/**
 * The shipped key file's stand-in, for `vi.mock("…/authority/kernel/data/license-keys.json", async () => (await
 * import("…/testing/license-keys.js")).testLicenseKeyModule())`: the kernel's built-in list and the release's own trust
 * then both name the test key, so a test license verifies as a shipped one would.
 */
export function testLicenseKeyModule(extra: readonly unknown[] = []): { default: unknown } {
  return { default: [...TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })), ...extra] };
}
