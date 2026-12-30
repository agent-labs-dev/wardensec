import { createHash, createPrivateKey, sign } from "node:crypto";
import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import { setupCommitment } from "../authority/kernel/genesis.js";
import { type LicenseKeyListResult, parseLicenseKeys } from "../authority/kernel/license.js";
import { GENESIS_TAG, type ListedObject } from "../authority/read.js";
import { FoldClock } from "../authority/time.js";
import { createObsLogger } from "../log.js";
import type { LoadedConfig } from "../model/config.js";
import hybrid from "../testing/__fixtures__/hybrid-licence.json" with { type: "json" };
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { ACCOUNT, INSTANCE, keeperId, Ledger, newKey, SETUP_CODE } from "../testing/authority-ledger.js";
import { parseArgv } from "./args.js";
import type { LedgerAccess } from "./authority.js";
import { licenseCommandWith } from "./license.js";
import { READ_LEDGER_PERMISSIONS } from "./words.js";

// `warden license` and `warden license check <file> [--hub <12 digits>]`.
//
// The vendor's private keys are not in this repository, so the built-in key list is swapped for two seed-derived
// test keys by mocking the kernel module that serves it, as src/license/boot.test.ts does. Production code has no way
// to pass another list.

const keyMock = vi.hoisted(() => ({ list: undefined as LicenseKeyListResult | undefined }));
vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => keyMock.list ?? real.builtInLicenseKeys() };
});
// A fold judges licenses with the release's own trust files, so the ledger tests swap that file's keys too.
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: [
        {
          kid: "wd-test-0000000000000001",
          alg: "Ed25519",
          public_key: "lZ6QB4BG_WKY14MnVLJ6qpSVPOA3aisStyx6DxEtU74",
          not_after: "2028-10-02T00:00:00Z",
        },
        hybrid.key,
      ],
    }),
  };
});

const DAY = 86_400_000;
const T0 = Date.UTC(2026, 9, 5, 12, 0, 0);
const OTHER = "210987654321";
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const seed = createHash("sha256").update("wardensec wdl1 test vector key 1", "utf8").digest();
const PRIV = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]), format: "der", type: "pkcs8" });
const KID = "wd-test-0000000000000001";
const TEST_KEYS = parseLicenseKeys([
  {
    kid: KID,
    alg: "Ed25519",
    public_key: "lZ6QB4BG_WKY14MnVLJ6qpSVPOA3aisStyx6DxEtU74",
    not_after: "2028-10-02T00:00:00Z",
  },
]);
const iso = (ms: number): string => new Date(ms).toISOString().replace(".000Z", "Z");

function mint(o: { hub?: string | null; expires?: number; features?: string[]; licensee?: string } = {}): string {
  const payload = {
    v: 1,
    kid: KID,
    license_id: "0f6b8a52-3c1d-4e7a-9b2f-6d4c8e1a7b30",
    account_id: "a3e9c2d4-7b16-4f08-8c5a-2e9d1b6f4a73",
    licensee: o.licensee ?? "Secret Licensee Ltd",
    estate: "secret-estate-name",
    hub_account_id: o.hub === undefined ? ACCOUNT : o.hub,
    plan: "private plan words",
    features: o.features ?? ["watch", "defend"],
    issued_at: iso(T0 - 10 * DAY),
    not_before: iso(T0 - 10 * DAY),
    expires_at: iso(o.expires ?? T0 + 365 * DAY),
  };
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  return `WDL1.${body}.${sign(null, Buffer.from(`WDL1.${body}`), PRIV).toString("base64url")}`;
}

const dir = makeTempDir("wd-license-cli-");
afterAll(() => rmSync(dir, { recursive: true, force: true }));
let n = 0;
function file(text: string): string {
  n += 1;
  const p = join(dir, `l${n}.txt`);
  writeFileSync(p, text);
  return p;
}

const log = createObsLogger({ level: "silent" });
const config = { config: { instance_id: INSTANCE, authority: { generation: 1 } } } as unknown as LoadedConfig;

function access(L: Ledger): LedgerAccess {
  return {
    account: ACCOUNT,
    close: () => undefined,
    sources: () => ({
      hub: {
        listVersions: async () => ({
          objects: L.hub.map(
            (x): ListedObject => ({
              key: x.key,
              version_id: x.version_id,
              lm: x.lm,
              size: x.size,
              etag: x.etag,
              storage_class: x.storage_class,
              delete_marker: x.delete_marker,
            }),
          ),
          next: null,
        }),
        getObject: async (key, version) => {
          await Promise.resolve();
          const v = L.hub.find((x) => x.key === key && x.version_id === version);
          if (v?.bytes == null) throw new Error("x");
          return { bytes: v.bytes };
        },
      },
      mailbox: null,
      tags: { roleTags: async () => ({ [GENESIS_TAG]: setupCommitment(SETUP_CODE) as string }) },
      checkpoint: null,
    }),
  };
}

async function run(argv: string[], deps: Parameters<typeof licenseCommandWith>[0] = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const result = await licenseCommandWith({ now: () => T0, ...deps })({
    command: parseArgv(argv),
    config,
    log,
    env: {},
    stdout: (t) => void out.push(t),
    stderr: (t) => void err.push(t),
  });
  return { code: result.kind === "exit" ? result.code : -1, text: out.join(""), err: err.join("") };
}

beforeEach(() => {
  keyMock.list = TEST_KEYS;
});

describe("license check <file>", () => {
  it("verifies the issued hybrid file offline and compares the signed hub binding", async () => {
    keyMock.list = parseLicenseKeys([hybrid.key]);
    const path = file(`${hybrid.initial}\n`);
    expect(await run(["license", "check", path, "--hub", ACCOUNT])).toMatchObject({
      code: 0,
      text: expect.stringContaining("Defend, valid until 1 Jul 2027"),
    });
    expect(await run(["license", "check", path, "--hub", OTHER])).toMatchObject({
      code: 1,
      text: expect.stringContaining("wrong_hub_account"),
    });
  });

  it("verifies a good license offline, prints closed fields only, and exits 0", async () => {
    const { code, text } = await run(["license", "check", file(`${mint()}\n`)]);
    expect(code).toBe(0);
    expect(text).toMatch(/^license: Defend, valid until 5 Oct 2027/m);
    expect(text).toContain("0f6b8a52-3c1d-4e7a-9b2f-6d4c8e1a7b30");
    expect(text).toContain(KID);
    expect(text).toContain(`bound to account ${ACCOUNT}`);
    expect(text).toMatch(/License includes Defend\. Deployment was not checked\./);
    // The licensee, the estate and the free-text plan never leave the console.
    expect(text).not.toMatch(/Secret Licensee|secret-estate|private plan/);
  });

  it("--hub compares the binding: another account is not valid there, and exits 1", async () => {
    expect((await run(["license", "check", file(mint()), "--hub", ACCOUNT])).code).toBe(0);
    const other = await run(["license", "check", file(mint()), "--hub", OTHER]);
    expect(other.code).toBe(1);
    expect(other.text).toMatch(/^license: not valid \(wrong_hub_account\)/m);
  });

  it("refuses a tampered, expired or unreadable license with its closed word and exit 1", async () => {
    const good = mint();
    const tampered = `${good.slice(0, -2)}${good.endsWith("AA") ? "BB" : "AA"}`;
    const t = await run(["license", "check", file(tampered)]);
    expect(t.code).toBe(1);
    expect(t.text).toMatch(/^license: not valid \(/m);
    const e = await run(["license", "check", file(mint({ expires: T0 - DAY }))]);
    expect(e.code).toBe(1);
    expect(e.text).toMatch(/expired on 4 Oct 2026/);
    expect(e.text).toMatch(/turns off: changes to what it watches or does, and Defend/);
    const missing = await run(["license", "check", join(dir, "absent.txt")]);
    expect(missing).toEqual({
      code: 64,
      text: "",
      err: "FILE_UNREADABLE: The license file could not be read (unreadable).\nNext:\n  warden help license\n",
    });
    // A license that was read and is not valid is still the report.
    expect([t.err, e.err]).toEqual(["", ""]);
  });

  it("a Watch license turns Defend off and says so", async () => {
    const { code, text } = await run(["license", "check", file(mint({ features: ["watch"] }))]);
    expect(code).toBe(0);
    expect(text).toMatch(/^license: Watch, valid until/m);
    expect(text).toMatch(/License does not include Defend\./);
  });

  it("names this release's keys and their horizon", async () => {
    const { text } = await run(["license", "check", file(mint())]);
    expect(text).toMatch(new RegExp(`keys: ${KID}.*horizon 2 Oct 2028`));
  });
});

describe("license (the ledger's)", () => {
  function ledger(license: string | null): Ledger {
    const L = new Ledger();
    L.genesis([newKey(keeperId(1))], undefined, { license });
    return L;
  }

  it.each(["configured", "adopted"])("reads an installed WDL2 licence with the %s issuer pair", async (source) => {
    const L = ledger(hybrid.initial);
    const release = { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) };
    const { code, text } = await run(["license"], {
      authority: {
        open: async () => (source === "adopted" ? { ...access(L), release } : access(L)),
        clock: () => new FoldClock({ wall: () => L.t, mono: () => 0 }),
      },
    });
    expect(code).toBe(0);
    expect(text).toContain("Defend, valid until 1 Jul 2027");
    expect(text).toContain(hybrid.key.kid);
  });

  it("folds the ledger and prints the license first signature installed", async () => {
    const L = ledger(mint());
    const { code, text } = await run(["license"], {
      authority: { open: async () => access(L), clock: () => new FoldClock({ wall: () => L.t, mono: () => 0 }) },
    });
    expect(text).toMatch(/^license: Defend, valid until 5 Oct 2027/m);
    expect(text).toContain("position 0");
    expect(text).not.toMatch(/Secret Licensee|secret-estate|private plan/);
    expect(code).toBe(0);
  });

  it("an install with no license is watching only, exit 1, and says what that turns off", async () => {
    const L = ledger(null);
    const { code, text } = await run(["license"], {
      authority: { open: async () => access(L), clock: () => new FoldClock({ wall: () => L.t, mono: () => 0 }) },
    });
    expect(code).toBe(1);
    expect(text).toMatch(/^license: none installed; watching only/m);
    expect(text).toMatch(/Keys, approvers, stops and vetoes always work/);
  });

  it("reports the refused session, ledger and next step", async () => {
    const { code, text, err } = await run(["license"], {
      authority: {
        open: async () => ({
          ...access(new Ledger()),
          caller: `arn:aws:iam::${ACCOUNT}:user/reader`,
          sources: () => ({
            hub: {
              listVersions: () =>
                Promise.reject(
                  Object.assign(new Error("Provider details"), {
                    name: "AccessDenied",
                    $metadata: { httpStatusCode: 403 },
                  }),
                ),
              getObject: () => Promise.reject(new Error("x")),
            },
            mailbox: null,
            tags: { roleTags: async () => ({}) },
            checkpoint: null,
          }),
        }),
      },
    });
    expect([code, text]).toEqual([1, ""]);
    expect(err).toContain("LICENSE_UNREAD:");
    expect(err).toContain(`arn:aws:iam::${ACCOUNT}:user/reader`);
    expect(err).toContain(`wardensec-authority-${ACCOUNT}-${INSTANCE}-g01`);
    expect(err).toContain("(AccessDenied)");
    expect(err).toContain("open Settings › License in the console");
    expect(err).not.toContain("Provider details");
  });

  it("reports s3:GetObjectVersion AccessDenied as AccessDenied rather than other", async () => {
    const L = ledger(mint());
    const base = access(L);
    const caller = `arn:aws:sts::${ACCOUNT}:assumed-role/wardensec-analyst/s`;
    const bucketName = `wardensec-authority-${ACCOUNT}-${INSTANCE}-g01`;
    const getDenied = await run(["license"], {
      authority: {
        open: async () => ({
          ...base,
          caller,
          sources: (b, s) => {
            const src = base.sources(b, s);
            return {
              ...src,
              hub: {
                ...src.hub,
                getObject: () =>
                  Promise.reject(
                    Object.assign(new Error("denied"), { name: "AccessDenied", $metadata: { httpStatusCode: 403 } }),
                  ),
              },
            };
          },
        }),
      },
    });
    expect([getDenied.code, getDenied.text]).toEqual([1, ""]);
    expect(getDenied.err).toContain("LICENSE_UNREAD:");
    expect(getDenied.err).toContain(bucketName);
    expect(getDenied.err).toContain("s3:GetObjectVersion");
    expect(getDenied.err).toContain("(AccessDenied)");
    expect(getDenied.err).not.toContain("(other)");
  });

  it("attributes iam:ListRoleTags AccessDenied on license to Wardensec-Hub-ReadOnly rather than the bucket", async () => {
    const L = ledger(mint());
    const base = access(L);
    const caller = `arn:aws:sts::${ACCOUNT}:assumed-role/wardensec-analyst/s`;
    const bucketName = `wardensec-authority-${ACCOUNT}-${INSTANCE}-g01`;
    const iamDenied = await run(["license"], {
      authority: {
        open: async () => ({
          ...base,
          caller,
          sources: (b, s) => ({
            ...base.sources(b, s),
            tags: {
              roleTags: () =>
                Promise.reject(
                  Object.assign(new Error("denied"), { name: "AccessDenied", $metadata: { httpStatusCode: 403 } }),
                ),
            },
          }),
        }),
      },
    });
    expect([iamDenied.code, iamDenied.text]).toEqual([1, ""]);
    expect(iamDenied.err).toContain("LICENSE_UNREAD:");
    expect(iamDenied.err).toContain("iam:ListRoleTags");
    expect(iamDenied.err).toContain(READ_LEDGER_PERMISSIONS.hubRole.resource);
    expect(iamDenied.err).toContain("wardensec-auditor");
    expect(iamDenied.err).not.toContain(bucketName);
  });

  it("attributes CloudWatch Logs AccessDeniedException on license to the run log group rather than the bucket", async () => {
    const L = ledger(mint());
    const base = access(L);
    const caller = `arn:aws:sts::${ACCOUNT}:assumed-role/wardensec-analyst/s`;
    const bucketName = `wardensec-authority-${ACCOUNT}-${INSTANCE}-g01`;
    const logsDenied = await run(["license"], {
      authority: {
        open: async () => ({
          ...base,
          caller,
          sources: (b, s) => ({
            ...base.sources(b, s),
            runs: {
              logGroup: `/wardensec/ledger/${INSTANCE}`,
              streams: () =>
                Promise.reject(
                  Object.assign(new Error("denied"), {
                    name: "AccessDeniedException",
                    $metadata: { httpStatusCode: 400 },
                  }),
                ),
              first: () => Promise.reject(new Error("unused")),
            },
          }),
        }),
      },
    });
    expect([logsDenied.code, logsDenied.text]).toEqual([1, ""]);
    expect(logsDenied.err).toContain("LICENSE_UNREAD:");
    expect(logsDenied.err).toContain("logs:DescribeLogStreams");
    expect(logsDenied.err.replace(/\s+/g, " ")).toContain(
      `${READ_LEDGER_PERMISSIONS.runLogGroup.actions.join(" and ")} on ${READ_LEDGER_PERMISSIONS.runLogGroup.resource}`,
    );
    expect(logsDenied.err).toContain("wardensec-auditor");
    expect(logsDenied.err).not.toContain(bucketName);
  });

  it("attributes kms:Decrypt AccessDeniedException on license to the ledger key rather than the bucket", async () => {
    const L = ledger(mint());
    const base = access(L);
    const caller = `arn:aws:sts::${ACCOUNT}:assumed-role/wardensec-analyst/s`;
    const bucketName = `wardensec-authority-${ACCOUNT}-${INSTANCE}-g01`;
    const kmsDenied = await run(["license"], {
      authority: {
        open: async () => ({
          ...base,
          caller,
          sources: (b, s) => ({
            ...base.sources(b, s),
            runs: {
              logGroup: `/wardensec/ledger/${INSTANCE}`,
              streams: async () => ({ names: [`${INSTANCE}/01JA0000000000000000000000`], next: null }),
              first: () =>
                Promise.reject(
                  Object.assign(
                    new Error(
                      `User: ${caller} is not authorized to perform: kms:Decrypt on resource: arn:aws:kms:us-east-1:${ACCOUNT}:key/ledger-key`,
                    ),
                    { name: "AccessDeniedException", $metadata: { httpStatusCode: 400 } },
                  ),
                ),
            },
          }),
        }),
      },
    });
    expect([kmsDenied.code, kmsDenied.text]).toEqual([1, ""]);
    expect(kmsDenied.err).toContain("LICENSE_UNREAD:");
    expect(kmsDenied.err).toContain("kms:Decrypt");
    expect(kmsDenied.err.replace(/\s+/g, " ")).toContain(
      `${READ_LEDGER_PERMISSIONS.ledgerKey.actions.join(" and ")} on ${READ_LEDGER_PERMISSIONS.ledgerKey.resource}`,
    );
    expect(kmsDenied.err).toContain("wardensec-auditor");
    expect(kmsDenied.err).not.toContain(bucketName);
    expect(kmsDenied.err).not.toContain("arn:aws:kms:");
  });
});
