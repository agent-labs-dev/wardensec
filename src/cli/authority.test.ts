import { createHash } from "node:crypto";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { IAMClient, ListRoleTagsCommand } from "@aws-sdk/client-iam";
import { S3Client } from "@aws-sdk/client-s3";
import { GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { mockClient } from "aws-sdk-client-mock";
import { afterAll, describe, expect, it, vi } from "vitest";
import { type CfnObject, type CfnValue, normalise, parseTemplate } from "../../tools/cfn.js";
import { evaluate, type Policy } from "../../tools/policy-eval.js";
import {
  derivedBytes,
  FIXTURE_GUARDS,
  FIXTURE_OUTCOME,
  FIXTURE_PARAMS_SHA,
  fixtureLedger,
  fixtureObjects,
  trustOutcome,
} from "../authority/__fixtures__/trust-release.js";
import { PROOF_STATEMENT } from "../authority/__fixtures__/warrant.js";
import { evidenceOf } from "../authority/evidence.js";
import { canon } from "../authority/kernel/canon.js";
import { HISTORY_RELEASES } from "../authority/kernel/data/history/index.js";
import { fold } from "../authority/kernel/fold.js";
import { setupCommitment } from "../authority/kernel/genesis.js";
import { TRUST_PATH_FILES } from "../authority/kernel/kinds/release-adopt.js";
import { seal } from "../authority/kernel/seal.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { archivedRelease, ownTrust, trustHashes } from "../authority/kernel/trust.js";
import * as reader from "../authority/read.js";
import { GENESIS_TAG, type ListedObject } from "../authority/read.js";
import { FoldClock } from "../authority/time.js";
import { type ReleaseObjects, releaseFromEnv, releasesNamed } from "../authority/trust-facts.js";
import { TEST_RUN_ORDER } from "../console/authority/proof-forms.js";
import { NOT_IN_RELEASE_WORDS } from "../console/words/not-in-release.js";
import { PROOF_FORM_WORDS } from "../console/words/proof.js";
import { VERSION_WORDS } from "../console/words/version.js";
import { createObsLogger } from "../log.js";
import type { LoadedConfig } from "../model/config.js";
import { UsageError, WardenError } from "../model/errors.js";
import { sha256Hex } from "../model/primitives.js";
import { PROOF_RECORD_NOTE } from "../proof/wdp2/note.js";
import { sdkSources } from "../run/authority.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import {
  ACCOUNT,
  assertion,
  BUCKET,
  DAY,
  HOUR,
  INSTANCE,
  iso,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  type Placed,
  SETUP_CODE,
  WITNESS_ACCOUNT,
} from "../testing/authority-ledger.js";
import { defendTestLicense } from "../testing/license-keys.js";
import { parseArgv } from "./args.js";
import {
  type AuthorityCliDeps,
  asciiEscape,
  authorityCommandWith,
  decodeExport,
  encodeExport,
  HUB_DENIED,
  type LedgerAccess,
  type NotaryInvoke,
  notInReleaseOf,
  openLedger,
  readAnswer,
  readerTrust,
  readLedger,
  SIGN_OFFLINE_REFUSALS,
  unreadWhy,
} from "./authority.js";
import { dispatch } from "./dispatch.js";
import { readRefusalOf } from "./read-refusal.js";
import { CLI_FAILURE_CAUSES, PUBLICATION_WORDS, READ_LEDGER_PERMISSIONS } from "./words.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// `warden authority verify | show | export | sign-offline | submit` (3.9 "Audit"). The ledger is the in-memory one
// the kernel's own tests use; AWS is the sources a test hands in.

const K1 = keeperId(1);
const log = createObsLogger({ level: "silent" });
const config = { config: { instance_id: INSTANCE, authority: { generation: 1 } } } as unknown as LoadedConfig;
const dir = makeTempDir("wd-authority-cli-");
afterAll(() => rmSync(dir, { recursive: true, force: true }));
let n = 0;
const path = (name: string): string => {
  n += 1;
  return join(dir, `${n}-${name}`);
};
const put = (name: string, text: string | Buffer): string => {
  const p = path(name);
  writeFileSync(p, text);
  return p;
};

it.each(["ember.except", "ember.drill"])("admits %s through the shared release gate", (kind) => {
  expect(notInReleaseOf(kind, "")).toBeNull();
  expect(notInReleaseOf("approve", canon({ ref_body_c14n: canon({ kind }) }))).toBeNull();
});

interface AccessFaults {
  hub?: "fail" | "500";
  get?: "denied" | "500";
  getKey?: string;
  capped?: boolean;
  tags?: "fail";
  runs?: "fail" | "events" | "kms";
}

function access(L: Ledger, o: AccessFaults = {}): LedgerAccess {
  return {
    account: ACCOUNT,
    close: () => undefined,
    sources: (bucket) => {
      expect(bucket).toBe(BUCKET);
      return {
        hub: {
          listVersions: async () => {
            await Promise.resolve();
            // As the SDK throws it: the code as the name, beside the response metadata.
            if (o.hub === "fail") throw Object.assign(new Error("denied"), { name: "AccessDenied", $metadata: {} });
            if (o.hub === "500")
              throw Object.assign(new Error("internal"), { name: "InternalError", $metadata: { httpStatusCode: 500 } });
            if (o.capped === true) {
              return {
                objects: Array.from(
                  { length: 513 },
                  (_, i): ListedObject => ({
                    key: `r/${String(i).padStart(12, "0")}.json`,
                    version_id: `v-${i}`,
                    lm: L.t + i,
                    size: 256 * 1024,
                    etag: '"a"',
                    storage_class: "STANDARD",
                    delete_marker: false,
                  }),
                ),
                next: null,
              };
            }
            return {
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
            };
          },
          getObject: async (key, version) => {
            await Promise.resolve();
            if (o.get !== undefined && (o.getKey === undefined || o.getKey === key)) {
              if (o.get === "denied") {
                throw Object.assign(new Error("denied"), {
                  name: "AccessDenied",
                  $metadata: { httpStatusCode: 403 },
                });
              }
              throw Object.assign(new Error("internal"), {
                name: "InternalError",
                $metadata: { httpStatusCode: 500 },
              });
            }
            const v = L.hub.find((x) => x.key === key && x.version_id === version);
            if (v?.bytes == null) throw new Error("x");
            return { bytes: v.bytes };
          },
        },
        mailbox: {
          list: async () => ({
            objects: L.mailbox.map((x) => ({ ...x, delete_marker: false })),
            next: null,
          }),
          getObject: async (key, version) => {
            await Promise.resolve();
            const v = L.mailbox.find((x) => x.key === key && x.version_id === version);
            if (v?.bytes == null) throw new Error("x");
            return { bytes: v.bytes };
          },
        },
        tags: {
          roleTags: async () => {
            await Promise.resolve();
            if (o.tags === "fail") throw Object.assign(new Error("denied"), { name: "AccessDenied", $metadata: {} });
            return { [GENESIS_TAG]: setupCommitment(SETUP_CODE) as string };
          },
        },
        ...(o.runs !== undefined
          ? {
              runs: {
                logGroup: `/wardensec/ledger/${INSTANCE}`,
                streams: () =>
                  o.runs === "fail"
                    ? Promise.reject(
                        Object.assign(new Error("denied"), {
                          name: "AccessDeniedException",
                          $metadata: { httpStatusCode: 400 },
                        }),
                      )
                    : Promise.resolve({ names: [`${INSTANCE}/01JA0000000000000000000000`], next: null }),
                first: () =>
                  Promise.reject(
                    Object.assign(
                      new Error(
                        o.runs === "kms"
                          ? `User: arn:aws:sts::${ACCOUNT}:assumed-role/wardensec-analyst/s is not authorized to perform: kms:Decrypt on resource: arn:aws:kms:us-east-1:${ACCOUNT}:key/ledger-key`
                          : "denied",
                      ),
                      {
                        name: "AccessDeniedException",
                        $metadata: { httpStatusCode: 400 },
                      },
                    ),
                  ),
              },
            }
          : {}),
        checkpoint: null,
      };
    },
  };
}

function depsFor(L: Ledger, o: AccessFaults & { at?: () => number } = {}): AuthorityCliDeps {
  return {
    open: async () => access(L, o),
    clock: () => new FoldClock({ wall: o.at ?? (() => L.t + MIN), mono: () => 0 }),
  };
}

async function run(argv: string[], deps: AuthorityCliDeps) {
  const out: string[] = [];
  const err: string[] = [];
  const result = await authorityCommandWith(deps)({
    command: parseArgv(argv),
    config,
    log,
    env: {},
    stdout: (t) => void out.push(t),
    stderr: (t) => void err.push(t),
  });
  return { code: result.kind === "exit" ? result.code : -1, text: out.join(""), err: err.join("") };
}

/** A founder with two keys, and one more record so there is a head past genesis. */
function founded(): { L: Ledger; a: Key; b: Key } {
  const L = new Ledger();
  const a = newKey(K1);
  const b = newKey(K1);
  L.genesis([a, b]);
  L.put("credential.freeze", K1, { credential_id: b.credential_id, reason: "suspect" }, { key: a, link: "anchor" });
  return { L, a, b };
}

/** A drafted body, unsigned, as a console or the Witness notice would hand a keeper. */
function draft(
  L: Ledger,
  kind: string,
  fields: Record<string, Json>,
  o: { link?: Json; header?: Record<string, Json> } = {},
) {
  const head = L.head;
  const created = Math.floor((L.t + 10_000) / 1000) * 1000;
  const link = o.link ?? { anchor: { seq: head?.seq ?? 0, hash: head?.hash ?? "" } };
  return canon({ ...L.header(kind, K1, created, link), ...fields, ...(o.header ?? {}) });
}

it("the publication command aborts its ledger listings and joins sibling reads before refusing", async () => {
  vi.useFakeTimers();
  try {
    const { L } = founded();
    const active = access(L);
    const started: string[] = [];
    const aborted: string[] = [];
    const finish: (() => void)[] = [];
    const hold = (name: string, signal: AbortSignal): Promise<never> => {
      started.push(name);
      return new Promise((_resolve, reject) => {
        signal.addEventListener(
          "abort",
          () => {
            aborted.push(name);
            finish.push(() => reject(signal.reason));
          },
          { once: true },
        );
      });
    };
    const read = readLedger(
      { config, env: {}, log },
      {
        ...depsFor(L),
        deadlineMs: 500,
        open: () =>
          Promise.resolve({
            ...active,
            sources: (bucket, signal) => ({
              ...active.sources(bucket, signal),
              hub: {
                ...active.sources(bucket, signal).hub,
                listVersions: () => hold("hub versions", signal),
              },
            }),
            publicationRuns: (signal) => ({
              streams: () => hold("run streams", signal),
              first: () => Promise.reject(new Error("no stream can be opened after abort")),
            }),
            release: { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) },
            releaseObjects: (signal) => ({
              get: () => hold("release object", signal),
              list: () => hold("release listing", signal),
            }),
          }),
      },
      true,
    );
    let settled = false;
    const result = read.catch((error: unknown) => {
      settled = true;
      return error;
    });
    await vi.advanceTimersByTimeAsync(500);
    expect(started).toEqual(expect.arrayContaining(["hub versions", "run streams", "release object"]));
    expect(aborted.sort()).toEqual(started.slice().sort());
    expect(settled).toBe(false);
    for (const close of finish) close();
    expect(await result).toBeInstanceOf(Error);
    expect(settled).toBe(true);
  } finally {
    vi.useRealTimers();
  }
});

describe("the arguments", () => {
  it("parses every verb and its options", () => {
    expect(parseArgv(["authority", "verify"])).toEqual({ name: "authority", action: "verify" });
    expect(parseArgv(["authority", "verify", "--from", "x.json"])).toEqual({
      name: "authority",
      action: "verify",
      from: "x.json",
    });
    expect(parseArgv(["authority", "show", "--at", "2026-10-05T12:00:00Z"])).toEqual({
      name: "authority",
      action: "show",
      at_ms: Date.UTC(2026, 9, 5, 12),
    });
    expect(parseArgv(["authority", "export", "--out", "e.json"])).toEqual({
      name: "authority",
      action: "export",
      out: "e.json",
    });
    expect(parseArgv(["authority", "sign-offline", "b.json", "--assertion", "a.json", "--out", "r.json"])).toEqual({
      name: "authority",
      action: "sign-offline",
      body: "b.json",
      assemble: { assertion: "a.json", out: "r.json" },
    });
    expect(parseArgv(["authority", "submit", "r.json"])).toEqual({
      name: "authority",
      action: "submit",
      record: "r.json",
    });
    expect(parseArgv(["license"])).toEqual({ name: "license", action: "show" });
    expect(parseArgv(["license", "check", "l.txt", "--hub", ACCOUNT])).toEqual({
      name: "license",
      action: "check",
      file: "l.txt",
      hub: ACCOUNT,
    });
  });

  it.each([
    [["authority"]],
    [["authority", "delete"]],
    [["authority", "verify", "extra"]],
    [["authority", "verify", "--at", "2026-10-05T12:00:00Z"]],
    [["authority", "show", "--at", "2026-10-05"]],
    [["authority", "show", "--at", "2026-02-30T12:00:00Z"]],
    [["authority", "export", "--from", "x"]],
    [["authority", "sign-offline"]],
    [["authority", "sign-offline", "b.json", "--assertion", "a.json"]],
    [["authority", "submit"]],
    [["authority", "submit", "a", "b"]],
    [["license", "show"]],
    [["license", "check"]],
    [["license", "check", "l.txt", "--hub", "12"]],
    [["license", "--hub", ACCOUNT]],
  ])("refuses %j with a usage error", (argv) => {
    expect(() => parseArgv(argv)).toThrow(UsageError);
  });
});

describe("authority verify", () => {
  it("folds a clean ledger with the caller's read and exits 0", async () => {
    const { L } = founded();
    const { code, text } = await run(["authority", "verify"], depsFor(L));
    expect(code).toBe(0);
    expect(text).toContain(`ledger: ${BUCKET}`);
    expect(text).toMatch(/^head: 1 [0-9a-f]{12}…/m);
    expect(text).toMatch(/state [0-9a-f]{64}/);
    expect(text).toMatch(/^license: none installed; watching only$/m);
    expect(text).toMatch(/^verdict: clean$/m);
  });

  it("an unread bucket is not clean, says so, and exits 1", async () => {
    const { L } = founded();
    const { code, text } = await run(["authority", "verify"], depsFor(L, { hub: "fail" }));
    expect(code).toBe(1);
    expect(text).toMatch(/^alarm: AUTHORITY_UNREAD \(critical\)$/m);
    // Which part was not read, and why: the verdict names the fold's cause, the records line the read's code.
    expect(text).toMatch(/^verdict: not clean: .*degraded \(unread: hub_unread\)/m);
    expect(text).toMatch(/^records: hub unread \(AccessDenied\)/m);
    expect(text).toMatch(/note: AWS denied s3:\w+ on the signed-records bucket\./);
    expect(text).not.toContain("awaiting the first signature");
    expect(text).toContain("license: unread");
    const show = await run(["authority", "show"], depsFor(L, { hub: "fail" }));
    expect(show.code).toBe(1);
    expect(show.text).toMatch(/^head: unread$/m);
    expect(show.text).not.toContain("epoch 0");
    expect(show.text).toContain("observed decisions");
    expect(show.text).toMatch(/note: AWS denied s3:\w+ on the signed-records bucket\./);
    // Refused role-tag or run-log reads, --at on a denied read, and non-IAM unread errors also exit 1.
    const showAt = await run(["authority", "show", "--at", iso(L.t)], depsFor(L, { hub: "fail" }));
    expect(showAt.code).toBe(1);
    expect(showAt.text).toMatch(/note: AWS denied s3:\w+ on the signed-records bucket\./);
    expect(showAt.text).toContain("s3:ListBucketVersions");
    const show500 = await run(["authority", "show"], depsFor(L, { hub: "500" }));
    expect(show500.code).toBe(1);
    expect(show500.text).toMatch(/^records: hub unread \(InternalError\)/m);
    expect(show500.text).not.toContain(HUB_DENIED);
  });

  it("attributes s3:GetObjectVersion AccessDenied to the signed-records bucket and reports AccessDenied in unreadWhy", async () => {
    const { L } = founded();
    const folded = await readLedger(
      { command: parseArgv(["authority", "verify"]), config, log, env: {} },
      depsFor(L, { get: "denied" }),
    );
    expect(folded.state.degraded).toBe("unfetchable");
    expect(unreadWhy(folded, "hub")).toBe("AccessDenied");
    const verified = await run(["authority", "verify"], depsFor(L, { get: "denied" }));
    expect(verified.code).toBe(1);
    expect(verified.text).toMatch(/note: AWS denied s3:\w+ on the signed-records bucket\./);
    expect(verified.text).toContain("s3:GetObjectVersion");
  });

  it("attributes iam:ListRoleTags AccessDenied to Wardensec-Hub-ReadOnly instead of HUB_DENIED", async () => {
    const { L } = founded();
    const showTags = await run(["authority", "show"], depsFor(L, { tags: "fail" }));
    expect(showTags.code).toBe(1);
    expect(showTags.text).toMatch(/^records: hub 2 /m);
    expect(showTags.text).toContain(
      `note: AWS denied iam:ListRoleTags on ${READ_LEDGER_PERMISSIONS.hubRole.resource}.\n  Next: Use the hub account's auditor role (wardensec-auditor by default) in the install's Region. To use another role, ask the hub account administrator to grant it iam:ListRoleTags on ${READ_LEDGER_PERMISSIONS.hubRole.resource}.`,
    );
    expect(showTags.text).not.toContain(HUB_DENIED);
  });

  it("attributes CloudWatch Logs AccessDeniedException to the run log group and still folds the ledger", async () => {
    const { L } = founded();
    const showRuns = await run(["authority", "show"], depsFor(L, { runs: "fail" }));
    expect(showRuns.code).toBe(1);
    expect(showRuns.text).toMatch(/^records: hub 2 /m);
    expect(showRuns.text).toContain(
      `note: AWS denied logs:DescribeLogStreams on ${READ_LEDGER_PERMISSIONS.runLogGroup.resource}.\n  Next: Use the hub account's auditor role (wardensec-auditor by default) in the install's Region. To use another role, ask the hub account administrator to grant it logs:DescribeLogStreams and logs:GetLogEvents on ${READ_LEDGER_PERMISSIONS.runLogGroup.resource}.`,
    );
    expect(showRuns.text).not.toContain(HUB_DENIED);
    const showLogEvents = await run(["authority", "show"], depsFor(L, { runs: "events" }));
    expect(showLogEvents.code).toBe(1);
    expect(showLogEvents.text).toMatch(/^records: hub 2 /m);
    expect(showLogEvents.text).toContain(
      `note: AWS denied logs:GetLogEvents on ${READ_LEDGER_PERMISSIONS.runLogGroup.resource}.\n  Next: Use the hub account's auditor role (wardensec-auditor by default) in the install's Region. To use another role, ask the hub account administrator to grant it logs:DescribeLogStreams and logs:GetLogEvents on ${READ_LEDGER_PERMISSIONS.runLogGroup.resource}.`,
    );
    expect(showLogEvents.text).not.toContain(HUB_DENIED);
  });

  it("attributes kms:Decrypt AccessDeniedException to the ledger key and still folds the ledger", async () => {
    const { L } = founded();
    const showKms = await run(["authority", "show"], depsFor(L, { runs: "kms" }));
    expect(showKms.code).toBe(1);
    expect(showKms.text).toMatch(/^records: hub 2 /m);
    expect(showKms.text).toContain(
      `note: AWS denied kms:Decrypt on ${READ_LEDGER_PERMISSIONS.ledgerKey.resource}.\n  Next: Use the hub account's auditor role (wardensec-auditor by default) in the install's Region. To use another role, ask the hub account administrator to grant it kms:Decrypt on ${READ_LEDGER_PERMISSIONS.ledgerKey.resource}.`,
    );
    expect(showKms.text).not.toContain(HUB_DENIED);
    expect(showKms.text).not.toContain("arn:aws:kms:");
  });

  it("a stray with an attacker's key is counted, never printed, and fails the verdict", async () => {
    const { L } = founded();
    const evil = "r/\u001b[31mEVIL‮.json";
    const raw = Buffer.from("{}");
    L.hub.push({
      key: evil,
      version_id: "v-\u001b]0;pwned\u0007",
      lm: L.t + 1000,
      size: raw.length,
      etag: '"x"',
      storage_class: "STANDARD",
      delete_marker: false,
      bytes: new Uint8Array(raw),
    });
    const { code, text } = await run(["authority", "verify"], depsFor(L));
    expect(code).toBe(1);
    expect(text).toMatch(/strays 1/);
    expect(text).not.toContain("EVIL");
    expect(text).not.toContain("pwned");
    // Printable ASCII, newlines, and the CLI's own separators and fences only.
    expect(text).not.toMatch(/[^\x20-\x7e\n·…‹›]/);
  });
});

describe("authority export and --from", () => {
  it("exports a redacted receipt directly, with the same fingerprints as the private round trip", async () => {
    const L = new Ledger();
    const a = newKey(K1);
    const b = newKey(K1);
    const role = "PrivateReviewer";
    const arn = `arn:aws:iam::${ACCOUNT}:role/${role}`;
    const privateNames = [arn, "reviewer@example.test", "private-stack", "private-bucket", "hub.example.test"];
    L.genesis([a, b]);
    L.put(
      "credential.freeze",
      K1,
      { credential_id: b.credential_id, reason: "suspect" },
      { key: a, link: "anchor", header: { note: privateNames.join(" ") } },
    );
    const direct = path("public");
    const result = await run(["authority", "export", "--share", direct], depsFor(L));
    expect(result.code).toBe(0);
    expect(result.text).toContain("Redacted");
    expect(result.text).toContain("approver");
    const receipt = readFileSync(direct, "utf8");
    const digest = sha256Hex(receipt);
    expect(result.text).toContain(digest);
    const full = path("full");
    expect((await run(["authority", "export", "--out", full], depsFor(L))).code).toBe(0);
    const original = readFileSync(full);
    const snap = decodeExport(original);
    if (!snap) throw Error("missing snapshot");
    const records = snap.input.hub?.map((o) => Buffer.from(o.bytes ?? []).toString()).join("");
    for (const name of privateNames) expect(records).toContain(name);
    const offline = { open: () => Promise.reject(new Error("unexpected AWS")) };
    const from = path("offline");
    expect((await run(["authority", "export", "--from", full, "--share", from], offline)).code).toBe(0);
    expect(readFileSync(full)).toEqual(original);
    expect(readFileSync(from, "utf8")).toBe(receipt);
    const verified = await run(["authority", "verify", "--from", direct, "--share", digest], offline);
    expect(verified.code).toBe(0);
    expect(verified.text).toContain("release root");
    expect(verified.text).toContain("private export");
    for (const value of [
      ...privateNames,
      role,
      ACCOUNT,
      INSTANCE,
      BUCKET,
      K1,
      a.spki,
      b.credential_id,
      SETUP_CODE,
      "wd.example.test",
    ])
      expect(receipt + result.text + verified.text).not.toContain(value);
    await expect(run(["authority", "export", "--share", full], depsFor(L))).rejects.toThrow(/already exist/);
    expect(readFileSync(full)).toEqual(original);
  });

  it("writes no direct receipt after an incomplete ledger read", async () => {
    const { L } = founded();
    for (const failure of [
      { hub: "fail" },
      { get: "denied" },
      { tags: "fail" },
      { runs: "events" },
      { capped: true },
    ] as const) {
      const file = path("missing");
      await expect(run(["authority", "export", "--share", file], depsFor(L, failure))).rejects.toThrow(/ledger checks/);
      expect(existsSync(file)).toBe(false);
    }
  });

  it("writes no direct receipt if the reader reports a gap beside otherwise valid records", async () => {
    const { L } = founded();
    const read = reader.readAuthority;
    const spy = vi.spyOn(reader, "readAuthority");
    try {
      for (const gap of [
        { unread: ["tags"] },
        { unfetched: 1 },
        { capped: "bytes" },
        { run_facts: "unread" },
      ] as const) {
        spy.mockImplementationOnce(async (input) => {
          const result = await read(input);
          return { ...result, report: { ...result.report, ...gap } };
        });
        const file = path("report-gap");
        await expect(run(["authority", "export", "--share", file], depsFor(L))).rejects.toThrow(/ledger checks/);
        expect(existsSync(file)).toBe(false);
      }
    } finally {
      spy.mockRestore();
    }
  });

  it("refuses ambiguous receipt arguments", () => {
    for (const args of [["export", "--out", "private"], ["verify"], ["show"], ["export", "extra"]])
      expect(() => parseArgv(["authority", ...args, "--share", "file"])).toThrow(UsageError);
  });

  it("shares only deterministic fingerprints and checks them offline against a separate digest", async () => {
    const { L, a } = founded();
    const source = path("private.json");
    await run(["authority", "export", "--out", source], depsFor(L));
    const one = path("receipt");
    const two = path("again");
    const offline = { open: () => Promise.reject(new Error("unexpected AWS")) };
    for (const file of [one, two]) {
      const result = await run(["authority", "export", "--from", source, "--share", file], offline);
      expect(result.code).toBe(0);
      expect(result.text).toContain(sha256Hex(readFileSync(file)));
    }
    const text = readFileSync(one, "utf8");
    expect(text).toEqual(readFileSync(two, "utf8"));
    expect(Object.keys(JSON.parse(text))).toEqual(["head", "kind", "root", "state"]);
    for (const raw of [ACCOUNT, INSTANCE, BUCKET, K1, a.credential_id, a.spki, SETUP_CODE])
      expect(text).not.toContain(raw);
    const verify = (digest: string) => run(["authority", "verify", "--from", one, "--share", digest], offline);
    expect((await verify(sha256Hex(text))).code).toBe(0);
    await expect(verify("0".repeat(64))).rejects.toThrow(
      `The file's SHA-256 is ${sha256Hex(text)}, not ${"0".repeat(64)}.`,
    );
    for (const [edit, why] of [
      [{ root: "0".repeat(64) }, "The receipt was made under a different release root."],
      [{ account: ACCOUNT }, /fingerprint/],
    ] as const) {
      const changed = canon({ ...JSON.parse(text), ...edit });
      writeFileSync(one, changed);
      await expect(verify(sha256Hex(changed))).rejects.toThrow(why);
    }
    const invalid = path("refused");
    const snap = decodeExport(readFileSync(source));
    if (!snap) throw Error("missing snapshot");
    const partial = put("partial", encodeExport({ ...snap, input: { ...snap.input, hub: null } }));
    await expect(run(["authority", "export", "--from", partial, "--share", invalid], offline)).rejects.toThrow();
    expect(existsSync(invalid)).toBe(false);
  });
  it("writes one hashed file that a later fold reproduces exactly, with no AWS", async () => {
    const { L } = founded();
    const out = path("export.json");
    const exported = await run(["authority", "export", "--out", out], depsFor(L));
    expect(exported.code).toBe(0);
    expect(exported.text).toMatch(/^exported: 2 hub objects · sha256 [0-9a-f]{64}$/m);
    const live = await run(["authority", "verify"], depsFor(L));
    const offline = await run(["authority", "verify", "--from", out], {
      open: () => Promise.reject(new Error("no AWS here")),
    });
    expect(offline.code).toBe(0);
    const stateOf = (t: string) => /state ([0-9a-f]{64})/.exec(t)?.[1];
    expect(stateOf(offline.text)).toBe(stateOf(live.text));
    expect(offline.text).toContain("from an export");
  });

  it("exports the genesis commitment through the auditor's installed tag permission", async () => {
    const template = parseTemplate(readFileSync("infra/cloudformation/wardensec-base-sign-in.yaml", "utf8"));
    const auditor = (template.Resources as Record<string, CfnObject>).AuditorRole as CfnObject;
    const policies = normalise((auditor.Properties as CfnObject).Policies as CfnValue, {
      pseudo: { "AWS::Partition": "aws", "AWS::AccountId": ACCOUNT, "AWS::Region": "us-east-1" },
      refs: {
        InstallId: INSTANCE,
        LedgerKeyArn: `arn:aws:kms:us-east-1:${ACCOUNT}:key/00000000-0000-4000-8000-000000000001`,
      },
      conditions: {},
      getAtts: {},
    }) as unknown as [{ PolicyDocument: Policy }];
    const commitment = setupCommitment(SETUP_CODE);
    const iam = new IAMClient({});
    const s3 = new S3Client({});
    const mock = mockClient(iam);
    mock.on(ListRoleTagsCommand).callsFake(({ RoleName }) => {
      const request = {
        principal: `arn:aws:iam::${ACCOUNT}:role/wardensec-auditor`,
        action: "iam:ListRoleTags",
        resource: `arn:aws:iam::${ACCOUNT}:role/${RoleName}`,
      };
      if (
        evaluate({ Version: "2012-10-17", Statement: [] }, policies[0].PolicyDocument, request, ACCOUNT).verdict !==
        "allow"
      )
        throw new Error("AccessDenied");
      return { Tags: [{ Key: GENESIS_TAG, Value: commitment }] };
    });
    try {
      const { L } = founded();
      const ledger = access(L);
      const result = await run(["authority", "export"], {
        ...depsFor(L),
        open: () =>
          Promise.resolve({
            ...ledger,
            sources: (bucket, signal) => ({
              ...ledger.sources(bucket, signal),
              tags: sdkSources(s3, iam, bucket, signal).tags,
            }),
          }),
      });
      expect(result.code).toBe(0);
      expect(decodeExport(Buffer.from(result.text))?.input.commitments.genesis).toBe(commitment);
    } finally {
      mock.restore();
      iam.destroy();
      s3.destroy();
    }
  });

  it("refuses an export that was altered by one byte, or is not one", async () => {
    const { L } = founded();
    const out = path("export.json");
    await run(["authority", "export", "--out", out], depsFor(L));
    const text = readFileSync(out, "utf8");
    expect(decodeExport(Buffer.from(text))).not.toBeNull();
    const altered = text.replace(/"lm":(\d)/, (_m, d: string) => `"lm":${(Number(d) + 1) % 10}`);
    expect(altered).not.toBe(text);
    expect(decodeExport(Buffer.from(altered))).toBeNull();
    await expect(run(["authority", "verify", "--from", put("alt.json", altered)], {})).rejects.toMatchObject({
      code: "EXPORT_INVALID",
    });
    await expect(run(["authority", "verify", "--from", put("junk.json", "{}")], {})).rejects.toBeInstanceOf(
      WardenError,
    );
  });

  it("refuses an export whose bucket is not an ledger bucket of its generation, even with a matching hash", async () => {
    const { L } = founded();
    const out = path("export.json");
    await run(["authority", "export", "--out", out], depsFor(L));
    const { sha256: _, ...base } = JSON.parse(readFileSync(out, "utf8")) as Record<string, Json> & {
      bucket: { name: string };
    };
    const rehash = (bucket: Json) => {
      const rest = { ...base, bucket };
      return `${canon({ ...rest, sha256: createHash("sha256").update(canon(rest)).digest("hex") })}\n`;
    };
    const { name } = base.bucket;
    // An attacker computes the hash themselves: escape sequences in the name must never reach the terminal.
    const evil = rehash({ name: `${name}\u001b]0;pwned\u0007\u001b[2J`, generation: 1 });
    expect(decodeExport(Buffer.from(evil))).toBeNull();
    await expect(run(["authority", "verify", "--from", put("evil.json", evil)], {})).rejects.toMatchObject({
      code: "EXPORT_INVALID",
    });
    for (const bucket of [
      { name: "my-bucket", generation: 1 },
      { name, generation: 2 },
      { name: name.replace(/g01$/, "g00"), generation: 0 },
      { name: name.replace(/g01$/, "g100"), generation: 100 },
    ]) {
      expect(decodeExport(Buffer.from(rehash(bucket))), bucket.name).toBeNull();
    }
    expect(decodeExport(Buffer.from(rehash({ name, generation: 1 })))).not.toBeNull();
  });

  it("carries the run facts so a refold from the file waits the same locks, and refuses bad ones", async () => {
    const { L } = founded();
    const stdout = await run(["authority", "export"], depsFor(L));
    const snap = decodeExport(Buffer.from(stdout.text));
    expect(snap).not.toBeNull();
    if (snap === null) return;
    // An export read without facts is the bytes it always was.
    expect(encodeExport(snap)).toBe(stdout.text);
    expect(stdout.text).not.toContain("run_facts");
    const facts = { first_complete_ms: 5, runs: [{ run_id: "01JA0000000000000000000000", at_ms: 4, critical: true }] };
    const withFacts = encodeExport({ ...snap, input: { ...snap.input, run_facts: facts } });
    expect(decodeExport(Buffer.from(withFacts))?.input.run_facts).toEqual(facts);
    const { sha256: _, ...body } = JSON.parse(withFacts) as Record<string, Json>;
    const rest = { ...body, run_facts: { first_complete_ms: "5", runs: [] } };
    const bad = `${canon({ ...rest, sha256: createHash("sha256").update(canon(rest)).digest("hex") })}\n`;
    expect(decodeExport(Buffer.from(bad))).toBeNull();
  });

  it("without --out prints the file to stdout, and never overwrites a file", async () => {
    const { L } = founded();
    const stdout = await run(["authority", "export"], depsFor(L));
    expect(decodeExport(Buffer.from(stdout.text))).not.toBeNull();
    const out = put("exists.json", "keep me");
    await expect(run(["authority", "export", "--out", out], depsFor(L))).rejects.toMatchObject({
      code: "FILE_UNWRITABLE",
    });
    expect(readFileSync(out, "utf8")).toBe("keep me");
  });

  it("exits non-zero and writes no export when GetObjectVersion is denied", async () => {
    const { L } = founded();
    const target = L.hub[1];
    if (target === undefined) throw new Error("expected second hub record");
    const deniedOut = path("denied-export.json");
    const deniedExport = await run(
      ["authority", "export", "--out", deniedOut],
      depsFor(L, { get: "denied", getKey: target.key }),
    );
    expect([deniedExport.code, deniedExport.text]).toEqual([1, ""]);
    expect(existsSync(deniedOut)).toBe(false);
    expect(deniedExport.err).toContain(`${target.key} (${target.version_id}: AccessDenied)`);
    expect(deniedExport.err).toMatch(/note: AWS denied s3:\w+ on the signed-records bucket\./);
    expect(deniedExport.err).toContain("s3:GetObjectVersion");
    const deniedStdout = await run(["authority", "export"], depsFor(L, { get: "denied", getKey: target.key }));
    expect([deniedStdout.code, deniedStdout.text]).toEqual([1, ""]);
    expect(deniedStdout.err).toContain(`${target.key} (${target.version_id}: AccessDenied)`);
  });

  it("exits non-zero and writes no export when GetObjectVersion fails with a 500 error", async () => {
    const { L } = founded();
    const target = L.hub[1];
    if (target === undefined) throw new Error("expected second hub record");
    const err500Out = path("err500-export.json");
    const err500Export = await run(
      ["authority", "export", "--out", err500Out],
      depsFor(L, { get: "500", getKey: target.key }),
    );
    expect([err500Export.code, err500Export.text]).toEqual([1, ""]);
    expect(existsSync(err500Out)).toBe(false);
    expect(err500Export.err).toContain(`${target.key} (${target.version_id}: InternalError)`);
    expect(err500Export.err).not.toContain(HUB_DENIED);
    const err500Stdout = await run(["authority", "export"], depsFor(L, { get: "500", getKey: target.key }));
    expect([err500Stdout.code, err500Stdout.text]).toEqual([1, ""]);
    expect(err500Stdout.err).toContain(`${target.key} (${target.version_id}: InternalError)`);
  });

  it("exits non-zero from export when the listing is capped", async () => {
    const { L } = founded();
    const cappedOut = path("capped-export.json");
    const cappedExport = await run(["authority", "export", "--out", cappedOut], depsFor(L, { capped: true }));
    expect(cappedExport.code).toBe(1);
    const cappedStdout = await run(["authority", "export"], depsFor(L, { capped: true }));
    expect(cappedStdout.code).toBe(1);
  });
});

describe("authority show", () => {
  it("exits non-zero from show when GetObjectVersion is denied", async () => {
    const { L } = founded();
    const target = L.hub[1];
    if (target === undefined) throw new Error("expected second hub record");
    const showDenied = await run(["authority", "show"], depsFor(L, { get: "denied", getKey: target.key }));
    expect(showDenied.code).toBe(1);
    expect(showDenied.text).toContain("degraded (unfetchable)");
    expect(showDenied.text).toMatch(/note: AWS denied s3:\w+ on the signed-records bucket\./);
    expect(showDenied.text).toContain("s3:GetObjectVersion");
    const partialSnap = await readLedger(
      { command: parseArgv(["authority", "show"]), config, log, env: {} },
      depsFor(L, { get: "denied", getKey: target.key }),
    );
    const showFromUnfetchable = await run(
      ["authority", "show", "--from", put("unfetchable.json", encodeExport(partialSnap))],
      {},
    );
    expect(showFromUnfetchable.code).toBe(1);
    expect(showFromUnfetchable.text).toContain("degraded (unfetchable)");
  });

  it("exits non-zero from show when GetObjectVersion fails with a 500 error", async () => {
    const { L } = founded();
    const target = L.hub[1];
    if (target === undefined) throw new Error("expected second hub record");
    const show500 = await run(["authority", "show"], depsFor(L, { get: "500", getKey: target.key }));
    expect(show500.code).toBe(1);
    expect(show500.text).toContain("degraded (unfetchable)");
    expect(show500.text).not.toContain(HUB_DENIED);
  });

  it("exits non-zero from show when the listing is capped", async () => {
    const { L } = founded();
    const showCapped = await run(["authority", "show"], depsFor(L, { capped: true }));
    expect(showCapped.code).toBe(1);
    expect(showCapped.text).toContain("degraded (flood)");
  });

  it("exits non-zero when the verdict is not clean, and clears a refusal that succeeds on retry", async () => {
    const { L } = founded();
    L.hub.push({
      key: "r/stray.json",
      version_id: "v-stray",
      lm: L.t + 500,
      size: 2,
      etag: '"s"',
      storage_class: "STANDARD",
      delete_marker: false,
      bytes: new Uint8Array(Buffer.from("{}")),
    });
    const strayShow = await run(["authority", "show"], depsFor(L));
    expect(strayShow.code).toBe(1);
    expect(strayShow.text).toContain("verdict: not clean: 1 stray");

    const { L: clean } = founded();
    let tagCalls = 0;
    const base = access(clean);
    const recovered = await run(["authority", "show"], {
      open: async () => ({
        ...base,
        sources: (b, s) => {
          const src = base.sources(b, s);
          return {
            ...src,
            tags: {
              roleTags: () => {
                tagCalls += 1;
                if (tagCalls === 1) {
                  return Promise.reject(
                    Object.assign(new Error("denied"), { name: "AccessDenied", $metadata: { httpStatusCode: 403 } }),
                  );
                }
                return src.tags.roleTags();
              },
            },
          };
        },
      }),
      clock: () => new FoldClock({ wall: () => clean.t + MIN, mono: () => 0 }),
    });
    expect(recovered.code).toBe(0);
    expect(recovered.text).toContain("verdict: clean");
    expect(recovered.text).not.toContain("AWS denied");
  });
  it("prints approvers, keys, decisions, freezes and policy, with record text fenced and escaped", async () => {
    const { L } = founded();
    const { code, text } = await run(["authority", "show"], depsFor(L));
    expect(code).toBe(0);
    expect(text).toMatch(new RegExp(`^approver: ${K1} ‹AB› · confirmed`, "m"));
    expect(text).toMatch(/^ {2}key: .* · live · /m);
    expect(text).toMatch(/^decision: 1 credential.freeze · restraint · applied · by /m);
    expect(text).toMatch(/^freeze: .* · in force$/m);
    expect(text).toMatch(/^policy: from (ledger|defaults)/m);
  });

  it("--at folds only what existed at that instant", async () => {
    const { L } = founded();
    const genesisAt = L.hub[0]?.lm ?? 0;
    const { text } = await run(["authority", "show", "--at", iso(genesisAt)], depsFor(L));
    expect(text).toMatch(/^head: 0 /m);
    expect(text).not.toMatch(/^decision: 1 /m);
    expect(text).toContain(`folded at ${iso(genesisAt)}`);
  });

  it("escapes anything outside printable ASCII", () => {
    expect(asciiEscape("a\u001b[31m‮b")).toBe("a\\u001b[31m\\u202eb");
  });
});

describe("authority sign-offline", () => {
  it("prints what the key must sign: challenge, client data and its hash, party, and the actor's live keys", async () => {
    const { L, a, b } = founded();
    const body = draft(L, "credential.freeze", { credential_id: a.credential_id, reason: "lost" });
    const { code, text } = await run(["authority", "sign-offline", put("body.json", `${body}\n`)], depsFor(L));
    expect(code).toBe(0);
    const challenge = createHash("sha256").update(body).digest("base64url");
    expect(text).toContain(`challenge: ${challenge}`);
    const client = JSON.stringify({ type: "webauthn.get", challenge, origin: "https://sign.wd.example.test" });
    expect(text).toContain(`client data: ${Buffer.from(client).toString("base64url")}`);
    expect(text).toContain(`client data hash: ${createHash("sha256").update(client).digest("base64")}`);
    expect(text).toContain("relying party: sign.wd.example.test");
    expect(text).toMatch(/^decision check words: (\w+ ){5}\w+$/m);
    expect(text).toContain(`key: ${a.credential_id}`);
    // The frozen key is not offered.
    expect(text).not.toContain(`key: ${b.credential_id}`);
  });

  it("assembles a verified record from the key's answer, and the fold accepts it from the mailbox", async () => {
    const { L, a } = founded();
    const body = draft(L, "credential.freeze", { credential_id: a.credential_id, reason: "lost" });
    const sig = assertion(a, body);
    const answer = put(
      "assertion.json",
      JSON.stringify({
        credential_id: sig.credential_id,
        authenticator_data: sig.authenticator_data,
        signature: sig.signature,
      }),
    );
    const out = path("record.json");
    const r = await run(
      ["authority", "sign-offline", put("body.json", body), "--assertion", answer, "--out", out],
      depsFor(L),
    );
    expect(r.code).toBe(0);
    expect(r.text).toMatch(/^signed: credential.freeze · decision check words /m);
    const record = readFileSync(out);
    L.mailbox.push({
      key: "drop/offline.json",
      version_id: "v-offline",
      lm: L.t + MIN,
      size: record.length - 1,
      etag: '"o"',
      storage_class: "STANDARD",
      bytes: new Uint8Array(record.subarray(0, record.length - 1)),
    });
    const state = fold(L.input(), L.now(2 * MIN));
    const bodySha = createHash("sha256").update(body).digest("hex");
    expect(state.refused.find((x) => x.body_sha256 === bodySha)).toBeUndefined();
    expect(state.decisions.find((d) => d.body_sha256 === bodySha)?.status).toBe("applied");
  });

  it("refuses a signature the kernel refuses, and a key that is not the actor's", async () => {
    const { L, a } = founded();
    const body = draft(L, "credential.freeze", { credential_id: a.credential_id, reason: "lost" });
    const other = draft(L, "credential.freeze", { credential_id: a.credential_id, reason: "stolen" });
    const sig = assertion(a, other);
    const answer = put(
      "assertion.json",
      JSON.stringify({
        credential_id: sig.credential_id,
        authenticator_data: sig.authenticator_data,
        signature: sig.signature,
      }),
    );
    const argv = ["authority", "sign-offline", put("body.json", body), "--assertion", answer, "--out", path("r.json")];
    await expect(run(argv, depsFor(L))).rejects.toThrow(/bad_assertion/);
    const stranger = newKey(keeperId(7));
    const s2 = assertion(stranger, body);
    const answer2 = put(
      "a2.json",
      JSON.stringify({
        credential_id: s2.credential_id,
        authenticator_data: s2.authenticator_data,
        signature: s2.signature,
      }),
    );
    argv[4] = answer2;
    await expect(run(argv, depsFor(L))).rejects.toThrow(/unknown_key/);
  });

  it.each([
    ["foreign_instance", { header: { instance_id: "other-1" } }],
    ["foreign_account", { header: { hub_account_id: "999988887777" } }],
    ["re_sign", { link: { prev: { seq: 0, hash: "f".repeat(64) } } }],
    ["anchor_ahead", { link: { anchor: { seq: 9, hash: "f".repeat(64) } } }],
    ["past_sign_by", { header: { sign_by: "2026-01-01T00:00:00Z", created: "2025-12-31T23:50:00Z" } }],
  ] as const)("refuses a body with %s", async (word, o) => {
    const { L, a } = founded();
    const body = draft(L, "credential.freeze", { credential_id: a.credential_id, reason: "lost" }, o as never);
    await expect(run(["authority", "sign-offline", put("b.json", body)], depsFor(L))).rejects.toThrow(
      new RegExp(`sign-offline: ${word}`),
    );
  });

  it("refuses text that is not canonical, holds hidden characters, or is an enrolment kind", async () => {
    const { L, a } = founded();
    const body = draft(L, "credential.freeze", { credential_id: a.credential_id, reason: "lost" });
    const pretty = JSON.stringify(JSON.parse(body), null, 2);
    await expect(run(["authority", "sign-offline", put("p.json", pretty)], depsFor(L))).rejects.toThrow(
      /not_canonical/,
    );
    const hidden = draft(L, "credential.freeze", { credential_id: a.credential_id, reason: "lost​" });
    await expect(run(["authority", "sign-offline", put("h.json", hidden)], depsFor(L))).rejects.toThrow(
      /hidden_character|bad_body/,
    );
    const accept = draft(L, "keeper.accept", {});
    await expect(run(["authority", "sign-offline", put("k.json", accept)], depsFor(L))).rejects.toThrow(
      /enrolment_kind|bad_body/,
    );
    expect(SIGN_OFFLINE_REFUSALS).toContain("re_sign");
  });
});

describe("authority sign-offline: a return to an older release", () => {
  const OLD = { version: "1.0.0", release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) };
  const NEW = { version: "1.0.1", release_sha256: "d".repeat(64), kernel_sha256: "c".repeat(64) };
  const NEXT = { version: "1.0.2", release_sha256: "e".repeat(64), kernel_sha256: "f".repeat(64) };
  const SETTING = {
    release_sha256: NEW.release_sha256,
    changes: [
      {
        stack: "hub",
        name: "PagerEndpoint",
        before_sha256: sha256Hex("a@example.com"),
        after_sha256: sha256Hex("b@example.com"),
        shown: "b@example.com",
        effect: "quiet",
      },
    ],
    expires: null,
  };

  /** Genesis adopts the first release, and the second has taken effect since. */
  function upgraded() {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const trust = { ...fold(L.input({ trust: { models: [], release: NEW } }), L.now()).trust.own } as Json;
    const adopt = (r: typeof OLD) => L.put("release.adopt", K1, { ...r, trust }, { key: a });
    adopt(NEW);
    L.wait(4 * DAY);
    const sign = (kind: string, fields: Record<string, Json>, at: Placed | null = L.head) =>
      run(
        [
          "authority",
          "sign-offline",
          put("body.json", draft(L, kind, fields, { link: { anchor: { seq: at?.seq ?? 0, hash: at?.hash ?? "" } } })),
        ],
        depsFor(L),
      );
    return { L, a, trust, adopt, sign };
  }

  it("says what to check first, and says it for no newer release", async () => {
    const { trust, sign } = upgraded();
    const back = await sign("release.adopt", { ...OLD, trust });
    expect(back.code).toBe(0);
    expect(back.text).toContain(`note: ${VERSION_WORDS.return_offline}`);
    expect((await sign("release.adopt", { ...NEXT, trust })).text).not.toContain("note:");
  });

  it("refuses a setting while a return waits, and takes one while a newer release does", async () => {
    const forward = upgraded();
    forward.adopt(NEXT);
    forward.L.wait(MIN);
    expect((await forward.sign("install.params", SETTING)).code).toBe(0);
    const back = upgraded();
    back.adopt(OLD);
    back.L.wait(MIN);
    await expect(back.sign("install.params", SETTING)).rejects.toThrow(/sign-offline: return_waiting/);
  });

  it("refuses the return, and an approval of it, once a setting was signed on the newer release", async () => {
    const { L, a, trust, adopt, sign } = upgraded();
    const waiting = adopt(OLD);
    L.wait(MIN);
    const at = L.head;
    expect((await sign("approve", Ledger.ref(waiting))).text).toContain(`note: ${VERSION_WORDS.return_offline}`);
    L.put("install.params", K1, SETTING, { key: a });
    L.wait(MIN);
    await expect(sign("release.adopt", { ...OLD, trust }, at)).rejects.toThrow(/sign-offline: return_blocked/);
    await expect(sign("approve", Ledger.ref(waiting), at)).rejects.toThrow(/sign-offline: return_blocked/);
    // Withdrawing it stays open.
    expect((await sign("withdraw", Ledger.ref(waiting), at)).code).toBe(0);
  });

  it("signs the way forward to a prerelease after a setting on an older one, and names a return to one before", async () => {
    const alpha = (version: string, mark: string) => ({ ...OLD, version, release_sha256: mark.repeat(64) });
    const FIRST = alpha("0.1.0-alpha.4", "4");
    const SECOND = alpha("0.1.1-alpha.1", "5");
    const { L, a, trust, adopt, sign } = upgraded();
    for (const r of [FIRST, SECOND, FIRST]) {
      adopt(r);
      L.wait(4 * DAY);
    }
    L.put("install.params", K1, { ...SETTING, release_sha256: FIRST.release_sha256 }, { key: a, refused: true });
    L.wait(MIN);
    const forward = await sign("release.adopt", { ...SECOND, trust });
    expect(forward.code).toBe(0);
    expect(forward.text).not.toContain("note:");
    await expect(sign("release.adopt", { ...alpha("0.1.0-alpha.3", "3"), trust })).rejects.toThrow(
      /sign-offline: return_blocked/,
    );
  });
});

// the console refuses to draft a kind nothing at launch acts on; sign-offline and submit refuse the same set, and an
// approve of one, in the same words, so no launch path signs or sends a binding that would raise a standing alarm.
describe("kinds nothing in this release acts on, offline", () => {
  const prev = (L: Ledger) => ({ prev: { seq: L.head?.seq ?? 0, hash: L.head?.hash ?? "" } });
  const bindBody = (L: Ledger) =>
    draft(
      L,
      "witness.bind",
      {
        account_id: WITNESS_ACCOUNT,
        region: "eu-west-1",
        checkpoint_spki: L.witnessSpki(),
        notice_policy_sha256: "d".repeat(64),
        ...L.witnessKeys(),
      },
      { link: prev(L) },
    );
  const words = NOT_IN_RELEASE_WORDS["witness.bind"];
  const never: AuthorityCliDeps = { invoke: () => Promise.reject(new Error("must not be called")) };

  it("sign-offline refuses a witness.bind, and an approve of one, with the console's sentence", async () => {
    const { L } = founded();
    const bind = bindBody(L);
    const refused = run(["authority", "sign-offline", put("bind.json", bind)], depsFor(L));
    await expect(refused).rejects.toMatchObject({ code: "SIGN_OFFLINE_REFUSED" });
    await expect(run(["authority", "sign-offline", put("bind.json", bind)], depsFor(L))).rejects.toThrow(
      `sign-offline: not_in_release: ${words}`,
    );
    const approve = draft(L, "approve", {
      ref: { seq: 9, body_sha256: createHash("sha256").update(bind).digest("hex") },
      ref_body_c14n: bind,
    });
    await expect(run(["authority", "sign-offline", put("approve.json", approve)], depsFor(L))).rejects.toThrow(
      `sign-offline: not_in_release: ${words}`,
    );
    expect(SIGN_OFFLINE_REFUSALS).toContain("not_in_release");
  });

  it("submit refuses a signed witness.bind before the ledger writer, with the same sentence", async () => {
    const { L, a } = founded();
    const bind = bindBody(L);
    const record = canon({ v: 2, body_c14n: bind, sig: assertion(a, bind) as unknown as Json });
    const sent = run(["authority", "submit", put("bind-record.json", record)], never);
    await expect(sent).rejects.toMatchObject({ code: "SUBMIT_REFUSED" });
    await expect(run(["authority", "submit", put("bind-record.json", record)], never)).rejects.toThrow(
      `submit: not_in_release: ${words}`,
    );
  });
});

// A test run record signs only the shape the console drafts: a record drafted by hand with a larger ceiling, more
// accounts, a cluster, a faster scan or another note reads under the same sentences, so offline signing and submit
// refuse it with the console's words, before any key or the ledger writer is asked.
describe("a test run record drafted outside the console", () => {
  const ORDER: Record<string, Json> = {
    run_id: "r7k2m9qa",
    pack_sha256: "5".repeat(64),
    boundary_sha256: "6".repeat(64),
    change_set_sha256: "7".repeat(64),
    scope: { accounts: ["123456789012"], regions: ["eu-west-1"], clusters: [] },
    ...TEST_RUN_ORDER,
    not_before: "2026-10-04T09:00:00Z",
    expires: "2026-10-04T11:00:00Z",
  };
  const NOTE = { header: { note: PROOF_RECORD_NOTE } };
  const others: [string, string, Record<string, Json>, { header: Record<string, Json> }][] = [
    ["a ceiling up to the kernel's maximum", "proof.order", { ...ORDER, ceiling_usd_cents: 100_000_000 }, NOTE],
    [
      "two accounts",
      "proof.order",
      { ...ORDER, scope: { accounts: ["123456789012", "210987654321"], regions: ["eu-west-1"], clusters: [] } },
      NOTE,
    ],
    [
      "a cluster",
      "proof.order",
      {
        ...ORDER,
        scope: {
          accounts: ["123456789012"],
          regions: ["eu-west-1"],
          clusters: ["arn:aws:eks:eu-west-1:123456789012:cluster/prod"],
        },
      },
      NOTE,
    ],
    ["a 60-second scan interval", "proof.order", { ...ORDER, scan_interval_s: 60 }, NOTE],
    ["CloudTrail Lake", "proof.order", { ...ORDER, anchor: "lake", lake_line_cents: 5 }, NOTE],
    ["another note on an order", "proof.order", ORDER, { header: { note: "Our prod account, ask Sam." } }],
    [
      "another note on a seal",
      "proof.seal",
      { ref: { seq: 41, body_sha256: "3".repeat(64) }, statement_sha256: "8".repeat(64) },
      { header: { note: "Q3 board numbers." } },
    ],
  ];
  const words = `proof_not_test_run: ${PROOF_FORM_WORDS.proof_not_test_run}`;
  const never: AuthorityCliDeps = { invoke: () => Promise.reject(new Error("must not be called")) };

  it.each(others)("refuses %s in offline signing and in submit", async (_what, kind, fields, o) => {
    const { L, a } = founded();
    const body = draft(L, kind, fields, o);
    await expect(run(["authority", "sign-offline", put("b.json", body)], depsFor(L))).rejects.toThrow(
      `sign-offline: ${words}`,
    );
    const record = canon({ v: 2, body_c14n: body, sig: assertion(a, body) as unknown as Json });
    await expect(run(["authority", "submit", put("r.json", record)], never)).rejects.toThrow(`submit: ${words}`);
    expect(SIGN_OFFLINE_REFUSALS).toContain("proof_not_test_run");
  });

  it("offers the order the console drafts for signing", async () => {
    const { L } = founded();
    const body = draft(L, "proof.order", ORDER, NOTE);
    const { code, text } = await run(["authority", "sign-offline", put("b.json", body)], depsFor(L));
    expect(code).toBe(0);
    expect(text).toContain("challenge: ");
  });
});

describe("authority submit", () => {
  function signed(): { L: Ledger; file: string; body: string } {
    const { L, a } = founded();
    const body = draft(L, "credential.freeze", { credential_id: a.credential_id, reason: "lost" });
    const record = canon({ v: 2, body_c14n: body, sig: assertion(a, body) as unknown as Json });
    return { L, file: put("record.json", `${record}\n`), body };
  }

  it("hands the exact record to the ledger writer and prints where it landed", async () => {
    const { file } = signed();
    const seen: unknown[] = [];
    const invoke: NotaryInvoke = async (p) => {
      await Promise.resolve();
      seen.push(p);
      return { status: 200, outcome: "landed", seq: 2, record_hash: "c".repeat(64) };
    };
    const { code, text, err } = await run(["authority", "submit", file], { invoke: async () => invoke });
    expect(code).toBe(0);
    expect(seen).toEqual([{ op: "submit", record: readFileSync(file, "utf8").trimEnd() }]);
    expect(text).toMatch(/^record: credential.freeze · by /m);
    expect(err).toBe("");
    expect(text).toMatch(/^landed: position 2 · record cccccccccccc… · check words /m);
    expect(text).toMatch(/^The ledger now holds it: warden verify --ledger checks the whole chain\.$/m);
  });

  it("prints the recorded install seal and position", async () => {
    const L = new Ledger();
    const record = L.genesis([newKey(keeperId(1))]);
    const { seq: _seq, ...envelope } = JSON.parse(record.raw.toString("utf8")) as Record<string, Json>;
    const file = put("first.json", canon(envelope));
    const { code, text } = await run(["authority", "submit", file], {
      invoke: async () => async () => ({ outcome: "landed", seq: 0, record_hash: record.hash }),
    });
    expect(code).toBe(0);
    expect(text.split("\n")[0]).toBe(
      `Recorded at position 0. Install check words ${seal(record.hash)?.words.join(" ")}.`,
    );
  });

  // The stolen-key test run's four signed records left the not-in-release list in alpha.4: submit hands each to the
  // ledger writer like any record, and the early end it still refuses with the console's sentence.
  it.each([
    [
      "proof.order",
      {
        run_id: "r7k2m9qa",
        pack_sha256: "5".repeat(64),
        boundary_sha256: "6".repeat(64),
        change_set_sha256: "7".repeat(64),
        scope: { accounts: ["123456789012"], regions: ["eu-west-1"], clusters: [] },
        ceiling_usd_cents: 100,
        lake_line_cents: 0,
        scan_interval_s: 86_400,
        anchor: "trail",
        not_before: "2026-10-04T09:00:00Z",
        expires: "2026-10-04T11:00:00Z",
      },
    ],
    ["proof.seal", { ref: { seq: 41, body_sha256: "3".repeat(64) }, statement_sha256: "8".repeat(64) }],
    [
      "proof.publish",
      { ref: { seq: 42, body_sha256: "3".repeat(64) }, statement_sha256: "8".repeat(64), level: "public" },
    ],
    ["proof.withdraw", { ref: { seq: 43, body_sha256: "3".repeat(64) }, reason: "superseded" }],
  ] as const)("hands a signed %s to the ledger writer", async (kind, fields) => {
    const { L, a } = founded();
    const body = draft(L, kind, fields as unknown as Record<string, Json>, { header: { note: PROOF_RECORD_NOTE } });
    const record = canon({ v: 2, body_c14n: body, sig: assertion(a, body) as unknown as Json });
    const file = put(`${kind}.json`, `${record}\n`);
    const seen: unknown[] = [];
    const invoke: NotaryInvoke = async (p) => {
      await Promise.resolve();
      seen.push(p);
      return { status: 200, outcome: "landed", seq: 2, record_hash: "c".repeat(64) };
    };
    const { code, text } = await run(["authority", "submit", file], { invoke: async () => invoke });
    expect(code).toBe(0);
    expect(seen).toEqual([{ op: "submit", record }]);
    expect(text).toContain(`record: ${kind} · by `);
  });

  it("still refuses a signed proof.end with the console's sentence", async () => {
    const { L, a } = founded();
    const body = draft(L, "proof.end", { ref: { seq: 41, body_sha256: "3".repeat(64) } });
    const record = canon({ v: 2, body_c14n: body, sig: assertion(a, body) as unknown as Json });
    await expect(
      run(["authority", "submit", put("end.json", record)], {
        invoke: () => Promise.reject(new Error("must not be called")),
      }),
    ).rejects.toThrow(`submit: not_in_release: ${NOT_IN_RELEASE_WORDS["proof.end"]}`);
  });

  it("prints the ledger writer's closed word when it refuses, and nothing else it says", async () => {
    const { file } = signed();
    const refused = await run(["authority", "submit", file], {
      invoke: async () => async () => ({ status: 409, outcome: "refused", reason: "re_sign" }),
    });
    expect(refused.code).toBe(1);
    // The record it was about to send was echoed first; the answer is the failure.
    expect(refused.text).toMatch(/^record: credential\.freeze · by [^\n]*\n$/);
    expect(refused.err).toMatch(/^refused: re_sign$/m);
    // the code S3 refused the record's write with, when it has a code's shape, and only beside unavailable.
    const store = await run(["authority", "submit", file], {
      invoke: async () => async () => ({
        status: 503,
        outcome: "refused",
        reason: "unavailable",
        store_put: "AccessDenied",
      }),
    });
    expect(store.err).toMatch(/^refused: unavailable \(the ledger's storage refused the write: AccessDenied\)$/m);
    expect(readAnswer({ outcome: "refused", reason: "unavailable", store_put: "\u001b[2J" })).toEqual({
      outcome: "refused",
      reason: "unavailable",
    });
    expect(readAnswer({ outcome: "refused", reason: "degraded", store_put: "AccessDenied" })).toEqual({
      outcome: "refused",
      reason: "degraded",
    });
    const odd = await run(["authority", "submit", file], {
      invoke: async () => async () => ({ status: 422, outcome: "refused", reason: "\u001b[2Jpwned" }),
    });
    expect(odd.code).toBe(1);
    expect(odd.text + odd.err).not.toContain("pwned");
    const failed = await run(["authority", "submit", file], {
      invoke: async () => () => Promise.reject(new Error("AccessDeniedException: secret text")),
    });
    expect(failed.code).toBe(1);
    expect(failed.text + failed.err).not.toContain("secret text");
    expect(failed.err).toMatch(/nothing is known to have landed/);
    expect(failed.text).not.toContain("refused");
  });

  it("refuses locally what the ledger writer would refuse unread: a position, junk, an oversized file", async () => {
    const { L, a } = founded();
    const body = draft(L, "credential.freeze", { credential_id: a.credential_id, reason: "lost" });
    const withSeq = canon({ v: 2, seq: 5, body_c14n: body, sig: assertion(a, body) as unknown as Json });
    const never: AuthorityCliDeps = { invoke: () => Promise.reject(new Error("must not be called")) };
    await expect(run(["authority", "submit", put("s.json", withSeq)], never)).rejects.toMatchObject({
      code: "RECORD_INVALID",
    });
    await expect(run(["authority", "submit", put("j.json", "not json")], never)).rejects.toMatchObject({
      code: "RECORD_INVALID",
    });
    await expect(run(["authority", "submit", put("big.json", "x".repeat(600_000))], never)).rejects.toMatchObject({
      code: "FILE_UNREADABLE",
    });
  });

  it("reads only a landed position and hash, or a refusal word from the closed list", () => {
    expect(readAnswer({ status: 200, outcome: "landed", seq: 3, record_hash: "a".repeat(64) })).toEqual({
      outcome: "landed",
      seq: 3,
      record_hash: "a".repeat(64),
    });
    expect(readAnswer({ outcome: "refused", reason: "license_refused" })).toEqual({
      outcome: "refused",
      reason: "license_refused",
    });
    expect(readAnswer({ outcome: "landed", seq: -1, record_hash: "a".repeat(64) }).outcome).toBe("unrecognised");
    expect(readAnswer({ outcome: "refused", reason: "made_up" }).outcome).toBe("unrecognised");
    expect(readAnswer("landed").outcome).toBe("unrecognised");
  });
});

// the CLI passes the release trust facts it reads with the caller's session.
describe("readLedger with the release trust facts", () => {
  it("folds the fixture release as every folder does; without the bucket it refuses an authority conclusion", async () => {
    const { L, params } = fixtureLedger();
    const { store, running } = fixtureObjects();
    const ctx = { command: parseArgv(["authority", "show"]), config, log, env: {}, stdout: () => undefined };
    const withFacts: AuthorityCliDeps = {
      open: async () => ({ ...access(L), release: running, releaseObjects: () => store }),
      clock: () => new FoldClock({ wall: () => L.t + MIN, mono: () => 0 }),
    };
    const f = await readLedger(ctx, withFacts);
    expect(trustOutcome(f.state, params)).toEqual(FIXTURE_OUTCOME);
    expect(f.input.trust.release?.params_sha256).toBe(FIXTURE_PARAMS_SHA);
    const blind = await readLedger(ctx, {
      ...withFacts,
      open: async () => ({ ...access(L), release: running }),
    });
    expect(blind.state.degraded).toBe("unread");
    expect(evidenceOf(blind.state)).toEqual([{ kind: "parameters", key: running.release_sha256 }]);
    const offline = await run(["authority", "sign-offline", put("blind.json", "{}")], {
      ...withFacts,
      open: async () => ({ ...access(L), release: running }),
    });
    expect([offline.code, offline.text]).toEqual([1, ""]);
    expect(offline.err).toContain(running.release_sha256);
  });

  it("takes the running release and the release bucket from the environment, and nothing malformed", () => {
    const r = "1".repeat(64);
    const k = "2".repeat(64);
    expect(
      releaseFromEnv({
        WARDEN_RELEASE_SHA256: r,
        WARDEN_KERNEL_SHA256: k,
        WARDEN_RELEASE_BUCKET: "wardensec-releases-111122223333",
      }),
    ).toEqual({ release: { release_sha256: r, kernel_sha256: k }, bucket: "wardensec-releases-111122223333" });
    expect(releaseFromEnv({ WARDEN_RELEASE_SHA256: r, WARDEN_RELEASE_BUCKET: "b-b-b" })).toEqual({
      bucket: null,
    });
    expect(
      releaseFromEnv({
        WARDEN_RELEASE_SHA256: r,
        WARDEN_KERNEL_SHA256: k,
        WARDEN_RELEASE_BUCKET: "Bad_Name",
      }),
    ).toEqual({ release: { release_sha256: r, kernel_sha256: k }, bucket: null });
  });

  it("keeps the STS refusal cause on AUTHORITY_UNREAD so readRefusalOf classifies expired sessions", async () => {
    const sts = mockClient(STSClient);
    const expired = Object.assign(new Error("ExpiredToken"), {
      name: "ExpiredToken",
      $metadata: { httpStatusCode: 400 },
    });
    sts.on(GetCallerIdentityCommand).rejects(expired);
    try {
      let caught: unknown;
      try {
        await openLedger(
          {
            config: {
              instance_id: INSTANCE,
              state: { bucket: "wd-state" },
              ledger: { log_group: "/wardensec/ledger" },
            },
          } as LoadedConfig,
          { AWS_REGION: "us-east-1" },
          createObsLogger({ level: "silent" }),
        );
      } catch (e) {
        caught = e;
      }
      expect(caught).toBeInstanceOf(WardenError);
      expect((caught as WardenError).code).toBe("AUTHORITY_UNREAD");
      expect((caught as WardenError).cause).toBe(expired);
      expect(readRefusalOf(caught)).toBe("session");
    } finally {
      sts.restore();
    }
  });
});

// An install that signed a setting: its record is judged by the release's own files, so the export carries them.
describe("exports of an install with signed settings", () => {
  // FIXTURE_KERNEL is not the hash release.txt names, and a reader of the file checks that.
  const objects = fixtureObjects();
  const kernel = objects.release.manifest.files["authority-kernel.js"]?.sha256 as string;
  const running = { ...objects.running, kernel_sha256: kernel };
  const depsOf = (L: Ledger, store: ReleaseObjects = objects.store): AuthorityCliDeps => ({
    open: async () => ({
      ...access(L),
      release: running,
      releaseBucket: `wardensec-release-${ACCOUNT}-${INSTANCE}`,
      releaseObjects: () => store,
    }),
    clock: () => new FoldClock({ wall: () => L.t + MIN, mono: () => 0 }),
  });
  const offline: AuthorityCliDeps = { open: () => Promise.reject(new Error("no AWS here")) };
  const stateOf = (t: string) => /state ([0-9a-f]{64})/.exec(t)?.[1];
  const isoZ = (ms: number): string => `${new Date(ms).toISOString().slice(0, 19)}Z`;
  type Block = { release: Record<string, string>; objects: Record<string, string> };
  const rewrite = (text: string, edit: (trust: Block) => Json): string => {
    const { sha256: _, ...body } = JSON.parse(text) as Record<string, Json>;
    const rest = { ...body, trust: edit(structuredClone(body.trust) as unknown as Block) };
    return `${canon({ ...rest, sha256: sha256Hex(canon(rest)) })}\n`;
  };
  async function exported(L: Ledger = fixtureLedger().L) {
    const out = path("params.json");
    const done = await run(["authority", "export", "--out", out], depsOf(L));
    return { L, out, done, text: readFileSync(out, "utf8") };
  }

  it("verifies offline from the exported file alone, with the state the live read had", async () => {
    const { L, out, done } = await exported();
    expect([done.code, done.err]).toEqual([0, ""]);
    const back = await run(["authority", "verify", "--from", out], offline);
    expect(back.text).toContain("verdict: clean");
    expect(back.code).toBe(0);
    const live = await run(["authority", "verify"], depsOf(L));
    expect(live.text).toContain("verdict: clean");
    expect(stateOf(back.text)).toBe(stateOf(live.text));
  });

  it("shows, rewinds, shares and signs from the same file", async () => {
    const { L, out } = await exported();
    const show = await run(["authority", "show", "--from", out], offline);
    expect([show.code, /^decision: \d+ install\.params · root/m.test(show.text)]).toEqual([0, true]);
    const at = isoZ(L.t + MIN / 2);
    const rewound = await run(["authority", "show", "--from", out, "--at", at], offline);
    expect([rewound.code, rewound.text.includes("verdict: clean")]).toEqual([0, true]);
    const share = await run(["authority", "export", "--from", out, "--share", path("receipt")], offline);
    expect(share.code).toBe(0);
    const body = put("body.json", draft(L, "credential.freeze", { credential_id: "x", reason: "lost" }));
    const sign = await run(["authority", "sign-offline", body, "--from", out], offline);
    expect([sign.code, sign.text.includes("client data hash: ")]).toEqual([0, true]);
  });

  it("keeps the original exact keys for ordinary exports and versions the signed settings evidence separately", async () => {
    const { done, text } = await exported();
    const { sha256: _, ...release } = JSON.parse(text);
    expect(done.text).toContain("Verify it with Warden v0.1.1 or later");
    expect(release.kind).toBe("wardensec.authority.export.v2");
    expect(release.trust).toBeDefined();
    const { L } = founded();
    const plain = (await run(["authority", "export"], depsOf(L))).text;
    const v1 = JSON.parse(plain);
    expect(v1.kind).toBe("wardensec.authority.export.v1");
    expect(Object.keys(v1).sort()).toEqual(
      [
        "aws_answers",
        "bucket",
        "capped",
        "commitments",
        "hub",
        "kind",
        "mailbox",
        "read_at",
        "sha256",
        "sts_account_id",
        ...(v1.run_facts === undefined ? [] : ["run_facts"]),
      ].sort(),
    );
    expect(decodeExport(Buffer.from(plain))).not.toBeNull();
    const { trust: _trust, ...without } = release;
    for (const body of [{ ...release, kind: v1.kind }, without]) {
      expect(decodeExport(Buffer.from(canon({ ...body, sha256: sha256Hex(canon(body)) })))).toBeNull();
    }
  });

  it("carries only checked release files, and nothing for a ledger that does not need them", async () => {
    const { text } = await exported();
    const trust = JSON.parse(text).trust as Block;
    expect(trust.release).toEqual(running);
    expect(Object.keys(trust.objects).sort()).toEqual([...objects.store.objects.keys()].sort());

    const { L } = founded();
    const known = await run(["authority", "export"], depsOf(L));
    const unknown = await run(["authority", "export"], depsFor(L));
    expect(known.code).toBe(0);
    expect(known.text).not.toContain('"trust"');
    expect(known.text).toBe(unknown.text);
  });

  it("is never clean once a carried file is changed or taken out, whatever the outer hash says", async () => {
    const { text } = await exported();
    const names = Object.keys((JSON.parse(text).trust as Block).objects);
    expect(names.length).toBeGreaterThan(3);
    for (const name of names) {
      const changed = rewrite(text, (t) => {
        const bytes = Buffer.from(t.objects[name] as string, "base64");
        bytes[0] = (bytes[0] as number) ^ 1;
        return { ...t, objects: { ...t.objects, [name]: bytes.toString("base64") } };
      });
      const file = put("changed.json", changed);
      const back = await run(["authority", "verify", "--from", file], offline);
      expect([name, back.code, back.text.includes("verdict: clean")]).toEqual([name, 1, false]);
      expect(back.text, name).toContain("Could not read ");
      const rewound = await run(["authority", "show", "--from", file, "--at", isoZ(9e12)], offline);
      expect([name, rewound.code, rewound.text.includes("verdict: clean")]).toEqual([name, 1, false]);
      // The running release's own derivation is judged only through an adoption that signed its hash.
      if (name.startsWith("gate/derived/")) continue;
      const dropped = rewrite(text, (t) => {
        const { [name]: _, ...rest } = t.objects;
        return { ...t, objects: rest };
      });
      const short = await run(["authority", "verify", "--from", put("dropped.json", dropped)], offline);
      expect([name, short.code, short.text.includes("verdict: clean")]).toEqual([name, 1, false]);
    }
  });

  it("refuses a kernel release.txt does not name, and a release block outside its shape", async () => {
    const { text } = await exported();
    const other = "c".repeat(64);
    const edits: [string, (t: Block) => Json][] = [
      ["another kernel", (t) => ({ ...t, release: { ...t.release, kernel_sha256: other } })],
      ["an extra field", (t) => ({ ...t, note: "x" })],
      ["an extra release field", (t) => ({ ...t, release: { ...t.release, bucket: "x" } })],
      ["a short hash", (t) => ({ ...t, release: { ...t.release, release_sha256: "ab" } })],
      ["another key", (t) => ({ ...t, objects: { ...t.objects, "releases/v1/release.txt": "AAAA" } })],
      ["bytes that are not base64", (t) => ({ ...t, objects: { ...t.objects, [`sha256/${other}`]: "a b" } })],
      [
        "a file over the size cap",
        (t) => ({ ...t, objects: { ...t.objects, [`sha256/${other}`]: "AAAA".repeat(349_526) } }),
      ],
      [
        "more files than a read keeps",
        (t) => ({
          ...t,
          objects: Object.fromEntries(
            Array.from({ length: 129 }, (_, i) => [`sha256/${i.toString(16).padStart(64, "0")}`, "AAAA"]),
          ),
        }),
      ],
      ["no objects", (t) => ({ release: t.release })],
      ["a list", () => []],
    ];
    for (const [name, edit] of edits) {
      const file = put("forged.json", rewrite(text, edit));
      await expect(run(["authority", "verify", "--from", file], offline), name).rejects.toMatchObject({
        code: "EXPORT_INVALID",
      });
    }
  });

  // The export is untrusted: whoever edits it also recomputes its outer hash, and every carried file under a hash of its
  // bytes. Only what a passkey signed, and what hashes to that, may decide anything.
  const b64 = (bytes: Uint8Array | string) => Buffer.from(bytes).toString("base64");
  const shaKey = (bytes: Uint8Array | string) => `sha256/${sha256Hex(bytes)}`;
  const verifyText = async (text: string) => {
    const r = await run(["authority", "verify", "--from", put("edited.json", text)], offline);
    return { code: r.code, clean: r.text.includes("verdict: clean"), text: r.text };
  };
  /** A whole release of the forger's own: `release.txt` names the forger's kernel, and everything agrees. */
  function forgedRelease() {
    const kernel_sha256 = "f".repeat(64);
    const swap = (raw: string) => raw.replaceAll(kernel, kernel_sha256);
    const text = swap(Buffer.from(objects.release.text).toString("latin1"));
    const json = swap(Buffer.from(objects.release.json).toString("utf8"));
    const release_sha256 = sha256Hex(text);
    const files: Record<string, Uint8Array> = {
      [shaKey(text)]: Buffer.from(text),
      [shaKey(json)]: Buffer.from(json),
      [`stock/${release_sha256}.txt`]: Buffer.from(`json sha256:${sha256Hex(json)}\n`),
      [`gate/derived/${release_sha256}.json`]: derivedBytes(release_sha256),
    };
    return { release: { release_sha256, kernel_sha256 }, files };
  }
  const carried = (files: Record<string, Uint8Array>) =>
    Object.fromEntries(Object.entries(files).map(([key, bytes]) => [key, b64(bytes)]));
  /** The settings ledger, then a distribution adoption of a later release whose signed body names its derivation. */
  function upgraded() {
    const { L, key } = fixtureLedger();
    L.wait(3 * DAY + 10 * MIN);
    const text = Buffer.from(
      Buffer.from(objects.release.text)
        .toString("latin1")
        .replace(/(\nfile [^\n]*)(\ncanon )/, `$1\nfile zz-later.json sha256:${"1".repeat(64)} 10$2`),
    );
    const next = sha256Hex(text);
    const derived = derivedBytes(next, ["write s3:PutObject"]);
    const { store } = fixtureObjects();
    store.put(`sha256/${next}`, text).put(`gate/derived/${next}.json`, derived, 5);
    const h = (c: string) => c.repeat(64);
    L.put(
      "release.adopt",
      K1,
      {
        version: "1.4.3",
        release_sha256: next,
        kernel_sha256: kernel,
        guards: FIXTURE_GUARDS as unknown as Json,
        trust: trustHashes(ownTrust([])) as unknown as Json,
        seq: 16,
        root_serial: 1,
        counted_kids: ["wdr-0123456789abcdef"],
        capabilities_sha256: h("c"),
        capabilities_defend_sha256: h("d"),
        detection_sha256: h("e"),
        params_sha256: FIXTURE_PARAMS_SHA,
        derived_sha256: sha256Hex(derived),
        trust_paths: Object.fromEntries(TRUST_PATH_FILES.map((f) => [f, h("1")])),
        capability_delta: [],
        detection_delta: [],
        source_delta_sha256: h("9"),
        from: { version: "1.4.2", seq: 15, release_sha256: objects.running.release_sha256 },
        rollback: false,
        below_floor: false,
      },
      { key },
    );
    return { L, next, derived, store };
  }

  it("refuses a running release no verified record adopted, even one an unsigned record names", async () => {
    const { text } = await exported();
    const forged = forgedRelease();
    const swapped = rewrite(text, (t) => ({
      release: forged.release,
      objects: { ...t.objects, ...carried(forged.files) },
    }));
    const file = put("swapped.json", swapped);
    const refused = { code: "EXPORT_INVALID", message: expect.stringContaining("signed records") };
    for (const verb of ["verify", "show"])
      await expect(run(["authority", verb, "--from", file], offline)).rejects.toMatchObject(refused);

    // A record needs no signature to be in the file, only to count: this one is listed, named, and refused.
    const { L } = fixtureLedger();
    L.put(
      "release.adopt",
      K1,
      {
        version: "1.4.9",
        ...forged.release,
        trust: trustHashes(ownTrust([])) as unknown as Json,
      },
      { key: newKey(K1) },
    );
    const planted = rewrite((await exported(L)).text, (t) => ({
      release: forged.release,
      objects: { ...t.objects, ...carried(forged.files) },
    }));
    const snap = decodeExport(Buffer.from(planted));
    expect(snap && releasesNamed(snap.input)).toContain(forged.release.release_sha256);
    await expect(run(["authority", "verify", "--from", put("planted.json", planted)], offline)).rejects.toMatchObject(
      refused,
    );
  });

  it("judges an adoption only by the derivation its signed body names", async () => {
    const { L, next, derived, store } = upgraded();
    const out = path("upgraded.json");
    expect((await run(["authority", "export", "--out", out], depsOf(L, store))).code).toBe(0);
    const text = readFileSync(out, "utf8");
    const honest = await verifyText(text);
    expect([honest.code, honest.clean]).toEqual([0, true]);
    const shown = await run(["authority", "show", "--from", out], offline);
    expect(shown.text).toMatch(/^decision: \d+ release\.adopt · root/m);
    const name = `gate/derived/${next}.json`;
    const milder = derivedBytes(next);
    const wrong = derivedBytes("7".repeat(64));
    for (const [what, forged] of [
      ["fewer powers", milder],
      ["another release's", wrong],
    ] as const) {
      const r = await verifyText(
        rewrite(text, (t) => ({ ...t, objects: { ...t.objects, [name]: b64(forged), [shaKey(forged)]: b64(forged) } })),
      );
      expect([what, r.code, r.clean]).toEqual([what, 1, false]);
      expect(r.text, what).toContain("Could not read derived release at ");
    }
    const gone = await verifyText(
      rewrite(text, (t) => {
        const { [name]: _, ...rest } = t.objects;
        return { ...t, objects: rest };
      }),
    );
    expect([gone.code, gone.clean]).toEqual([1, false]);
    expect(gone.text).toContain(`Could not read derived release at sha256/${sha256Hex(derived)}`);
  });

  it("takes guards only from the release.json that release.txt states", async () => {
    const { text } = await exported();
    const stock = `stock/${objects.running.release_sha256}.txt`;
    const { manifest } = objects.release;
    const zip = "wardensec-verifier.zip";
    const other = "7".repeat(64);
    const edits: [string, object][] = [
      ["another verifier", { ...manifest, guards: { ...FIXTURE_GUARDS, verifier: other } }],
      [
        "another verifier, and a file line to match",
        {
          ...manifest,
          guards: { ...FIXTURE_GUARDS, verifier: other },
          files: { ...manifest.files, [zip]: { ...manifest.files[zip], sha256: other } },
        },
      ],
      ["no guards", { ...manifest, guards: undefined }],
    ];
    for (const [what, edit] of edits) {
      const json = JSON.stringify(edit);
      const r = await verifyText(
        rewrite(text, (t) => ({
          ...t,
          objects: { ...t.objects, [shaKey(json)]: b64(json), [stock]: b64(`json sha256:${sha256Hex(json)}\n`) },
        })),
      );
      expect([what, r.code, r.clean]).toEqual([what, 1, false]);
      expect(r.text, what).toContain("Could not read guard manifest at ");
    }
  });

  it("takes an archived release's facts from this build, not from the claim to run it", () => {
    const archived = Object.keys(HISTORY_RELEASES)[0] as string;
    const known = archivedRelease(archived);
    const release = { release_sha256: archived, kernel_sha256: known?.kernel_sha256 as string };
    const release_params = new Map([[archived, FIXTURE_PARAMS_SHA]]);
    expect(readerTrust({ models: [], release, release_params })).toEqual({ models: [], release_params });
    const current = { models: [], release: running };
    expect(readerTrust(current)).toBe(current);
    expect(readerTrust({ models: [] })).toEqual({ models: [] });
  });

  it("says so when the ledger does not adopt the release the install runs", async () => {
    const { L } = fixtureLedger();
    const forged = forgedRelease();
    const { store } = fixtureObjects();
    for (const [key, bytes] of Object.entries(forged.files)) store.put(key, bytes);
    const done = await run(["authority", "export", "--out", path("ahead.json")], {
      ...depsOf(L),
      open: async () => ({ ...access(L), release: forged.release, releaseObjects: () => store }),
    });
    expect(done.code).toBe(1);
    expect(done.err).toContain("The signed records do not adopt the release this install runs");
  });

  it("says so when the file it wrote could not be checked offline", async () => {
    const { L } = fixtureLedger();
    const out = path("unchecked.json");
    const wrong = { ...objects.running, kernel_sha256: "c".repeat(64) };
    const done = await run(["authority", "export", "--out", out], {
      ...depsOf(L),
      open: async () => ({ ...access(L), release: wrong, releaseObjects: () => objects.store }),
    });
    expect(done.code).toBe(1);
    expect(done.err).toContain("cannot be checked offline");
  });

  it("stays clean without the release bucket when no record depends on it", async () => {
    const { L } = founded();
    const denied: ReleaseObjects = {
      get: () => Promise.reject(new Error("AccessDenied")),
      list: () => Promise.reject(new Error("AccessDenied")),
    };
    const live = await run(["authority", "verify"], depsOf(L, denied));
    expect([live.code, live.text.includes("verdict: clean")]).toEqual([0, true]);
    expect((await run(["authority", "export"], depsOf(L, denied))).code).toBe(0);
    await expect(readLedger({ config, env: {}, log }, depsOf(L, denied), true)).resolves.toMatchObject({
      state: { degraded: null },
    });
  });

  it("is not clean without the release bucket when a setting depends on it, and names the file", async () => {
    const { L } = fixtureLedger();
    const denied: ReleaseObjects = { get: () => Promise.reject(new Error("AccessDenied")) };
    const live = await run(["authority", "verify"], depsOf(L, denied));
    expect([live.code, live.text.includes("verdict: clean")]).toEqual([1, false]);
    expect(live.text).toContain(`Could not read release text at sha256/${running.release_sha256}`);
    const out = path("denied.json");
    const done = await run(["authority", "export", "--out", out], depsOf(L, denied));
    expect(done.code).toBe(1);
    expect(done.err).toMatch(/^The file was written but is incomplete:$/m);
    expect(done.err).toContain(`Could not read release text at sha256/${running.release_sha256}`);
    await expect(readLedger({ config, env: {}, log }, depsOf(L, denied), true)).rejects.toThrow();
    const back = await run(["authority", "verify", "--from", out], offline);
    expect(back.code).toBe(1);
    expect(back.text).toContain("This file holds no signed records. Export again with this release.");
  });

  it("names the release bucket when AWS denies it to a reader whose ledger needs it", async () => {
    const denial = () => Promise.reject(Object.assign(new Error("x"), { name: "AccessDenied" }));
    const { L } = fixtureLedger();
    const bucket = `wardensec-release-${ACCOUNT}-${INSTANCE}`;
    const cases: [string, ReleaseObjects, string][] = [
      [
        "both calls",
        { get: denial, list: denial },
        `AWS denied s3:GetObject and s3:ListBucket on release bucket ${bucket}`,
      ],
      [
        "the listing alone",
        { get: (key) => objects.store.get(key), list: denial },
        `AWS denied s3:ListBucket on release bucket ${bucket}`,
      ],
    ];
    for (const [what, store, sentence] of cases) {
      const done = await run(["authority", "export", "--out", path("role.json")], depsOf(L, store));
      expect(done.code, what).toBe(1);
      expect(done.err, what).toContain(sentence);
      expect(done.err, what).toContain(`grant this role s3:GetObject and s3:ListBucket on release bucket ${bucket}`);
      const live = await run(["authority", "verify"], depsOf(L, store));
      expect(live.text, what).toContain(`note: ${sentence}`);
    }
    // A ledger with no such record reads whole under the same role, and says nothing of it.
    const plain = await run(["authority", "export"], depsOf(founded().L, { get: denial, list: denial }));
    expect([plain.code, plain.err.includes("release bucket")]).toEqual([0, false]);
  });

  it("takes the release from the reader config when the environment names none", async () => {
    const sts = mockClient(STSClient);
    sts.on(GetCallerIdentityCommand).resolves({ Account: ACCOUNT, Arn: `arn:aws:iam::${ACCOUNT}:user/x` });
    const release = { release_sha256: running.release_sha256, kernel_sha256: kernel };
    const bucket = `wardensec-release-${ACCOUNT}-${INSTANCE}`;
    const loaded = {
      config: { instance_id: INSTANCE, state: { bucket: "wd-state" }, ledger: { log_group: "/wardensec/ledger" } },
      readerRelease: { release, bucket },
    } as unknown as LoadedConfig;
    try {
      const fromConfig = await openLedger(loaded, { AWS_REGION: "us-east-1" }, log);
      expect([fromConfig.release, fromConfig.releaseBucket, typeof fromConfig.releaseObjects]).toEqual([
        release,
        bucket,
        "function",
      ]);
      fromConfig.close();
      const own = { release_sha256: "1".repeat(64), kernel_sha256: "2".repeat(64) };
      const env = { WARDEN_RELEASE_SHA256: own.release_sha256, WARDEN_KERNEL_SHA256: own.kernel_sha256 };
      const fromEnv = await openLedger(loaded, { AWS_REGION: "us-east-1", ...env }, log);
      expect([fromEnv.release, fromEnv.releaseObjects]).toEqual([own, undefined]);
      fromEnv.close();
    } finally {
      sts.restore();
    }
  });
});

describe("what an export file proves", () => {
  async function file() {
    const { L } = founded();
    const older = path("older.json");
    await run(["authority", "export", "--out", older], depsFor(L));
    const state = fold(L.input(), L.now());
    const head = state.head as { seq: number; hash: string };
    const genesis = state.install?.genesis_hash as string;
    return { L, older, head, genesis, words: seal(genesis)?.words ?? [] };
  }

  it("prints the full fingerprint and head for a file, and leaves the live report alone", async () => {
    const { L, older, head, genesis, words } = await file();
    const back = await run(["authority", "verify", "--from", older], {});
    expect(back.code).toBe(0);
    expect(back.text).toContain(
      `\nfingerprint: ${words.join(" ")} · ${genesis}\nhead: ${head.seq}:${head.hash}\nThese values come from the file. Compare them with values you received separately. Records signed after this head are not in the file.\n`,
    );
    const live = await run(["authority", "verify"], depsFor(L));
    expect(live.text).not.toMatch(/^fingerprint: /m);
    expect(live.text).not.toContain("These values come from");
  });

  it("compares a fingerprint received separately, as words or as the full hash", async () => {
    const { L, older, genesis, words } = await file();
    const verify = (value: string, from = true) =>
      run(
        ["authority", "verify", ...(from ? ["--from", older] : []), "--expect-fingerprint", value],
        from ? {} : depsFor(L),
      );
    for (const value of [words.join("-"), genesis]) {
      for (const from of [true, false]) {
        const r = await verify(value, from);
        expect([r.code, r.text.includes("fingerprint matches\n")]).toEqual([0, true]);
      }
    }
    for (const value of ["0".repeat(64), "amber-amber-amber-amber-amber-amber"]) {
      const r = await verify(value);
      expect(r.code).toBe(1);
      expect(r.text).toContain("verdict: clean");
      expect(r.text).toContain(`expected ${value}`);
      expect(r.text).toContain(`found ${words.join("-")} (${genesis})`);
    }
  });

  it("compares a head received separately: the same, extended, short, or another history", async () => {
    const L = new Ledger();
    const [a, b, c] = [newKey(K1), newKey(K1), newKey(K1)];
    L.genesis([a, b, c]);
    const freeze = (k: Key) =>
      L.put("credential.freeze", K1, { credential_id: k.credential_id, reason: "suspect" }, { key: a, link: "anchor" });
    freeze(b);
    const at = () => fold(L.input(), L.now()).head as { seq: number; hash: string };
    const first = at();
    const older = path("older.json");
    await run(["authority", "export", "--out", older], depsFor(L));
    freeze(c);
    const last = at();
    expect(last.seq).toBe(first.seq + 1);
    const newer = path("newer.json");
    await run(["authority", "export", "--out", newer], depsFor(L));
    const expectHead = async (from: string, value: string) => {
      const r = await run(["authority", "verify", "--from", from, "--expect-head", value], {});
      expect(r.text).toContain("verdict: clean");
      return [r.code, r.text.trimEnd().split("\n").at(-1)];
    };
    expect(await expectHead(older, `${first.seq}:${first.hash}`)).toEqual([0, "head matches"]);
    expect(await expectHead(newer, `${first.seq}:${first.hash}`)).toEqual([0, "head extends the expected one"]);
    expect(await expectHead(older, `${last.seq}:${last.hash}`)).toEqual([
      1,
      `the file ends at ${first.seq}; records up to ${last.seq} are missing`,
    ]);
    for (const value of [`${first.seq}:${"0".repeat(64)}`, `${last.seq}:${"0".repeat(64)}`]) {
      expect(await expectHead(newer, value)).toEqual([1, "the file holds a different history"]);
    }
    const live = await run(["authority", "verify", "--expect-head", `${last.seq + 1}:${last.hash}`], depsFor(L));
    expect([live.code, live.text.includes(`the ledger ends at ${last.seq};`)]).toEqual([1, true]);
  });

  it("confirms nothing about a file whose records it could not read", async () => {
    const { older, head, genesis } = await file();
    const snap = decodeExport(readFileSync(older));
    if (snap === null) throw new Error("missing snapshot");
    const empty = put("empty.json", encodeExport({ ...snap, input: { ...snap.input, hub: null } }));
    const r = await run(
      [
        "authority",
        "verify",
        "--from",
        empty,
        "--expect-fingerprint",
        genesis,
        "--expect-head",
        `${head.seq}:${head.hash}`,
      ],
      {},
    );
    expect(r.code).toBe(1);
    expect(r.text).not.toMatch(/matches|extends|These values come from/);
    expect(r.text).toContain("no verified head to compare");
  });
});

describe("what an export says about itself", () => {
  const PRIVATE =
    "This file is private. It holds account IDs, approver details and the license text. To share proof without them, use --share.";

  it("gives a reason whenever it exits non-zero, and none when it does not", async () => {
    const { L } = founded();
    const silent: AuthorityCliDeps = {
      ...depsFor(L),
      deadlineMs: 5,
      open: () => {
        const answering = access(L);
        return Promise.resolve({
          ...answering,
          sources: (bucket, signal) => {
            const sources = answering.sources(bucket, signal);
            return { ...sources, hub: { ...sources.hub, listVersions: () => new Promise<never>(() => undefined) } };
          },
        });
      },
    };
    const cases: [string, AuthorityCliDeps, RegExp][] = [
      ["no answer", silent, /^ {2}No answer came before the time limit/m],
      [
        "the listing refused",
        depsFor(L, { hub: "fail" }),
        /signed records.*AccessDenied[\s\S]*AWS denied s3:ListBucketVersions/,
      ],
      ["the listing failed", depsFor(L, { hub: "500" }), /signed records.*InternalError/],
      ["the role tags refused", depsFor(L, { tags: "fail" }), /AWS denied iam:ListRoleTags/],
      ["the run log refused", depsFor(L, { runs: "fail" }), /run history[\s\S]*AWS denied logs:DescribeLogStreams/],
      ["the run log key refused", depsFor(L, { runs: "kms" }), /run history[\s\S]*AWS denied kms:Decrypt/],
    ];
    for (const [name, deps, why] of cases) {
      const out = path("incomplete.json");
      const r = await run(["authority", "export", "--out", out], deps);
      expect(r.code, name).toBe(1);
      expect(r.err, name).toMatch(/^The file was written but is incomplete:$/m);
      expect(r.err, name).toMatch(why);
      expect(existsSync(out), name).toBe(true);
    }
    const read = reader.readAuthority;
    const spy = vi.spyOn(reader, "readAuthority").mockImplementationOnce(async (input) => {
      const r = await read(input);
      return { ...r, report: { ...r.report, capped: "bytes" } };
    });
    try {
      const capped = await run(["authority", "export", "--out", path("capped.json")], depsFor(L));
      expect(capped.code).toBe(1);
      expect(capped.err).toMatch(/size limit/);
    } finally {
      spy.mockRestore();
    }
    const whole = await run(["authority", "export", "--out", path("whole.json")], depsFor(L));
    expect([whole.code, whole.err]).toEqual([0, ""]);
  });

  it("refuses to print a private file to a terminal before it reads anything", async () => {
    const open = vi.fn(() => Promise.reject(new Error("must not open")));
    const r = await run(["authority", "export"], { open, stdoutIsTerminal: () => true });
    expect([r.code, r.text]).toEqual([64, ""]);
    expect(r.err).toContain("warden authority export --out <file>");
    expect(open).not.toHaveBeenCalled();
  });

  it("says the file is private beside it, never inside it", async () => {
    const { L } = founded();
    const piped = await run(["authority", "export"], { ...depsFor(L), stdoutIsTerminal: () => false });
    expect(decodeExport(Buffer.from(piped.text))).not.toBeNull();
    expect([piped.code, piped.err]).toEqual([0, `${PRIVATE}\n`]);
    const saved = await run(["authority", "export", "--out", path("saved.json")], {
      ...depsFor(L),
      stdoutIsTerminal: () => true,
    });
    expect(saved.code).toBe(0);
    expect(saved.text).toMatch(/^exported: /);
    expect(saved.text.endsWith(`\n${PRIVATE}\n`)).toBe(true);
  });
});

describe("the size of an export", () => {
  it("writes only what the same release reads back, to the byte", async () => {
    const { L } = founded();
    const size = Buffer.byteLength((await run(["authority", "export"], depsFor(L))).text, "utf8");
    const out = path("fits.json");
    const fits = await run(["authority", "export", "--out", out], { ...depsFor(L), maxExportBytes: size });
    expect([fits.code, readFileSync(out).length]).toEqual([0, size]);
    expect((await run(["authority", "verify", "--from", out], { maxExportBytes: size })).code).toBe(0);
    await expect(run(["authority", "verify", "--from", out], { maxExportBytes: size - 1 })).rejects.toMatchObject({
      code: "FILE_UNREADABLE",
    });
    const over = path("over.json");
    for (const to of [["--out", over], []]) {
      const r = await run(["authority", "export", ...to], { ...depsFor(L), maxExportBytes: size - 1 });
      expect([r.code, r.text]).toEqual([1, ""]);
      expect(r.err).toBe("This export is larger than the 192 MiB Warden reads back, so it was not written.\n");
    }
    expect(existsSync(over)).toBe(false);
  });
});

describe("why a file is refused", () => {
  const sealed = (body: Record<string, Json>) => `${canon({ ...body, sha256: sha256Hex(canon(body)) })}\n`;
  async function files() {
    const { L } = founded();
    const source = path("private.json");
    await run(["authority", "export", "--out", source], depsFor(L));
    const receipt = path("receipt");
    await run(["authority", "export", "--from", source, "--share", receipt], {});
    const { sha256: _, ...body } = JSON.parse(readFileSync(source, "utf8")) as Record<string, Json>;
    return { source, receipt, body };
  }
  const why = async (args: string[]) => {
    const e = await run(["authority", ...args], {}).catch((x: unknown) => x);
    if (!(e instanceof WardenError)) throw new Error("expected a refusal");
    return [e.code, e.message];
  };

  it("names what a file given to --from is", async () => {
    const { source, receipt, body } = await files();
    const text = readFileSync(source, "utf8");
    const cases: [string, string][] = [
      ["not json", "This is not an authority export."],
      ["{}", "This is not an authority export."],
      ['{"kind":"something.else"}', "This is not an authority export."],
      [readFileSync(receipt, "utf8"), "This is a share receipt. Check it with --share <sha256>."],
      [
        text.replace('"capped":false', '"capped":true'),
        "The export was changed after it was written, or it is damaged.",
      ],
      [sealed({ ...body, later_field: 1 }), "A newer Warden release wrote this export. Read it with that release."],
      [
        sealed({ ...body, later_field: 1 }).replace('"later_field":1', '"later_field":2'),
        "The export was changed after it was written, or it is damaged.",
      ],
      [sealed({ ...body, aws_answers: "1" }), "The export was changed after it was written, or it is damaged."],
    ];
    for (const [content, sentence] of cases) {
      const file = put("refused.json", content);
      for (const verb of ["verify", "show"])
        expect(await why([verb, "--from", file])).toEqual(["EXPORT_INVALID", sentence]);
    }
  });

  it("prints the sentence once, on stderr alone, for every verb that takes a file", async () => {
    const { source, receipt } = await files();
    const file = put("junk.json", "not json");
    const cases: [string[], string][] = [
      [["verify", "--from", file], "This is not an authority export."],
      [["show", "--from", file], "This is not an authority export."],
      [["sign-offline", file, "--from", receipt], "This is a share receipt. Check it with --share <sha256>."],
      [["export", "--from", file, "--share", path("none")], "This is not an authority export."],
      [["verify", "--from", source, "--share", "0".repeat(64)], "This is a private export, not a share receipt."],
    ];
    for (const [args, sentence] of cases) {
      const said: string[] = [];
      const out: string[] = [];
      const code = await dispatch(["authority", ...args], {
        env: {},
        log,
        stdout: (t) => void out.push(t),
        stderr: (t) => void said.push(t),
        license: { fromLedger: () => Promise.reject(new Error("no ledger is read for a file")) },
      });
      expect([code, out], args[0]).toEqual([1, []]);
      expect(said.join("").replace(/\s+/g, " "), args[0]).toBe(
        `EXPORT_INVALID: ${sentence} Next: warden help authority `,
      );
    }
  });

  it("says to export again when the file holds no signed records", async () => {
    const { body } = await files();
    const r = await run(["authority", "verify", "--from", put("none.json", sealed({ ...body, hub: null }))], {});
    expect(r.code).toBe(1);
    expect(r.text).toContain("This file holds no signed records. Export again with this release.");
  });

  it("names what a file given to a receipt check is", async () => {
    const { source, receipt } = await files();
    const check = (file: string, digest: string) => why(["verify", "--from", file, "--share", digest]);
    const digest = (file: string) => sha256Hex(readFileSync(file));
    for (const given of [digest(source), "0".repeat(64)])
      expect(await check(source, given)).toEqual(["EXPORT_INVALID", "This is a private export, not a share receipt."]);
    expect(await check(receipt, "0".repeat(64))).toEqual([
      "EXPORT_INVALID",
      `The file's SHA-256 is ${digest(receipt)}, not ${"0".repeat(64)}.`,
    ]);
    const foreign = put("root.json", canon({ ...JSON.parse(readFileSync(receipt, "utf8")), root: "0".repeat(64) }));
    expect(await check(foreign, digest(foreign))).toEqual([
      "EXPORT_INVALID",
      "The receipt was made under a different release root.",
    ]);
    // The digest is the reader's own argument, printed with its control characters escaped.
    expect((await check(receipt, "\u001b[2J"))[1]).not.toContain("\u001b");
  });
});

describe("authority publication through authorityCommandWith", () => {
  it("routes sign-offline --publication and submit --publication through readLedger and deps.invoke", async () => {
    const L = new Ledger();
    const k1 = newKey(K1);
    L.genesis([k1], undefined, { license: defendTestLicense(L.account, L.t - DAY) });
    const baseSt = JSON.parse(PROOF_STATEMENT) as Record<string, unknown> & {
      drill: { sha256: string };
      window: Record<string, string>;
      cleanup: Record<string, unknown>;
      validity: Record<string, string>;
    };
    const notBefore = iso(L.t + 25 * HOUR);
    const orderExpires = iso(L.t + 27 * HOUR);
    const order = L.put(
      "proof.order",
      K1,
      {
        run_id: "r7k2m9qa",
        pack_sha256: baseSt.drill.sha256,
        boundary_sha256: "6".repeat(64),
        change_set_sha256: "7".repeat(64),
        scope: { accounts: [L.account], regions: ["eu-west-1"], clusters: [] },
        ...TEST_RUN_ORDER,
        not_before: notBefore,
        expires: orderExpires,
      },
      { key: k1, header: { note: PROOF_RECORD_NOTE } },
    );
    L.wait(DAY + 2 * HOUR);
    const first = Date.parse(notBefore);
    const stObj = {
      ...baseSt,
      id: "r7k2m9qa",
      order: { record_sha256: order.body_sha256, not_before: notBefore, expires: orderExpires },
      window: { first_move: notBefore, last_move: iso(first + MIN), ended: iso(first + 5 * MIN) },
      cleanup: { ...baseSt.cleanup, verified_at: iso(first + 6 * MIN) },
      validity: { issued: iso(first + 7 * MIN), expires: iso(first + 90 * DAY) },
    };
    const stJson = canon(stObj);
    const sealRec = L.put(
      "proof.seal",
      K1,
      { ref: { seq: order.seq ?? 0, body_sha256: order.body_sha256 }, statement_sha256: sha256Hex(stJson) },
      { key: k1, header: { note: PROOF_RECORD_NOTE } },
    );
    L.wait(MIN);
    const publishRec = L.put(
      "proof.publish",
      K1,
      {
        ref: { seq: sealRec.seq ?? 0, body_sha256: sealRec.body_sha256 },
        statement_sha256: sha256Hex(stJson),
        level: "public",
      },
      { key: k1, header: { note: PROOF_RECORD_NOTE } },
    );
    L.wait(DAY + 15 * MIN);

    const install = fold(L.input(), L.now()).install;
    if (!install) throw new Error("no install");
    const envOf = (body: string) => {
      const row = L.hub.find((x) => x.bytes && JSON.parse(Buffer.from(x.bytes).toString("utf8")).body_c14n === body);
      if (!row?.bytes) throw new Error("missing hub record");
      const v = JSON.parse(Buffer.from(row.bytes).toString("utf8")) as { body_c14n: string; sig: Json };
      return { body_c14n: v.body_c14n, sig: v.sig };
    };
    const wdproof = canon({
      format: "WDP2",
      statement: stObj,
      order: envOf(order.body_c14n),
      seal: envOf(sealRec.body_c14n),
      keepers: [{ keeper: K1, credential_id: k1.credential_id, alg: -7, spki: k1.spki, backup_eligible: k1.synced }],
      party: { origin: install.signing_origin, rp_id: install.signing_rp_id },
    });
    const work = makeTempDir("wd-auth-pub-");
    const prevCwd = process.cwd();
    const observed: unknown[] = [];
    const lines: string[] = [];
    const errors: string[] = [];
    const deps: AuthorityCliDeps = {
      open: async () => access(L),
      clock: () => {
        const c = new FoldClock({ wall: () => L.t, mono: () => 0 });
        c.observe("s3", new Date(L.t).toUTCString(), 0);
        return c;
      },
      invoke: () =>
        Promise.resolve((payload) => {
          observed.push(payload);
          return Promise.resolve({ status: 400, outcome: "refused", reason: "bad_request" });
        }),
    };
    try {
      writeFileSync(join(work, "result.wdproof"), wdproof);
      process.chdir(work);
      const run = authorityCommandWith(deps);
      const prepared = await run({
        command: parseArgv(["authority", "sign-offline", "--publication", "result.wdproof"]),
        config,
        log,
        env: {},
        stdout: (s) => lines.push(s),
        stderr: (s) => errors.push(s),
      });
      expect(prepared).toEqual({ kind: "exit", code: 0 });
      expect(lines.join("")).toContain("The signed approval is recorded in the install.");

      expect(errors).toEqual([]);

      lines.length = 0;
      const submitted = await run({
        command: parseArgv(["authority", "submit", "--publication", "result.wdproof"]),
        config,
        log,
        env: {},
        stdout: (s) => lines.push(s),
        stderr: (s) => errors.push(s),
      });
      expect(submitted).toEqual({ kind: "exit", code: 1 });
      expect(observed).toEqual([
        {
          op: "read_publication",
          ref: { seq: publishRec.seq, body_sha256: publishRec.body_sha256 },
        },
      ]);
      expect(lines).toEqual([]);
      expect(errors.join("")).toBe(
        "This install is older than Warden v0.1.0 and cannot complete the record check. Install v0.1.0 before trying again.\n",
      );

      // Only Warden's own sentence is printed for a failure, on stderr; what failed underneath is a log record.
      const records: string[] = [];
      const failed = async (file: string, open: AuthorityCliDeps["open"]) => {
        lines.length = errors.length = records.length = 0;
        const result = await authorityCommandWith({ ...deps, open })({
          command: parseArgv(["authority", "submit", "--publication", file]),
          config,
          log: createObsLogger({ level: "error", destination: { write: (line) => records.push(line) } }),
          env: {},
          stdout: (s) => lines.push(s),
          stderr: (s) => errors.push(s),
        });
        expect(result).toEqual({ kind: "exit", code: 1 });
        expect(lines).toEqual([]);
        expect(records.join("")).not.toMatch(/AKIA|hunter2/);
        return errors.join("");
      };
      const raw = "connect failed for AKIAIOSFODNN7EXAMPLE with hunter2";
      expect(await failed("result.wdproof", () => Promise.reject(new Error(raw)))).toBe(
        `${PUBLICATION_WORDS.requestFailed}\n`,
      );
      expect(JSON.parse(records[0] ?? "{}")).toMatchObject({ level: "fatal", msg: "process.unhandled" });
      const unread = new WardenError("AUTHORITY_UNREAD", 1, raw);
      expect(await failed("result.wdproof", () => Promise.reject(unread))).toBe(
        `${CLI_FAILURE_CAUSES.AUTHORITY_UNREAD}\n`,
      );
      expect(JSON.parse(records[0] ?? "{}")).toMatchObject({ error: { wrapped: "AUTHORITY_UNREAD" } });
      expect(await failed("absent.wdproof", deps.open)).toBe("signed file: the file is unreadable.\n");
      expect(records).toEqual([]);
      writeFileSync(join(work, "broken.wdproof"), Buffer.from([0x7b, 0xff, 0x7d]));
      expect(await failed("broken.wdproof", deps.open)).toBe(`${PUBLICATION_WORDS.originalFileRequired}\n`);
      expect(records).toEqual([]);
    } finally {
      process.chdir(prevCwd);
      rmSync(work, { recursive: true, force: true });
    }
  });
});
