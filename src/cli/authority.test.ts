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
  FIXTURE_OUTCOME,
  FIXTURE_PARAMS_SHA,
  fixtureLedger,
  fixtureObjects,
  trustOutcome,
} from "../authority/__fixtures__/trust-release.js";
import { PROOF_STATEMENT } from "../authority/__fixtures__/warrant.js";
import { evidenceOf } from "../authority/evidence.js";
import { canon } from "../authority/kernel/canon.js";
import { fold } from "../authority/kernel/fold.js";
import { setupCommitment } from "../authority/kernel/genesis.js";
import { seal } from "../authority/kernel/seal.js";
import type { Json } from "../authority/kernel/strictjson.js";
import * as reader from "../authority/read.js";
import { GENESIS_TAG, type ListedObject } from "../authority/read.js";
import { FoldClock } from "../authority/time.js";
import { releaseFromEnv } from "../authority/trust-facts.js";
import { TEST_RUN_ORDER } from "../console/authority/proof-forms.js";
import { NOT_IN_RELEASE_WORDS } from "../console/words/not-in-release.js";
import { PROOF_FORM_WORDS } from "../console/words/proof.js";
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
  readLedger,
  SIGN_OFFLINE_REFUSALS,
  unreadWhy,
} from "./authority.js";
import { readRefusalOf } from "./read-refusal.js";
import { READ_LEDGER_PERMISSIONS } from "./words.js";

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
  const result = await authorityCommandWith(deps)({
    command: parseArgv(argv),
    config,
    log,
    env: {},
    stdout: (t) => void out.push(t),
  });
  return { code: result.kind === "exit" ? result.code : -1, text: out.join("") };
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
    expect(text).toContain(`note: ${HUB_DENIED}`);
    expect(text).not.toContain("awaiting the first signature");
    expect(text).toContain("license: unread");
    const show = await run(["authority", "show"], depsFor(L, { hub: "fail" }));
    expect(show.code).toBe(1);
    expect(show.text).toMatch(/^head: unread$/m);
    expect(show.text).not.toContain("epoch 0");
    expect(show.text).toContain("observed decisions");
    expect(show.text).toContain(`note: ${HUB_DENIED}`);
    // Refused role-tag or run-log reads, --at on a denied read, and non-IAM unread errors also exit 1.
    const showAt = await run(["authority", "show", "--at", iso(L.t)], depsFor(L, { hub: "fail" }));
    expect(showAt.code).toBe(1);
    expect(showAt.text).toContain(`note: ${HUB_DENIED}`);
    expect(showAt.text).toContain("s3:ListBucketVersions");
    const show500 = await run(["authority", "show"], depsFor(L, { hub: "500" }));
    expect(show500.code).toBe(1);
    expect(show500.text).toMatch(/^records: hub unread \(InternalError\)/m);
    expect(show500.text).not.toContain(`note: ${HUB_DENIED}`);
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
    expect(verified.text).toContain(`note: ${HUB_DENIED}`);
    expect(verified.text).toContain("s3:GetObjectVersion");
  });

  it("attributes iam:ListRoleTags AccessDenied to Wardensec-Hub-ReadOnly instead of HUB_DENIED", async () => {
    const { L } = founded();
    const showTags = await run(["authority", "show"], depsFor(L, { tags: "fail" }));
    expect(showTags.code).toBe(1);
    expect(showTags.text).toMatch(/^records: hub 2 /m);
    expect(showTags.text).toContain(
      `note: AWS denied iam:ListRoleTags on ${READ_LEDGER_PERMISSIONS.hubRole.resource}. Use the auditor role of the hub account (wardensec-auditor by default). This read needs iam:ListRoleTags on ${READ_LEDGER_PERMISSIONS.hubRole.resource}.`,
    );
    expect(showTags.text).not.toContain(HUB_DENIED);
  });

  it("attributes CloudWatch Logs AccessDeniedException to the run log group without rewriting hub unread", async () => {
    const { L } = founded();
    const showRuns = await run(["authority", "show"], depsFor(L, { runs: "fail" }));
    expect(showRuns.code).toBe(1);
    expect(showRuns.text).toMatch(/^records: hub unread \(other\)/m);
    expect(showRuns.text).toContain(
      `note: AWS denied logs:DescribeLogStreams on ${READ_LEDGER_PERMISSIONS.runLogGroup.resource}. Use the auditor role of the hub account (wardensec-auditor by default). This read needs logs:DescribeLogStreams and logs:GetLogEvents on ${READ_LEDGER_PERMISSIONS.runLogGroup.resource}.`,
    );
    expect(showRuns.text).not.toContain(HUB_DENIED);
    const showLogEvents = await run(["authority", "show"], depsFor(L, { runs: "events" }));
    expect(showLogEvents.code).toBe(1);
    expect(showLogEvents.text).toMatch(/^records: hub unread \(other\)/m);
    expect(showLogEvents.text).toContain(
      `note: AWS denied logs:GetLogEvents on ${READ_LEDGER_PERMISSIONS.runLogGroup.resource}. Use the auditor role of the hub account (wardensec-auditor by default). This read needs logs:DescribeLogStreams and logs:GetLogEvents on ${READ_LEDGER_PERMISSIONS.runLogGroup.resource}.`,
    );
    expect(showLogEvents.text).not.toContain(HUB_DENIED);
  });

  it("attributes kms:Decrypt AccessDeniedException to the ledger key without rewriting hub unread", async () => {
    const { L } = founded();
    const showKms = await run(["authority", "show"], depsFor(L, { runs: "kms" }));
    expect(showKms.code).toBe(1);
    expect(showKms.text).toMatch(/^records: hub unread \(other\)/m);
    expect(showKms.text).toContain(
      `note: AWS denied kms:Decrypt on ${READ_LEDGER_PERMISSIONS.ledgerKey.resource}. Use the auditor role of the hub account (wardensec-auditor by default). This read needs kms:Decrypt on ${READ_LEDGER_PERMISSIONS.ledgerKey.resource}.`,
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
    await expect(verify("0".repeat(64))).rejects.toThrow(/fingerprint/);
    for (const edit of [{ root: "0".repeat(64) }, { account: ACCOUNT }]) {
      const changed = canon({ ...JSON.parse(text), ...edit });
      writeFileSync(one, changed);
      await expect(verify(sha256Hex(changed))).rejects.toThrow(/fingerprint/);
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
    expect(deniedExport.code).toBe(1);
    expect(existsSync(deniedOut)).toBe(false);
    expect(deniedExport.text).toContain(`${target.key} (${target.version_id}: AccessDenied)`);
    expect(deniedExport.text).toContain(`note: ${HUB_DENIED}`);
    expect(deniedExport.text).toContain("s3:GetObjectVersion");
    const deniedStdout = await run(["authority", "export"], depsFor(L, { get: "denied", getKey: target.key }));
    expect(deniedStdout.code).toBe(1);
    expect(decodeExport(Buffer.from(deniedStdout.text))).toBeNull();
    expect(deniedStdout.text).toContain(`${target.key} (${target.version_id}: AccessDenied)`);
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
    expect(err500Export.code).toBe(1);
    expect(existsSync(err500Out)).toBe(false);
    expect(err500Export.text).toContain(`${target.key} (${target.version_id}: InternalError)`);
    expect(err500Export.text).not.toContain(HUB_DENIED);
    const err500Stdout = await run(["authority", "export"], depsFor(L, { get: "500", getKey: target.key }));
    expect(err500Stdout.code).toBe(1);
    expect(decodeExport(Buffer.from(err500Stdout.text))).toBeNull();
    expect(err500Stdout.text).toContain(`${target.key} (${target.version_id}: InternalError)`);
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
    expect(showDenied.text).toContain(`note: ${HUB_DENIED}`);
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
    const { code, text } = await run(["authority", "submit", file], { invoke: async () => invoke });
    expect(code).toBe(0);
    expect(seen).toEqual([{ op: "submit", record: readFileSync(file, "utf8").trimEnd() }]);
    expect(text).toMatch(/^record: credential.freeze · by /m);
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
    expect(refused.text).toMatch(/^refused: re_sign$/m);
    // the code S3 refused the record's write with, when it has a code's shape, and only beside unavailable.
    const store = await run(["authority", "submit", file], {
      invoke: async () => async () => ({
        status: 503,
        outcome: "refused",
        reason: "unavailable",
        store_put: "AccessDenied",
      }),
    });
    expect(store.text).toMatch(/^refused: unavailable \(the ledger's storage refused the write: AccessDenied\)$/m);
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
    expect(odd.text).not.toContain("pwned");
    const failed = await run(["authority", "submit", file], {
      invoke: async () => () => Promise.reject(new Error("AccessDeniedException: secret text")),
    });
    expect(failed.code).toBe(1);
    expect(failed.text).not.toContain("secret text");
    expect(failed.text).toMatch(/nothing is known to have landed/);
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
      });
      expect(prepared).toEqual({ kind: "exit", code: 0 });
      expect(lines.join("")).toContain("The signed approval is recorded in the install.");

      lines.length = 0;
      const submitted = await run({
        command: parseArgv(["authority", "submit", "--publication", "result.wdproof"]),
        config,
        log,
        env: {},
        stdout: (s) => lines.push(s),
      });
      expect(submitted).toEqual({ kind: "exit", code: 1 });
      expect(observed).toEqual([
        {
          op: "read_publication",
          ref: { seq: publishRec.seq, body_sha256: publishRec.body_sha256 },
        },
      ]);
      expect(lines.join("")).toContain(
        "This install is older than Warden v0.1.0 and cannot complete the record check. Install v0.1.0 before trying again.",
      );
    } finally {
      process.chdir(prevCwd);
      rmSync(work, { recursive: true, force: true });
    }
  });
});
