import { globSync, readFileSync, rmSync, statSync } from "node:fs";
import { basename, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { parseTemplate } from "../../../tools/cfn.js";
import { LEFT_BY_DELETE, SIGNING_PROFILE, STACK_RETAINS } from "../../footprint/survivors.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import {
  matchesJournalReference,
  NAMES_FILE,
  NAMES_HEADER,
  type NameReason,
  type NameRow,
  type NamesIo,
  type NamesRecord,
  nameAccepted,
  namesText,
  nodeNamesIo,
  parseNames,
  pruneNamesWithRetry,
  readNames,
  transientJournalIo,
  writeNames,
} from "./names.js";

// What an uninstall read from the stacks while they stood, kept in the journal so a re-run after the hub is gone can
// still name what it kept and finish what it removes.

const ACCOUNT = "111122223333";
const ID = "abcd2345";
const NOW = Date.parse("2026-11-04T09:00:00.000Z");
const SPOOL = `wardensec-spool-${ACCOUNT}-${ID}`;
const STATE = `wardensec-state-${ACCOUNT}-${ID}`;
const KEY = "ba775042-1111-4222-8333-444455556666";
const rows: NameRow[] = [
  { verb: "keep", reason: "object_lock", kind: "AWS::S3::Bucket", name: STATE },
  { verb: "keep", reason: "ledger_key", kind: "AWS::KMS::Key", name: KEY },
  { verb: "remove", kind: "AWS::S3::Bucket", name: SPOOL },
  { verb: "remove", kind: "AWS::Logs::LogGroup", name: `/wardensec/ledger/${ID}` },
];
const record = (over: Partial<NamesRecord> = {}): NamesRecord => ({
  install: ID,
  account: ACCOUNT,
  region: "eu-central-1",
  read: "2026-11-04T09:00:00Z",
  rows,
  ...over,
});
const expecting = { account: ACCOUNT, region: "eu-central-1" };

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});
const journal = () => {
  const d = makeTempDir("wd-names-");
  dirs.push(d);
  return d;
};

describe("the uninstall's names in the journal", () => {
  it("writes the names and reads back the same rows", () => {
    const dir = journal();
    expect(writeNames(nodeNamesIo(), dir, record(), NOW)).toEqual({ state: "written" });
    const out = readNames(nodeNamesIo(), dir, ID, expecting);
    expect(out).toEqual({ state: "read", record: record() });
  });

  it.each(["demo-eks|eks-pod-identity-agent", "PodIdentityAgent"])("records a retained EKS add-on as %s", (name) => {
    const dir = journal();
    const row: NameRow = { verb: "keep", reason: "keeper_decides", kind: "AWS::EKS::Addon", name };
    expect(nameAccepted(row, record())).toBe(true);
    expect(writeNames(nodeNamesIo(), dir, record({ rows: [row] }), NOW)).toEqual({ state: "written" });
    expect(readNames(nodeNamesIo(), dir, ID, expecting)).toEqual({ state: "read", record: record({ rows: [row] }) });
  });

  it("holds the Warden add-on as a retained identity only", () => {
    const kind = "AWS::EKS::Addon";
    const name = "demo-eks|eks-pod-identity-agent";
    expect(nameAccepted({ verb: "remove", kind, name }, record())).toBe(false);
    for (const wrong of [
      "demo-eks|another-addon",
      "demo-eks|eks-pod-identity-agent|extra",
      "demo;other|eks-pod-identity-agent",
      `${name}\n`,
    ]) {
      expect(nameAccepted({ verb: "keep", reason: "keeper_decides", kind, name: wrong }, record())).toBe(false);
    }
    expect(nameAccepted({ verb: "keep", reason: "keeper_decides", kind: "AWS::S3::Bucket", name }, record())).toBe(
      false,
    );
  });

  it("does not echo an unprintable name from an ignored record", () => {
    const dir = journal();
    const io = nodeNamesIo();
    expect(writeNames(io, dir, record(), NOW)).toEqual({ state: "written" });
    const path = join(dir, ID, NAMES_FILE);
    io.write(path, readFileSync(path, "utf8").replace(SPOOL, "\u001b[31m"));
    expect(readNames(io, dir, ID, expecting)).toEqual({
      state: "ignored",
      why: "a row names a kind or a name this does not accept",
    });
  });

  it.each([
    ["EAGAIN", true],
    ["EBUSY", true],
    ["EINTR", true],
    ["ETIMEDOUT", true],
    ["ECONNRESET", true],
    ["TimeoutError", true],
    ["RequestTimeout", true],
    ["RequestTimeoutException", true],
    ["Throttling", true],
    ["ThrottlingException", true],
    ["TooManyRequestsException", true],
    ["ServiceUnavailable", true],
    ["InternalError", true],
    ["EACCES", false],
    ["EPERM", false],
    ["EROFS", false],
    ["ENOSPC", false],
    ["EDQUOT", false],
    ["ENOTDIR", false],
  ] as const)("classifies journal I/O code %s", (code, retryable) => {
    expect(transientJournalIo(Object.assign(new Error("fixture"), { code }))).toBe(retryable);
  });

  it("keeps journal validation refusal distinct from I/O failure", () => {
    const dir = journal();
    const row: NameRow = { verb: "remove", kind: "AWS::EKS::Addon", name: "demo|eks-pod-identity-agent" };
    expect(writeNames(nodeNamesIo(), dir, record({ rows: [row] }), NOW)).toMatchObject({ state: "refused", row });
    expect(readNames(nodeNamesIo(), dir, ID, expecting)).toEqual({ state: "absent" });
  });

  function samePhysicalRows() {
    const base = `arn:aws:cloudformation:${expecting.region}:${ACCOUNT}:stack/wardensec-hub/`;
    const first = {
      verb: "remove",
      kind: "AWS::S3::Bucket",
      name: SPOOL,
      source: { stackId: `${base}00000000-0000-0000-0000-000000000001`, logical: "SpoolBucket" },
    } satisfies NameRow;
    const differentLogical = { ...first, source: { ...first.source, logical: "OtherBucket" } };
    const differentStack = {
      ...first,
      source: { ...first.source, stackId: `${base}00000000-0000-0000-0000-000000000002` },
    };
    return [first, differentLogical, differentStack] as const;
  }

  it("Q5 compares known journal references by type, physical ID, stack ID and logical ID", () => {
    const together = samePhysicalRows();
    const [first] = together;
    expect(together.map((row) => matchesJournalReference(row, first))).toEqual([true, false, false]);
    expect(matchesJournalReference({ ...first, kind: "AWS::Logs::LogGroup" }, first)).toBe(false);
    expect(matchesJournalReference({ ...first, name: STATE }, first)).toBe(false);
    const { source: _legacyMissing, ...legacy } = first;
    expect(matchesJournalReference(legacy, first)).toBe(true);
    expect(matchesJournalReference(first, legacy)).toBe(false);
  });

  it("Q5 parses equal physical names in distinct stack and logical identities", () => {
    const rows = samePhysicalRows();
    expect(parseNames(namesText(record({ rows })), ID, expecting)).toMatchObject({ ok: true, record: { rows } });
    expect(parseNames(namesText(record({ rows: [rows[0], rows[0]] })), ID, expecting)).toMatchObject({ ok: false });
  });

  it("Q5 merges each complete identity independently across writes", () => {
    const rows = samePhysicalRows();
    const io = nodeNamesIo();
    const dir = journal();
    for (const row of rows) expect(writeNames(io, dir, record({ rows: [row] }), NOW)).toEqual({ state: "written" });
    expect(readNames(io, dir, ID, expecting)).toMatchObject({ state: "read", record: { rows } });
  });

  it("Q5 prunes only the completed identity when other rows share its physical name", async () => {
    const rows = samePhysicalRows();
    const io = nodeNamesIo();
    const dir = journal();
    io.mkdir(join(dir, ID));
    io.write(join(dir, ID, NAMES_FILE), namesText(record({ rows })));
    expect(
      await pruneNamesWithRetry(io, dir, { ...expecting, install: ID }, [rows[0]], NOW, () => Promise.resolve()),
    ).toEqual({ state: "written" });
    expect(readNames(io, dir, ID, expecting)).toMatchObject({ state: "read", record: { rows: rows.slice(1) } });
  });

  it("writes the grammar the file documents, mode 0600", () => {
    const dir = journal();
    writeNames(nodeNamesIo(), dir, record(), NOW);
    const file = join(dir, ID, NAMES_FILE);
    expect(readFileSync(file, "utf8")).toBe(
      [
        NAMES_HEADER,
        `install ${ID}`,
        `account ${ACCOUNT}`,
        "region eu-central-1",
        "read 2026-11-04T09:00:00Z",
        `keep object_lock AWS::S3::Bucket ${STATE}`,
        `keep ledger_key AWS::KMS::Key ${KEY}`,
        `remove AWS::S3::Bucket ${SPOOL}`,
        `remove AWS::Logs::LogGroup /wardensec/ledger/${ID}`,
        "end",
        "",
      ].join("\n"),
    );
    expect(statSync(file).mode & 0o777).toBe(0o600);
  });

  it("writes to a temporary file and renames it over the record", () => {
    const seen: string[] = [];
    const io: NamesIo = {
      ...nodeNamesIo(),
      mkdir: (d) => void seen.push(`mkdir ${d}`),
      write: (f) => void seen.push(`write ${f}`),
      rename: (a, b) => void seen.push(`rename ${a} ${b}`),
      read: () => null,
    };
    writeNames(io, "/j", record(), NOW);
    expect(seen).toHaveLength(3);
    expect(seen[0]).toBe(`mkdir /j/${ID}`);
    const temporary = seen[1]?.slice("write ".length);
    expect(temporary).toMatch(/uninstall-names\.[0-9a-f-]+\.tmp$/);
    expect(seen[2]).toBe(`rename ${temporary} /j/${ID}/${NAMES_FILE}`);
  });

  it("keeps what an earlier run read when a later run reads fewer stacks", () => {
    const dir = journal();
    writeNames(nodeNamesIo(), dir, record(), NOW);
    // The hub is gone; the second run only meets the edge stack.
    const edgeLogs = `wardensec-edge-logs-${ACCOUNT}-${ID}`;
    writeNames(
      nodeNamesIo(),
      dir,
      record({ rows: [{ verb: "keep", reason: "access_logs", kind: "AWS::S3::Bucket", name: edgeLogs }] }),
      NOW,
    );
    const out = readNames(nodeNamesIo(), dir, ID, expecting);
    if (out.state !== "read") throw new Error(out.state);
    expect(out.record.rows.map((r) => r.name).sort()).toEqual(
      [edgeLogs, SPOOL, STATE, KEY, `/wardensec/ledger/${ID}`].sort(),
    );
  });

  it("says absent when there is no file", () => {
    expect(readNames(nodeNamesIo(), journal(), ID, expecting)).toEqual({ state: "absent" });
  });

  describe("the reader is strict", () => {
    const text = (lines: string[]) => lines.join("\n");
    const good = [
      NAMES_HEADER,
      `install ${ID}`,
      `account ${ACCOUNT}`,
      "region eu-central-1",
      "read 2026-11-04T09:00:00Z",
      `remove AWS::S3::Bucket ${SPOOL}`,
      "end",
      "",
    ];
    const withIo = (t: string): NamesIo => ({ ...nodeNamesIo(), read: () => t });
    const ignored = (lines: string[], expect_ = expecting) => readNames(withIo(text(lines)), "/j", ID, expect_);

    it("accepts the good file", () => {
      expect(ignored(good).state).toBe("read");
    });

    it("accepts only complete replay and spool bucket names", () => {
      const replay = `wardensec-advisories-${ACCOUNT}-${ID}-n`;
      const withBucket = (bucket: string) => good.map((line) => line.replace(SPOOL, bucket));
      expect(ignored(withBucket(replay)).state).toBe("read");
      for (const name of [`${SPOOL}-extra`, `extra-${replay}`, `${replay}-extra`]) {
        expect(ignored(withBucket(name)).state).toBe("ignored");
      }
    });

    it.each([
      [
        "a remove row for the access logs",
        (lines: string[]) => lines.map((line) => line.replace(SPOOL, `wardensec-edge-logs-${ACCOUNT}-${ID}`)),
      ],
      ["a wrong header", (l: string[]) => ["wardensec-uninstall-names 2", ...l.slice(1)]],
      ["no end line", (l: string[]) => l.filter((x) => x !== "end")],
      ["text after end", (l: string[]) => [...l, "remove AWS::S3::Bucket x"]],
      ["another install id", (l: string[]) => l.map((x) => (x === `install ${ID}` ? "install zzzz2345" : x))],
      ["an unknown verb", (l: string[]) => [...l.slice(0, 5), `purge AWS::S3::Bucket ${SPOOL}`, "end", ""]],
      ["an unknown kind", (l: string[]) => [...l.slice(0, 5), `remove AWS::EC2::Instance ${SPOOL}`, "end", ""]],
      [
        "another account's bucket",
        (l: string[]) => [...l.slice(0, 5), `remove AWS::S3::Bucket wardensec-spool-999999999999-${ID}`, "end", ""],
      ],
      [
        "another install's bucket",
        (l: string[]) => [...l.slice(0, 5), `remove AWS::S3::Bucket wardensec-spool-${ACCOUNT}-zzzz2345`, "end", ""],
      ],
      [
        "a bucket that is not Warden's",
        (l: string[]) => [...l.slice(0, 5), `remove AWS::S3::Bucket my-bucket-${ACCOUNT}-${ID}`, "end", ""],
      ],
      ["a name with a space", (l: string[]) => [...l.slice(0, 5), `remove AWS::S3::Bucket ${SPOOL} x`, "end", ""]],
      [
        "a log group of another install",
        (l: string[]) => [...l.slice(0, 5), "remove AWS::Logs::LogGroup /wardensec/ledger/zzzz2345", "end", ""],
      ],
      [
        "a remove row for the state bucket, which only Object Lock protects",
        (l: string[]) => [...l.slice(0, 5), `remove AWS::S3::Bucket ${STATE}`, "end", ""],
      ],
      [
        "a remove row for an authority bucket",
        (l: string[]) => [
          ...l.slice(0, 5),
          `remove AWS::S3::Bucket wardensec-authority-${ACCOUNT}-${ID}-g01`,
          "end",
          "",
        ],
      ],
      [
        "a remove row for the ledger key's alias",
        (l: string[]) => [...l.slice(0, 5), `remove AWS::KMS::Alias alias/wardensec-ledger-${ID}`, "end", ""],
      ],
      [
        "a remove row for a kind that is only ever kept",
        (l: string[]) => [
          ...l.slice(0, 5),
          `remove AWS::IAM::OIDCProvider arn:aws:iam::${ACCOUNT}:oidc-provider/x`,
          "end",
          "",
        ],
      ],
      [
        "a duplicate line",
        (l: string[]) => [
          ...l.slice(0, 5),
          `remove AWS::S3::Bucket ${SPOOL}`,
          `remove AWS::S3::Bucket ${SPOOL}`,
          "end",
          "",
        ],
      ],
    ])("ignores a file with %s", (_n, edit) => {
      const out = ignored(edit(good));
      expect(out.state).toBe("ignored");
      if (out.state === "ignored") expect(out.why.length).toBeGreaterThan(5);
    });

    it("still accepts a remove row for the secrets alias and key, the log group, the pool and the zone", () => {
      const more = [
        ...good.slice(0, 5),
        `remove AWS::S3::Bucket ${SPOOL}`,
        `remove AWS::KMS::Alias alias/wardensec-secrets-${ID}`,
        `remove AWS::KMS::Key ${KEY}`,
        `remove AWS::Logs::LogGroup /wardensec/ledger/${ID}`,
        "remove AWS::Cognito::UserPool eu-central-1_AbCdEf123",
        "remove AWS::Route53::HostedZone Z0123456789ABC",
        `keep object_lock AWS::S3::Bucket ${STATE}`,
        "end",
        "",
      ];
      expect(ignored(more).state).toBe("read");
    });

    it("ignores a file written for another account or Region", () => {
      expect(ignored(good, { account: "999999999999", region: "eu-central-1" }).state).toBe("ignored");
      expect(ignored(good, { account: ACCOUNT, region: "us-east-1" }).state).toBe("ignored");
    });
  });
});

const physicalIds: Record<
  string,
  {
    readonly source: string;
    readonly name: (properties: Properties) => string;
    readonly row: { readonly verb: "remove" } | { readonly verb: "keep"; readonly reason: NameReason };
  }
> = {
  "AWS::S3::Bucket": {
    source: "Ref (bucket name)",
    name: (p) => templateName(p.BucketName),
    row: { verb: "keep", reason: "object_lock" },
  },
  "AWS::KMS::Key": { source: "Ref (key ID)", name: () => KEY, row: { verb: "remove" } },
  "AWS::KMS::Alias": { source: "Ref (alias name)", name: (p) => templateName(p.AliasName), row: { verb: "remove" } },
  "AWS::Logs::LogGroup": {
    source: "Ref (log group name)",
    name: (p) => templateName(p.LogGroupName),
    row: { verb: "remove" },
  },
  "AWS::Cognito::UserPool": {
    source: "Ref (user pool ID)",
    name: () => `${expecting.region}_TestPool123`,
    row: { verb: "remove" },
  },
  "AWS::Route53::HostedZone": { source: "Ref (hosted zone ID)", name: () => "Z23ABC4XYZL05B", row: { verb: "remove" } },
  "AWS::IAM::ManagedPolicy": {
    source: "Ref (policy ARN)",
    name: (p) => `arn:aws:iam::${ACCOUNT}:policy${p.Path}${templateName(p.ManagedPolicyName)}`,
    row: { verb: "keep", reason: "keeper_decides" },
  },
  "AWS::IAM::OIDCProvider": {
    source: "Ref (provider ARN)",
    name: () =>
      `arn:aws:iam::${ACCOUNT}:oidc-provider/oidc.eks.${expecting.region}.amazonaws.com/id/0123456789ABCDEF0123456789ABCDEF`,
    row: { verb: "keep", reason: "keeper_decides" },
  },
  "AWS::EKS::Addon": {
    source: "Ref (cluster name and add-on name)",
    name: (p) => `demo-eks|${p.AddonName}`,
    row: { verb: "keep", reason: "keeper_decides" },
  },
  "AWS::Signer::SigningProfile": {
    source: "Ref (signing profile ARN)",
    name: () => `arn:aws:signer:${expecting.region}:${ACCOUNT}:/signing-profiles/Warden_0`,
    row: { verb: "keep", reason: "canceled_signing_profile" },
  },
  "AWS::ECS::TaskDefinition": {
    source: "Ref (task definition ARN)",
    name: (p) => `arn:aws:ecs:${expecting.region}:${ACCOUNT}:task-definition/${p.Family}:1`,
    row: { verb: "remove" },
  },
};

type Properties = Record<string, string | { readonly "Fn::Sub": string }>;
type TemplateResource = {
  readonly Type: string;
  readonly DeletionPolicy?: string;
  readonly UpdateReplacePolicy?: string;
  readonly Properties: Properties;
};
const templateName = (value: Properties[string] | undefined) =>
  (typeof value === "string" ? value : (value?.["Fn::Sub"] ?? ""))
    .replaceAll(`\${AWS::AccountId}`, ACCOUNT)
    .replaceAll(`\${AWS::Region}`, expecting.region)
    .replaceAll(`\${InstallId}`, ID)
    .replaceAll(`\${AuthorityGeneration}`, "01");

it("round-trips every retained identity declared by the install templates", () => {
  const otherRemovalEvidence = new Map([
    ["applier/ApplierJournalCustody", "AWS::S3::BucketPolicy"],
    ["applier/DeploymentArtifactCustody", "AWS::S3::BucketPolicy"],
    ["edge/WebAclAlbAssociation", "AWS::WAFv2::WebACLAssociation"],
    ["hub/AuthorityBucketPolicy", "AWS::S3::BucketPolicy"],
  ]);
  const candidates = new Set([...STACK_RETAINS, ...LEFT_BY_DELETE, SIGNING_PROFILE]);
  const found = new Set<string>();
  for (const file of globSync("infra/**/*.{yaml,yml,json}").sort()) {
    if (file.startsWith("infra/vendor/")) continue;
    const resources = parseTemplate(readFileSync(file, "utf8")).Resources as
      | Record<string, TemplateResource>
      | undefined;
    const part = basename(file)
      .replace(/^wardensec-/, "")
      .replace(/\.(yaml|yml|json)$/, "");
    for (const [logical, resource] of Object.entries(resources ?? {})) {
      const key = `${part}/${logical}`;
      const boundKind = otherRemovalEvidence.get(key);
      if (boundKind !== undefined) {
        expect(resource.Type, `${file} ${logical} (${resource.Type})`).toBe(boundKind);
        continue;
      }
      if (
        !candidates.has(key) &&
        ![resource.DeletionPolicy, resource.UpdateReplacePolicy].some(
          (policy) => policy === "Retain" || policy === "RetainExceptOnCreate",
        )
      )
        continue;
      const model = physicalIds[resource.Type];
      const context = `${file} ${logical} (${resource.Type})`;
      expect(model, context).toBeDefined();
      if (!model) throw new Error(`No CloudFormation identity shape for ${context}`);
      const name = model.name(resource.Properties);
      const row: NameRow =
        model.row.verb === "remove"
          ? { verb: "remove", kind: resource.Type, name }
          : {
              verb: "keep",
              reason: model.row.reason,
              kind: resource.Type,
              name,
            };
      const exact = record({ rows: [row] });
      const io = nodeNamesIo();
      const dir = journal();
      const scope = { ...expecting, stopped: true };
      expect(nameAccepted(row, { ...scope, install: ID }), `${context} ${model.source}: ${name}`).toBe(true);
      expect(writeNames(io, dir, exact, NOW, { stopped: true }), context).toEqual({ state: "written" });
      const actual = readNames(io, dir, ID, scope);
      expect(actual, context).toEqual({ state: "read", record: exact });
      expect(
        actual.state === "read" &&
          actual.record.rows.find((saved) => saved.kind === resource.Type && saved.name === name),
        context,
      ).toEqual(row);
      found.add(resource.Type);
    }
  }
  expect([...found].sort()).toEqual(Object.keys(physicalIds).sort());
});
