import { expect, it, vi } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import * as keepers from "../authority/kernel/keepers.js";
import { removalStackDigest } from "../authority/kernel/kinds/removal-stacks.js";
import { restorationReadback } from "../footprint/survivor-report.js";
import type { PlanStep } from "../footprint/uninstall-plan.js";
import { BOUNDARIES_STACK, STACK_NAMES } from "../install/contract.js";
import { ACCOUNT, BUCKET, DAY, INSTANCE, iso, keeperId, Ledger, newKey, T0 } from "../testing/authority-ledger.js";
import { memoryNamesIo } from "./__fixtures__/retained-estate.js";
import { sdkLoader } from "./__fixtures__/sdk.js";
import { setupAws } from "./aws.js";
import {
  baselineFile,
  baselineSha256,
  captureSharedBaseline,
  checkBaseline,
  foundingBaseline,
  identity,
  sharedGeneration,
  sharedKinds,
  verifiedBaseline,
} from "./shared-baseline.js";
import { bootstrapFields, bootstrapRef, sharedTargets } from "./shared-observations.js";
import { restoreFields, sharedRemoval, sharedRestoration } from "./shared-restoration.js";

const scope = { account: ACCOUNT, install: INSTANCE, region: "us-east-1", partition: "aws" };
const hub = "arn:aws:cloudformation:us-east-1:" + ACCOUNT + ":stack/wardensec-hub/01234567-89ab-cdef-0123-456789abcdef";
const step: PlanStep = {
  n: 1,
  phase: "stacks",
  by: "administrator",
  action: "delete_stack",
  target: BOUNDARIES_STACK,
  kind: null,
  id: null,
  count: null,
  place: null,
  usd_month: null,
  quarantined: false,
};
const policy = { kind: "log-policy", id: "wardensec-log-delivery" } as const;
const endpoint = { kind: "private-dns", id: "vpce-0123456789abcdef0" } as const;
const applied = { Statement: [{ Sid: "WardensecLogDelivery" }] };
const at = {
  account: ACCOUNT,
  installId: INSTANCE,
  region: scope.region,
  hosting: "eks",
  schemaVersion: 1,
  capturedAt: new Date(T0 - 100000).toISOString(),
} as const;

async function fixture(
  mode:
    | "signed"
    | "unsigned"
    | "wrong key"
    | "duplicate"
    | "invalid assertion"
    | "local only"
    | "epoch"
    | "epoch root"
    | "actor"
    | "replacement"
    | "other hub"
    | "late capture"
    | "whitespace"
    | "interior whitespace"
    | "missing lock"
    | "governance"
    | "short lock"
    | "delete marker"
    | "next page"
    | "read failure" = "signed",
) {
  const baseline = await captureSharedBaseline(
    mode === "late capture" ? { ...at, capturedAt: new Date(T0 + 1).toISOString() } : at,
    [endpoint, policy],
    async (t) => (t.kind === "log-policy" ? null : true),
  );
  const { text, note } = await foundingBaseline(baseline, hub, async (t) => (t.kind === "log-policy" ? applied : true));
  const ledger = new Ledger();
  const key = newKey(keeperId(1));
  const genesis = ledger.genesis([key]);
  const signedHub = mode === "other hub" ? hub.replace("01234567", "fedcba98") : hub;
  const stack_targets = [[STACK_NAMES.hub, scope.region, "gate", signedHub] as const];
  const signer = mode === "replacement" ? newKey(keeperId(2)) : key;
  const removal = ledger.put(
    "install.decommission",
    mode === "actor" ? keeperId(2) : signer.keeper,
    {
      stack_targets: stack_targets.map((row) => [...row]),
      stack_digest: removalStackDigest(stack_targets),
      reason: "retire",
      release_sha256: "a".repeat(64),
      not_before: iso(T0 + 4 * DAY),
      expires: iso(T0 + 6 * DAY),
    },
    {
      header: {
        note:
          mode === "local only"
            ? "Retire this install."
            : mode === "whitespace"
              ? "  " + note + " "
              : mode === "interior whitespace"
                ? note.replace(" applied ", "  applied ")
                : note,
        ...(mode === "epoch" ? { epoch: 2 } : {}),
        ...(mode === "epoch root" ? { epoch_root: "c".repeat(64) } : {}),
      },
      key: mode === "unsigned" ? null : mode === "wrong key" ? newKey(key.keeper) : signer,
    },
  );
  if (mode === "invalid assertion") {
    const row = ledger.hub[1];
    if (!row?.bytes) throw new Error("No removal record");
    const bytes = Buffer.from(row.bytes);
    const start = bytes.indexOf('"signature":"') + '"signature":"'.length;
    bytes[start] = bytes[start] === 65 ? 66 : 65;
    ledger.hub[1] = { ...row, bytes };
  }
  const binding = { authority: BUCKET, hub, ref: removal.body_sha256, seq: 1, genesis: genesis.hash };
  const versions = ledger.hub.map((row) => ({
    Key: row.key,
    VersionId: row.version_id,
    Size: row.size,
    LastModified: new Date(row.lm),
  }));
  const sdk = sdkLoader({
    "s3:ListObjectVersions": ({ Prefix, KeyMarker }) => {
      const page = versions.filter((r) => r.Key === Prefix);
      if (mode === "read failure") throw new Error("unavailable");
      if (mode === "next page" || mode === "delete marker") {
        if (!KeyMarker)
          return { Versions: page, IsTruncated: true, NextKeyMarker: Prefix, NextVersionIdMarker: "second" };
        return {
          DeleteMarkers: mode === "delete marker" ? [{ Key: Prefix, VersionId: "marker" }] : [],
          IsTruncated: false,
        };
      }
      return { Versions: mode === "duplicate" ? [...page, page[0]] : page, IsTruncated: false };
    },
    "s3:GetObject": ({ Key, VersionId }) => {
      const bytes = ledger.hub.find((r) => r.key === Key && r.version_id === VersionId)?.bytes;
      if (!bytes) throw new Error("Wrong version");
      return {
        Body: { transformToByteArray: async () => bytes },
        ContentLength: bytes.length,
        ...(mode === "missing lock"
          ? {}
          : {
              ObjectLockMode: mode === "governance" ? "GOVERNANCE" : "COMPLIANCE",
              ObjectLockRetainUntilDate: new Date(T0 + (mode === "short lock" ? 3649 : 3653) * DAY),
            }),
      };
    },
  });
  const aws = setupAws({ region: scope.region, loader: sdk.loader });
  const verify = (value = text) => verifiedBaseline(aws, scope, binding, value);
  const writes = vi.fn();
  async function remove(value = text) {
    const proof = await verify(value);
    if (!proof) return null;
    let live: typeof applied | null = applied;
    const run = sharedRestoration(proof, async (t) => (t.kind === "log-policy" ? live : true));
    if (!(await run.guard(step))) {
      writes();
      live = null;
    }
    return run.readback();
  }
  return { verify, baseline, text, note, binding, aws, writes, remove, calls: sdk.calls, signer };
}

it("verifies the founder assertion over genesis, restores through stack removal and reads every setting back", async () => {
  const f = await fixture();
  expect(f.note).toContain(baselineSha256(f.baseline));
  expect(await f.remove()).toEqual([
    "restored to signed pre-install baseline: " + identity(policy),
    identity(endpoint) + " unchanged (matches signed pre-install baseline)",
  ]);
  expect(f.writes).toHaveBeenCalledOnce();
});
it("refuses one changed baseline byte before a restoration write", async () => {
  const f = await fixture();
  const altered = f.text.replace("vpce-0", "vpce-1");
  expect(altered).not.toBe(f.text);
  expect(await f.remove(altered)).toBeNull();
  expect(await f.remove(f.text.replace("Wardensec", "Xardensec"))).toBeNull();
  expect(f.writes).not.toHaveBeenCalled();
});
it.each(["unsigned", "wrong key", "duplicate", "invalid assertion", "local only"] as const)(
  "rejects %s evidence with zero writes",
  async (mode) => {
    const f = await fixture(mode);
    expect(await f.remove()).toBeNull();
    expect(f.writes).not.toHaveBeenCalled();
  },
);
it("preserves a customer edit and names the manual check before the owning stack can run", async () => {
  const f = await fixture();
  const proof = await f.verify();
  if (!proof) throw new Error("missing founder assertion");
  const run = sharedRestoration(proof, async (t) => (t.kind === "log-policy" ? { Statement: [] } : true));
  const error = await run.guard(step);
  if (!error) f.writes();
  expect(error?.detail).toContain("preserved (modified after install; signed baseline recorded null)");
  expect(error?.detail).toContain("warden footprint --after-uninstall");
  expect(f.writes).not.toHaveBeenCalled();
});
it("checks the last applied value and refuses unread and unconfirmed changes", async () => {
  const f = await fixture();
  const proof = await f.verify();
  if (!proof) throw new Error("missing founder assertion");
  const run = sharedRestoration(proof, () => Promise.reject(new Error("AccessDenied")));
  expect(await run.guard(step)).toMatchObject({ failed: "SharedSettingChanged" });
  expect((await run.readback()).join(" ")).not.toContain("restored to");
  const retained = sharedRestoration(proof, async () => applied);
  expect(await retained.guard(step)).toBeNull();
  expect((await retained.readback())[0]).toContain("Restoration not verified");
});
it("keeps the exact legacy and stopped fallback without a signed observation", () => {
  for (const stack of [hub, null])
    expect(restorationReadback(scope, stack)).toBe(
      "Shared traffic restoration receipt unavailable, so no shared setting is reported as restored. Not captured before install, so not reported as restored: every other shared setting in your account.",
    );
});

it.each(["namespace", "default-account"] as const)(
  "restores only signed %s fields using the live version, then verifies the readback",
  async (kind) => {
    const ref = bootstrapRef(kind);
    const old = {
      apiVersion: ref.apiVersion,
      kind: ref.kind,
      metadata: {
        name: ref.name,
        uid: "original",
        resourceVersion: "1",
        ...(ref.namespace ? { namespace: ref.namespace } : {}),
      },
    };
    const now = {
      ...old,
      metadata: {
        ...old.metadata,
        resourceVersion: "7",
        labels: { "customer.test/owner": "team", "wardensec.ai/install-id": INSTANCE },
        annotations: {
          "customer.test/keep": "yes",
          ...(kind === "namespace" ? { "wardensec.ai/current-generation": "a".repeat(64) } : {}),
        },
      },
      ...(kind === "default-account" ? { automountServiceAccountToken: false } : {}),
    };
    const prior = bootstrapFields(kind, old);
    const last = bootstrapFields(kind, now);
    let live: Record<string, unknown> = now;
    const client = {
      get: vi.fn(() => Promise.resolve(live)),
      replaceAccessObject: vi.fn((value: Record<string, unknown>, uid: string, version: string) => {
        expect([uid, version]).toEqual(["original", "7"]);
        live = value;
        return Promise.resolve(value);
      }),
    };
    const deadline = vi.fn();
    const restore = () => restoreFields(client, kind, prior, last, deadline);
    expect(await restore()).toBe("restored");
    expect(client.get).toHaveBeenCalledTimes(2);
    expect(live.metadata).toMatchObject({
      labels: { "customer.test/owner": "team" },
      annotations: { "customer.test/keep": "yes" },
    });
    expect(live).not.toHaveProperty("automountServiceAccountToken");
    expect(await restore()).toBe("unchanged");
    live = { ...now, metadata: { ...now.metadata, uid: "replacement" } };
    expect(await restore()).toBe("preserved");
    live = { ...now, metadata: { ...now.metadata, labels: { "wardensec.ai/install-id": "someone-else" } } };
    expect(await restore()).toBe("preserved");
    live = now;
    deadline.mockImplementationOnce(() => {
      throw new Error("window ended");
    });
    await expect(restore()).rejects.toThrow("window ended");
    expect(client.replaceAccessObject).toHaveBeenCalledTimes(1);
    client.replaceAccessObject.mockResolvedValueOnce(now);
    await expect(restore()).rejects.toThrow("Unverified bootstrap fields");
    client.replaceAccessObject.mockRejectedValueOnce(new Error("Conflict"));
    await expect(restore()).rejects.toThrow("Conflict");
  },
);

it("rechecks the retained founder record, hub identity, generation and region", async () => {
  const { binding, aws, text } = await fixture();
  const { genesis, ...retained } = binding;
  expect(await verifiedBaseline(aws, scope, retained, text)).not.toBeNull();
  for (const override of [
    { hub: hub.replace("01234567", "12345678") },
    { authority: BUCKET.replace("g01", "g02") },
    { genesis: "b".repeat(64) },
    { ref: "a".repeat(64) },
  ])
    expect(await verifiedBaseline(aws, scope, { ...binding, ...override }, text)).toBeNull();
  expect(await verifiedBaseline(aws, { ...scope, region: "eu-central-1" }, binding, text)).toBeNull();
  expect(genesis).toHaveLength(64);
});

it("binds every applicable shared setting and rejects any failed pre-install observation", async () => {
  const network = {
    vpcId: "vpc-01234567",
    securityGroupId: "sg-01234567",
    subnets: ["subnet-01234567"],
    routes: ["rtb-01234567"],
  };
  const plan = {
    watch_scope: "organization",
    organization_id: "o-1234567890",
    acts: [
      {
        id: "A02",
        committed: {
          "wardensec-base ApprovedEksNetwork": JSON.stringify(network),
          "wardensec-base ExistingPublicZoneId": "ZEXAMPLE",
        },
      },
      { id: "A06", committed: { TrailLogGroupName: "/example/log", TrailLogGroupInAccount: "true" } },
    ],
  } as const;
  const targets = sharedTargets(plan, "demo", "eks", endpoint.id, "wd.example.com");
  const snapshot = await captureSharedBaseline(at, targets, async (t) => identity(t));
  expect(new Set(snapshot.settings.map((s) => s.kind))).toEqual(new Set(sharedKinds.options));
  const reversed = await captureSharedBaseline(at, [...targets].reverse(), async (t) => identity(t));
  expect(baselineSha256(snapshot)).toBe(baselineSha256(reversed));
  for (const failed of targets) {
    await expect(
      captureSharedBaseline(at, targets, (t) => {
        if (t === failed) return Promise.reject(new Error(identity(t)));
        return Promise.resolve(null);
      }),
    ).rejects.toThrow(identity(failed));
  }
});

it("checks each surviving EKS entry on a partially completed removal", async () => {
  const existing = { principalArn: "existing", kubernetesGroups: ["view"] };
  const installed = { principalArn: "installer", kubernetesGroups: ["setup"] };
  const baseline = await captureSharedBaseline(at, [{ kind: "access", id: "demo" }], () => Promise.resolve([existing]));
  const proof = { baseline, hub, applied: [[existing, installed, { principalArn: "removed" }]] };
  const gate = { ...step, target: STACK_NAMES.gate };
  const check = (rows: (typeof installed)[]) => sharedRestoration(proof, () => Promise.resolve(rows)).guard(gate);
  expect(await check([existing, installed])).toBeNull();
  expect(await check([existing, { ...installed, kubernetesGroups: ["changed"] }])).toMatchObject({
    failed: "SharedSettingChanged",
  });
  expect(await check([installed])).toMatchObject({ failed: "SharedSettingChanged" });
});

it.each(["epoch", "epoch root", "actor", "replacement", "other hub", "late capture", "interior whitespace"] as const)(
  "checks the signed %s independently",
  async (mode) => {
    const f = await fixture(mode);
    expect(await f.verify()).toBeNull();
    expect(await f.remove()).toBeNull();
    expect(f.writes).not.toHaveBeenCalled();
  },
);
it("never substitutes the last keeper for the original founder", async () => {
  const f = await fixture("replacement");
  const other = new Ledger();
  other.genesis([f.signer]);
  const replacement = fold(other.input(), other.now()).roster.keepers[0];
  if (!replacement) throw new Error("missing second keeper");
  // Position zero currently has a single keeper. Exercise the selector with a second real credential too.
  const original = keepers.foundRoster;
  const spy = vi.spyOn(keepers, "foundRoster").mockImplementation((record, env) => {
    const found = original(record, env);
    return found.ok
      ? {
          ...found,
          roster: { ...found.roster, keepers: [...found.roster.keepers, { ...replacement, confirmed_seq: 1 }] },
        }
      : found;
  });
  try {
    expect(await f.verify()).toBeNull();
    expect(spy).toHaveBeenCalledOnce();
  } finally {
    spy.mockRestore();
  }
});
it("accepts only outer spaces around an otherwise exact signed receipt", async () => {
  const f = await fixture("whitespace");
  expect(await f.verify()).not.toBeNull();
});
it.each(["missing lock", "short lock", "governance", "delete marker", "late capture"] as const)(
  "refuses retained proof with %s",
  async (mode) => {
    const { aws, binding, text } = await fixture(mode);
    const { genesis, ...retained } = binding;
    expect(genesis).toHaveLength(64);
    expect(await verifiedBaseline(aws, scope, retained, text)).toBeNull();
  },
);
it("requires the expected bucket owner on every listing and version read across pages", async () => {
  const f = await fixture("next page");
  const { genesis, ...retained } = f.binding;
  expect(genesis).toHaveLength(64);
  expect(await verifiedBaseline(f.aws, scope, retained, f.text)).not.toBeNull();
  expect(f.calls.filter((c) => c.action === "GetObject")).toHaveLength(2);
  expect(f.calls.filter((c) => c.action === "ListObjectVersions")).toHaveLength(4);
  for (const c of f.calls) expect(c.input).toMatchObject({ ExpectedBucketOwner: ACCOUNT, Bucket: BUCKET });
});
it.each(["delegation", "private-dns", "delegated-admin"] as const)(
  "reports an installed customer-managed %s without claiming drift",
  async (kind) => {
    const id =
      kind === "delegation"
        ? "external/wd.example.com"
        : kind === "private-dns"
          ? endpoint.id
          : "member.org.stacksets.cloudformation.amazonaws.com";
    const baseline = await captureSharedBaseline(at, [{ kind, id }], () =>
      Promise.resolve(kind === "private-dns" ? false : []),
    );
    const installed = kind === "private-dns" ? true : ["ns.example.com"];
    const run = sharedRestoration({ baseline, hub, applied: [installed] }, () => Promise.resolve(installed));
    const lines = (await run.readback()).join(" ");
    expect(lines).toContain("customer-managed");
    expect(lines).toContain("still matches the installed value");
    expect(lines).not.toMatch(/modified after install|restored to/);
  },
);

it("reads whole generation numbers, never aliases g100 or g101 to a previous generation", async () => {
  const f = await fixture();
  for (const generation of [100, 101, 1000]) {
    const authority = BUCKET.replace("g01", "g" + generation);
    expect(sharedGeneration(scope, authority)).toBe(generation);
    await expect(checkBaseline(f.aws, scope, { ...f.binding, authority }, f.text)).rejects.toThrow(
      "supporting generation " + generation,
    );
    expect(f.calls.some((c) => c.input.Bucket === authority)).toBe(true);
  }
});

it.each([
  ["epoch", "after recovery"],
  ["replacement", "different approver"],
  ["wrong key", "not enrolled at installation"],
  ["local only", "does not include a shared settings receipt"],
] as const)("skips shared restoration for %s while leaving ordinary removal available", async (mode, why) => {
  const f = await fixture(mode);
  const writes = vi.fn();
  const files = memoryNamesIo(new Map([["/journal/" + baselineFile(scope.install), { text: f.text, mode: 0o600 }]]));
  const pending = sharedRemoval({ journalDir: "/journal", namesIo: files }, scope, hub, f.binding, {
    aws: f.aws,
    seq: 1,
    genesis: f.binding.genesis,
    cluster: "demo",
    required: true,
    beforeWrite: writes,
    print: vi.fn(),
  });
  await expect(pending).resolves.toMatchObject({ notice: expect.stringContaining(why) });
  const removal = await pending;
  expect(await removal?.guard(step)).toBeNull();
  expect(
    await removal?.restoreBootstrap({ ...step, action: "remove_namespaced_objects", target: "wardensec" }),
  ).toBeNull();
  expect((await removal?.readback())?.join(" ")).toContain("Shared settings restoration skipped");
  expect(writes).not.toHaveBeenCalled();
});
it("does not accept an opt-out for a tampered local receipt", async () => {
  const f = await fixture();
  const files = memoryNamesIo(
    new Map([["/journal/" + baselineFile(scope.install), { text: f.text.replace("vpce-0", "vpce-1"), mode: 0o600 }]]),
  );
  await expect(
    sharedRemoval({ journalDir: "/journal", namesIo: files, skipRestoration: true }, scope, hub, f.binding, {
      aws: f.aws,
      seq: 1,
      genesis: f.binding.genesis,
      cluster: "demo",
      required: true,
      beforeWrite: vi.fn(),
      print: vi.fn(),
    }),
  ).rejects.toThrow("could not be verified against");
});
