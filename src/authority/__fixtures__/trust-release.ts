// Test-only: one release as the release bucket holds it, for the trust-facts reader and every folder that calls it
// release.txt under its own hash, release.json and params.json by content address, the stock manifest naming
// release.json, and the gate's derivation under gate/derived/. Genesis on a Ledger names this release, so a folder
// running it judges `install.params` by its params.json. Test values only.

import { createHash } from "node:crypto";
import { sampleManifest } from "../../release/__fixtures__/release.js";
import { manifestText } from "../../release/manifest.js";
import { releaseText } from "../../release/text.js";
import { type Key, keeperId, Ledger, newKey, ORIGIN, type Placed, RP_ID } from "../../testing/authority-ledger.js";
import { lockRow } from "../kernel/classes.js";
import type { FoldState } from "../kernel/fold.js";
import type { GuardHashes } from "../kernel/trust.js";
import type { ReleaseObjects } from "../trust-facts.js";

const hex = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const bytesOf = (s: string) => new Uint8Array(Buffer.from(s, "utf8"));

// The guards a release.json carries are its guarded files' own hashes, as release.txt's file lines name them (and the
// empty hash for the enclave the launch release does not ship): the release binds them, so the fixture's are the
// sample's.
export const FIXTURE_GUARDS: GuardHashes = Object.freeze({ ...sampleManifest().guards });
export const FIXTURE_KERNEL = "b".repeat(64);

const entry = (effect: string) => ({
  class: "keeper",
  effect,
  because: "Why this parameter has this class.",
  public: true,
});
export const FIXTURE_PARAMS = bytesOf(
  `${JSON.stringify({
    v: 1,
    widening: ["AlertEmail"],
    time_boxed: [],
    never_replace: {},
    templates: { "wardensec-hub.yaml": { AlertEmail: entry("widens"), ScanHours: entry("louder") } },
  })}\n`,
);
export const FIXTURE_PARAMS_SHA = hex(FIXTURE_PARAMS);

/** release.txt, release.json (carrying `guards` unless told not to) and their hashes, params.json's hash bound in. */
export function fixtureRelease(o: { guards?: GuardHashes | null; pack?: Uint8Array } = {}) {
  const m = sampleManifest();
  (m.files["params.json"] as { sha256: string }).sha256 = FIXTURE_PARAMS_SHA;
  // a release that carries a vendor rule pack names it with its real hash and size.
  if (o.pack !== undefined)
    m.files["rulepack.json"] = { sha256: hex(o.pack), bytes: o.pack.length, delivery: ["bucket"] };
  m.params_sha256 = FIXTURE_PARAMS_SHA;
  const text = new Uint8Array(Buffer.from(releaseText(manifestText(m)), "latin1"));
  const guards = o.guards === undefined ? FIXTURE_GUARDS : o.guards;
  const json = bytesOf(JSON.stringify(guards === null ? { ...m, guards: undefined } : { ...m, guards }));
  return { manifest: m, text, json, release_sha256: hex(text), json_sha256: hex(json) };
}

/** A derived manifest (the kernel's form) for `release`, as the gate stores it. */
export function derivedBytes(release: string, capabilities: readonly string[] = []): Uint8Array {
  return bytesOf(
    JSON.stringify({
      v: 1,
      release_sha256: release,
      capabilities: [...capabilities],
      detection: ["scenario silence-01"],
      schema_writes: { authority: 1, config: 1, ledger: 1, state: 1 },
      declared: {
        capabilities_sha256: "c".repeat(64),
        capabilities_defend_sha256: "d".repeat(64),
        detection_sha256: "e".repeat(64),
      },
      declared_agrees: true,
    }),
  );
}

/** The release bucket in memory: keys to bytes and LastModified, with every get and list counted. */
export class MemoryReleaseObjects implements ReleaseObjects {
  readonly objects = new Map<string, { bytes: Uint8Array; lm: number }>();
  gets = 0;
  lists = 0;
  fail: ((key: string) => boolean) | null = null;
  put(key: string, bytes: Uint8Array, lm = 0): this {
    this.objects.set(key, { bytes, lm });
    return this;
  }
  async get(key: string): Promise<Uint8Array | null> {
    await Promise.resolve();
    this.gets++;
    if (this.fail?.(key) === true) throw new Error("AccessDenied");
    return this.objects.get(key)?.bytes ?? null;
  }
  async list(prefix: string): Promise<readonly { readonly key: string; readonly lm: number }[]> {
    await Promise.resolve();
    this.lists++;
    if (this.fail?.(prefix) === true) throw new Error("AccessDenied");
    return [...this.objects].filter(([k]) => k.startsWith(prefix)).map(([key, v]) => ({ key, lm: v.lm }));
  }
}

/** The bucket holding the fixture release whole: release.txt, release.json, the stock, params.json, its derivation. */
export function fixtureObjects(
  o: { params?: boolean; derived?: boolean; guards?: GuardHashes | null; pack?: Uint8Array } = {},
) {
  const r = fixtureRelease({
    ...(o.guards === undefined ? {} : { guards: o.guards }),
    ...(o.pack === undefined ? {} : { pack: o.pack }),
  });
  const store = new MemoryReleaseObjects()
    .put(`sha256/${r.release_sha256}`, r.text)
    .put(`sha256/${r.json_sha256}`, r.json)
    .put(`stock/${r.release_sha256}.txt`, bytesOf(`json sha256:${r.json_sha256}\n`));
  if (o.params !== false) store.put(`sha256/${FIXTURE_PARAMS_SHA}`, FIXTURE_PARAMS);
  if (o.pack !== undefined) store.put(`sha256/${hex(o.pack)}`, o.pack);
  if (o.derived !== false) store.put(`gate/derived/${r.release_sha256}.json`, derivedBytes(r.release_sha256), 1);
  return { store, release: r, running: { release_sha256: r.release_sha256, kernel_sha256: FIXTURE_KERNEL } };
}

const K1 = keeperId(1);

/** Genesis alone, naming the fixture release with AlertEmail signed. */
export function foundedLedger(account?: string, instance?: string): { L: Ledger; key: Key } {
  const r = fixtureRelease();
  const L = new Ledger(account, instance);
  const key = newKey(K1);
  L.genesis([key], undefined, {
    install: {
      signing_rp_id: RP_ID,
      signing_origin: ORIGIN,
      console_origin: "https://console.wd.example.test",
      authority_bucket: L.bucket,
      release: { version: "1.4.2", release_sha256: r.release_sha256, kernel_sha256: FIXTURE_KERNEL, seq: 15 },
      params: [{ stack: "hub", name: "AlertEmail", value_sha256: "0".repeat(64), shown: "" }],
      accepted_gaps: [],
    },
  });
  return { L, key };
}

/** The founded ledger, then a widening `install.params` on AlertEmail signed on the fixture release. */
export function fixtureLedger(account?: string, instance?: string): { L: Ledger; key: Key; params: Placed } {
  const { L, key } = foundedLedger(account, instance);
  const params = L.put(
    "install.params",
    K1,
    {
      release_sha256: fixtureRelease().release_sha256,
      changes: [
        {
          stack: "hub",
          name: "AlertEmail",
          before_sha256: "0".repeat(64),
          after_sha256: "1".repeat(64),
          shown: null,
          effect: "widens",
        },
      ],
      expires: null,
    },
    { key },
  );
  return { L, key, params };
}

/** What every folder must agree on for the fixture: the record's outcome and the running release's trust. */
export function trustOutcome(s: FoldState, p: Placed) {
  const d = s.decisions.find((x) => x.body_sha256 === p.body_sha256);
  return {
    status: s.status,
    // The class and the lock are what the trust facts decide; whether it has matured yet is the folder's clock.
    decision: d === undefined ? null : { cls: d.cls, lock_s: d.lock_s },
    refused: s.refused.find((x) => x.body_sha256 === p.body_sha256)?.reason ?? null,
  };
}

/** The fixture's outcome in every folder that passes the trust facts: the widening change is judged, root, locked. */
export const FIXTURE_OUTCOME = Object.freeze({
  status: "folded",
  decision: { cls: "root", lock_s: lockRow("root").solo_lock_s },
  refused: null,
});
