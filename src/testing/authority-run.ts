// Test-only seams for running the scanner's authority step over an in-memory ledger (testing/authority-ledger.ts): the
// reader's sources over a Ledger, an in-memory state store for the last known good, and licenses signed with a test key
// a test installs in place of the shipped list.
import { setupCommitment } from "../authority/kernel/genesis.js";
import type { HubVersion, MailboxObject } from "../authority/kernel/walk.js";
import {
  type CheckpointSource,
  GENESIS_TAG,
  type HubSource,
  type ListedObject,
  type MailboxSource,
  RECOVERY_TAG,
  type TagSource,
} from "../authority/read.js";
import type { AuthoritySources } from "../run/authority.js";
import type { StateStore } from "../state/index.js";
import { type Ledger, SETUP_CODE } from "./authority-ledger.js";

/** How a source answers: as the ledger stands, refused, or (tags only) carrying another setup code's commitment. */
export interface LedgerFaults {
  hub?: "fail";
  mailbox?: "fail" | "absent";
  tags?: "fail" | { readonly genesis: string };
}

const listed = (x: HubVersion | MailboxObject): ListedObject => ({
  key: x.key,
  version_id: x.version_id,
  lm: x.lm,
  size: x.size,
  etag: x.etag,
  storage_class: x.storage_class,
  delete_marker: "delete_marker" in x ? x.delete_marker : false,
});

/** The reader's sources over a Ledger, read live: what the ledger holds when the fold lists it. */
export function ledgerSources(
  L: Ledger,
  faults: () => LedgerFaults = () => ({}),
): (s: AbortSignal) => AuthoritySources {
  return () => {
    const hub: HubSource = {
      listVersions: async () => {
        await Promise.resolve();
        if (faults().hub === "fail") throw new Error("AccessDenied");
        return { objects: L.hub.map(listed), next: null };
      },
      getObject: async (key, version_id) => {
        await Promise.resolve();
        const v = L.hub.find((x) => x.key === key && x.version_id === version_id && !x.delete_marker);
        if (v?.bytes == null) throw new Error("NoSuchVersion");
        return { bytes: v.bytes };
      },
    };
    const mailbox: MailboxSource | null =
      faults().mailbox === "absent"
        ? null
        : {
            list: async () => {
              await Promise.resolve();
              if (faults().mailbox === "fail") throw new Error("AccessDenied");
              return { objects: L.mailbox.map(listed), next: null };
            },
            getObject: async (key, version_id) => {
              await Promise.resolve();
              const v = L.mailbox.find((x) => x.key === key && x.version_id === version_id);
              if (v?.bytes == null) throw new Error("NoSuchVersion");
              return { bytes: v.bytes };
            },
          };
    const tags: TagSource = {
      roleTags: async () => {
        await Promise.resolve();
        const f = faults().tags;
        if (f === "fail") throw new Error("AccessDenied");
        const genesis = typeof f === "object" ? f.genesis : (setupCommitment(SETUP_CODE) as string);
        return { [GENESIS_TAG]: genesis, ...(L.recovery === null ? {} : { [RECOVERY_TAG]: L.recovery }) };
      },
    };
    const checkpoint: CheckpointSource = { newest: () => Promise.resolve(L.checkpoint) };
    return { hub, mailbox, tags, checkpoint };
  };
}

/** A state store holding only what the authority step writes (its last known good). */
export function memoryStore(instance: string): StateStore & { readonly objects: Map<string, Uint8Array> } {
  const objects = new Map<string, Uint8Array>();
  return {
    objects,
    scope: { instance_id: instance, profile: "full" },
    getBytes: (key: string) => Promise.resolve(objects.get(key) ?? null),
    putBytes: (key: string, bytes: Uint8Array) => {
      objects.set(key, bytes);
      return Promise.resolve();
    },
  } as unknown as StateStore & { readonly objects: Map<string, Uint8Array> };
}

export { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "./license-keys.js";
