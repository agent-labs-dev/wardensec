import type { Now } from "../authority/kernel/clock.js";
import type { FoldInput, FoldState } from "../authority/kernel/fold.js";
import { classicalLicenseKeys, type LicenseKey, type LicenseKeyListResult } from "../authority/kernel/license.js";
import type { LicenseStatus } from "../authority/kernel/licstate.js";
import { builtInLicenseKeys, usableLicenseKeys } from "../authority/kernel/licstate.js";
import { meetTrust, ownTrust, resolveTrust, TRUST_FILES, trustHashes } from "../authority/kernel/trust.js";
import type { CommandName } from "../cli/args.js";
import { effectiveLicenseKeys, evaluateLicense, type LicenseRead, type LicenseSource } from "./boot.js";

// (3.17; decision 2): one licence read over the authority fold, for the CLI boot line and the console's Settings >
// Licence, pill and /defend strip alike.

/** One fold of the ledger: what the fold was given, what it made of it, and the time it was judged at. */
export interface FoldRead {
  readonly input: FoldInput;
  readonly state: FoldState;
  readonly now: Now;
}

const NO_GENESIS = "000000000000";

/**
 * The licence keys the ledger has adopted, as the fold met them with this release's own. When the ledger has named
 * trust files this release cannot read, only the legacy fallback applies. Undefined uses the running release's list.
 */
export function adoptedLicenseKeys(r: Pick<FoldRead, "input" | "state">): LicenseKeyListResult | undefined {
  const adopted = r.state.trust.adopted;
  if (adopted === null || adopted.trust === null) return undefined;
  const own = ownTrust(r.input.trust.models);
  const hashes = trustHashes(own);
  if (hashes !== null && TRUST_FILES.every((f) => adopted.trust?.[f] === hashes[f])) return undefined;
  const set = resolveTrust(adopted.trust, own);
  if (set === null) return classicalLicenseKeys(builtInLicenseKeys());
  return meetTrust(set, own)?.view.license_keys;
}

/** The licence read a fold gives, for the boot and the console. */
export function licenseReadOf(r: FoldRead): LicenseRead {
  const adopted = adoptedLicenseKeys(r);
  return {
    installed: r.state.licenses,
    binding: {
      genesis_hub_account_id: r.state.install?.hub_account_id ?? NO_GENESIS,
      sts_account_id: r.input.sts_account_id,
    },
    now: r.now,
    ...(adopted === undefined ? {} : { adopted_keys: adopted }),
  };
}

/** The boot's source over an entry's fold: null when the entry has none to read. */
export function foldLicenseSource(read: (entry: CommandName) => Promise<FoldRead | null>): LicenseSource {
  return async (entry) => {
    const r = await read(entry);
    return r === null ? null : licenseReadOf(r);
  };
}

/** What the console shows a licence from: the status, the time it was judged at and the keys it was judged against. */
export interface LicenseView {
  readonly status: LicenseStatus;
  readonly now: Now;
  readonly keys: readonly LicenseKey[] | null;
}

/** The console's licence view of a fold, judged exactly as the boot judges it. */
export function licenseViewOf(r: FoldRead): LicenseView {
  const read = licenseReadOf(r);
  return {
    status: evaluateLicense(read).status,
    now: read.now,
    keys: usableLicenseKeys(effectiveLicenseKeys(read.adopted_keys)),
  };
}
