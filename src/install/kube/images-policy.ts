// The live images policy (wardensec-images) as the install service reads it (the gate's `kube.admission`), and
// whether it is narrowed to one release: the state A11's last pass, or an adoption's narrow, writes.

/** The ServiceAccounts the chart runs workloads under; the render's images policy holds a list for each. */
export const ADMITTED_SERVICE_ACCOUNTS = ["wardensec", "wardensec-console", "wardensec-egress"] as const;

export type ImagesPolicyRead =
  | { readonly read: true; readonly policy: "absent" }
  | { readonly read: true; readonly policy: "foreign"; readonly detail?: string }
  | {
      readonly read: true;
      readonly policy: "present";
      readonly lists: readonly { readonly service_account: string; readonly refs: readonly string[] }[];
    }
  | { readonly read: false; readonly why: string };

/** This release's image: its signed index digest, and, for an install-owned repository, the full reference. */
export interface ReleaseImage {
  readonly index: string;
  readonly imageRef?: string;
}

/** `unread`: the policy itself was not read, so whether it is narrowed is unknown. */
export type Narrowed =
  | { readonly narrowed: true }
  | { readonly narrowed: false; readonly why: string; readonly unread: boolean };

const short = (ref: string) => {
  const digest = /sha256:([0-9a-f]{8})[0-9a-f]{56}$/.exec(ref)?.[1];
  return digest === undefined ? "an unknown image" : `sha256:${digest}`;
};

/**
 * Narrowed: every list of the live policy admits exactly this release's image and nothing else, and each of the
 * chart's ServiceAccounts has its list. Otherwise why not, in plain words; an unread policy is never narrowed.
 */
export function narrowedTo(read: ImagesPolicyRead, release: ReleaseImage): Narrowed {
  const not = (why: string): Narrowed => ({ narrowed: false, why, unread: false });
  if (!read.read) return { narrowed: false, why: `the images policy was not read: ${read.why}`, unread: true };
  if (read.policy !== "present") {
    return not(
      read.policy === "absent"
        ? "the cluster holds no images policy (wardensec-images)"
        : (read.detail ?? "the images policy (wardensec-images) is not one the install service writes"),
    );
  }
  const ours = (ref: string) =>
    release.imageRef !== undefined ? ref === release.imageRef : ref.endsWith(`@${release.index}`);
  const { lists } = read;
  const missing = ADMITTED_SERVICE_ACCOUNTS.find((sa) => !lists.some((l) => l.service_account === sa));
  if (missing !== undefined) return not(`the images policy holds no list for the ${missing} service account`);
  for (const { service_account, refs } of lists) {
    const other = refs.find((r) => !ours(r));
    if (other !== undefined) {
      return not(
        `the images policy still admits ${short(other)} for the ${service_account} service account besides this release's image`,
      );
    }
    if (refs.length !== 1) return not(`the images policy does not admit this release's image for ${service_account}`);
  }
  return { narrowed: true };
}
