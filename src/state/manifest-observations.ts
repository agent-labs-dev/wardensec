import { classifyAwsError, tokenOf } from "../collectors/aws/errors.js";
import { ReceiptBuilder } from "../collectors/receipt.js";
import type { SnapshotManifest } from "../model/manifest.js";
import { isStateError } from "./errors.js";

/** Keep the manifest usable when its separate diagnostics could not be read. */
export function unreadManifestObservations(manifest: SnapshotManifest, error: unknown): SnapshotManifest {
  const fault = classifyAwsError(error);
  const cause = isStateError(error) ? tokenOf(error.code) : fault.code;
  const account = manifest.coverage.receipts[0]?.account ?? manifest.coverage.accounts[0];
  if (account === undefined) return { ...manifest, observations_unread: cause };
  const failure = new ReceiptBuilder("selfcheck", { account, region: manifest.sts_region });
  failure.error("s3:GetObject", cause);
  failure.fail(
    fault.cls === "AccessDenied" || fault.cls === "Timeout" || fault.cls === "Throttled" ? fault.cls : "ReadFailed",
  );
  return {
    ...manifest,
    observations_unread: cause,
    coverage: {
      ...manifest.coverage,
      receipts: [
        ...manifest.coverage.receipts,
        {
          ...failure.finish(),
          read_observations: [{ subject: "receipt_observations", status: "unread", cause }],
        },
      ],
    },
  };
}
