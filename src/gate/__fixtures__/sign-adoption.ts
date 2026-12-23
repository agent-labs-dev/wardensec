import { createHash } from "node:crypto";
import { TRUST_PATH_FILES } from "../../authority/kernel/kinds/release-adopt.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { ownTrust, trustHashes } from "../../authority/kernel/trust.js";
import { DAY, keeperId } from "../../testing/authority-ledger.js";
import type { HeadWorld } from "./head-world.js";
import { A, B } from "./stocked.js";

const sha = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");

export function signAdoption(w: HeadWorld, next: HeadWorld["rel"], from = w.rel, commitment?: string) {
  const file = (name: string) => (next.m.files[name] as { sha256: string } | undefined)?.sha256 ?? sha(name);
  const m = next.m as unknown as Record<string, unknown>;
  const record = w.L.put(
    "release.adopt",
    keeperId(1),
    {
      version: next.m.release.slice(1),
      release_sha256: next.sha,
      kernel_sha256: file("authority-kernel.js"),
      trust: trustHashes(ownTrust()) as Json,
      seq: next.m.seq,
      root_serial: 2,
      counted_kids: [A.kid, B.kid].sort(),
      capabilities_sha256: String(m.capabilities_sha256 ?? sha("c")),
      capabilities_defend_sha256: String(m.capabilities_defend_sha256 ?? sha("d")),
      detection_sha256: String(m.detection_sha256 ?? sha("e")),
      params_sha256: file("params.json"),
      derived_sha256: w.putAdoptionDerivation(next),
      trust_paths: Object.fromEntries(TRUST_PATH_FILES.map((f) => [f, file(f)])),
      capability_delta: [],
      detection_delta: [],
      source_delta_sha256: sha("source"),
      ...(commitment ? { deployment_intents_sha256: commitment } : {}),
      from: { version: from.m.release.slice(1), seq: from.m.seq, release_sha256: from.sha },
      rollback: next.m.seq < from.m.seq,
      below_floor: false,
    },
    { key: w.k },
  );
  w.L.wait(3 * DAY + 600_000);
  w.syncLedger();
  return record;
}
