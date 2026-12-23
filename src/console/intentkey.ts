import { randomBytes } from "node:crypto";
import { logId } from "../obs/fields.js";
import type { ObsLog } from "../obs/log.js";
import { isStateError, StateError } from "../state/errors.js";
import type { ConsoleIntentKey, StateStore } from "../state/s3.js";
import { INTENT_KEY_BYTES, IntentSigner } from "./intent.js";

// The one intent key of an install, read at boot by every console replica from
// s3://<state>/wardensec/<install id>/console/intent-key.json.

export interface IntentKeyOutcome {
  signer: IntentSigner;
  // How this replica came by the key: it read one that was already there, wrote the first, or lost the race to write it
  // and adopted the winner's.
  source: "read" | "written" | "adopted";
}

function signerFor(record: ConsoleIntentKey): IntentSigner {
  const key = Buffer.from(record.key, "base64");
  if (key.length !== INTENT_KEY_BYTES) {
    throw new StateError("STATE_OBJECT_INVALID", `the intent key is ${key.length} bytes, not ${INTENT_KEY_BYTES}`);
  }
  return new IntentSigner(key);
}

// The boot line it leaves carries the key id, which is a truncated hash and names nothing, and how this replica came by
// the key.
export async function loadIntentKey(state: StateStore, now: Date, log: ObsLog): Promise<IntentKeyOutcome> {
  const outcome = await read(state, now);
  log.info("console.intent_key", { intent_key: logId("key_id", outcome.signer.keyId), source: outcome.source });
  return outcome;
}

async function read(state: StateStore, now: Date): Promise<IntentKeyOutcome> {
  const existing = await state.getConsoleIntentKey();
  if (existing !== null) return { signer: signerFor(existing), source: "read" };
  const record: ConsoleIntentKey = {
    v: 1,
    created: now.toISOString(),
    key: randomBytes(INTENT_KEY_BYTES).toString("base64"),
  };
  try {
    await state.putConsoleIntentKey(record);
  } catch (e) {
    // Another replica wrote it between the read and the write. Its key is the install's; this one's random bytes are
    // dropped unused.
    if (!isStateError(e, "STATE_PRECONDITION_FAILED")) throw e;
    const won = await state.getConsoleIntentKey();
    if (won === null) {
      throw new StateError("STATE_OBJECT_INVALID", "the intent key was written by another replica and is not readable");
    }
    return { signer: signerFor(won), source: "adopted" };
  }
  return { signer: signerFor(record), source: "written" };
}
