import { randomUUID } from "node:crypto";
import {
  nonFuseAttachments,
  WINDOW_TAG_PREFIX,
  WindowJournalHold,
  type WindowPort,
} from "../../install/deploy-window.js";
import type { SerialWriterJournal } from "../../install/journal-window-port.js";
import {
  type SerialBaseUpdate,
  type SerialBaseUpdateRequest,
  type SerialHead,
  serialJournalIdle,
} from "../../install/window-journal.js";

type Journal = SerialWriterJournal;

async function idleInventory(raw: WindowPort) {
  const [tags, managed, inline] = await Promise.all([raw.roleTags(), raw.attachedPolicies(), raw.inlinePolicies()]);
  if (
    Object.keys(tags).some((key) => key.startsWith(WINDOW_TAG_PREFIX)) ||
    (await nonFuseAttachments(raw, managed, tags)).length !== 0 ||
    inline.length !== 0
  )
    throw new WindowJournalHold("The deploy role still has a window tag or a grant.");
}

export async function reserveSerialBaseUpdate(
  raw: WindowPort,
  journal: Journal,
  verify: (head: SerialHead) => Promise<void>,
  request: SerialBaseUpdateRequest,
) {
  const head = await journal.read();
  if (raw.roleGeneration !== "2" || !head || !serialJournalIdle(head.state) || head.state.baseUpdate)
    throw new WindowJournalHold("The serial deploy journal is held or already reserved for a base update.");
  await verify(head);
  await idleInventory(raw);
  const reserved = await journal.replace(head, {
    ...head.state,
    baseUpdate: { id: randomUUID(), ...request },
  });
  const release = async () => {
    const seen = await journal.current(reserved);
    await verify(seen);
    const { baseUpdate: _reservation, ...idle } = seen.state;
    await journal.replace(seen, idle);
  };
  return { check: () => checkSerialReservation(raw, journal, verify, reserved), release };
}

async function checkSerialReservation(
  raw: WindowPort,
  journal: Journal,
  verify: (head: SerialHead) => Promise<void>,
  reserved: SerialHead,
) {
  const seen = await journal.current(reserved);
  await verify(seen);
  await idleInventory(raw);
  await journal.current(seen);
}

/** A later invocation can release a previous reservation only on its own exact terminal readback. */
export async function reconcileSerialBaseUpdate(
  raw: WindowPort,
  journal: Journal,
  verify: (head: SerialHead) => Promise<void>,
  terminal: (request: SerialBaseUpdate, current: () => Promise<void>, fence: () => Promise<void>) => Promise<boolean>,
) {
  const head = await journal.read();
  if (!head) throw new WindowJournalHold("The base update could not verify the deploy journal.");
  const { baseUpdate, ...idle } = head.state;
  if (!baseUpdate) return;
  await verify(head);
  let reserved: SerialHead = head;
  const current = () => checkSerialReservation(raw, journal, verify, reserved);
  const fence = async () => {
    await current();
    reserved = await journal.replace(reserved, reserved.state);
  };
  if (!(await terminal(baseUpdate, current, fence)))
    throw new WindowJournalHold("An earlier base update still holds the deploy journal.");
  await verify(await journal.current(reserved));
  await journal.replace(reserved, idle);
}
