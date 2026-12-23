import { type LocalClocks, TrustedClock } from "../time/trusted.js";

/** Sample a fresh service clock at the end of every ledger read, including the read at send time. */
export async function trustedLedgerBounds(
  identity: () => Promise<{ account: string; date: Date }>,
  account: string,
  clocks?: LocalClocks,
) {
  const clock = new TrustedClock(clocks);
  const sent = clock.sent();
  const answer = await identity();
  if (answer.account !== account || !clock.observe("sts", answer.date.toUTCString(), sent))
    throw new Error("the ledger clock could not be verified");
  const reading = clock.reading();
  if (reading.aws_ms === null) throw new Error("the ledger clock has no usable AWS anchor");
  return reading.now;
}
