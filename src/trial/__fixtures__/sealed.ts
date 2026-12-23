import { summarizeLedger } from "../receipts.js";
import { fixture, timestamp } from "./snapshot.js";

export function sealedFixture() {
  const run = `wd-trial-${"b".repeat(32)}`;
  const transcript = "c".repeat(128);
  const { report, evidence } = fixture();
  const attempts = report.attempts.map((row) => ({ ...row, run }));
  const localRefusals = report.localRefusals.map((row) => ({ ...row, run }));
  const ledger = summarizeLedger(attempts, localRefusals);
  const bytes = Buffer.from(JSON.stringify({ ...report, attempts, localRefusals }));
  const body = {
    run,
    transcript,
    snapshot: {
      version: 1,
      savedAt: timestamp,
      retained: false,
      scope: report.scope,
      ledger,
      report: bytes.toString("base64"),
    },
  };
  return { body, bytes, evidence: { ...evidence, ledger } };
}
