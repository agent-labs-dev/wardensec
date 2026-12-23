import { consoleHostnameFor } from "../model/hostnames.js";
import { alertRoutesReadback } from "./alert-routes.js";
import { type Answers, expertChoices, ownerEmailOf } from "./answers.js";
import { finalCard } from "./card.js";
import { finishedLine, type Walk } from "./walk.js";

/**
 * The interactive walk's last screen. Each alert topic is read back as `setup go` reads it at completion, so a
 * topic still awaiting confirmation is named, never called confirmed.
 */
export async function closingLines(
  walk: Walk,
  answers: Answers,
  hub: { commitment?: string; firstFullScanDue?: number },
  alerts: Parameters<typeof alertRoutesReadback>[0],
): Promise<string[]> {
  // A step that does not apply yet (Defend off, no recovery needed) leaves the install finished, and is named as such.
  const finished = walk.lines.every((l) => l.state === "done" || l.state === "skipped" || l.state === "inactive");
  if (!finished) return ["", finishedLine(walk)];
  return [
    "",
    finishedLine(walk),
    "",
    ...finalCard({
      consoleHostname: consoleHostnameFor(answers.zone),
      ownerEmail: ownerEmailOf(answers),
      carried: expertChoices(answers),
      ...(await alertRoutesReadback(alerts)),
      ...hub,
    }),
  ];
}
