const MARKER = /^<!-- (\/?hosting):(ecs|eks) -->$/;

export function runbookMarkdown(markdown: string, hosting: "ecs" | "eks"): string | null {
  const visible = [];
  let scope: string | undefined;
  let skipClusterStep = false;
  for (const line of markdown.split("\n")) {
    if (hosting === "ecs" && /^\d+\. `warden cluster preflight\b/.test(line)) {
      skipClusterStep = true;
      continue;
    }
    if (skipClusterStep && /^\s+/.test(line)) continue;
    skipClusterStep = false;
    if (!/^<!--\s*\/?hosting\b/.test(line.trim())) {
      if (scope === undefined || scope === hosting) visible.push(line);
      continue;
    }
    const marker = MARKER.exec(line.trim());
    if (marker === null) throw new Error(`invalid runbook hosting marker: ${line}`);
    if (marker[1] === "/hosting") {
      if (scope !== marker[2]) throw new Error(`unmatched runbook hosting marker: ${line}`);
      scope = undefined;
    } else {
      if (scope !== undefined) throw new Error(`nested runbook hosting marker: ${line}`);
      scope = marker[2];
    }
  }
  if (scope !== undefined) throw new Error(`unclosed runbook hosting section: ${scope}`);
  const result = visible.join("\n");
  return result.trim() === "" ? null : result;
}
