export const ALERT_SLOTS = 4;
export const NOTICE_SLOTS = 8;

/** Preserve occupied slots because SNS can reuse an endpoint ARN across resources. Deleting its old slot could also delete the subscription. */
export function slotted(wanted: readonly string[], live: string | undefined, slots: number): string | null {
  if (wanted.length > slots) return null;
  const want = new Set(wanted);
  const out: string[] = Array.from({ length: slots }, () => "");
  const placed = new Set<string>();
  for (const [i, raw] of (live ?? "").split(",").slice(0, slots).entries()) {
    const a = raw.trim().toLowerCase();
    if (want.has(a) && !placed.has(a)) {
      out[i] = a;
      placed.add(a);
    }
  }
  for (const a of wanted) {
    if (placed.has(a)) continue;
    const free = out.indexOf("");
    if (free < 0) return null;
    out[free] = a;
    placed.add(a);
  }
  while (out.length > 0 && out[out.length - 1] === "") out.pop();
  return out.join(",");
}
