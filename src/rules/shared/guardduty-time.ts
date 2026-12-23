import type { EvidenceRecord } from "../../model/index.js";

export interface NativeWindow {
  from: number;
  to: number;
}

export function observationWindow(from: unknown, to: unknown): NativeWindow | null {
  const start = typeof from === "string" ? Date.parse(from) : Number.NaN;
  const end = typeof to === "string" ? Date.parse(to) : Number.NaN;
  return Number.isFinite(start) && Number.isFinite(end) && start <= end ? { from: start, to: end } : null;
}

// UpdatedAt is a provider record rewrite, not activity. It cannot make an old import overlap today's sensor read.
export function guardDutyWindow(record: EvidenceRecord): NativeWindow | null {
  const service = record.volatile.Service;
  if (typeof service !== "object" || service === null || Array.isArray(service)) return null;
  return observationWindow(service.EventFirstSeen ?? service.EventLastSeen, service.EventLastSeen);
}

export function windowsOverlap(a: NativeWindow, b: NativeWindow): boolean {
  return a.from <= b.to && b.from <= a.to;
}
