// A principal's silencing calls are a finding each up to a bound; past it, the rest of its burst is one finding, so the
// alarm is raised every time and the board stays bounded.
export const PER_CALL_MAX = 10;
export const MORE = "more";

export class PerCallKeys {
  private readonly calls = new Map<string, Set<string>>();

  key(base: string, call: string): string {
    let seen = this.calls.get(base);
    if (seen === undefined) {
      seen = new Set();
      this.calls.set(base, seen);
    }
    if (seen.has(call)) return call;
    if (seen.size >= PER_CALL_MAX) return MORE;
    seen.add(call);
    return call;
  }
}
