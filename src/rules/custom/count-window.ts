// The customer rules' count window: a window object of its own. A rule that would pass either does not evict anything
// and does not drop the new group quietly: the group is refused, the rule is marked full for the rest of the cycle
// (UNOBSERVED, CUSTOM_WINDOW_FULL) and every other rule goes on.

export const CUSTOM_WINDOW_CAPS = Object.freeze({ perRule: 10_000, total: 50_000 });
export const CUSTOM_WINDOW_MAX_MINUTES = 60;
const MINUTE_MS = 60_000;
const MARK_TTL_MS = 24 * 60 * MINUTE_MS;
const GROUP = /^(?:[0-9a-f]{32}|\d{12})$/;

interface Group {
  // minute index → events counted in it
  readonly buckets: Map<number, number>;
  newest: number;
  /** End minutes of reported windows. Like the buckets these cover at most one hour. */
  readonly reported: Set<number>;
  // When a first_time mark was set on this group (a mark lives a day: the next sweep's baseline carries it from then).
  markedAt: number | null;
}

export class CustomWindow {
  private readonly rules = new Map<string, Map<string, Group>>();
  private readonly full = new Set<string>();
  private groups = 0;

  /** True when `rule` has overflowed this cycle: it is UNOBSERVED until the next cycle starts. */
  isFull(rule: string): boolean {
    return this.full.has(rule);
  }

  /** The rules that overflowed this cycle, sorted. */
  fullRules(): readonly string[] {
    return [...this.full].sort();
  }

  /** A new cycle: overflow flags clear; the groups stay (they are the rule's memory across cycles). */
  startCycle(): void {
    this.full.clear();
  }

  private group(rule: string, key: string): Group | "full" | null {
    if (!GROUP.test(key)) return null;
    let g = this.rules.get(rule);
    if (g === undefined) {
      g = new Map();
      this.rules.set(rule, g);
    }
    const known = g.get(key);
    if (known !== undefined) return known;
    if (g.size >= CUSTOM_WINDOW_CAPS.perRule || this.groups >= CUSTOM_WINDOW_CAPS.total) {
      this.full.add(rule);
      return "full";
    }
    const fresh: Group = { buckets: new Map(), newest: -Infinity, reported: new Set(), markedAt: null };
    g.set(key, fresh);
    this.groups++;
    return fresh;
  }

  /**
   * Count the fullest interval of the requested width containing this event. A late event may complete
   * a burst ending at a later minute. With a threshold, suppress another report in the same window.
   */
  count(rule: string, groupKey: string, at: number, withinMinutes: number, threshold?: number): number | "full" | null {
    if (!Number.isFinite(at) || !Number.isInteger(withinMinutes)) return null;
    const span = Math.min(Math.max(withinMinutes, 1), CUSTOM_WINDOW_MAX_MINUTES);
    const g = this.group(rule, groupKey);
    if (g === null || g === "full") return g;
    const minute = Math.floor(at / MINUTE_MS);
    g.newest = Math.max(g.newest, minute);
    const floor = g.newest - CUSTOM_WINDOW_MAX_MINUTES;
    if (minute <= floor) return null;
    g.buckets.set(minute, (g.buckets.get(minute) ?? 0) + 1);
    let n = 0;
    for (const [m, c] of g.buckets) {
      if (m <= floor) {
        g.buckets.delete(m);
        g.reported.delete(m);
      } else if (m > minute - span && m <= minute) n += c;
    }
    // Bound the search before choosing a peak. A denser, already reported window must
    // not mask a separate burst completed by a late arrival.
    let earliest = minute;
    let latest = Math.min(g.newest, minute + span - 1);
    if (threshold !== undefined) {
      for (const end of g.reported) {
        if (end >= minute) latest = Math.min(latest, end - span);
        else earliest = Math.max(earliest, end + span);
      }
      // Keep a growing burst aligned with its latest call while the window still
      // contains every original call. This leaves earlier disjoint windows available.
      if (minute === g.newest && earliest > minute && n >= threshold) {
        const end = earliest - span;
        for (const m of g.buckets.keys()) if (m > end - span && m <= minute - span) return null;
        g.reported.delete(end);
        g.reported.add(minute);
        return null;
      }
    }
    let peak = 0;
    let end = minute;
    for (let m = minute; m <= latest; m++) {
      if (m > minute) n += (g.buckets.get(m) ?? 0) - (g.buckets.get(m - span) ?? 0);
      if (m >= earliest && n > peak && g.buckets.has(m)) {
        peak = n;
        end = m;
      }
    }
    if (peak === 0) return null;
    if (threshold !== undefined && peak >= threshold) g.reported.add(end);
    return peak;
  }

  /** Mark `groupKey` for `rule`; true when it was not already marked, "full" and null as `count`. */
  markOnce(rule: string, groupKey: string, at: number): boolean | "full" | null {
    if (!Number.isFinite(at)) return null;
    const g = this.group(rule, groupKey);
    if (g === null || g === "full") return g;
    const first = g.markedAt === null || g.markedAt <= at - MARK_TTL_MS;
    if (first) g.markedAt = at;
    return first;
  }

  /** Drop what has aged out: count buckets older than the hour; a group with nothing left and no mark goes. */
  prune(now: number): void {
    const floor = Math.floor(now / MINUTE_MS) - CUSTOM_WINDOW_MAX_MINUTES;
    for (const [rule, g] of this.rules) {
      for (const [key, grp] of g) {
        for (const m of grp.buckets.keys())
          if (m <= floor) {
            grp.buckets.delete(m);
            grp.reported.delete(m);
          }
        if (grp.markedAt !== null && grp.markedAt <= now - MARK_TTL_MS) grp.markedAt = null;
        if (grp.buckets.size === 0 && grp.markedAt === null) {
          g.delete(key);
          this.groups--;
        }
      }
      if (g.size === 0) this.rules.delete(rule);
    }
  }

  /** Forget a rule's state (it was edited or turned off). */
  drop(rule: string): void {
    const g = this.rules.get(rule);
    if (g === undefined) return;
    this.groups -= g.size;
    this.rules.delete(rule);
    this.full.delete(rule);
  }

  get sizes(): { readonly groups: number; readonly rules: number } {
    return { groups: this.groups, rules: this.rules.size };
  }

  groupsOf(rule: string): number {
    return this.rules.get(rule)?.size ?? 0;
  }
}
