import { describe, expect, it, vi } from "vitest";
import { startCpuTimer } from "../testing/__fixtures__/cpu-time.js";
import { dashboardInput, dashFid } from "./__fixtures__/dashboard.js";
import { holdNames, renderDashboard } from "./dashboard.js";
import { DashboardInput } from "./dashboard-types.js";

// The board of a large account: the names held out of the page's own sweep are found in one walk over the page,
// whatever their number.

const NUL = String.fromCharCode(0);

/** A board with one finding for each name, each in an account of its own. */
function board(names: readonly string[]): DashboardInput {
  const base = dashboardInput();
  const first = base.findings[0];
  if (first === undefined) throw new Error("fixture has a finding");
  return DashboardInput.parse({
    ...base,
    findings: names.map((name, i) => ({
      ...first,
      fid: dashFid(i),
      account: { id: String(100_000_000_000 + i) },
      resources: [{ type: "AWS::IAM::User", handle: `res-${i}`, name }],
    })),
  });
}

/** What the page must be: one split and join for each name, longest first. */
const splitAndJoin = (page: string, names: readonly string[]) =>
  names.reduce((text, name, i) => text.split(name).join(`${NUL}${i + 1}${NUL}`), page);

function hold(page: string, names: readonly string[]): string {
  let marks = 0;
  return holdNames(page, names, () => `${NUL}${++marks}${NUL}`);
}

describe("a board of many names", () => {
  it("holds the text a split and join for each name holds, on names that nest, overlap and repeat", () => {
    // A fixed walk over a three-letter alphabet: names and pages collide in every way they can.
    let seed = 7;
    const draw = (n: number) => {
      seed = (seed * 48_271) % 2_147_483_647;
      return seed % n;
    };
    const word = (length: number) => Array.from({ length }, () => "ab-"[draw(3)]).join("");
    for (let round = 0; round < 2_000; round += 1) {
      const names = [...new Set(Array.from({ length: 1 + draw(6) }, () => word(1 + draw(5))))].sort(
        (a, b) => b.length - a.length,
      );
      const page = `${word(draw(30))}${NUL}0${NUL}${word(draw(30))}`;
      expect(hold(page, names), JSON.stringify({ names, page })).toBe(splitAndJoin(page, names));
    }
  });

  it("keeps the links and the other names when a resource is named by a number", () => {
    const { index, run } = renderDashboard(board(["1", "deploy-role"]));
    for (const page of [index, run]) {
      expect(page).toContain("deploy-role");
      expect(page).not.toContain(NUL);
      for (const [, url] of page.matchAll(/href="([^"]*)"/g)) expect(url).toMatch(/^https:/);
    }
  });

  it("renders 1,000 findings whole, and holds the same text as a pass for each name", () => {
    const names = Array.from({ length: 1_000 }, (_, i) => `made-up-user-${i}`);
    const input = board(names);
    const cpu = startCpuTimer();
    const { index, run, elided } = renderDashboard(input);
    const spent = cpu();
    expect(elided).toEqual({});
    expect(index).not.toContain(NUL);
    expect(run).not.toContain(NUL);
    for (const i of [0, 1, 99, 100, 499, 999]) {
      expect(run).toContain(`made-up-user-${i}<`);
      expect(run).toContain(String(100_000_000_000 + i));
    }
    const longest = [...names].sort((a, b) => b.length - a.length);
    expect(hold(run, longest)).toBe(splitAndJoin(run, longest));
    // CPU time with much room: a pass for each name and account takes many times this.
    expect(spent).toBeLessThan(10_000);
  }, 120_000);

  // Counted, not timed: the number of walks over the whole page does not depend on the number of findings.
  it("reads the whole page as often for forty names and accounts as for four", () => {
    const passes = (count: number): number => {
      const input = board(Array.from({ length: count }, (_, i) => `made-up-user-${i}`));
      const lengths: number[] = [];
      const spies = (["split", "replace", "replaceAll", "indexOf", "includes"] as const).map((method) => {
        const original = String.prototype[method] as (...args: unknown[]) => unknown;
        return vi.spyOn(String.prototype, method).mockImplementation(function (this: string, ...args: unknown[]) {
          lengths.push(this.length);
          return original.apply(this, args);
        } as never);
      });
      try {
        const { index, run } = renderDashboard(input);
        return lengths.filter((length) => length > Math.min(index.length, run.length) / 2).length;
      } finally {
        for (const spy of spies) spy.mockRestore();
      }
    };
    expect(passes(40)).toBe(passes(4));
  });
});
