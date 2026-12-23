import { describe, expect, it, vi } from "vitest";
import { runCommand } from "../run/lifecycle.js";
import { preflightCommand } from "../selfcheck/preflight.js";
import { silentLog } from "../state/__fixtures__/fakes.js";
import { release, scope } from "../trial/__fixtures__/snapshot.js";
import { authorityCommand } from "./authority.js";
import { clusterCommand } from "./cluster.js";
import { COMMANDS, tryCommand } from "./commands.js";
import { laneCommand } from "./lane.js";
import { licenseCommand } from "./license.js";
import { postQuantumCommand } from "./post-quantum.js";
import { previewCommand } from "./preview.js";
import { showCommand } from "./show.js";
import { verifyCommand } from "./verify.js";

describe("cli/commands", () => {
  it("maps every command to its handler", () => {
    expect(COMMANDS.try).toBe(tryCommand);
    expect(COMMANDS.run).toBe(runCommand);
    expect(COMMANDS.preflight).toBe(preflightCommand);
    expect(COMMANDS.show).toBe(showCommand);
    expect(COMMANDS.verify).toBe(verifyCommand);
    expect(COMMANDS.cluster).toBe(clusterCommand);
    expect(COMMANDS.authority).toBe(authorityCommand);
    expect(COMMANDS.license).toBe(licenseCommand);
    expect(COMMANDS.lane).toBe(laneCommand);
    expect(COMMANDS["post-quantum"]).toBe(postQuantumCommand);
    expect(COMMANDS.preview).toBe(previewCommand);
    expect(Object.keys(COMMANDS)).not.toContain("proof");
    expect(Object.keys(COMMANDS).sort()).toEqual(
      [
        "assurance",
        "authority",
        "cluster",
        "console",
        "defend",
        "egress",
        "footprint",
        "lane",
        "license",
        "post-quantum",
        "preflight",
        "preview",
        "run",
        "selfplay",
        "show",
        "try",
        "verify",
      ].sort(),
    );
    for (const handler of Object.values(COMMANDS)) expect(typeof handler).toBe("function");
  });
});

it.each(["try", "post-quantum"] as const)(
  "routes the local %s command only through its scoped broker",
  async (name) => {
    const read = vi.fn(async (operation: string) => ({
      kind: "failed" as const,
      reason: "denied" as const,
      attempt: {
        operation,
        scope,
        run: "fixture",
        manifestSha256: release.manifestSha256,
        ordinal: 1,
        generation: 1,
        parent: "",
        page: null,
        outcome: "denied" as const,
      },
      receipt: {
        operation,
        scope,
        manifestSha256: release.manifestSha256,
        attempted: 1,
        completed: 0,
        pages: 0,
        localRejections: 0,
        outcome: "denied" as const,
      },
    }));
    const report = vi.fn();
    const command =
      name === "try" ? { name } : { name, regions: [scope.region] as [string], out: "watch.html", json: false };
    const localRead = { reader: { read }, binding: { version: 1 as const, command: name, scope, release }, report };
    await expect(COMMANDS[name]({ command, log: silentLog, localRead })).resolves.toEqual({ kind: "exit", code: 0 });
    expect(read).toHaveBeenCalledWith("pq.elbv2.load-balancers", scope.region, {}, null);
    expect(report).toHaveBeenCalledWith(
      expect.arrayContaining([
        {
          id: "pq.elbv2.load-balancers",
          status: "gap",
          reason: "denied",
          counts: { listed: 0, examined: 0, skipped: 0, denied: 1 },
          items: [],
        },
      ]),
    );
    read.mockClear();
    await expect(
      COMMANDS[name]({
        command,
        log: silentLog,
        localRead: {
          ...localRead,
          binding: { ...localRead.binding, command: name === "try" ? "post-quantum" : "try" },
        },
      }),
    ).rejects.toThrow();
    expect(read).not.toHaveBeenCalled();
  },
);
