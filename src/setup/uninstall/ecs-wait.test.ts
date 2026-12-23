import { expect, it } from "vitest";
import { waitForTaskDefinitions } from "./ecs-wait.js";

it.each(["session", "approval", "limit"])("bounds the shared ECS wait by the %s", async (bound) => {
  const names = ["console", "lane", "egress", "scanner"];
  let now = 0;
  const reads: string[] = [];
  const results = await waitForTaskDefinitions(
    names,
    (row) => {
      reads.push(row);
      return Promise.resolve(row === "console" ? "removed" : { failed: "TaskDefinitionDeleting", ecsPending: true });
    },
    {
      now: () => now,
      sleep: (ms) => {
        now += ms;
        return Promise.resolve();
      },
      sessionEndsAt: bound === "session" ? 100_000 : 3_600_000,
      removalEndsAt: bound === "approval" ? 100_000 : 7_200_000,
      signed: true,
    },
  );
  expect(now).toBe(bound === "limit" ? 50 * 60_000 : 30_000);
  expect(reads.slice(0, 7)).toEqual([...names, ...names.slice(1)]);
  expect(reads.filter((s) => s === "console")).toHaveLength(1);
  expect(results.get("console")).toBe("removed");
  for (const row of names.slice(1))
    expect(results.get(row)).toMatchObject({
      failed: "TaskDefinitionNotDeleted",
      detail: expect.stringContaining(
        bound === "session"
          ? "Refresh your AWS sign-in"
          : bound === "approval"
            ? "Run warden uninstall to continue"
            : "warden uninstall --wait",
      ),
    });
});
