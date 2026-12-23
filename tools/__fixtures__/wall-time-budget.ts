import { relative, sep } from "node:path";
import { expect, vi } from "vitest";
import { wallTimeBudgets } from "../vitest-wall-time-files.js";

const file = expect.getState().testPath;
if (file) {
  const timeout = wallTimeBudgets.get(relative(process.cwd(), file).split(sep).join("/"));
  if (timeout !== undefined) vi.setConfig({ testTimeout: timeout });
}
