import { vi } from "vitest";
import { assemble } from "../assemble.js";
import * as pins from "../builder-pins.js";

/** Reproduce the historical statement for readers of releases made before enrollment. */
export function assembleLegacy(...args: Parameters<typeof assemble>) {
  const legacy = vi.spyOn(pins, "pinnedBuilder").mockReturnValue(null);
  try {
    return assemble(...args);
  } finally {
    legacy.mockRestore();
  }
}
