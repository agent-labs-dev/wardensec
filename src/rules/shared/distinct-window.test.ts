import { expect, it } from "vitest";
import { event } from "../__fixtures__/estate.js";
import { distinctWindow } from "./distinct-window.js";

it("keeps the earliest maximum and includes the endpoint of a forward window", () => {
  const points = ["A", "A", "B", "A", "C", "D"].map((name, i) =>
    event({ name, time: new Date(i * 1000).toISOString() }),
  );
  const best = (direction: "forward" | "trailing") => distinctWindow(points, 3000, "event_name", direction);
  expect(best("trailing")).toEqual(points.slice(2));
  expect(best("forward")).toEqual(points.slice(2));
  const repeated = points.slice(0, 4);
  expect(distinctWindow(repeated, 3000, "event_name", "trailing")).toEqual(repeated.slice(0, 3));
  expect(distinctWindow(repeated, 3000, "event_name", "forward")).toEqual(repeated);
});

it("handles a dense minute without copying each candidate interval", () => {
  const e = event();
  const dense = Array.from({ length: 150000 }, () => e);
  expect(distinctWindow(dense, 60000, "region", "trailing")).toHaveLength(1);
  expect(distinctWindow(dense, 60000, "event_name", "forward")).toHaveLength(dense.length);
});
