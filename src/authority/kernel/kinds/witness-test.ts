import { type JsonObject, ownFields } from "./read.js";

export const ALERT_TEST_ROUTES = ["notice", "pager"] as const;
export const ALERT_TEST_ROUTE_WORDS = Object.freeze({ notice: "Notice", pager: "Pager" });
export type AlertTestRoute = (typeof ALERT_TEST_ROUTES)[number];

export function alertTestRoute(value: unknown): AlertTestRoute | null {
  return value === "notice" || value === "pager" ? value : null;
}

export function readWitnessTest(body: JsonObject): AlertTestRoute | null {
  return ownFields(body, ["route"]) ? alertTestRoute(body.route) : null;
}
