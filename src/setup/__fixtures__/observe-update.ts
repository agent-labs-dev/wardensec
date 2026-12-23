import { readFileSync } from "node:fs";
import { expect } from "vitest";

export type UpdateHosting = "ecs" | "eks" | "shared";

export interface SubmitCapture {
  operation: string;
  hosting: UpdateHosting;
  transport: "query" | "sdk";
  source: string;
  changeSetType: "CREATE" | "UPDATE";
  keys: string[];
}

export function submitCaptures(): SubmitCapture[] {
  return JSON.parse(readFileSync(new URL("./stack-submit-captures.json", import.meta.url), "utf8")) as SubmitCapture[];
}

function observeSubmit(
  operation: string,
  hosting: UpdateHosting,
  request: Readonly<Record<string, unknown>> | URLSearchParams | undefined,
  changeSetType: SubmitCapture["changeSetType"],
): void {
  const label = operation + " (" + hosting + ")";
  expect(request, label + " submitted a change set").toBeDefined();
  if (!request) return;
  const query = request instanceof URLSearchParams;
  expect(query ? request.get("ChangeSetType") : request.ChangeSetType, label).toBe(changeSetType);
  const keys = query ? [...request.keys()].map((key) => key.split(".")[0] as string) : Object.keys(request);
  const capture: SubmitCapture = {
    operation,
    hosting,
    transport: query ? "query" : "sdk",
    source: "src/" + expect.getState().testPath?.split("/src/").at(-1),
    changeSetType,
    keys: [...new Set(keys)].sort(),
  };
  if (changeSetType === "UPDATE") expect(capture.keys, label).not.toContain("Tags");
  expect(submitCaptures(), label + " has a recorded wire shape").toContainEqual(capture);
}

export function observeUpdate(
  operation: string,
  hosting: UpdateHosting,
  request: Readonly<Record<string, unknown>> | URLSearchParams | undefined,
): void {
  observeSubmit(operation, hosting, request, "UPDATE");
}

export function observeCreate(
  operation: string,
  request: Readonly<Record<string, unknown>> | URLSearchParams | undefined,
): void {
  observeSubmit(operation, "shared", request, "CREATE");
}

export function cloudFormationUpdates(requests: readonly { host: string; body: Uint8Array }[]) {
  return requests
    .filter((request) => request.host.startsWith("cloudformation."))
    .map((request) => new URLSearchParams(Buffer.from(request.body).toString("utf8")))
    .filter((form) => form.get("Action") === "CreateChangeSet" && form.get("ChangeSetType") === "UPDATE");
}
