import { describe, expect, it } from "vitest";
import { z } from "zod";
import {
  AwsCallError,
  type AwsCaller,
  type AwsService,
  callAllPages,
  PAGED_OPERATIONS,
  runtimeAwsCaller,
} from "../src/install/aws-call.js";
import { type PagingCall, readPagingCalls } from "./paging-calls.js";

// One rule for whether a page is the last, for every reader on the install, uninstall and administrator side: complete
// only with its truncation flag false and no continuation marker. The readers are read from the code, never listed by
// hand, and each one's operation is answered with the two pages that contradict themselves.

const READERS = readPagingCalls(PAGED_OPERATIONS).calls.filter(
  (c) => /^src\/(install|setup)\//.test(c.file) && c.kind === "door",
);
const PAGED = READERS.filter((c) => (PAGED_OPERATIONS[c.op]?.continuation.length ?? 0) > 0);

/** The two self-contradicting pages of an operation: last but naming a next, and more but naming none. */
function contradictions(op: string): [string, Record<string, unknown>][] {
  const paged = PAGED_OPERATIONS[op];
  if (paged === undefined) throw new Error(op);
  const flag = paged.truncated ?? "IsTruncated";
  const next = paged.continuation[0]?.[1] as string;
  return [
    ["says it is the last and names a next page", { [flag]: false, [next]: "next" }],
    ["says more remains and names no next page", { [flag]: true }],
  ];
}

/** The install's real door over an SDK whose every client answers `page`. */
function doorAnswering(service: string, action: string, page: unknown): AwsCaller {
  class Client {
    send(): Promise<unknown> {
      return Promise.resolve(page);
    }
  }
  class Command {
    constructor(readonly input: unknown) {}
  }
  const module = new Proxy(
    {},
    {
      get: (_, name) =>
        String(name).endsWith("Client") ? Client : String(name).endsWith("Command") ? Command : undefined,
    },
  );
  return runtimeAwsCaller({
    region: "us-east-1",
    allow: [[service as AwsService, action]],
    loader: () => Promise.resolve(module),
  });
}

const label = (c: PagingCall) => `${c.file}:${c.line} ${c.op}`;

describe("every paginated reader under src/install and src/setup is held to one page rule", () => {
  it("finds the readers from the code, the window's, the uninstall's and the administrator's among them", () => {
    expect(PAGED.length).toBeGreaterThan(50);
    const helper = (file: string, op: string) =>
      PAGED.some((c) => c.file === file && c.op === op && c.paged === "helper");
    expect(helper("src/install/retained.ts", "s3:ListObjectVersions")).toBe(true);
    expect(helper("src/install/uninstall-ports.ts", "s3:ListObjectVersions")).toBe(true);
    expect(helper("src/install/retained-identity.ts", "iam:ListEntitiesForPolicy")).toBe(true);
    expect(helper("src/setup/uninstall/window-stop.ts", "s3:ListObjectVersions")).toBe(true);
    expect(PAGED.some((c) => c.file === "src/install/deploy-window-caller.ts")).toBe(true);
  });

  it.each(PAGED.map((c) => [label(c), c] as const))("%s: the door refuses both contradictory pages", async (_, c) => {
    const [service, action] = c.op.split(":") as [string, string];
    for (const [why, page] of contradictions(c.op)) {
      const error = await doorAnswering(service, action, page)
        .call(service as AwsService, action, {}, z.unknown())
        .then(() => null)
        .catch((e: unknown) => e);
      expect(error, `${why}`).toBeInstanceOf(AwsCallError);
      expect((error as AwsCallError).code, why).toBe("MalformedPage");
    }
  });

  it.each(PAGED.map((c) => [label(c), c] as const))(
    "%s: a paged read refuses both contradictory pages",
    async (_, c) => {
      const [service, action] = c.op.split(":") as [AwsService, string];
      for (const [why, page] of contradictions(c.op)) {
        const fake: AwsCaller = { call: (_s, _a, _i, output) => Promise.resolve(output.parse(page)) };
        await expect(callAllPages(fake, service, action, {}, z.object({})), why).rejects.toMatchObject({
          code: "MalformedPage",
        });
      }
    },
  );
});
