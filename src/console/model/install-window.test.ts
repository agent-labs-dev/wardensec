import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { type FoldState, fold } from "../../authority/kernel/fold.js";
import { keeperId, Ledger, newKey } from "../../testing/authority-ledger.js";
import {
  INSTALL_WINDOW_CLOSE_COMMAND,
  installWindowFromRead,
  installWindowNoticeHtml,
  signedGateBootstrap,
} from "./install-window.js";
import { readAbsent, readFailed, readOk } from "./read-model.js";

const NOW = new Date("2026-12-07T14:30:00Z");
const sha = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");

function foldWithBootstrap(shown: "yes" | "no" | null, hashOf: "yes" | "no" = "no"): FoldState {
  return {
    status: "folded",
    degraded: null,
    install_records: {
      params: [{ stack: "gate", name: "GateBootstrap", shown, value_sha256: sha(hashOf), by: null, until_ms: null }],
    },
  } as unknown as FoldState;
}

describe("install window status (signed vs live GateBootstrap)", () => {
  it("reads signed desired GateBootstrap from clear text or hash", () => {
    expect(signedGateBootstrap(foldWithBootstrap("no"))).toBe("no");
    expect(signedGateBootstrap(foldWithBootstrap("yes", "yes"))).toBe("yes");
    expect(signedGateBootstrap(foldWithBootstrap(null, "no"))).toBe("no");
    expect(signedGateBootstrap(null)).toBeNull();
  });

  it("reports OPEN with live yes, signed target no, read time, and close command when live GateBootstrap=yes", () => {
    const stackRead = readOk(
      "hubParameterStack",
      {
        retryAt: NOW.getTime() + 30_000,
        checks: {
          gate: { verified: true, createdMs: NOW.getTime() - 60_000, params: { GateBootstrap: "yes" } },
        },
      },
      NOW,
    );
    const status = installWindowFromRead(foldWithBootstrap("no"), stackRead, NOW);
    expect(status.kind).toBe("open");
    expect(status.liveOpen).toBe(true);
    expect(status.signedOpen).toBe(false);
    expect(status.liveValue).toBe("yes");
    expect(status.signedValue).toBe("no");
    expect(status.line).toContain("Install window: OPEN (live: yes, signed target: no, read at ");
    expect(status.line).toContain(new Date(NOW.getTime() + 72 * 3_600_000 - 60_000).toISOString());
    const html = installWindowNoticeHtml(status);
    expect(html).toContain('data-install-window="open"');
    expect(html).toContain(INSTALL_WINDOW_CLOSE_COMMAND);
  });

  it("reports an expired clock and the remaining marker with the exact UTC deadline", () => {
    const read = readOk(
      "hubParameterStack",
      {
        retryAt: NOW.getTime() + 30_000,
        checks: {
          gate: { verified: true, createdMs: Date.parse("2026-12-04T13:30:00Z"), params: { GateBootstrap: "yes" } },
        },
      },
      NOW,
    );
    const status = installWindowFromRead(foldWithBootstrap("no"), read, NOW);
    expect(status).toMatchObject({
      kind: "expired_marker_unclosed",
      liveOpen: false,
      signedValue: "no",
      liveValue: "yes",
    });
    expect(status.line).toContain("2026-12-07T13:30:00.000Z");
    expect(installWindowNoticeHtml(status)).toContain("Install window expired");
  });

  it("offers parameter review for an organization install with a signed window marker", () => {
    const hub = { verified: true, params: { OrgId: "o-abcdefghij" } };
    const gate = { verified: true, params: { GateBootstrap: "yes" }, createdMs: NOW.getTime() - 60_000 };
    const ledger = new Ledger();
    ledger.genesis([newKey(keeperId(1))], undefined, {}, [
      { stack: "gate", name: "GateBootstrap", value_sha256: sha("no"), shown: "no" },
    ]);
    const state = fold(ledger.input(), ledger.now());
    expect(state.genesis).not.toBeNull();
    const status = installWindowFromRead(
      state,
      readOk("hubParameterStack", { retryAt: 0, checks: { hub, gate } }, NOW),
      NOW,
    );
    const html = installWindowNoticeHtml(status);
    expect(html).toContain("Ask your AWS Organizations administrator to review the gate stack marker.");
    expect(html).toContain("Review Parameters");
    expect(html).not.toContain("upgrade --to");
  });

  it("reports closed when live GateBootstrap=no and emits no open banner", () => {
    const stackRead = readOk(
      "hubParameterStack",
      {
        retryAt: NOW.getTime() + 30_000,
        checks: {
          gate: { verified: true, params: { GateBootstrap: "no" } },
        },
      },
      NOW,
    );
    const status = installWindowFromRead(foldWithBootstrap("no"), stackRead, NOW);
    expect(status.kind).toBe("closed");
    expect(status.liveOpen).toBe(false);
    expect(status.signedOpen).toBe(false);
    expect(installWindowNoticeHtml(status)).toBe("");
  });

  it("reports read_failed with cause and time when stack read fails, never closed", () => {
    const err = Object.assign(new Error("denied"), { name: "AccessDenied" });
    const status = installWindowFromRead(foldWithBootstrap("no"), readFailed("hubParameterStack", err, NOW), NOW);
    expect(status.kind).toBe("read_failed");
    expect(status.liveOpen).toBeNull();
    expect(status.cause).toBe("denied");
    expect(status.line).toContain("Read failed at ");
    expect(status.line).toContain("denied");
    expect(installWindowNoticeHtml(status)).toContain('data-install-window="read_failed"');
  });

  it("reports unknown when stack reader is absent", () => {
    const status = installWindowFromRead(foldWithBootstrap("no"), readAbsent("hubParameterStack", NOW), NOW);
    expect(status.kind).toBe("unknown");
    expect(status.liveOpen).toBeNull();
    expect(installWindowNoticeHtml(status)).toBe("");
  });
});

it.each(["mismatch", "UPDATE_ROLLBACK_FAILED", "UPDATE_IN_PROGRESS"])(
  "keeps the observed gate status distinct from a failed read (%s)",
  (status) => {
    const failure = status === "mismatch" ? "The stack InstallId does not match." : `The stack is ${status}.`;
    const read = readOk(
      "hubParameterStack",
      { retryAt: 0, checks: { gate: { verified: false, status, failure } } },
      NOW,
    );
    const result = installWindowFromRead(foldWithBootstrap("no"), read, NOW);
    expect(result.kind).toBe("unknown");
    expect(result.liveOpen).toBeNull();
    const body = installWindowNoticeHtml(result);
    expect(body).toContain(failure);
    expect(body).not.toContain("Read failed");
    expect(body).not.toContain(INSTALL_WINDOW_CLOSE_COMMAND);
  },
);

it("distinguishes an unread gate from a missing gate and offers a permission check", () => {
  const gate = { verified: false, failure: "AccessDenied" };
  const status = installWindowFromRead(
    foldWithBootstrap("no"),
    readOk("hubParameterStack", { retryAt: 0, checks: { gate } }, NOW),
    NOW,
  );
  expect(status.kind).toBe("read_failed");
  expect(status.line).toContain("AccessDenied");
  expect(status.cause).toBe("denied");
  expect(status.line).toMatch(/Check .*DescribeStacks/);
  const failed = installWindowFromRead(null, readFailed("hubParameterStack", new Error("no reply"), NOW), NOW);
  expect(failed.line).toContain("Parameter stacks");
  expect(failed.line).toMatch(/Check .*DescribeStacks/);
  expect(failed.line).toMatch(/retry|reload/i);
});
