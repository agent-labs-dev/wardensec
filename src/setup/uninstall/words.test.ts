import { describe, expect, it } from "vitest";
import { lockRow } from "../../authority/kernel/classes.js";
import { decommissionWaits, dnsWaitLine, signedRemovalSentence } from "../uninstall-words.js";

describe("the signed removal's words", () => {
  it("state the waits the policy row enforces: 1 hour alone, at once with two", () => {
    const row = lockRow("install.decommission");
    expect(row.solo_lock_s).toBe(3600);
    expect(row.lock_s).toBe(0);
    const words = decommissionWaits();
    expect(words).toContain(`${row.solo_lock_s / 3600}-hour wait`);
    expect(words).toContain("at once");
  });

  it("includes the signed removal deadline in the DNS wait line when available", () => {
    const reason = "The parent still delegates to the zone.";
    const line = `Waiting for DNS before removing Zone. ${reason} Other removal steps can continue.`;
    const iso = "2026-11-01T00:00:00.000Z";
    expect(dnsWaitLine("Zone", reason)).toBe(line);
    expect(dnsWaitLine("Zone", reason, Date.parse(iso))).toBe(`${line} The signed removal window ends at ${iso}.`);
  });

  it("name the Uninstall page when the address is known, and still say how long it waits when it is not", () => {
    expect(signedRemovalSentence("https://console.example.com/uninstall")).toContain(
      "Uninstall page, https://console.example.com/uninstall.",
    );
    expect(signedRemovalSentence(null)).toContain("With one approver");
  });
});
