import { describe, expect, it } from "vitest";
import { typedAgain, withReason } from "./typed-again.js";

const posted = (values: Readonly<Record<string, string>>) => new URLSearchParams(values);

describe("a form that was not saved comes back as it was typed", () => {
  it("returns what was typed exactly, also where a replacement would read a pattern in it", () => {
    for (const typed of ["$&", "$1", "$$", "$`x$'", '"><script>alert(1)</script>', "a & b"]) {
      const input = typedAgain('<input type="text" name="note" value="old" maxlength="200">', posted({ note: typed }));
      const area = typedAgain('<textarea name="note" rows="2">old</textarea>', posted({ note: typed }));
      const shown = typed
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#39;");
      expect(input).toBe(`<input type="text" name="note" maxlength="200" value="${shown}">`);
      expect(area).toBe(`<textarea name="note" rows="2">${shown}</textarea>`);
      expect(withReason(input, "why", "note", "Say why.")).toContain(`value="${shown}" aria-invalid="true"`);
    }
  });

  it("never fills a secret or a hidden value, so no posted secret or forged value comes back", () => {
    const form =
      '<input type="hidden" name="intent" value="drawn"><input type="hidden" name="op" value="stage"><input type="password" name="value" autocomplete="off">';
    const secret = "https://hooks.slack.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx";
    expect(typedAgain(form, posted({ value: secret, op: "remove", intent: "forged" }))).toBe(form);
    expect(typedAgain(form, posted({ value: secret }), "longer")).toContain('name="intent" value="longer"');
  });

  it("ticks the posted choices only", () => {
    const form =
      '<input type="radio" name="op" value="remove" checked><input type="radio" name="op" value="restage"><select name="role"><option value="alarm" selected>Alarm</option><option value="report">Report</option></select>';
    const again = typedAgain(form, posted({ op: "restage", role: "report" }));
    expect(again).toContain('value="restage" checked>');
    expect(again).not.toContain('value="remove" checked');
    expect(again).toContain('<option value="report" selected>');
    expect(again).not.toContain('value="alarm" selected');
  });
});
