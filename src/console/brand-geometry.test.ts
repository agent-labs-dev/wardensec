import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { LOCKUP, MARK, WORDMARK } from "./brand-geometry.js";
import { FAVICON_SVG } from "./css.js";

// Each fixture is a verbatim copy of the brand kit's file; a hash moves only when the kit's own file is copied again.
const KIT = {
  "kit-lockup-horizontal-small.svg": "fb37c1783d477120e73b1c4925fd2e57bc31a518411dfdbdaafbb21201e606cc",
  "kit-favicon.svg": "ab291a590d54aa74f8cf3853586144b287acf3039010417af9d7c510a2cd1f72",
  "kit-mark-mono.svg": "ecaa4c25124e855a2da699987b823e3b86df233ba1d650ecacb1d85e623c3af6",
  "kit-lockup-horizontal-on-dark.svg": "22cc5349859379500b202dd79a09c95a8629b4950fe8becd286d85f31b67042e",
} as const;
const kit = (name: keyof typeof KIT) => readFileSync(new URL(`./__fixtures__/${name}`, import.meta.url), "utf8");
const paths = (svg: string) => [...svg.matchAll(/ d="([^"]+)"/g)].map((m) => m[1]);

describe("the brand geometry is the kit's", () => {
  it("holds each kit fixture at the kit's own bytes", () => {
    for (const [name, sha] of Object.entries(KIT)) {
      expect(
        createHash("sha256")
          .update(kit(name as keyof typeof KIT))
          .digest("hex"),
        name,
      ).toBe(sha);
    }
  });

  it("holds the lockup, the tab icon and the signer's seal path for path to the one geometry and the kit", () => {
    expect(paths(kit("kit-lockup-horizontal-small.svg"))).toEqual([MARK.smallSeal, MARK.smallGate, WORDMARK.d]);
    expect(MARK.small).toBe(`${MARK.smallSeal.split(" M")[0]} ${MARK.smallGate} M${MARK.smallSeal.split(" M")[1]}`);
    expect(paths(kit("kit-mark-mono.svg"))).toEqual([MARK.mono]);
    expect(paths(kit("kit-lockup-horizontal-on-dark.svg"))).toEqual([MARK.rim, MARK.field, MARK.gate, WORDMARK.d]);
    const scale = (LOCKUP.markToCap * WORDMARK.capHeight) / 64;
    const placed = [
      `translate(0 ${-WORDMARK.capHeight / 2 - 32 * scale}) scale(${scale})`,
      `translate(${(64 + LOCKUP.gap) * scale - WORDMARK.x0} 0)`,
    ];
    for (const f of ["kit-lockup-horizontal-on-dark.svg", "kit-lockup-horizontal-small.svg"] as const) {
      expect([...new Set([...kit(f).matchAll(/transform="([^"]+)"/g)].map((m) => m[1]))], f).toEqual(placed);
    }
    expect(FAVICON_SVG).toBe(kit("kit-favicon.svg").trim().replace(/>\s+</g, "><"));
    expect(FAVICON_SVG).toContain(`<path class="f" d="${MARK.smallSeal}"/><path class="g" d="${MARK.smallGate}"/>`);
    const signer = readFileSync(new URL("../signer/page.ts", import.meta.url), "utf8");
    expect(signer).toContain(`<path d="${MARK.mono}"/>`);
  });
});
