// biome-ignore lint/style/noRestrictedImports: the theme script runs in a realm of its own, as a browser runs it
import { createContext, runInContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { CONSOLE_CSS } from "./css.js";
import { FIRST_PAINT_CSS } from "./html.js";
import { THEME_COLOR_META, THEME_GROUND, THEME_JS, THEME_KEY, THEME_TOGGLE_HTML, themeHead } from "./theme.js";

// The theme script against a page of the few parts it touches. The real browser runs it in tools/console-layout.test.ts.
interface Store {
  value: string | null;
  blocked?: boolean;
}

class Part {
  readonly attrs = new Map<string, string>();
  constructor(readonly toggle = false) {}
  hasAttribute = (n: string) => this.attrs.has(n);
  getAttribute = (n: string) => this.attrs.get(n) ?? null;
  setAttribute = (n: string, v: string) => void this.attrs.set(n, v);
  removeAttribute = (n: string) => void this.attrs.delete(n);
  closest = (s: string) => (this.toggle && s === "[data-theme-toggle]" ? this : null);
}

function open(store: Store) {
  const root = new Part();
  const bar = new Part();
  const scheme = new Part();
  const heard = new Map<string, ((e: object) => void)[]>();
  const listen = (name: string, f: (e: object) => void) => void heard.set(name, [...(heard.get(name) ?? []), f]);
  const refuse = () => {
    if (store.blocked) throw new Error("storage is blocked");
  };
  const world = createContext({
    Element: Part,
    addEventListener: listen,
    localStorage: {
      getItem: (k: string) => {
        refuse();
        return k === THEME_KEY ? store.value : null;
      },
      setItem: (k: string, v: string) => {
        refuse();
        if (k === THEME_KEY) store.value = v;
      },
    },
    document: {
      documentElement: root,
      body: { offsetWidth: 1 },
      querySelector: (s: string) => (s.includes("theme-color") ? bar : s.includes("color-scheme") ? scheme : null),
      addEventListener: listen,
    },
  });
  const load = () => runInContext(THEME_JS, world);
  load();
  const tell = (name: string, e: object = {}) => {
    for (const f of heard.get(name) ?? []) f(e);
  };
  return {
    load,
    tell,
    press: () => tell("click", { target: new Part(true) }),
    theme: () => root.getAttribute("data-theme"),
    metas: () => [bar.getAttribute("content"), scheme.getAttribute("content")],
    switching: () => root.hasAttribute("data-theme-switch"),
  };
}

describe("the light and dark choice", () => {
  it("is dark unless exactly light is stored, and never asks the system", () => {
    for (const value of [null, "", "dark", "LIGHT", 'light"><img src=x>']) expect(open({ value }).theme()).toBe("dark");
    expect(open({ value: "light" }).theme()).toBe("light");
    expect(THEME_JS).not.toMatch(/prefers-color-scheme|matchMedia/);
  });

  it("switches on a press, stores it, tells the browser, and leaves no switch mark behind", () => {
    const store: Store = { value: null };
    const page = open(store);
    page.press();
    expect([page.theme(), store.value, page.switching()]).toEqual(["light", "light", false]);
    expect(page.metas()).toEqual([THEME_GROUND.light, "light"]);
    page.press();
    expect([page.theme(), store.value]).toEqual(["dark", "dark"]);
    expect(page.metas()).toEqual([THEME_GROUND.dark, "dark"]);
    page.tell("click", { target: new Part() });
    expect(page.theme()).toBe("dark");
  });

  it("follows another tab, the back button and a cleared store", () => {
    const store: Store = { value: null };
    const page = open(store);
    store.value = "light";
    page.tell("storage", { key: "other" });
    expect(page.theme()).toBe("dark");
    page.tell("storage", { key: THEME_KEY });
    expect(page.theme()).toBe("light");
    store.value = null;
    page.tell("pageshow", { persisted: false });
    expect(page.theme()).toBe("light");
    page.tell("pageshow", { persisted: true });
    expect(page.theme()).toBe("dark");
    store.value = "light";
    page.tell("storage", { key: null });
    expect(page.theme()).toBe("light");
  });

  it("still switches the page when storage is blocked, and a second copy adds no second switch", () => {
    const page = open({ value: "light", blocked: true });
    expect(page.theme()).toBe("dark");
    page.load();
    page.press();
    expect(page.theme()).toBe("light");
  });

  it("holds the page colours of the stylesheet, and a script that writes no markup and asks for nothing", () => {
    expect([...CONSOLE_CSS.matchAll(/--wd-bg:(#[0-9A-F]{6});/g)].map((m) => m[1]).slice(0, 2)).toEqual([
      THEME_GROUND.dark,
      THEME_GROUND.light,
    ]);
    for (const ground of Object.values(THEME_GROUND)) expect(FIRST_PAINT_CSS).toContain(ground);
    expect(THEME_JS).not.toMatch(/<\/|innerHTML|outerHTML|document\.write|eval\(|Function\(|fetch\(|XMLHttpRequest/);
  });

  it("carries the page's nonce behind the mark the demo export looks for, and refuses anything else", () => {
    expect(themeHead("bm9uY2U=")).toBe(
      `${THEME_COLOR_META}<script data-wd-theme nonce="bm9uY2U=">${THEME_JS}</script>`,
    );
    for (const bad of ["", 'x" onload="y', "a b"]) expect(() => themeHead(bad)).toThrow();
  });

  it("names what the button does, not a state", () => {
    expect(THEME_TOGGLE_HTML).toContain('type="button"');
    expect(THEME_TOGGLE_HTML).not.toMatch(/aria-pressed|aria-label/);
    expect(THEME_TOGGLE_HTML.match(/class="sr-only">[^<]+/g)).toEqual([
      'class="sr-only">Switch to light theme',
      'class="sr-only">Switch to dark theme',
    ]);
  });
});
