import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { CONSOLE_FONTS } from "../console/fonts.js";
import { securityHeaders } from "../console/http.js";
import { THEME_TOGGLE_HTML, themeHead } from "../console/theme.js";
import { SIGNER_CSS } from "./page.js";
import { handleSignerRequest, SIGNER_SIGN_OUT_COOKIES, type SignerConfig } from "./server.js";

const COGNITO = "https://wardensec-dev-3f9a1c2e.auth.eu-central-1.amazoncognito.com";
const BASE = {
  consoleHostname: "wardensec.example.com",
  signingHostname: "sign.wardensec.example.com",
  instanceId: "wardensec",
};
const ALB: SignerConfig = { ...BASE, loginOrigin: COGNITO };
const ACCESS: SignerConfig = { ...BASE, loginOrigin: null };
const PROVIDERS: readonly { name: string; cfg: SignerConfig; formAction: string }[] = [
  { name: "alb-cognito", cfg: ALB, formAction: `form-action https://wardensec.example.com ${COGNITO}` },
  { name: "cloudflare-access", cfg: ACCESS, formAction: "form-action https://wardensec.example.com" },
];

function get(cfg: SignerConfig, url: string, headers: Record<string, string> = {}, method = "GET") {
  return handleSignerRequest({ method, url, headers: { host: cfg.signingHostname, ...headers } }, cfg);
}

describe("the signer's front door", () => {
  it.each(PROVIDERS)(
    // widened this test from two pages to four: the version 2 pages, /warrant and /enrol, are served the same way.
    "serves /sign, /register, /warrant and /enrol under $name as one page under a fresh nonce, with the console's headers narrowed",
    ({ cfg, formAction }) => {
      const nonces = new Set<string>();
      for (const [path, page] of [
        ["/sign", "sign"],
        ["/register", "register"],
        ["/warrant", "warrant"],
        ["/enrol", "enrol"],
      ] as const) {
        const out = get(cfg, path);
        expect(out.status).toBe(200);
        expect(out.headers["content-type"]).toBe("text/html; charset=utf-8");
        expect(out.headers["content-length"]).toBe(String(Buffer.byteLength(out.body)));
        const csp = out.headers["content-security-policy"] ?? "";
        const nonce = /script-src 'nonce-([A-Za-z0-9+/=]+)'/.exec(csp)?.[1] ?? "";
        nonces.add(nonce);
        expect(csp).toBe(
          `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; font-src data:; img-src data:; connect-src 'none'; ${formAction}; frame-ancestors 'none'; base-uri 'none'`,
        );
        expect(csp).not.toContain("'self'");
        expect(out.headers["referrer-policy"]).toBe("strict-origin");
        expect(out.headers["strict-transport-security"]).toBe("max-age=31536000");
        const expected = securityHeaders(nonce, { referrerPolicy: "strict-origin", loginOrigin: cfg.loginOrigin });
        const { "content-type": _type, "content-length": _length, ...rest } = out.headers;
        expect({ ...rest, "content-security-policy": "" }).toEqual({ ...expected, "content-security-policy": "" });
        expect(out.body.match(/<script\b/g)).toHaveLength(2);
        expect(out.body).toContain(themeHead(nonce));
        expect(out.body).toContain(`<script nonce="${nonce}">`);
        expect(out.body).toContain(`<style nonce="${nonce}">`);
        expect(out.body).toContain('<meta name="referrer" content="strict-origin">');
        expect(out.body).toContain(
          `<main id="signer" data-page="${page}" data-console-origin="https://wardensec.example.com" data-instance="wardensec">`,
        );
        expect(out.headers["set-cookie"]).toBeUndefined();
      }
      expect(nonces.size).toBe(4);
    },
  );

  it("answers an empty 421 to any Host but the signing hostname: the console's, and the load balancer's health check by address", () => {
    for (const host of [
      "wardensec.example.com",
      "evil.example.com",
      "sign.wardensec.example.com:8080",
      "10.0.192.5:8080",
      "",
    ]) {
      const out = handleSignerRequest({ method: "GET", url: "/", headers: { host } }, ALB);
      expect(out.status, host).toBe(421);
      expect(out.body).toBe("");
      expect(out.headers["content-length"]).toBe("0");
      expect(out.headers["content-security-policy"]).toContain("connect-src 'none'");
    }
    expect(handleSignerRequest({ method: "GET", url: "/sign", headers: {} }, ALB).status).toBe(421);
    expect(get(ALB, "/sign", { host: "SIGN.WARDENSEC.EXAMPLE.COM" }).status).toBe(200);
  });

  it.each(["/", "/zz-does-not-exist", "/sign/", "/SIGN", "/f/2QQQn5XkAB/decide", "/api/status", "/warrant/"])(
    "shows only a link to the console for %s",
    (path) => {
      const out = get(ALB, path);
      expect(out.status).toBe(404);
      expect(out.headers["content-type"]).toContain("text/html");
      expect(out.headers["x-frame-options"]).toBe("DENY");
      expect(out.body).toContain(`href="https://${ALB.consoleHostname}/"`);
      expect(out.body).not.toMatch(/<form|<script(?! data-wd-theme nonce=)/);
    },
  );

  it("draws an address that signs nothing in the signer's own shell, under the response's nonce", () => {
    const out = get(ALB, "/zz-does-not-exist");
    const csp = out.headers["content-security-policy"] ?? "";
    const nonce = /style-src 'nonce-([^']+)'/.exec(csp)?.[1];
    expect(nonce).toBeDefined();
    expect(out.body).toContain(`<style nonce="${nonce}">${SIGNER_CSS}</style>`);
    expect(out.body.match(/<style/g)).toHaveLength(1);
    expect(out.body).not.toMatch(/\sstyle=|\son[a-z]+=/);
    expect(out.body).toContain('<header class="top"><span class="brand"><svg');
    expect(out.body).toContain("<h1>Nothing to sign here</h1>");
    expect(out.body).toContain(`<a class="button" href="https://${ALB.consoleHostname}/">Back to the console</a>`);
    // It says nothing about the install to someone who only guessed an address.
    expect(out.body).not.toContain(`Install ${ALB.instanceId}`);
    expect(out.headers["content-length"]).toBe(String(Buffer.byteLength(out.body)));
  });

  it("answers with an empty 404 for unsupported methods, bodies, queries and reserved paths", () => {
    const cases: [string, string, Record<string, string>][] = [
      ["POST", "/sign", {}],
      ["PUT", "/register", {}],
      ["HEAD", "/sign", {}],
      ["OPTIONS", "/sign", {}],
      ["GET", "/sign?x=1", {}],
      ["GET", "/sign#frag", {}],
      ["GET", "/.well-known/webauthn", {}],
      ["GET", "/.well-known/webauthn/", {}],
      ["GET", "/.well-known/passkey-endpoints", {}],
      ["GET", "/sign", { "content-length": "12" }],
      ["GET", "/sign", { "transfer-encoding": "chunked" }],
      ["POST", "/warrant", {}],
      ["POST", "/enrol", {}],
      ["GET", "/enrol?x=1", {}],
      ["GET", "/warrant", { "content-length": "3" }],
    ];
    for (const [method, url, headers] of cases) {
      const out = get(ALB, url, headers, method);
      expect(out.status, `${method} ${url}`).toBe(404);
      expect(out.body).toBe("");
      expect(out.headers["x-frame-options"]).toBe("DENY");
    }
  });
});

// the signer's typefaces and the warrant's layout.
describe("the signer's fonts", () => {
  const FACE = /@font-face\{([^}]*)\}/g;
  const body = get(ALB, "/warrant").body;
  const faces = [...body.matchAll(FACE)].map((m) => m[1] ?? "");

  // The signer's three faces are the console's own three, each pinned in the same manifest.
  const PINNED = new Map(
    readFileSync(fileURLToPath(new URL("../../assets/fonts/SHA256SUMS", import.meta.url)), "utf8")
      .trim()
      .split("\n")
      .map((line) => line.split(/\s+/).reverse() as [string, string]),
  );
  it("embeds exactly three faces as data: URIs, each byte-identical to a file the repository pins", () => {
    expect(faces).toHaveLength(3);
    const want = [
      ["Inter", 600],
      ["Inter", 400],
      ["IBM Plex Mono", 400],
    ] as const;
    for (const [i, [family, weight]] of want.entries()) {
      const face = faces[i] ?? "";
      expect(face).toContain(`font-family:"${family}"`);
      expect(face).toContain(`font-weight:${weight}`);
      const b64 = /url\(data:font\/woff2;base64,([A-Za-z0-9+/=]+)\)/.exec(face)?.[1] ?? "";
      const file = `${family.toLowerCase().replaceAll(" ", "-")}-latin-${weight}-normal.woff2`;
      const pinned = PINNED.get(file);
      expect(pinned, file).toBeDefined();
      expect(createHash("sha256").update(Buffer.from(b64, "base64")).digest("hex")).toBe(pinned);
      // A face the console also serves is the console's own pin.
      const served = CONSOLE_FONTS.find((f) => f.family === family && f.weight === weight);
      if (served !== undefined) expect(served.sha256).toBe(pinned);
    }
  });

  it("loads no font from anywhere else, and serves every page with font-src data: and no 'self'", () => {
    expect(SIGNER_CSS.match(/url\(/g)).toHaveLength(3);
    expect(SIGNER_CSS).not.toMatch(/url\((?!data:font\/woff2;base64,)/);
    expect(SIGNER_CSS).not.toMatch(/@import|https?:\/\//);
    for (const cfg of [ALB, ACCESS]) {
      for (const path of ["/sign", "/register", "/warrant", "/enrol"]) {
        const csp = get(cfg, path).headers["content-security-policy"] ?? "";
        expect(csp, path).toContain("; font-src data:; ");
        expect(csp).not.toMatch(/font-src[^;]*(\*|https:|'self')/);
        expect(csp).not.toContain("'self'");
      }
    }
  });

  it("still answers exactly the same four paths", () => {
    expect([...new Set(["/sign", "/register", "/warrant", "/enrol"].map((p) => get(ALB, p).status))]).toEqual([200]);
    expect(get(ALB, "/fonts/x.woff2").status).toBe(404);
    expect(get(ALB, "/a/abc.woff2").status).toBe(404);
  });
});

describe("the warrant layout", () => {
  const rules = (css: string) =>
    [...css.replace(/\/\*[\s\S]*?\*\//g, "").matchAll(/([^{}]+)\{([^{}]*)\}/g)].map(
      (m) => [(m[1] ?? "").trim(), m[2] ?? ""] as const,
    );
  const own = SIGNER_CSS.slice(SIGNER_CSS.lastIndexOf("/* The warrant"));

  it("keeps muted disabled text on a dark surface with a dashed border", () => {
    const primary = rules(SIGNER_CSS).find(([selector]) => selector === "button.primary[disabled]")?.[1];
    expect(primary).toContain("color:var(--fg-3)");
    expect(primary).toContain("background:var(--bg-2)");
    expect(SIGNER_CSS).toMatch(/button\[disabled\]\{[^}]*border-style:dashed/);
  });

  it("sets every heading and value in the console's sans, and ids and seal words in the mono", () => {
    expect(SIGNER_CSS).toContain("/* The warrant");
    const find = (sel: string) =>
      rules(own).find(([s]) =>
        s
          .split(",")
          .map((x) => x.trim())
          .includes(sel),
      )?.[1] ?? "";
    expect(find("section.warrant h2")).toContain("var(--sans)");
    expect(find("section.decision h2")).toContain("var(--sans)");
    expect(rules(own).find(([s]) => s === "section.defend-act h2")?.[1]).toContain("var(--sans)");
    expect(SIGNER_CSS).not.toMatch(/--serif|Newsreader|Georgia/);
    expect(find("section.warrant dd")).toContain("var(--sans)");
    expect(find(".seal-words")).toContain("var(--mono)");
    expect(find("p.fingerprint")).toContain("var(--mono)");
  });

  it("keeps red and every hex out of what it adds, and draws brass only on the signed state", () => {
    const users = rules(own).filter(([, d]) => /var\(--(wd-attack|attack)\)|#[0-9A-F]{6}/i.test(d));
    expect(users.map(([s]) => s)).toEqual([]);
    const brass = rules(own).filter(([, d]) => /var\(--(signed|wd-seal)\)/.test(d));
    expect(brass.map(([s]) => s)).toEqual(["main#signer .flash.ok", "svg.seal-mark"]);
    // A Defend act carries its own layout under a 3 px rule, and an unsigned plan is neutral.
    expect(rules(own).find(([s]) => s === "section.defend-act")?.[1]).toContain("border-top:3px solid var(--line-3)");
    expect(own).not.toMatch(/var\(--(ember|bone)/);
    expect(own).not.toMatch(/box-shadow|gradient|text-shadow|border-radius:\s*([3-9]|\d\d)px/);
  });

  it("puts the page's own name and host in a quiet masthead, not under a colored rule", () => {
    const out = get(ALB, "/warrant").body;
    expect(out).toContain('<header class="top"><span class="brand"><svg viewBox="0 0 64 64"');
    expect(SIGNER_CSS).not.toMatch(/header\.top\{[^}]*3px solid var\(--accent\)/);
    expect(out).toContain(
      `</svg>Warden signer</span><span class="install">Install wardensec</span><span class="who">sign.wardensec.example.com</span>${THEME_TOGGLE_HTML}</header>`,
    );
    expect(out).toContain('<h1 id="signer-title">Sign a record</h1>');
  });
});

describe("the signer's own deploy config carries the install's hash", () => {
  const INSTALL = "d".repeat(64);
  const withInstall = (installSha256: string | null | undefined): SignerConfig => ({
    ...ALB,
    ...(installSha256 === undefined ? {} : { installSha256 }),
  });

  it("embeds it as data-install on the page, beside the instance, and embeds nothing when it holds none", () => {
    const main = (cfg: SignerConfig) => /<main ([^>]*)>/.exec(get(cfg, "/warrant").body)?.[1] ?? "";
    expect(main(withInstall(INSTALL))).toContain(`data-instance="wardensec" data-install="${INSTALL}"`);
    expect(main(withInstall(undefined))).not.toContain("data-install");
    expect(main(withInstall(null))).not.toContain("data-install");
  });

  it("fails closed on a value that is not a SHA-256, rather than falling back to the link's words", () => {
    for (const bad of ["", "D".repeat(64), "d".repeat(63), `${"d".repeat(63)}"`]) {
      expect(() => get(withInstall(bad), "/warrant"), bad).toThrow("not a SHA-256");
    }
  });
});

describe("the signer's sign-out hop", () => {
  const CLIENT = "4n2m8k5p7q1r3s6t9u0v2w4x6y";
  const EXPECTED_LOGOUT = `${COGNITO}/logout?client_id=${CLIENT}&logout_uri=https%3A%2F%2Fwardensec.example.com%2Fsigned-out`;

  it("clears WardensecSignerAuth-* on same-site or same-origin GET /signout and redirects to Cognito logout", () => {
    for (const site of ["same-site", "same-origin"]) {
      const out = get(ALB, `/signout?client_id=${CLIENT}`, { "sec-fetch-site": site });
      expect(out.status, site).toBe(303);
      expect(out.headers.location).toBe(EXPECTED_LOGOUT);
      expect(out.headers["clear-site-data"]).toBe('"cookies"');
      expect(out.headers["set-cookie"]).toBe(SIGNER_SIGN_OUT_COOKIES[0]);
      expect(out.headers["x-frame-options"]).toBe("DENY");
      expect(out.setCookie).toEqual(SIGNER_SIGN_OUT_COOKIES);
      expect(out.body).toBe("");
    }
  });

  it("refuses cross-site, absent Sec-Fetch-Site, malformed client_id, POST, and non-Cognito installs", () => {
    for (const [cfg, url, headers, method] of [
      [ALB, `/signout?client_id=${CLIENT}`, { "sec-fetch-site": "cross-site" }, "GET"],
      [ALB, `/signout?client_id=${CLIENT}`, { "sec-fetch-site": "none" }, "GET"],
      [ALB, `/signout?client_id=${CLIENT}`, {}, "GET"],
      [ALB, "/signout", { "sec-fetch-site": "same-site" }, "GET"],
      [ALB, "/signout?client_id=BAD_ID!", { "sec-fetch-site": "same-site" }, "GET"],
      [ALB, `/signout?client_id=${CLIENT}`, { "sec-fetch-site": "same-site" }, "POST"],
      [ACCESS, `/signout?client_id=${CLIENT}`, { "sec-fetch-site": "same-site" }, "GET"],
    ] as const) {
      const out = get(cfg, url, headers, method);
      expect(out.status, `${method} ${url}`).toBe(404);
      expect(out.headers["set-cookie"]).toBeUndefined();
      expect(out.headers["clear-site-data"]).toBeUndefined();
    }
  });
});
