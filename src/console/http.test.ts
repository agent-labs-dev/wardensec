import { describe, expect, it } from "vitest";
import { ConsoleConfig } from "../model/config.js";
import {
  ASSET_CACHE_CONTROL,
  COMPRESS_MIN_BYTES,
  consoleHeaderOptions,
  css,
  font,
  HSTS,
  isSameOriginPath,
  isSignOut,
  loginOriginOf,
  SIGN_OUT_COOKIES,
  SIGN_OUT_FORM,
  SIGNER_SIGN_OUT_COOKIES,
  securityHeaders,
  shouldCompress,
  signOutLocation,
  signOutResponse,
  wantsGzip,
} from "./http.js";
import { CLIENT_ID, COGNITO_DOMAIN, consoleBlock } from "./pages/__fixtures__/console.js";

const ALB = ConsoleConfig.parse(consoleBlock("alb-cognito"));
// A console with no front door's sign-in domain. The same properties hold for any console the edge has not wired, form-action this origin alone, no sign-out.
const ACCESS = ConsoleConfig.parse({
  hostname: "console.wardensec.example.com",
  signing_hostname: "sign.wardensec.example.com",
});
const NONCE = "bm9uY2U=";
const LOGOUT = `https://${COGNITO_DOMAIN}/logout?client_id=${CLIENT_ID}&logout_uri=https%3A%2F%2Fconsole.wardensec.example.com%2Fsigned-out`;
const SIGNER_LOGOUT = `https://sign.wardensec.example.com/signout?client_id=${CLIENT_ID}`;

describe("the console's headers", () => {
  it("send referrer-policy same-origin and a year of HSTS on this host alone", () => {
    for (const cfg of [ALB, ACCESS]) {
      const headers = securityHeaders(NONCE, consoleHeaderOptions(cfg));
      expect(headers["referrer-policy"]).toBe("same-origin");
      expect(headers["strict-transport-security"]).toBe("max-age=31536000");
    }
    expect(HSTS).not.toMatch(/includeSubDomains|preload/i);
  });

  it("admit fonts from this origin alone, and nothing else that was not already admitted", () => {
    // The typefaces are the console's own content-addressed files (authority-and-license.md). A font from any other
    // origin, a data: font or an inline style would each be a new way for a page to load what nobody pinned.
    for (const cfg of [ALB, ACCESS]) {
      const csp = securityHeaders(NONCE, consoleHeaderOptions(cfg))["content-security-policy"] ?? "";
      const directives = csp.split("; ").map((d) => d.split(" ")[0]);
      expect(directives).toEqual([
        "default-src",
        "script-src",
        "style-src",
        "font-src",
        "img-src",
        "connect-src",
        "form-action",
        "frame-ancestors",
        "base-uri",
      ]);
      expect(csp).toContain("; font-src 'self'; ");
      expect(csp).not.toMatch(/font-src[^;]*(data:|https:|\*)/);
      expect(csp).not.toContain("unsafe-inline");
    }
  });

  it("let a form reach the Cognito sign-in domain and the signing host under alb-cognito, and only this origin without one", () => {
    expect(securityHeaders(NONCE, consoleHeaderOptions(ALB))["content-security-policy"]).toBe(
      `default-src 'none'; script-src 'nonce-${NONCE}'; style-src 'self' 'nonce-${NONCE}'; font-src 'self'; img-src data:; connect-src 'self'; form-action 'self' https://${COGNITO_DOMAIN} https://sign.wardensec.example.com; frame-ancestors 'none'; base-uri 'none'`,
    );
    expect(securityHeaders(NONCE, consoleHeaderOptions(ACCESS))["content-security-policy"]).toBe(
      `default-src 'none'; script-src 'nonce-${NONCE}'; style-src 'self' 'nonce-${NONCE}'; font-src 'self'; img-src data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
    );
  });

  it("let the sign-out form reach where its redirect goes, which browsers hold to form-action too", () => {
    const formAction = (cfg: ConsoleConfig) =>
      /; form-action ([^;]+);/.exec(
        securityHeaders(NONCE, consoleHeaderOptions(cfg))["content-security-policy"] ?? "",
      )?.[1];
    for (const cfg of [ALB, { ...ALB, signing_hostname: null }]) {
      const location = signOutLocation(cfg);
      if (location === null) throw new Error("alb-cognito has a sign-out");
      expect(formAction(cfg)?.split(" ")).toContain(new URL(location).origin);
    }
    // With no signing host, or one that is not a plain host name, sign-out goes straight to Cognito.
    for (const signing of [
      null,
      "",
      "evil.example.com; script-src *",
      "evil.example.com https://*",
      "https://evil.example.com",
      "*",
    ]) {
      expect(formAction({ ...ALB, signing_hostname: signing }), String(signing)).toBe(
        `'self' https://${COGNITO_DOMAIN}`,
      );
    }
    expect(formAction(ACCESS)).toBe("'self'");
  });

  it("never put anything but a Cognito prefix domain in form-action", () => {
    expect(loginOriginOf(ALB)).toBe(`https://${COGNITO_DOMAIN}`);
    expect(loginOriginOf(ACCESS)).toBeNull();
    for (const bad of [
      "evil.example.com",
      `${COGNITO_DOMAIN}; script-src *`,
      `${COGNITO_DOMAIN}.evil.example.com`,
      `https://${COGNITO_DOMAIN}`,
      null,
    ]) {
      const cfg: ConsoleConfig = { ...ALB, edge: { ...ALB.edge, cognito_domain: bad } };
      expect(loginOriginOf(cfg), String(bad)).toBeNull();
      expect(securityHeaders(NONCE, consoleHeaderOptions(cfg))["content-security-policy"]).toContain(
        "; form-action 'self'; ",
      );
    }
  });
});

describe("isSameOriginPath", () => {
  it("refuses every absolute URL, scheme-relative path, backslash and control character", () => {
    for (const bad of [
      "https://wardensec.example.com/",
      "http://evil.example.com",
      LOGOUT,
      "//evil.example.com/x",
      "/\\evil.example.com",
      "\\\\evil.example.com",
      "javascript:alert(1)",
      "data:text/html,x",
      "evil.example.com/x",
      "/ok\nLocation: https://evil.example.com",
      "/ok\t",
      "",
    ]) {
      expect(isSameOriginPath(bad), bad).toBe(false);
    }
    for (const bad of ["/settings#x y", "/settings#a#b", "#licence"]) expect(isSameOriginPath(bad), bad).toBe(false);
    for (const good of [
      "/",
      "/signed-out",
      "/settings#licence",
      `/f/2QQQn5XkAB?recorded=D-01J9Q7ZZZZZZZZZZZZZZZZZZZZ`,
    ]) {
      expect(isSameOriginPath(good), good).toBe(true);
    }
  });
});

describe("sign-out", () => {
  it("chains through the signing host to clear signer cookies before Cognito logout, falling back when no signing host is set", () => {
    expect(SIGN_OUT_FORM).toBe("session:signout");
    expect(signOutResponse(ALB)).toEqual({
      status: 303,
      body: "",
      location: SIGNER_LOGOUT,
      clearCookies: SIGN_OUT_COOKIES,
    });
    expect(SIGN_OUT_COOKIES).toEqual(
      [0, 1, 2, 3].map((i) => `WardensecConsoleAuth-${i}=; Max-Age=0; Path=/; Secure; HttpOnly`),
    );
    expect(SIGNER_SIGN_OUT_COOKIES).toEqual(
      [0, 1, 2, 3].map((i) => `WardensecSignerAuth-${i}=; Max-Age=0; Path=/; Secure; HttpOnly`),
    );
    expect(signOutLocation({ ...ALB, signing_hostname: null })).toBe(LOGOUT);
    expect(signOutLocation({ ...ALB, signing_hostname: null, hostname: "other.example.com" })).toBe(
      `https://${COGNITO_DOMAIN}/logout?client_id=${CLIENT_ID}&logout_uri=https%3A%2F%2Fother.example.com%2Fsigned-out`,
    );
    expect(signOutResponse(ACCESS)).toBeNull();
    expect(signOutResponse({ ...ALB, hostname: null })).toBeNull();
    for (const key of ["cognito_domain", "client_id"] as const) {
      expect(signOutResponse({ ...ALB, edge: { ...ALB.edge, [key]: null } }), key).toBeNull();
    }
    expect(signOutResponse({ ...ALB, edge: { ...ALB.edge, cognito_domain: "evil.example.com" } })).toBeNull();
  });

  it("counts a response as the sign-out only when it is exactly the one config builds", () => {
    const out = signOutResponse(ALB);
    if (out === null) throw new Error("alb-cognito has a sign-out");
    expect(isSignOut(out, ALB)).toBe(true);
    expect(isSignOut({ ...out, location: "https://evil.example.com/logout" }, ALB)).toBe(false);
    expect(isSignOut({ ...out, clearCookies: [...SIGN_OUT_COOKIES] }, ALB)).toBe(false);
    expect(isSignOut({ ...out, status: 302 }, ALB)).toBe(false);
    expect(isSignOut({ status: 303, body: "", location: SIGNER_LOGOUT }, ALB)).toBe(false);
    expect(isSignOut(out, ACCESS)).toBe(false);
  });
});

// The server wrote content-length over a raw string and never once wrote content-encoding, so /findings went over the
// wire at its measured 183,065 bytes with encodedBodySize equal to decodedBodySize. Whether to compress is decided
// here so it can be tested without a socket; createConsoleServer is what applies it.
describe("what goes on the wire", () => {
  it("reads an accept-encoding the way the header is written, and takes q=0 as the refusal it is", () => {
    for (const offer of ["gzip", "gzip, deflate", "deflate, gzip;q=0.8", "br;q=1.0, gzip;q=0.9", "*", "GZIP"]) {
      expect(wantsGzip(offer), offer).toBe(true);
    }
    for (const no of [undefined, "", "identity", "br", "deflate", "gzip;q=0", "gzip;q=0.000", "x-gzip"]) {
      expect(wantsGzip(no), String(no)).toBe(false);
    }
    // Node hands a repeated header through as an array.
    expect(wantsGzip(["deflate", "gzip"])).toBe(true);
  });

  it("compresses only text this console generated, and only once it is worth a gzip frame", () => {
    expect(shouldCompress("text/html; charset=utf-8", COMPRESS_MIN_BYTES, "gzip")).toBe(true);
    expect(shouldCompress("application/json; charset=utf-8", COMPRESS_MIN_BYTES, "gzip")).toBe(true);
    // A 303 and an empty 421 carry no content-type and nothing to compress.
    expect(shouldCompress(undefined, 99_999, "gzip")).toBe(false);
    expect(shouldCompress("text/html; charset=utf-8", COMPRESS_MIN_BYTES - 1, "gzip")).toBe(false);
    expect(shouldCompress("text/html; charset=utf-8", 99_999, "identity")).toBe(false);
  });

  it("serves a font as bytes, with a year and immutability, and never as text", () => {
    const bytes = new Uint8Array([0x77, 0x4f, 0x46, 0x32, 0x00, 0xff]);
    const out = font(bytes);
    expect(out.status).toBe(200);
    expect(out.contentType).toBe("font/woff2");
    expect(out.cacheControl).toBe(ASSET_CACHE_CONTROL);
    expect(out.bytes).toBe(bytes);
    expect(out.body).toBe("");
  });

  it("gives the stylesheet and the fonts a year and immutability, which nothing else in the console gets", () => {
    const out = css("body{}");
    expect(out.contentType).toBe("text/css");
    expect(out.cacheControl).toBe(ASSET_CACHE_CONTROL);
    expect(ASSET_CACHE_CONTROL).toBe("public, max-age=31536000, immutable");
    // Every other response is no-store: it carries estate data and belongs nowhere but RAM.
    expect(securityHeaders(NONCE, consoleHeaderOptions(ALB))["cache-control"]).toBe("no-store");
  });
});
