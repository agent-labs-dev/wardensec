import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { ConsoleConfig, EDGE_CONFIG_KEYS } from "../model/config.js";
import { ConfigInvalidError } from "../model/errors.js";
import {
  ALB_ACCOUNT,
  ALB_ARN,
  ALB_CLIENT_ID,
  ALB_EMAIL,
  ALB_KID,
  ALB_NOW,
  ALB_REGION,
  ALB_SUB,
  ALB_USER_POOL_ID,
  albKeyPem,
  albKeys,
  albToken,
} from "./__fixtures__/alb.js";
import * as identityModule from "./identity.js";
import { albVerifier, IDENTITY_HEADERS, verifierFor } from "./identity.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));

function edgeConsole(edge: Record<string, unknown> = {}): ConsoleConfig {
  return ConsoleConfig.parse({
    enabled: true,
    hostname: "console.wardensec.example.com",
    signing_hostname: "sign.wardensec.example.com",
    edge: {
      alb_arn: ALB_ARN,
      user_pool_id: ALB_USER_POOL_ID,
      client_id: ALB_CLIENT_ID,
      cognito_domain: `wardensec-edge-abcdefgh.auth.${ALB_REGION}.amazoncognito.com`,
      zone: "wardensec.example.com",
      zone_name_servers: ["ns-1.awsdns-01.org", "ns-2.awsdns-02.co.uk", "ns-3.awsdns-03.com", "ns-4.awsdns-04.net"],
      edge_subnet_cidrs: ["10.0.192.0/26", "10.0.192.64/26"],
      setup_secret_name: "wardensec/abcdefgh/bootstrap-operator",
      tg_console_arn: `arn:aws:elasticloadbalancing:${ALB_REGION}:${ALB_ACCOUNT}:targetgroup/wardensec-wardensec-dev-con/0123456789abcdef`,
      tg_signer_arn: `arn:aws:elasticloadbalancing:${ALB_REGION}:${ALB_ACCOUNT}:targetgroup/wardensec-wardensec-dev-sig/fedcba9876543210`,
      ...edge,
    },
  });
}

describe("verifierFor: alb-cognito", () => {
  it("reads x-amzn-oidc-data and verifies against the key service in the console's own region", async () => {
    const urls: string[] = [];
    const verifier = verifierFor(edgeConsole(), ALB_REGION, (url) => {
      urls.push(url);
      return Promise.resolve(new Response(albKeyPem()));
    });
    expect(verifier.provider).toBe("alb-cognito");
    expect(verifier.header).toBe("x-amzn-oidc-data");
    expect(await verifier.verify(albToken(), ALB_NOW)).toEqual({
      ok: true,
      identity: { key: `cognito:${ALB_SUB}`, email: ALB_EMAIL },
    });
    expect(urls).toEqual([`https://public-keys.auth.elb.${ALB_REGION}.amazonaws.com/${ALB_KID}`]);
  });

  it("refuses a null provider, each missing edge key, and a load balancer or pool in another region", () => {
    expect(() => verifierFor(ConsoleConfig.parse({ enabled: true }), ALB_REGION)).toThrow(ConfigInvalidError);
    expect(() => verifierFor(ConsoleConfig.parse({}), ALB_REGION)).toThrow(/no console provider/);
    expect(EDGE_CONFIG_KEYS).toHaveLength(10);
    for (const key of EDGE_CONFIG_KEYS) {
      expect(() => verifierFor(edgeConsole({ [key]: null }), ALB_REGION), key).toThrow(
        new RegExp(`alb-cognito needs every console.edge value; missing: ${key}$`),
      );
    }
    expect(() => verifierFor(edgeConsole(), "us-east-2")).toThrow(
      /the load balancer is in eu-central-1, but this console runs in us-east-2/,
    );
    expect(() => verifierFor(edgeConsole({ user_pool_id: "us-east-2_Example123" }), ALB_REGION)).toThrow(
      /the user pool is in us-east-2, but this console runs in eu-central-1/,
    );
    expect(() => verifierFor(edgeConsole(), "not-a-region")).toThrow(ConfigInvalidError);
    expect(() => verifierFor(edgeConsole({}), ALB_REGION)).not.toThrow();
  });
});

// The Cloudflare Access sign-in provider is deleted. The console is the load balancer with Cognito, or off. This
// replaces the cloudflare-access verifier's tests: a configuration that names it, or its keys, is refused where it is
// read, and the seam knows one header.
describe("the console accepts only the load balancer's signed identity header", () => {
  it("is refused as a provider, and its keys are refused as unknown", () => {
    expect(ConsoleConfig.safeParse({ provider: "cloudflare-access" }).success).toBe(false);
    expect(ConsoleConfig.safeParse({ team_domain: "example-team.cloudflareaccess.com" }).success).toBe(false);
    expect(ConsoleConfig.safeParse({ aud: "a".repeat(64) }).success).toBe(false);
  });

  it("leaves the seam one header, the load balancer's signed one", () => {
    expect(Object.keys(IDENTITY_HEADERS)).toEqual(["alb-cognito"]);
    expect(identityModule).not.toHaveProperty("accessVerifier");
  });
});

describe("albVerifier", () => {
  it("names its provider and header", async () => {
    const verifier = albVerifier(
      { albArn: ALB_ARN, clientId: ALB_CLIENT_ID, userPoolId: ALB_USER_POOL_ID, region: ALB_REGION },
      albKeys(),
    );
    expect(IDENTITY_HEADERS).toEqual({ "alb-cognito": "x-amzn-oidc-data" });
    expect([verifier.provider, verifier.header]).toEqual(["alb-cognito", "x-amzn-oidc-data"]);
    expect((await verifier.verify(albToken(), ALB_NOW)).ok).toBe(true);
  });
});

// Invariant (item 2): nothing the console or the setup responder runs reads the load balancer's unsigned headers, a
// cookie or the query string, except the one place the console builds a route's parsed query.
const BANNED: readonly [string, RegExp][] = [
  ["the unsigned access-token header", /x-amzn-oidc-accesstoken/i],
  ["the unsigned identity header", /x-amzn-oidc-identity/i],
  ["a cookie read", /\bheaders\s*(?:\.\s*cookie\b|\[\s*["'`]cookie["'`]\s*\])|["'`]cookie["'`]/i],
  ["the query string", /\bsearchParams\b/],
];
// ConsoleRequest.query: server.ts parses the URL once for the routes; a verifier is handed one header value, never this.
const EXEMPT: readonly { file: string; pattern: RegExp }[] = [
  { file: "src/console/server.ts", pattern: /\burl\.searchParams\b/g },
];

function sources(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name !== "__fixtures__") out.push(...sources(path));
    } else if (/\.(?:ts|js|mjs|cjs)$/.test(entry.name) && !/\.test\.[a-z]+$/.test(entry.name)) {
      out.push(path);
    }
  }
  return out;
}

function offendersIn(rel: string, text: string): string[] {
  let scanned = text;
  for (const exempt of EXEMPT) if (exempt.file === rel) scanned = scanned.replace(exempt.pattern, "");
  return BANNED.filter(([, re]) => re.test(scanned)).map(([what]) => `${rel}: ${what}`);
}

describe("the identity boundary source scan", () => {
  it("finds no unsigned header, cookie or query-string read under src/console or src/install outside tests", () => {
    const offenders: string[] = [];
    let files = 0;
    for (const dir of ["src/console", "src/install"]) {
      const abs = join(ROOT, dir);
      if (!existsSync(abs)) continue;
      for (const file of sources(abs)) {
        files++;
        offenders.push(...offendersIn(relative(ROOT, file).replaceAll("\\", "/"), readFileSync(file, "utf8")));
      }
    }
    expect(files).toBeGreaterThan(20);
    expect(offenders).toEqual([]);
  });

  it("catches each banned read, and passes the reads that are allowed", () => {
    for (const bad of [
      'req.headers["x-amzn-oidc-accesstoken"]',
      "single(raw.headers, 'X-Amzn-Oidc-Identity')",
      "raw.headers.cookie",
      'headers["cookie"]',
      'single(raw.headers, "cookie")',
      "new URL(raw.url).searchParams.get('next')",
    ]) {
      expect(offendersIn("src/install/handler.ts", bad), bad).not.toEqual([]);
    }
    for (const good of [
      'single(raw.headers, "x-amzn-oidc-data")',
      'headers["set-cookie"] = "WardensecConsoleAuth-0=; Max-Age=0"',
      "event.queryStringParameters",
    ]) {
      expect(offendersIn("src/install/handler.ts", good), good).toEqual([]);
    }
    expect(offendersIn("src/console/server.ts", "query: url.searchParams")).toEqual([]);
    expect(offendersIn("src/console/routes/read.ts", "query: url.searchParams")).not.toEqual([]);
  });
});
