import { describe, expect, it } from "vitest";
import { SAMPLES } from "../fieldpolicy/__fixtures__/samples.js";
import { redactResponse } from "../proof/runner/redaction.js";
import { startCpuTimer } from "../testing/__fixtures__/cpu-time.js";
import { awsMessageLine, redactString } from "./log-text.js";
import { sweep, sweepJson } from "./redact.js";

// The outbound sweep masks every credential shape the log redactor masks, and the spellings the core detectors read as
// a credential. Values are assembled here so that a repository scan sees no token in the source.
const ALNUM = "abcdefghijklmnop0123456789";
const BASIC = Buffer.from("deploy:correct horse").toString("base64");
const AKIA = `AKIA${"IOSFODNN7EXAMPLE"}`;

// Seeded, from the first `size` characters of the base64 alphabet.
function randomStrings(length: number, size: number, count: number): string[] {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let state = 7;
  const next = () => {
    state = (Math.imul(state, 1103515245) + 12345) >>> 0;
    return alphabet[Math.floor((state / 2 ** 32) * size)] as string;
  };
  return Array.from({ length: count }, () => Array.from({ length }, next).join(""));
}

describe("authorization headers", () => {
  it.each([
    ["Authorization: Bearer abcdef.ghijkl.mnop", "Authorization: Bearer [REDACTED:authorization]"],
    [`authorization: basic ${BASIC}`, "authorization: basic [REDACTED:authorization]"],
    [
      `curl -H 'Authorization: Bearer example-token-value' https`,
      "curl -H 'Authorization: Bearer [REDACTED:authorization]' https",
    ],
    [`{"Proxy-Authorization":"Basic ${BASIC}"}`, `{"Proxy-Authorization":"Basic [REDACTED:authorization]"}`],
    [`{\\"authorization\\":\\"Bearer ${ALNUM}\\"}`, `{\\"authorization\\":\\"Bearer [REDACTED:authorization]\\"}`],
    [`sent Bearer ${ALNUM} twice`, "sent Bearer [REDACTED:authorization] twice"],
    [`sent Basic ${BASIC} twice`, "sent Basic [REDACTED:authorization] twice"],
  ])("masks the credential and keeps the scheme: %s", (text, masked) => {
    const r = sweep(text);
    expect(r.text).toBe(masked);
    expect(r.counts).toEqual({ authorization: 1 });
    // The mask is not itself a hit: what was swept once is clean when the send checks it again.
    expect(sweep(r.text)).toEqual({ text: masked, counts: {}, hits: 0 });
  });

  it("masks a header's value inside a JSON document, where the name is a separate string", () => {
    const r = sweepJson({ headers: { authorization: `Bearer ${ALNUM}`, other: `Basic ${BASIC}` } });
    expect(r.counts).toEqual({ authorization: 2 });
    expect(JSON.stringify(r.value)).not.toMatch(new RegExp(`${ALNUM}|${BASIC}`));
  });

  // One header, written as a line, as JSON text, as an escaped JSON text, and as a field of a document.
  it.each([
    "Bearer abcdef.ghijkl.mnop",
    "Bearer example-token-value",
    "bearer authentication-v2",
    `Bearer ${ALNUM}`,
    `Bearer ${SAMPLES.jwt.token}`,
    `Bearer ghp_${ALNUM}`,
    `Bearer ${SAMPLES.aws_secret_key.value}`,
    `Basic ${BASIC}`,
    "Basic not-a-decodable-pair",
    "Bearer short",
    "Digest realm",
  ])("masks a header alike in text and in a document: %s", (value) => {
    for (const name of ["Authorization", "authorization", "Proxy-Authorization", "HTTP_AUTHORIZATION"]) {
      const line = sweep(`${name}: ${value}`);
      const masked = line.text.slice(`${name}: `.length);
      const field = sweepJson({ headers: { [name]: value } });
      expect(field).toEqual({ value: { headers: { [name]: masked } }, counts: line.counts, hits: line.hits });
      expect(sweepJson({ [name]: [value] }).value).toEqual({ [name]: [masked] });
      for (const document of [{ [name]: value }, { [name]: [value] }])
        expect(sweep(JSON.stringify(document)).text).toBe(JSON.stringify(sweepJson(document).value));
      const escaped = JSON.stringify(JSON.stringify({ [name]: value }));
      expect(sweep(escaped).text).toBe(JSON.stringify(JSON.stringify({ [name]: masked })));
      expect(redactResponse({ headers: { [name]: value } }).value).toEqual({ headers: { [name]: masked } });
      expect(sweepJson(field.value).hits).toBe(0);
    }
  });

  it("gives a field's name to its own value and to no other", () => {
    const document = { authorization: { note: "Bearer example-token-value" }, mode: "Basic authentication" };
    expect(sweepJson(document)).toEqual({ value: document, counts: {}, hits: 0 });
  });

  it("stays on when a caller keeps other detectors", () => {
    expect(sweep(`Authorization: Bearer ${ALNUM}`, { keep: ["high_entropy", "email", "phone"] }).hits).toBe(1);
  });
});

describe("words after an authorization header's scheme", () => {
  it.each([
    ["authorization: basic credentials are used", "authorization: basic [REDACTED:authorization] are used"],
    ["Authorization: Basic authentication.", "Authorization: Basic [REDACTED:authorization]"],
    ["Authorization: Bearer YOUR_TOKEN", "Authorization: Bearer [REDACTED:authorization]"],
    ["Authorization: Bearer your-access-token-here", "Authorization: Bearer [REDACTED:authorization]"],
    ["Authorization: Bearer ACCESS_TOKEN", "Authorization: Bearer [REDACTED:authorization]"],
    ["Authorization: Bearer xxxxxxxxxxxx", "Authorization: Bearer [REDACTED:authorization]"],
  ])("are masked and are no hit: %s", (text, masked) => {
    expect(sweep(text)).toEqual({ text: masked, counts: {}, hits: 0 });
    const [name = "", value = ""] = text.split(": ");
    expect(sweepJson({ [name]: value })).toEqual({
      value: { [name]: masked.slice(name.length + 2) },
      counts: {},
      hits: 0,
    });
  });

  it.each([
    "Bearer correcthorsebatterystaple",
    "Bearer YOUR_TOKEN_4f9a1c",
    "Bearer hunter2hunter2",
    "Bearer Credentials",
    "Bearer secret-password",
    `Basic ${BASIC}`,
  ])("a credential is still a hit: %s", (value) => {
    expect(sweep(`Authorization: ${value}`).counts).toEqual({ authorization: 1 });
  });
});

describe("credential spellings", () => {
  it.each([
    ["aws_access_key_id", AKIA],
    ["github_token", `ghp_${ALNUM}`],
    ["github_token", `github_pat_${ALNUM}`],
    ["slack_token", `xoxb-1234567890-${ALNUM}`],
    ["sk_prefix_key", `sk-or-v1-${ALNUM}`],
    ["sk_prefix_key", `sk_live_${ALNUM}`],
    ["sk_prefix_key", `sk_test_${ALNUM}`],
    ["sk_prefix_key", `sk_${"0123456789abcdef".repeat(3)}`],
    ["google_api_key", `AIza${"abcdefghijklmnopqrstuvwxyz012345678"}`],
  ] as const)("masks %s on its own and joined to a name by an underscore", (id, value) => {
    for (const text of [value, `x ${value} y`, `tok_${value}`, `"${value}"`]) {
      const r = sweep(text);
      expect(r.text).toBe(text.replace(value, `[REDACTED:${id}]`));
      expect(r.counts[id]).toBe(1);
    }
  });

  it("masks the key id of an older presigned URL and a key block whose name holds a digit", () => {
    expect(sweep("https://b.s3.amazonaws.com/k?AWSAccessKeyId=example&x=1").text).toBe(
      "https://b.s3.amazonaws.com/k?AWSAccessKeyId=[REDACTED:presigned_url]&x=1",
    );
    const block = ["-----BEGIN SSH2 ENCRYPTED PRIVATE KEY-----", "MIIE", "-----END SSH2 ENCRYPTED PRIVATE KEY-----"];
    expect(sweep(`a ${block.join("\n")} b`).text).toBe("a [REDACTED:pem] b");
  });

  it("masks an unlabelled AWS secret key whose slashes hide it from the entropy check", () => {
    const key = SAMPLES.aws_secret_key.value;
    for (const text of [key, `key=${key}`, `"${key}"`, `it was ${key}.`]) {
      const r = sweep(text);
      expect(r.text).toBe(text.replace(key, "[REDACTED:aws_secret_key]"));
      expect(r.hits).toBe(1);
    }
  });

  it("masks an AWS secret key beside its key id", () => {
    const key = SAMPLES.aws_secret_key.value;
    for (const secret of [key, `/${key.slice(1)}`, "abcdefghijklmnopqrstuvwxyzabcdefghijklmn"]) {
      expect(sweep(`export ${AKIA}:${secret} x`)).toEqual({
        text: "export [REDACTED:aws_access_key_id]:[REDACTED:aws_secret_key] x",
        counts: { aws_access_key_id: 1, aws_secret_key: 1 },
        hits: 2,
      });
      expect(sweep(`${AKIA}:${secret}`, { keep: ["aws_access_key_id"] }).text).toBe(
        `${AKIA}:[REDACTED:aws_secret_key]`,
      );
    }
    const path = "sha:reports/CloudWatch/2026/December/Results";
    expect(sweep(path).text).toBe(path);
  });

  it("masks the credentials the log redactor masks, and the log redactor the ones it masks", () => {
    const key = SAMPLES.aws_secret_key.value;
    // Addresses and planted text are no credentials, and the log keeps them.
    const kept = new Set(["email", "ipv4", "ipv6", "phone", "instruction_bait", "hex64", "evm_address", "bip39"]);
    const spelled = [
      AKIA,
      `ghp_${ALNUM}`,
      `github_pat_${ALNUM}`,
      `xoxb-1234567890-${ALNUM}`,
      `sk-or-v1-${ALNUM}`,
      `sk_live_${ALNUM}`,
      `sk_test_${ALNUM}`,
      `AIza${"abcdefghijklmnopqrstuvwxyz012345678"}`,
      SAMPLES.jwt.token,
    ];
    const headers = [
      `authorization: basic ${BASIC}`,
      "authorization: basic not-a-decodable-pair",
      "authorization: bearer abcdef.ghijkl.mnop",
      `AUTHORIZATION: BEARER ${ALNUM}`,
      `proxy-authorization=basic ${BASIC}`,
      `{"authorization":"bearer ${ALNUM}"}`,
      `{"authorization":["basic ${BASIC}"]}`,
      `{\\"authorization\\":\\"bearer ${ALNUM}\\"}`,
    ];
    const samples = [
      ...Object.entries(SAMPLES).flatMap(([id, s]) => (kept.has(id) ? [] : [s.value])),
      ...spelled.flatMap((s) => [s, `tok_${s}`, `"${s}"`]),
      `aws_secret_access_key = ${key}`,
      `${AKIA}:${key}`,
      `https://hooks.slack.com/services/T0ABC123/B0ABC123/${ALNUM}`,
      "https://user:hunter2@example.com/path",
      "https://b.s3.amazonaws.com/k?AWSAccessKeyId=example&x=1",
      "-----BEGIN SSH2 ENCRYPTED PRIVATE KEY-----\nMIIE\n-----END SSH2 ENCRYPTED PRIVATE KEY-----",
      "Authorization: Bearer abcdef.ghijkl.mnop",
      `Authorization: Basic ${BASIC}`,
      ...headers,
      `${AKIA}:${"abcdefghijklmnopqrstuvwxyzabcdefghijklmn"}`,
      `${AKIA}:${"abcdefghij/klmnopqrst/uvwxyzabcdefg/hijk"}`,
      `ASIA${AKIA.slice(4)}:${"ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMN"}`,
      `Bearer ${ALNUM}`,
      `Basic ${BASIC}`,
    ];
    for (const s of samples) {
      expect(sweep(s).hits, s).toBeGreaterThan(0);
      expect(redactString(s), s).not.toBe(s);
    }
    for (const s of headers) expect(redactString(s), s).toBe(sweep(s).text);
    for (const secret of [key, "abcdefghijklmnopqrstuvwxyzabcdefghijklmn"])
      for (const redact of [redactString, awsMessageLine, (s: string) => sweep(s).text])
        expect(redact(`export ${AKIA}:${secret} x`)).toBe(
          "export [REDACTED:aws_access_key_id]:[REDACTED:aws_secret_key] x",
        );
    for (const s of ["basic authentication is off", "a bearer credentials file", "authorization: required"])
      expect([redactString(s), awsMessageLine(s), sweep(s).text]).toEqual([s, s, s]);
    for (const s of spelled) expect(redactString(`tok_${s}`), s).toMatch(/^tok_\[REDACTED:\w+\]$/);
    for (const s of ["sk_customer_orders_2024", "gsi1_sk_created_at", "sk_learn_pipeline_v2", "disk_sku_name"])
      expect(redactString(s)).toBe(s);
  });
});

describe("a JWT inside a run of its own characters", () => {
  // The plain pattern, which reads a long run again from each start: the measure of what must be masked.
  const PLAIN = /(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;
  const JWT = ["eyJhbGciOiJI", "eyJzdWIiOiIx", "c2lnbmF0dXJl"].join(".");
  const jwtOnly = { keep: ["email", "high_entropy", "phone", "ipv4", "ipv6"] as const };

  it.each([
    [JWT, "[REDACTED:jwt]"],
    [`tok_${JWT}`, "tok_[REDACTED:jwt]"],
    [`bearer-${JWT}`, "bearer-[REDACTED:jwt]"],
    [`token.${JWT}`, "token.[REDACTED:jwt]"],
    [`eyJ_${JWT}`, "[REDACTED:jwt]"],
    [`"${JWT}", ${JWT}`, '"[REDACTED:jwt]", [REDACTED:jwt]'],
    [`eyJ${"a".repeat(5_000)}.${JWT.slice(13)}`, "[REDACTED:jwt]"],
    [SAMPLES.jwt.token, "[REDACTED:jwt]"],
    [`x${JWT}`, `x${JWT}`],
    ["eyJhbGciOiJI.short.c2lnbmF0dXJl", "eyJhbGciOiJI.short.c2lnbmF0dXJl"],
  ])("is masked, and nothing before it: %#", (text, masked) => {
    expect(sweep(text, jwtOnly).text).toBe(masked);
    expect(redactString(text).includes("[REDACTED:jwt]")).toBe(masked.includes("[REDACTED:jwt]"));
    expect(text.replace(PLAIN, "[REDACTED:jwt]")).toBe(masked);
  });

  it("agrees with the plain pattern on random runs", () => {
    let state = 41;
    const next = (n: number) => {
      state = (Math.imul(state, 1103515245) + 12345) >>> 0;
      return Math.floor((state / 2 ** 32) * n);
    };
    const parts = ["eyJ", "eyJhbGciOiJI", "eyJhbGciOiJI", "abcdefgh", "abcdefgh", "a", "-", ".", ".", "_", " ", "é"];
    let masked = 0;
    for (let i = 0; i < 20_000; i++) {
      const text = Array.from({ length: 1 + next(14) }, () => parts[next(parts.length)]).join("");
      const plain = text.replace(PLAIN, "[REDACTED:jwt]");
      if (plain !== text) masked++;
      expect(sweep(text, jwtOnly).text, text).toBe(plain);
    }
    expect(masked).toBeGreaterThan(100);
  });

  // Read again from each start, the first of these takes seconds of CPU. Read once, all take a few milliseconds.
  it.each([
    ["starts joined by an underscore", "eyJ_".repeat(25_600)],
    ["starts and one short segment", `${"eyJ_".repeat(25_600)}.a`],
    ["starts and a last segment one short", `${"eyJabcdefgh_".repeat(8_534)}.abcdefgh.abcdefg`],
    ["starts and no token before two segments", `${"a_".repeat(51_200)}.abcdefgh.abcdefgh`],
    ["starts joined by a hyphen", "eyJ-".repeat(25_600)],
  ])("reads 100 KB of %s once", (_what, text) => {
    const elapsedCpuMs = startCpuTimer();
    const swept = sweep(text, jwtOnly);
    const logged = redactString(text);
    expect(elapsedCpuMs()).toBeLessThan(500);
    expect([swept.text, logged]).toEqual([text, text]);
  });
});

describe("credentials beside names and addresses", () => {
  const KEY = SAMPLES.aws_secret_key.value;
  const SOLID = "Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kMnB8cV2xQ";
  it.each([
    [`Bearer ${"0123456789abcdef".repeat(2)}`, "Bearer [REDACTED:authorization]"],
    ["Bearer 4b1c9e0a-1234-4abc-8def-0123456789ab", "Bearer [REDACTED:authorization]"],
    ["Bearer abc123-def456-ghi789", "Bearer [REDACTED:authorization]"],
    ["sent Bearer kJ8x.Qm2v_T7bN-p4Rz~w9 today", "sent Bearer [REDACTED:authorization] today"],
    [
      `arn:aws:iam::123456789012:role/app,secret=${KEY}`,
      "arn:aws:iam::123456789012:role/app,secret=[REDACTED:aws_secret_key]",
    ],
    [`arn:aws:iam::123456789012:role/app ${KEY}`, "arn:aws:iam::123456789012:role/app [REDACTED:aws_secret_key]"],
    [`arn:aws:iam::123456789012:role/${SOLID}`, "arn:aws:iam::123456789012:role/[REDACTED:aws_secret_key]"],
    [
      `arn:aws:iam::123456789012:role/my-secret-${KEY}/x`,
      "arn:aws:iam::123456789012:role/my-secret-[REDACTED:aws_secret_key]/x",
    ],
    [
      `arn:aws:iam::123456789012:role/secret${KEY}/x`,
      "arn:aws:iam::123456789012:role/secret[REDACTED:aws_secret_key]/x",
    ],
    [
      `arn:aws:iam::123456789012:role/secrets/${KEY}-x`,
      "arn:aws:iam::123456789012:role/secrets/[REDACTED:aws_secret_key]-x",
    ],
    [
      `arn:aws:iam::123456789012:role/secrets/${SOLID}aB3d/x`,
      "arn:aws:iam::123456789012:role/secrets/[REDACTED:aws_secret_key]",
    ],
    [
      `arn:aws:iam::123456789012:role/secrets/${SOLID}aB3d`,
      "arn:aws:iam::123456789012:role/secrets/[REDACTED:aws_secret_key]",
    ],
    [`arn:aws:iam::123456789012:role/ghp_${ALNUM}`, "arn:aws:iam::123456789012:role/[REDACTED:github_token]"],
    ["secret: reports/CloudWatch/2026/December/Results", "secret: [REDACTED:aws_secret_key]"],
    [`arn:aws:iam::123456789012:role/${SOLID}aB3d`, "arn:aws:iam::123456789012:role/[REDACTED:high_entropy]"],
    [`arn:aws:iam::123456789012:role/app/${SOLID}aB3d.`, "arn:aws:iam::123456789012:role/app/[REDACTED:high_entropy]."],
    [`arn:aws:iam::123456789012:role/${SOLID.slice(0, 32)}`, "arn:aws:iam::123456789012:role/[REDACTED:high_entropy]"],
    [`arn:aws:iam::123456789012:role/${KEY}`, "arn:aws:iam::123456789012:role/[REDACTED:aws_secret_key]"],
    [`arn:aws:iam::123456789012:role/app/${KEY}/x`, "arn:aws:iam::123456789012:role/app/[REDACTED:aws_secret_key]/x"],
  ])("masks the credential only: %s", (text, masked) => {
    expect(sweep(text).text).toBe(masked);
  });

  it.each([
    ["production/deployments/app/", ""],
    ["reports/CloudWatch/2026/12/", ""],
    ["reports/CloudWatch/2026/12/", "/production/x"],
    ["", "/2026/12/Part1"],
    ["a/b/c/d/e/f/g/h/i/j/k/l/", ""],
    ["a/b/c/d/e/f/g/h/i/j/k/l/", "/m/n"],
    ["secrets/", "/x"],
    ["my-secret-app/", "/deployments/production/application/Region1/x"],
    ["app/", "."],
    ["app/", ". Next"],
    ["app/", ","],
    ["app/", "=1"],
    ["app/", "/y/[KEY]/z"],
    ["app/", "/[KEY]"],
  ])("masks a whole key in a role's path and none of the path: %s<key>%s", (before, after) => {
    const text = `arn:aws:iam::123456789012:role/${before}[KEY]${after}`;
    const masked = text.replaceAll("[KEY]", "[REDACTED:aws_secret_key]");
    const hits = text.split("[KEY]").length - 1;
    const r = sweep(text.replaceAll("[KEY]", KEY));
    expect(r).toEqual({ text: masked, counts: { aws_secret_key: hits }, hits });
    expect(sweep(r.text)).toEqual({ text: masked, counts: {}, hits: 0 });
  });

  it("masks the start of a key too when its end and the path after it read as a key", () => {
    const parts = ["aB3xK9mQ2pL7w", "Zt5RnVcW1Yd6Hs4Jf0", "Ne9Tk2W", "prod", "Region12"];
    expect(parts.slice(0, 3).join("/")).toHaveLength(40);
    expect(parts.slice(1).join("/")).toHaveLength(40);
    expect(sweep(`arn:aws:iam::123456789012:role/app/team/${parts.join("/")}`)).toEqual({
      text: "arn:aws:iam::123456789012:role/app/team/[REDACTED:aws_secret_key]",
      counts: { aws_secret_key: 1 },
      hits: 1,
    });
  });

  it("masks a key in a role's path beside its key id, and leaves it when the caller keeps keys", () => {
    const text = `arn:aws:iam::123456789012:role/${AKIA}/${KEY}`;
    expect(sweep(text).text).toBe(
      "arn:aws:iam::123456789012:role/[REDACTED:aws_access_key_id]/[REDACTED:aws_secret_key]",
    );
    expect(sweep(text, { keep: ["aws_access_key_id", "aws_secret_key"] }).text).toBe(text);
  });

  it.each(["1yBIIKZem91AFqZXKdtLKqtI9QFLYZWc", "pkiQnLVsGSDYFLdqsNXbFDAdrs87Pm6Hi2IepXLWxLLl"])(
    "masks a random role name whose capitals run into the next word: %s",
    (secret) => {
      for (const path of ["", "app/", "service-role/"])
        expect(sweep(`arn:aws:iam::123456789012:role/${path}${secret}`)).toEqual({
          text: `arn:aws:iam::123456789012:role/${path}[REDACTED:high_entropy]`,
          counts: { high_entropy: 1 },
          hits: 1,
        });
    },
  );

  it("masks nearly every random role name", () => {
    const missed = randomStrings(32, 62, 4000).filter(
      (s) => sweep(s).hits > 0 && sweep(`arn:aws:iam::123456789012:role/${s}`).hits === 0,
    );
    expect(missed.length / 4000).toBeLessThan(0.005);
  });

  const ROLE = "arn:aws:iam::123456789012:role/";
  const MASK = "[REDACTED:aws_secret_key]";

  it.each(["/x", "/production/app", "/deployments/prod12", ""])(
    "masks a whole key that holds no slash: <key>%s",
    (after) => {
      for (const before of ["secrets/", "prod/secrets/", "my-secret-app/", "app/", ""])
        for (const key of ["wJalrXUtnFEMIK7MDENGbPxRfiCY9xQp2mL4vK8z", SOLID])
          expect(sweep(`${ROLE}${before}${key}${after}`)).toEqual({
            text: `${ROLE}${before}${MASK}${after}`,
            counts: { aws_secret_key: 1 },
            hits: 1,
          });
    },
  );

  it.each([
    ["app/", "mAAnyjivW/DFXBusrsCCHKFdQ+GaLpZnFQHI2lab", "/a/b/c/d/e"],
    ["secrets/", "KhNeR/ax/j0RZ5lOiT+WItz/jqLzZW42rSnJJDvM", "/prod/app"],
    ["app/", "KhNeR/DFXBusrsCCHKFdQ+GaLpZnFQHI2lab1234", "/prod1"],
    ["app/", "wJal/DFXBusrsCCHKFdQ+GaLpZnFQHI2lab12345", "/prod"],
    ["app/", "xkq/DFXBusrsCCHKFdQ+GaLpZnFQHI2lab123456", "/app"],
  ])("masks the short start of a key where the path after it fits as its end: %s<%s>%s", (before, key, after) => {
    expect(key).toHaveLength(40);
    const { text } = sweep(`${ROLE}${before}${key}${after}`);
    expect(text.startsWith(`${ROLE}${before}${MASK}`)).toBe(true);
    expect(after.endsWith(text.slice(`${ROLE}${before}${MASK}`.length))).toBe(true);
  });

  // A shape cannot tell every key from a name: a few in ten thousand read as words.
  it.each([
    ["no slash", 63, (k: string) => !k.includes("/")],
    ["a slash", 64, (k: string) => k.includes("/")],
    ["several slashes", 64, (k: string) => k.split("/").length > 3],
  ])("shows nothing of a random key with %s, and keeps the names around it", (_what, size, wanted) => {
    const keys = randomStrings(40, size, 9000).filter(wanted);
    const before = ["app/", "secrets/", "prod/", "my-secret-app/", "prod/secrets/", ""];
    const after = ["/x", "/production/app", "/deployments/prod12", "/a/b/c/d/e", "/prod/app", "/prod1", ""];
    let [shown, lost] = [0, 0];
    keys.forEach((key, i) => {
      const [b = "", a = ""] = [before[i % before.length], after[i % after.length]];
      const { text } = sweep(`${ROLE}${b}${key}${a}`);
      const [from, to] = [text.indexOf("["), text.lastIndexOf("]") + 1];
      if (from < 0 || from > ROLE.length + b.length || text.length - to > a.length) shown++;
      else if (from < ROLE.length + b.length) lost++;
    });
    expect(keys.length).toBeGreaterThan(100);
    expect(shown / keys.length).toBeLessThan(0.001);
    expect(lost / keys.length).toBeLessThan(0.005);
  });

  it.each([
    "eksctl-prod-cluster-FargatePodExecutionRole-Xa9dLk3JfQ2z",
    "AWSReservedSSO_S3EC2RDSAdminV2_0a1b2c3d4e5f6789",
    "WebStack-VPCFlowLogIAMRole6A475D41-aB3dE5fG7hJ9",
    "PlatformDeployRole20261224123456789000000001",
    "WebStack-LogRetentionaae0aa3c5b4d4f87b02d85b201efdd8aServiceR-aB3dE5fG7hJ9",
    "PlatformDeployRole2026122412345678900001",
    "ProdExternalDNSRoute53UpdateRole2026",
    "AWSReservedSSO_WAFv2SecOpsAdmin_1a2b3c4d5e6f7890",
    "WAFv2WebACLRuleSyncRole1",
    "AWSReservedSSO_FSxEFSNetAdmin_0a1b2c3d4e5f6789",
    "AWSReservedSSO_DBOpsRDSMySQL8_0a1b2c3d4e5f6789",
    "GRPCv2GatewayIAMRole2",
  ])("keeps a role's name under any path and after a masked key: %s", (name) => {
    for (const path of ["", "app/", "secrets/", "prod/secrets/", "my-secret-app/"]) {
      expect(sweep(`${ROLE}${path}${name}`)).toEqual({ text: `${ROLE}${path}${name}`, counts: {}, hits: 0 });
      for (const key of [KEY, SOLID]) {
        const masked = `${ROLE}${path}${MASK}/${name}`;
        expect(sweep(`${ROLE}${path}${key}/${name}`).text).toBe(masked);
        expect(sweep(masked)).toEqual({ text: masked, counts: {}, hits: 0 });
      }
    }
  });

  it("still masks a random name under a label and after a masked key", () => {
    for (const length of [32, 40]) {
      const secrets = randomStrings(length, 62, 4000).filter((s) => sweep(s).hits > 0);
      for (const path of ["secrets/", `app/${KEY}/`]) {
        const missed = secrets.filter((s) => sweep(`${ROLE}${path}${s}`).text.endsWith(s));
        expect(missed.length / secrets.length).toBeLessThan(0.005);
      }
    }
  });

  // Every slash starts a place to look at, and each place is read once.
  it.each([
    ["slashes", "/"],
    ["short mixed segments", "aB1/"],
    ["names and dates", "CloudWatch/2026/12/"],
    ["keys", `${KEY}/`],
    ["keys without a slash", `${SOLID}/`],
    ["labels", "secrets/"],
    ["masks", "[REDACTED:aws_secret_key]/"],
    ["masks that never close", "[REDACTED:"],
    ["one long segment", SOLID],
  ])("reads a 100 KB role path of %s in linear time", (_what, part) => {
    const text = `arn:aws:iam::123456789012:role/${part.repeat(Math.ceil(102_400 / part.length))}`;
    const elapsedCpuMs = startCpuTimer();
    const swept = sweep(text);
    expect(elapsedCpuMs()).toBeLessThan(1_000);
    expect([KEY, SOLID].some((key) => swept.text.includes(key))).toBe(false);
  });

  it("masks nearly every random key that holds a slash", () => {
    const keys = randomStrings(40, 64, 8000).filter((k) => k.includes("/"));
    const missed = keys.filter((k) => sweep(k).hits === 0);
    expect(keys.length).toBeGreaterThan(3000);
    expect(missed.length / keys.length).toBeLessThan(0.005);
  });
});

describe("plain text", () => {
  it.each([
    "Basic authentication is off and Bearer authentication is on",
    "Basic selector values are hashed",
    "Basic registries may omit scan metadata",
    "Basic constraints, basic information, basic monitoring",
    "bearer tokens expire; the bearer credentials were rotated",
    "Bearer AuthenticationRequiredException",
    "Basic AmazonEKSClusterPolicy and Basic AWSLambdaBasicExecutionRole",
    "Basic t3.medium, Bearer v2.14.0",
    "authorization: required",
    "Authorization mode: API_AND_CONFIG_MAP",
    "AWSLambdaBasicExecutionRole",
    "arn:aws:iam::123456789012:policy/service-role/AWSLambdaBasicExecutionRole",
    "sk_customer_orders_2024 and pk_customer_orders_2024",
    "gsi1_sk_created_at",
    "sk_learn_pipeline_v2",
    "task_sk_index, disk_sku_name",
    "run 01J9Q3ZK2M7HX8ABCDEFGHJKMN",
    "t/4b1c9e0a-1234-4abc-8def-0123456789ab",
    "wardensec-state-prod-abcdefgh",
    // Forty characters, as an AWS secret key has.
    "wardensec/findings/01J9Q3ZK2M7HX8ABCDEFG",
    "warden/state/findings/open/2026/12/24/01",
    "arn:aws:s3:::bucket/Exports/Daily/2026/AthenaResults/part01",
    "reports/CloudWatch/2026/December/Results",
    "S3/CloudTrail/2026/12/24/us/East1/Part01",
    "Reports/CloudWatch/3f9a1c8c02de4b1c9e0a1",
    "Findings/OpenCases/01J9Q3ZK2M7HX8ABCDEFG",
    "arn:aws:iam::123456789012:role/reports/CloudWatch/2026/December/Results",
    "arn:aws:iam::123456789012:role/service-role/SecretsRotation/Production/Region1/DatabaseCredentialsRotationRole",
    "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/us-east-1/AWSReservedSSO_AdministratorAccess_0a1b2c3d4e5f6789",
    "arn:aws-us-gov:iam::123456789012:role/WebStack-TaskExecutionRole30FC0FBB-nT8zQ2kLmX4v",
    "arn:aws:iam::123456789012:role/wardensec-base-ScannerPodRole-7HqLm2XvB9cT",
    "arn:aws:iam::123456789012:role/WebStack-CustomS3AutoDeleteObjectsCustomResourceProviderRole3B1BD092-1Q2W3E4R5T6Y7",
    "arn:aws:iam::123456789012:role/service-role/AmazonSageMaker-ExecutionRole-20261224T123456",
    "arn:aws:iam::123456789012:role/eksctl-prod-addon-iamserviceaccount-kube-sys-Role1-Ab3dEf9GhJ2k",
    "arn:aws:iam::123456789012:role/eksctl-Demo-nodegroup-ng-1-NodeInstanceRole-1ABCDEFGHIJKL",
    "arn:aws:iam::123456789012:role/StackSet-Base-4b1c9e0a-1234-4abc-8def-0123456789ab-ExecutionRole-kLmX4vnT8zQ2",
    "arn:aws:iam::123456789012:role/PlatformDeployRole20261224123456789000000001",
    "arn:aws:iam::123456789012:role/eksctl-prod-cluster-FargatePodExecutionRole-Xa9dLk3JfQ2z",
    "arn:aws:iam::123456789012:role/aws-service-role/spot.amazonaws.com/AWSServiceRoleForEC2Spot",
    "arn:aws:iam::123456789012:role/prod-ALBIngressControllerIAMRole-1Q2W3E4R5T6Y7",
    "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_S3EC2RDSAdminV2_0a1b2c3d4e5f6789",
    "arn:aws:iam::123456789012:role/WebStack-VPCFlowLogIAMRole6A475D41-aB3dE5fG7hJ9",
    "arn:aws:iam::123456789012:role/WebStack-CustomCDKBucketDeployment8693BB64968944B69AAFB0CC9EB8-aB3dE5fG7hJ9",
    "arn:aws:iam::123456789012:role/WebStack-LogRetentionaae0aa3c5b4d4f87b02d85b201efdd8aServiceR-aB3dE5fG7hJ9",
    "arn:aws:iam::123456789012:role/WebStack-AWS679f53fac002430cb0da5b7982bd2287ServiceRoleC1EA0FF2-aB3dE5fG7hJ9",
    "arn:aws:iam::123456789012:role/service-role/AmazonSageMakerServiceCatalogProductsUseRole",
    "arn:aws:iam::123456789012:role/EKSNodeIAMRoleV2ForBatch3Jobs",
    "arn:aws:iam::123456789012:role/IAMRoleForEKSNodes1/Production/AthenaRes",
    "Bearer authentication-v2 is enabled.",
    "Bearer OAuth2AuthenticationRequiredException",
    "Bearer token-format-2026-12-24 replaces it",
  ])("is left as it was: %s", (text) => {
    expect(sweep(text, { packs: ["core", "crypto"] })).toEqual({ text, counts: {}, hits: 0 });
  });
});

// The two detectors whose token holds its own word boundaries. The patterns they replaced are kept here as the measure
// of what must still be redacted: the bound may cost no redaction. `_` joins names, so it hides no token after it.
describe("a token in a run of its own characters", () => {
  const JWT_BEFORE = /(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;
  const EMAIL_BEFORE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b/g;
  const JWT = ["eyJhbGciOiJI", "eyJzdWIiOiIx", "c2lnbmF0dXJl"].join(".");
  const jwtOnly = { keep: ["email", "high_entropy", "phone", "ipv4", "ipv6"] as const };
  const emailOnly = { keep: ["jwt", "high_entropy", "phone", "ipv4", "ipv6"] as const };

  it.each([
    ["alone", JWT, "[REDACTED:jwt]"],
    ["after a dash", `bearer-${JWT}`, "bearer-[REDACTED:jwt]"],
    ["after an underscore", `tok_${JWT}`, "tok_[REDACTED:jwt]"],
    ["after a dot", `token.${JWT}`, "token.[REDACTED:jwt]"],
    ["after a segment that starts like one", `eyJ-${JWT}`, "[REDACTED:jwt]"],
    ["in a header", `Authorization: Bearer ${JWT}, x`, "Authorization: Bearer [REDACTED:jwt], x"],
    ["twice", `${JWT} ${JWT}`, "[REDACTED:jwt] [REDACTED:jwt]"],
    ["with a long header", `eyJ${"a".repeat(5_000)}.${JWT.slice(13)}`, "[REDACTED:jwt]"],
  ])("a JWT is redacted %s", (_where, text, want) => {
    const out = sweep(text, jwtOnly);
    expect(out.text).toBe(want);
    expect(out.text).toBe(text.replace(JWT_BEFORE, "[REDACTED:jwt]"));
  });

  it.each([
    ["alone", "ann@example.com"],
    ["with separators", "ann.b+c%d_e-f@mail.example.co.uk"],
    ["after a dash", "to:-ann@example.com"],
    ["after an accented letter", "éann@example.com"],
    ["with a local part past sixty-four characters", `${"svc-".repeat(40)}x@project.iam.example.com`],
  ])("an email address is redacted %s", (_where, text) => {
    const out = sweep(`<${text}>`, emailOnly);
    expect(out.counts).toEqual({ email: 1 });
    expect(out.text).not.toContain("@");
    expect(out.text.length).toBeLessThanOrEqual(`<${text}>`.replace(EMAIL_BEFORE, "[REDACTED:email]").length);
  });

  it("text that is neither stays as it is", () => {
    for (const text of [
      "a.b.c",
      "eyJ-short.a.b",
      "eyJhbGciOiJI.short.x",
      "user@host",
      "xeyJhbGciOiJI.eyJzdWIiOiIx.c2lnbmF0",
    ])
      expect(sweep(text, { keep: ["high_entropy"] }), text).toEqual({ text, counts: {}, hits: 0 });
  });

  it("agrees with the unbounded patterns on random runs", () => {
    let seed = 41;
    const next = (n: number) => {
      seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
      return Math.floor((seed / 2_147_483_648) * n);
    };
    const parts = ["eyJ", "eyJhbGciOiJI", "abcdefgh", "a", "-", ".", ".", "@", "example", ".com", " ", "_", "é", "%"];
    for (let i = 0; i < 4_000; i++) {
      const text = Array.from({ length: 1 + next(14) }, () => parts[next(parts.length)]).join("");
      expect(sweep(text, jwtOnly).text, text).toBe(text.replace(JWT_BEFORE, "[REDACTED:jwt]"));
      expect(sweep(text, emailOnly).hits, text).toBeGreaterThanOrEqual((text.match(EMAIL_BEFORE) ?? []).length);
    }
  });

  it("a 100 KB run of dashes with no address is swept at once", () => {
    const text = "a-".repeat(50_000);
    const elapsedCpuMs = startCpuTimer();
    expect(sweep(text)).toEqual({ text, counts: {}, hits: 0 });
    expect(elapsedCpuMs()).toBeLessThan(500);
  });

  // Quadratic, these take minutes; read once, a few milliseconds.
  it.each([
    ["separators and no address", "a.".repeat(500_000)],
    ["dashes and no address", "a-".repeat(500_000)],
    ["token starts and no dot", "eyJ-".repeat(250_000)],
    ["token starts joined by underscores", "eyJ_".repeat(250_000)],
    ["token starts joined by underscores, and two segments", `${"eyJ_".repeat(250_000)}.abcdefgh.abc`],
    ["token starts in segments", "eyJ_.eyJ-.".repeat(100_000)],
    ["token starts and one short segment", `${"eyJ-".repeat(250_000)}.a`],
    ["token starts and two segments", `${"eyJabcdefgh-".repeat(80_000)}.abcdefgh.abc`],
    ["an address whose domain never ends", `a@${"a.".repeat(500_000)}1`],
  ])("a megabyte of %s is swept in linear time", (_what, text) => {
    const elapsedCpuMs = startCpuTimer();
    sweep(text, { keep: ["high_entropy"] });
    expect(elapsedCpuMs()).toBeLessThan(5_000);
  });
});
