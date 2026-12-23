import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { confirmRequestKey } from "./confirm.js";
import { cancelKey } from "./hold.js";
import { inputOf, readEnv, VERIFIER_ENV, VERIFIER_INPUTS } from "./inputs.js";

// The verifier's inputs, enumerated, and the state layout.

const ENV: Record<string, string> = {
  WD_INSTALL_ID: "a2b3c4d5",
  WD_STATE_BUCKET: "wardensec-state-111122223333",
  WD_AUTHORITY_BUCKET: "wardensec-authority-111122223333-abcdefgh-g01",
  WD_HUB_ACCOUNT: "111122223333",
  WD_SIGNING_HOST: "sign.wardensec.example.com",
  WD_GENESIS_SHA256: "0123456789abcdef".repeat(4),
  WD_RELEASE: "v1.0.0-rc.1",
  WD_DEFEND_EIP: "203.0.113.7",
  WD_STS_VPCE_DNS: "vpce-0abc.sts.eu-central-1.vpce.amazonaws.com",
  WD_TRAIL_QUEUE: "arn:aws:sqs:eu-central-1:111122223333:wardensec-defend-trail",
  WD_INTAKE_QUEUE: "arn:aws:sqs:eu-central-1:111122223333:wardensec-defend-intake",
  WD_ORDER_QUEUE: "arn:aws:sqs:eu-central-1:111122223333:wardensec-defend-orders",
  WD_ORDER_WIDE_QUEUE: "arn:aws:sqs:eu-central-1:111122223333:wardensec-defend-orders-wide",
  WD_PAGER_TOPIC: "arn:aws:sns:eu-central-1:111122223333:wardensec-pager",
  WD_CONFIRM_MAC_ARN: "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
};

describe("the environment", () => {
  it("is read whole and frozen when every variable has its shape", () => {
    const r = readEnv({ ...ENV, PATH: "/usr/bin", NODE_OPTIONS: "--disallow-code-generation-from-strings" });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(Object.keys(r.env)).toEqual([...VERIFIER_ENV]);
      expect(Object.isFrozen(r.env)).toBe(true);
    }
  });

  it("reads ECS only from the installed hosting setting", () => {
    expect(readEnv({ ...ENV, WD_HOSTING: "ecs" })).toMatchObject({ ok: true, env: { WD_HOSTING: "ecs" } });
    expect(readEnv({ ...ENV, WD_HOSTING: "" })).toEqual({ ok: false, reason: "env_malformed" });
  });

  it("is refused when a variable is missing or empty", () => {
    for (const name of VERIFIER_ENV) {
      const { [name]: _gone, ...rest } = ENV;
      expect(readEnv(rest), name).toEqual({ ok: false, reason: "env_missing" });
      expect(readEnv({ ...ENV, [name]: "" }), name).toEqual({ ok: false, reason: "env_missing" });
    }
  });

  it("is refused when a variable has the wrong shape", () => {
    const bad: Record<string, string[]> = {
      WD_INSTALL_ID: ["wardensec", "A2B3C4D5", "a2b3c4d"],
      WD_STATE_BUCKET: ["UPPER", "a", "xn--bucket", "b/../c"],
      WD_AUTHORITY_BUCKET: [
        "wardensec-state-111122223333",
        "wardensec-authority-111122223333-abcdefgh",
        "wardensec-authority-1111-x-g01",
      ],
      WD_HUB_ACCOUNT: ["11112222333", "1111222233334", "abcdabcdabcd"],
      WD_SIGNING_HOST: ["https://sign.example.com", "sign.example.com/", "localhost", "a b.com"],
      WD_GENESIS_SHA256: ["A".repeat(64), "a".repeat(63), `sha256:${"a".repeat(57)}`],
      WD_RELEASE: ["1.0.0", "v1.0", "v1.0.0;rm"],
      WD_DEFEND_EIP: ["256.1.1.1", "1.2.3", "::1", "01.2.3.4"],
      WD_STS_VPCE_DNS: ["sts.amazonaws.com.", "*.sts.amazonaws.com"],
      WD_TRAIL_QUEUE: [
        "arn:aws:sns:eu-central-1:111122223333:wardensec-defend-trail",
        "arn:aws:sqs:eu-central-1:111122223333:other",
      ],
      WD_INTAKE_QUEUE: [
        "arn:aws:sns:eu-central-1:111122223333:wardensec-defend-intake",
        "arn:aws:sqs:eu-central-1:111122223333:other",
      ],
      WD_ORDER_QUEUE: ["arn:aws:sns:eu-central-1:111122223333:wardensec-defend-orders", "wardensec-defend-orders"],
      WD_ORDER_WIDE_QUEUE: [
        "arn:aws:sns:eu-central-1:111122223333:wardensec-defend-orders-wide",
        "wardensec-defend-orders-wide",
      ],
      WD_PAGER_TOPIC: [
        "arn:aws:sqs:eu-central-1:111122223333:wardensec-pager",
        "arn:aws:sns:eu-central-1:1:wardensec-pager",
      ],
      // An alias can be moved to another key; only the key's own ARN pins it.
      WD_CONFIRM_MAC_ARN: [
        "arn:aws:kms:eu-central-1:111122223333:alias/wardensec-defend-confirm",
        "alias/wardensec-defend-confirm",
        "1234abcd-12ab-34cd-56ef-1234567890ab",
      ],
    };
    for (const [name, values] of Object.entries(bad)) {
      for (const v of values)
        expect(readEnv({ ...ENV, [name]: v }), `${name}=${v}`).toEqual({ ok: false, reason: "env_malformed" });
    }
  });

  it("is refused when it holds a WD_ variable the template does not set", () => {
    expect(readEnv({ ...ENV, WD_SCOPE_ACCOUNTS: "444455556666" })).toEqual({ ok: false, reason: "env_extra" });
    // One install per estate: an instance variable is not the template's, and is refused.
    expect(readEnv({ ...ENV, WD_INSTANCE_ID: "prod-1" })).toEqual({ ok: false, reason: "env_extra" });
  });
});

describe("a state key", () => {
  it("is admitted by exactly the input whose prefix is longest", () => {
    expect(inputOf("console/defend/plans/2026100912/01J.json")).toBe("plan_requests");
    expect(inputOf("console/defend/acts/2026100912/abc.json")).toBe("act_requests");
    expect(inputOf("console/defend/sigs/abc/cred.json")).toBe("signatures");
    expect(inputOf("authority/r/000000000001.json")).toBe("authority");
    expect(inputOf("proposals/defend/2026100912/01J.json")).toBe("proposals");
    // The case page's ask and the case objects the scanner hands Defend.
    expect(inputOf("console/defend/case-plans/2026100912/01J.json")).toBe("plan_requests");
    expect(inputOf(`proposals/cases/${"a".repeat(64)}.json`)).toBe("cases");
    expect(inputOf("defend/head.json")).toBe("own");
    expect(inputOf("runs/01J.json")).toBe("evidence");
    expect(inputOf("license/license.json")).toBe("license");
  });

  it("is refused when no input names it, or it could climb out of its prefix", () => {
    for (const key of [
      "",
      "console/defend/",
      "console/decisions/x.json",
      "console/defend",
      "proposals/other/x.json",
      "defend",
      "/defend/head.json",
      "defend/../console/x.json",
      "defend\\head.json",
      "secrets/x",
      `defend/${"x".repeat(1100)}`,
    ]) {
      expect(inputOf(key), key).toBeNull();
    }
  });

  it("lists each input once, with prefixes only for state", () => {
    const ids = VERIFIER_INPUTS.map((i) => i.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const i of VERIFIER_INPUTS) {
      if (i.source === "state") expect(i.prefixes.length, i.id).toBeGreaterThan(0);
      else expect(i.prefixes, i.id).toEqual([]);
      for (const p of i.prefixes as readonly string[])
        expect(p, i.id).toMatch(/^[a-z]+(-[a-z]+)*(\/[a-z]+(-[a-z]+)*)*\/$/);
    }
  });
});

// Every prefix the console's Defend routes write under console/defend/ is an input the verifier admits, as the
// console's own writes, with no authority until judged. The keys are read from the routes' source and from the two
// verifier key builders those routes file with (a confirmation, a cancel), so a new write prefix that is not admitted
// fails here rather than being refused at the verifier.
describe("the console's Defend writes", () => {
  const source = readFileSync(new URL("../console/routes/defend.ts", import.meta.url), "utf8");
  const H = "a".repeat(64);
  const keys = [
    ...[...source.matchAll(/console\/defend\/[a-z-]+\//g)].map((m) => m[0]),
    confirmRequestKey(H, "A".repeat(22), H),
    cancelKey(H, H),
  ];
  const written = [...new Set(keys.map((k) => /^console\/defend\/[a-z-]+\//.exec(k)?.[0] ?? k))].sort();
  expect(source).toContain("confirmRequestKey(");
  expect(source).toContain("cancelKey(");

  it("are each admitted by inputOf, as a console input", () => {
    expect(written).toEqual([
      "console/defend/acts/",
      "console/defend/cancels/",
      "console/defend/case-plans/",
      "console/defend/confirms/",
      "console/defend/plan-sigs/",
      "console/defend/plans/",
      "console/defend/signed-plans/",
      "console/defend/sigs/",
    ]);
    for (const prefix of written) {
      const id = inputOf(`${prefix}${"a".repeat(64)}.json`);
      expect(id, prefix).not.toBeNull();
      expect(VERIFIER_INPUTS.find((i) => i.id === id)?.writer, prefix).toBe("console");
    }
  });

  it("keep the longest prefix: a signed plan is never a plan request", () => {
    expect(inputOf("console/defend/signed-plans/x.json")).toBe("signed_plans");
    expect(inputOf("console/defend/plan-sigs/x.json")).toBe("plan_signatures");
    expect(inputOf("console/defend/cancels/x.json")).toBe("cancels");
    expect(inputOf("console/defend/plans/x.json")).toBe("plan_requests");
  });
});
