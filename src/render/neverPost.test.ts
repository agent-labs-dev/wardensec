import { describe, expect, it } from "vitest";
import { hubAccountOf } from "../model/config.js";
import type { Finding } from "../model/finding.js";
import {
  ACCT_A,
  baselineInput,
  coverageInput,
  dailyInput,
  failedInput,
  keyBurst,
  quietInput,
  reminderItem,
} from "./__fixtures__/digest.js";
import { MAX_PAYLOAD_BYTES, messageText, payloadBytes, type SlackMessage } from "./blocks.js";
import { UNTRUSTED_MAX } from "./escape.js";
import { renderDigest, renderedText } from "./index.js";
import {
  boardUrl,
  buildDoc,
  CLUSTERS_FROM_AWS,
  CLUSTERS_FROM_INSIDE,
  clusterRatioLine,
  clusterRatioNote,
  clusterRatios,
  runbooksUrl,
} from "./layouts.js";
import {
  clusterRatiosMissing,
  type NeverPostCode,
  neverPost,
  neverPostThread,
  type RenderedDigest,
} from "./neverPost.js";
import { copyFor } from "./templates.js";
import { DigestInput, type DigestThread, MAX_REPLIES } from "./types.js";

function rendered(raw: unknown): { input: DigestInput; digest: RenderedDigest } {
  const input = DigestInput.parse(raw);
  const r = renderDigest(input);
  if (!r.ok) throw new Error(`refused: ${JSON.stringify(r.violations)}`);
  return { input, digest: { doc: r.doc, messages: r.messages } };
}

function withText(raw: unknown, extra: string): { input: DigestInput; digest: RenderedDigest } {
  const { input, digest } = rendered(raw);
  const first = digest.messages[0] as SlackMessage;
  const block = first.blocks[0];
  if (block?.type === "section" && block.text !== undefined) block.text.text = `${block.text.text}\n${extra}`;
  return { input, digest };
}

function codes(x: { input: DigestInput; digest: RenderedDigest }): NeverPostCode[] {
  return neverPost(x.input, x.digest).map((v) => v.code);
}

describe("never-post gate: the literal layouts pass", () => {
  it.each([
    ["daily", dailyInput],
    ["quiet", quietInput],
    ["baseline", baselineInput],
    ["partial", coverageInput],
    ["failed", failedInput],
  ])("%s layout has no violation", (_name, make) => {
    expect(codes(rendered(make()))).toEqual([]);
  });

  it("standing-CRIT reminder has no violation", () => {
    const input = dailyInput();
    input.items.push(reminderItem(14));
    expect(codes(rendered(input))).toEqual([]);
  });
});

describe("never-post gate: one violating fixture per list item", () => {
  it("SWEEP_HIT: a secret value, key id, token or connection string", () => {
    expect(codes(withText(dailyInput(), "key AKIAEXAMPLE000000001"))).toContain("SWEEP_HIT");
    expect(codes(withText(dailyInput(), "token xoxb-123456789012-abcdefghijkl"))).toContain("SWEEP_HIT");
    expect(codes(withText(dailyInput(), "https://user:pass@db.internal/x"))).toContain("SWEEP_HIT");
  });

  it("CANARY_SURVIVED: a seeded synthetic secret", () => {
    expect(codes(withText(dailyInput(), "AKIAFIREKEEPCANARY01"))).toContain("CANARY_SURVIVED");
  });

  it("KEYED_HASH: a fingerprint or keyed hash instead of detector + location", () => {
    expect(codes(withText(dailyInput(), `hmac ${"0123456789abcdef".repeat(2)}`))).toContain("KEYED_HASH");
  });

  it("ACCOUNT_NUMBER: a full account number outside the state-bucket link", () => {
    expect(codes(withText(dailyInput(), `[${ACCT_A}]`))).toContain("ACCOUNT_NUMBER");
    expect(codes(rendered(dailyInput()))).not.toContain("ACCOUNT_NUMBER");
  });

  it("IP_ADDRESS: any IP", () => {
    expect(codes(withText(dailyInput(), "from 203.0.113.9"))).toContain("IP_ADDRESS");
    expect(codes(withText(dailyInput(), "from 2001:db8::9"))).toContain("IP_ADDRESS");
  });

  it("UNTAGGED_UNTRUSTED and UNTRUSTED_TOO_LONG: a verbatim untrusted string", () => {
    const x = withText(dailyInput(), "by ci-deployer-2 directly");
    expect(codes(x)).toContain("UNTAGGED_UNTRUSTED");
    const y = withText(dailyInput(), `‹${"z".repeat(60)}›`);
    expect(codes(y)).toContain("UNTRUSTED_TOO_LONG");
  });

  it("MENTION and SLACK_CONTROL: @ mentions or control sequences", () => {
    expect(codes(withText(dailyInput(), "ping @channel"))).toContain("MENTION");
    expect(codes(withText(dailyInput(), "ping &lt;!here&gt;"))).toContain("SLACK_CONTROL");
    expect(codes(withText(dailyInput(), "&lt;@U0123&gt;"))).toContain("SLACK_CONTROL");
  });

  it("UNESCAPED_MARKUP: raw < > or &", () => {
    expect(codes(withText(dailyInput(), "a < b"))).toContain("UNESCAPED_MARKUP");
    expect(codes(withText(dailyInput(), "a & b"))).toContain("UNESCAPED_MARKUP");
  });

  it("UNVERIFIED_CLAIM: a model sentence without a verifier-supported evidence id", () => {
    const input = dailyInput();
    if (input.analysis !== undefined) input.analysis.verified = { supported: 0, total: 3 };
    expect(() => DigestInput.parse(input)).toThrow();
    const { input: parsed, digest } = rendered(dailyInput());
    digest.doc.analysis = `${digest.doc.analysis}\nthe attacker probably rotated keys`;
    expect(neverPost(parsed, digest).map((v) => v.code)).toContain("UNVERIFIED_CLAIM");
  });

  it("PERSISTING_ITEM: a PERSISTING finding rendered as an item", () => {
    const input = dailyInput();
    const item = keyBurst();
    item.finding.state = "PERSISTING";
    input.items.push(item);
    const parsed = DigestInput.parse(input);
    const doc = buildDoc(parsed);
    const digest: RenderedDigest = { doc, messages: rendered(dailyInput()).digest.messages };
    expect(neverPost(parsed, digest).map((v) => v.code)).toContain("PERSISTING_ITEM");
  });

  it("FALSE_CLUSTER_CLEAR: a clean result stated without both cluster ratios in the same breath", () => {
    // Guards against printing `1 of 1 read in full` beside a clean sentence on an estate of four clusters
    // three of which nobody read. The refusal sits with the other honesty invariants so a layout edit cannot lose
    // it — the ratios are not a convention, they are the condition on saying the day was clean.
    const { input, digest } = rendered(quietInput());
    const parsed = DigestInput.parse(input);
    expect(neverPost(parsed, digest).map((v) => v.code)).not.toContain("FALSE_CLUSTER_CLEAR");
    // The same run, rendered by a layout that dropped the ratios.
    const stripped: RenderedDigest = {
      doc: digest.doc,
      messages: JSON.parse(
        JSON.stringify(digest.messages)
          .split("1 of 1 watched from AWS · Warden runs inside 1 of 1")
          .join("1 of 1 read in full")
          .split("1/1 watched from AWS · Warden runs inside 1/1")
          .join("1/1"),
      ) as RenderedDigest["messages"],
    };
    expect(neverPost(parsed, stripped).map((v) => v.code)).toContain("FALSE_CLUSTER_CLEAR");
    // Either half alone is not enough: the AWS-side ratio without the inside one is the half that flatters.
    expect(clusterRatiosMissing(parsed, "nothing was left unread · 1 of 1 watched from AWS")).toBe(
      CLUSTERS_FROM_INSIDE,
    );
    expect(clusterRatiosMissing(parsed, "Warden runs inside 1 of 1")).toBe(CLUSTERS_FROM_AWS);
    expect(clusterRatiosMissing(parsed, "1 of 1 watched from AWS · Warden runs inside 1 of 1")).toBeNull();
    expect(clusterRatiosMissing(parsed, "clusters 1/1 watched from AWS · Warden runs inside 1/1")).toBeNull();
    // The gate reads what the renderer writes: the phrase the digest prints for this run is the phrase that passes.
    expect(clusterRatiosMissing(parsed, clusterRatioLine(clusterRatios(parsed.coverage)))).toBeNull();
    expect(clusterRatiosMissing(parsed, clusterRatioNote(clusterRatios(parsed.coverage)))).toBeNull();
    // The inside count follows its words. The numbers ahead of them belong to the AWS ratio and state nothing
    // about where Warden runs, which is the order the gate matched before the wording changed.
    expect(clusterRatiosMissing(parsed, "1 of 1 watched from AWS · 1 of 1 Warden runs inside")).toBe(
      CLUSTERS_FROM_INSIDE,
    );
    // The numbers have to be this run's: yesterday's ratio over today's estate states nothing about today.
    expect(clusterRatiosMissing(parsed, "4 of 4 watched from AWS · Warden runs inside 1 of 4")).toBe(CLUSTERS_FROM_AWS);
    // Nor does a longer number that merely contains this run's.
    expect(clusterRatiosMissing(parsed, "11 of 1 watched from AWS · Warden runs inside 1 of 1")).toBe(
      CLUSTERS_FROM_AWS,
    );
    expect(clusterRatiosMissing(parsed, "1 of 1 watched from AWS · Warden runs inside 1 of 10")).toBe(
      CLUSTERS_FROM_INSIDE,
    );
    // An estate with no clusters at all has no ratio to state.
    const noClusters = DigestInput.parse({ ...input, coverage: { ...input.coverage, clusters: [] } });
    expect(clusterRatiosMissing(noClusters, "nothing was left unread")).toBeNull();
  });

  it("FALSE_ALL_CLEAR: a quiet layout or wording while a receipt is not OK or a control failed", () => {
    const { input, digest } = rendered(quietInput());
    const dirty = DigestInput.parse({
      ...input,
      coverage: { ...input.coverage, controls: { pass: 10, fail: 1, na: 0 } },
    });
    expect(neverPost(dirty, digest).map((v) => v.code)).toContain("FALSE_ALL_CLEAR");
    const partial = DigestInput.parse(input);
    const first = partial.coverage.receipts[0];
    if (first !== undefined) {
      first.status = "PARTIAL";
      first.reason = "Throttled";
      first.next_token_exhausted = false;
    }
    expect(neverPost(partial, digest).map((v) => v.code)).toContain("FALSE_ALL_CLEAR");
    // A cluster the register excludes and a key policy that refuses everyone are the estate being itself: the
    // gate reads the same expected set as the layout chooser, or a quiet day could never post.
    const expected = DigestInput.parse(input);
    const [kms, k8s] = expected.coverage.receipts;
    if (kms === undefined || k8s === undefined) throw new Error("fixture");
    Object.assign(kms, { status: "PARTIAL", reason: "ResourcePolicy" });
    Object.assign(k8s, { status: "SKIPPED", reason: "ByPolicy", next_token_exhausted: false });
    expect(neverPost(expected, digest).map((v) => v.code)).not.toContain("FALSE_ALL_CLEAR");
    // a cluster nobody read from inside is not an expected condition. An all-clear over it is refused.
    const unread = DigestInput.parse(input);
    const inside = unread.coverage.receipts[1];
    if (inside === undefined) throw new Error("fixture");
    Object.assign(inside, { status: "SKIPPED", reason: "NoInClusterReader", next_token_exhausted: false });
    expect(neverPost(unread, digest).map((v) => v.code)).toContain("FALSE_ALL_CLEAR");
    // the same cluster, watched cleanly from AWS, is looked at, and the gate reads the composer's own
    // test for it. The first run on the build that taught only the composer was refused here at the post.
    const watched = DigestInput.parse(input);
    const dark = watched.coverage.receipts[1];
    if (dark === undefined) throw new Error("fixture");
    Object.assign(dark, {
      status: "SKIPPED",
      reason: "NoInClusterReader",
      cluster: "web",
      next_token_exhausted: false,
    });
    delete dark.region;
    const audit = { ...dark, collector: "eks-audit", status: "OK", next_token_exhausted: true } as Record<
      string,
      unknown
    >;
    delete audit.reason;
    watched.coverage.receipts.push(audit as never);
    expect(neverPost(DigestInput.parse(watched), digest).map((v) => v.code)).not.toContain("FALSE_ALL_CLEAR");
    const silent = DigestInput.parse(watched);
    Object.assign(silent.coverage.receipts.at(-1) ?? {}, { status: "SUSPECT_ZERO", reason: "StreamSilent" });
    expect(neverPost(silent, digest).map((v) => v.code)).toContain("FALSE_ALL_CLEAR");
    // A step that ran out of time with every receipt OK is the layout chooser's own test (`rulesBlind`), or
    // the day the rules never finished posts as a clean one because the model note sat beside the breach.
    const breached = DigestInput.parse({
      ...input,
      run: { ...input.run, state: "DEGRADED", degraded_by: ["LLM_KEY_EXHAUSTED", "STEP_CORRELATE_BREACHED"] },
      llm: { status: "unavailable", code: "LLM_KEY_EXHAUSTED", calls: 0, usd: 0 },
    });
    expect(neverPost(breached, digest).map((v) => v.code)).toContain("FALSE_ALL_CLEAR");
    const modelOnly = DigestInput.parse({ ...breached, run: { ...breached.run, degraded_by: ["LLM_KEY_EXHAUSTED"] } });
    expect(neverPost(modelOnly, digest).map((v) => v.code)).not.toContain("FALSE_ALL_CLEAR");
    // A step that returned past its wall with its output whole is no reason: the note explains the state.
    const overran = DigestInput.parse({
      ...input,
      run: { ...input.run, state: "DEGRADED", degraded_by: ["STEP_RULES_OVERRAN"] },
    });
    expect(neverPost(overran, digest).map((v) => v.code)).not.toContain("FALSE_ALL_CLEAR");
  });

  // For the two collect steps a grace return can be the abandonment path, so their overrun said whole beside
  // the words that say a read was cut short is a message contradicting itself. The other steps' stages return
  // whole values or nothing, and their line stands beside any clause about another step.
  it("FALSE_WHOLE: a collect step's overrun said whole in a message that also says a read was cut short", () => {
    // The clause that says what did not report is the thread parent's, so the claim is judged there.
    const parentCodes = (raw: unknown, line: string): NeverPostCode[] => {
      const input = DigestInput.parse(raw);
      const r = renderDigest(input);
      if (!r.ok) throw new Error("refused");
      r.thread.parent.text = `${r.thread.parent.text}\n${line}`;
      return neverPostThread(input, r.thread).violations.flatMap((v) => (v.at === "parent" ? [v.code] : []));
    };
    const whole = "run: the AWS collect step overran its wall; its output is whole";
    expect(parentCodes(coverageInput(), whole)).toContain("FALSE_WHOLE");
    expect(
      parentCodes(coverageInput(), "run: the AWS collect and rules steps overran their walls; their output is whole"),
    ).toContain("FALSE_WHOLE");
    // The same claim on a quiet day, and another step's claim on the coverage day, are true sentences.
    expect(parentCodes(quietInput(), whole)).not.toContain("FALSE_WHOLE");
    expect(parentCodes(coverageInput(), "run: the rules step overran its wall; its output is whole")).not.toContain(
      "FALSE_WHOLE",
    );
    // The renderer never writes the contradiction: the stage's grade beside the note is read as the breach, the
    // coverage layout posts clean, and the quiet layout rendered for a clean run is refused against this run.
    const cut = quietInput();
    cut.run.state = "PARTIAL";
    cut.run.degraded_by = ["COLLECT_PARTIAL", "STEP_COLLECT_AWS_OVERRAN"];
    const { input, digest } = rendered(cut);
    expect(digest.doc.layout).toBe("coverage");
    const thread = renderDigest(input);
    if (!thread.ok) throw new Error("refused");
    const posted = [thread.thread.parent, ...thread.thread.replies.map((x) => x.message)].map(messageText).join("\n");
    expect(posted).toContain("the AWS collect step ran out of time");
    expect(posted).not.toContain("output is whole");
    // The model step's own timeout beside a whole collect line is two true sentences: the day posts.
    const modelLate = quietInput();
    modelLate.run.state = "DEGRADED";
    modelLate.run.degraded_by = ["STEP_COLLECT_AWS_OVERRAN", "STEP_MODEL_BREACHED"];
    modelLate.llm = { status: "unavailable", code: "LLM_UNAVAILABLE", calls: 0, usd: 0 };
    const late = renderDigest(DigestInput.parse(modelLate));
    expect(late.ok).toBe(true);
    if (!late.ok) throw new Error("refused");
    const lateText = [late.thread.parent, ...late.thread.replies.map((x) => x.message)].map(messageText).join(" ");
    // The day posts as itself, never as the failure layout the over-broad gate produced.
    expect(lateText).not.toContain("Nothing was measured");
    expect(neverPostThread(input, thread.thread).ok).toBe(true);
    expect(codes({ input, digest })).toEqual([]);
    expect(codes({ input, digest: rendered(quietInput()).digest })).toContain("FALSE_ALL_CLEAR");
  });

  it("FALSE_ALL_CLEAR: clean wording over a declared gap the message does not state", () => {
    const gap = { code: "KeyPolicyRefusedRead", subject: "keys", counted: 1, total: 4, members_hash: "a".repeat(64) };
    // Rendered from the declaration: the quiet line carries `declared 1`, the parent says what is declared, and
    // the day stays quiet.
    const stated = quietInput();
    const kms = stated.coverage.receipts.find((x) => x.collector === "kms");
    if (kms === undefined) throw new Error("fixture");
    kms.declared = [gap];
    const { input: parsed, digest } = rendered(stated);
    expect(digest.doc.layout).toBe("quiet");
    expect(digest.doc.header).toContain(" · declared 1 · ");
    expect(codes({ input: parsed, digest })).toEqual([]);
    const thread = renderDigest(parsed);
    if (!thread.ok) throw new Error("refused");
    expect(neverPostThread(parsed, thread.thread).ok).toBe(true);
    // The same messages, rendered before the declaration existed: "no change" and "nothing was left unread"
    // over a gap the text never states has turned a stated read back into a silent one.
    const silent = rendered(quietInput());
    const declared = DigestInput.parse(silent.input);
    const kms2 = declared.coverage.receipts.find((x) => x.collector === "kms");
    if (kms2 === undefined) throw new Error("fixture");
    kms2.declared = [gap];
    expect(codes({ input: declared, digest: silent.digest })).toContain("FALSE_ALL_CLEAR");
    const before = renderDigest(silent.input);
    if (!before.ok) throw new Error("refused");
    expect(neverPostThread(declared, before.thread).violations).toContainEqual({
      at: "parent",
      code: "FALSE_ALL_CLEAR",
    });
  });

  it("RESOLVED_UNDER_PARTIAL and RESOLVED_HELD_BY_C4", () => {
    const { input, digest } = rendered(dailyInput());
    const resolved = input.resolved[1];
    if (resolved === undefined) throw new Error("fixture");
    const r = input.coverage.receipts.find((x) => x.account === resolved.account && x.region === resolved.region);
    if (r === undefined) throw new Error("fixture receipt");
    r.status = "PARTIAL";
    r.reason = "Throttled";
    expect(neverPost(input, digest).map((v) => v.code)).toContain("RESOLVED_UNDER_PARTIAL");
    // The read drained and named what it could not read: OK with a declared gap holds no RESOLVED transition.
    r.status = "OK";
    r.reason = undefined;
    r.declared = [
      { code: "KeyPolicyRefusedRead", subject: "keys", counted: 1, total: 4, members_hash: "a".repeat(64) },
    ];
    expect(neverPost(input, digest).map((v) => v.code)).not.toContain("RESOLVED_UNDER_PARTIAL");
    r.declared = undefined;
    r.controls = [{ control_id: "C4", scope: { account: resolved.account }, status: "FAIL", observed: 9, expected: 3 }];
    expect(neverPost(input, digest).map((v) => v.code)).toContain("RESOLVED_HELD_BY_C4");
    // A resolved meta finding (scope = the hub account, no receipt of its own) is not held under PARTIAL.
    r.controls = [];
    input.resolved = input.resolved.map((f, i) =>
      i === 1 ? { ...f, rule_id: "V-025", mode: "meta", region: undefined, cluster: undefined, evidence: [] } : f,
    );
    const codes = neverPost(input, digest).map((v) => v.code);
    expect(codes).not.toContain("RESOLVED_UNDER_PARTIAL");
    expect(codes).not.toContain("RESOLVED_HELD_BY_C4");
  });

  it("MUTATING_COMMAND: model-authored or mutating commands", () => {
    expect(codes(withText(dailyInput(), "run: aws iam delete-access-key --access-key-id X"))).toContain(
      "MUTATING_COMMAND",
    );
    expect(codes(withText(dailyInput(), "kubectl delete clusterrolebinding admin"))).toContain("MUTATING_COMMAND");
    expect(codes(rendered(dailyInput()))).not.toContain("MUTATING_COMMAND");
  });

  it("TRUNCATED_ID: a truncated finding or suppression id", () => {
    expect(codes(withText(dailyInput(), "see f/6Yt3Bn"))).toContain("TRUNCATED_ID");
    expect(codes(withText(dailyInput(), "see S-12"))).toContain("TRUNCATED_ID");
  });

  it("TOO_MANY_MESSAGES: more than two messages per run", () => {
    const { input, digest } = rendered(dailyInput());
    const m = digest.messages[0] as SlackMessage;
    expect(neverPost(input, { ...digest, messages: [m, m, m] }).map((v) => v.code)).toContain("TOO_MANY_MESSAGES");
  });

  it("SEVERITY_OUTSIDE_BAND: an item assigned outside [floor, ceiling]", () => {
    const { input, digest } = rendered(dailyInput());
    const item = input.items[0];
    if (item === undefined) throw new Error("fixture");
    item.finding.severity = { floor: "high", ceiling: "high", assigned: "critical", reasons: [] };
    expect(neverPost(input, digest).map((v) => v.code)).toContain("SEVERITY_OUTSIDE_BAND");
  });

  it("SUPPRESSED_ITEM: anything under an unexpired suppression with an unchanged material hash", () => {
    const { input, digest } = rendered(dailyInput());
    const item = input.items.find((i) => i.finding.state === "NEW");
    if (item === undefined) throw new Error("fixture");
    item.finding.suppression = { id: "S-0012", expires: "2026-12-01T00:00:00Z" };
    expect(neverPost(input, digest).map((v) => v.code)).toContain("SUPPRESSED_ITEM");
  });

  it("MODEL_REASONING: model reasoning", () => {
    expect(codes(withText(dailyInput(), "&lt;think&gt;the user might be&lt;/think&gt;"))).toContain("MODEL_REASONING");
    expect(codes(withText(dailyInput(), "Reasoning: because"))).toContain("MODEL_REASONING");
  });

  it("INCIDENT_REF: reference-intrusion identifiers", () => {
    expect(codes(withText(dailyInput(), "as in INC-21"))).toContain("INCIDENT_REF");
  });

  it("FOREIGN_LINK: links outside the state bucket and the runbook repo", () => {
    expect(codes(withText(dailyInput(), "see https://example.com/x"))).toContain("FOREIGN_LINK");
    expect(codes(withText(dailyInput(), "see https://github.com/other-org/warden/tree/main/runbooks"))).toContain(
      "FOREIGN_LINK",
    );
    expect(codes(rendered(dailyInput()))).not.toContain("FOREIGN_LINK");
  });

  it("refuses the whole post when the sweep finds a canary in the payload bytes", () => {
    const input = dailyInput();
    const claim = input.analysis?.groups[0]?.claims[0];
    if (claim === undefined) throw new Error("fixture");
    claim.text = `${claim.text} key AKIAFIREKEEPCANARY01`;
    const r = renderDigest(input);
    expect(r.ok).toBe(false);
    if (!r.ok)
      expect(r.violations.map((v) => v.code)).toEqual(expect.arrayContaining(["SWEEP_HIT", "CANARY_SURVIVED"]));
  });

  it("redacts a canary or secret in a side-table string at expansion instead of refusing the post", () => {
    const input = dailyInput();
    input.handles["user-7"] = "AKIAFIREKEEPCANARY01";
    const r = renderDigest(input);
    expect(r.ok).toBe(true);
    if (r.ok) expect(renderedText(r)).toContain("‹[REDACTED:aws_access_key_id]›(user-7)");
  });
});

describe("never-post gate: attacker- or user-controlled strings cannot weaponise the gate", () => {
  it.each([
    ["an email owner tag", "STR#12", "owner=alice@example.test", "[REDACTED:email]"],
    ["an IP label value", "STR#3", "10.0.0.1", "[REDACTED:ipv4]"],
    // Defanged as well as neutralised (I17): a bare domain in a name is a link in most clients.
    ["a URL in a resource name", "user-7", "http://evil.example.test/x", "http:∕∕evil[.]example[.]test/x"],
    ["a bare domain in a resource name", "user-7", "login.evil-portal.example", "login[.]evil-portal[.]example"],
  ])("%s renders redacted and the post goes out", (_name, handle, raw, marker) => {
    const input = dailyInput();
    input.handles[handle] = raw;
    const r = renderDigest(input);
    expect(r.ok, JSON.stringify(r.ok ? [] : r.violations)).toBe(true);
    if (r.ok) expect(renderedText(r)).toContain(marker);
  });

  it("a region label on a node and a namespace named after the scanner post untagged in scope tags and commands", () => {
    const input = dailyInput();
    input.handles["STR#3"] = "us-west-2";
    input.handles["STR#12"] = "wardensec";
    const r = renderDigest(input);
    expect(r.ok, JSON.stringify(r.ok ? [] : r.violations)).toBe(true);
  });

  it("a long dotted name is defanged and still cut to the bound the gate holds every span to", () => {
    const input = dailyInput();
    input.handles["user-7"] = Array.from({ length: 30 }, (_, i) => `n${i}`).join(".");
    const r = renderDigest(input);
    expect(r.ok, JSON.stringify(r.ok ? [] : r.violations)).toBe(true);
    if (r.ok) expect(renderedText(r)).toMatch(/‹n0\[\.\]n1\[\.\][^›]*…›\(user-7\)/);
  });

  it("a 47-character name with an ampersand is posted, escaped and inside the bound", () => {
    const input = dailyInput();
    input.handles["user-7"] = `${"q".repeat(46)}&`;
    const r = renderDigest(input);
    expect(r.ok, JSON.stringify(r.ok ? [] : r.violations)).toBe(true);
  });

  it("the gate's bound is unchanged: a defanged span one character too long still refuses", () => {
    const span = `‹${"a[.]".repeat(12)}b›`;
    expect(span.length - 2).toBe(UNTRUSTED_MAX + 1);
    expect(codes(withText(dailyInput(), span))).toContain("UNTRUSTED_TOO_LONG");
  });

  it("an mrkdwn control character in a name never formats", () => {
    const input = dailyInput();
    input.handles["user-7"] = "*bold*_it_`code`~x~";
    const r = renderDigest(input);
    expect(r.ok).toBe(true);
    if (r.ok) expect(renderedText(r)).toContain("‹＊bold＊＿it＿｀code｀～x～›(user-7)");
  });

  it("an unreferenced side-table entry that happens to appear in static text is not a leak", () => {
    const input = dailyInput();
    input.handles["STR#99"] = "suppress: wardensec";
    expect(renderDigest(input).ok).toBe(true);
  });

  it("the advisory line renders enums and ids only and never moves an item's severity", () => {
    const input = dailyInput();
    const target = input.items.find((i) => i.finding.rule_id === "V-013a");
    if (target === undefined || input.analysis === undefined) throw new Error("fixture");
    input.analysis.advisory = {
      severity_adjust: [{ fid: target.finding.finding_id, to: "critical" }],
      first_action: "R-12",
    };
    const r = renderDigest(input);
    expect(r.ok, JSON.stringify(r.ok ? [] : r.violations)).toBe(true);
    if (!r.ok) return;
    const text = renderedText(r);
    expect(text).toContain(
      `advisory (model suggests, not applied): ${target.finding.finding_id} → critical · first action R-12`,
    );
    expect(text).toContain("*HIGH · CHANGED · V-013a*");
    expect(text).not.toContain("*CRITICAL · CHANGED · V-013a*");
    expect(target.finding.severity.assigned).toBe("high");
  });
});

describe("never-post gate: a thread is judged one message at a time", () => {
  function msg(text: string): SlackMessage {
    return {
      text,
      blocks: [{ type: "section", text: { type: "mrkdwn", text } }],
      unfurl_links: false,
      unfurl_media: false,
    };
  }

  // The parent's shape is part of the contract the gate re-asserts (LAYOUT_SHAPE), so the fixture carries the
  // real grammar: a header, the body, the divider, then nothing but provenance.
  function parentMsg(text: string): SlackMessage {
    return {
      text,
      blocks: [
        { type: "header", text: { type: "plain_text", text: "findings need a look", emoji: false } },
        { type: "section", text: { type: "mrkdwn", text } },
        { type: "divider" },
        { type: "context", elements: [{ type: "mrkdwn", text: "every scope reported" }] },
        { type: "context", elements: [{ type: "mrkdwn", text: "run 01M21KYM50XTBJZRWHPMMCASX4" }] },
      ],
      unfurl_links: false,
      unfurl_media: false,
    };
  }

  function thread(input: DigestInput): DigestThread {
    const ids = input.items.map((i) => i.finding.finding_id);
    return {
      parent: parentMsg(`${ids.length} findings, 1 new`),
      replies: ids.map((finding_id) => ({ finding_id, message: msg(`${finding_id} · first action R-01`) })),
    };
  }

  it("passes a clean thread and refuses nothing", () => {
    const input = DigestInput.parse(dailyInput());
    const gate = neverPostThread(input, thread(input));
    expect(gate.violations).toEqual([]);
    expect(gate).toMatchObject({ ok: true, parent_ok: true, refused_replies: [] });
  });

  it("reports a leak in reply 3 as reply 3, refuses that reply alone and repeats none of the text", () => {
    const input = DigestInput.parse(dailyInput());
    const t = thread(input);
    const reply = t.replies[3];
    if (reply === undefined) throw new Error("fixture needs four items");
    reply.message = msg("key AKIAEXAMPLE000000001");
    const gate = neverPostThread(input, t);
    expect(gate.violations.map((v) => v.code)).toContain("SWEEP_HIT");
    expect(gate.violations.every((v) => v.at === "reply" && v.index === 3)).toBe(true);
    expect(gate).toMatchObject({ ok: false, parent_ok: true, refused_replies: [3] });
    expect(JSON.stringify(gate.violations)).not.toContain("AKIA");
    expect(Object.keys(gate.violations[0] ?? {}).sort()).toEqual(["at", "code", "index"]);
  });

  // A ‹…› span is an estate name: neutralised, truncated and displayed, never run. Judging it as the digest's
  // own prose let anyone who can name a Kubernetes object refuse the digest every day.
  it("does not read a mutating command out of a tagged name, and still reads one out of the prose", () => {
    const input = DigestInput.parse(dailyInput());
    const tagged = thread(input);
    tagged.parent = parentMsg("4 findings need a look on ‹backup-rm -rf-restore›");
    expect(neverPostThread(input, tagged).violations).toEqual([]);
    const prose = thread(input);
    prose.parent = msg("4 findings need a look; run rm -rf /var to clear them");
    expect(neverPostThread(input, prose).violations).toContainEqual({ at: "parent", code: "MUTATING_COMMAND" });
  });

  it("refuses the post when the parent is the one at fault", () => {
    const input = DigestInput.parse(dailyInput());
    const t = thread(input);
    t.parent = msg("2 findings, 1 new · see https://evil.example.test/x");
    const gate = neverPostThread(input, t);
    expect(gate.violations).toContainEqual({ at: "parent", code: "FOREIGN_LINK" });
    expect(gate.violations.every((v) => v.at === "parent")).toBe(true);
    expect(gate).toMatchObject({ ok: false, parent_ok: false, refused_replies: [] });
  });

  it("reports a length violation as a length, never as the text that was too long", () => {
    const input = DigestInput.parse(dailyInput());
    const t = thread(input);
    const first = t.replies[0];
    const second = t.replies[1];
    if (first === undefined || second === undefined) throw new Error("fixture needs two items");
    first.message = msg(`‹${"z".repeat(60)}›`);
    second.message = msg("oversized");
    second.message.blocks = Array.from({ length: 12 }, () => ({
      type: "section" as const,
      text: { type: "mrkdwn" as const, text: "x".repeat(2900) },
    }));
    const gate = neverPostThread(input, t);
    expect(gate.violations).toContainEqual({ at: "reply", index: 0, code: "UNTRUSTED_TOO_LONG", length: 60 });
    const size = gate.violations.find((v) => v.code === "PAYLOAD_INVALID");
    expect(size).toMatchObject({ at: "reply", index: 1 });
    expect(size?.length).toBe(payloadBytes(second.message));
    expect(size?.length).toBeGreaterThan(MAX_PAYLOAD_BYTES);
    expect(gate.refused_replies).toEqual([0, 1]);
  });

  it("refuses the post past the reply cap, at the parent, with the count observed", () => {
    const input = DigestInput.parse(dailyInput());
    const t = thread(input);
    const fid = t.replies[0]?.finding_id;
    if (fid === undefined) throw new Error("fixture");
    t.replies = Array.from({ length: MAX_REPLIES + 1 }, () => ({ finding_id: fid, message: msg("detail") }));
    const gate = neverPostThread(input, t);
    expect(gate.violations).toContainEqual({ at: "parent", code: "TOO_MANY_MESSAGES", length: MAX_REPLIES + 1 });
    expect(gate.parent_ok).toBe(false);
  });

  // The parent's grouped lines state a finding's label, severity and account without its id, so past
  // MAX_REPLIES the data rules had nothing to judge and a suppressed finding published with the wall silent.
  it("judges a finding the parent discloses by group, without an id anywhere", () => {
    const raw = dailyInput();
    const item = keyBurst();
    item.finding.state = "PERSISTING";
    raw.items.push(item);
    const input = DigestInput.parse(raw);
    const t = { parent: parentMsg("4 findings need a look"), replies: [] };
    expect(neverPostThread(input, t).violations).toEqual([]);
    const id = input.items[input.items.length - 1]?.finding.finding_id;
    if (id === undefined) throw new Error("fixture");
    expect(neverPostThread(input, t, [id]).violations).toContainEqual({ at: "parent", code: "PERSISTING_ITEM" });
  });

  it("still applies the run's data rules to whatever the thread carried", () => {
    const raw = dailyInput();
    const item = keyBurst();
    item.finding.state = "PERSISTING";
    raw.items.push(item);
    const input = DigestInput.parse(raw);
    const gate = neverPostThread(input, thread(input));
    expect(gate.violations).toContainEqual({ at: "parent", code: "PERSISTING_ITEM" });
  });
});

describe("an estate name can never deny the digest", () => {
  // Every one of these is a legal AWS or Kubernetes name. Before this suite each of them refused the whole
  // thread, which hands anyone who can name a resource a switch that turns the security channel off.
  const named = (value: string): unknown => {
    const d = dailyInput() as { handles: Record<string, string> };
    d.handles = { ...d.handles, "res-412": value };
    return d;
  };

  it.each([
    ["a 32-hex run in a name", "cache-8f14e45fceea167a5a36dedd4bea2543"],
    ["a finding-id shape in a name", "backup-f/2QQQn5Xk"],
    ["an incident id in a name", "legacy-INC-42-restore"],
    ["a suppression id in a name", "release-S-012"],
  ])("does not refuse for %s", (_case, value) => {
    expect(codes(rendered(named(value)))).toEqual([]);
  });

  it("keeps the exemption for a date and refuses to extend it to anything merely starting with one", () => {
    // `2026-01-02` is static vocabulary; `2026-01-02-nightly-dump` is an estate name, and treating a prefix as
    // an exemption would have let any handle opt out of the untagged probe by starting with a date.
    expect(codes(rendered(named("2026-01-02")))).toEqual([]);
    const { input, digest } = withText(named("2026-01-02-nightly-dump"), "2026-01-02-nightly-dump");
    expect(neverPost(input, digest).map((v) => v.code)).toContain("UNTAGGED_UNTRUSTED");
  });

  it("still refuses when the tool's own words carry an estate name outside its span", () => {
    const { input, digest } = withText(named("payments-prod-cluster"), "payments-prod-cluster");
    expect(neverPost(input, digest).map((v) => v.code)).toContain("UNTAGGED_UNTRUSTED");
  });
});

describe("the link carve-out is exactly two strings wide", () => {
  const parse = () => DigestInput.parse(dailyInput());
  const gateOf = (input: DigestInput, text: string) =>
    neverPost(input, {
      doc: buildDoc(input),
      messages: [
        {
          text: "digest",
          blocks: [{ type: "section", text: { type: "mrkdwn", text } }],
          unfurl_links: false,
          unfurl_media: false,
        },
      ],
    }).map((v) => v.code);

  it("passes the run bundle and the runbooks link, in Slack's own form", () => {
    const input = parse();
    const bundle = boardUrl(input);
    const runbooks = runbooksUrl(input) as string;
    expect(gateOf(input, `<${bundle}|run bundle> · <${runbooks}|runbooks>`)).not.toContain("UNESCAPED_MARKUP");
  });

  it("refuses a label the gate did not derive, on an allowed URL", () => {
    const input = parse();
    expect(gateOf(input, `<${boardUrl(input)}|click here>`)).toContain("UNESCAPED_MARKUP");
  });

  it("refuses an allowed label on a URL that is not ours", () => {
    const input = parse();
    const codes = gateOf(input, "<https://evil.example.test/x|run bundle>");
    expect(codes).toContain("UNESCAPED_MARKUP");
    expect(codes).toContain("FOREIGN_LINK");
  });

  it("still refuses a bare angle bracket beside a link that is allowed", () => {
    const input = parse();
    expect(gateOf(input, `<${boardUrl(input)}|run bundle> and <b>bold</b>`)).toContain("UNESCAPED_MARKUP");
  });

  it("reads the link target without its label, so the allowlist judges the URL alone", () => {
    const input = parse();
    expect(gateOf(input, `<${boardUrl(input)}|run bundle>`)).not.toContain("FOREIGN_LINK");
  });

  // With a board and no console the footer carries three links; the gate rebuilds all three and nothing else. The
  // runbooks link is a page of the console, so a console-less footer has none.
  const BOARD_URL =
    "https://us-east-1.console.aws.amazon.com/s3/object/wardensec-state-123456789012-abcdefgh?prefix=wardensec/wardensec/dashboard/index.html";
  const SWITCH_ROLE_URL =
    "https://signin.aws.amazon.com/switchrole?account=123456789012&roleName=wardensec-analyst&displayName=wardensec-analyst";
  const withBoard = () => {
    const raw = dailyInput();
    raw.footer.console_url = undefined;
    raw.footer.board_url = BOARD_URL;
    raw.footer.switch_role_url = SWITCH_ROLE_URL;
    return DigestInput.parse(raw);
  };

  it("admits only complete digest targets, including the exact path and query", () => {
    const input = withBoard();
    expect(gateOf(input, BOARD_URL)).not.toContain("FOREIGN_LINK");
    expect(gateOf(input, `${BOARD_URL}/extra`)).toContain("FOREIGN_LINK");
    expect(gateOf(input, `${SWITCH_ROLE_URL}&extra=1`)).toContain("FOREIGN_LINK");
    expect(gateOf(parse(), "https://wardensec.example.test/extra")).toContain("FOREIGN_LINK");
    input.footer.board_url = "https://board.example.test";
    expect(gateOf(input, input.footer.board_url)).not.toContain("FOREIGN_LINK");
    expect(gateOf(input, "https://board.example.test.other.test")).toContain("FOREIGN_LINK");
  });

  it("passes all three links in Slack's own form and still refuses any other angle bracket beside them", () => {
    const input = withBoard();
    expect(runbooksUrl(input)).toBeUndefined();
    const four = `<${boardUrl(input)}|run bundle> · <${BOARD_URL}|board> · <${SWITCH_ROLE_URL}|switch role>`;
    const codes = gateOf(input, four);
    expect(codes).not.toContain("UNESCAPED_MARKUP");
    expect(codes).not.toContain("FOREIGN_LINK");
    expect(codes).not.toContain("ACCOUNT_NUMBER");
    // The switch-role link's `account=` is twelve digits after `=`, a phone number to the sweep; the gate holds
    // its own links out of the sweep and nothing else.
    expect(codes).not.toContain("SWEEP_HIT");
    expect(gateOf(input, `${four} <b>bold</b>`)).toContain("UNESCAPED_MARKUP");
    expect(gateOf(input, `<${BOARD_URL}|open the board>`)).toContain("UNESCAPED_MARKUP");
  });

  it("allows the hub account number inside the switch-role link and nowhere else", () => {
    const input = withBoard();
    const hub = hubAccountOf(input.footer.state_bucket) ?? "";
    expect(hub).toMatch(/^[0-9]{12}$/);
    expect(gateOf(input, `<${SWITCH_ROLE_URL}|switch role>`)).not.toContain("ACCOUNT_NUMBER");
    expect(gateOf(input, `the hub is ${hub}`)).toContain("ACCOUNT_NUMBER");
    expect(gateOf(input, `<${SWITCH_ROLE_URL}|switch role> and ${hub} again`)).toContain("ACCOUNT_NUMBER");
  });

  // The console's pages are links like any other: the gate rebuilds each from the same config the composer read,
  // and a finding page is admitted under its own finding's label and no other.
  it("passes the console's pages and each finding's own page, and refuses a label they did not earn", () => {
    const input = parse();
    const first = input.items[0]?.finding.finding_id as string;
    const label = copyFor(input.items[0]?.finding as Finding).label;
    const links = `<https://wardensec.example.test/|open in Warden> \u00b7 <https://wardensec.example.test/findings|all findings> \u00b7 <https://wardensec.example.test/coverage|coverage> \u00b7 <https://wardensec.example.test/${first}|${label}>`;
    const codes = gateOf(input, links);
    expect(codes).not.toContain("UNESCAPED_MARKUP");
    expect(codes).not.toContain("FOREIGN_LINK");
    // A finding page under another finding's label is a link the gate did not derive.
    expect(gateOf(input, `<https://wardensec.example.test/${first}|click here>`)).toContain("UNESCAPED_MARKUP");
    // A page this build does not serve is a foreign link even on the console's own host.
    expect(gateOf(input, "<https://wardensec.example.test/admin|open in Warden>")).toContain("UNESCAPED_MARKUP");
  });

  it("refuses the board and switch-role links when the footer does not carry them", () => {
    const input = parse();
    input.footer.console_url = undefined;
    const codes = gateOf(input, `<${BOARD_URL}|board> · <${SWITCH_ROLE_URL}|switch role>`);
    expect(codes).toContain("UNESCAPED_MARKUP");
    expect(codes).toContain("FOREIGN_LINK");
    expect(codes).toContain("ACCOUNT_NUMBER");
  });

  it("the footer schema pins the board to the console host and the switch-role page to the sign-in host", () => {
    const raw = dailyInput();
    raw.footer.board_url = "https://evil.example.test/index.html";
    expect(DigestInput.safeParse(raw).success).toBe(false);
    const raw2 = dailyInput();
    raw2.footer.switch_role_url = "https://us-east-1.console.aws.amazon.com/switchrole?account=123456789012";
    expect(DigestInput.safeParse(raw2).success).toBe(false);
    expect(DigestInput.safeParse(withBoard()).success).toBe(true);
  });
});

describe("software recovery evidence", () => {
  it("rechecks the same source and scope, even when another source answered", () => {
    const { input, digest } = rendered(dailyInput());
    const previous = input.resolved[1];
    if (!previous?.region) throw new Error("regional finding required");
    const { region, account, finding_id } = previous;
    input.resolved = [{ ...previous, rule_id: "V-046", facts: { check: "PACKAGE_VULNERABLE", package_source: "ssm" } }];
    input.resolved_scopes = { [finding_id]: [`vuln.ssm|${account}|${region}`] };
    const blocked = () => neverPost(input, digest).some((v) => v.code === "RESOLVED_UNDER_PARTIAL");
    input.vuln_cells = [{ cell: "vuln.inspector", region, account, status: "OK" }];
    expect(blocked()).toBe(true);
    input.vuln_cells.push({ cell: "vuln.ssm", region, account, status: "PARTIAL" });
    expect(blocked()).toBe(true);
    input.vuln_cells[1] = { cell: "vuln.ssm", region, account, status: "OK" };
    expect(blocked()).toBe(false);
  });
});

describe("a resolved finding states its grounds", () => {
  // The gate's own rule was "every collector in the account and region reported OK", which is coarser than the one
  // enforces and states ("findings from a PARTIAL collector"). On the estate, one KMS key policy refusing a read left
  // that region's kms receipt permanently partial, and every RESOLVED transition there — an EKS finding that had
  // genuinely been fixed — was refused with it, taking the whole digest down. Rendered clean first, then mutated:
  // `rendered` throws on a refusal, and three of these cases are refusals by construction.
  const withScopes = () => {
    const { input, digest } = rendered(dailyInput());
    const f = input.resolved[1];
    if (f === undefined) throw new Error("fixture");
    const own = input.coverage.receipts.find((r) => r.account === f.account && r.region === f.region);
    if (own === undefined) throw new Error("fixture receipt");
    const neighbour = input.coverage.receipts.find(
      (r) => r.account === f.account && r.region === f.region && r.collector !== own.collector,
    );
    if (neighbour === undefined) throw new Error("fixture neighbour");
    input.resolved_scopes = { [f.finding_id]: [`${own.collector}|${own.account}|${own.region}`] };
    return { input, digest, finding: f, own, neighbour };
  };

  it("passes when the scopes it names read OK, even beside a partial neighbour", () => {
    const { input, digest, neighbour } = withScopes();
    // A different collector in the same region is partial and stays partial: a key policy refusing a read.
    neighbour.status = "PARTIAL";
    neighbour.reason = "ResourcePolicy";
    expect(neverPost(input, digest).map((v) => v.code)).not.toContain("RESOLVED_UNDER_PARTIAL");
  });

  it("judges an account-wide finding, which has no region of its own, on the regional scopes it names", () => {
    const { input, digest, finding, own } = withScopes();
    // One finding per account over every region read: no receipt sits under its own scope key.
    delete (finding as { region?: string }).region;
    expect(neverPost(input, digest).map((v) => v.code)).not.toContain("RESOLVED_UNDER_PARTIAL");
    // The grounds still hold it: a named scope that did not read OK refuses it, and naming nothing refuses it.
    own.status = "PARTIAL";
    own.reason = "Throttled";
    expect(neverPost(input, digest).map((v) => v.code)).toContain("RESOLVED_UNDER_PARTIAL");
    own.status = "OK";
    delete own.reason;
    input.resolved_scopes = {};
    expect(neverPost(input, digest).map((v) => v.code)).toContain("RESOLVED_UNDER_PARTIAL");
  });

  it("refuses when a scope it names did not read OK", () => {
    const { input, digest, own } = withScopes();
    own.status = "PARTIAL";
    own.reason = "Throttled";
    expect(neverPost(input, digest).map((v) => v.code)).toContain("RESOLVED_UNDER_PARTIAL");
  });

  it("refuses when a collector in the scope failed outright, whatever it names", () => {
    const { input, digest, neighbour } = withScopes();
    neighbour.status = "FAILED";
    neighbour.reason = "AccessDenied";
    neighbour.next_token_exhausted = false;
    expect(neverPost(input, digest).map((v) => v.code)).toContain("RESOLVED_UNDER_PARTIAL");
  });

  it("treats an empty list as no claim at all, and falls back to the coarse rule", () => {
    const { input, digest, finding, neighbour } = withScopes();
    input.resolved_scopes = { [finding.finding_id]: [] };
    neighbour.status = "PARTIAL";
    neighbour.reason = "ResourcePolicy";
    expect(neverPost(input, digest).map((v) => v.code)).toContain("RESOLVED_UNDER_PARTIAL");
  });

  it("refuses a scope it names that has no receipt at all", () => {
    const { input, digest, finding } = withScopes();
    input.resolved_scopes = { [finding.finding_id]: ["kms|000000000000|eu-north-1"] };
    expect(neverPost(input, digest).map((v) => v.code)).toContain("RESOLVED_UNDER_PARTIAL");
  });
});

describe("never-post gate: model verdicts", () => {
  it("MODEL_REASON_DENIED: a verdict reason naming a handle outside the side table", () => {
    const input = dailyInput();
    const item = input.items[0];
    if (item === undefined) throw new Error("fixture");
    item.verdict = {
      verdict: "supported",
      reason: "user-99 minted the keys",
      ev: "t/4b1c9e0a-1234-4abc-8def-0123456789ab",
    };
    const r = renderDigest(DigestInput.parse(input));
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.violations.map((v) => v.code)).toContain("MODEL_REASON_DENIED");
  });

  it("a verdict reason carrying a URL or an angle bracket never parses", () => {
    const input = dailyInput();
    const item = input.items[0];
    if (item === undefined) throw new Error("fixture");
    item.verdict = {
      verdict: "supported",
      reason: "see https://example.invalid",
      ev: "t/4b1c9e0a-1234-4abc-8def-0123456789ab",
    };
    expect(() => DigestInput.parse(input)).toThrow();
  });
});
