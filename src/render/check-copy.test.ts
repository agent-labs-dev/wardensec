import { describe, expect, it } from "vitest";
import { TITLES as IAM_TITLES, NARROWER_TITLES } from "../rules/core/V-010.js";
import { TITLES as IDENTITY_TITLES } from "../rules/core/V-041.js";
import { RULES } from "../rules/index.js";
import { TITLES as NETWORK_TITLES } from "../rules/posture/V-014b.js";
import { CHECK_COPY } from "./check-copy.js";
import { checkKey, copyFor, PR_ONLY, REPLY_COPY } from "./templates.js";

// Every finding a rule can emit is named to the reader in its own words. The label is the whole of a grouped
// parent line and the head of a reply title, so a finding with no label of its own is described by its
// remediation template — which covers a family, not a finding. That is how findings of "an IAM principal new
// since baseline with no creation event witnessed" came to read as "a principal carries an administrative
// grant" on a real estate. A rule that gains a title and no label fails here.
//
// The key is the title because the title is the one identifier every rule stamps: five rules put their check
// id in `facts.code`, two put it nowhere, and one keys `facts.check` more coarsely than it titles its findings.
const titles = RULES.flatMap((r) => [...new Set([r.title, ...(r.titles ?? [])])].map((t) => checkKey(r.id, t)));

describe("check labels", () => {
  it("directs policy exceptions to signed settings", () => {
    for (const [key, copy] of Object.entries(CHECK_COPY)) {
      expect(copy.agent ?? "", key).not.toMatch(/Warden's policy|policy file/i);
    }
  });
  it("covers every finding title every rule can emit", () => {
    const missing = titles.filter((k) => CHECK_COPY[k] === undefined);
    expect(missing, `no label for:\n  ${missing.join("\n  ")}`).toEqual([]);
  });

  it("keeps what, why and fix under 100 words including their headings", () => {
    const headings = "What this is. Why it matters. How to fix it.";
    const violations: string[] = [];
    const check = (finding: Parameters<typeof copyFor>[0]) => {
      const { what, why, fix } = copyFor(finding);
      const paragraphs = [what, why, fix];
      const words = [headings, ...paragraphs].join(" ").trim().split(/\s+/).length;
      if (words >= 100 || paragraphs.some((paragraph) => !paragraph.trim())) {
        violations.push(`${checkKey(finding.rule_id, finding.title)}: ${words} words`);
      }
    };
    for (const rule of RULES) {
      for (const title of new Set([rule.title, ...(rule.titles ?? [])])) {
        const finding = { rule_id: rule.id, title, remediation_template: rule.remediation };
        check(finding);
        if (rule.id === "V-014b" && title === NETWORK_TITLES.node_port_direct) {
          check({ ...finding, facts: { node_port_path: "direct", decidable: true }, state: "NEW" });
        }
      }
    }
    for (const title of [IDENTITY_TITLES.user_password_idle, IDENTITY_TITLES.user_access_key_idle]) {
      check({ rule_id: "V-041", title, remediation_template: "R-17" });
    }
    expect(violations).toEqual([]);
  });

  it("describes browser console exclusions, CloudShell CLI and nightly tools truthfully for IAM listing bursts", () => {
    const what = copyFor({
      rule_id: "V-043",
      title: "A principal listed the account's identities and permissions in a burst",
      remediation_template: "R-18",
    }).what;
    expect(what).toMatch(/CloudShell CLI/i);
    expect(what).toMatch(/browser console sessions/i);
    expect(what).toMatch(/three or more per 25-hour read/i);
    expect(what).toMatch(/nightly tools still alert/i);
  });

  it("keeps evidence preservation and the current containment duty in the remedy", () => {
    const remedy = (title: string) => copyFor({ rule_id: "V-025", title, remediation_template: "R-01" }).fix;
    expect(remedy("A run object already held other bytes; the run did not overwrite it")).toMatch(
      /do not delete or replace/i,
    );
    expect(remedy("A trusted state object was rewritten between runs")).toMatch(/do not delete or replace/i);
    expect(remedy("Defend is on and the verifier has written no healthy tick for more than ten minutes")).toMatch(
      /monitor live actions.*until/i,
    );
  });

  it("keeps quarantine and its quiet period before removal for an unknown consumer", () => {
    const fix = copyFor({
      rule_id: "V-041",
      title: "IAM role with no recorded use in 90 days; consumer status unknown",
      remediation_template: "R-16",
    }).fix;
    expect(fix).toMatch(/back up.*quarantine.*14 quiet days.*remove/i);
  });

  it("names no title the registry cannot produce", () => {
    const declared = new Set(titles);
    const extra = Object.keys(CHECK_COPY).filter((k) => !declared.has(k));
    expect(extra, `label for an unknown title:\n  ${extra.join("\n  ")}`).toEqual([]);
  });

  it("reads as a sentence an operator acts on: short, lower case, no rule id, no bare acronym", () => {
    const bad: string[] = [];
    for (const [key, copy] of Object.entries(CHECK_COPY)) {
      const words = copy.label.split(/\s+/);
      if (words.length < 3 || words.length > 16) bad.push(`${key}: ${words.length} words`);
      if (/^[A-Z]/.test(copy.label) && !copy.label.startsWith("Warden")) bad.push(`${key}: starts upper case`);
      if (copy.label.endsWith(".")) bad.push(`${key}: trailing full stop`);
      if (/\bV-[0-9]/.test(copy.label)) bad.push(`${key}: names a rule id`);
      if (/\b(?:OIDC|SAML|ARN|IMDS|PAB|CIDR|MFA)\b/.test(copy.label)) bad.push(`${key}: bare acronym`);
    }
    expect(bad).toEqual([]);
  });

  it("claims no more than AWS can tell: a day of last use, never that something is dormant, unused or removable", () => {
    const claims = Object.entries(CHECK_COPY).filter(([, c]) => /\b(?:dormant|unused|removable)\b/i.test(c.label));
    expect(claims.map(([key]) => key)).toEqual([]);
  });

  it("keeps every label inside a bound a parent row can carry", () => {
    // A grouped parent row is `- N × *SEVERITY* — <label> (places)`: about 34 characters of prefix and place
    // around the label. A phone fits roughly 42 proportional characters per line, so no label a rule can
    // honestly write fits two lines — the parent stays readable by carrying FEW rows, not short ones. 70 is
    // hygiene, not layout: past it a label has stopped naming one thing.
    const long = Object.entries(CHECK_COPY)
      .filter(([, c]) => c.label.length > 70)
      .map(([, c]) => `${c.label.length}: ${c.label}`)
      .sort();
    expect(long).toEqual([]);
  });

  it("never lends one rule another rule's why, fix or agent brief through a shared runbook", () => {
    // A runbook's paragraphs are written for one subject. V-011a filed under the metadata-service runbook and V-015a
    // under the cluster-endpoint one, and their agent briefs told the reader to require IMDSv2 and to narrow a
    // cluster's access list. A rule that shares its template with another says its own, unless the template is
    // about it.
    // R-09 (remove a binding through GitOps) is about V-012's bindings; V-029 shares it and says its own.
    const SUBJECT: Readonly<Record<string, string>> = {
      "R-12": "V-013a",
      "R-04": "V-004",
      "R-09": "V-012",
      "R-03": "V-002",
      // R-08 (scope down a policy document) is about V-010's grants; V-033 shares it and says its own.
      "R-08": "V-010",
      // R-05 (detach an administrator grant) is about V-003's grants; V-028 shares it and says its own.
      "R-05": "V-003",
    };
    const users = new Map<string, string[]>();
    for (const r of RULES) users.set(r.remediation, [...(users.get(r.remediation) ?? []), r.id]);
    for (const [key, copy] of Object.entries(CHECK_COPY)) {
      const rule = key.split("::")[0] ?? "";
      const template = RULES.find((r) => r.id === rule)?.remediation;
      if (template === undefined || copy.runbook !== undefined) continue;
      if ((users.get(template) ?? []).length < 2 || SUBJECT[template] === rule) continue;
      expect(copy.why, key).toBeDefined();
      expect(copy.fix, key).toBeDefined();
      expect(copy.agent, key).toBeDefined();
    }
  });

  it("gives every self-integrity finding its own why, fix and agent brief", () => {
    // The test above cannot see V-025: it shares R-01 with no other rule. But it is one rule over some sixty-five
    // subjects (a pager nobody confirmed, a proxy allowlist, a router key, a decision ledger, a passkey) and R-01's
    // paragraphs are about one of them, a drifted trust document. No single paragraph could be right for all of
    // them: "Dead-man alarm has no confirmed subscription" told its reader, and the agent the reader pasted the
    // brief into, to realign a trust document. So every title says its own, or names the runbook that is about it.
    const own = Object.entries(CHECK_COPY).filter(([key]) => key.startsWith("V-025::"));
    expect(own.length).toBeGreaterThan(60);
    for (const [key, copy] of own) {
      if (copy.runbook !== undefined) continue;
      for (const field of ["why", "fix", "agent"] as const) {
        expect(copy[field], `${key}: ${field}`).toBeDefined();
        expect(copy[field], `${key}: ${field}`).not.toBe(REPLY_COPY["R-01"][field]);
        expect(copy[field]?.length, `${key}: ${field}`).toBeGreaterThan(60);
        expect(copy[field], `${key}: ${field}`).toMatch(/\.$/);
      }
    }
  });

  it("never asks an agent to repair what may be the trace of tampering with the scanner", () => {
    // Each of these can be an innocent fault and can be somebody working on the scanner itself. An agent that
    // re-syncs the allowlist, restores the ledger head or re-pins the image has destroyed the evidence and hidden
    // the incident from the one person who can judge it. The brief is what to read, and then to stop.
    const TAMPER = [
      "Baseline digest cross-check failed",
      "Direct egress answered around the proxy",
      "Egress proxy allowlist drifted",
      "Instruction canary surfaced in model output",
      "Ledger heads disagree on the same run id",
      "Model served by an unpinned provider",
      "Running image not admission-verified",
      "Self-check fingerprint drift",
      "Sink pins a Slack identity other than the configured ids",
      "Run chain failed verification",
      "Console credential ledger failed verification",
      "Console passkey record refused: its signature or its authority did not verify",
      "Run requests refused: their signatures did not verify",
      "A console target group is bound outside the two pinned bindings",
      "Something other than the Warden load balancer is in a console endpoint subnet",
      "Public DNS for the console zone no longer names its Route 53 name servers",
      // Observability: a writer other than Warden in its alarms, receipts or exports.
      "A Warden alarm or filter differs from the release",
      "A scrape receipt was written outside its window",
      "Something published a finding or event as Warden",
      "What an export sent differs from the sealed outbox",
      "The break-glass log level is set",
    ];
    for (const title of TAMPER) {
      const agent = CHECK_COPY[checkKey("V-025", title)]?.agent ?? "no prompt";
      expect(agent, title).toMatch(/^Find out, read-only, /);
      expect(agent, title).toContain("possible security incident");
      expect(agent, title).toContain("Change nothing");
      expect(agent, title).toContain("Do not fix it quietly.");
      // A pull request is a change: none of these briefs asks for one.
      expect(agent, title).not.toContain(PR_ONLY);
    }
  });

  it("labels the console zone's name-server drift truly whether the address has its own zone or sits in the parent", () => {
    // With the address in the parent zone nothing was ever delegated to the console's own servers.
    const label =
      CHECK_COPY[checkKey("V-025", "Public DNS for the console zone no longer names its Route 53 name servers")]?.label;
    expect(label).toBe("public DNS no longer names the console zone's Route 53 name servers");
    expect(label).not.toMatch(/delegat/);
  });

  it("writes the self-integrity copy as plain text: no dashes for punctuation, no first person, no filler", () => {
    for (const [key, copy] of Object.entries(CHECK_COPY)) {
      if (!key.startsWith("V-025::")) continue;
      for (const field of ["why", "fix", "agent"] as const) {
        const s = copy[field] ?? "";
        // The two entries that predate this test keep their dashes; every other one uses commas, colons and stops.
        if (!/Declared unread scope grew/.test(key)) expect(s, `${key}: ${field}`).not.toMatch(/[—–]/);
        expect(s, `${key}: ${field}`).not.toMatch(/\b(?:we|our|us)\b/i);
        expect(s, `${key}: ${field}`).not.toMatch(/\b(?:simply|just|ensure|leverage|robust|seamless)\b/i);
        expect(s, `${key}: ${field}`).not.toMatch(/[!*~]|\p{Extended_Pictographic}/u);
      }
    }
  });

  it("distinguishes what a reader would act on differently: no two rules share one label", () => {
    const byLabel = new Map<string, string[]>();
    for (const [key, copy] of Object.entries(CHECK_COPY)) {
      byLabel.set(copy.label, [...(byLabel.get(copy.label) ?? []), key]);
    }
    // Titles of ONE rule may share a label when the action is the same; two different rules sharing one is a
    // collision that would merge two unrelated groups into one line in the parent.
    const crossRule = [...byLabel.entries()].filter(([, ks]) => new Set(ks.map((k) => k.split("::")[0])).size > 1);
    expect(crossRule.map(([label, ks]) => `${label} <- ${ks.join(", ")}`)).toEqual([]);
  });

  it("says the check could not be made, rather than asserting a defect, wherever the title does", () => {
    const wrong: string[] = [];
    for (const [key, copy] of Object.entries(CHECK_COPY)) {
      if (!/unobserved|undecidable|not observed|unreadable|unresolved|could not/i.test(key)) continue;
      if (!/could not|cannot|unread|not read|unverified|no evidence|not evaluated|unknown/i.test(copy.label)) {
        wrong.push(`${key}: ${copy.label}`);
      }
    }
    expect(wrong).toEqual([]);
  });

  // "Verified" is reserved for signature and chain checks: a model's agreement with a claim is not verification, and a
  // statement is "proven from cited evidence". Every sentence of operator copy, the title keys and the reply templates
  // included, that says verified or unverified also names the signed or chained thing it is about. An image is verified
  // only by its digest or its signature, so a title naming the image is anchored.
  it('says "verified" only beside a signature or a chain', () => {
    const anchor =
      /\b(?:signatures?|signed|signing|signs?|passkeys?|ledgers?|chains?|chained|hash(?:es)?|digests?|licen[cs]es?|first signature|checkpoints?|admission|images?|decisions?)\b/i;
    const wrong: string[] = [];
    const sources: [string, Readonly<Record<string, unknown>>][] = [
      ...Object.entries(CHECK_COPY).map(([k, c]): [string, Readonly<Record<string, unknown>>] => [k, { key: k, ...c }]),
      ...Object.entries(REPLY_COPY).map(([k, c]): [string, Readonly<Record<string, unknown>>] => [k, { ...c }]),
    ];
    for (const [key, fields] of sources) {
      for (const [field, text] of Object.entries(fields)) {
        if (typeof text !== "string") continue;
        for (const sentence of field === "key" ? [text] : text.split(/(?<=[.!?:;])\s+/)) {
          if (/\b(?:un)?verified\b/i.test(sentence) && !anchor.test(sentence))
            wrong.push(`${key}: ${field}: ${sentence}`);
        }
      }
    }
    expect(wrong).toEqual([]);
  });

  it("claims no single key action of a broad grant, which a Deny may have taken back", () => {
    for (const title of [IAM_TITLES.KMS_STAR, NARROWER_TITLES.KMS_STAR?.kind ?? ""]) {
      const { label, what, why, fix } = copyFor({ rule_id: "V-010", title, remediation_template: "R-08" });
      const text = [label, what, why, fix].join(" ");
      expect(text, title).not.toMatch(/decrypt|disabl|delet|unreadable/i);
      expect(what, title).toMatch(/a Deny or a permissions boundary may take some actions back/i);
      // The grant may itself be of all but some actions, with no boundary and no Deny beside it.
      expect(what, title).toMatch(/all KMS actions, or all but the ones it leaves out/);
      expect(text, title).not.toMatch(/as a whole/i);
      // The template speaks of a grant with nothing narrowing it, which a boundary may do here.
      expect(why, title).not.toBe(REPLY_COPY["R-08"].why);
      expect(text, title).not.toMatch(/any ?time|anywhere/i);
      expect(why, title).toMatch(/a Deny or a boundary leaves/i);
    }
  });

  it("falls back to the template label for a title it does not know", () => {
    const template = REPLY_COPY["R-07"];
    const unknown = copyFor({
      rule_id: "V-009",
      title: "a title no rule declares",
      remediation_template: "R-07",
    });
    expect(unknown.label).toBe(template.label);
    const known = copyFor({
      rule_id: "V-009",
      title: "Pod Identity association created",
      remediation_template: "R-07",
    });
    expect(known.label).not.toBe(template.label);
    // Only the label and, where it is given, the what: the why, the fix and the agent prompt stay the
    // template's, because those are properties of the remediation family.
    expect(known.why).toBe(template.why);
    expect(known.fix).toBe(template.fix);
    expect(known.agent).toBe(template.agent);
  });
});

describe("trail delivery to CloudWatch Logs", () => {
  it("says what streaming costs where it is absent, and that a stale destination needs no new one", () => {
    const fix = (title: string) => copyFor({ rule_id: "V-002", title, remediation_template: "R-02" }).fix;
    expect(fix("Trail has no CloudWatch Logs destination")).toMatch(
      /bills ingestion and storage per GB.*no extra charge/,
    );
    expect(fix("Trail CloudWatch Logs delivery is stale")).toContain("nothing needs adding and no new charge applies");
  });
});

describe("a role or user created outside the pipeline", () => {
  // The administrator-grant runbook's fix keeps the principal and narrows its grant: right for a grant, wrong for a role
  // or user an intruder may just have made. These checks say to confirm who made it, contain it and delete it.
  const MADE = [
    "IAM role created by a non-deployer principal",
    "IAM user privileged or credentialed within 15 minutes of creation",
  ];

  it("gets its own fix, never the runbook's 'keep the principal itself'", () => {
    for (const title of MADE) {
      const copy = copyFor({ rule_id: "V-003", title, remediation_template: "R-05" });
      expect(copy.fix, title).not.toBe(REPLY_COPY["R-05"].fix);
      expect(copy.fix, title).not.toContain("keep the principal");
      expect(copy.fix, title).toMatch(/^Confirm who created the (role|user)/);
      expect(copy.fix, title).toContain("have the deploy pipeline own it");
    }
  });
});

it("uses run IDs for run readbacks and a finding ID for stale suppressions", () => {
  const shows = Object.values(CHECK_COPY)
    .flatMap(({ fix, agent }) => [fix, agent])
    .filter((text): text is string => text !== undefined && /warden show <(?:finding|run)-id>/.test(text));
  const stale = shows.filter((text) => text.includes("stale_suppressions"));
  expect(stale).toHaveLength(1);
  expect(stale[0]).toContain("warden show <finding-id>");
  const readbacks = shows.filter((text) => !text.includes("stale_suppressions"));
  expect(readbacks).toHaveLength(10);
  for (const text of readbacks) {
    expect(text).toContain("warden show <run-id>");
    expect(text).not.toContain("warden show <finding-id>");
  }
});
