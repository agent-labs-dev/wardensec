import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { GENESIS_CHAIN_HASH } from "../model/manifest.js";
import { sha256Hex } from "../model/primitives.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { JOURNAL_CONTEXT, memoryIo, memoryJournal } from "./__fixtures__/acts.js";
import {
  actTimings,
  boundedForSweep,
  JOURNAL_HEADER,
  JOURNAL_HTML,
  JOURNAL_MD,
  JOURNAL_NDJSON,
  type Journal,
  type JournalLine,
  journalOutcome,
  lineHash,
  openJournal,
  TEXT_MAX,
  verifyJournal,
  verifyJournalSentence,
} from "./journal.js";

const NOW = new Date("2026-09-12T11:00:00.000Z");

function threeLines(journal: Journal): void {
  journal.append({ act_id: "-", event: "opened" }, NOW);
  journal.append({ act_id: "A11", event: "planned", plan_sha256: "c".repeat(64) }, NOW);
  journal.append({ act_id: "A11", event: "verified", row: "R6", status: "done" }, NOW);
}

describe("the journal records what was done, in order", () => {
  it("writes one ndjson line per step, chained from the first signature", () => {
    const { journal, io } = memoryJournal();
    threeLines(journal);
    const walk = verifyJournal(io.files.get(join("/journal", JOURNAL_NDJSON)) ?? "");
    expect(walk.ok).toBe(true);
    expect(walk.lines).toHaveLength(3);
    expect(walk.lines[0]?.prev_sha256).toBe(GENESIS_CHAIN_HASH);
    expect(walk.lines[1]?.prev_sha256).toBe(walk.lines[0]?.sha256);
    expect(walk.lines[2]?.prev_sha256).toBe(walk.lines[1]?.sha256);
  });

  it("carries who was acting, under which release and which reviewed powers, on every line", () => {
    const { journal } = memoryJournal();
    threeLines(journal);
    for (const line of journal.lines()) {
      expect(line.actor).toBe(JOURNAL_CONTEXT.actor);
      expect(line.account).toBe(JOURNAL_CONTEXT.account);
      expect(line.release).toBe("v0.4.1");
      expect(line.capabilities_sha256).toBe(JOURNAL_CONTEXT.capabilitiesSha256);
      expect(line.acts_sha256).toBe(JOURNAL_CONTEXT.actsSha256);
      expect(line.session_expires).toBe(JOURNAL_CONTEXT.sessionExpires);
    }
  });

  it("puts the three files where a person can read them, and regenerates two of them on every append", () => {
    const dir = makeTempDir("warden-journal-");
    const open = openJournal(dir, JOURNAL_CONTEXT);
    if (!open.ok) throw new Error(open.reason);
    open.journal.append({ act_id: "-", event: "opened" }, NOW);
    const afterOne = readFileSync(join(dir, JOURNAL_MD), "utf8");
    open.journal.append({ act_id: "A11", event: "approved", status: "typed" }, NOW);
    const html = readFileSync(join(dir, JOURNAL_HTML), "utf8");
    const md = readFileSync(join(dir, JOURNAL_MD), "utf8");
    expect(md).not.toBe(afterOne);
    expect(md).toContain("| A11 | approved |");
    expect(html).toContain("<title>Warden AI setup journal</title>");
    expect(html).toContain("approved");
    expect(readFileSync(join(dir, JOURNAL_NDJSON), "utf8").trimEnd().split("\n")).toHaveLength(2);
  });

  // The file says what it is. Anything stronger would be a claim Warden cannot keep on a machine the operator owns.
  it("says in its own header that it is tamper-evident, not tamper-proof, and names the record it does not hold", () => {
    const { journal } = memoryJournal();
    threeLines(journal);
    expect(JOURNAL_HEADER).toContain("tamper-evident, not tamper-proof");
    expect(JOURNAL_HEADER).toContain("aws cloudtrail lookup-events");
    expect(JOURNAL_HEADER).not.toContain("--from-estate");
    const dir = makeTempDir("warden-journal-header-");
    const open = openJournal(dir, JOURNAL_CONTEXT);
    if (!open.ok) throw new Error(open.reason);
    open.journal.append({ act_id: "-", event: "opened" }, NOW);
    for (const file of [JOURNAL_HTML, JOURNAL_MD]) {
      const rendered = readFileSync(join(dir, file), "utf8");
      expect(rendered).toContain("tamper-evident, not tamper-proof");
      expect(rendered).toContain(
        "Your AWS session starts setup. CloudTrail records the caller, including the role used for delegated calls.",
      );
    }
  });

  it("continues the chain when a later run reopens it under a new install id", () => {
    const io = memoryIo();
    const first = openJournal("/journal", JOURNAL_CONTEXT, io);
    if (!first.ok) throw new Error(first.reason);
    first.journal.append({ act_id: "A11", event: "verified", row: "R6" }, NOW);
    const resumed = openJournal("/journal", { ...JOURNAL_CONTEXT, install_id: "01J0000000000000000000000B" }, io);
    if (!resumed.ok) throw new Error(resumed.reason);
    resumed.journal.append({ act_id: "A12", event: "planned" }, NOW);
    const walk = verifyJournal(io.files.get(join("/journal", JOURNAL_NDJSON)) ?? "");
    expect(walk.ok).toBe(true);
    expect(walk.lines.map((l) => l.install_id)).toEqual(["01J0000000000000000000000A", "01J0000000000000000000000B"]);
  });
});

describe("reading the chain back", () => {
  const text = (): string => {
    const { journal, io } = memoryJournal();
    threeLines(journal);
    return io.files.get(join("/journal", JOURNAL_NDJSON)) ?? "";
  };

  it("names the line a rewrite landed on, and how far it got before it", () => {
    const lines = text().trimEnd().split("\n");
    const tampered = JSON.parse(lines[1] ?? "{}") as JournalLine;
    tampered.status = "someone changed this";
    const walk = verifyJournal([lines[0], JSON.stringify(tampered), lines[2]].join("\n"));
    expect(walk.ok).toBe(false);
    expect(walk.ok === false && walk.reason).toContain("line 2 does not hash to its own sha256");
    expect(walk.lines).toHaveLength(1);
    expect(verifyJournalSentence(walk)).toContain("BREAK");
    expect(verifyJournalSentence(walk)).toContain("aws cloudtrail lookup-events");
    expect(verifyJournalSentence(walk)).not.toContain("--from-estate");
  });

  it("names a line lifted out of the middle", () => {
    const lines = text().trimEnd().split("\n");
    const walk = verifyJournal([lines[0], lines[2]].join("\n"));
    expect(walk.ok).toBe(false);
    expect(walk.ok === false && walk.reason).toContain("line 2 follows");
  });

  it("treats a line that is not JSON, and one that is not a journal line, as breaks", () => {
    expect(verifyJournal("not json at all").ok).toBe(false);
    expect(verifyJournal('{"v":1}').ok).toBe(false);
    expect(verifyJournal(`${text()}{"v":1,"ts":"nope"}\n`).ok).toBe(false);
  });

  // A chain walked forward cannot detect lines removed from the END: cut a three-line journal to one and every
  // link still checks. The seq makes the length a fact in the file, and the sentence stops claiming more than a
  // forward walk can know — "unbroken up to line N", never "verified".
  it("carries a seq per install and refuses one that does not continue its own sequence", () => {
    const walk = verifyJournal(text());
    expect(walk.ok).toBe(true);
    expect(walk.lines.map((l) => l.seq)).toEqual([1, 2, 3]);

    const cut = text().trimEnd().split("\n")[0] ?? "";
    const truncated = verifyJournal(`${cut}\n`);
    expect(truncated.ok).toBe(true);
    expect(verifyJournalSentence(truncated)).toContain("unbroken up to line 1");
    expect(verifyJournalSentence(truncated)).not.toContain("verified");
    expect(verifyJournalSentence(truncated)).toContain("removed from the end");
  });

  it("names a seq that skips, even where the chain would still check", () => {
    const io = memoryIo();
    const first = openJournal("/journal", JOURNAL_CONTEXT, io);
    if (!first.ok) throw new Error(first.reason);
    first.journal.append({ act_id: "-", event: "opened" }, NOW);
    const line = JSON.parse(io.files.get(join("/journal", JOURNAL_NDJSON))?.trim() ?? "{}") as JournalLine;
    // Re-hashed, so the line is internally consistent and only its place in the sequence is wrong: a seq lifted
    // without re-hashing is caught by the self-hash check and proves nothing about this one.
    const { sha256: _was, ...body } = { ...line, seq: 4 };
    const lifted = { ...body, sha256: lineHash(body) };
    const walk = verifyJournal(`${JSON.stringify(lifted)}\n`);
    expect(walk.ok).toBe(false);
    expect(walk.ok === false && walk.reason).toContain("seq 4 where its install's next line is 1");
  });

  it("verifies an empty file and says it recorded nothing", () => {
    const walk = verifyJournal("");
    expect(walk.ok).toBe(true);
    expect(verifyJournalSentence(walk)).toContain("no step has been recorded");
  });

  // A chain with a hole and good links either side is exactly the shape a rewrite leaves. Appending onto it would put
  // Warden's own hashes over someone else's edit.
  it("refuses to open a journal whose chain is already broken", () => {
    const io = memoryIo();
    io.files.set(join("/journal", JOURNAL_NDJSON), `${text().trimEnd().split("\n")[2] ?? ""}\n`);
    const open = openJournal("/journal", JOURNAL_CONTEXT, io);
    expect(open.ok).toBe(false);
    expect(open.ok === false && open.reason).toContain("line 1 follows");
  });
});

describe("what the journal will not hold", () => {
  it("stores a NoEcho parameter as a digest, and the plain ones as themselves", () => {
    const { journal, io } = memoryJournal();
    journal.append(
      {
        act_id: "A11",
        event: "planned",
        parameters: { OrgId: "o-abcdefghij", ExternalId: { noEcho: true, sha256: sha256Hex("s3cr3t") } },
      },
      NOW,
    );
    const bytes = io.files.get(join("/journal", JOURNAL_NDJSON)) ?? "";
    expect(bytes).not.toContain("s3cr3t");
    expect(bytes).toContain(sha256Hex("s3cr3t"));
    expect(bytes).toContain("o-abcdefghij");
  });

  it("scheduled checks a credential out of free text on the way in, not on the way out", () => {
    const { journal, io } = memoryJournal();
    journal.append(
      {
        act_id: "A11",
        event: "failed",
        reason: "AccessDenied for AKIAIOSFODNN7EXAMPLE calling iam:CreateRole",
        evidence: [{ label: "token", value: "xoxb-1234567890-abcdefghij" }],
      },
      NOW,
    );
    const bytes = io.files.get(join("/journal", JOURNAL_NDJSON)) ?? "";
    expect(bytes).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(bytes).not.toContain("xoxb-1234567890");
    expect(bytes).toContain("[REDACTED:aws_access_key_id]");
    expect(bytes).toContain("[REDACTED:slack_token]");
    expect(journal.lines()[0]?.reason).toContain("[REDACTED:aws_access_key_id]");
  });

  // The journal exists to name the human who acted. Redacting the SSO e-mail out of the actor ARN would remove the one
  // fact the file is for, so those detectors are held out deliberately and the reason is written down.
  it("keeps the operator's own name in the actor, where the record needs it", () => {
    const { journal, io } = memoryJournal();
    journal.append({ act_id: "-", event: "opened" }, NOW);
    const bytes = io.files.get(join("/journal", JOURNAL_NDJSON)) ?? "";
    expect(bytes).toContain("operator@example.com");
    expect(journal.lines()[0]?.actor).toBe(JOURNAL_CONTEXT.actor);
  });

  // A redaction marker is longer than the key it replaced, so a reason at the cap that is all keys grows past it. If
  // the cap were only applied before the sweep, the append recording a failure would throw inside the failure path.
  it("still fits its own schema when the scheduled check lengthens what it swept", () => {
    const { journal } = memoryJournal();
    const keys = Array.from({ length: 200 }, () => "AKIAIOSFODNN7EXAMPLE").join(" ");
    expect(keys.length).toBeGreaterThan(TEXT_MAX);
    const line = journal.append({ act_id: "A11", event: "failed", reason: keys }, NOW);
    expect(line.reason?.length).toBeLessThanOrEqual(TEXT_MAX);
    expect(line.reason).not.toContain("AKIAIOSFODNN7EXAMPLE");
  });

  // The straddle, which is the reason the sweep runs before the cap and not after it. `sweep` matches whole tokens,
  // so a credential cut in half by a cap taken FIRST leaves a prefix no detector can see, and that prefix is what
  // reaches all three files. The canary is placed to sit across the boundary on purpose: 1990 characters of padding
  // put its last ten characters past TEXT_MAX.
  it("scheduled checks a credential that straddles the cap rather than writing the half of it that fits", () => {
    const { journal, io } = memoryJournal();
    const reason = `${"x".repeat(TEXT_MAX - 11)} AKIAIOSFODNN7EXAMPLE`;
    const line = journal.append({ act_id: "A11", event: "failed", reason }, NOW);
    expect(line.reason?.length).toBeLessThanOrEqual(TEXT_MAX);
    expect(line.reason).not.toContain("AKIA");
    for (const file of [JOURNAL_NDJSON, JOURNAL_HTML, JOURNAL_MD]) {
      expect(io.files.get(join("/journal", file)) ?? "").not.toContain("AKIA");
    }
  });

  // The same straddle at the sweep's own input bound. The pre-cap exists so the sweep is bounded on input nobody
  // sized; it is cut back off its trailing token so that boundary is not a larger copy of the defect above.
  it("drops a token that straddles the bound the scheduled check's input is cut to", () => {
    const swept = boundedForSweep(`${"x".repeat(64 * 1024 - 5)}AKIAIOSFODNN7EXAMPLE`);
    expect(swept).not.toContain("AKIA");
    // and it drops the tail, not the text: a bounded trim, so an all-token string does not vanish.
    expect(swept.length).toBeGreaterThan(64 * 1024 - 300);
  });

  it("has no field a credential could be put in", () => {
    const { journal } = memoryJournal();
    journal.append({ act_id: "-", event: "opened" }, NOW);
    const line = journal.lines()[0] as Record<string, unknown>;
    for (const forbidden of ["AccessKeyId", "SecretAccessKey", "SessionToken", "credentials", "token", "secret"]) {
      expect(Object.keys(line)).not.toContain(forbidden);
    }
  });
});

// (OBSERVABILITY-FIT 1.3): the act journal records, per act, when it started and finished, how it came out, how long it
// took, the plan it ran and, for a refusal, the sentence id. `status --history` prints these.
describe("the step outcome line", () => {
  const PLAN = "a".repeat(64);
  it("records step, started, finished, outcome, duration_ms, plan_sha256 and the refusal sentence id", () => {
    const { journal } = memoryJournal();
    const line = journalOutcome(journal, {
      act: "A06",
      started: new Date("2026-10-09T10:00:00Z"),
      finished: new Date("2026-10-09T10:08:30Z"),
      outcome: "verified",
      plan_sha256: PLAN,
    });
    expect(line).toMatchObject({
      act_id: "A06",
      event: "outcome",
      started: "2026-10-09T10:00:00.000Z",
      finished: "2026-10-09T10:08:30.000Z",
      outcome: "verified",
      duration_ms: 510_000,
      plan_sha256: PLAN,
    });
    const refused = journalOutcome(journal, {
      act: "A00",
      started: new Date("2026-10-09T10:09:00Z"),
      finished: new Date("2026-10-09T10:09:01Z"),
      outcome: "refused",
      refusal: "CLOCK_SKEW",
    });
    expect(refused.refusal).toBe("CLOCK_SKEW");
  });

  it("refuses a refusal id that is free text, and a finish before its start", () => {
    const { journal } = memoryJournal();
    const at = new Date("2026-10-09T10:00:00Z");
    expect(() =>
      journalOutcome(journal, { act: "A00", started: at, finished: at, outcome: "refused", refusal: "clock is off" }),
    ).toThrow();
    expect(() =>
      journalOutcome(journal, { act: "A00", started: at, finished: new Date(at.getTime() - 1), outcome: "failed" }),
    ).toThrow();
  });

  it("reads back the latest outcome of each step, in step order of first appearance", () => {
    const { journal } = memoryJournal();
    const t = (m: number) => new Date(Date.UTC(2026, 9, 9, 10, m));
    journalOutcome(journal, { act: "A05", started: t(0), finished: t(4), outcome: "failed" });
    journalOutcome(journal, { act: "A06", started: t(5), finished: t(13), outcome: "verified" });
    journalOutcome(journal, { act: "A05", started: t(14), finished: t(17), outcome: "verified" });
    expect(actTimings(journal.lines()).map((r) => [r.act, r.outcome, r.duration_ms])).toEqual([
      ["A05", "verified", 180_000],
      ["A06", "verified", 480_000],
    ]);
  });
});
