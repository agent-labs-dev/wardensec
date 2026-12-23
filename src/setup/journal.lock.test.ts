import { existsSync, readFileSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { JOURNAL_CONTEXT, memoryIo } from "./__fixtures__/acts.js";
import {
  JOURNAL_LOCK,
  JOURNAL_NDJSON,
  type JournalIo,
  JournalRefusal,
  journalBrokenLines,
  journalBusyLines,
  LOCK_STALE_MS,
  LOCK_WAIT_MS,
  openJournal,
  verifyJournal,
} from "./journal.js";

// two setup commands on one machine (the A17 walk waiting on a stack, a `setup show` in a second terminal) write
// one chain, never a fork.

const NOW = new Date("2026-11-07T14:32:33.000Z");
const FILE = join("/journal", JOURNAL_NDJSON);
const LOCK = join("/journal", JOURNAL_LOCK);
const WALK = JOURNAL_CONTEXT;
const SHOW = { ...JOURNAL_CONTEXT, install_id: "01J0000000000000000000000B" };

function lockingIo() {
  const io = memoryIo();
  const clock = { ms: 0 };
  const born = new Map<string, number>();
  const claims: string[] = [];
  const locked: JournalIo = {
    ...io,
    claim: (f, t) => {
      if (io.files.has(f)) return false;
      io.files.set(f, t);
      born.set(f, clock.ms);
      claims.push(t);
      return true;
    },
    age: (f) => (io.files.has(f) ? clock.ms - (born.get(f) ?? 0) : undefined),
    remove: (f) => void io.files.delete(f),
    pause: (ms) => {
      clock.ms += ms;
    },
  };
  return { io: locked, files: io.files, clock, born, claims };
}

function open(io: JournalIo, context = WALK) {
  const opened = openJournal("/journal", context, io);
  if (!opened.ok) throw new Error(opened.reason);
  return opened.journal;
}

describe("two setup commands write one chain", () => {
  it("chains each line to the tail as it stands, not as the command first read it", () => {
    const { io, files } = lockingIo();
    const walk = open(io, WALK);
    walk.append({ act_id: "A17", event: "verified" }, NOW);
    const show = open(io, SHOW);
    show.append({ act_id: "A17", event: "shown" }, NOW);
    walk.append({ act_id: "A17", event: "stack_event" }, NOW);
    show.append({ act_id: "-", event: "closed" }, NOW);
    walk.append({ act_id: "A17", event: "executed" }, NOW);
    const read = verifyJournal(files.get(FILE) ?? "");
    expect(read.ok).toBe(true);
    expect(read.lines.map((l) => l.event)).toEqual(["verified", "shown", "stack_event", "closed", "executed"]);
    expect(read.lines.map((l) => l.seq)).toEqual([1, 1, 1, 1, 1]);
    expect(walk.lines()).toHaveLength(5);
    expect(files.has(LOCK)).toBe(false);
    expect(openJournal("/journal", SHOW, io).ok).toBe(true);
  });

  it("takes the lock for every append and for no read, and lets go after each line", () => {
    const { io, files, claims } = lockingIo();
    const seen: boolean[] = [];
    const watching: JournalIo = {
      ...io,
      append: (f, t) => {
        seen.push(files.has(LOCK));
        io.append(f, t);
      },
    };
    const walk = open(watching);
    walk.append({ act_id: "A17", event: "planned" }, NOW);
    walk.append({ act_id: "A17", event: "verified" }, NOW);
    expect(seen).toEqual([true, true]);
    expect(claims).toEqual([`${WALK.install_id}\n`, `${WALK.install_id}\n`]);
    expect(files.has(LOCK)).toBe(false);
    open(watching, SHOW);
    expect(claims).toHaveLength(2);
  });

  it("waits for a live writer and refuses in plain words after the bound, writing nothing", () => {
    const { io, files, clock } = lockingIo();
    const walk = open(io);
    files.set(LOCK, "someone else\n");
    const held = clock.ms;
    // A live writer: its lock never comes of age.
    const live: JournalIo = {
      ...io,
      age: () => 0,
    };
    const busy = open(live, SHOW);
    let thrown: unknown;
    try {
      busy.append({ act_id: "A17", event: "shown" }, NOW);
    } catch (e) {
      thrown = e;
    }
    expect(thrown).toBeInstanceOf(JournalRefusal);
    const words = (thrown as JournalRefusal).lines.join(" ");
    expect(words).toContain("Another `warden setup` command is writing to the journal in /journal");
    expect(words).toContain("run this again");
    expect(words).not.toContain("aside");
    expect(clock.ms - held).toBeGreaterThanOrEqual(LOCK_WAIT_MS);
    expect(files.get(FILE) ?? "").toBe("");
    expect(files.get(LOCK)).toBe("someone else\n");
    expect(walk.lines()).toHaveLength(0);
  });

  it("takes over a crashed writer's lock once it is older than the stale bound", () => {
    const { io, files, clock, born } = lockingIo();
    const walk = open(io);
    files.set(LOCK, "a writer that died\n");
    born.set(LOCK, clock.ms);
    clock.ms += LOCK_STALE_MS - 1;
    // One step short of stale: it waits, the lock comes of age, and the next try removes it and takes its own.
    walk.append({ act_id: "A17", event: "verified" }, NOW);
    expect(clock.ms).toBeGreaterThanOrEqual(LOCK_STALE_MS);
    expect(verifyJournal(files.get(FILE) ?? "").lines).toHaveLength(1);
    expect(files.has(LOCK)).toBe(false);
  });

  it("leaves a lock that is no longer its own", () => {
    const { io, files } = lockingIo();
    const taken: JournalIo = {
      ...io,
      append: (f, t) => {
        io.append(f, t);
        files.set(LOCK, "the writer that took over\n");
      },
    };
    open(taken).append({ act_id: "A17", event: "verified" }, NOW);
    expect(files.get(LOCK)).toBe("the writer that took over\n");
  });

  it("refuses to append when the chain broke under it, with the journal's own words", () => {
    const { io, files } = lockingIo();
    const walk = open(io);
    walk.append({ act_id: "A17", event: "verified" }, NOW);
    files.set(FILE, `${files.get(FILE) ?? ""}{not json\n`);
    expect(() => walk.append({ act_id: "A17", event: "executed" }, NOW)).toThrow(JournalRefusal);
    expect(files.has(LOCK)).toBe(false);
  });

  it("reads a half-written last line again under the lock before it calls the file broken", () => {
    const { io, files } = lockingIo();
    open(io).append({ act_id: "A17", event: "verified" }, NOW);
    const whole = files.get(FILE) ?? "";
    let reads = 0;
    const torn: JournalIo = {
      ...io,
      read: (f) => (f === FILE && reads++ === 0 ? whole.slice(0, -20) : io.read(f)),
    };
    expect(openJournal("/journal", SHOW, torn).ok).toBe(true);
  });
});

describe("the words for a journal that cannot take a line", () => {
  // Lines appended through the lock onto the rows given, as one command would write them.
  function chain(onto: string[], acts: string[], context = WALK): string[] {
    const { io, files } = lockingIo();
    if (onto.length > 0) files.set(FILE, `${onto.join("\n")}\n`);
    const j = open(io, context);
    for (const act of acts) j.append({ act_id: act, event: "verified" }, NOW);
    return (files.get(FILE) ?? "").split("\n").filter((row) => row !== "");
  }

  function broken(text: string): string[] {
    const io = memoryIo();
    io.files.set(FILE, text);
    const opened = openJournal("/journal", SHOW, io);
    if (opened.ok) throw new Error("expected a refusal");
    return journalBrokenLines("/journal", opened.reason, opened.fork);
  }

  it("says two commands wrote at once when the line follows an earlier line of the file", () => {
    const [one, two] = chain([], ["A15", "A16"]);
    // The show's line chained to line 1 because the walk wrote line 2 between the show's read and its write.
    const [, shown] = chain([one ?? ""], ["A17"], SHOW);
    const words = broken([one, two, shown].join("\n"));
    expect(words[0]).toMatch(
      /^The journal in \/journal does not verify: line 3 follows [0-9a-f]{12}, not the line above it\.$/,
    );
    expect(words.join(" ")).toContain("Move that file aside and run this again");
    expect(words.join(" ")).toContain("follows an earlier line of this file, so two setup commands wrote here at once");
  });

  it("never explains away a line removed from the middle", () => {
    const [one, , three] = chain([], ["A15", "A16", "A17"]);
    const words = broken([one, three].join("\n"));
    expect(words[0]).toMatch(/line 2 follows [0-9a-f]{12}, not the line above it\.$/);
    expect(words.join(" ")).not.toMatch(/at once|older|releases before/);
  });

  it("never explains away an edited line", () => {
    const [one, two, three] = chain([], ["A15", "A16", "A17"]);
    const edited = (two ?? "").replace('"A16"', '"A14"');
    const words = broken([one, edited, three].join("\n"));
    expect(words[0]).toContain("line 2 does not hash to its own sha256");
    expect(words.join(" ")).not.toMatch(/at once|older|releases before/);
  });

  it("names another setup command and never the file moved aside", () => {
    const words = journalBusyLines("/journal").join(" ");
    expect(words).toContain("Another `warden setup` command");
    expect(words).not.toMatch(/aside|move/i);
  });
});

describe("the lock on a real disk", () => {
  it("chains two interleaved commands and leaves no lock behind", () => {
    const dir = makeTempDir("warden-journal-lock-");
    const a = openJournal(dir, WALK);
    const b = openJournal(dir, SHOW);
    if (!a.ok || !b.ok) throw new Error("open");
    a.journal.append({ act_id: "A17", event: "verified" }, NOW);
    b.journal.append({ act_id: "A17", event: "shown" }, NOW);
    a.journal.append({ act_id: "A17", event: "executed" }, NOW);
    const read = verifyJournal(readFileSync(join(dir, JOURNAL_NDJSON), "utf8"));
    expect(read.ok).toBe(true);
    expect(read.lines).toHaveLength(3);
    expect(existsSync(join(dir, JOURNAL_LOCK))).toBe(false);
  });

  it("takes over a lock file whose writer died, by its age on disk", () => {
    const dir = makeTempDir("warden-journal-lock-");
    const a = openJournal(dir, WALK);
    if (!a.ok) throw new Error(a.reason);
    const lock = join(dir, JOURNAL_LOCK);
    writeFileSync(lock, "a writer that died\n");
    const old = (Date.now() - LOCK_STALE_MS - 1000) / 1000;
    utimesSync(lock, old, old);
    a.journal.append({ act_id: "A17", event: "verified" }, NOW);
    expect(verifyJournal(readFileSync(join(dir, JOURNAL_NDJSON), "utf8")).lines).toHaveLength(1);
    expect(existsSync(lock)).toBe(false);
  });
});
