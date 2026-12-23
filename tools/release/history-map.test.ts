import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CHAIN_ROOT1, distinctPair, G1, G2, samePair } from "../../src/release/__fixtures__/chain.js";
import { dualOne, signatures } from "../../src/release/__fixtures__/dual.js";
import { RELEASE_NAMESPACE } from "../../src/release/verify.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import {
  HISTORICAL_RELEASES,
  HISTORY_MAP_NAMESPACE,
  type HistoryMapEntry,
  historyMapCli,
  parseHistoryMap,
  renderHistoryMap,
  verifyHistoryMapCoverage,
  verifyHistoryMapSignature,
} from "./history-map.js";
import { git } from "./tree.js";

const oid = (c: string) => c.repeat(40);
const current = {
  release: "v0.1.0",
  sequence: 6,
  chain: "classical",
  private_commit: oid("e"),
  status: "active",
} as const;
const entries: HistoryMapEntry[] = [...HISTORICAL_RELEASES, current].map((facts, i) => ({
  ...facts,
  export_tree: oid(String(i + 1)),
  public_commit: oid(String(i + 5)),
}));
const canonical = renderHistoryMap(entries);
const bytes = Buffer.from(canonical);
const root = CHAIN_ROOT1.toString();
const sign = (keys = distinctPair(G1), message = bytes, ns = "wardensec-history-map-v1") =>
  keys.map((key) => key.sign(message, ns)).join("");
const signed = sign();

function replaceRow(index: number, change: Partial<HistoryMapEntry>) {
  return entries.map((row, i) => (i === index ? { ...row, ...change } : row));
}

describe("history map grammar", () => {
  it("writes one canonical byte string in sequence order without changing the input", () => {
    const reversed = [...entries].reverse();
    expect(renderHistoryMap(reversed)).toBe(canonical);
    expect(reversed[0]?.sequence).toBe(6);
    expect(canonical).toBe(
      [
        "wardensec-history-map 1",
        ...entries.map(
          (r) =>
            `release ${r.release} ${r.sequence} ${r.chain} ${r.private_commit} ${r.export_tree} ${r.public_commit} ${r.status}`,
        ),
        "end",
        "",
      ].join("\n"),
    );
    expect(parseHistoryMap(canonical)).toEqual(entries);
    expect(renderHistoryMap(parseHistoryMap(canonical))).toBe(canonical);
  });

  it.each([
    ["missing header", canonical.slice(canonical.indexOf("\n") + 1)],
    ["wrong version", canonical.replace("map 1", "map 2")],
    ["empty map", "wardensec-history-map 1\nend\n"],
    ["missing footer", canonical.slice(0, -4)],
    ["missing final line feed", canonical.slice(0, -1)],
    ["trailing bytes", canonical + "end\n"],
    ["blank line", canonical + "\n"],
    ["carriage return", canonical.replace("\n", "\r\n")],
    ["tab", canonical.replace(" 2 ", "\t2 ")],
    ["nul", canonical.replace(" 2 ", "\u00002 ")],
    ["non-ASCII", canonical.replace("release", "releasé")],
    ["double space", canonical.replace(" 2 ", "  2 ")],
    ["unknown field", canonical.replace("active", "active extra")],
    ["wrong row", canonical.replace("release ", "version ")],
    ["bad release", canonical.replace("v0.1.0", "v00.1.0")],
    ["bad status", canonical.replace("active", "current")],
    ["bad chain", canonical.replace("classical", "other")],
    ["zero", canonical.replace(" 2 ", " 0 ")],
    ["leading zero", canonical.replace(" 2 ", " 02 ")],
    ["fractional number", canonical.replace(" 2 ", " 1.5 ")],
    ["unsafe number", canonical.replace(" 6 ", " 9007199254740992 ")],
    ["out of order", canonical.replace(" 2 ", " 7 ")],
    ["duplicate sequence", canonical.replace(" 3 ", " 2 ")],
    ["duplicate name", canonical.replace("alpha.2", "alpha.1")],
    ["duplicate private commit", canonical.replace(current.private_commit, HISTORICAL_RELEASES[0].private_commit)],
    ["duplicate public commit", canonical.replace(oid("9"), oid("8"))],
  ])("refuses %s", (_, invalid) => {
    expect(() => parseHistoryMap(invalid)).toThrow();
  });

  it.each(["private_commit", "export_tree", "public_commit"] as const)("requires a full lowercase %s", (field) => {
    for (const bad of [oid("0"), oid("A"), oid("g"), "a".repeat(39), "a".repeat(41), "pending", "unexported"]) {
      const rows = replaceRow(0, { [field]: bad });
      expect(() => parseHistoryMap(canonical.replace(entries[0]?.[field] ?? "", bad))).toThrow();
      expect(() => renderHistoryMap(rows)).toThrow();
      expect(() => verifyHistoryMapCoverage(rows, HISTORICAL_RELEASES, current)).toThrow();
    }
  });
});

describe("history coverage", () => {
  it("pins all four shipped records and the withdrawn release independently of the map", () => {
    expect(HISTORICAL_RELEASES).toEqual(
      [1, 2, 3, 4].map((n) => {
        const release = `v0.1.0-alpha.${n}`;
        const record = readFileSync(
          new URL(`../../src/release/__fixtures__/release-records/${release}.txt`, import.meta.url),
          "utf8",
        );
        expect(record).toContain(`\nrelease ${release}\nseq ${n + 1}\n`);
        return {
          release,
          sequence: n + 1,
          chain: "classical",
          private_commit: /^commit ([a-f0-9]{40})$/m.exec(record)?.[1],
          status: n === 3 ? "withdrawn" : "active",
        };
      }),
    );
    verifyHistoryMapCoverage(entries, HISTORICAL_RELEASES, current);
  });

  it.each(entries)("rejects missing release $release", (row) => {
    expect(() =>
      verifyHistoryMapCoverage(
        entries.filter((r) => r !== row),
        HISTORICAL_RELEASES,
        current,
      ),
    ).toThrow();
  });

  it.each(entries.map((r, i) => ({ ...r, i })))("checks every binding for $release", (row) => {
    const changes: Partial<HistoryMapEntry>[] = [
      { release: "v2.0.0" },
      { sequence: row.sequence + 10 },
      { private_commit: oid("b") },
      { chain: "hybrid" },
      { status: row.status === "active" ? "withdrawn" : "active" },
    ];
    for (const change of changes) {
      expect(() => verifyHistoryMapCoverage(replaceRow(row.i, change), HISTORICAL_RELEASES, current)).toThrow();
    }
  });

  it("rejects swapped private commits and a weakened historical list", () => {
    const [a, b] = HISTORICAL_RELEASES;
    const swapped = replaceRow(0, { private_commit: b.private_commit });
    if (!swapped[1]) throw new Error("Missing second release");
    swapped[1] = { ...swapped[1], private_commit: a.private_commit };
    expect(() => verifyHistoryMapCoverage(swapped, HISTORICAL_RELEASES, current)).toThrow(/private_commit/);
    expect(() => verifyHistoryMapCoverage(entries.slice(1), HISTORICAL_RELEASES.slice(1), current)).toThrow();
    expect(() => verifyHistoryMapCoverage(swapped, swapped.slice(0, 4), current)).toThrow();
  });

  it("rejects restoring the withdrawn release to active", () => {
    expect(() => verifyHistoryMapCoverage(replaceRow(2, { status: "active" }), HISTORICAL_RELEASES, current)).toThrow(
      /alpha\.3.*status/,
    );
  });

  it("accepts only an unchanged previous map followed by the current release", () => {
    const next: HistoryMapEntry = {
      ...current,
      release: "v0.1.1",
      sequence: 7,
      chain: "hybrid",
      private_commit: oid("b"),
      export_tree: oid("c"),
      public_commit: oid("d"),
    };
    verifyHistoryMapCoverage([...entries, next], entries, next);
    for (const field of ["export_tree", "public_commit"] as const) {
      expect(() => verifyHistoryMapCoverage([...replaceRow(1, { [field]: oid("f") }), next], entries, next)).toThrow(
        field,
      );
      expect(() => verifyHistoryMapCoverage([...entries, { ...next, [field]: oid("f") }], entries, next)).toThrow(
        field,
      );
    }
    expect(() => verifyHistoryMapCoverage([...entries, next], HISTORICAL_RELEASES, next)).toThrow();
  });
});

describe("detached history signatures", () => {
  it("accepts root and release quorums in the history namespace", () => {
    expect(HISTORY_MAP_NAMESPACE).toBe("wardensec-history-map-v1");
    expect(verifyHistoryMapSignature(bytes, signed, root)).toBe("root");
    expect(verifyHistoryMapSignature(bytes, sign(G1.release.slice(0, 2)), root)).toBe("release");
  });

  it("refuses a changed byte in a valid row", () => {
    const changed = Buffer.from(canonical.replace(oid("1"), "a" + "1".repeat(39)));
    expect(() => verifyHistoryMapSignature(changed, signed, root)).toThrow(/signatures/);
  });

  it.each([
    ["release domain", sign(distinctPair(G1), bytes, RELEASE_NAMESPACE)],
    ["untrusted keys", sign(distinctPair(G2))],
    ["one signer", sign(distinctPair(G1).slice(0, 1))],
    ["repeated signer", sign([...distinctPair(G1).slice(0, 1), ...distinctPair(G1).slice(0, 1)])],
    ["one custody", sign(samePair(G1))],
    ["mixed roles", sign([...G1.root.slice(0, 1), ...G1.release.slice(0, 1)])],
    ["bad armour", signed.replace("BEGIN", "INVALID")],
    ["trailing text", signed + "junk"],
    ["extra untrusted signature", signed + sign(G2.root.slice(0, 1))],
    ["empty bundle", ""],
  ])("rejects %s", (_, bundle) => {
    expect(() => verifyHistoryMapSignature(bytes, bundle, root)).toThrow();
  });

  it("honors distrust and rejects malformed and test roots", () => {
    const kid = distinctPair(G1)[0]?.kid;
    for (const bad of [
      "",
      root.replace("serial 1", "test\nserial 1"),
      root.replace("end\n", `distrust ${kid} 2027-01-01T00:00:00Z\nend\n`),
    ]) {
      expect(() => verifyHistoryMapSignature(bytes, signed, bad)).toThrow();
    }
  });

  it("requires the hybrid quorum and refuses post-quantum signatures from a different domain", () => {
    const hybrid = Buffer.from(renderHistoryMap(replaceRow(4, { chain: "hybrid" })));
    const ssh = sign(distinctPair(G1), hybrid);
    const pq = [...signatures()]
      .filter(([file]) => file.startsWith("root/"))
      .map(([, sig]) => sig.toString())
      .join("");
    expect(() => verifyHistoryMapSignature(hybrid, ssh, root)).toThrow(/hybrid root/);
    expect(() => verifyHistoryMapSignature(hybrid, ssh, dualOne.toString())).toThrow(/signatures/);
    expect(() => verifyHistoryMapSignature(hybrid, ssh + pq, dualOne.toString())).toThrow(/signatures/);
    expect(() => verifyHistoryMapSignature(bytes, signed, dualOne.toString())).toThrow(/signatures/);
  });
});

function cliFiles(rows = entries) {
  const dir = makeTempDir("history-map-");
  const spec = join(dir, "entries.json");
  const map = join(dir, "HISTORY-MAP.txt");
  const facts = join(dir, "current.json");
  const sig = join(dir, "history.sig");
  const anchor = join(dir, "root.txt");
  writeFileSync(spec, JSON.stringify([...rows].reverse()));
  writeFileSync(facts, JSON.stringify(current));
  writeFileSync(sig, sign(distinctPair(G1), Buffer.from(renderHistoryMap(rows, true))));
  writeFileSync(anchor, root);
  return {
    map,
    facts,
    spec,
    sig,
    anchor,
    build: ["build", "--spec", spec, "--out", map],
    verify: ["verify", "--map", map, "--current", facts],
    auth: ["--root", anchor, "--sig", sig],
  };
}

describe("history map commands", () => {
  it("builds canonical bytes and distinguishes unsigned and signed checks", () => {
    const f = cliFiles();
    expect(historyMapCli(f.build)).toContain("unsigned");
    expect(readFileSync(f.map, "utf8")).toBe(canonical);
    expect(historyMapCli(f.verify)).toContain("signatures unchecked");
    expect(historyMapCli([...f.verify, ...f.auth])).toContain("root signatures verified");
    expect(() => historyMapCli([...f.verify, "--sig", f.sig])).toThrow(/together/);
    expect(() => historyMapCli([...f.verify, "--root", f.anchor])).toThrow(/together/);
    expect(() => historyMapCli(["verify", "--map", f.map])).toThrow(/current/);
    expect(() => historyMapCli(f.build)).toThrow();
    writeFileSync(f.facts, JSON.stringify({ ...current, private_commit: oid("b") }));
    expect(() => historyMapCli([...f.verify, ...f.auth])).toThrow(/private_commit/);
    writeFileSync(f.facts, JSON.stringify(current));
    writeFileSync(f.sig, "");
    expect(() => historyMapCli([...f.verify, ...f.auth])).toThrow(/signatures/);
  });

  it("only writes pending commits as explicit unsigned drafts and never verifies them", () => {
    const rows = replaceRow(4, { public_commit: "pending" });
    const f = cliFiles(rows);
    expect(() => historyMapCli(f.build)).toThrow();
    expect(existsSync(f.map)).toBe(false);
    expect(historyMapCli([...f.build, "--pre-flip"])).toContain("unsigned pre-flip");
    expect(() => historyMapCli(f.verify)).toThrow();
    expect(() => verifyHistoryMapSignature(readFileSync(f.map), readFileSync(f.sig, "utf8"), root)).toThrow();
    expect(() => historyMapCli([...f.verify, "--pre-flip"])).toThrow();
  });

  it("refuses an incomplete or malformed spec before writing anything", () => {
    const f = cliFiles();
    for (const invalid of [
      entries.slice(1),
      replaceRow(1, { export_tree: "unexported" }),
      replaceRow(2, { status: "active" }),
      replaceRow(1, { public_commit: oid("8") }),
    ]) {
      writeFileSync(f.spec, JSON.stringify(invalid));
      expect(() => historyMapCli(f.build)).toThrow();
      expect(existsSync(f.map)).toBe(false);
    }
  });
});

// Borrow real objects for a temporary bare repository without making fixture
// commits. Image test stages omit .git, and shallow checkouts may lack parents.
function localHistory() {
  if (!existsSync(".git")) return [];
  const result = git(".", ["log", "-5", "--format=%H %T"]);
  if (result.status !== 0) throw new Error("Could not read local history");
  return result.out.trim().split("\n");
}
const history = localHistory();
describe.skipIf(history.length < entries.length)("offline Git verification", () => {
  function fixture() {
    const repo = makeTempDir("history-git-");
    expect(git(".", ["clone", "--quiet", "--bare", "--shared", "--local", ".", repo]).status).toBe(0);
    const rows = entries.map((row, i) => {
      const [public_commit = "", export_tree = ""] = (history[i] ?? "").split(" ");
      return { ...row, public_commit, export_tree };
    });
    const f = cliFiles(rows);
    historyMapCli(f.build);
    const args = [...f.verify, "--repo-dir", repo];
    return { rows, map: f.map, args, auth: f.auth };
  }

  it("checks all five real commits and trees alongside the signature", () => {
    const f = fixture();
    expect(historyMapCli([...f.args, ...f.auth])).toContain("root signatures verified, Git trees verified");
  });

  it("rejects a missing public commit", () => {
    const f = fixture();
    writeFileSync(
      f.map,
      renderHistoryMap(f.rows.map((row, i) => (i === 4 ? { ...row, public_commit: oid("a") } : row))),
    );
    expect(() => historyMapCli(f.args)).toThrow(/public commit.*v0\.1\.0/);
  });

  it("rejects an export tree mismatch for each mapped release", () => {
    const f = fixture();
    for (const target of f.rows) {
      writeFileSync(
        f.map,
        renderHistoryMap(f.rows.map((row) => (row === target ? { ...row, export_tree: oid("c") } : row))),
      );
      expect(() => historyMapCli(f.args)).toThrow(`Export tree mismatch for ${target.release}`);
    }
  });
});
