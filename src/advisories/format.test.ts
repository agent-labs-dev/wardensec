import { describe, expect, it, vi } from "vitest";
import { advisory, delegationBody, head, manifestBody, ndjson, sha } from "./__fixtures__/feed.js";
import {
  ADVISORY_SCHEMES,
  Advisory,
  BOUNDS,
  CATCHUP_CTX,
  DELTA_CTX,
  EPSS_CTX,
  identityOf,
  parseCatchup,
  parseDelegation,
  parseDelta,
  parseEpss,
  parseHead,
  parseManifest,
  parseShard,
  SHARD_CTX,
  schemeOf,
} from "./format.js";

const at = <T>(xs: readonly T[], i: number) => xs[i] as T;
const ok = (a: unknown) => Advisory.safeParse(a).success;
const sigs = [
  { kid: `wdf-${"a".repeat(16)}`, sig: `${"A".repeat(86)}==` },
  { kid: `wdf-${"b".repeat(16)}`, sig: `${"B".repeat(86)}==` },
];
const env = (body: unknown, s: unknown = sigs) => Buffer.from(JSON.stringify({ body, sigs: s }));
const code = (r: { ok: boolean; check?: string }) => (r.ok ? "ok" : r.check);
const line = (a = advisory()) => ({ identity: identityOf(at(a.affects, 0).target), advisory: a });

describe("advisory ids", () => {
  it("takes each scheme's grammar and nothing else", () => {
    const good: Record<string, string[]> = {
      CVE: ["CVE-2024-3094", "CVE-2021-1234567"],
      GHSA: ["GHSA-jfh8-c2jp-5v3q"],
      MAL: ["MAL-2024-1"],
      ALAS: ["ALAS-2023-1700", "ALAS2-2024-2500", "ALAS2023-2024-600", "ALAS2KERNEL-5.10-2024-055"],
      USN: ["USN-6718-1"],
      DSA: ["DSA-5662-1", "DLA-3771-1"],
      RHSA: ["RHSA-2024:1234", "RHBA-2024:12345"],
      BRSA: ["BRSA-hvqu0jtq9fnb"],
      WD: ["WD-2026-0001"],
      PYSEC: ["PYSEC-2021-19"],
      GO: ["GO-2022-0001"],
      RUSTSEC: ["RUSTSEC-2021-0001"],
      OSV: ["OSV-2020-111"],
    };
    for (const [scheme, ids] of Object.entries(good)) for (const id of ids) expect(schemeOf(id)).toBe(scheme);
    for (const id of [
      "cve-2024-3094",
      "CVE-24-1",
      "CVE-2024-123",
      "GHSA-aaaa-bbbb-cccc",
      "WD-2026-1",
      "USN-6718",
      "RHSA-2024-1234",
      "CVE-2024-3094 ",
      "CVE-2024-3094\n",
      "X-1",
      `CVE-2024-${"1".repeat(70)}`,
    ]) {
      expect(schemeOf(id)).toBe(null);
    }
    expect(Object.keys(ADVISORY_SCHEMES)).toContain("BRSA");
  });
});

describe("the ids and sources the vendor feed builder adds", () => {
  it("takes AWS bulletin and lifecycle ids, and nothing near them", () => {
    for (const id of ["AWS-2026-137", "AWS-2024-0005"]) expect(schemeOf(id), id).toBe("AWS");
    for (const id of ["LIFE-ubuntu-22.04", "LIFE-lambda-nodejs20.x", "LIFE-rds-postgres-16"])
      expect(schemeOf(id), id).toBe("LIFE");
    for (const id of [
      "AWS-26-1",
      "2026-137-AWS",
      "LIFE-",
      "life-ubuntu-22.04",
      "LIFE-Ubuntu",
      `LIFE-${"a".repeat(60)}`,
    ]) {
      expect(schemeOf(id), id).toBeNull();
    }
  });

  it("joins an AWS bulletin to its one CVE as a publisher's own id, and Alpine is a source", () => {
    const a = advisory();
    const bulletin = {
      ...a,
      id: "AWS-2026-137",
      kind: "aws_update" as const,
      aliases: [{ id: "CVE-2026-1234", edge: "distro_feed" as const }],
    };
    expect(ok({ ...bulletin, aliases: [{ id: "CVE-2026-1234", edge: "github_reviewed" }] })).toBe(false);
    expect(ok(bulletin)).toBe(true);
    expect(ok({ ...a, source: "alpine" })).toBe(true);
  });
});

describe("an Advisory record", () => {
  it("accepts a well-formed record", () => {
    expect(ok(advisory())).toBe(true);
  });

  it("holds the title to 160 printable ASCII, with no control or bidi character, escaped or not", () => {
    expect(ok(advisory({ title: "x".repeat(160) }))).toBe(true);
    expect(ok(advisory({ title: "x".repeat(161) }))).toBe(false);
    for (const bad of ["a‮b", "a⁦b", "tab\there", "nul\u0000", "café", "line\nbreak", "‏"]) {
      expect(ok(advisory({ title: bad }))).toBe(false);
    }
    // The same escape inside a file: ASCII bytes that decode to a bidi override.
    const delta = Buffer.from(
      `${JSON.stringify({ v: 1, ctx: DELTA_CTX, seq: 5 })}\n${JSON.stringify(line()).replace(
        "Heap overflow",
        "Heap \\u202eoverflow",
      )}\n`,
    );
    expect(code(parseDelta(delta))).toBe("schema");
  });

  it("refuses every field past its bound", () => {
    const a = advisory();
    const affect = at(a.affects, 0);
    const many = <T>(n: number, f: (i: number) => T) => Array.from({ length: n }, (_, i) => f(i));
    expect(ok({ ...a, affects: many(64, () => affect) })).toBe(true);
    expect(ok({ ...a, affects: many(65, () => affect) })).toBe(false);
    expect(ok({ ...a, affects: [] })).toBe(false);
    expect(ok({ ...a, affects: [{ ...affect, ranges: many(33, () => ({ introduced: "0" })) }] })).toBe(false);
    expect(ok({ ...a, affects: [{ ...affect, versions: many(256, (i) => `1.0.${i}`) }] })).toBe(true);
    expect(ok({ ...a, affects: [{ ...affect, versions: many(257, (i) => `1.0.${i}`) }] })).toBe(false);
    expect(ok({ ...a, affects: [{ ...affect, fixed_sources: ["osv", "nvd", "ghsa", "redhat", "debian"] }] })).toBe(
      false,
    );
    expect(ok({ ...a, cwe: many(9, (i) => i + 1) })).toBe(false);
    expect(ok({ ...a, exploitation: { refs: many(9, () => ({ source: "nuclei", date: "2026-10-01" })) } })).toBe(false);
    const ghsas = many(
      17,
      (i) => `GHSA-${"2345"}-${"6789".slice(0, 4)}-${"cfgh".slice(0, 3)}${"23456789cfghjmpqr"[i]}`,
    );
    expect(ok({ ...a, aliases: ghsas.map((id) => ({ id, edge: "github_reviewed" })) })).toBe(false);
    expect(ok({ ...a, aliases: ghsas.slice(0, 16).map((id) => ({ id, edge: "github_reviewed" })) })).toBe(true);
    expect(ok({ ...a, epss: { score: 1001, percentile: 5, date: "2026-10-01" } })).toBe(false);
    expect(ok({ ...a, extra: "field" })).toBe(false);
    expect(ok({ ...a, description: "free text" })).toBe(false);
    expect(
      ok({ ...a, affects: [{ ...affect, ranges: [{ introduced: "0", fixed: "1", last_affected: "0.9" }] }] }),
    ).toBe(false);
    expect(ok({ ...a, affects: [{ ...affect, ranges: [{ introduced: "1 .0" }] }] })).toBe(false);
  });

  it("reads the CVSS v3 and v4 base vector grammars", () => {
    const v3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
    const v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
    expect(ok(advisory({ cvss: { v3, v4 } }))).toBe(true);
    for (const bad of [
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
      "CVSS:3.2/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "CVSS:3.1/AC:L/AV:N/PR:N/UI:N/S:U/C:H/I:H/A:H",
      `${v3}/E:P`,
      "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ]) {
      expect(ok(advisory({ cvss: { v3: bad } }))).toBe(false);
    }
    expect(ok(advisory({ cvss: { v4: v4.replace("AT:N", "AT:X") } }))).toBe(false);
  });

  it("derives `takeover` only from I:H, a closed CWE set or a curator's signature", () => {
    const v3 = (i: string) => `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:${i}/A:H`;
    expect(ok(advisory({ impact: "takeover", cvss: { v3: v3("H") } }))).toBe(true);
    expect(ok(advisory({ impact: "takeover", cvss: { v3: v3("L") } }))).toBe(false);
    expect(ok(advisory({ impact: "takeover", cwe: [502] }))).toBe(true);
    expect(ok(advisory({ impact: "takeover", cwe: [79] }))).toBe(false);
  });

  it("joins aliases only along trusted edges, never two CVEs", () => {
    const ghsa = "GHSA-jfh8-c2jp-5v3q";
    expect(ok(advisory({ aliases: [{ id: ghsa, edge: "github_reviewed" }] }))).toBe(true);
    expect(ok(advisory({ aliases: [{ id: ghsa, edge: "distro_feed" }] }))).toBe(false);
    expect(ok(advisory({ aliases: [{ id: "USN-6718-1", edge: "distro_feed" }] }))).toBe(true);
    expect(ok(advisory({ aliases: [{ id: "PYSEC-2021-19", edge: "distro_feed" }] }))).toBe(false);
    expect(ok(advisory({ aliases: [{ id: "CVE-2026-99999", edge: "github_reviewed" }] }))).toBe(false);
    expect(ok(advisory({ id: ghsa, aliases: [{ id: "USN-6718-1", edge: "distro_feed" }] }))).toBe(false);
    expect(ok(advisory({ aliases: [{ id: "CVE-2026-12345", edge: "github_reviewed" }] }))).toBe(false);
    expect(
      ok(
        advisory({
          aliases: [
            { id: ghsa, edge: "github_reviewed" },
            { id: ghsa, edge: "github_reviewed" },
          ],
        }),
      ),
    ).toBe(false);
  });

  it("needs a curator signature on WD ids and every curated fact", () => {
    const sig = {
      kid: `wdc-${"c".repeat(16)}`,
      sig: "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n",
    };
    expect(ok(advisory({ id: "WD-2026-0001", source: "curated", licence: "vendor" }))).toBe(false);
    expect(ok(advisory({ id: "WD-2026-0001", source: "curated", licence: "vendor", curated: sig }))).toBe(true);
    expect(ok(advisory({ id: "WD-2026-0001", source: "osv", curated: sig }))).toBe(false);
    expect(ok(advisory({ exploitation: { curated: "active", refs: [] } }))).toBe(false);
    expect(ok(advisory({ exploitation: { refs: [{ source: "curated", date: "2026-10-01" }] } }))).toBe(false);
    expect(ok(advisory({ aliases: [{ id: "WD-2026-0001", edge: "curator" }] }))).toBe(false);
    expect(ok(advisory({ aliases: [{ id: "WD-2026-0001", edge: "curator" }], curated: sig }))).toBe(true);
    expect(ok(advisory({ curated: { ...sig, kid: `wdf-${"c".repeat(16)}` } }))).toBe(false);
  });

  it("keeps fixed_published, artifacts and squat_versions to the records they belong to", () => {
    const a = advisory();
    const f = at(a.affects, 0);
    const artefacts = [{ registry: "npm" as const, digest: `sha256:${sha("tgz")}` }];
    expect(ok({ ...a, affects: [{ ...f, fixed_published: "2026-09-30T00:00:00Z" }] })).toBe(true);
    expect(
      ok({ ...a, affects: [{ ...f, ranges: [{ introduced: "0" }], fixed_published: "2026-09-30T00:00:00Z" }] }),
    ).toBe(false);
    expect(ok({ ...a, affects: [{ ...f, artefacts }] })).toBe(false);
    expect(
      ok({ ...a, id: "MAL-2026-1", kind: "malicious", affects: [{ ...f, artefacts, squat_versions: ["9.9.9"] }] }),
    ).toBe(true);
    expect(
      ok({
        ...a,
        id: "MAL-2026-1",
        kind: "malicious",
        affects: [{ ...f, artefacts: [{ registry: "npm", digest: "md5:00" }] }],
      }),
    ).toBe(false);
  });

  it("reads every target kind's grammar, and none with a version or a space", () => {
    const targets = [
      { purl: "pkg:deb/ubuntu/php8.3?distro=ubuntu-24.04" },
      { purl: "pkg:npm/%40scope/name" },
      { cpe: "nginx:nginx" },
      { aws_engine: "rds/postgres" },
      { k8s: "kubelet" },
      { distro_kernel: "ubuntu/linux-aws" },
      { image: "library/nginx" },
      { os: "ubuntu/24.04" },
      { ami: "al2023" },
    ];
    for (const target of targets) {
      expect(ok(advisory({ affects: [{ target, ranges: [], fixed_sources: [] }] }))).toBe(true);
    }
    for (const target of [
      { purl: "pkg:npm/left-pad@1.3.0" },
      { k8s: "kube let" },
      { purl: "npm/x" },
      { nope: "x" },
      {},
    ]) {
      expect(ok(advisory({ affects: [{ target, ranges: [], fixed_sources: [] }] as never }))).toBe(false);
    }
    expect(
      ok(
        advisory({ affects: [{ target: { k8s: "kubelet", ami: "al2023" }, ranges: [], fixed_sources: [] }] as never }),
      ),
    ).toBe(false);
  });
});

describe("the signed files", () => {
  it("reads a head, its six-hour expiry, its delta list and its bound", () => {
    const r = parseHead(env(head()));
    expect(r.ok).toBe(true);
    expect(code(parseHead(env(head({ expires: "2026-10-22T19:00:00Z" }))))).toBe("schema");
    const deltas = Array.from({ length: 17 }, (_, i) => ({ seq: 84 + i, sha256: sha(`${i}`), bytes: 1 }));
    expect(code(parseHead(env(head({ deltas }))))).toBe("schema");
    expect(code(parseHead(env(head({ deltas: deltas.slice(1) }))))).toBe("ok");
    expect(code(parseHead(env(head({ deltas: [at(deltas, 0), at(deltas, 2)] }))))).toBe("schema");
    expect(
      code(parseHead(env(head({ catchup: { sha256: sha("c"), bytes: BOUNDS.catchup + 1, through_seq: 99 } })))),
    ).toBe("schema");
    // Two to four feed signatures, no fewer.
    expect(code(parseHead(env(head(), sigs.slice(0, 1))))).toBe("schema");
    expect(code(parseHead(env(head(), [...sigs, { kid: "wdr-0000000000000000", sig: at(sigs, 0).sig }])))).toBe(
      "schema",
    );
    expect(code(parseHead(Buffer.from(`${JSON.stringify({ body: head(), sigs })}${" ".repeat(BOUNDS.head)}`)))).toBe(
      "file_bytes",
    );
    expect(code(parseHead(Buffer.from(JSON.stringify({ body: { ...head(), extra: 1 }, sigs }))))).toBe("schema");
    expect(code(parseHead(Buffer.from(JSON.stringify({ body: head(), sigs }).replace("}", "} "))))).toBe("file_ascii");
  });

  it("keeps the hybrid head and manifest bounded even with four signature slots", () => {
    const hybrid = [
      ...sigs,
      ...["c", "d"].map((id) => ({
        kid: `wdf-${id.repeat(16)}`,
        sig: Buffer.alloc(4627, id).toString("base64"),
      })),
    ];
    for (const [body, parse, limit] of [
      [head(), parseHead, 32 * 1024],
      [manifestBody(), parseManifest, 64 * 1024],
    ] as const) {
      const bytes = env(body, hybrid);
      const padded = Buffer.concat([bytes, Buffer.alloc(limit - bytes.length, " ")]);
      const parsed = parse(padded);
      expect(parsed.ok && parsed.file.sigs).toEqual(hybrid);
      expect(code(parse(Buffer.concat([padded, Buffer.from(" ")])))).toBe("file_bytes");
    }
  });

  it("gives a head's canonical bytes whatever whitespace the file used", () => {
    const a = parseHead(env(head()));
    const b = parseHead(Buffer.from(JSON.stringify({ sigs, body: head() }, null, 1)));
    expect(a.ok && b.ok && a.file.canonical.equals(b.file.canonical)).toBe(true);
  });

  it("reads a delegation: two to four distinct feed kids, an optional reset, release signatures", () => {
    const active = [`wdf-${"a".repeat(16)}`, `wdf-${"b".repeat(16)}`];
    const armour = "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n";
    const d = (o = {}) => env(delegationBody(active, o), [armour]);
    expect(code(parseDelegation(d()))).toBe("ok");
    // Its permitted lifetime is delegation.ts's check (delegation_span), not the schema's.
    expect(code(parseDelegation(d({ not_after: "2026-11-19T00:00:01Z" })))).toBe("ok");
    expect(code(parseDelegation(d({ active: [active[0]] })))).toBe("schema");
    expect(code(parseDelegation(d({ active: [active[0], active[0]] })))).toBe("schema");
    expect(code(parseDelegation(d({ active: [`wdr-${"a".repeat(16)}`, active[1]] })))).toBe("schema");
    expect(code(parseDelegation(d({ reset: { seq: 7, head_sha256: sha("h") } })))).toBe("ok");
    expect(code(parseDelegation(env(delegationBody(active), [])))).toBe("schema");
  });

  it("reads a snapshot manifest: its anchor, at most 32 shards of 32 MiB, 256 MiB in all", () => {
    expect(code(parseManifest(env(manifestBody())))).toBe("ok");
    const shard = (name: string, bytes = 1) => ({ name, sha256: sha(name), bytes, records: 1 });
    const names = Array.from({ length: 33 }, (_, i) => `osv-e${String(i).padStart(2, "0")}`);
    expect(code(parseManifest(env(manifestBody({ shards: names.slice(0, 32).map((n) => shard(n)) }))))).toBe("ok");
    expect(code(parseManifest(env(manifestBody({ shards: names.map((n) => shard(n)) }))))).toBe("schema");
    expect(code(parseManifest(env(manifestBody({ shards: [shard("cpe", BOUNDS.shard + 1)] }))))).toBe("schema");
    const nine = names.slice(0, 9).map((n) => shard(n, 30 * 1024 * 1024));
    expect(code(parseManifest(env(manifestBody({ shards: nine }))))).toBe("schema");
    expect(code(parseManifest(env(manifestBody({ shards: [shard("kev"), shard("cpe")] }))))).toBe("schema");
    expect(code(parseManifest(env(manifestBody({ shards: [shard("../etc")] }))))).toBe("schema");
    expect(code(parseManifest(env(manifestBody({ anchor_sha256: "x" }))))).toBe("schema");
  });
});

describe("the bulk files", () => {
  const delta = (lines: unknown[]) => ndjson([{ v: 1, ctx: DELTA_CTX, seq: 5 }, ...lines]);

  it("reads a file in place: no copy of it is made while it is parsed", () => {
    const lines = Array.from({ length: 50 }, (_, i) =>
      line(advisory({ id: `CVE-2026-${String(i + 1).padStart(4, "0")}` })),
    );
    const file = delta(lines);
    const from = vi.spyOn(Buffer, "from");
    try {
      const r = parseDelta(file);
      expect(code(r)).toBe("ok");
      expect(r.ok && r.lines.length).toBe(50);
      // A copy of the file would be a Buffer.from(<the file's bytes>) of its whole length.
      for (const call of from.mock.calls) {
        const arg = call[0] as { byteLength?: number } | string;
        const size = typeof arg === "string" ? arg.length : (arg.byteLength ?? 0);
        expect(size).toBeLessThan(file.length / 2);
      }
    } finally {
      from.mockRestore();
    }
  });

  it("reads a delta, catch-up, shard and EPSS file of sorted lines", () => {
    const a = line(advisory({ id: "CVE-2026-0001" }));
    const b = line(advisory({ id: "CVE-2026-0002" }));
    expect(code(parseDelta(delta([a, b])))).toBe("ok");
    expect(code(parseDelta(delta([])))).toBe("ok");
    expect(code(parseCatchup(ndjson([{ v: 1, ctx: CATCHUP_CTX, snapshot_serial: 3, through_seq: 99 }, a, b])))).toBe(
      "ok",
    );
    expect(code(parseShard(ndjson([{ v: 1, ctx: SHARD_CTX, name: "osv-npm", serial: 3 }, a, b])))).toBe("ok");
    const e = (id: string) => ({ id, score: 12, percentile: 500 });
    expect(
      code(parseEpss(ndjson([{ v: 1, ctx: EPSS_CTX, date: "2026-10-22" }, e("CVE-2026-0001"), e("CVE-2026-0002")]))),
    ).toBe("ok");
    expect(code(parseEpss(ndjson([{ v: 1, ctx: EPSS_CTX, date: "2026-10-22" }, e("GHSA-jfh8-c2jp-5v3q")])))).toBe(
      "schema",
    );
  });

  it("rejects the whole file for one bad, unsorted, mislabeled or oversized line", () => {
    const a = line(advisory({ id: "CVE-2026-0001" }));
    const b = line(advisory({ id: "CVE-2026-0002" }));
    expect(code(parseDelta(delta([b, a])))).toBe("order");
    expect(code(parseDelta(delta([a, a])))).toBe("order");
    expect(code(parseDelta(delta([a, { ...b, advisory: { ...b.advisory, title: "x".repeat(161) } }])))).toBe("schema");
    expect(code(parseDelta(delta([a, { ...b, identity: "purl:pkg:npm/other" }])))).toBe("schema");
    expect(code(parseDelta(ndjson([{ v: 1, ctx: SHARD_CTX, name: "cpe", serial: 1 }, a])))).toBe("header");
    expect(code(parseDelta(Buffer.concat([delta([a]), Buffer.from("\n")])))).toBe("line_bytes");
    expect(code(parseDelta(delta([a]).subarray(0, -1)))).toBe("file_ascii");
    expect(code(parseDelta(Buffer.concat([delta([a]), Buffer.from("{not json}\n")])))).toBe("json");
    expect(code(parseDelta(Buffer.from(delta([a]).toString().replace("Heap", "Héap"))))).toBe("file_ascii");
    const big = Buffer.alloc(BOUNDS.delta + 1, 0x20);
    expect(code(parseDelta(big))).toBe("file_bytes");
    expect(code(parseDelta(Buffer.alloc(0)))).toBe("file_bytes");
  });
});
