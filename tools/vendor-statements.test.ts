import { existsSync, globSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { LICENSE_PREFIX, parseLicenseKeys } from "../src/authority/kernel/license.js";
import { VENDOR_CONTACT } from "../src/install/vendor-contact.js";
import { ED25519, KEY_CLASSES, parsePublicKeyLine, SK_ED25519 } from "../src/release/sshsig.js";
import { COURIER_KEY_INFO } from "../src/witness/courier/webhook.js";
import { isPublicSnapshot } from "./open-core-paths.js";
import { renderSiteFacts, sitePath, type VendorDecision } from "./site-facts.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");

const EXPECTED_STATEMENT_IDS = [
  "licence_checks",
  "source_licences",
  "release_provenance",
  "decoy_naming",
  "security_reporting",
  "subprocessors",
  "source_publication",
  "trust_record",
  "release_custody",
  "post_quantum",
  "data_processing",
  "governing_law",
  "outside_review",
  "watch_grant",
  "defend_pricing",
  "publisher",
  "website_licensing",
] as const;

const PLACEHOLDER_TOKEN = /\{([a-z][a-z0-9_]*)\}/g;
const RAW_PLACEHOLDER = /\b(?:TBD|TODO|FIXME|XXX)\b|\(to confirm\)/i;

interface StatementEntry {
  status: string;
  surface: string;
  decision_keys: string[];
  address_migration?: string;
  statement: string;
}

interface VendorStatementsManifest {
  v: number;
  decision_keys: Record<string, { value: VendorDecision; statement_id: string }>;
  statements: Record<string, StatementEntry>;
}

interface VendorSiteFacts {
  security_contact: string;
  support_contact: string;
  in_scope: string[];
  outside_review: {
    completed: boolean;
    statement: string;
  };
  post_quantum: {
    console_alb_ssl_policy: string;
    signing_key_classes: Record<string, { algorithm: string; format: string; target: string }>;
    migration_plan: string;
  };
  release_custody: {
    launcher_label_phrase: string;
    statement: string;
  };
  open_core: {
    licence_check_model: string;
    release_history_invariant: string;
    decoy_naming_model: string;
  };
  pending_owner_keys: string[];
  decisions: Record<string, VendorDecision>;
}

function collectStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
  } else if (value !== null && typeof value === "object") {
    for (const v of Object.values(value)) collectStrings(v, out);
  }
  return out;
}

describe("vendor disclosure manifest (data/vendor-statements.json)", () => {
  const manifestPath = join(ROOT, "data/vendor-statements.json");

  it("accounts for all 17 statements and 26 settled decisions", () => {
    expect(existsSync(manifestPath)).toBe(true);
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as VendorStatementsManifest;
    expect(manifest.v).toBe(1);
    expect(Object.keys(manifest.statements).sort()).toEqual([...EXPECTED_STATEMENT_IDS].sort());

    const referencedKeys: string[] = [];
    for (const id of EXPECTED_STATEMENT_IDS) {
      const entry = manifest.statements[id];
      expect(entry, id).toBeDefined();
      if (!entry) continue;
      expect(entry.status, id).toBe(entry.decision_keys.length ? "decided" : "stated");
      expect(entry.surface.trim(), id).not.toBe("");
      expect(entry.statement.trim(), id).not.toBe("");
      for (const key of entry.decision_keys) {
        referencedKeys.push(key);
        const decision = manifest.decision_keys[key];
        expect(decision?.statement_id, key).toBe(id);
        expect(decision?.value, key).toBeTruthy();
      }
    }

    expect(referencedKeys.sort()).toEqual(Object.keys(manifest.decision_keys).sort());
    expect(referencedKeys).toHaveLength(26);
    for (const value of collectStrings(manifest)) {
      expect(value).not.toMatch(RAW_PLACEHOLDER);
      expect(value).not.toMatch(PLACEHOLDER_TOKEN);
    }
    const reporting = manifest.statements["security_reporting"];
    expect(reporting?.statement).toContain("dedicated security contact");
    expect(reporting?.address_migration).toContain("delivered test message");
  });

  it("keeps the DPA and separate dispute process unavailable during early access", () => {
    const manifest = JSON.parse(read("data/vendor-statements.json")) as VendorStatementsManifest;
    const dpa = manifest.statements["data_processing"];
    expect(dpa?.decision_keys).toHaveLength(4);
    for (const key of dpa?.decision_keys ?? []) {
      expect(manifest.decision_keys[key]?.value, key).toEqual({ kind: "not_offered", text: dpa?.statement });
    }
    expect(manifest.decision_keys.dispute_process?.value).toEqual({ kind: "not_stated" });
  });

  it("records the publication choice separately from the shipped licence grant", () => {
    const { decision_keys: decisions } = JSON.parse(read("data/vendor-statements.json")) as VendorStatementsManifest;
    expect(decisions.open_core_spdx_identifier?.value).toBe("FSL-1.1-ALv2");
    expect(decisions.commercial_directory_licence?.value).toContain("Defend in ee/");
    expect(decisions.release_history_mode?.value).toContain("root-signed private-to-public commit mapping");
    if (isPublicSnapshot()) {
      expect(read("LICENSE")).toContain(decisions.open_core_spdx_identifier?.value);
      expect(read("LICENSE-EE")).toBe(read("ee/LICENSE"));
      return;
    }
    expect(read("LICENSE")).toContain(decisions.terms_unlicensed_watch_grant?.value);
    expect(read("LICENSE")).toContain("Agent Labs Inc., 2 Marina Blvd, San Francisco, CA 94123, USA.");
  });
});

function contactAddresses(text: string): string[] {
  return [
    ...new Set(
      [
        ...text.matchAll(
          /\b(?:[\w.%+-]+@(?:[a-z0-9-]+\.)*(?:wardensec|trywarden)\.ai|(?:support|security|invites)@[\w.-]+\.[a-z]{2,})\b(?![.-][a-z0-9])/gi,
        ),
      ].map((match) => match[0].toLowerCase()),
    ),
  ];
}

describe("published contacts", () => {
  it("publishes a dedicated security address separately from support", () => {
    const facts = JSON.parse(read("data/site/vendor.json")) as VendorSiteFacts;
    expect(facts.security_contact).toBe("security@wardensec.ai");
    expect(facts.support_contact).toBe("support@wardensec.ai");
  });

  it("keeps contact literals in the source and its published copies", () => {
    const both = Object.values(VENDOR_CONTACT).sort();
    const copies = new Map<string, readonly string[]>([
      ["README.md", both],
      ["SECURITY.md", both],
      ["CONTRIBUTING.md", [VENDOR_CONTACT.support]],
      ["docs/operations.md", [VENDOR_CONTACT.support]],
      ["src/install/vendor-contact.ts", both],
      ["data/site/vendor.json", both],
    ]);
    const paths = globSync(
      [
        "*.md",
        "{src,docs,runbooks,data,infra,charts,launcher,setup,tools,policies}/**/*.{ts,mts,js,mjs,md,mdx,json,jsonc,yaml,yml,html,sh,tpl}",
        "launcher/warden",
      ],
      { cwd: ROOT, exclude: ["**/*.{test,typecheck}.ts", "**/__fixtures__/**"] },
    );
    const mismatches = [...new Set([...paths, ...copies.keys()])].flatMap((path) => {
      const actual = contactAddresses(read(path)).sort();
      const expected = copies.get(path) ?? [];
      return JSON.stringify(actual) === JSON.stringify(expected) ? [] : [{ path, actual, expected }];
    });
    expect(mismatches).toEqual([]);
  });
});

describe("product security policy and repository disclosures", () => {
  it("puts Warden itself in scope without unratified ack or safe-harbor promises", () => {
    const manifest = JSON.parse(read("data/vendor-statements.json")) as VendorStatementsManifest;
    const security = read("SECURITY.md");
    const securityModel = read("docs/security-model.md");
    const vendorFacts = JSON.parse(readFileSync(sitePath("vendor.json"), "utf8")) as VendorSiteFacts;

    const requiredScopeTerms = [
      "releases",
      "CLI",
      "launcher",
      "templates",
      "console",
      "gate",
      "applier",
      "feed",
      "trust record",
      "npm package",
    ];
    for (const term of requiredScopeTerms) {
      expect(security.toLowerCase(), `SECURITY.md must put ${term} in scope`).toContain(term.toLowerCase());
    }

    const reportingSection = security.split("## Threat model")[0] ?? "";
    expect(reportingSection).toContain(VENDOR_CONTACT.security);
    for (const key of ["ack_window", "safe_harbor_statement", "security_encryption_key"]) {
      const decision = manifest.decision_keys[key]?.value;
      if (typeof decision !== "object" || decision.kind !== "not_offered") {
        throw new Error(`${key} must explicitly record that the service is unavailable`);
      }
      expect(reportingSection).toContain(decision.text);
    }
    expect(reportingSection).toContain(vendorFacts.outside_review.statement);
    expect(securityModel).toContain(vendorFacts.outside_review.statement);
    expect(securityModel).toContain(vendorFacts.release_custody.statement);
    if (!isPublicSnapshot()) {
      const ceremony = read("docs/release-ceremony.md");
      expect(ceremony).toContain("custody labels as self-reported");
      expect(ceremony).not.toContain("one stolen laptop");
    }
    expect(securityModel).toContain(vendorFacts.open_core.release_history_invariant);
    expect(securityModel).toContain(vendorFacts.post_quantum.migration_plan);
    expect(reportingSection).not.toMatch(/\b\d+\s*(?:hours?|hrs?|business\s+days?|days?)\b/i);
    expect(reportingSection).not.toMatch(/within a few business days/i);
    expect(reportingSection).not.toMatch(/ship in the next release notes/i);
    expect(reportingSection).not.toMatch(PLACEHOLDER_TOKEN);
  });

  it("ties post-quantum claims in SECURITY.md, docs/security-model.md, vendor-statements.json, and data/site/vendor.json to what the verifiers enforce today", () => {
    const security = read("SECURITY.md");
    const securityModel = read("docs/security-model.md");
    const manifest = JSON.parse(read("data/vendor-statements.json")) as VendorStatementsManifest;
    const vendorFacts = JSON.parse(readFileSync(sitePath("vendor.json"), "utf8")) as VendorSiteFacts;
    const edgeTemplate = read("infra/cloudformation/wardensec-edge.yaml");

    const verifiers = [
      read("launcher/warden"),
      read("src/release/sshsig.ts"),
      read("src/release/root.ts"),
      read("src/advisories/verify.ts"),
      read("src/authority/kernel/license.ts"),
      read("src/witness/courier/webhook.ts"),
    ].join("\n");

    const albHasPqTls = /SslPolicy:\s*ELBSecurityPolicy-TLS13-1-3-PQ-2025-09/.test(edgeTemplate);
    const verifiersEnforceMlDsa = /\bml-?dsa\b/i.test(verifiers);

    expect(albHasPqTls, "console ALB template must keep PQ TLS policy").toBe(true);
    expect([ED25519, SK_ED25519]).toEqual(["ssh-ed25519", "sk-ssh-ed25519@openssh.com"]);
    expect(KEY_CLASSES).toEqual(["software", "security_key", "security_key_attested"]);
    const mlDsaName = Buffer.from("ml-dsa-65", "latin1");
    const mlDsaBlob = Buffer.alloc(4 + mlDsaName.length);
    mlDsaBlob.writeUInt32BE(mlDsaName.length, 0);
    mlDsaName.copy(mlDsaBlob, 4);
    expect(parsePublicKeyLine(`ml-dsa-65 ${mlDsaBlob.toString("base64")}`)).toEqual({
      ok: false,
      code: "SSHSIG_KEY_TYPE",
    });
    expect(LICENSE_PREFIX).toBe("WDL1");
    expect(
      parseLicenseKeys([
        {
          kid: "wdl-pq-probe",
          alg: "ML-DSA-65",
          public_key: Buffer.alloc(32).toString("base64url"),
          not_after: null,
        },
      ]),
    ).toEqual({ ok: false, fault: "bad_alg", index: 0 });
    expect(COURIER_KEY_INFO).toBe("p-256 signing key");

    const postQuantumStatement = manifest.statements["post_quantum"]?.statement ?? "";
    const pqSection = securityModel.split("## Post-quantum cryptography")[1]?.split("\n## ")[0] ?? "";
    const surfaces: readonly [string, string][] = [
      ["docs/security-model.md", pqSection],
      ["SECURITY.md", security],
      ["data/vendor-statements.json (post_quantum)", postQuantumStatement],
      ["data/site/vendor.json (post_quantum.migration_plan)", vendorFacts.post_quantum.migration_plan],
    ];

    expect(verifiersEnforceMlDsa).toBe(true);
    for (const [name, text] of surfaces) {
      expect(text, name).toContain("Ed25519 + ML-DSA (parameter 87)");
      expect(text, name).toContain("WDL1 licences use Ed25519");
      expect(text, name).toContain("WDL2 envelope adds an ML-DSA");
      expect(text, name).toContain("ECDSA P-256 in the shipped root");
      expect(text, name).not.toMatch(/planned ML-DSA migration|not yet enforced/i);
    }
    expect(security).toContain("docs/security-model.md#post-quantum-cryptography");
    expect(security).toMatch(/hybrid post-quantum TLS/i);
  });

  it("explains what decoys are and when the access key check runs", () => {
    const decoys = read("docs/DECOYS.md").replace(/\s+/g, " ");
    expect(decoys).toContain("Decoys are bait.");
    expect(decoys).toContain("a scheduled key check that looks up every active access key");
    expect(decoys).toContain("The change check does not read that list, so it checks no keys.");
  });

  it("documents post-quantum key classes, migration path, outside-review status, custody, and open-core facts", () => {
    const securityModel = read("docs/security-model.md");
    const decoys = read("docs/DECOYS.md");
    const edgeTemplate = read("infra/cloudformation/wardensec-edge.yaml");

    expect(securityModel).toContain("## Post-quantum cryptography");
    for (const keyClass of [
      "Root keys",
      "Release keys",
      "Advisory feed keys",
      "Licence keys",
      "Webhook courier keys",
    ]) {
      expect(securityModel, keyClass).toContain(keyClass);
    }
    expect(securityModel).toContain("Ed25519");
    expect(securityModel).toContain("P-256");
    expect(securityModel).toContain("ML-DSA");
    expect(securityModel).toContain("ELBSecurityPolicy-TLS13-1-3-PQ-2025-09");
    expect(edgeTemplate).toContain("SslPolicy: ELBSecurityPolicy-TLS13-1-3-PQ-2025-09");

    expect(securityModel).toContain("## Outside review");
    expect(securityModel.toLowerCase()).toContain("no third-party penetration test");

    expect(securityModel).toContain("entitlementsOf");
    expect(securityModel).toContain("licenseAdmits");
    expect(securityModel).toContain("self-reported custody label");
    expect(decoys).toContain("## Public source and decoy naming");
    expect(decoys).toContain("src/install/embers.ts");
  });
});

describe("site-facts vendor export and placeholder guard", () => {
  it("exports truthful outside-review, post-quantum, security contact, and open-core facts via tools/site-facts.ts", () => {
    const rendered = renderSiteFacts() as Record<string, unknown>;
    const vendor = rendered["vendor.json"] as VendorSiteFacts | undefined;
    expect(vendor, "tools/site-facts.ts must export vendor.json").toBeDefined();
    expect(existsSync(sitePath("vendor.json")), "data/site/vendor.json must exist").toBe(true);

    const committed = JSON.parse(readFileSync(sitePath("vendor.json"), "utf8")) as VendorSiteFacts;
    expect(committed).toStrictEqual(vendor);

    expect(committed.security_contact).toBe(VENDOR_CONTACT.security);
    expect(committed.support_contact).toBe(VENDOR_CONTACT.support);
    expect(committed.in_scope.length).toBeGreaterThanOrEqual(8);
    expect(committed.outside_review.completed).toBe(false);
    expect(committed.outside_review.statement.toLowerCase()).toContain("no third-party penetration test");

    expect(committed.post_quantum.console_alb_ssl_policy).toBe("ELBSecurityPolicy-TLS13-1-3-PQ-2025-09");
    expect(Object.keys(committed.post_quantum.signing_key_classes).sort()).toEqual([
      "feed",
      "licence",
      "release",
      "root",
      "webhook",
    ]);
    expect(committed.post_quantum.migration_plan).toContain("ML-DSA");

    expect(committed.release_custody.launcher_label_phrase).toBe("self-reported custody label");
    expect(read("launcher/warden")).toContain(committed.release_custody.launcher_label_phrase);

    expect(committed.open_core.licence_check_model).toContain("entitlementsOf");
    expect(committed.open_core.decoy_naming_model).toContain("src/install/embers.ts");
    expect(committed.pending_owner_keys).toEqual([]);
    const manifest = JSON.parse(read("data/vendor-statements.json")) as VendorStatementsManifest;
    expect(committed.decisions).toEqual(
      Object.fromEntries(Object.entries(manifest.decision_keys).map(([key, { value }]) => [key, value])),
    );
  });

  it("leaks zero raw TBD/TODO or unresolved template placeholders into shipped docs or data/site facts", () => {
    const shippedFiles = ["SECURITY.md", "README.md", "docs/security-model.md", "docs/DECOYS.md"];
    for (const rel of shippedFiles) {
      const content = read(rel);
      expect(content, `${rel}: raw placeholder`).not.toMatch(RAW_PLACEHOLDER);
      expect(content, `${rel}: unresolved template token`).not.toMatch(PLACEHOLDER_TOKEN);
    }

    const rendered = renderSiteFacts();
    for (const [name, facts] of Object.entries(rendered)) {
      for (const value of collectStrings(facts)) {
        expect(value, `data/site/${name}: raw placeholder`).not.toMatch(RAW_PLACEHOLDER);
        expect(value, `data/site/${name}: unresolved template token`).not.toMatch(PLACEHOLDER_TOKEN);
      }
    }
  });
});
