import { describe, expect, it } from "vitest";
import { PRICES } from "../../footprint/list-prices.js";
import { costWordsIssues, ENABLE_OPTION_IDS, enablePrice } from "../../setup/cost.js";
import type { EnableRow } from "../model/vulns.js";
import { claimViolations, dumpViolations, plainViolations, remnantViolations, screenText } from "../words/plain.js";
import { OPTION_WORDS } from "../words/vuln-enable.js";
import { enableBody, enableSentence, orderedRows } from "./vuln-enable.js";

// What to enable in AWS, priced from the one list-price table, with AWS's own steps as text.

const ecr: EnableRow = { option: "inspector_ecr", account: "acct-A", region: "eu-west-1", covers: 214, running: 31 };

describe("the sentence", () => {
  it("names the option, the region, what it covers and what it costs, in the design's shape", () => {
    expect(enableSentence(ecr)).toEqual({
      before: "Turn on Inspector for ECR in eu-west-1",
      after: ": covers 214 images, 31 of them running; about USD 19 for the first scans, then about USD 2 a month.",
    });
    expect(
      enableSentence({ option: "inspector_ec2", account: "a", region: "us-east-1", covers: 10, running: 10 }).after,
    ).toBe(": covers 10 instances, 10 of them running; about USD 13 a month.");
    expect(
      enableSentence({ option: "inspector_lambda", account: "a", region: "us-east-1", covers: 1, running: null }).after,
    ).toBe(": covers 1 function; under USD 1 a month.");
  });

  it("says no charge where AWS makes none, and that a pull-through cache is priced by what is stored", () => {
    expect(enableSentence({ option: "ssm_dhmc", account: "a", region: "r", covers: 3, running: 3 }).after).toContain(
      "no charge from AWS for this",
    );
    expect(
      enableSentence({ option: "pull_through", account: "a", region: "r", covers: 5, running: 1 }).after,
    ).toContain("priced by what is stored");
  });

  it("leaves the region and the count out of an install-wide option", () => {
    expect(enableSentence({ option: "fetch_mode", account: "", region: "", covers: 0, running: null })).toEqual({
      before: "Fetch advisories more often",
      after: ": under USD 1 a month.",
    });
  });
});

describe("prices are held to the one table", () => {
  it("is each option's figure times what it covers, from PRICES", () => {
    expect(enablePrice("inspector_ec2", 3)).toEqual({
      first: 3 * PRICES.inspectorEc2InstanceMonth,
      monthly: 3 * PRICES.inspectorEc2InstanceMonth,
      no_charge: false,
    });
    expect(enablePrice("inspector_ecr", 100)).toEqual({
      first: 100 * PRICES.inspectorEcrImageFirstScan,
      monthly: 100 * PRICES.inspectorEcrImageRescan,
      no_charge: false,
    });
    expect(enablePrice("inspector_lambda", 10).monthly).toBeCloseTo(10 * PRICES.inspectorLambdaFunctionMonth);
    expect(enablePrice("inspector_lambda_code", 10).monthly).toBeCloseTo(10 * PRICES.inspectorLambdaCodeFunctionMonth);
    expect(enablePrice("fetch_mode", 0).monthly).toBe(PRICES.advisoriesFetchMonthMax);
    expect(enablePrice("pull_through", 9)).toEqual({ first: null, monthly: null, no_charge: false });
    for (const o of ["ecr_basic", "ssm_dhmc", "sbom_export"] as const)
      expect(enablePrice(o, 50).no_charge, o).toBe(true);
  });

  it("is zero for a count that is not a count, and never negative", () => {
    expect(enablePrice("inspector_ec2", -4).monthly).toBe(0);
    expect(enablePrice("inspector_ec2", Number.NaN).monthly).toBe(0);
    expect(enablePrice("inspector_ec2", 2.9).monthly).toBeCloseTo(2 * PRICES.inspectorEc2InstanceMonth);
  });

  it("has words for every option the price table knows, and no more", () => {
    expect(Object.keys(OPTION_WORDS).sort()).toEqual([...ENABLE_OPTION_IDS].sort());
  });
});

describe("the section", () => {
  const rows: EnableRow[] = [
    { option: "ssm_dhmc", account: "acct-A", region: "eu-west-1", covers: 12, running: 12 },
    ecr,
    { option: "sbom_export", account: "", region: "", covers: 0, running: null },
  ];
  const html = enableBody(rows);
  const text = screenText(html);

  it("orders by what a row covers, most first, then by name so the order is total", () => {
    expect(orderedRows(rows).map((r) => r.option)).toEqual(["inspector_ecr", "ssm_dhmc", "sbom_export"]);
    expect(orderedRows([...rows].reverse()).map((r) => r.option)).toEqual(["inspector_ecr", "ssm_dhmc", "sbom_export"]);
  });

  it("gives AWS's own steps as text, no command to paste, and turns nothing on", () => {
    expect(text).toContain("In the Amazon Inspector console");
    expect(text).toContain("Warden turns none of these on.");
    expect(html).not.toMatch(/<form|<button|<input|<pre/);
    expect(text).not.toMatch(/\baws (?:ssm|inspector2|ecr)\b|kubectl|helm |`/);
    for (const w of Object.values(OPTION_WORDS)) expect(w.steps).not.toMatch(/\baws \w+ |kubectl|helm /);
  });

  it("speaks plain words, makes no claim of being free, and shows an estate name only fenced", () => {
    expect(plainViolations(text, { keepers: 1 })).toEqual([]);
    expect(remnantViolations(text)).toEqual([]);
    expect(claimViolations(text)).toEqual([]);
    expect(costWordsIssues(text)).toEqual([]);
    expect(dumpViolations(`<main><h1>x</h1>${html}</main>`)).toEqual([]);
    const hostile = enableBody([{ ...ecr, account: "<img src=x onerror=alert(1)>" }]);
    expect(hostile).not.toContain("<img");
    expect(hostile).toContain('class="untrusted"');
  });

  it("is nothing for no rows, and says how many more past fifty", () => {
    expect(enableBody([])).toBe("");
    const many = Array.from({ length: 53 }, (_, n) => ({ ...ecr, region: `r-${String(n).padStart(2, "0")}` }));
    expect(screenText(enableBody(many))).toContain("and 3 more options");
    expect((enableBody(many).match(/class="venable"/g) ?? []).length).toBe(50);
  });
});

// the Install sentences, as goldens. They are the words of the design; a change here is a change to what an install
// says it sends and what its identities can read.
describe("the Install sentences", () => {
  it("says what is sent to the vendor in the design's words", async () => {
    const { SHORT_ANSWER } = await import("../../footprint/where.js");
    expect(SHORT_ANSWER.find((a) => a.title === "Sent to the vendor")?.text).toBe(
      "Nothing. The only outside contacts are downloads: a signed release or rule pack when a person asks and, unless an approver turned it off, the public advisory feed every 15 minutes: the same files every install downloads. The hosts that serve them see the address, from your AWS region's shared pool, and the time.",
    );
  });

  it("says the scanner's list call returns Lambda environment values and that Warden drops them", async () => {
    const { identityRowFor } = await import("../../footprint/identities.js");
    expect(identityRowFor("Wardensec-Hub-ReadOnly")?.read).toContain(
      "ListFunctions returns Lambda environment values; Warden drops them before anything is stored",
    );
    // The spoke role reads as the hub role does.
    expect(identityRowFor("Wardensec-Spoke-ReadOnly")?.read).toBe("As Warden's read role");
  });

  it("says what the SBOM export identity could do if its function were replaced, and the fetch function's own row", async () => {
    const { identityRowFor } = await import("../../footprint/identities.js");
    expect(identityRowFor("Wardensec-Sbom-Export")?.write).toContain(
      "can write to any bucket in Warden's account whose bucket and key policies admit Inspector. AWS cannot limit this permission to Warden's bucket.",
    );
    expect(identityRowFor("Wardensec-Advisories-Fetch")?.who).toBe("The advisory fetch function");
  });

  it("lists the advisory function and the optional export among the places Warden lives", async () => {
    const { STACK_ROWS } = await import("../../footprint/where.js");
    const names = STACK_ROWS.flatMap((s) => s.runs_as);
    expect(names).toContain("Wardensec-Advisories-Fetch");
    expect(names).toContain("Wardensec-Sbom-Export");
  });
});
