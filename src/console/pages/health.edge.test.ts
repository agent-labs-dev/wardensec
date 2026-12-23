import { describe, expect, it } from "vitest";
import { healthVerdict, iso, T0 } from "../../obs/__fixtures__/telemetry.js";
import type { HealthVerdict } from "../../obs/telemetry.js";
import type { ConsoleHealthRead } from "../types.js";
import { consoleHeadline, healthChrome, needRows, needsPerson, validHealth, verdictLine } from "./health.js";

// The live install's status line when something other than the load balancer sits in a console endpoint subnet: the
// row that leads it names what sits there, as the newest record states it, on the status line, Needs a person and the
// rail alike.

type Full = Extract<HealthVerdict, { scope: "full" }>;
type Check = Full["checks"][number];

function full(over: Partial<Full> = {}, rows: Partial<Record<Check["id"], Partial<Check>>> = {}): Full {
  const base = healthVerdict("full");
  return { ...base, ...over, checks: base.checks.map((c) => ({ ...c, since: null, ...(rows[c.id] ?? {}) })) };
}

const LED = full(
  { verdict: "attention", driver: "scanner", headline: "attention", slots: { n: 1, check: "self.critical" } },
  { "self.critical": { status: "attention" } },
);

function read(over: Partial<ConsoleHealthRead> = {}): ConsoleHealthRead {
  return {
    full: LED,
    integrity: healthVerdict("integrity"),
    reads: { ok: 393, wanted: 397, unwatched: 0 },
    defend_on: false,
    self_codes: [{ code: "CONSOLE_EDGE_SUBNET", band: "high" }],
    unanswered: [],
    ...over,
  };
}

const text = (html: string): string => html.replace(/<[^>]+>/g, "").replace(/&#39;/g, "'");
const INSTANCE = { kind: "instance", type: "interface", instance: "i-0e0e0e0e0e0e0e0e1", count: 1 };
const NAMED = "An EC2 instance's network interface (instance i-0e0e0e0e0e0e0e0e1) sits in a console endpoint subnet.";

describe("an interface beside the console's load balancer, named", () => {
  it("links the status count to the named interface in Needs a person and the rail", () => {
    const v = read({ edge_interfaces: INSTANCE });
    expect(consoleHeadline(v)).toBe(`Watching, with 1 to look at. First: ${NAMED}`);
    expect(verdictLine(v)).toContain('<a href="#needs">1 to look at</a>');
    expect(text(verdictLine(v))).toContain("First check · Warden's checks on its own install");
    expect(text(needsPerson(v))).toContain(`Look ${NAMED}`);
    expect(healthChrome(v, Date.parse(iso(T0))).healthHeadline).toContain(`First: ${NAMED}`);
    expect(`${consoleHeadline(v)}${needsPerson(v)}`).not.toMatch(/foreign/i);
  });

  it("names each kind AWS states, the owner when it is an instance, and counts the rest", () => {
    const row = (edge: ConsoleHealthRead["edge_interfaces"]) =>
      needRows(read({ edge_interfaces: edge })).find((r) => r.code === "CONSOLE_EDGE_SUBNET")?.text;
    expect(row({ kind: "lambda", type: "lambda", instance: null, count: 1 })).toBe(
      "A Lambda function's network interface sits in a console endpoint subnet.",
    );
    expect(row({ kind: "other", type: "ec2_instance_connect_endpoint", instance: null, count: 1 })).toBe(
      "An EC2 Instance Connect endpoint's network interface sits in a console endpoint subnet.",
    );
    expect(row({ kind: "other", type: "example_new_type", instance: null, count: 1 })).toBe(
      "A network interface of a type Warden does not know (example_new_type) sits in a console endpoint subnet.",
    );
    expect(row({ kind: "described_vpc_endpoint", type: "interface", instance: null, count: 2 })).toBe(
      "A network interface described as a VPC endpoint's and 1 other interface sit in a console endpoint subnet.",
    );
    expect(row({ kind: "vpc_endpoint", type: "interface", instance: null, count: 1 })).toBe(
      "A VPC endpoint's network interface sits in a console endpoint subnet.",
    );
    expect(row({ kind: "described_lambda", type: "interface", instance: null, count: 1 })).toBe(
      "A network interface described as a Lambda function's sits in a console endpoint subnet.",
    );
    expect(row({ kind: "k8s_node", type: "interface", instance: "i-0e0e0e0e0e0e0e0e1", count: 1 })).toBe(
      "An EC2 instance's network interface described as a cluster node's (instance i-0e0e0e0e0e0e0e0e1) sits in a console endpoint subnet.",
    );
    expect(row({ kind: "other", type: "interface", instance: null, count: 1 })).toBe(
      "A network interface whose owner AWS does not state sits in a console endpoint subnet.",
    );
    expect(row({ ...INSTANCE, count: 3 })).toBe(
      "An EC2 instance's network interface (instance i-0e0e0e0e0e0e0e0e1) and 2 other interfaces sit in a console endpoint subnet.",
    );
  });

  it("says the rule's own words, never 'foreign', when no record names the interface", () => {
    const v = read();
    expect(consoleHeadline(v)).toBe(
      "Watching, with 1 to look at. First: Something besides the load balancer sits in a console endpoint subnet.",
    );
  });

  it("refuses a read whose named interface is not of the shape the reader writes", () => {
    expect(validHealth(read({ edge_interfaces: INSTANCE }))?.edge_interfaces).toEqual(INSTANCE);
    for (const bad of [
      { ...INSTANCE, count: 0 },
      { ...INSTANCE, kind: "<b>instance</b>" },
      { ...INSTANCE, instance: "i 0e0e" },
      { ...INSTANCE, type: 7 },
    ]) {
      expect(validHealth(read({ edge_interfaces: bad as never }))).toBeNull();
    }
  });
});
