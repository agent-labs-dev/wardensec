import { describe, expect, it } from "vitest";
import {
  AUDIT_CLASSES_QUERY,
  AUTHENTICATOR_QUERY,
  AuthRow,
  affordableHours,
  ClassRow,
  classifyRow,
  foldRow,
  PROBE_QUERY,
  ProbeRow,
  RBAC_USE_QUERY,
  RbacRow,
  streamTotals,
} from "./eks-audit-queries.js";

const T0 = "2026-09-16 10:10:44.004";
const T1 = "2026-09-16 11:10:41.918";

function classRow(over: Record<string, string> = {}): ClassRow {
  return ClassRow.parse({
    "user.username": "system:serviceaccount:payments:api",
    verb: "get",
    "objectRef.resource": "secrets",
    "objectRef.namespace": "payments",
    "annotations.authorization.k8s.io/decision": "allow",
    "responseStatus.code": "200",
    has_credential: "1",
    bound: "1",
    impersonated: "0",
    aws_auth: "0",
    controller_manager: "0",
    n: "12",
    first: T0,
    last: T1,
    sources: "1",
    ...over,
  });
}

describe("the eks-audit Insights queries", () => {
  it("address the fields the way a live control-plane group names them, and select nothing credential-shaped", () => {
    expect(PROBE_QUERY).toContain("by @logStream");
    expect(AUDIT_CLASSES_QUERY).toContain('stage = "ResponseComplete"');
    expect(AUDIT_CLASSES_QUERY).toContain("`annotations.authorization.k8s.io/decision`");
    expect(AUDIT_CLASSES_QUERY).toContain("`user.extra.authentication.kubernetes.io/credential-id.0`");
    expect(AUDIT_CLASSES_QUERY).toContain("as controller_manager");
    // Insights delimits a regex with "/": a literal slash inside one is escaped in the text that leaves the process.
    expect(AUDIT_CLASSES_QUERY).toContain('strcontains(userAgent, "kube-controller-manager/") as controller_manager');
    expect(AUDIT_CLASSES_QUERY).toContain("/^\\/(healthz|readyz|livez|version)(\\?|$)/");
    // The load balancer's anonymous health probes are not the anonymous access the rows are for.
    expect(AUDIT_CLASSES_QUERY).toContain("healthz|readyz|livez|version");
    expect(RBAC_USE_QUERY).toContain("parse `annotations.authorization.k8s.io/reason`");
    expect(RBAC_USE_QUERY).toContain("user.username like /^system:serviceaccount:/");
    // The authenticator line carries the STS access key id in clear; only the mapping's three fields are parsed.
    expect(AUTHENTICATOR_QUERY).toContain('parse @message /arn="(?<arn>[^"]*)"/');
    expect(AUTHENTICATOR_QUERY).not.toContain("accesskeyid");
    expect(AUTHENTICATOR_QUERY).not.toContain("client");
    expect(AUTHENTICATOR_QUERY).toContain("by msg, arn, username, groups");
    // Every query is one statement per line, never a literal newline inside a string.
    for (const q of [AUDIT_CLASSES_QUERY, RBAC_USE_QUERY, AUTHENTICATOR_QUERY]) {
      for (const line of q.split("\n").slice(1)) expect(line.startsWith("| ")).toBe(true);
    }
  });

  it("accepts decimal and exponential byte totals only when they represent safe nonnegative integers", () => {
    const probe = (bytes: string) => ProbeRow.safeParse({ "@logStream": "audit", n: "1", bytes });
    expect(probe("6.6722755E7").data?.bytes).toBe(66722755);
    expect(probe("1.43e+8").data?.bytes).toBe(143000000);
    expect(probe("4096.0").data?.bytes).toBe(4096);
    for (const invalid of ["-1", "0x10", "1.2", "2E99", "1e309", "NaN", ""]) {
      expect(probe(invalid).success, invalid).toBe(false);
    }
  });

  it("folds a result row and reads the string-typed values back, rejecting a row the grammar does not cover", () => {
    expect(foldRow([{ field: "n", value: "3" }, { field: "@ptr", value: "x" }, { field: "bytes" }])).toEqual({
      n: "3",
    });
    const probe = ProbeRow.parse({
      "@logStream": "kube-apiserver-audit-abc",
      n: "43096",
      bytes: "66722755",
      first: T0,
      last: T1,
    });
    expect(probe).toEqual({
      "@logStream": "kube-apiserver-audit-abc",
      n: 43096,
      bytes: 66722755,
      first: "2026-09-16T10:10:44.004Z",
      last: "2026-09-16T11:10:41.918Z",
    });
    expect(ProbeRow.safeParse({ "@logStream": "x", n: "many", bytes: "1" }).success).toBe(false);
    expect(ProbeRow.safeParse({ "@logStream": "x", n: "1", bytes: "1", first: "yesterday" }).success).toBe(false);
    const c = classRow({ aws_auth: undefined as unknown as string });
    expect(c.aws_auth).toBe(false);
    expect(c.has_credential).toBe(true);
    expect(c["responseStatus.code"]).toBe(200);
    expect(ClassRow.safeParse({ ...classRow(), "annotations.authorization.k8s.io/decision": "maybe" }).success).toBe(
      false,
    );
    expect(
      RbacRow.safeParse({
        "user.username": "u",
        binding_kind: "Binding",
        binding: "b",
        role_kind: "Role",
        role: "r",
        subject_kind: "User",
        subject: "u",
        n: "1",
        first: T0,
        last: T1,
      }).success,
    ).toBe(false);
    expect(
      AuthRow.parse({ msg: "access denied", arn: "arn:aws:iam::123456789012:role/x", n: "2", first: T0, last: T1 })
        .username,
    ).toBeUndefined();
  });

  it("classifies a row by what it is evidence of, several classes at once where they apply", () => {
    expect(classifyRow(classRow())).toEqual(["sensitive_verb"]);
    expect(
      classifyRow(
        classRow({
          "objectRef.resource": "clusterrolebindings",
          "objectRef.apiGroup": "rbac.authorization.k8s.io",
          verb: "create",
        }),
      ),
    ).toEqual(["rbac_write"]);
    expect(classifyRow(classRow({ "objectRef.resource": "clusterrolebindings", verb: "escalate" }))).toEqual([
      "sensitive_verb",
    ]);
    expect(
      classifyRow(
        classRow({
          "objectRef.resource": "configmaps",
          "objectRef.namespace": "kube-system",
          verb: "patch",
          aws_auth: "1",
        }),
      ),
    ).toEqual(["awsauth_write"]);
    expect(
      classifyRow(
        classRow({
          "objectRef.resource": "configmaps",
          "objectRef.namespace": "kube-system",
          verb: "get",
          aws_auth: "1",
        }),
      ),
    ).toEqual([]);
    expect(
      classifyRow(
        classRow({
          "objectRef.resource": "pods",
          "objectRef.subresource": "exec",
          verb: "create",
          "user.username": "system:anonymous",
          "annotations.authorization.k8s.io/decision": "forbid",
          "responseStatus.code": "403",
        }),
      ),
    ).toEqual(["sensitive_verb", "anonymous", "denied"]);
    expect(
      classifyRow(
        classRow({ "objectRef.resource": "leases", "objectRef.apiGroup": "coordination.k8s.io", bound: "0" }),
      ),
    ).toEqual(["legacy_token"]);
    expect(
      classifyRow(classRow({ "objectRef.resource": "leases", "user.username": "eks:az-poller", bound: "0" })),
    ).toEqual([]);
    expect(classifyRow(classRow({ "objectRef.resource": "nodes", "objectRef.subresource": "proxy" }))).toEqual([
      "sensitive_verb",
    ]);
    expect(classifyRow(classRow({ "objectRef.resource": "pods", impersonated: "1" }))).toEqual(["sensitive_verb"]);
    // A completed delete is its own class beside whatever else it is; a forbidden one deleted nothing.
    expect(classifyRow(classRow({ "objectRef.resource": "namespaces", verb: "delete" }))).toEqual(["delete"]);
    expect(classifyRow(classRow({ "objectRef.resource": "rolebindings", verb: "delete" }))).toEqual([
      "rbac_write",
      "delete",
    ]);
    expect(
      classifyRow(
        classRow({
          "objectRef.resource": "namespaces",
          verb: "delete",
          "annotations.authorization.k8s.io/decision": "forbid",
          "responseStatus.code": "403",
        }),
      ),
    ).toEqual(["denied"]);
    expect(AUDIT_CLASSES_QUERY).toContain('verb in ["delete", "deletecollection"]');
  });

  it("folds probe rows per stream family, every family present, and buys the hours a budget affords", () => {
    const totals = streamTotals([
      ProbeRow.parse({ "@logStream": "kube-apiserver-audit-a", n: "10", bytes: "1000", first: T0, last: T1 }),
      ProbeRow.parse({
        "@logStream": "kube-apiserver-audit-b",
        n: "5",
        bytes: "500",
        first: "2026-09-16 09:00:00.000",
        last: T0,
      }),
      ProbeRow.parse({ "@logStream": "kube-apiserver-c", n: "1", bytes: "100" }),
    ]);
    expect(totals.audit).toEqual({
      streams: 2,
      events: 15,
      bytes: 1500,
      first: "2026-09-16T09:00:00.000Z",
      last: "2026-09-16T11:10:41.918Z",
    });
    expect(totals.authenticator).toEqual({ streams: 0, events: 0, bytes: 0 });
    // 4 GiB over a group writing 143 MB an hour, three queries each scanning the whole group: nine hours, not 24.
    expect(affordableHours(4 * 2 ** 30, 143_000_000, 3, 24)).toBe(10);
    expect(affordableHours(4 * 2 ** 30, 1_000, 3, 24)).toBe(24);
    expect(affordableHours(4 * 2 ** 30, 0, 3, 24)).toBe(24);
    expect(affordableHours(1_000, 143_000_000, 3, 24)).toBe(0);
    expect(affordableHours(4 * 2 ** 30, 1_000, 0, 24)).toBe(0);
  });
});
