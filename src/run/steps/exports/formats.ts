import { toCsv } from "../../../console/export/csv.js";
import type { ExportTarget } from "../../../model/config.js";
import type { Finding } from "../../../model/finding.js";
import { sevRank } from "../../../model/primitives.js";
import { expandUntrusted } from "../../../render/escape.js";

export interface ExportScope {
  partition: string;
  region: string;
  hub: string;
  instance: string;
  run: string;
  at: string;
  keyed: (source: string) => string;
}

export function exportRow(scope: ExportScope, target: ExportTarget, f: Finding) {
  return {
    finding_id: f.finding_id,
    rule_id: f.rule_id,
    severity: f.severity.assigned,
    state: f.state,
    first_seen: f.first_seen,
    last_seen: f.last_seen,
    source_account_h: scope.keyed(f.account),
    ...(target.text_mode === "escaped" ? { title: expandUntrusted(f.title) } : {}),
  };
}
type Row = ReturnType<typeof exportRow>;

export function asff(scope: ExportScope, row: Row) {
  const id = `wardensec/${scope.instance}/${row.finding_id}`;
  const types = ["Software and Configuration Checks"];
  const severity = { Label: row.severity === "info" ? "INFORMATIONAL" : row.severity.toUpperCase() };
  return {
    SchemaVersion: "2018-10-08",
    ProductArn: `arn:${scope.partition}:securityhub:${scope.region}:${scope.hub}:product/${scope.hub}/default`,
    AwsAccountId: scope.hub,
    Id: id,
    GeneratorId: row.rule_id,
    Types: types,
    Severity: severity,
    FindingProviderFields: { Types: types, Severity: severity },
    Title: row.title || `Warden finding ${row.rule_id}`,
    Description: `Warden ${row.rule_id} reported ${row.finding_id} as ${row.state}.`,
    CreatedAt: row.first_seen,
    UpdatedAt: scope.at,
    LastObservedAt: row.last_seen,
    RecordState: row.state === "RESOLVED" ? "ARCHIVED" : "ACTIVE",
    Resources: [{ Type: "Other", Id: id }],
    ProductFields: { source_account_h: row.source_account_h, state: row.state },
  };
}

export function ocsf(scope: ExportScope, row: Row) {
  const classUid = 2004;
  const activity = row.state === "NEW" ? 1 : row.state === "RESOLVED" ? 3 : 2;
  return {
    category_uid: 2,
    class_uid: classUid,
    activity_id: activity,
    type_uid: classUid * 100 + activity,
    time: Date.parse(scope.at),
    severity_id: 1 + sevRank(row.severity),
    metadata: { version: "1.4.0", product: { name: "Warden", vendor_name: "Warden" } },
    finding_info: {
      uid: row.finding_id,
      title: row.title || `Warden finding ${row.rule_id}`,
      analytic: { uid: row.rule_id, type_id: 1 },
      first_seen_time: Date.parse(row.first_seen),
      last_seen_time: Date.parse(row.last_seen),
    },
    unmapped: { state: row.state, source_account_h: row.source_account_h },
  };
}

export function exportFile(scope: ExportScope, format: ExportTarget["formats"][number], rows: Row[]) {
  switch (format) {
    case "csv": {
      const columns = Object.keys(rows[0] ?? {}) as (keyof Row)[];
      return {
        contentType: "text/csv",
        body: toCsv(
          columns,
          rows.map((r) => columns.map((k) => r[k] ?? null)),
        ),
      };
    }
    case "jsonl":
      return { contentType: "application/x-ndjson", body: rows.map((r) => `${JSON.stringify(r)}\n`).join("") };
    case "asff":
    case "ocsf":
      return {
        contentType: "application/json",
        body: JSON.stringify(rows.map((r) => (format === "asff" ? asff(scope, r) : ocsf(scope, r)))),
      };
  }
}
