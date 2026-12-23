import {
  AthenaClient,
  GetQueryExecutionCommand,
  type GetQueryExecutionCommandInput,
  GetQueryResultsCommand,
  type GetQueryResultsCommandInput,
  StartQueryExecutionCommand,
  type StartQueryExecutionCommandInput,
  StopQueryExecutionCommand,
} from "@aws-sdk/client-athena";
import type { AwsClientStub } from "aws-sdk-client-mock";
import type { AccountId, Region } from "../../../model/primitives.js";
import type { AthenaClientFactory } from "../flowlogs.js";
import { FLOW_COLUMNS, type QueryName, SHAPE_COLUMN, SHAPE_COLUMNS, SHAPES } from "../flowlogs-queries.js";

// Example-shaped Athena answers (every address and interface synthetic) and the offline client factory:
// aws-sdk-client-mock stubs send() on the class, so nothing leaves the process.

const DUMMY_CREDENTIALS = { accessKeyId: "WDKYIOSFODNN7EXAMPLE", secretAccessKey: "example-secret-not-a-real-key" };

export function offlineAthenaClients(): AthenaClientFactory {
  return {
    athena: (_account: AccountId, region: Region) => new AthenaClient({ region, credentials: DUMMY_CREDENTIALS }),
  };
}

export const ENI_PUBLIC = "eni-0a1b2c3d4e5f60718";
export const ENI_QUIET = "eni-0f9e8d7c6b5a49382";
export const SCANNER_IP = "198.51.100.77";
export const BRUTE_IP = "203.0.113.9";
export const CLOUD_IP = "3.5.140.10";
// Peers the public host opened connections to: a Tor exit, an unknown host and an AWS-hosted endpoint.
export const TOR_PEER_IP = "192.0.2.66";
export const UNKNOWN_PEER_IP = "198.51.100.200";

export type Cell = string;
export type Row = readonly Cell[];

export const LOG_REGION = "eu-west-1";
export const INBOUND_COLUMNS = SHAPE_COLUMNS.inbound_port;
export const SOURCE_COLUMNS = SHAPE_COLUMNS.source;
export const EGRESS_COLUMNS = SHAPE_COLUMNS.egress_peer;

// What an ordinary estate's day looks like: SSH tried and refused on the public host, its web port served,
// a database port reached, and two noisy sources — a scanner refused across many ports and a brute force on 22.
// Each shape's rows are in its own columns (SHAPE_COLUMNS); the mock lays them into the one result set.
export const INBOUND_ROWS: Row[] = [
  [LOG_REGION, ENI_PUBLIC, "22", "6", "REJECT", "9347", "312", "561000", "9347"],
  [LOG_REGION, ENI_PUBLIC, "443", "6", "ACCEPT", "4100", "1800", "88000000", "610000"],
  [LOG_REGION, ENI_PUBLIC, "5432", "6", "ACCEPT", "17", "2", "9800", "140"],
  [LOG_REGION, ENI_PUBLIC, "8080", "6", "REJECT", "40", "3", "2400", "40"],
];
export const SOURCE_ROWS: Row[] = [
  [LOG_REGION, ENI_PUBLIC, SCANNER_IP, "412", "410", "980", "975", "58000", "22"],
  [LOG_REGION, ENI_PUBLIC, BRUTE_IP, "1", "0", "820", "0", "49000", "22"],
  [LOG_REGION, ENI_PUBLIC, CLOUD_IP, "2", "0", "64", "0", "1400000", "443"],
];

// The public host's outbound day: most of its bytes to an AWS endpoint, some to an unknown host, and a trickle to a
// Tor exit. It reached 37 peers in all; these are its busiest.
export const EGRESS_ROWS: Row[] = [
  [LOG_REGION, ENI_PUBLIC, CLOUD_IP, "1", "900", "880000000", "700000", "37"],
  [LOG_REGION, ENI_PUBLIC, UNKNOWN_PEER_IP, "2", "120", "5200000", "9000", "37"],
  [LOG_REGION, ENI_PUBLIC, TOR_PEER_IP, "1", "40", "2400000", "3000", "37"],
];

export interface AthenaAnswers {
  rows: Record<QueryName, readonly Row[]>;
  bytes: number;
  // Pages the results come back in; 1 = one page.
  pageSize?: number;
  // A state to answer for the query instead of SUCCEEDED, with its reason.
  state?: { State: string; StateChangeReason?: string };
}

export function defaultAnswers(): AthenaAnswers {
  return {
    rows: { inbound_port: INBOUND_ROWS, source: SOURCE_ROWS, egress_peer: EGRESS_ROWS },
    bytes: 1_200_000_000,
  };
}

type ResultCell = { VarCharValue: string } | Record<string, never>;

// One result set in FLOW_COLUMNS order: a shape's row fills its own columns and `q`, every other cell is NULL (an
// empty Data entry, as Athena returns one).
function resultRows(answers: AthenaAnswers): { Data: ResultCell[] }[] {
  const header = { Data: FLOW_COLUMNS.map((c) => ({ VarCharValue: c })) };
  const body: { Data: ResultCell[] }[] = [];
  for (const shape of SHAPES) {
    const own = SHAPE_COLUMNS[shape];
    for (const row of answers.rows[shape]) {
      body.push({
        Data: FLOW_COLUMNS.map((c): ResultCell => {
          if (c === SHAPE_COLUMN) return { VarCharValue: shape };
          const i = own.indexOf(c);
          const v = i === -1 ? undefined : row[i];
          return v === undefined ? {} : { VarCharValue: v };
        }),
      });
    }
  }
  return [header, ...body];
}

// Stubs the four calls: the one query is started, polled once to its state, and its rows come back under the
// header row, `pageSize` rows a page.
export function mockAthena(client: AwsClientStub<AthenaClient>, answers: AthenaAnswers = defaultAnswers()): void {
  const queries = new Set<string>();
  let seq = 0;
  client.on(StartQueryExecutionCommand).callsFake((input: StartQueryExecutionCommandInput) => {
    if (!(input.QueryString ?? "").startsWith("WITH f AS (")) throw new Error("unknown flowlogs query text");
    seq += 1;
    const id = `q-${seq}`;
    queries.add(id);
    return { QueryExecutionId: id };
  });
  client.on(GetQueryExecutionCommand).callsFake((input: GetQueryExecutionCommandInput) => {
    if (!queries.has(input.QueryExecutionId ?? "")) throw new Error("unknown query execution");
    return {
      QueryExecution: {
        QueryExecutionId: input.QueryExecutionId,
        Status: answers.state ?? { State: "SUCCEEDED" },
        Statistics: { DataScannedInBytes: answers.bytes },
      },
    };
  });
  client.on(GetQueryResultsCommand).callsFake((input: GetQueryResultsCommandInput) => {
    if (!queries.has(input.QueryExecutionId ?? "")) throw new Error("unknown query execution");
    const all = resultRows(answers);
    const size = answers.pageSize ?? all.length;
    const start = input.NextToken === undefined ? 0 : Number(input.NextToken);
    const page = all.slice(start, start + size);
    const next = start + size < all.length ? String(start + size) : undefined;
    return {
      ResultSet: {
        Rows: page,
        ResultSetMetadata: { ColumnInfo: FLOW_COLUMNS.map((c) => ({ Name: c })) },
      },
      ...(next === undefined ? {} : { NextToken: next }),
    };
  });
  client.on(StopQueryExecutionCommand).resolves({});
}
