import { AwsError } from "../http.js";
import { jsonClient } from "../json.js";
import { ProtocolInputError } from "../protocol.js";
import { map, num, opt, req, str, struct } from "../shape.js";
import { checkPattern, checkText, clientOptions, type ServiceOptions } from "./service.js";

// DynamoDB (JSON 1.0): the Proof runner's state table, one item per run. Two calls: a strongly consistent GetItem and
// a PutItem under a condition, so a write made from a stale read is refused by DynamoDB rather than overwriting.
// Items hold string and number attributes only; nothing else is read or written.

const TARGET = "DynamoDB_20120810";
const TABLE = /^[A-Za-z0-9_.-]{3,255}$/;
const NAME = /^[A-Za-z0-9_]{1,64}$/;
const PLACEHOLDER_NAME = /^#[A-Za-z0-9_]{1,32}$/;
const PLACEHOLDER_VALUE = /^:[A-Za-z0-9_]{1,32}$/;
const NUMBER = /^-?\d{1,38}(\.\d{1,38})?$/;
const MAX_ATTRS = 16;
// One item is at most 400 KB; the answer carries it with JSON escaping.
const MAX_ITEM_BYTES = 400 * 1024;
const MAX_ANSWER_BYTES = 1024 * 1024;

export type Attr = { readonly S: string } | { readonly N: string };
export type Item = Readonly<Record<string, Attr>>;

export interface Condition {
  readonly expression: string;
  readonly names?: Readonly<Record<string, string>>;
  readonly values?: Item;
}

export interface DynamoDbClient {
  getItem(table: string, key: Item): Promise<Item | null>;
  /** False when DynamoDB refused the write because the condition did not hold. */
  putItem(table: string, item: Item, condition: Condition): Promise<boolean>;
}

function attrs(item: Item, what: string, names: RegExp): Record<string, Attr> {
  const entries = Object.entries(item);
  if (entries.length === 0 || entries.length > MAX_ATTRS) throw new ProtocolInputError(`${what} holds 1 to 16 values`);
  const out: Record<string, Attr> = {};
  for (const [k, v] of entries) {
    checkPattern(k, names, `${what} name`);
    if ("S" in v && typeof v.S === "string")
      out[k] = { S: checkText(v.S, `${what} text`, { min: 0, max: MAX_ITEM_BYTES }) };
    else if ("N" in v && typeof v.N === "string") out[k] = { N: checkPattern(v.N, NUMBER, `${what} number`) };
    else throw new ProtocolInputError(`${what} holds a value that is not text or a number`);
  }
  return out;
}

const AttrOut = struct({ S: opt(str({ maxLength: MAX_ITEM_BYTES })), N: opt(str({ pattern: NUMBER })) });

export function dynamoDbClient(opts: ServiceOptions): DynamoDbClient {
  const client = jsonClient({ ...clientOptions("dynamodb", opts), version: "1.0", targetPrefix: TARGET });
  const table = (t: string): string => checkPattern(t, TABLE, "table name");

  return {
    async getItem(t, key) {
      const r = await client.call(
        "GetItem",
        { TableName: table(t), Key: attrs(key, "key", NAME), ConsistentRead: true },
        struct({ Item: opt(map(AttrOut, { maxEntries: 64 })) }),
        { maxResponseBytes: MAX_ANSWER_BYTES },
      );
      const item = r.value.Item;
      if (item === undefined || item === null) return null;
      const out: Record<string, Attr> = {};
      for (const [k, v] of Object.entries(item)) {
        if (typeof v.S === "string") out[k] = { S: v.S };
        else if (typeof v.N === "string") out[k] = { N: v.N };
      }
      return out;
    },

    async putItem(t, item, condition) {
      checkText(condition.expression, "condition", { max: 512 });
      try {
        await client.call(
          "PutItem",
          {
            TableName: table(t),
            Item: attrs(item, "item", NAME),
            ConditionExpression: condition.expression,
            ExpressionAttributeNames:
              condition.names === undefined
                ? undefined
                : Object.fromEntries(
                    Object.entries(condition.names).map(([k, v]) => [
                      checkPattern(k, PLACEHOLDER_NAME, "name placeholder"),
                      checkPattern(v, NAME, "attribute name"),
                    ]),
                  ),
            ExpressionAttributeValues:
              condition.values === undefined
                ? undefined
                : attrs(condition.values, "condition value", PLACEHOLDER_VALUE),
          },
          struct({}),
        );
        return true;
      } catch (e) {
        if (e instanceof AwsError && e.code === "ConditionalCheckFailedException") return false;
        throw e;
      }
    },
  };
}

/** A table as DynamoDB describes it: when it was made. Null from `describeTable` when there is no such table. */
export interface TableDescription {
  readonly created_at: string | null;
  readonly status: string;
}

export interface DynamoDbTables {
  describeTable(table: string): Promise<TableDescription | null>;
}

/** DescribeTable alone, for the lister: whether a table the run made still exists. A read; nothing is written. */
export function dynamoDbTables(opts: ServiceOptions): DynamoDbTables {
  const client = jsonClient({ ...clientOptions("dynamodb", opts), version: "1.0", targetPrefix: TARGET });
  return {
    async describeTable(t) {
      try {
        const r = await client.call(
          "DescribeTable",
          { TableName: checkPattern(t, TABLE, "table name") },
          struct({
            Table: req(struct({ TableStatus: req(str({ pattern: /^[A-Z_]{1,32}$/ })), CreationDateTime: opt(num()) })),
          }),
          { maxResponseBytes: MAX_ANSWER_BYTES },
        );
        const made = r.value.Table.CreationDateTime;
        return {
          status: r.value.Table.TableStatus,
          created_at:
            made === undefined || made === null || !Number.isFinite(made) ? null : new Date(made * 1000).toISOString(),
        };
      } catch (e) {
        if (e instanceof AwsError && e.code === "ResourceNotFoundException") return null;
        throw e;
      }
    },
  };
}
