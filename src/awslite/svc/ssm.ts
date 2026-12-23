import { jsonClient } from "../json.js";
import { type Page, ProtocolInputError } from "../protocol.js";
import { int, list, opt, req, str, struct, time } from "../shape.js";
import { ARN, checkText, checkToken, clientOptions, type ServiceOptions } from "./service.js";

// Systems Manager (JSON 1.1): DescribeParameters, the account-wide list call of the reader role's `Census` statement
// (R4).

const TARGET = "AmazonSSM";

const NAME = /^[A-Za-z0-9_.\-/]{1,2048}$/;
const WORD = /^[A-Za-z0-9_:.-]{1,128}$/;

export type ParameterFilterKey = "Name" | "Path" | "Type" | "KeyId" | "Tier" | "DataType";
export type ParameterFilterOption = "Equals" | "BeginsWith" | "Recursive" | "OneLevel";
const KEYS: ReadonlySet<string> = new Set<ParameterFilterKey>(["Name", "Path", "Type", "KeyId", "Tier", "DataType"]);
const OPTIONS: ReadonlySet<string> = new Set<ParameterFilterOption>(["Equals", "BeginsWith", "Recursive", "OneLevel"]);

export interface ParameterFilter {
  readonly key: ParameterFilterKey;
  readonly option?: ParameterFilterOption | undefined;
  readonly values: readonly string[];
}

export interface ParameterMetadata {
  readonly name: string;
  readonly arn: string | null;
  readonly type: string | null;
  readonly keyId: string | null;
  readonly lastModifiedDate: Date | null;
  readonly lastModifiedUser: string | null;
  readonly version: number | null;
  readonly tier: string | null;
  readonly dataType: string | null;
}

export interface SsmClient {
  describeParameters(filters: readonly ParameterFilter[], token: string | null): Promise<Page<ParameterMetadata>>;
}

function filterIn(f: ParameterFilter): { Key: string; Option?: string; Values: string[] } {
  if (!KEYS.has(f.key)) throw new ProtocolInputError("parameter filter key is not one this client sends");
  if (f.option !== undefined && !OPTIONS.has(f.option))
    throw new ProtocolInputError("parameter filter option is unknown");
  if (!Array.isArray(f.values) || f.values.length < 1 || f.values.length > 50) {
    throw new ProtocolInputError("parameter filter values are 1 to 50");
  }
  return {
    Key: f.key,
    Option: f.option,
    Values: f.values.map((v) => checkText(v, "parameter filter value", { max: 1024 })),
  };
}

export function ssmClient(opts: ServiceOptions): SsmClient {
  const client = jsonClient({ ...clientOptions("ssm", opts), version: "1.1", targetPrefix: TARGET });

  return {
    async describeParameters(filters, token) {
      if (!Array.isArray(filters) || filters.length > 50)
        throw new ProtocolInputError("parameter filters are at most 50");
      const r = await client.call(
        "DescribeParameters",
        {
          ParameterFilters: filters.length === 0 ? undefined : filters.map(filterIn),
          NextToken: checkToken(token, 4096),
        },
        struct({
          Parameters: opt(
            list(
              struct({
                Name: req(str({ pattern: NAME })),
                ARN: opt(str({ pattern: ARN })),
                Type: opt(str({ pattern: WORD })),
                KeyId: opt(str({ maxLength: 2048 })),
                LastModifiedDate: opt(time()),
                LastModifiedUser: opt(str({ maxLength: 2048 })),
                Version: opt(int()),
                Tier: opt(str({ pattern: WORD })),
                DataType: opt(str({ maxLength: 128 })),
              }),
              { maxItems: 50 },
            ),
          ),
          NextToken: opt(str({ maxLength: 4096 })),
        }),
      );
      return {
        items: (r.value.Parameters ?? []).map((p) => ({
          name: p.Name,
          arn: p.ARN,
          type: p.Type,
          keyId: p.KeyId,
          lastModifiedDate: p.LastModifiedDate,
          lastModifiedUser: p.LastModifiedUser,
          version: p.Version,
          tier: p.Tier,
          dataType: p.DataType,
        })),
        next: r.value.NextToken,
      };
    },
  };
}
