import { LIST_PAGE_MAX_RESPONSE_BYTES } from "../http.js";
import type { Page } from "../protocol.js";
import { restJsonClient, restPath } from "../restjson.js";
import { list, opt, req, str, struct } from "../shape.js";
import { checkPattern, clientOptions, type ServiceOptions } from "./service.js";

// Lambda ListVersionsByFunction (REST-JSON, 2015-03-31): each published version's code hash, which the gate's alias
// proof reads (src/gate/code-pin.ts). Like GetAlias it names the function alone and takes no qualifier, so IAM
// authorizes both on the function's unqualified ARN and one grant serves the two. A file of its own: the verifier's
// zip carries lambda.ts and needs none of this.

const API = "2015-03-31";
const FUNCTION = /^[A-Za-z0-9_-]{1,64}$/;
const VERSION = /^(\$LATEST|[0-9]{1,10})$/;
const CODE_SHA256 = /^[A-Za-z0-9+/]{43}=$/;
// Each version's FunctionName as Lambda answers it: AWS's examples show the bare name, and the field's type admits the
// function's ARN, unqualified or qualified by that version. Both are read; the live proof records which AWS sends.
const ANSWERED_NAME =
  /^(?:[A-Za-z0-9_-]{1,64}|arn:aws[a-z-]*:lambda:[a-z0-9-]+:[0-9]{12}:function:[A-Za-z0-9_-]{1,64}(?::(?:\$LATEST|[0-9]{1,10}))?)$/;
const ANSWERED_ARN = /^arn:aws[a-z-]*:lambda:([a-z0-9-]+):[0-9]{12}:function:([A-Za-z0-9_-]{1,64})(?::(.+))?$/;

/**
 * The function's name from an answered FunctionName. An ARN of another region, or qualified by another version, is
 * kept whole, so it names no function of this install and the caller's comparison refuses it.
 */
function answeredName(value: string, version: string, region: string): string {
  const arn = ANSWERED_ARN.exec(value);
  if (arn === null) return value;
  const [, inRegion, name, qualifier] = arn;
  return inRegion === region && (qualifier === undefined || qualifier === version) && name !== undefined ? name : value;
}
// Lambda's marker is opaque; it goes back as a query value, which the client encodes.
const MARKER = /^[\x21-\x7e]{1,1024}$/;
/** Lambda answers at most 50 versions a page, whatever MaxItems asks. */
export const VERSIONS_PAGE = 50;

export interface PublishedVersion {
  readonly functionName: string;
  readonly version: string;
  /** Base64, as Lambda gives it. */
  readonly codeSha256: string;
}

export interface LambdaVersionsClient {
  /** One page of the function's versions, $LATEST among them; `next` is null on the last page. */
  listVersions(functionName: string, marker: string | null): Promise<Page<PublishedVersion>>;
}

const ANSWER = struct({
  NextMarker: opt(str({ pattern: MARKER })),
  Versions: opt(
    list(
      struct({
        FunctionName: req(str({ pattern: ANSWERED_NAME })),
        Version: req(str({ pattern: VERSION })),
        CodeSha256: req(str({ pattern: CODE_SHA256 })),
      }),
      { maxItems: VERSIONS_PAGE },
    ),
  ),
});

export function lambdaVersionsClient(opts: ServiceOptions): LambdaVersionsClient {
  const client = restJsonClient(clientOptions("lambda", opts));
  return {
    async listVersions(functionName, marker) {
      const path = restPath(`/${API}/functions/{FunctionName}/versions`, {
        FunctionName: checkPattern(functionName, FUNCTION, "function name"),
      });
      const query: [string, string][] = [["MaxItems", String(VERSIONS_PAGE)]];
      if (marker !== null) query.unshift(["Marker", checkPattern(marker, MARKER, "marker")]);
      const r = await client.call("ListVersionsByFunction", { method: "GET", path, query }, ANSWER, {
        maxResponseBytes: LIST_PAGE_MAX_RESPONSE_BYTES,
      });
      return {
        items: (r.value.Versions ?? []).map((v) => ({
          functionName: answeredName(v.FunctionName, v.Version, opts.region),
          version: v.Version,
          codeSha256: v.CodeSha256,
        })),
        next: r.value.NextMarker ?? null,
      };
    },
  };
}
