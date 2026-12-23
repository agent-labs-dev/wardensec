import { restJsonClient, restPath } from "../restjson.js";
import { list, req, struct } from "../shape.js";
import { LAMBDA_FUNCTION } from "./lambda.js";
import { checkPattern, clientOptions, type ServiceOptions } from "./service.js";

// Only the scanner imports these reads. Setup and the verifier share the other Lambda client.
export function lambdaRefreshClient(opts: ServiceOptions) {
  const client = restJsonClient(clientOptions("lambda", opts));
  const fn = (v: string): string => checkPattern(v, LAMBDA_FUNCTION, "function name");
  return {
    // The tick only needs to know whether the named resource can be read. Keep no response data.
    async getRuntimeManagementConfig(functionName: string) {
      const path = restPath("/2021-07-20/functions/{FunctionName}/runtime-management-config", {
        FunctionName: fn(functionName),
      });
      await client.call("GetRuntimeManagementConfig", { method: "GET", path }, struct({}));
    },

    async listFunctionUrlConfigs(functionName: string) {
      const path = restPath("/2021-10-31/functions/{FunctionName}/urls", { FunctionName: fn(functionName) });
      await client.call(
        "ListFunctionUrlConfigs",
        { method: "GET", path },
        struct({ FunctionUrlConfigs: req(list(struct({}))) }),
      );
    },
  };
}
