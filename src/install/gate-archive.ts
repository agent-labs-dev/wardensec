import { canon } from "../authority/kernel/canon.js";
import { isObject } from "../authority/kernel/kinds/read.js";
import type { Json } from "../authority/kernel/strictjson.js";

const names = ["GateFunction", "HandsFunction", "RetireFunction", "RetireKubeFunction"];
const version = { Ref: "GateZipVersion" };
const deployment = canon({
  S3Bucket: { "Fn::Sub": `wardensec-templates-\${AWS::AccountId}-\${AWS::Region}-\${InstallId}` },
  S3Key: { "Fn::Sub": `code/\${GateZipSha256}` },
  S3ObjectVersion: version,
});
const release = canon({
  S3Bucket: { Ref: "ReleaseBucket" },
  S3Key: { "Fn::If": ["GateFromStock", { "Fn::Sub": `sha256/\${GateZipSha256}` }, { Ref: "GateZipKey" }] },
  S3ObjectVersion: version,
});

/** The storage location this verified template binds to GateZipVersion. All four functions must agree. */
export function gateArchiveStore(template: Json): "deployment" | "release" | null {
  if (!isObject(template) || !isObject(template.Resources)) return null;
  const resources = template.Resources;
  const code = names.map((name) => {
    const fn = resources[name];
    const props = isObject(fn) ? fn.Properties : undefined;
    return isObject(props) && isObject(props.Code) ? canon(props.Code) : null;
  });
  if (code.every((value) => value === deployment)) return "deployment";
  if (code.every((value) => value === release)) return "release";
  return null;
}
