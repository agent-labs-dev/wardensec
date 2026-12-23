// ECS on EC2 uses the container's Docker ID. Fargate prefixes the runtime ID with the task's ID.
export const ECS_RUNTIME_ID = /^(?:[0-9a-f]{64}|[0-9a-f]{32}-[0-9]{1,10})$/;

/** Qualify a Lambda ARN only with a numeric, published version from the same account and Region. */
export function lambdaVersionArn(
  arn: string | undefined,
  version: string | undefined,
  account: string,
  region: string,
): string | undefined {
  if (version === undefined || !/^[1-9][0-9]{0,17}$/.test(version)) return undefined;
  const parts =
    /^arn:(aws(?:-[a-z0-9]+)*):lambda:([a-z0-9-]+):([0-9]{12}):function:([A-Za-z0-9_-]{1,64})(?::([1-9][0-9]{0,17}))?$/.exec(
      arn ?? "",
    );
  if (parts === null || parts[2] !== region || parts[3] !== account || (parts[5] !== undefined && parts[5] !== version))
    return undefined;
  return `arn:${parts[1]}:lambda:${region}:${account}:function:${parts[4]}:${version}`;
}
