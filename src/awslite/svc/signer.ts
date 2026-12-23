import { restJsonClient, restPath } from "../restjson.js";
import { opt, req, str, struct } from "../shape.js";
import { checkPattern, clientOptions, type ServiceOptions } from "./service.js";

const JOB_ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const ObjectLocation = {
  bucketName: req(str({ maxLength: 63 })),
  key: req(str({ maxLength: 1024 })),
};
const Job = struct({
  jobId: req(str({ pattern: JOB_ID })),
  jobOwner: req(str({ pattern: /^[0-9]{12}$/ })),
  profileName: req(str({ maxLength: 64 })),
  profileVersion: req(str({ maxLength: 10 })),
  status: req(str({ maxLength: 64 })),
  revocationRecord: opt(struct({})),
  source: req(struct({ s3: req(struct({ ...ObjectLocation, version: req(str({ maxLength: 1024 })) })) })),
  signedObject: opt(struct({ s3: req(struct(ObjectLocation)) })),
});

/** Only the AWS Signer job read is needed on the deployment trust path. */
export function signingJobReader(opts: ServiceOptions) {
  const client = restJsonClient(clientOptions("signer", opts));
  return async (jobId: string) => {
    const id = checkPattern(jobId, JOB_ID, "signing job ID");
    const { value } = await client.call(
      "DescribeSigningJob",
      { method: "GET", path: restPath("/signing-jobs/{id}", { id }) },
      Job,
    );
    return value;
  };
}

export type SigningJob = Awaited<ReturnType<ReturnType<typeof signingJobReader>>>;
