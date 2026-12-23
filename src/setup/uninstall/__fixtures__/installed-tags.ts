// Sanitized reconstruction of uninstall tag rows for independent tag comparison. Synthetic IDs only.
// The original product observation was 22 unexpected / 26 left. Its exact membership is not available here.
// The later independent inventory had 27 rows: the 22 below, three kept buckets and two keys. The existing
// estate supplies kept buckets and the pending key. Do not call this reconstruction the original live snapshot.
export const ORIGINAL_OBSERVATION = { left: 26, stray: 22 };
export const LATER_OBSERVATION = { total: 27, historical: 22, buckets: 3, keys: 2 };
const base = "arn:aws:ec2:us-east-1:111111111111:";
export const HISTORICAL_TAGS = [
  ...Array.from({ length: 16 }, (_, n) => `${base}vpc-endpoint/vpce-${(n + 1).toString(16).padStart(17, "0")}`),
  `${base}volume/vol-00000000000000001`,
  `${base}volume/vol-00000000000000002`,
  `${base}network-interface/eni-00000000000000001`,
  `${base}instance/i-00000000000000001`,
  "arn:aws:cognito-idp:us-east-1:111111111111:userpool/us-east-1_Example",
  "arn:aws:signer:us-east-1:111111111111:/signing-profiles/wardensec_example",
];
