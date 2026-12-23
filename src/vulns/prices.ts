// The AWS list prices the vulnerability rules quote (7): the EKS control plane in standard and extended support (V-048
// EKS_SUPPORT), and Amazon Inspector per resource (V-050's fixes).
/** Hours in a billing month, as src/setup/cost.ts counts them (a test holds the two equal). */
export const HOURS_PER_MONTH = 730;

export const VULN_PRICES = {
  // EKS control plane, per cluster hour: standard support, and the price once a version is in extended support.
  eksStandardSupportHour: 0.1,
  eksExtendedSupportHour: 0.6,
  // Amazon Inspector: per EC2 instance a month, per container image for its first scan and for each rescan, per Lambda
  // function a month, and the further per-function month code scanning adds.
  inspectorEc2InstanceMonth: 1.26,
  inspectorEcrImageFirstScan: 0.09,
  inspectorEcrImageRescan: 0.01,
  inspectorLambdaFunctionMonth: 0.3,
  inspectorLambdaCodeFunctionMonth: 0.9,
  // Amazon ECR storage per GB a month: what an image pulled through a pull-through cache costs to keep.
  ecrStorageGbMonth: 0.1,
} as const;
