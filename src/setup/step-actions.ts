import type { AwsActionPair } from "../install/aws-call.js";

export const SIGNING_ACTIONS = [
  ["signer", "StartSigningJob"],
  ["signer", "DescribeSigningJob"],
  ["s3", "GetObject"],
  ["s3", "HeadObject"],
  ["s3", "ListObjectVersions"],
  ["s3", "PutObject"],
] as const satisfies readonly AwsActionPair[];

export const PAIRING_ACTIONS = [
  ...SIGNING_ACTIONS,
  ["cloudformation", "DescribeStacks"],
  ["lambda", "InvokeFunction"],
] as const satisfies readonly AwsActionPair[];

export const CLOSE_ACTIONS = [
  ["cloudformation", "DescribeStacks"],
  ["lambda", "InvokeFunction"],
] as const satisfies readonly AwsActionPair[];

export const EKS_READER_ACTIONS = [
  ["cloudformation", "DescribeStacks"],
  ["cloudformation", "GetTemplate"],
  ["s3", "HeadObject"],
  ["s3", "GetObject"],
  ["s3", "ListObjectVersions"],
  ["s3", "PutObject"],
] as const satisfies readonly AwsActionPair[];

export const actionNames = (pairs: readonly AwsActionPair[]): readonly string[] =>
  pairs.map(([service, action]) => `${service}:${action}`);
