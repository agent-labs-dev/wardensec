import type { Page } from "../protocol.js";

export interface AccessEntry {
  readonly principalArn: string;
  readonly accessEntryArn: string;
  readonly kubernetesGroups: readonly string[];
  readonly username: string | null;
  readonly type: string | null;
  readonly createdAt: Date | null;
  readonly modifiedAt: Date | null;
  readonly tags: Readonly<Record<string, string>>;
}

export interface AssociatedAccessPolicy {
  readonly policyArn: string;
  readonly scopeType: "cluster" | "namespace";
  readonly namespaces: readonly string[];
  readonly associatedAt: Date | null;
  readonly modifiedAt: Date | null;
}

export interface EksReaderWriter {
  createReaderAccessEntry(clusterName: string, principalArn: string, installId: string): Promise<AccessEntry>;
}

export interface EksAccessReader {
  describeAccessEntry(cluster: string, principalArn: string): Promise<AccessEntry>;
  listAssociatedAccessPolicies(
    cluster: string,
    principalArn: string,
    token: string | null,
  ): Promise<Page<AssociatedAccessPolicy>>;
}
