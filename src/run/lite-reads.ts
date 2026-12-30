import { type LiteBinding, sdkRead } from "../aws/lite.js";
import { accountClient } from "../awslite/svc/account.js";
import { type AcmClient, acmClient } from "../awslite/svc/acm.js";
import {
  type ApiGatewayClient,
  type ApiGatewayV2Client,
  apiGatewayClient,
  apiGatewayV2Client,
} from "../awslite/svc/apigateway.js";
import { type BackupClient, backupClient } from "../awslite/svc/backup.js";
import { type CloudHsmClient, cloudHsmClient } from "../awslite/svc/cloudhsm.js";
import { type CodeBuildClient, codeBuildClient } from "../awslite/svc/codebuild.js";
import { type CognitoPoolClient, cognitoPoolClient } from "../awslite/svc/cognito-pools.js";
import { type ConfigClient, configClient } from "../awslite/svc/config.js";
import { type ClassicElbClient, classicElbClient } from "../awslite/svc/elb-classic.js";
import { type ElbV2Client, elbV2Client } from "../awslite/svc/elbv2.js";
import { type RolesAnywhereClient, rolesAnywhereClient } from "../awslite/svc/rolesanywhere.js";
import { type SqsClient, sqsClient } from "../awslite/svc/sqs.js";
import { type SsoAdminClient, ssoAdminClient } from "../awslite/svc/sso-admin.js";
import type { AccountContactReads } from "../collectors/aws/account-contacts.js";
import type { ApiGatewayReads } from "../collectors/aws/apigateway.js";
import type { CicdReads } from "../collectors/aws/cicd-identity.js";
import type { CloudHsmReads } from "../collectors/aws/cloudhsm.js";
import type { CognitoReads } from "../collectors/aws/cognito-pools.js";
import type { ConfigReads } from "../collectors/aws/config.js";
import type { ElbReads } from "../collectors/aws/elb.js";
import type { IdentityCenterReads } from "../collectors/aws/identity-center.js";
import type { ResourcePolicyReads } from "../collectors/aws/resource-policies.js";
import { scanReadPass } from "./scan-read.js";

// The identity-center collector's reads over the run's awslite clients (open item). A transport deadline is a request
// timeout, never an abort: an AbortError means the run's step deadline (run/collect.ts isAbort) and must not be
// borrowed by one slow request.

const PRESENT = "present";

const opt = <T>(v: T | null): T | undefined => (v === null ? undefined : v);

function defined(o: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));
}

const tokenOf = (t: string | undefined): string | null => (t === undefined || t === "" ? null : t);

export function identityCenterReadsFrom(
  sso: SsoAdminClient,
  anywhere: RolesAnywhereClient,
  ready: () => Promise<void>,
): IdentityCenterReads {
  const call = <T>(f: () => Promise<T>) => readyCall(ready, f);
  return {
    listInstances: (token) =>
      call(async () => {
        const p = await scanReadPass("aws_collector", () => sso.listInstances(tokenOf(token)));
        return defined({
          Instances: p.items.map((i) =>
            defined({ InstanceArn: i.instanceArn, OwnerAccountId: opt(i.ownerAccountId), Status: opt(i.status) }),
          ),
          NextToken: opt(p.next),
        });
      }),
    listPermissionSets: (instance, token) =>
      call(async () => {
        const p = await scanReadPass("aws_collector", () => sso.listPermissionSets(instance, tokenOf(token)));
        return defined({ PermissionSets: [...p.items], NextToken: opt(p.next) });
      }),
    describePermissionSet: (instance, set) =>
      call(async () => {
        const ps = await scanReadPass("aws_collector", () => sso.describePermissionSet(instance, set));
        if (ps === null) return {};
        return {
          PermissionSet: defined({
            Name: opt(ps.name),
            PermissionSetArn: ps.permissionSetArn,
            SessionDuration: opt(ps.sessionDuration),
            RelayState: ps.hasRelayState ? PRESENT : undefined,
          }),
        };
      }),
    listManagedPolicies: (instance, set, token) =>
      call(async () => {
        const p = await scanReadPass("aws_collector", () =>
          sso.listManagedPoliciesInPermissionSet(instance, set, tokenOf(token)),
        );
        return defined({ AttachedManagedPolicies: p.items.map((Arn) => ({ Arn })), NextToken: opt(p.next) });
      }),
    listCustomerManagedPolicies: (instance, set, token) =>
      call(async () => {
        const p = await scanReadPass("aws_collector", () =>
          sso.listCustomerManagedPolicyReferencesInPermissionSet(instance, set, tokenOf(token)),
        );
        return defined({ CustomerManagedPolicyReferences: p.items.map(() => ({})), NextToken: opt(p.next) });
      }),
    getInlinePolicy: (instance, set) =>
      call(async () =>
        defined({
          InlinePolicy: opt(
            await scanReadPass("aws_collector", () => sso.getInlinePolicyForPermissionSet(instance, set)),
          ),
        }),
      ),
    listAccountsForPermissionSet: (instance, set, token) =>
      call(async () => {
        const p = await scanReadPass("aws_collector", () =>
          sso.listAccountsForProvisionedPermissionSet(instance, set, tokenOf(token)),
        );
        return defined({ AccountIds: [...p.items], NextToken: opt(p.next) });
      }),
    listAccountAssignments: (instance, account, set, token) =>
      call(async () => {
        const p = await scanReadPass("aws_collector", () =>
          sso.listAccountAssignments(instance, account, set, tokenOf(token)),
        );
        return defined({
          AccountAssignments: p.items.map((a) =>
            defined({
              AccountId: opt(a.accountId),
              PermissionSetArn: opt(a.permissionSetArn),
              PrincipalId: opt(a.principalId),
              PrincipalType: opt(a.principalType),
            }),
          ),
          NextToken: opt(p.next),
        });
      }),
    listTrustAnchors: (token) =>
      call(async () => {
        const p = await scanReadPass("aws_collector", () => anywhere.listTrustAnchors(tokenOf(token)));
        return defined({
          trustAnchors: p.items.map((a) =>
            defined({
              trustAnchorArn: a.trustAnchorArn,
              name: opt(a.name),
              enabled: opt(a.enabled),
              source: a.sourceType === null ? undefined : { sourceType: a.sourceType },
            }),
          ),
          nextToken: opt(p.next),
        });
      }),
    listProfiles: (token) =>
      call(async () => {
        const p = await scanReadPass("aws_collector", () => anywhere.listProfiles(tokenOf(token)));
        return defined({
          profiles: p.items.map((x) =>
            defined({
              profileArn: x.profileArn,
              name: opt(x.name),
              enabled: opt(x.enabled),
              roleArns: [...x.roleArns],
              durationSeconds: opt(x.durationSeconds),
              requireInstanceProperties: opt(x.requireInstanceProperties),
              sessionPolicy: x.hasSessionPolicy ? PRESENT : undefined,
              managedPolicyArns: [...x.managedPolicyArns],
            }),
          ),
          nextToken: opt(p.next),
        });
      }),
  };
}

// The collector's reads for one account and region, over one awslite binding.
export function identityCenterReadsFor(binding: LiteBinding, region: string): IdentityCenterReads {
  const options = binding.options(region);
  return identityCenterReadsFrom(ssoAdminClient(options), rolesAnywhereClient(options), () => binding.ready());
}

// ----: AWS Config and the SQS and Backup resource-policy reads over awslite ----

function readyCall<T>(ready: () => Promise<void>, f: () => Promise<T>): Promise<T> {
  return sdkRead(f, ready);
}

// The config collector's three reads, in the SDK's answer shape (collectors/aws/config.ts parses and projects them).
export function configReadsFrom(client: ConfigClient, ready: () => Promise<void>): ConfigReads {
  return {
    recorders: () =>
      readyCall(ready, async () => ({
        ConfigurationRecorders: (
          await scanReadPass("aws_collector", () => client.describeConfigurationRecorders())
        ).map((r) =>
          defined({
            name: opt(r.name),
            roleARN: opt(r.roleARN),
            recordingGroup: defined({
              allSupported: opt(r.allSupported),
              includeGlobalResourceTypes: opt(r.includeGlobalResourceTypes),
              resourceTypes: opt(r.resourceTypes === null ? null : [...r.resourceTypes]),
              exclusionByResourceTypes:
                r.excludedResourceTypes === null ? undefined : { resourceTypes: [...r.excludedResourceTypes] },
              recordingStrategy: r.useOnly === null ? undefined : { useOnly: r.useOnly },
            }),
            recordingMode: r.recordingFrequency === null ? undefined : { recordingFrequency: r.recordingFrequency },
          }),
        ),
      })),
    status: () =>
      readyCall(ready, async () => ({
        ConfigurationRecordersStatus: (
          await scanReadPass("aws_collector", () => client.describeConfigurationRecorderStatus())
        ).map((s) =>
          defined({
            name: opt(s.name),
            recording: opt(s.recording),
            lastStatus: opt(s.lastStatus),
            lastErrorCode: opt(s.lastErrorCode),
            lastStartTime: opt(s.lastStartTime),
            lastStopTime: opt(s.lastStopTime),
            lastStatusChangeTime: opt(s.lastStatusChangeTime),
          }),
        ),
      })),
    delivery: () =>
      readyCall(ready, async () => ({
        DeliveryChannels: (await scanReadPass("aws_collector", () => client.describeDeliveryChannels())).map((c) =>
          defined({
            name: opt(c.name),
            s3BucketName: opt(c.s3BucketName),
            s3KmsKeyArn: opt(c.s3KmsKeyArn),
            snsTopicARN: opt(c.snsTopicARN),
            configSnapshotDeliveryProperties:
              c.deliveryFrequency === null ? undefined : { deliveryFrequency: c.deliveryFrequency },
          }),
        ),
      })),
  };
}

export function configReadsFor(binding: LiteBinding, region: string): ConfigReads {
  return configReadsFrom(configClient(binding.options(region)), () => binding.ready());
}

// SQS: ListQueues and the one attribute the collector reads (the access policy), in the SDK's answer shape.
export function sqsPolicyReadsFrom(client: SqsClient, ready: () => Promise<void>): ResourcePolicyReads {
  return {
    list: (token) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => client.listQueues(tokenOf(token)));
        return defined({ QueueUrls: [...p.items], NextToken: opt(p.next) });
      }),
    policy: (url) =>
      readyCall(ready, async () => {
        const policy = await scanReadPass("aws_collector", () => client.getQueuePolicy(url));
        return { Attributes: policy === null ? {} : { Policy: policy } };
      }),
  };
}

// AWS Backup: the vault listing and each vault's access policy, in the SDK's answer shape.
export function backupPolicyReadsFrom(client: BackupClient, ready: () => Promise<void>): ResourcePolicyReads {
  return {
    list: (token) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => client.listBackupVaults(tokenOf(token)));
        return defined({
          BackupVaultList: p.items.map((v) =>
            defined({
              BackupVaultName: v.backupVaultName,
              BackupVaultArn: v.backupVaultArn,
              Locked: opt(v.locked),
            }),
          ),
          NextToken: opt(p.next),
        });
      }),
    policy: (name) =>
      readyCall(ready, async () => {
        const policy = await scanReadPass("aws_collector", () => client.getBackupVaultAccessPolicy(name));
        return policy === null ? {} : { Policy: policy };
      }),
  };
}

// The SQS or Backup policy reads for one account and region, over one awslite binding; null for any other service.
export function litePolicyReadsFor(
  service: "sqs" | "backup",
  binding: LiteBinding,
  region: string,
): ResourcePolicyReads {
  const options = binding.options(region);
  const ready = () => binding.ready();
  return service === "sqs"
    ? sqsPolicyReadsFrom(sqsClient(options), ready)
    : backupPolicyReadsFrom(backupClient(options), ready);
}

// ----: CodeBuild over awslite ----

// The cicd-identity collector's three reads, in the SDK's answer shape (collectors/aws/cicd-identity.ts parses and
// reduces them). A buildspec's text never comes back from the client: an inline one is a single marker line break.
export function cicdReadsFrom(client: CodeBuildClient, ready: () => Promise<void>): CicdReads {
  return {
    listProjects: (token) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => client.listProjects(tokenOf(token)));
        return defined({ projects: [...p.items], nextToken: opt(p.next) });
      }),
    batchGetProjects: (names) =>
      readyCall(ready, async () => {
        const batch = await scanReadPass("aws_collector", () => client.batchGetProjects(names));
        const projects = batch.projects.map((p) =>
          defined({
            name: opt(p.name),
            arn: opt(p.arn),
            serviceRole: opt(p.serviceRole),
            source:
              p.sourceType === null && p.buildspecInline === null && p.sourceAuthType === null
                ? undefined
                : defined({
                    type: opt(p.sourceType),
                    buildspec: p.buildspecInline === null ? undefined : p.buildspecInline ? "inline\n" : "",
                    auth: p.sourceAuthType === null ? undefined : { type: p.sourceAuthType },
                  }),
            environment: defined({
              type: opt(p.environmentType),
              image: opt(p.image),
              privilegedMode: opt(p.privilegedMode),
              environmentVariables: p.environmentVariables.map((v) =>
                defined({ name: opt(v.name), type: opt(v.type) }),
              ),
            }),
            projectVisibility: opt(p.projectVisibility),
            badge: p.badgeEnabled === null ? undefined : { badgeEnabled: p.badgeEnabled },
            webhook:
              p.webhookFilterGroups === null
                ? undefined
                : {
                    filterGroups: p.webhookFilterGroups.map((g) =>
                      g.map((f) =>
                        defined({
                          type: opt(f.type),
                          pattern: opt(f.pattern),
                          excludeMatchedPattern: opt(f.excludeMatchedPattern),
                        }),
                      ),
                    ),
                  },
          }),
        );
        return { projects, projectsNotFound: batch.projectsNotFound };
      }),
    listSourceCredentials: () =>
      readyCall(ready, async () => ({
        sourceCredentialsInfos: (await scanReadPass("aws_collector", () => client.listSourceCredentials())).map((c) =>
          defined({ arn: opt(c.arn), serverType: opt(c.serverType), authType: opt(c.authType) }),
        ),
      })),
  };
}

export function cicdReadsFor(binding: LiteBinding, region: string): CicdReads {
  return cicdReadsFrom(codeBuildClient(binding.options(region)), () => binding.ready());
}

// ----: Cognito user pools, CloudHSM and the account's security contact over awslite ----

// The cognito collector's four reads, in the SDK's answer shape (collectors/aws/cognito-pools.ts parses and projects
// them). A client's secret never comes back from the client: it is a marker that says one is set.
export function cognitoReadsFrom(client: CognitoPoolClient, ready: () => Promise<void>): CognitoReads {
  return {
    listUserPools: (token) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => client.listUserPools(tokenOf(token)));
        return defined({ UserPools: p.items.map((x) => ({ Id: x.id })), NextToken: opt(p.next) });
      }),
    describeUserPool: (poolId) =>
      readyCall(ready, async () => {
        const u = await scanReadPass("aws_collector", () => client.describeUserPool(poolId));
        const pw = u.passwordPolicy;
        return {
          UserPool: defined({
            Id: opt(u.id),
            Name: opt(u.name),
            Arn: opt(u.arn),
            MfaConfiguration: opt(u.mfaConfiguration),
            DeletionProtection: opt(u.deletionProtection),
            AutoVerifiedAttributes: [...u.autoVerifiedAttributes],
            AdminCreateUserConfig:
              u.allowAdminCreateUserOnly === null
                ? undefined
                : { AllowAdminCreateUserOnly: u.allowAdminCreateUserOnly },
            Policies:
              pw === null
                ? undefined
                : {
                    PasswordPolicy: defined({
                      MinimumLength: opt(pw.minimumLength),
                      RequireUppercase: opt(pw.requireUppercase),
                      RequireLowercase: opt(pw.requireLowercase),
                      RequireNumbers: opt(pw.requireNumbers),
                      RequireSymbols: opt(pw.requireSymbols),
                    }),
                  },
          }),
        };
      }),
    listUserPoolClients: (poolId, token) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => client.listUserPoolClients(poolId, tokenOf(token)));
        return defined({ UserPoolClients: p.items.map((id) => ({ ClientId: id })), NextToken: opt(p.next) });
      }),
    describeUserPoolClient: (poolId, clientId) =>
      readyCall(ready, async () => {
        const c = await scanReadPass("aws_collector", () => client.describeUserPoolClient(poolId, clientId));
        return {
          UserPoolClient: defined({
            ClientSecret: c.secretSet ? PRESENT : undefined,
            ExplicitAuthFlows: [...c.explicitAuthFlows],
            PreventUserExistenceErrors: opt(c.preventUserExistenceErrors),
          }),
        };
      }),
  };
}

export function cognitoReadsFor(binding: LiteBinding, region: string): CognitoReads {
  return cognitoReadsFrom(cognitoPoolClient(binding.options(region)), () => binding.ready());
}

// CloudHSM DescribeClusters in the SDK's answer shape; the collector projects it.
export function cloudHsmReadsFrom(client: CloudHsmClient, ready: () => Promise<void>): CloudHsmReads {
  return {
    describeClusters: (token) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => client.describeClusters(tokenOf(token)));
        return defined({
          Clusters: p.items.map((c) =>
            defined({
              ClusterId: opt(c.clusterId),
              State: opt(c.state),
              HsmType: opt(c.hsmType),
              Mode: opt(c.mode),
              NetworkType: opt(c.networkType),
              SourceBackupId: opt(c.sourceBackupId),
              BackupRetentionPolicy:
                c.backupRetention === null
                  ? undefined
                  : defined({ Type: opt(c.backupRetention.type), Value: opt(c.backupRetention.value) }),
              Hsms: c.hsmStates.map((state) => defined({ State: opt(state) })),
            }),
          ),
          NextToken: opt(p.next),
        });
      }),
  };
}

export function cloudHsmReadsFor(binding: LiteBinding, region: string): CloudHsmReads {
  return cloudHsmReadsFrom(cloudHsmClient(binding.options(region)), () => binding.ready());
}

// The security contact: an AlternateContact marker when one is registered, nothing when AWS holds none.
export function accountContactReadsFor(binding: LiteBinding, region: string): AccountContactReads {
  const client = accountClient(binding.options(region));
  return {
    alternateContact: (type) =>
      readyCall(binding.ready.bind(binding), async () =>
        (await scanReadPass("aws_collector", () => client.getAlternateContact(type)))
          ? { AlternateContact: { AlternateContactType: type } }
          : {},
      ),
  };
}

// ----: load balancers and API Gateway stages over awslite ----

// The elb collector's four reads, in the SDK's answer shape (collectors/aws/elb.ts parses and projects them).
export function elbReadsFrom(
  client: ElbV2Client,
  ready: () => Promise<void>,
  acm?: AcmClient,
  classic?: Pick<ClassicElbClient, "describeLoadBalancers">,
): ElbReads {
  return {
    ...(classic === undefined
      ? {}
      : {
          describeClassicLoadBalancers: (marker?: string) =>
            readyCall(ready, async () => {
              const p = await scanReadPass("aws_collector", () => classic.describeLoadBalancers(tokenOf(marker)));
              return defined({
                LoadBalancerDescriptions: p.items.map((b) => ({ LoadBalancerName: b.LoadBalancerName })),
                NextMarker: opt(p.next),
              });
            }),
        }),
    ...(acm === undefined
      ? {}
      : {
          describeCertificate: (certificateArn: string) =>
            readyCall(ready, async () => {
              const c = await scanReadPass("aws_collector", () => acm.describeCertificate(certificateArn));
              return defined({ keyAlgorithm: opt(c.keyAlgorithm), notAfter: opt(c.notAfter) });
            }),
        }),
    describeLoadBalancers: (marker) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => client.describeLoadBalancers(tokenOf(marker)));
        return defined({
          LoadBalancers: p.items.map((l) =>
            defined({
              LoadBalancerArn: l.arn,
              Type: opt(l.type),
              Scheme: opt(l.scheme),
              State: l.state === null ? undefined : { Code: l.state },
              SecurityGroups: [...l.securityGroups],
              DNSName: l.dnsName,
              VpcId: l.vpcId,
              IpAddressType: l.ipAddressType,
            }),
          ),
          NextMarker: opt(p.next),
        });
      }),
    describeListeners: (loadBalancerArn, marker) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => client.describeListeners(loadBalancerArn, tokenOf(marker)));
        return defined({
          Listeners: p.items.map((l) =>
            defined({
              ListenerArn: l.arn,
              SslPolicy: l.sslPolicy,
              Certificates: l.certificateArns?.map((CertificateArn) => ({ CertificateArn })),
              LoadBalancerArn: l.loadBalancerArn,
              Port: opt(l.port),
              Protocol: opt(l.protocol),
              TargetGroupArn: l.targetGroupArn,
            }),
          ),
          NextMarker: opt(p.next),
        });
      }),
    describeTargetGroups: (marker) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => client.describeTargetGroups(tokenOf(marker)));
        return defined({
          TargetGroups: p.items.map((g) =>
            defined({
              TargetGroupArn: g.arn,
              TargetType: opt(g.targetType),
              LoadBalancerArns: [...g.loadBalancerArns],
              Protocol: g.protocol,
              VpcId: g.vpcId,
            }),
          ),
          NextMarker: opt(p.next),
        });
      }),
    describeTargetHealth: (targetGroupArn) =>
      readyCall(ready, async () => ({
        TargetHealthDescriptions: (
          await scanReadPass("aws_collector", () => client.describeTargetHealth(targetGroupArn))
        ).map((t) =>
          defined({
            Target: defined({ Id: t.id, Port: t.port }),
            TargetHealth: t.state === null ? undefined : { State: t.state },
          }),
        ),
      })),
    describeTargetGroupClientIp: (arn) =>
      readyCall(ready, () => scanReadPass("aws_collector", () => client.describeTargetGroupClientIp(arn))),
  };
}

export function elbReadsFor(binding: LiteBinding, region: string): ElbReads {
  return elbReadsFrom(
    elbV2Client(binding.options(region)),
    () => binding.ready(),
    acmClient(binding.options(region)),
    classicElbClient(binding.options(region)),
  );
}

// The apigateway collector's reads: REST APIs (v1) and HTTP APIs (v2) in the SDK's answer shapes.
export function apiGatewayReadsFrom(
  rest: ApiGatewayClient,
  http: ApiGatewayV2Client,
  ready: () => Promise<void>,
): ApiGatewayReads {
  return {
    restApis: (position) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => rest.getRestApis(tokenOf(position)));
        return defined({
          item: p.items.map((a) =>
            defined({
              id: a.id,
              endpointConfiguration: { types: [...a.endpointTypes] },
              securityPolicy: a.securityPolicy,
              disableExecuteApiEndpoint: opt(a.executeApiDisabled),
            }),
          ),
          position: opt(p.next),
        });
      }),
    restStages: (apiId) =>
      readyCall(ready, async () => ({
        item: (await scanReadPass("aws_collector", () => rest.getStages(apiId))).map((stageName) => ({ stageName })),
      })),
    restResources: (apiId, position) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => rest.getResources(apiId, tokenOf(position)));
        return defined({
          item: p.items.map((r) => ({ id: r.id, resourceMethods: Object.fromEntries(r.methods.map((m) => [m, {}])) })),
          position: opt(p.next),
        });
      }),
    restMethod: (apiId, resourceId, method) =>
      readyCall(ready, async () => {
        const m = await scanReadPass("aws_collector", () => rest.getMethod(apiId, resourceId, method));
        return defined({
          authorizationType: opt(m.authorizationType),
          methodIntegration: defined({
            type: opt(m.integrationType),
            uri: opt(m.integrationUri),
            connectionType: opt(m.connectionType),
            integrationTarget: m.integrationTarget,
          }),
        });
      }),
    httpApis: (token) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => http.getApis(tokenOf(token)));
        return defined({
          Items: p.items.map((a) =>
            defined({
              ApiId: a.id,
              ProtocolType: opt(a.protocolType),
              DisableExecuteApiEndpoint: opt(a.executeApiDisabled),
            }),
          ),
          NextToken: opt(p.next),
        });
      }),
    httpStages: (apiId, token) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => http.getStages(apiId, tokenOf(token)));
        return defined({ Items: p.items.map((StageName) => ({ StageName })), NextToken: opt(p.next) });
      }),
    httpRoutes: (apiId, token) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => http.getRoutes(apiId, tokenOf(token)));
        return defined({
          Items: p.items.map((r) => defined({ AuthorizationType: opt(r.authorizationType), Target: opt(r.target) })),
          NextToken: opt(p.next),
        });
      }),
    httpIntegrations: (apiId, token) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => http.getIntegrations(apiId, tokenOf(token)));
        return defined({
          Items: p.items.map((i) => defined({ IntegrationId: i.id, IntegrationUri: opt(i.uri) })),
          NextToken: opt(p.next),
        });
      }),
    restDomainNames: (position) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => rest.getDomainNames(tokenOf(position)));
        return defined({
          item: p.items.map((d) =>
            defined({
              domainName: d.domainName,
              securityPolicy: opt(d.securityPolicy),
              regionalCertificateArn: opt(d.certificateArn),
              endpointConfiguration: { types: [...d.endpointTypes] },
            }),
          ),
          position: opt(p.next),
        });
      }),
    restBasePathMappings: (domainName, position) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => rest.getBasePathMappings(domainName, tokenOf(position)));
        return defined({ item: p.items.map((restApiId) => ({ restApiId })), position: opt(p.next) });
      }),
    httpDomainNames: (token) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => http.getDomainNames(tokenOf(token)));
        return defined({
          items: p.items.map((d) => ({
            domainName: d.domainName,
            domainNameConfigurations: [
              defined({
                certificateArn: opt(d.certificateArn),
                endpointType: opt(d.endpointType),
                securityPolicy: opt(d.securityPolicy),
              }),
            ],
          })),
          nextToken: opt(p.next),
        });
      }),
    httpApiMappings: (domainName, token) =>
      readyCall(ready, async () => {
        const p = await scanReadPass("aws_collector", () => http.getApiMappings(domainName, tokenOf(token)));
        return defined({ items: p.items.map((apiId) => ({ apiId })), nextToken: opt(p.next) });
      }),
  };
}

export function apiGatewayReadsFor(binding: LiteBinding, region: string): ApiGatewayReads {
  const options = binding.options(region);
  return apiGatewayReadsFrom(apiGatewayClient(options), apiGatewayV2Client(options), () => binding.ready());
}
