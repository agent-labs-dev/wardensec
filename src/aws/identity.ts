import { AssumeRoleCommand, GetCallerIdentityCommand } from "@aws-sdk/client-sts";
import { ConfigInvalidError, SecretMissingError, WardenError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { type AccountId, IsoDateTime, type Region, type RunId, type Token } from "../model/primitives.js";
import type { ReceiptReason } from "../model/receipt.js";
import { errorInfo } from "../obs/errors.js";
import { isoTime, logId } from "../obs/fields.js";
import type { ObsLog } from "../obs/log.js";
import { untrusted } from "../obs/untrusted.js";
import {
  type ClientFactory,
  type ClientScope,
  type CredentialProvider,
  classifyError,
  isCredentialsMissing,
} from "./clients.js";
import { detectIdentityMode, type IdentityMode } from "./identity-mode.js";
import { type Clock, Semaphore, systemClock } from "./ratelimit.js";

// Hub credentials use the SDK default provider chain. Environment classification is diagnostic only;
// GetCallerIdentity, configured scope and the existing readiness checks remain authoritative.
export { detectIdentityMode, type IdentityMode } from "./identity-mode.js";

export interface CallerArn {
  partition: string;
  service: "sts" | "iam";
  account: AccountId;
  // "assumed-role" | "user" | "role" | "root" | "federated-user"
  type: string;
  name: string;
  session_name?: string;
}

// arn:<p>:sts::<acct>:assumed-role/<role>/<session> | arn:<p>:iam::<acct>:user/<path>/<name> | ...:root
export function parseCallerArn(arn: string): CallerArn | null {
  const m = /^arn:([a-z-]+):(sts|iam)::([0-9]{12}):(.+)$/.exec(arn);
  if (m === null) return null;
  const [, partition, service, account, resource] = m;
  if (partition === undefined || service === undefined || account === undefined || resource === undefined) return null;
  if (resource === "root") return { partition, service: service as "sts" | "iam", account, type: "root", name: "root" };
  const parts = resource.split("/");
  const type = parts[0] ?? "";
  if (type === "" || parts.length < 2) return null;
  if (type === "assumed-role") {
    const name = parts[1] ?? "";
    const session = parts[2];
    if (name === "" || session === undefined || session === "") return null;
    return { partition, service: service as "sts" | "iam", account, type, name, session_name: session };
  }
  const name = parts[parts.length - 1] ?? "";
  if (name === "") return null;
  return { partition, service: service as "sts" | "iam", account, type, name };
}

export function spokeRoleArn(partition: string, account: AccountId, roleName: string): string {
  return `arn:${partition}:iam::${account}:role/${roleName}`;
}

export function hubRoleArn(caller: CallerArn): string | null {
  if (caller.type !== "assumed-role" && caller.type !== "role") return null;
  return `arn:${caller.partition}:iam::${caller.account}:role/${caller.name}`;
}

export interface SessionNames {
  role_session_name: string;
  source_identity: string;
}

export function sessionNames(runId: RunId): SessionNames {
  return { role_session_name: `wardensec-${runId}`, source_identity: `wardensec-run-${runId}` };
}

export interface HubSession {
  kind: "hub";
  account: AccountId;
  partition: string;
  arn: string;
  // The hub role ARN when the caller is an assumed role; null for a user/root caller (dev only).
  role_arn: string | null;
  // Assigned by the credential provider, recorded for C1h/; never chosen.
  session_name: string;
  identity_mode: IdentityMode;
  sts_region: Region;
  // undefined: SDK default provider chain.
  credentials: undefined;
}

export interface SpokeSession {
  kind: "spoke";
  status: "OK";
  account: AccountId;
  role_arn: string;
  session_name: string;
  source_identity: string;
  assumed_role_arn: string | null;
  assumed_at: IsoDateTime;
  expires: IsoDateTime;
  credentials: CredentialProvider;
}

export interface SpokeFailure {
  kind: "spoke";
  status: "FAILED";
  account: AccountId;
  role_arn: string;
  reason: ReceiptReason;
  error_code: Token;
  http_status: number | undefined;
}

export type SpokeResult = SpokeSession | SpokeFailure;

export interface AccountSession {
  account: AccountId;
  kind: "hub" | "spoke";
  credentials: CredentialProvider | undefined;
}

export interface BrokerOptions {
  runId: RunId;
  partition: string;
  stsRegion: Region;
  spokeRoleName: string;
  externalId?: string;
  // Per-account ExternalId override (config accounts[].external_id_ref); falls back to externalId.
  externalIdFor?: (account: AccountId) => string | undefined;
  clients: ClientFactory;
  log: ObsLog;
  clock?: Clock;
  env?: Readonly<Record<string, string | undefined>>;
  // Spoke sessions are role-chained, so <=1 h; 59 min leaves headroom for the refresh skew.
  sessionSeconds?: number;
  refreshSkewSeconds?: number;
  parallel?: number;
}

export const SPOKE_SESSION_SECONDS = 3540;
export const REFRESH_SKEW_SECONDS = 300;
export const SPOKE_PARALLELISM = 4;

interface RawCredentials {
  AccessKeyId?: string;
  SecretAccessKey?: string;
  SessionToken?: string;
  Expiration?: Date;
}

export class CredentialBroker {
  private hubSession: HubSession | null = null;
  private readonly spokeSessions = new Map<AccountId, SpokeResult>();
  private readonly inFlight = new Map<AccountId, Promise<SpokeResult>>();
  private readonly log: ObsLog;
  private readonly clock: Clock;
  private readonly names: SessionNames;
  private readonly sessionSeconds: number;
  private readonly refreshSkewMs: number;
  private readonly parallel: number;

  constructor(private readonly options: BrokerOptions) {
    this.log = options.log.child({ module: "aws.identity" });
    this.clock = options.clock ?? systemClock;
    this.names = sessionNames(options.runId);
    this.sessionSeconds = options.sessionSeconds ?? SPOKE_SESSION_SECONDS;
    this.refreshSkewMs = (options.refreshSkewSeconds ?? REFRESH_SKEW_SECONDS) * 1000;
    this.parallel = options.parallel ?? SPOKE_PARALLELISM;
  }

  get sessionNames(): SessionNames {
    return this.names;
  }

  // GetCallerIdentity under the default chain.
  async hub(signal?: AbortSignal): Promise<HubSession> {
    if (this.hubSession !== null) return this.hubSession;
    signal?.throwIfAborted();
    const sts = this.options.clients.client("sts", { region: this.options.stsRegion });
    let arn: string;
    try {
      const out = await sts.send(
        new GetCallerIdentityCommand({}),
        signal === undefined ? undefined : { abortSignal: signal },
      );
      arn = out.Arn ?? "";
    } catch (e) {
      if (signal?.aborted) throw e;
      if (isCredentialsMissing(e)) {
        throw new SecretMissingError("aws-credentials", "no AWS credentials resolvable for the hub session");
      }
      const c = classifyError(e);
      throw new WardenError("HUB_IDENTITY_FAILED", ExitCode.FAILED, `sts:GetCallerIdentity failed: ${c.code}`, {
        cause: e,
      });
    }
    const caller = parseCallerArn(arn);
    if (caller === null) {
      throw new WardenError(
        "HUB_IDENTITY_UNPARSEABLE",
        ExitCode.FAILED,
        "sts:GetCallerIdentity returned an unexpected ARN",
      );
    }
    if (caller.partition !== this.options.partition) {
      throw new ConfigInvalidError("PARTITION_UNSUPPORTED", "sts:GetCallerIdentity", [
        { path: "partition", message: `caller partition ${caller.partition} != configured ${this.options.partition}` },
      ]);
    }
    const identityMode = detectIdentityMode(this.options.env ?? process.env);
    this.hubSession = {
      kind: "hub",
      account: caller.account,
      partition: caller.partition,
      arn,
      role_arn: hubRoleArn(caller),
      session_name: caller.session_name ?? caller.name,
      identity_mode: identityMode,
      sts_region: this.options.stsRegion,
      credentials: undefined,
    };
    // A role ARN carries a role name the estate chose: written as its hash.
    this.log.info("aws.session.hub", {
      account: logId("account_id", caller.account),
      role_arn: this.hubSession.role_arn == null ? null : untrusted(this.hubSession.role_arn),
      identity_mode: identityMode,
      sts_region: logId("region", this.options.stsRegion),
    });
    return this.hubSession;
  }

  spoke(account: AccountId): Promise<SpokeResult> {
    const cached = this.spokeSessions.get(account);
    if (cached !== undefined) return Promise.resolve(cached);
    const pending = this.inFlight.get(account);
    if (pending !== undefined) return pending;
    const p = this.assume(account).finally(() => this.inFlight.delete(account));
    this.inFlight.set(account, p);
    return p;
  }

  /** Drops every cached FAILED spoke result, so the next spoke()/spokes() assumes those roles again. */
  forgetFailedSpokes(): number {
    let n = 0;
    for (const [account, r] of this.spokeSessions) {
      if (r.status === "OK") continue;
      this.spokeSessions.delete(account);
      n++;
    }
    return n;
  }

  // 4 in parallel; every account gets a result, OK or FAILED, so scope never narrows silently.
  async spokes(accounts: readonly AccountId[], signal?: AbortSignal): Promise<Map<AccountId, SpokeResult>> {
    const hub = await this.hub();
    const gate = new Semaphore(this.parallel);
    const results = await Promise.all(
      accounts
        .filter((a) => a !== hub.account)
        .map((a) => gate.run(() => this.spoke(a), signal).then((r): [AccountId, SpokeResult] => [a, r])),
    );
    return new Map(results);
  }

  // The session collectors use for an account: the hub's default chain or an assumed spoke.
  session(account: AccountId): AccountSession | null {
    if (this.hubSession?.account === account) return { account, kind: "hub", credentials: undefined };
    const s = this.spokeSessions.get(account);
    if (s === undefined || s.status !== "OK") return null;
    return { account, kind: "spoke", credentials: s.credentials };
  }

  scope(account: AccountId, region: Region): ClientScope | null {
    const s = this.session(account);
    return s === null ? null : { account, region, credentials: s.credentials };
  }

  failures(): SpokeFailure[] {
    return [...this.spokeSessions.values()].filter((s): s is SpokeFailure => s.status === "FAILED");
  }

  results(): ReadonlyMap<AccountId, SpokeResult> {
    return this.spokeSessions;
  }

  private externalIdFor(account: AccountId): string | undefined {
    return this.options.externalIdFor?.(account) ?? this.options.externalId;
  }

  private async assume(account: AccountId): Promise<SpokeResult> {
    const hub = await this.hub();
    const roleArn = spokeRoleArn(hub.partition, account, this.options.spokeRoleName);
    const sts = this.options.clients.client("sts", { account: hub.account, region: this.options.stsRegion });
    const externalId = this.externalIdFor(account);
    const call = (): Promise<RawCredentials & { AssumedRoleArn?: string }> =>
      sts
        .send(
          new AssumeRoleCommand({
            RoleArn: roleArn,
            RoleSessionName: this.names.role_session_name,
            SourceIdentity: this.names.source_identity,
            ExternalId: externalId,
            DurationSeconds: this.sessionSeconds,
          }),
        )
        .then((out) => ({ ...(out.Credentials ?? {}), AssumedRoleArn: out.AssumedRoleUser?.Arn }));

    let result: SpokeResult;
    try {
      const first = await call();
      let current = this.toCredentials(first, roleArn);
      let refreshing: Promise<void> | null = null;
      const provider: CredentialProvider = async () => {
        if (this.expiresSoon(current)) {
          refreshing ??= call()
            .then((raw) => {
              current = this.toCredentials(raw, roleArn);
            })
            .finally(() => {
              refreshing = null;
            });
          await refreshing;
        }
        return current;
      };
      result = {
        kind: "spoke",
        status: "OK",
        account,
        role_arn: roleArn,
        session_name: this.names.role_session_name,
        source_identity: this.names.source_identity,
        assumed_role_arn: first.AssumedRoleArn ?? null,
        assumed_at: new Date(this.clock.now()).toISOString(),
        expires: IsoDateTime.parse(current.expiration?.toISOString() ?? new Date(this.clock.now()).toISOString()),
        credentials: provider,
      };
      this.log.info("aws.session.spoke", {
        account: logId("account_id", account),
        role_arn: untrusted(roleArn),
        expires: isoTime(Date.parse(result.expires)),
      });
    } catch (e) {
      const c = classifyError(e);
      // AssumeRole has no partial outcome: any refusal is coverage lost for the whole account (1a).
      result = {
        kind: "spoke",
        status: "FAILED",
        account,
        role_arn: roleArn,
        reason: c.reason ?? "AccessDenied",
        error_code: c.code,
        http_status: c.status,
      };
      this.log.warn("aws.session.spoke_failed", {
        account: logId("account_id", account),
        role_arn: untrusted(roleArn),
        reason: result.reason,
        error: errorInfo(e),
      });
    }
    this.spokeSessions.set(account, result);
    return result;
  }

  private toCredentials(
    raw: RawCredentials,
    roleArn: string,
  ): Required<Pick<AwsCreds, "accessKeyId" | "secretAccessKey" | "sessionToken">> & AwsCreds {
    if (!raw.AccessKeyId || !raw.SecretAccessKey || !raw.SessionToken) {
      throw new WardenError(
        "ASSUME_ROLE_INCOMPLETE",
        ExitCode.FAILED,
        `sts:AssumeRole on ${roleArn} returned no credentials`,
      );
    }
    return {
      accessKeyId: raw.AccessKeyId,
      secretAccessKey: raw.SecretAccessKey,
      sessionToken: raw.SessionToken,
      expiration: raw.Expiration,
    };
  }

  private expiresSoon(c: AwsCreds): boolean {
    return c.expiration !== undefined && c.expiration.getTime() - this.clock.now() < this.refreshSkewMs;
  }
}

type AwsCreds = Awaited<ReturnType<CredentialProvider>>;
