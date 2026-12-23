import type { ClientFactory, CredentialProvider, ServiceClient, ServiceName } from "../../aws/clients.js";
import type { CredentialBroker } from "../../aws/identity.js";
import type { Credentials } from "../../awslite/sigv4.js";
import type { AccountId, Region } from "../../model/primitives.js";

// The terminal's read path into an estate: the install's own way of reading a member account (the credential broker's
// spoke sessions, which are Warden's read role), and nothing wider. Preflight's measurements, the lister's inventory
// and the seal's inputs are reads, so this seam has no write in it: a client is handed out per (service, account,
// Region) and the adapters send it Get, List, Describe and Head calls only (the adapters' tests hold them to that).
// An account the broker cannot reach is not skipped: it throws, and the verb says which account and why.

export class EstateAccessError extends Error {
  override readonly name = "EstateAccessError";
}

export interface EstateAccess {
  /** The hub account and the install's home Region. */
  readonly hub_account: string;
  readonly home_region: string;
  readonly partition: string;
  /** An SDK client for a service in an account and Region, on that account's read session. */
  sdk<S extends ServiceName>(service: S, account: string, region: string): Promise<ServiceClient<S>>;
  /** That account's session credentials in the form awslite signs with. */
  lite(account: string): Promise<Credentials>;
}

export interface BrokerEstateOptions {
  readonly broker: Pick<CredentialBroker, "spoke" | "hub" | "scope" | "session">;
  readonly clients: Pick<ClientFactory, "client">;
  readonly home_region: string;
  readonly partition: string;
}

/** The estate access over the install's credential broker. */
export async function brokerEstate(o: BrokerEstateOptions): Promise<EstateAccess> {
  const hub = await o.broker.hub();
  const session = async (account: string) => {
    if (account !== hub.account) {
      const r = await o.broker.spoke(account as AccountId);
      if (r.status !== "OK")
        throw new EstateAccessError(`no read path into account ${account} (${r.reason}, ${r.error_code})`);
    }
    return o.broker.session(account as AccountId);
  };
  return {
    hub_account: hub.account,
    home_region: o.home_region,
    partition: o.partition,
    async sdk(service, account, region) {
      const s = await session(account);
      if (s === null) throw new EstateAccessError(`no read path into account ${account}`);
      const credentials: CredentialProvider | undefined = s.credentials;
      return o.clients.client(service, {
        account: account as AccountId,
        region: region as Region,
        ...(credentials === undefined ? {} : { credentials }),
      });
    },
    async lite(account) {
      const s = await session(account);
      if (s === null) throw new EstateAccessError(`no read path into account ${account}`);
      if (s.credentials !== undefined) {
        const c = await s.credentials();
        return {
          accessKeyId: c.accessKeyId,
          secretAccessKey: c.secretAccessKey,
          sessionToken: c.sessionToken,
          ...(c.expiration === undefined ? {} : { expiration: c.expiration }),
        };
      }
      // The hub: the SDK's default chain, read through its STS client.
      const sts = o.clients.client("sts", { region: o.home_region as Region });
      const provider = sts.config.credentials as unknown as () => Promise<Credentials>;
      const c = await provider();
      return {
        accessKeyId: c.accessKeyId,
        secretAccessKey: c.secretAccessKey,
        sessionToken: c.sessionToken,
        ...(c.expiration === undefined ? {} : { expiration: c.expiration }),
      };
    },
  };
}

/** A not-found answer, as the SDK clients name it, so a describe can read "gone" from "could not be read". */
export function isNotFound(e: unknown, ...names: readonly string[]): boolean {
  const n = (e as { name?: unknown } | null)?.name;
  const code = (e as { Code?: unknown } | null)?.Code;
  const status = (e as { $metadata?: { httpStatusCode?: unknown } } | null)?.$metadata?.httpStatusCode;
  if (typeof n === "string" && names.includes(n)) return true;
  if (typeof code === "string" && names.includes(code)) return true;
  return status === 404 && names.length === 0;
}
