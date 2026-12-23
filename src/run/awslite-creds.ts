import type { ClientFactory } from "../aws/clients.js";
import type { CredentialBroker } from "../aws/identity.js";
import type { Credentials } from "../awslite/sigv4.js";
import type { AccountId, Region } from "../model/index.js";

// An account's credentials as awslite takes them.

export interface AwsliteCredentialSources {
  broker: Pick<CredentialBroker, "session">;
  clients: Pick<ClientFactory, "client">;
  hub_account: AccountId;
  home_region: Region;
}

export function awsliteCredentialsFor(s: AwsliteCredentialSources): (account: string) => Promise<Credentials | null> {
  return async (account) => {
    if (account === s.hub_account) {
      const sts = s.clients.client("sts", { region: s.home_region });
      const provider = sts.config.credentials as unknown as () => Promise<Credentials>;
      const c = await provider();
      return { accessKeyId: c.accessKeyId, secretAccessKey: c.secretAccessKey, sessionToken: c.sessionToken };
    }
    const session = s.broker.session(account as AccountId);
    if (session?.credentials === undefined) return null;
    const c = await session.credentials();
    return { accessKeyId: c.accessKeyId, secretAccessKey: c.secretAccessKey, sessionToken: c.sessionToken };
  };
}
