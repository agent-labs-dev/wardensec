import { z } from "zod";
import { poolConfig } from "../../gate/cognito-settings.js";
import { JsonValue } from "../../model/primitives.js";
import { canonicalJson } from "../../release/canon.js";
import { raiseSetupRefusal } from "../refusal.js";
import type { BootstrapDeps } from "./index.js";

// The approved sign-in pool's deletion protection, set and confirmed before the sign-in stack is created.

export class PoolProtectionMismatch extends Error {}

export function changedPoolSettings(
  expected: ReturnType<typeof poolConfig>,
  actual: ReturnType<typeof poolConfig>,
): string {
  const fields = (a: ReturnType<typeof poolConfig>, b: ReturnType<typeof poolConfig>) =>
    [...new Set([...Object.keys(a), ...Object.keys(b)])].filter(
      (k) =>
        !Object.hasOwn(a, k) || !Object.hasOwn(b, k) || canonicalJson(a[k] ?? null) !== canonicalJson(b[k] ?? null),
    );
  return fields(expected, actual)
    .flatMap((key) => {
      if (key !== "Policies") return [key];
      const a = expected.Policies ?? {};
      const b = actual.Policies ?? {};
      if (typeof a !== "object" || Array.isArray(a) || typeof b !== "object" || Array.isArray(b)) return [key];
      const changed = fields(a, b).map((name) => `Policies.${name}`);
      return changed.length ? changed : [key];
    })
    .join(", ");
}

async function readOwnedPool(deps: Pick<BootstrapDeps, "aws">, pool: string, arn: string, install: string) {
  const output = await deps.aws.call(
    "cognito-idp",
    "DescribeUserPool",
    { UserPoolId: pool },
    z.object({ UserPool: z.record(z.string(), z.unknown()) }),
  );
  const { CreationDate: _created, LastModifiedDate: _modified, ...rest } = output.UserPool;
  const raw = z.record(z.string(), JsonValue).parse(rest);
  if (
    raw.Name !== `wardensec-edge-${install}` ||
    z.object({ "wardensec:install": z.literal(install) }).safeParse(raw.UserPoolTags).success !== true
  )
    throw new Error(raiseSetupRefusal("COGNITO_SETTINGS_IDENTITY", "APPROVED"));
  return poolConfig(raw, { pool, arn });
}

/** The invitation may change across releases. The pool identity and protected settings must survive the update. */
export async function protectedPoolState(
  deps: Pick<BootstrapDeps, "aws"> & { region: string },
  account: string,
  install: string,
  pool: string | undefined,
  arn: string | undefined,
): Promise<string | null> {
  if (!pool?.startsWith(deps.region + "_") || arn !== `arn:aws:cognito-idp:${deps.region}:${account}:userpool/${pool}`)
    return null;
  const config = await readOwnedPool(deps, pool, arn, install);
  if (config.DeletionProtection !== "ACTIVE" || config.MfaConfiguration !== "ON") return null;
  const policies = z
    .object({ SignInPolicy: z.object({ AllowedFirstAuthFactors: z.array(z.string()) }) })
    .parse(config.Policies);
  const factors = policies.SignInPolicy.AllowedFirstAuthFactors.sort();
  if (factors.join(",") !== "PASSWORD" && factors.join(",") !== "PASSWORD,WEB_AUTHN") return null;
  return canonicalJson({ pool, arn, policies: config.Policies ?? null });
}

/** Read back the exact pool after base settlement. Cognito resets omitted configuration on update. */
export async function protectSettledPool(
  deps: BootstrapDeps,
  pool: string,
  arn: string,
  install: string,
  mayInitialize: boolean,
  confirmResume: () => Promise<boolean>,
): Promise<"protected" | "declined"> {
  const read = () => readOwnedPool(deps, pool, arn, install);
  // A resumed command can encounter an already protected pool after a lost response. If later
  // administrator stacks exist, an inactive pool is drift. Only initial provisioning may change it here.
  const before = await read();
  if (before.DeletionProtection === "ACTIVE") return "protected";
  if (before.DeletionProtection !== "INACTIVE" || !mayInitialize)
    throw new Error(raiseSetupRefusal("COGNITO_PROTECTION_DRIFT", "APPROVED"));
  if (!(await confirmResume())) return "declined";
  const current = await read();
  if (current.DeletionProtection === "ACTIVE") return "protected";
  if (canonicalJson(current) !== canonicalJson(before))
    throw new Error(raiseSetupRefusal("COGNITO_PROTECTION_DRIFT", "APPROVED"));
  // Compare every writable setting from the same physical pool; a successful Cognito response
  // alone does not prove the protection changed or that signed settings survived its replace semantics.
  const expected: ReturnType<typeof poolConfig> = { ...before, DeletionProtection: "ACTIVE" };
  const { UserPoolTags: _tags, ...settings } = expected;
  await deps.aws.call("cognito-idp", "UpdateUserPool", { ...settings, UserPoolId: pool }, z.unknown());
  for (let attempt = 0; attempt < 5; attempt++) {
    const after = await read();
    if (canonicalJson(after) === canonicalJson(expected)) return "protected";
    if (canonicalJson(after) !== canonicalJson(before) || attempt === 4)
      throw new PoolProtectionMismatch(`Cognito readback differs for ${changedPoolSettings(expected, after)}.`);
    if (attempt < 4) await deps.sleep(500);
  }
  throw new Error(raiseSetupRefusal("COGNITO_PROTECTION_READBACK", "APPROVED"));
}
