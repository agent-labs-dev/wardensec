import { sha256Hex } from "../model/primitives.js";

const STORE =
  /^arn:aws(?:-[a-z]+)*:identitystore::[0-9]{12}:identitystore\/(?:d-[0-9a-f]{10}|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})$/i;
const USER = /^(?:[0-9a-f]{10}-)?[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;

/** A non-ARN principal for the live window and the sweep. Neither the handle table nor the window stores raw IDs. */
export function identityCenterKey(value: unknown): string | undefined {
  if (value === null || typeof value !== "object" || !("identityStoreArn" in value) || !("userId" in value)) return;
  const { identityStoreArn, userId } = value;
  if (typeof identityStoreArn !== "string" || !STORE.test(identityStoreArn)) return;
  if (typeof userId !== "string" || !USER.test(userId)) return;
  return `identity-center:${sha256Hex(JSON.stringify([identityStoreArn, userId]))}`;
}
