// Points a keeper key or a signature's R may not be: a second spelling of y (y >= p) and the eight small-order
// points. With the identity as key and as R, and S = 0, a signature verifies over every message with no private key.
// wdproof-verify.mjs holds the same list; the wdp2 tests hold the two equal.

const P = 2n ** 255n - 19n;
const Y_MASK = 2n ** 255n - 1n;
const ORDER_8_Y = 0x05fc536d880238b13933c6d305acdfd5f098eff289f4c345b027b2c28f95e826n;

export const SMALL_ORDER_Y: readonly bigint[] = Object.freeze([1n, P - 1n, 0n, ORDER_8_Y, P - ORDER_8_Y]);

function yOf(point: Uint8Array): bigint {
  let y = 0n;
  for (let i = 31; i >= 0; i -= 1) y = (y << 8n) | BigInt(point[i] as number);
  return y & Y_MASK;
}

export function ed25519PointIsUsable(point: Uint8Array): boolean {
  if (point.length !== 32) return false;
  const y = yOf(point);
  return y < P && !SMALL_ORDER_Y.includes(y);
}
