// The one JSON.parse of layers L0 to L2.

export function parseUnknown(text: string): unknown {
  return JSON.parse(text);
}
