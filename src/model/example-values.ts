// A value that can only have come from the repository's fictional estate, whatever else carries it: the reserved names
// of RFC 2606 and RFC 6761, the all-zero account id, the example ids and the all-nibbles digest.

const RESERVED_HOST = /(?:^|[@/.])(?:example\.(?:com|net|org)|[A-Za-z0-9-]+\.(?:invalid|test|localhost))(?:[:/]|$)/;
const ZERO_ACCOUNT = /(?:^|[^0-9])000000000000(?:[^0-9]|$)/;
const EXAMPLE_ID = /^[TBC]0EXAMPLE/;
const EXAMPLE_DIGEST = /^sha256:(?:0123456789abcdef)+$/;

export function isExampleValue(value: string): boolean {
  return RESERVED_HOST.test(value) || ZERO_ACCOUNT.test(value) || EXAMPLE_ID.test(value) || EXAMPLE_DIGEST.test(value);
}
