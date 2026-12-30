// What Amazon SNS does with a subscription's filter on message attributes. The rule that is easy to miss: a message
// without any attribute never passes a filter, not even {"exists": false}.
// https://docs.aws.amazon.com/sns/latest/dg/attribute-key-matching.html
// Alarms from CloudWatch, EventBridge rules and most of Warden's own mails carry no attribute. A matcher this does not
// model throws, so a filter that grows one fails its test rather than passing unread.

export type AttributeFilter = Readonly<Record<string, readonly unknown[]>>;

function matches(match: unknown, value: string | undefined): boolean {
  if (typeof match === "string") return value === match;
  const [operator, wanted] = Object.entries(match ?? {})[0] ?? [];
  if (operator === "exists" && typeof wanted === "boolean") return wanted === (value !== undefined);
  if (operator === "prefix" && typeof wanted === "string") return value?.startsWith(wanted) ?? false;
  if (operator === "suffix" && typeof wanted === "string") return value?.endsWith(wanted) ?? false;
  const refused = [wanted].flat();
  if (operator === "anything-but" && refused.every((w) => typeof w === "string"))
    return value !== undefined && !refused.includes(value);
  throw new Error(`the SNS matcher ${JSON.stringify(match)} is not modeled`);
}

/** Whether a subscription with this filter gets a message with these attributes. */
export function snsDelivers(
  filter: AttributeFilter | undefined,
  attributes: Readonly<Record<string, string>> = {},
): boolean {
  if (filter === undefined || Object.keys(filter).length === 0) return true;
  if (Object.keys(attributes).length === 0) return false;
  return Object.entries(filter).every(([name, any]) => any.some((match) => matches(match, attributes[name])));
}
