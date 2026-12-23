export function logPropertyUpdate(
  target: { attribute?: string | null | undefined; name?: string | null | undefined; path?: string | null | undefined },
  tagsOnly = false,
): boolean {
  const { attribute, name, path } = target;
  if (attribute === "Tags") return !path || /^\/(?:Properties\/)?Tags(?:\/|$)/.test(path);
  if (attribute && attribute !== "Properties") return false;
  const property = tagsOnly ? /^Tags(?:\/|$)/ : /^(?:KmsKeyId$|Tags(?:\/|$))/;
  return path ? path.startsWith("/Properties/") && property.test(path.slice(12)) : property.test(name ?? "");
}
