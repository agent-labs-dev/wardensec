// Normaliser: canonical JSON, trusted-attribute allowlist, handles, ip_class, asset class.
export * from "./assets.js";
export * from "./awsranges.js";
export * from "./canonical.js";
export * from "./events.js";
export * from "./evidence.js";
export * from "./handles.js";
export * from "./ipclass.js";
export * from "./kinds.js";
export * from "./threatfeeds.js";
export * from "./untrusted.js";

export const AREA_INDEX = {
  area: "The normalizer: canonical JSON, trusted attributes, handles, address and asset classes.",
  short: "Normalizer and canonical JSON",
} as const;
