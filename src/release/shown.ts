// With its leading "v".
export const shownVersion = (version: string): string => (version.startsWith("v") ? version : `v${version}`);
