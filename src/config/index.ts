export {
  type ConfigNeeds,
  documentHash,
  type LoadOptions,
  loadConfig,
  loadConfigOrExit,
  NEEDS_NONE,
  NEEDS_RUN,
  POLICY_FILES,
  parseDocument,
  parseYamlObject,
  readTextIfExists,
  readYamlDocument,
} from "./load.js";
export { type ConfigPaths, DEFAULT_PATHS, resolvePaths } from "./paths.js";

export const AREA_INDEX = {
  area: "The scanner's configuration schema, loader and paths.",
  short: "Scanner configuration",
} as const;
