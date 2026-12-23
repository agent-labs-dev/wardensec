// The privilege and reachability graph lives in src/graph; this module is its old address.
export { buildAwsEdges } from "../graph/edges/aws.js";
export { buildK8sEdges } from "../graph/edges/k8s.js";
export { mechanismStatuses } from "../graph/mechanisms.js";
export { type PathIndex, pathSummary, searchPaths } from "../graph/search.js";
export type { GraphEdge, GraphNode } from "../graph/types.js";
