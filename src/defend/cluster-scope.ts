export function clusterScopeRefusal(hasCluster: boolean, clusters: readonly string[]): string | null {
  const cluster = clusters[0];
  return !hasCluster && cluster !== undefined
    ? `Defend's signed scope names ${cluster}, but this install runs on ECS and has no cluster.`
    : null;
}
