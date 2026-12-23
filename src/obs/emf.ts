// Embedded metrics for the independent bundles.
const EMF_NAMESPACE_PATTERN = /^Wardensec\/[A-Za-z0-9]{1,32}$/;
const EMF_METRIC_PATTERN = /^[A-Z][A-Za-z0-9]{0,63}$/;

export interface EmfOptions {
  namespace: string;
  write: (line: string) => void;
  now?: () => number;
  installId?: string;
}

export type EmfMethod = (metric: string, count: number) => void;

export function emfLine(options: EmfOptions): EmfMethod {
  const write = options.write;
  const now = options.now ?? Date.now;
  const namespace = options.namespace;
  const installId = options.installId;
  const scoped = installId !== undefined && /^[a-z2-7]{8}$/.test(installId);
  return (metric, count) => {
    if (!EMF_NAMESPACE_PATTERN.test(namespace) || !EMF_METRIC_PATTERN.test(metric)) return;
    if (typeof count !== "number" || !Number.isFinite(count) || count < 0) return;
    try {
      const line = JSON.stringify({
        _aws: {
          Timestamp: now(),
          CloudWatchMetrics: [
            {
              Namespace: namespace,
              Dimensions: scoped ? [[], ["InstallId"]] : [[]],
              Metrics: [{ Name: metric, Unit: "Count" }],
            },
          ],
        },
        ...(scoped ? { InstallId: installId } : {}),
        [metric]: count,
      });
      write(`${line}\n`);
    } catch {
      // As for log lines: a metric that cannot be written is lost, never thrown.
    }
  };
}
