/** Task identity from ECS metadata. */
export interface EcsTask {
  readonly clusterArn: string;
  readonly taskArn: string;
  readonly taskId: string;
  readonly account: string;
  readonly region: string;
}

/** Scanner writer proof after conditional lease acquisition. */
export interface EcsWriter {
  readonly task: EcsTask;
  readonly stillHeld: () => Promise<boolean>;
}
