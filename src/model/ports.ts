// The port classes two rules and the flow-log sensor read the same way (V-014b's world-open rows; V-017a's brute-force
// check; the sensor's query keeps every knock on a named port, flowlogs-queries.ts): what an internet-facing port is
// for, by number.
export const ADMIN_PORTS: ReadonlySet<number> = new Set([22, 3389, 5900, 5985, 5986]);
export const DATABASE_PORTS: ReadonlySet<number> = new Set([
  1433, 1521, 3306, 5432, 6379, 9042, 9200, 9300, 11211, 27017, 27018,
]);
export const CONTROL_PLANE_PORTS: ReadonlySet<number> = new Set([2379, 2380, 6443, 10250, 10255, 10256]);
export const WEB_PORTS: ReadonlySet<number> = new Set([80, 443]);
export const NODE_PORT_RANGE: readonly [number, number] = [30000, 32767];
