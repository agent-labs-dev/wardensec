// The port classes live in model/ports.ts: two rules read them (V-014b's world-open rows, V-017a's brute-force check)
// and the flow-log sensor's query keeps every knock on a named port (collectors/aws/flowlogs-queries.ts).
export { ADMIN_PORTS, CONTROL_PLANE_PORTS, DATABASE_PORTS, NODE_PORT_RANGE, WEB_PORTS } from "../../model/ports.js";
