import { z } from "zod";
import { physicalId } from "../awslite/svc/physical-id.js";

export const StackResourceId = z.string().transform(physicalId);
