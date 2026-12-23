import { getHeapStatistics } from "node:v8";

// Per-step memory, for the step record (exit.ts StepRecord).

// Bytes of V8 heap in use.
export type HeapSampler = () => number;

export const usedHeapBytes: HeapSampler = () => getHeapStatistics().used_heap_size;

const MB = 1048576;

export function toMb(bytes: number): number {
  return Math.round(bytes / MB);
}

// The process's peak resident set so far, in MiB.
export function maxRssMb(): number {
  return Math.round(process.resourceUsage().maxRSS / 1024);
}

// A checkpoint name as the step record carries it: lowercase, digits and `:._-`, at most 64 characters.
function checkpoint(label: string): string {
  const cleaned = label
    .toLowerCase()
    .replace(/[^a-z0-9:._-]/g, "_")
    .slice(0, 64);
  return /^[a-z]/.test(cleaned) ? cleaned : `x${cleaned}`.slice(0, 64);
}

// What a stage is handed to name its own checkpoints (lifecycle.ts StepContext.heap).
export interface HeapMarks {
  mark(label: string): void;
}

export class HeapWatch implements HeapMarks {
  private peakBytes = -1;
  private peakLabel = "entry";
  private lastBytes = 0;

  constructor(private readonly sampler: HeapSampler = usedHeapBytes) {
    this.mark("entry");
  }

  mark(label: string): void {
    const bytes = this.sampler();
    this.lastBytes = bytes;
    if (bytes > this.peakBytes) {
      this.peakBytes = bytes;
      this.peakLabel = checkpoint(label);
    }
  }

  // The step's closing sample and its high-water mark, in MiB, for the step record.
  close(): { heap_mb: number; peak_heap_mb: number; peak_at: string; max_rss_mb: number } {
    this.mark("exit");
    return {
      heap_mb: toMb(this.lastBytes),
      peak_heap_mb: toMb(this.peakBytes),
      peak_at: this.peakLabel,
      max_rss_mb: maxRssMb(),
    };
  }
}
