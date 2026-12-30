export class AbortedError extends Error {
  constructor(message = "aborted") {
    super(message);
    this.name = "AbortError";
  }
}
