import { canonical } from "../../policy/canonical.js";
import type { Invocation, OperationTypes, Reply, Transport } from "../contract.js";

export type Fixture<Operations extends Record<string, OperationTypes>> = {
  [Id in keyof Operations & string]: {
    readonly request: Invocation<Id, Operations[Id]["input"]>;
    readonly reply: Reply<Id, Operations[Id]["projection"]>;
  };
}[keyof Operations & string];

/** Ordered, in-memory fixture transport. Each fixture is consumed exactly once. */
export class FakeTransport<Operations extends Record<string, OperationTypes>> implements Transport<Operations> {
  private cursor = 0;
  private readonly fixtures: readonly Fixture<Operations>[];

  constructor(fixtures: readonly Fixture<Operations>[]) {
    this.fixtures = structuredClone(fixtures);
  }

  read<Id extends keyof Operations & string>(
    request: Invocation<Id, Operations[Id]["input"]>,
  ): Promise<Reply<Id, Operations[Id]["projection"]>> {
    const fixture = this.fixtures[this.cursor];
    if (!fixture || canonical(fixture.request) !== canonical(request)) {
      return Promise.reject(new Error("unexpected fixture invocation"));
    }
    this.cursor++;
    // The canonical request comparison includes the operation discriminator.
    return Promise.resolve(structuredClone(fixture.reply) as Reply<Id, Operations[Id]["projection"]>);
  }

  assertConsumed(): void {
    if (this.cursor !== this.fixtures.length) throw new Error("unconsumed read fixtures");
  }
}
