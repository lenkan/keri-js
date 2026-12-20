/**
 * What other submodules may reach for, beyond the public `RoutedEvent` namespace.
 * See `../key-events/internal.ts` for why this split exists.
 */

export { type EndorseOptions, endorse } from "./endorse.ts";
export * from "./main.ts";
export { type ExchangeV2EventArgs, exchangeV2, queryV2, replyV2 } from "./routed-event.ts";
