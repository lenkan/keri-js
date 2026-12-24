/** The messages that are addressed by a route: queries, replies and exchanges. `logs` makes them. */
export {
  createExchange,
  createQuery,
  createReply,
  type ExchangeArgs,
  type QueryArgs,
  type ReplyArgs,
} from "./routed-event.ts";
