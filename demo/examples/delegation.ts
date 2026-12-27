import { verify } from "keri";
import { logs } from "./gleif.ts";

const { identifiers } = await verify(logs);

for (const { id, state, events } of identifiers.values()) {
  console.log("Identifier:", id);
  console.log("Delegator:", state.delegator ?? "none");
  console.log("Events:", events.length);

  for (const { type, state } of events) {
    if (type === "rotation") {
      console.log("Rotation to", state.keys.length, "keys");
    }
  }
}
