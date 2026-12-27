import { verify } from "keri";
import { stream } from "./stream.ts";

const { identifiers, credentials, messages, problems } =
  await verify(stream);

for (const { id, events } of identifiers.values()) {
  console.log("Identifier:", id);
  console.log("Events:", events.length);
}

for (const { said, status, claims } of credentials.values()) {
  console.log("Credential:", said);
  console.log("Status:", status);
  console.log("Claims:", claims);
}

for (const { kind, route, sender } of messages) {
  console.log("Message:", kind, route);
  console.log("Sender:", sender);
}

for (const { detail } of problems) {
  console.log("Problem:", detail);
}
