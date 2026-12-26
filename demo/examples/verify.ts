import { verify } from "keri";
import { stream } from "./stream.ts";

const { logs, issuances, messages, problems } = await verify([
  stream,
]);

for (const { identifier, events } of logs.values()) {
  console.log("Identifier:", identifier);
  console.log("Events:", events.length);
}

for (const { credential, status } of issuances.values()) {
  console.log("Credential:", credential.said);
  console.log("Status:", status);
  console.log("Claims:", credential.claims);
}

for (const { kind, route, sender } of messages) {
  console.log("Message:", kind, route);
  console.log("Sender:", sender);
}

for (const { detail } of problems) {
  console.log("Problem:", detail);
}
