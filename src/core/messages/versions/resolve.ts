import { VersionString } from "../../../cesr/main.ts";
import { acdcV1 } from "./acdc-v1.ts";
import { type FieldMap, isDigest, type MessageDefinition, type ProtocolVersion } from "./field.ts";
import { keriV1 } from "./keri-v1.ts";
import { keriV2 } from "./keri-v2.ts";

const VERSIONS: readonly ProtocolVersion[] = [keriV1, keriV2, acdcV1];

const TYPES: ReadonlySet<unknown> = new Set(
  VERSIONS.flatMap(({ messages }) => Object.values(messages).map(({ fields }) => fields.t?.value)),
);

/** Whether some version declares a message with this `t` */
export function isMessageType(t: unknown): boolean {
  return t !== undefined && TYPES.has(t);
}

/** Throws when there is no declaration of such a message. */
export function findDefinition(body: FieldMap): MessageDefinition {
  if (typeof body.v !== "string") {
    throw new Error("The message has no version string");
  }

  const { protocol, major } = VersionString.parse(body.v);
  const version = VERSIONS.find((candidate) => candidate.protocol === protocol && candidate.major === major);
  if (!version) {
    throw new Error(`${protocol} version ${major} is not supported`);
  }

  const definition = Object.values(version.messages).find(({ fields }) => fields.t?.value === body.t);
  if (!definition) {
    const type = body.t === undefined ? "without a type" : `of type ${JSON.stringify(body.t)}`;
    throw new Error(`${protocol} version ${major} has no message ${type}`);
  }

  return definition;
}

/** The fields that hold the SAID of the message, or that will when they are empty. */
export function saidLabels(body: FieldMap, { fields }: MessageDefinition): string[] {
  return Object.keys(fields).filter((label) => {
    const { said } = fields[label];
    return said === "always" || (said === "derived" && (body[label] === "" || isDigest(body[label])));
  });
}

/** Throws unless the body has exactly the fields of its definition, in order, with values they can hold. */
export function checkFields(body: FieldMap, { fields }: MessageDefinition): void {
  const labels = Object.keys(body).filter((label) => body[label] !== undefined);
  const extra = labels.find((label) => !Object.hasOwn(fields, label));
  if (extra !== undefined) {
    throw new Error(`Unexpected field ${extra}`);
  }

  for (const [label, field] of Object.entries(fields)) {
    if (body[label] === undefined) {
      if ("optional" in field) {
        continue;
      }
      throw new Error(`Missing field ${label}, the ${field.name}`);
    }
    if (!field.is(body[label])) {
      throw new Error(`Invalid value of field ${label}, the ${field.name}`);
    }
  }

  const expected = Object.keys(fields).filter((label) => labels.includes(label));
  const misplaced = labels.find((label, index) => label !== expected[index]);
  if (misplaced !== undefined) {
    throw new Error(`Field ${misplaced} is out of order, expected ${expected.join(" ")}`);
  }
}
