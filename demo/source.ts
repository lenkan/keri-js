import identifier from "./keri/identifier.ts?raw";
import issuer from "./keri/issuer.ts?raw";
import presentation from "./keri/presentation.ts?raw";

const files = { identifier, issuer, presentation };

/** The code that the page runs, to show next to what it does */
export function readFunctions(file: keyof typeof files, names: readonly string[]): string {
  return names.map((name) => readFunction(files[file], name)).join("\n\n");
}

function readFunction(source: string, name: string): string {
  const match = source.match(new RegExp(`^(?:export )?((?:async )?function ${name}\\([\\s\\S]*?^})`, "m"));
  if (!match) {
    throw new Error(`There is no function ${name}`);
  }
  return match[1];
}
