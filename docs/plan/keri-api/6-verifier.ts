// A verifier that receives a grant, uses what it knows, and stores the result. One process, which holds
// everything in memory.

import { encode, verify } from "keri";
import { readGrant } from "keri/ipex";

declare const me: string;
declare const acceptedSchema: string;
declare const trustedIssuers: ReadonlySet<string>;
declare const store: {
  readAll(): Promise<Uint8Array>;
  put(id: string, stream: Uint8Array): Promise<void>;
};
/** Runs one at a time, so that two requests do not replace each other's knowledge */
declare function exclusive<T>(work: () => Promise<T>): Promise<T>;
declare function logIn(holder: string, claims: Record<string, unknown>): Response;

let known = await verify([await store.readAll()]);

export async function handlePresentation(request: Request): Promise<Response> {
  const stream = new Uint8Array(await request.arrayBuffer());

  return exclusive(async () => {
    // With what we know, since the sender can leave out a revocation
    const result = await verify([known, stream]);

    const grant = result.messages.map(readGrant).find((grant) => grant?.recipient === me);
    const issuance = grant && result.issuances.get(grant.credential);
    if (!issuance) {
      return Response.json({ problems: result.problems }, { status: 400 });
    }

    const { credential, status } = issuance;

    // Before anything is kept. Otherwise anyone can fill the memory with identifiers of their own.
    if (!trustedIssuers.has(credential.issuer)) {
      return Response.json({ problems: ["The issuer is not trusted"] }, { status: 403 });
    }

    for (const kind of ["logs", "registries", "issuances"] as const) {
      for (const [id, item] of result[kind]) {
        if (known[kind].get(id) !== item) {
          await store.put(id, encode([item]));
        }
      }
    }
    known = result;

    if (status !== "issued" || credential.issuee !== grant.sender || credential.schema !== acceptedSchema) {
      return Response.json({ problems: ["The credential does not give access"] }, { status: 403 });
    }

    return logIn(grant.sender, credential.claims);
  });
}
