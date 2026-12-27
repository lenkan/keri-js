import { Header } from "./components/Header.tsx";
import { Hero } from "./components/Hero.tsx";
import { Program } from "./components/Program.tsx";
import { Section } from "./components/Section.tsx";
import { StreamProgram } from "./components/StreamProgram.tsx";
import { Timeline } from "./components/Timeline.tsx";
import credential from "./examples/credential.ts?raw";
import delegation from "./examples/delegation.ts?raw";
import identifier from "./examples/identifier.ts?raw";
import witnesses from "./examples/witnesses.ts?raw";
import { FETCHED, logs } from "./gleif/logs.ts";
import type { TimelineState } from "./gleif/use-timeline.ts";
import { run } from "./runner/run.ts";

const LINKS = [
  { id: "identifier", label: "Identifiers" },
  { id: "witnesses", label: "Witnesses" },
  { id: "credential", label: "Credentials" },
  { id: "verify", label: "Streams" },
  { id: "gleif", label: "vLEI" },
];

const GLEIF_FILES = { "./gleif.ts": `export const logs = ${JSON.stringify(logs)};` };

export function App({ timeline }: { timeline: TimelineState }) {
  return (
    <>
      <Header links={LINKS} />
      <main>
        <Hero />
        <Section
          id="identifier"
          title="Create an identifier"
          description="An identifier has a log of signed events. This program creates one, rotates its key and verifies the log."
          suggestion={
            <>
              Change <code>.sign(key1)</code> to <code>.sign(key0)</code>. The old key cannot sign the rotation.
            </>
          }
        >
          <Program fileName="identifier.js" code={identifier} run={run} />
        </Section>
        <Section
          id="witnesses"
          title="Collect witness receipts"
          description="This identifier has three witnesses and needs receipts from two of them. One is offline."
          suggestion={
            <>
              Change <code>[wan]</code> to <code>[wan, wil]</code>. With two witnesses offline, the event stays pending.
            </>
          }
        >
          <Program fileName="witnesses.js" code={witnesses} run={run} />
        </Section>
        <Section
          id="credential"
          title="Issue and revoke a credential"
          description="Acme issues a badge to Alice and then revokes it. Both are anchored in Acme's log."
          suggestion={
            <>
              Change <code>verify(issued, known)</code> to <code>verify(issued)</code>. The status is then "issued",
              since the old stream does not contain the revocation.
            </>
          }
        >
          <Program fileName="credential.js" code={credential} run={run} />
        </Section>
        <Section
          id="verify"
          title="Verify a stream"
          description="Paste a CESR stream from any KERI implementation and see what it contains."
          suggestion="Change a character in the stream and run it again."
        >
          <StreamProgram run={run} />
        </Section>
        <Section
          id="gleif"
          title="Follow the vLEI to its root"
          description={`Every vLEI credential leads back to GLEIF Root, which has approved GLEIF External and Internal. These are their public logs, as they were on ${FETCHED}. Your browser verifies them.`}
          suggestion="Select a rotation of Root and change one character. See which events are no longer verified."
        >
          <Timeline {...timeline} />
        </Section>
        <Section
          id="delegation"
          title="Verify the logs of GLEIF"
          description="All that is verified in the timeline comes from one call to verify. The dates are apart from it, since nobody signs them."
          suggestion={
            <>
              Change <code>verify(logs)</code> to <code>verify(logs.slice(0, 5000))</code>. Only the first events of
              Root are left.
            </>
          }
        >
          <Program fileName="delegation.js" code={delegation} files={GLEIF_FILES} run={run} />
        </Section>
      </main>
      <footer>
        <div className="content">
          <a href="https://github.com/lenkan/keri-js">Source on GitHub</a>. Apache 2.0 license.
        </div>
      </footer>
    </>
  );
}
