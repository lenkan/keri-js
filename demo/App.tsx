import { Header } from "./components/Header.tsx";
import { Hero } from "./components/Hero.tsx";
import { Program } from "./components/Program.tsx";
import { Section } from "./components/Section.tsx";
import { StreamProgram } from "./components/StreamProgram.tsx";
import credential from "./examples/credential.ts?raw";
import identifier from "./examples/identifier.ts?raw";
import witnesses from "./examples/witnesses.ts?raw";

const LINKS = [
  { id: "identifier", label: "Identifiers" },
  { id: "witnesses", label: "Witnesses" },
  { id: "credential", label: "Credentials" },
  { id: "verify", label: "Streams" },
];

export function App() {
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
              Change <code>.sign(next)</code> to <code>.sign(key)</code>. The old key cannot sign the rotation.
            </>
          }
        >
          <Program fileName="identifier.js" code={identifier} />
        </Section>
        <Section
          id="witnesses"
          tone="tinted"
          title="Collect witness receipts"
          description="This identifier has three witnesses and needs receipts from two of them. One is offline."
          suggestion={
            <>
              Change <code>[wan]</code> to <code>[wan, wil]</code>. With two witnesses offline, the event stays pending.
            </>
          }
        >
          <Program fileName="witnesses.js" code={witnesses} />
        </Section>
        <Section
          id="credential"
          title="Issue and revoke a credential"
          description="Acme issues a badge to Alice and then revokes it. Both are anchored in Acme's log."
          suggestion={
            <>
              Change <code>[known, issued]</code> to <code>[issued]</code>. The status is then "issued", since the old
              stream does not contain the revocation.
            </>
          }
        >
          <Program fileName="credential.js" code={credential} />
        </Section>
        <Section
          id="verify"
          tone="tinted"
          title="Verify a stream"
          description="Paste a CESR stream from any KERI implementation and see what it contains."
          suggestion="Change a character in the stream and run it again."
        >
          <StreamProgram />
        </Section>
      </main>
      <footer className="content">
        <p>
          <a href="https://github.com/lenkan/keri-js">Source on GitHub</a>. Apache 2.0 license.
        </p>
      </footer>
    </>
  );
}
