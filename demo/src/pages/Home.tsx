import { Button } from "@mantine/core";
import { Chain } from "../components/Chain.tsx";
import { Hero } from "../components/Hero.tsx";
import { InstallCommand } from "../components/InstallCommand.tsx";
import { Layout } from "../components/Layout.tsx";
import { Program } from "../components/Program.tsx";
import { Section } from "../components/Section.tsx";
import { StreamProgram } from "../components/StreamProgram.tsx";
import credential from "../examples/credential.ts?raw";
import identifier from "../examples/identifier.ts?raw";
import witnesses from "../examples/witnesses.ts?raw";
import { run } from "../runner/run.ts";

export function Home() {
  return (
    <Layout current="home">
      <Hero
        title="keri-js"
        description={
          <>
            KERI (Key Event Receipt Infrastructure) for JavaScript and TypeScript. Create identifiers, rotate keys, and
            issue and verify ACDC credentials. Works in Node.js, Deno and the browser. The only dependencies are{" "}
            <a href="https://github.com/paulmillr/noble-curves">noble-curves</a> and{" "}
            <a href="https://github.com/paulmillr/noble-hashes">noble-hashes</a>. You can edit and run the examples
            below.
          </>
        }
      >
        <Button component="a" href="#identifier" size="lg">
          Examples
        </Button>
        <InstallCommand />
      </Hero>
      <Section
        id="identifier"
        title="Create an identifier"
        description="An identifier has a log of signed events. This program creates one, rotates its key and verifies the log."
        suggestion={
          <>
            Change <code>rot.sign(key1)</code> to <code>rot.sign(key0)</code>. The old key cannot sign the rotation.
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
            Change <code>verify(issued, known)</code> to <code>verify(issued)</code>. The status is then "issued", since
            the old stream does not contain the revocation.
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
        title="See it work on the vLEI"
        description="The vLEI is a digital identity for organizations, built on KERI. Every credential leads back to GLEIF. Follow the public logs of GLEIF, verified in your browser."
      >
        <Chain />
        <Button component="a" href="./vlei/" size="lg">
          Explore the vLEI
        </Button>
      </Section>
    </Layout>
  );
}
