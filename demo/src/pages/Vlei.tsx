import { Button } from "@mantine/core";
import { Hero } from "../components/Hero.tsx";
import { Layout } from "../components/Layout.tsx";
import { Program } from "../components/Program.tsx";
import { Section } from "../components/Section.tsx";
import { Timeline } from "../components/Timeline.tsx";
import delegation from "../examples/delegation.ts?raw";
import { FETCHED, logs } from "../gleif/logs.ts";
import type { TimelineState } from "../gleif/use-timeline.ts";
import { run } from "../runner/run.ts";

const GLEIF_FILES = { "./gleif.ts": `export const logs = ${JSON.stringify(logs)};` };

export function Vlei({ timeline }: { timeline: TimelineState }) {
  return (
    <Layout current="vlei">
      <Hero
        title="Verify the vLEI"
        description="The vLEI is a digital identity for organizations, and for the people who act for them. It is built on KERI, and its root of trust is a public log that anyone can verify."
      >
        <Button component="a" href="#gleif" size="lg">
          See the logs
        </Button>
      </Hero>
      <Section
        id="gleif"
        title="Follow the vLEI to its root"
        description={`Every vLEI credential leads back to GLEIF Root, which has approved GLEIF External and Internal. These are their public logs, as they were on ${FETCHED}. Your browser verifies them.`}
        suggestion="Select an event to see who signed it and what it anchors."
      >
        <Timeline {...timeline} />
      </Section>
      <Section
        id="delegation"
        title="Verify the logs of GLEIF"
        description="All that is verified in the timeline comes from one call to verify. The dates are apart from it, since nobody signs them."
        suggestion={
          <>
            Change <code>verify(logs)</code> to <code>verify(logs.slice(0, 5000))</code>. Only the first events of Root
            are left.
          </>
        }
      >
        <Program fileName="delegation.js" code={delegation} files={GLEIF_FILES} run={run} />
      </Section>
    </Layout>
  );
}
