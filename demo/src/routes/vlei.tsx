import { PageMeta } from "../components/PageMeta.tsx";
import { useTimeline } from "../gleif/use-timeline.ts";
import { Vlei } from "../pages/Vlei.tsx";

export default function VleiRoute() {
  return (
    <>
      <PageMeta
        path="vlei/"
        title="Verify the vLEI in your browser | keri-js"
        description="Follow the vLEI to its root, and verify the public logs of GLEIF in your browser"
      />
      <Vlei timeline={useTimeline()} />
    </>
  );
}
