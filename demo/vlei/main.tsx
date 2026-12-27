import { useTimeline } from "../gleif/use-timeline.ts";
import { Vlei } from "../pages/Vlei.tsx";
import { renderPage } from "../render.tsx";

function Page() {
  return <Vlei timeline={useTimeline()} />;
}

renderPage(<Page />);
