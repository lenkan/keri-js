import { PageMeta } from "../components/PageMeta.tsx";
import { Home } from "../pages/Home.tsx";

export default function HomeRoute() {
  return (
    <>
      <PageMeta
        path=""
        title="KERI for JavaScript and TypeScript | keri-js"
        description="KERI (Key Event Receipt Infrastructure) for JavaScript and TypeScript. Create identifiers, rotate keys and verify ACDC credentials, with examples that you can edit and run."
      />
      <Home />
    </>
  );
}
