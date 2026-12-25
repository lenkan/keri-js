import { Anchor, Container, Stack, Text, Title } from "@mantine/core";
import { useState } from "react";
import { CredentialStep } from "./components/CredentialStep.tsx";
import { GateStep } from "./components/GateStep.tsx";
import { IdentifierStep } from "./components/IdentifierStep.tsx";
import { StreamStep } from "./components/StreamStep.tsx";
import { createPerson } from "./keri/identifier.ts";
import { type Issuer, settle } from "./keri/issuer.ts";
import { Network } from "./keri/network.ts";

export function App() {
  const [network] = useState(() => new Network(["Wan", "Wil", "Wes"]));
  const [alice] = useState(createPerson);
  const [mallory] = useState(createPerson);
  const [gate] = useState(() => createPerson().log.identifier);
  const [acme, setAcme] = useState<Issuer | null>(null);
  // What Alice has got from Acme. She keeps it when Acme revokes the badge.
  const [held, setHeld] = useState<Issuer | null>(null);
  const [busy, setBusy] = useState(false);

  async function change(next: Issuer): Promise<void> {
    setBusy(true);
    setAcme(next);
    const settled = await settle(next, network.receiptor);
    setAcme(settled);
    if (settled.issuance?.status === "issued") {
      setHeld(settled);
    }
    setBusy(false);
  }

  return (
    <Container component="main" size="xl" py="xl">
      <Stack gap="xl">
        <header>
          <Title order={1}>keri</Title>
          <Text>
            Identifiers and credentials that anyone can verify. Everything on this page runs in your browser with the{" "}
            <Anchor href="https://github.com/lenkan/keri-js">keri</Anchor> package, the witnesses too. Reload to start
            over.
          </Text>
        </header>
        <IdentifierStep network={network} acme={acme} busy={busy} onChange={change} />
        <CredentialStep
          witnesses={network.witnesses}
          acme={acme}
          holder={alice.log.identifier}
          busy={busy}
          onChange={change}
        />
        <GateStep acme={acme} held={held} alice={alice} mallory={mallory} gate={gate} />
        <StreamStep />
      </Stack>
    </Container>
  );
}
