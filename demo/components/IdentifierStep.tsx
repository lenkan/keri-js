import { Button, Code, Group, Switch, Text } from "@mantine/core";
import { useState } from "react";
import { createIssuer, type Issuer, rotateIssuer } from "../keri/issuer.ts";
import type { Network } from "../keri/network.ts";
import { readFunctions } from "../source.ts";
import { EventList } from "./EventList.tsx";
import { Step } from "./Step.tsx";
import { Waiting } from "./Waiting.tsx";

const CODE = readFunctions("identifier", ["createIdentifier", "collectReceipts", "rotate"]);

export interface IdentifierStepProps {
  network: Network;
  acme: Issuer | null;
  busy: boolean;
  onChange: (acme: Issuer) => void;
}

export function IdentifierStep({ network, acme, busy, onChange }: IdentifierStepProps) {
  const { witnesses } = network;
  const [offline, setOffline] = useState<readonly string[]>([]);

  function setOnline(identifier: string, online: boolean): void {
    network.setOnline(identifier, online);
    setOffline(online ? offline.filter((other) => other !== identifier) : [...offline, identifier]);
  }

  return (
    <Step
      title="1. Create an identifier"
      description="Acme makes its own identifier. Three witnesses vouch for its events, and two of them are enough. Turn them off to see what happens."
      code={CODE}
    >
      <Group>
        {witnesses.map(({ name, identifier }) => (
          <Switch
            key={identifier}
            label={name}
            checked={!offline.includes(identifier)}
            onChange={(event) => setOnline(identifier, event.currentTarget.checked)}
          />
        ))}
      </Group>
      <Group>
        <Button
          disabled={acme !== null}
          loading={busy && !acme?.log}
          onClick={() => onChange(createIssuer(witnesses.map(({ identifier }) => identifier)))}
        >
          Create identifier
        </Button>
        <Button
          variant="default"
          disabled={!acme?.log || acme.pending !== null || busy}
          onClick={() => acme && onChange(rotateIssuer(acme))}
        >
          Rotate keys
        </Button>
      </Group>
      {acme?.pending && !acme.anchoring && !busy && (
        <Waiting issuer={acme} witnesses={witnesses} busy={busy} onRetry={() => onChange(acme)} />
      )}
      {acme?.log && (
        <>
          <Text size="sm">
            Acme is <Code style={{ wordBreak: "break-all" }}>{acme.log.identifier}</Code>
          </Text>
          <EventList log={acme.log} witnesses={witnesses} />
        </>
      )}
    </Step>
  );
}
