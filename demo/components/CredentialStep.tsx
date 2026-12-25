import { Badge, Button, Code, Group, Text, TextInput } from "@mantine/core";
import { useState } from "react";
import { type Issuer, issueBadge, openRegistry, revokeBadge } from "../keri/issuer.ts";
import type { NamedWitness } from "../keri/network.ts";
import { readFunctions } from "../source.ts";
import { Step } from "./Step.tsx";
import { Waiting } from "./Waiting.tsx";

const CODE = readFunctions("issuer", ["openRegistry", "issueBadge", "revokeBadge", "settle"]);

export interface CredentialStepProps {
  witnesses: readonly NamedWitness[];
  acme: Issuer | null;
  holder: string;
  busy: boolean;
  onChange: (acme: Issuer) => void;
}

export function CredentialStep({ witnesses, acme, holder, busy, onChange }: CredentialStepProps) {
  const [name, setName] = useState("Alice");
  const ready = acme?.log && !acme.pending && !busy ? acme : null;
  const issuance = acme?.issuance;

  return (
    <Step
      title="2. Issue a credential"
      description="Acme gives Alice a guest badge. The registry records whether it is issued or revoked, and Acme anchors every change in its own log."
      code={CODE}
    >
      <TextInput label="Name on the badge" value={name} onChange={(event) => setName(event.currentTarget.value)} />
      <Group>
        <Button disabled={!ready || ready.registry !== null} onClick={() => ready && onChange(openRegistry(ready))}>
          Create registry
        </Button>
        <Button
          disabled={!ready?.registry}
          onClick={() => ready && onChange(issueBadge(ready, holder, { name, role: "guest" }))}
        >
          Issue badge
        </Button>
        <Button
          color="red"
          variant="light"
          disabled={ready?.issuance?.status !== "issued"}
          onClick={() => ready && onChange(revokeBadge(ready))}
        >
          Revoke badge
        </Button>
      </Group>
      {acme?.pending && acme.anchoring && !busy && (
        <Waiting issuer={acme} witnesses={witnesses} busy={busy} onRetry={() => onChange(acme)} />
      )}
      {acme?.registry && !issuance && <Text size="sm">The registry is ready.</Text>}
      {issuance && (
        <>
          <Group gap="xs">
            <Text size="sm">The badge is</Text>
            <Badge color={issuance.status === "issued" ? "teal" : "red"}>{issuance.status}</Badge>
          </Group>
          <Code block>{JSON.stringify(issuance.credential.claims, null, 2)}</Code>
        </>
      )}
    </Step>
  );
}
