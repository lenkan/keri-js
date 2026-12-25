import { Alert, Button, Group, List, SegmentedControl, Switch, Text, Textarea } from "@mantine/core";
import { useState } from "react";
import type { Person } from "../keri/identifier.ts";
import type { Issuer } from "../keri/issuer.ts";
import { type Answer, askGate, lookUp, present } from "../keri/presentation.ts";
import { readFunctions } from "../source.ts";
import { Step } from "./Step.tsx";

const CODE = readFunctions("presentation", ["present", "lookUp", "askGate"]);

export interface GateStepProps {
  acme: Issuer | null;
  /** Acme when it issued the badge, which is what Alice can show */
  held: Issuer | null;
  alice: Person;
  mallory: Person;
  gate: string;
}

export function GateStep({ acme, held, alice, mallory, gate }: GateStepProps) {
  const [presenter, setPresenter] = useState("Alice");
  const [informed, setInformed] = useState(false);
  const [stream, setStream] = useState("");
  const [answer, setAnswer] = useState<Answer | null>(null);
  const [asking, setAsking] = useState(false);
  // As it was when the gate answered, since Acme can revoke the badge after that
  const [revoked, setRevoked] = useState(false);

  function writeStream(text: string): void {
    setStream(text);
    setAnswer(null);
  }

  function presentBadge(): void {
    if (!held?.log || !held.registry || !held.issuance) {
      return;
    }

    const { log: issuer, registry, issuance } = held;
    const sender = presenter === "Alice" ? alice : mallory;
    writeStream(present({ sender, issuer, registry, issuance, recipient: gate }));
  }

  async function ask(): Promise<void> {
    if (!acme?.log) {
      return;
    }

    setAsking(true);
    setRevoked(acme.issuance?.status === "revoked");
    const known = await lookUp(informed ? acme : null);
    setAnswer(await askGate({ identifier: gate, trusted: acme.log.identifier, known }, stream));
    setAsking(false);
  }

  return (
    <Step
      title="3. Present it at the gate"
      description="The gate opens for badges from Acme. It gets one stream of text and trusts nothing in it that it cannot verify. Try to fool it."
      code={CODE}
    >
      <Group>
        <SegmentedControl
          aria-label="Who presents the badge"
          data={["Alice", "Mallory"]}
          value={presenter}
          onChange={setPresenter}
        />
        <Button disabled={!held} onClick={presentBadge}>
          Present badge
        </Button>
        <Button
          variant="default"
          disabled={!stream.includes('"role":"guest"')}
          onClick={() => writeStream(stream.replace('"role":"guest"', '"role":"admin"'))}
        >
          Change guest to admin
        </Button>
      </Group>
      <Textarea
        label="What the gate receives"
        description="You can edit it"
        rows={8}
        styles={{ input: { fontFamily: "var(--mantine-font-family-monospace)", fontSize: 12, wordBreak: "break-all" } }}
        value={stream}
        onChange={(event) => writeStream(event.currentTarget.value)}
      />
      <Switch
        label="The gate asks Acme for the latest status first"
        checked={informed}
        onChange={(event) => {
          setInformed(event.currentTarget.checked);
          setAnswer(null);
        }}
      />
      <Group>
        <Button disabled={!stream} loading={asking} onClick={ask}>
          Show it to the gate
        </Button>
      </Group>
      {answer?.open && (
        <Alert color="teal" title="The gate opens" role="status">
          <Text size="sm">
            Welcome {String(answer.claims?.name)}, {String(answer.claims?.role)}.
          </Text>
          {revoked && (
            <Text size="sm" mt="xs">
              The badge is revoked, but nothing the gate has seen says so. A verifier has to ask the issuer for the
              latest status.
            </Text>
          )}
        </Alert>
      )}
      {answer && !answer.open && (
        <Alert color="red" title="The gate stays closed" role="status">
          <List size="sm">
            {answer.reasons.map((reason) => (
              <List.Item key={reason} style={{ wordBreak: "break-word" }}>
                {reason}
              </List.Item>
            ))}
          </List>
        </Alert>
      )}
    </Step>
  );
}
