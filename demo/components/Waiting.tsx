import { Alert, Button, Text } from "@mantine/core";
import type { Issuer } from "../keri/issuer.ts";
import type { NamedWitness } from "../keri/network.ts";

export interface WaitingProps {
  issuer: Issuer;
  witnesses: readonly NamedWitness[];
  busy: boolean;
  onRetry: () => void;
}

export function Waiting({ issuer, witnesses, busy, onRetry }: WaitingProps) {
  const missing = issuer.pending?.missing.receipts ?? [];
  const names = witnesses.filter(({ identifier }) => missing.includes(identifier)).map(({ name }) => name);

  return (
    <Alert color="yellow" title="The event is pending">
      <Text size="sm" mb="sm">
        It needs receipts from two witnesses. Missing: {names.join(", ")}. Turn one on in step 1, and ask again.
      </Text>
      <Button size="xs" variant="default" loading={busy} onClick={onRetry}>
        Ask again
      </Button>
    </Alert>
  );
}
