import { Alert, Button, Code, Group, List, Text, Textarea } from "@mantine/core";
import { type Verification, verify } from "keri";
import { useState } from "react";
import example from "../../fixtures/credential.cesr?raw";
import { Step } from "./Step.tsx";

const CODE = `const { logs, pending, issuances, messages, problems } = await verify([stream]);`;

export function StreamStep() {
  const [stream, setStream] = useState("");
  const [result, setResult] = useState<Verification | null>(null);

  function writeStream(text: string): void {
    setStream(text);
    setResult(null);
  }

  return (
    <Step
      title="4. Verify your own stream"
      description="Paste a CESR stream from any KERI implementation. It does not leave your browser."
      code={CODE}
    >
      <Textarea
        label="CESR stream"
        rows={8}
        styles={{ input: { fontFamily: "var(--mantine-font-family-monospace)", fontSize: 12, wordBreak: "break-all" } }}
        value={stream}
        onChange={(event) => writeStream(event.currentTarget.value)}
      />
      <Group>
        <Button disabled={!stream.trim()} onClick={async () => setResult(await verify([stream.trim()]))}>
          Verify
        </Button>
        <Button variant="default" onClick={() => writeStream(example)}>
          Use a credential made by KERIpy
        </Button>
      </Group>
      {result && <Result result={result} />}
    </Step>
  );
}

function Result({ result }: { result: Verification }) {
  const verified = [
    ...Array.from(result.logs.values(), ({ identifier, state }) => ({
      id: identifier,
      text: `Identifier, ${state.sequence + 1} events`,
    })),
    ...Array.from(result.pending.values(), ({ identifier }) => ({
      id: `${identifier} `,
      text: "Identifier with an event that still lacks something",
    })),
    ...Array.from(result.issuances.values(), ({ credential, status }) => ({
      id: credential.said,
      text: `Credential, ${status}`,
    })),
    ...result.messages.map(({ said, kind, route }) => ({ id: said, text: `Signed ${kind}, ${route}` })),
  ];

  return (
    <>
      {verified.length > 0 && (
        <Alert color="teal" title="Verified" role="status">
          <List size="sm">
            {verified.map(({ id, text }) => (
              <List.Item key={id}>
                {text}: <Code style={{ wordBreak: "break-all" }}>{id.trim()}</Code>
              </List.Item>
            ))}
          </List>
        </Alert>
      )}
      {result.problems.length > 0 && (
        <Alert color="red" title="Problems" role="status">
          <List size="sm">
            {result.problems.map(({ kind, subject, detail }) => (
              <List.Item key={`${kind} ${subject} ${detail}`} style={{ wordBreak: "break-word" }}>
                {detail}
              </List.Item>
            ))}
          </List>
        </Alert>
      )}
      {verified.length === 0 && result.problems.length === 0 && <Text size="sm">There is nothing in it.</Text>}
    </>
  );
}
