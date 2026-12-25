import { Accordion, Badge, Code, Group, Text } from "@mantine/core";
import type { KeyEventLog } from "keri";
import type { NamedWitness } from "../keri/network.ts";

export interface EventListProps {
  log: KeyEventLog;
  witnesses: readonly NamedWitness[];
}

export function EventList({ log, witnesses }: EventListProps) {
  return (
    <Accordion variant="contained">
      {log.events.map((event, index) => (
        <Accordion.Item key={event.digest} value={event.digest}>
          <Accordion.Control>
            <Group gap="xs">
              <Text size="sm">
                {event.sequence}. {event.type}
              </Text>
              {witnesses
                .filter(({ identifier }) => event.receipts.includes(identifier))
                .map(({ name, identifier }) => (
                  <Badge key={identifier} size="sm" variant="light" color="teal" tt="none">
                    {name}
                  </Badge>
                ))}
            </Group>
          </Accordion.Control>
          <Accordion.Panel>
            <Code block>{JSON.stringify(log.messages[index].body, null, 2)}</Code>
          </Accordion.Panel>
        </Accordion.Item>
      ))}
    </Accordion>
  );
}
