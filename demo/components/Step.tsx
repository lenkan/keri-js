import { Card, Code, Grid, ScrollArea, Stack, Text, Title } from "@mantine/core";
import type { ReactNode } from "react";

export interface StepProps {
  title: string;
  description: string;
  code: string;
  children: ReactNode;
}

export function Step({ title, description, code, children }: StepProps) {
  return (
    <Card component="section" withBorder radius="md" padding="lg">
      <Title order={2} size="h3">
        {title}
      </Title>
      <Text c="dimmed" mb="md">
        {description}
      </Text>
      <Grid gap="lg">
        <Grid.Col span={{ base: 12, md: 6 }}>
          <Stack>{children}</Stack>
        </Grid.Col>
        <Grid.Col span={{ base: 12, md: 6 }}>
          <Text size="sm" fw={500} mb={4}>
            The code behind it
          </Text>
          <ScrollArea.Autosize mah={420} type="auto">
            <Code block>{code}</Code>
          </ScrollArea.Autosize>
        </Grid.Col>
      </Grid>
    </Card>
  );
}
