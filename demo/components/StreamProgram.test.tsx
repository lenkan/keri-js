import assert from "node:assert/strict";
import { basename } from "node:path";
import { MantineProvider } from "@mantine/core";
import { render, screen } from "@testing-library/react";
import { userEvent } from "@testing-library/user-event";
import { describe, test, vi } from "vitest";
import { run } from "../runner/run.ts";
import { StreamProgram } from "./StreamProgram.tsx";

vi.mock("../runner/run.ts");

describe(basename(import.meta.url), () => {
  test("should run with the stream that was pasted", async () => {
    const user = userEvent.setup();
    render(<StreamProgram />, { wrapper: MantineProvider });

    await user.clear(screen.getByLabelText("CESR stream"));
    await user.paste('{"v":"KERI10JSON"}');
    await user.click(screen.getByRole("button", { name: "Run" }));

    assert.deepEqual(vi.mocked(run).mock.lastCall?.[0].files, {
      "./stream.ts": 'export const stream = "{\\"v\\":\\"KERI10JSON\\"}";',
    });
  });
});
