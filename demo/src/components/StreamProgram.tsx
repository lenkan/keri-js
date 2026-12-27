import { Textarea } from "@mantine/core";
import { useState } from "react";
import example from "../../../fixtures/credential.cesr?raw";
import code from "../examples/verify.ts?raw";
import type { Runner } from "../runner/run.ts";
import { Program } from "./Program.tsx";
import classes from "./StreamProgram.module.css";

export function StreamProgram({ run }: { run: Runner }) {
  const [stream, setStream] = useState(example);

  return (
    <>
      <Textarea
        label="CESR stream"
        description="The example is a credential from KERIpy. The stream is not sent anywhere."
        size="md"
        rows={6}
        mb="lg"
        spellCheck={false}
        classNames={{ input: classes.input, description: classes.description }}
        value={stream}
        onChange={(event) => setStream(event.currentTarget.value)}
      />
      <Program
        fileName="verify.js"
        code={code}
        files={{ "./stream.ts": `export const stream = ${JSON.stringify(stream.trim())};` }}
        run={run}
      />
    </>
  );
}
