import { Button, type ButtonProps, Kbd } from "@mantine/core";
import { useOs } from "@mantine/hooks";
import type { ComponentPropsWithoutRef } from "react";
import classes from "./ShortcutButton.module.css";

export interface ShortcutButtonProps extends ButtonProps, Omit<ComponentPropsWithoutRef<"button">, keyof ButtonProps> {
  /** Pressed together with Ctrl, or ⌘ on Apple devices. The button does not bind it. */
  shortcut: string;
}

const SYMBOLS: Record<string, string> = { Enter: "↵" };

export function ShortcutButton({ shortcut, ...props }: ShortcutButtonProps) {
  const os = useOs();
  // What CodeMirror takes `Mod` to be
  const apple = os === "macos" || os === "ios";

  return (
    <Button
      {...props}
      aria-keyshortcuts={`${apple ? "Meta" : "Control"}+${shortcut}`}
      rightSection={
        <Kbd size="xs" className={classes.keys} aria-hidden>
          {apple ? "⌘" : "Ctrl"} {SYMBOLS[shortcut] ?? shortcut}
        </Kbd>
      }
    />
  );
}
