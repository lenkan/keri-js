import { javascript } from "@codemirror/lang-javascript";
import { HighlightStyle, syntaxHighlighting } from "@codemirror/language";
import { keymap } from "@codemirror/view";
import { tags } from "@lezer/highlight";
import { EditorView, minimalSetup } from "codemirror";
import { useEffect, useRef } from "react";

const highlighting = HighlightStyle.define([
  { tag: tags.keyword, color: "var(--code-keyword)" },
  { tag: [tags.string, tags.number, tags.bool], color: "var(--code-value)" },
  { tag: tags.comment, color: "var(--code-comment)" },
  { tag: tags.function(tags.variableName), color: "var(--code-function)" },
  { tag: tags.function(tags.propertyName), color: "var(--code-function)" },
]);

const theme = EditorView.theme(
  {
    "&": { fontSize: "0.85rem" },
    "&.cm-focused": { outline: "none" },
    ".cm-content": { padding: "1.25rem 0", caretColor: "var(--signal)" },
    ".cm-line": { padding: "0 1.25rem" },
    ".cm-scroller": { fontFamily: "var(--mantine-font-family-monospace)", lineHeight: "1.6" },
  },
  { dark: true },
);

export interface EditorProps {
  label: string;
  /** What it starts with. Give the editor another `key` to start over. */
  initialCode: string;
  onChange: (code: string) => void;
}

/** Ctrl+Enter submits the form that it is in. Tab moves on, so that the keyboard is not trapped. */
export function Editor({ label, initialCode, onChange }: EditorProps) {
  const parent = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!parent.current) {
      return;
    }

    const view = new EditorView({
      doc: initialCode,
      parent: parent.current,
      extensions: [
        keymap.of([
          {
            key: "Mod-Enter",
            run: ({ dom }) => {
              dom.closest("form")?.requestSubmit();
              return true;
            },
          },
        ]),
        minimalSetup,
        javascript(),
        syntaxHighlighting(highlighting),
        theme,
        EditorView.contentAttributes.of({ "aria-label": label }),
        EditorView.updateListener.of((update) => {
          if (update.docChanged) {
            onChange(update.state.doc.toString());
          }
        }),
      ],
    });

    return () => view.destroy();
  }, [label, initialCode, onChange]);

  return <div ref={parent} />;
}
