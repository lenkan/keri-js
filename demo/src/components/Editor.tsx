import { javascript } from "@codemirror/lang-javascript";
import { HighlightStyle, syntaxHighlighting } from "@codemirror/language";
import { Compartment } from "@codemirror/state";
import { keymap } from "@codemirror/view";
import { tags } from "@lezer/highlight";
import { vim as vimMode } from "@replit/codemirror-vim";
import { EditorView, minimalSetup } from "codemirror";
import { useEffect, useRef, useState } from "react";
import classes from "./Editor.module.css";

const vimCompartment = new Compartment();

const highlighting = HighlightStyle.define([
  { tag: tags.keyword, color: "var(--link)" },
  { tag: tags.string, color: "var(--success)" },
  { tag: tags.comment, color: "var(--muted)" },
]);

const theme = EditorView.theme({
  "&": { fontSize: "0.85rem" },
  "&.cm-focused": { outline: "none" },
  ".cm-content": { padding: "1.25rem 0" },
  // CodeMirror draws the cursor, black unless the theme says that it is dark
  ".cm-cursor": { borderLeftColor: "var(--text)" },
  ".cm-line": { padding: "0 1.25rem" },
  ".cm-scroller": { fontFamily: "var(--mantine-font-family-monospace)", lineHeight: "1.6" },
  "& > .cm-scroller > .cm-selectionLayer .cm-selectionBackground, &.cm-focused > .cm-scroller > .cm-selectionLayer .cm-selectionBackground":
    { background: "color-mix(in srgb, var(--link) 30%, transparent)" },
  ".cm-panels": { backgroundColor: "var(--bg)", color: "var(--muted)" },
  ".cm-panels-bottom": { borderTop: "1px solid var(--border)" },
  ".cm-panels .cm-vim-panel": { padding: "0.25rem 1.25rem", fontFamily: "var(--mantine-font-family-monospace)" },
  ".cm-vim-panel input": { color: "var(--text)", font: "inherit" },
  // The cursor of vim has a color of its own, which takes a more specific selector to replace
  "&.cm-focused .cm-fat-cursor.cm-cursor-primary": {
    background: "var(--accent)",
    color: "var(--on-accent) !important",
  },
  "&:not(.cm-focused) .cm-fat-cursor.cm-cursor-primary": { outline: "1px solid var(--control)" },
});

export interface EditorProps {
  label: string;
  /** What it starts with. Give the editor another `key` to start over. */
  initialCode: string;
  vim: boolean;
  onChange: (code: string) => void;
}

/** Ctrl+Enter submits the form that it is in. Tab moves on, so that the keyboard is not trapped. */
export function Editor({ label, initialCode, vim, onChange }: EditorProps) {
  const parent = useRef<HTMLDivElement>(null);
  const [view, setView] = useState<EditorView | null>(null);

  useEffect(() => {
    if (!parent.current) {
      return;
    }

    const view = new EditorView({
      doc: initialCode,
      parent: parent.current,
      extensions: [
        // Before every keymap, or they take the keys first
        vimCompartment.of([]),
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

    setView(view);
    return () => view.destroy();
  }, [label, initialCode, onChange]);

  useEffect(() => {
    view?.dispatch({ effects: vimCompartment.reconfigure(vim ? vimMode({ status: true }) : []) });
  }, [view, vim]);

  return (
    <>
      {/* For the HTML that is built, until CodeMirror has started */}
      {!view && <pre className={classes.fallback}>{initialCode}</pre>}
      <div ref={parent} />
    </>
  );
}
