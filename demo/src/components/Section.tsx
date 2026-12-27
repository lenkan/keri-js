import type { ReactNode } from "react";
import classes from "./Section.module.css";

export interface SectionProps {
  /** What a link to it names */
  id: string;
  title: string;
  description: string;
  /** Something for the reader to do */
  suggestion?: ReactNode;
  children: ReactNode;
}

export function Section({ id, title, description, suggestion, children }: SectionProps) {
  return (
    <section id={id} className={classes.section} aria-labelledby={`${id}-title`}>
      <div className="content">
        <h2 id={`${id}-title`} className={classes.title}>
          {title}
        </h2>
        <p className={classes.description}>{description}</p>
        {children}
        {suggestion && (
          <p className={classes.suggestion}>
            <strong>Try it:</strong> {suggestion}
          </p>
        )}
      </div>
    </section>
  );
}
