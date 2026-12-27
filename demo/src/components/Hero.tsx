import { Group } from "@mantine/core";
import type { ReactNode } from "react";
import classes from "./Hero.module.css";

export interface HeroProps {
  title: string;
  description: ReactNode;
  /** The buttons */
  children: ReactNode;
}

export function Hero({ title, description, children }: HeroProps) {
  return (
    <div className={classes.hero}>
      <div className="content">
        <h1 className={classes.title}>{title}</h1>
        <p className={classes.description}>{description}</p>
        <Group gap="md">{children}</Group>
      </div>
    </div>
  );
}
