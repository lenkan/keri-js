import { ColorSchemeSwitch } from "./ColorSchemeSwitch.tsx";
import classes from "./Header.module.css";
import { Logo } from "./Logo.tsx";

export interface HeaderProps {
  links: readonly { readonly id: string; readonly label: string }[];
}

export function Header({ links }: HeaderProps) {
  return (
    <header className={classes.header}>
      <div className={`content ${classes.row}`}>
        <a href="#top" className={classes.logo}>
          <Logo />
        </a>
        <nav aria-label="Sections" className={classes.links}>
          {links.map(({ id, label }) => (
            <a key={id} href={`#${id}`}>
              {label}
            </a>
          ))}
        </nav>
        <div className={classes.actions}>
          <a href="https://github.com/lenkan/keri-js">GitHub</a>
          <ColorSchemeSwitch />
        </div>
      </div>
    </header>
  );
}
