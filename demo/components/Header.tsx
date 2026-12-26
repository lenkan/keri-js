import classes from "./Header.module.css";

export interface HeaderProps {
  links: readonly { readonly id: string; readonly label: string }[];
}

export function Header({ links }: HeaderProps) {
  return (
    <header className={classes.header}>
      <div className={`content ${classes.row}`}>
        <a href="#top" className={classes.name}>
          keri
        </a>
        <nav aria-label="Sections" className={classes.links}>
          {links.map(({ id, label }) => (
            <a key={id} href={`#${id}`}>
              {label}
            </a>
          ))}
        </nav>
        <a href="https://github.com/lenkan/keri-js">GitHub</a>
      </div>
    </header>
  );
}
