import { ColorSchemeSwitch } from "./ColorSchemeSwitch.tsx";
import classes from "./Header.module.css";
import { Logo } from "./Logo.tsx";

export interface HeaderProps {
  /** The page that it is on */
  current: "home" | "vlei";
}

export function Header({ current }: HeaderProps) {
  // Relative, since GitHub Pages serves the pages from a path
  const home = current === "home" ? "./" : "../";

  return (
    <header className={classes.header}>
      <div className={`content ${classes.row}`}>
        <a href={`${home}#top`} className={classes.logo}>
          <Logo />
        </a>
        <nav aria-label="Pages" className={classes.links}>
          <a href={`${home}#identifier`} aria-current={current === "home" ? "page" : undefined}>
            Examples
          </a>
          <a href={`${home}vlei/`} aria-current={current === "vlei" ? "page" : undefined}>
            vLEI
          </a>
        </nav>
        <div className={classes.actions}>
          <a href="https://github.com/lenkan/keri-js" className={classes.source}>
            GitHub
          </a>
          <ColorSchemeSwitch />
        </div>
      </div>
    </header>
  );
}
