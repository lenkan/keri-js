import type { ReactNode } from "react";
import { Header, type HeaderProps } from "./Header.tsx";

export interface LayoutProps extends HeaderProps {
  children: ReactNode;
}

export function Layout({ current, children }: LayoutProps) {
  return (
    <>
      <Header current={current} />
      <main>{children}</main>
      <footer>
        <div className="content">
          <a href="https://github.com/lenkan/keri-js">Source on GitHub</a>. Apache 2.0 license. Cryptography by{" "}
          <a href="https://paulmillr.com/noble/">noble</a>.
        </div>
      </footer>
    </>
  );
}
