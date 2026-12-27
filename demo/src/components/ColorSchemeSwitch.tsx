import { ActionIcon, useComputedColorScheme, useMantineColorScheme } from "@mantine/core";
import { useColorScheme } from "@mantine/hooks";

const MOON = "M20 14.5A8.5 8.5 0 1 1 9.5 4 7 7 0 0 0 20 14.5Z";
const SUN =
  "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8ZM12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4";

export function ColorSchemeSwitch() {
  const { setColorScheme } = useMantineColorScheme();
  // Read in an effect, so that hydration starts from what the build rendered
  const system = useColorScheme("light");
  const current = useComputedColorScheme("light");
  const other = current === "dark" ? "light" : "dark";

  return (
    <ActionIcon
      variant="default"
      size="lg"
      aria-label={`Switch to ${other} mode`}
      // Choosing what the system has is to follow it again
      onClick={() => setColorScheme(other === system ? "auto" : other)}
    >
      <svg
        viewBox="0 0 24 24"
        width="18"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d={other === "dark" ? MOON : SUN} />
      </svg>
    </ActionIcon>
  );
}
