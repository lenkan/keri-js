const HEADINGS = ["Breaking", "Added", "Fixed"];

interface Section {
  title: string;
  body: string;
}

interface ReleaseArgs {
  changelog: string;
  version: string;
  date: string;
}

function readSections(changelog: string): Section[] {
  return changelog
    .split(/^## /m)
    .slice(1)
    .map((section) => {
      const [title, ...body] = section.split("\n");
      return { title: title.trim(), body: body.join("\n").trim() };
    });
}

function readVersion(version: string): number[] {
  if (!/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(version)) {
    throw new Error(`Expected a version such as 1.2.3, got ${version}`);
  }
  return version.split(".").map(Number);
}

export function latestRelease(changelog: string): { version: string; notes: string } {
  const section = readSections(changelog).find(({ title }) => title !== "Unreleased");
  if (!section) {
    throw new Error("The changelog has no release");
  }
  const [version] = section.title.split(" ");
  readVersion(version);
  return { version, notes: section.body };
}

export function nextVersion(changelog: string): string {
  const unreleased = readSections(changelog).find(({ title }) => title === "Unreleased")?.body ?? "";
  const headings = new Set<string>();
  let heading: string | undefined;

  for (const line of unreleased.split("\n")) {
    if (line.startsWith("### ")) {
      heading = line.slice(4).trim();
      if (!HEADINGS.includes(heading)) {
        throw new Error(`Unknown heading ${heading}, expected one of ${HEADINGS.join(", ")}`);
      }
    } else if (line.startsWith("- ")) {
      if (!heading) {
        throw new Error(`An entry has no heading: ${line}`);
      }
      headings.add(heading);
    }
  }

  if (headings.size === 0) {
    throw new Error("Nothing to release, since Unreleased has no entries");
  }

  const [major, minor, patch] = readVersion(latestRelease(changelog).version);
  if (headings.size === 1 && headings.has("Fixed")) {
    return `${major}.${minor}.${patch + 1}`;
  }
  return `${major}.${minor + 1}.0`;
}

function isHigher(version: string, than: string): boolean {
  const other = readVersion(than);
  const parts = readVersion(version);
  const index = parts.findIndex((part, i) => part !== other[i]);
  return index >= 0 && parts[index] > other[index];
}

export function release({ changelog, version, date }: ReleaseArgs): string {
  const latest = latestRelease(changelog).version;
  // A version that has a tag already would not be published
  if (!isHigher(version, latest)) {
    throw new Error(`Expected a version higher than ${latest}, got ${version}`);
  }
  return changelog.replace("## Unreleased\n", `## Unreleased\n\n## ${version} - ${date}\n`);
}
