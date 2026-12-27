import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { latestRelease, nextVersion, release } from "./changelog.ts";

function changelog(unreleased: string, latest = "0.1.2"): string {
  return `# Changelog\n\n## Unreleased\n\n${unreleased}\n\n## ${latest} - 2026-03-29\n\n### Fixed\n\n- Old\n`;
}

describe("latestRelease", () => {
  test("gives the newest version and its notes, not those of Unreleased or an older version", () => {
    const text = `${changelog("### Added\n\n- New", "0.2.0")}\n## 0.1.0 - 2026-01-01\n\n- Older\n`;

    assert.deepEqual(latestRelease(text), { version: "0.2.0", notes: "### Fixed\n\n- Old" });
  });

  test("throws without a release", () => {
    assert.throws(() => latestRelease("# Changelog\n\n## Unreleased\n"), /no release/);
  });
});

describe("nextVersion", () => {
  test("gives a minor version for a breaking change", () => {
    assert.equal(nextVersion(changelog("### Breaking\n\n- A change")), "0.2.0");
  });

  test("gives a minor version for an addition", () => {
    assert.equal(nextVersion(changelog("### Added\n\n- A change")), "0.2.0");
  });

  test("gives a patch version for only fixes", () => {
    assert.equal(nextVersion(changelog("### Fixed\n\n- A change")), "0.1.3");
  });

  test("gives a minor version for an addition next to a fix", () => {
    assert.equal(nextVersion(changelog("### Added\n\n- One\n\n### Fixed\n\n- Two")), "0.2.0");
  });

  test("counts the minor version as a number", () => {
    assert.equal(nextVersion(changelog("### Added\n\n- A change", "0.9.0")), "0.10.0");
  });

  test("throws when there is nothing to release", () => {
    assert.throws(() => nextVersion(changelog("")), /Nothing to release/);
  });

  test("throws on a heading without entries", () => {
    assert.throws(() => nextVersion(changelog("### Added")), /Nothing to release/);
  });

  test("throws on an unknown heading", () => {
    assert.throws(() => nextVersion(changelog("### Changed\n\n- A change")), /Unknown heading Changed/);
  });

  test("throws on an entry without a heading", () => {
    assert.throws(() => nextVersion(changelog("- A change")), /no heading/);
  });
});

describe("release", () => {
  test("moves the entries to the version, and leaves Unreleased empty", () => {
    const text = release({ changelog: changelog("### Added\n\n- New"), version: "0.2.0", date: "2026-12-27" });

    assert.match(text, /## Unreleased\n\n## 0\.2\.0 - 2026-12-27\n\n### Added\n\n- New\n/);
    assert.deepEqual(latestRelease(text), { version: "0.2.0", notes: "### Added\n\n- New" });
  });

  test("throws on a prerelease version", () => {
    const args = { changelog: changelog(""), version: "0.2.0-rc.1", date: "2026-12-27" };

    assert.throws(() => release(args), /Expected a version such as/);
  });

  test("throws on the same version", () => {
    const args = { changelog: changelog(""), version: "0.1.2", date: "2026-12-27" };

    assert.throws(() => release(args), /higher than 0\.1\.2/);
  });

  test("throws on a lower version", () => {
    const args = { changelog: changelog(""), version: "0.1.1", date: "2026-12-27" };

    assert.throws(() => release(args), /higher than 0\.1\.2/);
  });
});
