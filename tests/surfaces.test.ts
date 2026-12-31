import { expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";

interface Surface {
  readonly paths: ReadonlyArray<string>;
  readonly class_taxonomy: string;
}

// admits: boundary-io: moving a source folder or renaming a class file leaves its surface unchecked, and the schema linter does not read the tree.
test("every surface path matches a file and every class file declares a class", () => {
  const { surfaces } = Bun.YAML.parse(readFileSync(".claude/surfaces.yml", "utf8")) as { surfaces: Record<string, Surface> };
  const broken: Array<string> = [];
  for (const [name, { paths, class_taxonomy: classes }] of Object.entries(surfaces)) {
    for (const path of paths) {
      if (new Bun.Glob(path).scanSync(".").next().done) broken.push(`${name}: ${path} matches no file`);
    }
    if (!existsSync(classes) || !/^## [A-Z]+\d+: /m.test(readFileSync(classes, "utf8"))) {
      broken.push(`${name}: ${classes} declares no class`);
    }
  }
  expect(Object.keys(surfaces).length).toBeGreaterThan(0);
  expect(broken).toEqual([]);
});
