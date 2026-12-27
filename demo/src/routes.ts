import { index, type RouteConfig, route } from "@react-router/dev/routes";
import { PAGES } from "./site.ts";

export default [
  ...PAGES.map(({ path, file }) => (path === "" ? index(file) : route(path, file))),
  route("sitemap.xml", "routes/sitemap.ts"),
] satisfies RouteConfig;
