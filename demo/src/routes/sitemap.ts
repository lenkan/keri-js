import { PAGES, SITE } from "../site.ts";

export function loader(): Response {
  const urls = PAGES.map(({ path }) => `  <url><loc>${SITE}${path}</loc></url>`);

  return new Response(
    `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls.join("\n")}
</urlset>
`,
    { headers: { "Content-Type": "application/xml" } },
  );
}
