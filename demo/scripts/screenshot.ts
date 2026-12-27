// Takes the preview image that is shown for a link to the site. Run it when the start of the home page changes.
import { chromium } from "playwright";
import { createServer } from "vite";

const server = await createServer({ root: `${import.meta.dirname}/..` });
await server.listen();
const url = server.resolvedUrls?.local[0];
if (!url) {
  throw new Error("The server has no address");
}

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, colorScheme: "dark" });
await page.goto(url, { waitUntil: "networkidle" });
// What does not belong in an image, or goes out of date
for (const locator of [
  page.getByRole("navigation"),
  page.getByRole("banner").getByRole("link", { name: "GitHub" }),
  page.getByRole("banner").getByRole("button"),
  page.getByRole("button", { name: /npm install/ }),
]) {
  await locator.evaluate((element) => element.setAttribute("style", "visibility: hidden"));
}
await page.screenshot({ path: `${import.meta.dirname}/../public/og.png` });

await browser.close();
await server.close();
