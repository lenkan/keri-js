/** Points the imports in `code` at `urls`, by specifier. An import of anything else is left for the browser to refuse. */
export function resolveImports(code: string, urls: ReadonlyMap<string, string>): string {
  return code.replace(/(\bfrom\s*|\bimport\s*\(?\s*)(["'])([^"'\n]+)\2/g, (match, keyword, quote, specifier) => {
    const url = urls.get(specifier);
    return url ? `${keyword}${quote}${url}${quote}` : match;
  });
}

/** An error of the browser names the URLs, which mean nothing to who wrote the code */
export function describeError(error: unknown, urls: ReadonlyMap<string, string>, codeUrl: string): string {
  let text = String(error);
  for (const [specifier, url] of urls) {
    text = text.replaceAll(url, specifier);
  }

  const stack = error instanceof Error ? (error.stack ?? "") : "";
  const [, position] = stack.split(`${codeUrl}:`);
  return position ? `${text} (line ${Number.parseInt(position, 10)})` : text;
}
