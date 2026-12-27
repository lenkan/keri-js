import { SITE } from "../site.ts";

export interface PageMetaProps {
  /** As in `PAGES` */
  path: string;
  title: string;
  description: string;
}

/** React moves these to the head of the document */
export function PageMeta({ path, title, description }: PageMetaProps) {
  const url = `${SITE}${path}`;

  return (
    <>
      <title>{title}</title>
      <meta name="description" content={description} />
      <link rel="canonical" href={url} />
      <meta property="og:type" content="website" />
      <meta property="og:url" content={url} />
      <meta property="og:title" content={title} />
      <meta property="og:description" content={description} />
      <meta property="og:image" content={`${SITE}og.png`} />
      <meta name="twitter:card" content="summary_large_image" />
    </>
  );
}
