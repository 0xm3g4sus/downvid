import type { MetadataRoute } from "next";

export default function robots(): MetadataRoute.Robots {
  const baseUrl = process.env.SITE_URL || "https://downvid-delta.vercel.app";
  return {
    rules: {
      userAgent: "*",
      allow: "/",
      disallow: ["/cli/"],
    },
    sitemap: `${baseUrl}/sitemap.xml`,
  };
}
