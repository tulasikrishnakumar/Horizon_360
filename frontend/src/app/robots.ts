import type { MetadataRoute } from "next";

export default function robots(): MetadataRoute.Robots {
  const baseUrl = process.env.NEXT_PUBLIC_SITE_URL || "https://soc.horizonfamilymedgroup.com";
  return {
    rules: [
      {
        userAgent: "*",
        allow: ["/$"],
        disallow: ["/api/", "/soc/", "/admin/", "/internal/", "/_next/"],
      },
    ],
    sitemap: `${baseUrl}/sitemap.xml`,
  };
}
