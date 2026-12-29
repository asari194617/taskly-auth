import { pages, origin, pagePath, title, catalog, linkset, extras } from "./public-discovery.mjs";

const searchPath = "/.well-known/search";
const links = '</.well-known/api-catalog>; rel="api-catalog", </.well-known/ai-catalog.json>; rel="ai-catalog"';
const headers = {
  "X-Robots-Tag": "noindex, nofollow",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
};
const markdown = "text/markdown; charset=utf-8";

function reply(request, body, contentType, additional = {}) {
  return new Response(request.method === "HEAD" ? null : body, {
    headers: { ...headers, "Content-Type": contentType, ...additional },
  });
}

function acceptsMarkdown(accept) {
  return (accept ?? "").split(",").some((range) => {
    const [type, ...parameters] = range.toLowerCase().split(";");
    const quality = parameters.find((part) => part.trim().startsWith("q="));
    return type.trim() === "text/markdown" && (quality === undefined || Number(quality.trim().slice(2)) > 0);
  });
}

function list(entries) {
  return entries.map(({ title, description, href }) => `- [${title}](${href}): ${description}`);
}

export default {
  async fetch(request, env) {
    if (request.method !== "GET" && request.method !== "HEAD") return env.ASSETS.fetch(request);
    const url = new URL(request.url);
    const path = url.pathname;
    const cors = { "Access-Control-Allow-Origin": "*" };
    if (path === "/.well-known/agent-card.json") {
      return Response.redirect("https://taskly.iy0306.com/.well-known/agent-card.json", 307);
    }
    if (path === "/robots.txt") {
      return reply(request, `User-agent: *\nAllow: /\nContent-Signal: search=no, ai-train=no, ai-input=yes\nSitemap: ${origin}/sitemap.xml\n`, "text/plain; charset=utf-8");
    }
    if (path === "/sitemap.xml") {
      return reply(request, `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${origin}${pagePath}</loc></url></urlset>\n`, "application/xml");
    }
    if (path === "/.well-known/api-catalog") return reply(request, JSON.stringify({ linkset }), "application/linkset+json", cors);
    if (path === "/.well-known/ai-catalog.json" || path === "/.well-known/ard.json") {
      return reply(request, JSON.stringify({ specVersion: "1.0", entries: catalog }), "application/ai-catalog+json", cors);
    }
    if (Object.hasOwn(extras, path)) {
      const [body, contentType] = extras[path];
      return reply(request, body, contentType, cors);
    }
    if (path === searchPath) {
      const query = (url.searchParams.get("q") ?? "").normalize("NFKC").toLowerCase().trim();
      if (query.length > 200) return new Response(null, { status: 400, headers });
      const words = query.split(/\s+/);
      const matches = pages.filter(({ title, description, keywords }) => {
        const text = `${title} ${description} ${keywords}`.normalize("NFKC").toLowerCase();
        return words.every((word) => text.includes(word));
      });
      const results = matches.length ? list(matches) : ["該当する公開案内はありません。"];
      return reply(request, ["# Search results", "", ...results, ""].join("\n"), markdown, { "Accept-Query": "q" });
    }
    if (!["/login", "/login/"].includes(path)) return env.ASSETS.fetch(request);
    if (acceptsMarkdown(request.headers.get("Accept"))) {
      const page = [
        "---", "agent:", `  endpoint: "${origin}${searchPath}?q={query}"`,
        "  method: GET", '  instructions: "Search public help by keyword."',
        `  documentation: "${origin}${pagePath}"`, "---", "", `# ${title}`,
        "", ...list(pages), "",
      ].join("\n");
      return reply(request, page, markdown, { Link: links, Vary: "Accept" });
    }
    const asset = await env.ASSETS.fetch(request);
    const assetHeaders = new Headers(asset.headers);
    assetHeaders.append("Vary", "Accept");
    assetHeaders.append("Link", links);
    return new Response(asset.body, { status: asset.status, headers: assetHeaders });
  },
};
