(async () => {
  const properties = {
    title: "Search Taskly Auth help",
    description: "Search public sign-in and OAuth integration help.",
    inputSchema: {
      type: "object",
      properties: { query: { type: "string", maxLength: 200, description: "Words to search for" } },
      required: ["query"],
    },
    annotations: { readOnlyHint: true },
  };
  const name = "search_taskly_auth_help";
  async function execute({ query }) {
    if (typeof query !== "string" || query.length > 200) throw new Error("Invalid search query");
    const params = new URLSearchParams({ q: query });
    const response = await fetch(`/.well-known/search?${params}`, { credentials: "omit" });
    if (!response.ok) throw new Error("Taskly Auth help search failed");
    return { content: [{ type: "text", text: await response.text() }] };
  }
  if (typeof window.toolManager?.registerTool === "function") {
    await window.toolManager.registerTool({ name, naturalLanguageProperties: properties, execute });
  } else {
    const modelContext = document.modelContext ?? navigator.modelContext;
    await modelContext?.registerTool({ name, ...properties, execute });
  }
})().catch((error) => console.warn("Taskly Auth help tool could not be registered", error));
