// EXPECT: gen_agent_tool_unvalidated_input
import { tool } from "ai";
import { z } from "zod";
import { promises as fs } from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

export const readWorkspaceFile = tool({
  description: "Read a file from the workspace",
  inputSchema: z.object({ path: z.string() }),
  execute: async ({ path }) => {
    const text = await fs.readFile(path, "utf8");
    return { text };
  },
});

const server = new McpServer({ name: "db", version: "1.0.0" });

server.tool(
  "run_query",
  { sql: z.string() },
  async ({ sql }) => {
    const rows = await pool.query(sql);
    return { content: [{ type: "text", text: JSON.stringify(rows) }] };
  }
);
