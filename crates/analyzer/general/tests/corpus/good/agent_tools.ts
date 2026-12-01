import { tool } from "ai";
import { z } from "zod";
import path from "node:path";
import { promises as fs } from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const ROOT = path.resolve("./workspace");

export const readWorkspaceFile = tool({
  description: "Read a file from the workspace",
  inputSchema: z.object({ file: z.string() }),
  execute: async ({ file }) => {
    const target = path.resolve(ROOT, file);
    if (!target.startsWith(ROOT + path.sep)) throw new Error("outside workspace");
    return { text: await fs.readFile(target, "utf8") };
  },
});

const server = new McpServer({ name: "db", version: "1.0.0" });

server.tool("find_user", { email: z.string().email() }, async ({ email }) => {
  const rows = await pool.query("SELECT id, name FROM users WHERE email = $1", [email]);
  return { content: [{ type: "text", text: JSON.stringify(rows) }] };
});
