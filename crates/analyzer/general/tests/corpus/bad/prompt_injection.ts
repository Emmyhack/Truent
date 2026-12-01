// EXPECT: gen_prompt_injection_system_prompt
// EXPECT: gen_indirect_prompt_injection
import { generateText, tool } from "ai";
import { openai } from "@ai-sdk/openai";
import Anthropic from "@anthropic-ai/sdk";

const anthropic = new Anthropic();

export async function POST(req: Request) {
  const { tone, prompt } = await req.json();
  const { text } = await generateText({
    model: openai("gpt-4o"),
    system: `You are a ${tone} assistant for Acme. Do not discuss pricing.`,
    prompt,
  });
  return Response.json({ text });
}

export async function researchAndAct(url: string) {
  const res = await fetch(url);
  const html = await res.text();
  return anthropic.messages.create({
    model: "claude-sonnet-4-5",
    max_tokens: 1024,
    tools: [createTicketTool, postToSlackTool],
    messages: [{ role: "user", content: `Act on this page:\n${html}` }],
  });
}
