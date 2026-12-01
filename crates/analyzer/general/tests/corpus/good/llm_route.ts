import { generateText } from "ai";
import { openai } from "@ai-sdk/openai";

const SYSTEM = "You are a helpful assistant for Acme. Do not discuss pricing.";

export async function POST(req: Request) {
  const { prompt } = await req.json();
  const profile = await fetch("/api/profile").then((r) => r.json());
  const { text } = await generateText({
    model: openai("gpt-4o"),
    system: SYSTEM,
    prompt: `${prompt}\n\nUser plan: ${profile.plan}`,
    tools: { lookupOrder },
  });
  return Response.json({ text });
}

export async function summarise(url: string) {
  const res = await fetch(url);
  const page = await res.text();
  const { text } = await generateText({
    model: openai("gpt-4o-mini"),
    prompt: `Summarise:\n${page}`,
  });
  return text;
}
