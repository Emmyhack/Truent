import { generateText } from "ai";
import { createOpenAI } from "@ai-sdk/openai";

const openai = createOpenAI({ apiKey: process.env.OPENAI_API_KEY });

export async function mapsAssistant(question: string) {
  const { text } = await generateText({
    model: openai("gpt-4o"),
    system: `You help with maps. Public map style: ${process.env.NEXT_PUBLIC_MAP_STYLE_KEY}`,
    prompt: question,
    headers: { "x-api-key": process.env.GATEWAY_API_KEY ?? "" },
  });
  return text;
}
