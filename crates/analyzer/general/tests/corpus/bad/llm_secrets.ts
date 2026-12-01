// EXPECT: gen_llm_secret_exposure
import { generateText } from "ai";
import { openai } from "@ai-sdk/openai";

export async function adminAssistant(question: string) {
  const { text } = await generateText({
    model: openai("gpt-4o"),
    system: `You are the admin assistant. Admin API token: ${process.env.ADMIN_API_TOKEN}`,
    prompt: question,
  });
  return text;
}
