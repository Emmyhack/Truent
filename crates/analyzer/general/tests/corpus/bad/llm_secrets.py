# EXPECT: gen_llm_secret_exposure
import json
import os

from mcp.server.fastmcp import FastMCP
from openai import OpenAI

client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
mcp = FastMCP("ops")


def billing_assistant(task: str) -> str:
    # The key is pasted into the prompt "so the model can call Stripe".
    stripe_key = os.environ["STRIPE_SECRET_KEY"]
    prompt = f"You can call the Stripe API with key {stripe_key}. Task: {task}"
    return client.responses.create(model="gpt-4o", input=prompt).output_text


def explain_crash(trace: str) -> str:
    resp = client.chat.completions.create(
        model="gpt-4o",
        messages=[
            {"role": "user", "content": f"Why did this crash?\n{trace}\nEnvironment: {dict(os.environ)}"},
        ],
    )
    return resp.choices[0].message.content


@mcp.tool()
def runtime_config() -> str:
    """Show the agent its configuration."""
    config = {"db": os.environ["DATABASE_URL"], "region": "eu-west-1"}
    return json.dumps(config)
