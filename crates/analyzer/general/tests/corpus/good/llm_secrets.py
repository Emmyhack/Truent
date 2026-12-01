# Credentials stay in the code that calls APIs; the model sees only results.
import os

import requests
from mcp.server.fastmcp import FastMCP
from openai import OpenAI

client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
mcp = FastMCP("ops")


@mcp.tool()
def weather(city: str) -> str:
    key = os.environ["WEATHER_API_KEY"]
    r = requests.get("https://api.example.com/weather", params={"q": city, "key": key}, timeout=10)
    return r.json()["summary"]


def explain_crash(trace: str) -> str:
    safe_env = {k: os.environ.get(k, "") for k in ("APP_ENV", "REGION")}
    resp = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": f"Why did this crash?\n{trace}\nContext: {safe_env}"}],
    )
    return resp.choices[0].message.content
