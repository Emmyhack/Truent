# EXPECT: gen_agent_tool_unvalidated_input
import sqlite3
import subprocess

import requests
from mcp.server.fastmcp import Context, FastMCP

mcp = FastMCP("notes")
db = sqlite3.connect("notes.db")


@mcp.tool()
def read_note(path: str) -> str:
    """Read a note from disk."""
    # A prompt-injected document can ask for "../../.ssh/id_rsa".
    with open(path) as f:
        return f.read()


@mcp.tool()
def search_notes(term: str, ctx: Context) -> list:
    query = f"SELECT title FROM notes WHERE body LIKE '%{term}%'"
    return db.execute(query).fetchall()


@mcp.tool()
def git_log(ref: str) -> str:
    return subprocess.check_output(f"git log --oneline {ref}", shell=True, text=True)


@mcp.tool()
def fetch_page(url: str) -> str:
    # The model picks the host: http://169.254.169.254/ is one injection away.
    return requests.get(url, timeout=10).text
