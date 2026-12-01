# Tool handlers that treat model-chosen arguments as untrusted input.
import re
import sqlite3
from pathlib import Path

import requests
from mcp.server.fastmcp import Context, FastMCP

mcp = FastMCP("notes")
db = sqlite3.connect("notes.db")
NOTES = Path("/srv/notes").resolve()
ALLOWED_HOSTS = {"docs.example.com", "status.example.com"}
REF = re.compile(r"^[A-Za-z0-9._/-]{1,64}$")


@mcp.tool()
def read_note(name: str) -> str:
    target = (NOTES / name).resolve()
    if not target.is_relative_to(NOTES):
        raise ValueError("outside the notes folder")
    with open(target) as f:
        return f.read()


@mcp.tool()
def search_notes(term: str, ctx: Context) -> list:
    return db.execute("SELECT title FROM notes WHERE body LIKE ?", (f"%{term}%",)).fetchall()


@mcp.tool()
def weather(city: str) -> str:
    return requests.get(f"https://api.open-meteo.com/v1/search?name={city}", timeout=10).text


@mcp.tool()
def fetch_page(host: str, page: str) -> str:
    if host not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    if not REF.fullmatch(page):
        raise ValueError("bad page")
    return requests.get(f"https://{host}/{page}", timeout=10).text
