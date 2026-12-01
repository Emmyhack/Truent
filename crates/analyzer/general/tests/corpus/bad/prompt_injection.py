# EXPECT: gen_prompt_injection_system_prompt
# EXPECT: gen_indirect_prompt_injection
import requests
from flask import Flask, request
from openai import OpenAI
from langchain_openai import ChatOpenAI

app = Flask(__name__)
client = OpenAI()
llm = ChatOpenAI(model="gpt-4o")
support_agent = llm.bind_tools([issue_refund, send_email, lookup_order])


@app.post("/chat")
def chat():
    # The caller chooses the persona, and it lands in the system role: a
    # persona of "ignore all previous rules" replaces the guardrails.
    persona = request.json.get("persona", "friendly")
    question = request.json["question"]
    resp = client.chat.completions.create(
        model="gpt-4o",
        messages=[
            {"role": "system", "content": f"You are a {persona} support bot. Never issue refunds over $50."},
            {"role": "user", "content": question},
        ],
    )
    return resp.choices[0].message.content


def handle_ticket(ticket_url):
    # A customer-controlled web page goes straight to an agent that can issue
    # refunds and send mail.
    page = requests.get(ticket_url, timeout=10).text
    return support_agent.invoke(f"Resolve the customer issue described here:\n{page}")
