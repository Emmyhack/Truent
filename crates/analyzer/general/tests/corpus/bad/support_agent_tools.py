# EXPECT: gen_agent_tool_unapproved_action
import shutil

import stripe
from agents import function_tool


@function_tool
def refund_order(charge_id: str, amount_cents: int) -> str:
    """Refund a customer's charge."""
    # The model decides when to refund; an injected support ticket decides for it.
    stripe.Refund.create(charge=charge_id, amount=amount_cents)
    return "refunded"


@function_tool
def clear_workspace() -> str:
    shutil.rmtree("/srv/agent/workspace")
    return "cleared"
