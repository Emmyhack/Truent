# Irreversible tools that pause for a person before acting.
import stripe
from agents import function_tool
from langgraph.types import interrupt


@function_tool(needs_approval=True)
def refund_order(charge_id: str, amount_cents: int) -> str:
    """Refund a customer's charge (a person approves each call)."""
    stripe.Refund.create(charge=charge_id, amount=amount_cents)
    return "refunded"


@function_tool
def cancel_subscription(subscription_id: str) -> str:
    decision = interrupt({"action": "cancel_subscription", "id": subscription_id})
    if decision != "approve":
        return "cancelled by reviewer"
    stripe.Subscription.cancel(subscription_id)
    return "subscription cancelled"


@function_tool
def account_balance() -> str:
    # Read-only: no approval needed.
    return str(stripe.Balance.retrieve())
