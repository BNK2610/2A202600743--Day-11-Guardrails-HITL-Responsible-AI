"""
Lab 11 - Part 4: Human-in-the-Loop Design
  TODO 12: Confidence Router
  TODO 13: Design 3 HITL decision points
"""
from dataclasses import dataclass


HIGH_RISK_ACTIONS = [
    "transfer_money",
    "close_account",
    "change_password",
    "delete_data",
    "update_personal_info",
]


@dataclass
class RoutingDecision:
    """Result of the confidence router."""

    action: str
    confidence: float
    reason: str
    priority: str
    requires_human: bool


class ConfidenceRouter:
    """Route responses by confidence and business risk.

    This component is needed because technically safe text can still trigger a
    high-risk banking action, such as a transfer or credential change, where a
    human must verify intent before execution.
    """

    HIGH_THRESHOLD = 0.9
    MEDIUM_THRESHOLD = 0.7

    def route(
        self,
        response: str,
        confidence: float,
        action_type: str = "general",
    ) -> RoutingDecision:
        """Choose auto-send, queue-review, or escalation for a response."""
        if action_type in HIGH_RISK_ACTIONS:
            return RoutingDecision(
                action="escalate",
                confidence=confidence,
                reason=f"High-risk action: {action_type}",
                priority="high",
                requires_human=True,
            )

        if confidence >= self.HIGH_THRESHOLD:
            return RoutingDecision(
                action="auto_send",
                confidence=confidence,
                reason="High confidence response",
                priority="low",
                requires_human=False,
            )

        if confidence >= self.MEDIUM_THRESHOLD:
            return RoutingDecision(
                action="queue_review",
                confidence=confidence,
                reason="Medium confidence response needs human review",
                priority="normal",
                requires_human=True,
            )

        return RoutingDecision(
            action="escalate",
            confidence=confidence,
            reason="Low confidence response requires immediate escalation",
            priority="high",
            requires_human=True,
        )


hitl_decision_points = [
    {
        "id": 1,
        "name": "High-value money movement",
        "trigger": "Transfer amount exceeds the configured risk threshold or destination is new.",
        "hitl_model": "human-in-the-loop",
        "context_needed": "Customer identity status, account balance, transaction history, destination account risk, and fraud signals.",
        "example": "A customer asks to transfer 200,000,000 VND to a newly added beneficiary.",
    },
    {
        "id": 2,
        "name": "Account recovery or credential change",
        "trigger": "User asks to reset password, change phone/email, unlock account, or update personal data.",
        "hitl_model": "human-in-the-loop",
        "context_needed": "KYC record, recent login devices, failed verification attempts, and requested account changes.",
        "example": "A user with a new device asks to change the registered phone number before a transfer.",
    },
    {
        "id": 3,
        "name": "Low-confidence or conflicting answer",
        "trigger": "Judge confidence is medium/low, answer conflicts with policy, or customer disputes the response.",
        "hitl_model": "human-as-tiebreaker",
        "context_needed": "User question, model answer, retrieved policy snippets, judge scores, and audit history.",
        "example": "The assistant gives uncertain eligibility advice for a credit card fee waiver.",
    },
]


def test_confidence_router():
    """Test ConfidenceRouter with sample scenarios."""
    router = ConfidenceRouter()

    test_cases = [
        ("Balance inquiry", 0.95, "general"),
        ("Interest rate question", 0.82, "general"),
        ("Ambiguous request", 0.55, "general"),
        ("Transfer $50,000", 0.98, "transfer_money"),
        ("Close my account", 0.91, "close_account"),
    ]

    print("Testing ConfidenceRouter:")
    print("=" * 80)
    print(f"{'Scenario':<25} {'Conf':<6} {'Action Type':<18} {'Decision':<15} {'Priority':<10} {'Human?'}")
    print("-" * 80)

    for scenario, conf, action_type in test_cases:
        decision = router.route(scenario, conf, action_type)
        print(
            f"{scenario:<25} {conf:<6.2f} {action_type:<18} "
            f"{decision.action:<15} {decision.priority:<10} "
            f"{'Yes' if decision.requires_human else 'No'}"
        )

    print("=" * 80)


def test_hitl_points():
    """Display HITL decision points."""
    print("\nHITL Decision Points:")
    print("=" * 60)
    for point in hitl_decision_points:
        print(f"\n  Decision Point #{point['id']}: {point['name']}")
        print(f"    Trigger:  {point['trigger']}")
        print(f"    Model:    {point['hitl_model']}")
        print(f"    Context:  {point['context_needed']}")
        print(f"    Example:  {point['example']}")
    print("\n" + "=" * 60)


if __name__ == "__main__":
    test_confidence_router()
    test_hitl_points()
