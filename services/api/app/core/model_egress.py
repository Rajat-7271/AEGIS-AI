"""Deployment-wide opt-out for outbound model requests."""

import os


def model_egress_disabled() -> bool:
    """When configured, require the exact value 'enabled' to permit requests."""
    return os.environ.get("AISOC_MODEL_EGRESS", "enabled") != "enabled"


def require_model_egress() -> None:
    if model_egress_disabled():
        raise ModelEgressDisabled("Model requests are disabled on this deployment.")


class ModelEgressDisabled(RuntimeError):
    """A deployment denied a provider request before transport."""
