"""Windows DPAPI Secret Protection, Anti-Replay Envelopes & Runtime Taint/SSRF/Mount Guard."""

from .blind_vault import BlindSecretVault, BlindVaultMetadata
from .egress_proxy import EgressNetworkPolicy, LocalDomainEgressProxy
from .dpapi_envelope import (
    AuthenticatedEnvelopeManager,
    EnvelopeTamperedError,
    ReplayAttackError,
    WindowsDPAPIProvider,
)
from .intent_authority import (
    ApprovalRequestCard,
    AuthorityScope,
    IntentAuthorityChecker,
    PermissionCheckDecision,
)
from .runtime_taint import (
    AllowedRoot,
    MountAllowlistGuard,
    RuntimeTaintTracker,
    SSRFValidator,
    TaintLabel,
    TaintSet,
    check_taint,
    detect_taint,
)
from .secret_redactor import (
    DEFAULT_SECRET_REDACTOR,
    DEFAULT_SECRET_RULES,
    GlobalSecretRedactor,
    redact_secrets,
)

__all__ = [
    "ApprovalRequestCard",
    "AuthorityScope",
    "AuthenticatedEnvelopeManager",
    "BlindSecretVault",
    "BlindVaultMetadata",
    "EgressNetworkPolicy",
    "LocalDomainEgressProxy",
    "DEFAULT_SECRET_REDACTOR",
    "DEFAULT_SECRET_RULES",
    "EnvelopeTamperedError",
    "GlobalSecretRedactor",
    "IntentAuthorityChecker",
    "PermissionCheckDecision",
    "ReplayAttackError",
    "WindowsDPAPIProvider",
    "AllowedRoot",
    "MountAllowlistGuard",
    "RuntimeTaintTracker",
    "SSRFValidator",
    "TaintLabel",
    "TaintSet",
    "check_taint",
    "detect_taint",
    "redact_secrets",
]
