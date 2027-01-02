"""Marshal: a security framework for AI agents. It decides what an agent may
read, do and send, asks a person when it should, and keeps a record.

Start with `load_project` (a project set up by `marshal-ai`), or
`load_policies` with `ToolGuard`, `ModelGuard` and `RetrievalGuard`.
Framework adapters are in `marshal_ai.integrations`. Everything fails closed.
"""

import importlib
from typing import TYPE_CHECKING, Any

# Names are imported on first use, so `import marshal_ai` and the command line
# don't load what they don't need. Type checkers and editors read these imports;
# `_EXPORTS` below must list the same names (a test checks it).
if TYPE_CHECKING:
    from marshal_ai.audit import AuditableEvent, AuditEntry, AuditSink, InMemoryAuditSink, JSONLAuditSink, register_entry_type
    from marshal_ai.config import LoadedPolicies, PolicyConfigError, load_policies, register_builder
    from marshal_ai.retrieval import Document, RetrievalGuard
    from marshal_ai.policy import (
        AllowAll,
        AttributePolicy,
        DelegatedPolicy,
        FieldRedaction,
        GroupPolicy,
        GuardMode,
        Policy,
        PolicyDecision,
        PolicyWrapper,
        Principal,
        RedactingPolicy,
    )
    from marshal_ai.tools import (
        AllowAllTools,
        ApprovalDeferredToHost,
        ApprovalHandler,
        ApprovalPending,
        ArgumentRedaction,
        AutoApprove,
        CLIApprovalHandler,
        DeferToHostApprovalHandler,
        JurisdictionalRiskTierPolicy,
        PerToolPolicy,
        RateLimitPolicy,
        RedactingToolPolicy,
        RiskTierPolicy,
        RunawayAgentPolicy,
        ToolCallDenied,
        ToolCallEntry,
        ToolCallRequest,
        ToolCircuitBreakerPolicy,
        ToolDecision,
        ToolGuard,
        ToolOutcomeEntry,
        ToolPolicy,
        ToolPolicyWrapper,
    )
    from marshal_ai.models import (
        AllowAllModels,
        AllowlistModelPolicy,
        BudgetPolicy,
        CircuitBreakerPolicy,
        ModelCallDenied,
        ModelCallEntry,
        ModelCallRequest,
        ModelCandidate,
        ModelDecision,
        ModelGuard,
        ModelOutcomeEntry,
        ModelPolicy,
        ModelPolicyWrapper,
        ModelRateLimitPolicy,
        ModelRunawayPolicy,
        ModelUsageEntry,
        ResidencyPolicy,
        RetentionPolicy,
    )
    from marshal_ai.sensitive import (
        DEFAULT_BLOCK_DETECTORS,
        DEFAULT_DETECTORS,
        Detector,
        Finding,
        SensitiveDataEntry,
        SensitiveDataPolicy,
        SensitiveDataScanner,
        SensitiveDataToolPolicy,
    )
    from marshal_ai.mcp import GovernedMCPSession, MCPToolDefinitionEntry, MCPToolPins, tool_fingerprint
    from marshal_ai.flow import (
        EXTERNAL_COMMUNICATION,
        LETHAL_TRIFECTA,
        PRIVATE_DATA,
        UNTRUSTED_CONTENT,
        FlowLabelEntry,
        FlowLabelingPolicy,
        FlowTracker,
        LethalTrifectaPolicy,
    )
    from marshal_ai.egress import EgressAllowlist, EgressEntry, EgressPolicy
    from marshal_ai.runs import AgentRun, RunEntry, agent_run, current_run_id, run_summary, run_timeline
    from marshal_ai.privacy import PseudonymizingAuditSink
    from marshal_ai.ai_act import (
        AIActError,
        AIActModelPolicy,
        AIActRules,
        AIActToolPolicy,
        AIUse,
        Overseer,
        TwoPersonApprovalHandler,
        ai_notices,
        ai_use_report,
        render_ai_use_report_markdown,
    )
    from marshal_ai.data_protection import (
        ConsentSource,
        DataProtectionRules,
        PrivacyModelPolicy,
        PrivacyRetrievalPolicy,
        PrivacyToolPolicy,
        Processing,
        Purpose,
        Recipient,
        processing,
    )
    from marshal_ai.project import Project, StartEntry, load_project
    from marshal_ai.quarantine import Quarantine, QuarantineEntry, QuarantineModelPolicy, QuarantineToolPolicy
    from marshal_ai.gateway._common import GatewayEntry
    from marshal_ai.health import (
        HealthReport,
        HealthThresholds,
        HeartbeatEntry,
        assess,
        record_heartbeat,
        register_trip_marker,
        render_health_markdown,
    )
    from marshal_ai.redteam import (
        RedTeamReport,
        RedTeamTargets,
        Scenario,
        ScenarioResult,
        attempt_tool_call,
        render_redteam_markdown,
        run_redteam,
    )
    from marshal_ai.inventory import build_inventory, render_mermaid, run_costs
    from marshal_ai.evals import EvaluationEntry, Score, evaluate, record_evaluation
    from marshal_ai.alerts import (
        Alert,
        AlertEntry,
        AlertManager,
        AlertNotice,
        CallableNotifier,
        WebhookNotifier,
        alerts_from,
        slack_payload,
        verify_webhook_signature,
    )
    from marshal_ai.incidents import (
        IncidentEntry,
        IncidentReport,
        IncidentSignal,
        incident_candidates,
        record_incident,
        register_incident_signal,
        render_incident_markdown,
        serious_incident_report,
    )
    from marshal_ai.state import InMemoryState, RedisState, SQLiteState, StateStore, StateUnavailable
    from marshal_ai.tools import ResultSizePolicy, ToolResultBlocked, ToolResultEntry
    from marshal_ai.replay import ReplayGroup, ReplayReport, render_replay_markdown
    from marshal_ai.grants import Grant, GrantApprovalHandler, GrantEntry, Grants
    from marshal_ai.service import DecisionService, ServiceClient
    from marshal_ai.sinks_postgres import PostgresAuditSink
    from marshal_ai.scan import ScanFinding, ScanReport, render_scan_markdown, scan_project
    from marshal_ai.defend import (
        Detection,
        DefenseAction,
        DefenseRule,
        contain,
        defense_alerts,
        detect,
        render_defense_report,
    )
    from marshal_ai.starter import check_policy_file, risk_tiers, starter_policy
    from marshal_ai.logs import LogEvent, LogRead, read_logs
    from marshal_ai.terraform import PlanError, check_plan, check_plan_file
    from marshal_ai.findings import VendorAlert
    from marshal_ai.sinks import (
        ArchiveResult,
        ChainAnchor,
        ChainVerificationResult,
        GENESIS_HASH,
        SQLiteAuditSink,
        verify_archive,
    )
    from marshal_ai.reports import (
        ActivityRecord,
        CrossBorderDataFlowReport,
        DataFlowRoute,
        PeriodActivityCounts,
        article12_activity_record,
        cross_border_data_flow_report,
        render_activity_record_markdown,
        render_cross_border_markdown,
        render_json,
    )

# `marshal_ai.adapters` (Chroma / LangChain retriever adapters) is
# deliberately *not* imported here, even though it also has zero
# import-time dependency on either backend — it's reached via
# `from marshal_ai.adapters import from_chroma_collection,
# from_langchain_retriever`, the same submodule-only pattern already
# used for `marshal_ai.otel` and `marshal_ai.integrations`: optional-
# backend code stays out of the core namespace, reached one import away.

__version__ = "0.33.0"

__all__ = [
    "AuditableEvent",
    "AuditEntry",
    "AuditSink",
    "register_entry_type",
    "InMemoryAuditSink",
    "JSONLAuditSink",
    "LoadedPolicies",
    "PolicyConfigError",
    "Project",
    "StartEntry",
    "load_policies",
    "load_project",
    "register_builder",
    "Document",
    "RetrievalGuard",
    "AllowAll",
    "AttributePolicy",
    "DelegatedPolicy",
    "FieldRedaction",
    "GroupPolicy",
    "GuardMode",
    "Policy",
    "PolicyWrapper",
    "PolicyDecision",
    "Principal",
    "RedactingPolicy",
    "AllowAllTools",
    "ApprovalHandler",
    "ApprovalPending",
    "ApprovalDeferredToHost",
    "DeferToHostApprovalHandler",
    "ArgumentRedaction",
    "AutoApprove",
    "CLIApprovalHandler",
    "JurisdictionalRiskTierPolicy",
    "PerToolPolicy",
    "RateLimitPolicy",
    "RedactingToolPolicy",
    "RiskTierPolicy",
    "RunawayAgentPolicy",
    "ToolCallDenied",
    "ToolCallEntry",
    "ToolCallRequest",
    "ToolCircuitBreakerPolicy",
    "ToolDecision",
    "ToolGuard",
    "ToolOutcomeEntry",
    "ToolPolicy",
    "ToolPolicyWrapper",
    "AllowAllModels",
    "AllowlistModelPolicy",
    "BudgetPolicy",
    "CircuitBreakerPolicy",
    "ModelCallDenied",
    "ModelCallEntry",
    "ModelCallRequest",
    "ModelCandidate",
    "ModelDecision",
    "ModelGuard",
    "ModelOutcomeEntry",
    "ModelPolicy",
    "ModelPolicyWrapper",
    "ModelRateLimitPolicy",
    "ModelRunawayPolicy",
    "ModelUsageEntry",
    "ResidencyPolicy",
    "ConsentSource",
    "DataProtectionRules",
    "AIActError",
    "AIActModelPolicy",
    "AIActRules",
    "AIActToolPolicy",
    "AIUse",
    "Overseer",
    "TwoPersonApprovalHandler",
    "ai_notices",
    "ai_use_report",
    "render_ai_use_report_markdown",
    "PrivacyModelPolicy",
    "PrivacyRetrievalPolicy",
    "PrivacyToolPolicy",
    "Processing",
    "Purpose",
    "Recipient",
    "processing",
    "RetentionPolicy",
    "DEFAULT_BLOCK_DETECTORS",
    "DEFAULT_DETECTORS",
    "Detector",
    "Finding",
    "SensitiveDataEntry",
    "SensitiveDataPolicy",
    "SensitiveDataScanner",
    "SensitiveDataToolPolicy",
    "GovernedMCPSession",
    "MCPToolDefinitionEntry",
    "MCPToolPins",
    "tool_fingerprint",
    "EXTERNAL_COMMUNICATION",
    "LETHAL_TRIFECTA",
    "PRIVATE_DATA",
    "UNTRUSTED_CONTENT",
    "FlowLabelEntry",
    "FlowLabelingPolicy",
    "FlowTracker",
    "LethalTrifectaPolicy",
    "EgressAllowlist",
    "EgressEntry",
    "EgressPolicy",
    "AgentRun",
    "RunEntry",
    "agent_run",
    "current_run_id",
    "run_summary",
    "run_timeline",
    "PseudonymizingAuditSink",
    "Quarantine",
    "QuarantineEntry",
    "QuarantineModelPolicy",
    "QuarantineToolPolicy",
    "GatewayEntry",
    "HealthReport",
    "HealthThresholds",
    "HeartbeatEntry",
    "assess",
    "record_heartbeat",
    "register_trip_marker",
    "render_health_markdown",
    "RedTeamReport",
    "Scenario",
    "ScenarioResult",
    "attempt_tool_call",
    "RedTeamTargets",
    "render_redteam_markdown",
    "run_redteam",
    "build_inventory",
    "render_mermaid",
    "run_costs",
    "EvaluationEntry",
    "Score",
    "evaluate",
    "record_evaluation",
    "Alert",
    "AlertEntry",
    "AlertManager",
    "AlertNotice",
    "CallableNotifier",
    "WebhookNotifier",
    "alerts_from",
    "slack_payload",
    "verify_webhook_signature",
    "IncidentEntry",
    "IncidentReport",
    "IncidentSignal",
    "incident_candidates",
    "record_incident",
    "register_incident_signal",
    "render_incident_markdown",
    "serious_incident_report",
    "ChainAnchor",
    "ChainVerificationResult",
    "GENESIS_HASH",
    "SQLiteAuditSink",
    "ActivityRecord",
    "CrossBorderDataFlowReport",
    "DataFlowRoute",
    "PeriodActivityCounts",
    "article12_activity_record",
    "cross_border_data_flow_report",
    "render_activity_record_markdown",
    "render_cross_border_markdown",
    "render_json",
    "InMemoryState",
    "RedisState",
    "SQLiteState",
    "StateStore",
    "StateUnavailable",
    "ResultSizePolicy",
    "ToolResultBlocked",
    "ToolResultEntry",
    "ReplayGroup",
    "ReplayReport",
    "render_replay_markdown",
    "Grant",
    "GrantApprovalHandler",
    "GrantEntry",
    "Grants",
    "DecisionService",
    "ServiceClient",
    "PostgresAuditSink",
    "ArchiveResult",
    "verify_archive",
    "ScanFinding",
    "ScanReport",
    "render_scan_markdown",
    "scan_project",
    "Detection",
    "DefenseAction",
    "DefenseRule",
    "contain",
    "defense_alerts",
    "detect",
    "render_defense_report",
    "check_policy_file",
    "risk_tiers",
    "starter_policy",
    "LogEvent",
    "LogRead",
    "read_logs",
    "PlanError",
    "check_plan",
    "check_plan_file",
    "VendorAlert",
]


# Names people look for here that live in a submodule, so the error says where.
_ELSEWHERE = {
    "ToolGovernor": "marshal_ai.integrations",
    "MarshalToolMiddleware": "marshal_ai.integrations.langchain",
    "govern_tools": "marshal_ai.integrations.openai_agents",
    "marshal_tool_guardrail": "marshal_ai.integrations.openai_agents",
    "marshal_hooks": "marshal_ai.integrations.claude_agent_sdk",
    "MarshalPlugin": "marshal_ai.integrations.adk",
    "MarshalToolset": "marshal_ai.integrations.pydantic_ai",
    "MarshalFunctionMiddleware": "marshal_ai.integrations.agent_framework",
    "enable_crewai": "marshal_ai.integrations.crewai",
}


_EXPORTS = {
    "audit": "AuditableEvent AuditEntry AuditSink InMemoryAuditSink JSONLAuditSink register_entry_type",
    "config": "LoadedPolicies PolicyConfigError load_policies register_builder",
    "retrieval": "Document RetrievalGuard",
    "policy": (
        "AllowAll AttributePolicy DelegatedPolicy FieldRedaction GroupPolicy GuardMode Policy PolicyDecision "
        "PolicyWrapper Principal RedactingPolicy"
    ),
    "tools": (
        "AllowAllTools ApprovalDeferredToHost ApprovalHandler ApprovalPending ArgumentRedaction AutoApprove "
        "CLIApprovalHandler DeferToHostApprovalHandler JurisdictionalRiskTierPolicy PerToolPolicy "
        "RateLimitPolicy RedactingToolPolicy RiskTierPolicy RunawayAgentPolicy ToolCallDenied ToolCallEntry "
        "ToolCallRequest ToolCircuitBreakerPolicy ToolDecision ToolGuard ToolOutcomeEntry ToolPolicy "
        "ToolPolicyWrapper ResultSizePolicy ToolResultBlocked ToolResultEntry"
    ),
    "models": (
        "AllowAllModels AllowlistModelPolicy BudgetPolicy CircuitBreakerPolicy ModelCallDenied ModelCallEntry "
        "ModelCallRequest ModelCandidate ModelDecision ModelGuard ModelOutcomeEntry ModelPolicy "
        "ModelPolicyWrapper ModelRateLimitPolicy ModelRunawayPolicy ModelUsageEntry ResidencyPolicy "
        "RetentionPolicy"
    ),
    "sensitive": (
        "DEFAULT_BLOCK_DETECTORS DEFAULT_DETECTORS Detector Finding SensitiveDataEntry SensitiveDataPolicy "
        "SensitiveDataScanner SensitiveDataToolPolicy"
    ),
    "mcp": "GovernedMCPSession MCPToolDefinitionEntry MCPToolPins tool_fingerprint",
    "flow": (
        "EXTERNAL_COMMUNICATION LETHAL_TRIFECTA PRIVATE_DATA UNTRUSTED_CONTENT FlowLabelEntry "
        "FlowLabelingPolicy FlowTracker LethalTrifectaPolicy"
    ),
    "egress": "EgressAllowlist EgressEntry EgressPolicy",
    "runs": "AgentRun RunEntry agent_run current_run_id run_summary run_timeline",
    "privacy": "PseudonymizingAuditSink",
    "ai_act": (
        "AIActError AIActModelPolicy AIActRules AIActToolPolicy AIUse Overseer TwoPersonApprovalHandler "
        "ai_notices ai_use_report render_ai_use_report_markdown"
    ),
    "data_protection": (
        "ConsentSource DataProtectionRules PrivacyModelPolicy PrivacyRetrievalPolicy PrivacyToolPolicy "
        "Processing Purpose Recipient processing"
    ),
    "project": "Project StartEntry load_project",
    "quarantine": "Quarantine QuarantineEntry QuarantineModelPolicy QuarantineToolPolicy",
    "gateway._common": "GatewayEntry",
    "health": (
        "HealthReport HealthThresholds HeartbeatEntry assess record_heartbeat register_trip_marker "
        "render_health_markdown"
    ),
    "redteam": (
        "RedTeamReport RedTeamTargets Scenario ScenarioResult attempt_tool_call render_redteam_markdown "
        "run_redteam"
    ),
    "inventory": "build_inventory render_mermaid run_costs",
    "evals": "EvaluationEntry Score evaluate record_evaluation",
    "alerts": (
        "Alert AlertEntry AlertManager AlertNotice CallableNotifier WebhookNotifier alerts_from slack_payload "
        "verify_webhook_signature"
    ),
    "incidents": (
        "IncidentEntry IncidentReport IncidentSignal incident_candidates record_incident "
        "register_incident_signal render_incident_markdown serious_incident_report"
    ),
    "state": "InMemoryState RedisState SQLiteState StateStore StateUnavailable",
    "replay": "ReplayGroup ReplayReport render_replay_markdown",
    "grants": "Grant GrantApprovalHandler GrantEntry Grants",
    "service": "DecisionService ServiceClient",
    "sinks_postgres": "PostgresAuditSink",
    "scan": "ScanFinding ScanReport render_scan_markdown scan_project",
    "defend": "Detection DefenseAction DefenseRule contain defense_alerts detect render_defense_report",
    "starter": "check_policy_file risk_tiers starter_policy",
    "logs": "LogEvent LogRead read_logs",
    "terraform": "PlanError check_plan check_plan_file",
    "findings": "VendorAlert",
    "sinks": "ArchiveResult ChainAnchor ChainVerificationResult GENESIS_HASH SQLiteAuditSink verify_archive",
    "reports": (
        "ActivityRecord CrossBorderDataFlowReport DataFlowRoute PeriodActivityCounts "
        "article12_activity_record cross_border_data_flow_report render_activity_record_markdown "
        "render_cross_border_markdown render_json"
    ),
}
_MODULE_OF = {name: module for module, names in _EXPORTS.items() for name in names.split()}


if not TYPE_CHECKING:  # a type checker would otherwise accept any name

    def __getattr__(name: str) -> Any:
        if name in _ELSEWHERE:
            raise ImportError(f"import it from its own module: from {_ELSEWHERE[name]} import {name}")
        module = _MODULE_OF.get(name)
        if module is not None:
            value = getattr(importlib.import_module(f"marshal_ai.{module}"), name)
        else:
            try:  # `marshal_ai.config` and the like, which importing everything used to set
                value = importlib.import_module(f"marshal_ai.{name}")
            except ModuleNotFoundError as exc:
                if exc.name != f"marshal_ai.{name}":
                    raise
                raise AttributeError(f"module 'marshal_ai' has no attribute {name!r}") from None
        globals()[name] = value
        return value


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})
