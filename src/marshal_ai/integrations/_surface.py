"""Which SDK methods exist, found by walking the installed SDK.

`enable()` starts from "refused": every public method of every API resource
class is wrapped unless it is listed here as harmless or is governed. A
method a new SDK release adds is therefore refused until someone has looked
at it, not silently let through.
"""

from __future__ import annotations

import importlib
import inspect
import pkgutil
import re
import warnings
from typing import Callable, Iterator

# (package to walk, names of the base classes of its API resources)
_ROOTS = {
    "openai": ("openai", ("SyncAPIResource", "AsyncAPIResource")),
    "anthropic": ("anthropic", ("SyncAPIResource", "AsyncAPIResource")),
    "google": ("google.genai", ("BaseModule", "BaseSDK")),
}
_SKIP = (".types", ".tests", ".cli", "._cli", ".local_tokenizer", "._local_tokenizer", ".helpers")


def _endpoint(provider: str, function: Callable, cls: type, name: str) -> str:
    """"openai.embeddings.create". Named after where the function is defined, so a class that
    borrows another's method (Anthropic's Bedrock and Vertex clients do) gets the same name."""
    root = _ROOTS[provider][0]
    inside = function.__module__.startswith(root + ".")  # not replaced by somebody else's function
    module = function.__module__ if inside else cls.__module__
    if "._gaos." in module:  # Google's generated "next gen" API
        owner = function.__qualname__.split(".")[0] if inside else cls.__name__
        owner = owner.removeprefix("Async").removeprefix("GeminiNextGen")
        parts = ["next", re.sub(r"(?<!^)(?=[A-Z])", "_", owner).lower()]
    else:
        parts = module.removeprefix(root + ".").removeprefix("resources.").split(".")
    parts = [p for i, p in enumerate(parts) if not i or p != parts[i - 1]]
    return ".".join([provider, *parts, name])


def walk(provider: str) -> Iterator[tuple[type, str, str]]:
    """(class, method name, endpoint) for every public method of the installed SDK's API resources."""
    root, bases = _ROOTS[provider]
    package = importlib.import_module(root)
    modules = [package]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for info in pkgutil.walk_packages(package.__path__, root + ".", onerror=lambda name: None):
            if any(part in info.name[len(root):] for part in _SKIP):
                continue
            try:
                modules.append(importlib.import_module(info.name))
            except ImportError:  # an optional extra of the SDK that isn't installed
                continue
    seen: set[type] = set()
    for module in modules:
        for cls in list(vars(module).values()):
            if not inspect.isclass(cls) or cls in seen or not cls.__module__.startswith(root + "."):
                continue
            seen.add(cls)
            if cls.__name__ in bases or not any(base.__name__ in bases for base in cls.__mro__[1:]):
                continue
            for name, member in list(vars(cls).items()):
                if not name.startswith("_") and inspect.isfunction(member):
                    original = member
                    while hasattr(original, "__marshal_original__"):
                        original = original.__marshal_original__
                    yield cls, name, _endpoint(provider, inspect.unwrap(original), cls, name)


# What is harmless or refused without being governed, one resource per line:
#   resource: harmless methods ; refused methods
# Harmless means it reads, cancels or deletes what is already yours, or works only through governed methods:
# it sends no content to the provider and starts nothing that costs money. Everything else is refused.
_OPENAI = """
admin.organization.admin_api_keys: delete list retrieve ; create
admin.organization.audit_logs: list
admin.organization.certificates: delete list retrieve ; activate create deactivate update
admin.organization.data_retention: retrieve ; update
admin.organization.external_keys: delete list retrieve ; create validate
admin.organization.external_storage: delete list retrieve ; create validate
admin.organization.groups: delete list retrieve ; create update
admin.organization.groups.roles: delete list retrieve ; create
admin.organization.groups.users: delete list retrieve ; create
admin.organization.health.alert_rules: delete list retrieve ; create update
admin.organization.health.alerts: retrieve
admin.organization.invites: delete list retrieve ; create
admin.organization.projects.api_keys: delete list retrieve ; update
admin.organization.projects: archive list retrieve ; create update
admin.organization.projects.certificates: list ; activate deactivate
admin.organization.projects.data_retention: retrieve ; update
admin.organization.projects.groups: delete list retrieve ; create
admin.organization.projects.groups.roles: delete list retrieve ; create
admin.organization.projects.health.alert_rules: delete list retrieve ; create update
admin.organization.projects.health.alerts: retrieve
admin.organization.projects.hosted_tool_permissions: retrieve ; update
admin.organization.projects.model_permissions: retrieve ; delete update
admin.organization.projects.rate_limits: list_rate_limits ; update_rate_limit
admin.organization.projects.roles: delete list retrieve ; create update
admin.organization.projects.service_accounts.api_keys: ; create
admin.organization.projects.service_accounts: delete list retrieve ; create update
admin.organization.projects.service_tier_settings: retrieve ; update
admin.organization.projects.spend_alerts: delete list retrieve ; create update
admin.organization.projects.spend_limit: retrieve ; delete update
admin.organization.projects.text_watermarking: retrieve ; update
admin.organization.projects.users: delete list retrieve ; create update
admin.organization.projects.users.roles: delete list retrieve ; create
admin.organization.roles: delete list retrieve ; create update
admin.organization.spend_alerts: delete list retrieve ; create update
admin.organization.spend_limit: retrieve ; delete update
admin.organization.text_watermarking: retrieve ; update
admin.organization.usage: audio_speeches audio_transcriptions code_interpreter_sessions completions costs decisions
admin.organization.usage: embeddings file_search_calls images moderations vector_stores web_search_calls
admin.organization.users: delete list retrieve ; update
admin.organization.users.roles: delete list retrieve ; create
admin.organization.webhooks: delete list retrieve ; create rotate_secret test update
admin.organization.webhooks.event_types: list
admin.organization.workload_identity_providers: delete list retrieve ; create update
admin.organization.workload_identity_providers.federation_rules: delete list retrieve ; create update
audio.voice_consents: delete list retrieve ; create update
audio.voices: delete ; create
batches: cancel list retrieve ; create
beta.agents.automations: delete list pause retrieve ; create resume update
beta.agents.automations.invocations: list retrieve ; create
beta.agents: delete list retrieve ; create update
beta.agents.environments: list retrieve ; create
beta.agents.environments.files: list ; create prepare prepare_directory upload
beta.agents.environments.templates: delete list retrieve ; create update
beta.agents.history_stores: delete list retrieve ; create update
beta.agents.history_stores.sessions: list
beta.agents.memory_stores: list retrieve ; create update
beta.agents.memory_stores.notes: delete list retrieve ; create update
beta.agents.sessions.artifacts: content delete for_result list retrieve
beta.agents.sessions: delete list retrieve ; create stream update
beta.agents.sessions.events: ; create stream
beta.agents.sessions.items: list
beta.agents.sessions.outcome_evaluations: list retrieve
beta.agents.sessions.subagents.items: list
beta.agents.sessions.subagents: list retrieve
beta.agents.sessions.subagents.turns.items: list
beta.agents.sessions.subagents.turns: list retrieve
beta.agents.sessions.traces: list
beta.agents.sessions.turns.items: list
beta.agents.sessions.turns: list retrieve
beta.agents.vaults: delete list retrieve ; create update
beta.agents.vaults.credentials: delete list retrieve ; create update
beta.assistants: delete list retrieve ; create update
beta.chatkit.sessions: cancel ; create
beta.chatkit.threads: delete list list_items retrieve
beta.realtime: ; connect
beta.realtime.sessions: ; create
beta.realtime.transcription_sessions: ; create
beta.responses: cancel delete retrieve ; connect
beta.responses.input_items: list
beta.threads: delete retrieve ; create create_and_run create_and_run_poll create_and_run_stream
beta.threads: ; update
beta.threads.messages: delete list retrieve ; create update
beta.threads.runs: cancel list poll retrieve ; create create_and_poll create_and_stream stream
beta.threads.runs: ; submit_tool_outputs submit_tool_outputs_and_poll submit_tool_outputs_stream update
beta.threads.runs.steps: list retrieve
chat.completions: delete list retrieve ; update
chat.completions.messages: list
containers: delete list retrieve ; create
containers.files.content: retrieve
containers.files: delete list retrieve ; create
content_provenance_checks: ; create
conversations: delete retrieve ; create update
conversations.items: delete list retrieve ; create
evals: delete list retrieve ; create update
evals.runs: cancel delete list retrieve ; create
evals.runs.output_items: list retrieve
files: content delete list retrieve retrieve_content wait_for_processing
files: ; create
fine_tuning.alpha.graders: ; run validate
fine_tuning.checkpoints.permissions: delete list retrieve ; create
fine_tuning.jobs: cancel list list_events pause retrieve ; create resume
fine_tuning.jobs.checkpoints: list
live: ; connect create
live.forks: ; connect
live.sessions: download_recording hangup reject ; accept fork refer
live.sideband: ; connect
models: delete list retrieve
realtime.calls: hangup reject ; accept create refer
realtime.client_secrets: ; create
realtime: ; connect
realtime.translations.client_secrets: ; create
realtime.translations: ; connect
responses: cancel delete retrieve ; connect
responses.input_items: list
safety.alerts: retrieve
safety.cases: retrieve
skills.content: retrieve
skills: delete list retrieve ; create update
skills.versions.content: retrieve
skills.versions: delete list retrieve ; create
uploads: cancel ; complete create upload_file_chunked
uploads.parts: ; create
vector_stores: delete list retrieve ; create search update
vector_stores.file_batches: cancel list_files poll retrieve ; create create_and_poll upload_and_poll
vector_stores.files: content delete list poll retrieve ; create create_and_poll update upload
vector_stores.files: ; upload_and_poll
videos: create_and_poll delete download_content get_character list poll
videos: retrieve ; create_character edit extend remix
webhooks: delete list retrieve unwrap verify_signature ; create rotate_secret test update
webhooks.event_types: list
"""
_ANTHROPIC = """
beta.agents: archive list retrieve ; create update
beta.agents.versions: list
beta.bedrock.agents: archive list retrieve ; create update
beta.bedrock.agents.versions: list
beta.bedrock.memory_stores: archive delete list retrieve ; create update
beta.bedrock.memory_stores.memories: delete list retrieve ; create update
beta.bedrock.memory_stores.memory_versions: list retrieve ; redact
beta.bedrock.sessions: archive delete list retrieve ; create update
beta.bedrock.sessions.events: list ; send stream
beta.bedrock.sessions.threads: archive list retrieve
beta.bedrock.sessions.threads.events: list ; stream
beta.compliance.review.cases: list retrieve ; respond
beta.compliance.review.items: retrieve
beta.compliance.review.notices: list
beta.deployment_runs: list retrieve
beta.deployments: archive list pause retrieve ; create run unpause update
beta.dreams: archive cancel list retrieve ; create
beta.environments: archive delete list retrieve ; create update
beta.environments.work: ack heartbeat list poll retrieve stats ; poller update worker
beta.environments.work: stop
beta.files: delete download list retrieve_metadata ; upload
beta.memory_stores: archive delete list retrieve ; create update
beta.memory_stores.memories: delete list retrieve ; create update
beta.memory_stores.memory_versions: list retrieve ; redact
beta.messages.batches: cancel delete list results retrieve ; create
beta.messages: thread tool_runner
beta.models: list retrieve
beta.organization.academy.enrollments: list
beta.organization.analytics.apps.chat.projects: list
beta.organization.analytics.artifacts: list
beta.organization.analytics.connectors: list
beta.organization.analytics.cost: list
beta.organization.analytics.cost_report: list
beta.organization.analytics.plugins: list
beta.organization.analytics.projects: list
beta.organization.analytics.skills: list
beta.organization.analytics.summaries: list
beta.organization.analytics.usage: list
beta.organization.analytics.usage_report: list
beta.organization.analytics.user_cost_report: list
beta.organization.analytics.user_usage_report: list
beta.organization.analytics.users: list
beta.organization.api_keys: list retrieve ; update
beta.organization.apps.project_tag_keys: list retrieve
beta.organization.apps.project_tag_keys.values: list ; create
beta.organization.apps.projects.tags: retrieve ; update
beta.organization.claude_code.managed_settings.configuration: retrieve ; update
beta.organization.claude_code.managed_settings.rbac_group_default: retrieve ; update
beta.organization.claude_code.managed_settings.rbac_groups: delete list retrieve ; set
beta.organization.claude_tag.bundles: list retrieve ; create update
beta.organization.claude_tag.bundles.credentials: delete list retrieve ; create update
beta.organization.claude_tag.bundles.domains: delete list retrieve ; create update
beta.organization.claude_tag.bundles.plugins: retrieve ; update
beta.organization.claude_tag.bundles.repositories: retrieve ; update
beta.organization.claude_tag.bundles.targets: delete list retrieve ; create
beta.organization.claude_tag.slack_channels: delete list retrieve ; create update
beta.organization.claude_tag.slack_workspaces: list retrieve ; update
beta.organization.compliance_settings: retrieve ; update
beta.organization.connector_request_blocks: delete list retrieve ; set
beta.organization.connector_requests: list retrieve ; approve deny
beta.organization.connector_requests.requesters: list
beta.organization.connectors: list retrieve
beta.organization.connectors.rbac_roles: list
beta.organization.external_keys: delete list retrieve ; create update validate
beta.organization.external_storage: delete list retrieve ; activate create update
beta.organization.federation.issuers: archive list retrieve ; create update
beta.organization.federation.rules: archive list retrieve ; create update
beta.organization.federation.rules.workspaces: list ; add remove
beta.organization.invites: delete list retrieve ; create
beta.organization.ip_allowlist: retrieve ; update
beta.organization.plugin_marketplaces: list retrieve ; update validate_archive validate_repository
beta.organization.plugins: delete list retrieve ; create update
beta.organization.plugins.installation_settings: list ; remove update
beta.organization.plugins.shares: list
beta.organization.plugins.versions: download list retrieve ; create
beta.organization.providers.google.projects.data_controls: retrieve ; update
beta.organization.rate_limits: list
beta.organization.rbac_groups: delete list retrieve ; create update
beta.organization.rbac_groups.members: list ; add remove
beta.organization.rbac_roles: list retrieve
beta.organization.rbac_roles.permissions: list
beta.organization: retrieve
beta.organization.service_accounts: archive list retrieve ; create update
beta.organization.service_accounts.workspaces: list ; add remove
beta.organization.spend_limits: list retrieve ; delete set
beta.organization.spend_limits.effective: list
beta.organization.spend_limits.increase_requests: list retrieve ; approve deny
beta.organization.telemetry_destinations: delete list retrieve ; create test update
beta.organization.telemetry_destinations.workspaces: list ; add remove
beta.organization.users: list retrieve ; remove sign_out update
beta.organization.webhooks: delete list retrieve ; create regenerate_signing_secret update
beta.organization.workspaces: archive list retrieve ; create update
beta.organization.workspaces.members: list retrieve ; add remove update
beta.organization.workspaces.rate_limits: list ; update
beta.organization.workspaces.service_accounts: list retrieve ; add remove update
beta.sessions: archive delete list retrieve ; create update
beta.sessions.events: list ; send stream tool_runner
beta.sessions.resources: delete list retrieve ; add update
beta.sessions.threads: archive list retrieve
beta.sessions.threads.events: list ; stream
beta.skills: delete list retrieve ; create
beta.skills.versions: delete download list retrieve ; create
beta.tunnels: archive list retrieve ; create reveal_token rotate_token
beta.tunnels.certificates: archive list retrieve ; create
beta.user_profiles.action_urls: ; create
beta.user_profiles: delete list retrieve ; create create_enrollment_url update
beta.user_profiles.eligibility_lists: download list retrieve
beta.user_profiles.providers.google.data_controls: retrieve ; update
beta.vaults: archive delete list retrieve ; create update
beta.vaults.credentials: archive delete list retrieve ; create mcp_oauth_validate update
beta.webhooks: parse_unverified unwrap
files: delete download list retrieve_metadata ; upload
messages.batches: cancel delete list results retrieve ; create
models: list retrieve
organization.academy.enrollments: list
organization.analytics.apps.chat.projects: list
organization.analytics.artifacts: list
organization.analytics.connectors: list
organization.analytics.plugins: list
organization.analytics.skills: list
organization.analytics.summaries: list
organization.analytics.users: list
organization.api_keys: list retrieve ; update
organization.compliance_settings: retrieve ; update
organization.external_keys: delete list retrieve ; create update validate
organization.federation.issuers: archive list retrieve ; create update
organization.federation.rules: archive list retrieve ; create update
organization.federation.rules.workspaces: list ; add remove
organization.invites: delete list retrieve ; create
organization.plugin_marketplaces: list retrieve ; update validate_archive validate_repository
organization.plugins: delete list retrieve ; create update
organization.plugins.installation_settings: list ; remove update
organization.plugins.shares: list
organization.plugins.versions: download list retrieve ; create
organization.rate_limits: list
organization.rbac_groups: delete list retrieve ; create update
organization.rbac_groups.members: list ; add remove
organization.rbac_roles: list retrieve
organization.rbac_roles.permissions: list
organization: retrieve
organization.service_accounts: archive list retrieve ; create update
organization.service_accounts.workspaces: list ; add remove
organization.spend_limits.effective: list
organization.spend_limits.increase_requests: list retrieve ; approve deny
organization.telemetry_destinations: delete list retrieve ; create test update
organization.telemetry_destinations.workspaces: list ; add remove
organization.users: list retrieve ; remove update
organization.workspaces: archive list retrieve ; create update
organization.workspaces.members: list retrieve ; add remove update
organization.workspaces.rate_limits: list ; update
organization.workspaces.service_accounts: list retrieve ; add remove update
skills: delete list retrieve ; create
skills.versions: delete list retrieve ; create
user_profiles.action_urls: ; create
user_profiles: delete list retrieve ; create update
"""
_GOOGLE = """
batches: cancel delete get list ; create create_embeddings
caches: delete get list ; update
documents: delete get list
file_search_stores: delete download_media get list ; create import_file upload_to_file_search_store
files: delete download get list ; register_files upload
live: ; connect
live_music: ; connect
models: delete get list ; update
next.agent_templates: delete get list ; create update
next.agents: delete get list ; create update
next.auth_tokens: delete ; create
next.credentials: delete get list ; create update
next.decisions: ; create
next.environment_files: download list ; upload
next.environments: delete delete_environment get get_environment list list_environments
next.environments: ; create create_environment
next.files: list
next.gen_a_i: dynamic_import
next.interactions: cancel delete get ; create
next.internal: ; start_upload
next.templates: delete get list ; create update
next.triggers: delete get list list_executions ; create run update
next.voices: delete get list ; create
next.webhooks: delete get list ; create ping rotate_signing_secret update
operations: get
tokens: ; create
tunings: cancel get list ; tune validate_reward
"""


def _parse(tables: dict[str, str]) -> tuple[frozenset[str], frozenset[str]]:
    harmless: set[str] = set()
    refused: set[str] = set()
    for provider, table in tables.items():
        for line in table.strip().split("\n"):
            resource, methods = line.split(":", 1)
            for names, into in zip(methods.split(";"), (harmless, refused)):
                into.update(f"{provider}.{resource}.{name}" for name in names.split())
    return frozenset(harmless), frozenset(refused)


HARMLESS, REFUSED = _parse({"openai": _OPENAI, "anthropic": _ANTHROPIC, "google": _GOOGLE})
