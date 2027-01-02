"""The JSON Schemas against the real builders, so they can't drift, and the
error messages that say how to fix a typo."""

import ast
import inspect
import json
import textwrap
from pathlib import Path

import pytest

import marshal_ai
from marshal_ai import PolicyConfigError, load_policies, starter_policy
from marshal_ai import ai_act, config, data_protection, layers, setup_guide
from marshal_ai.cli import main
from marshal_ai.schema import _TYPES, policy_schema, settings_schema

jsonschema = pytest.importorskip("jsonschema")
yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = sorted((ROOT / "examples").glob("*.yaml")) + sorted((ROOT / "examples" / "layered").glob("*.yaml"))
BUILT_IN = {key: e for key, e in config._REGISTRY.items() if e.fn.__module__ == "marshal_ai.config"}


def _params(function):
    """(all, required) param names a builder reads, from its source."""
    found, required = set(), set()
    for node in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(function)))):
        if not isinstance(node, ast.Call):
            continue
        func, args = node.func, node.args
        if isinstance(func, ast.Name) and func.id == "_require" and args[0].id == "params":
            found.add(args[1].value)
            required.add(args[1].value)
        elif isinstance(func, ast.Name) and func.id == "_state_args":
            found.add("name")
        elif (isinstance(func, ast.Attribute) and func.attr in ("pop", "get")
              and isinstance(func.value, ast.Name) and func.value.id == "params"):
            found.add(args[0].value)
    return found, required


def test_every_registered_type_is_in_the_schema_and_nothing_else():
    listed = {(s, name): role for s, roles in _TYPES.items() for role, types in roles.items() for name in types}
    assert listed == {key: entry.role for key, entry in BUILT_IN.items()}


@pytest.mark.parametrize("key", sorted(BUILT_IN), ids="-".join)
def test_parameters_are_the_ones_the_builder_reads(key):
    surface, name = key
    _, properties, required = _TYPES[surface][BUILT_IN[key].role][name]
    assert (set(properties), set(required)) == _params(BUILT_IN[key].fn)


def test_nested_entries_match_the_code():
    schema = policy_schema()
    rules = schema["properties"]

    def nested(surface, type_name, key):
        _, properties, _ = _TYPES[surface]["base" if type_name == "allowlist" else "wrapper"][type_name]
        return properties[key]

    redact = nested("tool", "redacting", "rules")["items"]["properties"]
    assert set(redact) == set(marshal_ai.ArgumentRedaction.__dataclass_fields__)
    redact = nested("retrieval", "redacting", "rules")["items"]["properties"]
    assert set(redact) == set(marshal_ai.FieldRedaction.__dataclass_fields__)
    route = nested("model", "allowlist", "routes")["additionalProperties"]["items"]["properties"]
    assert set(route) == {"model", "requires_attribute"}

    section = rules["data_protection"]["properties"]
    assert set(section) == set(inspect.signature(data_protection.DataProtectionRules).parameters) - {"consent"}
    assert set(section["purposes"]["additionalProperties"]["properties"]) == set(
        data_protection.Purpose.__dataclass_fields__)
    assert set(section["recipients"]["additionalProperties"]["properties"]) == set(
        data_protection.Recipient.__dataclass_fields__)
    use = rules["ai_act"]["properties"]["uses"]["items"]["properties"]
    assert set(use) == ai_act._USE_KEYS


def test_layers_exceptions_and_settings_match_the_code():
    rules = policy_schema()["properties"]
    layer = rules["layers"]["items"]["properties"]
    assert set(layer) == {"name", "file", "policy", "applies_to", "exceptions_allowed"}
    assert set(layer["applies_to"]["properties"]) == set(layers.Scope.__dataclass_fields__)
    exception = rules["exceptions"]["items"]["properties"]
    assert set(exception) == set(layers.PolicyException.__dataclass_fields__) - {"expires_at"} | {"expires"}
    assert set(settings_schema()["properties"]) == set(setup_guide._DEFAULTS) | {"version"}


def _valid(document, schema=None):
    jsonschema.Draft7Validator(schema or policy_schema()).validate(document)


def test_the_schemas_are_valid_schemas():
    for schema in (policy_schema(), settings_schema()):
        jsonschema.Draft7Validator.check_schema(schema)


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.name)
def test_every_example_policy_file_passes(path):
    document = yaml.safe_load(path.read_text())
    # Editors read a YAML date as text.
    _valid(json.loads(json.dumps(document, default=str)))


def test_the_starter_policy_and_a_settings_file_pass():
    tools = {"send_email": ["sends_out"], "refund": ["irreversible"]}
    _valid(yaml.safe_load(starter_policy(tools, ["*.ourco.example"], 5, {"m": (1, 2)})))
    _valid({"version": 1, "policy": "p.yaml", "trails": {"app": "a.db"}, "contain": "off", "tools": tools},
           settings_schema())


BASE = {"type": "risk_tier", "tiers": {"low": "allow"}}


def _tool(**extra):
    return {"version": 1, "tool_policy": {"base": BASE, **extra}}


@pytest.mark.parametrize("document", [
    _tool(wrapers=[]),
    _tool(wrappers=[{"type": "ratelimit"}]),
    _tool(wrappers=[{"type": "rate_limit", "max_call": 1, "window_seconds": 1}]),
    {"tool_policy": {"base": {"type": "egress", "allowed_hosts": []}}},
    {"layers": [{"name": "a", "policy": _tool()}], "tool_policy": {"base": BASE}},
    {"exceptions": [], "tool_policy": {"base": BASE}},
    _tool(wrappers=[{"type": "sensitive_data", "block_detectors": ["aws_key"]}]),
])
def test_common_mistakes_fail_both_the_schema_and_the_loader(document):
    with pytest.raises(jsonschema.ValidationError):
        _valid(document)
    if "exceptions" not in document or "layers" in document:
        with pytest.raises(PolicyConfigError):
            load_policies(document)


def test_a_type_you_registered_is_accepted_by_name():
    marshal_ai.register_builder("tool", "schema_test_rule", "wrapper", lambda params, base: base)
    try:
        _valid(_tool(wrappers=[{"type": "schema_test_rule", "anything": 1}]))
    finally:
        del config._REGISTRY[("tool", "schema_test_rule")]


def test_the_command_prints_each_schema(capsys):
    main(["schema"])
    assert json.loads(capsys.readouterr().out) == policy_schema()
    main(["schema", "settings"])
    assert json.loads(capsys.readouterr().out) == settings_schema()


@pytest.mark.parametrize("document, hint", [
    (_tool(wrapers=[]), "did you mean 'wrappers'"),
    ({"tool_policies": {}}, "did you mean 'tool_policy'"),
    (_tool(wrappers=[{"type": "ratelimit"}]), "did you mean 'rate_limit'"),
    (_tool(wrappers=[{"type": "budget"}]), "a type of model_policy"),
    (_tool(wrappers=[{"type": "rate_limit", "max_call": 1, "window_seconds": 1}]), "you wrote 'max_call'"),
    (_tool(wrappers=[{"type": "egress", "allowed_hosts": [], "on_violations": "deny"}]),
     "egress takes: allowed_hosts, on_violation"),
    ({"layers": [{"name": "a", "appliesto": {}, "policy": _tool()}]}, "did you mean 'applies_to'"),
    ({"layers": [{"name": "a", "applies_to": {"agent": ["x"]}, "policy": _tool()}]}, "did you mean 'agents'"),
    ({"data_protection": {"law": "gdpr", "purpose": {}}}, "did you mean 'purposes'"),
])
def test_a_typo_is_refused_and_the_message_says_how_to_fix_it(document, hint):
    with pytest.raises(PolicyConfigError, match=hint.replace("(", r"\(")):
        load_policies(document)


def test_an_integration_name_says_where_it_lives():
    with pytest.raises(ImportError, match="from marshal_ai.integrations import ToolGovernor"):
        exec("from marshal_ai import ToolGovernor")


def test_every_public_name_has_a_docstring_and_the_types_ship():
    missing = []
    for name in marshal_ai.__all__:
        thing = getattr(marshal_ai, name)
        if inspect.isclass(thing) or inspect.isfunction(thing):
            text = thing.__dict__.get("__doc__") if inspect.isclass(thing) else thing.__doc__
            if not text or text.startswith(f"{thing.__name__}("):  # what a dataclass writes itself
                missing.append(name)
    assert not missing
    assert (Path(marshal_ai.__file__).parent / "py.typed").is_file()


def test_tail_says_what_to_do_with_a_database(tmp_path):
    (tmp_path / "audit.db").write_bytes(b"SQLite format 3\x00\x8a")
    with pytest.raises(SystemExit, match="SQLiteAuditSink"):
        main(["tail", str(tmp_path / "audit.db")])
