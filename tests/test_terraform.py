"""`marshal-ai plan`: for every rule and cloud, a change that must be reported and a close one that must not."""

import io
import json
import subprocess
import sys
import time

import pytest

from marshal_ai.cli import main
from marshal_ai.terraform import PlanError, check_plan, load_plan


def change(kind, before=None, after=None, actions=None, unknown=None, sensitive=None, address=None):
    if actions is None:
        actions = ["create"] if before is None else ["delete"] if after is None else ["update"]
    return {"address": address or f"{kind}.x", "mode": "managed", "type": kind, "name": "x",
            "change": {"actions": actions, "before": before, "after": after, "after_unknown": unknown or {},
                       "before_sensitive": {}, "after_sensitive": sensitive or {}}}


def plan(*changes, drift=(), **extra):
    return {"format_version": "1.2", "resource_changes": list(changes), "resource_drift": list(drift), **extra}


def rules(*changes, **kwargs):
    return {f.id for f in check_plan(plan(*changes, **kwargs)).findings}


def policy(principal="*", action="s3:GetObject", resource="*", **extra):
    statement = {"Effect": "Allow", "Action": action, "Resource": resource, **extra}
    if principal is not None:
        statement["Principal"] = principal
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


def firewall(source, port):
    return {"source_ranges": [source], "allow": [{"protocol": "tcp", "ports": [port]}]}


def ingress(source, low, high):
    return {"ingress": [{"protocol": "tcp", "from_port": low, "to_port": high, "cidr_blocks": [source]}]}


def nsg(source, port, access="Allow"):
    return {"direction": "Inbound", "access": access, "protocol": "Tcp", "source_address_prefix": source,
            "destination_port_range": port}


def oci_list(source, low):
    return {"ingress_security_rules": [
        {"source": source, "protocol": "6", "tcp_options": [{"min": low, "max": low}]}]}


def ali_rule(source, ports):
    return {"type": "ingress", "ip_protocol": "tcp", "port_range": ports, "cidr_ip": source}


def sql(address, ssl="ENCRYPTED_ONLY", public=True):
    return {"settings": [{"ip_configuration": [
        {"ipv4_enabled": public, "ssl_mode": ssl, "authorized_networks": [{"value": address}]}]}]}


def access(*ips):
    return {"start_ip_address": ips[0], "end_ip_address": ips[-1]}


# (rule, resource type, before, after that must be reported, after that must not)
CASES = [
    # public access
    ("TFP001", "google_storage_bucket_iam_member", None,
     {"bucket": "b", "role": "roles/storage.objectViewer", "member": "allUsers"},
     {"bucket": "b", "role": "roles/storage.objectViewer", "member": "user:ana@example.com"}),
    ("TFP001", "google_cloudfunctions2_function_iam_binding", None,
     {"role": "roles/cloudfunctions.invoker", "members": ["allAuthenticatedUsers"]},
     {"role": "roles/cloudfunctions.invoker", "members": ["group:dev@example.com"]}),
    ("TFP001", "google_project_iam_policy", None,
     {"policy_data": json.dumps({"bindings": [{"role": "roles/viewer", "members": ["allUsers"]}]})},
     {"policy_data": json.dumps({"bindings": [{"role": "roles/viewer", "members": ["domain:example.com"]}]})}),
    ("TFP001", "google_bigquery_dataset", None,
     {"access": [{"role": "READER", "special_group": "allAuthenticatedUsers"}]},
     {"access": [{"role": "READER", "special_group": "projectReaders"}]}),
    ("TFP001", "google_storage_object_access_control", None,
     {"entity": "allUsers", "role": "READER"}, {"entity": "user-ana@example.com", "role": "READER"}),
    ("TFP001", "google_cloud_run_v2_service", None, {"invoker_iam_disabled": True}, {"invoker_iam_disabled": False}),
    ("TFP001", "aws_s3_bucket_policy", None, {"bucket": "b", "policy": policy()},
     {"bucket": "b", "policy": policy({"AWS": "arn:aws:iam::111122223333:root"})}),
    ("TFP001", "aws_sqs_queue_policy", None, {"policy": policy({"AWS": ["*"]})},
     {"policy": policy({"AWS": "*"}, Condition={"StringEquals": {"aws:SourceOwner": "111122223333"}})}),
    ("TFP001", "aws_s3_bucket_acl", None, {"bucket": "b", "acl": "public-read"}, {"bucket": "b", "acl": "private"}),
    ("TFP001", "aws_s3_bucket_acl", None,
     {"access_control_policy": [{"grant": [{"permission": "READ", "grantee": [
         {"type": "Group", "uri": "http://acs.amazonaws.com/groups/global/AllUsers"}]}]}]},
     {"access_control_policy": [{"grant": [{"permission": "READ", "grantee": [
         {"type": "Group", "uri": "http://acs.amazonaws.com/groups/s3/LogDelivery"}]}]}]}),
    ("TFP001", "aws_iam_role", None, {"assume_role_policy": policy({"AWS": "*"}, "sts:AssumeRole", None)},
     {"assume_role_policy": policy({"Service": "lambda.amazonaws.com"}, "sts:AssumeRole", None)}),
    ("TFP001", "aws_lambda_permission", None, {"principal": "*", "action": "lambda:InvokeFunction"},
     {"principal": "*", "action": "lambda:InvokeFunction", "source_arn": "arn:aws:s3:::made-up"}),
    ("TFP001", "aws_lambda_function_url", None, {"authorization_type": "NONE"}, {"authorization_type": "AWS_IAM"}),
    ("TFP001", "azurerm_storage_container", None, {"container_access_type": "blob"},
     {"container_access_type": "private"}),
    ("TFP001", "azurerm_storage_account", None, {"allow_nested_items_to_be_public": True},
     {"allow_nested_items_to_be_public": False}),
    ("TFP001", "oci_objectstorage_bucket", None, {"access_type": "ObjectRead"}, {"access_type": "NoPublicAccess"}),
    ("TFP001", "oci_objectstorage_preauthrequest", None, {"access_type": "AnyObjectRead"},
     {"access_type": "ObjectRead"}),
    ("TFP001", "alicloud_oss_bucket_acl", None, {"acl": "public-read-write"}, {"acl": "private"}),
    ("TFP001", "alicloud_oss_bucket_policy", None, {"policy": policy(["*"], "oss:GetObject")},
     {"policy": policy(["200000000000000000"], "oss:GetObject")}),
    # powerful roles
    ("TFP002", "google_project_iam_member", None,
     {"project": "p", "role": "roles/owner", "member": "user:ana@example.com"},
     {"project": "p", "role": "roles/viewer", "member": "user:ana@example.com"}),
    ("TFP002", "aws_iam_role_policy_attachment", None,
     {"role": "ci", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"},
     {"role": "ci", "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}),
    ("TFP002", "aws_iam_policy", None, {"policy": policy(None, "*")}, {"policy": policy(None, "s3:*")}),
    ("TFP002", "azurerm_role_assignment", None, {"role_definition_name": "Owner", "principal_id": "0000"},
     {"role_definition_name": "Reader", "principal_id": "0000"}),
    ("TFP002", "azurerm_role_assignment", None,
     {"role_definition_id": "/subscriptions/x/providers/Microsoft.Authorization/roleDefinitions/"
                            "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "principal_id": "0000"},
     {"role_definition_id": "/subscriptions/x/providers/Microsoft.Authorization/roleDefinitions/"
                            "00000000-0000-0000-0000-000000000000", "principal_id": "0000"}),
    ("TFP002", "oci_identity_policy", None, {"statements": ["Allow group Devs to manage all-resources in tenancy"]},
     {"statements": ["Allow group Devs to read all-resources in tenancy"]}),
    ("TFP002", "oci_identity_policy", None, {"statements": ["ALLOW any-user to use buckets in compartment a"]},
     {"statements": ["Allow group Devs to use buckets in compartment a"]}),
    ("TFP002", "alicloud_ram_role_policy_attachment", None,
     {"role_name": "ci", "policy_name": "AdministratorAccess", "policy_type": "System"},
     {"role_name": "ci", "policy_name": "AdministratorAccess", "policy_type": "Custom"}),
    ("TFP002", "alicloud_ram_policy", None, {"policy_document": policy(None, "*")},
     {"policy_document": policy(None, "oss:Get*")}),
    # new long-lived keys: the near miss is rotating nothing (an update of an existing key)
    *(("TFP003", kind, None, {"user": "u"}, None) for kind in (
        "google_service_account_key", "aws_iam_access_key", "azuread_application_password",
        "azuread_service_principal_password", "oci_identity_api_key", "oci_identity_customer_secret_key",
        "oci_identity_auth_token", "alicloud_ram_access_key")),
    # open to the internet
    ("TFP004", "google_compute_firewall", None, firewall("0.0.0.0/0", "22"), firewall("0.0.0.0/0", "443")),
    ("TFP004", "google_compute_firewall", None, firewall("::/0", "3000-4000"), firewall("10.0.0.0/8", "3000-4000")),
    ("TFP004", "google_sql_database_instance", None, sql("0.0.0.0/0"), sql("203.0.113.4/32")),
    ("TFP004", "aws_security_group", None, ingress("0.0.0.0/0", 5432, 5432), ingress("10.0.0.0/16", 5432, 5432)),
    ("TFP004", "aws_security_group_rule", None,
     {"type": "ingress", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_blocks": ["0.0.0.0/0"]},
     {"type": "egress", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_blocks": ["0.0.0.0/0"]}),
    ("TFP004", "aws_vpc_security_group_ingress_rule", None,
     {"ip_protocol": "tcp", "from_port": 3389, "to_port": 3389, "cidr_ipv6": "::/0"},
     {"ip_protocol": "icmp", "from_port": 8, "to_port": 0, "cidr_ipv4": "0.0.0.0/0"}),
    ("TFP004", "azurerm_network_security_group", None, {"security_rule": [nsg("Internet", "22")]},
     {"security_rule": [nsg("Internet", "22", "Deny")]}),
    ("TFP004", "azurerm_network_security_rule", None, nsg("*", "*"), nsg("VirtualNetwork", "*")),
    ("TFP004", "azurerm_mssql_firewall_rule", None, access("0.0.0.0", "255.255.255.255"),
     access("203.0.113.1", "203.0.113.9")),
    ("TFP004", "oci_core_security_list", None, oci_list("0.0.0.0/0", 22), oci_list("10.0.0.0/16", 22)),
    ("TFP004", "oci_core_network_security_group_security_rule", None,
     {"direction": "INGRESS", "source": "0.0.0.0/0", "source_type": "CIDR_BLOCK", "protocol": "6",
      "tcp_options": [{"destination_port_range": [{"min": 1521, "max": 1521}]}]},
     {"direction": "INGRESS", "source": "0.0.0.0/0", "source_type": "CIDR_BLOCK", "protocol": "6",
      "tcp_options": [{"destination_port_range": [{"min": 443, "max": 443}]}]}),
    ("TFP004", "oci_database_autonomous_database", None, {"whitelisted_ips": ["0.0.0.0/0"]},
     {"whitelisted_ips": ["203.0.113.4"]}),
    ("TFP004", "alicloud_security_group_rule", None, ali_rule("0.0.0.0/0", "22/22"), ali_rule("0.0.0.0/0", "80/80")),
    ("TFP004", "alicloud_db_instance", None, {"security_ips": ["0.0.0.0/0"]}, {"security_ips": ["10.0.0.1"]}),
    ("TFP004", "alicloud_polardb_cluster", None, {"security_ips": ["0.0.0.0/0"]}, {"security_ips": ["127.0.0.1"]}),
    ("TFP004", "alicloud_mongodb_instance", None, {"security_ip_list": ["0.0.0.0/0"]}, {"security_ip_list": []}),
    ("TFP004", "alicloud_kvstore_instance", None, {"security_ips": ["0.0.0.0/0"]}, {"security_ips": ["10.1.0.0/24"]}),
    # database reachability
    ("TFP005", "google_sql_database_instance", None, sql("203.0.113.4/32", "ALLOW_UNENCRYPTED_AND_ENCRYPTED"),
     sql("203.0.113.4/32", "ALLOW_UNENCRYPTED_AND_ENCRYPTED", public=False)),
    ("TFP005", "aws_db_instance", None, {"publicly_accessible": True}, {"publicly_accessible": False}),
    ("TFP005", "azurerm_postgresql_flexible_server_firewall_rule", None, access("0.0.0.0"), access("203.0.113.7")),
    # logging and detection
    ("TFP006", "google_project_iam_audit_config",
     {"audit_log_config": [{"log_type": "DATA_READ"}, {"log_type": "ADMIN_READ"}]},
     {"audit_log_config": [{"log_type": "ADMIN_READ"}]},
     {"audit_log_config": [{"log_type": "ADMIN_READ"}, {"log_type": "DATA_READ"}, {"log_type": "DATA_WRITE"}]}),
    ("TFP006", "google_logging_project_sink", {"disabled": False}, {"disabled": True}, {"disabled": False}),
    ("TFP006", "google_logging_project_exclusion", None, {"filter": "severity<ERROR"},
     {"filter": "severity<ERROR", "disabled": True}),
    ("TFP006", "google_logging_project_bucket_config", {"retention_days": 365}, {"retention_days": 7},
     {"retention_days": 400}),
    ("TFP006", "aws_cloudtrail", {"enable_logging": True}, {"enable_logging": False}, {"enable_logging": True}),
    ("TFP006", "aws_guardduty_detector", {"enable": True}, {"enable": False}, {"enable": True}),
    ("TFP006", "azurerm_monitor_diagnostic_setting", {"enabled_log": [{"category": "AuditEvent"}]},
     {"enabled_log": []}, {"enabled_log": [{"category": "AuditEvent"}, {"category": "Other"}]}),
    ("TFP006", "azurerm_security_center_subscription_pricing", {"tier": "Standard"}, {"tier": "Free"},
     {"tier": "Standard"}),
    ("TFP006", "oci_cloud_guard_cloud_guard_configuration", {"status": "ENABLED"}, {"status": "DISABLED"},
     {"status": "ENABLED"}),
    ("TFP006", "oci_audit_configuration", {"retention_period_days": 365}, {"retention_period_days": 90},
     {"retention_period_days": 365}),
    ("TFP006", "alicloud_actiontrail_trail", {"status": "Enable"}, {"status": "Disable"}, {"status": "Enable"}),
    # safeguards
    ("TFP008", "google_storage_bucket", {"public_access_prevention": "enforced"},
     {"public_access_prevention": "inherited"}, {"public_access_prevention": "enforced"}),
    ("TFP008", "google_sql_database_instance", {"deletion_protection": True}, {"deletion_protection": False},
     {"deletion_protection": True}),
    ("TFP008", "aws_s3_bucket_public_access_block", {"block_public_policy": True}, {"block_public_policy": False},
     {"block_public_policy": True}),
    ("TFP008", "aws_dynamodb_table", {"deletion_protection_enabled": True}, {"deletion_protection_enabled": False},
     {"deletion_protection_enabled": True}),
    ("TFP008", "azurerm_key_vault", {"purge_protection_enabled": True}, {"purge_protection_enabled": False},
     {"purge_protection_enabled": True}),
    ("TFP008", "azurerm_mssql_server", {"public_network_access_enabled": False},
     {"public_network_access_enabled": True}, {"public_network_access_enabled": False}),
    ("TFP008", "oci_mysql_mysql_db_system", {"deletion_policy": [{"is_delete_protected": True}]},
     {"deletion_policy": [{"is_delete_protected": False}]}, {"deletion_policy": [{"is_delete_protected": True}]}),
    ("TFP008", "alicloud_oss_bucket_public_access_block", {"block_public_access": True},
     {"block_public_access": False}, {"block_public_access": True}),
    ("TFP008", "alicloud_kms_key", {"deletion_protection": "Enabled"}, {"deletion_protection": "Disabled"},
     {"deletion_protection": "Enabled"}),
]


@pytest.mark.parametrize("rule, kind, before, bad, fine", CASES, ids=[f"{c[0]}-{c[1]}" for c in CASES])
def test_rule_reports_the_risk_and_not_its_near_miss(rule, kind, before, bad, fine):
    assert rule in rules(change(kind, before, bad))
    if fine is None:  # keys: only making one is news
        assert rule not in rules(change(kind, bad, {**bad, "status": "Inactive"}))
    else:
        assert rule not in rules(change(kind, before, fine))
    # What was already so before the change is not news.
    assert rule not in rules(change(kind, bad, bad, ["update"]))


@pytest.mark.parametrize("kind", [
    "google_sql_database_instance", "google_storage_bucket", "aws_s3_bucket", "aws_kms_key", "azurerm_key_vault",
    "azurerm_mssql_database", "oci_objectstorage_bucket", "oci_kms_vault", "alicloud_db_instance", "alicloud_oss_bucket",
])
def test_deleting_or_replacing_a_data_store(kind):
    assert "TFP007" in rules(change(kind, {"name": "a"}, None))
    assert "TFP007" in rules(change(kind, {"name": "a"}, {"name": "b"}, ["delete", "create"]))
    assert "TFP007" in rules(change(kind, {"name": "a"}, {"name": "b"}, ["create", "delete"]))
    assert "TFP007" not in rules(change(kind, {"name": "a"}, {"name": "a", "tags": {}}))
    assert "TFP007" not in rules(change(kind, {"name": "a"}, None, ["forget"]))


@pytest.mark.parametrize("kind", [
    "google_logging_organization_sink", "aws_cloudtrail", "azurerm_monitor_diagnostic_setting", "oci_logging_log",
    "alicloud_actiontrail_trail",
])
def test_removing_a_watcher(kind):
    assert "TFP006" in rules(change(kind, {"name": "a"}, None))
    assert "TFP006" not in rules(change(kind, {"name": "a"}, {"name": "a"}, ["delete", "create"]))


def test_removing_a_guard_or_lock():
    block = {"block_public_acls": True, "block_public_policy": True}
    assert rules(change("aws_s3_bucket_public_access_block", block, None)) == {"TFP008"}
    assert rules(change("azurerm_management_lock", {"lock_level": "CanNotDelete"}, None)) == {"TFP008"}
    assert not rules(change("azurerm_management_lock", None, {"lock_level": "CanNotDelete"}))


@pytest.mark.parametrize("kind, before, after", [
    ("google_compute_firewall", firewall("10.0.0.0/8", "22"), firewall("0.0.0.0/0", "22")),
    ("aws_security_group", ingress("10.0.0.0/8", 22, 22), ingress("0.0.0.0/0", 22, 22)),
    ("azurerm_network_security_rule", nsg("10.0.0.0/8", "22"), nsg("*", "22")),
    ("oci_core_security_list", oci_list("10.0.0.0/8", 22), oci_list("0.0.0.0/0", 22)),
    ("alicloud_security_group_rule", ali_rule("10.0.0.0/8", "22/22"), ali_rule("0.0.0.0/0", "22/22")),
])
def test_drift_is_judged_like_a_change_and_other_edits_are_named(kind, before, after):
    found = check_plan(plan(drift=[change(kind, before, after)])).findings
    assert [(f.id, f.title.startswith("Changed outside Terraform")) for f in found] == [("TFP004", True)]
    quiet = check_plan(plan(drift=[change(kind, after, before)])).findings  # closed by hand: worth a look, no alarm
    assert [(f.id, f.severity) for f in quiet] == [("TFP009", "medium")]
    assert not rules(drift=[change(kind, before, {**before, "etag": "2"})])


def test_drift_deletion_and_unwatched_types():
    found = check_plan(plan(drift=[change("aws_db_instance", {"identifier": "d"}, None)])).findings
    assert [(f.id, f.severity) for f in found] == [("TFP009", "high")]
    assert "it was deleted" in found[0].title
    assert not rules(drift=[change("aws_instance", {"ami": "a"}, {"ami": "b"})])


def test_moving_a_grant_to_another_target_is_a_new_grant():
    member = {"bucket": "private-staging", "role": "roles/storage.objectViewer", "member": "allUsers"}
    assert "TFP001" in rules(change("google_storage_bucket_iam_member", member, {**member, "bucket": "prod"},
                                    ["delete", "create"]))


def test_unknown_values_are_said_and_not_passed():
    report = check_plan(plan(change("google_project_iam_member", None, {"project": "p"},
                                    unknown={"role": True, "member": True})))
    assert [f.id for f in report.findings] == ["TFP010"]
    assert "member" in report.findings[0].title and "role" in report.findings[0].title
    nested = change("google_compute_firewall", None, {"allow": [{"protocol": "tcp", "ports": ["22"]}]},
                    unknown={"source_ranges": [True]})
    assert rules(nested) == {"TFP010"}


@pytest.mark.parametrize("kind, after, unknown", [
    ("google_compute_firewall", firewall("0.0.0.0/0", "22"), {"direction": True}),
    ("oci_core_security_list", oci_list("0.0.0.0/0", 22), {"ingress_security_rules": [{"source_type": True}]}),
    ("alicloud_security_group_rule", ali_rule("0.0.0.0/0", "22/22"), {"policy": True}),
])
def test_an_unset_default_that_is_unknown_does_not_hide_an_open_port(kind, after, unknown):
    assert "TFP004" in rules(change(kind, None, after, unknown=unknown))


def test_unknown_of_an_attribute_nobody_wrote_is_not_reported():
    new = change("aws_s3_bucket", None, {"bucket": "b"}, unknown={"acl": True, "policy": True, "grant": True})
    written = {"root_module": {"module_calls": {"m": {"module": {"resources": [
        {"address": "aws_s3_bucket.x", "expressions": {"bucket": {}}}]}}}}}
    new["address"] = 'module.m["a"].aws_s3_bucket.x'
    assert not rules(new, configuration=written)
    written["root_module"]["module_calls"]["m"]["module"]["resources"][0]["expressions"]["policy"] = {}
    assert rules(new, configuration=written) == {"TFP010"}


def test_statements_and_policies_that_cannot_be_read_are_said():
    for bad in ("Endorse group A to manage object-family in any-tenancy", "Allow group A to {OBJECT_READ} in tenancy"):
        report = check_plan(plan(change("oci_identity_policy", None, {"statements": [bad]})))
        assert [f.id for f in report.findings] == ["TFP010"] and "statements" in report.findings[0].title
    assert rules(change("aws_s3_bucket_policy", None, {"policy": "{not json"})) == {"TFP010"}


def test_secrets_are_never_printed():
    secret = "hunter2-very-secret-value"
    leaky = change("google_project_iam_member", None,
                   {"role": "roles/owner", "member": f"user:{secret}", "note": secret},
                   sensitive={"member": True})
    database = change("aws_db_instance", None, {"publicly_accessible": True, "password": secret})
    public = change("aws_s3_bucket_policy", None, {"policy": policy(action=secret)}, sensitive={"policy": True})
    text = json.dumps(check_plan(plan(leaky, database, public)).to_dict())
    assert secret not in text and "(sensitive, not shown)" in text
    assert "TFP001" in text  # sensitive values are still judged


def test_other_providers_and_unruled_types_are_named():
    report = check_plan(plan(change("cloudflare_record", None, {}), change("kubernetes_secret", None, {}),
                             change("kubernetes_pod", None, {}), change("aws_instance", None, {})))
    text = "\n".join(report.not_checked)
    assert "2 change(s) from the provider `kubernetes`" in text and "`cloudflare`" in text and "aws_instance" in text
    assert not report.findings and report.not_checked[-1]


def test_no_op_and_data_sources_are_ignored():
    open_rule = firewall("0.0.0.0/0", "22")
    data = {**change("google_compute_firewall", None, open_rule), "mode": "data"}
    assert not rules(change("google_compute_firewall", open_rule, open_rule, ["no-op"]), data)


def test_partial_plans_are_said():
    assert "error" in check_plan(plan(errored=True)).not_checked[0]
    assert "incomplete" in check_plan(plan(complete=False)).not_checked[0]


@pytest.mark.parametrize("data, name, says", [
    (b"PK\x03\x04rest", "plan.bin", "binary plan"),
    (b'resource "aws_s3_bucket" "b" {}', "main.tf", "not a plan"),
    (b'{"format_version": "1.2", "resource_ch', "plan.json", "not complete"),
    (b'{"format_version": "2.0", "resource_changes": []}', "plan.json", "only format 1.x"),
    (b'{"format_version": "1.0", "values": {}}', "state.json", "state, not a plan"),
    (b"[1, 2]", "x.json", "no format_version"),
    (b'{"a": ' * 100_000, "x.json", "nested too deeply|not complete"),
])
def test_wrong_input_gets_a_helpful_error(data, name, says):
    with pytest.raises(PlanError, match=says):
        load_plan(data, name)


def test_oversized_and_malformed(monkeypatch):
    monkeypatch.setattr("marshal_ai.terraform.MAX_PLAN_BYTES", 10)
    with pytest.raises(PlanError, match="larger than"):
        load_plan(b"x" * 11)
    for broken in ([{"address": "a"}], [change("aws_s3_bucket", None, {}, ["explode"])], "nope"):
        with pytest.raises(PlanError):
            check_plan({"format_version": "1.0", "resource_changes": broken})
    deep: list = []
    for _ in range(5000):
        deep = [deep]
    with pytest.raises(PlanError):
        check_plan(plan(change("google_compute_firewall", None, {"source_ranges": deep, "allow": [{"protocol": "all"}]})))
    odd = change("google_project_iam_policy", None,
                 {"policy_data": '{"bindings": [{"role": ["x"], "members": [{}]}]}'})
    assert not rules(odd)


def test_hostile_text_cannot_forge_output_or_stall(tmp_path, capsys):
    nasty = change("oci_identity_policy", None, {"statements": [
        "Allow group \x1b[2J\u202e to manage all-resources in tenancy", "allow " + "to " * 1300]})
    nasty["address"] = "x\x1b]8;;http://evil\x07" + "[" * 200_000
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan(nasty)))
    start = time.perf_counter()
    main(["plan", str(path)])
    assert time.perf_counter() - start < 2
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\u202e" not in out and "Terraform plan check" in out


def test_cli_exit_codes_json_and_stdin(tmp_path, capsys, monkeypatch):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan(change("aws_db_instance", None, {"publicly_accessible": True}))))
    main(["plan", str(path)])  # findings alone do not fail
    main(["plan", str(path), "--fail-on", "high"])
    with pytest.raises(SystemExit) as stop:
        main(["plan", str(path), "--fail-on", "medium"])
    assert stop.value.code == 1
    capsys.readouterr()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(path.read_bytes())))
    main(["plan", "-", "--json"])
    assert json.loads(capsys.readouterr().out)["findings"][0]["id"] == "TFP005"
    for bad in (str(tmp_path / "missing.json"), str(tmp_path)):
        with pytest.raises(SystemExit) as stop:
            main(["plan", bad])
        assert stop.value.code == 2


def test_example_runs():
    done = subprocess.run([sys.executable, "examples/terraform_plan_example.py"], capture_output=True, text=True)
    assert done.returncode == 0 and "TFP004" in done.stdout, done.stderr
