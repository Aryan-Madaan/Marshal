"""Exported cloud, code-host and server logs. Record shapes follow the vendors' documentation; all ids are made up."""

import gzip
import json
import os
import re
import time
from datetime import datetime, timezone

import pytest

from marshal_ai import InMemoryAuditSink
from marshal_ai.alerts import AlertManager
from marshal_ai.cli import main
from marshal_ai.defend import contain, defense_alerts, detect, render_defense_report
from marshal_ai.logs import LogEvent, read_logs
from marshal_ai.privacy import PseudonymizingAuditSink
from marshal_ai.quarantine import Quarantine

T0 = datetime(2026, 5, 1, 12, 0, tzinfo=timezone.utc).timestamp()
SAM = "arn:aws:iam::111122223333:user/sam"
_ids = iter(range(10**9))


def iso(second=0):
    return datetime.fromtimestamp(T0 + second, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- record builders -------------------------------------------------------------------


def ct(name, service="iam", second=0, who="sam", ip="203.0.113.9", identity=None, **extra):
    return {
        "eventVersion": "1.08", "eventID": f"e-{next(_ids)}", "eventTime": iso(second), "eventName": name,
        "eventSource": f"{service}.amazonaws.com", "sourceIPAddress": ip,
        "userIdentity": identity or {"type": "IAMUser", "accountId": "111122223333", "userName": who,
                                     "arn": f"arn:aws:iam::111122223333:user/{who}"},
        **extra,
    }


def login(result, second=0, **kwargs):
    return ct("ConsoleLogin", "signin", second, responseElements={"ConsoleLogin": result}, **kwargs)


ROOT = {"type": "Root", "accountId": "111122223333", "arn": "arn:aws:iam::111122223333:root"}
ROLE = {"type": "AssumedRole", "accountId": "111122223333",
        "arn": "arn:aws:sts::111122223333:assumed-role/ci/run-1"}


def ssh(message, second=0, pid=100, host="web1"):
    return f"{iso(second)} {host} sshd[{pid}]: {message}"


def failed(user="deploy", ip="198.51.100.7", second=0, invalid=False, **kwargs):
    who = f"invalid user {user}" if invalid else user
    return ssh(f"Failed password for {who} from {ip} port 40000 ssh2", second, **kwargs)


def accepted(user="deploy", ip="198.51.100.7", second=60, method="password", **kwargs):
    return ssh(f"Accepted {method} for {user} from {ip} port 40001 ssh2", second, **kwargs)


def read(tmp_path, content, name="log"):
    path = tmp_path / f"{name}-{next(_ids)}"
    if isinstance(content, list) and content and isinstance(content[0], str):
        content = "\n".join(content) + "\n"
    elif not isinstance(content, (str, bytes)):
        content = json.dumps(content)
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    return read_logs(path)


def found(tmp_path, content):
    result = read(tmp_path, content)
    assert result.problems == []
    return {(d.rule.id, d.subject): d for d in detect(result.events)}


def ids(tmp_path, content):
    return sorted({rule for rule, _ in found(tmp_path, content)})


def records(*items):
    return {"Records": list(items)}


# --- rules: a true positive and a benign near miss each ----------------------------------


def test_logging_off(tmp_path):
    hit = found(tmp_path, records(ct("StopLogging", "cloudtrail", requestParameters={"name": "main"})))
    d = hit["logging_off", SAM]
    assert d.rule.severity == "critical" and d.names == ("StopLogging main",) and d.sources == ("203.0.113.9",)
    assert ids(tmp_path, records(
        ct("StartLogging", "cloudtrail"), ct("UpdateTrail", "cloudtrail"),
        ct("StopLogging", "cloudtrail", errorCode="AccessDenied"),
    )) == []


def test_guessed_password_needs_enough_failures_then_success(tmp_path):
    five = [login("Failure", i) for i in range(5)]
    d = found(tmp_path, records(*five, login("Success", 60)))["guessed_password", SAM]
    assert d.count == 5
    assert ids(tmp_path, records(*five[:4], login("Success", 60))) == []  # a few typos
    assert ids(tmp_path, records(*five)) == []  # never got in
    assert ids(tmp_path, records(*five, login("Success", 7200))) == []  # hours later
    # They have signed in from this address before, so this is them forgetting.
    assert ids(tmp_path, records(login("Success", -600), *five, login("Success", 60))) == []


def test_guessed_password_over_ssh_by_address_and_by_account(tmp_path):
    spray = [failed(f"user{i}", invalid=True, second=i) for i in range(6)]
    assert ("guessed_password", "deploy@web1") in found(tmp_path, [*spray, accepted()])
    spread = [failed(ip=f"192.0.2.{i}", second=i) for i in range(6)]
    assert ("guessed_password", "deploy@web1") in found(tmp_path, [*spread, accepted()])
    # A server under constant attack whose owner signs in with a key: a key cannot be guessed.
    assert ids(tmp_path, [*spread, accepted(method="publickey", ip="203.0.113.1")]) == []
    assert ids(tmp_path, [accepted(method="publickey", ip="203.0.113.1", second=-60), *spread,
                          accepted(ip="203.0.113.1")]) == []


def test_repeated_message_lines_are_counted(tmp_path):
    line = ssh("message repeated 5 times: [ Failed password for deploy from 198.51.100.7 port 40000 ssh2]")
    assert ids(tmp_path, [line, accepted()]) == ["guessed_password"]


def test_access_after_guessed_password_and_plain_grants(tmp_path):
    own_key = ct("CreateAccessKey", second=120, requestParameters={"userName": "sam"})
    assert ids(tmp_path, records(own_key)) == []  # rotating your own key is routine
    five = [login("Failure", i) for i in range(5)]
    hit = found(tmp_path, records(*five, login("Success", 60), own_key))
    assert hit["access_after_guessed_password", SAM].rule.severity == "critical"
    # From the attacker's address under another identity counts too; a day later does not.
    other = ct("PutRolePolicy", second=120, who="eve", requestParameters={"roleName": "r"})
    assert "access_after_guessed_password" in ids(tmp_path, records(*five, login("Success", 60), other))
    late = ct("CreateAccessKey", second=90_000, requestParameters={"userName": "sam"})
    assert ids(tmp_path, records(*five, login("Success", 60), late)) == ["guessed_password"]


def test_admin_granted(tmp_path):
    admin = {"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess", "userName": "eve"}
    assert ids(tmp_path, records(ct("AttachUserPolicy", requestParameters=admin))) == ["admin_granted"]
    assert ids(tmp_path, records(ct("CreateAccessKey", requestParameters={"userName": "eve"}))) == ["admin_granted"]
    narrow = {"policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess", "userName": "eve"}
    assert ids(tmp_path, records(ct("AttachUserPolicy", requestParameters=narrow), ct("CreateAccessKey"))) == []


def test_root_used(tmp_path):
    assert ids(tmp_path, records(login("Success", identity=ROOT))) == ["root_used"]
    assert ids(tmp_path, records(ct("DescribeInstances", "ec2", identity=ROOT))) == ["root_used"]
    service = {**ROOT, "invokedBy": "cloudformation.amazonaws.com"}
    assert ids(tmp_path, records(
        ct("Decrypt", "kms", identity=service), ct("RotateKey", "kms", identity=ROOT, eventType="AwsServiceEvent"),
        login("Failure", identity=ROOT),
    )) == []
    assert ids(tmp_path, [accepted("root")]) == ["root_used"]
    assert ids(tmp_path, [accepted("root", method="publickey")]) == []  # how servers are commonly automated


def _ingress(port, cidr="0.0.0.0/0", v6=False, protocol="tcp"):
    ranges = {"ipv6Ranges": {"items": [{"cidrIpv6": cidr}]}} if v6 else {"ipRanges": {"items": [{"cidrIp": cidr}]}}
    permission = {"ipProtocol": protocol, "fromPort": port, "toPort": port, **ranges}
    return ct("AuthorizeSecurityGroupIngress", "ec2",
              requestParameters={"groupId": "sg-0abc", "ipPermissions": {"items": [permission]}})


def test_made_public_aws(tmp_path):
    d = found(tmp_path, records(_ingress(22)))["made_public", SAM]
    assert d.names == ("AuthorizeSecurityGroupIngress sg-0abc port 22",)
    assert ids(tmp_path, records(_ingress(5432, "::/0", v6=True))) == ["made_public"]
    assert ids(tmp_path, records(_ingress(443), _ingress(22, "10.0.0.0/8"), _ingress(22, protocol="udp"))) == []

    def policy(principal, **extra):
        statement = {"Effect": "Allow", "Principal": principal, "Action": "s3:GetObject", **extra}
        return ct("PutBucketPolicy", "s3", requestParameters={
            "bucketName": "reports", "bucketPolicy": {"Statement": [statement]}})

    assert ids(tmp_path, records(policy("*"))) == ["made_public"]
    assert ids(tmp_path, records(
        policy({"AWS": "arn:aws:iam::111122223333:root"}), policy("*", Condition={"IpAddress": {}}))) == []


def _denied(n, services=("s3", "iam", "ec2"), **extra):
    return records(*(ct(f"Op{i}", services[i % len(services)], second=i, errorCode="AccessDenied", **extra)
                     for i in range(n)))


def test_stolen_key_probing(tmp_path):
    assert found(tmp_path, _denied(10))["stolen_key_probing", SAM].count == 10
    assert ids(tmp_path, _denied(9)) == []
    assert ids(tmp_path, _denied(30, services=("ec2",))) == []  # one service: a missing permission
    assert ids(tmp_path, _denied(30, sessionCredentialFromConsole="true")) == []  # a console page loading
    linked = {"type": "AssumedRole", "arn": "arn:aws:sts::1:assumed-role/AWSServiceRoleForConfig/x"}
    assert ids(tmp_path, _denied(30, identity=linked)) == []
    slow = records(*(ct(f"Op{i}", ("s3", "iam", "ec2")[i % 3], second=i * 300, errorCode="AccessDenied")
                     for i in range(30)))
    assert ids(tmp_path, slow) == []


def _secrets(n, distinct=None, **kwargs):
    return records(*(ct("GetSecretValue", "secretsmanager", second=i,
                        requestParameters={"secretId": f"s{i % (distinct or n)}"}, **kwargs) for i in range(n)))


def test_mass_secret_read(tmp_path):
    d = found(tmp_path, _secrets(25))["mass_secret_read", SAM]
    assert d.count == 25 and d.names == ("GetSecretValue",)  # the secrets themselves are not listed
    assert ids(tmp_path, _secrets(200, distinct=3, identity=ROLE)) == []  # a service polling its own settings


def test_mass_deletion(tmp_path):
    def deletes(n):
        return records(*(ct("DeleteDBInstance", "rds", second=i,
                            requestParameters={"dBInstanceIdentifier": f"db{i}"}) for i in range(n)))

    assert ids(tmp_path, deletes(5)) == ["mass_deletion"]
    assert ids(tmp_path, deletes(4)) == []
    assert ids(tmp_path, records(*(ct("TerminateInstances", "ec2", second=i) for i in range(50)))) == []  # scaling


# --- the other vendors --------------------------------------------------------------------


def azure_cli(operation, second=0, status="Succeeded", body=None, resource="/subscriptions/s/x", **extra):
    return {
        "caller": "Sam@Example.test", "eventTimestamp": iso(second).replace("Z", ".1234567Z"),
        "operationName": {"value": operation, "localizedValue": operation}, "status": {"value": status},
        "category": {"value": "Administrative"}, "resourceId": resource, "correlationId": f"c-{next(_ids)}",
        "httpRequest": {"clientIpAddress": "203.0.113.5"},
        "properties": {"requestbody": json.dumps(body)} if body else {}, **extra,
    }


def test_azure_activity_log_in_both_shapes(tmp_path):
    owner = {"Properties": {"RoleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/"
                                                "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"}}
    rule = {"properties": {"access": "Allow", "direction": "Inbound", "sourceAddressPrefix": "*",
                           "protocol": "Tcp", "destinationPortRange": "3389"}}
    nsg = "Microsoft.Network/networkSecurityGroups/securityRules/write"
    events = [
        azure_cli("Microsoft.Authorization/roleAssignments/write", body=owner, status="Started"),
        azure_cli(nsg, body=rule),
        azure_cli("Microsoft.Insights/diagnosticSettings/delete"),
    ]
    assert ids(tmp_path, events) == ["admin_granted", "logging_off", "made_public"]
    assert list(found(tmp_path, events))[0][1] == "sam@example.test"
    stored = {"records": [{
        "time": iso(), "operationName": "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE", "category": "Administrative",
        "resultType": "Success", "callerIpAddress": "203.0.113.5", "resourceId": "/SUBSCRIPTIONS/S",
        "correlationId": "c1", "identity": {"claims": {
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "sam@example.test"}},
    }]}
    assert list(found(tmp_path, stored)) == [("logging_off", "sam@example.test")]
    assert ids(tmp_path, [
        azure_cli("Microsoft.Insights/diagnosticSettings/delete", status="Failed"),
        azure_cli("Microsoft.Authorization/roleAssignments/write",
                  body={"Properties": {"RoleDefinitionId": "/x/acdd72a7-3385-48ef-bd42-f606fba81ae7"}}),
        azure_cli(nsg, body={"properties": {**rule["properties"], "sourceAddressPrefix": "10.0.0.0/8"}}),
        azure_cli("Microsoft.Compute/virtualMachines/write"),
    ]) == []


def entra(code, second=0, user="Sam@Example.test", ip="203.0.113.9"):
    return {"id": f"s-{next(_ids)}", "createdDateTime": iso(second), "userPrincipalName": user,
            "ipAddress": ip, "appDisplayName": "Portal", "status": {"errorCode": code}}


def test_entra_sign_ins_and_a_grant_in_another_provider(tmp_path):
    failures = [entra(50126, i) for i in range(5)]
    assert ids(tmp_path, [*failures, entra(0, 60)]) == ["guessed_password"]
    assert ids(tmp_path, [*(entra(50074, i) for i in range(9)), entra(0, 60)]) == []  # MFA prompts
    exported = {"records": [{"time": iso(i), "category": "SignInLogs", "resultType": str(code),
                             "callerIpAddress": "203.0.113.9", "properties": entra(code, i)}
                            for i, code in enumerate([50126] * 5 + [0])]}
    assert ids(tmp_path, exported) == ["guessed_password"]
    events = read(tmp_path, [*failures, entra(0, 60)]).events
    events += read(tmp_path, [azure_cli("Microsoft.Authorization/roleAssignments/write", second=600)]).events
    assert "access_after_guessed_password" in {d.rule.id for d in detect(events)}


def gcp(method, second=0, email="sam@example.test", code=None, service="iam.googleapis.com", **payload):
    return {
        "insertId": f"i-{next(_ids)}", "timestamp": iso(second), "logName": "projects/p/logs/cloudaudit",
        "protoPayload": {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog", "serviceName": service, "methodName": method,
            "resourceName": "projects/p/things/x", "authenticationInfo": {"principalEmail": email},
            "requestMetadata": {"callerIp": "203.0.113.9"}, "status": {"code": code} if code else {}, **payload,
        },
    }


def delta(member, role, action="ADD"):
    return {"policyDelta": {"bindingDeltas": [{"action": action, "member": member, "role": role}]}}


def test_google_cloud(tmp_path):
    firewall = {"sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["20-30"]}]}
    hits = found(tmp_path, [
        gcp("google.logging.v2.ConfigServiceV2.DeleteSink"),
        gcp("SetIamPolicy", serviceData=delta("user:eve@example.test", "roles/owner")),
        gcp("storage.setIamPermissions", serviceData=delta("allUsers", "roles/storage.objectViewer")),
        gcp("v1.compute.firewalls.insert", request=firewall),
        gcp("google.iam.admin.v1.CreateServiceAccountKey"),
    ])
    assert sorted(rule for rule, _ in hits) == ["admin_granted", "logging_off", "made_public"]
    assert ids(tmp_path, [
        gcp("SetIamPolicy", serviceData=delta("user:eve@example.test", "roles/viewer")),
        gcp("SetIamPolicy", serviceData=delta("allUsers", "roles/owner", "REMOVE")),
        gcp("v1.compute.firewalls.insert", request={**firewall, "sourceRanges": ["10.0.0.0/8"]}),
    ]) == []
    probe = [gcp(f"a.v1.Op{i}", i, code=7, service=f"s{i % 3}.googleapis.com") for i in range(10)]
    assert ids(tmp_path, "\n".join(map(json.dumps, probe))) == ["stolen_key_probing"]  # JSON lines
    agent = "service-123@compute-system.iam.gserviceaccount.com"
    assert ids(tmp_path, [gcp(f"a.v1.Op{i}", i, agent, 7, f"s{i % 3}.googleapis.com") for i in range(20)]) == []


def github(action, second=0, **extra):
    return {"@timestamp": int((T0 + second) * 1000), "created_at": int((T0 + second) * 1000), "action": action,
            "actor": "sam", "actor_ip": "203.0.113.9", "org": "acme", "_document_id": f"d-{next(_ids)}", **extra}


def test_google_keeps_the_account_as_logged_and_only_whether_terraform_called(tmp_path):
    agent = {"callerIp": "203.0.113.9", "callerSuppliedUserAgent": "google-api-go-client/0.5 Terraform/1.9 secret-x"}
    result = read(tmp_path, [
        gcp("google.logging.v2.ConfigServiceV2.DeleteSink", email="Sam@Example.test", requestMetadata=agent),
        gcp("google.logging.v2.ConfigServiceV2.DeleteSink"),
    ])
    assert [e.terraform for e in result.events] == [True, False]
    assert result.events[0].principal_id == "Sam@Example.test" and "secret-x" not in repr(result.events)


def test_other_azure_logs_are_not_taken_as_quiet(tmp_path):
    entra_audit = {"time": iso(), "operationName": "Add member to role", "category": "AuditLogs"}
    assert "not recognised" in read(tmp_path, [entra_audit]).problems[0]


def test_github(tmp_path):
    assert ids(tmp_path, [
        github("repo.access", repo="acme/site", visibility="public"),
        github("org.disable_two_factor_requirement"),
        github("org.update_member", user="eve", permission="admin"),
    ]) == ["admin_granted", "logging_off", "made_public"]
    assert ids(tmp_path, [
        github("repo.access", repo="acme/site", visibility="private"), github("repo.create"),
        github("org.add_member", user="new", permission="read"), github("public_key.create", repo="acme/site"),
    ]) == []
    assert ids(tmp_path, [github("repo.destroy", i, repo=f"acme/r{i}") for i in range(5)]) == ["mass_deletion"]


# --- reading ------------------------------------------------------------------------------


def test_folder_gzip_and_the_same_event_twice(tmp_path):
    folder = tmp_path / "trail"
    (folder / "us-east-1").mkdir(parents=True)
    body = json.dumps(records(*(login("Failure", i) for i in range(3)), login("Success", 60))).encode()
    (folder / "a.json.gz").write_bytes(gzip.compress(body))
    (folder / "us-east-1" / "b.json").write_bytes(body)  # delivered to a second region
    (folder / "digest.json").write_text('{"digestStartTime": "2026-05-01T00:00:00Z"}')
    result = read_logs(folder)
    assert result.problems == [] and result.files == 3 and result.records == 8
    assert detect(result.events) == []  # three failures, not six


def test_raw_records_are_not_kept(tmp_path):
    secret = "made-up-" + "value"
    result = read(tmp_path, records(
        ct("AttachUserPolicy", requestParameters={"userName": "eve", "password": secret}),
        ct("CreateUser", requestParameters={"password": secret}, errorCode="AccessDenied", errorMessage=secret),
    ))
    assert result.events and secret not in repr(result.events) + repr(detect(result.events))


def test_classic_syslog_time_is_utc_in_the_year_of_the_file(tmp_path):
    path = tmp_path / "secure"
    path.write_text("Dec 31 23:59:00 web1 sshd[1]: Accepted password for root from 203.0.113.9 port 1 ssh2\n"
                    "Jan  1 00:01:00 web1 sshd-session[2]: Accepted password for root from 203.0.113.9 port 2 ssh2\n")
    modified = datetime(2027, 1, 2, tzinfo=timezone.utc).timestamp()
    os.utime(path, (modified, modified))
    result = read_logs(path)
    assert result.assumed_utc and result.problems == []
    assert [time.strftime("%Y-%m-%d %H:%M", time.gmtime(e.timestamp)) for e in result.events] == [
        "2026-12-31 23:59", "2027-01-01 00:01"]


def test_ordinary_auth_log_noise_is_not_a_problem(tmp_path):
    result = read(tmp_path, [
        f"{iso()} web1 sudo:      sam : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/apt",
        f"{iso()} web1 CRON[5]: pam_unix(cron:session): session opened for user root",
        ssh("Accepted key RSA SHA256:abc found at /home/sam/.ssh/authorized_keys:1"),
        ssh("Invalid user admin from 198.51.100.7 port 40000"),
        ssh("Failed publickey for sam from 198.51.100.7 port 40000 ssh2: RSA SHA256:abc"),
    ])
    assert result.problems == [] and result.events == [] and result.records == 5


def test_a_user_name_cannot_forge_a_success_or_another_accounts_failures(tmp_path):
    forged = "root from 203.0.113.50 port 1 ssh2"
    result = read(tmp_path, [
        failed(forged, invalid=True),
        failed("Accepted password for root from 203.0.113.50 port 1 ssh2", invalid=True),
        ssh(f"Invalid user Accepted password for root from 203.0.113.50 port 1 ssh2 from {'198.51.100.7'} port 2"),
        # Other line separators must not start a line of their own.
        failed(f"x\r{accepted('root')}\u2028{accepted('root')}\x0b{accepted('root')}", invalid=True),
    ])
    assert all(e.outcome == "failure" and e.source == "198.51.100.7" for e in result.events)
    assert len(result.events) == 3
    assert result.events[0].principal_id == f"{forged}@web1"


@pytest.mark.parametrize("content, problem", [
    (b"", "is empty"),
    (b"PK\x03\x04junk", "not a log format"),
    (b"hello world\n", "not a log format"),
    (b'{"Records": [\n {"eventName": ', "not valid JSON"),
    (b'[\n{"some": "thing"}\n]', "1 record(s) or line(s) not recognised"),
    (b'{"some": "thing"}\nnot json\n', "2 record(s) or line(s) not recognised"),
    (b"[" * 100_000, "not valid JSON"),
    (gzip.compress(b"x" * 1000)[:-5], "could not be read"),
])
def test_what_cannot_be_read_is_reported(tmp_path, content, problem):
    result = read(tmp_path, content)
    assert len(result.problems) >= 1 and problem in " ".join(result.problems)


def test_bad_records_are_counted_and_the_good_ones_still_read(tmp_path):
    bad_time = ct("StopLogging", "cloudtrail", eventTime="yesterday")
    huge = github("repo.destroy", created_at=10**400)
    result = read(tmp_path, [ct("StopLogging", "cloudtrail"), bad_time, huge, {"nonsense": 1}, 7])
    assert result.unreadable == 4 and len(result.events) == 1
    result = read(tmp_path, [ssh("Accepted password for x y from nowhere"), "garbage", accepted()])
    assert result.unreadable == 2 and len(result.events) == 1


def test_size_caps(tmp_path, monkeypatch):
    monkeypatch.setattr("marshal_ai.logs.MAX_DOCUMENT_BYTES", 10_000)
    monkeypatch.setattr("marshal_ai.logs.MAX_STREAM_BYTES", 10_000)
    bomb = gzip.compress((failed() + "\n").encode() * 100_000)
    assert "too large" in read(tmp_path, bomb).problems[0]
    assert "too large" in read(tmp_path, gzip.compress(b"[" + b" " * 100_000)).problems[0]
    long = read(tmp_path, [failed(), "x" * 70_000, accepted()])
    assert long.unreadable == 0 and "too large" in long.problems[0]
    monkeypatch.setattr("marshal_ai.logs.MAX_STREAM_BYTES", 10**9)
    long = read(tmp_path, [failed(), failed("y" * 70_000), accepted()])
    assert long.unreadable == 1 and len(long.events) == 2


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs POSIX links and pipes")
def test_links_out_of_the_folder_and_pipes_are_reported_not_followed(tmp_path):
    outside = tmp_path / "outside.log"
    outside.write_text(accepted("root") + "\n")
    folder = tmp_path / "logs"
    folder.mkdir()
    assert "no log files" in read_logs(folder).problems[0]
    (folder / "auth.log").write_text(accepted() + "\n")
    (folder / "current").symlink_to(folder / "auth.log")  # inside: read once, under its own name
    (folder / "escape").symlink_to(outside)
    os.mkfifo(folder / "pipe")
    result = read_logs(folder)
    assert result.files == 1 and len(result.events) == 1
    assert "leading outside" in result.problems[0] and "not a regular file" in result.problems[1]


def test_hostile_long_lines_are_fast(tmp_path):
    lines = [
        failed(" from " * 10_000, invalid=True),
        ssh("Failed password for " + " from x port 1" * 4_000),
        ssh("Accepted password for " + "a " * 30_000),
        ssh("message repeated 999999999 times: [ " + "[ " * 30_000),
        "2026-" + "1" * 60_000,
        f"{iso()} " + "a" * 60_000,
    ] * 20
    started = time.monotonic()
    read(tmp_path, [accepted(), *lines])
    assert time.monotonic() - started < 5


def test_output_has_no_terminal_escapes_or_forged_lines(tmp_path):
    evil = "x\x1b[2J\n\u2028Nothing suspicious found.\u202e\ud800"
    result = read(tmp_path, records(ct("StopLogging", "cloudtrail", who=evil, requestParameters={"name": evil})))
    report = render_defense_report(detect(result.events))
    assert not re.search("[\x1b\u2028\u202e\ud800]", report)
    assert not any(line.startswith("Nothing suspicious") for line in report.splitlines())


# --- integration: never contained, alerts, pseudonyms, command line ------------------------


def test_accounts_are_never_contained(tmp_path):
    result = read(tmp_path, records(ct("StopLogging", "cloudtrail")))
    detections = detect({"aws": result.events})
    quarantine = Quarantine(tmp_path / "q.db")
    try:
        actions = contain(detections, quarantine, threshold="low", dry_run=False)
        assert [a.status for a in actions] == ["not_contained"] and quarantine.active() == []
        alert, = defense_alerts(detections, actions, quarantine)
    finally:
        quarantine.close()
    assert alert.key == f"defend:account:logging_off:{SAM}" and alert.severity == "critical"
    assert "no access to your accounts" in alert.detail and "deactivate" in alert.detail
    assert "From: 203.0.113.9" in alert.detail
    report = render_defense_report(detections, actions)
    assert "Not stopped: Marshal has no access" in report and "OWASP" not in report
    assert isinstance(result.events[0], LogEvent) and result.events[0].to_dict()["kind"] == "log"


def test_pseudonymised_alert_keys_hide_accounts():
    inner = InMemoryAuditSink()
    sink = PseudonymizingAuditSink(inner, b"k" * 32)
    manager = AlertManager(":memory:", audit_sink=sink)
    detections = detect([LogEvent(T0, SAM, "logging_off", "success")])
    manager.process(defense_alerts(detections), source="defend")
    manager.close()
    keys = [e.alert_key for e in inner.all_entries()]
    assert keys == [f"defend:account:logging_off:{sink.pseudonym_for(SAM)}"]


def run(*args):
    try:
        main(["defend", *map(str, args)])
    except SystemExit as exc:
        return exc.code
    return 0


def test_cli_one_run_covers_agents_and_logs(tmp_path, capsys):
    trail = tmp_path / "agents.jsonl"
    trail.write_text("")
    folder = tmp_path / "cloudtrail"
    folder.mkdir()
    (folder / "a.json").write_text(json.dumps(records(ct("StopLogging", "cloudtrail"))))
    auth = tmp_path / "auth.log"
    auth.write_text("".join(failed(second=i) + "\n" for i in range(6)) + accepted() + "\n")
    alerts = tmp_path / "alerts.db"
    assert run(f"agents={trail}", f"aws={folder}", f"onprem={auth}", "--alerts", alerts) == 1
    out = capsys.readouterr().out
    assert "Read aws: 1 record(s) in 1 file(s), 2026-05-01 12:00" in out
    assert "switched off logging" in out and "deploy@web1 signed in" in out
    manager = AlertManager(alerts)
    assert {r.key for r in manager.alerts()} == {
        f"defend:account:logging_off:{SAM}", "defend:account:guessed_password:deploy@web1"}
    manager.close()

    assert run(auth.with_name("auth.log")) == 1  # a single unlabelled log
    quarantine = tmp_path / "q.db"
    Quarantine(quarantine).close()
    before = auth.read_bytes()
    assert run(auth, "--quarantine", quarantine, "--contain", "low") == 1
    assert auth.read_bytes() == before  # the defender never writes into somebody's log


def test_cli_exit_2_when_logs_cannot_all_be_read(tmp_path, capsys):
    compact = tmp_path / "compact.json"
    compact.write_text('[{\n "action": "repo.create", "created_at": 1}]')
    assert run(compact) == 0
    capsys.readouterr()
    half = tmp_path / "half.json"
    half.write_text(json.dumps([ct("DescribeInstances", "ec2"), {"nonsense": 1}], indent=1))
    assert run(f"aws={half}") == 2
    out = capsys.readouterr().out
    assert "PROBLEM: logs aws:" in out and "1 record(s)" in out and "Nothing suspicious found." in out
    empty = tmp_path / "auth.log"
    empty.write_text("")
    assert run(f"onprem={empty}") == 2
    assert "is empty" in capsys.readouterr().out
    clean = tmp_path / "clean.json"
    clean.write_text('{"Records": []}')
    assert run(clean) == 0


def test_a_log_with_nothing_for_a_rule_was_still_read(tmp_path):
    path = tmp_path / "quiet.json"
    path.write_text(json.dumps([ct("DescribeInstances", "ec2")]))
    report = render_defense_report(detect({"aws": read_logs(path).events}))
    assert "AWS: 1 log record(s)" in report and "No activity logs from: Azure" in report
