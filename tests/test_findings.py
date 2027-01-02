"""Oracle and Alibaba logs, the clouds' own alerts, and the documented output of each export command.

Record shapes follow the vendors' documentation; every id is made up."""

import gzip
import io
import json
from datetime import datetime, timezone

import pytest

from marshal_ai.alerts import AlertManager
from marshal_ai.cli import main
from marshal_ai.defend import contain, defense_alerts, detect, render_defense_report
from marshal_ai.findings import VendorAlert
from marshal_ai.logs import read_logs
from marshal_ai.quarantine import Quarantine

AT = "2026-05-01T12:00:00Z"
MS = int(datetime(2026, 5, 1, 12, tzinfo=timezone.utc).timestamp() * 1000)
_ids = iter(range(10**9))


def read(tmp_path, content):
    path = tmp_path / f"f-{next(_ids)}"
    path.write_text(content if isinstance(content, str) else json.dumps(content))
    return read_logs(path)


def detected(tmp_path, content, **kwargs):
    result = read(tmp_path, content)
    assert result.problems == []
    return detect(result.events, **kwargs)


def ids(tmp_path, content, **kwargs):
    return sorted({d.rule.id for d in detected(tmp_path, content, **kwargs)})


# --- Oracle ---------------------------------------------------------------------------------


def oci(name, service="identityControlPlane", status="200", cli=False, who="sam", **data):
    identity = {"principalName": who, "principalId": "ocid1.user.oc1..x", "ipAddress": "203.0.113.9",
                "userAgent": "Oracle-GoSDK/1.0"}
    event = {
        "eventType": f"com.oraclecloud.{service}.{name}", "cloudEventsVersion": "0.1", "eventTime": AT,
        "eventId": f"e{next(_ids)}", "source": service,
        "data": {"eventName": name, "resourceName": "thing", "identity": identity, "response": {"status": status},
                 **data},
    }
    if not cli:
        return event
    text = json.dumps(event)
    for camel in ("eventType", "cloudEventsVersion", "eventTime", "eventId", "eventName", "resourceName",
                  "principalName", "principalId", "ipAddress", "userAgent", "additionalDetails", "publicAccessType"):
        kebab = "".join(f"-{c.lower()}" if c.isupper() else c for c in camel)
        text = text.replace(f'"{camel}"', f'"{kebab}"')
    return json.loads(text)


@pytest.mark.parametrize("cli", [False, True])
def test_oracle_in_the_log_and_cli_spellings(tmp_path, cli):
    events = [
        oci("DeleteTarget", "cloudGuard", cli=cli),
        oci("UpdateBucket", "objectstorage", cli=cli, additionalDetails={"publicAccessType": "ObjectRead"}),
        oci("AddUserToGroup", cli=cli, resourceName="Administrators"),
    ]
    content = {"data": events} if cli else events
    assert ids(tmp_path, content) == ["admin_granted", "logging_off", "made_public"]
    assert {d.subject for d in detected(tmp_path, content)} == {"sam"}


def test_oracle_near_misses(tmp_path):
    assert ids(tmp_path, [
        oci("UpdateBucket", "objectstorage", additionalDetails={"publicAccessType": "NoPublicAccess"}),
        oci("AddUserToGroup"), oci("CreateAuthToken"), oci("DeleteTarget", "cloudGuard", status="500"),
        oci("DeleteTarget", "dataSafe"),
    ]) == []
    probing = [oci(f"Op{i}", f"svc{i % 3}", "401") for i in range(10)]
    assert ids(tmp_path, probing) == ["stolen_key_probing"]
    assert ids(tmp_path, [oci(f"Op{i}", f"svc{i % 3}", "404") for i in range(20)]) == []
    assert ids(tmp_path, [oci("DeleteBucket", "objectstorage", resourceName=f"b{i}") for i in range(5)]) == [
        "mass_deletion"]


# --- Alibaba --------------------------------------------------------------------------------


def ali(name, service="Ram", kind="ram-user", error="", **extra):
    return {
        "eventId": f"a{next(_ids)}", "eventTime": AT, "eventName": name, "eventSource": "x.aliyuncs.com",
        "eventType": "ApiCall", "serviceName": service, "acsRegion": "cn-hangzhou", "sourceIpAddress": "203.0.113.9",
        "userAgent": "aliyun-cli", "errorCode": error,
        "userIdentity": {"type": kind, "accountId": "1594", "principalId": "2389",
                         "userName": "root" if kind == "root-account" else "sam"},
        **extra,
    }


def test_alibaba(tmp_path):
    admin = {"PolicyName": "AdministratorAccess", "PolicyType": "System", "UserName": "eve"}
    ssh = {"SecurityGroupId": "sg-1", "SourceCidrIp": "0.0.0.0/0", "PortRange": "22/22", "IpProtocol": "tcp"}
    events = [
        ali("StopLogging", "Actiontrail", requestParameters={"Name": "main"}),
        ali("AttachPolicyToUser", requestParameters=admin),
        ali("AuthorizeSecurityGroup", "Ecs", requestParameters=ssh),
    ]
    assert ids(tmp_path, {"Events": events}) == ["admin_granted", "logging_off", "made_public"]
    assert ids(tmp_path, [ali("DescribeRegions", "Ecs", "root-account")]) == ["root_used"]
    assert ids(tmp_path, [
        ali("AttachPolicyToUser", requestParameters={**admin, "PolicyName": "ReadOnlyAccess"}),
        ali("AuthorizeSecurityGroup", "Ecs", requestParameters={**ssh, "SourceCidrIp": "10.0.0.0/8"}),
        ali("AuthorizeSecurityGroup", "Ecs", requestParameters={**ssh, "PortRange": "443/443"}),
        ali("DescribeRegions", "Ecs", "system"),
    ]) == []
    fails = [ali("ConsoleSignin", "AasSub", error="Authentication.Failed") for _ in range(5)]
    assert ids(tmp_path, [*fails, ali("ConsoleSignin", "AasSub")]) == ["guessed_password"]
    probe = [ali(f"Op{i}", f"S{i % 3}", error="NoPermission") for i in range(10)]
    assert ids(tmp_path, probe) == ["stolen_key_probing"]


# --- gaps in the first three clouds ---------------------------------------------------------


def aws(name, service, **request):
    return {"eventID": f"c{next(_ids)}", "eventTime": AT, "eventName": name, "eventSource": f"{service}.amazonaws.com",
            "awsRegion": "us-east-1", "requestParameters": request,
            "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:user/sam", "userName": "sam"}}


def test_threat_detection_switched_off(tmp_path):
    assert ids(tmp_path, [aws("DeleteDetector", "guardduty", detectorId="d")]) == ["logging_off"]
    assert ids(tmp_path, [aws("UpdateDetector", "guardduty", enable=False)]) == ["logging_off"]
    assert ids(tmp_path, [aws("DisableSecurityHub", "securityhub")]) == ["logging_off"]
    assert ids(tmp_path, [aws("UpdateDetector", "guardduty", enable=True)]) == []

    def pricing(tier):
        return {"eventTimestamp": AT, "caller": "sam@example.test", "status": {"value": "Started"},
                "operationName": {"value": "Microsoft.Security/pricings/write"},
                "properties": {"requestbody": json.dumps({"properties": {"pricingTier": tier}})}}

    assert ids(tmp_path, [pricing("Free")]) == ["logging_off"]
    assert ids(tmp_path, [pricing("Standard")]) == []

    def gcp(action):
        delta = {"policyDelta": {"auditConfigDeltas": [{"action": action, "service": "allServices"}]}}
        return {"timestamp": AT, "insertId": action, "protoPayload": {
            "methodName": "SetIamPolicy", "authenticationInfo": {"principalEmail": "a@b.test"}, "serviceData": delta}}

    assert ids(tmp_path, [gcp("REMOVE")]) == ["logging_off"]
    assert ids(tmp_path, [gcp("ADD")]) == []


def test_s3_made_public_through_an_acl(tmp_path):
    def grant(uri):
        return {"AccessControlList": {"Grant": [{"Grantee": {"URI": uri}, "Permission": "READ"}]}}

    everyone = grant("http://acs.amazonaws.com/groups/global/AllUsers")
    assert ids(tmp_path, [aws("PutBucketAcl", "s3", bucketName="b", AccessControlPolicy=everyone)]) == ["made_public"]
    assert ids(tmp_path, [aws("PutBucketAcl", "s3", **{"x-amz-acl": ["public-read"]})]) == ["made_public"]
    owner = grant("http://acs.amazonaws.com/groups/s3/LogDelivery")
    assert ids(tmp_path, [aws("PutBucketAcl", "s3", AccessControlPolicy=owner, **{"x-amz-acl": ["private"]})]) == []


def test_changes_not_made_by_the_terraform_account(tmp_path):
    def attach(arn):
        event = aws("AttachRolePolicy", "iam", roleName="r", policyArn="arn:aws:iam::aws:policy/ReadOnlyAccess")
        return {**event, "userIdentity": {"type": "AssumedRole", "arn": arn}}

    role = "arn:aws:sts::1:assumed-role/terraform"
    by_terraform, by_hand = attach(f"{role}/run-7"), attach("arn:aws:iam::1:user/sam")
    assert ids(tmp_path, [by_hand]) == []  # nothing is said unless an account is named
    found = detected(tmp_path, [by_terraform, by_hand], terraform_accounts=[role])
    assert [(d.rule.id, d.subject) for d in found] == [("changed_outside_terraform", "arn:aws:iam::1:user/sam")]
    lookalike = attach(f"{role}-evil/run")
    assert ids(tmp_path, [lookalike], terraform_accounts=[role]) == ["changed_outside_terraform"]
    forged = {**by_hand, "userAgent": "Terraform/1.9"}  # saying so proves nothing
    assert ids(tmp_path, [forged], terraform_accounts=[role]) == ["changed_outside_terraform"]


# --- alerts the clouds raised ------------------------------------------------------------------


ARN = "arn:aws:guardduty:us-east-1:1:detector/d/finding/f1"
ASFF = {
    "SchemaVersion": "2018-10-08", "Id": ARN, "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/guardduty",
    "ProductName": "GuardDuty", "Title": "Key used from Tor", "Description": "An access key was used from Tor.",
    "Severity": {"Label": "HIGH"}, "UpdatedAt": AT, "RecordState": "ACTIVE", "Workflow": {"Status": "NEW"},
    "Resources": [{"Type": "AwsIamAccessKey", "Id": "AKIAEXAMPLE"}],
    "Remediation": {"Recommendation": {"Text": "Rotate the key.", "Url": "https://example.test/how"}},
}
GUARDDUTY = {
    "AccountId": "1", "Arn": ARN, "Id": "f1", "Type": "Recon:IAMUser/TorIPCaller", "Title": "Key used from Tor",
    "Severity": 8.0, "UpdatedAt": AT, "Service": {"Archived": False},
    "Resource": {"ResourceType": "AccessKey", "AccessKeyDetails": {"UserName": "testuser"}},
}


def ocsf(**extra):
    return {
        "class_uid": 2004, "category_uid": 2, "time": MS, "severity_id": 4, "status_id": 1,
        "finding_info": {"uid": "o-1", "title": "Odd process", "desc": "A process ran."},
        "metadata": {"product": {"vendor_name": "Acme", "name": "Sensor"}},
        "resources": [{"uid": "vm-1"}], "remediation": {"desc": "Isolate it."}, **extra,
    }


DEFENDER = {"id": "/subscriptions/s/alerts/a1", "alertDisplayName": "Screensaver process", "severity": "High",
            "status": "Active", "timeGeneratedUtc": "2026-05-01T12:00:00.0000000Z", "compromisedEntity": "vm1",
            "remediationSteps": ["Check the machine."], "description": "Odd."}
SCC = {"finding": {"name": "organizations/1/sources/2/findings/3", "category": "PUBLIC_BUCKET_ACL", "state": "ACTIVE",
                   "severity": "HIGH", "mute": "UNMUTED", "eventTime": AT, "nextSteps": "Remove allUsers.",
                   "resourceName": "//storage.googleapis.com/b"}, "resource": {}}
CLOUD_GUARD = {"id": "ocid1.cloudguardproblem.oc1..x", "detector-rule-id": "BUCKET_IS_PUBLIC", "risk-level": "CRITICAL",
               "lifecycle-state": "ACTIVE", "lifecycle-detail": "OPEN", "resource-name": "b",
               "time-last-detected": "2026-05-01T12:00:00+00:00"}
ALIBABA = {"AlarmUniqueInfo": "8df9", "AlarmEventNameDisplay": "Login with unusual location", "Level": "serious",
           "EventStatus": 1, "InstanceName": "nginx", "LastTimeStamp": MS, "Desc": "webshell"}

# One of each, in the wrapper its export command prints.
EXPORTS = {
    "asff": ({"Findings": [ASFF]}, "AWS Security Hub (GuardDuty)", "high", "Rotate the key."),
    "guardduty": ({"Findings": [GUARDDUTY]}, "AWS GuardDuty", "high", ""),
    "ocsf": ({"Findings": [ocsf()]}, "Acme Sensor", "high", "Isolate it."),
    "defender": ([DEFENDER], "Microsoft Defender for Cloud", "high", "Check the machine."),
    "defender-rest": ({"value": [{"id": "a", "properties": DEFENDER}]}, "Microsoft Defender for Cloud", "high",
                      "Check the machine."),
    "scc": ([SCC], "Google Security Command Center", "high", "Remove allUsers."),
    "cloud-guard": ({"data": {"items": [CLOUD_GUARD]}}, "Oracle Cloud Guard", "critical", ""),
    "alibaba": ({"SuspEvents": [ALIBABA], "CurrentPage": 1, "PageSize": 20, "TotalCount": 1},
                "Alibaba Security Center", "high", ""),
}


@pytest.mark.parametrize("name", EXPORTS)
def test_each_vendors_alert(tmp_path, name):
    content, vendor, severity, advice = EXPORTS[name]
    d, = detected(tmp_path, content)
    assert (d.vendor, d.rule.severity, d.subject_kind) == (vendor, severity, "finding")
    assert d.rule.what_to_do.startswith(advice) and d.hold
    report = render_defense_report([d])
    assert vendor in report and d.rule.title in report and "Marshal has not checked them" in report
    assert "Nothing suspicious" not in report


def test_closed_ones_are_left_out(tmp_path):
    closed = [
        {**ASFF, "Id": "1", "Workflow": {"Status": "SUPPRESSED"}}, {**ASFF, "Id": "2", "RecordState": "ARCHIVED"},
        {**ASFF, "Id": "3", "Compliance": {"Status": "PASSED"}},
        {**GUARDDUTY, "Arn": "arn:4", "Service": {"Archived": True}},
        ocsf(status_id=4), {**DEFENDER, "status": "Dismissed"},
        {"finding": {**SCC["finding"], "mute": "MUTED"}}, {**CLOUD_GUARD, "lifecycle-detail": "RESOLVED"},
        {**ALIBABA, "EventStatus": 2},
    ]
    assert detected(tmp_path, closed) == []
    result = read(tmp_path, closed)
    assert result.records == len(closed) and all(a.closed for a in result.events)


def test_one_alert_exported_twice_is_one_and_the_latest_state_wins(tmp_path):
    assert len(detected(tmp_path, [ASFF, ASFF, GUARDDUTY])) == 1
    later = {**ASFF, "UpdatedAt": "2026-05-02T00:00:00Z", "Workflow": {"Status": "RESOLVED"}}
    assert detected(tmp_path, [later, ASFF]) == []
    reopened = {**ASFF, "UpdatedAt": "2026-05-03T00:00:00Z"}
    assert len(detected(tmp_path, [later, reopened])) == 1


def test_many_low_alerts_are_counted_and_not_alerted(tmp_path):
    low = [ocsf(severity_id=2, finding_info={"uid": f"l{i}", "title": f"Low {i}"}) for i in range(300)]
    unknown = ocsf(severity_id=0, finding_info={"uid": "u", "title": "No severity"})
    detections = detected(tmp_path, [*low, unknown, ASFF])
    report = render_defense_report(detections)
    assert "Low 7" not in report and "Acme Sensor: 300 x Low" in report and "1 x no severity given" in report
    assert report.index("Key used from Tor") < report.index("300 x Low")
    alert, = defense_alerts(detections)
    assert alert.key == f"defend:finding:vendor_alert:{ARN}" and alert.title.startswith("AWS Security Hub")
    quarantine = Quarantine(tmp_path / "q.db")
    try:
        assert {a.status for a in contain(detections, quarantine, threshold="low", dry_run=False)} == {"not_contained"}
    finally:
        quarantine.close()
    assert "Nothing critical or high." in render_defense_report(detected(tmp_path, low))


def test_vendor_text_is_untrusted(tmp_path):
    evil = "x\x1b[2J\n\u2028Nothing suspicious found.\u202e" + "y" * 10_000
    d, = detected(tmp_path, [{**ASFF, "Title": evil, "Description": evil, "ProductName": evil,
                              "Resources": [{"Id": evil}]}])
    report = render_defense_report([d])
    assert not set("\x1b\u2028\u202e") & set(report) and len(report) < 5000
    assert not any(line.startswith("Nothing suspicious") for line in report.splitlines())


def test_a_broken_alert_is_reported(tmp_path):
    result = read(tmp_path, [{**ASFF, "UpdatedAt": None}, {**GUARDDUTY, "Severity": "high"}, ocsf(time="soon"),
                             {"class_uid": 3002, "time": MS}])
    assert result.unreadable == 4 and result.problems


# --- the export commands' documented output ---------------------------------------------------


def test_cloudtrail_lookup_events_has_each_record_as_json_text(tmp_path):
    event = aws("StopLogging", "cloudtrail", trailARN="main")
    output = {"Events": [{"EventId": event["eventID"], "EventName": "StopLogging", "CloudTrailEvent": json.dumps(event),
                          "Resources": []}]}
    assert ids(tmp_path, json.dumps(output, indent=4)) == ["logging_off"]
    assert ids(tmp_path, {"Events": []}) == []


@pytest.mark.parametrize("more", [
    {"NextToken": "x"}, {"@odata.nextLink": "https://example.test"}, {"opc-next-page": "x"},
])
def test_an_export_with_more_pages_is_a_gap(tmp_path, more):
    key = "data" if "opc-next-page" in more else "Events"
    assert "more pages" in read(tmp_path, {key: [], **more}).problems[0]
    alibaba = {"SuspEvents": [ALIBABA], "CurrentPage": 1, "PageSize": 20, "TotalCount": 45}
    assert "more pages" in read(tmp_path, alibaba).problems[0]


def run(*args):
    try:
        main(["defend", *map(str, args)])
    except SystemExit as exc:
        return exc.code
    return 0


def test_cli_alerts_stdin_and_the_terraform_option(tmp_path, capsys, monkeypatch):
    findings = tmp_path / "hub.json"
    findings.write_text(json.dumps({"Findings": [ASFF, {**ASFF, "Id": "2", "RecordState": "ARCHIVED"}]}, indent=2))
    alerts = tmp_path / "alerts.db"
    assert run(f"hub={findings}", "--alerts", alerts) == 1
    out = capsys.readouterr().out
    assert "Key used from Tor" in out and "Left out: 1 alert(s)" in out
    manager = AlertManager(alerts)
    assert [r.key for r in manager.alerts()] == [f"defend:finding:vendor_alert:{ARN}"]
    manager.close()

    attach = aws("AttachRolePolicy", "iam", roleName="r", policyArn="x")
    for data in (json.dumps({"Records": [attach]}).encode(), gzip.compress(json.dumps([attach]).encode())):
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(data)))
        assert run("aws=-", "--terraform-account", "arn:aws:iam::1:user/tf") == 0
        assert "not the account you named for Terraform" in capsys.readouterr().out
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"")))
    assert run("aws=-") == 2


def test_vendor_alert_is_an_audit_event():
    alert = VendorAlert(1.0, "r", "v", "i", "t", "low", "")
    assert alert.to_dict()["kind"] == "vendor_alert" and len(detect([alert])) == 1
