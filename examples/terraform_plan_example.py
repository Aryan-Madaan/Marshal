"""See what a Terraform change would do before applying it.

With a real project:

    terraform plan -out=plan.bin && terraform show -json plan.bin > plan.json
    marshal-ai plan plan.json --fail-on high

Here the plan is a small made-up one, so no cloud or Terraform is needed.
"""

from marshal_ai.scan import render_scan_markdown
from marshal_ai.terraform import check_plan


def change(kind: str, name: str, before: "dict | None", after: "dict | None") -> dict:
    actions = ["create"] if before is None else ["delete"] if after is None else ["update"]
    return {"address": f"{kind}.{name}", "mode": "managed", "type": kind,
            "change": {"actions": actions, "before": before, "after": after, "after_unknown": {}}}


plan = {
    "format_version": "1.2",
    "resource_changes": [
        change("google_compute_firewall", "debug", None,
               {"source_ranges": ["0.0.0.0/0"], "allow": [{"protocol": "tcp", "ports": ["22"]}]}),
        change("aws_cloudtrail", "main", {"enable_logging": True}, {"enable_logging": False}),
        change("azurerm_storage_container", "reports", None, {"container_access_type": "blob"}),
        change("oci_identity_policy", "ops", None,
               {"statements": ["Allow group Interns to manage all-resources in tenancy"]}),
        change("alicloud_db_instance", "orders", {"deletion_protection": True}, None),
        change("cloudflare_record", "www", None, {}),
    ],
}

print(render_scan_markdown(check_plan(plan), "Terraform plan check"), end="")
