"""
Recon Module - Cloud IAM Analysis (deterministic, offline IaC analysis)

Analyzes Infrastructure-as-Code (Terraform plan JSON / CloudFormation / Azure role JSON /
GCP getIamPolicy) for IAM misconfiguration WITHOUT needing live cloud credentials:

  - normalize IaC into a common IAM model (principal -> role -> policy -> permission -> resource)
  - flag wildcard/admin actions, sensitive-action-on-Resource:* , publicly-exposed resources,
    firewall rules open to 0.0.0.0/0 on sensitive ports, and admin users without 2FA
  - detect privilege-escalation paths (iam:PassRole + compute-create, iam:CreatePolicyVersion,
    self policy-attachment, iam:CreateAccessKey)
  - proof-first: every finding carries the exact offending statement as evidence + a fix

Everything here is pure/deterministic and unit-tested. Live account enumeration (AWS/Azure/
GCP/Linode SDK collectors) needs operator cloud CREDENTIALS + scope and is intentionally NOT
included in this port (credential-gated); this is the analysis engine such a collector feeds.

Unlike the other recon modules, this takes an IaC DOCUMENT rather than a target domain, so it
runs on demand with a supplied document. Ported from the eBruno-Sec/MISC "apolaki" agent
(agent/cloud_iam.py); the apolaki asset-graph projection and live collectors were dropped.
"""

import json
import argparse
from typing import Optional
from datetime import datetime
from pathlib import Path

OUTPUT_DIR = Path(__file__).parent / "output"

# Actions that grant broad control or enable privilege escalation when combined.
_ADMIN_ACTIONS = ("*", "iam:*", "iam:createpolicyversion", "iam:putrolepolicy", "iam:attachrolepolicy",
                  "iam:passrole", "sts:assumerole", "lambda:createfunction", "lambda:invokefunction",
                  "ec2:runinstances", "iam:createaccesskey", "iam:updateassumerolepolicy")
_ESCALATION_PAIRS = [
    ({"iam:passrole"}, {"lambda:createfunction", "ec2:runinstances", "glue:createdevendpoint"},
     "iam:PassRole with a compute-create action lets a role hand its privileges to attacker-run code"),
    ({"iam:createpolicyversion"}, set(),
     "iam:CreatePolicyVersion lets a principal rewrite its OWN policy to admin"),
    ({"iam:attachrolepolicy", "iam:putrolepolicy"}, set(),
     "iam:AttachRolePolicy / PutRolePolicy lets a principal grant itself AdministratorAccess"),
    ({"iam:createaccesskey"}, set(),
     "iam:CreateAccessKey lets a principal mint long-lived credentials for a more-privileged user"),
]

# Ports that must NOT be reachable from the whole internet (0.0.0.0/0). SSH/RDP + database/admin.
_SENSITIVE_PORTS = {22, 23, 3389, 3306, 5432, 6379, 27017, 9200, 5601, 11211, 1433, 5900, 2375, 2379}
_ANY_CIDR = ("0.0.0.0/0", "::/0", "0.0.0.0", "*")


def _stmt_list(policy: dict) -> list:
    s = (policy or {}).get("Statement") or (policy or {}).get("statement") or []
    return s if isinstance(s, list) else [s]


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _detect_public(rtype: str, props: dict) -> bool:
    rt = (rtype or "").lower()
    props = props or {}
    if "s3" in rt and "bucket" in rt:
        acl = str(props.get("AccessControl") or props.get("acl") or "").lower()
        if acl in ("publicread", "public-read", "publicreadwrite", "public-read-write"):
            return True
    if str(props.get("PubliclyAccessible") or props.get("publicly_accessible") or "").lower() == "true":
        return True
    return False


def _ports_in(spec) -> set:
    """Parse a firewall port spec ('22', '80,443', '8000-8080') into a set of ints."""
    out = set()
    for part in str(spec or "").split(","):
        part = part.strip()
        if "-" in part:
            try:
                a, b = part.split("-", 1)
                out |= set(range(int(a), min(int(b), int(a) + 1024) + 1))
            except Exception:
                pass
        elif part.isdigit():
            out.add(int(part))
    return out


def normalize_iac(doc: dict) -> dict:
    """Normalize a Terraform-plan-style or CloudFormation-style doc into the common model.
    Tolerant: unknown shapes yield empty lists rather than raising."""
    roles, resources = [], []
    doc = doc or {}
    cfn = doc.get("Resources")
    if isinstance(cfn, dict):
        for name, r in cfn.items():
            rtype = (r or {}).get("Type", "")
            props = (r or {}).get("Properties", {}) or {}
            if rtype == "AWS::IAM::Role":
                pols = []
                for p in _as_list(props.get("Policies")):
                    pd = (p or {}).get("PolicyDocument", {})
                    for st in _stmt_list(pd):
                        pols.append({"effect": st.get("Effect", "Allow"),
                                     "actions": [a.lower() for a in _as_list(st.get("Action"))],
                                     "resources": _as_list(st.get("Resource"))})
                roles.append({"name": name, "assume": props.get("AssumeRolePolicyDocument", {}), "policies": pols})
            else:
                resources.append({"type": rtype, "name": name, "public": _detect_public(rtype, props)})
        return {"roles": roles, "resources": resources, "provider": "aws"}
    tf = (((doc.get("planned_values") or {}).get("root_module") or {}).get("resources")) or doc.get("resources")
    if isinstance(tf, list):
        for r in tf:
            rtype = r.get("type", "")
            vals = r.get("values", r) or {}
            if rtype in ("aws_iam_role_policy", "aws_iam_policy"):
                pd = vals.get("policy")
                try:
                    pd = json.loads(pd) if isinstance(pd, str) else (pd or {})
                except Exception:
                    pd = {}
                pols = [{"effect": st.get("Effect", "Allow"),
                         "actions": [a.lower() for a in _as_list(st.get("Action"))],
                         "resources": _as_list(st.get("Resource"))} for st in _stmt_list(pd)]
                roles.append({"name": vals.get("name") or r.get("name", ""), "assume": {}, "policies": pols})
            else:
                resources.append({"type": rtype, "name": r.get("name", ""), "public": _detect_public(rtype, vals)})
        return {"roles": roles, "resources": resources, "provider": "aws"}
    return {"roles": roles, "resources": resources, "provider": "aws"}


def normalize_azure(doc: dict) -> dict:
    """Normalize Azure role-assignment JSON into the common IAM model."""
    roles, resources = [], []
    doc = doc or {}
    for ra in (doc.get("roleAssignments") or []):
        pols = []
        for perm in _as_list(ra.get("permissions")):
            pols.append({"effect": "Allow",
                         "actions": [a.lower() for a in _as_list(perm.get("actions"))],
                         "resources": _as_list(ra.get("scope") or "*")})
        roles.append({"name": ra.get("roleName") or ra.get("principalId", "azure-role"),
                      "assume": {"principal": ra.get("principalId")}, "policies": pols})
    for r in (doc.get("resources") or []):
        props = r.get("properties", r) or {}
        pub = str(props.get("allowBlobPublicAccess") or props.get("publicNetworkAccess") or "").lower() in ("true", "enabled")
        resources.append({"type": r.get("type", ""), "name": r.get("name", ""), "public": pub})
    return {"roles": roles, "resources": resources, "provider": "azure"}


def normalize_gcp(doc: dict) -> dict:
    """Normalize a GCP IAM policy (getIamPolicy shape) into the common model."""
    roles, resources = [], []
    doc = doc or {}
    public_via_iam = False
    for b in (doc.get("bindings") or []):
        role = b.get("role", "")
        members = _as_list(b.get("members"))
        if any(m in ("allUsers", "allAuthenticatedUsers") for m in members):
            public_via_iam = True
        acts = ["*"] if role in ("roles/owner", "roles/editor") else [role.lower()]
        roles.append({"name": role or "gcp-binding", "assume": {"members": members},
                      "policies": [{"effect": "Allow", "actions": acts, "resources": ["*"]}]})
    for r in (doc.get("resources") or []):
        resources.append({"type": r.get("type", ""), "name": r.get("name", ""),
                          "public": bool(r.get("public")) or public_via_iam})
    if public_via_iam and not resources:
        resources.append({"type": "gcp_iam_policy", "name": doc.get("resource", "policy"), "public": True})
    return {"roles": roles, "resources": resources, "provider": "gcp"}


def normalize(provider: str, doc: dict) -> dict:
    p = (provider or "aws").lower()
    if p == "azure":
        return normalize_azure(doc)
    if p == "gcp":
        return normalize_gcp(doc)
    return normalize_iac(doc)


def _f(target, sev, conf, cat, title, evidence, remediation):
    return {"title": title, "severity": sev, "confidence": conf, "family": "cloud_misconfig",
            "cwe": "CWE-732", "target": target, "tags": ["cloud", "iam", cat],
            "description": title + ".", "impact": "Excess cloud privilege / exposure enabling escalation or data access.",
            "evidence": evidence, "provenance": "iac-analysis", "remediation": remediation}


def analyze(model: dict) -> list:
    """Return proof-first findings from a normalized IAM model."""
    findings = []
    for role in (model or {}).get("roles", []):
        rname = role.get("name", "role")
        granted = set()
        for pol in role.get("policies", []):
            if str(pol.get("effect", "Allow")).lower() != "allow":
                continue
            acts = set(pol.get("actions", []))
            granted |= acts
            res = pol.get("resources", [])
            if "*" in acts or "iam:*" in acts:
                findings.append(_f(rname, "critical", "confirmed", "cloud_iam_wildcard_action",
                    "Role '%s' grants a wildcard/admin action" % rname,
                    "Effect=Allow Action=%s Resource=%s" % (sorted(acts), res),
                    "Scope the policy to the specific actions + resources actually required."))
            elif "*" in res and (acts & set(_ADMIN_ACTIONS)):
                findings.append(_f(rname, "high", "lead", "cloud_iam_wildcard_resource",
                    "Role '%s' grants a sensitive action on Resource '*'" % rname,
                    "Effect=Allow Action=%s Resource=*" % sorted(acts & set(_ADMIN_ACTIONS)),
                    "Restrict Resource to specific ARNs."))
        for need, companion, why in _ESCALATION_PAIRS:
            if need <= granted and (not companion or (granted & companion)):
                findings.append(_f(rname, "high", "lead", "cloud_iam_privilege_escalation",
                    "Role '%s' has a privilege-escalation path" % rname,
                    "granted actions include %s — %s" % (sorted(need | (granted & companion)), why),
                    "Remove the escalation primitive or add a permissions boundary."))
    for r in (model or {}).get("resources", []):
        if r.get("public"):
            findings.append(_f(r.get("name", ""), "high", "confirmed", "cloud_public_resource",
                "Resource '%s' (%s) is publicly accessible" % (r.get("name"), r.get("type")),
                "IaC declares this %s public" % r.get("type"),
                "Make the resource private; block public ACLs/exposure."))
    for fw in (model or {}).get("firewalls", []):
        label = fw.get("label", "firewall")
        for rule in ((fw.get("rules") or {}).get("inbound") or []):
            if str(rule.get("action", "ACCEPT")).upper() != "ACCEPT":
                continue
            addrs = (rule.get("addresses") or {})
            wide = any(a in _ANY_CIDR for a in (list(addrs.get("ipv4") or []) + list(addrs.get("ipv6") or [])))
            hit = _ports_in(rule.get("ports")) & _SENSITIVE_PORTS
            if wide and hit:
                findings.append(_f(label, "high", "confirmed", "cloud_firewall_open_to_internet",
                    "Firewall '%s' allows the whole internet (0.0.0.0/0) to sensitive port(s) %s" % (label, sorted(hit)),
                    "inbound ACCEPT ports=%s addresses=%s" % (rule.get("ports"), addrs),
                    "Restrict the inbound rule to known admin IPs / a bastion; never expose SSH/RDP/DB to 0.0.0.0/0."))
    for role in (model or {}).get("roles", []):
        if role.get("assume", {}).get("tfa") is False and "*" in {a for p in role.get("policies", []) for a in p.get("actions", [])}:
            findings.append(_f(role.get("name", ""), "high", "lead", "cloud_admin_without_2fa",
                "Account-admin user '%s' has no 2FA enabled" % role.get("name"),
                "user holds full account access and tfa_enabled=false",
                "Enforce 2FA for every user with account write access."))
    return findings


def run_cloud_iam(iac_doc: Optional[dict] = None, iac_path: Optional[str] = None,
                  provider: str = "aws", save_output: bool = True,
                  settings: Optional[dict] = None) -> dict:
    """
    Analyze an IaC document for cloud IAM misconfiguration.

    Args:
        iac_doc: Parsed IaC document (dict). Takes precedence over iac_path.
        iac_path: Path to an IaC JSON file (Terraform plan / CloudFormation / Azure / GCP).
        provider: aws | azure | gcp (selects the normalizer). Default aws.
        save_output: Write JSON report to the output folder.
        settings: Settings dict from project_settings.get_settings() (optional).
    """
    if settings:
        try:
            from recon.helpers import print_effective_settings
            print_effective_settings("CloudIam", settings, keys=[],
                                     extra_lines=[f"Provider: {provider}",
                                                  "Mode: offline IaC analysis (no live cloud calls)"])
        except Exception:
            pass

    if iac_doc is None and iac_path:
        try:
            with open(iac_path, "r", encoding="utf-8") as fh:
                iac_doc = json.load(fh)
        except Exception as e:
            print(f"[!][CloudIam] Could not read IaC document '{iac_path}': {e}")
            iac_doc = None

    if iac_doc is None:
        print("[!][CloudIam] No IaC document supplied — provide a Terraform plan JSON / "
              "CloudFormation template / Azure role JSON / GCP IAM policy to analyze.")
        result = {
            "metadata": {"scan_type": "cloud_iam", "scan_timestamp": datetime.now().isoformat(),
                         "provider": provider, "skipped": True,
                         "skip_reason": "no IaC document supplied"},
            "cloud_iam": {"findings": [], "finding_count": 0, "roles": 0, "resources": 0},
        }
        return result

    model = normalize(provider, iac_doc)
    findings = analyze(model)
    result = {
        "metadata": {
            "scan_type": "cloud_iam",
            "scan_timestamp": datetime.now().isoformat(),
            "provider": model.get("provider", provider),
        },
        "cloud_iam": {
            "findings": findings,
            "finding_count": len(findings),
            "roles": len(model.get("roles", [])),
            "resources": len(model.get("resources", [])),
        },
    }

    print(f"[✓][CloudIam] provider={model.get('provider', provider)}: "
          f"{len(model.get('roles', []))} roles, {len(model.get('resources', []))} resources, "
          f"{len(findings)} finding(s)")
    for f in findings:
        print(f"    [{f['severity'].upper()}] {f['title']}")

    if save_output:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        name = model.get("provider", provider)
        filepath = OUTPUT_DIR / f"cloud_iam_{name}.json"
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"[✓][CloudIam] Report saved to: {filepath}")

    return result


def main():
    parser = argparse.ArgumentParser(description="Offline cloud IAM analysis of an IaC document.")
    parser.add_argument("iac_file", help="Path to an IaC JSON file (Terraform plan / CloudFormation / Azure / GCP)")
    parser.add_argument("--provider", default="aws", choices=["aws", "azure", "gcp"], help="IaC provider")
    parser.add_argument("--no-save", action="store_true", help="Do not write a JSON report")
    args = parser.parse_args()
    run_cloud_iam(iac_path=args.iac_file, provider=args.provider, save_output=not args.no_save)


if __name__ == "__main__":
    main()
