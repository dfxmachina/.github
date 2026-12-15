#!/usr/bin/env bash
set -euo pipefail

# Fixture tests for .github/workflows/dso-review.yml (SPEC-0033 R5-R11, R15, R22
# and app-repo template-line mode). Extracts the exact embedded Python script
# from the workflow file so tests verify the live workflow code with no drift.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKFLOW="${REPO_ROOT}/.github/workflows/dso-review.yml"
RECHECK_WORKFLOW="${REPO_ROOT}/.github/workflows/dso-review-recheck.yml"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

SCRIPT_PATH="${TMP_DIR}/dso_review.py"

# Extract the embedded Python script by stripping the YAML block scalar indent.
python3 - "$WORKFLOW" "$SCRIPT_PATH" <<'PYEOF'
import sys

wf_path, out_path = sys.argv[1], sys.argv[2]
lines = open(wf_path, encoding="utf-8").read().splitlines()
start = None
end = None
for i, ln in enumerate(lines):
    if "python3 - <<'DSO_REVIEW_PYTHON_EOF'" in ln:
        start = i + 1
    elif start is not None and ln.strip() == "DSO_REVIEW_PYTHON_EOF":
        end = i
        break

if start is None or end is None:
    raise SystemExit("Could not locate DSO_REVIEW_PYTHON_EOF block in dso-review.yml")

body = lines[start:end]
indent = len(lines[end]) - len(lines[end].lstrip(" "))
dedented = [ln[indent:] if len(ln) >= indent else "" for ln in body]
open(out_path, "w", encoding="utf-8").write("\n".join(dedented) + "\n")
PYEOF

# Verify extracted Python compiles cleanly.
python3 -m py_compile "$SCRIPT_PATH"

# Verify workflow invariants (R12, R13, R16, R17, R18, R20).
python3 - "$WORKFLOW" "$RECHECK_WORKFLOW" <<'PYEOF'
import sys

wf = open(sys.argv[1], encoding="utf-8").read()
recheck = open(sys.argv[2], encoding="utf-8").read()

assert "actions/checkout" not in wf, "R17 violated: dso-review.yml must not check out PR code"
assert "actions/create-github-app-token@" in wf, "R12 violated: must pin create-github-app-token"
assert "DSO_REVIEW_APP_ID" in wf and "DSO_REVIEW_APP_PRIVATE_KEY" in wf, "R13 violated: app secrets required"
import yaml
wf_doc = yaml.safe_load(wf)
wc_secrets = ((wf_doc.get(True) or wf_doc.get("on") or {}).get("workflow_call") or {}).get("secrets") or {}
assert wc_secrets.get("DSO_REVIEW_APP_ID", {}).get("required") is True, "workflow_call must require DSO_REVIEW_APP_ID"
assert wc_secrets.get("DSO_REVIEW_APP_PRIVATE_KEY", {}).get("required") is True, "workflow_call must require DSO_REVIEW_APP_PRIVATE_KEY"
assert "permission-pull-requests: write" in wf, "R16 violated"
assert "permission-contents: read" in wf, "R16 violated"
assert "permission-metadata: read" in wf, "R16 violated"
assert "permission-members: read" in wf, "R16 violated"
assert "environment: ${{ inputs.environment }}" in wf, "R20 violated"
assert "github.event.pull_request.body" not in wf, "R18: PR body must come from API, never expression"
assert "github.event.pull_request.title" not in wf, "R18: PR title must not be interpolated"
assert "actions/runs/${run_id}/rerun" in recheck, "R21: recheck workflow must re-run dso-review"
print("PASS: workflow security invariants (R12, R13, R16, R17, R18, R20, R21)")
PYEOF

# Run comprehensive fixture suite against the extracted script.
python3 - "$SCRIPT_PATH" "$TMP_DIR" <<'PYEOF'
import json
import os
import subprocess
import sys

script_path, tmp_dir = sys.argv[1], sys.argv[2]
HEAD = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
OLD = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
TEAM = ["david-dso", "michal-dso", "lukas-dso"]


def run_case(name: str, fixture: dict):
    fx_path = os.path.join(tmp_dir, f"{name}.json")
    with open(fx_path, "w", encoding="utf-8") as fh:
        json.dump(fixture, fh)
    env = os.environ.copy()
    env["DSO_REVIEW_FIXTURE_JSON"] = fx_path
    proc = subprocess.run(
        [sys.executable, script_path],
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode not in (0, 1):
        raise AssertionError(f"{name}: unexpected rc={proc.returncode}\nstderr:\n{proc.stderr}")
    try:
        res = json.loads(proc.stdout)
    except Exception as exc:
        raise AssertionError(f"{name}: invalid json output: {exc}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
    return proc.returncode, res


def base_pr(body: str = "", author: str = "alice", draft: bool = False):
    return {
        "number": 42,
        "state": "open",
        "draft": draft,
        "body": body,
        "user": {"login": author},
        "head": {"sha": HEAD},
        "base": {"sha": OLD},
    }


# 1. R5: Added IAM action inside an existing aws_iam_policy_document statement.
iam_head = '''data "aws_iam_policy_document" "app" {
  statement {
    actions = [
      "s3:GetObject",
      "s3:PutObject",
    ]
    resources = ["*"]
  }
}
'''
rc, res = run_case(
    "iam_added_action",
    {
        "mode": "diff",
        "enforce": False,
        "pr": base_pr("## Security Impact Review\n- [x] No DSO review needed. Exclusion: no trigger applies\n"),
        "files": [
            {
                "filename": "shared/iam.tf",
                "status": "modified",
                "patch": "@@ -3,4 +3,5 @@\n     actions = [\n       \"s3:GetObject\",\n+      \"s3:PutObject\",\n     ]\n",
            }
        ],
        "head_files": {"shared/iam.tf": iam_head},
        "team_members": TEAM,
    },
)
assert rc == 0, "advisory mode must exit 0"
assert res["flagged"] is True
assert any(m["trigger"] == "Widens access" and m["signal"] == "data.aws_iam_policy_document" for m in res["matches"])
assert res["warn_mismatch"] is True, "R9: must warn when author picked No DSO review needed"
assert "No DSO review needed" in res["comment"]
print("PASS: R5 added IAM action + R9 mismatch warning + R10 advisory exit 0")

# 2. R11: Removal-only match (deleting a security group ingress rule) flags and skips R9 warning.
sg_base = '''resource "aws_vpc_security_group_ingress_rule" "https" {
  security_group_id = "sg-123"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}
'''
rc, res = run_case(
    "sg_removal_only",
    {
        "mode": "diff",
        "enforce": False,
        "pr": base_pr("## Security Impact Review\n- [x] No DSO review needed. Exclusion: narrowing exposure\n"),
        "files": [
            {
                "filename": "shared/sg.tf",
                "status": "removed",
                "patch": "@@ -1,7 +0,0 @@\n-resource \"aws_vpc_security_group_ingress_rule\" \"https\" {\n-  security_group_id = \"sg-123\"\n-  cidr_ipv4         = \"0.0.0.0/0\"\n-  from_port         = 443\n-  to_port           = 443\n-  ip_protocol       = \"tcp\"\n-}\n",
            }
        ],
        "base_files": {"shared/sg.tf": sg_base},
        "team_members": TEAM,
    },
)
assert rc == 0
assert res["flagged"] is True
assert res["removal_only"] is True
assert res["warn_mismatch"] is False, "R9: must NOT warn on removal-only match"
assert "removal-only match" in res["comment"], "R11: comment must contain 'removal-only match'"
print("PASS: R11 removal-only match + R9 exclusion")

# 3. Non-trigger resources must NOT flag (bare *_policy, aws_lb_listener_certificate).
non_trigger_head = '''resource "aws_autoscaling_policy" "scale" {
  name = "cpu-target"
}

resource "aws_lb_listener_certificate" "cert" {
  listener_arn    = "arn:aws:elasticloadbalancing:us-west-2:123:listener/app/x/1/2"
  certificate_arn = "arn:aws:acm:us-west-2:123:certificate/abc"
}
'''
rc, res = run_case(
    "non_trigger_tf",
    {
        "mode": "diff",
        "enforce": True,
        "pr": base_pr(),
        "files": [
            {
                "filename": "shared/scaling.tf",
                "status": "modified",
                "patch": "@@ -1,3 +1,3 @@\n resource \"aws_autoscaling_policy\" \"scale\" {\n+  name = \"cpu-target\"\n }\n@@ -5,3 +5,3 @@\n resource \"aws_lb_listener_certificate\" \"cert\" {\n+  certificate_arn = \"arn:aws:acm:us-west-2:123:certificate/abc\"\n }\n",
            }
        ],
        "head_files": {"shared/scaling.tf": non_trigger_head},
        "team_members": TEAM,
    },
)
assert rc == 0 and res["flagged"] is False
print("PASS: non-trigger resources (aws_autoscaling_policy, aws_lb_listener_certificate) not flagged")

# 4. R5 + R7: Env file access & secret binding flagged without leaking secret values; image tag bump ignored.
env_base = json.dumps(
    {
        "service_secrets": {"api": {"DB_PASS": "SUPER_SECRET_OLD_VALUE_123"}},
        "service_hub_image_tag": "v1.0.0",
        "starrocks": {"buckets": {"ingest": {"external_writer_arns": ["arn:aws:iam::111:role/a"]}}},
    }
)
env_head = json.dumps(
    {
        "service_secrets": {
            "api": {"DB_PASS": "SUPER_SECRET_OLD_VALUE_123"},
            "worker": {"API_KEY": "TOP_SECRET_VALUE_SHOULD_NEVER_PRINT"},
        },
        "service_hub_image_tag": "v1.0.1",
        "starrocks": {
            "buckets": {
                "ingest": {
                    "external_writer_arns": ["arn:aws:iam::111:role/a", "arn:aws:iam::222:role/b"]
                }
            }
        },
    }
)
rc, res = run_case(
    "env_file_secret_and_access",
    {
        "mode": "diff",
        "enforce": False,
        "pr": base_pr(),
        "files": [{"filename": "dfxmachina/envs/core/prod/env.tfvars.json", "status": "modified", "patch": "@@ -1 +1 @@\n-a\n+b\n"}],
        "base_files": {"dfxmachina/envs/core/prod/env.tfvars.json": env_base},
        "head_files": {"dfxmachina/envs/core/prod/env.tfvars.json": env_head},
        "team_members": TEAM,
    },
)
assert res["flagged"] is True
triggers = {m["trigger"] for m in res["matches"]}
assert "Widens or weakens secret or key control" in triggers
assert "Widens access" in triggers
assert "TOP_SECRET_VALUE_SHOULD_NEVER_PRINT" not in res["comment"], "R7: secret value leaked!"
assert not any("image_tag" in m["signal"] for m in res["matches"]), "image_tag must not match"
print("PASS: R5 env-file access/secret bindings + R7 no value leakage + image_tag ignored")

# 5. Pure image-tag bump in env file must NOT flag.
rc, res = run_case(
    "env_image_bump_only",
    {
        "mode": "diff",
        "enforce": True,
        "pr": base_pr(),
        "files": [{"filename": "cloud/aws/admin/security/terraform.tfvars.json", "status": "modified", "patch": "@@ -1 +1 @@\n-a\n+b\n"}],
        "base_files": {"cloud/aws/admin/security/terraform.tfvars.json": json.dumps({"service_hub_image_tag": "v1"})},
        "head_files": {"cloud/aws/admin/security/terraform.tfvars.json": json.dumps({"service_hub_image_tag": "v2"})},
        "team_members": TEAM,
    },
)
assert rc == 0 and res["flagged"] is False
print("PASS: pure image tag bump in env file not flagged")

# 6. All remaining triggers: SOPS, OIDC id-token: write, S3 replication, K8s RBAC, security-monitors.
rc, res = run_case(
    "remaining_signals",
    {
        "mode": "diff",
        "enforce": False,
        "pr": base_pr(),
        "files": [
            {"filename": "shared/secrets/core/prod/app.enc.yaml", "status": "modified", "patch": "@@ -1 +1 @@\n-a\n+b\n"},
            {"filename": ".github/workflows/deploy.yml", "status": "modified", "patch": "@@ -1,2 +1,3 @@\n permissions:\n   contents: read\n+  id-token: write\n"},
            {"filename": "shared/s3.tf", "status": "modified", "patch": "@@ -1,3 +1,3 @@\n resource \"aws_s3_bucket_replication_configuration\" \"img\" {\n+  bucket = \"prod-img\"\n }\n"},
            {"filename": "k8s/rbac.yaml", "status": "added", "patch": "@@ -0,0 +1,3 @@\n+apiVersion: rbac.authorization.k8s.io/v1\n+kind: ClusterRoleBinding\n+metadata: {}\n"},
            {"filename": "security-monitors/new_alert.py", "status": "added", "patch": "@@ -0,0 +1 @@\n+enabled = True\n"},
            {"filename": "security-monitors/existing_alert.py", "status": "modified", "patch": "@@ -1 +1 @@\n-enabled = True\n+enabled = False\n"},
        ],
        "head_files": {
            ".github/workflows/deploy.yml": "permissions:\n  contents: read\n  id-token: write\n",
            "shared/s3.tf": 'resource "aws_s3_bucket_replication_configuration" "img" {\n  bucket = "prod-img"\n}\n',
            "k8s/rbac.yaml": "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {}\n",
        },
        "team_members": TEAM,
    },
)
triggers = {m["trigger"] for m in res["matches"]}
assert "Widens or weakens secret or key control" in triggers
assert "Changes authentication" in triggers
assert "Moves customer data" in triggers
assert "Widens access" in triggers
assert "Weakens security tooling" in triggers
assert not any(m["file"] == "security-monitors/new_alert.py" for m in res["matches"]), "new monitor must not flag"
print("PASS: SOPS, id-token: write, S3 customer data, K8s RBAC, security-monitors (new ignored, disable flagged)")

# 7. R22: Plan artifact matching (module version bump adding IAM vs clean version bump).
plan_iam = json.dumps(
    {
        "resource_changes": [
            {"type": "aws_iam_role_policy", "change": {"actions": ["update"]}},
            {"type": "aws_ecs_service", "change": {"actions": ["no-op"]}},
        ]
    }
)
plan_clean = json.dumps(
    {
        "resource_changes": [
            {"type": "aws_ecs_service", "change": {"actions": ["update"]}},
            {"type": "aws_iam_role_policy", "change": {"actions": ["no-op"]}},
        ]
    }
)
rc, res = run_case(
    "plan_iam_bump",
    {
        "mode": "diff",
        "enforce": False,
        "pr": base_pr(),
        "files": [{"filename": "shared/versions.tf", "status": "modified", "patch": "@@ -1 +1 @@\n-v1\n+v2\n"}],
        "head_files": {"shared/versions.tf": "locals {}\n"},
        "plan_files": {"shared-core-prod.json": plan_iam},
        "team_members": TEAM,
    },
)
assert res["flagged"] is True
assert any(m["signal"] == "aws_iam_role_policy" for m in res["matches"])

rc, res = run_case(
    "plan_clean_bump",
    {
        "mode": "diff",
        "enforce": True,
        "pr": base_pr(),
        "files": [{"filename": "shared/versions.tf", "status": "modified", "patch": "@@ -1 +1 @@\n-v1\n+v2\n"}],
        "head_files": {"shared/versions.tf": "locals {}\n"},
        "plan_files": {"shared-core-prod.json": plan_clean},
        "team_members": TEAM,
    },
)
assert rc == 0 and res["flagged"] is False
print("PASS: R22 plan artifact matching (IAM bump flagged, clean bump ignored)")

# 8. R8 + R15: Enforced review rules (no approval, self-approval, stale commit, changes requested, dismissed, valid approval + comment).
flagged_files = [{"filename": ".sops.yaml", "status": "modified", "patch": "@@ -1 +1 @@\n-a\n+b\n"}]

# 8a. No approval -> fails
rc, res = run_case("enf_none", {"mode": "diff", "enforce": True, "pr": base_pr(author="david-dso"), "files": flagged_files, "reviews": [], "team_members": TEAM})
assert rc == 1 and res["approval"]["approved"] is False

# 8b. Author self-approval -> rejected!
rc, res = run_case(
    "enf_self",
    {
        "mode": "diff",
        "enforce": True,
        "pr": base_pr(author="david-dso"),
        "files": flagged_files,
        "reviews": [{"id": 1, "state": "APPROVED", "commit_id": HEAD, "submitted_at": "2026-12-15T10:00:00Z", "user": {"login": "david-dso"}}],
        "team_members": TEAM,
    },
)
assert rc == 1 and res["approval"]["approved"] is False

# 8c. Non-team member approval -> rejected!
rc, res = run_case(
    "enf_non_team",
    {
        "mode": "diff",
        "enforce": True,
        "pr": base_pr(author="alice"),
        "files": flagged_files,
        "reviews": [{"id": 1, "state": "APPROVED", "commit_id": HEAD, "submitted_at": "2026-12-15T10:00:00Z", "user": {"login": "bob"}}],
        "team_members": TEAM,
    },
)
assert rc == 1 and res["approval"]["approved"] is False

# 8d. Stale commit approval -> rejected!
rc, res = run_case(
    "enf_stale",
    {
        "mode": "diff",
        "enforce": True,
        "pr": base_pr(author="alice"),
        "files": flagged_files,
        "reviews": [{"id": 1, "state": "APPROVED", "commit_id": OLD, "submitted_at": "2026-12-15T10:00:00Z", "user": {"login": "david-dso"}}],
        "team_members": TEAM,
    },
)
assert rc == 1 and res["approval"]["approved"] is False

# 8e. Approved then CHANGES_REQUESTED -> rejected!
rc, res = run_case(
    "enf_revoked",
    {
        "mode": "diff",
        "enforce": True,
        "pr": base_pr(author="alice"),
        "files": flagged_files,
        "reviews": [
            {"id": 1, "state": "APPROVED", "commit_id": HEAD, "submitted_at": "2026-12-15T10:00:00Z", "user": {"login": "david-dso"}},
            {"id": 2, "state": "CHANGES_REQUESTED", "commit_id": HEAD, "submitted_at": "2026-12-15T10:05:00Z", "user": {"login": "david-dso"}},
        ],
        "team_members": TEAM,
    },
)
assert rc == 1 and res["approval"]["approved"] is False

# 8f. Approved then follow-up COMMENTED -> still approved!
rc, res = run_case(
    "enf_approved_plus_comment",
    {
        "mode": "diff",
        "enforce": True,
        "pr": base_pr(author="david-dso"),
        "files": flagged_files,
        "reviews": [
            {"id": 1, "state": "APPROVED", "commit_id": HEAD, "submitted_at": "2026-12-15T10:00:00Z", "user": {"login": "michal-dso"}},
            {"id": 2, "state": "COMMENTED", "commit_id": HEAD, "submitted_at": "2026-12-15T10:05:00Z", "user": {"login": "michal-dso"}},
        ],
        "team_members": TEAM,
    },
)
assert rc == 0 and res["approval"]["approved"] is True and res["approval"]["approved_by"] == ["michal-dso"]
print("PASS: R8 + R15 enforced approval rules (self, non-team, stale, revoked, approved+comment)")

# 9. Bruce's app-repo stopgap: mode=template with spec0033, legacy, and auto formats.
spec_body_req = "## Security Impact Review\n- [ ] No DSO review needed.\n- [x] DSO review required. Trigger(s): changes authentication\n"
spec_body_no = "## Security Impact Review\n- [x] No DSO review needed. Exclusion: no trigger applies\n- [ ] DSO review required. Trigger(s): ___\n"
legacy_body_ticked = "## Security Impact Review\n- [x] Authentication / authorization\n- [ ] Logging / monitoring\n"
legacy_body_none = "## Security Impact Review\n- [ ] Authentication / authorization\n"

rc, res = run_case("tpl_spec_req", {"mode": "template", "template_format": "auto", "enforce": True, "pr": base_pr(body=spec_body_req), "team_members": TEAM})
assert rc == 1 and res["flagged"] is True and res["template_flagged"] is True

rc, res = run_case("tpl_spec_no", {"mode": "template", "template_format": "auto", "enforce": True, "pr": base_pr(body=spec_body_no), "team_members": TEAM})
assert rc == 0 and res["flagged"] is False

rc, res = run_case("tpl_legacy_ticked", {"mode": "template", "template_format": "auto", "enforce": True, "pr": base_pr(body=legacy_body_ticked), "team_members": TEAM})
assert rc == 1 and res["flagged"] is True and res["template"]["effective_format"] == "legacy"

rc, res = run_case("tpl_legacy_none", {"mode": "template", "template_format": "auto", "enforce": True, "pr": base_pr(body=legacy_body_none), "team_members": TEAM})
assert rc == 0 and res["flagged"] is False

# 10. App-repo auth_paths signal in mode=both.
rc, res = run_case(
    "app_auth_path",
    {
        "mode": "both",
        "template_format": "auto",
        "enforce": True,
        "auth_paths": "^src/auth/\n^middleware/session\\.ts$",
        "pr": base_pr(body=spec_body_no),
        "files": [{"filename": "src/auth/oidc.ts", "status": "modified", "patch": "@@ -1 +1 @@\n-a\n+b\n"}],
        "team_members": TEAM,
    },
)
assert rc == 1 and res["flagged"] is True and res["warn_mismatch"] is True
print("PASS: template stopgap (spec0033, legacy, auto) + app-repo auth_paths")

# 11. Regression tests: missing patch fallback, renamed sensitive files, quoted id-token, write-all, auto prose guard.
rc, res = run_case(
    "missing_patch_fallback",
    {
        "mode": "diff",
        "enforce": True,
        "pr": base_pr(),
        "files": [{"filename": "shared/iam.tf", "status": "modified"}],  # patch omitted (large diff)
        "base_files": {"shared/iam.tf": 'data "aws_iam_policy_document" "app" {\n  statement {\n    actions = ["s3:GetObject"]\n  }\n}\n'},
        "head_files": {"shared/iam.tf": 'data "aws_iam_policy_document" "app" {\n  statement {\n    actions = ["s3:GetObject", "s3:PutObject"]\n  }\n}\n'},
        "team_members": TEAM,
    },
)
assert rc == 1 and res["flagged"] is True

rc, res = run_case(
    "renamed_sops_and_auth",
    {
        "mode": "diff",
        "enforce": True,
        "auth_paths": "^src/auth/",
        "pr": base_pr(),
        "files": [
            {"filename": "docs/moved.yaml", "previous_filename": "shared/secrets/app.enc.yaml", "status": "renamed"},
            {"filename": "src/other/file.ts", "previous_filename": "src/auth/login.ts", "status": "renamed"},
        ],
        "team_members": TEAM,
    },
)
assert rc == 1 and res["flagged"] is True
assert any(m["file"] == "shared/secrets/app.enc.yaml" for m in res["matches"])
assert any(m["file"] == "src/auth/login.ts" for m in res["matches"])

rc, res = run_case(
    "workflow_quoted_and_write_all",
    {
        "mode": "diff",
        "enforce": False,
        "pr": base_pr(),
        "files": [
            {"filename": ".github/workflows/a.yml", "status": "added"},
            {"filename": ".github/workflows/b.yml", "status": "added"},
        ],
        "head_files": {
            ".github/workflows/a.yml": 'permissions:\n  id-token: "write"\n',
            ".github/workflows/b.yml": "permissions: write-all\n",
        },
        "team_members": TEAM,
    },
)
assert res["flagged"] is True
sigs = {m["signal"] for m in res["matches"]}
assert "id-token: write" in sigs and "permissions: write-all" in sigs

legacy_with_prose = (
    "## Security Impact Review\n"
    "- [x] Authentication / authorization\n"
    "**Conclusion:** I thought No DSO review needed but checking auth box.\n"
)
rc, res = run_case(
    "auto_ignores_prose",
    {"mode": "template", "template_format": "auto", "enforce": True, "pr": base_pr(body=legacy_with_prose), "team_members": TEAM},
)
assert rc == 1 and res["flagged"] is True and res["template"]["effective_format"] == "legacy"
print("PASS: missing patch fallback, renamed files, quoted id-token, write-all, auto prose guard")

# 12. Parser parity with pr-template-check (#6): ### subheading inside ## section, ### heading, 2-space bullet.
sub_body = (
    "## Security Impact Review\n"
    "### Choice\n"
    "- [x] DSO review required. Trigger(s): widens access\n"
    "## Rollback Approach\n"
    "Revert.\n"
)
h3_body = "### Security Impact Review\n- [x] DSO review required. Trigger(s): widens access\n"
two_sp_body = "## Security Impact Review\n-  [x] DSO review required. Trigger(s): widens access\n"
for cname, cbody in [("sub_h3", sub_body), ("heading_h3", h3_body), ("two_spaces", two_sp_body)]:
    rc, res = run_case(
        f"parity_{cname}",
        {"mode": "template", "template_format": "auto", "enforce": True, "pr": base_pr(body=cbody), "team_members": TEAM},
    )
    assert rc == 1 and res["flagged"] is True and res["template_flagged"] is True, f"parity failed for {cname}"
print("PASS: section and bullet parser parity with pr-template-check (#6)")

print("ALL DSO REVIEW TESTS PASSED")
PYEOF
