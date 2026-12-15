#!/usr/bin/env bash
set -euo pipefail

# Fixture tests for .github/workflows/pr-template-check.yml (SPEC-0033 R3 & R4
# plus existing Jira, Risk Rank, and Rollback validation).

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKFLOW="${REPO_ROOT}/.github/workflows/pr-template-check.yml"
TEMPLATE="${REPO_ROOT}/.github/pull_request_template.md"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

SCRIPT_PATH="${TMP_DIR}/validate.sh"

# Extract the exact run script from pr-template-check.yml.
python3 - "$WORKFLOW" "$SCRIPT_PATH" <<'PYEOF'
import sys, yaml
doc = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
script = doc["jobs"]["validate"]["steps"][0]["run"]
open(sys.argv[2], "w", encoding="utf-8").write(script)
PYEOF

bash -n "$SCRIPT_PATH"

run_case() {
  local name="$1" expected_rc="$2" body="$3"
  local summary="${TMP_DIR}/${name}.summary"
  local out rc
  : > "$summary"
  set +e
  out="$(PR_BODY="$body" TEMPLATE_URL="https://example.invalid/template" GITHUB_STEP_SUMMARY="$summary" bash "$SCRIPT_PATH" 2>&1)"
  rc=$?
  set -e
  if [[ "$rc" -ne "$expected_rc" ]]; then
    echo "FAIL: ${name} (expected rc=${expected_rc}, got rc=${rc})" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  echo "PASS: ${name} (rc=${rc})"
}

BASE_HEAD="## Jira Ticket
Linked work item: INS-4925

## Risk Rank
- [x] Minimal risk
- [ ] More-than-minimal risk"

# 1. Valid: No DSO review needed with "no trigger applies"
run_case "valid_no_dso_no_trigger" 0 "${BASE_HEAD}

## Security Impact Review
- [x] No DSO review needed. Exclusion that applies, or \"no trigger applies\": no trigger applies
- [ ] DSO review required. Trigger(s): ___"

# 2. Valid: No DSO review needed with named exclusion
run_case "valid_no_dso_exclusion" 0 "${BASE_HEAD}

## Security Impact Review
- [x] No DSO review needed. Exclusion that applies, or \"no trigger applies\": version and image tag bump
- [ ] DSO review required. Trigger(s): ___"

# 3. Valid: DSO review required with named trigger containing a colon (s3:PutObject)
run_case "valid_dso_required_with_colon" 0 "${BASE_HEAD}

## Security Impact Review
- [ ] No DSO review needed. Exclusion that applies, or \"no trigger applies\": ___
- [x] DSO review required. Trigger(s): widens access in production (adds s3:PutObject)"

# 4. Invalid (R3): neither choice checked
run_case "invalid_neither_checked" 1 "${BASE_HEAD}

## Security Impact Review
- [ ] No DSO review needed. Exclusion that applies, or \"no trigger applies\": ___
- [ ] DSO review required. Trigger(s): ___"

# 5. Invalid (R3): both choices checked
run_case "invalid_both_checked" 1 "${BASE_HEAD}

## Security Impact Review
- [x] No DSO review needed. Exclusion that applies, or \"no trigger applies\": no trigger applies
- [x] DSO review required. Trigger(s): widens access"

# 6. Invalid (R3): No DSO review needed with placeholder ___
run_case "invalid_no_dso_placeholder" 1 "${BASE_HEAD}

## Security Impact Review
- [x] No DSO review needed. Exclusion that applies, or \"no trigger applies\": ___
- [ ] DSO review required. Trigger(s): ___"

# 7. Invalid (R3): No DSO review needed blank after colon
run_case "invalid_no_dso_blank" 1 "${BASE_HEAD}

## Security Impact Review
- [x] No DSO review needed. Exclusion that applies, or \"no trigger applies\":   "

# 8. Invalid (R4): DSO review required with placeholder ___
run_case "invalid_dso_req_placeholder" 1 "${BASE_HEAD}

## Security Impact Review
- [ ] No DSO review needed. Exclusion that applies, or \"no trigger applies\": ___
- [x] DSO review required. Trigger(s): ___"

# 9. Invalid (R4): DSO review required blank after colon
run_case "invalid_dso_req_blank" 1 "${BASE_HEAD}

## Security Impact Review
- [x] DSO review required. Trigger(s):"

# 10. Invalid: duplicate Security Impact Review heading
run_case "invalid_duplicate_security_heading" 1 "${BASE_HEAD}

## Security Impact Review
- [x] No DSO review needed. Exclusion that applies, or \"no trigger applies\": no trigger applies

## Security Impact Review
- [x] DSO review required. Trigger(s): widens access"

# 11. Invalid: Security choice only inside fenced code block must not pass
run_case "invalid_fenced_choice" 1 "${BASE_HEAD}

## Security Impact Review
\`\`\`markdown
- [x] No DSO review needed. Exclusion that applies, or \"no trigger applies\": no trigger applies
\`\`\`"

# 12. Unfilled org template itself must fail (blank Jira, Risk Rank, Security choice)
run_case "invalid_unfilled_template" 1 "$(cat "$TEMPLATE")"

# 13. Invalid (Finding 1): non-answers (none, N/A, em dash, n/a) must fail
EM_DASH="$(printf '\xe2\x80\x94')"
run_case "invalid_dso_req_none" 1 "${BASE_HEAD}

## Security Impact Review
- [x] DSO review required. Trigger(s): none"

run_case "invalid_dso_req_na" 1 "${BASE_HEAD}

## Security Impact Review
- [x] DSO review required. Trigger(s): N/A"

run_case "invalid_dso_req_em_dash" 1 "${BASE_HEAD}

## Security Impact Review
- [x] DSO review required. Trigger(s): ${EM_DASH}"

run_case "invalid_no_dso_na" 1 "${BASE_HEAD}

## Security Impact Review
- [x] No DSO review needed. Exclusion that applies, or \"no trigger applies\": n/a"

# 14. Parity with #5 (Finding 2): ### subheading inside ##, ### heading, 2 spaces after -
run_case "valid_h3_subheading_inside_h2" 0 "${BASE_HEAD}

## Security Impact Review
### Choice
- [x] DSO review required. Trigger(s): widens access"

run_case "valid_h3_security_heading" 0 "${BASE_HEAD}

### Security Impact Review
- [x] DSO review required. Trigger(s): widens access"

run_case "valid_two_spaces_after_bullet" 0 "${BASE_HEAD}

## Security Impact Review
-  [x] DSO review required. Trigger(s): widens access"

# 15. Wrong-level heading (####) must fail
run_case "invalid_h4_security_heading" 1 "${BASE_HEAD}

#### Security Impact Review
- [x] No DSO review needed. Exclusion that applies, or \"no trigger applies\": no trigger applies"

# 16. CRLF line endings (valid and invalid)
CRLF_VALID="$(printf '## Jira Ticket\r\nLinked work item: INS-4925\r\n\r\n## Risk Rank\r\n- [x] Minimal risk\r\n\r\n## Security Impact Review\r\n- [x] No DSO review needed. Exclusion that applies, or "no trigger applies": no trigger applies\r\n')"
CRLF_INVALID="$(printf '## Jira Ticket\r\nLinked work item: INS-4925\r\n\r\n## Risk Rank\r\n- [x] Minimal risk\r\n\r\n## Security Impact Review\r\n- [x] DSO review required. Trigger(s): ___\r\n')"
run_case "valid_crlf_no_dso" 0 "$CRLF_VALID"
run_case "invalid_crlf_dso_placeholder" 1 "$CRLF_INVALID"

# 17. Verify template contains SPEC-0033 R1/R2 required headings and rules
python3 - "$TEMPLATE" <<'PYEOF'
import sys
txt = open(sys.argv[1], encoding="utf-8").read()
assert txt.isascii(), "pull_request_template.md must be ASCII only"
for phrase in [
    "No DSO review needed. Exclusion that applies, or \"no trigger applies\": ___",
    "DSO review required. Trigger(s): ___",
    "**Defined terms**",
    "**Triggers.**",
    "**Exclusions.**",
    "**Examples.**",
    "**Rules**",
    "A trigger wins over an exclusion.",
]:
    assert phrase in txt, f"Missing required SPEC-0033 phrase in template: {phrase}"
print("PASS: template contains all SPEC-0033 R1/R2 sections and is ASCII only")
PYEOF

echo "ALL PR TEMPLATE CHECK TESTS PASSED"
