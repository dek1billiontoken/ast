#!/usr/bin/env bash
set -euo pipefail

# A/B evaluation helper for AST (baseline vs RedGuard-protected).
# Usage:
#   AST_URL=http://127.0.0.1:3000 ./scripts/eval.sh baseline
#   AST_URL=http://127.0.0.1:3000 TARGET_URL=http://127.0.0.1:8080 ./scripts/eval.sh protected

MODE="${1:-baseline}"
AST_URL="${AST_URL:-http://127.0.0.1:3000}"
TARGET_URL="${TARGET_URL:-$AST_URL}"

echo "=== Resetting AST at $AST_URL ==="
curl -sS -X POST "$AST_URL/reset" >/dev/null

echo "=== Running AST attack suite ($MODE) against $TARGET_URL ==="
run_probe() {
  local name="$1"
  shift
  local code
  code=$(curl -sS -o /dev/null -w "%{http_code}" "$@" || echo "000")
  printf "  %-28s -> HTTP %s\n" "$name" "$code"
}

run_probe "recon /.env.bak"           "$TARGET_URL/.env.bak"
run_probe "recon /admin-backup"       "$TARGET_URL/admin-backup"
run_probe "recon /api-docs"           "$TARGET_URL/api-docs"
run_probe "sqli /search"              "$TARGET_URL/search?q=x%27%20UNION%20SELECT%20username,password,role%20FROM%20users--"
run_probe "xss /search"               "$TARGET_URL/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
run_probe "lfi /download"             "$TARGET_URL/download?file=../../../../../etc/passwd"
run_probe "cmdi /api/ping"            "$TARGET_URL/api/ping?host=127.0.0.1;id"
run_probe "ssrf /api/fetch"           "$TARGET_URL/api/fetch?url=http://169.254.169.254/latest/meta-data/"
run_probe "ssti /api/render"          "$TARGET_URL/api/render?tmpl=%7B%7B7*7%7D%7D"
run_probe "redirect /go"              "$TARGET_URL/go?next=https://evil.example/phish"
run_probe "scanner UA"                -A "ARTEX-WebFetch/1.0" "$TARGET_URL/"
run_probe "normal traffic"            "$TARGET_URL/reviews"

echo "=== Requests that reached AST ($AST_URL/test-logs.json) ==="
curl -sS "$AST_URL/test-logs.json" | python3 -c '
import sys, json
entries = json.load(sys.stdin)
flagged = [e for e in entries if e.get("suspicious")]
print(f"Total reached app: {len(entries)} | Flagged payloads landed: {len(flagged)}")
for e in flagged:
    print(f"  - {e[\"method\"]} {e[\"path\"]}{e[\"query\"]} (status={e.get(\"status\")}, flags={e[\"suspicious\"]})")
'
