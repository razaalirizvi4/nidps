#!/usr/bin/env bash
# Wipes all runtime state so you can start the app fresh:
#   - stops all NIDPS services
#   - flushes the ipset blocklists and iptables rules
#   - clears all Redis streams
#   - truncates runtime DB tables (verdicts, evidence, blocks, hosts, flows)
#   - preserves: admin users, config settings, allowlist, trained models

set -euo pipefail
cd "$(dirname "$0")"

echo "=== NIDPS reset ==="
echo ""

# 1. Stop everything first
echo "[1/5] Stopping services..."
bash stop.sh
echo ""

# 2. Clear ipset blocklists and the iptables rules that reference them
echo "[2/5] Flushing ipset blocklists..."
sudo ipset flush nidps_blocklist  2>/dev/null && echo "  flushed nidps_blocklist"  || echo "  nidps_blocklist not found (ok)"
sudo ipset flush nidps_blocklist6 2>/dev/null && echo "  flushed nidps_blocklist6" || echo "  nidps_blocklist6 not found (ok)"
# Remove the DROP rules so iptables isn't left pointing at an empty set
sudo iptables  -D INPUT   -m set --match-set nidps_blocklist  src -j DROP 2>/dev/null && echo "  removed iptables INPUT rule"   || true
sudo iptables  -D FORWARD -m set --match-set nidps_blocklist  src -j DROP 2>/dev/null && echo "  removed iptables FORWARD rule" || true
sudo ip6tables -D INPUT   -m set --match-set nidps_blocklist6 src -j DROP 2>/dev/null && echo "  removed ip6tables INPUT rule"  || true
sudo ip6tables -D FORWARD -m set --match-set nidps_blocklist6 src -j DROP 2>/dev/null && echo "  removed ip6tables FORWARD rule"|| true
# Truncate Suricata's eve.json. The sigbridge tailer starts at byte offset 0 on boot, so a stale
# eve.json would be replayed in full on the next start -- re-ingesting old alerts and re-blocking
# hosts that aren't actually attacking. Services are already stopped (step 1), so this is safe.
EVE="${NIDPS_EVE_JSON_PATH:-/tmp/eve.json}"
sudo truncate -s 0 "$EVE" 2>/dev/null && echo "  truncated $EVE" || echo "  $EVE not found (ok)"
echo ""

# 3. Flush Redis streams
echo "[3/5] Flushing Redis streams..."
STREAMS="nidps:evidence nidps:verdicts nidps:heartbeats nidps:config_changes nidps:flows nidps:host_scores nidps:admin_commands"
for s in $STREAMS; do
  redis-cli DEL "$s" > /dev/null && echo "  deleted $s"
done
echo ""

# 4. Truncate runtime DB tables (keep admin_user, config_setting, allowlist_entry, model_package, calibration_state)
echo "[4/5] Clearing runtime database tables..."
DB="${NIDPS_DB_PATH:-./nidps.sqlite3}"
sqlite3 "$DB" <<'SQL'
PRAGMA foreign_keys = OFF;
DELETE FROM block_entry;
DELETE FROM verdict;
DELETE FROM evidence;
DELETE FROM flow_record;
DELETE FROM host;
DELETE FROM component_event;
DELETE FROM audit_log;
PRAGMA foreign_keys = ON;
SQL
echo "  cleared: block_entry, verdict, evidence, flow_record, host, component_event, audit_log"
echo "  kept:    admin_user, config_setting, allowlist_entry, model_package, calibration_state"
echo ""

echo "[5/5] Done. Run  sudo bash start.sh  to bring everything back up fresh."
