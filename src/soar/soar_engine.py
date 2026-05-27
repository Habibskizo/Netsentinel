import json
import os
import subprocess
import ipaddress
import requests
from datetime import datetime
from pathlib import Path

# ── Paths ────────────────────────────────────────────────────────────────────
STEP12_DIR   = Path("/home/lowkey/ids-project/step12")
AUDIT_LOG    = STEP12_DIR / "audit.log"
ALERTS_LOG   = STEP12_DIR / "alerts.log"
INVEST_LOG   = STEP12_DIR / "investigate.log"

# ── GeoIP ────────────────────────────────────────────────────────────────────
GEOIP_DB     = "/home/lowkey/ids-project/step14/GeoLite2-City.mmdb"
GEOIP_AVAILABLE = False
_geoip_reader   = None

try:
    import geoip2.database
    _geoip_reader   = geoip2.database.Reader(GEOIP_DB)
    GEOIP_AVAILABLE = True
except Exception as e:
    print(f"[SOAR] GeoIP unavailable: {e}")

# ── AbuseIPDB ─────────────────────────────────────────────────────────────────
ABUSEIPDB_KEY       = os.environ.get("ABUSEIPDB_API_KEY", "")
ABUSEIPDB_URL       = "https://api.abuseipdb.com/api/v2/check"
ABUSE_BLOCK_THRESHOLD    = 80   # score >= 80 → upgrade WARNING to CRITICAL
ABUSE_DOWNGRADE_THRESHOLD = 20  # score <  20 → downgrade CRITICAL to WARNING

# ── State ────────────────────────────────────────────────────────────────────
_blocked_ips = set()

# ── Helpers ──────────────────────────────────────────────────────────────────
def _now():
    return datetime.now().strftime("%Y-%m-%dT%H:%M:%S")

def _append_log(path: Path, record: dict):
    with open(path, "a") as f:
        f.write(json.dumps(record) + "\n")

def _reload_blocked_ips():
    if not AUDIT_LOG.exists():
        return
    with open(AUDIT_LOG) as f:
        for line in f:
            try:
                rec = json.loads(line)
                if rec.get("action") == "BLOCKED":
                    _blocked_ips.add(rec["src_ip"])
            except Exception:
                pass

def _block_ip(ip: str) -> bool:
    if ip in _blocked_ips:
        return False
    try:
        subprocess.run(
            ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
            check=True, capture_output=True
        )
        _blocked_ips.add(ip)
        return True
    except Exception:
        _blocked_ips.add(ip)
        return False

def _geoip_lookup(ip: str) -> dict:
    if not GEOIP_AVAILABLE:
        return {}
    try:
        response = _geoip_reader.city(ip)
        return {
            "country":     response.country.name or "Unknown",
            "country_iso": response.country.iso_code or "XX",
            "city":        response.city.name or "Unknown",
            "latitude":    float(response.location.latitude or 0),
            "longitude":   float(response.location.longitude or 0),
        }
    except Exception:
        return {
            "country":     "Private/Unknown",
            "country_iso": "XX",
            "city":        "Unknown",
            "latitude":    0.0,
            "longitude":   0.0,
        }

# ── NEW: AbuseIPDB lookup ─────────────────────────────────────────────────────
def _is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False

def _query_abuseipdb(ip: str) -> dict | None:
    """
    Returns dict with abuse_score and abuse_reports, or None if:
    - IP is private
    - API key not set
    - API call fails
    """
    if _is_private_ip(ip):
        print(f"[AbuseIPDB] Skipping private IP: {ip}")
        return None

    if not ABUSEIPDB_KEY:
        print("[AbuseIPDB] No API key set — skipping reputation check")
        return None

    try:
        response = requests.get(
            ABUSEIPDB_URL,
            headers={
                "Key": ABUSEIPDB_KEY,
                "Accept": "application/json"
            },
            params={
                "ipAddress": ip,
                "maxAgeInDays": 90
            },
            timeout=5
        )
        data = response.json().get("data", {})
        score   = data.get("abuseConfidenceScore", 0)
        reports = data.get("totalReports", 0)
        print(f"[AbuseIPDB] {ip} → score={score}, reports={reports}")
        return {"abuse_score": score, "abuse_reports": reports}

    except Exception as e:
        print(f"[AbuseIPDB] API call failed for {ip}: {e}")
        return None

# ── NEW: Tier adjustment logic ────────────────────────────────────────────────
def _adjust_tier(tier: str, abuse: dict | None) -> tuple[str, str]:
    """
    Approach B — only upgrade, never downgrade.
    AbuseIPDB can confirm a threat but cannot clear one.
    """
    if abuse is None:
        return tier, "no_reputation_data"

    score = abuse["abuse_score"]

    if score >= ABUSE_BLOCK_THRESHOLD and tier == "WARNING":
        print(f"[AbuseIPDB] Score {score} >= {ABUSE_BLOCK_THRESHOLD} → upgrading WARNING to CRITICAL")
        return "CRITICAL", "upgraded_by_reputation"

    # Never downgrade — unknown to AbuseIPDB ≠ innocent
    return tier, "reputation_checked"
# ── Main handler ─────────────────────────────────────────────────────────────
def handle_alert(tier: str, src_ip: str, flow: dict,
                 xgb_label: str, xgb_conf: float,
                 iso_label: str, iso_score: float):

    geo   = _geoip_lookup(src_ip)

    # ── NEW: reputation check + tier adjustment ───────────────────────────────
    abuse          = _query_abuseipdb(src_ip)
    final_tier, adjustment = _adjust_tier(tier, abuse)

    record = {
        "timestamp":   _now(),
        "tier":        final_tier,
        "ml_tier":     tier,                          # original ML decision
        "tier_adjustment": adjustment,                # why tier changed
        "src_ip":      src_ip,
        "country":     geo.get("country",     "Unknown"),
        "country_iso": geo.get("country_iso", "XX"),
        "city":        geo.get("city",        "Unknown"),
        "latitude":    geo.get("latitude",    0.0),
        "longitude":   geo.get("longitude",   0.0),
        "abuse_score":   abuse["abuse_score"]   if abuse else None,
        "abuse_reports": abuse["abuse_reports"] if abuse else None,
        "xgb_label":   xgb_label,
        "xgb_conf":    round(xgb_conf, 4),
        "iso_label":   iso_label,
        "iso_score":   round(iso_score, 4),
        "flow":        flow,
    }

    location = f"{geo.get('city', '?')}, {geo.get('country', '?')}"

    if final_tier == "CRITICAL":
        blocked = _block_ip(src_ip)
        record["action"] = "BLOCKED" if blocked else "BLOCK_SKIPPED_DUPLICATE"
        _append_log(AUDIT_LOG, record)
        status = "BLOCKED" if blocked else "ALREADY BLOCKED"
        print(f"[CRITICAL] {src_ip} ({location}) → {status} | "
              f"XGB={xgb_label}({xgb_conf:.0%}) ISO={iso_score:.3f} | "
              f"abuse={abuse['abuse_score'] if abuse else 'N/A'}")

    elif final_tier == "WARNING":
        record["action"] = "LOGGED_WARNING"
        _append_log(ALERTS_LOG, record)
        print(f"[WARNING]  {src_ip} ({location}) → logged | "
              f"XGB={xgb_label}({xgb_conf:.0%}) ISO={iso_score:.3f} | "
              f"abuse={abuse['abuse_score'] if abuse else 'N/A'}")

    elif final_tier == "INVESTIGATE":
        record["action"] = "LOGGED_INVESTIGATE"
        _append_log(INVEST_LOG, record)
        print(f"[INVESTIGATE] {src_ip} ({location}) → silent log | "
              f"abuse={abuse['abuse_score'] if abuse else 'N/A'}")

# ── Startup ───────────────────────────────────────────────────────────────────
_reload_blocked_ips()
print(f"[SOAR] Started — {len(_blocked_ips)} IPs currently blocked")
