# http-honeypot.py - FIXED (fast metrics + live recent feed + safe log tailing + threaded Flask)

from flask import Flask, request, render_template, jsonify, Response
import os, sys, json, datetime, time, threading
from collections import deque

# ---- Paths / imports ----
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.append(PROJECT_ROOT)

from honeypots.common_logging import get_logger

try:
    from autoblocker.firewall import block_ip, register_attempt, is_blocked
except Exception:
    def block_ip(ip): 
        pass
    def register_attempt(ip): 
        return 0
    def is_blocked(ip): 
        return False

logger = get_logger("http-honeypot", "http-honeypot.log")

TEMPLATE_DIR = os.path.join(PROJECT_ROOT, "templates")
STATIC_DIR   = os.path.join(PROJECT_ROOT, "static")
LOG_DIR      = os.path.join(PROJECT_ROOT, "logs")
os.makedirs(LOG_DIR, exist_ok=True)

SSH_JSON_LOG   = os.path.join(LOG_DIR, "cowrie-lite.json")
HTTP_JSON_LOG  = os.path.join(LOG_DIR, "http-honeypot.json")
SSH_TEXT_LOG   = os.path.join(LOG_DIR, "cowrie-lite.log")
HTTP_TEXT_LOG  = os.path.join(LOG_DIR, "http-honeypot.log")

# ---- Config ----
PORT = 8080
TAIL_LINES_DASHBOARD = 200
TAIL_LINES_LOGVIEW   = 500
METRICS_TAIL_LINES   = 3000
METRICS_REFRESH_SEC  = 3
EXPORT_MAX_ITEMS     = 5000

# Avoid blocking yourself while testing
DO_NOT_BLOCK_IPS = {"127.0.0.1", "::1"}

app = Flask(
    __name__,
    template_folder=TEMPLATE_DIR,
    static_folder=STATIC_DIR
)

# -------------------------
# Helpers (FAST + SAFE)
# -------------------------
def tail_json_objects(path: str, max_lines: int):
    """Read only the last max_lines lines and parse JSON per line."""
    items = []
    if not os.path.exists(path):
        return items
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in deque(f, maxlen=max_lines):
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except Exception:
                    continue
    except Exception:
        logger.exception("Failed reading %s", path)
    return items

def tail_text(path: str, max_lines: int):
    if not os.path.exists(path):
        return ""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return "".join(deque(f, maxlen=max_lines))
    except Exception:
        logger.exception("Failed reading %s", path)
        return ""

def parse_iso_time(t_str: str):
    """Parse ISO time, support trailing Z, return timezone-aware UTC datetime or None."""
    if not t_str:
        return None
    try:
        if t_str.endswith("Z"):
            dt = datetime.datetime.fromisoformat(t_str.replace("Z", "+00:00"))
        else:
            dt = datetime.datetime.fromisoformat(t_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        else:
            dt = dt.astimezone(datetime.timezone.utc)
        return dt
    except Exception:
        return None

def last_minute_count_from_json(path: str, max_lines: int):
    now = datetime.datetime.now(datetime.timezone.utc)
    cnt = 0
    for obj in tail_json_objects(path, max_lines):
        dt = parse_iso_time(obj.get("time"))
        if not dt:
            continue
        if (now - dt).total_seconds() < 60:
            cnt += 1
    return cnt

# -------------------------
# Metrics cache (prevents hangs)
# -------------------------
_metrics_cache = {"ssh_last_min": 0, "http_last_min": 0, "updated": 0}
_metrics_lock = threading.Lock()

def metrics_worker():
    """Background thread: compute metrics periodically so /api/metrics is instant."""
    while True:
        try:
            ssh_c = last_minute_count_from_json(SSH_JSON_LOG, METRICS_TAIL_LINES)
            http_c = last_minute_count_from_json(HTTP_JSON_LOG, METRICS_TAIL_LINES)
            with _metrics_lock:
                _metrics_cache["ssh_last_min"] = ssh_c
                _metrics_cache["http_last_min"] = http_c
                _metrics_cache["updated"] = int(time.time())
        except Exception:
            logger.exception("metrics_worker failed")
        time.sleep(METRICS_REFRESH_SEC)

threading.Thread(target=metrics_worker, daemon=True).start()

# -------------------------
# Honeypot endpoint (attack surface)
# -------------------------
@app.route("/", methods=["GET", "POST", "PUT", "DELETE"])
def trap_root():
    ip = request.remote_addr or "unknown"

    if is_blocked(ip):
        return ("Unauthorized", 401)

    body = request.get_data(as_text=True) or ""
    headers = dict(request.headers)
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()

    logger.info(
        "HTTP %s from %s path=%s headers=%s body=%s",
        request.method, ip, request.path, headers, body
    )

    entry = {
        "time": now,
        "src": ip,
        "service": "http",
        "method": request.method,
        "path": request.path,
        "headers": headers,
        "body": body
    }

    # append JSON line
    try:
        with open(HTTP_JSON_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception:
        logger.exception("Failed writing %s", HTTP_JSON_LOG)

    # block heuristic (skip localhost so you don’t self-block during tests)
    if ip not in DO_NOT_BLOCK_IPS:
        attempts = register_attempt(ip)
        if (
            "password" in body.lower()
            or "username" in body.lower()
            or len(request.args) > 5
            or attempts > 5
        ):
            logger.warning("Suspicious HTTP activity from %s -> blocking", ip)
            try:
                block_ip(ip)
            except Exception:
                logger.exception("block_ip failed")

    return ("Unauthorized", 401)

# -------------------------
# Dashboard
# -------------------------
@app.route("/dashboard")
def dashboard():
    ssh_items = tail_json_objects(SSH_JSON_LOG, TAIL_LINES_DASHBOARD)
    http_items = tail_json_objects(HTTP_JSON_LOG, TAIL_LINES_DASHBOARD)

    total_ssh = len(ssh_items)
    total_http = len(http_items)

    recent_ssh = list(reversed(ssh_items[-50:]))
    recent_http = list(reversed(http_items[-50:]))

    return render_template(
        "dashboard.html",
        total_ssh=total_ssh,
        total_http=total_http,
        recent_ssh=recent_ssh,
        recent_http=recent_http
    )

# -------------------------
# Metrics API (FAST)
# -------------------------
@app.route("/api/metrics")
def metrics():
    with _metrics_lock:
        return jsonify({
            "ssh_last_min": _metrics_cache["ssh_last_min"],
            "http_last_min": _metrics_cache["http_last_min"],
            "updated": _metrics_cache["updated"]
        })

# -------------------------
# Recent Feed API (THIS FIXES "Feed: OFF")
# -------------------------
@app.route("/api/recent")
def api_recent():
    ssh_items = tail_json_objects(SSH_JSON_LOG, 80)
    http_items = tail_json_objects(HTTP_JSON_LOG, 80)

    return jsonify({
        "ssh": list(reversed(ssh_items[-20:])),
        "http": list(reversed(http_items[-20:]))
    })

# -------------------------
# Log viewers
# -------------------------
@app.route("/logs/ssh")
def logs_ssh():
    return Response(tail_text(SSH_TEXT_LOG, TAIL_LINES_LOGVIEW), mimetype="text/plain")

@app.route("/logs/http")
def logs_http():
    return Response(tail_text(HTTP_TEXT_LOG, TAIL_LINES_LOGVIEW), mimetype="text/plain")

# -------------------------
# Export JSON (limited)
# -------------------------
@app.route("/export/json")
def export_json():
    ssh_items = tail_json_objects(SSH_JSON_LOG, EXPORT_MAX_ITEMS)
    http_items = tail_json_objects(HTTP_JSON_LOG, EXPORT_MAX_ITEMS)

    out = {
        "ssh": ssh_items,
        "http": http_items,
        "exported_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
    }
    return Response(json.dumps(out), mimetype="application/json")

# -------------------------
# Run
# -------------------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT, threaded=True, use_reloader=False)
