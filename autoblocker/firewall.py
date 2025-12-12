# firewall.py - improved autoblocker with threshold and persistent blocklist
import shutil, subprocess, logging, os, json, time, threading
logger = logging.getLogger('autoblocker')
if not logger.handlers:
    ch = logging.StreamHandler()
    ch.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
    logger.addHandler(ch)
logger.setLevel(logging.INFO)

BLOCKLIST_FILE = os.path.abspath(os.path.normpath(os.path.join(os.path.dirname(__file__), '..', 'logs', 'blocked.json')))
ATTEMPT_WINDOW = 300  # seconds
ATTEMPT_THRESHOLD = 5

_attempts = {}  # ip -> [timestamps]
_blocked = set()
_state_lock = threading.Lock()
if os.path.exists(BLOCKLIST_FILE):
    try:
        with open(BLOCKLIST_FILE, 'r') as f:
            data = json.load(f)
            if isinstance(data, (list, tuple)):
                _blocked = set(data)
            else:
                logger.warning('blocked.json found but does not contain a list; ignoring')
    except Exception:
        logger.exception('failed to load blocklist; starting fresh')
        _blocked = set()

def save_blocklist():
    try:
        # ensure parent dir exists
        d = os.path.dirname(BLOCKLIST_FILE)
        os.makedirs(d, exist_ok=True)
        with _state_lock:
            with open(BLOCKLIST_FILE, 'w') as f:
                json.dump(list(_blocked), f)
    except Exception:
        logger.exception('failed save blocklist')

def has_ufw():
    return shutil.which('ufw') is not None

def block_ip(ip):
    with _state_lock:
        if ip in _blocked:
            return
        logger.info('Blocking IP %s', ip)
        _blocked.add(ip)
        save_blocklist()
    try:
        if has_ufw():
            subprocess.run(['ufw', 'deny', 'from', ip, 'to', 'any'], check=False)
        else:
            subprocess.run(['iptables', '-I', 'INPUT', '1', '-s', ip, '-j', 'DROP'], check=False)
    except Exception:
        logger.exception('failed to apply block')

def is_blocked(ip):
    with _state_lock:
        return ip in _blocked

def register_attempt(ip):
    now = time.time()
    with _state_lock:
        arr = _attempts.get(ip, [])
        # remove old entries
        arr = [t for t in arr if now - t < ATTEMPT_WINDOW]
        arr.append(now)
        _attempts[ip] = arr
        logger.debug('attempts for %s = %s', ip, len(arr))
        if len(arr) >= ATTEMPT_THRESHOLD:
            try:
                # call block_ip without holding lock to avoid re-entrancy issues
                pass
            except Exception:
                logger.exception('block failed')
    # perform block outside lock
    if len(_attempts.get(ip, [])) >= ATTEMPT_THRESHOLD:
        try:
            block_ip(ip)
        except Exception:
            logger.exception('block failed')
    return len(_attempts.get(ip, []))
