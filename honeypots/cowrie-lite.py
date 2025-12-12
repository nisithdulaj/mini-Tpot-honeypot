# cowrie-lite.py - improved
import socket, json, datetime, os, sys, threading, time
sys.path.append(os.path.dirname(os.path.abspath(__file__)) + "/..")
from honeypots.common_logging import get_logger
try:
    from autoblocker.firewall import block_ip, is_blocked, register_attempt
except Exception:
    def block_ip(ip):
        pass
    def is_blocked(ip):
        return False
    def register_attempt(ip):
        return 0

logger = get_logger('cowrie-lite', 'cowrie-lite.log')
LOG_JSON = os.path.join(os.path.dirname(__file__), '..', 'logs', 'cowrie-lite.json')
BIND = ('0.0.0.0', 2222)
BANNER = b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n"

def append_json(entry):
    try:
        with open(LOG_JSON, 'a') as f:
            f.write(json.dumps(entry) + '\n')
    except Exception:
        logger.exception('Failed to write json log')

def handle_conn(conn, addr):
    ip = addr[0]
    if is_blocked(ip):
        logger.info('Refused connection from blocked ip %s', ip)
        conn.close()
        return
    logger.info('Connection from %s', ip)
    conn.sendall(BANNER)
    try:
        data = conn.recv(4096)
        text = data.decode('utf-8', errors='ignore')
    except Exception:
        text = ''
    logger.info('Recv from %s: %s', ip, text.strip())
    now = datetime.datetime.utcnow().isoformat()
    entry = {'time': now, 'src': ip, 'service': 'ssh', 'payload': text.strip()}
    append_json(entry)
    attempts = register_attempt(ip)
    # heuristic block on keyword or many attempts
    if any(x in text.lower() for x in ['password','root','login','pass']) or attempts > 5:
        logger.warning('Suspicious activity %s (%s attempts) -> blocking', ip, attempts)
        try:
            block_ip(ip)
        except Exception:
            logger.exception('block failed')
    try:
        conn.close()
    except:
        pass

def main():
    logger.info('Starting cowrie-lite (improved) on %s:%s', BIND[0], BIND[1])
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(BIND)
    s.listen(10)
    while True:
        conn, addr = s.accept()
        t = threading.Thread(target=handle_conn, args=(conn, addr), daemon=True)
        t.start()

if __name__ == '__main__':
    main()
