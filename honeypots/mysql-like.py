# mysql-like honeypot - listens on 3306 and logs initial payloads
import socket, threading, os, sys, json, datetime
sys.path.append(os.path.dirname(os.path.abspath(__file__)) + "/..")
from honeypots.common_logging import get_logger
try:
    from autoblocker.firewall import register_attempt, block_ip, is_blocked
except Exception:
    def register_attempt(ip): return 0
    def block_ip(ip): pass
    def is_blocked(ip): return False

logger = get_logger('mysql-like', 'mysql-like.log')
LOG_JSON = os.path.join(os.path.dirname(__file__), '..', 'logs', 'mysql-like.json')

def append_json(entry):
    try:
        with open(LOG_JSON,'a') as f:
            f.write(json.dumps(entry) + '\n')
    except:
        pass

def handle_conn(conn, addr):
    ip = addr[0]
    if is_blocked(ip):
        conn.close(); return
    logger.info('MySQL-like connection from %s', ip)
    try:
        data = conn.recv(2048)
        txt = data.decode('utf-8', errors='ignore')
    except:
        txt = ''
    entry = {'time': datetime.datetime.utcnow().isoformat(), 'src': ip, 'payload': txt}
    append_json(entry)
    attempts = register_attempt(ip)
    if attempts > 5:
        try: block_ip(ip)
        except: pass
    try: conn.close()
    except: pass

def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', 3306))
    s.listen(5)
    logger.info('MySQL-like honeypot listening on 3306')
    while True:
        conn, addr = s.accept()
        t = threading.Thread(target=handle_conn, args=(conn, addr), daemon=True)
        t.start()

if __name__ == '__main__':
    main()
