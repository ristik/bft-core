"""Run with the installed Java client's classpath, e.g. python3 check_java_gateway.py '/path/to/client/lib/*'."""
import json
from pathlib import Path
import subprocess
import sys
import threading
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import gateway


def height(url, payload):
    request = json.loads(payload)
    assert request['method'] == 'get_block_height'
    return 200, 'application/json', json.dumps(dict(jsonrpc='2.0', id=request['id'], result={'blockNumber': 42})).encode()


def main():
    server = gateway.Server(('127.0.0.1', 0), gateway.Handler, None)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        with patch.object(gateway, 'upstream', height):
            subprocess.run(['java', '-cp', sys.argv[1], str(Path(__file__).with_name('GatewayCheck.java')),
                            f'http://127.0.0.1:{server.server_port}/aggregator'], check=True, timeout=90)
    finally:
        server.shutdown()
        worker.join()
        server.server_close()
        server.pool.shutdown()


if __name__ == '__main__':
    main()
