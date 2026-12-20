"""Start the replica httpd and call the z.php dispatcher in the same session."""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import remote_shape
import zverify


if __name__ == "__main__":
    ok = remote_shape.start_httpd()
    print("start", ok, flush=True)
    time.sleep(0.5)
    zverify.call("whoami")
    zverify.call("hostname")
    zverify.call("echo zprobe>zprobe.txt")
