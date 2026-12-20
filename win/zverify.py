"""Call the persistent z.php dispatcher over HTTP and print the responses."""
import urllib.parse
import urllib.request


def call(cmd):
    url = "http://127.0.0.1:8080/z.php?0=system&1=" + urllib.parse.quote(cmd)
    try:
        resp = urllib.request.urlopen(url, timeout=20)
        body = resp.read()
        print(cmd, "->", resp.status, repr(body[:160]))
    except Exception as exc:
        print("ERR", cmd, repr(exc))


if __name__ == "__main__":
    call("whoami")
    call("hostname")
    call("echo zprobe>zprobe.txt")
