"""PulseWatch demo: monitor a local throwaway HTTP server end to end.

Run:  python examples/demo.py
Starts a local server that fails on purpose, shows incidents opening,
then recovers and prints an SLA report. No external network needed.
"""
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from pulsewatch.alerts import AlertManager
from pulsewatch.models import Target
from pulsewatch.report import build_report, report_to_text
from pulsewatch.scheduler import Monitor
from pulsewatch.store import Store

STATE = {"fail": True}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if STATE["fail"]:
            self.send_response(503)
            self.end_headers()
            self.wfile.write(b"maintenance")
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"all good")

    def log_message(self, *args):
        pass


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/"

    store = Store(":memory:")
    target = Target(name="demo-api", url=url, failure_threshold=2, interval_seconds=5,
                    allow_private=True)  # local demo server: explicit SSRF-policy opt-in
    monitor = Monitor([target], store, alerts=AlertManager())

    print("== phase 1: service is DOWN (expect an incident) ==")
    for _ in range(3):
        result = monitor.check_one(target)
        print(f"  ok={result.ok} status={result.status_code}")

    print("== phase 2: service recovers ==")
    STATE["fail"] = False
    result = monitor.check_one(target)
    print(f"  ok={result.ok} status={result.status_code}")

    print("== SLA report ==")
    print(report_to_text(build_report(store, now=time.time())))
    server.shutdown()


if __name__ == "__main__":
    main()
