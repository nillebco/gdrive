"""Google Picker flow: grant this app drive.file access to files it did not create.

With the drive.file scope, the Drive API only reaches files the app created or
files the user explicitly picked through the Google Picker. This module serves a
one-shot Picker page on localhost and returns what the user picked.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from typing import Optional

PICKER_PAGE_TEMPLATE = """<!doctype html>
<html><head><meta charset="utf-8"><title>gdrive pick</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem;}</style></head>
<body><p id="status">Loading Google Picker…</p>
<script>
const CONFIG = __CONFIG__;
function setStatus(text) { document.getElementById("status").textContent = text; }
async function report(docs) {
  await fetch("/picked", {method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify(docs)});
  setStatus(docs.length ? "Granted access to " + docs.length + " file(s). You can close this tab."
                        : "Cancelled. You can close this tab.");
}
function onPicked(data) {
  const action = data[google.picker.Response.ACTION];
  if (action === google.picker.Action.PICKED) {
    report(data[google.picker.Response.DOCUMENTS].map(d => ({id: d.id, name: d.name, mimeType: d.mimeType})));
  } else if (action === google.picker.Action.CANCEL) {
    report([]);
  }
}
function openPicker() {
  const view = new google.picker.DocsView(google.picker.ViewId.DOCS).setIncludeFolders(true);
  if (CONFIG.fileIds.length) view.setOwnedByMe(false).setFileIds(CONFIG.fileIds.join(","));
  else if (CONFIG.query) view.setQuery(CONFIG.query);  // all files, filtered: select them in one go
  else view.setOwnedByMe(false);
  const builder = new google.picker.PickerBuilder()
    .addView(view)
    .setOAuthToken(CONFIG.accessToken)
    .setAppId(CONFIG.appId)
    .enableFeature(google.picker.Feature.MULTISELECT_ENABLED)
    .enableFeature(google.picker.Feature.SUPPORT_DRIVES)
    .setCallback(onPicked);
  if (CONFIG.apiKey) builder.setDeveloperKey(CONFIG.apiKey);
  builder.build().setVisible(true);
  setStatus("Select the file(s) to grant access to, then click Select.");
}
</script>
<script src="https://apis.google.com/js/api.js" onload="gapi.load('picker', openPicker)"></script>
</body></html>
"""


def app_id_from_client_id(client_id: Optional[str]) -> Optional[str]:
    """Derive the Cloud project number (Picker app ID) from an OAuth client ID."""
    if not client_id:
        return None
    prefix = client_id.split("-", 1)[0]
    return prefix if prefix.isdigit() else None


def generate_picker_page(
    access_token: str, app_id: str, file_ids: list[str], api_key: Optional[str], query: Optional[str] = None
) -> str:
    """Render the Picker page with its configuration embedded as JSON."""
    config = {"accessToken": access_token, "appId": app_id, "fileIds": file_ids, "apiKey": api_key,
              "query": query}
    # Escape "</" so the JSON can never close the surrounding <script> tag
    return PICKER_PAGE_TEMPLATE.replace("__CONFIG__", json.dumps(config).replace("</", "<\\/"))


class PickerSession:
    """Holds the page to serve and the files the user picked."""

    def __init__(self, page: str):
        self.page = page
        self.picked: list[dict] = []
        self.done = threading.Event()


def make_picker_handler(session: PickerSession) -> type[BaseHTTPRequestHandler]:
    """Build a request handler bound to one picker session."""

    class PickerHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            body = session.page.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path != "/picked":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            session.picked = json.loads(self.rfile.read(length) or b"[]")
            self.send_response(204)
            self.end_headers()
            session.done.set()

    return PickerHandler


def start_picker_server(session: PickerSession) -> ThreadingHTTPServer:
    """Start the picker server on a random localhost port, in a background thread."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_picker_handler(session))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
