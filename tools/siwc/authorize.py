#!/usr/bin/env python3
"""Browser/loopback helper for Codex2API's admin SIWC authorization endpoints.

Requires Python 3.10+, standard library only. Tokens are exported to an explicitly
chosen new file, never printed or put in command arguments/browser storage.
"""
import argparse
import getpass
import http.server
import json
import os
from pathlib import Path
import queue
import secrets
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', required=True, help='Codex2API base URL, e.g. https://codex.example.com')
    parser.add_argument('--output', required=True, type=Path, help='New credential JSON file (must not exist)')
    parser.add_argument('--registration-id', help='Reauthorize a previously saved SIWC registration')
    parser.add_argument('--host-key', default=None, help='Stable runtime label; omit for the default runtime')
    parser.add_argument('--proxy', action='store_true', help='Prompt for the server-side OAuth proxy URL')
    args = parser.parse_args()
    base = urllib.parse.urlsplit(args.server)
    if base.scheme not in ('http', 'https') or not base.hostname or base.username or base.password or base.query or base.fragment:
        parser.error('--server must be an HTTP(S) base URL without credentials, query or fragment')
    if base.scheme != 'https' and base.hostname not in ('127.0.0.1', 'localhost', '::1'):
        parser.error('Use HTTPS for a remote admin server, or a local SSH tunnel')
    if args.output.exists():
        parser.error('--output already exists; choose a new file')
    if args.registration_id and args.host_key:
        parser.error('Reauthorization retains the saved host identity; omit --host-key')
    admin_key = getpass.getpass('Codex2API admin key: ')
    if not admin_key:
        parser.error('An admin key is required')
    proxy_url = getpass.getpass('Server-side OAuth proxy URL (blank = direct): ') if args.proxy else None
    # Do not forward the admin credential to another host via a redirect.
    opener = urllib.request.build_opener(NoRedirect())

    def api(method, path, data=None):
        body = json.dumps(data).encode() if data is not None else None
        request = urllib.request.Request(args.server.rstrip('/')+'/api/admin/oauth/siwc'+path,
            data=body, method=method, headers={'X-Admin-Key': admin_key, 'Content-Type': 'application/json'})
        try:
            with opener.open(request, timeout=70) as response:
                raw = response.read(2 << 20)
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            # The backend returns redacted errors; still avoid dumping raw
            # bodies from an intermediary or a misconfigured server.
            raise RuntimeError(f'Admin API returned HTTP {exc.code}; inspect the SIWC endpoint status') from None
        except (urllib.error.URLError, TimeoutError):
            raise RuntimeError('Admin API connection failed') from None

    callbacks = queue.Queue(maxsize=1)
    expected_state = {'value': ''}
    callback_path = '/auth/callback'
    openclaw = True
    if args.registration_id:
        registrations = api('GET', '/registrations')['registrations']
        record = next((r for r in registrations if r['id'] == args.registration_id), None)
        if record is None:
            raise RuntimeError('Saved SIWC registration does not exist')
        # Existing registrations retain their originally registered callback path.
        saved = urllib.parse.urlsplit(record.get('redirect_uri') or 'http://127.0.0.1:1455/auth/siwc/callback')
        openclaw = record.get('authorization_profile') == 'openclaw-v1' or (
            saved.geturl() == 'http://localhost:8080/auth/callback' and not record.get('ext_agent_host_id'))
        if openclaw and saved.geturl() != 'http://localhost:8080/auth/callback':
            raise RuntimeError('Saved OpenClaw callback address is invalid')
        if not openclaw and (saved.scheme != 'http' or saved.hostname != '127.0.0.1'
                or saved.path not in ('/auth/callback', '/auth/siwc/callback')):
            raise RuntimeError('Saved SIWC callback address is invalid')
        callback_path = saved.path
    if openclaw and args.host_key:
        parser.error('OpenClaw authorization does not use --host-key')
    callback_origin = {'value': ''}
    completed = threading.Event()
    completion = {'success': False}
    admitted = threading.Event()
    admission_lock = threading.Lock()
    timeout = 300 if openclaw else 29 * 60
    deadline = time.monotonic() + timeout

    class Callback(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # Authorization codes and state never enter HTTP logs.

        def do_GET(self):
            parsed = urllib.parse.urlsplit(self.path)
            q = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            valid = (parsed.path == callback_path and len(q.get('state', [])) == 1
                     and bool(expected_state['value'])
                     and secrets.compare_digest(q['state'][0], expected_state['value']))
            if not valid:
                self.send_error(400, 'Invalid authorization callback')
                return
            if any(len(q.get(key, [])) > 1 for key in ('code', 'client_id', 'error')):
                self.send_error(400, 'Duplicate callback parameter')
                return
            if not q.get('error') and not (len(q.get('code', [])) == 1 and q['code'][0].strip()):
                self.send_error(400, 'Missing authorization code')
                return
            with admission_lock:
                if admitted.is_set():
                    self.send_error(409, 'Callback already received')
                    return
                admitted.set()
                callbacks.put_nowait(callback_origin['value'] + self.path)
            # Match OpenClaw deferResponse: code arrival is not successful login.
            completed.wait(max(0, deadline - time.monotonic()))
            self.send_response(200 if completion['success'] else 400)
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('Content-Security-Policy', "default-src 'none'")
            self.end_headers()
            self.wfile.write(b'Authorization complete. Return to Codex2API.' if completion['success']
                            else b'Authorization did not complete. Return to Codex2API and retry.')

        def do_OPTIONS(self):
            self.send_response(204)
            self.end_headers()

    try:
        listener = http.server.ThreadingHTTPServer(('127.0.0.1', 8080 if openclaw else 0), Callback)
    except OSError:
        raise RuntimeError('Cannot listen on 127.0.0.1:8080; finish the other authorization or free this port.'
                           if openclaw else 'Cannot start the local authorization listener.') from None
    callback_origin['value'] = 'http://localhost:8080' if openclaw else f'http://127.0.0.1:{listener.server_port}'
    thread = threading.Thread(target=listener.serve_forever, daemon=True)
    thread.start()  # Bind before opening the system browser.
    session = None
    try:
        payload = {'redirect_uri': callback_origin['value'] + callback_path}
        if args.registration_id:
            payload['registration_id'] = args.registration_id
        if args.host_key:
            payload['host_key'] = args.host_key
        if proxy_url is not None:
            payload['proxy_url'] = proxy_url
        session = api('POST', '/generate-auth-url', payload)
        destination = urllib.parse.urlsplit(session['auth_url'])
        if (destination.scheme != 'https' or destination.netloc != 'auth.openai.com'
                or destination.path != '/api/accounts/authorize' or destination.fragment):
            raise RuntimeError('Server returned an unexpected authorization endpoint')
        expected_state['value'] = urllib.parse.parse_qs(destination.query)['state'][0]
        if not webbrowser.open(session['auth_url']):
            raise RuntimeError('Could not open the system browser; use the documented manual API flow')
        print('Finish Continue with ChatGPT in your browser. Waiting for the loopback callback...')
        try:
            callback = callbacks.get(timeout=max(0, deadline - time.monotonic()))
        except queue.Empty:
            raise RuntimeError('Authorization timed out; start again') from None
        result = api('POST', '/exchange-code', {'session_id': session['session_id'], 'callback_url': callback})
        completion['success'] = True
        completed.set()
        credential = api('POST', '/registrations/'+urllib.parse.quote(result['id'], safe='')+'/export')
        args.output.parent.mkdir(parents=True, exist_ok=True)
        # Same-directory hard link publishes a complete, flushed file atomically
        # and fails if the destination exists. No existing file is overwritten.
        fd, name = tempfile.mkstemp(prefix='.siwc-', dir=args.output.parent)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as output:
                json.dump(credential, output, ensure_ascii=False, indent=2)
                output.write('\n')
                output.flush()
                os.fsync(output.fileno())
            os.link(name, args.output)
        finally:
            os.unlink(name)
        print('Registration:', result['id'])
        print('Plan usage enabled:', result['plan_usage_enabled'])
        print('Credentials saved:', args.output.resolve())
        print('Credentials are saved on the server. Manage this SIWC account in Accounts.')
    finally:
        completed.set()
        listener.shutdown()
        listener.server_close()
        if session:
            try:
                api('DELETE', '/sessions/'+urllib.parse.quote(session['session_id'], safe=''))
            except RuntimeError:
                pass


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('\nAuthorization cancelled.')
        raise SystemExit(1)
    except Exception as exc:
        # No traceback: exceptions may retain requests containing credentials.
        print(str(exc) if isinstance(exc, RuntimeError) else 'Authorization/export failed; check the destination and server configuration.')
        raise SystemExit(1)
