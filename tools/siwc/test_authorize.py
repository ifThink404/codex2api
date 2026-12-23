"""Local loopback tests. No real OAuth, tokens, proxies or OpenAI requests."""
import contextlib
import http.client
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock
import urllib.parse

spec = importlib.util.spec_from_file_location('siwc_authorize', Path(__file__).with_name('authorize.py'))
authorize = importlib.util.module_from_spec(spec)
spec.loader.exec_module(authorize)


class AuthorizeHelperTests(unittest.TestCase):
    def test_fixed_port_failure_does_not_open_browser(self):
        with tempfile.TemporaryDirectory() as directory:
            argv = ['authorize.py', '--server', 'https://gateway.example.test', '--output', str(Path(directory) / 'new.json')]
            with mock.patch('sys.argv', argv), mock.patch.object(authorize.getpass, 'getpass', return_value='test-admin'), \
                    mock.patch.object(authorize.http.server, 'ThreadingHTTPServer', side_effect=OSError('busy')) as server, \
                    mock.patch.object(authorize.webbrowser, 'open') as browser:
                with self.assertRaisesRegex(RuntimeError, '127.0.0.1:8080'):
                    authorize.main()
                self.assertEqual(server.call_args.args[0], ('127.0.0.1', 8080))
                browser.assert_not_called()

    def test_browser_success_requires_exchange_and_cleanup(self):
        for exchange_fails in (False, True):
            with self.subTest(exchange_fails=exchange_fails), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / 'new.json'
                api_calls, callbacks, errors, threads = [], [], [], []
                listener = {}
                server_type = authorize.http.server.ThreadingHTTPServer

                def make_listener(address, handler):
                    self.assertEqual(address, ('127.0.0.1', 8080))
                    # Assert production bind address, but use an ephemeral port
                    # for the test so a user's listener cannot be disturbed.
                    listener['server'] = server_type(('127.0.0.1', 0), handler)
                    return listener['server']

                class Opener:
                    def open(inner, request, timeout):
                        path = urllib.parse.urlsplit(request.full_url).path
                        body = json.loads(request.data) if request.data else None
                        api_calls.append((request.method, path, body))
                        if path.endswith('/generate-auth-url'):
                            self.assertEqual(body['redirect_uri'], 'http://localhost:8080/auth/callback')
                            result = {'session_id': 'test-session', 'auth_url': 'https://auth.openai.com/api/accounts/authorize?state=test-state'}
                        elif path.endswith('/exchange-code'):
                            self.assertEqual(body['callback_url'], 'http://localhost:8080/auth/callback?state=test-state&code=test-code&client_id=oaiapp_test')
                            if exchange_fails:
                                raise RuntimeError('Exchange rejected for test')
                            result = {'id': 'test-registration', 'plan_usage_enabled': True}
                        elif path.endswith('/export'):
                            result = {'type': 'chatgpt_siwc', 'access_token': 'fake-access-secret'}
                        else:
                            result = None
                        return io.BytesIO(json.dumps(result).encode())

                def request_callback(query):
                    connection = http.client.HTTPConnection('127.0.0.1', listener['server'].server_port, timeout=5)
                    try:
                        connection.request('GET', '/auth/callback?' + query)
                        response = connection.getresponse()
                        callbacks.append((response.status, response.read()))
                    except Exception as err:
                        errors.append(err)
                    finally:
                        connection.close()

                def open_browser(url):
                    self.assertTrue(url.startswith('https://auth.openai.com/api/accounts/authorize?'))
                    request_callback('state=wrong-state&code=test-code')
                    thread = threading.Thread(target=request_callback, args=('state=test-state&code=test-code&client_id=oaiapp_test',))
                    threads.append(thread)
                    thread.start()
                    return True

                argv = ['authorize.py', '--server', 'https://gateway.example.test', '--output', str(output)]
                printed = io.StringIO()
                with mock.patch('sys.argv', argv), mock.patch.object(authorize.getpass, 'getpass', return_value='test-admin'), \
                        mock.patch.object(authorize.urllib.request, 'build_opener', return_value=Opener()), \
                        mock.patch.object(authorize.http.server, 'ThreadingHTTPServer', side_effect=make_listener), \
                        mock.patch.object(authorize.webbrowser, 'open', side_effect=open_browser), contextlib.redirect_stdout(printed):
                    if exchange_fails:
                        with self.assertRaisesRegex(RuntimeError, 'Exchange rejected'):
                            authorize.main()
                    else:
                        authorize.main()
                for thread in threads:
                    thread.join(timeout=5)
                    self.assertFalse(thread.is_alive())
                self.assertEqual(errors, [])
                self.assertEqual(callbacks[0][0], 400)
                self.assertEqual(callbacks[1][0], 400 if exchange_fails else 200)
                self.assertEqual(api_calls[-1][:2], ('DELETE', '/api/admin/oauth/siwc/sessions/test-session'))
                self.assertEqual(output.exists(), not exchange_fails)
                if not exchange_fails:
                    self.assertEqual(json.loads(output.read_text())['access_token'], 'fake-access-secret')
                self.assertNotIn('fake-access-secret', printed.getvalue())
                self.assertEqual(listener['server'].fileno(), -1)


if __name__ == '__main__':
    unittest.main()
