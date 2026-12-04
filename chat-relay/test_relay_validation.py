"""Synthetic local regression tests for default mailbox validation only."""
import http.client
import json
import threading
import unittest
import uuid

from relay import LocalRelay, Mailbox, RelayError, MAX_BODY

ROLES = ('gm17', 'ir02')
KEY = b'fictional-fixture-only-' * 3


def envelope(body='hello'):
    return dict(message_id=str(uuid.uuid4()), sender=ROLES[0], recipient=ROLES[1], body=body)


class DirectValidationTests(unittest.TestCase):
    def setUp(self):
        self.box = Mailbox(KEY, allowed_roles=ROLES)

    def assert_code(self, code, call):
        with self.assertRaises(RelayError) as error:
            call()
        self.assertEqual(error.exception.code, code)

    def test_surrogates_refused(self):
        for body in ('\ud800', '\udfff', 'a\ud800b'):
            with self.subTest(body=ascii(body)):
                self.assert_code('INVALID_BODY', lambda: self.box.send(ROLES[0], envelope(body)))
        self.assertEqual(self.box.receive(ROLES[1])['messages'], [])

    def test_utf8_byte_boundary(self):
        message = envelope('é' * (MAX_BODY // 2))
        self.assertEqual(self.box.send(ROLES[0], message)['state'], 'IN_MAILBOX')
        self.assert_code('INVALID_BODY', lambda: self.box.send(ROLES[0], envelope(message['body'] + 'a')))
        self.assertEqual(self.box.receive(ROLES[1])['messages'][0]['body'], message['body'])

    def test_non_ascii_bearer_refused(self):
        for token in ('é' * 64, '\ud800', 'x' * 64, 'a' * 63, 'a' * 65, None):
            with self.subTest(token_type=type(token).__name__):
                self.assert_code('UNAUTHORIZED', lambda: self.box.authenticate(ROLES[0], token))

    def test_role_scoped_bearer_valid(self):
        token = self.box.token_for_role(ROLES[0])
        self.assertIsNone(self.box.authenticate(ROLES[0], token))
        self.assert_code('UNAUTHORIZED', lambda: self.box.authenticate(ROLES[1], token))

    def test_bool_limits_refused(self):
        for limit in (True, False, 0, 21, 1.0, '1'):
            with self.subTest(limit=limit):
                self.assert_code('INVALID_LIMIT', lambda: self.box.receive(ROLES[1], limit))
        for limit in (1, 20):
            self.assertEqual(self.box.receive(ROLES[1], limit)['messages'], [])


class HttpValidationTests(unittest.TestCase):
    def setUp(self):
        self.box = Mailbox(KEY, allowed_roles=ROLES)
        self.server = LocalRelay(('127.0.0.1', 0), self.box)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.cleanup_server)

    def cleanup_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.assertFalse(self.thread.is_alive())

    def request(self, method, path, body=None, role=ROLES[0], token=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=2)
        try:
            headers = {'X-LDW-Role': role, 'Authorization': 'Bearer ' + (self.box.token_for_role(role) if token is None else token)}
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def assert_empty_and_healthy(self):
        self.assertEqual(self.request('GET', '/v1/receive', role=ROLES[1]), (200, {'messages': [], 'state': 'MAILBOX_READ'}))
        self.assertEqual(self.request('GET', '/health'), (200, {'status': 'UP', 'scope': 'LOCAL_ONLY'}))

    def test_http_surrogate_refused(self):
        self.assertEqual(self.request('POST', '/v1/send', json.dumps(envelope('\ud800')).encode()), (400, {'error': 'INVALID_BODY'}))
        self.assert_empty_and_healthy()

    def test_http_non_ascii_bearer_refused(self):
        self.assertEqual(self.request('GET', '/v1/receive', token='é' * 64), (401, {'error': 'UNAUTHORIZED'}))
        self.assert_empty_and_healthy()

    def test_duplicate_top_level_fields_refused(self):
        valid = json.dumps(envelope()).encode()
        wire = valid[:-1] + b',"body":"second"}'
        self.assertEqual(self.request('POST', '/v1/send', wire), (400, {'error': 'INVALID_JSON'}))
        self.assert_empty_and_healthy()

    def test_duplicate_escaped_alias_refused(self):
        wire = json.dumps(envelope()).encode()[:-1] + b',"b\\u006fdy":"second"}'
        self.assertEqual(self.request('POST', '/v1/send', wire), (400, {'error': 'INVALID_JSON'}))
        self.assert_empty_and_healthy()

    def test_duplicate_nested_fields_refused(self):
        wire = json.dumps(envelope()).encode()[:-1] + b',"extra":{"x":1,"x":2}}'
        self.assertEqual(self.request('POST', '/v1/send', wire), (400, {'error': 'INVALID_JSON'}))
        self.assert_empty_and_healthy()

    def test_nonfinite_json_constants_refused(self):
        for constant in (b'NaN', b'Infinity', b'-Infinity'):
            wire = json.dumps(envelope()).encode()[:-1] + b',"extra":' + constant + b'}'
            with self.subTest(constant=constant):
                self.assertEqual(self.request('POST', '/v1/send', wire), (400, {'error': 'INVALID_JSON'}))
        self.assert_empty_and_healthy()

    def test_valid_http_roundtrip_and_ack(self):
        message = envelope('synthetic é')
        self.assertEqual(self.request('POST', '/v1/send', json.dumps(message).encode()), (200, {'message_id': message['message_id'], 'state': 'IN_MAILBOX', 'duplicate': False}))
        status, result = self.request('GET', '/v1/receive?limit=1', role=ROLES[1])
        self.assertEqual(status, 200)
        self.assertEqual(result['messages'][0]['body'], message['body'])
        status, result = self.request('POST', '/v1/ack', json.dumps({'message_id': message['message_id']}).encode(), role=ROLES[1])
        self.assertEqual((status, result['state']), (200, 'ACKNOWLEDGED'))
        self.assert_empty_and_healthy()


if __name__ == '__main__':
    unittest.main()
