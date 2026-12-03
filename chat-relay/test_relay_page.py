"""Synthetic bounded-page prototype regressions; no external connections."""
import http.client
import json
import threading
import unittest
import uuid

from relay import LocalRelay, Mailbox, Message, PAGE_WIRE_BYTES, RelayError
from site_https_adapter import SiteHttpsMessageAdapter, SiteTransportError, SyntheticLoopbackGatewayTransport


def mid():
    return str(uuid.uuid4())


class Pages(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.box = Mailbox(b'synthetic-only-key-' * 3, clock=lambda: self.now,
                           expiry_clock=lambda: self.now, allowed_roles=('gm22', 'ir07', 'xx01'))
        self.server = LocalRelay(('127.0.0.1', 0), self.box)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.thread.join, 3)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_port
        self.ir = self.adapter('ir07')
        self.gm = self.adapter('gm22')

    def adapter(self, role):
        return SiteHttpsMessageAdapter(role, self.box.token_for_role(role),
            SyntheticLoopbackGatewayTransport(host='127.0.0.1', port=self.server.server_port))

    def send(self, body, recipient='ir07', direct=False):
        self.now += 1
        message_id = mid()
        data = dict(message_id=message_id, recipient=recipient, body=body)
        if direct:
            self.box.send('gm22', dict(data, sender='gm22'))
        else:
            self.gm.invoke('send_message', data)
        return message_id

    def read(self, limit=20):
        return self.ir.invoke('receive_messages', dict(limit=limit, bounded=True))

    def ids(self, page):
        return [item['message_id'] for item in page['messages']]

    def ack(self, message_id):
        self.ir.invoke('ack_message', {'message_id': message_id})

    def assertCode(self, code, fn):
        with self.assertRaises(SiteTransportError) as e:
            fn()
        self.assertEqual(e.exception.code, code)

    def test_five_large_messages_drain_in_order_without_auto_ack(self):
        ids = [self.send('x' * 8192) for _ in range(5)]
        self.assertCode('RESPONSE_TOO_LARGE', lambda: self.ir.invoke('receive_messages', {}))
        first = self.read()
        self.assertEqual(self.ids(first), ids[:3])
        self.assertTrue(first['has_more'])
        self.assertEqual(self.read(), first)
        for i in self.ids(first):
            self.ack(i)
        second = self.read()
        self.assertEqual(self.ids(second), ids[3:])
        self.assertFalse(second['has_more'])
        for i in self.ids(second):
            self.ack(i)
        self.assertEqual(self.ids(self.read()), [])
        self.assertFalse(self.read()['has_more'])

    def test_exact_wire_cap_includes_escapes_metadata_and_multibyte(self):
        ids = [self.send('é' * 4096, direct=True), self.send('\\' * 8192, direct=True),
               self.send('"' * 8192, direct=True)]
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=3)
        try:
            conn.request('GET', '/v1/receive?page=1&limit=20', headers={
                'X-LDW-Role':'ir07','Authorization':'Bearer '+self.box.token_for_role('ir07')})
            rsp = conn.getresponse()
            raw = rsp.read()
            self.assertEqual(rsp.status, 200)
            self.assertLessEqual(len(raw), PAGE_WIRE_BYTES)
            self.assertEqual(int(rsp.getheader('Content-Length')), len(raw))
            data = json.loads(raw)
            self.assertEqual(self.ids(data), ids[:2])
            self.assertTrue(data['has_more'])
        finally:
            conn.close()

    def test_count_bound_and_partial_ack(self):
        ids = [self.send('small') for _ in range(3)]
        first = self.read(2)
        self.assertEqual(self.ids(first), ids[:2])
        self.assertTrue(first['has_more'])
        self.ack(ids[0])
        next_page = self.read(2)
        self.assertEqual(self.ids(next_page), ids[1:])
        self.assertFalse(next_page['has_more'])

    def test_roles_and_expiry(self):
        self.send('other recipient', 'xx01')
        my_id = self.send('mine')
        self.assertEqual(self.ids(self.read()), [my_id])
        self.now += 901
        self.assertEqual(self.ids(self.read()), [])
        self.assertFalse(self.read()['has_more'])

    def test_unpageable_head_refuses_without_skipping_or_ack(self):
        # Simulate a pre-correction resident message; normal admission now refuses it.
        head = mid()
        self.box._messages[head] = Message(head, 'gm22', 'ir07', '\x01' * 8192,
                                           None, self.now, self.now + 900)
        tail = self.send('later')
        self.assertCode('MESSAGE_EXCEEDS_PAGE_BUDGET', self.read)
        self.assertEqual(self.ids(self.box.receive('ir07')), [head, tail])
        # Only explicit processing/ACK or expiry permits the next item.
        self.box.acknowledge('ir07', head)
        self.assertEqual(self.ids(self.read()), [tail])

    def test_legacy_shape_unchanged(self):
        self.send('small')
        self.assertNotIn('has_more', self.ir.invoke('receive_messages', {}))
        self.assertNotIn('has_more', self.ir.invoke('receive_messages', {'bounded': False}))

    def test_malformed_page_options_and_metadata(self):
        self.assertCode('INVALID_ARGUMENTS', lambda: self.ir.invoke('receive_messages', {'bounded': 1}))
        for raw in ('0', '1&page=1', ''):
            self.assertCode('INVALID_QUERY', lambda: self._direct_request(raw))
        for obj in ({}, {'has_more': 1}, {'has_more': True}):
            class Fake:
                def request(self, *a, **kw):
                    return 200, dict(state='MAILBOX_READ', messages=[], **obj)
            adapter = SiteHttpsMessageAdapter('ir07', 'a'*64, Fake())
            self.assertCode('INVALID_PAGE_METADATA', lambda: adapter.invoke('receive_messages', {'bounded':True}))

    def _direct_request(self, raw):
        status, payload = self.ir._transport.request('GET', '/v1/receive?page='+raw,
            role='ir07', bearer=self.box.token_for_role('ir07'), body=None)
        if status != 200:
            raise SiteTransportError(payload['error'])


if __name__ == '__main__':
    unittest.main()
