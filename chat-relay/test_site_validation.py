"""Synthetic regressions for the Site adapter trust boundary."""
import http.client
import threading
import unittest
import uuid
from unittest.mock import patch, Mock

from relay import LocalRelay, Mailbox
from site_https_adapter import SiteHttpsMessageAdapter, SiteTransportError, SyntheticLoopbackGatewayTransport


def mid():
    return str(uuid.uuid4())


class FakeTransport:
    def __init__(self, payload=None, status=200):
        self.payload, self.status, self.calls = payload, status, 0

    def request(self, *args, **kwargs):
        self.calls += 1
        return self.status, self.payload


class AdapterValidation(unittest.TestCase):
    def adapter(self, transport):
        return SiteHttpsMessageAdapter('ir07', 'a' * 64, transport)

    def item(self, **kw):
        item = dict(message_id=mid(), sender='gm22', recipient='ir07', body='synthetic', reply_to=None, created_at=1.0)
        item.update(kw)
        return item

    def inbox(self, messages, limit=20):
        return self.adapter(FakeTransport(dict(state='MAILBOX_READ', messages=messages))).invoke('receive_messages', {'limit': limit})

    def assertCode(self, code, fn):
        with self.assertRaises(SiteTransportError) as err:
            fn()
        self.assertEqual(err.exception.code, code)

    def test_bad_send_unicode_never_reaches_transport(self):
        t = FakeTransport()
        self.assertCode('INVALID_BODY', lambda: self.adapter(t).invoke('send_message', dict(message_id=mid(), recipient='gm22', body='\ud800')))
        self.assertEqual(t.calls, 0)

    def test_valid_utf8_byte_boundary(self):
        message_id = mid()
        t = FakeTransport(dict(message_id=message_id, state='IN_MAILBOX', duplicate=False))
        a = self.adapter(t)
        args = dict(message_id=message_id, recipient='gm22', body='é' * 4096)
        self.assertEqual(a.invoke('send_message', args)['state'], 'IN_MAILBOX')
        self.assertCode('INVALID_BODY', lambda: a.invoke('send_message', dict(args, body='é' * 4097)))
        self.assertEqual(t.calls, 1)

    def test_invalid_inbound_body(self):
        for body in ('\ud800', 'é' * 4097, ''):
            with self.subTest(kind=repr(body[:2])):
                self.assertCode('INVALID_MESSAGE_ENVELOPE', lambda: self.inbox([self.item(body=body)]))

    def test_invalid_timestamp(self):
        for value in (True, float('nan'), float('inf'), float('-inf'), 10**400, '1'):
            with self.subTest(kind=type(value).__name__):
                self.assertCode('INVALID_MESSAGE_ENVELOPE', lambda: self.inbox([self.item(created_at=value)]))

    def test_valid_timestamps(self):
        for value in (0, 1.25, 1700000000):
            self.assertEqual(self.inbox([self.item(created_at=value)])['messages'][0]['created_at'], value)

    def test_over_limit_response(self):
        self.assertCode('RECEIVE_ROW_CARDINALITY_EXCEEDED', lambda: self.inbox([self.item(), self.item()], limit=1))
        self.assertCode('RECEIVE_ROW_CARDINALITY_EXCEEDED', lambda: self.inbox([self.item() for _ in range(21)]))

    def test_duplicate_message_id(self):
        first = self.item()
        self.assertCode('INVALID_MESSAGE_ENVELOPE', lambda: self.inbox([first, dict(first, body='changed')]))

    def test_unknown_error_is_not_reflected(self):
        t = FakeTransport({'error': 'synthetic-untrusted-marker'}, 400)
        self.assertCode('RELAY_REFUSED', lambda: self.adapter(t).invoke('receive_messages', {}))

    def test_known_error_preserved(self):
        self.assertCode('ROLE_MISMATCH', lambda: self.adapter(FakeTransport({'error':'ROLE_MISMATCH'},403)).invoke('receive_messages', {}))

    def test_duplicate_json_and_nonfinite_constants(self):
        t = SyntheticLoopbackGatewayTransport(host='127.0.0.1',port=8767)
        for raw in (b'{"state":"a","state":"b"}', b'{"x":{"a":1,"\\u0061":2}}', b'{"x":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}', b'\xff'):
            with self.subTest(raw=raw[:32]), patch.object(http.client,'HTTPConnection') as conn:
                response = Mock(status=200)
                response.read.return_value = raw
                conn.return_value.getresponse.return_value = response
                self.assertCode('GATEWAY_UNAVAILABLE', lambda: t.request('GET','/v1/receive',role='ir07',bearer='a'*64,body=None))
                conn.return_value.close.assert_called_once()

    def test_parser_recursion_refused_and_connection_closed(self):
        t = SyntheticLoopbackGatewayTransport(host='127.0.0.1', port=8767)
        with patch.object(http.client, 'HTTPConnection') as conn, patch('site_https_adapter.json.loads', side_effect=RecursionError):
            response = Mock(status=200)
            response.read.return_value = b'{}'
            conn.return_value.getresponse.return_value = response
            self.assertCode('GATEWAY_UNAVAILABLE', lambda: t.request('GET','/v1/receive',role='ir07',bearer='a'*64,body=None))
            conn.return_value.close.assert_called_once()

    def test_response_size_bound_preserved(self):
        t = SyntheticLoopbackGatewayTransport(host='127.0.0.1',port=8767)
        with patch.object(http.client, 'HTTPConnection') as conn:
            response = Mock(status=200)
            response.read.return_value = b'x' * 32769
            conn.return_value.getresponse.return_value = response
            self.assertCode('RESPONSE_TOO_LARGE', lambda: t.request('GET','/v1/receive',role='ir07',bearer='a'*64,body=None))
            response.read.assert_called_once_with(32769)
            conn.return_value.close.assert_called_once()

    def test_actual_loopback_send_reply_ack(self):
        box=Mailbox(b'synthetic-test-only-'*3,allowed_roles=('gm22','ir07'))
        with LocalRelay(('127.0.0.1',0),box) as server:
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                def adapter(role):
                    return SiteHttpsMessageAdapter(role,box.token_for_role(role),SyntheticLoopbackGatewayTransport(host='127.0.0.1',port=server.server_port))
                gm, ir=adapter('gm22'),adapter('ir07')
                message_id, reply_id=mid(), mid()
                self.assertEqual(gm.invoke('send_message',dict(message_id=message_id,recipient='ir07',body='fixture'))['state'],'IN_MAILBOX')
                self.assertEqual(ir.invoke('receive_messages',{'limit':1})['messages'][0]['message_id'],message_id)
                ir.invoke('send_message',dict(message_id=reply_id,recipient='gm22',body='result',reply_to=message_id))
                self.assertEqual(gm.invoke('receive_messages',{})['messages'][0]['reply_to'],message_id)
                ir.invoke('ack_message',{'message_id':message_id})
                gm.invoke('ack_message',{'message_id':reply_id})
                self.assertEqual(ir.invoke('receive_messages',{})['messages'],[])
                self.assertEqual(gm.invoke('receive_messages',{})['messages'],[])
            finally:
                server.shutdown()
                thread.join(timeout=3)


if __name__=='__main__':
    unittest.main()
