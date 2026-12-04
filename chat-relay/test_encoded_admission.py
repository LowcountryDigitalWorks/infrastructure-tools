"""Local synthetic regressions for encoded request and page admission."""
import unittest
import uuid
from relay import PAGE_WIRE_BYTES, REQUEST_WIRE_BYTES, RelayError, _json_wire
import test_relay_page as fixtures
from site_https_adapter import SiteTransportError


class EncodedAdmission(unittest.TestCase):
    # Reuse fixture setup, not its inherited test methods.
    setUp = fixtures.Pages.setUp
    adapter = fixtures.Pages.adapter
    send = fixtures.Pages.send
    read = fixtures.Pages.read
    ids = fixtures.Pages.ids
    ack = fixtures.Pages.ack
    assertCode = fixtures.Pages.assertCode

    def test_multibyte_max_body_roundtrip(self):
        text = 'é' * 4096
        mid = self.send(text)
        self.assertEqual(self.read()['messages'][0]['body'], text)
        self.ack(mid)
        self.assertEqual(self.read()['messages'], [])

    def test_request_limit_before_transport(self):
        before = len(self.gm._transport.calls)
        self.assertCode('REQUEST_TOO_LARGE', lambda: self.send('\\' * 8192))
        self.assertEqual(len(self.gm._transport.calls), before)
        self.assertEqual(self.read()['messages'], [])
        self.assertCode('REQUEST_TOO_LARGE', lambda: self.send('\x01' * 8192))
        self.assertEqual(len(self.gm._transport.calls), before)

    def test_direct_oversized_page_refused_without_insertion(self):
        mid = str(uuid.uuid4())
        args = dict(message_id=mid, sender='gm22', recipient='ir07', body='\x01' * 8192)
        with self.assertRaises(RelayError) as e:
            self.box.send('gm22', args)
        self.assertEqual(e.exception.code, 'MESSAGE_EXCEEDS_PAGE_BUDGET')
        self.assertEqual(self.read()['messages'], [])
        args['body'] = 'valid same UUID'
        self.assertFalse(self.box.send('gm22', args)['duplicate'])
        self.assertEqual(self.ids(self.read()), [mid])

    def test_exact_request_boundary(self):
        mid = str(uuid.uuid4())
        args = dict(message_id=mid, sender='gm22', recipient='ir07', body='')
        # Backslash expands by 2, control char by 6. Solve exact encoded length
        # while keeping raw body <=8192.
        remaining = REQUEST_WIRE_BYTES - len(_json_wire(args))
        q, r = divmod(remaining, 6)
        args['body'] = '\x01' * q + 'x' * r
        self.assertEqual(len(_json_wire(args)), REQUEST_WIRE_BYTES)
        request = {k:v for k,v in args.items() if k != 'sender'}
        self.assertEqual(self.gm.invoke('send_message', request)['state'], 'IN_MAILBOX')
        self.assertEqual(self.read()['messages'][0]['body'], args['body'])
        request['message_id'] = str(uuid.uuid4())
        request['body'] += 'x'
        self.assertCode('REQUEST_TOO_LARGE', lambda: self.gm.invoke('send_message', request))
        self.assertEqual(self.ids(self.read()), [mid])

    def test_singleton_page_exact_boundary(self):
        mid = str(uuid.uuid4())
        self.now = 1000
        args = dict(message_id=mid, sender='gm22', recipient='ir07', body='')
        view = dict(args, reply_to=None, created_at=self.now)
        remain = PAGE_WIRE_BYTES - len(_json_wire(dict(state='MAILBOX_READ', messages=[view], has_more=False)))
        q, r = divmod(remain, 6)
        args['body'] = '\x01' * q + 'x' * r
        self.box.send('gm22', args)
        page = self.box.receive_page('ir07')
        self.assertEqual(len(_json_wire(page)), PAGE_WIRE_BYTES)
        self.ack(mid)
        args['message_id'] = str(uuid.uuid4())
        args['body'] += 'x'
        with self.assertRaises(RelayError) as e:
            self.box.send('gm22', args)
        self.assertEqual(e.exception.code, 'MESSAGE_EXCEEDS_PAGE_BUDGET')
        self.assertEqual(self.read()['messages'], [])


class BoardIntegration(unittest.TestCase):
    setUp = fixtures.Pages.setUp
    adapter = fixtures.Pages.adapter
    send = fixtures.Pages.send
    read = fixtures.Pages.read
    ids = fixtures.Pages.ids
    ack = fixtures.Pages.ack

    def test_board_drains_real_mailbox_only_after_ack(self):
        from message_board_ui_v0 import MessageBoardUiV0
        board = MessageBoardUiV0('ir07', self.ir, clock=lambda: self.now)
        ids = [self.send('x' * 8192) for _ in range(5)]
        first = board.poll_rows(bounded=True)
        self.assertEqual([r['message_id'] for r in first['rows']], ids[:3])
        self.assertTrue(first['has_more'])
        self.assertEqual(board.poll_rows(bounded=True), first)
        for mid in ids[:3]:
            self.ack(mid)
        last = board.poll_rows(bounded=True)
        self.assertEqual([r['message_id'] for r in last['rows']], ids[3:])
        self.assertFalse(last['has_more'])

    def test_board_preserves_cardinality_error_contract(self):
        from message_board_ui_v0 import MessageBoardUiV0, MessageBoardUiError
        from site_https_adapter import SyntheticLoopbackGatewayTransport, SiteHttpsMessageAdapter
        class OverReturn(SyntheticLoopbackGatewayTransport):
            def request(self, *args, **kwargs):
                status, payload = super().request(*args, **kwargs)
                if payload.get('messages'):
                    clone = dict(payload['messages'][0], message_id=str(uuid.uuid4()))
                    payload['messages'].append(clone)
                return status, payload
        self.send('fixture')
        adapter = SiteHttpsMessageAdapter('ir07', self.box.token_for_role('ir07'),
            OverReturn(host='127.0.0.1', port=self.port))
        board = MessageBoardUiV0('ir07', adapter)
        for bounded in (False, True):
            with self.assertRaisesRegex(MessageBoardUiError, '^RECEIVE_ROW_CARDINALITY_EXCEEDED$'):
                board.poll_rows(limit=1, bounded=bounded)


if __name__ == '__main__':
    unittest.main()
