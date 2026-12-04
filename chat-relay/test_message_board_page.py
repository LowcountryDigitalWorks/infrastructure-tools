"""Board page projection tests: mock the adapter's normalized result boundary."""
import unittest
from unittest.mock import Mock
import uuid

from message_board_ui_v0 import MessageBoardUiV0, MessageBoardUiError, INBOX_ROW_KEYS
from site_https_adapter import SiteHttpsMessageAdapter, SiteTransportError


class BoardPageTests(unittest.TestCase):
    def setUp(self):
        self.adapter = Mock(spec=SiteHttpsMessageAdapter)
        self.adapter._role = 'ir_ui'
        self.board = MessageBoardUiV0('ir_ui', self.adapter, clock=lambda: 1000.0)

    def item(self, recipient='ir_ui', body='synthetic message'):
        return dict(message_id=str(uuid.uuid4()), sender='gm_ui', recipient=recipient,
                    body=body, reply_to=None, created_at=950.0)

    def provide(self, items, **kw):
        self.adapter.invoke.return_value = dict(state='MAILBOX_READ', messages=items, **kw)

    def test_opt_in_projects_order_and_more_without_ack(self):
        items = [self.item(), self.item()]
        self.provide(items, has_more=True)
        page = self.board.poll_rows(limit=10, bounded=True)
        self.assertEqual([r['message_id'] for r in page['rows']], [x['message_id'] for x in items])
        self.assertTrue(page['has_more'])
        self.assertEqual(page['page_notice'], 'MORE_PENDING_PROCESS_THEN_ACK_AND_POLL')
        self.assertEqual(page['row_count'], 2)
        self.assertTrue(all(set(r) == INBOX_ROW_KEYS for r in page['rows']))
        self.adapter.invoke.assert_called_once_with('receive_messages', {'limit': 10, 'bounded': True})

    def test_last_page_is_not_delivery_or_processing_receipt(self):
        self.provide([self.item()], has_more=False)
        page = self.board.poll_rows(bounded=True)
        self.assertFalse(page['has_more'])
        self.assertEqual(page['page_notice'], 'NO_MORE_AT_POLL')
        self.assertEqual(page['rows'][0]['ack_state'], 'UNACKED_IN_MAILBOX')
        self.assertEqual(page['rows'][0]['delivery_state'], 'IN_MAILBOX')
        self.assertEqual(page['rows'][0]['ttl_seconds_remaining'], 'UNKNOWN')

    def test_empty_page(self):
        self.provide([], has_more=False)
        page = self.board.poll_rows(bounded=True)
        self.assertEqual(page['rows'], [])
        self.assertFalse(page['has_more'])

    def test_legacy_shape_and_call_unchanged(self):
        self.provide([self.item()])
        result = self.board.poll_rows(limit=1)
        self.assertNotIn('has_more', result)
        self.assertNotIn('page_notice', result)
        self.adapter.invoke.assert_called_once_with('receive_messages', {'limit': 1})

    def test_bad_metadata_and_empty_more_refused(self):
        for values, items in [({}, [self.item()]), ({'has_more':1}, [self.item()]), ({'has_more':True}, [])]:
            with self.subTest(values=values):
                self.provide(items, **values)
                with self.assertRaisesRegex(MessageBoardUiError, '^INVALID_PAGE_METADATA$'):
                    self.board.poll_rows(bounded=True)

    def test_nonbool_options_refused_before_poll(self):
        for bad in (1, 'true', None):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(MessageBoardUiError, '^INVALID_ARGUMENTS$'):
                    self.board.poll_rows(bounded=bad)
        self.adapter.invoke.assert_not_called()

    def test_cross_role_still_refused(self):
        self.provide([self.item(recipient='xx_ui')], has_more=False)
        with self.assertRaisesRegex(MessageBoardUiError, '^CROSS_ROLE_INBOX$'):
            self.board.poll_rows(bounded=True)

    def test_gateway_refusal_not_empty_or_complete(self):
        self.adapter.invoke.side_effect = SiteTransportError('MESSAGE_EXCEEDS_PAGE_BUDGET')
        with self.assertRaisesRegex(MessageBoardUiError, '^MESSAGE_EXCEEDS_PAGE_BUDGET$'):
            self.board.poll_rows(bounded=True)
        self.adapter.invoke.assert_called_once()

    def test_preview_secret_guard_unchanged(self):
        self.provide([self.item(body='bearer ' + 'a'*64)], has_more=False)
        with self.assertRaisesRegex(MessageBoardUiError, '^SECRET_LIKE_BODY_REFUSED$'):
            self.board.poll_rows(bounded=True)

    def test_catalog_adds_optional_flag_without_new_tool(self):
        catalog = self.board.future_plugin_tools()
        self.assertEqual([t['name'] for t in catalog], ['list_inbox_rows', 'inbox_status'])
        self.assertEqual(catalog[0]['inputSchema']['properties']['bounded'], {'type':'boolean','default':False})
        self.assertFalse(catalog[0]['inputSchema']['additionalProperties'])


if __name__ == '__main__':
    unittest.main()
