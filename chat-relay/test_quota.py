"""Synthetic compatibility regression for direct Site tools over GroupLocalRelay."""
import threading
import unittest
import uuid

from group_relay import GroupLocalRelay, GroupMailbox, MAX_PER_SENDER
from relay import TTL_SECONDS
from site_https_adapter import (
    SiteHttpsMessageAdapter, SiteTransportError, SyntheticLoopbackGatewayTransport,
)


def message_id():
    return str(uuid.uuid4())


class SiteGroupQuotaCompatibility(unittest.TestCase):
    def test_shared_quota_ack_replay_and_expiry(self):
        now = [100.0]
        box = GroupMailbox(b'fictional-quota-test-only-' * 2,
                           {'lab-room': ('gm22', 'ir07')},
                           expiry_clock=lambda: now[0])
        group_id = message_id()
        group = box.group_send('gm22', dict(message_id=group_id,
                                           group_id='lab-room', sender='gm22',
                                           body='synthetic group seed'))
        self.assertEqual(group['state'], 'GROUP_IN_MAILBOX')
        with GroupLocalRelay(('127.0.0.1', 0), box) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                def adapter(role):
                    return SiteHttpsMessageAdapter(
                        role, box.token_for_role(role),
                        SyntheticLoopbackGatewayTransport(host='127.0.0.1', port=server.server_port))
                sender, recipient = adapter('gm22'), adapter('ir07')
                messages = [dict(message_id=message_id(), recipient='ir07', body='synthetic direct')
                            for _ in range(MAX_PER_SENDER - 1)]
                for args in messages:
                    self.assertEqual(sender.invoke('send_message', args)['state'], 'IN_MAILBOX')
                denied = dict(message_id=message_id(), recipient='ir07', body='quota probe')

                def assert_quota():
                    with self.assertRaises(SiteTransportError) as err:
                        sender.invoke('send_message', denied)
                    self.assertEqual(err.exception.code, 'SENDER_QUOTA_EXCEEDED')

                assert_quota()
                recipient.invoke('ack_message', {'message_id': messages[0]['message_id']})
                assert_quota()  # ACK tombstone retains allowance usage.
                self.assertTrue(sender.invoke('send_message', messages[0])['duplicate'])
                self.assertNotIn(denied['message_id'],
                                 [m['message_id'] for m in recipient.invoke('receive_messages', {})['messages']])
                now[0] += TTL_SECONDS + 1
                result = sender.invoke('send_message', denied)
                self.assertEqual(result['state'], 'IN_MAILBOX')
                self.assertFalse(result['duplicate'])
                self.assertEqual([m['message_id'] for m in recipient.invoke('receive_messages', {})['messages']],
                                 [denied['message_id']])
            finally:
                server.shutdown()
                thread.join(timeout=3)
                self.assertFalse(thread.is_alive())


if __name__ == '__main__':
    unittest.main()
