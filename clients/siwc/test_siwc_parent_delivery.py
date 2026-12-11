import copy
import unittest

from siwc_parent_delivery import RetainedTask, submit_with_redelivery


class ParentDeliveryTest(unittest.TestCase):
    def setUp(self):
        self.item = {"type": "agent_message", "id": "amsg_a", "author": "/root",
                     "recipient": "/root/w", "content": [{"type": "encrypted_content",
                                                          "encrypted_content": "opaque"}]}
        self.body = {"input": [{"role": "user", "content": "keep"}, self.item]}
        self.error = {"error": {"type": "invalid_request_error", "code": "codex_unsupported_capability",
                                "message": "input[1]: agent_message 的任务正文无法还原，请由父任务用原始任务文本替换此项后重新投递。"}}
        self.original = RetainedTask("amsg_a", "/root", "/root/w", "NEW_TASK", "task\n第二行")

    def test_single_replacement(self):
        sent = []
        before = copy.deepcopy(self.body)
        def send(request):
            sent.append(request)
            return 400, self.error  # the authoritative copy was already sent
        self.assertEqual((400,self.error), submit_with_redelivery(send,self.body,{"amsg_a":self.original}))
        self.assertEqual(1,len(sent))
        self.assertEqual(before,self.body)
        self.assertEqual(before["input"][0],sent[0]["input"][0])
        self.assertTrue(sent[0]["input"][1]["content"][0]["text"].endswith("\nPayload:\ntask\n第二行"))

    def test_preflight_repairs_all_known_tasks_on_every_submit(self):
        other_item = {**self.item, "id": "amsg_b"}
        other_task = RetainedTask("amsg_b", "/root", "/root/w", "NEW_TASK", "second")
        body = {"input": [self.item, {"role": "user", "content": "keep"}, other_item]}
        originals = {"amsg_a": self.original, "amsg_b": other_task}
        sent = []

        def send(request):
            sent.append(request)
            return 200, {}

        for _ in range(3):
            self.assertEqual((200, {}), submit_with_redelivery(send, body, originals))
        self.assertEqual(len(sent), 3)
        for request in sent:
            first, middle, last = request["input"]
            self.assertTrue(first["content"][0]["text"].endswith(self.original.text))
            self.assertEqual(middle, body["input"][1])
            self.assertTrue(last["content"][0]["text"].endswith(other_task.text))
        self.assertEqual(self.item["content"][0]["type"], "encrypted_content")

    def test_no_unverified_retries(self):
        for status,body,originals,error in [
                (400,self.body,{},self.error), (503,self.body,{"amsg_a":self.original},self.error),
                (400,{**self.body,"previous_response_id":"x"},{"amsg_a":self.original},self.error),
                (400,{"input":[self.item,self.item]},{"amsg_a":self.original},self.error),
                (400,self.body,{"amsg_a":RetainedTask("amsg_a","/else","/root/w","MESSAGE","other")},self.error),
                (400,self.body,{"amsg_a":self.original},{"error":{"code":"other"}})]:
            sent=[]
            def send(request):
                sent.append(request)
                return status,error
            submit_with_redelivery(send,body,originals)
            self.assertEqual(1,len(sent))


if __name__ == "__main__":
    unittest.main()
