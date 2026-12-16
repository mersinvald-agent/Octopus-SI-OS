import base64
import hashlib
import importlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import octopus_operation_catalog as catalog
import telegram_contract as contract
from octopus_content_hash import octopus_content_hash
import telegram_render as render
from telegram_wire import BotApi
from telegram_wire import TelegramWireError
from telegram_wire import parse_proxy


BOT = {"id": 999, "username": "octo_bot", "name": "Octo"}


def base_config():
    config = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    config["environment"] = json.loads((ROOT / "interface.json").read_text(encoding="utf-8"))["interface_driver_config"]["private_config"]["environment"]
    return config


def message(text, chat=None, sender=111, message_id=5, **extra):
    value = {"message_id": message_id, "date": 1730000000, "chat": chat or {"id": sender, "type": "private"}, "from": {"id": sender, "first_name": "Ann", "is_bot": False}, "text": text}
    value.update(extra)
    return value


def visible(chunk):
    return "".join(text for text, _ in render.html_segments(chunk))


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.config = base_config()
        self.access = {"allow_all": False, "users": {111}, "chats": set(), "free_chats": set(), "home_chat": None}

    def test_config_and_environment_are_strict(self):
        contract.validate_config(self.config)
        extra = json.loads(json.dumps(self.config))
        extra["routing"] = {}
        with self.assertRaisesRegex(ValueError, "unknown keys"):
            contract.validate_config(extra)
        shared = json.loads(json.dumps(self.config))
        shared["environment"]["home_chat_env"] = shared["environment"]["bot_token_env"]
        with self.assertRaisesRegex(ValueError, "distinct"):
            contract.validate_config(shared)
        private = json.loads(json.dumps(self.config))
        private["transport"]["fallback_ips"] = ["10.0.0.1"]
        with self.assertRaisesRegex(ValueError, "public IPv4"):
            contract.validate_config(private)

    def test_topic_route_priority_and_default_users(self):
        intake = self.config["intake"]
        intake["topic_routes"] = [
            {"user_ids": [222], "event_label": "telegram.event.family"},
            {"chat_id": -400, "user_ids": [222], "action": "ignore"},
            {"chat_id": -400, "topic_id": 4, "event_label": "telegram.event.quant"},
            {"chat_id": -400, "topic_id": 4, "user_ids": [222], "ignore": True},
            {"chat_id": -400, "event_label": "telegram.event.general"},
        ]
        intake["default_allowed_user_ids"] = [111]
        for rules in (intake["topic_routes"], list(reversed(intake["topic_routes"]))):
            intake["topic_routes"] = rules
            policy = contract.routing_policy(self.config, {})
            for coordinates, expected in [
                ((-400, 4, 222), None),
                ((-400, 4, 111), "telegram.event.quant"),
                ((-400, 7, 222), None),
                ((-400, None, 111), "telegram.event.general"),
                ((-401, 4, 222), "telegram.event.family"),
                ((-401, 4, 111), "telegram.event"),
                ((-401, 4, 333), None),
                ((-401, 4, None), None),
            ]:
                with self.subTest(coordinates=coordinates):
                    self.assertEqual(contract.route_event(intake, policy, *coordinates), expected)
        intake["topic_routes"].append({"user_ids": [333], "event_label": "telegram.event"})
        self.assertIsNone(contract.route_event(intake, contract.routing_policy(self.config, {}), 333, None, 333))

    def test_route_environment_and_empty_compatibility(self):
        intake = self.config["intake"]
        for env in ({}, {"TELEGRAM_TOPIC_ROUTES": "[]"}):
            policy = contract.routing_policy(self.config, env)
            self.assertEqual(contract.route_event(intake, policy, -1, 10, 222), "telegram.event")
        old_config = base_config()
        for section, key in [("intake", "topic_routes_env"), ("intake", "default_allowed_user_ids_env"), ("outbound", "allowed_chat_ids_env")]:
            del old_config[section][key]
        contract.validate_config(old_config)
        self.assertEqual(contract.route_event(old_config["intake"], contract.routing_policy(old_config), -1, 10, 222), "telegram.event")
        intake["topic_routes"] = [{"chat_id": -1, "topic_id": 4, "action": "ignore"}]
        env = {
            "TELEGRAM_TOPIC_ROUTES": '[{"user_ids":[222],"event_label":"telegram.event.family"}]',
            "TELEGRAM_DEFAULT_ROUTE_USERS": "111, 112",
            "TELEGRAM_ALLOWED_OUTBOUND_CHATS": "111,-100,@Trusted_Channel",
        }
        policy = contract.routing_policy(self.config, env)
        self.assertEqual(policy["default_users"], {111, 112})
        self.assertEqual(policy["outbound_chats"], {111, -100, "@trusted_channel"})
        self.assertIsNone(contract.route_event(intake, policy, -1, 4, 222))
        self.assertEqual(contract.route_event(intake, policy, 222, None, 222), "telegram.event.family")
        with mock.patch.dict(os.environ, env):
            contract.validate_config(self.config)
        with self.assertRaisesRegex(ValueError, "repeats"):
            contract.routing_policy(self.config, {"TELEGRAM_TOPIC_ROUTES": json.dumps(intake["topic_routes"])})

    def test_route_contract_rejects_bad_or_ambiguous_rules(self):
        intake = self.config["intake"]
        for bad in [
            {}, None, [{"chat_id": "-1", "ignore": True}],
            [{"chat_id": True, "ignore": True}], [{"chat_id": -1, "topic_id": False, "ignore": True}],
            [{"chat_id": -1, "event_label": ""}], [{"chat_id": -1, "event_label": "invalid/name"}],
            [{"chat_id": -1, "ignore": 1}], [{"chat_id": -1, "action": "drop"}],
            [{"chat_id": -1, "event_label": "telegram.event", "ignore": True}],
            [{"chat_id": -1, "user_ids": [], "ignore": True}],
            [{"user_ids": [True], "ignore": True}], [{"action": "ignore"}],
            [{"user_ids": [111], "topic_id": 4, "action": "ignore"}],
            [{"chat_id": -1, "ignore": True}, {"chat_id": -1, "topic_id": None, "action": "ignore"}],
            [{"user_ids": [111, 222], "ignore": True}, {"user_ids": [222, 333], "action": "ignore"}],
        ]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                intake["topic_routes"] = bad
                contract.validate_config(self.config)
        del intake["topic_routes"]
        for value in ("", "[", "null", '[{"chat_id":-1,"chat_id":-2,"ignore":true}]'):
            with self.subTest(value=value), mock.patch.dict(os.environ, {"TELEGRAM_TOPIC_ROUTES": value}), self.assertRaises(ValueError):
                contract.validate_config(self.config)
        for key, bad in [("TELEGRAM_DEFAULT_ROUTE_USERS", "@user"), ("TELEGRAM_ALLOWED_OUTBOUND_CHATS", "invalid")]:
            with mock.patch.dict(os.environ, {key: bad}), self.assertRaises(ValueError):
                contract.validate_config(self.config)

    def test_markdown_becomes_escaped_telegram_html(self):
        rendered = render.render_chunks("# Plan\n**bold** snake_case `a<b>&` [docs](https://example.com/?a=1&b=2) [x](javascript:alert(1))\n> quoted **line**\n- item\n```py\nif a < b:\n    pass\n```", "markdown", 4096)
        self.assertEqual(rendered, ['<b>Plan</b>\n<b>bold</b> snake_case <code>a&lt;b&gt;&amp;</code> <a href="https://example.com/?a=1&amp;b=2">docs</a> [x](javascript:alert(1))\n<blockquote>quoted <b>line</b></blockquote>\n• item\n<pre><code class="language-py">if a &lt; b:\n    pass</code></pre>'])
        self.assertEqual(render.render_chunks("**a `code` b**", "markdown", 4096), ["<b>a </b><code>code</code><b> b</b>"])
        self.assertEqual(render.render_chunks("1 < 2 & 3", "text", 4096), ["1 &lt; 2 &amp; 3"])
        with self.assertRaisesRegex(ValueError, "does not support <p>"):
            render.render_chunks("<p>x</p>", "html", 4096)
        with self.assertRaisesRegex(ValueError, "leaves <b> open"):
            render.render_chunks("<b>x", "html", 4096)
        with self.assertRaisesRegex(ValueError, "empty"):
            render.render_chunks(" \n ", "markdown", 4096)

    def test_long_text_splits_into_balanced_utf16_bounded_messages(self):
        text = "**" + ("bold words " * 600).strip() + "**\n\n" + "😀" * 3000 + "\n\n```\n" + "\n".join(f"line {index} <x>" for index in range(600)) + "\n```"
        chunks = render.render_chunks(text, "markdown", 4096)
        self.assertGreaterEqual(len(chunks), 5)
        for chunk in chunks:
            self.assertLessEqual(render.utf16_len(visible(chunk)), 4096)
            self.assertEqual(render.render_chunks(chunk, "html", 4096), [chunk])
        self.assertTrue(chunks[0].startswith("<b>") and chunks[1].startswith("<b>"))
        self.assertTrue(all(chunk.startswith("<pre>") and chunk.endswith("</pre>") for chunk in chunks[-2:]))
        self.assertEqual("".join(visible(chunk) for chunk in chunks).count("😀"), 3000)

    def test_group_gating_mentions_replies_commands_and_topics(self):
        group = {"id": -100123, "type": "supergroup", "is_forum": True}
        address = lambda value: contract.message_address(self.config, self.access, BOT, value)
        self.assertEqual(address(message("hello")), ("private_chat", None))
        self.assertEqual(address(message("hello", group)), (None, "not_addressed_to_bot"))
        self.assertEqual(address(message("@Octo_Bot status", group, entities=[{"type": "mention", "offset": 0, "length": 9}])), ("mention", None))
        self.assertEqual(address(message("/help@other_bot", group, entities=[{"type": "bot_command", "offset": 0, "length": 15}])), (None, "command_for_another_bot"))
        self.assertEqual(address(message("/help@octo_bot now", group, entities=[{"type": "bot_command", "offset": 0, "length": 14}])), ("command", None))
        reply = message("more", group, reply_to_message={"message_id": 40, "from": {"id": 999, "is_bot": True}, "text": "earlier"})
        self.assertEqual(address(reply), ("reply", None))
        root = message("in topic", group, message_thread_id=40, is_topic_message=True, reply_to_message={"message_id": 40, "from": {"id": 999, "is_bot": True}, "forum_topic_created": {"name": "Ops"}})
        self.assertEqual(address(root), (None, "not_addressed_to_bot"))
        self.assertEqual(contract.topic_of(root), 40)
        self.access["free_chats"].add(-100123)
        self.assertEqual(address(message("hello", group)), ("free_response_chat", None))

    def test_message_content_expands_hidden_links_and_quotes(self):
        text = "😀 see docs"
        content = contract.message_content(message(text, entities=[{"type": "text_link", "offset": 7, "length": 4, "url": "https://docs.example"}], quote={"text": "docs"}, forward_origin={"type": "hidden_user", "sender_user_name": "Bob"}), BOT, [], self.config)
        self.assertEqual(content, {"text": "😀 see docs (https://docs.example)", "quote": "docs", "forwarded_from": "Bob"})
        command = contract.message_content(message("/start K7MQ2", entities=[{"type": "bot_command", "offset": 0, "length": 6}]), BOT, [], self.config)
        self.assertEqual(command["command"], {"name": "start", "args": "K7MQ2"})

    def test_operation_catalog_is_precise_and_fails_closed(self):
        private = json.loads((ROOT / "interface.json").read_text(encoding="utf-8"))["interface_driver_config"]["private_config"]
        loaded = contract.validate_handlers(catalog.load_catalog(str(ROOT), private, "telegram"))
        self.assertEqual((loaded["catalog_label"], loaded["request_label"], loaded["result_label"]), ("telegram.operation_catalog", "telegram.operation.request", "telegram.operation.result"))
        self.assertEqual(len(loaded["operations"]), 22)
        for identity, spec in loaded["operations"].items():
            self.assertTrue(spec["description"].endswith("."), identity)
            self.assertFalse({"anyOf", "oneOf", "allOf"} & set(spec["input_schema"]), identity)
        send = loaded["operations"]["telegram.send_message"]["input_schema"]
        catalog.validate(send, {"text": "pick", "chat_id": "-100123", "buttons": [[{"text": "Yes", "data": "yes"}]]})
        for arguments, pattern in (({"chat_id": 1}, "missing text"), ({"text": "x", "buttons": [{"text": "flat", "data": "x"}]}, "must be array"), ({"text": "x", "chat_id": "nobody"}, "none of its allowed forms"), ({"text": "x", "html": True}, "unknown properties")):
            with self.assertRaisesRegex(ValueError, pattern):
                catalog.validate(send, arguments)
        self.assertEqual(contract.validate_args("message.send", {"text": "pick", "chat_id": "-100123", "buttons": [[{"text": "Docs", "url": "https://example.com"}]]}, self.config), {"text": "pick", "chat_id": -100123, "buttons": [[{"text": "Docs", "url": "https://example.com"}]]})
        for handler, arguments, pattern in (("message.send", {"text": "x", "buttons": [[{"text": "big", "data": "x" * 65}]]}, "64-byte"), ("file.send", {"blob_id": "a" * 64, "file_id": "f"}, "exactly one"), ("message.edit", {"message_id": 3}, "text, buttons or both")):
            with self.assertRaisesRegex(ValueError, pattern):
                contract.validate_args(handler, arguments, self.config)
        with tempfile.TemporaryDirectory() as root:
            shutil.copytree(ROOT / "operations", Path(root) / "operations")
            broken = Path(root) / "operations" / "telegram.get_chat.json"
            value = json.loads(broken.read_text(encoding="utf-8"))
            value["input_schema"]["additionalProperties"] = True
            broken.write_text(json.dumps(value), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "closed object"):
                catalog.load_catalog(root, private, "telegram")


class WireTests(unittest.TestCase):
    def setUp(self):
        self.api = BotApi(base_config(), "123456:" + "A" * 35, lambda value: value.replace("secret-description", "[redacted]"))

    def test_proxy_rules_are_explicit(self):
        with self.assertRaisesRegex(ValueError, "must use HTTPS"):
            parse_proxy("http://proxy.example:8080")
        with self.assertRaisesRegex(ValueError, "loopback"):
            parse_proxy("socks5://proxy.example:1080")
        self.assertEqual(parse_proxy("socks5h://user:pass@127.0.0.1:1080")["username"], "user")
        self.assertIsNone(parse_proxy(""))

    def test_rate_limits_wait_and_errors_are_classified(self):
        answers = [
            (429, {}, json.dumps({"ok": False, "error_code": 429, "description": "Too Many Requests", "parameters": {"retry_after": 0}}).encode()),
            (200, {}, json.dumps({"ok": True, "result": {"message_id": 7}}).encode()),
        ]
        with mock.patch.object(self.api, "_exchange", side_effect=answers), mock.patch("telegram_wire.time.sleep") as sleep:
            self.assertEqual(self.api.call("sendMessage", {"chat_id": 1, "text": "x"}), {"message_id": 7})
        sleep.assert_called_once_with(0.0)
        for status, code, description, category in ((409, 409, "Conflict: terminated by other getUpdates request", "conflict"), (401, 401, "Unauthorized", "unauthorized"), (400, 400, "Bad Request: secret-description", "telegram_error")):
            body = json.dumps({"ok": False, "error_code": code, "description": description}).encode()
            with mock.patch.object(self.api, "_exchange", return_value=(status, {}, body)):
                with self.assertRaises(TelegramWireError) as raised:
                    self.api.call("getUpdates")
            self.assertEqual(raised.exception.category, category)
            self.assertNotIn("secret-description", str(raised.exception))
        with mock.patch.object(self.api, "_targets", return_value=["192.0.2.1"]), mock.patch.object(self.api, "_open", side_effect=OSError("down")):
            with self.assertRaises(TelegramWireError) as raised:
                self.api.call("sendMessage", {"chat_id": 1, "text": "x"})
        self.assertEqual(raised.exception.category, "transport_error")


class FakeApi:
    def __init__(self):
        self.calls = []
        self.files = {}
        self.next_message = 500
        self.failure = None

    def call(self, method, params=None, timeout=None, retry_safe=False):
        self.calls.append((method, params or {}))
        if self.failure is not None and method == "sendMessage":
            raise self.failure
        if method == "sendMessage":
            self.next_message += 1
            return {"message_id": self.next_message, "chat": {"id": params["chat_id"]}}
        if method == "getFile":
            return {"file_id": params["file_id"], "file_path": f"photos/{params['file_id']}.jpg"}
        return True

    def call_multipart(self, method, fields, files):
        self.calls.append((method, fields, files))
        return {"message_id": 900, "chat": {"id": fields["chat_id"]}}

    def download(self, file_path, maximum):
        return self.files[file_path]


class LifeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        (root / "blobs").mkdir()
        self.environment = mock.patch.dict(os.environ, {
            "OCTOPUS_INTERFACE_ID": "world_telegram",
            "OCTOPUS_INTERFACE_DIR": str(ROOT),
            "OCTOPUS_VAR_DIR": str(root / "var"),
            "OCTOPUS_MOVEMENTS_JSONL": str(root / "movements.jsonl"),
            "OCTOPUS_BLOBS_DIR": str(root / "blobs"),
            "OCTOPUS_LEDGER_INDEX_SQLITE": str(root / "ledger-index.sqlite"),
            "TELEGRAM_BOT_TOKEN": "123456:" + "B" * 35,
            "TELEGRAM_ALLOWED_USERS": "111",
            "TELEGRAM_HOME_CHAT": "",
        })
        self.environment.start()
        for name in ("telegram_life", "telegram_boundary"):
            sys.modules.pop(name, None)
        self.boundary = importlib.import_module("telegram_boundary")
        self.module = importlib.import_module("telegram_life")
        self.config = self.module.load_config()
        self.config["intake"]["media_group_quiet_ms"] = 0
        self.api = FakeApi()
        self.life = self.module.Life(self.config, self.module.resolve_access(self.config), BOT, self.api)
        self.handed = []

    def tearDown(self):
        self.environment.stop()
        self.temp.cleanup()

    def hand(self, manifest_path, evidence=None):
        manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
        self.handed.append((manifest["label"], json.loads(Path(manifest["payload_path"]).read_text(encoding="utf-8"))))
        return 40 + len(self.handed)

    def deliver(self, *updates):
        self.assertEqual(self.life.persist_updates(list(updates)), len(updates))
        with mock.patch.object(self.boundary, "hand_artifact", side_effect=self.hand):
            self.life.process_pending()

    def test_text_batch_retry_keeps_exact_members_and_order(self):
        self.config["intake"]["text_batch_limit"] = 4
        updates = [{"update_id": n, "message": message(str(n), message_id=n)} for n in range(10, 13)]
        self.assertEqual(self.life.persist_updates(updates), 3)
        self.assertEqual(self.life.persist_updates(updates), 0)
        records = self.life.load_pending()
        self.assertEqual(len(records), 1)
        with mock.patch.object(self.boundary, "hand_artifact", side_effect=RuntimeError("busy")):
            self.life.process_pending()
        self.assertEqual(self.life.persist_updates(updates), 0)
        with mock.patch.object(self.boundary, "hand_artifact", side_effect=self.hand):
            self.life.process_unit(self.life.load_pending())
        self.assertEqual(len(self.handed), 1)
        self.assertEqual([e["message_id"] for e in self.handed[0][1]["batch"]], [10, 11, 12])
        self.assertEqual(self.life.persist_updates(updates), 0)
        self.assertFalse(self.life.load_pending())

    def test_opt_in_batch_respects_forum_topics_and_rechecks_authorization(self):
        self.config["intake"]["text_batch_limit"] = 3
        self.life.access["free_chats"].add(-400)
        chat = {"id": -400, "type": "supergroup", "is_forum": True}
        updates = [{"update_id": i, "message": message(str(i), chat=chat, message_id=i,
                    message_thread_id=topic, is_topic_message=True)} for i, topic in enumerate((4, 4, 19, 4), 1)]
        self.assertEqual(self.life.persist_updates(updates), 4)
        records = self.life.load_pending()
        self.assertEqual(len(records), 3)
        self.life.access["users"].remove(111)
        with self.assertRaises(ValueError):
            self.life.process_unit(records[:1])
        self.life.access["users"].add(111)
        with mock.patch.object(self.boundary, "hand_artifact", side_effect=self.hand):
            self.life.process_pending()
        self.assertEqual([e["topic_id"] for _, e in self.handed], [4, 19, 4])
        self.assertEqual([e["message_id"] for e in self.handed[0][1]["batch"]], [1, 2])

    def test_batch_excludes_commands_replies_and_foreign_senders(self):
        self.config["intake"]["text_batch_limit"] = 8
        self.deliver(*[{"update_id": i, "message": msg} for i, msg in enumerate([
            message("one", message_id=1), message("/stop", message_id=2),
            message("three", message_id=3), message("other", sender=222),
            message("reply", message_id=4, reply_to_message={"message_id": 1})], 1)])
        self.assertEqual([e["message_id"] for _, e in self.handed], [1, 2, 3, 4])
        self.assertTrue(all("batch" not in e for _, e in self.handed))

    def test_admitted_private_message_becomes_one_world_event(self):
        update = {"update_id": 10, "message": message("deploy status?", reply_to_message={"message_id": 4, "from": {"id": 999, "is_bot": True}, "text": "Deployed."})}
        self.deliver(update)
        self.assertEqual(self.life.persist_updates([update]), 0)
        self.assertEqual(len(self.handed), 1)
        label, event = self.handed[0]
        self.assertEqual(label, "telegram.event")
        self.assertFalse({"text", "attachments", "task", "prompt", "source_artifact"} & set(event))
        self.assertEqual((event["event"], event["addressed_by"], event["chat"]["id"], event["message_id"], event["from"]["id"]), ("message", "private_chat", 111, 5, 111))
        self.assertEqual(event["message"]["reply_to"], {"message_id": 4, "from": {"id": 999, "is_bot": True}, "from_this_bot": True, "text": "Deployed."})
        self.assertIn((111, None), self.life.typing)
        self.assertFalse(os.listdir(self.module.PENDING_DIR))

    def test_unallowed_and_unaddressed_messages_are_not_handed(self):
        group = {"id": -100555, "type": "supergroup"}
        self.deliver({"update_id": 11, "message": message("hi", sender=222)}, {"update_id": 12, "message": message("chatter", group)})
        self.assertEqual(self.handed, [])
        self.assertEqual(len(self.life.load_state()["processed"]), 2)

    def test_album_becomes_one_event_with_downloaded_files(self):
        photos = []
        for index in (1, 2):
            self.api.files[f"photos/p{index}.jpg"] = b"\xff\xd8\xff" + f"jpeg-{index}".encode()
            photo = [{"file_id": f"t{index}", "file_unique_id": f"ut{index}", "width": 90, "height": 90, "file_size": 10}, {"file_id": f"p{index}", "file_unique_id": f"u{index}", "width": 900, "height": 900, "file_size": 6}]
            extra = {"caption": "trip"} if index == 1 else {}
            photos.append({"update_id": 20 + index, "message": message(None, message_id=60 + index, media_group_id="album-1", photo=photo, **extra)})
        for update in photos:
            del update["message"]["text"]
        self.deliver(*photos)
        self.assertEqual(len(self.handed), 1)
        event = self.handed[0][1]
        content = event["message"]
        self.assertEqual((content["text"], content["album_message_ids"]), ("trip", [61, 62]))
        for index, item in enumerate(content["files"], start=1):
            data = b"\xff\xd8\xff" + f"jpeg-{index}".encode()
            self.assertEqual((item["kind"], item["file_id"], item["sha256"], item["image"]), ("photo", f"p{index}", hashlib.sha256(data).hexdigest(), index - 1))
            self.assertNotIn("path", item)
            image = event["media"][index - 1]
            self.assertEqual((image["mime_type"], image["artifact"]["label"], base64.b64decode(image["payload_base64"])), ("image/jpeg", "telegram.file", data))
            self.assertEqual(Path(image["artifact"]["payload_path"]).read_bytes(), data)
            self.assertEqual(image["artifact"]["payload_content_hash"], octopus_content_hash(data))
        self.config["media"]["max_images_per_event"] = 1
        self.assertEqual(len(self.life.download_files([update["message"] for update in photos], "again")[1]), 1)

    def configure_routes(self, rules=(), default_users=(), outbound=()):
        self.config["intake"].update(topic_routes=list(rules), default_allowed_user_ids=list(default_users))
        self.config["outbound"]["allowed_chat_ids"] = list(outbound)
        self.life = self.module.Life(self.config, self.module.resolve_access(self.config), BOT, self.api)

    def test_ignored_topic_does_not_emit_download_ack_or_type(self):
        chat = {"id": -400, "type": "supergroup", "is_forum": True}
        self.configure_routes([
            {"chat_id": -400, "topic_id": 4, "action": "ignore"},
            {"chat_id": -400, "topic_id": 5, "event_label": "telegram.event.quant"},
        ])
        first = message("@octo_bot feed", chat=chat, message_thread_id=4, is_topic_message=True,
                        document={"file_id": "file", "file_unique_id": "unique"})
        second = message("@octo_bot quant", chat=chat, message_id=6, message_thread_id=5, is_topic_message=True,
                         entities=[{"type": "mention", "offset": 0, "length": 9}])
        self.deliver(
            {"update_id": 70, "message": first},
            {"update_id": 71, "callback_query": {"id": "cb", "from": {"id": 111}, "message": first, "data": "ok"}},
            {"update_id": 72, "message": second},
        )
        self.assertEqual([label for label, _ in self.handed], ["telegram.event.quant"])
        self.assertEqual(set(self.life.typing), {(-400, 5)})
        self.assertEqual(self.api.calls, [])
        self.assertEqual(self.life.load_pending(), [])

    def test_deferred_topic_does_not_block_other_topics_in_same_forum(self):
        chat = {"id": -400, "type": "supergroup", "is_forum": True}
        self.configure_routes(
            rules=[
                {"chat_id": -400, "topic_id": 19, "event_label": "telegram.event.agent_feed", "user_ids": [111]},
            ],
            default_users=[111],
        )
        failed = []

        def flaky_hand(manifest_path, evidence=None):
            manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
            payload = json.loads(Path(manifest["payload_path"]).read_text(encoding="utf-8"))
            if manifest["label"] == "telegram.event.agent_feed":
                failed.append(payload["message_id"])
                raise RuntimeError("policy.interface_binding_denied")
            return self.hand(manifest_path, evidence)

        u1 = {"update_id": 201, "message": message("@octo_bot /feed status", chat=chat, message_id=10, message_thread_id=19, is_topic_message=True,
                                                    entities=[{"type": "mention", "offset": 0, "length": 9}])}
        u2 = {"update_id": 202, "message": message("@octo_bot hello home", chat=chat, message_id=11, message_thread_id=4, is_topic_message=True,
                                                    entities=[{"type": "mention", "offset": 0, "length": 9}])}
        u3 = {"update_id": 203, "message": message("@octo_bot /feed help", chat=chat, message_id=12, message_thread_id=19, is_topic_message=True,
                                                    entities=[{"type": "mention", "offset": 0, "length": 9}])}
        self.assertEqual(self.life.persist_updates([u1, u2, u3]), 3)
        with mock.patch.object(self.boundary, "hand_artifact", side_effect=flaky_hand):
            self.life.process_pending()
        self.assertEqual(failed, [10])
        self.assertEqual([(label, payload["message_id"]) for label, payload in self.handed], [("telegram.event", 11)])
        pending = {record["update_id"]: record["attempts"] for record in self.life.load_pending()}
        self.assertEqual(pending, {201: 1, 203: 0})

    def test_authorization_and_fallback_precede_callback_answer(self):
        self.configure_routes(default_users=[111])
        body = message("button")
        self.deliver({"update_id": 80, "callback_query": {"id": "bad", "from": {"id": 222}, "message": body, "data": "ok"}})
        self.assertEqual((self.api.calls, self.handed), ([], []))
        self.life.access["users"].add(222)
        self.deliver(
            {"update_id": 81, "callback_query": {"id": "no-route", "from": {"id": 222}, "message": body, "data": "ok"}},
            {"update_id": 82, "message": message("no route", sender=222)},
            {"update_id": 83, "callback_query": {"id": "good", "from": {"id": 111}, "message": body, "data": "ok"}},
        )
        self.assertEqual(self.api.calls, [("answerCallbackQuery", {"callback_query_id": "good"})])
        self.assertEqual([(label, event["event"]) for label, event in self.handed], [("telegram.event", "button")])

    def test_reaction_recovers_topic_or_drops_unknown_old_forum_entry(self):
        chat = {"id": -400, "type": "supergroup", "is_forum": True}
        self.configure_routes([
            {"chat_id": -400, "topic_id": 4, "ignore": True},
            {"chat_id": -400, "topic_id": 5, "event_label": "telegram.event.quant"},
        ])
        self.life.remember({"chat": chat, "message_id": 501, "message_thread_id": 4})
        self.life.remember({"message_id": 502}, -400, 5)
        # Receipt from an older driver has ownership, but no topic.
        self.life.update_state(lambda state: state["bot_messages"].append("-400:503"))
        for message_id in (501, 502, 503):
            self.deliver({"update_id": message_id, "message_reaction": {
                "chat": chat, "message_id": message_id, "user": {"id": 111}, "old_reaction": [],
                "new_reaction": [{"type": "emoji", "emoji": "👀"}],
            }})
        self.assertEqual([(label, event["topic_id"], event["message_id"]) for label, event in self.handed],
                         [("telegram.event.quant", 5, 502)])
        self.assertEqual(self.life.typing, {})

    def test_unchanged_edit_is_dropped_but_changed_and_uncached_edits_pass(self):
        chat = {"id": -400, "type": "supergroup", "is_forum": True}
        original = message("@octo_bot status", chat=chat, message_thread_id=4, is_topic_message=True,
                           entities=[{"type": "mention", "offset": 0, "length": 9}],
                           document={"file_id": "old", "file_unique_id": "stable"})
        same = dict(original, edit_date=100, document={"file_id": "rotated", "file_unique_id": "stable"})
        changed = dict(same, edit_date=101, text="@octo_bot changed")
        changed_media = dict(changed, edit_date=102, document={"file_id": "new", "file_unique_id": "different"})
        self.config["media"]["download_enabled"] = False
        with mock.patch.object(self.life, "refuse", wraps=self.life.refuse) as refuse:
            self.deliver(
                {"update_id": 91, "message": original},
                {"update_id": 92, "edited_message": same},
                {"update_id": 93, "edited_message": changed},
                {"update_id": 94, "edited_message": changed_media},
                {"update_id": 95, "edited_message": dict(changed_media, edit_date=103)},
                {"update_id": 96, "edited_message": dict(same, message_id=42)},
            )
        self.assertEqual([call.args[1] for call in refuse.call_args_list], ["message_edit_unchanged"] * 2)
        self.assertEqual([event["event"] for _, event in self.handed], ["message", "message_edited", "message_edited", "message_edited"])
        self.assertEqual(self.handed[1][1]["message"]["text"], "@octo_bot changed")
        self.assertEqual(self.handed[-1][1]["message_id"], 42)

    def test_outbound_allowlist_guards_explicit_implicit_and_source_chats(self):
        self.configure_routes(outbound=[111, -400, "@Trusted_Channel"])
        for seq, op, args in [
            (10, "send_message", {"chat_id": 222, "text": "blocked"}),
            (11, "send_file", {"chat_id": 222, "file_id": "file"}),
            (12, "get_chat", {"chat_id": "@unknown_channel"}),
            (13, "forward_message", {"chat_id": 111, "from_chat_id": -401, "message_id": 5}),
            (14, "copy_message", {"chat_id": -401, "from_chat_id": 111, "message_id": 5}),
            (15, "send_chat_action", {"chat_id": 222}),
        ]:
            with self.subTest(operation=op):
                _, result = self.request(seq, f"telegram.{op}", args)
                self.assertEqual(result["error"]["code"], "outbound_chat_not_allowed")
        self.life.access["home_chat"] = 222
        self.assertEqual(self.request(16, "telegram.send_message", {"text": "blocked"})[1]["error"]["code"], "outbound_chat_not_allowed")
        self.assertEqual(self.api.calls, [])
        self.life.access["home_chat"] = -400
        self.assertTrue(self.request(17, "telegram.send_message", {"text": "ok"})[1]["ok"])
        self.assertTrue(self.request(18, "telegram.get_chat", {"chat_id": "@trusted_channel"})[1]["ok"])
        self.assertTrue(self.request(19, "telegram.copy_message", {"chat_id": -400, "from_chat_id": 111, "message_id": 5})[1]["ok"])

    def request(self, seq, operation, arguments, correlation_id="call-1", label="telegram.operation.request"):
        body = {"operation": operation, "arguments": arguments, "correlation_id": correlation_id} if correlation_id else {"operation": operation, "arguments": arguments}
        handed = len(self.handed)
        with mock.patch.object(self.boundary, "materialize_movement_payload", return_value=(label, json.dumps(body).encode("utf-8"), f"{seq:064x}")), mock.patch.object(self.boundary, "hand_artifact", side_effect=self.hand):
            self.life.process_request(seq, b"x" * 32, "run_a", self.module.now_ms())
        return self.handed[-1] if len(self.handed) > handed else None

    def test_send_message_answers_once_with_its_result(self):
        label, result = self.request(1, "telegram.send_message", {"text": "word " * 1700, "reply_to_message_id": 5, "buttons": [[{"text": "OK", "data": "ok"}]]})
        sends = [params for method, params in self.api.calls if method == "sendMessage"]
        self.assertEqual(len(sends), 3)
        self.assertEqual({params["chat_id"] for params in sends}, {111})
        self.assertEqual(["reply_parameters" in params for params in sends], [True, False, False])
        self.assertEqual(["reply_markup" in params for params in sends], [False, False, True])
        self.assertEqual((label, result), ("telegram.operation.result", {"label": "telegram.operation.result", "operation": "telegram.send_message", "correlation_id": "call-1", "ok": True, "result": {"chat_id": 111, "message_ids": [501, 502, 503]}}))
        self.assertIn("111:503", self.life.load_state()["bot_messages"])
        self.assertEqual(self.request(1, "telegram.send_message", {"text": "word " * 1700})[1], result)
        self.assertEqual(len([call for call in self.api.calls if call[0] == "sendMessage"]), 3)
        self.assertEqual(os.listdir(self.boundary.REQUEST_DIR), [])
        self.assertEqual(self.request(2, "telegram.get_chat", {"chat_id": "@octo_news"})[1]["result"], {"method": "getChat", "result": True})
        with mock.patch.dict(os.environ, {"TELEGRAM_ALLOWED_USERS": "111,222"}):
            access = self.module.resolve_access(self.config)
        with self.assertRaisesRegex(ValueError, "names no chat_id"):
            self.module.Life(self.config, access, BOT, self.api).target({})

    def test_requests_fail_closed_and_uncertain_effects_are_not_repeated(self):
        refusals = (
            ("telegram.send_message", {"text": "x"}, None, "malformed_request"),
            ("telegram.ban_member", {}, "call-2", "unknown_operation"),
            ("telegram.send_message", {"text": "x", "chat": 1}, "call-3", "invalid_arguments"),
            ("telegram.edit_message", {"message_id": 3}, "call-4", "invalid_arguments"),
        )
        for seq, (operation, arguments, correlation_id, code) in enumerate(refusals, start=10):
            result = self.request(seq, operation, arguments, correlation_id)[1]
            self.assertEqual((result["correlation_id"], result["ok"], result["error"]["code"]), (correlation_id, False, code))
        self.assertIsNone(self.request(20, "telegram.send_message", {"text": "x"}, label="telegram.operation"))
        self.api.failure = TelegramWireError("transport_error", "unreachable")
        with self.assertRaises(self.module.RetryOutbound):
            self.request(21, "telegram.send_message", {"text": "hello"})
        self.assertEqual(os.listdir(self.boundary.REQUEST_DIR), [])
        self.api.failure = TelegramWireError("transport_uncertain", "reset after send")
        self.assertEqual(self.request(22, "telegram.send_message", {"text": "hello"})[1]["error"]["code"], "indeterminate_external_effect")
        self.api.failure = TelegramWireError("telegram_error", "chat not found", description="Bad Request: chat not found")
        self.assertEqual(self.request(23, "telegram.send_message", {"text": "hello"})[1]["error"]["code"], "telegram_refused")
        self.api.failure = None
        self.boundary.record_request("telegram-result-24-" + f"{24:064x}"[:16], {"operation": "telegram.send_message"})
        calls = len(self.api.calls)
        result = self.request(24, "telegram.send_message", {"text": "hello"})[1]
        self.assertEqual((result["error"]["code"], len(self.api.calls)), ("indeterminate_external_effect", calls))

    def test_tokens_access_and_secrets_fail_closed(self):
        with mock.patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": ""}):
            with self.assertRaisesRegex(ValueError, "not configured"):
                self.module.resolve_token(self.config)
        with mock.patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": "not-a-token"}):
            with self.assertRaisesRegex(ValueError, "malformed"):
                self.module.resolve_token(self.config)
        with mock.patch.dict(os.environ, {"TELEGRAM_ALLOWED_USERS": ""}):
            with self.assertRaisesRegex(ValueError, "allowed users are not configured"):
                self.module.resolve_access(self.config)
        sanitize = self.module.make_sanitizer(self.config)
        leaked = sanitize({"url": "https://api.telegram.org/bot123456:" + "B" * 35 + "/getMe", "other": "987654:" + "Z" * 40})
        self.assertNotIn("B" * 35, json.dumps(leaked))
        self.assertNotIn("Z" * 40, json.dumps(leaked))

    def test_ledger_fallback_reads_only_this_interface_outbound(self):
        rows = [
            {"seq": 5, "kind": "InterfaceOutbound", "from": {"Interface": "world_provider_x"}, "to": {"Interface": "world_slack"}},
            {"seq": 6, "kind": "InterfaceArrival", "from": {"Interface": "world_telegram"}, "to": {"Interface": "world_provider_x"}},
            {"seq": 7, "kind": "InterfaceOutbound", "from": {"Interface": "world_provider_x"}, "to": {"Interface": "world_telegram"}, "artifact": {"content": [0] * 32},
             "invocation_metadata": {"runtime": {"run": "run_t", "ee": "ee_t", "worker": "system_worker_operator_task", "checkpoint": "cp_t", "interface": "world_telegram", "epoch": 0}}},
        ]
        Path(os.environ["OCTOPUS_MOVEMENTS_JSONL"]).write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        self.assertEqual(self.boundary.read_outbound(0, self.config), [(7, [0] * 32, "run_t")])
        self.assertEqual(self.boundary.read_outbound(8, self.config), [])
        Path(os.environ["OCTOPUS_MOVEMENTS_JSONL"]).write_text('{"seq":9}', encoding="utf-8")
        self.boundary._LEDGER_FALLBACK.update({"offset": 0, "size": 0, "identity": None})
        with self.assertRaisesRegex(RuntimeError, "partial"):
            self.boundary.read_ledger(0, 16, 1024)


if __name__ == "__main__":
    unittest.main()
