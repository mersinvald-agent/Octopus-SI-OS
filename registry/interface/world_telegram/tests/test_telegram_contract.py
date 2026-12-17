import base64
import builtins
import hashlib
import importlib
import json
import mimetypes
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
        without_pilot = json.loads(json.dumps(self.config))
        without_pilot.pop("question_pilot", None)
        contract.validate_config(without_pilot)
        bad_pilot = json.loads(json.dumps(self.config))
        bad_pilot["question_pilot"] = {"chat_id": 100, "topic_id": 1098, "actor_id": 108157884}
        with self.assertRaisesRegex(ValueError, "exact forum chat"):
            contract.validate_config(bad_pilot)
        bad_pilot_keys = json.loads(json.dumps(self.config))
        bad_pilot_keys["question_pilot"] = {"chat_id": -1005752643077, "topic_id": 1098, "user_id": 108157884}
        with self.assertRaisesRegex(ValueError, "missing|unknown"):
            contract.validate_config(bad_pilot_keys)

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
        self.assertEqual(len(loaded["operations"]), 25)
        self.assertIn("telegram.send_draft", loaded["operations"])
        self.assertIn("telegram.ask_question", loaded["operations"])
        self.assertIn("telegram.delete_topic", loaded["operations"])
        for identity, spec in loaded["operations"].items():
            self.assertTrue(spec["description"].endswith("."), identity)
            self.assertFalse({"anyOf", "oneOf", "allOf"} & set(spec["input_schema"]), identity)
        send = loaded["operations"]["telegram.send_message"]["input_schema"]
        catalog.validate(send, {"text": "pick", "chat_id": "-100123", "buttons": [[{"text": "Yes", "data": "yes"}]]})
        catalog.validate(send, {"blocks": [{"type": "paragraph", "text": "ok"}], "rich": True, "is_rtl": True, "skip_entity_detection": True, "protect_content": True})
        catalog.validate(send, {"text": "![p](tg://photo?id=p1)", "media": [{"id": "p1", "kind": "photo", "file_id": "AgAC"}], "rich": "auto"})
        for arguments, pattern in (({"text": "x", "buttons": [{"text": "flat", "data": "x"}]}, "must be array"), ({"text": "x", "chat_id": "nobody"}, "none of its allowed forms"), ({"text": "x", "html": True}, "unknown properties"), ({"text": "x", "rich": "always"}, "none of its allowed forms")):
            with self.assertRaisesRegex(ValueError, pattern):
                catalog.validate(send, arguments)
        self.assertEqual(contract.validate_args("message.send", {"text": "pick", "chat_id": "-100123", "buttons": [[{"text": "Docs", "url": "https://example.com"}]]}, self.config), {"text": "pick", "chat_id": -100123, "buttons": [[{"text": "Docs", "url": "https://example.com"}]]})
        for handler, arguments, pattern in (
            ("message.send", {"chat_id": 1}, "needs text or blocks"),
            ("message.send", {"text": "x", "blocks": [{"type": "divider"}]}, "both text and blocks"),
            ("message.send", {"text": "x", "rich": False, "is_rtl": True}, "rich=false"),
            ("message.send", {"text": "x", "buttons": [[{"text": "big", "data": "x" * 65}]]}, "64-byte"),
            ("file.send", {"blob_id": "a" * 64, "file_id": "f"}, "exactly one"),
            ("message.edit", {"message_id": 3}, "text, blocks, buttons or both"),
            ("message.draft", {"draft_id": 1}, "needs text or blocks"),
            ("message.draft", {"draft_id": 0, "text": "x"}, "at least 1"),
        ):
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
        self.method_failures = {}

    def call(self, method, params=None, timeout=None, retry_safe=False):
        self.calls.append((method, params or {}))
        queued = self.method_failures.get(method)
        if queued:
            error = queued.pop(0)
            if error is not None:
                raise error
        if self.failure is not None and method in {"sendMessage", "sendRichMessage", "editMessageText", "sendRichMessageDraft", "sendMessageDraft"}:
            raise self.failure
        if method in {"sendMessage", "sendRichMessage"}:
            self.next_message += 1
            return {"message_id": self.next_message, "chat": {"id": params["chat_id"]}}
        if method == "getFile":
            return {"file_id": params["file_id"], "file_path": f"photos/{params['file_id']}.jpg"}
        return True

    def call_multipart(self, method, fields, files):
        self.calls.append((method, fields, files))
        queued = self.method_failures.get(method)
        if queued:
            error = queued.pop(0)
            if error is not None:
                raise error
        self.next_message += 1
        return {"message_id": self.next_message, "chat": {"id": fields["chat_id"]}}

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
        # Classic multi-chunk mode (explicit rich=False) preserves exact 3.1.1 result contract.
        label, result = self.request(1, "telegram.send_message", {"text": "word " * 1700, "rich": False, "reply_to_message_id": 5, "buttons": [[{"text": "OK", "data": "ok"}]]})
        sends = [params for method, params in self.api.calls if method == "sendMessage"]
        self.assertEqual(len(sends), 3)
        self.assertEqual({params["chat_id"] for params in sends}, {111})
        self.assertEqual(["reply_parameters" in params for params in sends], [True, False, False])
        self.assertEqual(["reply_markup" in params for params in sends], [False, False, True])
        self.assertEqual((label, result), ("telegram.operation.result", {"label": "telegram.operation.result", "operation": "telegram.send_message", "correlation_id": "call-1", "ok": True, "result": {"chat_id": 111, "message_ids": [501, 502, 503]}}))
        self.assertIn("111:503", self.life.load_state()["bot_messages"])
        self.assertEqual(self.request(1, "telegram.send_message", {"text": "word " * 1700, "rich": False})[1], result)
        self.assertEqual(len([call for call in self.api.calls if call[0] == "sendMessage"]), 3)
        self.assertEqual(os.listdir(self.boundary.REQUEST_DIR), [])
        # Same 8,500-char text in default rich="auto" fits in ONE sendRichMessage call.
        _, auto_result = self.request(3, "telegram.send_message", {"text": "word " * 1700, "reply_to_message_id": 5, "buttons": [[{"text": "OK", "data": "ok"}]]})
        rich_sends = [params for method, params in self.api.calls if method == "sendRichMessage"]
        self.assertEqual(len(rich_sends), 1)
        self.assertTrue(auto_result["ok"])
        self.assertEqual(auto_result["result"], {"chat_id": 111, "message_ids": [504], "rich": True})
        self.assertIn("reply_parameters", rich_sends[0])
        self.assertIn("reply_markup", rich_sends[0])
        self.assertNotIn("link_preview_options", rich_sends[0])
        self.assertEqual(self.request(2, "telegram.get_chat", {"chat_id": "@octo_news"})[1]["result"], {"method": "getChat", "result": True})
        with mock.patch.dict(os.environ, {"TELEGRAM_ALLOWED_USERS": "111,222"}):
            access = self.module.resolve_access(self.config)
        with self.assertRaisesRegex(ValueError, "names no chat_id"):
            self.module.Life(self.config, access, BOT, self.api).target({})

    def test_rich_message_auto_selection_overrides_and_options(self):
        # Simple short Markdown uses classic sendMessage without rich key.
        _, simple = self.request(101, "telegram.send_message", {"text": "Hello **world** and `code`"})
        self.assertEqual(self.api.calls[-1][0], "sendMessage")
        self.assertEqual(simple["result"], {"chat_id": 111, "message_ids": [501]})

        # GFM table triggers automatic sendRichMessage.
        table_md = "## Metrics\n\n| Service | Status |\n| --- | ---: |\n| API | OK |"
        _, rich_res = self.request(102, "telegram.send_message", {"text": table_md, "topic_id": 7, "silent": True, "protect_content": True})
        method, params = self.api.calls[-1]
        self.assertEqual(method, "sendRichMessage")
        self.assertEqual(params["message_thread_id"], 7)
        self.assertTrue(params["disable_notification"])
        self.assertTrue(params["protect_content"])
        self.assertNotIn("link_preview_options", params)
        self.assertIn("| Service | Status |", params["rich_message"]["markdown"])
        self.assertEqual(rich_res["result"], {"chat_id": 111, "message_ids": [502], "rich": True})

        # rich=False overrides auto-detection even on tables.
        _, forced_classic = self.request(103, "telegram.send_message", {"text": table_md, "rich": False})
        self.assertEqual(self.api.calls[-1][0], "sendMessage")
        self.assertEqual(forced_classic["result"], {"chat_id": 111, "message_ids": [503]})

        # Explicit rich=True + is_rtl + skip_entity_detection on short text.
        _, forced_rich = self.request(104, "telegram.send_message", {"text": "שלום עולם", "rich": True, "is_rtl": True, "skip_entity_detection": True})
        method, params = self.api.calls[-1]
        self.assertEqual(method, "sendRichMessage")
        self.assertEqual(params["rich_message"], {"markdown": "שלום עולם", "is_rtl": True, "skip_entity_detection": True})
        self.assertTrue(forced_rich["result"]["rich"])

        # Structured Bot API 10.5 blocks (expandable_blockquote.blocks + compact table).
        blocks = [
            {"type": "heading", "size": 1, "text": "Release Report"},
            {
                "type": "table",
                "is_bordered": True,
                "is_striped": True,
                "is_compact": True,
                "cells": [
                    [{"is_header": True, "text": "Pkg"}, {"is_header": True, "text": "Ver"}],
                    [{"text": {"type": "code", "text": "world_telegram"}}, {"text": "3.2.0"}],
                ],
            },
            {
                "type": "expandable_blockquote",
                "blocks": [{"type": "paragraph", "text": "Detailed trace"}],
            },
        ]
        _, blocks_res = self.request(105, "telegram.send_message", {"blocks": blocks})
        method, params = self.api.calls[-1]
        self.assertEqual(method, "sendRichMessage")
        self.assertEqual(len(params["rich_message"]["blocks"]), 3)
        self.assertEqual(params["rich_message"]["blocks"][2]["type"], "expandable_blockquote")
        self.assertTrue(blocks_res["result"]["rich"])

    def test_rich_message_inline_media_blob_multipart_upload(self):
        png = b"\x89PNG\r\n\x1a\nfake-png"
        blob_id = octopus_content_hash(png)
        (Path(os.environ["OCTOPUS_BLOBS_DIR"]) / blob_id).write_bytes(png)

        # Inline media in Markdown via ergonomic shortcut (kind + blob_id + filename).
        _, res = self.request(110, "telegram.send_message", {
            "text": "# Chart\n\n![Latency](tg://photo?id=chart1)",
            "media": [{"id": "chart1", "kind": "photo", "blob_id": blob_id, "filename": "chart.png"}],
        })
        self.assertTrue(res["ok"])
        self.assertTrue(res["result"]["rich"])
        method, fields, files = self.api.calls[-1]
        self.assertEqual(method, "sendRichMessage")
        self.assertEqual(fields["rich_message"]["media"], [{"id": "chart1", "media": {"type": "photo", "media": "attach://rich_attach_0"}}])
        self.assertEqual(files, {"rich_attach_0": ("chart.png", "image/png", png)})

        # Structured photo block with blob_id + filename.
        _, block_res = self.request(111, "telegram.send_message", {
            "blocks": [{"type": "photo", "photo": {"type": "photo", "blob_id": blob_id, "filename": "plot.png"}}],
        })
        self.assertTrue(block_res["ok"])
        method, fields, files = self.api.calls[-1]
        self.assertEqual(method, "sendRichMessage")
        self.assertEqual(fields["rich_message"]["blocks"][0]["photo"]["media"], "attach://rich_attach_0")
        self.assertEqual(files["rich_attach_0"][:2], ("plot.png", "image/png"))

    def test_rich_message_graceful_fallback_and_non_fallback_errors(self):
        table_md = "| A | B |\n| - | - |\n| 1 | 2 |"

        # 1. Auto-rich 400 parse refusal -> classic HTML fallback.
        self.api.method_failures["sendRichMessage"] = [
            TelegramWireError("telegram_error", "Bad Request", method="sendRichMessage", status=400, error_code=400, description="Bad Request: can't parse rich markdown")
        ]
        _, fb_html = self.request(120, "telegram.send_message", {"text": table_md})
        self.assertTrue(fb_html["ok"])
        self.assertEqual(fb_html["result"], {"chat_id": 111, "message_ids": [501], "rich": False, "fallback": "classic_html"})
        self.assertEqual([c[0] for c in self.api.calls[-2:]], ["sendRichMessage", "sendMessage"])
        self.assertEqual(self.api.calls[-1][1]["parse_mode"], "HTML")

        # 2. Auto-rich 400 refusal AND classic HTML 400 parse refusal -> lossless plain text fallback.
        self.api.method_failures["sendRichMessage"] = [
            TelegramWireError("telegram_error", "Bad Request", method="sendRichMessage", status=400, error_code=400, description="Bad Request: unsupported rich block")
        ]
        self.api.method_failures["sendMessage"] = [
            TelegramWireError("telegram_error", "Bad Request", method="sendMessage", status=400, error_code=400, description="Bad Request: can't parse entities")
        ]
        _, fb_text = self.request(121, "telegram.send_message", {"text": table_md})
        self.assertTrue(fb_text["ok"])
        self.assertEqual(fb_text["result"], {"chat_id": 111, "message_ids": [502], "rich": False, "fallback": "classic_text"})
        self.assertNotIn("parse_mode", self.api.calls[-1][1])
        self.assertIn("| A | B |", self.api.calls[-1][1]["text"])

        # 3. Auto-rich 404 Not Found (older local Bot API server) -> classic HTML fallback.
        self.api.method_failures["sendRichMessage"] = [
            TelegramWireError("unauthorized", "Not Found", method="sendRichMessage", status=404, error_code=404, description="Not Found")
        ]
        _, fb_404 = self.request(122, "telegram.send_message", {"text": table_md})
        self.assertTrue(fb_404["ok"])
        self.assertEqual(fb_404["result"]["fallback"], "classic_html")

        # 4. Explicit rich=True NEVER falls back.
        self.api.method_failures["sendRichMessage"] = [
            TelegramWireError("telegram_error", "Bad Request", method="sendRichMessage", status=400, error_code=400, description="Bad Request: can't parse rich markdown")
        ]
        _, explicit_fail = self.request(123, "telegram.send_message", {"text": table_md, "rich": True})
        self.assertFalse(explicit_fail["ok"])
        self.assertEqual(explicit_fail["error"]["code"], "telegram_refused")

        # 5. transport_uncertain NEVER falls back (no duplicate sends!).
        self.api.method_failures["sendRichMessage"] = [
            TelegramWireError("transport_uncertain", "reset after send", method="sendRichMessage")
        ]
        before_calls = len(self.api.calls)
        _, uncertain = self.request(124, "telegram.send_message", {"text": table_md})
        self.assertEqual(uncertain["error"]["code"], "indeterminate_external_effect")
        self.assertEqual(len(self.api.calls), before_calls + 1)

        # 6. 401 Unauthorized and 400 chat not found NEVER fall back.
        for seq, err in (
            (125, TelegramWireError("unauthorized", "Unauthorized", method="sendRichMessage", status=401, error_code=401, description="Unauthorized")),
            (126, TelegramWireError("telegram_error", "chat not found", method="sendRichMessage", status=400, error_code=400, description="Bad Request: chat not found")),
        ):
            self.api.method_failures["sendRichMessage"] = [err]
            before_calls = len(self.api.calls)
            _, refused = self.request(seq, "telegram.send_message", {"text": table_md})
            self.assertEqual(refused["error"]["code"], "telegram_refused")
            self.assertEqual(len(self.api.calls), before_calls + 1)

    def test_rich_edit_message_and_fallback(self):
        table_md = "| Col |\n| --- |\n| Val |"
        _, edited = self.request(130, "telegram.edit_message", {"message_id": 42, "text": table_md})
        method, params = self.api.calls[-1]
        self.assertEqual(method, "editMessageText")
        self.assertIn("rich_message", params)
        self.assertNotIn("text", params)
        self.assertNotIn("parse_mode", params)
        self.assertNotIn("link_preview_options", params)
        self.assertEqual(edited["result"], {"chat_id": 111, "message_id": 42, "rich": True})

        # Unchanged rich edit.
        self.api.method_failures["editMessageText"] = [
            TelegramWireError("telegram_error", "not modified", method="editMessageText", status=400, error_code=400, description="Bad Request: message is not modified")
        ]
        _, unchanged = self.request(131, "telegram.edit_message", {"message_id": 42, "text": table_md})
        self.assertEqual(unchanged["result"], {"chat_id": 111, "message_id": 42, "unchanged": True, "rich": True})

        # Auto-rich edit fallback to classic editMessageText on parse refusal.
        self.api.method_failures["editMessageText"] = [
            TelegramWireError("telegram_error", "can't parse rich", method="editMessageText", status=400, error_code=400, description="Bad Request: can't parse rich markdown")
        ]
        _, fb_edit = self.request(132, "telegram.edit_message", {"message_id": 42, "text": table_md})
        self.assertEqual(fb_edit["result"], {"chat_id": 111, "message_id": 42, "rich": False, "fallback": "classic_html"})
        self.assertEqual(self.api.calls[-1][1]["parse_mode"], "HTML")

    def test_send_draft_rich_classic_and_guards(self):
        # Rich draft with <tg-thinking> and stop controls.
        _, rich_draft = self.request(140, "telegram.send_draft", {
            "draft_id": 7,
            "text": "<tg-thinking>Checking logs...</tg-thinking>\n# Status\nWorking...",
            "can_stop": True,
            "keep_on_stop": True,
        })
        self.assertTrue(rich_draft["ok"])
        self.assertEqual(rich_draft["result"], {"chat_id": 111, "draft_id": 7, "rich": True})
        method, params = self.api.calls[-1]
        self.assertEqual(method, "sendRichMessageDraft")
        self.assertEqual((params["draft_id"], params["can_stop"], params["keep_on_stop"]), (7, True, True))
        self.assertIn("<tg-thinking>", params["rich_message"]["markdown"])

        # Draft with explicit thinking block.
        _, block_draft = self.request(141, "telegram.send_draft", {
            "draft_id": 8,
            "blocks": [{"type": "thinking", "text": "Reasoning..."}],
        })
        self.assertTrue(block_draft["ok"])
        self.assertEqual(self.api.calls[-1][0], "sendRichMessageDraft")

        # Simple short draft uses classic sendMessageDraft.
        _, classic_draft = self.request(142, "telegram.send_draft", {"draft_id": 9, "text": "Working on it..."})
        self.assertTrue(classic_draft["ok"])
        self.assertEqual(classic_draft["result"], {"chat_id": 111, "draft_id": 9, "rich": False})
        self.assertEqual(self.api.calls[-1][0], "sendMessageDraft")

        # Draft rejects direct blob upload and URL media inside blocks.
        _, bad_upload = self.request(143, "telegram.send_draft", {
            "draft_id": 10,
            "blocks": [{"type": "photo", "photo": {"type": "photo", "media": "https://example.com/a.png"}}],
        })
        self.assertFalse(bad_upload["ok"])
        self.assertEqual(bad_upload["error"]["code"], "rejected")

    def test_send_file_apparmor_without_etc_mime_types(self):
        raw_open = builtins.open
        opened_etc = []

        def guarded_open(file, *args, **kwargs):
            if str(file) == "/etc/mime.types":
                opened_etc.append(str(file))
                raise PermissionError(13, "Permission denied", "/etc/mime.types")
            return raw_open(file, *args, **kwargs)

        samples = [
            ("photo", "chart.png", b"\x89PNG\r\n\x1a\ndata", "image/png"),
            ("document", "report.pdf", b"%PDF-1.7\nbody", "application/pdf"),
            ("document", "data.octopusunknownext", b"raw-bytes", "application/octet-stream"),
        ]
        with (
            mock.patch.object(builtins, "open", side_effect=guarded_open),
            mock.patch.object(mimetypes, "inited", False),
            mock.patch.object(mimetypes, "_db", None),
            mock.patch.object(mimetypes, "knownfiles", ["/etc/mime.types"]),
        ):
            import importlib
            import telegram_life as _tl
            importlib.reload(_tl)
            for seq, (kind, filename, payload, expected_mime) in enumerate(samples, start=150):
                blob_id = octopus_content_hash(payload)
                (Path(os.environ["OCTOPUS_BLOBS_DIR"]) / blob_id).write_bytes(payload)
                _, res = self.request(seq, "telegram.send_file", {"kind": kind, "blob_id": blob_id, "filename": filename})
                self.assertTrue(res["ok"], f"send_file failed for {filename}: {res}")
                _, _, files = self.api.calls[-1]
                uploaded = next(iter(files.values()))
                self.assertEqual(uploaded, (filename, expected_mime, payload))
        self.assertEqual(opened_etc, [])

    def test_incoming_rich_message_and_quote_rich_texts_intake(self):
        chat = {"id": -400, "type": "supergroup", "is_forum": True}
        self.configure_routes(rules=[{"chat_id": -400, "topic_id": 7, "event_label": "telegram.event.ops"}])
        self.config["media"]["download_enabled"] = False
        incoming = {
            "message_id": 77,
            "date": 1730000000,
            "chat": chat,
            "from": {"id": 111, "first_name": "Ann", "is_bot": False},
            "message_thread_id": 7,
            "is_topic_message": True,
            "quote": {"rich_texts": ["quoted rich cell"]},
            "rich_message": {
                "blocks": [
                    {
                        "type": "paragraph",
                        "text": [
                            "😀 ",
                            {"type": "mention", "text": "@octo_bot"},
                            " check ",
                            {"type": "url", "text": "spec", "url": "https://example.com/spec"},
                        ],
                    },
                    {
                        "type": "expandable_blockquote",
                        "blocks": [{"type": "paragraph", "text": "stack trace line"}],
                    },
                    {
                        "type": "document",
                        "document": {"file_id": "doc_1", "file_unique_id": "udoc_1", "file_name": "trace.log", "mime_type": "text/plain", "file_size": 120},
                    },
                ]
            },
        }
        self.deliver({"update_id": 300, "message": incoming})
        self.assertEqual(len(self.handed), 1)
        label, event = self.handed[0]
        self.assertEqual(label, "telegram.event.ops")
        self.assertEqual(event["addressed_by"], "mention")
        self.assertIn("@octo_bot", event["message"]["text"])
        self.assertIn("https://example.com/spec", event["message"]["text"])
        self.assertIn("stack trace line", event["message"]["text"])
        self.assertEqual(event["message"]["quote"], "quoted rich cell")
        self.assertEqual(event["message"]["files"][0]["file_id"], "doc_1")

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


class RichTextRenderTests(unittest.TestCase):
    def test_auto_detection_positive_and_negative_cases(self):
        positives = [
            ("markdown", "# Heading 1\nBody"),
            ("markdown", "#### Heading 4\nBody"),
            ("markdown", "---\nSection"),
            ("markdown", "| A | B |\n| - | - |\n| 1 | 2 |"),
            ("markdown", "- [x] Done\n- [ ] Todo"),
            ("markdown", "Highlight ==important== text"),
            ("markdown", "Inline formula $x^2 + y^2 = z^2$"),
            ("markdown", "Block formula:\n$$E = mc^2$$"),
            ("markdown", "```math\n\\int_0^1 x^2 dx\n```"),
            ("markdown", "<details><summary>More</summary>\nHidden\n</details>"),
            ("markdown", "<blockquote expandable>Long quote</blockquote>"),
            ("markdown", "H<sub>2</sub>O and x<sup>2</sup> and <mark>note</mark>"),
            ("markdown", "Footnote[^1]\n\n[^1]: Source"),
            ("markdown", "> outer\n> > nested"),
            ("markdown", "![pic](tg://photo?id=p1)"),
            ("markdown", '<tg-button url="https://example.com">Open</tg-button>'),
            ("markdown", "a " * 2500),
            ("html", "<table><tr><th>A</th></tr><tr><td>1</td></tr></table>"),
            ("html", "<h2>Title</h2><p>Body</p>"),
            ("html", "<details><summary>S</summary>Body</details>"),
            ("text", "x" * 4500),
        ]
        for fmt, sample in positives:
            with self.subTest(fmt=fmt, sample=sample[:40]):
                self.assertTrue(render.needs_rich_message(sample, fmt, 4096))

        # Draft-only <tg-thinking> triggers only when allow_draft_tags=True.
        self.assertFalse(render.needs_rich_message("<tg-thinking>step</tg-thinking>", "markdown", 4096, allow_draft_tags=False))
        self.assertTrue(render.needs_rich_message("<tg-thinking>step</tg-thinking>", "markdown", 4096, allow_draft_tags=True))

        negatives = [
            ("markdown", "Simple **bold**, _italic_, ~~strike~~, ||spoiler||, `code`, [link](https://example.com)."),
            ("markdown", "Price is $5 or $10 and total $1,200 today."),
            ("markdown", "- bullet one\n- bullet two\n1. step one"),
            ("markdown", "> single quote line"),
            ("markdown", "Inline code `| a | b |` and `$x^2$` and `<sub>2</sub>`."),
            ("markdown", "```md\n# Heading inside code\n| A | B |\n| - | - |\n| 1 | 2 |\n```"),
            ("html", "<b>bold</b> and <i>italic</i> and <a href=\"https://example.com\">link</a>"),
            ("text", "Short plain message."),
        ]
        for fmt, sample in negatives:
            with self.subTest(fmt=fmt, sample=sample[:40]):
                self.assertFalse(render.needs_rich_message(sample, fmt, 4096))

    def test_rich_html_validation_normalization_and_limits(self):
        # Spoiler span normalization + unsupported named entity replacement.
        raw = '<h1>Title</h1><p><span class="tg-spoiler">secret</span> &rarr; H<sub>2</sub>O &mdash; &#128512;</p>'
        out = render.prepare_rich_messages(text=raw, text_format="html")[0]["html"]
        self.assertIn("<tg-spoiler>secret</tg-spoiler>", out)
        self.assertNotIn("tg-spoiler\"", out)
        self.assertIn("→", out)
        self.assertIn("&mdash;", out)
        self.assertIn("&#128512;", out)

        # Full Bot API 10.5 Rich HTML tags pass validation.
        full_html = (
            '<a name="top"></a><h1>H1</h1><h4>H4</h4><hr>'
            '<table bordered striped compact><tr><th align="left" colspan="2">Hdr</th></tr>'
            '<tr><td><mark>M</mark></td><td><tg-math>x^2</tg-math></td></tr></table>'
            '<details open><summary>More</summary><blockquote expandable>Inner</blockquote></details>'
            '<figure><img src="tg://photo?id=p1" alt="Chart"><figcaption>Cap</figcaption></figure>'
            '<tg-button type="url" url="https://example.com" style="primary">Go</tg-button>'
            '<tg-emoji emoji-id="5368324170671202286">👍</tg-emoji>'
            '<tg-time unix="1730000000" format="wDT">now</tg-time>'
            '<a href="#top">Back</a><footer>Foot</footer>'
        )
        validated = render.prepare_rich_messages(text=full_html, text_format="html")
        self.assertEqual(len(validated), 1)

        # Reject > 20 table columns, unknown tags, unclosed tags, and <tg-thinking> outside drafts.
        too_wide = "<table><tr>" + "".join(f"<th>c{i}</th>" for i in range(21)) + "</tr></table>"
        with self.assertRaisesRegex(ValueError, "20"):
            render.prepare_rich_messages(text=too_wide, text_format="html")
        with self.assertRaisesRegex(ValueError, "script"):
            render.prepare_rich_messages(text="<script>alert(1)</script>", text_format="html")
        with self.assertRaisesRegex(ValueError, "unclosed|open"):
            render.prepare_rich_messages(text="<table><tr><td>open", text_format="html")
        with self.assertRaisesRegex(ValueError, "tg-thinking"):
            render.prepare_rich_messages(text="<tg-thinking>hmm</tg-thinking>", text_format="html", allow_draft=False)
        self.assertEqual(len(render.prepare_rich_messages(text="<tg-thinking>hmm</tg-thinking>", text_format="html", allow_draft=True)), 1)

    def test_rich_markdown_normalization_and_structure_preserving_chunking(self):
        # Escapes generic brackets outside code while preserving valid tags and code spans.
        norm = render.normalize_rich_markdown("Use Vec<String> and `Map<K, V>` and <details><summary>S</summary>x</details> and <https://example.com>")
        self.assertIn("Vec&lt;String&gt;", norm)
        self.assertIn("`Map<K, V>`", norm)
        self.assertIn("<details><summary>S</summary>x</details>", norm)
        self.assertIn("<https://example.com>", norm)

        # Giant GFM table (> 32,768 chars) splits cleanly repeating header & separator in every chunk.
        header = "| ID | Payload | Notes |\n| --- | --- | ---: |\n"
        rows = "\n".join(f"| {i:04d} | {'data_' * 18}{i} | ok |" for i in range(420))
        chunks = render.prepare_rich_messages(text=header + rows, text_format="markdown")
        self.assertGreaterEqual(len(chunks), 2)
        for chunk in chunks:
            md = chunk["markdown"]
            self.assertLessEqual(len(md), render.RICH_MAX_CHARS)
            self.assertIn("| ID | Payload | Notes |", md)
            self.assertIn("| --- | --- | ---: |", md)
        combined = "\n".join(c["markdown"] for c in chunks)
        self.assertIn("| 0000 |", combined)
        self.assertIn("| 0419 |", combined)

        # Giant fenced code block (> 32,768 chars) re-opens and re-closes with language.
        big_code = "```python\n" + "\n".join(f"x_{i} = {'value' * 16}  # line {i}" for i in range(450)) + "\n```"
        code_chunks = render.prepare_rich_messages(text=big_code, text_format="markdown")
        self.assertGreaterEqual(len(code_chunks), 2)
        for chunk in code_chunks:
            md = chunk["markdown"]
            self.assertLessEqual(len(md), render.RICH_MAX_CHARS)
            self.assertTrue(md.startswith("```python\n"))
            self.assertTrue(md.endswith("\n```"))

        # Giant HTML table (> 32,768 chars) repeats header row across chunks and stays valid HTML.
        html_table = "<table><tr><th>K</th><th>V</th></tr>" + "".join(f"<tr><td>{i}</td><td>{'x' * 90}</td></tr>" for i in range(420)) + "</table>"
        html_chunks = render.prepare_rich_messages(text=html_table, text_format="html")
        self.assertGreaterEqual(len(html_chunks), 2)
        for chunk in html_chunks:
            self.assertLessEqual(len(chunk["html"]), render.RICH_MAX_CHARS)
            self.assertIn("<th>K</th>", chunk["html"])
            render.validate_rich_html(chunk["html"])

    def test_structured_blocks_all_bot_api_10_5_types_and_limits(self):
        rich_text_samples = [
            "plain",
            {"type": "bold", "text": "b"},
            {"type": "italic", "text": "i"},
            {"type": "underline", "text": "u"},
            {"type": "strikethrough", "text": "s"},
            {"type": "spoiler", "text": "sp"},
            {"type": "code", "text": "c"},
            {"type": "subscript", "text": "2"},
            {"type": "superscript", "text": "3"},
            {"type": "marked", "text": "m"},
            {"type": "url", "text": "lnk", "url": "https://example.com"},
            {"type": "anchor", "name": "top"},
            {"type": "anchor_link", "text": "top", "anchor_name": "top"},
            {"type": "reference", "name": "fn1", "text": "Note 1"},
            {"type": "reference_link", "text": "1", "reference_name": "fn1"},
            {"type": "custom_emoji", "alternative_text": "👍", "custom_emoji_id": "5368324170671202286"},
            {"type": "date_time", "text": "now", "unix_time": 1730000000, "date_time_format": "wDT"},
            {"type": "mathematical_expression", "expression": "x^2"},
            {"type": "ton_address", "text": "EQD123", "address": "EQD123"},
            {"type": "button", "button": {"text": "Go", "url": "https://example.com", "style": "primary"}},
        ]
        all_blocks = [
            {"type": "anchor", "name": "sec1"},
            {"type": "heading", "size": 1, "text": "Title"},
            {"type": "paragraph", "text": rich_text_samples},
            {"type": "mathematical_expression", "expression": "E = mc^2"},
            {
                "type": "list",
                "items": [
                    {"value": 1, "type": "1", "blocks": [{"type": "paragraph", "text": "item"}]},
                    {"has_checkbox": True, "is_checked": True, "blocks": [{"type": "paragraph", "text": "done"}]},
                ],
            },
            {"type": "blockquote", "blocks": [{"type": "paragraph", "text": "quote"}], "credit": "author"},
            {"type": "expandable_blockquote", "blocks": [{"type": "paragraph", "text": "folded"}]},
            {"type": "pullquote", "text": "pull", "credit": "speaker"},
            {"type": "pre", "text": "print(1)", "language": "python"},
            {"type": "details", "summary": "Details", "blocks": [{"type": "paragraph", "text": "body"}], "is_open": True},
            {"type": "divider"},
            {"type": "table", "is_bordered": True, "is_striped": True, "is_compact": True, "cells": [[{"is_header": True, "text": "A"}]]},
            {"type": "buttons", "buttons": [{"text": "Yes", "callback_data": "yes", "style": "success"}]},
            {"type": "photo", "photo": {"type": "photo", "media": "file_photo_1"}},
            {"type": "video", "video": {"type": "video", "media": "file_video_1"}},
            {"type": "animation", "animation": {"type": "animation", "media": "file_anim_1"}},
            {"type": "audio", "audio": {"type": "audio", "media": "file_audio_1"}},
            {"type": "voice_note", "voice_note": {"type": "voice_note", "media": "file_voice_1"}},
            {"type": "document", "document": {"type": "document", "media": "file_doc_1"}},
            {"type": "collage", "blocks": [{"type": "photo", "photo": {"type": "photo", "media": "p1"}}, {"type": "photo", "photo": {"type": "photo", "media": "p2"}}]},
            {"type": "slideshow", "blocks": [{"type": "photo", "photo": {"type": "photo", "media": "s1"}}, {"type": "photo", "photo": {"type": "photo", "media": "s2"}}]},
            {"type": "map", "location": {"latitude": 51.5074, "longitude": -0.1278}, "zoom": 12, "width": 600, "height": 400},
            {"type": "footer", "text": "Footer"},
        ]
        msgs = render.prepare_rich_messages(blocks=all_blocks)
        self.assertEqual(len(msgs), 1)
        self.assertEqual(len(msgs[0]["blocks"]), len(all_blocks))

        # Draft-only thinking block rejected in regular send, accepted in draft.
        with self.assertRaisesRegex(ValueError, r"(?i)draft"):
            render.prepare_rich_messages(blocks=[{"type": "thinking", "text": "step"}], allow_draft=False)
        self.assertEqual(len(render.prepare_rich_messages(blocks=[{"type": "thinking", "text": "step"}], allow_draft=True)), 1)

        # Output-only RichBlockListItem.label is rejected on InputRichBlockListItem.
        with self.assertRaisesRegex(ValueError, r"label"):
            render.prepare_rich_messages(
                blocks=[{"type": "list", "items": [{"label": "1.", "blocks": [{"type": "paragraph", "text": "x"}]}]}]
            )

        # Rejects > 8 buttons per row, map width+height > 10000, > 20 table cols.
        with self.assertRaisesRegex(ValueError, "8"):
            render.prepare_rich_messages(blocks=[{"type": "buttons", "buttons": [{"text": f"B{i}", "callback_data": f"b{i}"} for i in range(9)]}])
        with self.assertRaisesRegex(ValueError, "10000"):
            render.prepare_rich_messages(blocks=[{"type": "map", "location": {"latitude": 0, "longitude": 0}, "zoom": 5, "width": 6000, "height": 5000}])
        with self.assertRaisesRegex(ValueError, "20"):
            render.prepare_rich_messages(blocks=[{"type": "table", "cells": [[{"text": str(i)} for i in range(21)]]}])

        # Block chunking splits > 460 blocks across multiple InputRichMessage payloads.
        many_blocks = [{"type": "paragraph", "text": f"Line {i}"} for i in range(520)]
        chunked = render.prepare_rich_messages(blocks=many_blocks)
        self.assertEqual(len(chunked), 2)
        self.assertEqual(sum(len(m["blocks"]) for m in chunked), 520)


if __name__ == "__main__":
    unittest.main()
