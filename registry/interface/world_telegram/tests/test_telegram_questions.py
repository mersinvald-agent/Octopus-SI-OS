from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import threading
import unittest
from unittest import mock

import test_telegram_contract as base
import telegram_questions


class FakeBotApi(base.FakeApi):
    def call(self, method, params=None, **kwargs):
        result = super().call(method, params, **kwargs)
        if method == "sendMessage":
            result.update({"from": {"id": 999, "is_bot": True}, "message_thread_id": params["message_thread_id"]})
        return result


class QuestionTests(unittest.TestCase):
    setUp_driver = base.LifeTests.setUp
    tearDown = base.LifeTests.tearDown
    configure_routes = base.LifeTests.configure_routes
    deliver = base.LifeTests.deliver
    hand = base.LifeTests.hand
    request = base.LifeTests.request

    chat = {"id": -400, "type": "supergroup", "is_forum": True}
    labels = {4: "telegram.event", 26: "telegram.event.administratum",
              75: "telegram.event.cogitator", 19: "telegram.event.agent_feed"}
    origin_key = "update-" + "a" * 64

    def setUp(self):
        self.setUp_driver()
        self.api = FakeBotApi()
        self.configure_routes(
            [{"chat_id": -400, "topic_id": t, "event_label": label} for t, label in self.labels.items() if t != 4],
            default_users=[111], outbound=[-400],
        )

    def restart(self):
        self.life = self.module.Life(self.config, self.module.resolve_access(self.config), base.BOT, self.api)

    def origin_fixture(self, topic=4):
        boundary = self.boundary
        event = {"event": "message", "event_key": self.origin_key, "chat": self.chat,
                 "from": {"id": 111}, "topic_id": topic, "message_id": 16}
        data = boundary.encode(event)
        manifest = boundary.materialize_artifact(self.labels[topic], data, f"telegram-event-{self.origin_key}")
        artifact_id = boundary.materialized_artifact_id(manifest, 10000)
        digest = base.octopus_content_hash(data)
        (Path(boundary.BLOBS_DIR) / digest).write_bytes(data)
        manifest_bytes = boundary.encode({"label": self.labels[topic], "payload_content_hash": digest})
        artifact_digest = base.octopus_content_hash(manifest_bytes)
        (Path(boundary.BLOBS_DIR) / artifact_digest).write_bytes(manifest_bytes)
        move = {"seq": 2, "kind": "InterfaceArrival", "from": {"Interface": "world_telegram"},
                "artifact": {"id": artifact_id, "content": list(bytes.fromhex(artifact_digest))},
                "recorded_at_unix_ms": self.module.now_ms(), "invocation_metadata": {
                    "runtime": {"run": "run_a", "interface": "world_telegram"}}}
        line = boundary.encode(move) + b"\n"
        Path(boundary.MOVEMENTS_JSONL).write_bytes(line)
        with sqlite3.connect(boundary.LEDGER_INDEX_SQLITE) as db:
            db.executescript("CREATE TABLE index_meta(key,value); INSERT INTO index_meta VALUES('schema_version','4');"
                             "CREATE TABLE movements(start_offset,end_offset,kind,from_kind,from_id,runtime_run,artifact_id,seq);")
            db.execute("INSERT INTO movements VALUES (0,?,'InterfaceArrival','interface','world_telegram','run_a',?,2)",
                       (len(line), artifact_id))

    def ask(self, topic=4, slot=1, initialize=True):
        if initialize:
            self.origin_fixture(topic)
        self.config["question_pilot"] = {"chat_id": -400, "topic_id": topic, "actor_id": 111}
        args = {"text": "Что дальше?", "choices": ["Первый", "Второй"], "origin_event_key": self.origin_key, "slot": slot}
        return self.life.questions.ask(args, "run_a", 3)

    def callback(self, uid, result, *, choice="0", actor=111, topic=None, chat=None, message_id=None):
        msg = base.message("Question", self.chat if chat is None else chat,
                           sender=999, message_id=result["message_id"] if message_id is None else message_id)
        if topic is not None:
            msg.update(message_thread_id=topic, is_topic_message=True)
        return {"update_id": uid, "callback_query": {"id": f"cb-{uid}", "from": {"id": actor},
                                                      "message": msg, "data": f"oq1:{result['question_id']}:{choice}"}}

    def reply(self, uid, result, *, actor=111, topic=4, prompt=502, text="Мой ответ <b>как данные</b>"):
        return {"update_id": uid, "message": base.message(text, self.chat, sender=actor, message_id=uid,
                message_thread_id=topic, reply_to_message={"message_id": prompt, "from": {"id": 999},
                    "text": f"{telegram_questions.FORCE_TEXT} {result['question_id']}"})}

    def test_inline_choice_edits_clears_and_emits_once_after_restart(self):
        result = self.ask(26)
        self.assertEqual(self.ask(26, initialize=False), result)
        send = self.api.calls[0][1]
        self.assertEqual(send["message_thread_id"], 26)
        self.assertFalse(send["reply_parameters"]["allow_sending_without_reply"])
        self.assertEqual(len(send["reply_markup"]["inline_keyboard"]), 3)
        self.assertNotIn("force_reply", send["reply_markup"])
        self.restart()
        self.deliver(self.callback(100, result), self.callback(101, result, choice="1"))
        self.restart()
        self.deliver(self.callback(102, result))
        self.assertEqual([m for m, _ in self.api.calls], [
            "sendMessage", "answerCallbackQuery", "editMessageText", "answerCallbackQuery", "answerCallbackQuery"])
        self.assertEqual(self.api.calls[2][1]["reply_markup"], {"inline_keyboard": []})
        [(label, event)] = self.handed
        self.assertEqual((label, event["topic_id"], event["event"]), (self.labels[26], 26, "question_answer"))
        self.assertEqual((event["question"]["choice_index"], event["question"]["text"]), (0, "Первый"))
        self.assertIs(event["untrusted_external_data"], True)

    def test_custom_force_reply_consumes_only_matching_unedited_reply(self):
        result = self.ask(75)
        self.deliver(self.callback(100, result, choice="custom"))
        self.assertEqual(self.handed, [])
        self.restart()
        self.deliver(self.callback(101, result, choice="custom"),
                     self.reply(102, result, actor=222, topic=75), self.reply(103, result, topic=4),
                     self.reply(104, result, prompt=123, topic=75))
        edited = self.reply(105, result, topic=75)
        edited["edited_message"] = edited.pop("message")
        self.deliver(edited, self.reply(106, result, topic=75), self.reply(107, result, topic=75))
        sends = [p for m, p in self.api.calls if m == "sendMessage"]
        self.assertEqual(len(sends), 2)
        force = sends[1]
        self.assertEqual(force["reply_markup"], {"force_reply": True, "selective": True})
        self.assertEqual(force["message_thread_id"], 75)
        self.assertEqual(force["reply_parameters"], {"message_id": 16, "allow_sending_without_reply": False})
        [(label, event)] = self.handed
        self.assertEqual((label, event["question"]["mode"], event["question"]["text"]),
                         (self.labels[75], "text", "Мой ответ <b>как данные</b>"))

    def test_generic_buttons_route_by_explicit_or_remembered_topic_without_affecting_sink(self):
        uid = 200
        for topic in (4, 26, 75, 19):
            for via_receipt in (False, True):
                uid += 1
                result = {"message_id": uid, "question_id": "unused"}
                if via_receipt:
                    self.life.remember({"chat": self.chat, "message_id": uid}, -400, topic)
                update = self.callback(uid, result, topic=None if via_receipt else topic)
                update["callback_query"]["data"] = "legacy"
                self.assertEqual(self.life.chat_key(update), (-400, topic))
                self.deliver(update)
        unknown = self.callback(230, {"message_id": 9999, "question_id": "unused"})
        unknown["callback_query"]["data"] = "legacy"
        self.deliver(unknown)
        self.assertEqual([(label, event["topic_id"]) for label, event in self.handed],
                         [(label, t) for t, label in self.labels.items() for _ in range(2)])

    def test_wrong_actor_chat_prompt_topic_and_unknown_question_do_not_continue(self):
        result = self.ask()
        self.life.access["users"].add(222)
        self.deliver(self.callback(101, result, actor=222), self.callback(102, result, chat=dict(self.chat, id=-401)),
                     self.callback(103, result, topic=26), self.callback(104, result, message_id=888),
                     self.callback(105, dict(result, question_id="0" * 32)),
                     self.callback(106, result, choice="5"))
        self.assertEqual(self.handed, [])
        self.assertEqual(len([m for m, _ in self.api.calls if m == "editMessageText"]), 0)
        self.assertNotIn("cb-102", [p["callback_query_id"] for m, p in self.api.calls if m == "answerCallbackQuery"])

    def test_canonical_origin_and_policy_fail_closed(self):
        self.origin_fixture()
        self.config["question_pilot"] = {"chat_id": -400, "topic_id": 4, "actor_id": 111}
        args = {"text": "Q?", "choices": ["OK"], "origin_event_key": self.origin_key}
        for run, before in [("run_b", 3), ("run_a", 2)]:
            with self.assertRaisesRegex(ValueError, "admitted to this run"):
                self.life.questions.ask(args, run, before)
        self.life.routing["outbound_chats"] = {-401}
        with self.assertRaisesRegex(ValueError, "allowlists"):
            self.life.questions.ask(args, "run_a", 3)
        self.life.routing["outbound_chats"] = {-400}
        with sqlite3.connect(self.boundary.LEDGER_INDEX_SQLITE) as db:
            db.execute("UPDATE movements SET runtime_run='run_b'")
        with self.assertRaisesRegex(ValueError, "admitted to this run"):
            self.life.questions.ask(args, "run_b", 3)
        self.assertEqual(self.api.calls, [])

    def test_opt_in_fence_refuses_disabled_other_chat_topic_or_actor(self):
        self.origin_fixture()
        args = {"text": "Q?", "choices": ["OK"], "origin_event_key": self.origin_key}
        for pilot in (None, {"chat_id": -401, "topic_id": 4, "actor_id": 111},
                      {"chat_id": -400, "topic_id": 1098, "actor_id": 111},
                      {"chat_id": -400, "topic_id": 4, "actor_id": 222}):
            self.config["question_pilot"] = pilot
            with self.assertRaisesRegex(ValueError, "allowlists"):
                self.life.questions.ask(args, "run_a", 3)
        self.assertEqual(self.api.calls, [])
        # Also verify missing key disables questions completely, and repo default pins exact pilot coordinates.
        self.config.pop("question_pilot", None)
        with self.assertRaisesRegex(ValueError, "allowlists"):
            self.life.questions.ask(args, "run_a", 3)
        repo_cfg = base.base_config()
        self.assertEqual(repo_cfg["question_pilot"], {"chat_id": -1005752643077, "topic_id": 1098, "actor_id": 108157884})

    def test_operation_dispatch_uses_runtime_run_and_exposes_ask_in_catalog(self):
        self.origin_fixture()
        self.config["question_pilot"] = {"chat_id": -400, "topic_id": 4, "actor_id": 111}
        real_materialize = self.boundary.materialize_movement_payload
        args = dict(text="Q?", choices=["OK"], origin_event_key=self.origin_key)
        content = b"x" * 32
        def materialize(key, config):
            if key == content:
                return ("telegram.operation.request", json.dumps(
                    {"operation": "telegram.ask_question", "arguments": args, "correlation_id": "q1"}).encode(), "1" * 64)
            return real_materialize(key, config)
        with mock.patch.object(self.boundary, "materialize_movement_payload", side_effect=materialize), \
             mock.patch.object(self.boundary, "hand_artifact", side_effect=self.hand):
            self.life.process_request(3, content, "run_a", self.module.now_ms())
        [(label, body)] = self.handed
        self.assertEqual(label, "telegram.operation.result")
        self.assertTrue(body["ok"])
        self.assertEqual(body["result"]["topic_id"], 4)

    def test_crash_after_hand_in_replays_frozen_bytes_and_runtime_idempotency(self):
        result = self.ask()
        update = self.callback(100, result)
        admitted = {}
        boundary = self.boundary
        def hand_with_crash(manifest, evidence):
            artifact = boundary.materialized_artifact_id(manifest, 100000)
            self.assertEqual(evidence[0]["artifact_id"], artifact)
            if artifact not in admitted:
                admitted[artifact] = self.hand(manifest)
                raise RuntimeError("simulated process death after admission")
            raise boundary.ArtifactDeliveryRefused({"refused": {"detail": {
                "artifact_id": artifact, "message": "arrival evidence already exists in the movement ledger"}}})
        def process():
            self.life.process_unit([{"update": update, "update_id": 100, "key": "winning"}])
        with mock.patch.object(boundary, "hand_artifact", side_effect=hand_with_crash), \
             mock.patch.object(boundary, "find_admitted_arrival_seq", side_effect=lambda artifact, _: admitted[artifact]):
            with self.assertRaisesRegex(RuntimeError, "after admission"):
                process()
            self.restart()
            process()
        self.assertEqual(len(self.handed), 1)
        self.assertEqual(next(iter(self.life.questions.load().values()))["phase"], "closed")

    def test_uncertain_force_send_is_not_repeated_or_allowed_to_continue(self):
        result = self.ask()
        update = self.callback(100, result, choice="custom")
        def process():
            self.life.process_unit([{"update": update, "update_id": 100, "key": "custom-click"}])
        with mock.patch.object(self.life, "deliver", side_effect=RuntimeError("uncertain send")):
            with self.assertRaisesRegex(RuntimeError, "uncertain send"):
                process()
        self.restart()
        process()
        self.deliver(self.reply(102, result))
        self.assertEqual([m for m, _ in self.api.calls].count("sendMessage"), 1)
        self.assertEqual(self.handed, [])
        self.assertEqual(next(iter(self.life.questions.load().values()))["phase"], "closed")

    def test_loopback_bot_api_wire_for_custom_reply_and_keyboard_edit(self):
        calls = []
        chat = self.chat
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                method = self.path.rsplit("/", 1)[1]
                params = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                calls.append((method, params))
                result = True
                if method == "sendMessage":
                    result = {"message_id": 500 + sum(m == "sendMessage" for m, _ in calls),
                              "chat": chat, "from": {"id": 999}, "message_thread_id": params["message_thread_id"]}
                body = json.dumps({"ok": True, "result": result}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with mock.patch.dict(os.environ, {
                    self.config["transport"]["api_base_env"]: f"http://127.0.0.1:{server.server_port}",
                    self.config["transport"]["proxy_env"]: "",
                }):
                    self.life.api = base.BotApi(self.config, "123456:" + "Z" * 35)
                result = self.ask()
                self.deliver(self.callback(100, result, choice="custom"), self.reply(101, result))
            finally:
                server.shutdown()
                thread.join(timeout=2)
        self.assertEqual([method for method, _ in calls],
                         ["sendMessage", "answerCallbackQuery", "sendMessage", "editMessageText", "editMessageText"])
        self.assertEqual(calls[2][1]["reply_markup"], {"force_reply": True, "selective": True})
        self.assertEqual(calls[-1][1]["reply_markup"], {"inline_keyboard": []})
        self.assertEqual(len(self.handed), 1)

    def test_concurrent_answers_and_expiry(self):
        result = self.ask()
        barrier = threading.Barrier(2)
        errors = []
        def press(i):
            try:
                barrier.wait(timeout=2)
                u = self.callback(100+i, result, choice=str(i))
                self.life.process_unit([{"update": u, "update_id": 100+i, "key": f"choice-{i}"}])
            except Exception as error:
                errors.append(error)
        with mock.patch.object(self.boundary, "hand_artifact", side_effect=self.hand):
            threads = [threading.Thread(target=press, args=(i,)) for i in range(2)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(self.handed), 1)
        second = self.ask(slot=2, initialize=False)
        with mock.patch.object(self.life.questions, "clock", return_value=self.module.now_ms()+2*telegram_questions.DAY):
            self.deliver(self.callback(104, second))
        self.assertEqual(len(self.handed), 1)


if __name__ == "__main__":
    unittest.main()
