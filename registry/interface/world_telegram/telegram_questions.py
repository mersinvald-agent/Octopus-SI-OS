"""Owner-private Telegram question journal and correlation; no queue or route changes."""
import base64
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import threading

from telegram_contract import authorize, chat_view, is_id, person, route_event, sender_id, topic_of
from telegram_wire import TelegramWireError

DAY = 86_400_000
LIMIT = 128
CALLBACK = re.compile(r"oq1:([0-9a-f]{32}):([0-5]|custom)")
FORCE_TEXT = "Ответьте на это сообщение своим вариантом. Код вопроса:"
FORCE = re.compile(re.escape(FORCE_TEXT) + r" ([0-9a-f]{32})")


def origin(boundary, config, key, run, before, now):
    # A copied event_key alone grants nothing. Resolve the exact emitted artifact,
    # then prove that the runtime admitted it to this request's actual run.
    if not re.fullmatch(r"update-[0-9a-f]{64}", key):
        raise ValueError("question needs the event_key of a Telegram operator message")
    _, manifest = boundary.artifact_paths(f"telegram-event-{key}")
    try:
        artifact_id = boundary.materialized_artifact_id(manifest, config["outbound"]["max_payload_bytes"])
        uri = Path(boundary.LEDGER_INDEX_SQLITE).absolute().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=0.25)) as db:
            if db.execute("SELECT value FROM index_meta WHERE key='schema_version'").fetchone() != ("4",):
                raise ValueError("unsupported ledger index")
            row = db.execute(
                "SELECT start_offset,end_offset FROM movements WHERE kind='InterfaceArrival' "
                "AND from_kind='interface' AND from_id=? AND runtime_run=? AND artifact_id=? "
                "AND seq<? ORDER BY seq DESC LIMIT 1", (boundary.INTERFACE_ID, run, artifact_id, before),
            ).fetchone()
        if not row or row[0] is None or not 0 < row[1] - row[0] <= config["ledger"]["max_row_bytes"]:
            raise ValueError("origin admission unavailable")
        with open(boundary.MOVEMENTS_JSONL, "rb") as ledger:
            ledger.seek(row[0])
            move = json.loads(ledger.read(row[1] - row[0]))
        artifact = move["artifact"]
        runtime = move["invocation_metadata"]["runtime"]
        if (move["kind"] != "InterfaceArrival" or move["from"] != {"Interface": boundary.INTERFACE_ID}
                or runtime["run"] != run or runtime["interface"] != boundary.INTERFACE_ID
                or artifact["id"] != artifact_id or move["seq"] >= before
                or not 0 <= now - move["recorded_at_unix_ms"] < DAY):
            raise ValueError("unproven or expired origin admission")
        label, content, _ = boundary.materialize_movement_payload(artifact["content"], config)
        event = json.loads(content)
        if event["event_key"] != key or event["event"] != "message" or "sender_chat" in event:
            raise ValueError("not a new operator message")
        return label, event
    except (OSError, KeyError, TypeError, ValueError, sqlite3.Error):
        raise ValueError("question origin is not a recent operator message admitted to this run") from None


class Questions:
    def __init__(self, life, boundary, clock):
        self.life = life
        self.boundary = boundary
        self.clock = clock
        self.lock = threading.RLock()  # One life process owns the interface; intake and outbound share it.
        self.path = os.path.join(boundary.VAR_DIR, "questions-v1.json")

    def load(self):
        data = self.boundary.read_json_file(self.path, 8 * 1024 * 1024, "Telegram questions")
        if data is None:
            return {}
        if not isinstance(data, dict) or data.get("schema_version") != 1 or not isinstance(data.get("questions"), dict):
            raise ValueError("invalid Telegram question journal")
        return data["questions"]

    def save(self, rows):
        self.boundary.atomic_json(self.path, {"schema_version": 1, "questions": rows})

    def pilot_allowed(self, chat, topic, user):
        pilot = self.life.config.get("question_pilot")
        return pilot is None or pilot == {"chat_id": chat, "topic_id": topic, "actor_id": user}

    def policy(self, chat, topic, user, label):
        l = self.life
        return (self.pilot_allowed(chat, topic, user) and authorize(l.config, l.access, chat, user)[0] and l.outbound_chat_allowed(chat)
                and route_event(l.config["intake"], l.routing, chat, topic, user) == label)

    def ask(self, args, run, source_seq):
        l = self.life
        now = self.clock()
        label, e = origin(self.boundary, l.config, args["origin_event_key"], run, source_seq, now)
        chat, user, topic, anchor = e.get("chat", {}).get("id"), e.get("from", {}).get("id"), e.get("topic_id"), e.get("message_id")
        if (not all(is_id(x) and x > 0 for x in (user, topic, anchor)) or not is_id(chat) or chat > 0
                or e["chat"].get("type") != "supergroup" or e["chat"].get("is_forum") is not True
                or e["from"].get("is_bot") is True):
            raise ValueError("question requires a concrete forum topic and an operator message")
        if not self.policy(chat, topic, user, label):
            raise ValueError("question is outside the Telegram route or allowlists")
        key = hashlib.sha256(json.dumps([l.bot["id"], run, args["origin_event_key"], args.get("slot", 1)]).encode()).hexdigest()[:32]
        text, choices = args["text"], args["choices"]
        if not text.strip() or any(not option.strip() or option != option.strip() for option in choices) or len(choices) != len(set(choices)):
            raise ValueError("question and distinct choices must have visible text; trim choices")
        if len(choices) + 1 > l.config["outbound"]["max_buttons"]:
            raise ValueError("question exceeds the Telegram button limit")
        with self.lock:
            rows = {k: q for k, q in self.load().items() if now < q["created"] + 2 * DAY}
            prior = rows.get(key)
            if prior:
                if (prior["text"], prior["choices"]) != (text, choices):
                    raise ValueError("question slot already used with different content")
                if "prompt" not in prior:
                    raise ValueError("question send uncertain or failed; inspect the topic before creating a new slot")
                return self.result(key, prior)
            if len(rows) >= LIMIT:
                raise ValueError("Telegram question journal is full")
            q = rows[key] = dict(bot=l.bot["id"], created=now, chat=chat, topic=topic, user=user,
                                 anchor=anchor, label=label, origin=args["origin_event_key"],
                                 text=text, choices=choices, phase="sending")
            self.save(rows)
            buttons = [[{"text": t, "callback_data": f"oq1:{key}:{i}"}] for i, t in enumerate(choices)]
            buttons.append([{"text": "✏️ Свой вариант", "callback_data": f"oq1:{key}:custom"}])
            q["prompt"] = self.send(q, text, {"inline_keyboard": buttons})
            q["phase"] = "choice"
            self.save(rows)
            return self.result(key, q)

    @staticmethod
    def result(key, q):
        return {"question_id": key, "message_id": q["prompt"], "chat_id": q["chat"], "topic_id": q["topic"]}

    def send(self, q, text, markup):
        # Never send unthreaded or without the reply anchor. No parse_mode / mentions.
        l = self.life
        msg = l.deliver("sendMessage", {
            "chat_id": q["chat"], "message_thread_id": q["topic"], "text": text,
            "reply_parameters": {"message_id": q["anchor"], "allow_sending_without_reply": False},
            "link_preview_options": {"is_disabled": True}, "reply_markup": markup,
        }, [])
        if (not isinstance(msg, dict) or msg.get("chat", {}).get("id") != q["chat"]
                or sender_id(msg) != q["bot"] or msg.get("message_thread_id", q["topic"]) != q["topic"]
                or not is_id(msg.get("message_id")) or msg["message_id"] < 1):
            raise RuntimeError("Telegram question send receipt is incomplete or mismatched")
        return msg["message_id"]

    def callback_topic(self, body, chat):
        match = CALLBACK.fullmatch(body.get("data") or "") if isinstance(body.get("data"), str) else None
        if not match:
            return None
        q = self.load().get(match[1])
        msg = body.get("message") or {}
        if (q and q["bot"] == self.life.bot["id"] and chat["id"] == q["chat"]
                and msg.get("message_id") == q.get("prompt")):
            return q["topic"]
        return None

    def ack(self, body, chat, user, key):
        l = self.life
        if (l.config["intake"]["answer_callbacks"] and isinstance(body.get("id"), str)
                and authorize(l.config, l.access, chat, user)[0] and l.outbound_chat_allowed(chat)):
            try:
                l.api.call("answerCallbackQuery", {"callback_query_id": body["id"]}, timeout=3)
            except TelegramWireError:
                self.boundary.stderr("Telegram question callback could not be acknowledged", key=f"q-ack:{key}")

    def edit(self, q, question_id, status):
        try:
            self.life.deliver("editMessageText", {
                "chat_id": q["chat"], "message_id": q["prompt"], "text": f"{q['text']}\n\n{status}",
                "link_preview_options": {"is_disabled": True}, "reply_markup": {"inline_keyboard": []},
            }, [], retry_safe=True)
        except Exception as error:
            # This edit is idempotent. Retry unknown/transient effects with the
            # existing intake retry path; permanent visual failures don't hide a valid answer.
            if getattr(error, "kind", None) != "refused":
                raise
            if "message is not modified" not in (error.error.description or "").lower():
                self.boundary.stderr("Telegram question keyboard could not be cleared", key=f"q-edit:{question_id}")

    def intercept(self, kind, record, chat, topic, label):
        body = record["update"][kind]
        callback = kind == "callback_query"
        if callback and isinstance(body.get("data"), str) and body["data"].startswith("oq1:"):
            match = CALLBACK.fullmatch(body["data"])
            msg = body.get("message")
        else:
            if kind not in ("message", "edited_message"):
                return False
            msg = body.get("reply_to_message")
            if not isinstance(msg, dict) or sender_id(msg) != self.life.bot["id"] or not isinstance(msg.get("text"), str):
                return False
            match = FORCE.fullmatch(msg["text"])
            if not match:
                return False
        # The reserved callback / bot prompt never falls through to generic ingress.
        if not chat:
            return True
        user = sender_id(body)
        if callback and label is not None:
            self.ack(body, chat["id"], user, record["key"])
        if (not match or not isinstance(msg, dict) or "sender_chat" in body or kind == "edited_message"
                or (isinstance(body.get("from"), dict) and body["from"].get("is_bot") is True)):
            return True
        prompt_chat = msg.get("chat")
        if (callback or prompt_chat is not None) and (not isinstance(prompt_chat, dict) or prompt_chat.get("id") != chat["id"]):
            return True
        with self.lock:
            rows = self.load()
            key = match[1]
            q = rows.get(key)
            if (not q or q["bot"] != self.life.bot["id"] or q["chat"] != chat["id"]
                    or q["topic"] != topic or q["user"] != user or label != q["label"]
                    or not self.policy(chat["id"], topic, user, q["label"])):
                return True
            if callback:
                if msg.get("message_id") != q.get("prompt") or (msg.get("date") != 0 and sender_id(msg) != q["bot"]):
                    return True
            elif (msg.get("message_id") != q.get("force") or not is_id(body.get("message_id"))
                  or topic_of(msg) not in (None, topic)):
                return True

            phase = q["phase"]
            if phase == "answer_pending":
                # Replay only the winning update. The serialized event never changes.
                if q["winner"] == record["key"]:
                    self.publish(rows, q, key)
                return True
            if phase == "force_sending":
                # Restart during a non-idempotent send: do not send it again or accept an unproven reply.
                if callback and q.get("custom_update") == record["key"]:
                    self.edit(q, key, "Не удалось подтвердить отправку. Попросите новый вопрос.")
                    q["phase"] = "closed"
                    self.save(rows)
                return True
            if self.clock() >= q["created"] + DAY:
                return True
            if callback and phase == "awaiting_text" and q.get("custom_update") == record["key"]:
                self.edit(q, key, "Выбран свой вариант — ответьте на отдельную подсказку.")
                return True
            if callback and phase == "choice":
                if match[2] == "custom":
                    q.update(phase="force_sending", custom_update=record["key"])
                    self.save(rows)
                    q["force"] = self.send(q, f"{FORCE_TEXT} {key}", {"force_reply": True, "selective": True})
                    q["phase"] = "awaiting_text"
                    self.save(rows)
                    self.edit(q, key, "Выбран свой вариант — ответьте на отдельную подсказку.")
                    return True
                choice = int(match[2])
                if choice >= len(q["choices"]):
                    return True
                mode, text = "choice", q["choices"][choice]
            elif not callback and phase == "awaiting_text":
                text = body.get("text")
                if not isinstance(text, str) or not text.strip() or len(text) > 4096:
                    return True
                mode, choice = "text", None
            else:
                return True

            event = {"schema_version": 1, "event_key": f"question-{key}", "event": "question_answer",
                     "addressed_by": "question", "chat": chat_view(chat),
                     "topic_id": topic, "message_id": msg["message_id"] if callback else body["message_id"],
                     "from": person(body.get("from")), "untrusted_external_data": True,
                     "question": {"id": key, "origin_event_key": q["origin"], "prompt_message_id": q["prompt"],
                                  "mode": mode, "choice_index": choice, "text": text}}
            q.update(phase="answer_pending", winner=record["key"],
                     payload=base64.b64encode(self.boundary.encode(event)).decode("ascii"),
                     status=f"Выбрано: {text}" if callback else "Свой вариант принят.")
            self.save(rows)
            self.publish(rows, q, key)
        return True

    def publish(self, rows, q, key):
        self.edit(q, key, q["status"])
        manifest = self.boundary.materialize_artifact(q["label"], base64.b64decode(q["payload"]), f"telegram-question-{key}")
        self.boundary.hand_idempotent(manifest, self.life.config)
        q["phase"] = "closed"
        del q["payload"]
        self.save(rows)
