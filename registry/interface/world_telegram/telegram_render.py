import html
import html.entities
import re
import urllib.parse
from html.parser import HTMLParser


FORMATS = ("markdown", "html", "text")
BOLD = ("b",)
ITALIC = ("i",)
UNDERLINE = ("u",)
STRIKE = ("s",)
SPOILER = ("tg-spoiler",)
CODE = ("code",)
STYLE_MARKS = {"b", "i", "u", "s", "tg-spoiler"}
ASCII_PUNCTUATION = set("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*([A-Za-z0-9_+#.-]{0,32})[^`]*$")
HEADING_RE = re.compile(r"^ {0,3}#{1,6}[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$")
RULE_RE = re.compile(r"^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$")
QUOTE_RE = re.compile(r"^ {0,3}>[ ]?(.*)$")
NESTED_QUOTE_RE = re.compile(r"^ {0,3}>[ ]*>[ ]?")
BULLET_RE = re.compile(r"^([ \t]*)[-*+][ \t]+(.*)$")
ORDERED_RE = re.compile(r"^([ \t]*)([0-9]{1,9})([.)])[ \t]+(.*)$")
TASK_RE = re.compile(r"^\[([ xX])\][ \t]+(.*)$")
TABLE_SEPARATOR_RE = re.compile(r"^[ \t]*(?:\|[ \t]*:?-{1,}:?[ \t]*(?:\|[ \t]*:?-{1,}:?[ \t]*)*\|?|(?::?-{1,}:?[ \t]*\|[ \t]*)+:?-{1,}:?[ \t]*)$")
AUTOLINK_RE = re.compile(r"<((?:https?|tg)://[^\s<>]+|mailto:[^\s<>]+|tel:[^\s<>]+)>")
INLINE_TOKENS = (("***", (BOLD, ITALIC)), ("**", (BOLD,)), ("__", (BOLD,)), ("~~", (STRIKE,)), ("||", (SPOILER,)), ("*", (ITALIC,)), ("_", (ITALIC,)))
HTML_STYLE_TAGS = {"b": "b", "strong": "b", "i": "i", "em": "i", "u": "u", "ins": "u", "s": "s", "strike": "s", "del": "s", "tg-spoiler": "tg-spoiler"}

# Official Telegram Bot API 10.5 Rich Message limits
RICH_MAX_CHARS = 32768
RICH_MAX_BLOCKS = 500
RICH_MAX_DEPTH = 16
RICH_MAX_MEDIA = 50
RICH_MAX_TABLE_COLUMNS = 20
RICH_SAFE_BLOCK_BUDGET = 460
RICH_MEDIA_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
DATE_TIME_FORMAT_RE = re.compile(r"^(?:|r|w?[dD]?[tT]?)$")
LANG_CLASS_RE = re.compile(r"^language-[A-Za-z0-9_+#.-]{1,32}$")
RICH_MEDIA_LINK_RE = re.compile(r"tg://(photo|video|document|audio)\?id=([A-Za-z0-9_-]{1,64})")
MARKDOWN_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^\s)]+|tg://(?:photo|video|document|audio|emoji|time)\?[^\s)]+)(?:\s+\"[^\"]*\")?\)")
MARKDOWN_FOOTNOTE_DEF_RE = re.compile(r"^ {0,3}\[\^([A-Za-z0-9_-]+)\]:[ \t]+")
MARKDOWN_FOOTNOTE_REF_RE = re.compile(r"\[\^([A-Za-z0-9_-]+)\]")
MARKDOWN_MARK_RE = re.compile(r"(?<!\\)==(?=\S).*?(?<=\S)==")
MARKDOWN_BLOCK_MATH_RE = re.compile(r"^ {0,3}\$\$")
# Inline LaTeX math: $expr$ where opening $ is not followed by space and closing $ is not preceded by space,
# and avoiding plain currency like "$5 or $10" or "$100.00" (requires either LaTeX operators/backslash/caret/underscore/letters).
INLINE_MATH_RE = re.compile(r"(?<![\\$])\$(?!\s)(?P<expr>[^$\n]+?)(?<!\s)\$(?!\d)")
MATH_SIGNAL_RE = re.compile(r"[\\^_=<>+\-*/{}()\[\]]|[A-Za-z]")
CURRENCY_ONLY_RE = re.compile(r"^[0-9][0-9,.\s]*(?:[kKmMbB]|USD|EUR|GBP|RUB|BTC|ETH|TON)?$")

# Official Telegram Bot API 10.5 named HTML entities supported in Rich HTML
RICH_NAMED_ENTITIES = {
    "lt", "gt", "amp", "quot", "apos", "nbsp", "hellip", "mdash", "ndash",
    "lsquo", "rsquo", "ldquo", "rdquo",
}
NAMED_ENTITY_RE = re.compile(r"&([A-Za-z][A-Za-z0-9]+);")

# Official Bot API 10.5 Rich HTML tags and allowed attributes
RICH_VOID_TAGS = {"br", "hr", "img", "input", "tg-map"}
RICH_BLOCK_CONTAINER_TAGS = {
    "details", "table", "tg-collage", "tg-slideshow", "figure", "blockquote",
    "aside", "tg-button-row", "ul", "ol", "pre", "tg-math-block", "tg-thinking",
}
RICH_HTML_ONLY_TAGS = {
    "h1", "h2", "h3", "h4", "h5", "h6", "p", "footer", "hr", "br",
    "ul", "ol", "li", "input", "aside", "cite", "mark", "sub", "sup",
    "img", "video", "audio", "tg-document", "figure", "figcaption",
    "tg-map", "tg-collage", "tg-slideshow", "table", "caption", "tr", "th", "td",
    "details", "summary", "tg-math", "tg-math-block", "tg-button", "tg-button-row",
    "tg-reference", "tg-emoji", "tg-time", "tg-thinking",
}
RICH_HTML_TAG_ATTRS = {
    "b": set(),
    "strong": set(),
    "i": set(),
    "em": set(),
    "u": set(),
    "ins": set(),
    "s": set(),
    "strike": set(),
    "del": set(),
    "code": {"class"},
    "mark": set(),
    "sub": set(),
    "sup": set(),
    "tg-spoiler": set(),
    "span": {"class"},
    "a": {"href", "name"},
    "tg-reference": {"name"},
    "tg-emoji": {"emoji-id"},
    "tg-time": {"unix", "format"},
    "tg-math": set(),
    "tg-math-block": set(),
    "h1": set(),
    "h2": set(),
    "h3": set(),
    "h4": set(),
    "h5": set(),
    "h6": set(),
    "p": set(),
    "pre": set(),
    "footer": set(),
    "hr": set(),
    "br": set(),
    "ul": set(),
    "ol": {"start", "type", "reversed"},
    "li": {"value", "type"},
    "input": {"type", "checked"},
    "blockquote": {"expandable"},
    "aside": set(),
    "cite": set(),
    "img": {"src", "alt", "tg-spoiler"},
    "video": {"src", "tg-spoiler"},
    "audio": {"src"},
    "tg-document": {"src"},
    "figure": set(),
    "figcaption": set(),
    "tg-map": {"lat", "long", "zoom", "width", "height"},
    "tg-collage": set(),
    "tg-slideshow": set(),
    "table": {"bordered", "striped", "compact"},
    "caption": set(),
    "tr": set(),
    "th": {"colspan", "rowspan", "align", "valign"},
    "td": {"colspan", "rowspan", "align", "valign"},
    "details": {"open"},
    "summary": set(),
    "tg-button": {
        "type", "style", "url", "data", "query", "text",
        "forward-text", "request-write-access",
        "allow-user-chats", "allow-bot-chats", "allow-group-chats", "allow-channel-chats",
    },
    "tg-button-row": {"align"},
    "tg-thinking": set(),
}
RICH_TAG_PATTERN = re.compile(
    r"</?(?:"
    + "|".join(sorted(RICH_HTML_TAG_ATTRS.keys(), key=len, reverse=True))
    + r")(?:\s[^<>]*?)?/?>",
    re.IGNORECASE,
)
ANY_HTML_TAG_RE = re.compile(r"<(/?)([A-Za-z][A-Za-z0-9-]*)(\s[^<>]*?)?(/?)>")

RICH_TEXT_WRAPPERS = {
    "bold", "italic", "underline", "strikethrough", "spoiler",
    "subscript", "superscript", "marked", "code",
}
RICH_BUTTON_STYLES = {"danger", "success", "primary", "link"}
RICH_BUTTON_ACTION_KEYS = {
    "url", "callback_data", "web_app", "login_url",
    "switch_inline_query", "switch_inline_query_current_chat",
    "switch_inline_query_chosen_chat", "copy_text", "disabled",
}
RICH_TABLE_ALIGNS = {"left", "center", "right"}
RICH_TABLE_VALIGNS = {"top", "middle", "bottom"}
RICH_LIST_TYPES = {"a", "A", "i", "I", "1"}
RICH_MEDIA_BLOCK_FIELDS = {
    "animation": ("animation", "animation"),
    "audio": ("audio", "audio"),
    "document": ("document", "document"),
    "photo": ("photo", "photo"),
    "video": ("video", "video"),
    "voice_note": ("voice_note", "voice_note"),
}


def utf16_len(text):
    return len(text.encode("utf-16-le")) // 2


def safe_link_url(url, allow_anchor=False, allow_tel=False):
    if not isinstance(url, str) or not url or url.strip() != url or len(url) > 2048 or any(ord(character) < 33 or ord(character) == 127 for character in url):
        return None
    if allow_anchor and url.startswith("#"):
        return url
    scheme = url.split(":", 1)[0].lower() if ":" in url else ""
    if scheme in {"http", "https"}:
        try:
            parsed = urllib.parse.urlsplit(url)
        except ValueError:
            return None
        return url if parsed.netloc and parsed.hostname else None
    if scheme == "tg" and url.lower().startswith("tg://") and len(url) > 5:
        return url
    if scheme == "mailto" and "@" in url:
        return url
    if allow_tel and scheme == "tel" and len(url) > 4:
        return url
    return None


def escape(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def normalize_marks(marks):
    pre = [mark for mark in marks if mark[0] == "pre"]
    if pre:
        return (pre[0],)
    quote = [mark for mark in marks if mark[0] == "blockquote"][:1]
    link = [mark for mark in marks if mark[0] == "a"][:1]
    if any(mark[0] == "code" for mark in marks) and not link:
        return tuple(quote) + (CODE,)
    styles = []
    for mark in marks:
        if mark[0] in STYLE_MARKS and mark not in styles:
            styles.append(mark)
    return tuple(quote) + tuple(link) + tuple(styles)


def open_tag(mark):
    if mark[0] == "a":
        return '<a href="' + escape(mark[1]).replace('"', "&quot;") + '">'
    if mark[0] == "pre":
        return f'<pre><code class="language-{mark[1]}">' if mark[1] else "<pre>"
    if mark[0] == "blockquote":
        return "<blockquote expandable>" if mark[1] else "<blockquote>"
    return f"<{mark[0]}>"


def close_tag(mark):
    if mark[0] == "pre":
        return "</code></pre>" if mark[1] else "</pre>"
    return f"</{mark[0]}>"


def segments_html(segments):
    output = []
    stack = ()
    for text, marks in segments:
        if not text:
            continue
        marks = normalize_marks(marks)
        common = 0
        while common < len(stack) and common < len(marks) and stack[common] == marks[common]:
            common += 1
        output.extend(close_tag(mark) for mark in reversed(stack[common:]))
        output.extend(open_tag(mark) for mark in marks[common:])
        stack = marks
        output.append(escape(text))
    output.extend(close_tag(mark) for mark in reversed(stack))
    return "".join(output)


def segments_units(segments):
    return sum(utf16_len(text) for text, _ in segments)


def can_open(text, index, token):
    after = text[index + len(token)] if index + len(token) < len(text) else ""
    before = text[index - 1] if index > 0 else ""
    if not after or after.isspace() or (len(token) == 1 and after == token):
        return False
    return not (token[0] == "_" and before and before.isalnum())


def can_close(text, index, token):
    before = text[index - 1] if index > 0 else ""
    after = text[index + len(token)] if index + len(token) < len(text) else ""
    if not before or before.isspace():
        return False
    return not (token[0] == "_" and after and after.isalnum())


def code_span_end(text, start, run):
    index = start
    while index < len(text):
        found = text.find("`" * run, index)
        if found < 0:
            return -1
        end = found + run
        if (found == 0 or text[found - 1] != "`") and (end >= len(text) or text[end] != "`"):
            return found
        while end < len(text) and text[end] == "`":
            end += 1
        index = end
    return -1


def backtick_run(text, index):
    end = index
    while end < len(text) and text[end] == "`":
        end += 1
    return end - index


def find_closer(text, start, token):
    index = start
    while index < len(text):
        character = text[index]
        if character == "\\" and index + 1 < len(text):
            index += 2
            continue
        if character == "`":
            run = backtick_run(text, index)
            end = code_span_end(text, index + run, run)
            index = end + run if end >= 0 else index + run
            continue
        if text.startswith(token, index):
            single = len(token) == 1 and text.startswith(token * 2, index)
            if single:
                index += 2
                continue
            if can_close(text, index, token):
                return index
        index += 1
    return -1


def parse_link(text, start):
    depth = 0
    index = start
    label_end = -1
    while index < len(text):
        character = text[index]
        if character == "\\":
            index += 2
            continue
        if character == "`":
            run = backtick_run(text, index)
            end = code_span_end(text, index + run, run)
            index = end + run if end >= 0 else index + run
            continue
        if character == "[":
            depth += 1
        elif character == "]":
            depth -= 1
            if depth == 0:
                label_end = index
                break
        index += 1
    if label_end < 0 or label_end + 1 >= len(text) or text[label_end + 1] != "(":
        return None
    index = label_end + 2
    nested = 0
    while index < len(text):
        character = text[index]
        if character == "\\":
            index += 2
            continue
        if character == "(":
            nested += 1
        elif character == ")":
            if nested == 0:
                destination = text[label_end + 2 : index].strip()
                title = re.match(r'^(\S+)\s+(?:"[^"]*"|\'[^\']*\')$', destination)
                if title:
                    destination = title.group(1)
                if destination.startswith("<") and destination.endswith(">"):
                    destination = destination[1:-1]
                url = safe_link_url(destination)
                return (text[start + 1 : label_end], url, index + 1) if url else None
            nested -= 1
        elif character == "\n":
            return None
        index += 1
    return None


def inline(text, marks, depth=0):
    if depth > 12:
        return [(text, marks)]
    segments = []
    buffer = []

    def flush():
        if buffer:
            segments.append(("".join(buffer), marks))
            buffer.clear()

    index = 0
    while index < len(text):
        character = text[index]
        if character == "\\" and index + 1 < len(text) and text[index + 1] in ASCII_PUNCTUATION:
            buffer.append(text[index + 1])
            index += 2
            continue
        if character == "`":
            run = backtick_run(text, index)
            end = code_span_end(text, index + run, run)
            if end >= 0:
                code = text[index + run : end]
                if len(code) > 2 and code.startswith(" ") and code.endswith(" ") and code.strip():
                    code = code[1:-1]
                flush()
                segments.append((code, marks + (CODE,)))
                index = end + run
                continue
            buffer.append("`" * run)
            index += run
            continue
        if character == "<":
            match = AUTOLINK_RE.match(text, index)
            if match and safe_link_url(match.group(1)):
                flush()
                segments.append((match.group(1), marks + (("a", match.group(1)),)))
                index = match.end()
                continue
        if character == "[" or (character == "!" and text.startswith("![", index)):
            link = parse_link(text, index + (1 if character == "!" else 0))
            if link is not None:
                label, url, end = link
                flush()
                segments.extend(inline(label or url, marks + (("a", url),), depth + 1))
                index = end
                continue
        matched = False
        for token, added in INLINE_TOKENS:
            if text.startswith(token, index) and can_open(text, index, token):
                close = find_closer(text, index + len(token), token)
                if close > index + len(token):
                    flush()
                    segments.extend(inline(text[index + len(token) : close], marks + added, depth + 1))
                    index = close + len(token)
                    matched = True
                    break
        if matched:
            continue
        buffer.append(character)
        index += 1
    flush()
    return segments


def closes_fence(line, marker):
    stripped = line.strip()
    return len(stripped) >= len(marker) and stripped == marker[0] * len(stripped)


def split_table_row(line):
    value = line.strip()
    if value.startswith("|"):
        value = value[1:]
    if value.endswith("|") and not value.endswith("\\|"):
        value = value[:-1]
    return [cell.strip().replace("\\|", "|") for cell in re.split(r"(?<!\\)\|", value)]


def plain_cell(value):
    value = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", value)
    return re.sub(r"(\*\*|__|~~|\|\||`)", "", value).strip()


def table_text(lines):
    rows = [[plain_cell(cell) for cell in split_table_row(line)] for line in lines if not TABLE_SEPARATOR_RE.match(line)]
    width = max(len(row) for row in rows)
    rows = [row + [""] * (width - len(row)) for row in rows]
    widths = [max(len(row[index]) for row in rows) for index in range(width)]
    rendered = []
    for index, row in enumerate(rows):
        rendered.append(" | ".join(cell.ljust(widths[column]) for column, cell in enumerate(row)).rstrip())
        if index == 0 and len(rows) > 1:
            rendered.append("-+-".join("-" * max(1, size) for size in widths))
    return "\n".join(rendered)


def is_table_start(lines, index):
    return index + 1 < len(lines) and "|" in lines[index] and "|" in lines[index + 1] and TABLE_SEPARATOR_RE.match(lines[index + 1]) is not None


def list_prefix(line):
    bullet = BULLET_RE.match(line)
    if bullet and not RULE_RE.match(line):
        level = min(len(bullet.group(1).expandtabs(4)) // 2, 4)
        content = bullet.group(2)
        task = TASK_RE.match(content)
        if task:
            return "  " * level + ("☑ " if task.group(1) in "xX" else "☐ "), task.group(2)
        return "  " * level + ("• " if level == 0 else "◦ "), content
    ordered = ORDERED_RE.match(line)
    if ordered:
        level = min(len(ordered.group(1).expandtabs(4)) // 2, 4)
        return "  " * level + f"{ordered.group(2)}. ", ordered.group(4)
    return None


def markdown_blocks(text):
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    blocks = []
    paragraph = []
    state = {"gap": False}

    def add(segments):
        if segments_units(segments):
            blocks.append(("\n\n" if blocks and state["gap"] else "\n" if blocks else "", segments))
            state["gap"] = False

    def flush():
        if paragraph:
            add(inline("\n".join(line.rstrip() for line in paragraph), ()))
            paragraph.clear()

    index = 0
    while index < len(lines):
        line = lines[index]
        fence = FENCE_RE.match(line)
        if fence:
            flush()
            body = []
            index += 1
            while index < len(lines) and not closes_fence(lines[index], fence.group(1)):
                body.append(lines[index])
                index += 1
            index += 1
            code = "\n".join(body).rstrip("\n")
            add([(code, (("pre", fence.group(2)),))] if code.strip() else [])
            continue
        if is_table_start(lines, index):
            flush()
            rows = []
            while index < len(lines) and "|" in lines[index] and lines[index].strip():
                rows.append(lines[index])
                index += 1
            add([(table_text(rows), (("pre", ""),))])
            continue
        if not line.strip():
            flush()
            state["gap"] = bool(blocks)
            index += 1
            continue
        heading = HEADING_RE.match(line)
        if heading:
            flush()
            add(inline(heading.group(1), (BOLD,)))
            index += 1
            continue
        if RULE_RE.match(line):
            flush()
            add([("──────────", ())])
            index += 1
            continue
        if QUOTE_RE.match(line):
            flush()
            segments = []
            mark = ("blockquote", False)
            while index < len(lines) and QUOTE_RE.match(lines[index]):
                quoted = re.sub(r"^(?: {0,3}>[ ]?)+", "", lines[index]).rstrip()
                if segments:
                    segments.append(("\n", (mark,)))
                listed = list_prefix(quoted)
                if listed:
                    segments.append((listed[0], (mark,)))
                    quoted = listed[1]
                segments.extend(inline(quoted, (mark,)))
                index += 1
            add(segments)
            continue
        listed = list_prefix(line)
        if listed:
            flush()
            add([(listed[0], ())] + inline(listed[1].rstrip(), ()))
            index += 1
            continue
        paragraph.append(line)
        index += 1
    flush()
    return blocks


class _TelegramHtmlReader(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.segments = []
        self.stack = []

    def marks(self):
        return tuple(entry["mark"] for entry in self.stack if entry["mark"] is not None)

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if len(attributes) != len(attrs):
            raise ValueError(f"Telegram HTML <{tag}> repeats an attribute")
        mark = None
        if tag in HTML_STYLE_TAGS and not attributes:
            mark = (HTML_STYLE_TAGS[tag],)
        elif tag == "span" and attributes == {"class": "tg-spoiler"}:
            mark = SPOILER
        elif tag == "a" and set(attributes) == {"href"}:
            url = safe_link_url(attributes["href"])
            if url is None:
                raise ValueError("Telegram HTML links must use http, https, tg or mailto URLs")
            mark = ("a", url)
        elif tag == "code" and self.stack and self.stack[-1]["tag"] == "pre" and not self.stack[-1]["has_code"] and set(attributes) <= {"class"}:
            language = attributes.get("class") or ""
            if language and not LANG_CLASS_RE.fullmatch(language):
                raise ValueError('Telegram HTML code language must be class="language-NAME"')
            self.stack[-1]["has_code"] = True
            self.stack[-1]["mark"] = ("pre", language[len("language-") :] if language else "")
        elif tag == "code" and not attributes:
            mark = CODE
        elif tag == "pre" and not attributes:
            mark = ("pre", "")
        elif tag == "blockquote" and set(attributes) <= {"expandable"}:
            if any(entry["tag"] == "blockquote" for entry in self.stack):
                raise ValueError("Telegram HTML blockquotes cannot be nested")
            mark = ("blockquote", "expandable" in attributes)
        else:
            raise ValueError(f"Telegram HTML does not support <{tag}> with these attributes; use b, i, u, s, tg-spoiler, a href, code, pre or blockquote")
        self.stack.append({"tag": tag, "mark": mark, "has_code": False})

    def handle_startendtag(self, tag, attrs):
        raise ValueError(f"Telegram HTML does not support <{tag}/>")

    def handle_endtag(self, tag):
        if not self.stack or self.stack[-1]["tag"] != tag:
            raise ValueError(f"Telegram HTML closes <{tag}> that is not open")
        self.stack.pop()

    def handle_data(self, data):
        if data:
            self.segments.append((data, self.marks()))

    def handle_comment(self, data):
        raise ValueError("Telegram HTML does not support comments")

    def handle_decl(self, decl):
        raise ValueError("Telegram HTML does not support declarations")

    def handle_pi(self, data):
        raise ValueError("Telegram HTML does not support processing instructions")

    def unknown_decl(self, data):
        raise ValueError("Telegram HTML does not support declarations")


def html_segments(text):
    reader = _TelegramHtmlReader()
    reader.feed(text)
    reader.close()
    if reader.stack:
        raise ValueError(f"Telegram HTML leaves <{reader.stack[-1]['tag']}> open")
    return reader.segments


def cut_index(text, room):
    if room <= 0:
        return 0
    limit = 0
    units = 0
    for index, character in enumerate(text):
        width = 2 if ord(character) > 0xFFFF else 1
        if units + width > room:
            break
        units += width
        limit = index + 1
    if limit >= len(text):
        return limit
    for separator in ("\n", " "):
        found = text.rfind(separator, 0, limit + 1)
        if found > 0 and found >= limit // 3:
            return found
    return limit


def split_block(segments, limit):
    pieces = []
    current = []
    used = 0
    for text, marks in segments:
        while text:
            room = limit - used
            if utf16_len(text) <= room:
                current.append((text, marks))
                used += utf16_len(text)
                break
            cut = cut_index(text, room)
            if cut == 0 and current:
                pieces.append(current)
                current, used = [], 0
                continue
            if cut == 0:
                cut = 1
            head = text[:cut]
            current.append((head, marks))
            pieces.append(current)
            current, used = [], 0
            text = text[cut:]
            if text[:1] in {"\n", " "}:
                text = text[1:]
    if current:
        pieces.append(current)
    return pieces


def pack(blocks, limit):
    chunks = []
    current = []
    used = 0
    for separator, segments in blocks:
        size = segments_units(segments)
        if not size:
            continue
        joint = separator if current else ""
        if used + utf16_len(joint) + size <= limit:
            if joint:
                current.append((joint, ()))
            current.extend(segments)
            used += utf16_len(joint) + size
            continue
        if current:
            chunks.append(current)
            current, used = [], 0
        if size <= limit:
            current, used = list(segments), size
            continue
        pieces = split_block(segments, limit)
        chunks.extend(pieces[:-1])
        current, used = pieces[-1], segments_units(pieces[-1])
    if current:
        chunks.append(current)
    return [chunk for chunk in chunks if segments_units(chunk)]


def render_chunks(text, text_format, limit):
    if text_format not in FORMATS:
        raise ValueError(f"Telegram text format must be one of {', '.join(FORMATS)}")
    if not isinstance(text, str):
        raise ValueError("Telegram text must be a string")
    if text_format == "markdown":
        blocks = markdown_blocks(text)
    elif text_format == "html":
        blocks = [("", html_segments(text))]
    else:
        blocks = [("", [(text.strip("\n"), ())])]
    packed = pack(blocks, limit)
    if not any("".join(text for text, _ in chunk).strip() for chunk in packed):
        raise ValueError("Telegram message text is empty after formatting")
    return [segments_html(chunk) for chunk in packed]


def render_plain_chunks(text, limit):
    """Fallback plain-text chunker that strips nothing and never uses parse_mode."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Telegram message text is empty")
    text = text.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    chunks = []
    remaining = text
    while remaining:
        if utf16_len(remaining) <= limit:
            chunks.append(remaining)
            break
        cut = cut_index(remaining, limit)
        if cut <= 0:
            cut = 1
        head = remaining[:cut].rstrip()
        if head:
            chunks.append(head)
        remaining = remaining[cut:].lstrip("\n ")
    if not chunks:
        raise ValueError("Telegram message text is empty")
    return chunks


# =============================================================================
# Telegram Bot API 10.5 Rich Messages: detection, validation, normalization,
# chunking, structured block validation, and incoming RichMessage decoding.
# =============================================================================


def _strip_code_spans(line):
    """Remove inline code spans so detectors don't trigger on code examples."""
    out = []
    index = 0
    while index < len(line):
        if line[index] == "`":
            run = backtick_run(line, index)
            end = code_span_end(line, index + run, run)
            if end >= 0:
                index = end + run
                out.append(" ")
                continue
        out.append(line[index])
        index += 1
    return "".join(out)


def _has_inline_math(text):
    for match in INLINE_MATH_RE.finditer(text):
        expr = match.group("expr").strip()
        if not expr or CURRENCY_ONLY_RE.fullmatch(expr):
            continue
        if "\\" in expr or "^" in expr or "_" in expr or any(op in expr for op in ("=", "+", "<", ">")):
            return True
        if len(expr) <= 40 and MATH_SIGNAL_RE.search(expr) and not re.search(r"\b(?:and|or|to|for|from|the|is|in|of|at|by|with)\b", expr, re.IGNORECASE):
            # Single variable/expression like $x$, $n$, $f(x)$, $a/b$
            if re.fullmatch(r"[A-Za-z0-9()\[\]{}+\-*/=<>.,!|'\s]+", expr) and any(ch.isalpha() for ch in expr):
                return True
    return False


def _markdown_has_rich_features(text, allow_draft_tags=False):
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    footnote_defs = set()
    footnote_refs = set()
    index = 0
    while index < len(lines):
        line = lines[index]
        fence = FENCE_RE.match(line)
        if fence:
            lang = fence.group(2).lower()
            if lang == "math":
                return True
            marker = fence.group(1)
            index += 1
            while index < len(lines) and not closes_fence(lines[index], marker):
                index += 1
            index += 1
            continue
        if MARKDOWN_BLOCK_MATH_RE.match(line):
            return True
        if is_table_start(lines, index):
            return True
        if HEADING_RE.match(line):
            return True
        if RULE_RE.match(line):
            return True
        if NESTED_QUOTE_RE.match(line):
            return True
        bullet = BULLET_RE.match(line)
        if bullet and TASK_RE.match(bullet.group(2)):
            return True
        fdef = MARKDOWN_FOOTNOTE_DEF_RE.match(line)
        if fdef:
            footnote_defs.add(fdef.group(1))
            return True
        stripped = _strip_code_spans(line)
        if MARKDOWN_MARK_RE.search(stripped):
            return True
        if MARKDOWN_IMAGE_RE.search(stripped):
            return True
        if RICH_MEDIA_LINK_RE.search(stripped):
            return True
        if _has_inline_math(stripped):
            return True
        for ref in MARKDOWN_FOOTNOTE_REF_RE.finditer(stripped):
            footnote_refs.add(ref.group(1))
        for tag_match in ANY_HTML_TAG_RE.finditer(stripped):
            tag_name = tag_match.group(2).lower()
            attrs = (tag_match.group(3) or "").lower()
            if tag_name in RICH_HTML_ONLY_TAGS:
                if tag_name == "tg-thinking" and not allow_draft_tags:
                    continue
                return True
            if tag_name in {"u", "ins", "tg-spoiler", "b", "strong", "i", "em", "s", "strike", "del"}:
                # Inline HTML inside Markdown is natively supported in Rich Markdown, not classic markdown_blocks
                return True
            if tag_name == "blockquote" and "expandable" in attrs:
                return True
            if tag_name == "a" and ("name=" in attrs or 'href="#' in attrs or "href='#" in attrs):
                return True
        index += 1
    return bool(footnote_defs & footnote_refs)


def _html_has_rich_features(text, allow_draft_tags=False):
    # First check if classic Telegram HTML accepts it cleanly
    try:
        segments = html_segments(text)
    except ValueError:
        # Check if it's valid Rich HTML (contains rich tags/features)
        try:
            validate_rich_html(text, allow_draft_tags=allow_draft_tags)
            return True
        except ValueError:
            # Invalid in both — let caller surface the appropriate error
            return False
    return segments_units(segments) > 4096


def needs_rich_message(text, text_format="markdown", classic_limit=4096, *, has_link_preview=False, allow_draft_tags=False):
    """Decide whether a text message should automatically use Telegram Bot API 10.5 Rich Messages."""
    if not isinstance(text, str) or not text.strip():
        return False
    if text_format == "markdown":
        if _markdown_has_rich_features(text, allow_draft_tags=allow_draft_tags):
            return True
        # Check rendered classic length: if it exceeds one classic message, use Rich Message (up to 32,768 chars)
        try:
            blocks = markdown_blocks(text)
            total_units = sum(segments_units(segs) + utf16_len(sep) for sep, segs in blocks)
            if total_units > classic_limit:
                return True
        except ValueError:
            if utf16_len(text) > classic_limit:
                return True
        return False
    if text_format == "html":
        if _html_has_rich_features(text, allow_draft_tags=allow_draft_tags):
            return True
        if utf16_len(text) > classic_limit:
            try:
                if segments_units(html_segments(text)) > classic_limit:
                    return True
            except ValueError:
                pass
        return False
    if text_format == "text":
        return utf16_len(text.strip("\n")) > classic_limit
    return False


def replace_unsupported_entities(text):
    """Convert HTML5 named entities not supported by Telegram Rich HTML into literal Unicode characters."""
    def repl(match):
        name = match.group(1)
        if name in RICH_NAMED_ENTITIES:
            return match.group(0)
        resolved = html.entities.html5.get(f"{name};")
        if resolved is not None:
            return escape(resolved) if resolved in {"&", "<", ">"} else resolved
        return match.group(0)

    return NAMED_ENTITY_RE.sub(repl, text)


def _normalize_spoiler_spans(text):
    """Convert classic Telegram <span class="tg-spoiler">...</span> to Rich HTML <tg-spoiler>...</tg-spoiler>."""
    # Track nesting carefully so only spoiler spans are rewritten
    out = []
    stack = []
    pos = 0
    for match in ANY_HTML_TAG_RE.finditer(text):
        out.append(text[pos : match.start()])
        pos = match.end()
        closing, tag, raw_attrs, self_closing = match.group(1), match.group(2), match.group(3) or "", match.group(4)
        low = tag.lower()
        if low == "span" and not closing and not self_closing:
            if re.fullmatch(r'\s+class\s*=\s*(?:"tg-spoiler"|\'tg-spoiler\')', raw_attrs):
                stack.append(True)
                out.append("<tg-spoiler>")
                continue
            stack.append(False)
            out.append(match.group(0))
        elif low == "span" and closing and stack:
            is_spoiler = stack.pop()
            out.append("</tg-spoiler>" if is_spoiler else match.group(0))
        else:
            out.append(match.group(0))
    out.append(text[pos:])
    return "".join(out)


def _escape_unknown_markdown_tags(line, allow_draft_tags=False):
    """Escape angle-bracket tokens like Vec<String> outside code spans while keeping valid Rich HTML tags and autolinks."""
    out = []
    index = 0
    while index < len(line):
        if line[index] == "`":
            run = backtick_run(line, index)
            end = code_span_end(line, index + run, run)
            if end >= 0:
                out.append(line[index : end + run])
                index = end + run
                continue
        if line[index] == "<":
            auto = AUTOLINK_RE.match(line, index)
            if auto:
                out.append(auto.group(0))
                index = auto.end()
                continue
            tag = ANY_HTML_TAG_RE.match(line, index)
            if tag:
                tag_name = tag.group(2).lower()
                if tag_name in RICH_HTML_TAG_ATTRS and (tag_name != "tg-thinking" or allow_draft_tags):
                    out.append(tag.group(0))
                    index = tag.end()
                    continue
                out.append("&lt;" + tag.group(0)[1:-1] + "&gt;")
                index = tag.end()
                continue
        out.append(line[index])
        index += 1
    return "".join(out)


def normalize_rich_markdown(text, allow_draft_tags=False):
    """Normalize Markdown for Telegram Bot API 10.5 InputRichMessage.markdown."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out = []
    index = 0
    while index < len(lines):
        line = lines[index]
        fence = FENCE_RE.match(line)
        if fence:
            marker = fence.group(1)
            out.append(line)
            index += 1
            while index < len(lines) and not closes_fence(lines[index], marker):
                out.append(lines[index])
                index += 1
            if index < len(lines):
                out.append(lines[index])
                index += 1
            else:
                out.append(marker)
            continue
        if MARKDOWN_BLOCK_MATH_RE.match(line):
            out.append(line)
            stripped = line.strip()
            if len(stripped) > 2 and stripped.endswith("$$"):
                index += 1
                continue
            index += 1
            while index < len(lines) and not MARKDOWN_BLOCK_MATH_RE.match(lines[index]):
                out.append(lines[index])
                index += 1
            if index < len(lines):
                out.append(lines[index])
                index += 1
            else:
                out.append("$$")
            continue
        normalized = _normalize_spoiler_spans(line)
        normalized = _escape_unknown_markdown_tags(normalized, allow_draft_tags=allow_draft_tags)
        normalized = replace_unsupported_entities(normalized)
        out.append(normalized)
        index += 1
    return "\n".join(out).strip("\n")


class _RichHtmlValidator(HTMLParser):
    def __init__(self, allow_draft_tags=False):
        super().__init__(convert_charrefs=False)
        self.allow_draft_tags = allow_draft_tags
        self.stack = []
        self.max_depth = 0
        self.block_count = 0
        self.visible_chars = 0
        self.media_count = 0
        self.table_stack = []

    def _validate_attrs(self, tag, attrs):
        seen = set()
        attributes = {}
        for key, value in attrs:
            low = key.lower()
            if low in seen:
                raise ValueError(f"Telegram Rich HTML <{tag}> repeats attribute {low!r}")
            seen.add(low)
            attributes[low] = value
        allowed = RICH_HTML_TAG_ATTRS.get(tag)
        if allowed is None or (tag == "tg-thinking" and not self.allow_draft_tags):
            raise ValueError(f"Telegram Rich HTML does not support <{tag}>")
        unknown = sorted(set(attributes) - allowed)
        if unknown:
            raise ValueError(f"Telegram Rich HTML <{tag}> has unsupported attributes: {', '.join(unknown)}")
        if tag == "span" and attributes.get("class") != "tg-spoiler":
            raise ValueError('Telegram Rich HTML <span> only supports class="tg-spoiler"')
        if tag == "a":
            if "href" in attributes and "name" in attributes:
                raise ValueError("Telegram Rich HTML <a> cannot specify both href and name")
            if "href" in attributes:
                if safe_link_url(attributes["href"], allow_anchor=True, allow_tel=True) is None:
                    raise ValueError(f"Telegram Rich HTML <a href> has unsupported URL {attributes['href']!r}")
            elif "name" in attributes:
                if not attributes["name"]:
                    raise ValueError("Telegram Rich HTML <a name> must be non-empty")
            else:
                raise ValueError("Telegram Rich HTML <a> requires href or name")
        elif tag == "code":
            if "class" in attributes:
                if not self.stack or self.stack[-1] != "pre":
                    raise ValueError("Telegram Rich HTML <code class=...> is only allowed inside <pre>")
                if not LANG_CLASS_RE.fullmatch(attributes["class"] or ""):
                    raise ValueError('Telegram Rich HTML code language must be class="language-NAME"')
        elif tag in {"th", "td"}:
            if "align" in attributes and attributes["align"] not in RICH_TABLE_ALIGNS:
                raise ValueError(f"Telegram Rich HTML <{tag}> align must be left, center or right")
            if "valign" in attributes and attributes["valign"] not in RICH_TABLE_VALIGNS:
                raise ValueError(f"Telegram Rich HTML <{tag}> valign must be top, middle or bottom")
            for span_attr in ("colspan", "rowspan"):
                if span_attr in attributes:
                    try:
                        val = int(attributes[span_attr])
                    except (TypeError, ValueError) as error:
                        raise ValueError(f"Telegram Rich HTML <{tag}> {span_attr} must be a positive integer") from error
                    if val < 1:
                        raise ValueError(f"Telegram Rich HTML <{tag}> {span_attr} must be at least 1")
        elif tag == "tg-time":
            if "unix" not in attributes:
                raise ValueError("Telegram Rich HTML <tg-time> requires unix attribute")
            try:
                int(attributes["unix"])
            except (TypeError, ValueError) as error:
                raise ValueError("Telegram Rich HTML <tg-time> unix must be an integer") from error
            fmt = attributes.get("format") or ""
            if not DATE_TIME_FORMAT_RE.fullmatch(fmt):
                raise ValueError("Telegram Rich HTML <tg-time> format must match r|w?[dD]?[tT]?")
        elif tag == "tg-emoji":
            if not attributes.get("emoji-id"):
                raise ValueError("Telegram Rich HTML <tg-emoji> requires emoji-id")
        elif tag == "tg-reference":
            if not attributes.get("name"):
                raise ValueError("Telegram Rich HTML <tg-reference> requires name")
        elif tag == "input":
            if attributes.get("type") != "checkbox":
                raise ValueError('Telegram Rich HTML <input> only supports type="checkbox"')
        elif tag in {"img", "video", "audio", "tg-document"}:
            src = attributes.get("src") or ""
            if safe_link_url(src) is None:
                raise ValueError(f"Telegram Rich HTML <{tag}> requires a valid http, https or tg:// src URL")
            if not src.startswith("tg://emoji?"):
                self.media_count += 1
        elif tag == "tg-map":
            for coord in ("lat", "long"):
                if coord not in attributes:
                    raise ValueError(f"Telegram Rich HTML <tg-map> requires {coord}")
                try:
                    float(attributes[coord])
                except (TypeError, ValueError) as error:
                    raise ValueError(f"Telegram Rich HTML <tg-map> {coord} must be a number") from error
            if "zoom" in attributes:
                try:
                    zoom = int(attributes["zoom"])
                except (TypeError, ValueError) as error:
                    raise ValueError("Telegram Rich HTML <tg-map> zoom must be 0..24") from error
                if not 0 <= zoom <= 24:
                    raise ValueError("Telegram Rich HTML <tg-map> zoom must be 0..24")
        elif tag == "tg-button-row":
            if "align" in attributes and attributes["align"] not in RICH_TABLE_ALIGNS:
                raise ValueError("Telegram Rich HTML <tg-button-row> align must be left, center or right")
        elif tag == "tg-button":
            btype = attributes.get("type")
            if btype not in {
                "url", "callback_data", "web_app", "login_url",
                "switch_inline_query", "switch_inline_query_current_chat",
                "switch_inline_query_chosen_chat", "copy_text", "disabled",
            }:
                raise ValueError(f"Telegram Rich HTML <tg-button> has unsupported type {btype!r}")
            if "style" in attributes and attributes["style"] not in RICH_BUTTON_STYLES:
                raise ValueError("Telegram Rich HTML <tg-button> style must be danger, success, primary or link")
            if attributes.get("style") == "link" and btype != "callback_data":
                raise ValueError('Telegram Rich HTML <tg-button> style="link" is only allowed for callback_data')
            if btype == "callback_data":
                data = attributes.get("data") or ""
                if not data or len(data.encode("utf-8")) > 64:
                    raise ValueError("Telegram Rich HTML <tg-button> callback_data must be 1..64 UTF-8 bytes")
        elif tag == "ol":
            if "type" in attributes and attributes["type"] not in RICH_LIST_TYPES:
                raise ValueError("Telegram Rich HTML <ol> type must be one of a, A, i, I, 1")
        elif tag == "li":
            if "type" in attributes and attributes["type"] not in RICH_LIST_TYPES:
                raise ValueError("Telegram Rich HTML <li> type must be one of a, A, i, I, 1")
        return attributes

    def _account_tag(self, tag, attributes, is_void):
        if tag in {
            "h1", "h2", "h3", "h4", "h5", "h6", "p", "pre", "footer", "hr",
            "ul", "ol", "li", "blockquote", "aside", "table", "tr", "details",
            "tg-math-block", "tg-map", "tg-collage", "tg-slideshow", "tg-button-row",
            "tg-document", "video", "audio", "tg-thinking",
        } or (tag == "img" and not (attributes.get("src") or "").startswith("tg://emoji?")):
            self.block_count += 1
        if tag == "table":
            self.table_stack.append({"cols": 0, "current_row_cols": 0})
        elif tag == "tr" and self.table_stack:
            self.table_stack[-1]["current_row_cols"] = 0
        elif tag in {"th", "td"} and self.table_stack:
            colspan = int(attributes.get("colspan") or 1)
            self.table_stack[-1]["current_row_cols"] += colspan
            if self.table_stack[-1]["current_row_cols"] > self.table_stack[-1]["cols"]:
                self.table_stack[-1]["cols"] = self.table_stack[-1]["current_row_cols"]
            if self.table_stack[-1]["cols"] > RICH_MAX_TABLE_COLUMNS:
                raise ValueError(f"Telegram Rich HTML table exceeds {RICH_MAX_TABLE_COLUMNS} columns")
        if not is_void:
            self.stack.append(tag)
            if len(self.stack) > self.max_depth:
                self.max_depth = len(self.stack)

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        attributes = self._validate_attrs(tag, attrs)
        self._account_tag(tag, attributes, tag in RICH_VOID_TAGS)

    def handle_startendtag(self, tag, attrs):
        tag = tag.lower()
        attributes = self._validate_attrs(tag, attrs)
        self._account_tag(tag, attributes, True)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in RICH_VOID_TAGS:
            return
        if not self.stack or self.stack[-1] != tag:
            raise ValueError(f"Telegram Rich HTML closes <{tag}> that is not open")
        self.stack.pop()
        if tag == "table" and self.table_stack:
            self.table_stack.pop()

    def handle_data(self, data):
        self.visible_chars += len(data)

    def handle_entityref(self, name):
        self.visible_chars += 1

    def handle_charref(self, name):
        self.visible_chars += 1

    def handle_comment(self, data):
        raise ValueError("Telegram Rich HTML does not support comments")

    def handle_decl(self, decl):
        raise ValueError("Telegram Rich HTML does not support declarations")

    def handle_pi(self, data):
        raise ValueError("Telegram Rich HTML does not support processing instructions")

    def unknown_decl(self, data):
        raise ValueError("Telegram Rich HTML does not support declarations")


def validate_rich_html(text, allow_draft_tags=False):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Telegram Rich HTML is empty")
    normalized = replace_unsupported_entities(_normalize_spoiler_spans(text))
    validator = _RichHtmlValidator(allow_draft_tags=allow_draft_tags)
    validator.feed(normalized)
    validator.close()
    if validator.stack:
        raise ValueError(f"Telegram Rich HTML leaves <{validator.stack[-1]}> open")
    if validator.media_count > RICH_MAX_MEDIA:
        raise ValueError(f"Telegram Rich HTML exceeds {RICH_MAX_MEDIA} media attachments")
    if validator.max_depth > RICH_MAX_DEPTH:
        raise ValueError(f"Telegram Rich HTML exceeds {RICH_MAX_DEPTH} levels of nesting")
    return {
        "html": normalized,
        "visible_chars": validator.visible_chars,
        "blocks": max(1, validator.block_count),
        "media": validator.media_count,
    }


def _split_top_level_html_units(text):
    """Split validated Rich HTML into top-level units without breaking any open element."""
    units = []
    depth = 0
    unit_start = 0
    for match in ANY_HTML_TAG_RE.finditer(text):
        closing, tag, _, self_closing = match.group(1), match.group(2).lower(), match.group(3) or "", match.group(4)
        is_void = bool(self_closing) or tag in RICH_VOID_TAGS
        if not closing:
            if depth == 0:
                prefix = text[unit_start : match.start()]
                if prefix.strip():
                    units.append(prefix)
                unit_start = match.start()
            if not is_void:
                depth += 1
            elif depth == 0:
                units.append(text[unit_start : match.end()])
                unit_start = match.end()
        else:
            if is_void:
                continue
            depth = max(0, depth - 1)
            if depth == 0:
                units.append(text[unit_start : match.end()])
                unit_start = match.end()
    tail = text[unit_start:]
    if tail.strip():
        units.append(tail)
    return units or [text]


def _split_html_table_unit(table_html, char_limit, block_limit):
    """Split an oversized HTML <table> between <tr> rows, repeating header rows."""
    m_open = re.match(r"^(<table\b[^>]*>)(.*?)(</table>)$", table_html.strip(), re.S | re.I)
    if not m_open:
        return [table_html]
    open_t, inner, close_t = m_open.group(1), m_open.group(2), m_open.group(3)
    caption = ""
    cap_match = re.match(r"^\s*(<caption\b[^>]*>.*?</caption>)", inner, re.S | re.I)
    if cap_match:
        caption = cap_match.group(1)
        inner = inner[cap_match.end() :]
    rows = re.findall(r"<tr\b[^>]*>.*?</tr>", inner, re.S | re.I)
    if len(rows) <= 1:
        return [table_html]
    header_rows = []
    body_rows = rows
    if "<th" in rows[0].lower():
        header_rows = [rows[0]]
        body_rows = rows[1:]
    if not body_rows:
        return [table_html]
    chunks = []
    current = []
    overhead = len(open_t) + len(close_t) + len(caption) + sum(len(r) for r in header_rows) + 4
    used = overhead
    max_rows_per_chunk = max(1, block_limit - len(header_rows) - 3)
    for row in body_rows:
        if current and (used + len(row) > char_limit or len(current) >= max_rows_per_chunk):
            cap = caption if not chunks else ""
            chunks.append(f"{open_t}{cap}{''.join(header_rows)}{''.join(current)}{close_t}")
            current = []
            used = len(open_t) + len(close_t) + sum(len(r) for r in header_rows) + 4
        current.append(row)
        used += len(row)
    if current:
        cap = caption if not chunks else ""
        chunks.append(f"{open_t}{cap}{''.join(header_rows)}{''.join(current)}{close_t}")
    return chunks


def render_rich_html_chunks(text, char_limit=RICH_MAX_CHARS, block_limit=RICH_SAFE_BLOCK_BUDGET, allow_draft_tags=False):
    info = validate_rich_html(text, allow_draft_tags=allow_draft_tags)
    normalized = info["html"]
    if len(normalized) <= char_limit and info["visible_chars"] <= char_limit and info["blocks"] <= block_limit:
        return [normalized]
    units = _split_top_level_html_units(normalized)
    expanded = []
    for unit in units:
        if len(unit) > char_limit and unit.lstrip().lower().startswith("<table"):
            expanded.extend(_split_html_table_unit(unit, char_limit, block_limit))
        else:
            expanded.append(unit)
    chunks = []
    current = []
    current_len = 0
    current_blocks = 0
    for unit in expanded:
        u_info = validate_rich_html(unit, allow_draft_tags=allow_draft_tags)
        u_len = len(unit)
        u_blocks = u_info["blocks"]
        if current and (current_len + u_len + 1 > char_limit or current_blocks + u_blocks > block_limit):
            chunks.append("\n".join(current))
            current, current_len, current_blocks = [], 0, 0
        if u_len > char_limit or u_blocks > block_limit:
            # Oversized single non-table unit: split safely via plain text if bare text, else raise clear error
            if "<" not in unit:
                for piece in render_plain_chunks(unit, char_limit):
                    chunks.append(piece)
                continue
            raise ValueError(f"Telegram Rich HTML contains a single indivisible block exceeding {char_limit} chars or {block_limit} blocks")
        current.append(unit)
        current_len += u_len + (1 if current_len else 0)
        current_blocks += u_blocks
    if current:
        chunks.append("\n".join(current))
    return chunks


def _estimate_markdown_blocks(unit_kind, text):
    if unit_kind == "table":
        lines = [line for line in text.split("\n") if line.strip() and not TABLE_SEPARATOR_RE.match(line)]
        return 1 + len(lines)
    if unit_kind == "list":
        return 1 + sum(1 for line in text.split("\n") if line.strip())
    if unit_kind in {"code", "math", "heading", "rule", "media"}:
        return 1
    if unit_kind == "html":
        return max(1, len(re.findall(r"<(?:p|tr|li|h[1-6]|pre|blockquote|details|table|hr|img|video|audio|tg-)", text, re.I)))
    if unit_kind == "quote":
        return 1 + max(1, sum(1 for line in text.split("\n") if line.strip()))
    return max(1, len([p for p in text.split("\n\n") if p.strip()]))


def _parse_rich_markdown_units(text):
    """Parse normalized Rich Markdown into atomic structural units for lossless chunking."""
    lines = text.split("\n")
    units = []  # list of (kind, text, metadata)
    paragraph = []

    def flush_paragraph():
        if paragraph:
            body = "\n".join(paragraph).strip("\n")
            if body.strip():
                units.append(("paragraph", body, {}))
            paragraph.clear()

    index = 0
    while index < len(lines):
        line = lines[index]
        if not line.strip():
            flush_paragraph()
            index += 1
            continue
        fence = FENCE_RE.match(line)
        if fence:
            flush_paragraph()
            marker = fence.group(1)
            lang = fence.group(2)
            body = [line]
            index += 1
            while index < len(lines) and not closes_fence(lines[index], marker):
                body.append(lines[index])
                index += 1
            if index < len(lines):
                body.append(lines[index])
                index += 1
            else:
                body.append(marker)
            units.append(("code", "\n".join(body), {"marker": marker, "lang": lang}))
            continue
        if MARKDOWN_BLOCK_MATH_RE.match(line):
            flush_paragraph()
            body = [line]
            stripped = line.strip()
            index += 1
            if not (len(stripped) > 2 and stripped.endswith("$$")):
                while index < len(lines) and not MARKDOWN_BLOCK_MATH_RE.match(lines[index]):
                    body.append(lines[index])
                    index += 1
                if index < len(lines):
                    body.append(lines[index])
                    index += 1
                else:
                    body.append("$$")
            units.append(("math", "\n".join(body), {}))
            continue
        if is_table_start(lines, index):
            flush_paragraph()
            rows = []
            while index < len(lines) and "|" in lines[index] and lines[index].strip():
                rows.append(lines[index])
                index += 1
            col_count = max(len(split_table_row(r)) for r in rows if not TABLE_SEPARATOR_RE.match(r))
            if col_count > RICH_MAX_TABLE_COLUMNS:
                raise ValueError(f"Telegram Rich Markdown table has {col_count} columns, above Telegram's limit of {RICH_MAX_TABLE_COLUMNS}")
            units.append(("table", "\n".join(rows), {"header": rows[0], "sep": rows[1], "rows": rows[2:]}))
            continue
        # Block-level HTML container (e.g. <details>, <table>, <tg-collage>, <tg-slideshow>, <tg-button-row>, <figure>, <blockquote ...>)
        html_open = re.match(r"^ {0,3}<([A-Za-z][A-Za-z0-9-]*)(?:\s[^<>]*)?>", line.strip())
        if html_open and html_open.group(1).lower() in RICH_BLOCK_CONTAINER_TAGS:
            flush_paragraph()
            tag = html_open.group(1).lower()
            close_pat = re.compile(rf"</{re.escape(tag)}>", re.I)
            open_pat = re.compile(rf"<{re.escape(tag)}(?:\s[^<>]*)?>", re.I)
            body = [line]
            depth = len(open_pat.findall(line)) - len(close_pat.findall(line))
            index += 1
            while index < len(lines) and depth > 0:
                cur = lines[index]
                body.append(cur)
                depth += len(open_pat.findall(cur)) - len(close_pat.findall(cur))
                index += 1
            units.append(("html", "\n".join(body), {"tag": tag}))
            continue
        if HEADING_RE.match(line):
            flush_paragraph()
            units.append(("heading", line, {}))
            index += 1
            continue
        if RULE_RE.match(line):
            flush_paragraph()
            units.append(("rule", line, {}))
            index += 1
            continue
        fdef = MARKDOWN_FOOTNOTE_DEF_RE.match(line)
        if fdef:
            flush_paragraph()
            fid = fdef.group(1)
            body = [line]
            index += 1
            while index < len(lines) and (lines[index].startswith("    ") or lines[index].startswith("\t")):
                body.append(lines[index])
                index += 1
            units.append(("footnote", "\n".join(body), {"id": fid}))
            continue
        if QUOTE_RE.match(line):
            flush_paragraph()
            body = []
            while index < len(lines) and QUOTE_RE.match(lines[index]):
                body.append(lines[index])
                index += 1
            units.append(("quote", "\n".join(body), {}))
            continue
        if BULLET_RE.match(line) or ORDERED_RE.match(line):
            flush_paragraph()
            body = []
            while index < len(lines) and (BULLET_RE.match(lines[index]) or ORDERED_RE.match(lines[index]) or (lines[index].startswith("  ") and lines[index].strip())):
                body.append(lines[index])
                index += 1
            units.append(("list", "\n".join(body), {}))
            continue
        if MARKDOWN_IMAGE_RE.fullmatch(line.strip()):
            flush_paragraph()
            units.append(("media", line.strip(), {}))
            index += 1
            continue
        paragraph.append(line)
        index += 1
    flush_paragraph()
    return units


def _split_oversized_markdown_unit(kind, text, meta, char_limit, block_limit):
    if kind == "table":
        header = meta["header"]
        sep = meta["sep"]
        rows = meta["rows"]
        if not rows:
            return [(kind, text)]
        prefix = f"{header}\n{sep}"
        max_rows = max(1, block_limit - 3)
        pieces = []
        current = []
        used = len(prefix)
        for row in rows:
            if current and (used + 1 + len(row) > char_limit or len(current) >= max_rows):
                pieces.append(("table", prefix + "\n" + "\n".join(current)))
                current = []
                used = len(prefix)
            current.append(row)
            used += 1 + len(row)
        if current:
            pieces.append(("table", prefix + "\n" + "\n".join(current)))
        return pieces
    if kind == "code":
        marker = meta.get("marker", "```")
        lang = meta.get("lang", "")
        header = f"{marker}{lang}"
        body_lines = text.split("\n")[1:-1]
        overhead = len(header) + 1 + len(marker) + 1
        budget = max(64, char_limit - overhead)
        pieces = []
        current = []
        used = 0
        for line in body_lines:
            if len(line) > budget:
                if current:
                    pieces.append(("code", f"{header}\n" + "\n".join(current) + f"\n{marker}"))
                    current, used = [], 0
                for start in range(0, len(line), budget):
                    pieces.append(("code", f"{header}\n{line[start : start + budget]}\n{marker}"))
                continue
            if current and used + 1 + len(line) > budget:
                pieces.append(("code", f"{header}\n" + "\n".join(current) + f"\n{marker}"))
                current, used = [], 0
            current.append(line)
            used += len(line) + (1 if used else 0)
        if current:
            pieces.append(("code", f"{header}\n" + "\n".join(current) + f"\n{marker}"))
        return pieces or [("code", text)]
    if kind == "list":
        lines = text.split("\n")
        max_items = max(1, block_limit - 2)
        pieces = []
        current = []
        used = 0
        for line in lines:
            is_top = not line.startswith(" ") and not line.startswith("\t")
            if current and (used + 1 + len(line) > char_limit or (is_top and len(current) >= max_items)):
                pieces.append(("list", "\n".join(current)))
                current, used = [], 0
            current.append(line)
            used += len(line) + (1 if used else 0)
        if current:
            pieces.append(("list", "\n".join(current)))
        return pieces
    if kind == "html" and meta.get("tag") == "table":
        return [("html", part) for part in _split_html_table_unit(text, char_limit, block_limit)]
    if kind == "quote":
        lines = text.split("\n")
        max_lines = max(1, block_limit - 2)
        pieces = []
        current = []
        used = 0
        for line in lines:
            if current and (used + 1 + len(line) > char_limit or len(current) >= max_lines):
                pieces.append(("quote", "\n".join(current)))
                current, used = [], 0
            current.append(line)
            used += len(line) + (1 if used else 0)
        if current:
            pieces.append(("quote", "\n".join(current)))
        return pieces
    # Paragraph or fallback: split cleanly on line/word boundaries
    pieces = []
    remaining = text
    while remaining:
        if len(remaining) <= char_limit:
            pieces.append((kind, remaining))
            break
        cut = remaining.rfind("\n", 0, char_limit + 1)
        if cut < char_limit // 3:
            cut = remaining.rfind(" ", 0, char_limit + 1)
        if cut < char_limit // 3:
            cut = char_limit
        head = remaining[:cut].rstrip()
        if head:
            pieces.append((kind, head))
        remaining = remaining[cut:].lstrip("\n ")
    return pieces


def render_rich_markdown_chunks(text, char_limit=RICH_MAX_CHARS, block_limit=RICH_SAFE_BLOCK_BUDGET, allow_draft_tags=False):
    """Normalize and structure-preservingly chunk Markdown for Telegram Bot API 10.5 Rich Messages."""
    normalized = normalize_rich_markdown(text, allow_draft_tags=allow_draft_tags)
    if not normalized.strip():
        raise ValueError("Telegram message text is empty after formatting")
    units = _parse_rich_markdown_units(normalized)
    # Extract footnote definitions so we can co-locate them with referencing chunks
    footnote_defs = {}
    body_units = []
    for kind, body, meta in units:
        if kind == "footnote":
            footnote_defs[meta["id"]] = body
        else:
            body_units.append((kind, body, meta))
    # Fast path: entire document fits in a single rich message
    total_blocks = sum(_estimate_markdown_blocks(kind, body) for kind, body, _ in units)
    if len(normalized) <= char_limit and total_blocks <= block_limit:
        return [normalized]
    # Expand any individually oversized units (huge tables, code blocks, lists)
    expanded = []
    for kind, body, meta in body_units:
        est = _estimate_markdown_blocks(kind, body)
        if len(body) > char_limit or est > block_limit:
            expanded.extend(_split_oversized_markdown_unit(kind, body, meta, char_limit, block_limit))
        else:
            expanded.append((kind, body))
    # Pack units into chunks, avoiding stranding a heading at the end of a chunk
    raw_chunks = []
    current = []
    current_len = 0
    current_blocks = 0

    def needed_footnotes(items):
        refs = []
        seen = set()
        for _, chunk_body in items:
            for ref in MARKDOWN_FOOTNOTE_REF_RE.findall(chunk_body):
                if ref in footnote_defs and ref not in seen:
                    seen.add(ref)
                    refs.append(footnote_defs[ref])
        return refs

    for idx, (kind, body) in enumerate(expanded):
        est = _estimate_markdown_blocks(kind, body)
        fn_list = needed_footnotes(current + [(kind, body)])
        fn_len = sum(len(f) + 2 for f in fn_list)
        fn_blocks = len(fn_list)
        sep_len = 2 if current else 0
        # Lookahead: don't strand a heading at the bottom if heading + next won't fit
        strand_heading = False
        if kind == "heading" and current and idx + 1 < len(expanded):
            next_kind, next_body = expanded[idx + 1]
            next_est = _estimate_markdown_blocks(next_kind, next_body)
            if current_len + sep_len + len(body) + 2 + len(next_body) + fn_len > char_limit or current_blocks + est + next_est + fn_blocks > block_limit:
                strand_heading = True
        if current and (strand_heading or current_len + sep_len + len(body) + fn_len > char_limit or current_blocks + est + fn_blocks > block_limit):
            raw_chunks.append(current)
            current, current_len, current_blocks = [], 0, 0
            sep_len = 0
        current.append((kind, body))
        current_len += sep_len + len(body)
        current_blocks += est
    if current:
        raw_chunks.append(current)
    # Render final chunks with co-located footnotes
    rendered = []
    used_footnotes = set()
    for chunk_items in raw_chunks:
        fn_lines = needed_footnotes(chunk_items)
        for _, chunk_body in chunk_items:
            for ref in MARKDOWN_FOOTNOTE_REF_RE.findall(chunk_body):
                if ref in footnote_defs:
                    used_footnotes.add(ref)
        parts = [body for _, body in chunk_items]
        if fn_lines:
            parts.extend(fn_lines)
        rendered.append("\n\n".join(parts))
    # Append any unreferenced footnote definitions at the end so no text is lost
    orphan_fns = [body for fid, body in footnote_defs.items() if fid not in used_footnotes]
    if orphan_fns:
        tail = "\n\n".join(orphan_fns)
        if rendered and len(rendered[-1]) + 2 + len(tail) <= char_limit:
            rendered[-1] = rendered[-1] + "\n\n" + tail
        else:
            rendered.append(tail)
    return rendered


def render_rich_text_chunks(text, char_limit=RICH_MAX_CHARS, block_limit=RICH_SAFE_BLOCK_BUDGET):
    """Turn plain text into InputRichBlockParagraph lists (zero Markdown/HTML interpretation)."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Telegram message text is empty")
    normalized = text.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    paragraphs = [p for p in re.split(r"\n{2,}", normalized) if p]
    if not paragraphs:
        raise ValueError("Telegram message text is empty")
    # Split any single paragraph larger than char_limit
    flat = []
    for para in paragraphs:
        if len(para) <= char_limit:
            flat.append(para)
        else:
            flat.extend(render_plain_chunks(para, char_limit))
    chunks = []
    current = []
    used_chars = 0
    for para in flat:
        if current and (used_chars + len(para) > char_limit or len(current) >= block_limit):
            chunks.append(current)
            current, used_chars = [], 0
        current.append({"type": "paragraph", "text": para})
        used_chars += len(para)
    if current:
        chunks.append(current)
    return chunks


# =============================================================================
# Structured InputRichBlock / RichText / RichMessageButton validation & chunking
# Strictly aligned with official Telegram Bot API 10.5.
# =============================================================================


def _validate_rich_button(button, path):
    if not isinstance(button, dict):
        raise ValueError(f"{path} must be an object")
    if "text" not in button:
        raise ValueError(f"{path} is missing text")
    result = {"text": _validate_rich_text(button["text"], f"{path}.text", 1)}
    style = button.get("style")
    if style is not None:
        if style not in RICH_BUTTON_STYLES:
            raise ValueError(f"{path}.style must be one of {', '.join(sorted(RICH_BUTTON_STYLES))}")
        result["style"] = style
    actions = [key for key in RICH_BUTTON_ACTION_KEYS if key in button]
    if len(actions) != 1:
        raise ValueError(f"{path} must specify exactly one action field from {', '.join(sorted(RICH_BUTTON_ACTION_KEYS))}")
    unknown = sorted(set(button) - {"text", "style"} - RICH_BUTTON_ACTION_KEYS)
    if unknown:
        raise ValueError(f"{path} has unknown keys: {', '.join(unknown)}")
    action = actions[0]
    if style == "link" and action != "callback_data":
        raise ValueError(f'{path}.style "link" is only allowed for callback_data buttons')
    value = button[action]
    if action == "url":
        if safe_link_url(value) is None:
            raise ValueError(f"{path}.url must be a valid http, https or tg:// URL")
        result["url"] = value
    elif action == "callback_data":
        if not isinstance(value, str) or not value or len(value.encode("utf-8")) > 64:
            raise ValueError(f"{path}.callback_data must be 1..64 UTF-8 bytes")
        result["callback_data"] = value
    elif action == "disabled":
        if not isinstance(value, dict):
            raise ValueError(f"{path}.disabled must be an object")
        result["disabled"] = dict(value)
    else:
        result[action] = value
    return result


def _validate_rich_text(value, path, depth, stats=None):
    if depth > RICH_MAX_DEPTH:
        raise ValueError(f"{path} exceeds Telegram's {RICH_MAX_DEPTH}-level nesting limit")
    if isinstance(value, str):
        if stats is not None:
            stats["chars"] += len(value)
        return value
    if isinstance(value, list):
        return [_validate_rich_text(item, f"{path}[{index}]", depth + 1, stats) for index, item in enumerate(value)]
    if not isinstance(value, dict):
        raise ValueError(f"{path} must be a string, array of RichText, or RichText object")
    kind = value.get("type")
    if not isinstance(kind, str):
        raise ValueError(f"{path}.type must be a string")
    if kind in RICH_TEXT_WRAPPERS:
        unknown = sorted(set(value) - {"type", "text"})
        if unknown or "text" not in value:
            raise ValueError(f"{path} ({kind}) requires only type and text")
        return {"type": kind, "text": _validate_rich_text(value["text"], f"{path}.text", depth + 1, stats)}
    if kind == "date_time":
        unknown = sorted(set(value) - {"type", "text", "unix_time", "date_time_format"})
        if unknown or not {"text", "unix_time", "date_time_format"} <= set(value):
            raise ValueError(f"{path} (date_time) requires text, unix_time, and date_time_format")
        if isinstance(value["unix_time"], bool) or not isinstance(value["unix_time"], int):
            raise ValueError(f"{path}.unix_time must be an integer")
        if not isinstance(value["date_time_format"], str) or not DATE_TIME_FORMAT_RE.fullmatch(value["date_time_format"]):
            raise ValueError(f"{path}.date_time_format must match r|w?[dD]?[tT]?")
        return {
            "type": kind,
            "text": _validate_rich_text(value["text"], f"{path}.text", depth + 1, stats),
            "unix_time": value["unix_time"],
            "date_time_format": value["date_time_format"],
        }
    if kind == "text_mention":
        unknown = sorted(set(value) - {"type", "text", "user"})
        if unknown or "text" not in value or not isinstance(value.get("user"), dict):
            raise ValueError(f"{path} (text_mention) requires text and user object")
        return {"type": kind, "text": _validate_rich_text(value["text"], f"{path}.text", depth + 1, stats), "user": value["user"]}
    if kind == "custom_emoji":
        unknown = sorted(set(value) - {"type", "custom_emoji_id", "alternative_text"})
        if unknown or not isinstance(value.get("custom_emoji_id"), str) or not value["custom_emoji_id"] or not isinstance(value.get("alternative_text"), str):
            raise ValueError(f"{path} (custom_emoji) requires custom_emoji_id and alternative_text")
        if stats is not None:
            stats["chars"] += len(value["alternative_text"])
        return {"type": kind, "custom_emoji_id": value["custom_emoji_id"], "alternative_text": value["alternative_text"]}
    if kind == "mathematical_expression":
        unknown = sorted(set(value) - {"type", "expression"})
        if unknown or not isinstance(value.get("expression"), str) or not value["expression"]:
            raise ValueError(f"{path} (mathematical_expression) requires expression")
        if stats is not None:
            stats["chars"] += len(value["expression"])
        return {"type": kind, "expression": value["expression"]}
    if kind == "url":
        unknown = sorted(set(value) - {"type", "text", "url"})
        if unknown or "text" not in value or safe_link_url(value.get("url")) is None:
            raise ValueError(f"{path} (url) requires text and valid http, https or tg:// url")
        return {"type": kind, "text": _validate_rich_text(value["text"], f"{path}.text", depth + 1, stats), "url": value["url"]}
    if kind == "email_address":
        unknown = sorted(set(value) - {"type", "text", "email_address"})
        if unknown or "text" not in value or not isinstance(value.get("email_address"), str) or "@" not in value["email_address"]:
            raise ValueError(f"{path} (email_address) requires text and email_address")
        return {"type": kind, "text": _validate_rich_text(value["text"], f"{path}.text", depth + 1, stats), "email_address": value["email_address"]}
    if kind == "phone_number":
        unknown = sorted(set(value) - {"type", "text", "phone_number"})
        if unknown or "text" not in value or not isinstance(value.get("phone_number"), str) or not value["phone_number"]:
            raise ValueError(f"{path} (phone_number) requires text and phone_number")
        return {"type": kind, "text": _validate_rich_text(value["text"], f"{path}.text", depth + 1, stats), "phone_number": value["phone_number"]}
    if kind == "bank_card_number":
        unknown = sorted(set(value) - {"type", "text", "bank_card_number"})
        if unknown or "text" not in value or not isinstance(value.get("bank_card_number"), str) or not value["bank_card_number"]:
            raise ValueError(f"{path} (bank_card_number) requires text and bank_card_number")
        return {"type": kind, "text": _validate_rich_text(value["text"], f"{path}.text", depth + 1, stats), "bank_card_number": value["bank_card_number"]}
    if kind == "ton_address":
        unknown = sorted(set(value) - {"type", "text", "address"})
        if unknown or "text" not in value or not isinstance(value.get("address"), str) or not value["address"]:
            raise ValueError(f"{path} (ton_address) requires text and address")
        return {"type": kind, "text": _validate_rich_text(value["text"], f"{path}.text", depth + 1, stats), "address": value["address"]}
    if kind == "mention":
        unknown = sorted(set(value) - {"type", "text", "username"})
        if unknown or "text" not in value or not isinstance(value.get("username"), str) or not value["username"]:
            raise ValueError(f"{path} (mention) requires text and username")
        return {"type": kind, "text": _validate_rich_text(value["text"], f"{path}.text", depth + 1, stats), "username": value["username"]}
    if kind == "hashtag":
        unknown = sorted(set(value) - {"type", "text", "hashtag"})
        if unknown or "text" not in value or not isinstance(value.get("hashtag"), str) or not value["hashtag"]:
            raise ValueError(f"{path} (hashtag) requires text and hashtag")
        return {"type": kind, "text": _validate_rich_text(value["text"], f"{path}.text", depth + 1, stats), "hashtag": value["hashtag"]}
    if kind == "cashtag":
        unknown = sorted(set(value) - {"type", "text", "cashtag"})
        if unknown or "text" not in value or not isinstance(value.get("cashtag"), str) or not value["cashtag"]:
            raise ValueError(f"{path} (cashtag) requires text and cashtag")
        return {"type": kind, "text": _validate_rich_text(value["text"], f"{path}.text", depth + 1, stats), "cashtag": value["cashtag"]}
    if kind == "bot_command":
        unknown = sorted(set(value) - {"type", "text", "bot_command"})
        if unknown or "text" not in value or not isinstance(value.get("bot_command"), str) or not value["bot_command"]:
            raise ValueError(f"{path} (bot_command) requires text and bot_command")
        return {"type": kind, "text": _validate_rich_text(value["text"], f"{path}.text", depth + 1, stats), "bot_command": value["bot_command"]}
    if kind == "button":
        unknown = sorted(set(value) - {"type", "button"})
        if unknown or "button" not in value:
            raise ValueError(f"{path} (button) requires button object")
        return {"type": kind, "button": _validate_rich_button(value["button"], f"{path}.button")}
    if kind == "anchor":
        unknown = sorted(set(value) - {"type", "name"})
        if unknown or not isinstance(value.get("name"), str) or not value["name"]:
            raise ValueError(f"{path} (anchor) requires name")
        return {"type": kind, "name": value["name"]}
    if kind == "anchor_link":
        unknown = sorted(set(value) - {"type", "text", "anchor_name"})
        if unknown or "text" not in value or not isinstance(value.get("anchor_name"), str):
            raise ValueError(f"{path} (anchor_link) requires text and anchor_name")
        return {"type": kind, "text": _validate_rich_text(value["text"], f"{path}.text", depth + 1, stats), "anchor_name": value["anchor_name"]}
    if kind == "reference":
        unknown = sorted(set(value) - {"type", "text", "name"})
        if unknown or "text" not in value or not isinstance(value.get("name"), str) or not value["name"]:
            raise ValueError(f"{path} (reference) requires text and name")
        return {"type": kind, "text": _validate_rich_text(value["text"], f"{path}.text", depth + 1, stats), "name": value["name"]}
    if kind == "reference_link":
        unknown = sorted(set(value) - {"type", "text", "reference_name"})
        if unknown or "text" not in value or not isinstance(value.get("reference_name"), str) or not value["reference_name"]:
            raise ValueError(f"{path} (reference_link) requires text and reference_name")
        return {"type": kind, "text": _validate_rich_text(value["text"], f"{path}.text", depth + 1, stats), "reference_name": value["reference_name"]}
    raise ValueError(f"{path}.type {kind!r} is not a supported Bot API 10.5 RichText type")


def _validate_rich_caption(caption, path, depth, stats):
    if not isinstance(caption, dict):
        raise ValueError(f"{path} must be a RichBlockCaption object")
    unknown = sorted(set(caption) - {"text", "credit"})
    if unknown or "text" not in caption:
        raise ValueError(f"{path} requires text and accepts optional credit")
    out = {"text": _validate_rich_text(caption["text"], f"{path}.text", depth + 1, stats)}
    if "credit" in caption:
        out["credit"] = _validate_rich_text(caption["credit"], f"{path}.credit", depth + 1, stats)
    return out


def _validate_rich_block(block, path, depth, stats, allow_draft_blocks=False):
    if depth > RICH_MAX_DEPTH:
        raise ValueError(f"{path} exceeds Telegram's {RICH_MAX_DEPTH}-level nesting limit")
    if not isinstance(block, dict):
        raise ValueError(f"{path} must be a JSON object")
    kind = block.get("type")
    if not isinstance(kind, str):
        raise ValueError(f"{path}.type must be a string")
    stats["blocks"] += 1

    if kind == "paragraph":
        unknown = sorted(set(block) - {"type", "text"})
        if unknown or "text" not in block:
            raise ValueError(f"{path} (paragraph) requires only type and text")
        return {"type": kind, "text": _validate_rich_text(block["text"], f"{path}.text", depth + 1, stats)}

    if kind == "heading":
        unknown = sorted(set(block) - {"type", "text", "size"})
        size = block.get("size")
        if unknown or "text" not in block or isinstance(size, bool) or not isinstance(size, int) or not 1 <= size <= 6:
            raise ValueError(f"{path} (heading) requires text and size (1..6)")
        return {"type": kind, "text": _validate_rich_text(block["text"], f"{path}.text", depth + 1, stats), "size": size}

    if kind == "pre":
        unknown = sorted(set(block) - {"type", "text", "language"})
        if unknown or "text" not in block:
            raise ValueError(f"{path} (pre) requires text and optional language")
        out = {"type": kind, "text": _validate_rich_text(block["text"], f"{path}.text", depth + 1, stats)}
        if "language" in block:
            if not isinstance(block["language"], str):
                raise ValueError(f"{path}.language must be a string")
            out["language"] = block["language"]
        return out

    if kind == "footer":
        unknown = sorted(set(block) - {"type", "text"})
        if unknown or "text" not in block:
            raise ValueError(f"{path} (footer) requires only type and text")
        return {"type": kind, "text": _validate_rich_text(block["text"], f"{path}.text", depth + 1, stats)}

    if kind == "divider":
        unknown = sorted(set(block) - {"type"})
        if unknown:
            raise ValueError(f"{path} (divider) accepts no fields other than type")
        return {"type": kind}

    if kind == "mathematical_expression":
        unknown = sorted(set(block) - {"type", "expression"})
        if unknown or not isinstance(block.get("expression"), str) or not block["expression"]:
            raise ValueError(f"{path} (mathematical_expression) requires expression")
        stats["chars"] += len(block["expression"])
        return {"type": kind, "expression": block["expression"]}

    if kind == "anchor":
        unknown = sorted(set(block) - {"type", "name"})
        if unknown or not isinstance(block.get("name"), str) or not block["name"]:
            raise ValueError(f"{path} (anchor) requires name")
        return {"type": kind, "name": block["name"]}

    if kind == "list":
        unknown = sorted(set(block) - {"type", "items"})
        items = block.get("items")
        if unknown or not isinstance(items, list) or not items:
            raise ValueError(f"{path} (list) requires non-empty items array")
        out_items = []
        for idx, item in enumerate(items):
            ipath = f"{path}.items[{idx}]"
            if not isinstance(item, dict):
                raise ValueError(f"{ipath} must be an InputRichBlockListItem object")
            i_unknown = sorted(set(item) - {"blocks", "has_checkbox", "is_checked", "value", "type"})
            if i_unknown:
                raise ValueError(f"{ipath} has unknown keys: {', '.join(i_unknown)}")
            if not isinstance(item.get("blocks"), list) or not item["blocks"]:
                raise ValueError(f"{ipath} requires non-empty blocks array")
            stats["blocks"] += 1
            entry = {"blocks": [_validate_rich_block(child, f"{ipath}.blocks[{ci}]", depth + 1, stats, allow_draft_blocks) for ci, child in enumerate(item["blocks"])]}
            for flag in ("has_checkbox", "is_checked"):
                if flag in item:
                    if not isinstance(item[flag], bool):
                        raise ValueError(f"{ipath}.{flag} must be a boolean")
                    if item[flag]:
                        entry[flag] = True
            if "value" in item:
                if isinstance(item["value"], bool) or not isinstance(item["value"], int):
                    raise ValueError(f"{ipath}.value must be an integer")
                entry["value"] = item["value"]
            if "type" in item:
                if item["type"] not in RICH_LIST_TYPES:
                    raise ValueError(f"{ipath}.type must be one of a, A, i, I, 1")
                entry["type"] = item["type"]
            out_items.append(entry)
        return {"type": kind, "items": out_items}

    if kind in {"blockquote", "expandable_blockquote"}:
        # Bot API 10.5: both blockquote and expandable_blockquote use `blocks` (Array of InputRichBlock)
        unknown = sorted(set(block) - {"type", "blocks", "credit"})
        if unknown or not isinstance(block.get("blocks"), list) or not block["blocks"]:
            raise ValueError(f"{path} ({kind}) requires non-empty blocks array (Bot API 10.5)")
        out = {
            "type": kind,
            "blocks": [_validate_rich_block(child, f"{path}.blocks[{ci}]", depth + 1, stats, allow_draft_blocks) for ci, child in enumerate(block["blocks"])],
        }
        if "credit" in block:
            out["credit"] = _validate_rich_text(block["credit"], f"{path}.credit", depth + 1, stats)
        return out

    if kind == "pullquote":
        unknown = sorted(set(block) - {"type", "text", "credit"})
        if unknown or "text" not in block:
            raise ValueError(f"{path} (pullquote) requires text and optional credit")
        out = {"type": kind, "text": _validate_rich_text(block["text"], f"{path}.text", depth + 1, stats)}
        if "credit" in block:
            out["credit"] = _validate_rich_text(block["credit"], f"{path}.credit", depth + 1, stats)
        return out

    if kind in {"collage", "slideshow"}:
        unknown = sorted(set(block) - {"type", "blocks", "caption"})
        if unknown or not isinstance(block.get("blocks"), list) or not block["blocks"]:
            raise ValueError(f"{path} ({kind}) requires non-empty blocks array")
        out = {
            "type": kind,
            "blocks": [_validate_rich_block(child, f"{path}.blocks[{ci}]", depth + 1, stats, allow_draft_blocks) for ci, child in enumerate(block["blocks"])],
        }
        if "caption" in block:
            out["caption"] = _validate_rich_caption(block["caption"], f"{path}.caption", depth + 1, stats)
        return out

    if kind == "table":
        unknown = sorted(set(block) - {"type", "cells", "is_bordered", "is_striped", "is_compact", "caption"})
        cells = block.get("cells")
        if unknown or not isinstance(cells, list) or not cells:
            raise ValueError(f"{path} (table) requires non-empty cells matrix")
        out_rows = []
        for r_idx, row in enumerate(cells):
            if not isinstance(row, list) or not row:
                raise ValueError(f"{path}.cells[{r_idx}] must be a non-empty array of cells")
            stats["blocks"] += 1
            col_total = 0
            out_row = []
            for c_idx, cell in enumerate(row):
                cpath = f"{path}.cells[{r_idx}][{c_idx}]"
                if not isinstance(cell, dict):
                    raise ValueError(f"{cpath} must be a RichBlockTableCell object")
                c_unknown = sorted(set(cell) - {"text", "is_header", "colspan", "rowspan", "align", "valign"})
                if c_unknown:
                    raise ValueError(f"{cpath} has unknown keys: {', '.join(c_unknown)}")
                align = cell.get("align", "left")
                valign = cell.get("valign", "top")
                if align not in RICH_TABLE_ALIGNS:
                    raise ValueError(f"{cpath}.align must be left, center or right")
                if valign not in RICH_TABLE_VALIGNS:
                    raise ValueError(f"{cpath}.valign must be top, middle or bottom")
                entry = {"align": align, "valign": valign}
                if "text" in cell:
                    entry["text"] = _validate_rich_text(cell["text"], f"{cpath}.text", depth + 1, stats)
                if "is_header" in cell:
                    if not isinstance(cell["is_header"], bool):
                        raise ValueError(f"{cpath}.is_header must be a boolean")
                    if cell["is_header"]:
                        entry["is_header"] = True
                colspan = 1
                for span_key in ("colspan", "rowspan"):
                    if span_key in cell:
                        sv = cell[span_key]
                        if isinstance(sv, bool) or not isinstance(sv, int) or sv < 1:
                            raise ValueError(f"{cpath}.{span_key} must be an integer >= 1")
                        if sv > 1:
                            entry[span_key] = sv
                        if span_key == "colspan":
                            colspan = sv
                col_total += colspan
                out_row.append(entry)
            if col_total > RICH_MAX_TABLE_COLUMNS:
                raise ValueError(f"{path}.cells[{r_idx}] has {col_total} columns, above Telegram's limit of {RICH_MAX_TABLE_COLUMNS}")
            out_rows.append(out_row)
        out = {"type": kind, "cells": out_rows}
        for flag in ("is_bordered", "is_striped", "is_compact"):
            if flag in block:
                if not isinstance(block[flag], bool):
                    raise ValueError(f"{path}.{flag} must be a boolean")
                if block[flag]:
                    out[flag] = True
        if "caption" in block:
            out["caption"] = _validate_rich_text(block["caption"], f"{path}.caption", depth + 1, stats)
        return out

    if kind == "details":
        unknown = sorted(set(block) - {"type", "summary", "blocks", "is_open"})
        if unknown or "summary" not in block or not isinstance(block.get("blocks"), list) or not block["blocks"]:
            raise ValueError(f"{path} (details) requires summary and non-empty blocks array")
        out = {
            "type": kind,
            "summary": _validate_rich_text(block["summary"], f"{path}.summary", depth + 1, stats),
            "blocks": [_validate_rich_block(child, f"{path}.blocks[{ci}]", depth + 1, stats, allow_draft_blocks) for ci, child in enumerate(block["blocks"])],
        }
        if "is_open" in block:
            if not isinstance(block["is_open"], bool):
                raise ValueError(f"{path}.is_open must be a boolean")
            if block["is_open"]:
                out["is_open"] = True
        return out

    if kind == "map":
        unknown = sorted(set(block) - {"type", "location", "zoom", "width", "height", "caption"})
        loc = block.get("location")
        if unknown or not isinstance(loc, dict) or not isinstance(loc.get("latitude"), (int, float)) or not isinstance(loc.get("longitude"), (int, float)):
            raise ValueError(f"{path} (map) requires location with latitude and longitude")
        out = {"type": kind, "location": dict(loc)}
        if "zoom" in block:
            z = block["zoom"]
            if isinstance(z, bool) or not isinstance(z, int) or not 0 <= z <= 24:
                raise ValueError(f"{path}.zoom must be an integer 0..24")
            out["zoom"] = z
        width = block.get("width")
        height = block.get("height")
        for dim_name, dim_val in (("width", width), ("height", height)):
            if dim_val is not None:
                if isinstance(dim_val, bool) or not isinstance(dim_val, int) or not 0 <= dim_val <= 10000:
                    raise ValueError(f"{path}.{dim_name} must be an integer 0..10000")
                out[dim_name] = dim_val
        if width is not None and height is not None:
            if width + height > 10000:
                raise ValueError(f"{path} width + height must not exceed 10000")
            if width > 0 and height > 0 and max(width / height, height / width) > 20:
                raise ValueError(f"{path} width/height ratio must be at most 20")
        if "caption" in block:
            out["caption"] = _validate_rich_caption(block["caption"], f"{path}.caption", depth + 1, stats)
        return out

    if kind == "buttons":
        unknown = sorted(set(block) - {"type", "buttons", "align"})
        buttons = block.get("buttons")
        if unknown or not isinstance(buttons, list) or not 1 <= len(buttons) <= 8:
            raise ValueError(f"{path} (buttons) requires 1..8 buttons")
        out = {"type": kind, "buttons": [_validate_rich_button(btn, f"{path}.buttons[{bi}]") for bi, btn in enumerate(buttons)]}
        if "align" in block:
            if block["align"] not in RICH_TABLE_ALIGNS:
                raise ValueError(f"{path}.align must be left, center or right")
            out["align"] = block["align"]
        return out

    if kind in RICH_MEDIA_BLOCK_FIELDS:
        field_name, expected_media_type = RICH_MEDIA_BLOCK_FIELDS[kind]
        unknown = sorted(set(block) - {"type", field_name, "caption"})
        media_obj = block.get(field_name)
        if unknown or not isinstance(media_obj, dict):
            raise ValueError(f"{path} ({kind}) requires {field_name} object")
        stats["media"] += 1
        media_copy = dict(media_obj)
        media_copy.setdefault("type", expected_media_type)
        if media_copy["type"] != expected_media_type:
            raise ValueError(f"{path}.{field_name}.type must be {expected_media_type!r}")
        out = {"type": kind, field_name: media_copy}
        if "caption" in block:
            out["caption"] = _validate_rich_caption(block["caption"], f"{path}.caption", depth + 1, stats)
        return out

    if kind == "thinking":
        if not allow_draft_blocks:
            raise ValueError(f"{path} (thinking) is only allowed in sendRichMessageDraft")
        unknown = sorted(set(block) - {"type", "text"})
        if unknown or "text" not in block:
            raise ValueError(f"{path} (thinking) requires only type and text")
        return {"type": kind, "text": _validate_rich_text(block["text"], f"{path}.text", depth + 1, stats)}

    raise ValueError(f"{path}.type {kind!r} is not a supported Bot API 10.5 InputRichBlock type")


def validate_rich_blocks(blocks, allow_draft_blocks=False):
    if not isinstance(blocks, list) or not blocks:
        raise ValueError("Telegram blocks must be a non-empty array of InputRichBlock objects")
    stats = {"blocks": 0, "chars": 0, "media": 0}
    validated = [
        _validate_rich_block(block, f"blocks[{index}]", 1, stats, allow_draft_blocks=allow_draft_blocks)
        for index, block in enumerate(blocks)
    ]
    return validated, stats


def _block_stats(block, allow_draft_blocks=False):
    stats = {"blocks": 0, "chars": 0, "media": 0}
    _validate_rich_block(block, "block", 1, stats, allow_draft_blocks=allow_draft_blocks)
    return stats


def _split_rich_table_block(block, char_limit, block_limit):
    rows = block["cells"]
    header_rows = []
    body_rows = rows
    if rows and all(cell.get("is_header") for cell in rows[0]):
        header_rows = [rows[0]]
        body_rows = rows[1:]
    if not body_rows:
        return [block]
    base_meta = {k: v for k, v in block.items() if k != "cells"}
    header_chars = sum(len(rich_text_to_plain(cell.get("text", ""))) for row in header_rows for cell in row)
    max_rows = max(1, block_limit - len(header_rows) - 2)
    pieces = []
    current = []
    used_chars = header_chars
    for row in body_rows:
        r_chars = sum(len(rich_text_to_plain(cell.get("text", ""))) for cell in row)
        if current and (used_chars + r_chars > char_limit or len(current) >= max_rows):
            part = dict(base_meta, cells=header_rows + current)
            if pieces:
                part.pop("caption", None)
            pieces.append(part)
            current, used_chars = [], header_chars
        current.append(row)
        used_chars += r_chars
    if current:
        part = dict(base_meta, cells=header_rows + current)
        if pieces:
            part.pop("caption", None)
        pieces.append(part)
    return pieces


def chunk_rich_blocks(blocks, char_limit=RICH_MAX_CHARS, block_limit=RICH_MAX_BLOCKS, media_limit=RICH_MAX_MEDIA, allow_draft_blocks=False):
    validated, total = validate_rich_blocks(blocks, allow_draft_blocks=allow_draft_blocks)
    if total["blocks"] <= block_limit and total["chars"] <= char_limit and total["media"] <= media_limit:
        return [validated]
    expanded = []
    for block in validated:
        st = _block_stats(block, allow_draft_blocks=allow_draft_blocks)
        if block["type"] == "table" and (st["blocks"] > block_limit or st["chars"] > char_limit):
            expanded.extend(_split_rich_table_block(block, char_limit, block_limit))
        elif block["type"] == "paragraph" and isinstance(block["text"], str) and st["chars"] > char_limit:
            for piece in render_plain_chunks(block["text"], char_limit):
                expanded.append({"type": "paragraph", "text": piece})
        else:
            expanded.append(block)
    chunks = []
    current = []
    used = {"blocks": 0, "chars": 0, "media": 0}
    for block in expanded:
        st = _block_stats(block, allow_draft_blocks=allow_draft_blocks)
        if st["blocks"] > block_limit or st["chars"] > char_limit or st["media"] > media_limit:
            raise ValueError("Telegram rich block exceeds single-message Telegram limits and cannot be split")
        if current and (
            used["blocks"] + st["blocks"] > block_limit
            or used["chars"] + st["chars"] > char_limit
            or used["media"] + st["media"] > media_limit
        ):
            chunks.append(current)
            current = []
            used = {"blocks": 0, "chars": 0, "media": 0}
        current.append(block)
        used["blocks"] += st["blocks"]
        used["chars"] += st["chars"]
        used["media"] += st["media"]
    if current:
        chunks.append(current)
    return chunks


def referenced_rich_media_ids(text):
    if not isinstance(text, str):
        return set()
    return {match.group(2) for match in RICH_MEDIA_LINK_RE.finditer(text)}


def prepare_rich_messages(
    *,
    text=None,
    text_format="markdown",
    blocks=None,
    media=None,
    is_rtl=False,
    skip_entity_detection=False,
    allow_draft=False,
    char_limit=RICH_MAX_CHARS,
    block_limit=RICH_SAFE_BLOCK_BUDGET,
):
    """Build one or more validated Bot API 10.5 InputRichMessage payloads."""
    if (text is None) == (blocks is None):
        raise ValueError("Telegram rich message requires exactly one of text or blocks")
    if blocks is not None and media:
        raise ValueError("Telegram rich message media array is only used with markdown or html text, not blocks")
    if media is not None and len(media) > RICH_MAX_MEDIA:
        raise ValueError(f"Telegram rich message media exceeds {RICH_MAX_MEDIA} attachments")
    media_by_id = {entry["id"]: entry for entry in (media or [])}
    messages = []
    if blocks is not None:
        for block_chunk in chunk_rich_blocks(blocks, char_limit=char_limit, block_limit=RICH_MAX_BLOCKS, allow_draft_blocks=allow_draft):
            msg = {"blocks": block_chunk}
            if is_rtl:
                msg["is_rtl"] = True
            if skip_entity_detection:
                msg["skip_entity_detection"] = True
            messages.append(msg)
        return messages

    if text_format == "markdown":
        chunks = render_rich_markdown_chunks(text, char_limit=char_limit, block_limit=block_limit, allow_draft_tags=allow_draft)
        field = "markdown"
    elif text_format == "html":
        chunks = render_rich_html_chunks(text, char_limit=char_limit, block_limit=block_limit, allow_draft_tags=allow_draft)
        field = "html"
    elif text_format == "text":
        for block_chunk in render_rich_text_chunks(text, char_limit=char_limit, block_limit=block_limit):
            msg = {"blocks": block_chunk}
            if is_rtl:
                msg["is_rtl"] = True
            if skip_entity_detection:
                msg["skip_entity_detection"] = True
            messages.append(msg)
        return messages
    else:
        raise ValueError(f"Telegram text format must be one of {', '.join(FORMATS)}")

    for chunk in chunks:
        msg = {field: chunk}
        if media_by_id:
            if len(chunks) == 1:
                chunk_media = list(media)
            else:
                refs = referenced_rich_media_ids(chunk)
                chunk_media = [entry for entry in media if entry["id"] in refs]
            if chunk_media:
                msg["media"] = chunk_media
        if is_rtl:
            msg["is_rtl"] = True
        if skip_entity_detection:
            msg["skip_entity_detection"] = True
        messages.append(msg)
    return messages


# =============================================================================
# Incoming RichMessage / RichText decoding (Bot API 10.1–10.5)
# =============================================================================


def rich_text_to_plain(value, depth=0, entities_out=None, offset_box=None):
    """Flatten a Bot API 10.5 RichText tree into readable text and optional synthetic MessageEntities."""
    if depth > RICH_MAX_DEPTH + 4 or value is None:
        return ""
    if offset_box is None:
        offset_box = [0]
    if isinstance(value, str):
        offset_box[0] += utf16_len(value)
        return value
    if isinstance(value, list):
        return "".join(rich_text_to_plain(item, depth + 1, entities_out, offset_box) for item in value)
    if not isinstance(value, dict):
        return ""
    kind = value.get("type")
    start = offset_box[0]
    if kind == "custom_emoji":
        alt = value.get("alternative_text") if isinstance(value.get("alternative_text"), str) else ""
        offset_box[0] += utf16_len(alt)
        return alt
    if kind == "mathematical_expression":
        expr = value.get("expression") if isinstance(value.get("expression"), str) else ""
        rendered = f"${expr}$" if expr else ""
        offset_box[0] += utf16_len(rendered)
        return rendered
    if kind == "anchor":
        return ""
    if kind == "button":
        btn = value.get("button") if isinstance(value.get("button"), dict) else {}
        return rich_text_to_plain(btn.get("text"), depth + 1, entities_out, offset_box)
    inner = rich_text_to_plain(value.get("text"), depth + 1, entities_out, offset_box)
    end = offset_box[0]
    if entities_out is not None and end > start:
        if kind == "bot_command":
            entities_out.append({"type": "bot_command", "offset": start, "length": end - start})
        elif kind == "mention":
            entities_out.append({"type": "mention", "offset": start, "length": end - start})
        elif kind == "text_mention" and isinstance(value.get("user"), dict):
            entities_out.append({"type": "text_mention", "offset": start, "length": end - start, "user": value["user"]})
        elif kind == "url" and isinstance(value.get("url"), str):
            entities_out.append({"type": "text_link", "offset": start, "length": end - start, "url": value["url"]})
    return inner


def _rich_block_to_lines(block, depth, entities_out, offset_box):
    if depth > RICH_MAX_DEPTH + 4 or not isinstance(block, dict):
        return []
    kind = block.get("type")
    if kind in {"paragraph", "heading", "pre", "footer", "pullquote", "thinking"}:
        txt = rich_text_to_plain(block.get("text"), depth + 1, entities_out, offset_box)
        if kind == "pullquote" and "credit" in block:
            offset_box[0] += utf16_len(" — ")
            credit = rich_text_to_plain(block.get("credit"), depth + 1, entities_out, offset_box)
            if credit:
                txt = f"{txt} — {credit}" if txt else credit
        return [txt] if txt else []
    if kind == "divider":
        marker = "---"
        offset_box[0] += utf16_len(marker)
        return [marker]
    if kind == "mathematical_expression":
        expr = block.get("expression") if isinstance(block.get("expression"), str) else ""
        rendered = f"$${expr}$$" if expr else ""
        offset_box[0] += utf16_len(rendered)
        return [rendered] if rendered else []
    if kind == "list":
        lines = []
        for item in block.get("items") or []:
            if not isinstance(item, dict):
                continue
            if lines:
                offset_box[0] += 1
            prefix = ""
            if item.get("has_checkbox"):
                prefix = "[x] " if item.get("is_checked") else "[ ] "
            elif isinstance(item.get("label"), str) and item["label"]:
                prefix = f"{item['label']} "
            else:
                prefix = "- "
            offset_box[0] += utf16_len(prefix)
            sub = _rich_blocks_to_text(item.get("blocks") or [], depth + 1, entities_out, offset_box)
            if sub:
                lines.append(prefix + sub)
        return lines
    if kind in {"blockquote", "expandable_blockquote"}:
        # Handle Bot API 10.5 `blocks` AND legacy 10.3-10.4 `text` gracefully
        if isinstance(block.get("blocks"), list):
            inner = _rich_blocks_to_text(block["blocks"], depth + 1, entities_out, offset_box)
        else:
            inner = rich_text_to_plain(block.get("text"), depth + 1, entities_out, offset_box)
        return [inner] if inner else []
    if kind == "details":
        parts = []
        summary = rich_text_to_plain(block.get("summary"), depth + 1, entities_out, offset_box)
        if summary:
            parts.append(summary)
            offset_box[0] += 1
        body = _rich_blocks_to_text(block.get("blocks") or [], depth + 1, entities_out, offset_box)
        if body:
            parts.append(body)
        return parts
    if kind == "table":
        lines = []
        if "caption" in block:
            cap = rich_text_to_plain(block.get("caption"), depth + 1, entities_out, offset_box)
            if cap:
                lines.append(cap)
        for row in block.get("cells") or []:
            if not isinstance(row, list):
                continue
            if lines:
                offset_box[0] += 1
            cells_text = []
            for c_idx, cell in enumerate(row):
                if c_idx > 0:
                    offset_box[0] += utf16_len(" | ")
                cells_text.append(rich_text_to_plain(cell.get("text") if isinstance(cell, dict) else "", depth + 1, entities_out, offset_box))
            lines.append(" | ".join(cells_text))
        return lines
    if kind in {"collage", "slideshow"}:
        parts = []
        inner = _rich_blocks_to_text(block.get("blocks") or [], depth + 1, entities_out, offset_box)
        if inner:
            parts.append(inner)
        if isinstance(block.get("caption"), dict):
            if parts:
                offset_box[0] += 1
            cap = rich_text_to_plain(block["caption"].get("text"), depth + 1, entities_out, offset_box)
            if cap:
                parts.append(cap)
        return parts
    if kind in {"photo", "video", "document", "audio", "animation", "voice_note", "map"}:
        if isinstance(block.get("caption"), dict):
            cap = rich_text_to_plain(block["caption"].get("text"), depth + 1, entities_out, offset_box)
            if cap:
                return [cap]
        return []
    return []


def _rich_blocks_to_text(blocks, depth, entities_out, offset_box):
    parts = []
    for block in blocks:
        if parts:
            offset_box[0] += 1  # newline separator
        lines = _rich_block_to_lines(block, depth, entities_out, offset_box)
        if lines:
            parts.append("\n".join(lines))
    return "\n".join(parts)


def rich_message_to_text(rich_message):
    """Flatten an incoming Bot API RichMessage into (text, entities) for Octopus intake."""
    if not isinstance(rich_message, dict) or not isinstance(rich_message.get("blocks"), list):
        return "", []
    entities = []
    offset_box = [0]
    text = _rich_blocks_to_text(rich_message["blocks"], 0, entities, offset_box)
    return text, entities
