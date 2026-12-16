#!/usr/bin/env python3
"""md2html.py - convert README.md into lab-platform friendly HTML pages.

    python3 tools/md2html.py README.md lab-guide

Output: body-only HTML fragments in the output directory, pages 2..N (see PAGES; the
platform limits the size of one instruction block). Page 1 (FIRST_PAGE, lab access) is
hand-written and never overwritten. No <html>/<head>/<style>/<script>; every element is
styled with an inline style="..." attribute, so the pages render in lab-platform editors
that strip stylesheets. Each page has a "Page N of TOTAL" bar and a "Next" footer; links
to sections on other pages become bold text "(page N)". Images are displayed at 50%
width. Python standard library only.

Supports exactly the Markdown used by README.md: headings, paragraphs, fenced code
blocks (also inside block quotes), tables, nested bullet / numbered lists, task lists,
GitHub alerts (> [!NOTE] ...), block quotes, horizontal rules, <br>, <img>, <details>
/ <summary> (rendered as a plain section), inline code / bold / italic / links.
Relative image and file links are rewritten to the public GitHub repository.
Unknown block-level HTML stops the conversion with an error (nothing is dropped silently).
"""
import html
import re
import sys

REPO = "PaloAltoNetworks/google-cloud-nsi-pqc"
BRANCH = "main"
RAW = f"https://raw.githubusercontent.com/{REPO}/{BRANCH}/"
BLOB = f"https://github.com/{REPO}/blob/{BRANCH}/"
TREE = f"https://github.com/{REPO}/tree/{BRANCH}/"

# ---------------------------------------------------------------------------- styles
FONT = ("-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif,"
        "'Apple Color Emoji','Segoe UI Emoji'")
MONO = "SFMono-Regular,Consolas,'Liberation Mono',Menlo,monospace"
S = {
    "wrap": f"font-family:{FONT};font-size:16px;line-height:1.6;color:#1f2328;max-width:1100px;",
    "h1": "font-size:2em;font-weight:600;margin:0 0 16px 0;padding-bottom:0.3em;border-bottom:1px solid #d1d9e0;",
    "h2": "font-size:1.5em;font-weight:600;margin:32px 0 16px 0;padding-bottom:0.3em;border-bottom:1px solid #d1d9e0;",
    "h2mod": "font-size:1.5em;font-weight:600;margin:40px 0 16px 0;padding:10px 14px;"
             "background-color:#fff4ec;border-left:6px solid #fa582d;border-radius:4px;",
    "h3": "font-size:1.25em;font-weight:600;margin:24px 0 12px 0;",
    "h4": "font-size:1em;font-weight:600;margin:20px 0 10px 0;",
    "p": "margin:0 0 16px 0;",
    "a": "color:#0969da;text-decoration:underline;",
    # Inline code appears hundreds of times per page: keep this style short.
    "code": "font-family:Menlo,Consolas,monospace;font-size:85%;background:#eef0f2;"
            "padding:1px 4px;border-radius:4px;",
    "pre": f"font-family:{MONO};font-size:85%;line-height:1.45;background-color:#f6f8fa;"
           "border:1px solid #d1d9e0;border-radius:6px;padding:16px;margin:0 0 16px 0;"
           "overflow-x:auto;white-space:nowrap;",
    "table": "border-collapse:collapse;border-spacing:0;margin:0 0 16px 0;display:block;"
             "width:max-content;max-width:100%;overflow:auto;",
    "th": "border:1px solid #d1d9e0;padding:6px 13px;background:#f6f8fa;text-align:left;",
    "td": "border:1px solid #d1d9e0;padding:6px 13px;vertical-align:top;",
    "ul": "margin:0 0 16px 0;padding-left:2em;",
    "ol": "margin:0 0 16px 0;padding-left:2em;",
    "ulnest": "margin:4px 0 4px 0;padding-left:2em;",
    "task": "margin:0 0 16px 0;padding-left:0.5em;list-style-type:none;",
    "li": "margin:4px 0;",
    "quote": "margin:0 0 16px 0;padding:8px 16px;color:#59636e;border-left:4px solid #d1d9e0;"
             "background-color:#f6f8fa;border-radius:0 6px 6px 0;",
    "hr": "height:4px;padding:0;margin:24px 0;background-color:#d1d9e0;border:0;",
    # Images are shown at 50% of the content width (the originals are 2700-4000 px wide).
    "img": "width:50%;max-width:100%;height:auto;margin:8px 0 16px 0;border:1px solid #d1d9e0;border-radius:6px;",
    "pagebar": "margin:0 0 20px 0;padding:8px 14px;background-color:#1f2328;color:#ffffff;"
               "border-radius:6px;font-size:14px;",
    "pagenext": "margin:32px 0 0 0;padding:10px 14px;border:1px solid #d1d9e0;border-radius:6px;"
                "background-color:#f6f8fa;font-size:14px;",
    "xref": "font-weight:600;color:#1f2328;",
    "toc": "margin:0 0 16px 0;padding:12px 16px;border:1px solid #d1d9e0;border-radius:6px;"
           "background-color:#f6f8fa;",
    "toctitle": "font-weight:600;margin:0 0 8px 0;",
}
ALERTS = {  # type: (label, border color, background)
    "NOTE": ("\u2139\ufe0f Note", "#0969da", "#ddf4ff"),
    "TIP": ("\U0001f4a1 Tip", "#1a7f37", "#dafbe1"),
    "IMPORTANT": ("\u2757 Important", "#8250df", "#fbefff"),
    "WARNING": ("\u26a0\ufe0f Warning", "#9a6700", "#fff8c5"),
    "CAUTION": ("\u26a0\ufe0f Caution", "#d1242f", "#ffebe9"),
}


def alert_style(kind):
    _, border, bg = ALERTS[kind]
    return (f"margin:0 0 16px 0;padding:8px 16px;border-left:4px solid {border};"
            f"background-color:{bg};border-radius:0 6px 6px 0;")


def alert_title_style(kind):
    return f"font-weight:600;margin:0 0 8px 0;color:{ALERTS[kind][1]};"


# ---------------------------------------------------------------------------- inline
def slugify(text):
    """GitHub-style heading anchor (after removing Markdown markup)."""
    t = re.sub(r"`([^`]*)`", r"\1", text)
    t = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", t)
    t = t.replace("**", "").strip().lower()
    t = re.sub(r"[^\w\- ]", "", t)
    return t.replace(" ", "-")


def rewrite_url(url):
    if re.match(r"^(https?:|mailto:|#)", url):
        return url
    path = re.sub(r"^\./", "", url)
    if path.endswith("/"):
        return TREE + path
    if re.search(r"\.(png|jpe?g|gif|svg)$", path, re.I):
        return RAW + path
    return BLOB + path


def inline_text(t):
    """Escape plain text, then apply links / bold / italic."""
    t = html.escape(t, quote=False)

    def link(m):
        label, url = m.group(1), html.unescape(m.group(2))
        return f'<a href="{html.escape(rewrite_url(url))}" style="{S["a"]}">{label}</a>'

    t = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", link, t)
    t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"(?<![\w*])\*(?![\s*])(.+?)(?<![\s*])\*(?![\w*])", r"<em>\1</em>", t)
    return t


def inline(text):
    """Inline Markdown -> HTML. Code spans are protected first; <br> and <b> are kept."""
    res, pos = [], 0
    pieces = []
    for m in re.finditer(r"`([^`]+)`", text):
        pieces.append(("t", text[pos:m.start()]))
        pieces.append(("c", m.group(1)))
        pos = m.end()
    pieces.append(("t", text[pos:]))
    # code spans inside link labels: [`file`](url) - handle by placeholder
    holders = []
    joined = ""
    for kind, chunk in pieces:
        if kind == "c":
            holders.append(f'<code style="{S["code"]}">{html.escape(chunk, quote=False)}</code>')
            joined += f"\x00{len(holders) - 1}\x00"
        else:
            joined += chunk
    for part in re.split(r"(<br\s*/?>|</?b>)", joined):
        if re.fullmatch(r"<br\s*/?>", part or ""):
            res.append("<br>")
        elif part == "<b>":
            res.append("<strong>")
        elif part == "</b>":
            res.append("</strong>")
        else:
            res.append(inline_text(part))
    out = "".join(res)
    return re.sub(r"\x00(\d+)\x00", lambda m: holders[int(m.group(1))], out)


# ---------------------------------------------------------------------------- blocks
class Converter:
    def __init__(self, lines):
        self.lines = lines
        self.i = 0
        self.out = []
        self.ids = set()

    # -- utilities
    def peek(self):
        return self.lines[self.i] if self.i < len(self.lines) else None

    def emit(self, s):
        self.out.append(s)

    def code_block(self, lines, _lang):
        """One physical line of HTML, no <pre>, no nested tags except <br>.

        The lab-platform editor runs the HTML through a Markdown parser first, so:
        - a nested <code> inside <pre> was shown as literal text;
        - a blank line inside <pre> ends the HTML block, and the next line indented by
          4+ spaces becomes a Markdown code block.
        Each line is HTML-escaped, leading spaces become &nbsp; (and runs of 2+ spaces
        inside a line too), line breaks become <br>, and the whole block stays on one
        source line (empty lines become a lone &nbsp;)."""
        out = []
        for ln in lines:
            esc = html.escape(ln.expandtabs(4), quote=False)
            esc = re.sub(r"^ +", lambda m: "&nbsp;" * len(m.group(0)), esc)
            esc = re.sub(r"  +", lambda m: "&nbsp;" * len(m.group(0)), esc)
            out.append(esc or "&nbsp;")
        return f'<div style="{S["pre"]}">{"<br>".join(out)}</div>'

    def table(self, rows):
        def cells(r):
            r = r.strip()
            if r.startswith("|"):
                r = r[1:]
            if r.endswith("|"):
                r = r[:-1]
            return [c.strip() for c in re.split(r"(?<!\\)\|", r)]
        head, aligns, body = cells(rows[0]), cells(rows[1]), [cells(r) for r in rows[2:]]
        al = []
        for a in aligns:
            al.append("center" if a.startswith(":") and a.endswith(":")
                      else "right" if a.endswith(":") else "left")
        h = [f'<table style="{S["table"]}"><thead><tr>']
        for n, c in enumerate(head):
            a = al[n] if n < len(al) else "left"
            h.append(f'<th style="{S["th"]}{"" if a == "left" else f"text-align:{a};"}">{inline(c)}</th>')
        h.append("</tr></thead><tbody>")
        for row in body:
            h.append("<tr>")
            for n, c in enumerate(row):
                a = al[n] if n < len(al) else "left"
                h.append(f'<td style="{S["td"]}{"" if a == "left" else f"text-align:{a};"}">{inline(c)}</td>')
            h.append("</tr>")
        h.append("</tbody></table>")
        return "".join(h)


    # -- lists (nested by indentation; task items rendered as ☐ / ☑ text)
    LIST_RE = re.compile(r"^(\s*)([-*]|\d+\.)\s+(.*)$")

    def parse_list(self, lines):
        """lines: raw list lines (items + continuation lines). Returns HTML."""
        items = []  # [indent, ordered, text]
        for ln in lines:
            m = self.LIST_RE.match(ln)
            if m:
                items.append([len(m.group(1)), m.group(2)[-1] == ".", m.group(3)])
            elif items:  # lazy continuation line
                items[-1][2] += " " + ln.strip()
        html_out, _ = self._render_items(items, 0, items[0][0], top=True)
        return html_out

    def _render_items(self, items, pos, indent, top=False):
        ordered = items[pos][1]
        same = [it for it in items[pos:] if it[0] == indent]
        is_task = top and all(re.match(r"^\[[ xX]\]\s", it[2]) for it in same)
        if is_task:
            tag, style = "ul", S["task"]
        else:
            tag = "ol" if ordered else "ul"
            style = S[tag] if top else S["ulnest"]
        out = [f'<{tag} style="{style}">']
        while pos < len(items) and items[pos][0] >= indent:
            ind, _, text = items[pos]
            if ind > indent:  # nested list belongs to the previous <li>
                sub, pos = self._render_items(items, pos, ind)
                out[-1] = out[-1][:-len("</li>")] + sub + "</li>"
                continue
            m = re.match(r"^\[([ xX])\]\s+(.*)$", text)
            if m:
                box = "\u2611" if m.group(1).lower() == "x" else "\u2610"
                body = f"{box}&nbsp;{inline(m.group(2))}"
            else:
                body = inline(text)
            out.append(f'<li style="{S["li"]}">{body}</li>')
            pos += 1
        out.append(f"</{tag}>")
        return "".join(out), pos

    # -- block quotes / GitHub alerts (content converted recursively)
    def blockquote(self, lines):
        inner = [re.sub(r"^>\s?", "", ln) for ln in lines]
        m = re.match(r"^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*$", inner[0].strip()) if inner else None
        sub = Converter(inner[1:] if m else inner)
        sub.ids = self.ids
        body = sub.run()
        if m:
            kind = m.group(1)
            title = f'<div style="{alert_title_style(kind)}">{ALERTS[kind][0]}</div>'
            return f'<div style="{alert_style(kind)}">{title}{body}</div>'
        return f'<div style="{S["quote"]}">{body}</div>'

    def heading(self, level, text):
        hid = base = slugify(text)
        n = 1
        while hid in self.ids:
            hid = f"{base}-{n}"
            n += 1
        self.ids.add(hid)
        style = S["h2mod"] if level == 2 and re.match(r"^Module \d", text) else S[f"h{level}"]
        return f'<h{level} id="{hid}" style="{style}">{inline(text)}</h{level}>'


    def is_block_start(self, cur):
        cs = cur.strip()
        return (not cs or cs.startswith(("```", ">", "|", "<img", "<details", "</details", "<summary", "<br"))
                or re.match(r"^#{1,4}\s", cur) or self.LIST_RE.match(cur) or re.fullmatch(r"-{3,}", cs))

    # -- main loop
    def run(self):
        L = self.lines
        while self.i < len(L):
            ln = L[self.i]
            s = ln.strip()
            if not s:
                self.i += 1
                continue
            m = re.match(r"^```(\w*)\s*$", s)
            if m:  # fenced code
                body = []
                self.i += 1
                while self.i < len(L) and not L[self.i].strip().startswith("```"):
                    body.append(L[self.i])
                    self.i += 1
                self.i += 1
                self.emit(self.code_block(body, m.group(1)))
                continue
            m = re.match(r"^(#{1,4})\s+(.*)$", ln)
            if m:
                self.emit(self.heading(len(m.group(1)), m.group(2).strip()))
                self.i += 1
                continue
            if re.fullmatch(r"-{3,}", s):
                self.emit(f'<hr style="{S["hr"]}">')
                self.i += 1
                continue
            if re.fullmatch(r"<br\s*/?>", s):
                self.emit('<div style="height:8px;"></div>')
                self.i += 1
                continue
            m = re.fullmatch(r'<img\s+src="([^"]+)"[^>]*>', s)
            if m:
                src = m.group(1)
                self.emit(f'<p style="{S["p"]}"><img src="{html.escape(rewrite_url(src))}" '
                          f'alt="{html.escape(src.rsplit("/", 1)[-1])}" style="{S["img"]}"></p>')
                self.i += 1
                continue
            if s == "<details>":
                self.emit(f'<div style="{S["toc"]}">')
                self.i += 1
                continue
            m = re.fullmatch(r"<summary>(.*)</summary>", s)
            if m:
                self.emit(f'<div style="{S["toctitle"]}">{inline(m.group(1))}</div>')
                self.i += 1
                continue
            if s == "</details>":
                self.emit("</div>")
                self.i += 1
                continue
            if re.match(r"^</?[a-zA-Z][a-zA-Z0-9]*[\s>/]", s):
                raise SystemExit(f"md2html: unsupported HTML block at line {self.i + 1}: {s[:80]}")
            if s.startswith(">"):  # block quote / alert
                block = []
                while self.i < len(L) and L[self.i].strip().startswith(">"):
                    block.append(L[self.i].strip())
                    self.i += 1
                self.emit(self.blockquote(block))
                continue
            if s.startswith("|") and self.i + 1 < len(L) and re.match(r"^\s*\|\s*:?-", L[self.i + 1]):
                rows = []
                while self.i < len(L) and L[self.i].strip().startswith("|"):
                    rows.append(L[self.i])
                    self.i += 1
                self.emit(self.table(rows))
                continue
            if self.LIST_RE.match(ln):
                block = []
                while self.i < len(L):
                    cur = L[self.i]
                    if not cur.strip():
                        break
                    if cur.lstrip().startswith(("|", "```", ">")) or re.match(r"^#{1,4}\s", cur):
                        break
                    if not self.LIST_RE.match(cur) and not cur.startswith(" "):
                        break
                    block.append(cur)
                    self.i += 1
                self.emit(self.parse_list(block))
                continue
            para = []  # paragraph
            while self.i < len(L) and not self.is_block_start(L[self.i]):
                para.append(L[self.i].strip())
                self.i += 1
            self.emit(f'<p style="{S["p"]}">{inline(" ".join(para))}</p>')
        return "\n".join(self.out)


# ---------------------------------------------------------------------------- pages
# The lab platform limits the size of one instruction block, so the guide is split into
# pages at "## " section boundaries. Each entry: (file name, page title, H2 prefixes).
#
# Page 1 is NOT generated: it is the hand-written lab-access page (FIRST_PAGE). The
# generated pages are numbered from 2; every "Page N of TOTAL" uses these numbers.
FIRST_PAGE = ("01-access-lab.html", "Access the lab environment")
# Long modules are split at a task heading ("### " prefix = split at an <h3>, not at an
# <h2>). Keep every page at or below the largest size the platform has accepted
# (~34 KB, see MAX_PAGE_BYTES in check_html.py); split further rather than grow a page.
PAGES = [
    ("02-overview.html", "Overview and setup", ["Overview", "Lab topology", "Before you begin"]),
    ("03-module-1-part1.html", "Module 1 (part 1): Deploy and configure the lab", ["Module 1:"]),
    ("04-module-1-part2.html", "Module 1 (part 2): Tour the lab", ["### Task 1.6:"]),
    ("05-module-2.html", "Module 2: Outbound Quantum-Safe Cipher Translation", ["Module 2:"]),
    ("06-module-3.html", "Module 3: Inbound Quantum-Safe Cipher Translation", ["Module 3:"]),
    ("07-module-4-part1.html", "Module 4 (part 1): Experimental PQC evasion, baseline", ["Module 4:"]),
    ("08-module-4-part2.html", "Module 4 (part 2): Detect and block experimental PQC",
     ["### Task 4.2:"]),
    ("09-module-5-part1.html", "Module 5 (part 1, optional): Quantum-safe IPsec VPN overview and CLI shortcut",
     ["Module 5:"]),
    ("10-module-5-part2.html", "Module 5 (part 2): IPsec VPN interfaces, routing and crypto profiles",
     ["### Task 5.1:"]),
    ("11-module-5-part3.html", "Module 5 (part 3): IPsec VPN gateways, commit and verification",
     ["### Task 5.5:"]),
    ("12-wrap-up-architecture.html", "Wrap-up, CLI reference and architecture",
     ["Module 6:", "Appendix A:", "Appendix B:"]),
    ("13-troubleshooting-cleanup.html", "Troubleshooting and clean up",
     ["Appendix C:", "Appendix D:"]),
]
OFFSET = 2                      # page number of PAGES[0]
TOTAL = len(PAGES) + OFFSET - 1  # including the hand-written page 1


def split_pages(body):
    """Split the converted body into the PAGES plan.

    Every <h2> must start a page listed in PAGES (prefix match on its text). A PAGES entry
    whose prefix starts with "### " splits inside a section, at the <h3> with that text."""
    blocks = re.split(r"\n(?=<h[23] )", body)
    pages = [[] for _ in PAGES]
    current = 0
    for blk in blocks:
        m = re.match(r'<h([23]) [^>]*>(.*?)</h[23]>', blk)
        if m:
            level = int(m.group(1))
            title = html.unescape(re.sub(r"<[^>]+>", "", m.group(2)))
            key = title if level == 2 else "### " + title
            hits = [n for n, (_, _, pre) in enumerate(PAGES)
                    if any(key.startswith(p) and (level == 2) == (not p.startswith("### ")) for p in pre)]
            if level == 2 and not hits:
                raise SystemExit(f"md2html: section '{title}' is not assigned to a page (edit PAGES)")
            if hits:
                if hits[0] < current:
                    raise SystemExit(f"md2html: section '{title}' is out of page order (edit PAGES)")
                current = hits[0]
        pages[current].append(blk)
    for n, p in enumerate(pages):
        if not p:
            raise SystemExit(f"md2html: page {n + OFFSET} ({PAGES[n][1]}) is empty (edit PAGES)")
    return ["\n".join(p) for p in pages]


def link_pages(pages):
    """Keep same-page anchors; turn links to other pages into bold text '(page N)'.
    The lab platform gives each page its own URL, so cross-page anchors cannot work."""
    where = {}
    for n, p in enumerate(pages):
        for i in re.findall(r' id="([^"]+)"', p):
            where[i] = n
    out = []
    for n, p in enumerate(pages):
        def fix(m, n=n):
            target, label = m.group(1), m.group(2)
            if where.get(target, n) == n:
                return m.group(0)
            return f'<span style="{S["xref"]}">{label}</span> (page {where[target] + OFFSET})'
        out.append(re.sub(r'<a href="#([^"]+)" style="[^"]*">(.*?)</a>', fix, p))
    return out


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: md2html.py README.md <output-directory>")
    src, dst = sys.argv[1], sys.argv[2]
    import os
    os.makedirs(dst, exist_ok=True)
    lines = open(src, encoding="utf-8").read().split("\n")
    pages = link_pages(split_pages(Converter(lines).run()))
    # remove stale generated pages (old numbering); never touch the hand-written page 1
    keep = {FIRST_PAGE[0]} | {p[0] for p in PAGES}
    for old in sorted(os.listdir(dst)):
        if old.endswith(".html") and old not in keep:
            os.remove(os.path.join(dst, old))
            print(f"removed stale page {old}")
    for n, (body, (fname, title, _)) in enumerate(zip(pages, PAGES)):
        num = n + OFFSET
        bar = (f'<div style="{S["pagebar"]}"><strong>PQC Lab Guide</strong> &middot; '
               f'Page {num} of {TOTAL} &middot; {html.escape(title)}</div>')
        nxt = (f'<div style="{S["pagenext"]}">&#10145;&#65039; <strong>Next:</strong> '
               f'Page {num + 1} of {TOTAL} &middot; {html.escape(PAGES[n + 1][1])}</div>'
               if num < TOTAL else
               f'<div style="{S["pagenext"]}">&#9989; <strong>End of the lab guide.</strong></div>')
        # No HTML comment in the output: the pages are student-facing and uploaded as-is.
        with open(os.path.join(dst, fname), "w", encoding="utf-8") as f:
            f.write(f'<div style="{S["wrap"]}">\n{bar}\n{body}\n{nxt}\n</div>\n')
        print(f"{fname:34} {len(body.encode()):>7} bytes  page {num:>2}/{TOTAL}  {title}")
    first = os.path.join(dst, FIRST_PAGE[0])
    if not os.path.exists(first):
        print(f"NOTE: page 1 ({FIRST_PAGE[0]}, '{FIRST_PAGE[1]}') is hand-written and missing - "
              f"create it; its footer should point to page 2 ({PAGES[0][1]}).")


if __name__ == "__main__":
    main()

